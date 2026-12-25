#!/usr/bin/env python3
"""
Verifier for MGFS golden fixtures.

Validates all 6 fixture files using pure-Python Castagnoli CRC-32C implementation.
"""

import struct
import sys
from pathlib import Path

BLOCK_SIZE = 4096

MGFS_MAGIC = b"MGFS0001"
MGTB_MAGIC = b"MGTB"
MGTC_MAGIC = b"MGTC"

FT_FREE = 0
FT_REG = 1
FT_DIR = 2
FT_SYMLINK = 3

S_IFREG = 0o100000
S_IFDIR = 0o040000
S_IFLNK = 0o120000

FLAG_INLINE_DATA = 0x01
FLAG_EXTENT_TREE = 0x02


def crc32c_table():
    """Generate the CRC-32C table using Castagnoli polynomial 0x82F63B78."""
    poly = 0x82F63B78
    table = []
    for i in range(256):
        crc = i
        for _ in range(8):
            if crc & 1:
                crc = (crc >> 1) ^ poly
            else:
                crc >>= 1
        table.append(crc)
    return table


CRC_TABLE = crc32c_table()


def crc32c(data: bytes) -> int:
    """Compute CRC-32C (Castagnoli) checksum."""
    crc = 0xFFFFFFFF
    for byte in data:
        index = ((crc ^ byte) & 0xFF)
        crc = (crc >> 8) ^ CRC_TABLE[index]
    return crc ^ 0xFFFFFFFF


def read_u16_le(data: bytes, offset: int) -> int:
    return struct.unpack_from('<H', data, offset)[0]


def read_u32_le(data: bytes, offset: int) -> int:
    return struct.unpack_from('<I', data, offset)[0]


def read_u64_le(data: bytes, offset: int) -> int:
    return struct.unpack_from('<Q', data, offset)[0]


def write_u16_le(buf: bytearray, offset: int, val: int):
    struct.pack_into('<H', buf, offset, val)


def write_u32_le(buf: bytearray, offset: int, val: int):
    struct.pack_into('<I', buf, offset, val)


def write_u64_le(buf: bytearray, offset: int, val: int):
    struct.pack_into('<Q', buf, offset, val)


class MgfsError(Exception):
    pass


def verify_superblock(data: bytes) -> bool:
    """Verify superblock_v1_clean.bin."""
    if len(data) < 0xFC:
        raise MgfsError("Superblock data too short")

    # Verify magic
    if data[0x00:0x08] != MGFS_MAGIC:
        raise MgfsError(f"Bad magic: {data[0x00:0x08]}")

    # Verify CRC-32C over first 0xFC bytes
    stored_crc = read_u32_le(data, 0xFC)
    expected_crc = crc32c(data[0x00:0xFC])
    if stored_crc != expected_crc:
        raise MgfsError(f"CRC mismatch: stored={stored_crc:08x}, expected={expected_crc:08x}")

    # Verify version
    version = read_u32_le(data, 0x08)
    if version != 1:
        raise MgfsError(f"Bad version: {version}")

    # Verify block size
    block_size = read_u32_le(data, 0x0C)
    if block_size != 4096:
        raise MgfsError(f"Bad block_size: {block_size}")

    # Verify journal_start
    journal_start = read_u64_le(data, 0x18)
    if journal_start != 2:
        raise MgfsError(f"Bad journal_start: {journal_start}")

    # Verify journal_blocks is DEFAULT_JOURNAL_BLOCKS (1024)
    journal_blocks = read_u64_le(data, 0x20)
    if journal_blocks != 1024:
        raise MgfsError(f"Bad journal_blocks: {journal_blocks}")

    return True


def verify_inode_inline_symlink(data: bytes) -> bool:
    """Verify inode_inline_symlink.bin."""
    # Check all-zero means virgin free (allowed)
    if all(b == 0 for b in data):
        return True

    # Non-zero inode: verify CRC-32C over first 124 bytes
    stored_crc = read_u32_le(data, 0x7C)
    expected_crc = crc32c(data[0x00:0x7C])
    if stored_crc != expected_crc:
        raise MgfsError(f"CRC mismatch: stored={stored_crc:08x}, expected={expected_crc:08x}")

    # Verify mode is S_IFLNK
    mode = read_u32_le(data, 0x00)
    file_type = mode & 0o170000
    if file_type != S_IFLNK:
        raise MgfsError(f"Bad file type for symlink: {file_type:o}")

    # Verify flags has FLAG_INLINE_DATA
    flags = read_u32_le(data, 0x30)
    if not (flags & FLAG_INLINE_DATA):
        raise MgfsError("Missing FLAG_INLINE_DATA")

    # Verify size <= 64
    size = read_u64_le(data, 0x10)
    if size > 64:
        raise MgfsError(f"Inline symlink size > 64: {size}")

    # Extract symlink target from payload
    payload = data[0x3C:0x7C]
    if payload[size:] != b'\x00' * (64 - size):
        raise MgfsError("Inline data not zero-padded")

    # Find null-terminated target
    target = payload[:size]
    if target[-1:] != b'\x00':
        raise MgfsError("Symlink target not null-terminated")

    target_str = target[:-1].decode('utf-8', errors='replace')
    print(f"  Symlink target: {target_str}")

    return True


def verify_inode_extent_depth1(data: bytes) -> bool:
    """Verify inode_extent_depth1.bin."""
    # All-zero inode means virgin free (allowed)
    if all(b == 0 for b in data):
        return True

    # Non-zero inode: verify CRC-32C
    stored_crc = read_u32_le(data, 0x7C)
    expected_crc = crc32c(data[0x00:0x7C])
    if stored_crc != expected_crc:
        raise MgfsError(f"CRC mismatch: stored={stored_crc:08x}, expected={expected_crc:08x}")

    # Verify mode is S_IFREG
    mode = read_u32_le(data, 0x00)
    file_type = mode & 0o170000
    if file_type != S_IFREG:
        raise MgfsError(f"Bad file type: {file_type:o}")

    # Verify flags has FLAG_EXTENT_TREE
    flags = read_u32_le(data, 0x30)
    if not (flags & FLAG_EXTENT_TREE):
        raise MgfsError("Missing FLAG_EXTENT_TREE")

    # Verify extent_depth is 1
    extent_depth = read_u16_le(data, 0x3A)
    if extent_depth != 1:
        raise MgfsError(f"extent_depth != 1: {extent_depth}")

    # Verify extent_count is 1
    extent_count = read_u16_le(data, 0x38)
    if extent_count != 1:
        raise MgfsError(f"extent_count != 1: {extent_count}")

    # Parse root slot from payload[0..16]
    logical_block = read_u32_le(data, 0x3C)
    block_count = read_u32_le(data, 0x40)
    phys_block = read_u64_le(data, 0x44)

    print(f"  Root slot: logical_block={logical_block}, block_count={block_count}, phys_block={phys_block}")

    if logical_block != 0:
        raise MgfsError(f"Root logical_block != 0: {logical_block}")
    if block_count != 100:
        raise MgfsError(f"Root block_count != 100: {block_count}")
    if phys_block != 100:
        raise MgfsError(f"Root phys_block != 100: {phys_block}")

    return True


def verify_mgex_leaf_5_entries(data: bytes) -> bool:
    """Verify mgex_leaf_5_entries.bin."""
    # Verify MGEX magic at offset 0
    if data[0:4] != b"MGEX":
        raise MgfsError(f"Bad MGEX magic: {data[0:4]}")

    # Verify entry_count at offset 4
    entry_count = read_u16_le(data, 0x04)
    if entry_count != 5:
        raise MgfsError(f"entry_count != 5: {entry_count}")

    # Verify depth at offset 6 is 0 (leaf)
    depth = read_u16_le(data, 0x06)
    if depth != 0:
        raise MgfsError(f"depth != 0: {depth}")

    # Verify reserved at offset 8 is 0
    reserved = read_u32_le(data, 0x08)
    if reserved != 0:
        raise MgfsError(f"reserved != 0: {reserved}")

    # Verify CRC-32C at offset 0xFFC
    stored_crc = read_u32_le(data, 0xFFC)
    expected_crc = crc32c(data[0x00:0xFFC])
    if stored_crc != expected_crc:
        raise MgfsError(f"CRC mismatch: stored={stored_crc:08x}, expected={expected_crc:08x}")

    # Parse and verify entries are sorted and disjoint
    entries = []
    pos = 0x00C
    for i in range(5):
        logical_block = read_u32_le(data, pos)
        block_count = read_u32_le(data, pos + 4)
        phys_block = read_u64_le(data, pos + 8)
        entries.append((logical_block, block_count, phys_block))
        print(f"    Entry {i}: logical={logical_block}, count={block_count}, phys={phys_block}")
        pos += 16

    # Verify sorted order
    for i in range(1, len(entries)):
        prev_end = entries[i-1][0] + entries[i-1][1]
        if prev_end > entries[i][0]:
            raise MgfsError(f"Entries not disjoint: entry {i-1} ends at {prev_end}, entry {i} starts at {entries[i][0]}")

    return True


def verify_dir_block_mixed(data: bytes) -> bool:
    """Verify dir_block_mixed.bin."""
    DIR_REC_HEADER = 12

    def decode_record(buf: bytes, offset: int):
        if offset + DIR_REC_HEADER > len(buf):
            return None
        ino = read_u64_le(buf, offset)
        rec_len = read_u16_le(buf, offset + 8)
        name_len = buf[offset + 10]
        file_type = buf[offset + 11]
        return {
            'ino': ino,
            'rec_len': rec_len,
            'name_len': name_len,
            'file_type': file_type,
            'name': buf[offset + 12:offset + 12 + name_len] if name_len > 0 else b'',
        }

    # Verify block size
    if len(data) != BLOCK_SIZE:
        raise MgfsError(f"Dir block size != 4096: {len(data)}")

    # Parse records
    offset = 0
    records = []
    total_len = 0

    while offset < BLOCK_SIZE:
        rec = decode_record(data, offset)
        if rec is None:
            break
        records.append(rec)

        if rec['rec_len'] == 0:
            break

        if rec['rec_len'] % 4 != 0:
            raise MgfsError(f"rec_len not aligned: {rec['rec_len']}")

        total_len += rec['rec_len']
        offset += rec['rec_len']

    if total_len != BLOCK_SIZE:
        raise MgfsError(f"Total rec_len sum {total_len} != BLOCK_SIZE {BLOCK_SIZE}")

    print(f"  Found {len(records)} records, total_len={total_len}")

    for i, rec in enumerate(records):
        if rec['ino'] != 0:
            print(f"    Record {i}: ino={rec['ino']}, name={rec['name'].decode('utf-8', errors='replace')}, type={rec['file_type']}")

    return True


def compute_tx_begin_crc(tx_begin_block: bytes) -> int:
    """Compute CRC-32C for TX_BEGIN block (over first BLOCK_SIZE-4 bytes)."""
    return crc32c(tx_begin_block[:BLOCK_SIZE - 4])


def compute_tx_commit_crc(tx_commit_block: bytes) -> int:
    """Compute CRC-32C for TX_COMMIT block (over first BLOCK_SIZE-4 bytes)."""
    return crc32c(tx_commit_block[:BLOCK_SIZE - 4])


def compute_payload_crc(tx_begin_block: bytes, payloads: list) -> int:
    """Compute CRC-32C of TX_BEGIN + payloads."""
    data = bytes(tx_begin_block)
    for p in payloads:
        data += bytes(p)
    return crc32c(data)


def verify_wal_tx_3blocks(data: bytes) -> bool:
    """Verify wal_tx_3blocks.bin - WAL transaction with TX_BEGIN, payloads, TX_COMMIT."""
    expected_blocks = 5
    if len(data) != BLOCK_SIZE * expected_blocks:
        raise MgfsError(f"WAL block count != 5: {len(data)}")

    # Parse block 0: TX_BEGIN
    if data[0:4] != MGTB_MAGIC:
        raise MgfsError(f"Bad TX_BEGIN magic: {data[0:4]}")

    tx_begin_block_count = read_u32_le(data, 4)
    if tx_begin_block_count != 3:
        raise MgfsError(f"TX_BEGIN block_count != 3: {tx_begin_block_count}")

    tx_begin_seq = read_u64_le(data, 8)
    print(f"  TX_BEGIN: seq={tx_begin_seq}, block_count=3")

    # Verify TX_BEGIN CRC (at offset 0xFFC = BLOCK_SIZE - 4)
    stored_tx_begin_crc = read_u32_le(data, 0xFFC)
    expected_tx_begin_crc = compute_tx_begin_crc(data[0:BLOCK_SIZE])
    if stored_tx_begin_crc != expected_tx_begin_crc:
        raise MgfsError(f"TX_BEGIN CRC mismatch: stored={stored_tx_begin_crc:08x}, expected={expected_tx_begin_crc:08x}")

    # Verify target blocks
    targets = []
    for i in range(3):
        target = read_u64_le(data, 16 + i * 8)
        targets.append(target)
    print(f"    targets: {targets}")

    # Extract payload blocks
    payloads = []
    for i in range(3):
        offset = BLOCK_SIZE * (i + 1)
        payload = data[offset:offset + BLOCK_SIZE]
        marker = payload[:8]
        print(f"    Payload {i}: marker={marker!r}")
        if marker != f"PAYLOAD{i+1}".encode('utf-8'):
            raise MgfsError(f"Wrong payload marker: {marker}")
        payloads.append(payload)

    # Extract TX_COMMIT block
    tx_commit_offset = BLOCK_SIZE * 4
    if data[tx_commit_offset:tx_commit_offset + 4] != b"MGTC":
        raise MgfsError(f"Bad TX_COMMIT magic at offset {tx_commit_offset}")

    tx_commit_block_count = read_u32_le(data, tx_commit_offset + 4)
    if tx_commit_block_count != 3:
        raise MgfsError(f"TX_COMMIT block_count != 3: {tx_commit_block_count}")

    tx_commit_seq = read_u64_le(data, tx_commit_offset + 8)
    if tx_commit_seq != tx_begin_seq:
        raise MgfsError(f"TX_COMMIT seq != TX_BEGIN seq: {tx_commit_seq} != {tx_begin_seq}")

    tx_commit_payload_crc = read_u32_le(data, tx_commit_offset + 16)

    # Compute expected payload CRC
    expected_payload_crc = compute_payload_crc(data[0:BLOCK_SIZE], payloads)
    if tx_commit_payload_crc != expected_payload_crc:
        raise MgfsError(f"TX_COMMIT payload_crc mismatch: stored={tx_commit_payload_crc:08x}, expected={expected_payload_crc:08x}")

    # Verify TX_COMMIT CRC
    tx_commit_block = data[tx_commit_offset:tx_commit_offset + BLOCK_SIZE]
    stored_crc = read_u32_le(tx_commit_block, 0xFFC)
    expected_crc = compute_tx_commit_crc(tx_commit_block)
    if stored_crc != expected_crc:
        raise MgfsError(f"TX_COMMIT CRC mismatch: stored={stored_crc:08x}, expected={expected_crc:08x}")

    print(f"  TX_COMMIT: seq={tx_commit_seq}, payload_crc={tx_commit_payload_crc:08x}, crc_ok=True")

    return True


def verify_fixtures(fixtures_dir: Path):
    """Verify all fixture files."""
    fixtures = [
        ('superblock_v1_clean.bin', verify_superblock, BLOCK_SIZE),
        ('inode_inline_symlink.bin', verify_inode_inline_symlink, 128),
        ('inode_extent_depth1.bin', verify_inode_extent_depth1, 128),
        ('mgex_leaf_5_entries.bin', verify_mgex_leaf_5_entries, BLOCK_SIZE),
        ('dir_block_mixed.bin', verify_dir_block_mixed, BLOCK_SIZE),
        ('wal_tx_3blocks.bin', verify_wal_tx_3blocks, BLOCK_SIZE * 5),
    ]

    print(f"Verifying fixtures in {fixtures_dir}")
    print("=" * 60)

    sha256sums = {}
    sha256_file = fixtures_dir / 'SHA256SUMS'
    if sha256_file.exists():
        with open(sha256_file) as f:
            for line in f:
                if line.strip():
                    parts = line.strip().split()
                    if len(parts) >= 2:
                        sha256sums[parts[1]] = parts[0]

    all_passed = True
    for name, verifier, expected_size in fixtures:
        path = fixtures_dir / name
        if not path.exists():
            print(f"FAIL: {name} - file not found")
            all_passed = False
            continue

        # Verify checksum first
        if name in sha256sums:
            import hashlib
            with open(path, 'rb') as f:
                actual_sha256 = hashlib.sha256(f.read()).hexdigest()
            if actual_sha256 != sha256sums[name]:
                print(f"FAIL: {name} - SHA256 mismatch")
                all_passed = False
                continue

        # Run verifier
        try:
            with open(path, 'rb') as f:
                data = f.read()
            if len(data) < expected_size:
                print(f"FAIL: {name} - data too short: {len(data)} bytes (expected {expected_size})")
                all_passed = False
                continue

            # Pad to expected_size if needed (for variable-size files)
            if len(data) < expected_size:
                data = data + b'\x00' * (expected_size - len(data))

            print(f"OK: {name}")
            verifier(data)
        except MgfsError as e:
            print(f"FAIL: {name} - {e}")
            all_passed = False
        except Exception as e:
            print(f"ERROR: {name} - {e}")
            all_passed = False

    print("=" * 60)
    if all_passed:
        print("All fixtures verified successfully!")
        return 0
    else:
        print("Some fixtures failed verification!")
        return 1


if __name__ == '__main__':
    fixtures_dir = Path(__file__).parent.parent / 'crates' / 'mgfs-core' / 'tests' / 'fixtures'
    sys.exit(verify_fixtures(fixtures_dir))