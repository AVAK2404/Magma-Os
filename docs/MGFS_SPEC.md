# MGFS v1.0 — On-Disk Format & Behavior Specification

**Status:** Frozen v1.0.1 baseline (Step 4; patched prior to Step 8)
**Owner:** `mgfs-core` (sole implementation allowed to parse, validate, or serialize on-disk structures)
**Consumers:** `mgfs-cli` (`mkfs.mgfs`, `fsck.mgfs`, `dump.mgfs`), `mgfs-fuse` (`/data` FUSE driver)
**Normative terms:** `MUST`, `MUST NOT`, `SHOULD`, and `MAY` carry RFC-2119 meaning.

---

## 1. Filesystem Overview, Scope & Terminology

MGFS (Magma Filesystem) v1.0 is a crash-safe, extent-based, POSIX-like userspace filesystem mounted via FUSE at `/data` in `magma_os`. It is optimized for large sequential game/ROM/media reads and writes alongside metadata durability for profiles, saves, themes, and `.toml` app manifests. It is **not** a general-purpose replacement for `ext4`.

### 1.1 Priority & Scope Boundaries

| Feature / Property | v1.0 Status |
| :--- | :--- |
| Large sequential game reads & writes | **Required (Critical)** |
| Crash-safe metadata via metadata-only WAL | **Required (Critical)** |
| Contiguous extent allocation & sparse files | **Required (High)** |
| Fast in-memory directory lookup (`mgfs-fuse`) | **Required (High)** |
| POSIX-compatible file/dir/symlink semantics | **Required (High)** |
| Hardlinks (`nlink > 1` on files) | **Deferred (forbidden in v1)** |
| Extended attributes (`xattr`), POSIX ACLs | **Deferred (`ENOTSUP`)** |
| On-disk directory hash/B-tree index | **Deferred** |
| Compression, encryption, deduplication | **Deferred** |
| Live online volume resizing | **Deferred** |
| Concurrent `RUNNING` + `COMMITTING` CoW overlay | **Deferred (single-TX model in v1)** |

### 1.2 Global Constants & Terminology

| Constant | Value | Meaning |
| :--- | :--- | :--- |
| `BLOCK_SIZE` | `4096` bytes (`4 KiB`) | Fixed allocation and addressing unit across the volume |
| `MGFS_MAGIC` | `b"MGFS0001"` | 8-byte superblock magic identifier |
| `MGFS_VERSION` | `1` | On-disk format version (`u32`) |
| `ROOT_INO` | `1` | Root directory inode (matches Linux `FUSE_ROOT_ID`) |
| `INODE_SIZE` | `128` bytes | Fixed inode record size (`32` inodes per block) |
| `INLINE_DATA_MAX` | `64` bytes | Max payload stored inline inside an inode |
| `EXTENT_SIZE` | `16` bytes | Size of a single extent descriptor |
| `INLINE_EXTENT_MAX` | `4` | Max extents stored directly in an inode (`depth = 0`) |
| `MGEX_MAGIC` | `b"MGEX"` | 4-byte indirect extent block magic |
| `EXTENT_BLOCK_MAX_ENTRIES` | `255` | Max extents per 4096 B indirect extent block |
| `MAX_EXTENTS_PER_FILE` | `1020` | Hard v1 limit (`4` root pointers × `255` entries) |
| `NAME_MAX` | `255` bytes | Maximum directory entry name length (bytes) |
| `SYMLINK_MAX` | `4095` bytes | Maximum symlink target length (bytes) |
| `MGTB_MAGIC` / `MGTC_MAGIC` | `b"MGTB"` / `b"MGTC"` | Journal begin / commit block magic |
| `MAX_TX_PAYLOAD_BLOCKS` | `509` | Max unique metadata blocks per WAL transaction |
| `MAX_TX_BLOCKS` | `511` | `1` (`TX_BEGIN`) + `509` (payload) + `1` (`TX_COMMIT`) |
| `RING_OVERHEAD_BLOCKS` | `1` | Minimum unused slot separating head/tail on ring wrap |
| `MIN_JOURNAL_BLOCKS` | `512` | Derived: `MAX_TX_BLOCKS + RING_OVERHEAD_BLOCKS` |

- **Physical block (`phys_block`):** 0-based index of a 4096-byte block on the underlying device (`byte_offset = phys_block * 4096`).
- **Logical block (`logical_block`):** 0-based 4096-byte block offset inside a single file or directory.
- **Data region:** Blocks in `[data_start, total_blocks)`. Stores file data, symlink targets `> 64` B, directory blocks, and `MGEX` indirect extent blocks.
- **Metadata block:** Any block in `block_bitmap`, `inode_bitmap`, `inode_table`, plus directory blocks and `MGEX` indirect extent blocks inside the data region.

---

## 2. Block-Device Abstraction & Encoding Rules

### 2.1 `BlockDevice` Contract

`mgfs-core` MUST perform all storage I/O exclusively through a `BlockDevice` abstraction exposing:

- `block_count() -> u64`: total addressable 4096-byte blocks (`device_bytes / 4096`; trailing sub-block bytes are ignored).
- `read_block(phys_block: u64, buf: &mut [u8; 4096]) -> Result<()>`: reads exactly one 4096-byte block; rejects `phys_block >= block_count()`.
- `write_block(phys_block: u64, buf: &[u8; 4096]) -> Result<()>`: writes one 4096-byte block; rejects `phys_block >= block_count()`.
- `sync() -> Result<()>`: durability barrier guaranteeing all prior `write_block` calls reach stable media before returning (e.g., `fsync` / `fdatasync` on files and block devices).

Implementations include a file/block-device backend and an in-memory backend (plus fault-injecting `CrashTestBlockDevice` for tests; see Section 21). Linux handles underlying 512 B / 4 Kn sector translation beneath block-device or file I/O.

### 2.2 Endianness, Safety & Arithmetic

- **Byte order:** All multi-byte integers on disk MUST be **little-endian**.
- **Safe serialization:** Implementations MUST use explicit `to_le_bytes` / `from_le_bytes` helpers. `unsafe` struct transmuting and `#[repr(C)]` raw pointer casts are **forbidden** in `mgfs-core` (this also removes any dependence on natural field alignment).
- **Checked arithmetic:** Every offset, count, size, range, and checksum calculation MUST use checked `u64` / `usize` arithmetic (`checked_mul`, `checked_add`, `checked_sub`) and fail cleanly with `EINVAL` or `EIO` on overflow.
- **Zero padding:** Every `reserved` field and trailing pad byte MUST be written as `0x00`.

### 2.3 Checksum Algorithm (CRC-32C)

Every checksum field in MGFS v1.0 MUST use **Castagnoli CRC-32C**:

| Parameter | Value |
| :--- | :--- |
| Width | 32 bits |
| Polynomial (normal / reflected) | `0x1EDC6F41` / `0x82F63B78` |
| Initial value | `0xFFFFFFFF` |
| Reflect input / Reflect output | `true` / `true` |
| Final XOR | `0xFFFFFFFF` |
| Standard check vector (`b"123456789"`) | `0xE3069283` |

> **Warning for cross-language verification:** Python's `zlib.crc32` computes IEEE CRC-32 (`0xEDB88320`), **not** CRC-32C. Independent Python verification scripts MUST implement or import Castagnoli CRC-32C and verify against `b"123456789" -> 0xE3069283`.

---

## 3. Superblock Binary Layout & Validation

Two superblocks sit at **Block 0** (primary) and **Block 1** (backup). Each block holds a **256-byte header** at `0x000..0x100`, followed by `3840` zero-filled pad bytes at `0x100..0x1000`.

> **Physical limitation note:** Because Blocks 0 and 1 are adjacent, the mirror protects primarily against interrupted/torn single-block writes, **not** catastrophic physical failure of their shared flash erase block.

### 3.1 Exact Byte-Offset Table (`0x000..0x100`)

| Offset | Size | Field | Type | Validation Rule |
| :--- | :--- | :--- | :--- | :--- |
| `0x00` | 8 | `magic` | `[u8; 8]` | MUST equal `b"MGFS0001"` |
| `0x08` | 4 | `version` | `u32` | MUST equal `1` |
| `0x0C` | 4 | `block_size` | `u32` | MUST equal `4096` |
| `0x10` | 8 | `total_blocks` | `u64` | MUST be `>= 518` and `<= device.block_count()` |
| `0x18` | 8 | `journal_start` | `u64` | MUST equal `2` |
| `0x20` | 8 | `journal_blocks` | `u64` | MUST be `>= 512` |
| `0x28` | 8 | `block_bitmap_start` | `u64` | MUST equal `journal_start + journal_blocks` |
| `0x30` | 8 | `block_bitmap_blocks` | `u64` | MUST equal `ceil(total_blocks / 32768)` |
| `0x38` | 8 | `inode_bitmap_start` | `u64` | MUST equal `block_bitmap_start + block_bitmap_blocks` |
| `0x40` | 8 | `inode_bitmap_blocks` | `u64` | MUST equal `ceil((inode_table_blocks * 32) / 32768)` |
| `0x48` | 8 | `inode_table_start` | `u64` | MUST equal `inode_bitmap_start + inode_bitmap_blocks` |
| `0x50` | 8 | `inode_table_blocks` | `u64` | MUST be `>= 1` |
| `0x58` | 8 | `data_start` | `u64` | MUST equal `inode_table_start + inode_table_blocks` |
| `0x60` | 8 | `data_blocks` | `u64` | MUST be `>= 1` and equal `total_blocks - data_start` |
| `0x68` | 8 | `free_blocks` | `u64` | MUST be `<= data_blocks` |
| `0x70` | 8 | `free_inodes` | `u64` | MUST be `<= inode_table_blocks * 32` |
| `0x78` | 8 | `root_ino` | `u64` | MUST equal `1` |
| `0x80` | 8 | `journal_seq` | `u64` | Highest checkpointed transaction sequence (`0` at `mkfs`) |
| `0x88` | 8 | `journal_tail` | `u64` | Ring index (`0..journal_blocks`) of next TX slot |
| `0x90` | 16 | `uuid` | `[u8; 16]` | Volume UUID (random v4 UUID; non-zero on `mkfs`) |
| `0xA0` | 32 | `label` | `[u8; 32]` | UTF-8 volume label, zero-padded to 32 bytes |
| `0xC0` | 4 | `flags` | `u32` | Bitmask (see 3.2); bits `3..31` MUST be `0` |
| `0xC4` | 8 | `sb_seq` | `u64` | Monotonic superblock sequence (`>= 1`; incremented on every SB write) |
| `0xCC` | 48 | `reserved` | `[u8; 48]` | MUST be all `0x00` |
| `0xFC` | 4 | `checksum` | `u32` | CRC-32C over bytes `0x00..0xFC` |
| `0x100` | 3840 | `block_pad` | `[u8; 3840]` | MUST be all `0x00` |

### 3.2 Superblock Flags

| Bit | Mask | Name | Meaning |
| :--- | :--- | :--- | :--- |
| `0` | `0x0000_0001` | `CLEAN` | Set only after clean unmount/final sync; cleared on RW mount |
| `1` | `0x0000_0002` | `NEEDS_FSCK` | Set when corruption or unrecoverable inconsistency is detected |
| `2` | `0x0000_0004` | `READ_ONLY` | Advisory flag requesting read-only mount |

### 3.3 Superblock Mirror Update Order

Every superblock update MUST increment `sb_seq` by `1` and follow this strict ordered write sequence:

1. Write updated superblock to **Block 0**, then call `sync()`.
2. Write the identical superblock bytes to **Block 1**, then call `sync()`.

Both copies MUST be synced with `journal_seq >= S` before any journal slot written for transaction `S` may be reused (see Section 11.3).

---

## 4. Filesystem Geometry & Region Layout

Regions MUST be packed contiguously in strictly ascending physical block order with zero gaps and zero overlaps:

    Block 0                 : Primary Superblock (1 block)
    Block 1                 : Backup Superblock  (1 block)
    [journal_start ..)      : WAL Journal Ring   (journal_blocks >= 512)
    [block_bitmap_start ..) : Block Bitmap       (ceil(total_blocks / 32768))
    [inode_bitmap_start ..) : Inode Bitmap       (ceil(inode_count / 32768))
    [inode_table_start ..)  : Inode Table        (inode_table_blocks >= 1)
    [data_start .. total)   : Data Region        (data_blocks >= 1)

### 4.1 Geometry Formulas & Minimum Volume Size

- `inode_count = inode_table_blocks * 32`
- `2 + journal_blocks + block_bitmap_blocks + inode_bitmap_blocks + inode_table_blocks + data_blocks == total_blocks`
- **Theoretical minimum volume size:** `2 (SB) + 512 (min journal) + 1 (block bitmap) + 1 (inode bitmap) + 1 (inode table = 32 inodes) + 1 (data) = 518` blocks (`2,121,728` bytes ≈ `2.02 MiB`).
- **Default dev journal size:** `1024` blocks (`4 MiB`), requiring at least `1030` blocks when using default `mkfs.mgfs` settings.
- All region offsets MUST pass checked `u64` addition and satisfy `end <= total_blocks`.

### 4.2 Sizing Reference

| Volume Size | Total Blocks | Block Bitmap | Notes |
| :--- | :--- | :--- | :--- |
| `64 MiB` (test image) | `16,384` | `1` block (`4 KiB`) | Fits `1024`-block (`4 MiB`) dev journal easily |
| `100 GiB` (`/data` SSD) | `26,214,400` | `800` blocks (`3.125 MiB`) | Journal size chosen at `mkfs.mgfs` time |

---

## 5. Block & Inode Allocation

### 5.1 Bitmap Encoding

Each 4096-byte bitmap block holds **`32,768` bits** (`4096 * 8`), stored LSB-first inside each byte (`byte = bit / 8`, `mask = 1u8 << (bit % 8)`). Bit value `1` = allocated/unavailable; bit value `0` = free.

- **Block bitmap:** Bit index equals physical block number (`0..total_blocks`).
  - Bits `0..data_start` (superblocks, journal, bitmaps, inode table) MUST be `1` permanently.
  - Padding bits `total_blocks .. (block_bitmap_blocks * 32768)` MUST be `1` permanently.
  - Valid free-block candidates lie strictly in `[data_start, total_blocks)`.
  - `free_blocks` in the superblock MUST equal the count of `0` bits in `[data_start, total_blocks)`.
- **Inode bitmap:** Bit index equals `ino - 1` (since `ino` is 1-based; bit `0` is `root_ino = 1`, which MUST always be `1`).
  - Padding bits `inode_count .. (inode_bitmap_blocks * 32768)` MUST be `1` permanently.
  - `free_inodes` in the superblock MUST equal the count of `0` bits in `0..inode_count`.

### 5.2 Contiguous-Run Allocation Strategy

To minimize fragmentation for multi-GB game ISOs, the block allocator SHOULD expose contiguous-run allocation (`alloc_run(hint_phys, min_blocks, max_blocks) -> (phys_start, len)`):

- Prefer extending directly after the file's previous extent (`hint_phys`) so sequential writes collapse into 1 extent.
- Otherwise perform a first-fit scan for a contiguous run of `0` bits (wrapping around `[data_start, total_blocks)`).
- Fall back to shorter runs only when no full contiguous run exists, returning `ENOSPC` if zero free unreserved blocks remain.

### 5.3 In-Memory Reservation Set (For Unlocked Data Writes)

To allow large data writes to stream without holding the global metadata transaction mutex:

1. The allocator maintains an in-memory `reserved_blocks` set of physical block ranges currently claimed for in-flight data writes not yet committed into the `RUNNING` transaction.
2. Any bit that is `0` on disk **and** present in `reserved_blocks` MUST NOT be returned to another caller.
3. Once the writer completes `sync()` and commits the extent + bitmap update into the transaction, the reservation is released. If the writer fails (`ENOSPC`, `EFBIG`, I/O error) before inserting the extent, the reservation is released directly with zero on-disk leak. If power fails before commit, nothing on disk points to those blocks.

### 5.4 Block Reuse After Free (Corruption Prevention Rule)

Metadata-only journaling does **not** use ext3-style revoke records; v1.0 prevents stale-metadata overwrite bugs with two mandatory laws:

- **Freed metadata block law:** A freed metadata block (directory block or `MGEX` indirect extent block) **MUST NOT** be reallocated (as either data or metadata) until every transaction that ever logged it has finished checkpointing **and both** superblocks have been synced with `journal_seq >= that_tx_seq`.
- **Freed data block law:** A freed data block **MUST NOT** be reallocated until the transaction freeing it has committed (and in v1.0's synchronous checkpoint model, completed checkpointing and dual-superblock sync).

In practice, v1.0 enforces this cleanly by tracking freed blocks from the `RUNNING` transaction inside a `pending_free` set and refusing to reallocate them until the transaction finishes its full 6-barrier commit cycle.

---

## 6. Inode Binary Layout

Inode numbers are **1-based** (`ino = 0` is reserved/invalid; `ino = 1` is `root_ino`). For any valid `ino` in `1..=inode_count`:

- `block = inode_table_start + (ino - 1) / 32`
- `offset = ((ino - 1) % 32) * 128`

### 6.1 Exact Byte-Offset Table (`128` Bytes)

| Offset | Size | Field | Type | Description / Validation |
| :--- | :--- | :--- | :--- | :--- |
| `0x00` | 4 | `mode` | `u32` | POSIX type + perms (`0` = free). Valid types: `S_IFREG` (`0o100000`), `S_IFDIR` (`0o040000`), `S_IFLNK` (`0o120000`). Other types invalid in v1. |
| `0x04` | 4 | `uid` | `u32` | Owner user ID |
| `0x08` | 4 | `gid` | `u32` | Owner group ID |
| `0x0C` | 4 | `nlink` | `u32` | `1` for linked file/dir/symlink; `0` only for open orphan awaiting reclaim |
| `0x10` | 8 | `size` | `u64` | Logical byte size (for `S_IFDIR`, MUST be a multiple of `4096`) |
| `0x18` | 8 | `atime_ns` | `i64` | Access time (Unix epoch nanoseconds) |
| `0x20` | 8 | `mtime_ns` | `i64` | Data modification time (Unix epoch nanoseconds) |
| `0x28` | 8 | `ctime_ns` | `i64` | Metadata change time (Unix epoch nanoseconds) |
| `0x30` | 4 | `flags` | `u32` | `0x01 = INLINE_DATA`, `0x02 = EXTENT_TREE`, `0x04 = IMMUTABLE`; bits `3..31` MUST be `0` |
| `0x34` | 4 | `generation` | `u32` | Non-zero when allocated or freed-after-use; `0` only in a canonical all-zero virgin free slot (incremented on reuse; wraps `u32::MAX -> 1`, never `0`) |
| `0x38` | 2 | `extent_count` | `u16` | Active entries in `payload` (`0..=4`; MUST be `0` when `INLINE_DATA` set) |
| `0x3A` | 2 | `extent_depth` | `u16` | `0` = direct extents, `1` = `MGEX` root pointers (MUST be `0` if `INLINE_DATA` set; `> 1` invalid) |
| `0x3C` | 64 | `payload` | `[u8; 64]` | Inline raw bytes (`INLINE_DATA`) or up to `4 × 16 B` extents (unused bytes zeroed) |
| `0x7C` | 4 | `checksum` | `u32` | CRC-32C over bytes `0x00..0x7C` (skipped only for canonical all-zero virgin free slots; see 6.2) |

### 6.2 Flag & Type Consistency Invariants

- `INLINE_DATA` (`0x01`) and `EXTENT_TREE` (`0x02`) MUST NOT both be set.
- When `INLINE_DATA` is set: `extent_count` MUST be `0`, `extent_depth` MUST be `0`, `size` MUST be `<= 64`, and the inode MUST NOT be `S_IFDIR`.
- `EXTENT_TREE` MUST be set **if and only if** `extent_depth == 1`.
- `S_IFDIR` MUST NOT set `INLINE_DATA`.
- For `S_IFLNK`, `size` MUST be in `1..=4095`.
- `mode` bits outside `0o177777` MUST be `0`.
- **Canonical virgin free slot:** An **all-zero 128-byte slot** (`0x00` across bytes `0x00..0x80`, as produced by `mkfs.mgfs`) is a valid canonical virgin free inode and decodes as `mode = 0, generation = 0` without checking CRC-32C. Any non-all-zero slot (including freed-after-use slots preserving `generation != 0`) MUST pass CRC-32C validation.
- When an inode slot is freed, `mode`, `nlink`, `size`, `flags`, `extent_count`, `extent_depth`, and `payload` are zeroed, while `generation` is preserved and incremented on the next allocation of that slot (and checksum recomputed).
- **FUSE handle safety:** Every inode returned to FUSE carries `generation`, preventing stale kernel handles from accessing a newly allocated file reusing the same `ino`.
- **Directory `nlink` rule:** Because `.` and `..` are omitted from disk, every live directory MUST have `nlink == 1` (matching `btrfs` semantics so POSIX tools such as `find` do not assume subdir-count optimization). `nlink == 0` occurs only for an unlinked-while-open orphan.

---

## 7. Inline Data

Small regular files (`size <= 64`) and symlinks (`1 <= size <= 64`) MAY store bytes directly in `inode.payload[0..size]` with zero allocated data blocks:

- `INLINE_DATA` flag MUST be set; `EXTENT_TREE`, `extent_count`, and `extent_depth` MUST all be `0`.
- Bytes `inode.payload[size..64]` MUST be zero-filled.
- A `0`-byte regular file MAY use either `INLINE_DATA` (`size = 0`) or `depth = 0, extent_count = 0` (`size = 0`). Both are valid; `mkfs`/creation defaults to `depth = 0, extent_count = 0` when empty, or `INLINE_DATA` once `1..=64` B is written.
- **Inline write bound:** `write_inline` accepts at most `64` bytes; larger input MUST return an error without modifying the inode.
- **Promotion on growth:** Promotion is a separate operation performed when a write or symlink creation exceeds `64` bytes: prepare the existing inline bytes (`payload[0..old_size]`) for migration into a newly allocated 4096-byte data block, write new bytes, zero-fill any unwritten bytes up to `4096`, and sync the new block **before** atomically clearing `INLINE_DATA`, setting `extent_depth = 0`, `extent_count = 1`, and storing the extent in the inode within the committing transaction.
- **Shrinking:** Shrinking an extent-backed file below `65` bytes MAY keep its extent block or demote back to `INLINE_DATA` (not required in v1).

---

## 8. Extent Representation, Indirect Blocks & Resolution

### 8.1 Extent Record (`16` Bytes)

| Offset | Size | Field | Type | Description / Validation |
| :--- | :--- | :--- | :--- | :--- |
| `0x00` | 4 | `logical_block` | `u32` | Starting logical 4 KiB block index inside the file |
| `0x04` | 4 | `block_count` | `u32` | Contiguous block count (`MUST` be `>= 1`) |
| `0x08` | 8 | `phys_block` | `u64` | Starting physical block (`MUST` be in `[data_start, total_blocks)`; `0` is **forbidden**) |

Range bounds check for **data extents** (using `u64` arithmetic):

- `logical_block as u64 + block_count as u64 <= u32::MAX as u64` (max logical file offset: `16 TiB - 4 KiB`, guaranteeing every `depth = 1` root slot's logical span always fits in `u32`).
- `phys_block >= data_start` and `phys_block + block_count as u64 <= total_blocks`.

*(Note: `depth = 1` root slots share this 16-byte wire layout but represent a single physical `MGEX` block paired with a logical span; they MUST use separate root-slot validation as specified in Section 8.3.)*

### 8.2 Indirect Extent Block (`MGEX`, `4096` Bytes Exact)

Used when a file or directory exceeds `4` extents (`extent_depth == 1`, `EXTENT_TREE` set).

| Offset | Size | Field | Type | Description / Validation |
| :--- | :--- | :--- | :--- | :--- |
| `0x000` | 4 | `magic` | `[u8; 4]` | MUST equal `b"MGEX"` |
| `0x004` | 2 | `entry_count` | `u16` | MUST be in `1..=255` (empty `MGEX` blocks MUST be freed) |
| `0x006` | 2 | `depth` | `u16` | MUST equal `0` in v1 (entries reference data blocks) |
| `0x008` | 4 | `reserved` | `u32` | MUST be `0` |
| `0x00C` | 4080 | `entries` | `[Extent; 255]` | Sorted, non-overlapping extents; slots `entry_count..255` zero-filled |
| `0xFFC` | 4 | `checksum` | `u32` | CRC-32C over bytes `0x000..0xFFC` |

Total check: `4 + 2 + 2 + 4 + (255 × 16) + 4 = 4096` bytes exact.

### 8.3 Sorting, Merging & `depth = 1` Root Slot Semantics

- **Strict ordering & disjointness:** Across the entire inode (all direct extents at `depth = 0`, or the concatenated entries of all `MGEX` leaf blocks at `depth = 1`), extents MUST be sorted in strictly ascending `logical_block` order with **zero overlap**: `prev.logical_block + prev.block_count <= next.logical_block`.
- **Coalescing:** Adjacent extents where `prev.logical_block + prev.block_count == next.logical_block` **and** `prev.phys_block + prev.block_count == next.phys_block` **and** `prev.block_count + next.block_count <= u32::MAX` SHOULD be merged into one extent (including across leaf boundaries) to conserve slots.
- **Meaning & validation of root slots when `extent_depth == 1`:**
  - `root.phys_block` points to **one** `MGEX` leaf block: validate `data_start <= root.phys_block && root.phys_block + 1 <= total_blocks` (**never** validate `phys_block + block_count <= total_blocks`).
  - `root.logical_block` MUST equal `leaf.entries[0].logical_block` (the first logical block covered by that leaf).
  - `root.block_count` MUST be `>= 1`, MUST equal `(last.logical_block + last.block_count) - first.logical_block` (the full logical span across that leaf, including any interior sparse gaps), and MUST satisfy `root.logical_block as u64 + root.block_count as u64 <= u32::MAX as u64`.
  - Root slots themselves MUST be strictly sorted and non-overlapping.
  - When a leaf is modified (insert, split, redistribute, truncate, delete), the root slot's `logical_block` and `block_count` MUST be updated in the same transaction.
- **Transition `depth = 0 -> 1`:** When inserting a 5th non-mergeable extent, allocate one `MGEX` block, move the existing 4 extents plus the new extent (5 sorted entries) into it, set `extent_depth = 1`, `extent_count = 1`, set `EXTENT_TREE`, and update the single root slot.
- **Leaf splitting & redistribution:** Insertion MUST succeed in any order (sequential, reverse, or random) whenever the resulting coalesced extent count is `<= 1,020`. If a target `MGEX` leaf already holds `255` entries, redistribute extents across existing leaves or allocate an additional `MGEX` leaf (up to `4` root slots), coalescing adjacent extents across leaf boundaries and recomputing every affected root slot.
- **Empty leaf reclamation & transition `depth = 1 -> 0`:** When deletions or merges empty an `MGEX` leaf (`0` entries), free that leaf block (via `free_deferred`) and remove its root slot. Whenever `<= 4` total extents remain across the inode, demote back to `depth = 0`, clear `EXTENT_TREE`, move the remaining extents inline into `payload`, and free the final `MGEX` block.
- **Atomicity on failure:** Extent-mutation helpers do not write to the block device; they return updated inode/leaf images and blocks to free. On any error (`ENOSPC`, `EFBIG`, `EUCLEAN`, `EINVAL`), existing inode and allocator state MUST remain unchanged.
- **Fragmentation ceiling (`EFBIG`):** v1.0 supports at most `4` root `MGEX` blocks (`4 × 255 = 1,020` extents max). Any write requiring a `1,021`st non-mergeable extent MUST leave metadata unchanged and return `EFBIG`.
  - *Worst-case caveat:* If every extent covers only one 4 KiB block (e.g., heavily alternating sparse random writes or fragmented emulator disk images), a file hits `EFBIG` at `1,020 × 4 KiB = 4,177,920` bytes (`~3.98 MiB`). Test workloads MUST cover random writes and resumed downloads explicitly (preallocation or `depth = 2` is deferred to v2).

### 8.4 `resolve_extent(ino, logical_block)`

Returns `Result<Option<(phys_block: u64, contiguous_blocks: u32)>>`:

- If `INLINE_DATA` is set: not an extent lookup (handled directly from `payload`).
- If `depth == 0`: binary/linear search the `extent_count` inline entries for an extent covering `logical_block`.
- If `depth == 1`: find the root slot whose `[logical_block, logical_block + block_count)` covers the query, read and CRC-verify the `MGEX` block, then binary search `entries[0..entry_count]`.
- If found: return `Some((e.phys_block + (logical_block - e.logical_block), e.block_count - (logical_block - e.logical_block)))`.
- If no extent covers `logical_block`: return `None` (**sparse hole**).

---

## 9. Sparse-File Semantics & Truncate / EOF Rules

- **Implicit logical gaps only:** `phys_block == 0` is **forbidden** in all extents. Sparse holes are represented exclusively by unmapped gaps between sorted extents (or past the last extent up to `inode.size`).
- **Reads:** Any byte in a gap (`resolve_extent` returns `None`) within `[0, inode.size)` MUST return `0x00` bytes without disk I/O. Reads at or past `inode.size` return `0` bytes (EOF).
- **Writes into gaps / partial blocks:**
  - Writing into an unmapped block allocates a physical block. Any byte range inside that 4096-byte block **not** covered by the caller's write MUST be zero-filled before the block is synced and mapped into the extent table (preventing disclosure of stale disk contents).
  - Writing past `inode.size` extends `inode.size` to the write end; any skipped full blocks become implicit sparse holes.
- **Directories:** `S_IFDIR` MUST NOT contain sparse holes. Every logical block in `0..(size / 4096)` MUST map to a physical block.
- **Truncate extending (`new_size > old_size`):** Update `inode.size = new_size` only (creates an implicit trailing sparse gap; allocates zero blocks).
- **Truncate shrinking (`new_size < old_size`):**
  - Update `inode.size = new_size`.
  - Free every mapped block with `logical_block >= ceil(new_size / 4096)`.
  - If `new_size % 4096 != 0` and logical block `new_size / 4096` is mapped, zero-fill bytes `[new_size % 4096 .. 4096]` in that block and sync it so a later extending truncate cannot resurrect deleted data.
- **Chunked truncation (non-atomic across `> 509`-block ops):** If shrinking or deleting requires modifying more than `max_metadata_blocks_per_tx` (`<= 509` unique **dirtied metadata blocks**—inode-table block, modified `MGEX` blocks, touched block-bitmap blocks, and inode-bitmap block if reclaiming the inode—**not** the raw count of freed data blocks), split into multiple sequential transactions removing extents from the **tail** inward, updating `inode.size` (or remaining extents) in each transaction. A crash halfway leaves a smaller, completely consistent file that **MUST** pass `fsck.mgfs`.
- **`unlink` vs. `reclaim` (and chunked reclamation):** `unlink` ONLY removes the directory entry and sets `inode.nlink = 0` (TX 1). Extent and inode reclamation (`reclaim`) runs only after `open_refs` reaches `0` (final `release()`, Section 16.1) or during dirty-mount orphan recovery (Section 16.2). `reclaim` frees tail extents (reclaiming empty `MGEX` blocks and demoting `depth = 1 -> 0` at `<= 4` extents) in chunks bounded by `max_metadata_blocks_per_tx` (`<= 509`), freeing the inode slot once zero extents remain. A crash halfway leaves an unreachable `nlink == 0` orphan that mount recovery finishes reclaiming (never a half-erased file still visible in a directory).

---

## 10. Directory Record Format & Validation

Directory data blocks store packed variable-length records. Records **MUST NOT** cross a 4096-byte block boundary. `.` and `..` are **never stored on disk**; `mgfs-fuse` synthesizes them dynamically in `readdir`.

### 10.1 Exact Byte Layout (Inside Each 4096 B Directory Block)

| Offset | Size | Field | Type | Description / Validation |
| :--- | :--- | :--- | :--- | :--- |
| `0x00` | 8 | `ino` | `u64` | Target inode (`1..=inode_count`), or `0` for deleted/free slack record |
| `0x08` | 2 | `rec_len` | `u16` | Total record bytes; MUST be multiple of `4` (`12..=4096`) |
| `0x0A` | 1 | `name_len` | `u8` | `1..=255` when `ino != 0`; MUST be `0` when `ino == 0` |
| `0x0B` | 1 | `file_type` | `u8` | When `ino == 0`: `0`. When `ino != 0`: `1` (`REG`), `2` (`DIR`), `3` (`SYMLINK`) |
| `0x0C` | `name_len` | `name` | `[u8]` | Raw POSIX bytes; MUST NOT contain `0x00` or `b'/'` |
| `0x0C + name_len` | pad | `padding` | `[u8]` | Zero-filled up to `rec_len` |

### 10.2 Validation, Alignment & Space Reuse Rules

- **Minimum `rec_len`:** `12` bytes for a deleted record (`ino == 0`); `16` bytes for an active 1-byte name (`align_up(12 + 1, 4)`).
- **Maximum active minimum `rec_len`:** `268` bytes for a 255-byte name (`align_up(12 + 255, 4)`).
- **Maximum `rec_len`:** `4096` bytes (full empty/deleted directory block).
- **Block sum invariant:** The sum of all `rec_len` values in every directory block MUST equal `4096` exactly, and `rec_len >= align_up(12 + name_len, 4)`.
- **Filename rules:** Raw POSIX byte strings (`1..=255` B), **case-sensitive** exact byte equality. Names `.`, `..`, empty names, names containing `/` (`0x2F`) or NUL (`0x00`), and duplicate names within the same directory MUST be rejected (`EINVAL` / `EEXIST`). UI layers render lossy UTF-8 (`from_utf8_lossy`) for display.
- **Type parity:** `file_type` MUST match the target inode's `mode & S_IFMT`.
- **Insertion & reuse:** Insert into an existing `ino == 0` record of sufficient size, or split the trailing slack space of the last active record in a block (`actual_len = align_up(12 + name_len, 4)`, slack `= rec_len - actual_len`). Allocate a new 4096-byte directory block only if no block fits.
- **Deletion:** Mark `ino = 0`, `name_len = 0`, `file_type = 0`, zero name bytes, and SHOULD coalesce with an immediately preceding `ino == 0` record in the same block (increasing its `rec_len`). Empty trailing directory blocks MAY remain allocated as a single `rec_len = 4096, ino = 0` record until `rmdir` (or MAY be freed if empty and cleanly unmapped).
- **Empty directory:** Newly created directories start with `size = 0`, `extent_count = 0`, `extent_depth = 0`.
- **`readdir` offset cookies:** Cookie `0` emits synthesized `.` (next `1`); cookie `1` emits synthesized `..` (next `2`); on-disk entries resume from logical directory byte offset `cookie - 2` and report next cookie `2 + entry_byte_offset + rec_len`. If `cookie - 2 >= inode.size`, return EOF.

---

## 11. WAL Binary Format & Capacity Derivation

The WAL is a circular ring buffer of raw 4096-byte blocks occupying `[journal_start, journal_start + journal_blocks)`. It records **metadata blocks only** (never file data blocks).

### 11.1 Journal Control Block Layouts

#### `TX_BEGIN` (`4096` Bytes Exact)

Placed at physical block `journal_start + (tx_start % journal_blocks)`.

| Offset | Size | Field | Type | Validation Rule |
| :--- | :--- | :--- | :--- | :--- |
| `0x000` | 4 | `magic` | `[u8; 4]` | MUST equal `b"MGTB"` |
| `0x004` | 4 | `block_count` | `u32` | Number of payload blocks (`1..=509`) |
| `0x008` | 8 | `seq` | `u64` | Strictly `superblock.journal_seq + 1` |
| `0x010` | 4072 | `target_blocks` | `[u64; 509]` | `0..block_count`: unique valid physical metadata block targets; remaining slots MUST be `0` |
| `0xFF8` | 4 | `reserved` | `u32` | MUST be `0` |
| `0xFFC` | 4 | `checksum` | `u32` | CRC-32C over bytes `0x000..0xFFC` |

`target_blocks[i]` MUST NOT reference superblocks (`0`, `1`), journal blocks, or out-of-range blocks (`>= total_blocks`).

#### Payload Blocks (`block_count × 4096` Bytes)

For `i` in `0..block_count`, placed at physical block `journal_start + ((tx_start + 1 + i) % journal_blocks)`. Each block is the complete post-commit 4096-byte image of `target_blocks[i]`.

#### `TX_COMMIT` (`4096` Bytes Exact)

Placed at physical block `journal_start + ((tx_start + 1 + block_count) % journal_blocks)`.

| Offset | Size | Field | Type | Validation Rule |
| :--- | :--- | :--- | :--- | :--- |
| `0x000` | 4 | `magic` | `[u8; 4]` | MUST equal `b"MGTC"` |
| `0x004` | 4 | `block_count` | `u32` | MUST equal `TX_BEGIN.block_count` |
| `0x008` | 8 | `seq` | `u64` | MUST equal `TX_BEGIN.seq` |
| `0x010` | 4 | `payload_crc` | `u32` | CRC-32C across full `TX_BEGIN` (`4096` B) followed by all `block_count` payload blocks (`4096` B each) in order |
| `0x014` | 4072 | `reserved` | `[u8; 4072]` | MUST be all `0x00` |
| `0xFFC` | 4 | `checksum` | `u32` | CRC-32C over bytes `0x000..0xFFC` |

### 11.2 Journal Capacity Derivation

- `journal_header_blocks = 0` (head/cursor state lives in Blocks 0 and 1, avoiding hidden header overhead)
- `max_tx_payload_blocks = 509`
- `max_tx_blocks = 1 (TX_BEGIN) + 509 (payload) + 1 (TX_COMMIT) = 511`
- `ring_overhead_blocks = 1` (minimum slack slot separating head/tail on ring wrap)
- **`min_journal_blocks = max_tx_blocks + ring_overhead_blocks = 512` blocks (`2 MiB`)**
- Default development journal size (`mkfs.mgfs`): **`1024` blocks (`4 MiB`)**.

### 11.3 Ring Wraparound & Dual-SB Slot-Reuse Barrier

- All ring indices wrap strictly modulo `journal_blocks`.
- After transaction `S` commits and checkpoints, `journal_tail` advances to `(tx_start + block_count + 2) % journal_blocks`.
- A journal slot written for transaction `S` **MUST NOT** be overwritten by transaction `S + 1` until **both** Block 0 and Block 1 have been written and synced with `journal_seq >= S`.

---

## 12. Transaction Lifecycle, Group Commit & Recovery

### 12.1 Single-Transaction Group-Commit State Machine (v1.0)

v1.0 intentionally uses a **single-transaction** model (no concurrent `RUNNING` + `COMMITTING` versioned CoW overlay in v1):

> **Rule:** At most **one** transaction exists at any instant (`IDLE`, `RUNNING`, `COMMITTING`, or terminal `FAILED`). Operations that need to modify metadata **MUST wait** while a transaction is `COMMITTING`.

Multiple updates to the same metadata block inside one `RUNNING` transaction MUST be deduplicated into **one** payload slot carrying the latest post-mutation 4096-byte image.

- **States:**
  - `IDLE`: Zero dirty metadata blocks.
  - `RUNNING`: Accumulating dirty metadata block after-images and `tx_referenced_data` blocks (data blocks pointed to by newly added/modified extents in this transaction).
  - `COMMITTING`: Frozen transaction executing the 6-barrier commit sequence (Section 12.3).
  - `FAILED`: Sticky terminal read-only failure state entered if any commit barrier returns an error (Section 12.5).

### 12.2 Group-Commit Triggers

| Trigger | Required Behavior |
| :--- | :--- |
| **`fsync(file)`** | If `FAILED`, return `EIO`. Wait for any `COMMITTING` TX to finish. If `file` has changes in `RUNNING`, commit `RUNNING` (flushing all TX-referenced data, not only `file`). If no metadata changes are pending for `file`, still sync `file`'s outstanding in-place data writes. |
| **`fsyncdir(dir)`** | If `FAILED`, return `EIO`. Wait for any `COMMITTING` TX to finish. Commit `RUNNING` if any directory/metadata changes are pending. |
| **Clean unmount** | Commit `RUNNING` if non-empty, run final `sync()`, and (only if **not** `FAILED`) set `CLEAN` on both superblocks with 2 barriers. |
| **5-second timer** | **Idle-timer no-op:** if state is `IDLE`, do **nothing** (zero disk writes). If `RUNNING`, execute the commit cycle. |
| **Pre-op 509-block headroom check** | Before mutating metadata for any operation, compute `dirty_count_after_op` (worst-case union of currently dirty blocks and blocks the op may touch). If `> 509`, commit `RUNNING` first, then run the operation. (If a single op alone exceeds `509`, use chunked execution per Section 9.) |

### 12.3 Six-Barrier Commit Sequence

Every commit executes these exact ordered steps with no skipped `sync()`:

1. **TX-wide data flush:** Write **all** dirty newly allocated data blocks referenced by **any** extent added or modified inside the committing transaction (across *all* files batched in the transaction, not only the `fsync` caller's file).
2. **`sync()`** *(Barrier 1 — guarantees no extent ever points to unsynced garbage).*
3. Write `TX_BEGIN` and all `block_count` payload blocks into the ring buffer at `journal_tail`.
4. **`sync()`** *(Barrier 2 — ensures `TX_BEGIN` + payload are durable before `TX_COMMIT` hits media).*
5. Write `TX_COMMIT` (with `payload_crc` over `TX_BEGIN` + payload).
6. **`sync()`** *(Barrier 3 — transaction is now committed; power loss past here replays cleanly).*
7. **Checkpoint:** Write each payload block image to its real `target_blocks[i]` location.
8. **`sync()`** *(Barrier 4 — on-disk metadata now matches journal).*
9. Write updated **Block 0** (`journal_seq = seq`, `journal_tail = new_tail`, `sb_seq += 1`, updated free counts).
10. **`sync()`** *(Barrier 5 — primary superblock durable).*
11. Write identical updated **Block 1**.
12. **`sync()`** *(Barrier 6 — backup superblock durable; journal slots and `pending_free` blocks are now safe to reuse).*

After Barrier 6 succeeds, clear `pending_free` and `tx_referenced_data`, drop reservations for committed extents, advance state to `IDLE`, and wake waiters.

*(Note: Blocks written by unlocked writers that only live in `reserved_blocks` and are NOT yet referenced by any dirty metadata in this committing TX are excluded from Step 1; they will be flushed by the later TX that actually commits their extents.)*

### 12.4 Mandatory `fsync` During a Commit Rule

> **`fsync` during a commit:** `fsync`/`fsyncdir` **MUST NOT** return success until every transaction containing the object's changes has finished committing (through Barrier 6). Seeing an empty running transaction is **not** enough, because those changes may still be inside the `COMMITTING` transaction.

### 12.5 Failed Background Commit & Sticky Error Rule

If **any** step in Section 12.3 fails (whether triggered by `fsync`, `fsyncdir`, headroom check, unmount, or the 5-second background timer):

1. Transition immediately to terminal state **`FAILED`**.
2. Discard unsynced in-memory metadata changes and release no uncheckpointed blocks for reuse.
3. Switch the mounted filesystem to read-only: **all subsequent mutating operations return `EROFS`**.
4. **Sticky failure rule:** **Every** subsequent `fsync` and `fsyncdir` **MUST** return `EIO` (never `Ok(())`) so an unseen background timer failure can never be masked by a later seemingly successful `fsync`.
5. On unmount, **MUST NOT** set the `CLEAN` flag in either superblock.

### 12.6 Crash Consistency Model & Idempotent Recovery

Because in-place overwrites of already-allocated file data are not journaled (`data=ordered` semantics), MGFS v1.0 guarantees **metadata consistency** and forbids newly allocated extents from referencing uninitialized data, **not** atomic in-place overwrites of existing save/game blocks.

| Crash Point | On-Disk State | Expected Mount Recovery |
| :--- | :--- | :--- |
| During Step 1 (data write) | Unreferenced data blocks written; old metadata intact | Ignored; zero corruption |
| During Step 3 (`TX_BEGIN` / payload) | Missing `TX_COMMIT` | Incomplete TX discarded |
| During Step 5 (`TX_COMMIT` torn / missing) | Bad magic, CRC, or `payload_crc` | Incomplete TX discarded |
| After Step 6, during Step 7 (checkpoint) | Valid `TX_COMMIT` for `journal_seq + 1` | Idempotent full-block replay of payload → `sync()` → advance SB 0 & SB 1 |
| After Step 9, before Step 11 (torn SB update) | Block 0 has higher `sb_seq`; Block 1 older | Select Block 0 (after UUID/geometry checks); mirror to Block 1 |
| After Step 11 | Both SBs match | Normal clean/dirty mount check |

**Lap-protection rule during replay:** Mount recovery starts at `superblock.journal_tail` expecting `expected_seq = superblock.journal_seq + 1`. It **MUST** stop immediately if `magic != b"MGTB"`, CRC-32C fails, `tx.seq != expected_seq`, `block_count` is outside `1..=509`, any `target_blocks[i]` is invalid/duplicate, or `TX_COMMIT` fails validation or `payload_crc`. Stale committed transactions from prior ring laps (`tx.seq <= superblock.journal_seq`) **MUST NEVER** be replayed. Because v1.0 is strictly single-TX synchronous, at most one transaction (`journal_seq + 1`) can need replay after any crash.

---

## 13. Mount-Time Validation & Superblock Selection

Before exposing `/data` (or accepting writes), `mgfs-fuse` (and `mgfs-core::mount`) MUST execute in order:

1. **Exclusive lock:** Acquire non-blocking `flock(LOCK_EX | LOCK_NB)` on the image file/device (if RW mount; `LOCK_SH | LOCK_NB` for RO/inspect) so `fsck.mgfs` and `mgfs-fuse` cannot collide.
2. **Read both superblocks:** Read Block 0 and Block 1.
3. **Validate each independently:** Check CRC-32C, `magic`, `version`, `block_size == 4096`, all region boundaries/non-overlap/device bounds, `root_ino == 1`, zeroed `reserved`/`block_pad`, valid `flags`, `sb_seq >= 1`, `journal_tail < journal_blocks`, and `free_blocks` / `free_inodes` upper bounds.
4. **Cross-check & select:**
  - **Both invalid:** Refuse mount (`EIO`).
  - **One valid, one invalid:** Select the valid superblock (repair the corrupt copy on RW mount after journal replay; warn clearly on RO mount).
  - **Both valid, differing `uuid`:** **Refuse mount** (`EIO`, inconsistent filesystem; do not guess).
  - **Both valid, identical `uuid`, differing geometry (`total_blocks`, region starts/counts):** **Refuse mount** (`EIO`).
  - **Both valid, identical `sb_seq`, differing bytes:** **Refuse RW mount** (`EIO`, require `fsck.mgfs`).
  - **Both valid, differing `sb_seq`:** Select the copy with the **higher `sb_seq`** (sync the older copy on RW mount after replay).
5. **WAL recovery:** On RW mount, if a valid `journal_seq + 1` transaction exists at `journal_tail`, replay it idempotently, `sync()`, then write and sync updated Block 0 and Block 1. On RO mount, if a valid uncommitted/uncheckpointed TX exists, apply it in-memory only (or refuse RW-needing replay cleanly with `EROFS`/warning).
6. **Validate core metadata boundaries:** Verify `block_bitmap` metadata/padding bits are `1`, `inode_bitmap` bit `0` (`root_ino`) and padding bits are `1`, and `root_ino = 1` has valid checksum, `mode & S_IFMT == S_IFDIR`, and `nlink == 1`. If any fail, refuse mount (or mount read-only if explicitly requested with `ro`).
7. **Clear `CLEAN` flag (RW mount only):** If `NEEDS_FSCK` is set, refuse RW mount unless overridden by recovery tooling. Otherwise, clear `CLEAN`, increment `sb_seq`, and persist Block 0 → `sync()` → Block 1 → `sync()`.
8. **Dirty-mount orphan scan:** If the volume was **not** `CLEAN` prior to Step 7, run the bitmap-guided orphan reclaim scan (Section 16.2). Clean mounts skip this scan.

---

## 14. File Operations & POSIX Semantics

### 14.1 Durability Guarantees Table

| Operation | Durable on Return? | Notes |
| :--- | :--- | :--- |
| `write()` | **No** | Buffered/allocated in memory or `RUNNING` TX until committed |
| `create()`, `mkdir()`, `symlink()` | **No** | Namespace update enters `RUNNING` TX; may be lost on crash pre-commit |
| `unlink()`, `rmdir()`, `rename()` | **No** | Consistent on recovery, not guaranteed durable until commit |
| `setattr()` / `truncate()` | **No** | Durable only after commit |
| `fsync(file)` | **Yes** | Syncs file data + every TX containing file's metadata changes (or file data if no dirty metadata) |
| `fsyncdir(dir)` | **Yes** | Commits pending directory/metadata changes through Barrier 6 |
| Clean unmount | **Yes** | Commits remaining TX, syncs, sets `CLEAN` on both SBs (unless `FAILED`) |

### 14.2 FUSE Metadata & Edge Semantics

- **`st_blocks` reporting:** Linux `stat.st_blocks` counts **512-byte sectors**, not 4 KiB blocks. Report:
  `st_blocks = (allocated_data_blocks + allocated_mgex_blocks) * 8` (`0` for `INLINE_DATA` files).
- **`rename(old_dir, old_name, new_dir, new_name)`:**
  - Reject moving a directory into itself or any of its own descendants (`EINVAL`). Because `.`/`..` are omitted from disk, `mgfs-fuse` MUST maintain an in-memory `dir_parent: HashMap<u64, u64>` (updated on `lookup`/`mkdir`/`rename`), and `mgfs-core` MUST fall back to a subtree walk from the moved directory if called without a warm parent cache.
  - Overwriting an existing regular file or symlink drops the target's `nlink` to `0` and retains it as an orphan if open (Section 16.1).
  - Overwriting a non-empty directory returns `ENOTEMPTY`.
  - Replacing a directory with a non-directory returns `EISDIR`; replacing a non-directory with a directory returns `ENOTDIR`.
  - Same-inode rename (`old_dir == new_dir && old_name == new_name`) is a no-op returning `Ok(())`.
- **`rmdir`:** MUST return `ENOTEMPTY` if any record with `ino != 0` exists in the directory; reject removing `root_ino` (`EBUSY` / `EINVAL`).
- **`symlink` / `readlink`:** Length `1..=64` B stored inline; `65..=4095` B stored in a single `depth = 0` extent block; `0` or `> 4095` B rejected (`ENOENT` / `ENAMETOOLONG`).
- **Unsupported v1 operations:** `link` (hardlinks), `mknod` (FIFOs/sockets/devices), `setxattr`/`getxattr`/`listxattr`/`removexattr`, and POSIX ACLs return `ENOTSUP`.
- **In-memory dentry cache (`mgfs-fuse`):** Maintain `HashMap<(parent_ino, Box<[u8]>), u64>` populated lazily on `lookup`/`readdir` and invalidated/updated atomically on `create`/`mkdir`/`unlink`/`rmdir`/`rename`.

---

## 15. Concurrency, Locking & Failure Isolation

### 15.1 Lock Hierarchy (Strict Acquisition Order)

To guarantee deadlock freedom, every thread MUST acquire locks strictly in this order (never reverse):

1. **Inode locks** (when locking multiple inodes, **strictly ascending `ino` order**).
2. **Global metadata transaction mutex** (serializes `RUNNING` mutations, `COMMITTING` transition, and directory renames/cycle checks).
3. **Allocator lock** (protects in-memory `reserved_blocks`, `pending_free`, and bitmap search state).

- **Explicit anti-deadlock law:** No thread may ever wait on an inode lock while holding the global metadata transaction mutex.
- **Directory renames:** All directory mutations (`rename`, `mkdir`, `rmdir`, `create`, `unlink`) are serialized under the global metadata transaction mutex so two concurrent moves (`A -> B` and `B -> A`) cannot race or create cycles.

### 15.2 Separating Large Data I/O from Metadata Commits

- Large file reads and writes targeting already-allocated blocks (or newly claimed `reserved_blocks`) perform disk I/O **outside** the global metadata transaction mutex.
- Only extent-table insertion, `size`/`mtime` updates, and bitmap commits acquire the metadata transaction mutex.
- *Note for `mgfs-fuse`:* Because v1 uses a single transaction that pauses metadata operations while `COMMITTING`, avoid single-threaded FUSE request handling for heavy copy workloads once concurrent reads matter; measure pause latency with a multi-GB copy test before considering a v2 overlay.

### 15.3 Offline Exclusivity

`fsck.mgfs` and `mkfs.mgfs` MUST acquire `flock(LOCK_EX | LOCK_NB)` on the target image/device before modifying (or `LOCK_SH | LOCK_NB` for read-only check). If locked (e.g., currently mounted), abort immediately without modifying a single byte.

---

## 16. Orphan Inode Lifecycle & Recovery

### 16.1 Open-Unlinked Files (In-Memory Reference Tracking)

1. `mgfs-fuse` tracks an in-memory open handle reference count `open_refs: HashMap<u64, u64>` per inode.
2. When `unlink()` (or `rename()` overwrite) drops `nlink` to `0`, the directory entry is removed and `inode.nlink = 0` is recorded on disk, **but** the inode and its data blocks remain intact while `open_refs[ino] > 0` so active readers/writers continue undisturbed.
3. On final `release()` (dropping `open_refs` to `0` while `nlink == 0`), run `reclaim` to free the inode and its extents using the chunked reclaim transaction rules (Section 9).

### 16.2 Crash Recovery Orphan Scan (No Persistent Orphan List in v1)

If the volume mounts RW after an unclean shutdown (`CLEAN` flag unset in the selected superblock):

1. Iterate only over allocated bits (`1`) in the **inode bitmap** (skipping completely empty 32-inode table blocks for fast boot times).
2. Skip `root_ino = 1` and padding bits beyond `inode_count`.
3. For each allocated inode with valid checksum, `mode != 0`, and `nlink == 0`, reclaim its data blocks, any `MGEX` blocks, and the inode slot itself through normal journaled metadata transactions (chunked if exceeding `509` blocks).

---

## 17. `mkfs.mgfs` Requirements

`mkfs.mgfs` (inside `mgfs-cli`) formats a file image or block device into a valid `CLEAN` MGFS v1.0 volume:

1. Reject formatting if the target cannot be exclusively locked (`flock(LOCK_EX | LOCK_NB)`).
2. Accept `--label` (UTF-8, `<= 32` B), optional `--uuid`, optional `--journal-blocks` (default `1024`, minimum `512`), and optional `--inode-ratio` / `--inodes` (minimum `32`, rounded up to multiple of `32`).
3. Verify `total_blocks` fits `2 + journal_blocks + block_bitmap_blocks + inode_bitmap_blocks + inode_table_blocks + data_blocks` with `data_blocks >= 1`.
4. Zero the journal, bitmaps, and inode table (ensuring no stale `MGTB`/`MGTC` headers remain from an older image!).
5. Initialize `block_bitmap` (`0..data_start` and padding bits = `1`; data bits = `0`) and `inode_bitmap` (bit `0` for `root_ino = 1` and padding bits = `1`; others = `0`).
6. Write root inode `ino = 1` (`mode = S_IFDIR | 0o755`, `nlink = 1`, `size = 0`, `generation = 1`, `extent_count = 0`, `extent_depth = 0`, valid CRC-32C).
7. Compute exact `free_blocks` and `free_inodes`.
8. Write **Block 0** (`sb_seq = 1`, `journal_seq = 0`, `journal_tail = 0`, `flags = CLEAN`) → `sync()` → write **Block 1** → `sync()`.

---

## 18. `fsck.mgfs` Requirements & Filesystem Invariants

`fsck.mgfs` (inside `mgfs-cli`) verifies every invariant below; default mode MUST be read-only (exit non-zero on any error) unless `--repair` is explicitly passed (and `--repair` MUST hold `flock(LOCK_EX | LOCK_NB)`).

### 18.1 Mandatory Invariants

1. **Superblock integrity:** Valid CRC-32C, magic, version, `block_size`, zeroed `reserved`/`block_pad`, matching `uuid`, valid region geometry, `root_ino == 1`, and identical `sb_seq` mirror bytes (or repairable older mirror).
2. **Journal cleanliness:** After replay (in `--repair` mode) or read-only inspection, report uncommitted tail transactions or valid uncheckpointed `journal_seq + 1` transactions.
3. **Checksums:** Every allocated inode and every referenced `MGEX` block passes CRC-32C; every unallocated inode table block slot is canonical (either an all-zero virgin free slot with `generation == 0`, or a freed-after-use slot with `mode == 0`, preserved `generation != 0`, zeroed fields per Section 6.2, and valid CRC-32C).
4. **Inode & extent validity:**
  - All data extents lie within `[data_start, total_blocks)` (`phys_block != 0`).
  - Sorted, strictly non-overlapping logical ranges; no logical overflow past `16 TiB - 4 KiB` (`logical_block as u64 + block_count as u64 <= u32::MAX as u64`).
  - `depth = 1` root slot `phys_block` lies in `[data_start, total_blocks)` as a single `MGEX` block, `logical_block`/`block_count` exactly match leaf spans (`<= u32::MAX`), `MGEX` `entry_count` is in `1..=255` with `depth == 0`, and total extents across a `depth = 1` inode is `>= 5`.
  - `INLINE_DATA` vs `EXTENT_TREE` rules match Section 6.2; `S_IFDIR` has no `INLINE_DATA`, no holes, and `size % 4096 == 0`.
  - No physical data/metadata block is claimed by more than one extent or inode (**zero cross-linking**).
5. **Bitmap & counter exactness:**
  - Every block in `0..data_start` and padding bits beyond `total_blocks` are `1` in `block_bitmap`.
  - Every referenced data and `MGEX` block is `1`; every unreferenced block in `[data_start, total_blocks)` is `0`.
  - `superblock.free_blocks` matches exact free-bit count.
  - Every inode with `mode != 0` has bit `1` in `inode_bitmap` (and vice versa); padding bits are `1`; `superblock.free_inodes` matches exact free-bit count.
6. **Directory graph & reachability:**
  - Every directory block's `rec_len` values sum to `4096`, obey alignment/min/max bounds, zero padding, valid raw POSIX names (no `\0`, no `/`, no `.`/`..`), and no duplicate names inside a directory.
  - Every active entry points to an allocated inode with matching `file_type`.
  - DFS from `root_ino = 1` proves: **zero directory cycles**, **every directory has exactly one parent** (except root with zero), and **every live inode (`nlink == 1`) is reachable** from root.
  - Any allocated inode with `nlink == 0` is flagged as an orphan (reclaimed in `--repair`).

---

## 19. Error Codes & Failure Behavior

`mgfs-core` maps errors explicitly to standard POSIX/errno values surfaced cleanly by `mgfs-fuse`:

| Error | Condition |
| :--- | :--- |
| `ENOENT` | Path/name missing, or empty symlink target |
| `EEXIST` | Duplicate filename on `create`/`mkdir`/`symlink` |
| `ENOTDIR` / `EISDIR` | Directory/non-directory mismatch |
| `ENOTEMPTY` | `rmdir` or `rename` overwrite of a non-empty directory |
| `EINVAL` | Invalid name (`/` or `\0`), invalid caller-supplied mode/flags, rename cycle (into descendant), invalid offset |
| `ENAMETOOLONG` | Filename `> 255` B or symlink target `> 4095` B |
| `ENOSPC` | Zero free unreserved blocks or free inodes remaining |
| `EFBIG` | File would exceed `1,020` non-mergeable extents or `16 TiB - 4 KiB` logical offset (`logical_block + block_count > u32::MAX`) |
| `EBUSY` | Target locked by another mount/`fsck`, or removing `root_ino` |
| `EROFS` | Write/mutation attempted on RO mount or after sticky `FAILED` commit |
| `EUCLEAN` | Metadata checksum (CRC-32C) mismatch, corrupt on-disk structure, invalid magic/version, arithmetic overflow caused by corrupt on-disk metadata, UUID/geometry mismatch, or equal-`sb_seq` disagreement |
| `EIO` | Backend/device read, write, or `sync()` I/O error, or **any `fsync`/`fsyncdir` after a failed commit** |
| `ENOTSUP` | Hardlinks, `xattr`, ACLs, FIFOs/sockets/device nodes |

---

## 20. Golden Binary Fixtures & Cross-Implementation Verification

Do **not** embed multi-KB raw hex blobs inside this specification. Store executable golden fixture files under `crates/mgfs-core/tests/fixtures/` (committed once generated in Steps 6–9) alongside a tiny independent Python verifier (`scripts/verify_mgfs_fixtures.py` using `struct.unpack` + pure-Python Castagnoli CRC-32C — **not** `zlib.crc32`).

| Fixture File | Contents | Key Assertions |
| :--- | :--- | :--- |
| `superblock_v1_clean.bin` (`4096 B`) | `64 MiB` formatted SB (`sb_seq = 1`, `journal_blocks = 1024`, `label = "MAGMA_TEST"`) | Exact offsets `0x00..0x100`, zero pad `0x100..0x1000`, CRC-32C match |
| `inode_inline_symlink.bin` (`128 B`) | `S_IFLNK`, `size = 18`, `INLINE_DATA`, `generation = 1` | Payload `[0..18]` matches target; `[18..64]` zero; CRC-32C match |
| `inode_extent_depth1.bin` (`128 B`) | `S_IFREG`, `EXTENT_TREE`, `extent_depth = 1`, `extent_count = 1` | Root span covers leaf `[first..last_end)`; `generation` intact |
| `mgex_leaf_5_entries.bin` (`4096 B`) | 5 sorted non-overlapping extents including 1 interior sparse gap | `MGEX` magic, `entry_count = 5`, `depth = 0`, zero unused slots, CRC-32C |
| `dir_block_mixed.bin` (`4096 B`) | Active `REG`/`DIR`/`SYMLINK`, deleted `ino = 0` slot, 255-byte name | `rec_len` sum `== 4096`, 4 B aligned, zero padding |
| `wal_tx_3blocks.bin` (`20480 B`) | `TX_BEGIN` + 3 payload blocks + `TX_COMMIT` | `payload_crc` spans `TX_BEGIN` + 3 payloads; both control CRCs match |

*(SHA-256 digests of the committed `.bin` fixtures are recorded in `crates/mgfs-core/tests/fixtures/SHA256SUMS` when generated in Steps 6–9.)*

---

## 21. Crash-Injection Test Matrix

Truncating the journal file alone **cannot** catch stale-metadata block reuse or reordered writes. `mgfs-core` tests MUST include a fault-injecting `CrashTestBlockDevice` wrapper that buffers all writes since the previous `sync()`, records write order, and produces crash snapshots containing **arbitrary subsets and reorderings of unsynced blocks**.

| # | Test Scenario | Fault Injected (`CrashTestBlockDevice`) | Required Outcome |
| :--- | :--- | :--- | :--- |
| 1 | **Data write before commit** | Drop/corrupt subset of unsynced data writes before Barrier 1 | Old metadata remains authoritative; zero extents point to garbage |
| 2 | **Torn `TX_BEGIN` / payload** | Persist partial payload or partial `TX_BEGIN`, omit `TX_COMMIT` | Recovery discards TX cleanly; volume passes `fsck.mgfs` |
| 3 | **Out-of-order `TX_COMMIT`** | Deliver `TX_COMMIT` while dropping/reordering a payload block (missing Barrier 2 simulation) | `payload_crc` mismatch rejects TX; zero partial replay |
| 4 | **Mid-checkpoint replay** | Persist valid `TX_COMMIT`, apply only subset of `target_blocks`, crash | Mount replays TX idempotently; double-replay yields identical bytes; passes `fsck.mgfs` |
| 5 | **Freed metadata reused for data** | Free dir/`MGEX` block, attempt realloc before Barrier 6, then replay old TX | Allocator refuses reuse until Barrier 6 (zero stale metadata clobbering game data) |
| 6 | **Torn superblock update** | Persist Block 0 (`sb_seq = N+1`), keep Block 1 (`sb_seq = N`) | Mount selects Block 0, syncs Block 1, passes `fsck.mgfs` |
| 7 | **Equal-`sb_seq` disagreement** | Differing payload bytes with identical valid `sb_seq` and `uuid` | RW mount refused (`EIO`) |
| 8 | **UUID / geometry mismatch** | Differing `uuid` or region sizes between Block 0 and Block 1 | Mount refused (`EIO`) |
| 9 | **Ring wraparound stale lap** | Fill journal > 2× `journal_blocks`, crash cleanly after TX `k` | Replay stops at `seq != k + 1`; ancient TX from lap 1 never replays |
| 10 | **Chunked `reclaim` mid-flight** | Crash between `unlink` TX 1 (`nlink = 0`) and `reclaim` TX 2 (freeing tail extents) | Dirty mount orphan scan reclaims remaining extents; passes `fsck.mgfs` |
| 11 | **Chunked `truncate` mid-flight** | Crash between tail-shrinking TXs | File smaller, valid, zero leaked blocks; passes `fsck.mgfs` |
| 12 | **Open-unlinked orphan + crash** | Unlink open file (`nlink = 0`), crash before `release()` | Dirty mount bitmap-guided scan reclaims inode + blocks; passes `fsck.mgfs` |
| 13 | **`fsync` during active commit** | Trigger `fsync(file)` while file's changes are inside `COMMITTING` TX | Blocks until Barrier 6 completes (never returns early) |
| 14 | **Failed background commit** | Inject I/O error inside 5 s timer commit, then call `fsync()` & `write()` | `fsync`/`fsyncdir` return `EIO` forever; `write` returns `EROFS`; `CLEAN` skipped on unmount |
| 15 | **TX-wide data flush** | File A & File B both add extents; File A calls `fsync()`, crash after TX | File B's data block was flushed in Barrier 1; no extent points to garbage |
| 16 | **Random-write `EFBIG` boundary** | Alternating sparse 4 KiB writes to hit `1,020` extents (`~3.98 MiB`) | Returns `EFBIG` cleanly without corrupting existing `1,020` extents; passes `fsck.mgfs` |