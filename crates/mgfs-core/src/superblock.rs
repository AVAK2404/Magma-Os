//! Superblock implementation for MGFS
//!
//! Implements the 256-byte primary/backup superblock per MGFS_SPEC.md §3, §4, §13.
//! Uses explicit little-endian serialization via the `codec` helpers (no `unsafe`).

use crate::block_device::{BlockDevice, BLOCK_SIZE};
use crate::checksum::crc32c;
use crate::codec::{
    div_ceil_u64, read_u32_le, read_u64_le, write_u32_le, write_u64_le,
};
use crate::error::{MgfsError, Result};

pub const MGFS_MAGIC: [u8; 8] = *b"MGFS0001";
pub const MGFS_VERSION: u32 = 1;
pub const ROOT_INO: u64 = 1;
pub const MIN_JOURNAL_BLOCKS: u64 = 512;
pub const DEFAULT_JOURNAL_BLOCKS: u64 = 1024;
pub const MIN_TOTAL_BLOCKS: u64 = 518;
pub const BITS_PER_BITMAP_BLOCK: u64 = 32768;
pub const FLAG_CLEAN: u32 = 0x0000_0001;
pub const FLAG_NEEDS_FSCK: u32 = 0x0000_0002;
pub const FLAG_READ_ONLY: u32 = 0x0000_0004;

/// Size of the superblock header (`0x000..0x100`).
const SB_HEADER_SIZE: usize = 0x100;

/// Superblock mirror status when loaded from device.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MirrorStatus {
    Valid,
    Corrupt,
    Stale,
}

/// Superblock status returned by `load_and_select_superblock`.
#[derive(Debug, Clone)]
pub struct SuperblockStatus {
    /// The selected superblock (higher `sb_seq`, or the valid one if the other is corrupt).
    pub superblock: Superblock,
    /// Mirror index (`0` = primary, `1` = backup) that is corrupt or stale and should be repaired,
    /// or `None` if both mirrors agree.
    pub mirror_to_repair: Option<usize>,
}

/// 256-byte superblock structure per MGFS_SPEC.md §3.1.
///
/// Offsets are fixed by the spec; serialization is explicit LE via `codec` helpers so no
/// `#[repr(packed)]` (and therefore no `unsafe`) is needed.
#[derive(Debug, Clone, Copy)]
pub struct Superblock {
    /// 0x00 (8) Magic number `b"MGFS0001"`
    pub magic: [u8; 8],
    /// 0x08 (4) Version (must be 1)
    pub version: u32,
    /// 0x0C (4) Block size (must be 4096)
    pub block_size: u32,
    /// 0x10 (8) Total blocks on device
    pub total_blocks: u64,
    /// 0x18 (8) Journal start block (must be 2)
    pub journal_start: u64,
    /// 0x20 (8) Journal blocks (>= 512)
    pub journal_blocks: u64,
    /// 0x28 (8) Block bitmap start
    pub block_bitmap_start: u64,
    /// 0x30 (8) Block bitmap blocks (`ceil(total_blocks / 32768)`)
    pub block_bitmap_blocks: u64,
    /// 0x38 (8) Inode bitmap start
    pub inode_bitmap_start: u64,
    /// 0x40 (8) Inode bitmap blocks (`ceil(inode_count / 32768)`)
    pub inode_bitmap_blocks: u64,
    /// 0x48 (8) Inode table start
    pub inode_table_start: u64,
    /// 0x50 (8) Inode table blocks (>= 1)
    pub inode_table_blocks: u64,
    /// 0x58 (8) Data region start
    pub data_start: u64,
    /// 0x60 (8) Data region blocks
    pub data_blocks: u64,
    /// 0x68 (8) Free blocks count
    pub free_blocks: u64,
    /// 0x70 (8) Free inodes count
    pub free_inodes: u64,
    /// 0x78 (8) Root inode (always 1)
    pub root_ino: u64,
    /// 0x80 (8) Highest checkpointed transaction sequence (0 at mkfs)
    pub journal_seq: u64,
    /// 0x88 (8) Ring index of next TX slot
    pub journal_tail: u64,
    /// 0x90 (16) Volume UUID
    pub uuid: [u8; 16],
    /// 0xA0 (32) UTF-8 volume label, zero-padded
    pub label: [u8; 32],
    /// 0xC0 (4) Flags (bits 3..31 must be 0)
    pub flags: u32,
    /// 0xC4 (8) Monotonic superblock sequence (>= 1)
    pub sb_seq: u64,
    /// 0xCC (48) Reserved (must be all 0x00)
    pub reserved: [u8; 48],
    /// 0xFC (4) CRC-32C over bytes 0x00..0xFC
    pub checksum: u32,
}

impl Superblock {
    /// Create a new formatted superblock (defaults; `format_superblock` sets geometry).
    pub fn new() -> Self {
        Self {
            magic: MGFS_MAGIC,
            version: MGFS_VERSION,
            block_size: 4096,
            total_blocks: 0,
            journal_start: 0,
            journal_blocks: 0,
            block_bitmap_start: 0,
            block_bitmap_blocks: 0,
            inode_bitmap_start: 0,
            inode_bitmap_blocks: 0,
            inode_table_start: 0,
            inode_table_blocks: 0,
            data_start: 0,
            data_blocks: 0,
            free_blocks: 0,
            free_inodes: 0,
            root_ino: ROOT_INO,
            journal_seq: 0,
            journal_tail: 0,
            uuid: [0u8; 16],
            label: [0u8; 32],
            flags: 0,
            sb_seq: 0,
            reserved: [0u8; 48],
            checksum: 0,
        }
    }

    /// Serialize the 256-byte header. When `include_checksum` is false, the checksum field is
    /// left zeroed so the CRC can be computed over `0x00..0xFC`.
    fn serialize(&self, include_checksum: bool) -> [u8; SB_HEADER_SIZE] {
        let mut b = [0u8; SB_HEADER_SIZE];
        b[0x00..0x08].copy_from_slice(&self.magic);
        // u32/u64 fields via LE helpers (bounds are compile-time constants, unwrap is safe).
        write_u32_le(&mut b, 0x08, self.version).unwrap();
        write_u32_le(&mut b, 0x0C, self.block_size).unwrap();
        write_u64_le(&mut b, 0x10, self.total_blocks).unwrap();
        write_u64_le(&mut b, 0x18, self.journal_start).unwrap();
        write_u64_le(&mut b, 0x20, self.journal_blocks).unwrap();
        write_u64_le(&mut b, 0x28, self.block_bitmap_start).unwrap();
        write_u64_le(&mut b, 0x30, self.block_bitmap_blocks).unwrap();
        write_u64_le(&mut b, 0x38, self.inode_bitmap_start).unwrap();
        write_u64_le(&mut b, 0x40, self.inode_bitmap_blocks).unwrap();
        write_u64_le(&mut b, 0x48, self.inode_table_start).unwrap();
        write_u64_le(&mut b, 0x50, self.inode_table_blocks).unwrap();
        write_u64_le(&mut b, 0x58, self.data_start).unwrap();
        write_u64_le(&mut b, 0x60, self.data_blocks).unwrap();
        write_u64_le(&mut b, 0x68, self.free_blocks).unwrap();
        write_u64_le(&mut b, 0x70, self.free_inodes).unwrap();
        write_u64_le(&mut b, 0x78, self.root_ino).unwrap();
        write_u64_le(&mut b, 0x80, self.journal_seq).unwrap();
        write_u64_le(&mut b, 0x88, self.journal_tail).unwrap();
        b[0x90..0xA0].copy_from_slice(&self.uuid);
        b[0xA0..0xC0].copy_from_slice(&self.label);
        write_u32_le(&mut b, 0xC0, self.flags).unwrap();
        write_u64_le(&mut b, 0xC4, self.sb_seq).unwrap();
        // 0xCC..0xFC reserved already zeroed
        b[0xCC..0xFC].copy_from_slice(&self.reserved);
        if include_checksum {
            write_u32_le(&mut b, 0xFC, self.checksum).unwrap();
        }
        b
    }

    /// Encode the superblock into a 4096-byte block (header + zero `block_pad`).
    pub fn encode(&self) -> Result<[u8; BLOCK_SIZE]> {
        let mut block = [0u8; BLOCK_SIZE];
        let header = self.serialize(false);
        let crc = crc32c(&header[..0xFC]);
        block[..SB_HEADER_SIZE].copy_from_slice(&header);
        block[0xFC..0x100].copy_from_slice(&crc.to_le_bytes());
        // block_pad (0x100..0x1000) stays zeroed.
        Ok(block)
    }

    /// Decode a superblock from a 4096-byte block, validating CRC, magic, reserved and `block_pad`.
    pub fn decode(data: &[u8; BLOCK_SIZE]) -> Result<Self> {
        let sb: [u8; SB_HEADER_SIZE] = data[..SB_HEADER_SIZE]
            .try_into()
            .map_err(|_| MgfsError::Corrupt)?;

        // CRC-32C over bytes 0x00..0xFC.
        let stored_crc = u32::from_le_bytes(sb[0xFC..0x100].try_into().map_err(|_| MgfsError::Corrupt)?);
        let expected_crc = crc32c(&sb[..0xFC]);
        if stored_crc != expected_crc {
            return Err(MgfsError::Corrupt);
        }

        // Magic must be valid for further parsing.
        let magic: [u8; 8] = sb[0x00..0x08].try_into().map_err(|_| MgfsError::Corrupt)?;
        if magic != MGFS_MAGIC {
            return Err(MgfsError::Corrupt);
        }

        let version = read_u32_le(&sb, 0x08)?;
        let block_size = read_u32_le(&sb, 0x0C)?;
        let total_blocks = read_u64_le(&sb, 0x10)?;
        let journal_start = read_u64_le(&sb, 0x18)?;
        let journal_blocks = read_u64_le(&sb, 0x20)?;
        let block_bitmap_start = read_u64_le(&sb, 0x28)?;
        let block_bitmap_blocks = read_u64_le(&sb, 0x30)?;
        let inode_bitmap_start = read_u64_le(&sb, 0x38)?;
        let inode_bitmap_blocks = read_u64_le(&sb, 0x40)?;
        let inode_table_start = read_u64_le(&sb, 0x48)?;
        let inode_table_blocks = read_u64_le(&sb, 0x50)?;
        let data_start = read_u64_le(&sb, 0x58)?;
        let data_blocks = read_u64_le(&sb, 0x60)?;
        let free_blocks = read_u64_le(&sb, 0x68)?;
        let free_inodes = read_u64_le(&sb, 0x70)?;
        let root_ino = read_u64_le(&sb, 0x78)?;
        let journal_seq = read_u64_le(&sb, 0x80)?;
        let journal_tail = read_u64_le(&sb, 0x88)?;
        let uuid: [u8; 16] = sb[0x90..0xA0].try_into().map_err(|_| MgfsError::Corrupt)?;
        let label: [u8; 32] = sb[0xA0..0xC0].try_into().map_err(|_| MgfsError::Corrupt)?;
        let flags = read_u32_le(&sb, 0xC0)?;
        let sb_seq = read_u64_le(&sb, 0xC4)?;
        let reserved: [u8; 48] = sb[0xCC..0xFC].try_into().map_err(|_| MgfsError::Corrupt)?;

        // Reserved bytes must be all zero.
        if reserved.iter().any(|&b| b != 0) {
            return Err(MgfsError::Corrupt);
        }
        // block_pad (0x100..0x1000) must be all zero.
        if data[0x100..].iter().any(|&b| b != 0) {
            return Err(MgfsError::Corrupt);
        }

        Ok(Self {
            magic,
            version,
            block_size,
            total_blocks,
            journal_start,
            journal_blocks,
            block_bitmap_start,
            block_bitmap_blocks,
            inode_bitmap_start,
            inode_bitmap_blocks,
            inode_table_start,
            inode_table_blocks,
            data_start,
            data_blocks,
            free_blocks,
            free_inodes,
            root_ino,
            journal_seq,
            journal_tail,
            uuid,
            label,
            flags,
            sb_seq,
            reserved,
            checksum: stored_crc,
        })
    }

    /// Validate superblock geometry and metadata per MGFS_SPEC.md §3.1 / §13.
    pub fn validate(&self, device_blocks: u64) -> Result<()> {
        if self.version != MGFS_VERSION {
            return Err(MgfsError::Corrupt);
        }
        if self.block_size != 4096 {
            return Err(MgfsError::Corrupt);
        }
        if self.total_blocks < MIN_TOTAL_BLOCKS || self.total_blocks > device_blocks {
            return Err(MgfsError::Corrupt);
        }
        if self.journal_start != 2 {
            return Err(MgfsError::Corrupt);
        }
        if self.journal_blocks < MIN_JOURNAL_BLOCKS {
            return Err(MgfsError::Corrupt);
        }

        // block_bitmap_start == journal_start + journal_blocks
        let bb_start = self
            .journal_start
            .checked_add(self.journal_blocks)
            .ok_or(MgfsError::Corrupt)?;
        if self.block_bitmap_start != bb_start {
            return Err(MgfsError::Corrupt);
        }
        // block_bitmap_blocks == ceil(total_blocks / 32768)
        let bb_blocks = div_ceil_u64(self.total_blocks, BITS_PER_BITMAP_BLOCK)
            .map_err(|_| MgfsError::Corrupt)?;
        if self.block_bitmap_blocks != bb_blocks {
            return Err(MgfsError::Corrupt);
        }

        // inode_bitmap_start == block_bitmap_start + block_bitmap_blocks
        let ib_start = self
            .block_bitmap_start
            .checked_add(self.block_bitmap_blocks)
            .ok_or(MgfsError::Corrupt)?;
        if self.inode_bitmap_start != ib_start {
            return Err(MgfsError::Corrupt);
        }
        let inode_count = self
            .inode_table_blocks
            .checked_mul(32)
            .ok_or(MgfsError::Corrupt)?;
        let ib_blocks = div_ceil_u64(inode_count, BITS_PER_BITMAP_BLOCK)
            .map_err(|_| MgfsError::Corrupt)?;
        if self.inode_bitmap_blocks != ib_blocks {
            return Err(MgfsError::Corrupt);
        }

        // inode_table_start == inode_bitmap_start + inode_bitmap_blocks
        let it_start = self
            .inode_bitmap_start
            .checked_add(self.inode_bitmap_blocks)
            .ok_or(MgfsError::Corrupt)?;
        if self.inode_table_start != it_start {
            return Err(MgfsError::Corrupt);
        }
        if self.inode_table_blocks < 1 {
            return Err(MgfsError::Corrupt);
        }

        // data_start == inode_table_start + inode_table_blocks
        let d_start = self
            .inode_table_start
            .checked_add(self.inode_table_blocks)
            .ok_or(MgfsError::Corrupt)?;
        if self.data_start != d_start {
            return Err(MgfsError::Corrupt);
        }
        if self.data_blocks < 1 {
            return Err(MgfsError::Corrupt);
        }
        // data_blocks == total_blocks - data_start
        let expected_data = self
            .total_blocks
            .checked_sub(self.data_start)
            .ok_or(MgfsError::Corrupt)?;
        if self.data_blocks != expected_data {
            return Err(MgfsError::Corrupt);
        }

        // Free-count bounds.
        if self.free_blocks > self.data_blocks {
            return Err(MgfsError::Corrupt);
        }
        if self.free_inodes > inode_count {
            return Err(MgfsError::Corrupt);
        }

        // Root inode must be 1.
        if self.root_ino != ROOT_INO {
            return Err(MgfsError::Corrupt);
        }

        // Flags: only bits 0..=2 allowed.
        let valid_flags = FLAG_CLEAN | FLAG_NEEDS_FSCK | FLAG_READ_ONLY;
        if self.flags & !valid_flags != 0 {
            return Err(MgfsError::Corrupt);
        }

        // sb_seq >= 1; journal_tail < journal_blocks.
        if self.sb_seq < 1 {
            return Err(MgfsError::Corrupt);
        }
        if self.journal_tail >= self.journal_blocks {
            return Err(MgfsError::Corrupt);
        }

        Ok(())
    }

    /// Compare geometry fields with another superblock (ignores free counts, flags, seq, tail).
    pub fn geometry_matches(&self, other: &Superblock) -> bool {
        self.total_blocks == other.total_blocks
            && self.journal_start == other.journal_start
            && self.journal_blocks == other.journal_blocks
            && self.block_bitmap_start == other.block_bitmap_start
            && self.block_bitmap_blocks == other.block_bitmap_blocks
            && self.inode_bitmap_start == other.inode_bitmap_start
            && self.inode_bitmap_blocks == other.inode_bitmap_blocks
            && self.inode_table_start == other.inode_table_start
            && self.inode_table_blocks == other.inode_table_blocks
            && self.data_start == other.data_start
            && self.data_blocks == other.data_blocks
    }

    /// Compare two superblocks for equality via full encoding.
    pub fn full_eq(&self, other: &Superblock) -> bool {
        self.to_bytes() == other.to_bytes()
    }

    /// Serialize the full 256-byte header including the computed checksum field.
    /// This computes CRC-32C over bytes 0x00..0xFC and writes it to 0xFC..0x100.
    pub fn to_bytes(&self) -> [u8; SB_HEADER_SIZE] {
        let mut b = self.serialize(false);
        let crc = crc32c(&b[..0xFC]);
        b[0xFC..0x100].copy_from_slice(&crc.to_le_bytes());
        b
    }
}

impl PartialEq for Superblock {
    fn eq(&self, other: &Self) -> bool {
        self.to_bytes() == other.to_bytes()
    }
}

impl Eq for Superblock {}

/// Geometry for a volume of exactly `total_blocks` blocks (MGFS_SPEC.md §4, §17).
pub fn geometry_for_size(
    total_blocks: u64,
    journal_blocks: u64,
    inodes: u64,
    uuid: [u8; 16],
) -> Result<Superblock> {
    // v1 has a single inode bitmap block.
    if journal_blocks < MIN_JOURNAL_BLOCKS || !(32..=BITS_PER_BITMAP_BLOCK).contains(&inodes) {
        return Err(MgfsError::InvalidInput);
    }
    let inode_table_blocks = inodes.div_ceil(32);
    let block_bitmap_blocks = total_blocks.div_ceil(BITS_PER_BITMAP_BLOCK);
    let block_bitmap_start = 2u64
        .checked_add(journal_blocks)
        .ok_or(MgfsError::InvalidInput)?;
    let inode_bitmap_start = block_bitmap_start
        .checked_add(block_bitmap_blocks)
        .ok_or(MgfsError::InvalidInput)?;
    let inode_table_start = inode_bitmap_start
        .checked_add(1)
        .ok_or(MgfsError::InvalidInput)?;
    let data_start = inode_table_start
        .checked_add(inode_table_blocks)
        .ok_or(MgfsError::InvalidInput)?;
    let data_blocks = match total_blocks.checked_sub(data_start) {
        Some(n) if n > 0 => n,
        _ => return Err(MgfsError::InvalidInput),
    };

    let mut sb = format_superblock(data_blocks, inode_table_blocks, uuid);
    sb.total_blocks = total_blocks;
    sb.journal_blocks = journal_blocks;
    sb.block_bitmap_start = block_bitmap_start;
    sb.block_bitmap_blocks = block_bitmap_blocks;
    sb.inode_bitmap_start = inode_bitmap_start;
    sb.inode_bitmap_blocks = 1;
    sb.inode_table_start = inode_table_start;
    sb.data_start = data_start;
    sb.free_inodes -= 1; // root inode
    sb.validate(total_blocks)?;
    Ok(sb)
}

/// Create a formatted superblock for a new filesystem.
///
/// Layout is packed contiguously per §4: SB0, SB1, journal, block bitmap, inode bitmap,
/// inode table, data. `block_bitmap_blocks` and `inode_bitmap_blocks` are derived from
/// `ceil(total_blocks / 32768)` and `ceil(inode_count / 32768)`.
pub fn format_superblock(data_blocks: u64, inode_table_blocks: u64, uuid: [u8; 16]) -> Superblock {
    let journal_blocks = if data_blocks >= DEFAULT_JOURNAL_BLOCKS {
        DEFAULT_JOURNAL_BLOCKS
    } else {
        MIN_JOURNAL_BLOCKS
    };

    let inode_count = inode_table_blocks.saturating_mul(32);
    let inode_bitmap_blocks = div_ceil_u64(inode_count, BITS_PER_BITMAP_BLOCK).unwrap_or(1);

    // block_bitmap_blocks depends on total_blocks, which depends on block_bitmap_blocks.
    // Iterate to a fixed point (converges in one step for realistic volumes).
    let mut block_bitmap_blocks = 1u64;
    let total_blocks = loop {
        let total = 2
            + journal_blocks
            + block_bitmap_blocks
            + inode_bitmap_blocks
            + inode_table_blocks
            + data_blocks;
        let need = div_ceil_u64(total, BITS_PER_BITMAP_BLOCK).unwrap_or(1);
        if need == block_bitmap_blocks {
            break total;
        }
        block_bitmap_blocks = need;
    };

    let journal_start = 2u64;
    let block_bitmap_start = journal_start + journal_blocks;
    let inode_bitmap_start = block_bitmap_start + block_bitmap_blocks;
    let inode_table_start = inode_bitmap_start + inode_bitmap_blocks;
    let data_start = inode_table_start + inode_table_blocks;

    Superblock {
        magic: MGFS_MAGIC,
        version: MGFS_VERSION,
        block_size: 4096,
        total_blocks,
        journal_start,
        journal_blocks,
        block_bitmap_start,
        block_bitmap_blocks,
        inode_bitmap_start,
        inode_bitmap_blocks,
        inode_table_start,
        inode_table_blocks,
        data_start,
        data_blocks,
        free_blocks: data_blocks,
        free_inodes: inode_count,
        root_ino: ROOT_INO,
        journal_seq: 0,
        journal_tail: 0,
        uuid,
        label: [0u8; 32],
        flags: FLAG_CLEAN,
        sb_seq: 1,
        reserved: [0u8; 48],
        checksum: 0,
    }
}

/// Read a superblock from a specific block.
pub fn read_superblock<D: BlockDevice>(dev: &D, block_idx: u64) -> Result<Superblock> {
    let mut buf = [0u8; BLOCK_SIZE];
    dev.read_block(block_idx, &mut buf)?;
    Superblock::decode(&buf)
}

/// Write a superblock to a single block, incrementing `sb_seq` by 1.
pub fn write_superblock<D: BlockDevice>(dev: &D, block_idx: u64, sb: &mut Superblock) -> Result<()> {
    sb.sb_seq = sb.sb_seq.checked_add(1).ok_or(MgfsError::ArithmeticOverflow)?;
    let block = sb.encode()?;
    dev.write_block(block_idx, &block)?;
    Ok(())
}

/// Write the superblock mirror pair: increment `sb_seq` once, then write identical bytes to
/// Block 0 -> `sync` -> Block 1 -> `sync` (MGFS_SPEC.md §3.3).
pub fn write_superblock_mirror<D: BlockDevice>(dev: &D, sb: &mut Superblock) -> Result<()> {
    sb.sb_seq = sb.sb_seq.checked_add(1).ok_or(MgfsError::ArithmeticOverflow)?;
    let block = sb.encode()?;
    dev.write_block(0, &block)?;
    dev.sync()?;
    dev.write_block(1, &block)?;
    dev.sync()
}

/// Repair a bad or stale superblock mirror from the valid copy.
///
/// Writes the *identical* bytes of `sb` (same `sb_seq`) to the given mirror and syncs — the
/// mirror is brought up to date without bumping the sequence (so the primary stays authoritative).
pub fn repair_superblock_mirror<D: BlockDevice>(
    dev: &D,
    sb: &Superblock,
    mirror_idx: usize,
) -> Result<()> {
    let block = sb.encode()?;
    dev.write_block(mirror_idx as u64, &block)?;
    dev.sync()
}

/// Load and select superblock from primary/backup mirrors per MGFS_SPEC.md §13.
pub fn load_and_select_superblock<D: BlockDevice>(dev: &D) -> Result<SuperblockStatus> {
    let mut primary_block = [0u8; BLOCK_SIZE];
    let mut backup_block = [0u8; BLOCK_SIZE];

    dev.read_block(0, &mut primary_block)?;
    dev.read_block(1, &mut backup_block)?;

    let device_blocks = dev.block_count();
    let primary_result = Superblock::decode(&primary_block).and_then(|p| {
        p.validate(device_blocks).map(|_| p)
    });
    let backup_result = Superblock::decode(&backup_block).and_then(|b| {
        b.validate(device_blocks).map(|_| b)
    });

    match (primary_result, backup_result) {
        (Ok(p), Ok(b)) => {
            // Both valid: UUID must match and geometry must match, else refuse.
            if p.uuid != b.uuid || !p.geometry_matches(&b) {
                return Err(MgfsError::Corrupt);
            }
            if p == b {
                Ok(SuperblockStatus {
                    superblock: p,
                    mirror_to_repair: None,
                })
            } else if p.sb_seq == b.sb_seq {
                // Equal sb_seq but differing bytes: inconsistent, refuse RW mount.
                Err(MgfsError::Corrupt)
            } else if p.sb_seq > b.sb_seq {
                Ok(SuperblockStatus {
                    superblock: p,
                    mirror_to_repair: Some(1),
                })
            } else {
                Ok(SuperblockStatus {
                    superblock: b,
                    mirror_to_repair: Some(0),
                })
            }
        }
        (Ok(p), Err(_)) => Ok(SuperblockStatus {
            superblock: p,
            mirror_to_repair: Some(1),
        }),
        (Err(_), Ok(b)) => Ok(SuperblockStatus {
            superblock: b,
            mirror_to_repair: Some(0),
        }),
        (Err(_), Err(_)) => Err(MgfsError::Corrupt),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::block_device::{BlockDevice, MemBlockDevice};

    #[test]
    fn test_superblock_encode_decode_roundtrip() {
        let sb = format_superblock(1024, 32, [1u8; 16]);
        let block = sb.encode().unwrap();
        let decoded = Superblock::decode(&block).unwrap();
        assert_eq!(sb.magic, decoded.magic);
        assert_eq!(sb.version, decoded.version);
        assert_eq!(sb.total_blocks, decoded.total_blocks);
        assert_eq!(sb.sb_seq, decoded.sb_seq);
        assert_eq!(sb.block_bitmap_blocks, decoded.block_bitmap_blocks);
        assert_eq!(sb.data_start, decoded.data_start);
    }

    #[test]
    fn test_superblock_decode_bad_magic() {
        let mut block = [0u8; BLOCK_SIZE];
        // Valid checksum over zeroed header, but wrong magic (8 bytes).
        block[..0xFC].copy_from_slice(&[0u8; 0xFC]);
        block[0x00..0x08].copy_from_slice(b"BADMAGIC");
        let crc = crc32c(&block[..0xFC]);
        block[0xFC..0x100].copy_from_slice(&crc.to_le_bytes());
        let result = Superblock::decode(&block);
        assert!(matches!(result, Err(MgfsError::Corrupt)));
    }

    #[test]
    fn test_superblock_decode_bad_crc() {
        let sb = format_superblock(1024, 32, [1u8; 16]);
        let mut block = sb.encode().unwrap();
        // Corrupt a byte inside the CRC-covered header.
        block[0x10] ^= 0xFF;
        let result = Superblock::decode(&block);
        assert!(matches!(result, Err(MgfsError::Corrupt)));
    }

    #[test]
    fn test_superblock_decode_nonzero_reserved() {
        let mut sb = format_superblock(1024, 32, [1u8; 16]);
        sb.reserved[0] = 1;
        // Re-encode so checksum is valid but reserved is non-zero.
        let block = sb.encode().unwrap();
        let result = Superblock::decode(&block);
        assert!(matches!(result, Err(MgfsError::Corrupt)));
    }

    #[test]
    fn test_superblock_decode_nonzero_block_pad() {
        let mut block = format_superblock(1024, 32, [1u8; 16]).encode().unwrap();
        block[0x100] = 1; // block_pad must be zero
        let result = Superblock::decode(&block);
        assert!(matches!(result, Err(MgfsError::Corrupt)));
    }

    #[test]
    fn test_superblock_validate_block_size() {
        let mut sb = format_superblock(1024, 32, [1u8; 16]);
        sb.block_size = 2048;
        assert!(matches!(sb.validate(10000), Err(MgfsError::Corrupt)));
    }

    #[test]
    fn test_superblock_validate_total_blocks() {
        let mut sb = format_superblock(1024, 32, [1u8; 16]);
        sb.total_blocks = 100; // Below MIN_TOTAL_BLOCKS
        assert!(matches!(sb.validate(10000), Err(MgfsError::Corrupt)));
    }

    #[test]
    fn test_superblock_validate_root_ino() {
        let mut sb = format_superblock(1024, 32, [1u8; 16]);
        sb.root_ino = 2; // Must be 1
        assert!(matches!(sb.validate(10000), Err(MgfsError::Corrupt)));
    }

    #[test]
    fn test_superblock_validate_invalid_flags() {
        let mut sb = format_superblock(1024, 32, [1u8; 16]);
        sb.flags = 0x8000_0000; // Bit 31 not allowed
        assert!(matches!(sb.validate(10000), Err(MgfsError::Corrupt)));
    }

    #[test]
    fn test_superblock_validate_bad_sb_seq() {
        let mut sb = format_superblock(1024, 32, [1u8; 16]);
        sb.sb_seq = 0; // Must be >= 1
        assert!(matches!(sb.validate(10000), Err(MgfsError::Corrupt)));
    }

    #[test]
    fn test_superblock_validate_bad_journal_tail() {
        let mut sb = format_superblock(1024, 32, [1u8; 16]);
        sb.journal_tail = sb.journal_blocks; // Must be < journal_blocks
        assert!(matches!(sb.validate(10000), Err(MgfsError::Corrupt)));
    }

    #[test]
    fn test_superblock_validate_misaligned_bitmap_offsets() {
        let mut sb = format_superblock(1024, 32, [1u8; 16]);
        sb.block_bitmap_start += 1; // break geometry
        assert!(matches!(sb.validate(10000), Err(MgfsError::Corrupt)));
    }

    #[test]
    fn test_format_creates_valid_superblock() {
        let sb = format_superblock(1024, 32, [0u8; 16]);
        assert_eq!(sb.magic, MGFS_MAGIC);
        assert_eq!(sb.version, MGFS_VERSION);
        assert_eq!(sb.block_size, 4096);
        // journal_start = 2, journal_blocks = 1024, block_bitmap = 1, inode_bitmap = 1,
        // inode_table = 32, data = 1024.
        assert_eq!(sb.journal_start, 2);
        assert_eq!(sb.journal_blocks, DEFAULT_JOURNAL_BLOCKS);
        assert_eq!(sb.block_bitmap_blocks, 1);
        assert_eq!(sb.inode_bitmap_blocks, 1);
        assert_eq!(sb.inode_table_blocks, 32);
        assert_eq!(sb.data_start, 2 + 1024 + 1 + 1 + 32);
        assert_eq!(sb.total_blocks, sb.data_start + 1024);
        assert_eq!(sb.root_ino, ROOT_INO);
        assert_eq!(sb.flags, FLAG_CLEAN);
        assert_eq!(sb.sb_seq, 1);
        assert_eq!(sb.journal_seq, 0);
        // Validate it passes its own checks.
        assert!(sb.validate(sb.total_blocks).is_ok());
    }

    #[test]
    fn test_superblock_to_bytes_correct_offsets() {
        let sb = format_superblock(1024, 32, [0xABu8; 16]);
        let bytes = sb.to_bytes();
        // magic at 0x00
        assert_eq!(&bytes[0x00..0x08], b"MGFS0001");
        // version u32 at 0x08
        assert_eq!(&bytes[0x08..0x0C], &1u32.to_le_bytes());
        // block_size u32 at 0x0C
        assert_eq!(&bytes[0x0C..0x10], &4096u32.to_le_bytes());
        // sb_seq u64 at 0xC4
        assert_eq!(&bytes[0xC4..0xCC], &1u64.to_le_bytes());
        // checksum u32 at 0xFC (computed CRC-32C over header)
        let expected_crc = crc32c(&bytes[..0xFC]);
        assert_eq!(&bytes[0xFC..0x100], &expected_crc.to_le_bytes());
        // reserved region zeroed
        assert!(bytes[0xCC..0xFC].iter().all(|&b| b == 0));
    }

    #[test]
    fn test_mirror_comparison_geometry_only() {
        let sb1 = format_superblock(1024, 32, [1u8; 16]);
        let mut sb2 = format_superblock(1024, 32, [1u8; 16]);
        sb2.sb_seq = 2;
        sb2.free_blocks = 500;
        sb2.free_inodes = 10;
        sb2.flags = FLAG_NEEDS_FSCK;
        sb2.journal_seq = 7;
        sb2.journal_tail = 3;
        // Geometry matches despite differing non-geometry fields.
        assert!(sb1.geometry_matches(&sb2));
        assert!(sb2.geometry_matches(&sb1));
    }

    #[test]
    fn test_load_and_select_both_valid_different_seq() {
        let dev = MemBlockDevice::new(10000).unwrap();

        let mut sb1 = format_superblock(1024, 32, [1u8; 16]);
        sb1.sb_seq = 5;
        let block1 = sb1.encode().unwrap();
        dev.write_block(0, &block1).unwrap();
        dev.write_block(1, &block1).unwrap();

        let result = load_and_select_superblock(&dev);
        assert!(result.is_ok());
        let status = result.unwrap();
        assert_eq!(status.superblock.sb_seq, 5);
        assert_eq!(status.mirror_to_repair, None);
    }

    #[test]
    fn test_load_and_select_one_valid_one_corrupt() {
        let dev = MemBlockDevice::new(10000).unwrap();

        let sb1 = format_superblock(1024, 32, [1u8; 16]);
        let block1 = sb1.encode().unwrap();
        dev.write_block(0, &block1).unwrap();

        // Corrupt block 1.
        let corrupt = [0xFFu8; BLOCK_SIZE];
        dev.write_block(1, &corrupt).unwrap();

        let result = load_and_select_superblock(&dev);
        assert!(result.is_ok());
        let status = result.unwrap();
        assert_eq!(status.mirror_to_repair, Some(1));
        assert_eq!(status.superblock.sb_seq, 1);
    }

    #[test]
    fn test_load_and_select_both_corrupt() {
        let dev = MemBlockDevice::new(10000).unwrap();

        for i in 0..2 {
            let corrupt = [u8::MAX; BLOCK_SIZE];
            dev.write_block(i, &corrupt).unwrap();
        }

        let result = load_and_select_superblock(&dev);
        assert!(matches!(result, Err(MgfsError::Corrupt)));
    }

    #[test]
    fn test_load_and_select_uuid_mismatch() {
        let dev = MemBlockDevice::new(10000).unwrap();

        let sb1 = format_superblock(1024, 32, [1u8; 16]);
        let sb2 = format_superblock(1024, 32, [2u8; 16]); // Different UUID

        dev.write_block(0, &sb1.encode().unwrap()).unwrap();
        dev.write_block(1, &sb2.encode().unwrap()).unwrap();

        let result = load_and_select_superblock(&dev);
        assert!(matches!(result, Err(MgfsError::Corrupt)));
    }

    #[test]
    fn test_load_and_select_equal_seq_differing_bytes_refused() {
        let dev = MemBlockDevice::new(10000).unwrap();

        let mut sb1 = format_superblock(1024, 32, [1u8; 16]);
        let mut sb2 = format_superblock(1024, 32, [1u8; 16]);
        sb1.sb_seq = 3;
        sb2.sb_seq = 3; // Equal seq, but differ in free_blocks.
        sb1.free_blocks = 900;
        sb2.free_blocks = 800;

        dev.write_block(0, &sb1.encode().unwrap()).unwrap();
        dev.write_block(1, &sb2.encode().unwrap()).unwrap();

        let result = load_and_select_superblock(&dev);
        assert!(matches!(result, Err(MgfsError::Corrupt)));
    }

    #[test]
    fn test_repair_superblock_mirror_keeps_seq() {
        let dev = MemBlockDevice::new(10000).unwrap();

        let mut sb = format_superblock(1024, 32, [1u8; 16]);
        sb.sb_seq = 9;
        // Write primary, corrupt backup.
        dev.write_block(0, &sb.encode().unwrap()).unwrap();
        dev.write_block(1, &[0xFFu8; BLOCK_SIZE]).unwrap();

        // Repair the backup mirror.
        repair_superblock_mirror(&dev, &sb, 1).unwrap();

        // Backup must now match primary exactly (same sb_seq and full encode).
        let back = read_superblock(&dev, 1).unwrap();
        assert_eq!(back.sb_seq, 9);
        // Compare full encoded blocks to ensure the mirror is identical.
        // Note: encode() recomputes CRC, so we compare encoded blocks not to_bytes().
        let expected_block = sb.encode().unwrap();
        let mut actual_block = [0u8; BLOCK_SIZE];
        dev.read_block(1, &mut actual_block).unwrap();
        assert_eq!(actual_block, expected_block);
    }

    #[test]
    fn geometry_for_exact_volume_size() {
        let sb = geometry_for_size(16384, 1024, 4096, [1; 16]).unwrap();
        assert_eq!(sb.total_blocks, 16384);
        assert_eq!(sb.data_start, 2 + 1024 + 1 + 1 + 128);
        assert_eq!(sb.data_start + sb.data_blocks, 16384);
        assert_eq!((sb.free_blocks, sb.free_inodes), (sb.data_blocks, 4095));

        assert!(geometry_for_size(518, 512, 32, [1; 16]).is_ok());
        assert!(geometry_for_size(517, 512, 32, [1; 16]).is_err());
        assert!(geometry_for_size(16384, 511, 32, [1; 16]).is_err());
        assert!(geometry_for_size(16384, 1024, 31, [1; 16]).is_err());
        assert!(geometry_for_size(16384, 1024, 32769, [1; 16]).is_err());
        assert!(geometry_for_size(16384, u64::MAX, 32, [1; 16]).is_err());
    }
}
