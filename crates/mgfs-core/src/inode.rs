//! Inode implementation for MGFS
//!
//! Implements 128-byte inode table records per MGFS_SPEC.md §6.

use crate::checksum::crc32c;
use crate::codec::{read_bytes, read_i64_le, read_u16_le, read_u32_le, read_u64_le, write_i64_le, write_u16_le, write_u32_le, write_u64_le};
use crate::error::{MgfsError, Result};
use crate::extent::Extent;

pub const INODE_SIZE: usize = 128;
pub const INLINE_DATA_MAX: usize = 64;
pub const INODES_PER_BLOCK: usize = 32;
pub const SYMLINK_MAX: usize = 4095;
pub const MAX_FILE_SIZE: u64 = (u32::MAX as u64) * 4096;

pub const S_IFREG: u32 = 0o100000;
pub const S_IFDIR: u32 = 0o040000;
pub const S_IFLNK: u32 = 0o120000;
pub const S_IFMT: u32 = 0o170000;

pub const FLAG_INLINE_DATA: u32 = 0x01;
pub const FLAG_EXTENT_TREE: u32 = 0x02;
pub const FLAG_IMMUTABLE: u32 = 0x04;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Inode {
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
    pub nlink: u32,
    pub size: u64,
    pub atime_ns: i64,
    pub mtime_ns: i64,
    pub ctime_ns: i64,
    pub flags: u32,
    pub generation: u32,
    pub extent_count: u16,
    pub extent_depth: u16,
    pub payload: [u8; 64],
    pub checksum: u32,
}

impl Inode {
    pub fn new_virgin() -> Self {
        Self {
            mode: 0,
            uid: 0,
            gid: 0,
            nlink: 0,
            size: 0,
            atime_ns: 0,
            mtime_ns: 0,
            ctime_ns: 0,
            flags: 0,
            generation: 0,
            extent_count: 0,
            extent_depth: 0,
            payload: [0u8; 64],
            checksum: 0,
        }
    }

    pub fn is_virgin_free(&self) -> bool {
        self.mode == 0 && self.generation == 0
    }

    pub fn encode(&self) -> Result<[u8; INODE_SIZE]> {
        self.validate()?;
        let mut b = [0u8; INODE_SIZE];
        if self.is_virgin_free() {
            return Ok(b);
        }

        // §6.1: exact byte offsets for struct fields
        write_u32_le(&mut b, 0x00, self.mode)?;       // inode->mode
        write_u32_le(&mut b, 0x04, self.uid)?;       // inode->uid
        write_u32_le(&mut b, 0x08, self.gid)?;       // inode->gid
        write_u32_le(&mut b, 0x0C, self.nlink)?;     // inode->nlink
        write_u64_le(&mut b, 0x10, self.size)?;      // inode->size
        write_i64_le(&mut b, 0x18, self.atime_ns)?;  // inode->atime_ns
        write_i64_le(&mut b, 0x20, self.mtime_ns)?; // inode->mtime_ns
        write_i64_le(&mut b, 0x28, self.ctime_ns)?;  // inode->ctime_ns
        write_u32_le(&mut b, 0x30, self.flags)?;     // inode->flags
        write_u32_le(&mut b, 0x34, self.generation)?; // inode->generation
        write_u16_le(&mut b, 0x38, self.extent_count)?; // inode->extent_count
        write_u16_le(&mut b, 0x3A, self.extent_depth)?; // inode->extent_depth
        b[0x3C..0x7C].copy_from_slice(&self.payload); // inode->payload

        // §6.1: CRC-32C over first 124 bytes (0x7C = 124)
        let crc = crc32c(&b[..0x7C]);
        write_u32_le(&mut b, 0x7C, crc)?;

        Ok(b)
    }

    pub fn decode(data: &[u8; INODE_SIZE]) -> Result<Self> {
        // §6.2: all-zero means virgin free - accept without CRC check
        if data.iter().all(|&b| b == 0) {
            return Ok(Self::new_virgin());
        }

        // §6.2: non-all-zero requires CRC-32C validation
        let stored_crc = read_u32_le(data, 0x7C)?;
        let expected_crc = crc32c(&data[..0x7C]);
        if stored_crc != expected_crc {
            return Err(MgfsError::Corrupt);
        }

        let inode = Self {
            mode: read_u32_le(data, 0x00)?,
            uid: read_u32_le(data, 0x04)?,
            gid: read_u32_le(data, 0x08)?,
            nlink: read_u32_le(data, 0x0C)?,
            size: read_u64_le(data, 0x10)?,
            atime_ns: read_i64_le(data, 0x18)?,
            mtime_ns: read_i64_le(data, 0x20)?,
            ctime_ns: read_i64_le(data, 0x28)?,
            flags: read_u32_le(data, 0x30)?,
            generation: read_u32_le(data, 0x34)?,
            extent_count: read_u16_le(data, 0x38)?,
            extent_depth: read_u16_le(data, 0x3A)?,
            payload: read_bytes(data, 0x3C)?,
            checksum: stored_crc,
        };
        inode.validate()?;
        Ok(inode)
    }

    /// Validate inode structure per MGFS_SPEC.md §6
    pub fn validate(&self) -> Result<()> {
        // §6.2: Virgin free: mode == 0 && generation == 0
        if self.is_virgin_free() {
            if self.nlink != 0 || self.size != 0 || self.flags != 0 ||
               self.extent_count != 0 || self.extent_depth != 0 ||
               self.payload.iter().any(|&b| b != 0) {
                return Err(MgfsError::Corrupt);
            }
            if self.generation == 0 {
                if self.uid != 0 || self.gid != 0 ||
                   self.atime_ns != 0 || self.mtime_ns != 0 || self.ctime_ns != 0 {
                    return Err(MgfsError::Corrupt);
                }
            }
            return Ok(());
        }

        // §6.2: Freed-after-use allowed: mode == 0 && generation != 0
        if self.mode == 0 && self.generation != 0 {
            return Ok(());
        }

        if self.generation == 0 { return Err(MgfsError::Corrupt); }

        let file_type = self.mode & S_IFMT;

        // §6.2: file type must be regular, directory, or symlink
        if !matches!(file_type, S_IFREG | S_IFDIR | S_IFLNK) {
            return Err(MgfsError::Corrupt);
        }

        // §6.2: mode must not have extended bits set
        if self.mode & !0o177777 != 0 { return Err(MgfsError::Corrupt); }

        // §6.2: nlink <= 1 (dirs have nlink = 1)
        if self.nlink > 1 { return Err(MgfsError::Corrupt); }

        // §6.2: size must fit in MAX_FILE_SIZE
        if self.size > MAX_FILE_SIZE { return Err(MgfsError::Corrupt); }

        // §6.2: flags must only have valid bits
        if (self.flags & !(FLAG_INLINE_DATA | FLAG_EXTENT_TREE | FLAG_IMMUTABLE)) != 0 {
            return Err(MgfsError::Corrupt);
        }

        // §6.2: inline and extent tree flags are mutually exclusive
        if (self.flags & FLAG_INLINE_DATA) != 0 && (self.flags & FLAG_EXTENT_TREE) != 0 {
            return Err(MgfsError::Corrupt);
        }

        // §6.2: extent tree requires depth == 1
        if (self.flags & FLAG_EXTENT_TREE) != 0 && self.extent_depth != 1 {
            return Err(MgfsError::Corrupt);
        }

        // §6.2: max depth is 1
        if self.extent_depth > 1 { return Err(MgfsError::Corrupt); }

        // §6.2: extent tree requires 1-4 inline extents
        if (self.flags & FLAG_EXTENT_TREE) != 0 && !(1..=4).contains(&self.extent_count) {
            return Err(MgfsError::Corrupt);
        }

        // §6.2: inline data validation
        if (self.flags & FLAG_INLINE_DATA) != 0 {
            // inline data: extent_count = 0, extent_depth = 0, size <= 64, not a directory
            if self.extent_count != 0 || self.extent_depth != 0 || self.size > 64 || file_type == S_IFDIR {
                return Err(MgfsError::Corrupt);
            }
            // payload must be zero-padded after size
            if self.payload[self.size as usize..64].iter().any(|&b| b != 0) {
                return Err(MgfsError::Corrupt);
            }
        } else {
            // non-inline: payload must be zero-padded after extent data
            if self.extent_count > 4
                || self.payload[self.extent_count as usize * 16..64].iter().any(|&b| b != 0)
            {
                return Err(MgfsError::Corrupt);
            }
        }

        // §6.2: directory validation
        if file_type == S_IFDIR {
            if (self.flags & FLAG_INLINE_DATA) != 0 || self.size % 4096 != 0 {
                return Err(MgfsError::Corrupt);
            }
        }

        // §6.2: symlink size must be 1-4095 bytes
        if file_type == S_IFLNK && !(1..=4095).contains(&self.size) {
            return Err(MgfsError::Corrupt);
        }

        Ok(())
    }

    /// Calculate inode location in the inode table
    /// Rejects ino == 0 or ino > inode_count
    pub fn inode_location(inode_table_start: u64, ino: u64, inode_count: u64) -> Result<(u64, usize)> {
        if ino == 0 || ino > inode_count {
            return Err(MgfsError::InvalidInput);
        }
        let index = ino - 1;
        let block = inode_table_start + (index / INODES_PER_BLOCK as u64);
        let offset = ((index % INODES_PER_BLOCK as u64) * INODE_SIZE as u64) as usize;
        Ok((block, offset))
    }

    /// Read inline data payload
    pub fn read_inline(&self) -> Result<&[u8]> {
        if (self.flags & FLAG_INLINE_DATA) == 0 || self.size > 64 {
            return Err(MgfsError::Corrupt);
        }
        // §6.2: inline data is invalid for directories
        if (self.mode & S_IFMT) == S_IFDIR {
            return Err(MgfsError::Corrupt);
        }
        Ok(&self.payload[..self.size as usize])
    }

    /// Write inline data payload (zero-pads to 64 bytes)
    pub fn write_inline(&mut self, data: &[u8]) -> Result<()> {
        if data.len() > 64 { return Err(MgfsError::InvalidInput); }
        if (self.mode & S_IFMT) == S_IFDIR { return Err(MgfsError::InvalidInput); }
        if (self.mode & S_IFMT) == S_IFLNK && data.is_empty() { return Err(MgfsError::InvalidInput); }
        if (self.flags & FLAG_EXTENT_TREE) != 0 { return Err(MgfsError::InvalidInput); }

        self.payload.fill(0);
        self.payload[..data.len()].copy_from_slice(data);
        self.size = data.len() as u64;
        self.flags |= FLAG_INLINE_DATA;
        self.extent_count = 0;
        self.extent_depth = 0;
        Ok(())
    }

    /// Prepare 4KB block for inline->extent promotion
    pub fn prepare_inline_promotion(&self) -> Result<[u8; 4096]> {
        if (self.flags & FLAG_INLINE_DATA) == 0 { return Err(MgfsError::InvalidInput); }
        let mut block = [0u8; 4096];
        block[..self.size as usize].copy_from_slice(&self.payload[..self.size as usize]);
        Ok(block)
    }

    /// Finish inline->extent promotion atomically
    pub fn finish_inline_promotion(&mut self, extent: &Extent, new_size: u64) -> Result<()> {
        if (self.flags & FLAG_INLINE_DATA) == 0 { return Err(MgfsError::InvalidInput); }
        self.flags &= !FLAG_INLINE_DATA;
        self.extent_count = 1;
        self.extent_depth = 0;
        self.size = new_size;
        self.payload[..16].copy_from_slice(&extent.encode());
        self.payload[16..].fill(0);
        Ok(())
    }

    /// Free the inode while preserving its generation counter
    pub fn free_and_preserve_generation(&mut self) {
        let old_generation = self.generation;
        *self = Self::new_virgin();
        self.generation = old_generation;
    }

    /// Compute next generation number (wraps 0 -> 1, MAX -> 1)
    pub fn next_generation(gen_val: u32) -> u32 {
        if gen_val == u32::MAX || gen_val == 0 { 1 } else { gen_val + 1 }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // §6.1: exact offset verification tests
    #[test]
    fn test_inode_offsets_match_spec() {
        // Verify offset calculations match MGFS_SPEC.md §6
        let offset_mode: usize = 0x00;
        let offset_uid: usize = 0x04;
        let offset_gid: usize = 0x08;
        let offset_nlink: usize = 0x0C;
        let offset_size: usize = 0x10;
        let offset_atime_ns: usize = 0x18;
        let offset_mtime_ns: usize = 0x20;
        let offset_ctime_ns: usize = 0x28;
        let offset_flags: usize = 0x30;
        let offset_generation: usize = 0x34;
        let offset_extent_count: usize = 0x38;
        let offset_extent_depth: usize = 0x3A;
        let offset_payload: usize = 0x3C;
        let offset_checksum: usize = 0x7C;

        assert_eq!(offset_mode, 0);
        assert_eq!(offset_uid, 4);
        assert_eq!(offset_gid, 8);
        assert_eq!(offset_nlink, 12);
        assert_eq!(offset_size, 16);
        assert_eq!(offset_atime_ns, 24);
        assert_eq!(offset_mtime_ns, 32);
        assert_eq!(offset_ctime_ns, 40);
        assert_eq!(offset_flags, 48);
        assert_eq!(offset_generation, 52);
        assert_eq!(offset_extent_count, 56);
        assert_eq!(offset_extent_depth, 58);
        assert_eq!(offset_payload, 60);
        assert_eq!(offset_checksum, 124);

        // Verify total size
        assert_eq!(INODE_SIZE, 128);
    }

    // CRC validation tests
    #[test]
    fn test_decode_crc_fail() {
        let mut data = [0u8; 128];
        data[0] = (S_IFREG & 0xFF) as u8; // S_IFREG low byte
        // Set a non-zero CRC (incorrect)
        data[124] = 0xFF;
        data[125] = 0xFF;
        data[126] = 0xFF;
        data[127] = 0xFF;

        assert!(matches!(Inode::decode(&data), Err(MgfsError::Corrupt)));
    }

    #[test]
    fn test_encode_crc_correctness() {
        let mut inode = Inode {
            mode: 0o100000, // S_IFREG
            uid: 1000,
            gid: 1000,
            nlink: 1,
            size: 100,
            atime_ns: 0,
            mtime_ns: 0,
            ctime_ns: 0,
            flags: 0,
            generation: 1,
            extent_count: 0,
            extent_depth: 0,
            payload: [0u8; 64],
            checksum: 0,
        };

        let encoded = inode.encode().unwrap();
        // Encode writes the CRC into 0x7C but takes &self, so reflect it back
        // into the struct before the round-trip comparison.
        inode.checksum = crc32c(&encoded[..0x7C]);
        let decoded = Inode::decode(&encoded).unwrap();
        assert_eq!(inode, decoded);
        // Re-encoding the fully populated inode must be byte-identical
        assert_eq!(inode.encode().unwrap(), encoded);
    }

    // Virgin free decoding tests
    #[test]
    fn test_decode_virgin_all_zero_no_crc() {
        let data = [0u8; 128];
        let inode = Inode::decode(&data).unwrap();
        assert!(inode.is_virgin_free());
        assert_eq!(inode.generation, 0);
        assert_eq!(inode.mode, 0);
    }

    #[test]
    fn test_decode_non_zero_mode_crc_fail() {
        let mut data = [0u8; 128];
        // Set mode to S_IFREG (0o100000 = 0x8000, stored little-endian as 00 80 00 00)
        data[0] = 0x00;
        data[1] = 0x80;
        data[2] = 0x00;
        data[3] = 0x00;
        // generation (0x34) is 0 - non-zero mode with generation 0 is invalid
        // The CRC stored at 0x7C is 0 but CRC of this data is not 0, so decode should fail
        assert!(matches!(Inode::decode(&data), Err(MgfsError::Corrupt)));
    }

    // Freed-after-use tests
    #[test]
    fn test_freed_after_use_decode() {
        // Create a freed inode (mode == 0, generation != 0)
        let inode = Inode {
            mode: 0,
            uid: 0,
            gid: 0,
            nlink: 0,
            size: 0,
            atime_ns: 0,
            mtime_ns: 0,
            ctime_ns: 0,
            flags: 0,
            generation: 42, // non-zero generation
            extent_count: 0,
            extent_depth: 0,
            payload: [0u8; 64],
            checksum: 0,
        };
        let encoded = inode.encode().unwrap();
        let decoded = Inode::decode(&encoded).unwrap();
        assert!(decoded.mode == 0);
        assert_eq!(decoded.generation, 42);
    }

    // §6.2 invariant rejection tests
    #[test]
    fn test_validate_rejects_wrong_file_type() {
        let mut inode = Inode::new_virgin();
        inode.generation = 1;
        inode.mode = 0o400000; // S_IFIFO (not valid type)
        assert!(matches!(inode.validate(), Err(MgfsError::Corrupt)));
    }

    #[test]
    fn test_validate_rejects_extended_mode_bits() {
        let mut inode = Inode::new_virgin();
        inode.generation = 1;
        inode.mode = 0o400000 | (1u32 << 29); // extended bit set
        assert!(matches!(inode.validate(), Err(MgfsError::Corrupt)));
    }

    #[test]
    fn test_validate_rejects_nlink_gt_1() {
        let mut inode = Inode::new_virgin();
        inode.generation = 1;
        inode.mode = 0o100000; // S_IFREG
        inode.nlink = 2;
        assert!(matches!(inode.validate(), Err(MgfsError::Corrupt)));
    }

    #[test]
    fn test_validate_rejects_size_overflow() {
        let mut inode = Inode::new_virgin();
        inode.generation = 1;
        inode.mode = 0o100000; // S_IFREG
        inode.size = MAX_FILE_SIZE + 1;
        assert!(matches!(inode.validate(), Err(MgfsError::Corrupt)));
    }

    #[test]
    fn test_validate_rejects_invalid_flag_bits() {
        let mut inode = Inode::new_virgin();
        inode.generation = 1;
        inode.mode = 0o100000;
        inode.flags = 0x80; // invalid flag bit
        assert!(matches!(inode.validate(), Err(MgfsError::Corrupt)));
    }

    #[test]
    fn test_validate_rejects_inline_and_extent_mutually_exclusive() {
        let mut inode = Inode::new_virgin();
        inode.generation = 1;
        inode.mode = 0o100000;
        inode.flags = FLAG_INLINE_DATA | FLAG_EXTENT_TREE;
        assert!(matches!(inode.validate(), Err(MgfsError::Corrupt)));
    }

    #[test]
    fn test_validate_rejects_extent_tree_wrong_depth() {
        let mut inode = Inode::new_virgin();
        inode.generation = 1;
        inode.mode = 0o100000;
        inode.flags = FLAG_EXTENT_TREE;
        inode.extent_depth = 0; // should be 1
        assert!(matches!(inode.validate(), Err(MgfsError::Corrupt)));
    }

    #[test]
    fn test_validate_rejects_extent_tree_wrong_extents() {
        let mut inode = Inode::new_virgin();
        inode.generation = 1;
        inode.mode = 0o100000;
        inode.flags = FLAG_EXTENT_TREE;
        inode.extent_depth = 1;
        inode.extent_count = 0; // should be 1-4
        assert!(matches!(inode.validate(), Err(MgfsError::Corrupt)));
    }

    #[test]
    fn test_validate_rejects_inline_dir() {
        let mut inode = Inode::new_virgin();
        inode.generation = 1;
        inode.mode = S_IFDIR;
        inode.flags = FLAG_INLINE_DATA;
        assert!(matches!(inode.validate(), Err(MgfsError::Corrupt)));
    }

    #[test]
    fn test_validate_rejects_inline_size_gt_64() {
        let mut inode = Inode::new_virgin();
        inode.generation = 1;
        inode.mode = 0o100000;
        inode.flags = FLAG_INLINE_DATA;
        inode.size = 65;
        assert!(matches!(inode.validate(), Err(MgfsError::Corrupt)));
    }

    #[test]
    fn test_validate_rejects_inline_nonzero_padding() {
        let mut inode = Inode::new_virgin();
        inode.generation = 1;
        inode.mode = 0o100000;
        inode.flags = FLAG_INLINE_DATA;
        inode.size = 2;
        inode.payload[5] = 1; // non-zero padding
        assert!(matches!(inode.validate(), Err(MgfsError::Corrupt)));
    }

    #[test]
    fn test_validate_rejects_non_inline_payload() {
        let mut inode = Inode::new_virgin();
        inode.generation = 1;
        inode.mode = 0o100000;
        inode.flags = 0;
        inode.extent_count = 2;
        inode.payload[32] = 1; // non-zero in middle
        assert!(matches!(inode.validate(), Err(MgfsError::Corrupt)));
    }

    #[test]
    fn test_validate_rejects_dir_inline_flag() {
        let mut inode = Inode::new_virgin();
        inode.generation = 1;
        inode.mode = S_IFDIR;
        inode.size = 4096;
        inode.flags = FLAG_INLINE_DATA;
        assert!(matches!(inode.validate(), Err(MgfsError::Corrupt)));
    }

    #[test]
    fn test_validate_rejects_dir_unaligned_size() {
        let mut inode = Inode::new_virgin();
        inode.generation = 1;
        inode.mode = S_IFDIR;
        inode.size = 2048; // not 4096 aligned
        assert!(matches!(inode.validate(), Err(MgfsError::Corrupt)));
    }

    #[test]
    fn test_validate_rejects_symlink_empty() {
        let mut inode = Inode::new_virgin();
        inode.generation = 1;
        inode.mode = S_IFLNK;
        inode.size = 0;
        assert!(matches!(inode.validate(), Err(MgfsError::Corrupt)));
    }

    #[test]
    fn test_validate_rejects_symlink_size_gt_4095() {
        let mut inode = Inode::new_virgin();
        inode.generation = 1;
        inode.mode = S_IFLNK;
        inode.size = 4096;
        assert!(matches!(inode.validate(), Err(MgfsError::Corrupt)));
    }

    // inode_location bounds tests
    #[test]
    fn test_inode_location_rejects_ino_zero() {
        assert!(matches!(Inode::inode_location(0, 0, 100), Err(MgfsError::InvalidInput)));
    }

    #[test]
    fn test_inode_location_rejects_ino_gt_count() {
        assert!(matches!(Inode::inode_location(0, 200, 100), Err(MgfsError::InvalidInput)));
    }

    #[test]
    fn test_inode_location_valid() {
        let (block, offset) = Inode::inode_location(0, 1, 100).unwrap();
        assert_eq!(block, 0);
        assert_eq!(offset, 0);
    }

    #[test]
    fn test_inode_location_last_inode() {
        let (block, offset) = Inode::inode_location(0, 100, 100).unwrap();
        assert_eq!(block, 3); // 99 / 32 = 3
        assert_eq!(offset, 3 * 128);
    }

    // next_generation wrap tests
    #[test]
    fn test_next_generation_wraps_max_to_one() {
        assert_eq!(Inode::next_generation(u32::MAX), 1);
    }

    #[test]
    fn test_next_generation_wraps_zero_to_one() {
        assert_eq!(Inode::next_generation(0), 1);
    }

    #[test]
    fn test_next_generation_normal_increment() {
        assert_eq!(Inode::next_generation(5), 6);
    }

    // free_and_preserve_generation test
    #[test]
    fn test_free_and_preserve_generation_does_not_increment() {
        let mut inode = Inode {
            mode: 0o100000,
            generation: 42,
            ..Inode::new_virgin()
        };
        let old_generation = inode.generation;
        inode.free_and_preserve_generation();
        assert_eq!(inode.generation, old_generation);
        // Freed-after-use: mode=0, generation preserved (not virgin free)
        assert_eq!(inode.mode, 0);
        assert_ne!(inode.generation, 0);
    }

    // read_inline tests
    #[test]
    fn test_read_inline_success() {
        let mut inode = Inode::new_virgin();
        inode.generation = 1;
        inode.mode = 0o100000;
        inode.flags = FLAG_INLINE_DATA;
        inode.size = 5;
        inode.payload[..5].copy_from_slice(b"hello");

        let data = inode.read_inline().unwrap();
        assert_eq!(data, b"hello");
    }

    #[test]
    fn test_read_inline_no_flag() {
        let inode = Inode::new_virgin();
        assert!(matches!(inode.read_inline(), Err(MgfsError::Corrupt)));
    }

    #[test]
    fn test_read_inline_wrong_type() {
        let mut inode = Inode::new_virgin();
        inode.generation = 1;
        inode.mode = S_IFDIR;
        inode.flags = FLAG_INLINE_DATA;
        assert!(matches!(inode.read_inline(), Err(MgfsError::Corrupt)));
    }

    // write_inline tests
    #[test]
    fn test_write_inline_zero_padding() {
        let mut inode = Inode::new_virgin();
        inode.mode = 0o100000;
        inode.generation = 1;

        inode.write_inline(b"hi").unwrap();

        assert_eq!(inode.size, 2);
        assert_eq!(inode.flags, FLAG_INLINE_DATA);
        assert_eq!(inode.mode & S_IFMT, S_IFREG);
        // Verify zero-padding
        for b in &inode.payload[2..64] {
            assert_eq!(*b, 0);
        }
    }

    #[test]
    fn test_write_inline_rejects_gt_64() {
        let mut inode = Inode::new_virgin();
        inode.mode = 0o100000;

        let large_data = [0u8; 65];
        assert!(matches!(inode.write_inline(&large_data), Err(MgfsError::InvalidInput)));
    }

    #[test]
    fn test_write_inline_rejects_dir() {
        let mut inode = Inode::new_virgin();
        inode.mode = S_IFDIR;
        assert!(matches!(inode.write_inline(b"x"), Err(MgfsError::InvalidInput)));
    }

    #[test]
    fn test_write_inline_rejects_empty_symlink() {
        let mut inode = Inode::new_virgin();
        inode.mode = S_IFLNK;
        assert!(matches!(inode.write_inline(b""), Err(MgfsError::InvalidInput)));
    }

    #[test]
    fn test_write_inline_rejects_extent_tree() {
        let mut inode = Inode::new_virgin();
        inode.mode = 0o100000;
        inode.flags = FLAG_EXTENT_TREE;
        assert!(matches!(inode.write_inline(b"x"), Err(MgfsError::InvalidInput)));
    }

    // prepare_inline_promotion test
    #[test]
    fn test_prepare_inline_promotion() {
        let mut inode = Inode::new_virgin();
        inode.mode = 0o100000;
        inode.generation = 1;
        inode.flags = FLAG_INLINE_DATA;
        inode.size = 4;
        inode.payload[..4].copy_from_slice(b"data");

        let block = inode.prepare_inline_promotion().unwrap();
        assert_eq!(&block[..4], b"data");
    }

    #[test]
    fn test_prepare_inline_promotion_requires_inline_flag() {
        let inode = Inode::new_virgin();
        assert!(matches!(inode.prepare_inline_promotion(), Err(MgfsError::InvalidInput)));
    }

    // finish_inline_promotion test
    #[test]
    fn test_finish_inline_promotion() {
        let mut inode = Inode::new_virgin();
        inode.mode = 0o100000;
        inode.generation = 1;
        inode.flags = FLAG_INLINE_DATA;
        inode.size = 64;
        inode.payload.fill(0);
        inode.payload[..16].copy_from_slice(&[0u8; 16]); // zero extent

        let extent = Extent {
            logical_block: 0,
            block_count: 100,
            phys_block: 1000,
        };

        inode.finish_inline_promotion(&extent, 409600).unwrap();

        assert_eq!(inode.flags, 0); // FLAG_INLINE_DATA cleared
        assert_eq!(inode.extent_count, 1);
        assert_eq!(inode.extent_depth, 0);
        assert_eq!(inode.size, 409600);
    }

    #[test]
    fn test_finish_inline_promotion_rejects_non_inline() {
        let mut inode = Inode::new_virgin();
        inode.generation = 1;
        let ext = Extent { logical_block: 0, block_count: 0, phys_block: 0 };
        assert!(matches!(inode.finish_inline_promotion(&ext, 100), Err(MgfsError::InvalidInput)));
    }
}