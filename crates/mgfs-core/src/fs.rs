//! Read-only filesystem operations for MGFS
//!
//! Implements the public API for inspecting an MGFS volume: mount, getattr, lookup,
//! readdir, and statfs operations.

use crate::block_device::{BlockDevice, BLOCK_SIZE};
use crate::dir::{self, FT_DIR, FT_REG};
use crate::error::{MgfsError, Result};
use crate::inode::{Inode, S_IFDIR, S_IFREG, INODES_PER_BLOCK};
use crate::superblock::Superblock;
use crate::wal::recover;

/// Root directory inode number
pub const ROOT_INO: u64 = 1;

/// Mount state holding the device and superblock
pub struct Mgfs<D: BlockDevice> {
    /// The block device
    pub dev: D,
    /// The superblock
    pub superblock: Superblock,
}

impl<D: BlockDevice> Mgfs<D> {
    /// Mount an MGFS volume: recover journal and validate superblock
    pub fn mount(dev: D) -> Result<Self> {
        let sb = recover(&dev)?;
        let device_blocks = dev.block_count();
        sb.validate(device_blocks)?;
        Ok(Self { dev, superblock: sb })
    }

    /// Get inode attributes for the given inode number
    ///
    /// Returns error if inode is out of range or unused
    pub fn getattr(&self, ino: u64) -> Result<Inode> {
        let inode_count = self.superblock.inode_table_blocks.saturating_mul(INODES_PER_BLOCK as u64);
        if ino == 0 || ino > inode_count {
            return Err(MgfsError::InvalidInput);
        }

        let (block, offset) = Inode::inode_location(
            self.superblock.inode_table_start,
            ino,
            inode_count,
        )?;

        let mut buf = [0u8; BLOCK_SIZE];
        self.dev.read_block(block, &mut buf)?;

        let inode_data: [u8; 128] = buf[offset..offset + 128].try_into().map_err(|_| MgfsError::Corrupt)?;
        let inode = Inode::decode(&inode_data)?;

        if inode.is_virgin_free() {
            return Err(MgfsError::Corrupt);
        }

        Ok(inode)
    }

    /// Lookup a name in a directory and return the inode number
    pub fn lookup(&self, parent: u64, name: &[u8]) -> Result<u64> {
        let parent_inode = self.getattr(parent)?;

        if parent_inode.mode & 0o170000 != S_IFDIR {
            return Err(MgfsError::NotDir);
        }

        // Read the directory contents from data blocks
        let dir_blocks = parent_inode.size / 4096;
        for i in 0..dir_blocks {
            let dir_block_idx = self.superblock.data_start
                .checked_add(i)
                .ok_or(MgfsError::ArithmeticOverflow)?;

            let mut buf = [0u8; BLOCK_SIZE];
            self.dev.read_block(dir_block_idx, &mut buf)?;

            if let Some(ino) = dir::lookup_in_block(&buf, name)? {
                return Ok(ino);
            }
        }

        Err(MgfsError::NotFound)
    }

    /// Read directory entries starting from the given inode
    ///
    /// Returns vector of (inode, name, file_type) tuples
    pub fn readdir(&self, ino: u64) -> Result<Vec<(u64, Vec<u8>, u8)>> {
        let inode = self.getattr(ino)?;

        if inode.mode & 0o170000 != S_IFDIR {
            return Err(MgfsError::NotDir);
        }

        let mut result = Vec::new();
        // Add . and .. entries
        result.push((ino, b".".to_vec(), FT_DIR));
        result.push((ino, b"..".to_vec(), FT_DIR));

        let dir_blocks = (inode.size + 4095) / 4096;
        for i in 0..dir_blocks {
            let dir_block_idx = self.superblock.data_start
                .checked_add(i)
                .ok_or(MgfsError::ArithmeticOverflow)?;

            let mut buf = [0u8; BLOCK_SIZE];
            self.dev.read_block(dir_block_idx, &mut buf)?;

            let entries = dir::readdir(&buf, i as u64 + 2)?;
            for (entry_ino, file_type, name) in entries {
                result.push((entry_ino, name, file_type));
            }
        }

        Ok(result)
    }

    /// Get filesystem statistics
    pub fn statfs(&self) -> (u64, u64, u64, u64) {
        (
            self.superblock.total_blocks,
            self.superblock.free_blocks,
            (self.superblock.inode_table_blocks * 32),
            self.superblock.free_inodes,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::block_device::{BlockDevice, MemBlockDevice};
    use crate::dir::init_empty_dir_block;
    use crate::extent::Extent;
    use crate::superblock::format_superblock;

    fn build_test_volume() -> Result<(Mgfs<MemBlockDevice>, Superblock)> {
        let sb = format_superblock(1024, 1024, [0u8; 16]);
        let dev = MemBlockDevice::new(sb.total_blocks)?;

        // Write superblock
        let block = sb.encode()?;
        dev.write_block(0, &block)?;
        dev.write_block(1, &block)?;
        dev.sync()?;

        // Create root directory inode (ino 1) with extents in payload
        let extents = [
            Extent { logical_block: 0, block_count: 1, phys_block: sb.data_start },
            Extent { logical_block: 1, block_count: 1, phys_block: sb.data_start + 1 },
        ];

        // Build root inode with inline extents at start of payload (bytes 0-31 of payload = bytes 60-91 of inode)
        let mut root_ino = Inode {
            mode: S_IFDIR,
            uid: 0,
            gid: 0,
            nlink: 1,
            size: 8192,
            atime_ns: 0,
            mtime_ns: 0,
            ctime_ns: 0,
            flags: 0,
            generation: 1,
            extent_count: 2,
            extent_depth: 0,
            payload: [0u8; 64],
            checksum: 0,
        };
        // Write two inline extents at the start of payload (bytes 0-31 of payload)
        let extents_data: [u8; 32] = [
            extents[0].encode(),
            extents[1].encode(),
        ].concat()[..32].try_into().unwrap();
        root_ino.payload[..32].copy_from_slice(&extents_data);

        let encoded = root_ino.encode()?;

        // Write root inode to inode table
        let inode_block = sb.inode_table_start;
        let inode_offset = 0;

        let mut buf = [0u8; BLOCK_SIZE];
        dev.read_block(inode_block, &mut buf)?;
        buf[inode_offset..inode_offset + 128].copy_from_slice(&encoded);
        dev.write_block(inode_block, &buf)?;

        // Create a test file inode (ino 2)
        let file_ext = Extent { logical_block: 0, block_count: 1, phys_block: sb.data_start + 2 };

        let mut file_ino = Inode {
            mode: S_IFREG,
            uid: 0,
            gid: 0,
            nlink: 1,
            size: 4096,
            atime_ns: 0,
            mtime_ns: 0,
            ctime_ns: 0,
            flags: 0,
            generation: 1,
            extent_count: 1,
            extent_depth: 0,
            payload: [0u8; 64],
            checksum: 0,
        };
        // Write extent into file inode payload (bytes 0-15 of payload)
        file_ino.payload[..16].copy_from_slice(&file_ext.encode());

        let file_inode_block = sb.inode_table_start;
        let file_inode_offset = 128;

        dev.read_block(file_inode_block, &mut buf)?;
        let encoded_file = file_ino.encode()?;
        buf[file_inode_offset..file_inode_offset + 128].copy_from_slice(&encoded_file);

        dev.write_block(file_inode_block, &mut buf)?;

        // Create directory data block 0 with root's . and .. and a file entry
        let mut dir_block0 = [0u8; BLOCK_SIZE];
        init_empty_dir_block(&mut dir_block0);

        // Add entry for file "test.txt" -> ino 2, type FT_REG
        dir::insert_in_block(&mut dir_block0, 2, b"test.txt", FT_REG)?;

        // Create directory data block 1 (for size)
        let mut dir_block1 = [0u8; BLOCK_SIZE];
        init_empty_dir_block(&mut dir_block1);

        dev.write_block(sb.data_start, &dir_block0)?;
        dev.write_block(sb.data_start + 1, &dir_block1)?;

        // Write file content
        let mut file_content = [0u8; BLOCK_SIZE];
        file_content[0] = 0x42;
        dev.write_block(sb.data_start + 2, &file_content)?;

        // Update superblock free counts
        let mut sb = sb;
        sb.free_blocks = 3;
        sb.free_inodes = 1;
        sb.sb_seq = 2;

        let sb_block = sb.encode()?;
        dev.write_block(0, &sb_block)?;
        dev.write_block(1, &sb_block)?;
        dev.sync()?;

        let mgfs = Mgfs::mount(dev)?;

        Ok((mgfs, sb))
    }

    #[test]
    fn test_mount_success() {
        let (mgfs, _sb) = build_test_volume().unwrap();
        assert_eq!(mgfs.superblock.root_ino, 1);
    }

    #[test]
    fn test_getattr_root_inode() {
        let (mgfs, _sb) = build_test_volume().unwrap();
        let ino = mgfs.getattr(ROOT_INO).unwrap();
        assert_eq!(ino.mode & 0o170000, S_IFDIR);
        assert_eq!(ino.size, 8192);
    }

    #[test]
    fn test_getattr_missing_inode() {
        let (mgfs, _sb) = build_test_volume().unwrap();

        // Try to get inode 0 (invalid)
        let result = mgfs.getattr(0);
        assert!(result.is_err());

        // Try a high inode number that doesn't exist
        let result = mgfs.getattr(u64::MAX);
        assert!(result.is_err());
    }

    #[test]
    fn test_lookup_existing_name() {
        let (mgfs, _sb) = build_test_volume().unwrap();

        // Look up "test.txt" from root
        let ino = mgfs.lookup(ROOT_INO, b"test.txt").unwrap();
        assert_eq!(ino, 2);
    }

    #[test]
    fn test_lookup_missing_name() {
        let (mgfs, _sb) = build_test_volume().unwrap();

        // Look up non-existent file from root
        let result = mgfs.lookup(ROOT_INO, b"nonexistent.txt");
        assert!(matches!(result, Err(MgfsError::NotFound)));
    }

    #[test]
    fn test_readdir_root() {
        let (mgfs, _sb) = build_test_volume().unwrap();

        let entries = mgfs.readdir(ROOT_INO).unwrap();

        // Check that . and .. are present
        let names: Vec<&[u8]> = entries.iter().map(|(_, name, _)| name.as_slice()).collect();
        let dot: &[u8] = b".";
        let dotdot: &[u8] = b"..";
        let test_txt: &[u8] = b"test.txt";
        assert!(names.contains(&dot));
        assert!(names.contains(&dotdot));
        assert!(names.contains(&test_txt));
    }

    #[test]
    fn test_readdir_non_directory() {
        let (mgfs, _sb) = build_test_volume().unwrap();

        // Try to readir of file inode (ino 2)
        let result = mgfs.readdir(2);
        println!("readdir(2) result: {:?}", result);
        assert!(matches!(result, Err(MgfsError::NotDir)));
    }

    #[test]
    fn test_statfs() {
        let (mgfs, sb) = build_test_volume().unwrap();

        let (total_blocks, free_blocks, total_inodes, free_inodes) = mgfs.statfs();

        assert_eq!(total_blocks, sb.total_blocks);
        assert_eq!(total_inodes, sb.inode_table_blocks * 32);
        assert_eq!(free_blocks, sb.free_blocks);
        assert_eq!(free_inodes, sb.free_inodes);
    }
}