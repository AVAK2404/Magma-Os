//! mgfs-cli: Command-line tools for MGFS filesystem
//!
//! This crate provides mkfs.mgfs, fsck.mgfs, and dump.mgfs utilities.

#![forbid(unsafe_code)]

use mgfs_core::bitmap::{format_bitmaps, InodeBitmap};
use mgfs_core::inode::{Inode, INODE_SIZE};
use mgfs_core::superblock::{write_superblock_mirror, Superblock};
use mgfs_core::{MgfsError, Result, BLOCK_SIZE};

mod fsck;
pub use fsck::fsck;
pub use mgfs_core::block_device::BlockDevice;

const S_IFDIR: u32 = 0o040000;

/// Format `dev` with the layout in `sb` (MGFS_SPEC.md §17, steps 4-8).
/// The root directory is owned by `uid`/`gid`.
pub fn mkfs<D: BlockDevice>(
    dev: &D,
    mut sb: Superblock,
    uid: u32,
    gid: u32,
    now_ns: i64,
) -> Result<Superblock> {
    sb.validate(dev.block_count())?;
    let zero = [0u8; BLOCK_SIZE];

    // Drop any old superblocks first, so a half-finished format never mounts.
    dev.write_block(0, &zero)?;
    dev.write_block(1, &zero)?;
    dev.sync()?;

    // Journal, bitmaps and inode table.
    for block in sb.journal_start..sb.data_start {
        dev.write_block(block, &zero)?;
    }

    let bitmaps = format_bitmaps(sb.data_start, sb.total_blocks, sb.block_bitmap_blocks);
    for (block, bitmap) in (sb.block_bitmap_start..).zip(&bitmaps) {
        dev.write_block(block, bitmap.as_bytes())?;
    }
    let inodes = InodeBitmap::new(sb.inode_table_blocks * 32, sb.inode_bitmap_blocks);
    dev.write_block(sb.inode_bitmap_start, inodes.encode().as_bytes())?;

    let mut root = Inode::new_virgin();
    root.mode = S_IFDIR | 0o755;
    root.uid = uid;
    root.gid = gid;
    root.nlink = 1;
    root.generation = 1;
    root.atime_ns = now_ns;
    root.mtime_ns = now_ns;
    root.ctime_ns = now_ns;
    root.validate()?;
    if sb.root_ino != 1 {
        return Err(MgfsError::InvalidInput);
    }
    let mut table = zero;
    table[..INODE_SIZE].copy_from_slice(&root.encode()?);
    dev.write_block(sb.inode_table_start, &table)?;
    dev.sync()?;

    sb.sb_seq = 0; // write_superblock_mirror increments it to 1
    write_superblock_mirror(dev, &mut sb)?;
    Ok(sb)
}

#[cfg(test)]
mod tests {
    use super::*;
    use mgfs_core::bitmap::load_bitmaps;
    use mgfs_core::superblock::{geometry_for_size, load_and_select_superblock};
    use mgfs_core::MemBlockDevice;

    #[test]
    fn mkfs_over_garbage_loads_back() {
        let dev = MemBlockDevice::new(2048).unwrap();
        for block in 0..2048 {
            dev.write_block(block, &[0xFF; BLOCK_SIZE]).unwrap();
        }
        let sb = geometry_for_size(2048, 1024, 512, [7; 16]).unwrap();
        mkfs(&dev, sb, 1000, 1000, 5).unwrap();

        let status = load_and_select_superblock(&dev).unwrap();
        let sb = status.superblock;
        assert_eq!(status.mirror_to_repair, None);
        assert_eq!((sb.sb_seq, sb.journal_seq, sb.journal_tail), (1, 0, 0));
        assert_eq!((sb.free_blocks, sb.free_inodes), (sb.data_blocks, 511));

        let mut buf = [0u8; BLOCK_SIZE];
        for block in sb.journal_start..sb.journal_start + sb.journal_blocks {
            dev.read_block(block, &mut buf).unwrap();
            assert_eq!(buf, [0; BLOCK_SIZE]);
        }

        let bitmaps = load_bitmaps(
            &dev,
            sb.block_bitmap_start,
            sb.block_bitmap_blocks,
            sb.data_start,
            sb.total_blocks,
        )
        .unwrap();
        assert!(!bitmaps[0].is_allocated(sb.data_start));

        dev.read_block(sb.inode_bitmap_start, &mut buf).unwrap();
        assert_eq!(&buf, InodeBitmap::new(512, 1).encode().as_bytes());
        assert_eq!(buf[0] & 0b11, 0b01); // inode 1 used, inode 2 free

        dev.read_block(sb.inode_table_start, &mut buf).unwrap();
        let root = Inode::decode(buf[..INODE_SIZE].try_into().unwrap()).unwrap();
        assert_eq!((root.mode, root.uid, root.nlink, root.size), (0o040755, 1000, 1, 0));
    }
}
