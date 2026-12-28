//! Read-only consistency check (MGFS_SPEC.md §18). Never writes to the device.

use std::collections::{BTreeMap, HashSet};

use mgfs_core::block_device::BlockDevice;
use mgfs_core::dir::mode_to_file_type;
use mgfs_core::extent::{validate_against_leaf, Extent, ExtentRoot, MgexBlock};
use mgfs_core::inode::{Inode, INODE_SIZE};
use mgfs_core::superblock::{load_and_select_superblock, Superblock};
use mgfs_core::wal::scan_next_committed_tx;
use mgfs_core::{Result, BLOCK_SIZE};

const BITS: u64 = BLOCK_SIZE as u64 * 8;
const S_IFMT: u32 = 0o170000;
const S_IFDIR: u32 = 0o040000;

struct Checker<'a, D: BlockDevice> {
    dev: &'a D,
    sb: Superblock,
    /// Data blocks claimed by some inode.
    claimed: Vec<bool>,
    problems: Vec<String>,
}

fn read<D: BlockDevice>(dev: &D, block: u64) -> Result<[u8; BLOCK_SIZE]> {
    let mut buf = [0u8; BLOCK_SIZE];
    dev.read_block(block, &mut buf)?;
    Ok(buf)
}

fn bit(map: &[u8], index: u64) -> bool {
    map[(index / 8) as usize] & (1 << (index % 8)) != 0
}

impl<D: BlockDevice> Checker<'_, D> {
    fn report(&mut self, problem: String) {
        self.problems.push(problem);
    }

    fn claim(&mut self, ino: u64, block: u64) {
        if block < self.sb.data_start || block >= self.sb.total_blocks {
            self.report(format!("inode {ino}: block {block} is outside the data area"));
        } else if std::mem::replace(&mut self.claimed[block as usize], true) {
            self.report(format!("inode {ino}: block {block} is used twice"));
        }
    }

    /// Check an inode's extents, claim its blocks and return the usable extents.
    fn extents(&mut self, ino: u64, inode: &Inode) -> Result<Vec<Extent>> {
        let (start, total) = (self.sb.data_start, self.sb.total_blocks);
        let mut all = Vec::new();
        for slot in inode.payload.chunks(16).take(inode.extent_count as usize) {
            if inode.extent_depth == 0 {
                all.push(Extent::decode(slot)?);
                continue;
            }
            let root = ExtentRoot::decode(slot)?;
            if root.phys_block < start || root.phys_block >= total {
                self.report(format!("inode {ino}: bad MGEX pointer {}", root.phys_block));
                continue;
            }
            self.claim(ino, root.phys_block);
            match MgexBlock::decode(&read(self.dev, root.phys_block)?) {
                Ok(leaf) if (1..=255).contains(&leaf.entry_count) => {
                    if validate_against_leaf(&root, &leaf, start, total).is_err() {
                        self.report(format!("inode {ino}: MGEX block does not match its root"));
                    }
                    all.extend_from_slice(&leaf.entries[..leaf.entry_count as usize]);
                }
                _ => self.report(format!("inode {ino}: corrupt MGEX block")),
            }
        }
        if inode.extent_depth == 1 && all.len() < 5 {
            self.report(format!("inode {ino}: extent tree with fewer than 5 extents"));
        }

        let mut end = 0u64;
        let mut usable = Vec::new();
        for e in all {
            let logical = e.logical_block as u64;
            let logical_end = logical + e.block_count as u64;
            let in_range = e.phys_block >= start
                && e.phys_block
                    .checked_add(e.block_count as u64)
                    .is_some_and(|last| last <= total);
            if e.block_count == 0 || logical_end > u32::MAX as u64 || logical < end || !in_range {
                self.report(format!("inode {ino}: invalid or overlapping extent"));
                continue;
            }
            end = logical_end;
            for block in e.phys_block..e.phys_block + e.block_count as u64 {
                self.claim(ino, block);
            }
            usable.push(e);
        }
        Ok(usable)
    }

    /// Check one directory block and append its live entries.
    fn dir_block(
        &mut self,
        dir: u64,
        buf: &[u8; BLOCK_SIZE],
        names: &mut HashSet<Vec<u8>>,
        entries: &mut Vec<(u64, u8)>,
    ) {
        let mut offset = 0;
        while offset < BLOCK_SIZE {
            if BLOCK_SIZE - offset < 12 {
                return self.report(format!("directory {dir}: truncated record"));
            }
            let head = &buf[offset..offset + 12];
            let ino = u64::from_le_bytes(head[..8].try_into().unwrap());
            let len = u16::from_le_bytes([head[8], head[9]]) as usize;
            let (name_len, file_type) = (head[10] as usize, head[11]);
            if len % 4 != 0 || len < 12 + name_len || len < 12 || offset + len > BLOCK_SIZE {
                return self.report(format!("directory {dir}: bad record length at {offset}"));
            }
            let name = &buf[offset + 12..offset + 12 + name_len];
            if buf[offset + 12 + name_len..offset + len].iter().any(|&b| b != 0) {
                self.report(format!("directory {dir}: non-zero padding at {offset}"));
            }
            if ino != 0 {
                if name.is_empty()
                    || name == b"."
                    || name == b".."
                    || name.iter().any(|&b| b == 0 || b == b'/')
                {
                    self.report(format!("directory {dir}: invalid name at {offset}"));
                }
                if !names.insert(name.to_vec()) {
                    self.report(format!("directory {dir}: duplicate name at {offset}"));
                }
                entries.push((ino, file_type));
            }
            offset += len;
        }
    }

    fn run(&mut self) -> Result<()> {
        let sb = self.sb;
        let inode_count = sb.inode_table_blocks * 32;

        let pending = scan_next_committed_tx(
            self.dev,
            sb.journal_start,
            sb.journal_blocks,
            sb.journal_tail,
            sb.journal_seq,
            sb.total_blocks,
        )?;
        if pending.is_some() {
            self.report("journal holds a committed change that has not been replayed".into());
        }

        let inode_map = read(self.dev, sb.inode_bitmap_start)?;
        // Live inodes and their extents.
        let mut live: BTreeMap<u64, (Inode, Vec<Extent>)> = BTreeMap::new();
        let mut table = [0u8; BLOCK_SIZE];
        for ino in 1..=inode_count {
            let (block, offset) = Inode::inode_location(sb.inode_table_start, ino, inode_count)?;
            if offset == 0 {
                table = read(self.dev, block)?;
            }
            let used = bit(&inode_map, ino - 1);
            let raw: &[u8; INODE_SIZE] = table[offset..offset + INODE_SIZE].try_into().unwrap();
            let Ok(inode) = Inode::decode(raw) else {
                self.report(format!("inode {ino}: corrupt"));
                continue;
            };
            if used != (inode.mode != 0) {
                self.report(format!("inode {ino}: inode bitmap disagrees with the inode table"));
            }
            if inode.mode == 0 {
                if inode.nlink != 0
                    || inode.size != 0
                    || inode.flags != 0
                    || inode.extent_count != 0
                    || inode.payload != [0; 64]
                {
                    self.report(format!("inode {ino}: free slot is not clean"));
                }
                continue;
            }
            if inode.nlink == 0 {
                self.report(format!("inode {ino}: orphan (no name points to it)"));
            }
            let extents = self.extents(ino, &inode)?;
            live.insert(ino, (inode, extents));
        }
        for index in inode_count..BITS {
            if !bit(&inode_map, index) {
                self.report("inode bitmap padding is not set".into());
                break;
            }
        }

        // Walk the tree from the root. Each inode may be reached exactly once.
        let mut seen = HashSet::from([1u64]);
        let mut queue = vec![1u64];
        if live.get(&1).is_none_or(|(root, _)| root.mode & S_IFMT != S_IFDIR) {
            self.report("root directory is missing".into());
            queue.clear();
        }
        while let Some(dir) = queue.pop() {
            let (size, extents) = (live[&dir].0.size, live[&dir].1.clone());
            let mapped: u64 = extents.iter().map(|e| e.block_count as u64).sum();
            let blocks = size / BLOCK_SIZE as u64;
            if mapped < blocks {
                self.report(format!("directory {dir}: has a hole"));
            }
            let mut names = HashSet::new();
            let mut entries = Vec::new();
            for e in &extents {
                for i in 0..e.block_count as u64 {
                    if e.logical_block as u64 + i < blocks {
                        let buf = read(self.dev, e.phys_block + i)?;
                        self.dir_block(dir, &buf, &mut names, &mut entries);
                    }
                }
            }
            for (ino, file_type) in entries {
                let Some(mode) = live.get(&ino).map(|(inode, _)| inode.mode) else {
                    self.report(format!("directory {dir}: entry points to unused inode {ino}"));
                    continue;
                };
                if mode_to_file_type(mode).ok() != Some(file_type) {
                    self.report(format!("directory {dir}: wrong file type for inode {ino}"));
                }
                if !seen.insert(ino) {
                    self.report(format!("inode {ino}: has two names or forms a loop"));
                } else if mode & S_IFMT == S_IFDIR {
                    queue.push(ino);
                }
            }
        }
        for (&ino, (inode, _)) in &live {
            if inode.nlink == 1 && !seen.contains(&ino) {
                self.report(format!("inode {ino}: unreachable from the root directory"));
            }
        }

        // Block bitmap and counters.
        let mut block_map = Vec::new();
        for i in 0..sb.block_bitmap_blocks {
            block_map.extend_from_slice(&read(self.dev, sb.block_bitmap_start + i)?);
        }
        let (mut wrong, mut free_blocks) = (0u64, 0u64);
        for index in 0..sb.block_bitmap_blocks * BITS {
            let expected = index < sb.data_start
                || index >= sb.total_blocks
                || self.claimed[index as usize];
            let actual = bit(&block_map, index);
            wrong += u64::from(expected != actual);
            free_blocks += u64::from(!actual && index < sb.total_blocks);
        }
        if wrong != 0 {
            self.report(format!("block bitmap: {wrong} bits are wrong"));
        }
        if free_blocks != sb.free_blocks {
            self.report(format!(
                "superblock says {} free blocks, bitmap has {free_blocks}",
                sb.free_blocks
            ));
        }
        let free_inodes = (0..inode_count).filter(|&i| !bit(&inode_map, i)).count() as u64;
        if free_inodes != sb.free_inodes {
            self.report(format!(
                "superblock says {} free inodes, bitmap has {free_inodes}",
                sb.free_inodes
            ));
        }
        Ok(())
    }
}

/// Return every inconsistency found; an empty list means the volume is clean.
/// `Err` means the volume could not be checked at all.
pub fn fsck<D: BlockDevice>(dev: &D) -> Result<Vec<String>> {
    let status = load_and_select_superblock(dev)?;
    let sb = status.superblock;
    sb.validate(dev.block_count())?;
    let mut checker = Checker {
        dev,
        sb,
        claimed: vec![false; sb.total_blocks as usize],
        problems: Vec::new(),
    };
    if let Some(mirror) = status.mirror_to_repair {
        checker.report(format!("superblock copy in block {mirror} is stale or corrupt"));
    }
    checker.run()?;
    Ok(checker.problems)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mkfs;
    use mgfs_core::checksum::crc32c;
    use mgfs_core::dir::{init_empty_dir_block, insert_in_block};
    use mgfs_core::superblock::{geometry_for_size, write_superblock_mirror};
    use mgfs_core::MemBlockDevice;

    fn put<D: BlockDevice>(dev: &D, block: u64, at: usize, bytes: &[u8]) {
        let mut buf = read(dev, block).unwrap();
        buf[at..at + bytes.len()].copy_from_slice(bytes);
        dev.write_block(block, &buf).unwrap();
    }

    /// Root directory holding one file ("f", inode 2) with one data block.
    fn volume() -> (MemBlockDevice, Superblock) {
        let dev = MemBlockDevice::new(2048).unwrap();
        let sb = geometry_for_size(2048, 512, 64, [1; 16]).unwrap();
        let mut sb = mkfs(&dev, sb, 0, 0, 1).unwrap();
        let (dir_block, file_block) = (sb.data_start, sb.data_start + 1);

        let mut root = Inode::new_virgin();
        (root.mode, root.nlink, root.generation) = (0o040755, 1, 1);
        (root.size, root.extent_count) = (4096, 1);
        let extent = Extent { logical_block: 0, block_count: 1, phys_block: dir_block };
        root.payload[..16].copy_from_slice(&extent.encode());
        let mut file = root;
        (file.mode, file.size) = (0o100644, 10);
        let extent = Extent { phys_block: file_block, ..extent };
        file.payload[..16].copy_from_slice(&extent.encode());
        put(&dev, sb.inode_table_start, 0, &root.encode().unwrap());
        put(&dev, sb.inode_table_start, INODE_SIZE, &file.encode().unwrap());

        let mut dir = [0u8; BLOCK_SIZE];
        init_empty_dir_block(&mut dir);
        insert_in_block(&mut dir, 2, b"f", mode_to_file_type(file.mode).unwrap()).unwrap();
        dev.write_block(dir_block, &dir).unwrap();

        put(&dev, sb.inode_bitmap_start, 0, &[0b11]);
        let byte = read(&dev, sb.block_bitmap_start).unwrap()[(dir_block / 8) as usize]
            | 1 << (dir_block % 8)
            | 1 << (file_block % 8);
        assert_eq!(dir_block / 8, file_block / 8);
        put(&dev, sb.block_bitmap_start, (dir_block / 8) as usize, &[byte]);
        sb.free_blocks -= 2;
        sb.free_inodes -= 1;
        write_superblock_mirror(&dev, &mut sb).unwrap();
        (dev, sb)
    }

    fn finds(dev: &MemBlockDevice, text: &str) {
        let problems = fsck(dev).unwrap();
        assert!(problems.iter().any(|p| p.contains(text)), "{text}: {problems:?}");
    }

    #[test]
    fn clean_volumes_pass() {
        let dev = MemBlockDevice::new(2048).unwrap();
        let sb = geometry_for_size(2048, 512, 64, [1; 16]).unwrap();
        mkfs(&dev, sb, 0, 0, 1).unwrap();
        assert_eq!(fsck(&dev).unwrap(), Vec::<String>::new());
        assert_eq!(fsck(&volume().0).unwrap(), Vec::<String>::new());
    }

    #[test]
    fn damage_is_reported() {
        let (dev, sb) = volume();
        put(&dev, 1, 0, b"junk");
        finds(&dev, "stale or corrupt");

        let (dev, sb2) = volume();
        put(&dev, sb2.block_bitmap_start, (sb2.data_start / 8) as usize + 4, &[1]);
        finds(&dev, "bits are wrong");
        finds(&dev, "free blocks");

        let (dev, _) = volume();
        put(&dev, sb.data_start, 0, &0u64.to_le_bytes());
        finds(&dev, "unreachable");

        let (dev, _) = volume();
        put(&dev, sb.data_start, 0, &9u64.to_le_bytes());
        finds(&dev, "unused inode 9");

        let (dev, _) = volume();
        put(&dev, sb.data_start, 0, &1u64.to_le_bytes());
        finds(&dev, "loop");

        // Two inodes sharing a block.
        let (dev, _) = volume();
        let table = read(&dev, sb.inode_table_start).unwrap();
        let mut file =
            Inode::decode(table[INODE_SIZE..2 * INODE_SIZE].try_into().unwrap()).unwrap();
        file.payload[8..16].copy_from_slice(&sb.data_start.to_le_bytes());
        put(&dev, sb.inode_table_start, INODE_SIZE, &file.encode().unwrap());
        finds(&dev, "used twice");

        // Impossible extent count with a valid checksum must not panic.
        let (dev, _) = volume();
        let mut raw: [u8; INODE_SIZE] = table[INODE_SIZE..2 * INODE_SIZE].try_into().unwrap();
        raw[0x38] = 200;
        let crc = crc32c(&raw[..0x7C]).to_le_bytes();
        raw[0x7C..].copy_from_slice(&crc);
        put(&dev, sb.inode_table_start, INODE_SIZE, &raw);
        finds(&dev, "inode 2: corrupt");
    }

    #[test]
    fn scribbled_metadata_never_panics() {
        let (_, sb) = volume();
        for block in [sb.inode_table_start, sb.data_start, sb.inode_bitmap_start] {
            for at in 0..300 {
                for value in [0, 1, 0x7F, 0xFF] {
                    let (dev, _) = volume();
                    put(&dev, block, at, &[value]);
                    let _ = fsck(&dev);
                }
            }
        }
    }
}
