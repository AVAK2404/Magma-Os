//! Bitmap implementation for MGFS
//!
//! Implements LSB-first 4096-byte bitmap blocks (32,768 bits/block) per MGFS_SPEC.md §5.

use crate::block_device::{BlockDevice, BLOCK_SIZE};
use crate::error::{MgfsError, Result};

const BITS_PER_BLOCK: u64 = 32768;

/// Raw bitmap data stored in a single block (4096 bytes)
#[repr(transparent)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BitmapBlock([u8; BLOCK_SIZE]);

impl BitmapBlock {
    /// Create a new zeroed bitmap block (all bits = 0 = free)
    pub fn new() -> Self {
        Self([0u8; BLOCK_SIZE])
    }

    /// Check if bit at position is set (1 = allocated, 0 = free)
    /// Bit positions are physical block numbers, not offset from data_start.
    pub fn is_allocated(&self, bit: u64) -> bool {
        if bit >= BITS_PER_BLOCK {
            return false;
        }
        let byte_idx = (bit >> 3) as usize;
        let bit_idx = bit & 7;
        (self.0[byte_idx] & (1 << bit_idx as u8)) != 0
    }

    /// Set bit at position to 1 (allocated)
    pub fn set_allocated(&mut self, bit: u64) {
        if bit >= BITS_PER_BLOCK {
            return;
        }
        let byte_idx = (bit >> 3) as usize;
        let bit_idx = bit & 7;
        self.0[byte_idx] |= 1 << bit_idx as u8;
    }

    /// Clear bit at position to 0 (free)
    pub fn clear_allocated(&mut self, bit: u64) {
        if bit >= BITS_PER_BLOCK {
            return;
        }
        let byte_idx = (bit >> 3) as usize;
        let bit_idx = bit & 7;
        self.0[byte_idx] &= !(1 << bit_idx as u8);
    }

    /// Check if entire block is all zeros (all free)
    pub fn is_all_zeros(&self) -> bool {
        self.0.iter().all(|&b| b == 0)
    }

    /// Check if entire block is all ones (all allocated)
    pub fn is_all_ones(&self) -> bool {
        self.0.iter().all(|&b| b == 0xFF)
    }

    /// Encode as bytes
    pub fn as_bytes(&self) -> &[u8; BLOCK_SIZE] {
        &self.0
    }

    /// Decode from bytes
    fn from_bytes(bytes: [u8; BLOCK_SIZE]) -> Self {
        Self(bytes)
    }

    /// Find first free run of at least `min_len` consecutive clear bits (0 = free).
    /// Scans linearly from `start_bit` without wraparound across block boundary.
    /// Bit positions are physical block numbers.
    /// Returns (start_bit, run_length) or None if not found.
    /// Never wraps from bit 32767 to bit 0 as one contiguous run.
    pub fn find_free_run(&self, start_bit: u64, min_len: u64) -> Option<(u64, u64)> {
        if start_bit >= BITS_PER_BLOCK {
            return None;
        }
        if min_len == 0 {
            return Some((start_bit, 0));
        }

        let mut run_start: Option<u64> = None;
        let mut run_len: u64 = 0;

        // Scan from start_bit to end of block, no wraparound
        for i in start_bit..BITS_PER_BLOCK {
            if !self.is_allocated(i) {
                if run_start.is_none() {
                    run_start = Some(i);
                }
                run_len += 1;
                if run_len >= min_len {
                    return Some((run_start.unwrap(), run_len));
                }
            } else {
                run_start = None;
                run_len = 0;
            }
        }

        None
    }

    /// Find the longest free run starting from or after start_bit.
    /// Returns (start_bit, run_length) or None.
    pub fn find_longest_free_run(&self, start_bit: u64) -> Option<(u64, u64)> {
        if start_bit >= BITS_PER_BLOCK {
            return None;
        }

        let mut run_start: Option<u64> = None;
        let mut run_len: u64 = 0;
        let mut best_start: Option<u64> = None;
        let mut best_len: u64 = 0;

        for i in start_bit..BITS_PER_BLOCK {
            if !self.is_allocated(i) {
                if run_start.is_none() {
                    run_start = Some(i);
                }
                run_len += 1;
                if run_len > best_len {
                    best_len = run_len;
                    best_start = run_start;
                }
            } else {
                if run_len > best_len {
                    best_len = run_len;
                    best_start = run_start;
                }
                run_start = None;
                run_len = 0;
            }
        }

        // Check the final run
        if run_len > best_len {
            best_len = run_len;
            best_start = run_start;
        }

        best_start.map(|s| (s, best_len))
    }
}

impl Default for BitmapBlock {
    fn default() -> Self {
        Self::new()
    }
}

/// Block allocator. Bit index == physical block number, across all bitmap blocks.
pub struct BlockAllocator {
    total_blocks: u64,
    data_start: u64,
    block_bitmap_blocks: u64,
    reserved_blocks: std::collections::HashSet<u64>,
    pending_free: std::collections::HashSet<u64>,
    dirty: std::collections::BTreeSet<usize>,
}

fn bit_set(bitmaps: &[BitmapBlock], bit: u64) -> bool {
    bitmaps[(bit / BITS_PER_BLOCK) as usize].is_allocated(bit % BITS_PER_BLOCK)
}

impl BlockAllocator {
    pub fn new(total_blocks: u64, data_start: u64, block_bitmap_blocks: u64) -> Self {
        Self {
            total_blocks,
            data_start,
            block_bitmap_blocks,
            reserved_blocks: Default::default(),
            pending_free: Default::default(),
            dirty: Default::default(),
        }
    }

    fn check_coverage(&self, bitmaps: &[BitmapBlock]) -> Result<()> {
        let len = bitmaps.len() as u64;
        if len < self.block_bitmap_blocks || self.total_blocks > len.saturating_mul(BITS_PER_BLOCK) {
            return Err(MgfsError::InvalidInput);
        }
        Ok(())
    }

    /// End of `start..start + len`, if it lies inside the data region.
    fn data_range_end(&self, start: u64, len: u64) -> Result<u64> {
        match start.checked_add(len) {
            Some(end) if len > 0 && start >= self.data_start && end <= self.total_blocks => Ok(end),
            _ => Err(MgfsError::InvalidInput),
        }
    }

    fn is_free(&self, bit: u64, bitmaps: &[BitmapBlock]) -> bool {
        !bit_set(bitmaps, bit)
            && !self.reserved_blocks.contains(&bit)
            && !self.pending_free.contains(&bit)
    }

    /// First run of `len` free blocks starting at or after `from`.
    fn find_run(&self, from: u64, len: u64, bitmaps: &[BitmapBlock]) -> Option<u64> {
        let mut run = 0;
        for bit in from..self.total_blocks {
            run = if self.is_free(bit, bitmaps) { run + 1 } else { 0 };
            if run == len {
                return Some(bit + 1 - len);
            }
        }
        None
    }

    fn set_bit(&mut self, bit: u64, used: bool, bitmaps: &mut [BitmapBlock]) {
        let idx = (bit / BITS_PER_BLOCK) as usize;
        if used {
            bitmaps[idx].set_allocated(bit % BITS_PER_BLOCK);
        } else {
            bitmaps[idx].clear_allocated(bit % BITS_PER_BLOCK);
        }
        self.dirty.insert(idx);
    }

    /// Allocate exactly `min_blocks` contiguous blocks, preferring `hint_phys`.
    pub fn alloc_run(
        &mut self,
        min_blocks: u64,
        max_blocks: u64,
        hint_phys: u64,
        bitmaps: &mut [BitmapBlock],
    ) -> Result<u64> {
        if min_blocks == 0 || min_blocks > max_blocks {
            return Err(MgfsError::InvalidInput);
        }
        self.check_coverage(bitmaps)?;

        let hinted = if hint_phys >= self.data_start && hint_phys < self.total_blocks {
            self.find_run(hint_phys, min_blocks, bitmaps)
        } else {
            None
        };
        let start = hinted
            .or_else(|| self.find_run(self.data_start, min_blocks, bitmaps))
            .ok_or(MgfsError::NoSpace)?;

        for bit in start..start + min_blocks {
            self.set_bit(bit, true, bitmaps);
        }
        Ok(start)
    }

    /// Reserve exactly `min_blocks` at `hint_phys` without touching the bitmap.
    pub fn reserve(
        &mut self,
        min_blocks: u64,
        max_blocks: u64,
        hint_phys: u64,
        bitmaps: &[BitmapBlock],
    ) -> Result<u64> {
        if min_blocks > max_blocks {
            return Err(MgfsError::InvalidInput);
        }
        self.check_coverage(bitmaps)?;
        let end = self.data_range_end(hint_phys, min_blocks)?;
        if !(hint_phys..end).all(|b| self.is_free(b, bitmaps)) {
            return Err(MgfsError::NoSpace);
        }
        self.reserved_blocks.extend(hint_phys..end);
        Ok(hint_phys)
    }

    /// Turn a reservation into an allocation. All or nothing.
    pub fn commit_reserved(
        &mut self,
        phys_block: u64,
        len: u64,
        bitmaps: &mut [BitmapBlock],
    ) -> Result<()> {
        self.check_coverage(bitmaps)?;
        let end = self.data_range_end(phys_block, len)?;
        if !(phys_block..end).all(|b| self.reserved_blocks.contains(&b) && !bit_set(bitmaps, b)) {
            return Err(MgfsError::InvalidInput);
        }
        for bit in phys_block..end {
            self.set_bit(bit, true, bitmaps);
            self.reserved_blocks.remove(&bit);
        }
        Ok(())
    }

    /// Drop the reservation on one block.
    pub fn release_reserved(&mut self, phys_block: u64) -> Result<()> {
        if !self.reserved_blocks.remove(&phys_block) {
            return Err(MgfsError::InvalidInput);
        }
        Ok(())
    }

    /// Free a block; it cannot be reused until `flush_pending_free`.
    pub fn free_deferred(&mut self, phys_block: u64, bitmaps: &mut [BitmapBlock]) -> Result<()> {
        self.check_coverage(bitmaps)?;
        self.data_range_end(phys_block, 1)?;
        if self.pending_free.contains(&phys_block) || !bit_set(bitmaps, phys_block) {
            return Err(MgfsError::InvalidInput);
        }
        self.set_bit(phys_block, false, bitmaps);
        self.pending_free.insert(phys_block);
        Ok(())
    }

    pub fn flush_pending_free(&mut self) {
        self.pending_free.clear();
    }

    /// Dirty bitmap block indices, sorted. Clears the set.
    pub fn take_dirty(&mut self) -> Vec<usize> {
        std::mem::take(&mut self.dirty).into_iter().collect()
    }
}

/// Inode bitmap for tracking allocated inodes (1-based)
pub struct InodeBitmap {
    data: BitmapBlock,
    reserved_ino: u64,
    total_inos: u64,
}

impl InodeBitmap {
    /// Create a new inode bitmap
    pub fn new(total_inos: u64, inode_bitmap_blocks: u64) -> Self {
        let mut data = BitmapBlock::new();
        // Set padding bits [inode_count, inode_bitmap_blocks * 32768) to 1 (allocated)
        Self::set_padding_bits(&mut data, total_inos, inode_bitmap_blocks);
        // Mark reserved bits: bit 0 = inode 1 = ROOT_INO, always allocated
        data.set_allocated(0);
        Self {
            data,
            reserved_ino: 1,
            total_inos,
        }
    }

    /// Set padding bits [inode_count, inode_bitmap_blocks * 32768) to 1 (allocated)
    fn set_padding_bits(data: &mut BitmapBlock, total_inos: u64, inode_bitmap_blocks: u64) {
        let padding_start = total_inos as u64;
        let padding_end = inode_bitmap_blocks * BITS_PER_BLOCK;

        // Only set padding bits if they exist within the block
        if padding_start < BITS_PER_BLOCK && padding_end > padding_start {
            for bit in padding_start..padding_end.min(BITS_PER_BLOCK) {
                data.set_allocated(bit);
            }
        }
    }

    /// Check if inode number is allocated (1-based)
    pub fn is_allocated(&self, ino: u64) -> bool {
        if ino == 0 || ino > self.total_inos {
            return false;
        }
        self.data.is_allocated(ino - 1)
    }

    /// Allocate an inode
    ///
    /// Rejects ino > total_inos without panicking.
    pub fn alloc_ino(&mut self, ino: u64) -> Result<()> {
        if ino == 0 {
            return Err(MgfsError::InvalidInput);
        }

        if ino == self.reserved_ino {
            return Err(MgfsError::InvalidInput); // root is always allocated
        }

        if ino > self.total_inos {
            return Err(MgfsError::InvalidInput); // ino exceeds total, no panic
        }

        if self.is_allocated(ino) {
            return Err(MgfsError::AlreadyExists); // Double allocate
        }

        self.data.set_allocated(ino - 1);
        Ok(())
    }

    /// Free an inode
    ///
    /// Rejects ino > total_inos without panicking.
    pub fn free_ino(&mut self, ino: u64) -> Result<()> {
        if ino == 0 {
            return Err(MgfsError::InvalidInput);
        }

        if ino == self.reserved_ino {
            return Err(MgfsError::InvalidInput); // Can't free ROOT_INO
        }

        if ino > self.total_inos {
            return Err(MgfsError::InvalidInput); // ino exceeds total, no panic
        }

        if !self.is_allocated(ino) {
            return Err(MgfsError::InvalidInput); // Double free / unallocated
        }

        self.data.clear_allocated(ino - 1);
        Ok(())
    }

    /// Format from device data
    pub fn load(data: &BitmapBlock, total_inos: u64, inode_bitmap_blocks: u64) -> Result<Self> {
        // Verify reserved bits (ROOT_INO must be set, padding must be 1)
        // bit 0 must be set (ROOT_INO = 1)
        if !data.is_allocated(0) {
            return Err(MgfsError::Corrupt);
        }

        // Verify padding bits [inode_count, inode_bitmap_blocks * 32768) are set to 1
        // v1 limit: the inode bitmap is a single block.
        if inode_bitmap_blocks != 1 || total_inos > BITS_PER_BLOCK {
            return Err(MgfsError::InvalidInput);
        }
        Self::validate_padding_bits(data, total_inos)?;

        let mut bitmap = Self::new(total_inos, inode_bitmap_blocks);
        bitmap.data = *data;
        bitmap.total_inos = total_inos;
        Ok(bitmap)
    }

    /// Every bit from `total_inos` to the end of the block must be 1.
    fn validate_padding_bits(data: &BitmapBlock, total_inos: u64) -> Result<()> {
        if (total_inos..BITS_PER_BLOCK).any(|bit| !data.is_allocated(bit)) {
            return Err(MgfsError::Corrupt);
        }
        Ok(())
    }

    /// Encode to device format
    pub fn encode(&self) -> BitmapBlock {
        self.data
    }
}

/// Format bitmap blocks for a new filesystem.
///
/// Per MGFS_SPEC.md §5, the block bitmap tracks data blocks starting at physical block 0.
/// For a new filesystem:
/// - Bits [0, data_start) MUST be 1 (metadata: superblocks, journal, bitmaps, inode table)
/// - Bits [data_start, total_blocks) MUST be 0 (data blocks are free)
/// - Padding bits [total_blocks, block_bitmap_blocks * 32768) MUST be 1
///
/// Note: The actual data_start value determines which bits are metadata vs data.
/// Since we're creating a new filesystem, data_start is determined by the superblock geometry.
pub fn format_bitmaps(
    data_start: u64,
    total_blocks: u64,
    block_bitmap_blocks: u64,
) -> Vec<BitmapBlock> {
    // Create bitmap blocks
    let mut bitmaps = vec![BitmapBlock::new(); block_bitmap_blocks as usize];

    for (block_idx, bitmap) in bitmaps.iter_mut().enumerate() {
        let block_base_bit = (block_idx as u64) * BITS_PER_BLOCK;

        for bit in 0u64..BITS_PER_BLOCK {
            let physical_block = block_base_bit.saturating_add(bit);

            if physical_block < data_start {
                // Bits [0, data_start) are metadata - MUST be 1
                bitmap.set_allocated(bit);
            } else if physical_block >= total_blocks {
                // Padding bits [total_blocks, block_bitmap_blocks * 32768) MUST be 1
                bitmap.set_allocated(bit);
            } else {
                // Bits [data_start, total_blocks) are data blocks - MUST be 0 (free)
                // Don't set - they remain 0
            }
        }
    }

    bitmaps
}

/// Read the block bitmap and check that metadata and padding bits are set.
pub fn load_bitmaps<D: BlockDevice>(
    dev: &D,
    block_bitmap_start: u64,
    block_bitmap_blocks: u64,
    data_start: u64,
    total_blocks: u64,
) -> Result<Vec<BitmapBlock>> {
    let bits = block_bitmap_blocks
        .checked_mul(BITS_PER_BLOCK)
        .ok_or(MgfsError::InvalidInput)?;
    if block_bitmap_blocks == 0 || data_start > total_blocks || total_blocks > bits {
        return Err(MgfsError::InvalidInput);
    }

    let mut bitmaps = Vec::new();
    for i in 0..block_bitmap_blocks {
        let block = block_bitmap_start
            .checked_add(i)
            .ok_or(MgfsError::InvalidInput)?;
        let mut buf = [0u8; BLOCK_SIZE];
        dev.read_block(block, &mut buf)?;
        bitmaps.push(BitmapBlock::from_bytes(buf));
    }

    if (0..data_start).chain(total_blocks..bits).any(|b| !bit_set(&bitmaps, b)) {
        return Err(MgfsError::Corrupt);
    }
    Ok(bitmaps)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::block_device::MemBlockDevice;

    const T: u64 = 40000;
    const D: u64 = 1024;

    fn setup() -> (BlockAllocator, Vec<BitmapBlock>) {
        (BlockAllocator::new(T, D, 2), format_bitmaps(D, T, 2))
    }

    fn fill(bm: &mut [BitmapBlock], from: u64, to: u64) {
        for b in from..to {
            bm[(b / BITS_PER_BLOCK) as usize].set_allocated(b % BITS_PER_BLOCK);
        }
    }

    #[test]
    fn find_free_run_no_wraparound() {
        let mut b = BitmapBlock::new();
        for i in 5..32765 {
            b.set_allocated(i);
        }
        assert_eq!(b.find_free_run(32765, 5), None);
    }

    #[test]
    fn second_bitmap_block() {
        let (mut a, mut bm) = setup();
        assert_eq!(a.alloc_run(1, 1, 35000, &mut bm).unwrap(), 35000);
        assert!(bit_set(&bm, 35000));
        assert_eq!(a.take_dirty(), vec![1]);
        assert!(a.take_dirty().is_empty());
        fill(&mut bm, D, 32768);
        assert_eq!(a.alloc_run(1, 1, 0, &mut bm).unwrap(), 32768);
    }

    #[test]
    fn hint_out_of_range_falls_through() {
        let (mut a, mut bm) = setup();
        assert_eq!(a.alloc_run(1, 1, T + 50, &mut bm).unwrap(), D);
    }

    #[test]
    fn full_scan_finds_slot_below_hint_and_last_block() {
        let (mut a, mut bm) = setup();
        fill(&mut bm, D + 1, T);
        assert_eq!(a.alloc_run(1, 1, 2000, &mut bm).unwrap(), D);
        let (mut a, mut bm) = setup();
        fill(&mut bm, D, T - 1);
        assert_eq!(a.alloc_run(1, 1, D, &mut bm).unwrap(), T - 1);
        assert!(matches!(a.alloc_run(1, 1, D, &mut bm), Err(MgfsError::NoSpace)));
    }

    #[test]
    fn freed_block_waits_for_flush() {
        let (mut a, mut bm) = setup();
        let p = a.alloc_run(1, 1, D, &mut bm).unwrap();
        a.free_deferred(p, &mut bm).unwrap();
        assert!(a.free_deferred(p, &mut bm).is_err());
        assert_ne!(a.alloc_run(1, 1, p, &mut bm).unwrap(), p);
        a.flush_pending_free();
        assert_eq!(a.alloc_run(1, 1, p, &mut bm).unwrap(), p);
    }

    #[test]
    fn free_rejects_outside_data_region() {
        let (mut a, mut bm) = setup();
        for p in [0, D - 1, T, u64::MAX] {
            assert!(a.free_deferred(p, &mut bm).is_err());
        }
    }

    #[test]
    fn reserve_and_commit() {
        let (mut a, mut bm) = setup();
        a.reserve(2, 2, D, &bm).unwrap();
        assert!(a.reserve(1, 1, D, &bm).is_err());
        assert!(a.commit_reserved(D, 3, &mut bm).is_err());
        assert!(a.commit_reserved(D, 0, &mut bm).is_err());
        assert!(!bit_set(&bm, D) && a.take_dirty().is_empty());
        assert_eq!(a.alloc_run(1, 1, D, &mut bm).unwrap(), D + 2);
        a.commit_reserved(D, 2, &mut bm).unwrap();
        assert!(bit_set(&bm, D) && bit_set(&bm, D + 1));
        assert!(a.release_reserved(D).is_err());
    }

    #[test]
    fn reserve_rejects_metadata_and_overflow() {
        let (mut a, bm) = setup();
        assert!(a.reserve(1, 1, 0, &bm).is_err());
        assert!(a.reserve(2, 2, T - 1, &bm).is_err());
        assert!(a.reserve(u64::MAX, u64::MAX, D, &bm).is_err());
    }

    #[test]
    fn load_validates_metadata_and_padding() {
        let dev = MemBlockDevice::new(16).unwrap();
        let good = format_bitmaps(D, T, 2);
        dev.write_block(3, good[0].as_bytes()).unwrap();
        dev.write_block(4, good[1].as_bytes()).unwrap();
        assert_eq!(load_bitmaps(&dev, 3, 2, D, T).unwrap(), good);
        for (idx, bit) in [(0, 5), (1, T - BITS_PER_BLOCK)] {
            let mut bad = good[idx];
            bad.clear_allocated(bit);
            dev.write_block(3 + idx as u64, bad.as_bytes()).unwrap();
            assert!(matches!(load_bitmaps(&dev, 3, 2, D, T), Err(MgfsError::Corrupt)));
            dev.write_block(3 + idx as u64, good[idx].as_bytes()).unwrap();
        }
    }

    #[test]
    fn inode_bitmap_padding_and_root() {
        let good = InodeBitmap::new(100, 1).encode();
        assert!(InodeBitmap::load(&good, 100, 1).is_ok());
        for bit in [0, 100, 32767] {
            let mut bad = good;
            bad.clear_allocated(bit);
            assert!(InodeBitmap::load(&bad, 100, 1).is_err());
        }
        assert!(InodeBitmap::load(&good, 100, 2).is_err());
        let mut b = InodeBitmap::new(100, 1);
        assert!(b.alloc_ino(1).is_err() && b.alloc_ino(101).is_err() && b.alloc_ino(0).is_err());
        b.alloc_ino(2).unwrap();
        assert!(b.alloc_ino(2).is_err());
        b.free_ino(2).unwrap();
        assert!(b.free_ino(2).is_err() && b.free_ino(1).is_err());
    }
}
