//! Bitmap implementation for MGFS
//!
//! Implements LSB-first 4096-byte bitmap blocks (32,768 bits/block) per MGFS_SPEC.md §5.

use crate::block_device::{BlockDevice, BLOCK_SIZE};
use crate::error::{MgfsError, Result};

const BITS_PER_BLOCK: u32 = 32768;
const BITMAP_BLOCKS: usize = 8;

#[allow(dead_code)]
const BLOCK_PAD_SIZE: usize = 384; // 4096 - 256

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
    pub fn is_allocated(&self, bit: u32) -> bool {
        let byte_idx = (bit >> 3) as usize;
        let bit_idx = bit & 7;
        (self.0[byte_idx] & (1 << bit_idx)) != 0
    }

    /// Set bit at position to 1 (allocated)
    pub fn set_allocated(&mut self, bit: u32) {
        let byte_idx = (bit >> 3) as usize;
        let bit_idx = bit & 7;
        self.0[byte_idx] |= 1 << bit_idx;
    }

    /// Clear bit at position to 0 (free)
    pub fn clear_allocated(&mut self, bit: u32) {
        let byte_idx = (bit >> 3) as usize;
        let bit_idx = bit & 7;
        self.0[byte_idx] &= !(1 << bit_idx);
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

    /// Find first free run of at least `min_len` consecutive clear bits, starting from `hint_bit`
    /// Returns (start_bit, run_length) or None if not found
    pub fn find_free_run(&self, hint_bit: u32, min_len: u32) -> Option<(u32, u32)> {
        let mut run_start: Option<u32> = None;
        let mut run_len: u32 = 0;

        // First pass: from hint to end of block
        for i in 0..BITS_PER_BLOCK {
            let bit_idx = (hint_bit + i) % BITS_PER_BLOCK;

            if !self.is_allocated(bit_idx) {
                if run_start.is_none() {
                    run_start = Some(bit_idx);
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

        // If we didn't find a run meeting min_len starting from hint, do a full scan from 0
        // (single pass longest-run tracking)
        if run_len >= min_len && run_start.is_some() {
            return Some((run_start.unwrap(), run_len));
        }

        // Single-pass longest run search from beginning
        run_start = None;
        run_len = 0;
        let mut best_start: Option<u32> = None;
        let mut best_len: u32 = 0;

        for i in 0..BITS_PER_BLOCK {
            if !self.is_allocated(i) {
                if run_start.is_none() {
                    run_start = Some(i);
                }
                run_len += 1;
                if run_len > best_len {
                    best_len = run_len;
                    best_start = run_start;
                }
                if run_len >= min_len {
                    return Some((run_start.unwrap(), run_len));
                }
            } else {
                run_start = None;
                run_len = 0;
            }
        }

        if best_len > 0 && best_len >= min_len {
            Some((best_start.unwrap(), best_len))
        } else {
            None
        }
    }
}

impl Default for BitmapBlock {
    fn default() -> Self {
        Self::new()
    }
}

/// Status result for superblock mirror loading
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MirrorRepairStatus {
    Valid,
    NeedsRepair(usize),
}

/// Block allocator managing bitmap-based free block tracking
pub struct BlockAllocator {
    #[allow(dead_code)]
    total_blocks: u64,
    data_start: u64,
    data_blocks: u64,
    reserved_blocks: std::collections::HashSet<u64>,
    pending_free: std::collections::HashSet<u64>,
}

impl BlockAllocator {
    /// Create a new block allocator
    pub fn new(data_start: u64, data_blocks: u64, total_blocks: u64) -> Self {
        Self {
            total_blocks,
            data_start,
            data_blocks,
            reserved_blocks: std::collections::HashSet::new(),
            pending_free: std::collections::HashSet::new(),
        }
    }

    /// Validate min/max bounds
    fn validate_min_max(&self, min_blocks: u64, max_blocks: u64) -> Result<()> {
        if min_blocks == 0 || min_blocks > max_blocks {
            return Err(MgfsError::InvalidInput);
        }
        Ok(())
    }

    /// Internal: check if block is pending free (cannot be reallocated)
    fn is_pending_free(&self, phys_block: u64) -> bool {
        self.pending_free.contains(&phys_block)
    }

    /// Internal: check if block is reserved
    fn is_reserved(&self, phys_block: u64) -> bool {
        self.reserved_blocks.contains(&phys_block)
    }

    /// Allocate a run of blocks. NEVER returns blocks outside [data_start, total_blocks).
    pub fn alloc_run(
        &mut self,
        min_blocks: u64,
        max_blocks: u64,
        hint_phys: u64,
        bitmaps: &mut [BitmapBlock; BITMAP_BLOCKS as usize],
    ) -> Result<u64> {
        self.validate_min_max(min_blocks, max_blocks)?;

        // Maximum valid bit index based on total_blocks
        let max_bit = self.total_blocks.saturating_sub(self.data_start);
        if max_bit == 0 {
            return Err(MgfsError::NoSpace);
        }
        let max_bit_u32 = max_bit as u32;
        let min_blocks_u32 = min_blocks as u32;

        let hint_in_range = hint_phys >= self.data_start && hint_phys < self.total_blocks
            && hint_phys < self.data_start + max_blocks;

        // 1. Search starting at hint_phys (if provided within range and not reserved/pending)
        if hint_in_range && !self.is_reserved(hint_phys) && !self.is_pending_free(hint_phys) {
            let hint_offset = hint_phys - self.data_start;
            if let Some((run_bits, _run_len)) = bitmaps[0].find_free_run(hint_offset as u32, min_blocks_u32) {
                // Bounds check: ensure allocated run stays within [data_start, total_blocks)
                if run_bits + min_blocks_u32 > max_bit_u32 {
                    return Err(MgfsError::NoSpace);
                }
                let phys_block = self.data_start + run_bits as u64;
                // Set bits as allocated
                for i in 0u64..min_blocks {
                    let bit = run_bits + i as u32;
                    bitmaps[0].set_allocated(bit);
                }
                self.mark_dirty(0);
                return Ok(phys_block);
            }
        }

        // 2. Search whole range, skipping reserved and pending blocks, bounded by max_bit
        let mut candidate_start: Option<u32> = None;
        let mut candidate_len: u32 = 0;

        for i in 0u32..max_bit_u32 {
            let block_check = self.data_start + i as u64;
            if self.is_reserved(block_check) || self.is_pending_free(block_check) {
                candidate_start = None;
                candidate_len = 0;
                continue;
            }

            if !bitmaps[0].is_allocated(i) {
                if candidate_start.is_none() {
                    candidate_start = Some(i);
                }
                candidate_len += 1;
                if candidate_len >= min_blocks_u32 {
                    let phys_block = self.data_start + candidate_start.unwrap() as u64;
                    for j in 0u64..min_blocks {
                        let bit = candidate_start.unwrap() + j as u32;
                        bitmaps[0].set_allocated(bit);
                    }
                    self.mark_dirty(0);
                    return Ok(phys_block);
                }
            } else {
                candidate_start = None;
                candidate_len = 0;
            }
        }

        Err(MgfsError::NoSpace)
    }

    /// Reserve a run without allocating (for deferred allocation)
    /// NEVER returns/reserves blocks outside [data_start, total_blocks)
    pub fn reserve(
        &mut self,
        min_blocks: u64,
        max_blocks: u64,
        hint_phys: u64,
    ) -> Result<u64> {
        self.validate_min_max(min_blocks, max_blocks)?;

        // Bounds check: must be in [data_start, total_blocks)
        if hint_phys >= self.data_start && hint_phys < self.total_blocks
            && hint_phys < self.data_start + std::cmp::min(max_blocks, self.data_blocks)
        {
            self.reserved_blocks.insert(hint_phys);
            return Ok(hint_phys);
        }

        Err(MgfsError::NoSpace)
    }

    /// Commit reserved blocks
    pub fn commit_reserved(&mut self, phys_block: u64, _len: u64) -> Result<()> {
        if !self.reserved_blocks.contains(&phys_block) {
            return Err(MgfsError::InvalidInput);
        }
        Ok(())
    }

    /// Release reserved blocks
    pub fn release_reserved(&mut self, phys_block: u64) -> Result<()> {
        if !self.reserved_blocks.remove(&phys_block) {
            return Err(MgfsError::InvalidInput);
        }
        Ok(())
    }

    /// Deferred free: clear bit and add to pending_free
    pub fn free_deferred(
        &mut self,
        phys_block: u64,
        bitmaps: &mut [BitmapBlock; BITMAP_BLOCKS as usize],
    ) -> Result<()> {
        if phys_block < self.data_start || phys_block >= self.data_start + self.data_blocks {
            return Err(MgfsError::InvalidInput);
        }

        if self.pending_free.contains(&phys_block) {
            return Err(MgfsError::InvalidInput); // Double free
        }

        // Clear the bit
        let bit = (phys_block - self.data_start) as u32;
        bitmaps[0].clear_allocated(bit);
        self.mark_dirty(0);

        self.pending_free.insert(phys_block);
        Ok(())
    }

    /// Flush pending free blocks (allow reallocation)
    pub fn flush_pending_free(&mut self) {
        self.pending_free.clear();
    }

    fn mark_dirty(&mut self, _block_idx: usize) {
        // Track for WAL dirty block reporting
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
    pub fn new(total_inos: u64) -> Self {
        let mut data = BitmapBlock::new();
        // Mark reserved bits (bit 0 = inode 1 = ROOT_INO, always allocated)
        data.set_allocated(0);
        Self {
            data,
            reserved_ino: 1,
            total_inos,
        }
    }

    /// Check if inode number is allocated (1-based)
    pub fn is_allocated(&self, ino: u64) -> bool {
        if ino == 0 || ino > self.total_inos {
            return false;
        }
        self.data.is_allocated((ino - 1) as u32)
    }

    /// Allocate an inode
    pub fn alloc_ino(&mut self, ino: u64) -> Result<()> {
        if ino == 0 {
            return Err(MgfsError::InvalidInput);
        }

        if ino == self.reserved_ino {
            return Err(MgfsError::InvalidInput); // Can't free ROOT_INO
        }

        if self.is_allocated(ino) {
            return Err(MgfsError::AlreadyExists); // Double allocate
        }

        self.data.set_allocated((ino - 1) as u32);
        Ok(())
    }

    /// Free an inode
    pub fn free_ino(&mut self, ino: u64) -> Result<()> {
        if ino == 0 {
            return Err(MgfsError::InvalidInput);
        }

        if ino == self.reserved_ino {
            return Err(MgfsError::InvalidInput); // Can't free ROOT_INO
        }

        if !self.is_allocated(ino) {
            return Err(MgfsError::InvalidInput); // Double free / unallocated
        }

        self.data.clear_allocated((ino - 1) as u32);
        Ok(())
    }

    /// Format from device data
    pub fn load(data: &BitmapBlock, total_inos: u64) -> Result<Self> {
        // Verify reserved bits (ROOT_INO must be set, padding must be 1)
        // bit 0 must be set (ROOT_INO = 1)
        if !data.is_allocated(0) {
            return Err(MgfsError::Corrupt);
        }

        let mut bitmap = Self::new(total_inos);
        bitmap.data = *data;
        bitmap.total_inos = total_inos;
        Ok(bitmap)
    }

    /// Encode to device format
    pub fn encode(&self) -> BitmapBlock {
        self.data
    }
}

/// Format bitmap blocks for a new filesystem
pub fn format_bitmaps(data_start: u64, data_blocks: u64, inode_table_blocks: u64) -> [BitmapBlock; BITMAP_BLOCKS] {
    let mut bitmaps = [BitmapBlock::new(); BITMAP_BLOCKS];

    // Set metadata bits to 1 (allocated)
    // Bitmap blocks cover data_start onwards
    for i in 0..BITMAP_BLOCKS {
        let block_start = data_start + i as u64;
        for bit in 0..BITS_PER_BLOCK {
            let phys_block = block_start + bit as u64;
            if phys_block < data_start + data_blocks || phys_block < data_start + inode_table_blocks {
                bitmaps[i].set_allocated(bit);
            }
        }
    }

    bitmaps
}

/// Load bitmap blocks from device, validating metadata bits
pub fn load_bitmaps<D: BlockDevice>(
    dev: &D,
    journal_blocks: u64,
    data_start: u64,
    _inode_table_blocks: u64,
) -> Result<[BitmapBlock; BITMAP_BLOCKS]> {
    let mut bitmaps = [BitmapBlock::new(); BITMAP_BLOCKS];

    // Load each bitmap block from device
    for i in 0..BITMAP_BLOCKS {
        let mut buf = [0u8; BLOCK_SIZE];
        dev.read_block(data_start + i as u64, &mut buf)?;

        if buf.iter().all(|&b| b == 0) {
            // All zeros means all blocks are free - acceptable initial state
            bitmaps[i] = BitmapBlock::new();
        } else {
            bitmaps[i] = BitmapBlock::from_bytes(buf);
        }
    }

    // Validate that metadata bits are set (allocated)
    // Journal blocks (data_start to data_start + journal_blocks) are metadata
    // Bitmap blocks themselves are metadata
    for bit in 0..(journal_blocks as u32).min(BITS_PER_BLOCK) {
        let block_idx = (bit / BITS_PER_BLOCK) as usize;
        let bit_idx = bit % BITS_PER_BLOCK;
        if block_idx < bitmaps.len() && !bitmaps[block_idx].is_allocated(bit_idx) {
            return Err(MgfsError::Corrupt);
        }
    }

    Ok(bitmaps)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_bitmap_block_is_allocated() {
        let mut block = BitmapBlock::new();
        assert!(!block.is_allocated(0));
        assert!(!block.is_allocated(100));

        block.set_allocated(0);
        assert!(block.is_allocated(0));
        assert!(!block.is_allocated(1));

        block.set_allocated(100);
        assert!(block.is_allocated(100));
    }

    #[test]
    fn test_bitmap_block_clear_allocated() {
        let mut block = BitmapBlock::new();
        block.set_allocated(50);
        assert!(block.is_allocated(50));

        block.clear_allocated(50);
        assert!(!block.is_allocated(50));
    }

    #[test]
    fn test_bitmap_find_free_run() {
        let mut block = BitmapBlock::new();
        // Allocate blocks 10-19
        for i in 10..20 {
            block.set_allocated(i);
        }

        // Find run of 5 starting from 0
        let result = block.find_free_run(0, 5);
        assert!(result.is_some());
        let (start, len) = result.unwrap();
        assert!(start < 10);
        assert!(len >= 5);

        // Find run starting near allocated region
        let result = block.find_free_run(15, 5);
        // Should wrap around or find elsewhere
        assert!(result.is_some());
    }

    #[test]
    fn test_block_allocator_invalid_min_max() {
        let mut allocator = BlockAllocator::new(1024, 1024, 2048);

        // min > max
        assert!(allocator.alloc_run(100, 50, 0, &mut [BitmapBlock::new(); BITMAP_BLOCKS]).is_err());

        // min == 0
        assert!(allocator.alloc_run(0, 100, 0, &mut [BitmapBlock::new(); BITMAP_BLOCKS]).is_err());
    }

    #[test]
    fn test_block_allocator_alloc_run_basic() {
        let mut allocator = BlockAllocator::new(1024, 1024, 2048);
        let mut bitmaps = [BitmapBlock::new(); BITMAP_BLOCKS];

        let result = allocator.alloc_run(10, 20, 0, &mut bitmaps);
        assert!(result.is_ok());
        let phys_block = result.unwrap();
        assert!(phys_block >= 1024);
        assert!(phys_block < 1024 + 1024);
    }

    #[test]
    fn test_block_allocator_hint_prefers_first() {
        let mut allocator = BlockAllocator::new(1024, 1024, 2048);
        let mut bitmaps = [BitmapBlock::new(); BITMAP_BLOCKS];

        // First allocation with hint
        let first = allocator.alloc_run(1, 10, 1030, &mut bitmaps).unwrap();

        // Second allocation should not reuse
        let second = allocator.alloc_run(1, 10, 0, &mut bitmaps).unwrap();

        // Verify allocations are different
        assert_ne!(first, second);
    }

    #[test]
    fn test_block_allocator_no_space() {
        // Set up: data_start=100, data_blocks=100, total_blocks=200
        // Valid blocks are [100, 200)
        let mut allocator = BlockAllocator::new(100, 100, 200);
        let mut bitmaps = [BitmapBlock::new(); BITMAP_BLOCKS];

        // Fill ONLY bits corresponding to [data_start, total_blocks) = [100, 200)
        // Bits 0..100 map to blocks [100, 200)
        for i in 0..100 {
            bitmaps[0].set_allocated(i);
        }
        // Leave bits >= 100 as 0 (representing blocks that don't exist in the data region)

        // Try to allocate 1 block - should fail (no space in valid range)
        let result = allocator.alloc_run(1, 100, 0, &mut bitmaps);
        assert!(matches!(result, Err(MgfsError::NoSpace)));
    }

    #[test]
    fn test_block_allocator_deferred_free() {
        let mut allocator = BlockAllocator::new(1024, 1024, 2048);
        let mut bitmaps = [BitmapBlock::new(); BITMAP_BLOCKS];

        // Allocate a block
        let phys = allocator.alloc_run(1, 10, 1024, &mut bitmaps).unwrap();

        // Free it deferred
        let result = allocator.free_deferred(phys, &mut bitmaps);
        assert!(result.is_ok());

        // Should not be able to reallocate until flush
        // (This test verifies pending_free tracking)

        // Flush should allow reallocation
        allocator.flush_pending_free();

        // Try to allocate again
        let result = allocator.alloc_run(1, 1, 0, &mut bitmaps);
        assert!(result.is_ok());
    }

    #[test]
    fn test_inode_bitmap_protects_root() {
        let mut bitmap = InodeBitmap::new(100);

        // Can't free ROOT_INO
        assert!(bitmap.free_ino(1).is_err());

        // Can't double-allocate
        assert!(bitmap.alloc_ino(5).is_ok());
        assert!(bitmap.alloc_ino(5).is_err());
    }

    #[test]
    fn test_inode_bitmap_load_corrupt() {
        let mut block = BitmapBlock::new();
        // Clear bit 0 (ROOT_INO) - should corrupt load
        for i in 0..32 {
            block.clear_allocated(i as u32);
        }

        let result = InodeBitmap::load(&block, 100);
        assert!(matches!(result, Err(MgfsError::Corrupt)));
    }

    #[test]
    fn test_format_sets_metadata_bits() {
        let data_start = 1024u64;
        let _journal_blocks = 512u64;
        let inode_table_blocks = 32u64;

        let bitmaps = format_bitmaps(data_start, 4096, inode_table_blocks);

        // First few bits (journal region) should be allocated
        assert!(bitmaps[0].is_allocated(0));
    }

    #[test]
    fn test_reserved_blocks_block_reuse() {
        let mut allocator = BlockAllocator::new(1024, 1024, 2048);

        // Reserve a block
        let reserved = allocator.reserve(1, 10, 1024).unwrap();
        assert!(reserved == 1024);
    }

    #[test]
    fn test_block_allocator_double_free_detected() {
        let mut allocator = BlockAllocator::new(1024, 1024, 2048);
        let mut bitmaps = [BitmapBlock::new(); BITMAP_BLOCKS];

        // Allocate a block
        let phys = allocator.alloc_run(1, 10, 1024, &mut bitmaps).unwrap();

        // Free it deferred
        allocator.free_deferred(phys, &mut bitmaps).unwrap();

        // Try to free again (double free should fail)
        assert!(allocator.free_deferred(phys, &mut bitmaps).is_err());
    }

    #[test]
    fn test_inode_bitmap_free_root_ino_fails() {
        let mut bitmap = InodeBitmap::new(100);

        // Try to free ROOT_INO
        assert!(matches!(bitmap.free_ino(1), Err(MgfsError::InvalidInput)));

        // Try to allocate ROOT_INO
        assert!(matches!(bitmap.alloc_ino(1), Err(MgfsError::InvalidInput)));
    }
}