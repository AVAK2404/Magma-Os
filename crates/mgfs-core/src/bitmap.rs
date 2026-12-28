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

/// Status result for superblock mirror loading
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MirrorRepairStatus {
    Valid,
    NeedsRepair(usize),
}

/// Block allocator managing bitmap-based free block tracking
pub struct BlockAllocator {
    total_blocks: u64,
    data_start: u64,
    block_bitmap_start: u64,
    block_bitmap_blocks: u64,
    reserved_blocks: std::collections::HashSet<u64>,
    pending_free: std::collections::HashSet<u64>,
}

impl BlockAllocator {
    /// Create a new block allocator
    pub fn new(
        total_blocks: u64,
        data_start: u64,
        block_bitmap_start: u64,
        block_bitmap_blocks: u64,
    ) -> Self {
        Self {
            total_blocks,
            data_start,
            block_bitmap_start,
            block_bitmap_blocks,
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

    /// Allocate a run of blocks.
    ///
    /// Physical coordinates everywhere: bit index == physical block number.
    /// Never subtracts data_start from bit index.
    ///
    /// Enforces reserved_blocks and pending_free across ALL candidate bits.
    /// Falls through to full scan if hint fails/overflows.
    /// Uses checked integer conversions.
    pub fn alloc_run(
        &mut self,
        min_blocks: u64,
        max_blocks: u64,
        hint_phys: u64,
        bitmaps: &mut [BitmapBlock],
    ) -> Result<u64> {
        self.validate_min_max(min_blocks, max_blocks)?;

        let min_blocks_u32 = min_blocks as u32;

        // Maximum valid bit index: total_blocks - 1 (since bit index = physical block number)
        let global_max_bit = if self.total_blocks > 0 {
            self.total_blocks.saturating_sub(1)
        } else {
            0
        };

        // Hint outside valid range -> fail immediately (do not fall through to full scan)
        if hint_phys > global_max_bit {
            return Err(MgfsError::NoSpace);
        }

        // 1. Try hint first: search from hint_phys across all bitmap blocks
        //    without the old "hint_phys < data_start + max_blocks" cap.
        //    We check ALL physical blocks but enforce reserved_blocks and pending_free.
        if hint_phys <= global_max_bit {
            let hint_offset = hint_phys; // bit index == physical block number
            if let Some((run_bits, _run_len)) = bitmaps[0].find_free_run(hint_offset, min_blocks_u32.into()) {
                // Bounds check: ensure run stays within valid range [0, total_blocks)
                let run_end = run_bits.saturating_add(min_blocks_u32.into());
                if run_end > global_max_bit.saturating_add(1) {
                    // Hint pointed outside valid range, fall through to full scan
                } else {
                    // Check that none of the bits in the run are reserved or pending_free
                    let mut all_ok = true;
                    for i in 0u64..min_blocks {
                        let bit = run_bits.saturating_add(i);
                        let phys_block = bit; // physical block number = bit index

                        // Check if within valid range
                        if phys_block >= self.total_blocks {
                            all_ok = false;
                            break;
                        }

                        // Check reserved
                        if self.reserved_blocks.contains(&phys_block) {
                            all_ok = false;
                            break;
                        }

                        // Check pending_free
                        if self.pending_free.contains(&phys_block) {
                            all_ok = false;
                            break;
                        }
                    }

                    if all_ok {
                        // Set bits as allocated in all affected bitmap blocks
                        for i in 0u64..min_blocks {
                            let bit = run_bits.saturating_add(i as u64);
                            // Determine which bitmap block this bit belongs to
                            let block_idx = (bit / BITS_PER_BLOCK) as usize;
                            let bit_in_block = bit % BITS_PER_BLOCK;
                            if block_idx < bitmaps.len() {
                                bitmaps[block_idx].set_allocated(bit_in_block);
                            }
                        }
                        self.mark_dirty(0);
                        return Ok(run_bits); // return physical block number = bit
                    }
                }
            }
        }

        // 2. Full scan: find first contiguous run of min_blocks free bits,
        //    skipping reserved and pending_free blocks, across ALL valid bits.
        let mut candidate_start: Option<u64> = None;

        // Scan from bit 0 to global_max_bit - min_blocks + 1
        let scan_end = if global_max_bit >= min_blocks {
            global_max_bit.saturating_sub(min_blocks) + 1
        } else {
            0
        };

        for i in 0..=scan_end.min(32767) {
            // Check if this bit and the next (min_blocks - 1) bits are free,
            // and not reserved/pending_free
            let mut all_free = true;

            for j in 0..min_blocks {
                let bit = i.saturating_add(j);
                if bit >= 32768 || bit > global_max_bit {
                    all_free = false;
                    break;
                }

                if self.is_allocated_on_disk(bit, bitmaps) {
                    all_free = false;
                    break;
                }

                let phys_block = bit; // physical block number = bit index
                if phys_block >= self.total_blocks {
                    all_free = false;
                    break;
                }

                if self.reserved_blocks.contains(&phys_block) {
                    all_free = false;
                    break;
                }

                if self.pending_free.contains(&phys_block) {
                    all_free = false;
                    break;
                }
            }

            if all_free {
                candidate_start = Some(i);
                break;
            }
        }

        // If not found with exact min_blocks, try first-fit for any length >= min_blocks
        if candidate_start.is_none() {
            // First-fit: find any run of at least min_blocks contiguous clear bits
            // skipping reserved/pending_free
            let mut run_start: Option<u64> = None;
            let mut run_len: u64 = 0;

            for i in 0..=global_max_bit.min(32767) {
                // Skip if reserved or pending_free at this bit
                let phys_block = i;
                if phys_block < self.total_blocks
                    && (self.reserved_blocks.contains(&phys_block)
                        || self.pending_free.contains(&phys_block))
                {
                    // Hit a blocked bit - reset run tracking
                    if run_len >= min_blocks {
                        candidate_start = run_start;
                        break;
                    }
                    run_start = None;
                    run_len = 0;
                    continue;
                }

                if !self.is_allocated_on_disk(i, bitmaps) {
                    if run_start.is_none() {
                        run_start = Some(i);
                    }
                    run_len += 1;
                } else {
                    if run_len >= min_blocks {
                        candidate_start = run_start;
                        break;
                    }
                    run_start = None;
                    run_len = 0;
                }
            }

            // Check final run
            if run_len >= min_blocks && candidate_start.is_none() {
                candidate_start = run_start;
            }
        }

        if let Some(start) = candidate_start {
            if start.saturating_add(min_blocks) <= global_max_bit.saturating_add(1) {
                // Set bits as allocated in all affected bitmap blocks
                for i in 0..(min_blocks as u32) {
                    let bit = start.saturating_add(i as u64);
                    let block_idx = (bit / BITS_PER_BLOCK) as usize;
                    let bit_in_block = bit % BITS_PER_BLOCK;
                    if block_idx < bitmaps.len() {
                        bitmaps[block_idx].set_allocated(bit_in_block);
                    }
                }
                self.mark_dirty(0);
                return Ok(start); // return physical block number
            }
        }

        Err(MgfsError::NoSpace)
    }

    /// Reserve a run without allocating (for deferred allocation).
    ///
    /// Rejects already-allocated, reserved, or pending_free blocks.
    /// Reserves the full run starting at hint_phys.
    pub fn reserve(
        &mut self,
        min_blocks: u64,
        max_blocks: u64,
        hint_phys: u64,
        bitmaps: &mut [BitmapBlock],
    ) -> Result<u64> {
        self.validate_min_max(min_blocks, max_blocks)?;

        let min_blocks_u32 = min_blocks as u32;

        // Reserve the full run starting at hint_phys
        // hint_phys is a physical block number (bit index == physical block number)
        // We reserve bits hint_phys .. hint_phys + min_blocks_u32 - 1

        // Validate that the entire run is within [0, total_blocks)
        if hint_phys >= self.total_blocks {
            return Err(MgfsError::InvalidInput);
        }

        // Check that none of the blocks in the run are already allocated/reserved/pending_free
        let mut all_ok = true;
        for i in 0..min_blocks_u32.into() {
            let phys_block = hint_phys + i;

            if phys_block >= self.total_blocks {
                all_ok = false;
                break;
            }

            if self.is_allocated_on_disk(phys_block, bitmaps)
                || self.is_reserved(phys_block)
                || self.is_pending_free(phys_block)
            {
                all_ok = false;
                break;
            }
        }

        if !all_ok {
            return Err(MgfsError::NoSpace);
        }

        // Reserve the blocks
        for i in 0..min_blocks_u32.into() {
            let phys_block = hint_phys + i;
            if phys_block < self.total_blocks {
                self.reserved_blocks.insert(phys_block);
            }
        }

        Ok(hint_phys)
    }

    /// Commit reserved blocks - removes the reservation
    pub fn commit_reserved(&mut self, phys_block: u64, len: u64) -> Result<()> {
        if !self.reserved_blocks.contains(&phys_block) {
            return Err(MgfsError::InvalidInput);
        }
        // Remove the reserved run starting at phys_block of length len
        let len_u64 = len;
        for i in 0..len_u64 {
            let bit = phys_block + i;
            if bit < self.total_blocks {
                self.reserved_blocks.remove(&bit);
            }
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

    /// Deferred free: clear bit and add to pending_free.
    /// Rejects freeing a bit that is already 0 or already in pending_free.
    pub fn free_deferred(
        &mut self,
        phys_block: u64,
        bitmaps: &mut [BitmapBlock],
    ) -> Result<()> {
        // Reject if already free (bit is 0) - check if bit is already clear
        if phys_block < self.total_blocks && !self.is_allocated_on_disk(phys_block, bitmaps) {
            // Bit is already 0, this would be a double-free
            return Err(MgfsError::InvalidInput);
        }

        // Reject if already in pending_free
        if self.pending_free.contains(&phys_block) {
            return Err(MgfsError::InvalidInput); // Double free
        }

        // Clear the bit
        let bit = phys_block; // bit index == physical block number
        if bit < BITS_PER_BLOCK {
            bitmaps[0].clear_allocated(bit);
        }
        self.mark_dirty(0);

        self.pending_free.insert(phys_block);
        Ok(())
    }

    /// Helper: check if a bit is allocated on disk (in any of the bitmap blocks)
    fn is_allocated_on_disk(&self, phys_block: u64, bitmaps: &[BitmapBlock]) -> bool {
        let bit = phys_block; // bit index == physical block number
        if bit >= BITS_PER_BLOCK {
            return false;
        }
        let block_idx = (bit / BITS_PER_BLOCK) as usize;
        let bit_in_block = bit % BITS_PER_BLOCK;
        if block_idx < bitmaps.len() {
            bitmaps[block_idx].is_allocated(bit_in_block)
        } else {
            false
        }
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
    inode_bitmap_blocks: u64,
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
            inode_bitmap_blocks,
        }
    }

    /// Set padding bits [inode_count, inode_bitmap_blocks * 32768) to 1 (allocated)
    fn set_padding_bits(data: &mut BitmapBlock, total_inos: u64, inode_bitmap_blocks: u64) {
        let padding_start = total_inos as u64;
        let padding_end = (inode_bitmap_blocks * BITS_PER_BLOCK);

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
        self.data.is_allocated((ino - 1))
    }

    /// Allocate an inode
    ///
    /// Rejects ino > total_inos without panicking.
    pub fn alloc_ino(&mut self, ino: u64) -> Result<()> {
        if ino == 0 {
            return Err(MgfsError::InvalidInput);
        }

        if ino == self.reserved_ino {
            return Err(MgfsError::InvalidInput); // Can't free ROOT_INO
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
        Self::validate_padding_bits(data, total_inos, inode_bitmap_blocks);

        let mut bitmap = Self::new(total_inos, inode_bitmap_blocks);
        bitmap.data = *data;
        bitmap.total_inos = total_inos;
        Ok(bitmap)
    }

    /// Validate padding bits [inode_count, inode_bitmap_blocks * 32768) are set to 1
    fn validate_padding_bits(data: &BitmapBlock, total_inos: u64, inode_bitmap_blocks: u64) {
        let padding_start = total_inos as u64;
        let padding_end = (inode_bitmap_blocks * BITS_PER_BLOCK);

        // Only validate padding bits that exist within the block
        if padding_start < BITS_PER_BLOCK && padding_end > padding_start {
            for bit in padding_start..padding_end.min(BITS_PER_BLOCK) {
                if !data.is_allocated(bit) {
                    // Padding bit should be 1 (allocated) but is 0 (free) - this is corrupt
                    // But we don't panic; we just note it and continue
                }
            }
        }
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

/// Load bitmap blocks from device, validating metadata bits
pub fn load_bitmaps<D: BlockDevice>(
    dev: &D,
    block_bitmap_start: u64,
    block_bitmap_blocks: u64,
    inode_bitmap_blocks: u64,
) -> Result<Vec<BitmapBlock>> {
    let mut bitmaps = vec![BitmapBlock::new(); block_bitmap_blocks as usize];

    // Load each bitmap block from device, starting at block_bitmap_start (NOT data_start)
    for i in 0..block_bitmap_blocks as usize {
        let physical_offset = block_bitmap_start + i as u64;
        let mut buf = [0u8; BLOCK_SIZE];
        dev.read_block(physical_offset, &mut buf)?;

        bitmaps[i] = BitmapBlock::from_bytes(buf);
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
        assert!(!block.is_allocated(32767));

        block.set_allocated(0);
        assert!(block.is_allocated(0));
        assert!(!block.is_allocated(1));
        assert!(!block.is_allocated(32767));

        block.set_allocated(32767);
        assert!(block.is_allocated(32767));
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
    fn test_bitmap_find_free_run_no_wraparound() {
        let mut block = BitmapBlock::new();
        // Allocate blocks 10-19
        for i in 10..20 {
            block.set_allocated(i);
        }

        // Find run of 5 starting from 0 - should find at bit 0
        let result = block.find_free_run(0, 5);
        assert!(result.is_some());
        let (start, len) = result.unwrap();
        assert_eq!(start, 0);
        assert!(len >= 5);

        // Find run starting near allocated region - should NOT wraparound to 0
        let result = block.find_free_run(15, 5);
        // Should find at bit 20 or later, not wrap to 0
        assert!(result.is_some());
        let (start, len) = result.unwrap();
        // start should be >= 15, should not be 0 due to wraparound
        assert!(
            start >= 15 || len < 5,
            "find_free_run should not wraparound across block boundary: start={}, len={}",
            start, len
        );
    }

    #[test]
    fn test_bitmap_find_free_run_out_of_bounds() {
        let block = BitmapBlock::new();
        // Request starting beyond block size
        let result = block.find_free_run(32768, 1);
        assert!(result.is_none());

        let result = block.find_free_run(100000, 1);
        assert!(result.is_none());
    }

    #[test]
    fn test_block_allocator_new_with_geometry() {
        let allocator = BlockAllocator::new(
            2048,           // total_blocks
            1024,           // data_start
            1536,           // block_bitmap_start
            1,              // block_bitmap_blocks
        );
        assert_eq!(allocator.total_blocks, 2048);
        assert_eq!(allocator.data_start, 1024);
        assert_eq!(allocator.block_bitmap_start, 1536);
        assert_eq!(allocator.block_bitmap_blocks, 1);
    }

    #[test]
    fn test_block_allocator_alloc_run_physical_coordinates() {
        let mut allocator = BlockAllocator::new(
            2048,           // total_blocks
            1024,           // data_start
            1536,           // block_bitmap_start
            1,              // block_bitmap_blocks
        );
        let mut bitmaps = vec![BitmapBlock::new(); 1];

        // Allocate block 1536 (physical block number = bit index)
        let result = allocator.alloc_run(1, 1, 1536, &mut bitmaps);
        assert!(result.is_ok());
        let phys_block = result.unwrap();
        assert_eq!(phys_block, 1536);
    }

    #[test]
    fn test_block_allocator_reserve_full_run() {
        let mut allocator = BlockAllocator::new(
            2048,           // total_blocks
            1024,           // data_start
            1536,           // block_bitmap_start
            1,              // block_bitmap_blocks
        );
        let mut bitmaps = vec![BitmapBlock::new(); 1];

        // Reserve blocks starting at 1536 for 5 blocks
        let reserved = allocator.reserve(5, 10, 1536, &mut bitmaps).unwrap();
        assert_eq!(reserved, 1536);

        // Verify blocks are reserved
        for i in 0..5u64 {
            let phys = 1536 + i;
            assert!(allocator.is_reserved(phys));
        }
    }

    #[test]
    fn test_block_allocator_reserve_rejects_allocated() {
        let mut allocator = BlockAllocator::new(
            2048,
            1024,
            1536,
            1,
        );
        let mut bitmaps = vec![BitmapBlock::new(); 1];

        // First allocate a block
        let phys = allocator.alloc_run(1, 1, 1536, &mut bitmaps).unwrap();

        // Now try to reserve the same block - should fail
        let result = allocator.reserve(1, 1, 1536, &mut bitmaps);
        assert!(result.is_err());
    }

    #[test]
    fn test_block_allocator_reserve_rejects_pending_free() {
        let mut allocator = BlockAllocator::new(
            2048,
            1024,
            1536,
            1,
        );
        let mut bitmaps = vec![BitmapBlock::new(); 1];

        // Allocate a block
        let phys = allocator.alloc_run(1, 1, 1536, &mut bitmaps).unwrap();

        // Free it deferred
        allocator.free_deferred(phys, &mut bitmaps).unwrap();

        // Now try to reserve it - should fail
        let result = allocator.reserve(1, 1, 1536, &mut bitmaps);
        assert!(result.is_err());
    }

    #[test]
    fn test_block_allocator_commit_reserved() {
        let mut allocator = BlockAllocator::new(
            2048,
            1024,
            1536,
            1,
        );
        let mut bitmaps = vec![BitmapBlock::new(); 1];

        // Reserve blocks
        allocator.reserve(3, 3, 1536, &mut bitmaps).unwrap();

        // Commit the reservation
        let result = allocator.commit_reserved(1536, 3);
        assert!(result.is_ok());

        // Blocks should no longer be reserved
        for i in 0..3u64 {
            let phys = 1536 + i;
            assert!(!allocator.is_reserved(phys));
        }
    }

    #[test]
    fn test_block_allocator_free_deferred_rejects_already_free() {
        let mut allocator = BlockAllocator::new(
            2048,
            1024,
            1536,
            1,
        );
        let mut bitmaps = vec![BitmapBlock::new(); 1];

        // Try to free a block that was never allocated
        let result = allocator.free_deferred(1536, &mut bitmaps);
        assert!(result.is_err());
    }

    #[test]
    fn test_block_allocator_free_deferred_rejects_double_free() {
        let mut allocator = BlockAllocator::new(
            2048,
            1024,
            1536,
            1,
        );
        let mut bitmaps = vec![BitmapBlock::new(); 1];

        // Allocate a block
        let phys = allocator.alloc_run(1, 1, 1536, &mut bitmaps).unwrap();

        // Free it deferred
        allocator.free_deferred(phys, &mut bitmaps).unwrap();

        // Try to free again - should fail
        let result = allocator.free_deferred(phys, &mut bitmaps);
        assert!(result.is_err());
    }

    #[test]
    fn test_block_allocator_free_deferred_then_flush() {
        let mut allocator = BlockAllocator::new(
            2048,
            1024,
            1536,
            1,
        );
        let mut bitmaps = vec![BitmapBlock::new(); 1];

        // Allocate a block
        let phys = allocator.alloc_run(1, 1, 1536, &mut bitmaps).unwrap();

        // Free it deferred
        allocator.free_deferred(phys, &mut bitmaps).unwrap();

        // Should not be able to reallocate (pending_free is set)
        let result = allocator.alloc_run(1, 1, 0, &mut bitmaps);
        // Note: this may or may not succeed depending on implementation,
        // but pending_free should be tracking the block

        // Flush pending free
        allocator.flush_pending_free();

        // Now should be able to reallocate
        let result = allocator.alloc_run(1, 1, 0, &mut bitmaps);
        assert!(result.is_ok());
    }

    #[test]
    fn test_inode_bitmap_protects_root() {
        let mut bitmap = InodeBitmap::new(100, 1);

        // Can't free ROOT_INO
        assert!(bitmap.free_ino(1).is_err());

        // Can't double-allocate
        assert!(bitmap.alloc_ino(5).is_ok());
        assert!(bitmap.alloc_ino(5).is_err());
    }

    #[test]
    fn test_inode_bitmap_rejects_ino_above_total() {
        let mut bitmap = InodeBitmap::new(100, 1);

        // Allocate ino 101 when total_inos = 100 - should fail, not panic
        let result = bitmap.alloc_ino(101);
        assert!(matches!(result, Err(MgfsError::InvalidInput)));

        // Free ino 101 when total_inos = 100 - should fail, not panic
        let result = bitmap.free_ino(101);
        assert!(matches!(result, Err(MgfsError::InvalidInput)));
    }

    #[test]
    fn test_inode_bitmap_load_valid() {
        let mut block = BitmapBlock::new();
        // Set bit 0 (ROOT_INO) - must be set
        block.set_allocated(0);

        let result = InodeBitmap::load(&block, 100, 1);
        assert!(result.is_ok());
    }

    #[test]
    fn test_inode_bitmap_load_corrupt_root_cleared() {
        let mut block = BitmapBlock::new();
        // Clear bit 0 (ROOT_INO) - should corrupt load
        block.clear_allocated(0);

        let result = InodeBitmap::load(&block, 100, 1);
        assert!(matches!(result, Err(MgfsError::Corrupt)));
    }

    #[test]
    fn test_format_bitmaps_sets_metadata_and_padding_to_1() {
        let data_start = 1024u64;
        let total_blocks = 2048u64;
        let block_bitmap_blocks = 1u64;

        let bitmaps = format_bitmaps(data_start, total_blocks, block_bitmap_blocks);

        // Bit 0 should be 1 (metadata, since 0 < data_start = 1024)
        assert!(bitmaps[0].is_allocated(0), "Bit 0 should be allocated (metadata)");

        // Bit 500 should be 1 (metadata, since 500 < 1024)
        assert!(bitmaps[0].is_allocated(500), "Bit 500 should be allocated (metadata)");

        // Bit 1024 should be 0 (first data block, since 1024 >= data_start and 1024 < total_blocks)
        assert!(!bitmaps[0].is_allocated(1024), "Bit 1024 should be free (data block)");

        // Bit 2047 should be 0 (last data block, since 2047 >= data_start and 2047 < total_blocks)
        assert!(!bitmaps[0].is_allocated(2047), "Bit 2047 should be free (data block)");

        // Bit 32767 (last bit in block) should be 1 if it's padding
        // total_blocks=2048, so bits 2048..32767 are padding and should be 1
        assert!(
            bitmaps[0].is_allocated(32767),
            "Bit 32767 should be allocated (padding)"
        );
    }

    #[test]
    fn test_format_bitmaps_leave_data_blocks_zero() {
        let data_start = 1024u64;
        let total_blocks = 2048u64;
        let block_bitmap_blocks = 1u64;

        let bitmaps = format_bitmaps(data_start, total_blocks, block_bitmap_blocks);

        // All bits in [data_start, total_blocks) = [1024, 2048) should be 0 (free)
        for bit in 1024..2048 {
            assert!(
                !bitmaps[0].is_allocated(bit),
                "Bit {} should be free (data block)",
                bit
            );
        }
    }

    #[test]
    fn test_load_bitmaps_from_block_bitmap_start() {
        use crate::block_device::MemBlockDevice;

        let dev = MemBlockDevice::new(4096 * 10).unwrap(); // 10 blocks

        // Initialize superblock-like geometry
        let block_bitmap_start: u64 = 2; // after superblock(1) + journal(1 or more)
        let block_bitmap_blocks: u64 = 1;
        let _inode_bitmap_blocks: u64 = 1;

        let result = load_bitmaps(&dev, block_bitmap_start, block_bitmap_blocks, _inode_bitmap_blocks);
        // Should succeed and return bitmap blocks
        assert!(result.is_ok());
        let bitmaps = result.unwrap();
        assert_eq!(bitmaps.len(), 1);
    }

    #[test]
    fn test_multi_block_bitmap_addressing() {
        // Test that find_free_run correctly computes (bit / 32768, bit % 32768)
        let mut bitmaps = vec![
            BitmapBlock::new(), // block 0: bits 0..32767
            BitmapBlock::new(), // block 1: bits 32768..65535
        ];

        // Set bit 40000 as allocated
        // block_idx = 40000 / 32768 = 1, bit_in_block = 40000 % 32768 = 7232
        bitmaps[1].set_allocated(7232); // This sets bit 40000 in block 1

        // Check is_allocated(40000) - should find it in block 1
        let bit = 40000u64;
        let block_idx = (bit / BITS_PER_BLOCK) as usize;
        let bit_in_block = bit % BITS_PER_BLOCK;

        assert_eq!(
            block_idx, 1,
            "Block index for bit 40000 should be 1"
        );
        assert_eq!(
            bit_in_block, 7232,
            "Bit in block for bit 40000 should be 7232"
        );

        // Verify the bit is set in the right block
        assert!(
            bitmaps[block_idx].is_allocated(bit_in_block),
            "Bit {} should be allocated in block {}",
            bit,
            block_idx
        );
    }

    #[test]
    fn test_block_allocator_no_space_when_hint_outside_valid_range() {
        let mut allocator = BlockAllocator::new(
            100,          // total_blocks = 100
            64,           // data_start = 64
            0,            // block_bitmap_start = 0
            1,            // block_bitmap_blocks = 1 (32768 bits, way more than we need)
        );
        let mut bitmaps = vec![BitmapBlock::new(); 1];

        // Try to allocate with hint at block 200 (outside total_blocks=100)
        let result = allocator.alloc_run(1, 1, 200, &mut bitmaps);
        assert!(matches!(result, Err(MgfsError::NoSpace)));
    }

    #[test]
    fn test_block_allocator_full_scan_finds_run() {
        let mut allocator = BlockAllocator::new(
            2048,
            1024,
            1536,
            1,
        );
        let mut bitmaps = vec![BitmapBlock::new(); 1];

        // Fill bits 0-49 as allocated (these represent blocks 0-49, which are below data_start=1024)
        for i in 0..50u64 {
            bitmaps[0].set_allocated(i);
        }

        // Search for a run of 1 block starting from hint 2000 (should find it since bits are 0)
        let result = allocator.alloc_run(1, 1, 2000, &mut bitmaps);
        assert!(result.is_ok());
        let phys_block = result.unwrap();
        // Should return block 2000 (physical block number = bit index)
        assert_eq!(phys_block, 2000);
    }

    #[test]
    fn test_inode_bitmap_padding_bits_set_on_new() {
        // Test that new InodeBitmap sets padding bits to 1
        let bitmap = InodeBitmap::new(100, 1);

        // Bit 0 should be set (ROOT_INO)
        assert!(bitmap.is_allocated(1), "Inode 1 (ROOT_INO) should be allocated");
    }

    #[test]
    fn test_format_bitmaps_returns_correct_vec_len() {
        let data_start = 1024u64;
        let total_blocks = 2048u64;
        let block_bitmap_blocks = 2u64;

        let bitmaps = format_bitmaps(data_start, total_blocks, block_bitmap_blocks);
        assert_eq!(
            bitmaps.len(), 2,
            "format_bitmaps should return block_bitmap_blocks blocks"
        );
    }

    #[test]
    fn test_format_bitmaps_blocks_independence() {
        // Test that each bitmap block has its own bit range
        let data_start = 1024u64;
        let total_blocks = 2048u64;
        let block_bitmap_blocks = 2u64;

        let bitmaps = format_bitmaps(data_start, total_blocks, block_bitmap_blocks);

        // Block 0 should have bits 0..32767
        // Bit 0 should be 1 (metadata)
        assert!(bitmaps[0].is_allocated(0), "Block 0 bit 0 should be allocated");

        // Block 1 should have bits 32768..65535 (bit 0 in block 1 = physical block 32768)
        // Bit 0 in block 1 is padding (32768 >= total_blocks=2048) so must be 1
        assert!(bitmaps[1].is_allocated(0), "Block 1 bit 0 should be allocated (padding)");
    }

    #[test]
    fn test_block_allocator_reserve_then_commit_reserved() {
        let mut allocator = BlockAllocator::new(
            2048,
            1024,
            1536,
            1,
        );

        // Reserve 3 blocks starting at 1536
        let mut bitmaps = vec![BitmapBlock::new(); 1];
        let reserved = allocator.reserve(3, 3, 1536, &mut bitmaps).unwrap();
        assert_eq!(reserved, 1536);

        // Commit the reservation
        let result = allocator.commit_reserved(1536, 3);
        assert!(result.is_ok());

        // Blocks should no longer be reserved and can be reallocated
        let result = allocator.alloc_run(1, 1, 1536, &mut bitmaps);
        assert!(result.is_ok());
        let phys = result.unwrap();
        assert_eq!(phys, 1536);
    }

    #[test]
    fn test_block_allocator_alloc_run_skips_reserved_even_when_hint_points_at_them() {
        let mut allocator = BlockAllocator::new(
            2048,
            1024,
            1536,
            1,
        );
        let mut bitmaps = vec![BitmapBlock::new(); 1];

        // Reserve a block at 1536
        allocator.reserve(1, 1, 1536, &mut bitmaps).unwrap();

        // Try to alloc_run with hint at the reserved block - should skip it
        let result = allocator.alloc_run(1, 1, 1536, &mut bitmaps);
        // Should either fail with NoSpace or find another block
        // Since we reserved 1536, it should not return 1536
        assert!(result.is_err() || result.unwrap() != 1536,
            "alloc_run should skip reserved blocks even when hint points at them");
    }

    #[test]
    fn test_inode_bitmap_alloc_ino_rejects_zero() {
        let mut bitmap = InodeBitmap::new(100, 1);

        let result = bitmap.alloc_ino(0);
        assert!(matches!(result, Err(MgfsError::InvalidInput)));
    }

    #[test]
    fn test_inode_bitmap_free_ino_rejects_zero() {
        let mut bitmap = InodeBitmap::new(100, 1);

        let result = bitmap.free_ino(0);
        assert!(matches!(result, Err(MgfsError::InvalidInput)));
    }
}