//! Extent implementation for MGFS
//!
//! Implements 16-byte extent records and MGEX indirect extent blocks per MGFS_SPEC.md §8.
//!
//! Extent-tree mutations are pure: helpers here return updated structures and never
//! touch the block device. Callers (mgfs-fuse / the journal layer) apply the
//! returned image blocks through a transaction and free deferred blocks themselves.

use crate::checksum::crc32c;
use crate::codec::{read_bytes, read_u16_le, read_u32_le, read_u64_le, write_bytes, write_u16_le, write_u32_le, write_u64_le};
use crate::error::{MgfsError, Result};
use crate::BLOCK_SIZE;

pub const EXTENT_SIZE: usize = 16;
pub const MGEX_MAGIC: [u8; 4] = *b"MGEX";
pub const EXTENT_BLOCK_MAX_ENTRIES: usize = 255;
pub const INLINE_EXTENT_MAX: usize = 4;
pub const MAX_TX_PAYLOAD_BLOCKS: usize = 509;
pub const MAX_LOGICAL_END: u64 = u32::MAX as u64;
pub const MAX_EXTENTS_PER_FILE: usize = 1020;

/// A 16-byte extent record (`logical_block`, `block_count`, `phys_block`)
/// per §8.1. `depth = 1` root slots share this wire layout but use separate
/// validation via `ExtentRoot::validate` / `validate_against_leaf`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Extent {
    pub logical_block: u32,
    pub block_count: u32,
    pub phys_block: u64,
}

/// A leaf MGEX block parsed from disk (entries only; header/CRC are verified by
/// `MgexBlock::decode`). `entries` are in strictly sorted, non-overlapping order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MgexEntries {
    pub entries: [Extent; EXTENT_BLOCK_MAX_ENTRIES],
    pub entry_count: u16,
}

impl MgexEntries {
    pub fn new() -> Self {
        Self {
            entries: [Extent { logical_block: 0, block_count: 0, phys_block: 0 }; EXTENT_BLOCK_MAX_ENTRIES],
            entry_count: 0,
        }
    }

    pub fn sorted_and_disjoint(&self) -> bool {
        for w in self.entries[..self.entry_count as usize].windows(2) {
            if w[0].logical_block as u64 + w[0].block_count as u64 > w[1].logical_block as u64 {
                return false;
            }
        }
        true
    }

    pub fn iter(&self) -> impl Iterator<Item = &Extent> {
        self.entries[..self.entry_count as usize].iter()
    }
}

impl Extent {
    pub fn encode(&self) -> [u8; EXTENT_SIZE] {
        let mut buf = [0u8; EXTENT_SIZE];
        write_u32_le(&mut buf, 0, self.logical_block).unwrap();
        write_u32_le(&mut buf, 4, self.block_count).unwrap();
        write_u64_le(&mut buf, 8, self.phys_block).unwrap();
        buf
    }

    pub fn decode(data: &[u8]) -> Result<Self> {
        if data.len() < EXTENT_SIZE {
            return Err(MgfsError::OutOfBounds);
        }
        Ok(Self {
            logical_block: read_u32_le(data, 0)?,
            block_count: read_u32_le(data, 4)?,
            phys_block: read_u64_le(data, 8)?,
        })
    }

    /// Validate a data extent against a device layout.
    ///
    /// Spec §8.1 range bounds use strict `<= u32::MAX` for the logical end
    /// (`logical_block + block_count`), so a one-block extent ending exactly at
    /// logical block `u32::MAX` is valid, but `u32::MAX + 1` is not.
    pub fn validate(&self, data_start: u64, total_blocks: u64) -> Result<()> {
        if self.block_count == 0 {
            return Err(MgfsError::Corrupt);
        }
        if self.phys_block == 0 || self.phys_block < data_start || self.phys_block >= total_blocks {
            return Err(MgfsError::Corrupt);
        }
        let end = self.phys_block.checked_add(self.block_count as u64).ok_or(MgfsError::Corrupt)?;
        if end > total_blocks {
            return Err(MgfsError::Corrupt);
        }
        let logical_end = (self.logical_block as u64)
            .checked_add(self.block_count as u64)
            .ok_or(MgfsError::Corrupt)?;
        if logical_end > u32::MAX as u64 {
            return Err(MgfsError::Corrupt);
        }
        Ok(())
    }

    /// Whether this extent is adjacent and contiguous to `prev`, eligible for
    /// coalescing per §8.3. Coalescing requires sorted adjacency and matching
    /// physical continuity; the combined logical span must still fit in u32.
    pub fn can_coalesce_with(&self, prev: &Extent) -> bool {
        if prev.block_count == 0 || self.block_count == 0 {
            return false;
        }
        if self.logical_block != prev.logical_block + prev.block_count {
            return false;
        }
        if self.phys_block != prev.phys_block + prev.block_count as u64 {
            return false;
        }
        let merged_logical_end = prev.logical_block as u64
            + prev.block_count as u64
            + self.block_count as u64;
        merged_logical_end <= u32::MAX as u64
    }

    /// Coalesce two adjacent extents into a single extent, preserving the
    /// physical start. `prev` must be the lower logical extent.
    pub fn coalesce(prev: &Extent, next: &Extent) -> Result<Extent> {
        if prev.logical_block as u64 + prev.block_count as u64 != next.logical_block as u64 {
            return Err(MgfsError::Corrupt);
        }
        if prev.phys_block + prev.block_count as u64 != next.phys_block {
            return Err(MgfsError::Corrupt);
        }
        let merged_logical_end = prev.logical_block as u64
            + prev.block_count as u64
            + next.block_count as u64;
        if merged_logical_end > u32::MAX as u64 {
            return Err(MgfsError::Corrupt);
        }
        Ok(Extent {
            logical_block: prev.logical_block,
            block_count: prev.block_count + next.block_count,
            phys_block: prev.phys_block,
        })
    }

    /// Resolve a logical block to `(phys_block, contiguous_blocks)` per §8.4.
    /// Returns `None` for a sparse logical gap. Pure and read-only.
    pub fn resolve(&self, logical_block: u64) -> Option<(u64, u32)> {
        let start = self.logical_block as u64;
        let end = start + self.block_count as u64;
        if logical_block < start || logical_block >= end {
            return None;
        }
        let offset = logical_block - start;
        Some((self.phys_block + offset, self.block_count - offset as u32))
    }
}

/// A 4096-byte MGEX indirect extent block (§8.2) holding up to 255 sorted
/// extents. Header: magic `"MGEX"`, `entry_count` (1..=255), `depth` (0),
/// `reserved` (0), entries at 0x00C, CRC-32C at 0xFFC.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MgexBlock {
    pub entry_count: u16,
    pub entries: [Extent; EXTENT_BLOCK_MAX_ENTRIES],
}

impl MgexBlock {
    pub fn encode(&self) -> [u8; BLOCK_SIZE] {
        let mut block = [0u8; BLOCK_SIZE];
        write_bytes(&mut block, 0, MGEX_MAGIC).unwrap();
        write_u16_le(&mut block, 0x004, self.entry_count).unwrap();
        write_u16_le(&mut block, 0x006, 0).unwrap(); // depth = 0
        write_u32_le(&mut block, 0x008, 0).unwrap(); // reserved = 0
        let mut pos = 0x00C;
        for i in 0..self.entry_count as usize {
            write_bytes(&mut block, pos, self.entries[i].encode()).unwrap();
            pos += EXTENT_SIZE;
        }
        let crc = crc32c(&block[..0xFFC]);
        write_u32_le(&mut block, 0xFFC, crc).unwrap();
        block
    }

    pub fn decode(data: &[u8; BLOCK_SIZE]) -> Result<Self> {
        let magic: [u8; 4] = read_bytes(data, 0)?;
        if magic != MGEX_MAGIC {
            return Err(MgfsError::Corrupt);
        }
        let entry_count = read_u16_le(data, 0x004)?;
        let depth = read_u16_le(data, 0x006)?;
        let reserved = read_u32_le(data, 0x008)?;
        if depth != 0 || reserved != 0 || entry_count == 0 || entry_count > EXTENT_BLOCK_MAX_ENTRIES as u16 {
            return Err(MgfsError::Corrupt);
        }

        let stored_crc = read_u32_le(data, 0xFFC)?;
        let expected_crc = crc32c(&data[..0xFFC]);
        if stored_crc != expected_crc {
            return Err(MgfsError::Corrupt);
        }

        let mut entries = [Extent { logical_block: 0, block_count: 0, phys_block: 0 }; EXTENT_BLOCK_MAX_ENTRIES];
        let mut pos = 0x00C;
        for i in 0..entry_count as usize {
            let buf: [u8; EXTENT_SIZE] = read_bytes(data, pos)?;
            entries[i] = Extent::decode(&buf)?;
            pos += EXTENT_SIZE;
        }

        // §8.2: slots entry_count..255 must be zero-filled (padding), and
        // entries must be sorted in strictly ascending logical_block with
        // zero overlap (`prev.logical + prev.count <= next.logical`).
        for i in (entry_count as usize)..EXTENT_BLOCK_MAX_ENTRIES {
            let slot = &entries[i];
            if slot.logical_block != 0 || slot.block_count != 0 || slot.phys_block != 0 {
                return Err(MgfsError::Corrupt);
            }
        }
        for w in entries[..entry_count as usize].windows(2) {
            if w[0].logical_block as u64 + w[0].block_count as u64 > w[1].logical_block as u64 {
                return Err(MgfsError::Corrupt);
            }
        }

        Ok(Self { entry_count, entries })
    }

    /// Extract just the used entries from a decoded MGEX block.
    pub fn entries(&self) -> MgexEntries {
        MgexEntries {
            entries: self.entries,
            entry_count: self.entry_count,
        }
    }
}

/// ExtentRoot represents a root slot when depth == 1
/// Per spec §8.3: root slots have special semantics for depth=1 inodes
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExtentRoot {
    pub logical_block: u32,
    pub block_count: u32,
    pub phys_block: u64,
}

impl ExtentRoot {
    pub fn encode(&self) -> [u8; EXTENT_SIZE] {
        let mut buf = [0u8; EXTENT_SIZE];
        write_u32_le(&mut buf, 0, self.logical_block).unwrap();
        write_u32_le(&mut buf, 4, self.block_count).unwrap();
        write_u64_le(&mut buf, 8, self.phys_block).unwrap();
        buf
    }

    pub fn decode(data: &[u8]) -> Result<Self> {
        if data.len() < EXTENT_SIZE {
            return Err(MgfsError::OutOfBounds);
        }
        Ok(Self {
            logical_block: read_u32_le(data, 0)?,
            block_count: read_u32_le(data, 4)?,
            phys_block: read_u64_le(data, 8)?,
        })
    }

    /// Validate a root slot for depth=1.
    /// Per spec §8.3: root slot validation for depth=1
    pub fn validate(&self, data_start: u64, total_blocks: u64) -> Result<()> {
        // block_count must be >= 1
        if self.block_count == 0 {
            return Err(MgfsError::Corrupt);
        }

        // phys_block points to ONE MGEX leaf block:
        // data_start <= root.phys_block && root.phys_block + 1 <= total_blocks
        // (never phys_block + block_count <= total_blocks)
        if self.phys_block < data_start || self.phys_block + 1 > total_blocks {
            return Err(MgfsError::Corrupt);
        }

        // logical_block + block_count must fit in u32 (strict <= u32::MAX)
        let logical_end = (self.logical_block as u64)
            .checked_add(self.block_count as u64)
            .ok_or(MgfsError::Corrupt)?;
        if logical_end > u32::MAX as u64 {
            return Err(MgfsError::Corrupt);
        }

        Ok(())
    }

    /// Check if this root spans a valid logical range
    /// Valid means: logical_end <= u32::MAX (i.e., logical_block + block_count fits in u32)
    pub fn has_valid_logical_span(&self) -> bool {
        if self.block_count == 0 {
            return false;
        }
        let logical_end = (self.logical_block as u64).saturating_add(self.block_count as u64);
        logical_end <= u32::MAX as u64
    }
}

/// Validate a depth-1 root slot against an actual decoded MGEX leaf.
///
/// §8.3 requires `root.logical_block == leaf.entries[0].logical_block`,
/// `root.block_count == (last.logical_block + last.block_count) - first.logical_block`,
/// and the leaf itself sorted and non-overlapping. `total_blocks` bounds the
/// leaf block (and therefore the MGEX block the root points to).
pub fn validate_against_leaf(root: &ExtentRoot, leaf: &MgexBlock, data_start: u64, total_blocks: u64) -> Result<()> {
    if root.block_count == 0 || leaf.entry_count == 0 {
        return Err(MgfsError::Corrupt);
    }
    if root.phys_block < data_start || root.phys_block >= total_blocks {
        return Err(MgfsError::Corrupt);
    }
    let first = &leaf.entries[0];
    let last = &leaf.entries[(leaf.entry_count as usize) - 1];
    let expected_logical = first.logical_block;
    if root.logical_block != expected_logical {
        return Err(MgfsError::Corrupt);
    }
    let expected_span = (last.logical_block as u64)
        .checked_add(last.block_count as u64)
        .ok_or(MgfsError::Corrupt)?
        - expected_logical as u64;
    if expected_span > u32::MAX as u64 {
        return Err(MgfsError::Corrupt);
    }
    if root.block_count as u64 != expected_span {
        return Err(MgfsError::Corrupt);
    }
    Ok(())
}

/// Read a single MGEX leaf block from `device`, decode it, and verify the
/// header/CRC. Pure I/O wrapper around `MgexBlock::decode`.
pub fn read_leaf<D: crate::block_device::BlockDevice>(
    device: &D,
    block: u64,
) -> Result<MgexBlock> {
    let mut buf = [0u8; BLOCK_SIZE];
    device.read_block(block, &mut buf)?;
    MgexBlock::decode(&buf)
}

/// Resolve `logical_block` to `(phys_block, contiguous_blocks)` per §8.4.
///
/// Read-only and pure with respect to the block device. `depth == 0` scans
/// the inline entries; depth 1 scans the provided root slots and uses
/// `leaf_reader` to fetch and CRC-verify the referenced MGEX leaf before a
/// binary search. Returns `None` for a sparse hole.
pub fn resolve_extent(
    inline_extents: &[Extent],
    roots: &[ExtentRoot],
    depth: u8,
    leaf_reader: impl Fn(u64) -> Result<MgexBlock>,
    logical_block: u64,
) -> Result<Option<(u64, u32)>> {
    if depth == 0 {
        for ext in inline_extents {
            if let Some(resolved) = ext.resolve(logical_block) {
                return Ok(Some(resolved));
            }
        }
        return Ok(None);
    }
    for root in roots {
        let start = root.logical_block as u64;
        let end = start + root.block_count as u64;
        if logical_block < start || logical_block >= end {
            continue;
        }
        let leaf = leaf_reader(root.phys_block)?;
        if leaf.entry_count == 0 {
            return Err(MgfsError::Corrupt);
        }
        // Binary search on sorted logical starts.
        let mut lo = 0usize;
        let mut hi = leaf.entry_count as usize;
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            let ext = &leaf.entries[mid];
            let ext_end = ext.logical_block as u64 + ext.block_count as u64;
            if logical_block < ext.logical_block as u64 {
                hi = mid;
            } else if logical_block >= ext_end {
                lo = mid + 1;
            } else {
                return Ok(Some(ext.resolve(logical_block).ok_or(MgfsError::Corrupt)?));
            }
        }
        return Ok(None);
    }
    Ok(None)
}

/// Zero-fill `buf[start..end]`; checked bounds, no `unsafe`.
pub fn zero_range(buf: &mut [u8], start: usize, end: usize) -> Result<()> {
    if start > end || end > buf.len() {
        return Err(MgfsError::OutOfBounds);
    }
    for i in start..end {
        buf[i] = 0;
    }
    Ok(())
}

/// §9: zero-fill the tail of the partial block `block` (`partial_offset` bytes
/// already valid) before sync, so an extending truncate cannot resurrect
/// deleted data. Reads the block from `device`, zeros
/// `[partial_offset, 4096)`, and writes it back. A no-op when `partial_offset`
/// is 0 or ≥ 4096 (not a partial block).
pub fn zero_tail_from_eof<D: crate::block_device::BlockDevice>(
    device: &D,
    block: u64,
    partial_offset: u64,
) -> Result<()> {
    if partial_offset == 0 || partial_offset >= 4096 {
        return Ok(());
    }
    let mut buf = [0u8; BLOCK_SIZE];
    device.read_block(block, &mut buf)?;
    let tail = partial_offset as usize;
    zero_range(&mut buf, tail, BLOCK_SIZE)?;
    device.write_block(block, &buf)
}

/// §8.3: pure planning helper that inserts `ext` into a sorted, non-overlapping
/// `existing` sequence, coalescing when adjacent and physically contiguous.
/// Returns the merged sequence, or `FileTooBig` when it would exceed
/// `MAX_EXTENTS_PER_FILE` (1,020). No device access, no deferred frees.
pub fn plan_insert_extent(existing: &[Extent], ext: Extent) -> Result<Vec<Extent>> {
    if existing.iter().any(|e| e.block_count == 0) {
        return Err(MgfsError::Corrupt);
    }
    if ext.block_count == 0 || ext.logical_block as u64 + ext.block_count as u64 > u32::MAX as u64 {
        return Err(MgfsError::Corrupt);
    }
    let mut merged: Vec<Extent> = Vec::with_capacity(existing.len() + 1);
    let mut inserted = false;
    for e in existing {
        if !inserted && ext.logical_block as u64 <= e.logical_block as u64 {
            // Try coalescing `ext` with the last merged extent first.
            if let Some(prev) = merged.last() {
                if prev.can_coalesce_with(&ext) {
                    if let Ok(m) = Extent::coalesce(prev, &ext) {
                        merged.last_mut().unwrap().clone_from(&m);
                        inserted = true;
                    }
                }
            }
            if !inserted {
                merged.push(ext);
                inserted = true;
            }
        }
        if inserted {
            if let Some(prev) = merged.last() {
                if prev.can_coalesce_with(e) {
                    if let Ok(m) = Extent::coalesce(prev, e) {
                        merged.last_mut().unwrap().clone_from(&m);
                        continue;
                    }
                }
            }
        }
        merged.push(e.clone());
    }
    if !inserted {
        if let Some(prev) = merged.last() {
            if prev.can_coalesce_with(&ext) {
                if let Ok(m) = Extent::coalesce(prev, &ext) {
                    merged.last_mut().unwrap().clone_from(&m);
                    return Ok(merged);
                }
            }
        }
        merged.push(ext);
    }
    let mut prev_end: Option<u64> = None;
    for e in &merged {
        let start = e.logical_block as u64;
        let end = start + e.block_count as u64;
        if end > u32::MAX as u64 {
            return Err(MgfsError::Corrupt);
        }
        if let Some(p) = prev_end {
            if p > start {
                return Err(MgfsError::Corrupt);
            }
        }
        prev_end = Some(end);
    }
    if merged.len() > MAX_EXTENTS_PER_FILE {
        return Err(MgfsError::FileTooBig);
    }
    Ok(merged)
}

/// §9: plan a chunked shrink/truncate as a tail-inward sequence of extents to
/// reclaim. Whole blocks with `logical_block >= ceil(new_size / 4096)` are
/// dropped; an extent straddling the boundary is left for the partial-block
/// zero-fill step. Pure: returns extents in tail-first order.
pub fn plan_chunked_truncate(extents: &[Extent], new_size: u64) -> Result<Vec<Extent>> {
    let keep_blocks = if new_size % 4096 == 0 {
        (new_size / 4096) as u64
    } else {
        (new_size / 4096) as u64 + 1
    };
    let keep_blocks = keep_blocks.min(u32::MAX as u64);
    let mut plan: Vec<Extent> = Vec::new();
    for e in extents.iter().rev() {
        let e_end = e.logical_block as u64 + e.block_count as u64;
        if e_end <= keep_blocks {
            break;
        }
        if e.logical_block as u64 >= keep_blocks {
            plan.push(*e);
        } else {
            // Straddling extent: leave for partial-block zero-fill by caller.
            break;
        }
    }
    plan.sort_by_key(|e| e.logical_block);
    plan.reverse();
    Ok(plan)
}

/// §9: plan the chunked reclamation of an unlinked (`nlink == 0`) inode.
/// Returns extents in logical order; the caller batches them into sequential
/// transactions bounded by `MAX_TX_PAYLOAD_BLOCKS` and empties the inode slot
/// only when zero extents remain. Pure.
pub fn plan_chunked_reclaim(extents: &[Extent]) -> Result<Vec<Extent>> {
    let mut plan: Vec<Extent> = extents.to_vec();
    plan.sort_by_key(|e| e.logical_block);
    if plan.len() > MAX_EXTENTS_PER_FILE {
        return Err(MgfsError::FileTooBig);
    }
    Ok(plan)
}

/// §9: plan `unlink` for an inode: `nlink` becomes 0, extents are left intact
/// until `open_refs` hits 0 and `reclaim` runs. Pure: returns the new nlink
/// and an unchanged extent list for the later reclaim step.
pub fn plan_unlink_inode(extents: &[Extent]) -> (u32, Vec<Extent>) {
    (0, extents.to_vec())
}

/// ExtentMutation provides helper functions for extent tree mutations
/// These are pure functions that return updated images without writing to disk
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExtentMutation {
    pub inline_extents: [Extent; INLINE_EXTENT_MAX],
    pub inline_count: u8,
    pub depth: u8,
    pub need_promotion: bool,
}

impl ExtentMutation {
    pub fn new() -> Self {
        Self {
            inline_extents: [Extent { logical_block: 0, block_count: 0, phys_block: 0 }; INLINE_EXTENT_MAX],
            inline_count: 0,
            depth: 0,
            need_promotion: false,
        }
    }

    /// Add an extent at a specific position, maintaining sorted order.
    ///
    /// Pure: this mutates only the in-memory mutation struct. The audit requires
    /// a write-free path; callers apply the resulting image through a TX.
    /// Returns `FileTooBig` when capacity is exhausted or the position is invalid.
    pub fn insert_extent(&mut self, ext: Extent, pos: usize) -> Result<()> {
        if pos > self.inline_count as usize || pos >= INLINE_EXTENT_MAX {
            return Err(MgfsError::OutOfBounds);
        }
        if self.inline_count >= INLINE_EXTENT_MAX as u8 {
            return Err(MgfsError::FileTooBig);
        }
        if !self.is_sorted_position(pos, &ext) {
            return Err(MgfsError::Corrupt);
        }
        // Shift existing extents
        for i in (pos..self.inline_count as usize).rev() {
            self.inline_extents[i + 1] = self.inline_extents[i];
        }
        self.inline_extents[pos] = ext;
        self.inline_count += 1;
        Ok(())
    }

    /// Insert `ext` into this mutation's extent sequence at the position that
    /// keeps strictly ascending `logical_block` order, coalescing when adjacent
    /// and physically contiguous. Returns the new count.
    pub fn insert_extent_sorted(&mut self, ext: Extent) -> Result<u8> {
        if self.inline_count as usize >= INLINE_EXTENT_MAX {
            return Err(MgfsError::FileTooBig);
        }
        let logical_end = ext.logical_block as u64 + ext.block_count as u64;
        if logical_end > u32::MAX as u64 {
            return Err(MgfsError::Corrupt);
        }
        let pos = self
            .inline_extents[..self.inline_count as usize]
            .iter()
            .position(|e| e.logical_block > ext.logical_block)
            .unwrap_or(self.inline_count as usize);
        // Try coalescing with the extent before the insertion point
        if pos > 0 {
            let prev = self.inline_extents[pos - 1];
            if prev.can_coalesce_with(&ext) {
                if let Ok(merged) = Extent::coalesce(&prev, &ext) {
                    self.inline_extents[pos - 1] = merged;
                    return Ok(self.inline_count);
                }
            }
        }
        // Try coalescing with the extent after the insertion point
        if pos < self.inline_count as usize {
            let next = self.inline_extents[pos];
            if ext.can_coalesce_with(&next) {
                if let Ok(merged) = Extent::coalesce(&ext, &next) {
                    // Replace both extents at pos..pos+1 with the merged extent
                    self.inline_extents[pos] = merged;
                    for i in pos..self.inline_count as usize - 1 {
                        self.inline_extents[i] = self.inline_extents[i + 1];
                    }
                    self.inline_count -= 1;
                    return Ok(self.inline_count);
                }
            }
        }
        self.insert_extent(ext, pos)?;
        Ok(self.inline_count)
    }

    /// Remove extent at position, shifting subsequent extents left.
    /// Pure: only touches the in-memory mutation struct.
    pub fn remove_extent(&mut self, pos: usize) -> Result<()> {
        if pos >= self.inline_count as usize {
            return Err(MgfsError::NotFound);
        }
        for i in pos..self.inline_count as usize - 1 {
            self.inline_extents[i] = self.inline_extents[i + 1];
        }
        self.inline_extents[self.inline_count as usize - 1] =
            Extent { logical_block: 0, block_count: 0, phys_block: 0 };
        self.inline_count -= 1;
        Ok(())
    }

    /// Check if extent count exceeds inline capacity
    pub fn needs_mgex(&self) -> bool {
        self.inline_count as usize > INLINE_EXTENT_MAX
    }

    fn is_sorted_position(&self, pos: usize, ext: &Extent) -> bool {
        if pos > self.inline_count as usize {
            return false;
        }
        // When inserting at pos (where pos may equal inline_count for append),
        // check that the previous extent (if any) ends before ext.logical_block
        if pos > 0 {
            let prev = &self.inline_extents[pos - 1];
            if prev.logical_block as u64 + prev.block_count as u64 > ext.logical_block as u64 {
                return false;
            }
        }
        // When inserting not at the end, check that ext ends before the next one
        if pos < self.inline_count as usize {
            let next = &self.inline_extents[pos];
            if ext.logical_block as u64 + ext.block_count as u64 > next.logical_block as u64 {
                return false;
            }
        }
        true
    }
}

impl Default for ExtentMutation {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_extent_encode_decode() {
        let ext = Extent {
            logical_block: 10,
            block_count: 5,
            phys_block: 100,
        };
        let encoded = ext.encode();
        let decoded = Extent::decode(&encoded).unwrap();
        assert_eq!(ext, decoded);
    }

    #[test]
    fn test_extent_validate_valid() {
        let ext = Extent {
            logical_block: 10,
            block_count: 5,
            phys_block: 100,
        };
        assert!(ext.validate(50, 1000).is_ok());
    }

    #[test]
    fn test_extent_validate_phys_block_zero_forbidden() {
        let ext = Extent {
            logical_block: 0,
            block_count: 1,
            phys_block: 0,
        };
        assert!(matches!(ext.validate(1, 1000), Err(MgfsError::Corrupt)));
    }

    #[test]
    fn test_extent_validate_phys_block_out_of_range() {
        let ext = Extent {
            logical_block: 0,
            block_count: 1,
            phys_block: 10000,
        };
        assert!(matches!(ext.validate(1, 1000), Err(MgfsError::Corrupt)));
    }

    #[test]
    fn test_extent_validate_block_count_zero() {
        let ext = Extent {
            logical_block: 0,
            block_count: 0,
            phys_block: 100,
        };
        assert!(matches!(ext.validate(1, 1000), Err(MgfsError::Corrupt)));
    }

    #[test]
    fn test_extent_validate_physical_range_overflow() {
        let ext = Extent {
            logical_block: 0,
            block_count: u32::MAX,
            phys_block: u64::MAX - 1,
        };
        assert!(matches!(ext.validate(1, u64::MAX), Err(MgfsError::Corrupt)));
    }

    #[test]
    fn test_extent_validate_logical_range_overflow() {
         let ext = Extent {
            logical_block: u32::MAX - 1,
            block_count: 10,
            phys_block: 100,
        };
        assert!(matches!(ext.validate(50, 100000), Err(MgfsError::Corrupt)));
    }

    #[test]
    fn test_mgex_encode_decode() {
        let mut entries = [Extent { logical_block: 0, block_count: 0, phys_block: 0 }; 255];
        entries[0] = Extent { logical_block: 0, block_count: 100, phys_block: 50 };
        entries[1] = Extent { logical_block: 100, block_count: 50, phys_block: 150 };

        let mgex = MgexBlock {
            entry_count: 2,
            entries,
        };
        let encoded = mgex.encode();
        let decoded = MgexBlock::decode(&encoded).unwrap();
        assert_eq!(mgex.entry_count, decoded.entry_count);
        assert_eq!(mgex.entries[0], decoded.entries[0]);
        assert_eq!(mgex.entries[1], decoded.entries[1]);
    }

    #[test]
    fn test_mgex_bad_magic() {
        let mut block = [0u8; BLOCK_SIZE];
        write_bytes(&mut block, 0, *b"BAAD").unwrap();
        assert!(matches!(MgexBlock::decode(&block), Err(MgfsError::Corrupt)));
    }

    #[test]
    fn test_mgex_bad_crc() {
        let mut entries = [Extent { logical_block: 0, block_count: 0, phys_block: 0 }; 255];
        entries[0] = Extent { logical_block: 0, block_count: 100, phys_block: 50 };
        let mgex = MgexBlock {
            entry_count: 1,
            entries,
        };
        let mut block = mgex.encode();
        block[0] ^= 0xFF;
        assert!(matches!(MgexBlock::decode(&block), Err(MgfsError::Corrupt)));
    }

    #[test]
    fn test_mgex_entry_count_zero() {
        let mut block = [0u8; BLOCK_SIZE];
        write_bytes(&mut block, 0, MGEX_MAGIC).unwrap();
        write_u16_le(&mut block, 0x004, 0).unwrap();
        let crc = crc32c(&block[..0xFFC]);
        write_u32_le(&mut block, 0xFFC, crc).unwrap();
        assert!(matches!(MgexBlock::decode(&block), Err(MgfsError::Corrupt)));
    }

    #[test]
    fn test_mgex_entry_count_too_many() {
        let mut block = [0u8; BLOCK_SIZE];
        write_bytes(&mut block, 0, MGEX_MAGIC).unwrap();
        write_u16_le(&mut block, 0x004, 256).unwrap();
        let crc = crc32c(&block[..0xFFC]);
        write_u32_le(&mut block, 0xFFC, crc).unwrap();
        assert!(matches!(MgexBlock::decode(&block), Err(MgfsError::Corrupt)));
    }

    #[test]
    fn test_mgex_nonzero_depth() {
        let mut block = [0u8; BLOCK_SIZE];
        write_bytes(&mut block, 0, MGEX_MAGIC).unwrap();
        write_u16_le(&mut block, 0x004, 1).unwrap();
        write_u16_le(&mut block, 0x006, 1).unwrap();
        let crc = crc32c(&block[..0xFFC]);
        write_u32_le(&mut block, 0xFFC, crc).unwrap();
        assert!(matches!(MgexBlock::decode(&block), Err(MgfsError::Corrupt)));
    }

    #[test]
    fn test_extent_root_encode_decode() {
        let root = ExtentRoot {
            logical_block: 10,
            block_count: 5,
            phys_block: 600,
        };
        let encoded = root.encode();
        let decoded = ExtentRoot::decode(&encoded).unwrap();
        assert_eq!(root, decoded);
    }

    #[test]
    fn test_extent_root_validate_valid() {
        let root = ExtentRoot {
            logical_block: 10,
            block_count: 5,
            phys_block: 600,
        };
        assert!(root.validate(50, 1000).is_ok());
    }

    #[test]
    fn test_extent_root_validate_block_count_zero() {
        let root = ExtentRoot {
            logical_block: 0,
            block_count: 0,
            phys_block: 600,
        };
        assert!(matches!(root.validate(50, 1000), Err(MgfsError::Corrupt)));
    }

    #[test]
    fn test_extent_root_validate_phys_block_out_of_range() {
        let root = ExtentRoot {
            logical_block: 10,
            block_count: 5,
            phys_block: 50, // Must be >= data_start (50) and phys_block + 1 <= total_blocks
        };
        assert!(matches!(root.validate(100, 1000), Err(MgfsError::Corrupt)));
    }

    #[test]
    fn test_extent_root_has_valid_logical_span() {
        // logical_block + block_count > u32::MAX -> invalid
        let root = ExtentRoot {
            logical_block: u32::MAX - 1,
            block_count: 2,
            phys_block: 600,
        };
        assert!(!root.has_valid_logical_span());

        let root2 = ExtentRoot {
            logical_block: 0,
            block_count: 100,
            phys_block: 600,
        };
        assert!(root2.has_valid_logical_span());
    }

    #[test]
    fn test_extent_mutation_new() {
        let m = ExtentMutation::new();
        assert_eq!(m.inline_count, 0);
        assert_eq!(m.depth, 0);
        assert!(!m.need_promotion);
    }

    #[test]
    fn test_extent_mutation_insert_extent() {
        let mut m = ExtentMutation::new();
        let ext = Extent { logical_block: 10, block_count: 5, phys_block: 100 };
        assert!(m.insert_extent(ext, 0).is_ok());
        assert_eq!(m.inline_count, 1);
        assert_eq!(m.inline_extents[0], ext);
    }

    #[test]
    fn test_extent_mutation_insert_too_many() {
        let mut m = ExtentMutation::new();
        for i in 0..INLINE_EXTENT_MAX {
            let ext = Extent {
                logical_block: i as u32,
                block_count: 1,
                phys_block: 100 + i as u64,
            };
            assert!(m.insert_extent(ext, i).is_ok());
        }
        assert_eq!(m.inline_count, INLINE_EXTENT_MAX as u8);

        // One more should fail
        let ext = Extent { logical_block: 100, block_count: 1, phys_block: 200 };
        assert!(matches!(m.insert_extent(ext, 0), Err(MgfsError::FileTooBig)));
    }

    #[test]
    fn test_extent_mutation_remove_extent() {
        let mut m = ExtentMutation::new();
        let ext1 = Extent { logical_block: 0, block_count: 1, phys_block: 100 };
        let ext2 = Extent { logical_block: 1, block_count: 1, phys_block: 101 };

        m.insert_extent(ext1, 0).unwrap();
        m.insert_extent(ext2, 1).unwrap();

        assert!(m.remove_extent(0).is_ok());
        assert_eq!(m.inline_count, 1);
        assert_eq!(m.inline_extents[0], ext2);
    }

    #[test]
    fn test_extent_mutation_needs_mgex() {
        let m = ExtentMutation::new();
        assert!(!m.needs_mgex());

        let mut m2 = ExtentMutation::new();
        for i in 0..INLINE_EXTENT_MAX {
            let ext = Extent {
                logical_block: i as u32,
                block_count: 1,
                phys_block: 100 + i as u64,
            };
            m2.insert_extent(ext, i).unwrap();
        }
        assert!(!m2.needs_mgex());

        // Force promotion by setting count > INLINE_EXTENT_MAX
        let mut m3 = ExtentMutation::new();
        m3.inline_count = (INLINE_EXTENT_MAX + 1) as u8;
        assert!(m3.needs_mgex());
    }

    #[test]
    fn test_constants_defined() {
        assert_eq!(INLINE_EXTENT_MAX, 4);
        assert_eq!(MAX_TX_PAYLOAD_BLOCKS, 509);
        assert_eq!(MAX_LOGICAL_END, u32::MAX as u64);
    }
}