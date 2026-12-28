//! Write-Ahead Log (WAL) implementation for MGFS
//!
//! Implements single-transaction group-commit metadata-only WAL
//! per MGFS_SPEC.md §11 and §12.

use crate::block_device::{BlockDevice, BLOCK_SIZE};
use crate::checksum::crc32c;
use crate::codec::{read_u32_le, read_u64_le, write_u32_le, write_u64_le};
use crate::error::{MgfsError, Result};
use crate::superblock::{
    load_and_select_superblock, repair_superblock_mirror, write_superblock_mirror, Superblock,
};

pub const MGTB_MAGIC: [u8; 4] = *b"MGTB";
pub const MGTC_MAGIC: [u8; 4] = *b"MGTC";
pub const MAX_TX_PAYLOAD_BLOCKS: usize = 509;
pub const MAX_TX_BLOCKS: usize = 511;
pub const MIN_JOURNAL_BLOCKS: usize = 512;
pub const RING_OVERHEAD_BLOCKS: usize = 1;
pub const MIN_JOURNAL_BLOCKS_CHECK: usize = MAX_TX_BLOCKS + RING_OVERHEAD_BLOCKS;
pub const TX_BEGIN_SIZE: usize = BLOCK_SIZE;
pub const TX_COMMIT_SIZE: usize = BLOCK_SIZE;

#[derive(Debug, Clone)]
pub struct TxBegin {
    pub magic: [u8; 4],
    pub block_count: u32,
    pub seq: u64,
    pub target_blocks: [u64; MAX_TX_PAYLOAD_BLOCKS],
    pub reserved: u32,
    pub checksum: u32,
}

impl TxBegin {
    pub fn new(seq: u64, target_blocks: &[u64]) -> Result<Self> {
        if target_blocks.is_empty() || target_blocks.len() > MAX_TX_PAYLOAD_BLOCKS {
            return Err(MgfsError::InvalidInput);
        }
        let mut tb = [0u64; MAX_TX_PAYLOAD_BLOCKS];
        tb[..target_blocks.len()].copy_from_slice(target_blocks);
        let mut t = Self {
            magic: MGTB_MAGIC,
            block_count: target_blocks.len() as u32,
            seq,
            target_blocks: tb,
            reserved: 0,
            checksum: 0,
        };
        t.checksum = t.compute_checksum();
        Ok(t)
    }

    pub fn compute_checksum(&self) -> u32 {
        let mut buf = [0u8; BLOCK_SIZE];
        buf[0..4].copy_from_slice(&self.magic);
        write_u32_le(&mut buf, 4, self.block_count).unwrap();
        write_u64_le(&mut buf, 8, self.seq).unwrap();
        for (i, &tb) in self.target_blocks.iter().enumerate() {
            write_u64_le(&mut buf, 16 + i * 8, tb).unwrap();
        }
        write_u32_le(&mut buf, BLOCK_SIZE - 8, self.reserved).unwrap();
        crc32c(&buf[..BLOCK_SIZE - 4])
    }

    pub fn encode(&self) -> [u8; BLOCK_SIZE] {
        let mut buf = [0u8; BLOCK_SIZE];
        buf[0..4].copy_from_slice(&self.magic);
        write_u32_le(&mut buf, 4, self.block_count).unwrap();
        write_u64_le(&mut buf, 8, self.seq).unwrap();
        for (i, &tb) in self.target_blocks.iter().enumerate() {
            write_u64_le(&mut buf, 16 + i * 8, tb).unwrap();
        }
        write_u32_le(&mut buf, BLOCK_SIZE - 8, self.reserved).unwrap();
        let crc = crc32c(&buf[..BLOCK_SIZE - 4]);
        write_u32_le(&mut buf, BLOCK_SIZE - 4, crc).unwrap();
        buf
    }

    pub fn decode(buf: &[u8; BLOCK_SIZE]) -> Result<Self> {
        if buf[0..4] != MGTB_MAGIC {
            return Err(MgfsError::Corrupt);
        }
        let block_count = read_u32_le(buf, 4)?;
        if block_count == 0 || block_count > MAX_TX_PAYLOAD_BLOCKS as u32 {
            return Err(MgfsError::Corrupt);
        }
        let seq = read_u64_le(buf, 8)?;
        let mut target_blocks = [0u64; MAX_TX_PAYLOAD_BLOCKS];
        for i in 0..MAX_TX_PAYLOAD_BLOCKS {
            target_blocks[i] = read_u64_le(buf, 16 + i * 8)?;
        }
        let reserved = read_u32_le(buf, BLOCK_SIZE - 8)?;
        let checksum = read_u32_le(buf, BLOCK_SIZE - 4)?;
        if reserved != 0 {
            return Err(MgfsError::Corrupt);
        }
        let computed = crc32c(&buf[..BLOCK_SIZE - 4]);
        if computed != checksum {
            return Err(MgfsError::ChecksumMismatch);
        }
        Ok(Self {
            magic: MGTB_MAGIC,
            block_count,
            seq,
            target_blocks,
            reserved,
            checksum,
        })
    }

    pub fn validate_target_blocks(
        &self,
        total_blocks: u64,
        journal_start: u64,
        journal_blocks: u64,
    ) -> Result<()> {
        use std::collections::HashSet;
        let mut seen = HashSet::new();
        for i in 0..self.block_count as usize {
            let tb = self.target_blocks[i];
            // target_blocks must not reference superblocks (0, 1), journal blocks, or out-of-range
            if tb == 0 || tb == 1 {
                return Err(MgfsError::InvalidInput);
            }
            if tb >= journal_start && tb - journal_start < journal_blocks {
                return Err(MgfsError::InvalidInput);
            }
            if tb >= total_blocks {
                return Err(MgfsError::InvalidInput);
            }
            if !seen.insert(tb) {
                return Err(MgfsError::InvalidInput);
            }
        }
        // remaining slots must be 0
        for i in self.block_count as usize..MAX_TX_PAYLOAD_BLOCKS {
            if self.target_blocks[i] != 0 {
                return Err(MgfsError::InvalidInput);
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone)]
pub struct TxCommit {
    pub magic: [u8; 4],
    pub block_count: u32,
    pub seq: u64,
    pub payload_crc: u32,
    pub reserved: [u8; 4072],
    pub checksum: u32,
}

impl TxCommit {
    pub fn new(block_count: u32, seq: u64, payload_crc: u32) -> Self {
        Self {
            magic: MGTC_MAGIC,
            block_count,
            seq,
            payload_crc,
            reserved: [0u8; 4072],
            checksum: 0,
        }
    }

    pub fn encode(&self) -> [u8; BLOCK_SIZE] {
        let mut buf = [0u8; BLOCK_SIZE];
        buf[0..4].copy_from_slice(&self.magic);
        write_u32_le(&mut buf, 4, self.block_count).unwrap();
        write_u64_le(&mut buf, 8, self.seq).unwrap();
        write_u32_le(&mut buf, 16, self.payload_crc).unwrap();
        let crc = crc32c(&buf[..BLOCK_SIZE - 4]);
        write_u32_le(&mut buf, BLOCK_SIZE - 4, crc).unwrap();
        buf
    }

    pub fn decode(buf: &[u8; BLOCK_SIZE]) -> Result<Self> {
        if buf[0..4] != MGTC_MAGIC {
            return Err(MgfsError::Corrupt);
        }
        let block_count = read_u32_le(buf, 4)?;
        let seq = read_u64_le(buf, 8)?;
        let payload_crc = read_u32_le(buf, 16)?;
        // check reserved is all zero
        if buf[20..BLOCK_SIZE - 4] != [0u8; 4072] {
            return Err(MgfsError::Corrupt);
        }
        let checksum = read_u32_le(buf, BLOCK_SIZE - 4)?;
        let computed = crc32c(&buf[..BLOCK_SIZE - 4]);
        if computed != checksum {
            return Err(MgfsError::ChecksumMismatch);
        }
        Ok(Self {
            magic: MGTC_MAGIC,
            block_count,
            seq,
            payload_crc,
            reserved: [0u8; 4072],
            checksum,
        })
    }

    pub fn validate(&self, tx_begin: &TxBegin) -> Result<()> {
        if self.block_count != tx_begin.block_count {
            return Err(MgfsError::Corrupt);
        }
        if self.seq != tx_begin.seq {
            return Err(MgfsError::Corrupt);
        }
        Ok(())
    }
}

pub fn compute_payload_crc(tx_begin: &TxBegin, payloads: &[&[u8; BLOCK_SIZE]]) -> u32 {
    let mut buf = Vec::with_capacity(BLOCK_SIZE + payloads.len() * BLOCK_SIZE);
    buf.extend_from_slice(&tx_begin.encode());
    for p in payloads {
        buf.extend_from_slice(*p);
    }
    crc32c(&buf)
}

/// Result of scanning for next committed transaction
pub struct CommittedTx {
    pub seq: u64,
    pub block_count: u32,
    pub journal_tail: u64,
    pub payloads: Vec<[u8; BLOCK_SIZE]>,
    pub target_blocks: Vec<u64>,
}

/// Scan for next committed transaction at journal_tail.
/// Returns Ok(None) if no valid transaction found or lap protection triggers.
pub fn scan_next_committed_tx<D: BlockDevice>(
    dev: &D,
    journal_start: u64,
    journal_blocks: u64,
    journal_tail: u64,
    journal_seq: u64,
    total_blocks: u64,
) -> Result<Option<CommittedTx>> {
    if journal_tail >= journal_blocks || journal_blocks > total_blocks {
        return Err(MgfsError::InvalidInput);
    }
    // Ring index -> physical block.
    let slot = |n: u64| {
        journal_start
            .checked_add((journal_tail + n) % journal_blocks)
            .ok_or(MgfsError::ArithmeticOverflow)
    };

    let mut rx_begin_buf = [0u8; BLOCK_SIZE];
    dev.read_block(slot(0)?, &mut rx_begin_buf)?;

    let tx_begin = match TxBegin::decode(&rx_begin_buf) {
        Ok(tb) => tb,
        Err(_) => return Ok(None),
    };

    // Lap-protection rule: stop if seq not strictly greater than journal_seq
    if tx_begin.seq <= journal_seq {
        return Ok(None);
    }

    // Validate expected_seq = journal_seq + 1
    let expected_seq = journal_seq
        .checked_add(1)
        .ok_or(MgfsError::ArithmeticOverflow)?;
    if tx_begin.seq != expected_seq {
        return Ok(None);
    }

    // Validate block_count is in valid range
    if tx_begin.block_count == 0 || tx_begin.block_count > MAX_TX_PAYLOAD_BLOCKS as u32 {
        return Ok(None);
    }

    // Validate target_blocks
    let block_count = tx_begin.block_count as usize;
    if tx_begin
        .validate_target_blocks(total_blocks, journal_start, journal_blocks).is_err() {
        return Ok(None);
    }

    // Calculate TX_COMMIT position
    let mut rx_commit_buf = [0u8; BLOCK_SIZE];
    dev.read_block(slot(1 + block_count as u64)?, &mut rx_commit_buf)?;

    let tx_commit = match TxCommit::decode(&rx_commit_buf) {
        Ok(tc) => tc,
        Err(_) => return Ok(None),
    };

    // Validate TX_COMMIT matches TX_BEGIN
    if tx_commit.validate(&tx_begin).is_err() {
        return Ok(None);
    }

    // Read all payload blocks
    let mut payloads = Vec::with_capacity(block_count);
    for i in 0..block_count {
        let mut payload = [0u8; BLOCK_SIZE];
        dev.read_block(slot(1 + i as u64)?, &mut payload)?;
        payloads.push(payload);
    }

    // Verify payload_crc
    let payloads_refs: Vec<&[u8; BLOCK_SIZE]> = payloads.iter().collect();
    let payload_crc = compute_payload_crc(&tx_begin, &payloads_refs);
    if payload_crc != tx_commit.payload_crc {
        return Ok(None);
    }

    // Extract target_blocks for replay
    let target_blocks: Vec<u64> = tx_begin.target_blocks[..block_count].to_vec();

    // Calculate new journal_tail
    let new_journal_tail = (journal_tail + 1 + block_count as u64 + 1) % journal_blocks;

    Ok(Some(CommittedTx {
        seq: tx_begin.seq,
        block_count: tx_begin.block_count,
        journal_tail: new_journal_tail,
        payloads,
        target_blocks,
    }))
}

/// Replay a committed transaction by writing payloads and syncing.
/// Writes each payload to its target block as specified in the transaction begin record.
pub fn replay_tx<D: BlockDevice>(dev: &D, tx: &CommittedTx) -> Result<()> {
    for (i, payload) in tx.payloads.iter().enumerate() {
        let target_block = tx.target_blocks[i];
        dev.write_block(target_block, payload)?;
    }
    dev.sync()?;
    Ok(())
}

/// Commit one transaction with the six barriers of MGFS_SPEC.md §12.3.
///
/// The caller must have written the file data already, and must treat any error as
/// terminal (read-only until remount and `recover`). `sb` changes only on success.
pub fn commit_tx<D: BlockDevice>(
    dev: &D,
    sb: &mut Superblock,
    blocks: &[(u64, [u8; BLOCK_SIZE])],
) -> Result<()> {
    let n = blocks.len() as u64;
    if n + 2 >= sb.journal_blocks || sb.journal_tail >= sb.journal_blocks {
        return Err(MgfsError::InvalidInput);
    }
    let seq = sb
        .journal_seq
        .checked_add(1)
        .ok_or(MgfsError::ArithmeticOverflow)?;
    let targets: Vec<u64> = blocks.iter().map(|b| b.0).collect();
    let begin = TxBegin::new(seq, &targets)?;
    begin.validate_target_blocks(sb.total_blocks, sb.journal_start, sb.journal_blocks)?;
    let payloads: Vec<&[u8; BLOCK_SIZE]> = blocks.iter().map(|b| &b.1).collect();
    let commit = TxCommit::new(n as u32, seq, compute_payload_crc(&begin, &payloads));
    let (start, len, tail) = (sb.journal_start, sb.journal_blocks, sb.journal_tail);
    let slot = |i: u64| start + (tail + i) % len;

    dev.sync()?; // 1: file data
    dev.write_block(slot(0), &begin.encode())?;
    for (i, payload) in payloads.iter().enumerate() {
        dev.write_block(slot(1 + i as u64), payload)?;
    }
    dev.sync()?; // 2: begin + payload
    dev.write_block(slot(1 + n), &commit.encode())?;
    dev.sync()?; // 3: committed
    for (target, payload) in blocks {
        dev.write_block(*target, payload)?;
    }
    dev.sync()?; // 4: checkpoint

    let mut next = *sb;
    next.journal_seq = seq;
    next.journal_tail = (tail + n + 2) % len;
    write_superblock_mirror(dev, &mut next)?; // 5 and 6
    *sb = next;
    Ok(())
}

/// Mount-time recovery: replay a committed transaction and repair the superblock mirrors.
pub fn recover<D: BlockDevice>(dev: &D) -> Result<Superblock> {
    let status = load_and_select_superblock(dev)?;
    let mut sb = status.superblock;
    let tx = scan_next_committed_tx(
        dev,
        sb.journal_start,
        sb.journal_blocks,
        sb.journal_tail,
        sb.journal_seq,
        sb.total_blocks,
    )?;
    if let Some(tx) = tx {
        replay_tx(dev, &tx)?;
        sb.journal_seq = tx.seq;
        sb.journal_tail = tx.journal_tail;
        write_superblock_mirror(dev, &mut sb)?;
    } else if let Some(mirror) = status.mirror_to_repair {
        repair_superblock_mirror(dev, &sb, mirror)?;
    }
    Ok(sb)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_tx_begin_round_trip() {
        let targets = vec![2u64, 3, 4];
        let tb = TxBegin::new(1, &targets).unwrap();
        let encoded = tb.encode();
        let decoded = TxBegin::decode(&encoded).unwrap();
        assert_eq!(tb.seq, decoded.seq);
        assert_eq!(tb.block_count, decoded.block_count);
    }

    #[test]
    fn test_tx_commit_round_trip() {
        let tc = TxCommit::new(3, 1, 0x12345678);
        let encoded = tc.encode();
        let decoded = TxCommit::decode(&encoded).unwrap();
        assert_eq!(tc.seq, decoded.seq);
        assert_eq!(tc.block_count, decoded.block_count);
        assert_eq!(tc.payload_crc, decoded.payload_crc);
    }

    #[test]
    fn test_tx_begin_empty_target_blocks() {
        let targets: Vec<u64> = vec![];
        let result = TxBegin::new(1, &targets);
        assert!(result.is_err());
    }

    #[test]
    fn test_tx_commit_bad_magic() {
        let mut buf = [0u8; BLOCK_SIZE];
        buf[0..4].copy_from_slice(b"XXXX");
        let result = TxCommit::decode(&buf);
        assert!(result.is_err());
    }

    #[test]
    fn test_tx_begin_bad_checksum() {
        // Create a valid TxBegin, then corrupt it after encoding
        let tb = TxBegin::new(1, &[2, 3]).unwrap();
        let mut encoded = tb.encode();
        // Corrupt the checksum in the encoded buffer
        write_u32_le(&mut encoded, BLOCK_SIZE - 4, 0xDEADBEEF).unwrap();
        let result = TxBegin::decode(&encoded);
        assert!(result.is_err());
    }

    fn write_tx(dev: &crate::block_device::MemBlockDevice, tail: u64, target: u64) {
        let begin = TxBegin::new(1, &[target]).unwrap();
        let payload = [7u8; BLOCK_SIZE];
        let commit = TxCommit::new(1, 1, compute_payload_crc(&begin, &[&payload]));
        let slot = |n: u64| 2 + (tail + n) % 512;
        dev.write_block(slot(0), &begin.encode()).unwrap();
        dev.write_block(slot(1), &payload).unwrap();
        dev.write_block(slot(2), &commit.encode()).unwrap();
    }

    #[test]
    fn scan_uses_journal_offset_and_wraps() {
        for tail in [0, 510, 511] {
            let dev = crate::block_device::MemBlockDevice::new(2000).unwrap();
            write_tx(&dev, tail, 1500);
            let tx = scan_next_committed_tx(&dev, 2, 512, tail, 0, 2000).unwrap().unwrap();
            assert_eq!(tx.journal_tail, (tail + 3) % 512);
            replay_tx(&dev, &tx).unwrap();
            let mut out = [0u8; BLOCK_SIZE];
            dev.read_block(1500, &mut out).unwrap();
            assert_eq!(out, [7u8; BLOCK_SIZE]);
        }
    }

    #[test]
    fn scan_rejects_journal_targets_and_bad_tail() {
        for target in [2, 513] {
            let dev = crate::block_device::MemBlockDevice::new(2000).unwrap();
            write_tx(&dev, 0, target);
            assert!(scan_next_committed_tx(&dev, 2, 512, 0, 0, 2000).unwrap().is_none());
        }
        let dev = crate::block_device::MemBlockDevice::new(2000).unwrap();
        assert!(scan_next_committed_tx(&dev, 2, 512, 512, 0, 2000).is_err());
    }

    /// Cut power after every possible I/O, then check both targets are old or both new.
    #[test]
    fn commit_survives_power_cut_at_every_step() {
        use crate::crash_device::CrashTestBlockDevice;
        use crate::superblock::format_superblock;

        for cut in 0.. {
            let mut sb = format_superblock(1024, 4, [1; 16]);
            let dev = CrashTestBlockDevice::new(sb.total_blocks);
            write_superblock_mirror(&dev, &mut sb).unwrap();
            let (a, b) = (sb.data_start, sb.data_start + 1);
            let tx = [(a, [0xAA; BLOCK_SIZE]), (b, [0xBB; BLOCK_SIZE])];

            dev.trigger_power_cut_after(cut);
            let done = commit_tx(&dev, &mut sb, &tx).is_ok();

            // Unsynced writes: all lost, all kept, or any single one kept.
            let mut images = vec![
                dev.snapshot_durable().unwrap(),
                dev.snapshot(&(0..8).map(|i| (i, 0xFF)).collect::<Vec<_>>()).unwrap(),
            ];
            images.extend((0..8).map(|i| dev.snapshot(&[(i, 0xFF)]).unwrap()));

            for image in images {
                let after = recover(&image).unwrap();
                let mut x = [0u8; BLOCK_SIZE];
                let mut y = [0u8; BLOCK_SIZE];
                image.read_block(a, &mut x).unwrap();
                image.read_block(b, &mut y).unwrap();
                let new = x == tx[0].1 && y == tx[1].1;
                let old = x == [0; BLOCK_SIZE] && y == [0; BLOCK_SIZE];
                assert!(new || (old && !done), "cut {cut}");
                assert_eq!(after.journal_seq, new as u64, "cut {cut}");
                let mirrors = load_and_select_superblock(&image).unwrap();
                assert_eq!(mirrors.mirror_to_repair, None, "cut {cut}");
            }
            if done {
                break;
            }
        }
    }

    #[test]
    fn commit_wraps_ring_and_rejects_bad_targets() {
        use crate::superblock::format_superblock;

        let mut sb = format_superblock(1024, 4, [1; 16]);
        let dev = crate::block_device::MemBlockDevice::new(sb.total_blocks).unwrap();
        write_superblock_mirror(&dev, &mut sb).unwrap();
        let target = sb.data_start;
        for i in 0..400u32 {
            commit_tx(&dev, &mut sb, &[(target, [i as u8; BLOCK_SIZE])]).unwrap();
        }
        assert_eq!(recover(&dev).unwrap().journal_seq, 400);
        for bad in [0, sb.journal_start, sb.total_blocks] {
            assert!(commit_tx(&dev, &mut sb, &[(bad, [0; BLOCK_SIZE])]).is_err());
        }
        assert!(commit_tx(&dev, &mut sb, &[]).is_err());
        assert_eq!(sb.journal_seq, 400);
    }
}
