//! Write-Ahead Log (WAL) implementation for MGFS
//!
//! Implements single-transaction group-commit metadata-only WAL
//! per MGFS_SPEC.md §11 and §12.

use crate::block_device::{BlockDevice, BLOCK_SIZE};
use crate::checksum::crc32c;
use crate::codec::{read_u32_le, read_u64_le, write_u32_le, write_u64_le};
use crate::error::{MgfsError, Result};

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
}
