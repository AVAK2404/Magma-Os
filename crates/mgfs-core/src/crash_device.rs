use crate::block_device::{BlockDevice, MemBlockDevice};
use crate::error::{MgfsError, Result};
use crate::BLOCK_SIZE;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Mutex;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SyncFaultMode {
    None,
    Some,
    All,
    SectorTorn,
}

pub struct CrashTestBlockDevice {
    block_count: u64,
    durable_blocks: Mutex<Vec<[u8; BLOCK_SIZE]>>,
    pending_blocks: Mutex<Vec<(u64, [u8; BLOCK_SIZE])>>,
    sync_count: AtomicU64,
    sync_fault_mode: Mutex<SyncFaultMode>,
    sticky_power_cut: AtomicBool,
    power_cut_after_ops: AtomicU64,
    op_counter: AtomicU64,
}

impl CrashTestBlockDevice {
    pub fn new(block_count: u64) -> Self {
        let blocks = vec![[0u8; BLOCK_SIZE]; block_count as usize];
        Self {
            block_count,
            durable_blocks: Mutex::new(blocks),
            pending_blocks: Mutex::new(Vec::new()),
            sync_count: AtomicU64::new(0),
            sync_fault_mode: Mutex::new(SyncFaultMode::None),
            sticky_power_cut: AtomicBool::new(false),
            power_cut_after_ops: AtomicU64::new(u64::MAX),
            op_counter: AtomicU64::new(0),
        }
    }

    pub fn set_sync_fault_mode(&self, mode: SyncFaultMode) {
        *self.sync_fault_mode.lock().unwrap() = mode;
    }

    pub fn trigger_power_cut_after(&self, ops: u64) {
        let current = self.op_counter.load(Ordering::SeqCst);
        self.power_cut_after_ops
            .store(current.saturating_add(ops), Ordering::SeqCst);
    }

    fn check_power_cut(&self) -> Result<()> {
        let current = self.op_counter.fetch_add(1, Ordering::SeqCst);
        if self.sticky_power_cut.load(Ordering::SeqCst)
            || current >= self.power_cut_after_ops.load(Ordering::SeqCst)
        {
            self.sticky_power_cut.store(true, Ordering::SeqCst);
            return Err(MgfsError::Io(std::io::Error::new(
                std::io::ErrorKind::Other,
                "power cut active",
            )));
        }
        Ok(())
    }

    pub fn snapshot_durable(&self) -> Result<MemBlockDevice> {
        let durable = self.durable_blocks.lock().unwrap();
        let dev = MemBlockDevice::new(self.block_count)?;
        for (i, block) in durable.iter().enumerate() {
            dev.write_block(i as u64, block)?;
        }
        Ok(dev)
    }

    pub fn snapshot(&self, writes: &[(usize, u8)]) -> Result<MemBlockDevice> {
        let durable = self.durable_blocks.lock().unwrap();
        let pending = self.pending_blocks.lock().unwrap();
        let dev = MemBlockDevice::new(self.block_count)?;

        // First populate with durable
        for (i, block) in durable.iter().enumerate() {
            dev.write_block(i as u64, block)?;
        }

        // Then apply pending writes selected by indices and sector masks
        for &(write_idx, sector_mask) in writes {
            if write_idx < pending.len() {
                let (phys_block, full_block) = pending[write_idx];
                let mut current_block = [0u8; BLOCK_SIZE];
                dev.read_block(phys_block, &mut current_block)?;

                // sector_mask: bit per 512-byte sector (8 sectors in 4096 bytes)
                for sector in 0..8 {
                    if (sector_mask & (1 << sector)) != 0 {
                        let start = sector * 512;
                        let end = start + 512;
                        current_block[start..end].copy_from_slice(&full_block[start..end]);
                    }
                }
                dev.write_block(phys_block, &current_block)?;
            }
        }

        Ok(dev)
    }
}

impl BlockDevice for CrashTestBlockDevice {
    fn block_count(&self) -> u64 {
        self.block_count
    }

    fn read_block(&self, phys_block: u64, buf: &mut [u8; BLOCK_SIZE]) -> Result<()> {
        if phys_block >= self.block_count {
            return Err(MgfsError::OutOfBounds);
        }
        self.check_power_cut()?;

        // Pending writes take precedence (read-your-writes)
        let pending = self.pending_blocks.lock().unwrap();
        for &(b, ref data) in pending.iter().rev() {
            if b == phys_block {
                buf.copy_from_slice(data);
                return Ok(());
            }
        }

        // Otherwise read from durable storage
        let durable = self.durable_blocks.lock().unwrap();
        buf.copy_from_slice(&durable[phys_block as usize]);
        Ok(())
    }

    fn write_block(&self, phys_block: u64, buf: &[u8; BLOCK_SIZE]) -> Result<()> {
        if phys_block >= self.block_count {
            return Err(MgfsError::OutOfBounds);
        }
        self.check_power_cut()?;

        let mut pending = self.pending_blocks.lock().unwrap();
        pending.push((phys_block, *buf));
        Ok(())
    }

    fn sync(&self) -> Result<()> {
        self.check_power_cut()?;
        let count = self.sync_count.fetch_add(1, Ordering::SeqCst);
        let mode = *self.sync_fault_mode.lock().unwrap();

        match mode {
            SyncFaultMode::None => {
                let mut durable = self.durable_blocks.lock().unwrap();
                let mut pending = self.pending_blocks.lock().unwrap();
                for (b, data) in pending.drain(..) {
                    durable[b as usize] = data;
                }
                Ok(())
            }
            SyncFaultMode::All => Err(MgfsError::Io(std::io::Error::new(
                std::io::ErrorKind::Other,
                "sync failed (All)",
            ))),
            SyncFaultMode::Some => {
                if count % 2 == 0 {
                    Err(MgfsError::Io(std::io::Error::new(
                        std::io::ErrorKind::Other,
                        "sync failed (Some)",
                    )))
                } else {
                    let mut durable = self.durable_blocks.lock().unwrap();
                    let mut pending = self.pending_blocks.lock().unwrap();
                    for (b, data) in pending.drain(..) {
                        durable[b as usize] = data;
                    }
                    Ok(())
                }
            }
            SyncFaultMode::SectorTorn => {
                // Partial persistence: persist first half of pending writes
                let mut durable = self.durable_blocks.lock().unwrap();
                let mut pending = self.pending_blocks.lock().unwrap();
                let split = pending.len() / 2;
                let drained: Vec<_> = pending.drain(..split).collect();
                for (b, data) in drained {
                    durable[b as usize] = data;
                }
                Err(MgfsError::Io(std::io::Error::new(
                    std::io::ErrorKind::Other,
                    "sync failed with torn sectors",
                )))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_crash_device_faults() {
        let dev = CrashTestBlockDevice::new(10);
        let b1 = [1u8; BLOCK_SIZE];
        let b2 = [2u8; BLOCK_SIZE];
        let mut read_buf = [0u8; BLOCK_SIZE];

        // Read your writes
        dev.write_block(0, &b1).unwrap();
        dev.read_block(0, &mut read_buf).unwrap();
        assert_eq!(read_buf, b1);

        // Snapshot durable is zeroes
        let snap_d = dev.snapshot_durable().unwrap();
        snap_d.read_block(0, &mut read_buf).unwrap();
        assert_eq!(read_buf, [0u8; BLOCK_SIZE]);

        // Snapshot pending
        dev.write_block(0, &b2).unwrap();
        let snap_p = dev.snapshot(&[(0, 0xFF)]).unwrap();
        snap_p.read_block(0, &mut read_buf).unwrap();
        assert_eq!(read_buf, b1);

        let snap_p2 = dev.snapshot(&[(1, 0xFF)]).unwrap();
        snap_p2.read_block(0, &mut read_buf).unwrap();
        assert_eq!(read_buf, b2);

        // Failed sync() should not flush pending to durable
        dev.set_sync_fault_mode(SyncFaultMode::All);
        assert!(dev.sync().is_err());
        let snap_d2 = dev.snapshot_durable().unwrap();
        snap_d2.read_block(0, &mut read_buf).unwrap();
        assert_eq!(read_buf, [0u8; BLOCK_SIZE]);

        // Successful sync() flushes pending
        dev.set_sync_fault_mode(SyncFaultMode::None);
        dev.sync().unwrap();
        let snap_d3 = dev.snapshot_durable().unwrap();
        snap_d3.read_block(0, &mut read_buf).unwrap();
        assert_eq!(read_buf, b2);

        // Sticky power cut
        dev.trigger_power_cut_after(0);
        assert!(dev.write_block(1, &b1).is_err());
        assert!(dev.sync().is_err());
    }

    #[test]
    fn test_torn_sector() {
        let dev = CrashTestBlockDevice::new(1);
        let b1 = [0xA5u8; BLOCK_SIZE];
        let mut read_buf = [0u8; BLOCK_SIZE];

        dev.write_block(0, &b1).unwrap();

        // Torn block (mask = 0b1010_0101)
        let snap = dev.snapshot(&[(0, 0b1010_0101)]).unwrap();
        snap.read_block(0, &mut read_buf).unwrap();

        // Sector 0: A5, Sector 1: 0, Sector 2: A5, Sector 3: 0, Sector 4: 0, Sector 5: A5, Sector 6: 0, Sector 7: A5
        assert_eq!(read_buf[0..512], [0xA5u8; 512]);
        assert_eq!(read_buf[512..1024], [0u8; 512]);
        assert_eq!(read_buf[1024..1536], [0xA5u8; 512]);
    }
}
