use crate::error::{MgfsError, Result};
use std::fs::File;
use std::io::Seek;
use std::io::SeekFrom;
use std::os::unix::fs::FileExt;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::RwLock;

pub const BLOCK_SIZE: usize = 4096;
pub const BLOCK_SIZE_U64: u64 = 4096;

pub trait BlockDevice: Send + Sync {
    fn block_count(&self) -> u64;
    fn read_block(&self, phys_block: u64, buf: &mut [u8; BLOCK_SIZE]) -> Result<()>;
    fn write_block(&self, phys_block: u64, buf: &[u8; BLOCK_SIZE]) -> Result<()>;
    fn sync(&self) -> Result<()>;
}

pub struct MemBlockDevice {
    blocks: RwLock<Vec<[u8; BLOCK_SIZE]>>,
    block_count: u64,
}

impl MemBlockDevice {
    pub fn new(block_count: u64) -> Result<Self> {
        let count = usize::try_from(block_count).map_err(|_| MgfsError::ArithmeticOverflow)?;
        let mut blocks = Vec::new();
        blocks
            .try_reserve_exact(count)
            .map_err(|_| MgfsError::NoSpace)?;
        blocks.resize(count, [0u8; BLOCK_SIZE]);

        Ok(Self {
            blocks: RwLock::new(blocks),
            block_count,
        })
    }
}

impl BlockDevice for MemBlockDevice {
    fn block_count(&self) -> u64 {
        self.block_count
    }

    fn read_block(&self, phys_block: u64, buf: &mut [u8; BLOCK_SIZE]) -> Result<()> {
        let idx = usize::try_from(phys_block).map_err(|_| MgfsError::OutOfBounds)?;
        let blocks = self
            .blocks
            .read()
            .map_err(|_| MgfsError::poisoned_lock("MemBlockDevice read lock poisoned"))?;
        let block = blocks.get(idx).ok_or(MgfsError::OutOfBounds)?;
        buf.copy_from_slice(block);
        Ok(())
    }

    fn write_block(&self, phys_block: u64, buf: &[u8; BLOCK_SIZE]) -> Result<()> {
        let idx = usize::try_from(phys_block).map_err(|_| MgfsError::OutOfBounds)?;
        let mut blocks = self
            .blocks
            .write()
            .map_err(|_| MgfsError::poisoned_lock("MemBlockDevice write lock poisoned"))?;
        let block = blocks.get_mut(idx).ok_or(MgfsError::OutOfBounds)?;
        block.copy_from_slice(buf);
        Ok(())
    }

    fn sync(&self) -> Result<()> {
        Ok(())
    }
}

pub struct FileBlockDevice {
    file: File,
    block_count: u64,
    sync_lock: RwLock<()>,
    _dirty: AtomicU64,
}

impl FileBlockDevice {
    pub fn open(path: &Path) -> Result<Self> {
        let mut file = File::options()
            .read(true)
            .write(true)
            .open(path)
            .map_err(MgfsError::Io)?;

        let size = file.seek(SeekFrom::End(0)).map_err(MgfsError::Io)?;
        let block_count = size / BLOCK_SIZE_U64;

        Ok(Self {
            file,
            block_count,
            sync_lock: RwLock::new(()),
            _dirty: AtomicU64::new(0),
        })
    }
}

impl BlockDevice for FileBlockDevice {
    fn block_count(&self) -> u64 {
        self.block_count
    }

    fn read_block(&self, phys_block: u64, buf: &mut [u8; BLOCK_SIZE]) -> Result<()> {
        if phys_block >= self.block_count {
            return Err(MgfsError::OutOfBounds);
        }
        let byte_offset = phys_block
            .checked_mul(BLOCK_SIZE_U64)
            .ok_or(MgfsError::ArithmeticOverflow)?;
        let _guard = self
            .sync_lock
            .read()
            .map_err(|_| MgfsError::poisoned_lock("FileBlockDevice sync lock poisoned"))?;

        self.file
            .read_exact_at(buf, byte_offset)
            .map_err(MgfsError::Io)?;
        Ok(())
    }

    fn write_block(&self, phys_block: u64, buf: &[u8; BLOCK_SIZE]) -> Result<()> {
        if phys_block >= self.block_count {
            return Err(MgfsError::OutOfBounds);
        }
        let byte_offset = phys_block
            .checked_mul(BLOCK_SIZE_U64)
            .ok_or(MgfsError::ArithmeticOverflow)?;
        let _guard = self
            .sync_lock
            .read()
            .map_err(|_| MgfsError::poisoned_lock("FileBlockDevice sync lock poisoned"))?;

        self.file
            .write_all_at(buf, byte_offset)
            .map_err(MgfsError::Io)?;
        self._dirty.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }

    fn sync(&self) -> Result<()> {
        let _guard = self
            .sync_lock
            .write()
            .map_err(|_| MgfsError::poisoned_lock("FileBlockDevice sync lock poisoned"))?;
        self.file.sync_all().map_err(MgfsError::Io)?;
        self._dirty.store(0, Ordering::SeqCst);
        Ok(())
    }
}

pub fn checked_mul_u64(a: u64, b: u64) -> Result<u64> {
    a.checked_mul(b).ok_or(MgfsError::ArithmeticOverflow)
}

pub fn read_block_from_device<D: BlockDevice>(
    dev: &D,
    phys_block: u64,
    buf: &mut [u8; BLOCK_SIZE],
) -> Result<()> {
    dev.read_block(phys_block, buf)
}

pub fn write_block_to_device<D: BlockDevice>(
    dev: &D,
    phys_block: u64,
    buf: &[u8; BLOCK_SIZE],
) -> Result<()> {
    dev.write_block(phys_block, buf)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn test_mem_block_device() {
        let dev = MemBlockDevice::new(10).unwrap();
        assert_eq!(dev.block_count(), 10);

        let write_buf = [0xA5u8; BLOCK_SIZE];
        let mut read_buf = [0u8; BLOCK_SIZE];

        dev.write_block(0, &write_buf).unwrap();
        dev.read_block(0, &mut read_buf).unwrap();
        assert_eq!(write_buf, read_buf);

        // Out of bounds
        assert!(dev.read_block(10, &mut read_buf).is_err());
        assert!(dev.write_block(10, &write_buf).is_err());
        assert!(dev.read_block(u64::MAX, &mut read_buf).is_err());

        // Sync
        assert!(dev.sync().is_ok());
    }

    #[test]
    fn test_file_block_device() {
        let mut tmp_file = std::env::temp_dir();
        tmp_file.push("mgfs_test_disk.img");

        {
            let mut f = File::create(&tmp_file).unwrap();
            // 2 full blocks + 100 trailing bytes
            f.write_all(&vec![0u8; BLOCK_SIZE * 2 + 100]).unwrap();
            f.sync_all().unwrap();
        }

        let dev = FileBlockDevice::open(&tmp_file).unwrap();
        assert_eq!(dev.block_count(), 2);

        let write_buf = [0x5Au8; BLOCK_SIZE];
        let mut read_buf = [0u8; BLOCK_SIZE];

        dev.write_block(1, &write_buf).unwrap();
        dev.read_block(1, &mut read_buf).unwrap();
        assert_eq!(write_buf, read_buf);
        assert!(dev.sync().is_ok());

        let _ = std::fs::remove_file(tmp_file);
    }
}
