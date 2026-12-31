#![forbid(unsafe_code)]

pub const BLOCK_SIZE: usize = 4096;
pub const BLOCK_SIZE_U64: u64 = 4096;

pub mod bitmap;
pub mod block_device;
pub mod checksum;
pub mod codec;
pub mod dir;
pub mod error;
pub mod extent;
pub mod inode;
pub mod superblock;
pub mod fs;
pub mod wal;

#[cfg(any(test, feature = "test-util"))]
pub mod crash_device;

pub use block_device::{BlockDevice, MemBlockDevice, FileBlockDevice};
pub use checksum::{crc32c, Crc32c};
pub use error::{MgfsError, Result};