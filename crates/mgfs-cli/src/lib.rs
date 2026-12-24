//! mgfs-cli: Command-line tools for MGFS filesystem
//!
//! This crate provides mkfs.mgfs, fsck.mgfs, and dump.mgfs utilities.

#![forbid(unsafe_code)]

pub use mgfs_core::block_device::BlockDevice;