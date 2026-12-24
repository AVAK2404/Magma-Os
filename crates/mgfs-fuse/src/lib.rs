//! mgfs-fuse: FUSE filesystem implementation for MGFS
//!
//! This crate provides the FUSE filesystem interface for the MGFS
//! (magma filesystem) storage engine.

#![forbid(unsafe_code)]

pub use mgfs_core::block_device::BlockDevice;