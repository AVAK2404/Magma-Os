//! magma-sys: System interface traits
//!
//! This crate defines traits for OS/system calls, keeping UI code
//! independent of D-Bus types.

#![forbid(unsafe_code)]

pub mod mock;

pub use mock::MockSys;