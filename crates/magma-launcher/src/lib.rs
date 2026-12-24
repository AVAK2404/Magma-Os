//! magma-launcher: Application and emulator launcher
//!
//! This crate scans /data/apps/*.toml and spawns native apps/emulators.

#![forbid(unsafe_code)]

pub struct Launcher;

impl Launcher {
    pub fn new() -> Self {
        Self
    }
}