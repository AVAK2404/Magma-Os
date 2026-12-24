//! magma-shell: Main kiosk compositor
//!
//! This crate provides the main window and frame rendering using winit + wgpu.

#![forbid(unsafe_code)]

pub mod ui;

pub use magma_core::Screen;

pub struct Shell {
    pub width: u32,
    pub height: u32,
}

impl Shell {
    pub fn new(width: u32, height: u32) -> Self {
        Self { width, height }
    }
}