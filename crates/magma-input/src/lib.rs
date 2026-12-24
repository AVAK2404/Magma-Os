//! magma-input: Unified input handling for navigation
//!
//! This crate provides NavAction enum merging keyboard and gamepad input.

#![forbid(unsafe_code)]

/// Unified navigation action enum
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NavAction {
    Up,
    Down,
    Left,
    Right,
    Confirm,
    Back,
    Options,
    PrevTab,
    NextTab,
    Text,
}