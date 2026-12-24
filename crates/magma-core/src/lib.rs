//! magma-core: Shared application state for magma-shell
//!
//! This crate defines shared app state, screen router enum, and manifest schema.

#![forbid(unsafe_code)]

/// Screen router enum for navigation
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Screen {
    Boot,
    Login,
    Home,
    Drawer,
    Settings,
    Profiles,
    Shop,
    Osk,
}