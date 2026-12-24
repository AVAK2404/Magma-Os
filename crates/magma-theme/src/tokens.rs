//! Theme tokens for color, typography, spacing, and radius

#![forbid(unsafe_code)]

pub const COLOR_PRIMARY: &str = "var(--color-primary)";
pub const COLOR_SECONDARY: &str = "var(--color-secondary)";

pub fn font_base() -> &'static str { "sans-serif" }