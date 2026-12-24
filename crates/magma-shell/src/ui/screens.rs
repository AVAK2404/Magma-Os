//! UI screens: Boot, Login, Home, Drawer, Settings, OSK, Shop

#![forbid(unsafe_code)]

use magma_core::Screen;

pub struct Screens;

impl Screens {
    pub fn render(screen: Screen) -> bool {
        matches!(screen, Screen::Boot | Screen::Login | Screen::Home | Screen::Drawer)
    }
}