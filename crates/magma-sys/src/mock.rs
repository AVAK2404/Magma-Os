//! Mock system interface for development

#![forbid(unsafe_code)]

pub trait SystemInterface: Send + Sync {
    fn power_shutdown(&self) -> std::io::Result<()>;
    fn power_reboot(&self) -> std::io::Result<()>;
}

#[derive(Debug, Clone, Default)]
pub struct MockSys;

impl SystemInterface for MockSys {
    fn power_shutdown(&self) -> std::io::Result<()> {
        Ok(())
    }

    fn power_reboot(&self) -> std::io::Result<()> {
        Ok(())
    }
}