use std::fmt;
use std::io;

#[derive(Debug)]
pub enum MgfsError {
    Io(io::Error),
    InvalidInput,
    OutOfBounds,
    ArithmeticOverflow,
    ChecksumMismatch,
    Corrupt,
    NoSpace,
    FileTooBig,
    NotFound,
    AlreadyExists,
    NotDir,
    IsDir,
    NotEmpty,
    NameTooLong,
    Busy,
    ReadOnly,
    NotSupported,
}

pub type Result<T> = std::result::Result<T, MgfsError>;

impl fmt::Display for MgfsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            MgfsError::Io(e) => write!(f, "I/O error: {}", e),
            MgfsError::InvalidInput => write!(f, "invalid input"),
            MgfsError::OutOfBounds => write!(f, "out of bounds"),
            MgfsError::ArithmeticOverflow => write!(f, "arithmetic overflow"),
            MgfsError::ChecksumMismatch => write!(f, "checksum mismatch"),
            MgfsError::Corrupt => write!(f, "corrupt data"),
            MgfsError::NoSpace => write!(f, "no space left on device"),
            MgfsError::FileTooBig => write!(f, "file too large"),
            MgfsError::NotFound => write!(f, "not found"),
            MgfsError::AlreadyExists => write!(f, "already exists"),
            MgfsError::NotDir => write!(f, "not a directory"),
            MgfsError::IsDir => write!(f, "is a directory"),
            MgfsError::NotEmpty => write!(f, "directory not empty"),
            MgfsError::NameTooLong => write!(f, "name too long"),
            MgfsError::Busy => write!(f, "resource busy"),
            MgfsError::ReadOnly => write!(f, "read-only filesystem"),
            MgfsError::NotSupported => write!(f, "operation not supported"),
        }
    }
}

impl std::error::Error for MgfsError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            MgfsError::Io(e) => Some(e),
            _ => None,
        }
    }
}

impl From<io::Error> for MgfsError {
    fn from(e: io::Error) -> Self {
        MgfsError::Io(e)
    }
}

impl MgfsError {
    pub fn poisoned_lock<T>(msg: T) -> Self
    where
        T: Into<String>,
    {
        MgfsError::Io(io::Error::new(io::ErrorKind::Other, msg.into()))
    }
}
