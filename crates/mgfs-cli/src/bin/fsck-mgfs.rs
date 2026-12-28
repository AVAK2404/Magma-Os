//! fsck.mgfs: read-only check of an image file or block device.
//! Exit status: 0 clean, 1 problems found, 2 could not check.

#![forbid(unsafe_code)]

use std::error::Error;
use std::fs::File;
use std::path::Path;

use mgfs_core::FileBlockDevice;

fn run() -> Result<bool, Box<dyn Error>> {
    let mut args = std::env::args().skip(1);
    let (Some(path), None) = (args.next(), args.next()) else {
        return Err("usage: fsck-mgfs <path>".into());
    };
    // Shared lock: fails while something is formatting or mounted read-write.
    let lock = File::open(&path)?;
    lock.try_lock_shared()
        .map_err(|e| format!("cannot lock {path}: {e}"))?;

    let problems = mgfs_cli::fsck(&FileBlockDevice::open(Path::new(&path))?)?;
    for problem in &problems {
        println!("{problem}");
    }
    if problems.is_empty() {
        println!("{path}: clean");
    } else {
        println!("{path}: {} problem(s) found, nothing was changed", problems.len());
    }
    Ok(problems.is_empty())
}

fn main() {
    match run() {
        Ok(true) => {}
        Ok(false) => std::process::exit(1),
        Err(e) => {
            eprintln!("fsck-mgfs: {e}");
            std::process::exit(2);
        }
    }
}
