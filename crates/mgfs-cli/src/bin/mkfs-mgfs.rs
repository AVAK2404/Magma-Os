//! mkfs.mgfs: format an existing image file or block device.

#![forbid(unsafe_code)]

use std::error::Error;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use mgfs_core::superblock::geometry_for_size;
use mgfs_core::{FileBlockDevice, BLOCK_SIZE};

const USAGE: &str = "usage: mkfs-mgfs <path> [--label NAME] [--uuid 32_HEX_DIGITS] \
[--journal-blocks N] [--inodes N]";

fn parse_uuid(text: &str) -> Option<[u8; 16]> {
    if text.len() != 32 || !text.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    u128::from_str_radix(text, 16).ok().map(u128::to_be_bytes)
}

fn run() -> Result<(), Box<dyn Error>> {
    let mut args = std::env::args().skip(1);
    let (mut path, mut label, mut uuid, mut inodes) = (None, [0u8; 32], None, None);
    let mut journal = 1024u64;

    while let Some(arg) = args.next() {
        let mut value = || args.next().ok_or(USAGE);
        match arg.as_str() {
            "--label" => {
                let text = value()?;
                if text.len() > 32 {
                    return Err("label is longer than 32 bytes".into());
                }
                label[..text.len()].copy_from_slice(text.as_bytes());
            }
            "--uuid" => uuid = Some(parse_uuid(&value()?).ok_or(USAGE)?),
            "--journal-blocks" => journal = value()?.parse()?,
            "--inodes" => inodes = Some(value()?.parse::<u64>()?),
            _ if !arg.starts_with('-') && path.is_none() => path = Some(arg),
            _ => return Err(USAGE.into()),
        }
    }
    let path = path.ok_or(USAGE)?;

    // Lock before any write; `lock` must stay alive until formatting ends.
    let mut lock = File::options().read(true).write(true).open(&path)?;
    lock.try_lock()
        .map_err(|e| format!("cannot lock {path}: {e}"))?;
    let total = lock.seek(SeekFrom::End(0))? / BLOCK_SIZE as u64;
    let meta = lock.metadata()?;

    let uuid = match uuid {
        Some(uuid) => uuid,
        None => {
            let mut bytes = [0u8; 16];
            File::open("/dev/urandom")?.read_exact(&mut bytes)?;
            bytes
        }
    };
    let inodes = inodes.unwrap_or((total / 4).clamp(32, 32768));
    let mut sb = geometry_for_size(total, journal, inodes, uuid)
        .map_err(|e| format!("{e}: {total} blocks is too small, or a bad option value"))?;
    sb.label = label;

    let now = i64::try_from(SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos())?;
    let dev = FileBlockDevice::open(Path::new(&path))?;
    let sb = mgfs_cli::mkfs(&dev, sb, meta.uid(), meta.gid(), now)?;

    println!(
        "formatted {path}: {} blocks, {} free, {} inodes",
        sb.total_blocks,
        sb.free_blocks,
        sb.inode_table_blocks * 32
    );
    Ok(())
}

fn main() {
    if let Err(e) = run() {
        eprintln!("mkfs-mgfs: {e}");
        std::process::exit(1);
    }
}
