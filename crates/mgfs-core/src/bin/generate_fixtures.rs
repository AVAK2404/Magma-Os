//! Fixture generator for MGFS golden test cases.
//!
//! Generates 6 golden fixture binaries under tests/fixtures/.

use std::fs::File;
use std::io::Write;
use std::path::Path;

use mgfs_core::{
    codec::{write_u16_le, write_u32_le, write_u64_le},
    dir::{FT_DIR, FT_REG},
    extent::{Extent, MgexBlock, EXTENT_BLOCK_MAX_ENTRIES},
    inode::{Inode, S_IFLNK, S_IFREG, FLAG_EXTENT_TREE, FLAG_INLINE_DATA},
    superblock::format_superblock,
    wal::{TxBegin, TxCommit, compute_payload_crc},
    BLOCK_SIZE,
};

const DIR_REC_HEADER: usize = 12;

fn encode_dir_record(buf: &mut [u8; BLOCK_SIZE], offset: usize, ino: u64, rec_len: u16, name_len: u8, file_type: u8, name: &[u8]) {
    write_u64_le(buf, offset, ino).unwrap();
    write_u16_le(buf, offset + 8, rec_len).unwrap();
    buf[offset + 10] = name_len;
    buf[offset + 11] = file_type;
    buf[offset + 12..offset + 12 + name.len()].copy_from_slice(name);
    // Zero padding after name
    for b in &mut buf[offset + 12 + name.len()..offset + rec_len as usize] {
        *b = 0;
    }
}

fn write_fixture(path: &Path, data: &[u8]) -> Result<(), std::io::Error> {
    let mut file = File::create(path)?;
    file.write_all(data)?;
    Ok(())
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let fixtures_dir = Path::new("crates/mgfs-core/tests/fixtures");
    std::fs::create_dir_all(fixtures_dir)?;

    // 1. superblock_v1_clean.bin - Clean superblock with DEFAULT_JOURNAL_BLOCKS
    {
        let sb = format_superblock(1024, 32, [0u8; 16]);
        let block = sb.encode()?;
        write_fixture(&fixtures_dir.join("superblock_v1_clean.bin"), &block)?;
        println!("Generated superblock_v1_clean.bin");
    }

    // 2. inode_inline_symlink.bin - Inode with inline symlink
    {
        let target = b"/bin/bash\x00"; // 9 bytes with null terminator to make it valid null-terminated string
        let mut inode = Inode::new_virgin();
        inode.mode = S_IFLNK;
        inode.generation = 1;
        // Set the inline data directly in payload (symlink target with null terminator for string validity)
        inode.payload[..target.len()].copy_from_slice(target);
        inode.size = target.len() as u64;
        inode.flags = FLAG_INLINE_DATA;
        let encoded = inode.encode()?;
        write_fixture(&fixtures_dir.join("inode_inline_symlink.bin"), &encoded)?;
        println!("Generated inode_inline_symlink.bin");
    }

    // 3. inode_extent_depth1.bin - Inode with depth-1 extent tree (single root slot in payload)
    {
        let mut inode = Inode::new_virgin();
        inode.mode = S_IFREG;
        inode.nlink = 1;
        inode.generation = 1;
        inode.size = 100 * 4096; // 100 blocks
        inode.flags = FLAG_EXTENT_TREE;
        inode.extent_count = 1;
        inode.extent_depth = 1;
        // Root slot at payload[0..16]: logical_block=0, block_count=100, phys_block=100
        write_u32_le(&mut inode.payload[..16], 0, 0).unwrap();
        write_u32_le(&mut inode.payload[..16], 4, 100).unwrap();
        write_u64_le(&mut inode.payload[..16], 8, 100).unwrap();
        let encoded = inode.encode()?;
        write_fixture(&fixtures_dir.join("inode_extent_depth1.bin"), &encoded)?;
        println!("Generated inode_extent_depth1.bin");
    }

    // 4. mgex_leaf_5_entries.bin - MGEX leaf with 5 sorted extents
    {
        let mut entries = [Extent { logical_block: 0, block_count: 0, phys_block: 0 }; EXTENT_BLOCK_MAX_ENTRIES];
        entries[0] = Extent { logical_block: 0, block_count: 10, phys_block: 100 };
        entries[1] = Extent { logical_block: 10, block_count: 20, phys_block: 110 };
        entries[2] = Extent { logical_block: 30, block_count: 15, phys_block: 130 };
        entries[3] = Extent { logical_block: 45, block_count: 5, phys_block: 145 };
        entries[4] = Extent { logical_block: 50, block_count: 25, phys_block: 150 };

        let mgex = MgexBlock {
            entry_count: 5,
            entries,
        };
        let block = mgex.encode();
        write_fixture(&fixtures_dir.join("mgex_leaf_5_entries.bin"), &block)?;
        println!("Generated mgex_leaf_5_entries.bin");
    }

    // 5. dir_block_mixed.bin - Directory block with 2 entries ("." and ".." are synthetic from readdir)
    {
        let mut buf = [0u8; BLOCK_SIZE];

        // Entry 1: "file1.txt" (ino=3, FT_REG)
        let name1 = b"file1.txt";
        let rec_len1 = ((DIR_REC_HEADER + name1.len() + 3) & !3) as u16; // 24 bytes, aligned to 4

        // Entry 2: "subdir" (ino=4, FT_DIR)
        let name2 = b"subdir";
        let rec_len2 = ((DIR_REC_HEADER + name2.len() + 3) & !3) as u16; // 20 bytes, aligned to 4

        // Write entry 1 at offset 0
        encode_dir_record(&mut buf, 0, 3, rec_len1, name1.len() as u8, FT_REG, name1);

        // Write entry 2 immediately after entry 1 at offset 24
        encode_dir_record(&mut buf, 24, 4, rec_len2, name2.len() as u8, FT_DIR, name2);

        // Free record at offset 44 (ino=0, rec_len=4052) for remaining space
        buf[44..52].copy_from_slice(&[0u8; 8]); // ino = 0
        write_u16_le(&mut buf, 52, 4052).unwrap();

        // End marker at offset 56 (rec_len = 0)
        buf[56..68].copy_from_slice(&[0u8; 12]);

        write_fixture(&fixtures_dir.join("dir_block_mixed.bin"), &buf)?;
        println!("Generated dir_block_mixed.bin");
    }

    // 6. wal_tx_3blocks.bin - WAL transaction with 3 payload blocks
    {
        // Create a complete WAL transaction: TX_BEGIN + 3 payloads + TX_COMMIT
        let targets = vec![100u64, 101, 102];
        let tx_begin = TxBegin::new(1, &targets)?;

        let mut buf = [0u8; BLOCK_SIZE * 5]; // TX_BEGIN + 3 payloads + TX_COMMIT

        // TX_BEGIN at offset 0
        buf[0..BLOCK_SIZE].copy_from_slice(&tx_begin.encode());

        // Payload blocks at offset BLOCK_SIZE..BLOCK_SIZE*4
        let mut payload1 = [0u8; BLOCK_SIZE];
        payload1[..8].copy_from_slice(b"PAYLOAD1");
        buf[BLOCK_SIZE..BLOCK_SIZE * 2].copy_from_slice(&payload1);

        let mut payload2 = [0u8; BLOCK_SIZE];
        payload2[..8].copy_from_slice(b"PAYLOAD2");
        buf[BLOCK_SIZE * 2..BLOCK_SIZE * 3].copy_from_slice(&payload2);

        let mut payload3 = [0u8; BLOCK_SIZE];
        payload3[..8].copy_from_slice(b"PAYLOAD3");
        buf[BLOCK_SIZE * 3..BLOCK_SIZE * 4].copy_from_slice(&payload3);

        // Compute payload CRC
        let p1: [u8; BLOCK_SIZE] = buf[BLOCK_SIZE..BLOCK_SIZE * 2].try_into().unwrap();
        let p2: [u8; BLOCK_SIZE] = buf[BLOCK_SIZE * 2..BLOCK_SIZE * 3].try_into().unwrap();
        let p3: [u8; BLOCK_SIZE] = buf[BLOCK_SIZE * 3..BLOCK_SIZE * 4].try_into().unwrap();
        let payloads = vec![&p1, &p2, &p3];
        let payload_crc = compute_payload_crc(&tx_begin, &payloads);

        // TX_COMMIT at offset BLOCK_SIZE * 4
        let tx_commit = TxCommit::new(3, 1, payload_crc);
        buf[BLOCK_SIZE * 4..BLOCK_SIZE * 5].copy_from_slice(&tx_commit.encode());

        write_fixture(&fixtures_dir.join("wal_tx_3blocks.bin"), &buf)?;
        println!("Generated wal_tx_3blocks.bin");
    }

    println!("\nAll fixtures generated successfully!");
    Ok(())
}