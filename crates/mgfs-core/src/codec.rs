use crate::error::{MgfsError, Result};
pub use crate::BLOCK_SIZE;
pub use crate::BLOCK_SIZE_U64;

pub fn read_u8(data: &[u8], pos: usize) -> Result<u8> {
    data.get(pos).copied().ok_or(MgfsError::OutOfBounds)
}

pub fn read_u16_le(data: &[u8], pos: usize) -> Result<u16> {
    let bytes: [u8; 2] = read_bytes(data, pos)?;
    Ok(u16::from_le_bytes(bytes))
}

pub fn read_u32_le(data: &[u8], pos: usize) -> Result<u32> {
    let bytes: [u8; 4] = read_bytes(data, pos)?;
    Ok(u32::from_le_bytes(bytes))
}

pub fn read_u64_le(data: &[u8], pos: usize) -> Result<u64> {
    let bytes: [u8; 8] = read_bytes(data, pos)?;
    Ok(u64::from_le_bytes(bytes))
}

pub fn read_i64_le(data: &[u8], pos: usize) -> Result<i64> {
    let bytes: [u8; 8] = read_bytes(data, pos)?;
    Ok(i64::from_le_bytes(bytes))
}

pub fn read_bytes<const N: usize>(data: &[u8], pos: usize) -> Result<[u8; N]> {
    let slice = read_slice(data, pos, N)?;
    let mut arr = [0u8; N];
    arr.copy_from_slice(slice);
    Ok(arr)
}

pub fn read_slice(data: &[u8], pos: usize, len: usize) -> Result<&[u8]> {
    let end = pos.checked_add(len).ok_or(MgfsError::ArithmeticOverflow)?;
    data.get(pos..end).ok_or(MgfsError::OutOfBounds)
}

pub fn write_u8(data: &mut [u8], pos: usize, val: u8) -> Result<()> {
    let byte = data.get_mut(pos).ok_or(MgfsError::OutOfBounds)?;
    *byte = val;
    Ok(())
}

pub fn write_u16_le(data: &mut [u8], pos: usize, val: u16) -> Result<()> {
    write_bytes(data, pos, val.to_le_bytes())
}

pub fn write_u32_le(data: &mut [u8], pos: usize, val: u32) -> Result<()> {
    write_bytes(data, pos, val.to_le_bytes())
}

pub fn write_u64_le(data: &mut [u8], pos: usize, val: u64) -> Result<()> {
    write_bytes(data, pos, val.to_le_bytes())
}

pub fn write_i64_le(data: &mut [u8], pos: usize, val: i64) -> Result<()> {
    write_bytes(data, pos, val.to_le_bytes())
}

pub fn write_bytes<const N: usize>(data: &mut [u8], pos: usize, val: [u8; N]) -> Result<()> {
    let end = pos.checked_add(N).ok_or(MgfsError::ArithmeticOverflow)?;
    let slice = data.get_mut(pos..end).ok_or(MgfsError::OutOfBounds)?;
    slice.copy_from_slice(&val);
    Ok(())
}

pub fn block_to_byte_offset(block: u64) -> Result<u64> {
    block
        .checked_mul(BLOCK_SIZE_U64)
        .ok_or(MgfsError::ArithmeticOverflow)
}

pub fn checked_range_end(start: u64, len: u64) -> Result<u64> {
    start.checked_add(len).ok_or(MgfsError::ArithmeticOverflow)
}

pub fn div_ceil_u64(a: u64, b: u64) -> Result<u64> {
    if b == 0 {
        return Err(MgfsError::InvalidInput);
    }
    let quotient = a / b;
    let remainder = a % b;
    if remainder != 0 {
        quotient
            .checked_add(1)
            .ok_or(MgfsError::ArithmeticOverflow)
    } else {
        Ok(quotient)
    }
}

pub fn align_up_u64(val: u64, alignment: u64) -> Result<u64> {
    if alignment == 0 || !alignment.is_power_of_two() {
        return Err(MgfsError::InvalidInput);
    }
    let mask = alignment - 1;
    let added = val.checked_add(mask).ok_or(MgfsError::ArithmeticOverflow)?;
    Ok(added & !mask)
}

pub fn align_up_usize(val: usize, alignment: usize) -> Result<usize> {
    if alignment == 0 || !alignment.is_power_of_two() {
        return Err(MgfsError::InvalidInput);
    }
    let mask = alignment - 1;
    let added = val.checked_add(mask).ok_or(MgfsError::ArithmeticOverflow)?;
    Ok(added & !mask)
}

pub fn is_all_zero(data: &[u8]) -> bool {
    data.iter().all(|&b| b == 0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_codec_round_trips() {
        let mut buf = [0u8; 32];

        write_u8(&mut buf, 0, 0x12).unwrap();
        assert_eq!(read_u8(&buf, 0).unwrap(), 0x12);

        write_u16_le(&mut buf, 2, 0x1234).unwrap();
        assert_eq!(read_u16_le(&buf, 2).unwrap(), 0x1234);

        write_u32_le(&mut buf, 4, 0x12345678).unwrap();
        assert_eq!(read_u32_le(&buf, 4).unwrap(), 0x12345678);

        write_u64_le(&mut buf, 8, 0x123456789ABCDEF0).unwrap();
        assert_eq!(read_u64_le(&buf, 8).unwrap(), 0x123456789ABCDEF0);

        write_i64_le(&mut buf, 16, -123456789).unwrap();
        assert_eq!(read_i64_le(&buf, 16).unwrap(), -123456789);

        // Explicit LE check
        write_u16_le(&mut buf, 0, 0x0102).unwrap();
        assert_eq!(buf[0..2], [0x02, 0x01]);
    }

    #[test]
    fn test_codec_math_helpers() {
        assert!(block_to_byte_offset(u64::MAX).is_err());
        assert!(checked_range_end(u64::MAX, 1).is_err());
        assert!(div_ceil_u64(10, 0).is_err());

        assert_eq!(div_ceil_u64(0, 4096).unwrap(), 0);
        assert_eq!(div_ceil_u64(4096, 4096).unwrap(), 1);
        assert_eq!(div_ceil_u64(4097, 4096).unwrap(), 2);

        assert_eq!(align_up_u64(0, 4096).unwrap(), 0);
        assert_eq!(align_up_u64(1, 4096).unwrap(), 4096);
        assert!(align_up_u64(10, 3).is_err());

        assert_eq!(align_up_usize(0, 4096).unwrap(), 0);
        assert_eq!(align_up_usize(1, 4096).unwrap(), 4096);
        assert!(align_up_usize(10, 3).is_err());

        assert!(is_all_zero(&[0, 0, 0]));
        assert!(!is_all_zero(&[0, 1, 0]));
    }
}
