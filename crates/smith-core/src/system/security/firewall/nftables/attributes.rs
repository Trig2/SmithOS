//! Netlink attribute parsing.
//! Safe TLV attribute parsing with alignment and length validation.

use std::mem::size_of;

/// Netlink attribute header (struct nlattr).
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct NlAttr {
    pub nla_len: u16,
    pub nla_type: u16,
}

impl NlAttr {
    pub const HEADER_SIZE: usize = size_of::<NlAttr>();
}

/// Parse a Netlink attribute from a byte slice at the given offset.
///
/// Returns the attribute type, the payload slice, and the total attribute
/// length (including header and padding). Returns None if the attribute
/// is malformed or out of bounds.
pub fn parse_attr(buf: &[u8], offset: usize) -> Option<(u16, &[u8], usize)> {
    if offset + NlAttr::HEADER_SIZE > buf.len() {
        return None;
    }

    let attr: &NlAttr = unsafe { &*(buf.as_ptr().add(offset) as *const NlAttr) };
    let attr_len = attr.nla_len as usize;

    if attr_len < NlAttr::HEADER_SIZE {
        return None;
    }

    if offset + attr_len > buf.len() {
        return None;
    }

    let _payload_len = attr_len - NlAttr::HEADER_SIZE;
    let payload = &buf[offset + NlAttr::HEADER_SIZE..offset + attr_len];

    // Total length including 4-byte alignment padding.
    let total_len = (attr_len + 3) & !3;

    Some((attr.nla_type, payload, total_len))
}

/// Iterate over all attributes in a buffer.
pub fn parse_attrs(buf: &[u8]) -> Vec<(u16, &[u8])> {
    let mut attrs = Vec::new();
    let mut offset = 0;

    while offset < buf.len() {
        match parse_attr(buf, offset) {
            Some((attr_type, payload, total_len)) => {
                if total_len == 0 {
                    break;
                }
                attrs.push((attr_type, payload));
                offset += total_len;
            }
            None => break,
        }
    }

    attrs
}

/// Extract a null-terminated string from an attribute payload.
pub fn attr_to_string(payload: &[u8]) -> Option<String> {
    let end = payload
        .iter()
        .position(|b| *b == 0)
        .unwrap_or(payload.len());
    String::from_utf8(payload[..end].to_vec()).ok()
}

/// Extract a u32 from an attribute payload (network byte order).
pub fn attr_to_u32(payload: &[u8]) -> Option<u32> {
    if payload.len() < 4 {
        return None;
    }
    Some(u32::from_be_bytes([
        payload[0], payload[1], payload[2], payload[3],
    ]))
}

/// Extract a u64 from an attribute payload (network byte order).
pub fn attr_to_u64(payload: &[u8]) -> Option<u64> {
    if payload.len() < 8 {
        return None;
    }
    Some(u64::from_be_bytes([
        payload[0], payload[1], payload[2], payload[3], payload[4], payload[5], payload[6],
        payload[7],
    ]))
}

/// Extract an i32 from an attribute payload (network byte order).
pub fn attr_to_i32(payload: &[u8]) -> Option<i32> {
    attr_to_u32(payload).map(|v| v as i32)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_attr_valid() {
        // Construct a minimal nlattr: len=8, type=1, payload=4 bytes
        let mut buf = vec![0u8; 8];
        buf[0] = 8; // nla_len (little-endian on x86)
        buf[1] = 0;
        buf[2] = 1; // nla_type
        buf[3] = 0;
        buf[4..8].copy_from_slice(&[0x01, 0x02, 0x03, 0x04]);

        let result = parse_attr(&buf, 0);
        assert!(result.is_some());
        let (attr_type, payload, total_len) = result.unwrap();
        assert_eq!(attr_type, 1);
        assert_eq!(payload, &[0x01, 0x02, 0x03, 0x04]);
        assert_eq!(total_len, 8);
    }

    #[test]
    fn parse_attr_truncated() {
        let buf = [0u8; 2];
        assert!(parse_attr(&buf, 0).is_none());
    }

    #[test]
    fn parse_attr_invalid_len() {
        let buf = [0u8, 0, 1, 0]; // nla_len = 0
        assert!(parse_attr(&buf, 0).is_none());
    }

    #[test]
    fn parse_attrs_multiple() {
        // Two attributes, each 8 bytes
        let mut buf = vec![0u8; 16];
        buf[0] = 8;
        buf[1] = 0;
        buf[2] = 1;
        buf[3] = 0;
        buf[8] = 8;
        buf[9] = 0;
        buf[10] = 2;
        buf[11] = 0;

        let attrs = parse_attrs(&buf);
        assert_eq!(attrs.len(), 2);
        assert_eq!(attrs[0].0, 1);
        assert_eq!(attrs[1].0, 2);
    }

    #[test]
    fn attr_to_string_valid() {
        let payload = b"mytable\0";
        assert_eq!(attr_to_string(payload), Some("mytable".to_string()));
    }

    #[test]
    fn attr_to_string_no_null() {
        let payload = b"mytable";
        assert_eq!(attr_to_string(payload), Some("mytable".to_string()));
    }

    #[test]
    fn attr_to_u32_valid() {
        let payload = [0x00, 0x00, 0x00, 0x05];
        assert_eq!(attr_to_u32(&payload), Some(5));
    }

    #[test]
    fn attr_to_u32_too_short() {
        let payload = [0x00, 0x00];
        assert_eq!(attr_to_u32(&payload), None);
    }

    #[test]
    fn attr_to_u64_valid() {
        let payload = [0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x0A];
        assert_eq!(attr_to_u64(&payload), Some(10));
    }

    #[test]
    fn attr_to_i32_valid() {
        let payload = [0xFF, 0xFF, 0xFF, 0xFE]; // -2 in two's complement
        assert_eq!(attr_to_i32(&payload), Some(-2));
    }
}
