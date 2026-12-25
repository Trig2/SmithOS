//! Netlink attribute parsing.
//! Safe TLV parsing with explicit bounds, alignment, and endian handling.

/// Netlink attribute header size (`struct nlattr`).
pub const NLATTR_HEADER_SIZE: usize = 4;
const NLA_TYPE_MASK: u16 = 0x3fff;

/// Attribute parsing failure.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AttributeParseError {
    TruncatedHeader,
    InvalidLength,
    TruncatedPayload,
    InvalidAlignment,
}

/// Parse one Netlink attribute at `offset`.
///
/// Returns the masked attribute type, payload, and aligned total length.
/// The header is decoded from bytes, so unaligned input is safe.
pub fn parse_attr(buf: &[u8], offset: usize) -> Option<(u16, &[u8], usize)> {
    let header_end = offset.checked_add(NLATTR_HEADER_SIZE)?;
    if header_end > buf.len() {
        return None;
    }

    let attr_len = u16::from_ne_bytes([buf[offset], buf[offset + 1]]) as usize;
    let raw_type = u16::from_ne_bytes([buf[offset + 2], buf[offset + 3]]);
    if attr_len < NLATTR_HEADER_SIZE {
        return None;
    }

    let attr_end = offset.checked_add(attr_len)?;
    if attr_end > buf.len() {
        return None;
    }

    let aligned_len = attr_len.checked_add(3)? & !3;
    let aligned_end = offset.checked_add(aligned_len)?;
    if aligned_end > buf.len() && attr_end != buf.len() {
        return None;
    }

    Some((
        raw_type & NLA_TYPE_MASK,
        &buf[header_end..attr_end],
        aligned_len,
    ))
}

/// Parse all attributes, failing rather than silently returning a valid prefix.
pub fn parse_attrs_checked(buf: &[u8]) -> Result<Vec<(u16, &[u8])>, AttributeParseError> {
    let mut attrs = Vec::new();
    let mut offset = 0usize;

    while offset < buf.len() {
        let remaining = buf.len() - offset;
        if remaining < NLATTR_HEADER_SIZE {
            return Err(AttributeParseError::TruncatedHeader);
        }

        let attr_len = u16::from_ne_bytes([buf[offset], buf[offset + 1]]) as usize;
        if attr_len < NLATTR_HEADER_SIZE {
            return Err(AttributeParseError::InvalidLength);
        }

        let attr_end = offset
            .checked_add(attr_len)
            .ok_or(AttributeParseError::InvalidLength)?;
        if attr_end > buf.len() {
            return Err(AttributeParseError::TruncatedPayload);
        }

        let aligned_len = attr_len
            .checked_add(3)
            .ok_or(AttributeParseError::InvalidAlignment)?
            & !3;
        let aligned_end = offset
            .checked_add(aligned_len)
            .ok_or(AttributeParseError::InvalidAlignment)?;
        if aligned_end > buf.len() && attr_end != buf.len() {
            return Err(AttributeParseError::InvalidAlignment);
        }

        let raw_type = u16::from_ne_bytes([buf[offset + 2], buf[offset + 3]]);
        attrs.push((
            raw_type & NLA_TYPE_MASK,
            &buf[offset + NLATTR_HEADER_SIZE..attr_end],
        ));
        offset = if aligned_end <= buf.len() {
            aligned_end
        } else {
            attr_end
        };
    }

    Ok(attrs)
}

/// Compatibility helper for callers that intentionally accept a valid prefix.
/// Production collectors should use `parse_attrs_checked`.
pub fn parse_attrs(buf: &[u8]) -> Vec<(u16, &[u8])> {
    parse_attrs_checked(buf).unwrap_or_default()
}

/// Extract a null-terminated UTF-8 string from an attribute payload.
pub fn attr_to_string(payload: &[u8]) -> Option<String> {
    let end = payload
        .iter()
        .position(|byte| *byte == 0)
        .unwrap_or(payload.len());
    String::from_utf8(payload[..end].to_vec()).ok()
}

/// Decode a native-endian u32 attribute (the normal Linux NLA_U32 encoding).
pub fn attr_to_u32(payload: &[u8]) -> Option<u32> {
    let bytes: [u8; 4] = payload.try_into().ok()?;
    Some(u32::from_ne_bytes(bytes))
}

/// Decode a native-endian u64 attribute (the normal Linux NLA_U64 encoding).
pub fn attr_to_u64(payload: &[u8]) -> Option<u64> {
    let bytes: [u8; 8] = payload.try_into().ok()?;
    Some(u64::from_ne_bytes(bytes))
}

/// Decode a native-endian signed i32 attribute.
pub fn attr_to_i32(payload: &[u8]) -> Option<i32> {
    let bytes: [u8; 4] = payload.try_into().ok()?;
    Some(i32::from_ne_bytes(bytes))
}

/// Decode a network-byte-order u32 attribute when the UAPI marks it as such.
pub fn attr_to_u32_be(payload: &[u8]) -> Option<u32> {
    let bytes: [u8; 4] = payload.try_into().ok()?;
    Some(u32::from_be_bytes(bytes))
}

/// Decode a network-byte-order u64 attribute when the UAPI marks it as such.
pub fn attr_to_u64_be(payload: &[u8]) -> Option<u64> {
    let bytes: [u8; 8] = payload.try_into().ok()?;
    Some(u64::from_be_bytes(bytes))
}

/// Decode a network-byte-order signed i32 attribute.
pub fn attr_to_i32_be(payload: &[u8]) -> Option<i32> {
    attr_to_u32_be(payload).map(|value| value as i32)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn attr(attr_type: u16, payload: &[u8]) -> Vec<u8> {
        let length = NLATTR_HEADER_SIZE + payload.len();
        let aligned = (length + 3) & !3;
        let mut bytes = Vec::with_capacity(aligned);
        bytes.extend_from_slice(&(length as u16).to_ne_bytes());
        bytes.extend_from_slice(&attr_type.to_ne_bytes());
        bytes.extend_from_slice(payload);
        bytes.resize(aligned, 0);
        bytes
    }

    #[test]
    fn parses_attribute_without_unaligned_reference() {
        let mut bytes = vec![0xaa];
        bytes.extend(attr(1, &[1, 2, 3, 4]));
        let (kind, payload, total) = parse_attr(&bytes, 1).unwrap();
        assert_eq!(kind, 1);
        assert_eq!(payload, &[1, 2, 3, 4]);
        assert_eq!(total, 8);
    }

    #[test]
    fn parses_multiple_attributes() {
        let mut bytes = attr(1, b"one\0");
        bytes.extend(attr(2, b"two\0"));
        let parsed = parse_attrs_checked(&bytes).unwrap();
        assert_eq!(parsed.len(), 2);
        assert_eq!(parsed[0].0, 1);
        assert_eq!(parsed[1].0, 2);
    }

    #[test]
    fn malformed_suffix_is_an_error() {
        let mut bytes = attr(1, b"valid\0");
        bytes.extend_from_slice(&[1, 0, 2]);
        assert_eq!(
            parse_attrs_checked(&bytes),
            Err(AttributeParseError::TruncatedHeader)
        );
    }

    #[test]
    fn rejects_payload_length_larger_than_buffer() {
        let bytes = [8, 0, 1, 0, 0];
        assert_eq!(
            parse_attrs_checked(&bytes),
            Err(AttributeParseError::TruncatedPayload)
        );
    }

    #[test]
    fn integer_decoding_requires_exact_width_and_uses_native_endian() {
        assert_eq!(attr_to_u32(&5u32.to_ne_bytes()), Some(5));
        assert_eq!(attr_to_u32(&[0, 0, 0, 5, 0]), None);
        assert_eq!(attr_to_i32(&(-2i32).to_ne_bytes()), Some(-2));
        assert_eq!(attr_to_i32_be(&(-2i32).to_be_bytes()), Some(-2));
        assert_eq!(attr_to_u64(&10u64.to_ne_bytes()), Some(10));
    }

    #[test]
    fn supports_explicit_network_byte_order() {
        assert_eq!(attr_to_u32_be(&5u32.to_be_bytes()), Some(5));
    }

    #[test]
    fn masks_attribute_flag_bits() {
        let bytes = attr(1 | 0x8000, b"x");
        assert_eq!(parse_attrs_checked(&bytes).unwrap()[0].0, 1);
    }
}
