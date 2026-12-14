use bytes::Bytes;

const DATAGRAM_CAPSULE_TYPE: u64 = 0;
const DATAGRAM_CONTEXT_ID: u64 = 0;

// Conservative shared payload cap: the IPv4 UDP maximum (65535-byte IP
// packet minus the 20-byte IPv4 header and 8-byte UDP header). IPv6 permits a
// slightly larger ordinary UDP payload, but this common limit keeps buffers
// bounded consistently across both address families.
pub const MAX_UDP_PAYLOAD: usize = 65_507;

// Bound memory used by an incomplete capsule.
const MAX_CAPSULE_VALUE: usize = MAX_UDP_PAYLOAD + 16;

/// Encode one UDP payload as an RFC 9297 DATAGRAM capsule.
/// Capsule:
///   Type = 0
///   Length = Context ID + UDP payload
///   Context ID = 0
///   UDP payload
pub fn encode_datagram(payload: &[u8]) -> Result<Bytes, String> {
    if payload.len() > MAX_UDP_PAYLOAD {
        return Err(format!("UDP payload too large: {} bytes", payload.len()));
    }

    let value_len = payload.len() + 1;

    let mut output = Vec::with_capacity(value_len + 8);

    encode_varint(DATAGRAM_CAPSULE_TYPE, &mut output)?;
    encode_varint(value_len as u64, &mut output)?;
    encode_varint(DATAGRAM_CONTEXT_ID, &mut output)?;

    output.extend_from_slice(payload);

    Ok(Bytes::from(output))
}

/// Extract the next UDP payload from an incremental Capsule buffer.
///
/// Returns:
/// - Some(packet): one complete UDP Datagram was decoded.
/// - None: more bytes are needed.
///
/// Unknown capsule types and unsupported context IDs are skipped.
pub fn take_next_datagram(buffer: &mut Vec<u8>) -> Result<Option<Vec<u8>>, String> {
    loop {
        if buffer.is_empty() {
            return Ok(None);
        }

        let Some((capsule_type, type_len)) = decode_varint(buffer)? else {
            return Ok(None);
        };

        let length_offset = type_len;

        let Some((value_len, length_len)) = decode_varint(&buffer[length_offset..])? else {
            return Ok(None);
        };

        if value_len > MAX_CAPSULE_VALUE as u64 {
            return Err(format!("Capsule exceeds size limit: {value_len} bytes"));
        }

        let value_len = usize::try_from(value_len)
            .map_err(|_| "Capsule length does not fit usize".to_string())?;

        let header_len = type_len + length_len;

        let total_len = header_len
            .checked_add(value_len)
            .ok_or_else(|| "Capsule length overflow".to_string())?;

        if buffer.len() < total_len {
            return Ok(None);
        }

        let value_start = header_len;
        let value_end = total_len;

        let packet = if capsule_type == DATAGRAM_CAPSULE_TYPE {
            let value = &buffer[value_start..value_end];

            let Some((context_id, context_len)) = decode_varint(value)? else {
                return Err("Malformed DATAGRAM capsule: missing Context ID".into());
            };

            if context_id == DATAGRAM_CONTEXT_ID {
                Some(value[context_len..].to_vec())
            } else {
                None
            }
        } else {
            None
        };

        // Consume this complete capsule, including unknown capsule types.
        buffer.drain(..total_len);

        if packet.is_some() {
            return Ok(packet);
        }
    }
}

/// Decode a QUIC variable-length integer.
///
/// Returns None when the input does not contain enough bytes yet
fn decode_varint(input: &[u8]) -> Result<Option<(u64, usize)>, String> {
    let Some(first) = input.first() else {
        return Ok(None);
    };

    let width = 1usize << (*first >> 6);

    if input.len() < width {
        return Ok(None);
    }

    let mut value = u64::from(*first & 0x3f);

    for byte in &input[1..width] {
        value = (value << 8) | u64::from(*byte);
    }

    Ok(Some((value, width)))
}

fn encode_varint(value: u64, output: &mut Vec<u8>) -> Result<(), String> {
    if value >= (1u64 << 62) {
        return Err("QUIC variable integer exceeds 62 bites".into());
    }

    match value {
        0..=63 => {
            output.push(value as u8);
        }

        64..=16_383 => {
            output.push(((value >> 8) as u8) | 0x40);
            output.push(value as u8);
        }

        16_384..=1_073_741_823 => {
            output.push(((value >> 24) as u8) | 0x80);
            output.push((value >> 16) as u8);
            output.push((value >> 8) as u8);
            output.push(value as u8);
        }

        _ => {
            output.push(((value >> 56) as u8) | 0xC0);
            output.push((value >> 48) as u8);
            output.push((value >> 40) as u8);
            output.push((value >> 32) as u8);
            output.push((value >> 24) as u8);
            output.push((value >> 16) as u8);
            output.push((value >> 8) as u8);
            output.push(value as u8);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encodes_small_datagram() {
        let encoded = encode_datagram(&[1, 2, 3]).unwrap();

        // Type=0, Length=4, Context ID=0, Payload=[1, 2, 3]
        assert_eq!(&encoded[..], &[0, 4, 0, 1, 2, 3]);
    }

    #[test]
    fn decodes_small_datagram() {
        let mut buffer = vec![0, 4, 0, 1, 2, 3];

        let packet = take_next_datagram(&mut buffer).unwrap();

        assert_eq!(packet, Some(vec![1, 2, 3]));
        assert!(buffer.is_empty());
    }

    #[test]
    fn handles_incomplete_capsule() {
        let mut buffer = vec![0, 4, 0, 1];

        let packet = take_next_datagram(&mut buffer).unwrap();

        assert_eq!(packet, None);

        buffer.extend_from_slice(&[2, 3]);

        let packet = take_next_datagram(&mut buffer).unwrap();

        assert_eq!(packet, Some(vec![1, 2, 3]));
    }

    #[test]
    fn supports_multiple_capsules() {
        let first = encode_datagram(&[1, 2]).unwrap();
        let second = encode_datagram(&[3, 4]).unwrap();

        let mut buffer = Vec::new();
        buffer.extend_from_slice(&first);
        buffer.extend_from_slice(&second);

        assert_eq!(take_next_datagram(&mut buffer).unwrap(), Some(vec![1, 2]));

        assert_eq!(take_next_datagram(&mut buffer).unwrap(), Some(vec![3, 4]));

        assert!(buffer.is_empty());
    }

    #[test]
    fn skips_unknown_capsule_types() {
        // Type=1, Length=1, Value=0xAA
        let mut buffer = vec![1, 1, 0xAA];

        let datagram = encode_datagram(&[7, 8]).unwrap();
        buffer.extend_from_slice(&datagram);

        assert_eq!(take_next_datagram(&mut buffer).unwrap(), Some(vec![7, 8]));
    }

    #[test]
    fn skips_unknown_context_ids() {
        // Type=0, Length=3, Context ID=1, Payload=0xAA, 0xBB
        let mut buffer = vec![0, 3, 1, 0xAA, 0xBB];

        let datagram = encode_datagram(&[9]).unwrap();
        buffer.extend_from_slice(&datagram);

        assert_eq!(take_next_datagram(&mut buffer).unwrap(), Some(vec![9]));
    }
}
