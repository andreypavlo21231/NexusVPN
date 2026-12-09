//! Nexus Protocol v0.1 framing.
//!
//! This crate only encodes and validates frames. It does not provide
//! confidentiality, integrity, peer authentication, or replay protection.
//! Use it only inside an authenticated encrypted transport.

use std::fmt;

pub const MAGIC: [u8; 4] = *b"NXS1";
pub const PROTOCOL_VERSION: u8 = 1;
pub const HEADER_LEN: usize = 32;
pub const MAX_PAYLOAD_LEN: usize = 65_536;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum MessageType {
    ClientHello = 1,
    ServerHello = 2,
    ClientAuth = 3,
    SessionAccept = 4,
    TunnelConfig = 5,
    Ping = 6,
    Pong = 7,
    SessionResume = 8,
    SessionClose = 9,
    IpPacket = 10,
}

impl TryFrom<u8> for MessageType {
    type Error = ProtocolError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            1 => Ok(Self::ClientHello),
            2 => Ok(Self::ServerHello),
            3 => Ok(Self::ClientAuth),
            4 => Ok(Self::SessionAccept),
            5 => Ok(Self::TunnelConfig),
            6 => Ok(Self::Ping),
            7 => Ok(Self::Pong),
            8 => Ok(Self::SessionResume),
            9 => Ok(Self::SessionClose),
            10 => Ok(Self::IpPacket),
            _ => Err(ProtocolError::UnknownMessageType(value)),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Frame {
    pub message_type: MessageType,
    pub flags: u16,
    pub message_id: u32,
    pub session_id: [u8; 16],
    pub payload: Vec<u8>,
}

impl Frame {
    pub fn new(message_type: MessageType, message_id: u32, payload: Vec<u8>) -> Self {
        Self {
            message_type,
            flags: 0,
            message_id,
            session_id: [0; 16],
            payload,
        }
    }

    /// Serialize one frame. The caller is responsible for sending the returned
    /// bytes through an authenticated, encrypted transport.
    pub fn encode(&self) -> Result<Vec<u8>, ProtocolError> {
        if self.flags != 0 {
            return Err(ProtocolError::ReservedFlags(self.flags));
        }
        if self.payload.len() > MAX_PAYLOAD_LEN {
            return Err(ProtocolError::PayloadTooLarge(self.payload.len()));
        }

        let payload_len = u32::try_from(self.payload.len())
            .map_err(|_| ProtocolError::PayloadTooLarge(self.payload.len()))?;

        let mut out = Vec::with_capacity(HEADER_LEN + self.payload.len());
        out.extend_from_slice(&MAGIC);
        out.push(PROTOCOL_VERSION);
        out.push(self.message_type as u8);
        out.extend_from_slice(&self.flags.to_be_bytes());
        out.extend_from_slice(&payload_len.to_be_bytes());
        out.extend_from_slice(&self.message_id.to_be_bytes());
        out.extend_from_slice(&self.session_id);
        out.extend_from_slice(&self.payload);
        Ok(out)
    }

    /// Parse exactly one complete frame. Trailing bytes are rejected so that
    /// stream framing remains unambiguous.
    pub fn decode(input: &[u8]) -> Result<Self, ProtocolError> {
        if input.len() < HEADER_LEN {
            return Err(ProtocolError::TruncatedHeader);
        }
        if input[0..4] != MAGIC {
            return Err(ProtocolError::InvalidMagic);
        }
        if input[4] != PROTOCOL_VERSION {
            return Err(ProtocolError::UnsupportedVersion(input[4]));
        }

        let message_type = MessageType::try_from(input[5])?;
        let flags = u16::from_be_bytes([input[6], input[7]]);
        if flags != 0 {
            return Err(ProtocolError::ReservedFlags(flags));
        }

        let payload_len = u32::from_be_bytes([input[8], input[9], input[10], input[11]]) as usize;
        if payload_len > MAX_PAYLOAD_LEN {
            return Err(ProtocolError::PayloadTooLarge(payload_len));
        }

        let expected_len = HEADER_LEN
            .checked_add(payload_len)
            .ok_or(ProtocolError::InvalidLength)?;
        if input.len() != expected_len {
            return Err(ProtocolError::InvalidFrameLength {
                expected: expected_len,
                actual: input.len(),
            });
        }

        let message_id = u32::from_be_bytes([input[12], input[13], input[14], input[15]]);
        let mut session_id = [0u8; 16];
        session_id.copy_from_slice(&input[16..32]);

        Ok(Self {
            message_type,
            flags,
            message_id,
            session_id,
            payload: input[HEADER_LEN..].to_vec(),
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProtocolError {
    TruncatedHeader,
    InvalidMagic,
    UnsupportedVersion(u8),
    UnknownMessageType(u8),
    ReservedFlags(u16),
    PayloadTooLarge(usize),
    InvalidLength,
    InvalidFrameLength { expected: usize, actual: usize },
}

impl fmt::Display for ProtocolError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TruncatedHeader => write!(f, "truncated frame header"),
            Self::InvalidMagic => write!(f, "invalid protocol magic"),
            Self::UnsupportedVersion(v) => write!(f, "unsupported protocol version: {v}"),
            Self::UnknownMessageType(t) => write!(f, "unknown message type: {t}"),
            Self::ReservedFlags(v) => write!(f, "reserved flags must be zero, got {v:#06x}"),
            Self::PayloadTooLarge(n) => write!(f, "payload too large: {n} bytes"),
            Self::InvalidLength => write!(f, "invalid frame length"),
            Self::InvalidFrameLength { expected, actual } => {
                write!(f, "invalid frame length: expected {expected}, got {actual}")
            }
        }
    }
}

impl std::error::Error for ProtocolError {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_preserves_all_fields() {
        let mut frame = Frame::new(MessageType::Ping, 42, b"probe".to_vec());
        frame.session_id = [0xA5; 16];

        let encoded = frame.encode().expect("encode");
        let decoded = Frame::decode(&encoded).expect("decode");

        assert_eq!(decoded, frame);
    }

    #[test]
    fn recognizes_ip_packet_message_type() {
        assert_eq!(MessageType::try_from(10), Ok(MessageType::IpPacket));
    }

    #[test]
    fn rejects_truncated_header() {
        assert_eq!(Frame::decode(b"NXS1"), Err(ProtocolError::TruncatedHeader));
    }

    #[test]
    fn rejects_bad_magic() {
        let frame = Frame::new(MessageType::Ping, 1, vec![]);
        let mut encoded = frame.encode().expect("encode");
        encoded[0] = b'X';
        assert_eq!(Frame::decode(&encoded), Err(ProtocolError::InvalidMagic));
    }

    #[test]
    fn rejects_unknown_message_type() {
        let mut encoded = Frame::new(MessageType::Ping, 1, vec![])
            .encode()
            .expect("encode");
        encoded[5] = 255;
        assert_eq!(
            Frame::decode(&encoded),
            Err(ProtocolError::UnknownMessageType(255))
        );
    }

    #[test]
    fn rejects_nonzero_reserved_flags() {
        let mut encoded = Frame::new(MessageType::Ping, 1, vec![])
            .encode()
            .expect("encode");
        encoded[7] = 1;
        assert_eq!(
            Frame::decode(&encoded),
            Err(ProtocolError::ReservedFlags(1))
        );
    }

    #[test]
    fn rejects_trailing_bytes() {
        let mut encoded = Frame::new(MessageType::Ping, 1, vec![])
            .encode()
            .expect("encode");
        encoded.push(0);
        assert!(matches!(
            Frame::decode(&encoded),
            Err(ProtocolError::InvalidFrameLength { .. })
        ));
    }

    #[test]
    fn rejects_payload_over_limit_on_encode() {
        let frame = Frame::new(MessageType::Ping, 1, vec![0; MAX_PAYLOAD_LEN + 1]);
        assert!(matches!(
            frame.encode(),
            Err(ProtocolError::PayloadTooLarge(_))
        ));
    }
}
