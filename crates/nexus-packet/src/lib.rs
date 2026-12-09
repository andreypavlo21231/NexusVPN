//! Nexus IPv4 packet validation and framing.
//!
//! This crate validates complete IPv4 datagrams and wraps them in Nexus
//! `IpPacket` frames. It does not create TUN devices, route packets, perform
//! NAT, or implement congestion control. Packets must travel inside the
//! authenticated and encrypted QUIC connection managed by the caller.

use std::fmt;

use nexus_protocol::{Frame, MessageType};

pub const MIN_IPV4_MTU: usize = 576;
pub const MAX_IPV4_MTU: usize = 9_000;
pub const DEFAULT_TUNNEL_MTU: usize = 1_400;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedIpv4Packet {
    bytes: Vec<u8>,
    source: [u8; 4],
    destination: [u8; 4],
    protocol: u8,
    ttl: u8,
    header_len: usize,
}

impl ValidatedIpv4Packet {
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    pub fn source(&self) -> [u8; 4] {
        self.source
    }

    pub fn destination(&self) -> [u8; 4] {
        self.destination
    }

    pub fn protocol(&self) -> u8 {
        self.protocol
    }

    pub fn ttl(&self) -> u8 {
        self.ttl
    }

    pub fn header_len(&self) -> usize {
        self.header_len
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PacketError {
    InvalidMtu(usize),
    PacketTooLarge { actual: usize, mtu: usize },
    TruncatedHeader,
    NotIpv4,
    InvalidHeaderLength(usize),
    InvalidTotalLength { declared: usize, actual: usize },
    InvalidHeaderChecksum,
    ZeroTtl,
    ReservedFragmentFlag,
    WrongMessageType,
    SessionIdMismatch,
}

impl fmt::Display for PacketError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidMtu(mtu) => write!(
                f,
                "IPv4 MTU must be {MIN_IPV4_MTU}..={MAX_IPV4_MTU}, got {mtu}"
            ),
            Self::PacketTooLarge { actual, mtu } => {
                write!(f, "IPv4 packet is {actual} bytes, tunnel MTU is {mtu}")
            }
            Self::TruncatedHeader => write!(f, "truncated IPv4 header"),
            Self::NotIpv4 => write!(f, "packet is not IPv4"),
            Self::InvalidHeaderLength(length) => write!(f, "invalid IPv4 header length: {length}"),
            Self::InvalidTotalLength { declared, actual } => write!(
                f,
                "IPv4 total length mismatch: declared {declared}, actual {actual}"
            ),
            Self::InvalidHeaderChecksum => write!(f, "invalid IPv4 header checksum"),
            Self::ZeroTtl => write!(f, "IPv4 TTL must not be zero"),
            Self::ReservedFragmentFlag => write!(f, "IPv4 reserved fragment flag is set"),
            Self::WrongMessageType => write!(f, "Nexus frame is not an IpPacket"),
            Self::SessionIdMismatch => write!(f, "Nexus packet session_id mismatch"),
        }
    }
}

impl std::error::Error for PacketError {}

#[derive(Debug, Clone, Copy)]
pub struct PacketEngine {
    mtu: usize,
}

impl PacketEngine {
    pub fn new(mtu: usize) -> Result<Self, PacketError> {
        if !(MIN_IPV4_MTU..=MAX_IPV4_MTU).contains(&mtu) {
            return Err(PacketError::InvalidMtu(mtu));
        }
        Ok(Self { mtu })
    }

    pub fn with_default_mtu() -> Self {
        Self {
            mtu: DEFAULT_TUNNEL_MTU,
        }
    }

    pub fn mtu(&self) -> usize {
        self.mtu
    }

    /// Validate an IPv4 datagram and wrap it as a Nexus frame.
    pub fn encode_ipv4(
        &self,
        packet: &[u8],
        session_id: [u8; 16],
        message_id: u32,
    ) -> Result<Frame, PacketError> {
        let validated = self.validate_ipv4(packet)?;
        Ok(Frame {
            message_type: MessageType::IpPacket,
            flags: 0,
            message_id,
            session_id,
            payload: validated.bytes,
        })
    }

    /// Validate frame type, session binding, MTU and IPv4 header.
    pub fn decode_ipv4(
        &self,
        frame: &Frame,
        expected_session_id: [u8; 16],
    ) -> Result<ValidatedIpv4Packet, PacketError> {
        if frame.message_type != MessageType::IpPacket {
            return Err(PacketError::WrongMessageType);
        }
        if frame.session_id != expected_session_id {
            return Err(PacketError::SessionIdMismatch);
        }
        self.validate_ipv4(&frame.payload)
    }

    pub fn validate_ipv4(&self, packet: &[u8]) -> Result<ValidatedIpv4Packet, PacketError> {
        if packet.len() > self.mtu {
            return Err(PacketError::PacketTooLarge {
                actual: packet.len(),
                mtu: self.mtu,
            });
        }
        if packet.len() < 20 {
            return Err(PacketError::TruncatedHeader);
        }
        if packet[0] >> 4 != 4 {
            return Err(PacketError::NotIpv4);
        }

        let header_len = usize::from(packet[0] & 0x0f) * 4;
        if !(20..=60).contains(&header_len) || header_len > packet.len() {
            return Err(PacketError::InvalidHeaderLength(header_len));
        }

        let total_len = usize::from(u16::from_be_bytes([packet[2], packet[3]]));
        if total_len != packet.len() || total_len < header_len {
            return Err(PacketError::InvalidTotalLength {
                declared: total_len,
                actual: packet.len(),
            });
        }
        if packet[8] == 0 {
            return Err(PacketError::ZeroTtl);
        }
        // RFC 791: the high-order reserved fragment flag must be zero.
        if u16::from_be_bytes([packet[6], packet[7]]) & 0x8000 != 0 {
            return Err(PacketError::ReservedFragmentFlag);
        }
        if ipv4_checksum(&packet[..header_len]) != 0 {
            return Err(PacketError::InvalidHeaderChecksum);
        }

        let mut source = [0u8; 4];
        source.copy_from_slice(&packet[12..16]);
        let mut destination = [0u8; 4];
        destination.copy_from_slice(&packet[16..20]);

        Ok(ValidatedIpv4Packet {
            bytes: packet.to_vec(),
            source,
            destination,
            protocol: packet[9],
            ttl: packet[8],
            header_len,
        })
    }
}

/// Returns the one's-complement checksum over an IPv4 header. A valid header,
/// including its checksum field, produces zero.
pub fn ipv4_checksum(bytes: &[u8]) -> u16 {
    let mut sum = 0u32;
    for chunk in bytes.chunks_exact(2) {
        sum += u32::from(u16::from_be_bytes([chunk[0], chunk[1]]));
    }
    if let Some(last) = bytes.chunks_exact(2).remainder().first() {
        sum += u32::from(*last) << 8;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_ipv4() -> Vec<u8> {
        // IPv4 + UDP header. A zero UDP checksum is permitted for IPv4.
        let mut packet = vec![
            0x45, 0x00, 0x00, 0x1c, 0x12, 0x34, 0x40, 0x00, 64, 17, 0x00, 0x00, 10, 0, 0, 2, 10, 0,
            0, 1, 0x9c, 0x40, 0x00, 53, 0x00, 0x08, 0x00, 0x00,
        ];
        let checksum = ipv4_checksum(&packet[..20]);
        packet[10..12].copy_from_slice(&checksum.to_be_bytes());
        packet
    }

    #[test]
    fn validates_and_preserves_ipv4_packet() {
        let engine = PacketEngine::with_default_mtu();
        let packet = sample_ipv4();
        let parsed = engine.validate_ipv4(&packet).expect("valid IPv4");
        assert_eq!(parsed.bytes(), packet);
        assert_eq!(parsed.source(), [10, 0, 0, 2]);
        assert_eq!(parsed.destination(), [10, 0, 0, 1]);
        assert_eq!(parsed.protocol(), 17);
        assert_eq!(parsed.ttl(), 64);
        assert_eq!(parsed.header_len(), 20);
    }

    #[test]
    fn frame_round_trip_checks_session_binding() {
        let engine = PacketEngine::with_default_mtu();
        let session_id = [0x42; 16];
        let frame = engine
            .encode_ipv4(&sample_ipv4(), session_id, 7)
            .expect("encode");
        let parsed = engine.decode_ipv4(&frame, session_id).expect("decode");
        assert_eq!(parsed.bytes(), sample_ipv4());
        assert_eq!(frame.message_type, MessageType::IpPacket);
    }

    #[test]
    fn rejects_wrong_session() {
        let engine = PacketEngine::with_default_mtu();
        let frame = engine
            .encode_ipv4(&sample_ipv4(), [1; 16], 1)
            .expect("encode");
        assert_eq!(
            engine.decode_ipv4(&frame, [2; 16]),
            Err(PacketError::SessionIdMismatch)
        );
    }

    #[test]
    fn rejects_wrong_message_type() {
        let engine = PacketEngine::with_default_mtu();
        let frame = Frame::new(MessageType::Ping, 1, sample_ipv4());
        assert_eq!(
            engine.decode_ipv4(&frame, [0; 16]),
            Err(PacketError::WrongMessageType)
        );
    }

    #[test]
    fn rejects_packet_over_mtu() {
        let engine = PacketEngine::new(576).expect("MTU");
        let mut packet = sample_ipv4();
        packet.resize(577, 0);
        assert!(matches!(
            engine.validate_ipv4(&packet),
            Err(PacketError::PacketTooLarge { .. })
        ));
    }

    #[test]
    fn rejects_bad_header_checksum() {
        let engine = PacketEngine::with_default_mtu();
        let mut packet = sample_ipv4();
        packet[8] = 63;
        assert_eq!(
            engine.validate_ipv4(&packet),
            Err(PacketError::InvalidHeaderChecksum)
        );
    }

    #[test]
    fn rejects_non_ipv4_and_zero_ttl() {
        let engine = PacketEngine::with_default_mtu();
        let mut packet = sample_ipv4();
        packet[0] = 0x65;
        assert_eq!(engine.validate_ipv4(&packet), Err(PacketError::NotIpv4));

        let mut packet = sample_ipv4();
        packet[8] = 0;
        packet[10] = 0;
        packet[11] = 0;
        let checksum = ipv4_checksum(&packet[..20]);
        packet[10..12].copy_from_slice(&checksum.to_be_bytes());
        assert_eq!(engine.validate_ipv4(&packet), Err(PacketError::ZeroTtl));
    }

    #[test]
    fn rejects_invalid_lengths_and_reserved_fragment_flag() {
        let engine = PacketEngine::with_default_mtu();
        let mut packet = sample_ipv4();
        packet[3] = 27;
        assert!(matches!(
            engine.validate_ipv4(&packet),
            Err(PacketError::InvalidTotalLength { .. })
        ));

        let mut packet = sample_ipv4();
        packet[6] |= 0x80;
        packet[10] = 0;
        packet[11] = 0;
        let checksum = ipv4_checksum(&packet[..20]);
        packet[10..12].copy_from_slice(&checksum.to_be_bytes());
        assert_eq!(
            engine.validate_ipv4(&packet),
            Err(PacketError::ReservedFragmentFlag)
        );
    }

    #[test]
    fn rejects_invalid_mtu() {
        assert_eq!(
            PacketEngine::new(575).unwrap_err(),
            PacketError::InvalidMtu(575)
        );
        assert_eq!(
            PacketEngine::new(9_001).unwrap_err(),
            PacketError::InvalidMtu(9_001)
        );
    }
}
