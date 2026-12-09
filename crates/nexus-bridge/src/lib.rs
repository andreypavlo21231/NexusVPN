//! Multi-session packet routing primitives for the Nexus TUN/QUIC bridge.
//!
//! The hub maps one unique virtual IPv4 address to one active logical session.
//! It does not own QUIC connections or a TUN device; the gateway wires the
//! returned frames to the authenticated session transport.

use std::{collections::HashMap, net::Ipv4Addr, sync::Arc};

use nexus_packet::{PacketEngine, PacketError, ValidatedIpv4Packet};
use nexus_protocol::{Frame, MessageType};
use tokio::sync::{Mutex, mpsc};
use uuid::Uuid;

pub const DEFAULT_GATEWAY_IP: Ipv4Addr = Ipv4Addr::new(10, 77, 0, 1);
pub const DEFAULT_CLIENT_POOL_START: Ipv4Addr = Ipv4Addr::new(10, 77, 0, 2);
pub const DEFAULT_MTU: usize = 1_400;
pub const DEFAULT_SESSION_QUEUE: usize = 256;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BridgeError {
    InvalidClientAddress(Ipv4Addr),
    GatewayAddress,
    AddressAlreadyAssigned(Ipv4Addr),
    SessionAlreadyRegistered(Uuid),
    UnknownSession(Uuid),
    UnknownDestination(Ipv4Addr),
    SpoofedSource {
        expected: Ipv4Addr,
        actual: Ipv4Addr,
    },
    SessionIdMismatch,
    WrongMessageType,
    Packet(PacketError),
    SessionQueueClosed(Uuid),
}

impl std::fmt::Display for BridgeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidClientAddress(ip) => {
                write!(f, "client address {ip} is outside 10.77.0.0/24 client pool")
            }
            Self::GatewayAddress => write!(f, "gateway address cannot be assigned to a client"),
            Self::AddressAlreadyAssigned(ip) => {
                write!(f, "client address {ip} is already assigned")
            }
            Self::SessionAlreadyRegistered(id) => write!(f, "session {id} is already registered"),
            Self::UnknownSession(id) => write!(f, "session {id} has no active bridge route"),
            Self::UnknownDestination(ip) => write!(f, "no active session owns destination {ip}"),
            Self::SpoofedSource { expected, actual } => write!(
                f,
                "client source address spoofing: expected {expected}, got {actual}"
            ),
            Self::SessionIdMismatch => write!(f, "IP packet frame session_id mismatch"),
            Self::WrongMessageType => write!(f, "frame is not an IP packet"),
            Self::Packet(error) => write!(f, "invalid IPv4 packet: {error}"),
            Self::SessionQueueClosed(id) => {
                write!(f, "QUIC writer queue for session {id} is closed")
            }
        }
    }
}

impl std::error::Error for BridgeError {}

#[derive(Clone)]
pub struct BridgeHub {
    inner: Arc<Mutex<HubState>>,
    engine: PacketEngine,
}

#[derive(Default)]
struct HubState {
    by_ip: HashMap<Ipv4Addr, Route>,
    by_session: HashMap<Uuid, Ipv4Addr>,
}

#[derive(Clone)]
struct Route {
    session_id: [u8; 16],
    sender: mpsc::Sender<Frame>,
}

impl BridgeHub {
    pub fn new(mtu: usize) -> Result<Self, BridgeError> {
        Ok(Self {
            inner: Arc::new(Mutex::new(HubState::default())),
            engine: PacketEngine::new(mtu).map_err(BridgeError::Packet)?,
        })
    }

    /// Allocate the first free address in the default client pool and register it.
    pub async fn register_session_auto(
        &self,
        session_id: Uuid,
        sender: mpsc::Sender<Frame>,
    ) -> Result<Ipv4Addr, BridgeError> {
        let mut state = self.inner.lock().await;
        if state.by_session.contains_key(&session_id) {
            return Err(BridgeError::SessionAlreadyRegistered(session_id));
        }
        let client_ip = (2u8..=254)
            .map(|last| Ipv4Addr::new(10, 77, 0, last))
            .find(|ip| !state.by_ip.contains_key(ip))
            .ok_or(BridgeError::InvalidClientAddress(Ipv4Addr::UNSPECIFIED))?;
        state.by_ip.insert(
            client_ip,
            Route {
                session_id: *session_id.as_bytes(),
                sender,
            },
        );
        state.by_session.insert(session_id, client_ip);
        Ok(client_ip)
    }

    /// Replace the transport queue for an existing logical session without changing its IP.
    /// Used when a suspended session resumes on a new QUIC connection.
    pub async fn rebind_session(
        &self,
        session_id: Uuid,
        sender: mpsc::Sender<Frame>,
    ) -> Result<Ipv4Addr, BridgeError> {
        let mut state = self.inner.lock().await;
        let ip = *state
            .by_session
            .get(&session_id)
            .ok_or(BridgeError::UnknownSession(session_id))?;
        let route = state
            .by_ip
            .get_mut(&ip)
            .ok_or(BridgeError::UnknownSession(session_id))?;
        if route.session_id != *session_id.as_bytes() {
            return Err(BridgeError::UnknownSession(session_id));
        }
        route.sender = sender;
        Ok(ip)
    }

    /// Return the assigned address without changing the route.
    pub async fn assigned_ip(&self, session_id: Uuid) -> Option<Ipv4Addr> {
        self.inner.lock().await.by_session.get(&session_id).copied()
    }

    /// Register a client address and the bounded queue consumed by its QUIC writer.
    /// A route is unique by both session ID and virtual IPv4 address.
    pub async fn register_session(
        &self,
        session_id: Uuid,
        client_ip: Ipv4Addr,
        sender: mpsc::Sender<Frame>,
    ) -> Result<(), BridgeError> {
        validate_client_ip(client_ip)?;
        let mut state = self.inner.lock().await;
        if state.by_session.contains_key(&session_id) {
            return Err(BridgeError::SessionAlreadyRegistered(session_id));
        }
        if state.by_ip.contains_key(&client_ip) {
            return Err(BridgeError::AddressAlreadyAssigned(client_ip));
        }
        state.by_ip.insert(
            client_ip,
            Route {
                session_id: *session_id.as_bytes(),
                sender,
            },
        );
        state.by_session.insert(session_id, client_ip);
        Ok(())
    }

    /// Remove a route only if it still belongs to this logical session.
    /// This prevents a stale transport handler from deleting a replacement route.
    pub async fn unregister_session(&self, session_id: Uuid) -> bool {
        let mut state = self.inner.lock().await;
        let Some(ip) = state.by_session.remove(&session_id) else {
            return false;
        };
        if state
            .by_ip
            .get(&ip)
            .is_some_and(|route| route.session_id == *session_id.as_bytes())
        {
            state.by_ip.remove(&ip);
            true
        } else {
            false
        }
    }

    /// Route a packet read from the gateway TUN to the session owning its destination.
    pub async fn route_tun_packet(
        &self,
        bytes: &[u8],
        message_id: u32,
    ) -> Result<Uuid, BridgeError> {
        let packet = self
            .engine
            .validate_ipv4(bytes)
            .map_err(BridgeError::Packet)?;
        let destination = Ipv4Addr::from(packet.destination());
        let (session_id, sender) = {
            let state = self.inner.lock().await;
            let route = state
                .by_ip
                .get(&destination)
                .ok_or(BridgeError::UnknownDestination(destination))?;
            (route.session_id, route.sender.clone())
        };
        let frame = self
            .engine
            .encode_ipv4(bytes, session_id, message_id)
            .map_err(BridgeError::Packet)?;
        let uuid = Uuid::from_bytes(session_id);
        sender
            .send(frame)
            .await
            .map_err(|_| BridgeError::SessionQueueClosed(uuid))?;
        Ok(uuid)
    }

    /// Validate an IP frame received from a client before injecting it into TUN.
    /// The frame must belong to the authenticated session and use its assigned source IP.
    pub async fn accept_client_packet(
        &self,
        session_id: Uuid,
        frame: &Frame,
    ) -> Result<ValidatedIpv4Packet, BridgeError> {
        if frame.message_type != MessageType::IpPacket {
            return Err(BridgeError::WrongMessageType);
        }
        if frame.session_id != *session_id.as_bytes() {
            return Err(BridgeError::SessionIdMismatch);
        }
        let assigned_ip = {
            let state = self.inner.lock().await;
            *state
                .by_session
                .get(&session_id)
                .ok_or(BridgeError::UnknownSession(session_id))?
        };
        let packet = self
            .engine
            .decode_ipv4(frame, *session_id.as_bytes())
            .map_err(|error| match error {
                PacketError::SessionIdMismatch => BridgeError::SessionIdMismatch,
                PacketError::WrongMessageType => BridgeError::WrongMessageType,
                other => BridgeError::Packet(other),
            })?;
        let actual_source = Ipv4Addr::from(packet.source());
        if actual_source != assigned_ip {
            return Err(BridgeError::SpoofedSource {
                expected: assigned_ip,
                actual: actual_source,
            });
        }
        Ok(packet)
    }

    pub async fn active_sessions(&self) -> usize {
        self.inner.lock().await.by_session.len()
    }
}

fn validate_client_ip(ip: Ipv4Addr) -> Result<(), BridgeError> {
    let octets = ip.octets();
    if ip == DEFAULT_GATEWAY_IP {
        return Err(BridgeError::GatewayAddress);
    }
    if octets[0] != 10 || octets[1] != 77 || octets[2] != 0 || !(2..=254).contains(&octets[3]) {
        return Err(BridgeError::InvalidClientAddress(ip));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use nexus_packet::ipv4_checksum;

    fn packet(source: Ipv4Addr, destination: Ipv4Addr) -> Vec<u8> {
        let mut bytes = vec![
            0x45,
            0,
            0,
            20,
            0,
            1,
            0x40,
            0,
            64,
            1,
            0,
            0,
            source.octets()[0],
            source.octets()[1],
            source.octets()[2],
            source.octets()[3],
            destination.octets()[0],
            destination.octets()[1],
            destination.octets()[2],
            destination.octets()[3],
        ];
        let checksum = ipv4_checksum(&bytes[..20]);
        bytes[10..12].copy_from_slice(&checksum.to_be_bytes());
        bytes
    }

    #[tokio::test]
    async fn routes_tun_packet_to_the_session_owning_destination() {
        let hub = BridgeHub::new(DEFAULT_MTU).unwrap();
        let first = Uuid::new_v4();
        let second = Uuid::new_v4();
        let (first_tx, mut first_rx) = mpsc::channel(8);
        let (second_tx, mut second_rx) = mpsc::channel(8);
        hub.register_session(first, Ipv4Addr::new(10, 77, 0, 2), first_tx)
            .await
            .unwrap();
        hub.register_session(second, Ipv4Addr::new(10, 77, 0, 3), second_tx)
            .await
            .unwrap();

        let bytes = packet(Ipv4Addr::new(10, 77, 0, 1), Ipv4Addr::new(10, 77, 0, 3));
        assert_eq!(hub.route_tun_packet(&bytes, 9).await.unwrap(), second);
        let routed = second_rx.recv().await.unwrap();
        assert_eq!(routed.session_id, *second.as_bytes());
        assert_eq!(routed.payload, bytes);
        assert!(first_rx.try_recv().is_err());
    }

    #[tokio::test]
    async fn rejects_client_source_spoofing() {
        let hub = BridgeHub::new(DEFAULT_MTU).unwrap();
        let session = Uuid::new_v4();
        let (tx, _rx) = mpsc::channel(8);
        hub.register_session(session, Ipv4Addr::new(10, 77, 0, 2), tx)
            .await
            .unwrap();
        let bytes = packet(Ipv4Addr::new(10, 77, 0, 3), Ipv4Addr::new(1, 1, 1, 1));
        let frame = Frame {
            message_type: MessageType::IpPacket,
            flags: 0,
            message_id: 1,
            session_id: *session.as_bytes(),
            payload: bytes,
        };
        assert!(matches!(
            hub.accept_client_packet(session, &frame).await,
            Err(BridgeError::SpoofedSource { .. })
        ));
    }

    #[tokio::test]
    async fn rejects_duplicate_client_address() {
        let hub = BridgeHub::new(DEFAULT_MTU).unwrap();
        let (tx1, _rx1) = mpsc::channel(8);
        let (tx2, _rx2) = mpsc::channel(8);
        hub.register_session(Uuid::new_v4(), Ipv4Addr::new(10, 77, 0, 2), tx1)
            .await
            .unwrap();
        assert!(matches!(
            hub.register_session(Uuid::new_v4(), Ipv4Addr::new(10, 77, 0, 2), tx2)
                .await,
            Err(BridgeError::AddressAlreadyAssigned(_))
        ));
    }

    #[tokio::test]
    async fn automatic_address_assignment_is_unique() {
        let hub = BridgeHub::new(DEFAULT_MTU).unwrap();
        let (tx1, _rx1) = mpsc::channel(8);
        let (tx2, _rx2) = mpsc::channel(8);
        let first = hub
            .register_session_auto(Uuid::new_v4(), tx1)
            .await
            .unwrap();
        let second = hub
            .register_session_auto(Uuid::new_v4(), tx2)
            .await
            .unwrap();
        assert_eq!(first, Ipv4Addr::new(10, 77, 0, 2));
        assert_eq!(second, Ipv4Addr::new(10, 77, 0, 3));
    }

    #[tokio::test]
    async fn rebind_preserves_ip_and_routes_to_replacement_transport() {
        let hub = BridgeHub::new(DEFAULT_MTU).unwrap();
        let session = Uuid::new_v4();
        let (old_tx, mut old_rx) = mpsc::channel(8);
        let (new_tx, mut new_rx) = mpsc::channel(8);
        let ip = hub.register_session_auto(session, old_tx).await.unwrap();
        assert_eq!(ip, Ipv4Addr::new(10, 77, 0, 2));

        assert_eq!(hub.rebind_session(session, new_tx).await.unwrap(), ip);
        let bytes = packet(Ipv4Addr::new(10, 77, 0, 1), ip);
        assert_eq!(hub.route_tun_packet(&bytes, 10).await.unwrap(), session);
        assert_eq!(new_rx.recv().await.unwrap().payload, bytes);
        assert!(old_rx.try_recv().is_err());
        assert_eq!(hub.assigned_ip(session).await, Some(ip));
    }

    #[tokio::test]
    async fn unregister_removes_only_the_selected_session() {
        let hub = BridgeHub::new(DEFAULT_MTU).unwrap();
        let first = Uuid::new_v4();
        let second = Uuid::new_v4();
        let (tx1, _rx1) = mpsc::channel(8);
        let (tx2, _rx2) = mpsc::channel(8);
        hub.register_session(first, Ipv4Addr::new(10, 77, 0, 2), tx1)
            .await
            .unwrap();
        hub.register_session(second, Ipv4Addr::new(10, 77, 0, 3), tx2)
            .await
            .unwrap();
        assert!(hub.unregister_session(first).await);
        assert_eq!(hub.active_sessions().await, 1);
        assert_eq!(
            hub.assigned_ip(second).await,
            Some(Ipv4Addr::new(10, 77, 0, 3))
        );
    }
}
