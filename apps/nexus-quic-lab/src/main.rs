use std::{
    collections::HashMap,
    error::Error,
    net::SocketAddr,
    sync::{Arc, RwLock},
    time::Duration,
};

use nexus_core::{
    device::{DeviceFingerprint, DeviceRegistry},
    session::{SessionManager, SessionState, hash_resume_token},
};
use nexus_packet::PacketEngine;
use nexus_protocol::{Frame, MessageType};
use quinn::{Connection, Endpoint, ServerConfig};
use rustls::pki_types::{CertificateDer, PrivatePkcs8KeyDer};
use tokio::{sync::Mutex, task::JoinSet};
use uuid::Uuid;

const ALPN: &[u8] = b"nexus/1";
const MAX_FRAME_SIZE: usize = 65_568;
const TUNNEL_MTU: usize = 1_400;
const SESSION_SWEEP_INTERVAL: Duration = Duration::from_secs(1);

type LabResult<T> = Result<T, Box<dyn Error + Send + Sync>>;
type ActiveConnections = Arc<Mutex<HashMap<Uuid, Connection>>>;

#[tokio::main]
async fn main() -> LabResult<()> {
    let server_identity = rcgen::generate_simple_self_signed(vec!["localhost".to_string()])?;
    let server_cert: CertificateDer<'static> = server_identity.cert.der().clone();
    let server_key = PrivatePkcs8KeyDer::from(server_identity.key_pair.serialize_der());

    let (trusted_client_cert, trusted_client_key) = generate_client_identity()?;
    let trusted_fingerprint = DeviceFingerprint::from_certificate_der(trusted_client_cert.as_ref());

    let registry = Arc::new(RwLock::new(DeviceRegistry::new()));
    registry
        .write()
        .map_err(|_| "device registry lock poisoned")?
        .register(trusted_fingerprint, "lab-device-01");

    let sessions = Arc::new(SessionManager::new(Duration::from_secs(30)));
    let active_connections: ActiveConnections = Arc::new(Mutex::new(HashMap::new()));
    let (untrusted_client_cert, untrusted_client_key) = generate_client_identity()?;

    let mut trusted_client_roots = rustls::RootCertStore::empty();
    trusted_client_roots.add(trusted_client_cert.clone())?;
    trusted_client_roots.add(untrusted_client_cert.clone())?;

    let client_verifier =
        rustls::server::WebPkiClientVerifier::builder(Arc::new(trusted_client_roots)).build()?;

    let mut server_tls = rustls::ServerConfig::builder()
        .with_client_cert_verifier(client_verifier)
        .with_single_cert(vec![server_cert.clone()], server_key.into())?;
    server_tls.alpn_protocols = vec![ALPN.to_vec()];

    let server_config = ServerConfig::with_crypto(Arc::new(
        quinn::crypto::rustls::QuicServerConfig::try_from(server_tls)?,
    ));

    let bind_addr: SocketAddr = "127.0.0.1:0".parse()?;
    let server_endpoint = Endpoint::server(server_config, bind_addr)?;
    let server_addr = server_endpoint.local_addr()?;

    let server_registry = Arc::clone(&registry);
    let server_sessions = Arc::clone(&sessions);
    let server_connections = Arc::clone(&active_connections);

    let sweeper_sessions = Arc::clone(&sessions);
    let sweeper_connections = Arc::clone(&active_connections);
    let sweeper_task = tokio::spawn(async move {
        let mut interval = tokio::time::interval(SESSION_SWEEP_INTERVAL);
        loop {
            interval.tick().await;
            let expired = sweeper_sessions.expire_idle_sessions();
            if expired.is_empty() {
                continue;
            }
            let mut connections = sweeper_connections.lock().await;
            for session_id in expired {
                if let Some(connection) = connections.remove(&session_id) {
                    connection.close(2u32.into(), b"session expired");
                }
            }
        }
    });

    // Accept and authenticate transports independently from their long-lived
    // session handlers. A slow or idle client must not block new handshakes.
    let server_task = tokio::spawn(async move {
        let mut handlers = JoinSet::new();
        let mut tls_rejections = 0usize;

        // Two simultaneous initial sessions, one resume, one no-cert client,
        // and one mTLS-authenticated but unregistered device.
        for attempt in 1..=5 {
            let incoming = server_endpoint
                .accept()
                .await
                .ok_or("server endpoint closed")?;

            match incoming.await {
                Ok(connection) => {
                    println!(
                        "[server] mTLS accepted connection from {}",
                        connection.remote_address()
                    );

                    let registry = Arc::clone(&server_registry);
                    let sessions = Arc::clone(&server_sessions);
                    let connections = Arc::clone(&server_connections);
                    handlers.spawn(async move {
                        handle_authenticated_client(connection, registry, sessions, connections)
                            .await
                    });
                }
                Err(error) => {
                    tls_rejections += 1;
                    println!("[server] rejected TLS client (attempt {attempt}): {error}");
                }
            }
        }

        while let Some(result) = handlers.join_next().await {
            result??;
        }

        if tls_rejections != 1 {
            return Err::<(), Box<dyn Error + Send + Sync>>(
                format!("expected one TLS rejection, got {tls_rejections}").into(),
            );
        }

        println!("[server] concurrent session handlers completed");
        println!("[server] client without certificate rejected by TLS");
        println!("[server] unregistered device rejected by Device Registry");
        Ok::<(), Box<dyn Error + Send + Sync>>(())
    });

    let trusted_config = make_client_config(
        &server_cert,
        Some((trusted_client_cert.clone(), trusted_client_key)),
    )?;
    // Exercise two independent sessions concurrently. Both use the same
    // registered device certificate but receive distinct logical session IDs.
    let (first_client, second_client) = tokio::join!(
        run_trusted_client(server_addr, trusted_config.clone()),
        run_trusted_client(server_addr, trusted_config.clone()),
    );
    let (resume_session_id, resume_token) = first_client?;
    let (_parallel_session_id, _parallel_resume_token) = second_client?;
    println!("[client] two independent sessions completed concurrently");

    let rotated_token =
        run_resume_client(server_addr, trusted_config, resume_session_id, resume_token).await?;
    println!(
        "[client] resume token rotated: {} bytes",
        rotated_token.len()
    );

    let no_cert_config = make_client_config(&server_cert, None)?;
    expect_connection_rejected(server_addr, no_cert_config, "client without certificate").await?;

    let unregistered_config = make_client_config(
        &server_cert,
        Some((untrusted_client_cert, untrusted_client_key)),
    )?;
    expect_connection_rejected(server_addr, unregistered_config, "unregistered device").await?;

    server_task.await??;
    sweeper_task.abort();

    println!("Nexus v0.5.0 IPv4 Packet Engine + QUIC Packet Echo: OK");
    Ok(())
}

fn generate_resume_token() -> [u8; 32] {
    let mut token = [0u8; 32];
    token[..16].copy_from_slice(Uuid::new_v4().as_bytes());
    token[16..].copy_from_slice(Uuid::new_v4().as_bytes());
    token
}

fn get_peer_fingerprint(connection: &Connection) -> LabResult<DeviceFingerprint> {
    let identity = connection
        .peer_identity()
        .ok_or("client certificate identity is missing")?;
    let certificates = identity
        .downcast_ref::<Vec<CertificateDer<'static>>>()
        .ok_or("unexpected TLS peer identity type")?;
    let certificate = certificates
        .first()
        .ok_or("client certificate chain is empty")?;
    Ok(DeviceFingerprint::from_certificate_der(
        certificate.as_ref(),
    ))
}

fn generate_client_identity() -> LabResult<(CertificateDer<'static>, PrivatePkcs8KeyDer<'static>)> {
    let params = rcgen::CertificateParams::new(vec!["nexus-client".to_string()])?;
    let key_pair = rcgen::KeyPair::generate()?;
    let cert = params.self_signed(&key_pair)?;
    Ok((
        cert.der().clone(),
        PrivatePkcs8KeyDer::from(key_pair.serialize_der()),
    ))
}

fn make_client_config(
    server_cert: &CertificateDer<'static>,
    client_identity: Option<(CertificateDer<'static>, PrivatePkcs8KeyDer<'static>)>,
) -> LabResult<quinn::ClientConfig> {
    let mut roots = rustls::RootCertStore::empty();
    roots.add(server_cert.clone())?;
    let builder = rustls::ClientConfig::builder().with_root_certificates(roots);
    let mut client_tls = match client_identity {
        Some((cert, key)) => builder.with_client_auth_cert(vec![cert], key.into())?,
        None => builder.with_no_client_auth(),
    };
    client_tls.alpn_protocols = vec![ALPN.to_vec()];
    Ok(quinn::ClientConfig::new(Arc::new(
        quinn::crypto::rustls::QuicClientConfig::try_from(client_tls)?,
    )))
}

async fn run_trusted_client(
    server_addr: SocketAddr,
    client_config: quinn::ClientConfig,
) -> LabResult<(Uuid, Vec<u8>)> {
    let mut endpoint = Endpoint::client("127.0.0.1:0".parse()?)?;
    endpoint.set_default_client_config(client_config);

    let connection = endpoint.connect(server_addr, "localhost")?.await?;
    println!("[client] mTLS authenticated; server certificate verified");

    let server_hello = exchange_frame(
        &connection,
        Frame {
            message_type: MessageType::ClientHello,
            flags: 0,
            message_id: 1,
            session_id: [0x2A; 16],
            payload: b"Nexus client v0.5.0".to_vec(),
        },
    )
    .await?;
    ensure_type(&server_hello, MessageType::ServerHello)?;
    let session_id = server_hello.session_id;
    println!("[client] received Nexus ServerHello");

    let session_accept = exchange_frame(
        &connection,
        Frame {
            message_type: MessageType::ClientAuth,
            flags: 0,
            message_id: 2,
            session_id,
            payload: Vec::new(),
        },
    )
    .await?;
    ensure_type(&session_accept, MessageType::SessionAccept)?;
    if session_accept.session_id != session_id {
        return Err("server changed session_id during handshake".into());
    }
    println!("[client] received Nexus SessionAccept");
    if session_accept.payload.len() != 32 {
        return Err("server did not provide a 32-byte resume token".into());
    }
    let resume_token = session_accept.payload.clone();
    let resume_session_id = Uuid::from_bytes(session_id);
    println!("[client] received initial resume token");

    // Lab-only synthetic IPv4 datagram: IPv4 + UDP header. The QUIC echo
    // verifies packet framing and validation, not Internet routing or TUN I/O.
    let packet_engine = PacketEngine::new(TUNNEL_MTU)?;
    let test_packet = sample_ipv4_packet();
    let packet_frame = packet_engine.encode_ipv4(&test_packet, session_id, 9)?;
    let packet_echo = exchange_frame(&connection, packet_frame).await?;
    let decoded_packet = packet_engine.decode_ipv4(&packet_echo, session_id)?;
    if decoded_packet.bytes() != test_packet.as_slice() {
        return Err("IPv4 packet echo payload mismatch".into());
    }
    println!(
        "[client] IPv4 packet echoed over QUIC: {} bytes",
        decoded_packet.bytes().len()
    );

    for message_id in 10..13 {
        let ping = Frame {
            message_type: MessageType::Ping,
            flags: 0,
            message_id,
            session_id,
            payload: Vec::new(),
        };
        let pong = exchange_frame(&connection, ping).await?;
        ensure_type(&pong, MessageType::Pong)?;
        if pong.session_id != session_id || pong.message_id != message_id {
            return Err("Pong does not match the outstanding Ping".into());
        }
        println!("[client] heartbeat {message_id}: Pong received");
        tokio::time::sleep(Duration::from_millis(400)).await;
    }

    connection.close(0u32.into(), b"lab complete");
    endpoint.wait_idle().await;
    Ok((resume_session_id, resume_token))
}

async fn run_resume_client(
    server_addr: SocketAddr,
    client_config: quinn::ClientConfig,
    session_id: Uuid,
    resume_token: Vec<u8>,
) -> LabResult<Vec<u8>> {
    let mut endpoint = Endpoint::client("127.0.0.1:0".parse()?)?;
    endpoint.set_default_client_config(client_config);
    let connection = endpoint.connect(server_addr, "localhost")?.await?;
    println!("[client] mTLS authenticated for SessionResume");

    let frame = Frame {
        message_type: MessageType::SessionResume,
        flags: 0,
        message_id: 20,
        session_id: *session_id.as_bytes(),
        payload: resume_token,
    };
    let accepted = exchange_frame(&connection, frame).await?;
    ensure_type(&accepted, MessageType::SessionAccept)?;
    if accepted.session_id != *session_id.as_bytes() || accepted.payload.len() != 32 {
        return Err("invalid SessionAccept during resume".into());
    }
    println!("[client] logical session resumed; replacement token received");

    let ping = Frame {
        message_type: MessageType::Ping,
        flags: 0,
        message_id: 21,
        session_id: *session_id.as_bytes(),
        payload: Vec::new(),
    };
    let pong = exchange_frame(&connection, ping).await?;
    ensure_type(&pong, MessageType::Pong)?;
    println!("[client] post-resume heartbeat: Pong received");

    let packet_engine = PacketEngine::new(TUNNEL_MTU)?;
    let test_packet = sample_ipv4_packet();
    let packet_frame = packet_engine.encode_ipv4(&test_packet, *session_id.as_bytes(), 22)?;
    let packet_echo = exchange_frame(&connection, packet_frame).await?;
    let decoded_packet = packet_engine.decode_ipv4(&packet_echo, *session_id.as_bytes())?;
    if decoded_packet.bytes() != test_packet.as_slice() {
        return Err("post-resume IPv4 packet echo payload mismatch".into());
    }
    println!("[client] IPv4 packet transfer works after SessionResume");

    let rotated = accepted.payload.clone();
    connection.close(0u32.into(), b"resume lab complete");
    endpoint.wait_idle().await;
    Ok(rotated)
}

async fn handle_authenticated_client(
    connection: Connection,
    registry: Arc<RwLock<DeviceRegistry>>,
    sessions: Arc<SessionManager>,
    active_connections: ActiveConnections,
) -> LabResult<()> {
    let fingerprint = get_peer_fingerprint(&connection)?;
    let device = {
        let registry = registry
            .read()
            .map_err(|_| "device registry lock poisoned")?;
        registry.authorize(&fingerprint).cloned()
    };

    let Some(device) = device else {
        println!(
            "[server] rejected unregistered device: {}",
            fingerprint.to_hex()
        );
        connection.close(0u32.into(), b"device not registered");
        return Ok(());
    };

    println!(
        "[server] authorized device: {} ({})",
        device.label,
        fingerprint.to_hex()
    );

    let (first_frame, mut first_send) = receive_frame(&connection).await?;

    if first_frame.message_type == MessageType::SessionResume {
        if first_frame.payload.len() != 32 {
            connection.close(7u32.into(), b"invalid resume token length");
            return Err("resume token must be exactly 32 bytes".into());
        }
        let session_id = Uuid::from_bytes(first_frame.session_id);
        let mut presented_token = [0u8; 32];
        presented_token.copy_from_slice(&first_frame.payload);
        let replacement_token = generate_resume_token();
        // The previous QUIC handler may still be processing the transport-close
        // notification. Give it a bounded grace period to transition Active ->
        // Suspended before rejecting an otherwise valid immediate reconnect.
        let mut accepted = false;
        for _ in 0..50 {
            let current = sessions.get_session(&session_id);
            if current.as_ref().is_some_and(|record| {
                record.state == SessionState::Active && record.device == fingerprint
            }) {
                tokio::time::sleep(Duration::from_millis(20)).await;
                continue;
            }

            accepted = sessions.resume_session(
                &session_id,
                &fingerprint,
                hash_resume_token(&presented_token),
                hash_resume_token(&replacement_token),
                Duration::from_secs(300),
            );
            break;
        }
        if !accepted {
            connection.close(8u32.into(), b"session resume rejected");
            println!("[server] SessionResume rejected for {session_id}");
            return Ok(());
        }

        let response = Frame {
            message_type: MessageType::SessionAccept,
            flags: 0,
            message_id: first_frame.message_id,
            session_id: first_frame.session_id,
            payload: replacement_token.to_vec(),
        };
        let response_bytes = response.encode()?;
        if let Err(error) = first_send.write_all(&response_bytes).await {
            sessions.close_session(&session_id);
            connection.close(9u32.into(), b"resume response delivery failed");
            return Err(error.into());
        }
        if let Err(error) = first_send.finish() {
            sessions.close_session(&session_id);
            connection.close(9u32.into(), b"resume response delivery failed");
            return Err(error.into());
        }
        active_connections
            .lock()
            .await
            .insert(session_id, connection.clone());
        println!("[server] session resumed: {session_id}");
        let loop_result =
            run_session_loop(&connection, &sessions, &session_id, first_frame.session_id).await;
        active_connections.lock().await.remove(&session_id);
        if loop_result.is_ok() {
            sessions.suspend_session(&session_id);
        } else {
            sessions.close_session(&session_id);
        }
        return loop_result;
    }

    ensure_type(&first_frame, MessageType::ClientHello)?;
    let client_hello = first_frame;
    let mut hello_send = first_send;

    // Pending sessions are not active and cannot be touched by heartbeat.
    let session = sessions.create_pending_session(fingerprint);
    let session_id = *session.id.as_bytes();
    println!("[server] created pending session: {}", session.id);

    let handshake_result: LabResult<()> = async {
        let server_hello = Frame {
            message_type: MessageType::ServerHello,
            flags: 0,
            message_id: client_hello.message_id,
            session_id,
            payload: b"Nexus server v0.4.0".to_vec(),
        };
        hello_send.write_all(&server_hello.encode()?).await?;
        hello_send.finish()?;

        let (client_auth, mut auth_send) = receive_frame(&connection).await?;
        ensure_type(&client_auth, MessageType::ClientAuth)?;
        if client_auth.session_id != session_id {
            return Err("session_id mismatch in Nexus handshake".into());
        }

        // Issue a fresh CSPRNG-backed token and activate only after ClientAuth.
        let resume_token = generate_resume_token();
        if !sessions.activate_session_with_token(
            &session.id,
            hash_resume_token(&resume_token),
            Duration::from_secs(300),
        ) {
            return Err("pending session could not be activated".into());
        }

        active_connections
            .lock()
            .await
            .insert(session.id, connection.clone());

        let accepted = Frame {
            message_type: MessageType::SessionAccept,
            flags: 0,
            message_id: client_auth.message_id,
            session_id,
            payload: resume_token.to_vec(),
        };
        auth_send.write_all(&accepted.encode()?).await?;
        auth_send.finish()?;
        println!("[server] session activated and accepted: {}", session.id);
        Ok(())
    }
    .await;

    if let Err(error) = handshake_result {
        sessions.close_session(&session.id);
        active_connections.lock().await.remove(&session.id);
        connection.close(1u32.into(), b"Nexus handshake failed");
        return Err(error);
    }

    let loop_result = run_session_loop(&connection, &sessions, &session.id, session_id).await;

    // A clean transport loss suspends the logical session; protocol errors close it.
    active_connections.lock().await.remove(&session.id);
    if loop_result.is_ok() {
        sessions.suspend_session(&session.id);
        println!("[server] session suspended: {}", session.id);
    } else {
        sessions.close_session(&session.id);
        println!(
            "[server] session closed after protocol error: {}",
            session.id
        );
    }

    loop_result
}

async fn run_session_loop(
    connection: &Connection,
    sessions: &Arc<SessionManager>,
    session_id_uuid: &Uuid,
    session_id: [u8; 16],
) -> LabResult<()> {
    let mut sweep = tokio::time::interval(SESSION_SWEEP_INTERVAL);

    loop {
        tokio::select! {
            _ = connection.closed() => {
                return Ok(());
            }
            _ = sweep.tick() => {
                let expired = sessions.expire_idle_sessions();
                let inactive = sessions
                    .get_session(session_id_uuid)
                    .is_none_or(|record| record.state != SessionState::Active);

                if expired.contains(session_id_uuid) || inactive {
                    println!("[server] idle/revoked session closed: {session_id_uuid}");
                    connection.close(2u32.into(), b"session expired or revoked");
                    return Ok(());
                }
            }
            incoming = connection.accept_bi() => {
                let (mut send, mut recv) = match incoming {
                    Ok(streams) => streams,
                    Err(_) => return Ok(()),
                };

                let bytes = recv.read_to_end(MAX_FRAME_SIZE).await?;
                let frame = Frame::decode(&bytes)?;

                match frame.message_type {
                    MessageType::Ping => {
                        if let Err(error) = validate_heartbeat(&frame, session_id) {
                            connection.close(4u32.into(), b"invalid heartbeat");
                            return Err(error);
                        }
                        if !sessions.touch(session_id_uuid) {
                            connection.close(5u32.into(), b"session is not active");
                            return Ok(());
                        }
                        let pong = Frame {
                            message_type: MessageType::Pong,
                            flags: 0,
                            message_id: frame.message_id,
                            session_id,
                            payload: b"heartbeat acknowledged".to_vec(),
                        };
                        send.write_all(&pong.encode()?).await?;
                        send.finish()?;
                        println!("[server] heartbeat accepted: {}", frame.message_id);
                    }
                    MessageType::IpPacket => {
                        let engine = PacketEngine::new(TUNNEL_MTU)?;
                        let packet = match engine.decode_ipv4(&frame, session_id) {
                            Ok(packet) => packet,
                            Err(error) => {
                                connection.close(6u32.into(), b"invalid IP packet");
                                return Err(error.into());
                            }
                        };
                        if !sessions.touch(session_id_uuid) {
                            connection.close(5u32.into(), b"session is not active");
                            return Ok(());
                        }
                        println!(
                            "[server] IPv4 packet validated: {} -> {}, protocol {}, {} bytes",
                            std::net::Ipv4Addr::from(packet.source()),
                            std::net::Ipv4Addr::from(packet.destination()),
                            packet.protocol(),
                            packet.bytes().len()
                        );
                        // Echo is a deterministic lab transport test. A real
                        // Gateway will route the packet through a Linux TUN.
                        send.write_all(&frame.encode()?).await?;
                        send.finish()?;
                    }
                    _ => {
                        connection.close(7u32.into(), b"unsupported session message");
                        return Err("unsupported message type in session loop".into());
                    }
                }
            }
        }
    }
}

fn sample_ipv4_packet() -> Vec<u8> {
    // Synthetic IPv4 + UDP datagram. UDP checksum zero is valid for IPv4.
    let mut packet = vec![
        0x45, 0x00, 0x00, 0x1c, 0x12, 0x34, 0x40, 0x00, 64, 17, 0x00, 0x00, 10, 0, 0, 2, 10, 0, 0,
        1, 0x9c, 0x40, 0x00, 53, 0x00, 0x08, 0x00, 0x00,
    ];
    let checksum = nexus_packet::ipv4_checksum(&packet[..20]);
    packet[10..12].copy_from_slice(&checksum.to_be_bytes());
    packet
}

fn validate_heartbeat(frame: &Frame, expected_session_id: [u8; 16]) -> LabResult<()> {
    if frame.message_type != MessageType::Ping {
        return Err("heartbeat message is not Ping".into());
    }
    if frame.session_id != expected_session_id {
        return Err("heartbeat session_id mismatch".into());
    }
    if !frame.payload.is_empty() {
        return Err("heartbeat payload must be empty".into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn heartbeat_rejects_wrong_session_id() {
        let frame = Frame {
            message_type: MessageType::Ping,
            flags: 0,
            message_id: 7,
            session_id: [0x11; 16],
            payload: Vec::new(),
        };
        assert!(validate_heartbeat(&frame, [0x22; 16]).is_err());
    }

    #[test]
    fn heartbeat_accepts_matching_ping() {
        let frame = Frame {
            message_type: MessageType::Ping,
            flags: 0,
            message_id: 7,
            session_id: [0x22; 16],
            payload: Vec::new(),
        };
        assert!(validate_heartbeat(&frame, [0x22; 16]).is_ok());
    }
}

/// Revokes a device, closes its session records, and closes their live QUIC connections.
#[allow(dead_code)]
async fn revoke_device(
    fingerprint: &DeviceFingerprint,
    registry: &Arc<RwLock<DeviceRegistry>>,
    sessions: &Arc<SessionManager>,
    active_connections: &ActiveConnections,
) -> LabResult<usize> {
    {
        let mut registry = registry
            .write()
            .map_err(|_| "device registry lock poisoned")?;
        if !registry.revoke(fingerprint) {
            return Ok(0);
        }
    }

    let session_ids = sessions.close_sessions_for_device(fingerprint);
    let mut connections = active_connections.lock().await;
    let mut closed_count = 0;

    for session_id in session_ids {
        if let Some(connection) = connections.remove(&session_id) {
            connection.close(6u32.into(), b"device revoked");
            closed_count += 1;
        }
    }

    Ok(closed_count)
}

async fn exchange_frame(connection: &Connection, frame: Frame) -> LabResult<Frame> {
    let (mut send, mut recv) = connection.open_bi().await?;
    send.write_all(&frame.encode()?).await?;
    send.finish()?;
    let response = recv.read_to_end(MAX_FRAME_SIZE).await?;
    Ok(Frame::decode(&response)?)
}

async fn receive_frame(connection: &Connection) -> LabResult<(Frame, quinn::SendStream)> {
    let (send, mut recv) = connection.accept_bi().await?;
    let request_bytes = recv.read_to_end(MAX_FRAME_SIZE).await?;
    let request = Frame::decode(&request_bytes)?;
    Ok((request, send))
}

async fn expect_connection_rejected(
    server_addr: SocketAddr,
    client_config: quinn::ClientConfig,
    label: &str,
) -> LabResult<()> {
    let mut endpoint = Endpoint::client("127.0.0.1:0".parse()?)?;
    endpoint.set_default_client_config(client_config);

    match endpoint.connect(server_addr, "localhost")?.await {
        Ok(connection) => {
            println!("[client] connection object created; waiting for server rejection ({label})");
            let result = tokio::time::timeout(Duration::from_secs(5), connection.closed()).await;
            match result {
                Ok(close_reason) => {
                    println!("[client] expected rejection ({label}): {close_reason:?}");
                    endpoint.wait_idle().await;
                    Ok(())
                }
                Err(_) => {
                    connection.close(0u32.into(), b"rejection timeout");
                    endpoint.wait_idle().await;
                    Err(format!("server did not reject {label} within 5 seconds").into())
                }
            }
        }
        Err(error) => {
            println!("[client] expected rejection ({label}): {error}");
            endpoint.wait_idle().await;
            Ok(())
        }
    }
}

fn ensure_type(frame: &Frame, expected: MessageType) -> LabResult<()> {
    if frame.message_type != expected {
        return Err(format!(
            "expected Nexus {expected:?}, received {:?}",
            frame.message_type
        )
        .into());
    }
    Ok(())
}
