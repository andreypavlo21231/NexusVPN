use std::{
    collections::HashMap,
    error::Error,
    fs,
    net::{Ipv4Addr, SocketAddr},
    path::Path,
    sync::{Arc, RwLock},
    time::Duration,
};

use nexus_bridge::{BridgeHub, DEFAULT_GATEWAY_IP};
use nexus_core::{
    device::{DeviceFingerprint, DeviceRegistry},
    session::{SessionManager, SessionState, hash_resume_token},
};
use nexus_protocol::{Frame, MessageType};
use nexus_tun::{DEFAULT_NETMASK, TunConfig, TunDevice, TunError};
use quinn::{Connection, Endpoint, ServerConfig};
use rustls::pki_types::{CertificateDer, PrivatePkcs8KeyDer};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    sync::{Mutex, mpsc},
    task::JoinSet,
};
use uuid::Uuid;

const ALPN: &[u8] = b"nexus/1";
const MAX_FRAME_SIZE: usize = 65_568;
const RESUME_TTL: Duration = Duration::from_secs(300);
const SESSION_IDLE_TIMEOUT: Duration = Duration::from_secs(90);
const QUEUE_CAPACITY: usize = 256;

type GatewayResult<T> = Result<T, Box<dyn Error + Send + Sync>>;
type Epochs = Arc<Mutex<HashMap<Uuid, u64>>>;

#[tokio::main]
async fn main() -> GatewayResult<()> {
    #[cfg(not(target_os = "linux"))]
    return Err("nexus-gateway requires Linux".into());

    #[cfg(target_os = "linux")]
    run_gateway().await
}

#[cfg(target_os = "linux")]
async fn run_gateway() -> GatewayResult<()> {
    let bind_addr: SocketAddr = env_value("NEXUS_BIND_ADDR", "0.0.0.0:4433").parse()?;
    let cert_path = required_env("NEXUS_SERVER_CERT_DER")?;
    let key_path = required_env("NEXUS_SERVER_KEY_PKCS8_DER")?;
    let ca_path = required_env("NEXUS_CLIENT_CA_CERT_DER")?;
    let allowlist = required_env("NEXUS_ALLOWED_CLIENT_CERT_DER")?;

    let server_cert = read_certificate(&cert_path)?;
    let server_key = PrivatePkcs8KeyDer::from(fs::read(&key_path)?);
    let client_ca = read_certificate(&ca_path)?;

    let mut roots = rustls::RootCertStore::empty();
    roots.add(client_ca)?;
    let verifier = rustls::server::WebPkiClientVerifier::builder(Arc::new(roots)).build()?;
    let mut tls = rustls::ServerConfig::builder()
        .with_client_cert_verifier(verifier)
        .with_single_cert(vec![server_cert], server_key.into())?;
    tls.alpn_protocols = vec![ALPN.to_vec()];
    let server_config = ServerConfig::with_crypto(Arc::new(
        quinn::crypto::rustls::QuicServerConfig::try_from(tls)?,
    ));

    let registry = Arc::new(RwLock::new(DeviceRegistry::new()));
    let mut authorized_device_count = 0usize;
    {
        let mut registry = registry
            .write()
            .map_err(|_| "device registry lock poisoned")?;
        for entry in allowlist
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            let cert = read_certificate(entry)?;
            let fingerprint = DeviceFingerprint::from_certificate_der(cert.as_ref());
            if !registry.register(
                fingerprint,
                Path::new(entry)
                    .file_name()
                    .and_then(|s| s.to_str())
                    .unwrap_or("allowed-device"),
            ) {
                return Err(format!("duplicate device certificate in allowlist: {entry}").into());
            }
            authorized_device_count += 1;
        }
    }
    if authorized_device_count == 0 {
        return Err(
            "NEXUS_ALLOWED_CLIENT_CERT_DER must contain at least one DER certificate path".into(),
        );
    }

    let tun_config = TunConfig {
        name: env_value("NEXUS_TUN_NAME", "nexus0"),
        address: env_value("NEXUS_TUN_ADDRESS", "10.77.0.1").parse::<Ipv4Addr>()?,
        netmask: env_value("NEXUS_TUN_NETMASK", "255.255.255.0").parse::<Ipv4Addr>()?,
        mtu: env_value("NEXUS_TUN_MTU", "1400").parse::<usize>()?,
    };
    tun_config.validate()?;
    if tun_config.address != DEFAULT_GATEWAY_IP || tun_config.netmask != DEFAULT_NETMASK {
        return Err("v0.5.3 BridgeHub requires TUN address 10.77.0.1/24".into());
    }
    let tun = Arc::new(TunDevice::create(&tun_config)?);
    let hub = BridgeHub::new(tun_config.mtu)?;
    let sessions = Arc::new(SessionManager::new(SESSION_IDLE_TIMEOUT));
    let epochs: Epochs = Arc::new(Mutex::new(HashMap::new()));
    let active_connections = Arc::new(Mutex::new(HashMap::<Uuid, Connection>::new()));

    let endpoint = Endpoint::server(server_config, bind_addr)?;
    println!("Nexus Gateway v0.5.3 is listening");
    println!("QUIC: {}", endpoint.local_addr()?);
    println!(
        "TUN: {} {} MTU {}",
        tun_config.name, tun_config.address, tun_config.mtu
    );
    println!("authorized device certificates: {authorized_device_count}");

    let tun_task = {
        let tun = Arc::clone(&tun);
        let hub = hub.clone();
        tokio::spawn(async move {
            let mut message_id = 1u32;
            loop {
                match tun.recv_packet().await {
                    Ok(packet) => {
                        let destination = Ipv4Addr::from(packet.destination());
                        match hub.route_tun_packet(packet.bytes(), message_id).await {
                            Ok(session_id) => {
                                println!(
                                    "[tun] routed packet to session {session_id}, destination {destination}, {} bytes",
                                    packet.bytes().len()
                                );
                            }
                            Err(error) => {
                                eprintln!("[tun] packet not routed ({destination}): {error}");
                            }
                        }
                        message_id = message_id.wrapping_add(1);
                    }
                    Err(TunError::RejectedPacket {
                        error,
                        length,
                        first_byte,
                    }) => {
                        eprintln!(
                            "[tun] rejected packet: {error}; length={length}; first_byte={first_byte:?}"
                        );
                    }
                    Err(error) => return Err::<(), String>(error.to_string()),
                }
            }
        })
    };

    let sweeper = {
        let sessions = Arc::clone(&sessions);
        let hub = hub.clone();
        let connections = Arc::clone(&active_connections);
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(Duration::from_secs(1));
            loop {
                interval.tick().await;
                for session_id in sessions.expire_idle_sessions() {
                    hub.unregister_session(session_id).await;
                    if let Some(connection) = connections.lock().await.remove(&session_id) {
                        connection.close(2u32.into(), b"session expired");
                    }
                    println!("[session] expired and route removed: {session_id}");
                }
            }
        })
    };

    let mut handlers = JoinSet::new();
    loop {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {
                println!("shutdown requested");
                break;
            }
            incoming = endpoint.accept() => {
                let Some(incoming) = incoming else { break; };
                let registry = Arc::clone(&registry);
                let sessions = Arc::clone(&sessions);
                let hub = hub.clone();
                let tun = Arc::clone(&tun);
                let epochs = Arc::clone(&epochs);
                let connections = Arc::clone(&active_connections);
                let gateway_mtu = tun_config.mtu;
                handlers.spawn(async move {
                    match incoming.await {
                        Ok(connection) => handle_connection(connection, registry, sessions, hub, tun, epochs, connections, gateway_mtu).await,
                        Err(error) => Err(format!("QUIC handshake failed: {error}").into()),
                    }
                });
            }
            Some(result) = handlers.join_next(), if !handlers.is_empty() => {
                if let Err(error) = result? {
                    eprintln!("[connection] handler ended with error: {error}");
                }
            }
        }
    }

    endpoint.close(0u32.into(), b"gateway shutdown");
    tun_task.abort();
    sweeper.abort();
    while handlers.join_next().await.is_some() {}
    Ok(())
}

#[cfg(target_os = "linux")]
fn env_value(name: &str, default: &str) -> String {
    std::env::var(name).unwrap_or_else(|_| default.to_owned())
}

#[cfg(target_os = "linux")]
fn required_env(name: &str) -> GatewayResult<String> {
    std::env::var(name)
        .map_err(|_| format!("required environment variable {name} is not set").into())
}

#[cfg(target_os = "linux")]
fn read_certificate(path: &str) -> GatewayResult<CertificateDer<'static>> {
    Ok(CertificateDer::from(fs::read(path)?))
}

#[cfg(target_os = "linux")]
fn peer_fingerprint(connection: &Connection) -> GatewayResult<DeviceFingerprint> {
    let identity = connection
        .peer_identity()
        .ok_or("missing mTLS peer identity")?;
    let chain = identity
        .downcast_ref::<Vec<CertificateDer<'static>>>()
        .ok_or("unexpected TLS peer identity representation")?;
    let cert = chain.first().ok_or("empty client certificate chain")?;
    Ok(DeviceFingerprint::from_certificate_der(cert.as_ref()))
}

#[cfg(target_os = "linux")]
async fn read_frame(connection: &Connection) -> GatewayResult<(Frame, quinn::SendStream)> {
    let (send, mut recv) = connection.accept_bi().await?;
    let bytes = recv.read_to_end(MAX_FRAME_SIZE).await?;
    Ok((Frame::decode(&bytes)?, send))
}

#[cfg(target_os = "linux")]
async fn send_frame(mut send: quinn::SendStream, frame: &Frame) -> GatewayResult<()> {
    send.write_all(&frame.encode()?).await?;
    send.finish()?;
    Ok(())
}

#[cfg(target_os = "linux")]
async fn send_new_frame(connection: &Connection, frame: &Frame) -> GatewayResult<()> {
    let (send, _) = connection.open_bi().await?;
    send_frame(send, frame).await
}

#[cfg(target_os = "linux")]
async fn handle_connection(
    connection: Connection,
    registry: Arc<RwLock<DeviceRegistry>>,
    sessions: Arc<SessionManager>,
    hub: BridgeHub,
    tun: Arc<TunDevice>,
    epochs: Epochs,
    active_connections: Arc<Mutex<HashMap<Uuid, Connection>>>,
    gateway_mtu: usize,
) -> GatewayResult<()> {
    let fingerprint = peer_fingerprint(&connection)?;
    let authorized = registry
        .read()
        .map_err(|_| "device registry lock poisoned")?
        .authorize(&fingerprint)
        .is_some();
    if !authorized {
        connection.close(3u32.into(), b"device not authorized");
        return Err("mTLS identity is not in the device allowlist".into());
    }

    let (first, first_send) = read_frame(&connection).await?;
    let (session_id, assigned_ip, mut outbound_rx, epoch) = if first.message_type
        == MessageType::ClientHello
    {
        let pending = sessions.create_pending_session(fingerprint);
        let session_id = pending.id;
        let sid = *session_id.as_bytes();
        send_frame(
            first_send,
            &Frame {
                message_type: MessageType::ServerHello,
                flags: 0,
                message_id: first.message_id,
                session_id: sid,
                payload: b"Nexus Gateway v0.5.3".to_vec(),
            },
        )
        .await?;

        let (auth, auth_send) = read_frame(&connection).await?;
        if auth.message_type != MessageType::ClientAuth || auth.session_id != sid {
            sessions.close_session(&session_id);
            connection.close(4u32.into(), b"invalid Nexus ClientAuth");
            return Err("invalid ClientAuth frame or session_id".into());
        }
        let token = generate_resume_token();
        if !sessions.activate_session_with_token(&session_id, hash_resume_token(&token), RESUME_TTL)
        {
            return Err("failed to activate pending session".into());
        }
        let (tx, rx) = mpsc::channel(QUEUE_CAPACITY);
        let ip = match hub.register_session_auto(session_id, tx).await {
            Ok(ip) => ip,
            Err(error) => {
                sessions.close_session(&session_id);
                connection.close(10u32.into(), b"no virtual IP available");
                return Err(error.into());
            }
        };
        let payload = session_config_payload(&token, ip, gateway_mtu);
        if let Err(error) = send_frame(
            auth_send,
            &Frame {
                message_type: MessageType::SessionAccept,
                flags: 0,
                message_id: auth.message_id,
                session_id: sid,
                payload,
            },
        )
        .await
        {
            sessions.close_session(&session_id);
            hub.unregister_session(session_id).await;
            return Err(error);
        }
        let epoch = set_epoch(&epochs, session_id).await;
        (session_id, ip, rx, epoch)
    } else if first.message_type == MessageType::SessionResume {
        if first.payload.len() != 32 {
            connection.close(5u32.into(), b"invalid resume token length");
            return Err("resume token must be 32 bytes".into());
        }
        let session_id = Uuid::from_bytes(first.session_id);
        let mut token = [0u8; 32];
        token.copy_from_slice(&first.payload);
        let replacement = generate_resume_token();
        let mut resumed = false;
        for _ in 0..150 {
            let state = sessions.get_session(&session_id);
            if state
                .as_ref()
                .is_some_and(|s| s.state == SessionState::Active)
            {
                tokio::time::sleep(Duration::from_millis(20)).await;
                continue;
            }
            resumed = sessions.resume_session(
                &session_id,
                &fingerprint,
                hash_resume_token(&token),
                hash_resume_token(&replacement),
                RESUME_TTL,
            );
            break;
        }
        if !resumed {
            connection.close(6u32.into(), b"session resume rejected");
            return Err("SessionResume rejected".into());
        }
        let (tx, rx) = mpsc::channel(QUEUE_CAPACITY);
        let ip = match hub.rebind_session(session_id, tx).await {
            Ok(ip) => ip,
            Err(error) => {
                sessions.close_session(&session_id);
                return Err(error.into());
            }
        };
        if let Err(error) = send_frame(
            first_send,
            &Frame {
                message_type: MessageType::SessionAccept,
                flags: 0,
                message_id: first.message_id,
                session_id: first.session_id,
                payload: session_config_payload(&replacement, ip, gateway_mtu),
            },
        )
        .await
        {
            sessions.close_session(&session_id);
            hub.unregister_session(session_id).await;
            return Err(error);
        }
        let epoch = set_epoch(&epochs, session_id).await;
        (session_id, ip, rx, epoch)
    } else {
        connection.close(7u32.into(), b"expected ClientHello or SessionResume");
        return Err("first Nexus frame must be ClientHello or SessionResume".into());
    };

    println!("[session] active {session_id}, virtual IP {assigned_ip}");
    active_connections
        .lock()
        .await
        .insert(session_id, connection.clone());
    let loop_result =
        run_session_loop(&connection, &sessions, &hub, &tun, session_id, outbound_rx).await;

    let current_epoch = epochs.lock().await.get(&session_id).copied();
    if current_epoch == Some(epoch) {
        active_connections.lock().await.remove(&session_id);
        if loop_result.is_ok() && sessions.suspend_session(&session_id) {
            println!("[session] suspended {session_id}; IP {assigned_ip} reserved for resume");
        } else if loop_result.is_err() {
            sessions.close_session(&session_id);
            hub.unregister_session(session_id).await;
            println!("[session] closed and route removed: {session_id}");
        }
    }
    loop_result
}

#[cfg(target_os = "linux")]
async fn run_session_loop(
    connection: &Connection,
    sessions: &Arc<SessionManager>,
    hub: &BridgeHub,
    tun: &TunDevice,
    session_id: Uuid,
    mut outbound_rx: mpsc::Receiver<Frame>,
) -> GatewayResult<()> {
    let sid = *session_id.as_bytes();
    loop {
        tokio::select! {
            _ = connection.closed() => return Ok(()),
            outbound = outbound_rx.recv() => {
                let Some(frame) = outbound else { return Ok(()); };
                send_new_frame(connection, &frame).await?;
                sessions.touch(&session_id);
            }
            incoming = connection.accept_bi() => {
                let (mut send, mut recv) = match incoming {
                    Ok(streams) => streams,
                    Err(_) => return Ok(()),
                };
                let bytes = recv.read_to_end(MAX_FRAME_SIZE).await?;
                let frame = Frame::decode(&bytes)?;
                if frame.session_id != sid {
                    connection.close(8u32.into(), b"session_id mismatch");
                    return Err("frame session_id mismatch".into());
                }
                match frame.message_type {
                    MessageType::Ping => {
                        if !frame.payload.is_empty() {
                            return Err("Ping payload must be empty".into());
                        }
                        if !sessions.touch(&session_id) {
                            return Err("session is no longer active".into());
                        }
                        let pong = Frame {
                            message_type: MessageType::Pong,
                            flags: 0,
                            message_id: frame.message_id,
                            session_id: sid,
                            payload: Vec::new(),
                        };
                        send.write_all(&pong.encode()?).await?;
                        send.finish()?;
                    }
                    MessageType::IpPacket => {
                        let packet = hub.accept_client_packet(session_id, &frame).await?;
                        tun.send_packet(packet.bytes()).await?;
                        sessions.touch(&session_id);
                    }
                    _ => {
                        connection.close(9u32.into(), b"unsupported session message");
                        return Err("unsupported frame in active session".into());
                    }
                }
            }
        }
    }
}

#[cfg(target_os = "linux")]
async fn set_epoch(epochs: &Epochs, session_id: Uuid) -> u64 {
    let mut epochs = epochs.lock().await;
    let next = epochs
        .get(&session_id)
        .copied()
        .unwrap_or(0)
        .wrapping_add(1);
    epochs.insert(session_id, next);
    next
}

#[cfg(target_os = "linux")]
fn generate_resume_token() -> [u8; 32] {
    let mut token = [0u8; 32];
    token[..16].copy_from_slice(Uuid::new_v4().as_bytes());
    token[16..].copy_from_slice(Uuid::new_v4().as_bytes());
    token
}

#[cfg(target_os = "linux")]
fn session_config_payload(token: &[u8; 32], ip: Ipv4Addr, mtu: usize) -> Vec<u8> {
    let mut payload = Vec::with_capacity(42);
    payload.extend_from_slice(token);
    payload.extend_from_slice(&ip.octets());
    payload.extend_from_slice(&[255, 255, 255, 0]);
    payload.extend_from_slice(&(mtu as u16).to_be_bytes());
    payload
}
