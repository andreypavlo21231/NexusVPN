#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use std::{
    error::Error,
    sync::mpsc::{self, Receiver, Sender},
    thread,
    time::Duration,
};

#[cfg(windows)]
use std::process::Command;

use tokio::sync::oneshot;

#[cfg(windows)]
use nexus_packet::{PacketEngine, PacketError};
#[cfg(windows)]
use nexus_protocol::{Frame, MessageType};
#[cfg(windows)]
use quinn::{ClientConfig, Connection, Endpoint};
#[cfg(windows)]
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
#[cfg(windows)]
use std::{
    fs,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    path::Path,
};
#[cfg(windows)]
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    sync::mpsc as tokio_mpsc,
};
#[cfg(windows)]
use wintun::{Adapter as WintunAdapter, Session as WintunSession};

#[cfg(windows)]
const ALPN: &[u8] = b"nexus/1";
#[cfg(windows)]
const MAX_FRAME_SIZE: usize = 65_568;
#[cfg(windows)]
const WINTUN_ADAPTER_NAME: &str = "NexusVPN";
#[cfg(windows)]
const WINTUN_TUNNEL_TYPE: &str = "Nexus VPN";
#[cfg(windows)]
const WINTUN_RING_CAPACITY: u32 = 0x0040_0000; // 4 MiB

/// Owns the temporary routes installed for Nexus full-tunnel IPv4 routing.
/// Routes are non-persistent and are removed on every normal shutdown/error path.
#[cfg(windows)]
struct WindowsRouteManager {
    server_ip: Ipv4Addr,
    physical_interface_index: u32,
    tunnel_interface_index: u32,
    physical_next_hop: Ipv4Addr,
    tunnel_gateway: Ipv4Addr,
    bypass_route_added: bool,
    first_half_added: bool,
    second_half_added: bool,
}

#[cfg(windows)]
impl WindowsRouteManager {
    fn install(
        server_ip: Ipv4Addr,
        virtual_ip: Ipv4Addr,
        tunnel_gateway: Ipv4Addr,
    ) -> Result<Self, Box<dyn Error + Send + Sync>> {
        let (physical_interface_index, physical_next_hop) = discover_default_route()?;
        let tunnel_interface_index = discover_interface_index(virtual_ip)?;

        let mut routes = Self {
            server_ip,
            physical_interface_index,
            tunnel_interface_index,
            physical_next_hop,
            tunnel_gateway,
            bypass_route_added: false,
            first_half_added: false,
            second_half_added: false,
        };

        // Preserve an existing /32 route only if it already uses the selected
        // physical uplink. Never overwrite an unrelated administrator route.
        if let Some((existing_index, existing_next_hop)) = discover_host_route(server_ip)? {
            if existing_index != physical_interface_index || existing_next_hop != physical_next_hop
            {
                return Err(format!(
                    "a conflicting route already exists for Gateway {server_ip}: interface {existing_index}, next hop {existing_next_hop}"
                ).into());
            }
        } else {
            run_route_command(&[
                "ADD".into(),
                server_ip.to_string(),
                "MASK".into(),
                "255.255.255.255".into(),
                physical_next_hop.to_string(),
                "METRIC".into(),
                "1".into(),
                "IF".into(),
                physical_interface_index.to_string(),
            ])?;
            routes.bypass_route_added = true;
        }

        // Two /1 routes cover all IPv4 destinations while leaving the original
        // default route intact as a fallback. The /32 Gateway exception above
        // ensures the QUIC transport remains on the physical uplink.
        if let Err(error) = run_route_command(&[
            "ADD".into(),
            "0.0.0.0".into(),
            "MASK".into(),
            "128.0.0.0".into(),
            tunnel_gateway.to_string(),
            "METRIC".into(),
            "5".into(),
            "IF".into(),
            tunnel_interface_index.to_string(),
        ]) {
            routes.cleanup();
            return Err(error);
        }
        routes.first_half_added = true;

        if let Err(error) = run_route_command(&[
            "ADD".into(),
            "128.0.0.0".into(),
            "MASK".into(),
            "128.0.0.0".into(),
            tunnel_gateway.to_string(),
            "METRIC".into(),
            "5".into(),
            "IF".into(),
            tunnel_interface_index.to_string(),
        ]) {
            routes.cleanup();
            return Err(error);
        }
        routes.second_half_added = true;

        Ok(routes)
    }

    fn cleanup(&mut self) {
        if self.second_half_added {
            let _ = run_route_command(&[
                "DELETE".into(),
                "128.0.0.0".into(),
                "MASK".into(),
                "128.0.0.0".into(),
                self.tunnel_gateway.to_string(),
                "IF".into(),
                self.tunnel_interface_index.to_string(),
            ]);
            self.second_half_added = false;
        }
        if self.first_half_added {
            let _ = run_route_command(&[
                "DELETE".into(),
                "0.0.0.0".into(),
                "MASK".into(),
                "128.0.0.0".into(),
                self.tunnel_gateway.to_string(),
                "IF".into(),
                self.tunnel_interface_index.to_string(),
            ]);
            self.first_half_added = false;
        }
        if self.bypass_route_added {
            let _ = run_route_command(&[
                "DELETE".into(),
                self.server_ip.to_string(),
                "MASK".into(),
                "255.255.255.255".into(),
                self.physical_next_hop.to_string(),
                "IF".into(),
                self.physical_interface_index.to_string(),
            ]);
            self.bypass_route_added = false;
        }
    }
}

#[cfg(windows)]
impl Drop for WindowsRouteManager {
    fn drop(&mut self) {
        self.cleanup();
    }
}

/// Installs a temporary outbound Windows Firewall block for IPv6 destinations.
/// This avoids restarting physical adapters (which can interrupt the QUIC
/// transport). The rule is stored in PersistentStore and removed on disconnect.
#[cfg(windows)]
struct WindowsIpv6Protection {
    restored: bool,
}

#[cfg(windows)]
impl WindowsIpv6Protection {
    const RULE_NAME: &'static str = "NexusVPN_v073_Block_Outgoing_IPv6";

    fn install() -> Result<Self, Box<dyn Error + Send + Sync>> {
        let script = format!(
            "$ErrorActionPreference = 'Stop'; \
             $activeProfiles = @(Get-NetConnectionProfile | ForEach-Object {{ switch ($_.NetworkCategory.ToString()) {{ 'DomainAuthenticated' {{ 'Domain' }} 'Private' {{ 'Private' }} 'Public' {{ 'Public' }} }} }} | Sort-Object -Unique); \
             if ($activeProfiles.Count -eq 0) {{ throw 'Cannot determine active Windows network profile; refusing to connect without IPv6 leak protection.' }}; \
             foreach ($profile in $activeProfiles) {{ $fw = Get-NetFirewallProfile -Name $profile -ErrorAction Stop; if (-not $fw.Enabled) {{ throw ('Windows Firewall is disabled for active profile ' + $profile) }} }}; \
             Remove-NetFirewallRule -Name '{}' -PolicyStore PersistentStore -ErrorAction SilentlyContinue; \
             New-NetFirewallRule -Name '{}' -DisplayName 'Nexus VPN IPv6 Leak Protection' -Group 'Nexus VPN' -Direction Outbound -Action Block -RemoteAddress '::/1','8000::/1' -Profile Any -Enabled True -PolicyStore PersistentStore | Out-Null",
            Self::RULE_NAME,
            Self::RULE_NAME
        );
        powershell_output(&script)?;
        Ok(Self { restored: false })
    }

    fn restore(&mut self) -> Result<(), Box<dyn Error + Send + Sync>> {
        if self.restored {
            return Ok(());
        }
        let script = format!(
            "$ErrorActionPreference = 'Stop'; Remove-NetFirewallRule -Name '{}' -PolicyStore PersistentStore -ErrorAction SilentlyContinue",
            Self::RULE_NAME
        );
        powershell_output(&script)?;
        self.restored = true;
        Ok(())
    }
}

#[cfg(windows)]
impl Drop for WindowsIpv6Protection {
    fn drop(&mut self) {
        let _ = self.restore();
    }
}

/// Temporarily configures DNS on the Nexus Wintun interface only.
/// The physical adapters are never modified. The previous IPv4 DNS state is
/// restored on disconnect and from Drop on early-return/error paths.
#[cfg(windows)]
struct WindowsDnsManager {
    interface_index: u32,
    previous_servers: Vec<Ipv4Addr>,
    restored: bool,
}

#[cfg(windows)]
impl WindowsDnsManager {
    fn install(interface_index: u32) -> Result<Self, Box<dyn Error + Send + Sync>> {
        let query = format!(
            "$ErrorActionPreference = 'Stop'; \
             $s = @(Get-DnsClientServerAddress -InterfaceIndex {interface_index} -AddressFamily IPv4 -ErrorAction Stop | \
             Select-Object -ExpandProperty ServerAddresses); \
             $s = @($s | Where-Object {{ $_ -and $_.Trim() -ne '' }}); \
             if ($s.Count -gt 0) {{ Write-Output ($s -join '|') }}"
        );
        let output = powershell_output(&query)?;
        let mut previous_servers = Vec::new();
        if !output.is_empty() {
            for value in output.split('|') {
                previous_servers.push(value.trim().parse::<Ipv4Addr>().map_err(|_| {
                    format!("unexpected IPv4 DNS address returned by Windows: {value}")
                })?);
            }
        }

        let mut manager = Self {
            interface_index,
            previous_servers,
            restored: false,
        };

        let set_dns = format!(
            "$ErrorActionPreference = 'Stop'; \
             Set-DnsClientServerAddress -InterfaceIndex {interface_index} -ServerAddresses '10.77.0.1' -ErrorAction Stop"
        );
        if let Err(error) = powershell_output(&set_dns) {
            // The DNS setting may have been partially applied; attempt restore.
            let _ = manager.restore();
            return Err(format!("cannot configure Nexus DNS on Wintun: {error}").into());
        }
        Ok(manager)
    }

    fn restore(&mut self) -> Result<(), Box<dyn Error + Send + Sync>> {
        if self.restored {
            return Ok(());
        }
        let script = if self.previous_servers.is_empty() {
            format!(
                "$ErrorActionPreference = 'Stop'; \
                 Set-DnsClientServerAddress -InterfaceIndex {} -ResetServerAddresses -ErrorAction Stop",
                self.interface_index
            )
        } else {
            let servers = self
                .previous_servers
                .iter()
                .map(Ipv4Addr::to_string)
                .collect::<Vec<_>>()
                .join("','");
            format!(
                "$ErrorActionPreference = 'Stop'; \
                 Set-DnsClientServerAddress -InterfaceIndex {} -ServerAddresses @('{}') -ErrorAction Stop",
                self.interface_index, servers
            )
        };
        powershell_output(&script)?;
        self.restored = true;
        Ok(())
    }
}

#[cfg(windows)]
impl Drop for WindowsDnsManager {
    fn drop(&mut self) {
        let _ = self.restore();
    }
}

#[cfg(windows)]
fn powershell_output(script: &str) -> Result<String, Box<dyn Error + Send + Sync>> {
    let output = Command::new("powershell.exe")
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-ExecutionPolicy",
            "Bypass",
            "-Command",
            script,
        ])
        .output()?;
    if !output.status.success() {
        return Err(format!(
            "PowerShell network query failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        )
        .into());
    }
    Ok(String::from_utf8_lossy(&output.stdout).trim().to_owned())
}

#[cfg(windows)]
fn discover_default_route() -> Result<(u32, Ipv4Addr), Box<dyn Error + Send + Sync>> {
    let script = "$r = Get-NetRoute -AddressFamily IPv4 -DestinationPrefix '0.0.0.0/0' | Sort-Object RouteMetric,InterfaceMetric | Select-Object -First 1; if ($null -eq $r) { exit 2 }; Write-Output ($r.InterfaceIndex.ToString() + '|' + $r.NextHop)";
    let output = powershell_output(script)?;
    let (index, next_hop) = output
        .split_once('|')
        .ok_or("cannot parse Windows default route")?;
    Ok((index.trim().parse()?, next_hop.trim().parse()?))
}

#[cfg(windows)]
fn discover_interface_index(address: Ipv4Addr) -> Result<u32, Box<dyn Error + Send + Sync>> {
    let script = format!(
        "$a = Get-NetIPAddress -AddressFamily IPv4 -IPAddress '{}' -ErrorAction Stop | Select-Object -First 1; if ($null -eq $a) {{ exit 2 }}; Write-Output $a.InterfaceIndex",
        address
    );
    Ok(powershell_output(&script)?.parse()?)
}

#[cfg(windows)]
fn discover_host_route(
    address: Ipv4Addr,
) -> Result<Option<(u32, Ipv4Addr)>, Box<dyn Error + Send + Sync>> {
    let script = format!(
        "$r = Get-NetRoute -AddressFamily IPv4 -DestinationPrefix '{}/32' -ErrorAction SilentlyContinue | Select-Object -First 1; if ($null -eq $r) {{ Write-Output 'NONE' }} else {{ Write-Output ($r.InterfaceIndex.ToString() + '|' + $r.NextHop) }}",
        address
    );
    let output = powershell_output(&script)?;
    if output == "NONE" || output.is_empty() {
        return Ok(None);
    }
    let (index, next_hop) = output
        .split_once('|')
        .ok_or("cannot parse existing Gateway host route")?;
    Ok(Some((index.trim().parse()?, next_hop.trim().parse()?)))
}

#[cfg(windows)]
fn run_route_command(args: &[String]) -> Result<(), Box<dyn Error + Send + Sync>> {
    let output = Command::new("route.exe").args(args).output()?;
    if !output.status.success() {
        return Err(format!(
            "route.exe {} failed: {}",
            args.join(" "),
            String::from_utf8_lossy(&output.stderr).trim()
        )
        .into());
    }
    Ok(())
}

#[derive(Debug)]
enum UiEvent {
    Log(String),
    Connected {
        session_id: String,
        virtual_ip: String,
        netmask: String,
        mtu: u16,
    },
    Disconnected(String),
}

struct NexusWindowsApp {
    server_addr: String,
    server_name: String,
    ca_path: String,
    client_cert_path: String,
    client_key_path: String,
    status: String,
    session_id: String,
    virtual_ip: String,
    netmask: String,
    mtu: String,
    logs: Vec<String>,
    event_tx: Sender<UiEvent>,
    event_rx: Receiver<UiEvent>,
    disconnect_tx: Option<oneshot::Sender<()>>,
    connecting: bool,
    connected: bool,
}

impl Default for NexusWindowsApp {
    fn default() -> Self {
        let (event_tx, event_rx) = mpsc::channel();
        Self {
            server_addr: "168.113.186.164:4433".into(),
            server_name: "168.113.186.164".into(),
            ca_path: "C:\\NexusVPN\\certs\\ca.crt".into(),
            client_cert_path: "C:\\NexusVPN\\certs\\client-001.crt".into(),
            client_key_path: "C:\\NexusVPN\\certs\\client-001.key".into(),
            status: "Disconnected".into(),
            session_id: String::new(),
            virtual_ip: String::new(),
            netmask: String::new(),
            mtu: String::new(),
            logs: vec!["Nexus VPN v0.7.3 — IPv6 leak protection".into()],
            event_tx,
            event_rx,
            disconnect_tx: None,
            connecting: false,
            connected: false,
        }
    }
}

impl NexusWindowsApp {
    fn start_connection(&mut self) {
        if self.connecting || self.connected {
            return;
        }
        let server_addr = self.server_addr.trim().to_owned();
        let server_name = self.server_name.trim().to_owned();
        let ca_path = self.ca_path.trim().to_owned();
        let cert_path = self.client_cert_path.trim().to_owned();
        let key_path = self.client_key_path.trim().to_owned();
        let tx = self.event_tx.clone();
        let (disconnect_tx, disconnect_rx) = oneshot::channel();
        self.disconnect_tx = Some(disconnect_tx);
        self.connecting = true;
        self.status = "Connecting…".into();
        self.logs
            .push("Starting QUIC + TLS 1.3 + mTLS connection".into());

        thread::spawn(move || {
            let runtime = match tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()
            {
                Ok(runtime) => runtime,
                Err(error) => {
                    let _ = tx.send(UiEvent::Disconnected(format!(
                        "Tokio runtime error: {error}"
                    )));
                    return;
                }
            };
            runtime.block_on(async move {
                if let Err(error) = connect_and_hold(
                    server_addr,
                    server_name,
                    ca_path,
                    cert_path,
                    key_path,
                    tx.clone(),
                    disconnect_rx,
                )
                .await
                {
                    let _ = tx.send(UiEvent::Disconnected(error.to_string()));
                }
            });
        });
    }

    fn disconnect(&mut self) {
        if let Some(tx) = self.disconnect_tx.take() {
            let _ = tx.send(());
        }
    }

    fn consume_events(&mut self) {
        while let Ok(event) = self.event_rx.try_recv() {
            match event {
                UiEvent::Log(message) => self.logs.push(message),
                UiEvent::Connected {
                    session_id,
                    virtual_ip,
                    netmask,
                    mtu,
                } => {
                    self.connecting = false;
                    self.connected = true;
                    self.status = "Connected — Nexus handshake complete".into();
                    self.session_id = session_id;
                    self.virtual_ip = virtual_ip;
                    self.netmask = netmask;
                    self.mtu = mtu.to_string();
                    self.logs
                        .push(format!("Session active; virtual IP {}", self.virtual_ip));
                }
                UiEvent::Disconnected(reason) => {
                    self.connecting = false;
                    self.connected = false;
                    self.disconnect_tx = None;
                    self.status = "Disconnected".into();
                    self.logs.push(format!("Disconnected: {reason}"));
                }
            }
        }
    }
}

impl eframe::App for NexusWindowsApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.consume_events();
        egui::CentralPanel::default().show(ctx, |ui| {
            ui.heading("Nexus VPN");
            ui.label("Windows client · Rust + egui · v0.7.3-ipv6-protection");
            ui.separator();
            ui.label(format!("Status: {}", self.status));

            ui.add_enabled_ui(!self.connecting && !self.connected, |ui| {
                egui::Grid::new("connection_settings")
                    .num_columns(2)
                    .spacing([12.0, 8.0])
                    .show(ui, |ui| {
                        ui.label("Gateway address");
                        ui.text_edit_singleline(&mut self.server_addr);
                        ui.end_row();
                        ui.label("TLS server name / IP");
                        ui.text_edit_singleline(&mut self.server_name);
                        ui.end_row();
                        ui.label("CA certificate");
                        ui.text_edit_singleline(&mut self.ca_path);
                        ui.end_row();
                        ui.label("Client certificate");
                        ui.text_edit_singleline(&mut self.client_cert_path);
                        ui.end_row();
                        ui.label("Client private key");
                        ui.text_edit_singleline(&mut self.client_key_path);
                        ui.end_row();
                    });
            });

            ui.horizontal(|ui| {
                if ui
                    .add_enabled(
                        !self.connecting && !self.connected,
                        egui::Button::new("Connect"),
                    )
                    .clicked()
                {
                    self.start_connection();
                }
                if ui
                    .add_enabled(
                        self.connecting || self.connected,
                        egui::Button::new("Disconnect"),
                    )
                    .clicked()
                {
                    self.disconnect();
                }
            });

            if self.connected {
                ui.separator();
                ui.heading("Session");
                ui.label(format!("Virtual IPv4: {}", self.virtual_ip));
                ui.label(format!("Netmask: {}", self.netmask));
                ui.label(format!("MTU: {}", self.mtu));
                ui.label(format!("Session ID: {}", self.session_id));
                ui.label("Wintun interface: NexusVPN");
                ui.label("Data plane: IPv4 over QUIC");
                ui.colored_label(
                    egui::Color32::YELLOW,
                    "Full-tunnel IPv4 routing and DNS (10.77.0.1) are active. outbound IPv6 is blocked by Windows Firewall; IPv6 tunneling is not configured.",
                );
            }

            ui.separator();
            ui.heading("Connection log");
            egui::ScrollArea::vertical()
                .max_height(220.0)
                .stick_to_bottom(true)
                .show(ui, |ui| {
                    for line in &self.logs {
                        ui.monospace(line);
                    }
                });
        });
        ctx.request_repaint_after(Duration::from_millis(100));
    }
}

fn main() -> Result<(), eframe::Error> {
    eframe::run_native(
        "Nexus VPN",
        eframe::NativeOptions::default(),
        Box::new(|_creation_context| Ok(Box::<NexusWindowsApp>::default())),
    )
}

#[cfg(not(windows))]
async fn connect_and_hold(
    _server_addr: String,
    _server_name: String,
    _ca_path: String,
    _client_cert_path: String,
    _client_key_path: String,
    _tx: Sender<UiEvent>,
    _disconnect_rx: oneshot::Receiver<()>,
) -> Result<(), Box<dyn Error + Send + Sync>> {
    Err("nexus-windows data plane is supported only on Windows".into())
}

#[cfg(windows)]
async fn connect_and_hold(
    server_addr: String,
    server_name: String,
    ca_path: String,
    client_cert_path: String,
    client_key_path: String,
    tx: Sender<UiEvent>,
    mut disconnect_rx: oneshot::Receiver<()>,
) -> Result<(), Box<dyn Error + Send + Sync>> {
    let address: SocketAddr = server_addr.parse()?;
    let ca = load_certificates(Path::new(&ca_path))?;
    if ca.is_empty() {
        return Err("CA file contains no certificates".into());
    }
    let client_cert = load_certificates(Path::new(&client_cert_path))?;
    if client_cert.is_empty() {
        return Err("client certificate file contains no certificates".into());
    }
    let client_key = load_private_key(Path::new(&client_key_path))?;

    let mut roots = rustls::RootCertStore::empty();
    for certificate in ca {
        roots.add(certificate)?;
    }
    let tls_builder = rustls::ClientConfig::builder().with_root_certificates(roots);
    let mut tls = tls_builder.with_client_auth_cert(client_cert, client_key)?;
    tls.alpn_protocols = vec![ALPN.to_vec()];
    let client_config = ClientConfig::new(std::sync::Arc::new(
        quinn::crypto::rustls::QuicClientConfig::try_from(tls)?,
    ));

    let mut endpoint = Endpoint::client("0.0.0.0:0".parse()?)?;
    endpoint.set_default_client_config(client_config);
    let connection = endpoint.connect(address, &server_name)?.await?;
    let _ = tx.send(UiEvent::Log(
        "QUIC connected; TLS server certificate verified and client certificate accepted".into(),
    ));

    let hello = Frame {
        message_type: MessageType::ClientHello,
        flags: 0,
        message_id: 1,
        session_id: [0; 16],
        payload: b"Nexus Windows Client v0.6.1".to_vec(),
    };
    let server_hello = exchange_frame(&connection, &hello).await?;
    ensure_message_type(&server_hello, MessageType::ServerHello)?;
    let session_id = server_hello.session_id;
    let _ = tx.send(UiEvent::Log("Received Nexus ServerHello".into()));

    let client_auth = Frame {
        message_type: MessageType::ClientAuth,
        flags: 0,
        message_id: 2,
        session_id,
        payload: Vec::new(),
    };
    let session_accept = exchange_frame(&connection, &client_auth).await?;
    ensure_message_type(&session_accept, MessageType::SessionAccept)?;
    if session_accept.session_id != session_id {
        return Err("SessionAccept session_id does not match ServerHello".into());
    }
    if session_accept.payload.len() != 42 {
        return Err(format!(
            "unexpected SessionAccept payload length: {}; expected 42",
            session_accept.payload.len()
        )
        .into());
    }

    let token = &session_accept.payload[0..32];
    let _ = token;
    let ip = std::net::Ipv4Addr::new(
        session_accept.payload[32],
        session_accept.payload[33],
        session_accept.payload[34],
        session_accept.payload[35],
    );
    let mask = std::net::Ipv4Addr::new(
        session_accept.payload[36],
        session_accept.payload[37],
        session_accept.payload[38],
        session_accept.payload[39],
    );
    let mtu = u16::from_be_bytes([session_accept.payload[40], session_accept.payload[41]]);
    if mtu < 576 || mtu > 9000 {
        return Err(format!("gateway returned invalid MTU: {mtu}").into());
    }
    let virtual_ip = ip;
    let packet_engine = PacketEngine::new(usize::from(mtu))?;
    let (wintun, adapter, wintun_session) = setup_wintun(virtual_ip, mask, usize::from(mtu))?;
    let wintun_session = std::sync::Arc::new(wintun_session);

    let server_ip = match address.ip() {
        IpAddr::V4(ip) => ip,
        IpAddr::V6(_) => {
            return Err(
                "IPv6 Gateway endpoints are not supported by this Windows routing milestone".into(),
            );
        }
    };
    let mut ipv6_protection = WindowsIpv6Protection::install()?;
    let _ = tx.send(UiEvent::Log(
        "IPv6 leak protection enabled: outbound IPv6 blocked by Windows Firewall".into(),
    ));
    let route_manager =
        WindowsRouteManager::install(server_ip, virtual_ip, Ipv4Addr::new(10, 77, 0, 1))?;
    let mut dns_manager = WindowsDnsManager::install(route_manager.tunnel_interface_index)?;
    let _ = tx.send(UiEvent::Log(format!(
        "Full-tunnel IPv4 routes installed; Wintun interface index {}, physical interface index {}",
        route_manager.tunnel_interface_index, route_manager.physical_interface_index
    )));
    let _ = tx.send(UiEvent::Log(
        "Nexus DNS configured on Wintun: 10.77.0.1 (physical adapters unchanged)".into(),
    ));
    let (packet_tx, mut packet_rx) = tokio_mpsc::channel::<Vec<u8>>(256);
    let reader_session = std::sync::Arc::clone(&wintun_session);
    let reader_thread = thread::spawn(move || {
        loop {
            match reader_session.receive_blocking() {
                Ok(packet) => {
                    let bytes = packet.bytes().to_vec();
                    if packet_tx.blocking_send(bytes).is_err() {
                        break;
                    }
                }
                Err(_) => break,
            }
        }
    });

    let session_id_text = uuid_text(&session_id);
    let _ = tx.send(UiEvent::Log(format!(
        "Wintun adapter ready: {} ({virtual_ip}/{mask}), MTU {mtu}",
        adapter
            .get_name()
            .unwrap_or_else(|_| WINTUN_ADAPTER_NAME.to_owned())
    )));
    let _ = tx.send(UiEvent::Connected {
        session_id: session_id_text,
        virtual_ip: ip.to_string(),
        netmask: mask.to_string(),
        mtu,
    });

    let mut heartbeat = tokio::time::interval(Duration::from_secs(20));
    heartbeat.tick().await; // The first tick is immediate; start with a full interval.
    let mut message_id = 3u32;
    let mut packet_message_id = 10_000u32;
    let mut dropped_outbound_ipv6 = 0u64;
    let mut dropped_inbound_ipv6 = 0u64;
    let session_result: Result<(), Box<dyn Error + Send + Sync>> = async { loop {
        tokio::select! {
            _ = connection.closed() => {
                let _ = tx.send(UiEvent::Disconnected("Gateway closed the QUIC connection".into()));
                break Ok(());
            }
            _ = &mut disconnect_rx => {
                connection.close(0u32.into(), b"user disconnect");
                let _ = tx.send(UiEvent::Disconnected("Disconnected by user".into()));
                break Ok(());
            }
            _ = heartbeat.tick() => {
                let ping = Frame {
                    message_type: MessageType::Ping,
                    flags: 0,
                    message_id,
                    session_id,
                    payload: Vec::new(),
                };
                match exchange_frame(&connection, &ping).await {
                    Ok(pong) if pong.message_type == MessageType::Pong
                        && pong.session_id == session_id
                        && pong.message_id == message_id => {
                            let _ = tx.send(UiEvent::Log("Heartbeat: Pong received".into()));
                        }
                    Ok(_) => {
                        connection.close(11u32.into(), b"invalid heartbeat response");
                        break Err("invalid heartbeat response".into());
                    }
                    Err(error) => {
                        connection.close(12u32.into(), b"heartbeat failed");
                        break Err(format!("heartbeat failed: {error}").into());
                    }
                }
                message_id = message_id.wrapping_add(1);
            }
            packet = packet_rx.recv() => {
                let Some(packet) = packet else {
                    break Err("Wintun packet reader stopped".into());
                };
                let frame = match packet_engine.encode_ipv4(&packet, session_id, packet_message_id) {
                    Ok(frame) => frame,
                    Err(PacketError::NotIpv4) => {
                        // IPv6 is not supported by this Nexus data-plane version.
                        // Ignore it without tearing down the authenticated session.
                        dropped_outbound_ipv6 = dropped_outbound_ipv6.saturating_add(1);
                        if dropped_outbound_ipv6 == 1 || dropped_outbound_ipv6 % 100 == 0 {
                            let _ = tx.send(UiEvent::Log(format!(
                                "[Wintun] dropped unsupported IPv6/non-IPv4 packet; count={dropped_outbound_ipv6}, length={}",
                                packet.len()
                            )));
                        }
                        continue;
                    }
                    Err(error) => break Err(Box::new(error) as Box<dyn Error + Send + Sync>),
                };
                send_oneway_frame(&connection, &frame).await?;
                packet_message_id = packet_message_id.wrapping_add(1);
            }
            incoming = connection.accept_bi() => {
                let (_send, mut recv) = incoming?;
                let bytes = recv.read_to_end(MAX_FRAME_SIZE).await?;
                let frame = Frame::decode(&bytes)?;
                let packet = match packet_engine.decode_ipv4(&frame, session_id) {
                    Ok(packet) => packet,
                    Err(PacketError::NotIpv4) => {
                        dropped_inbound_ipv6 = dropped_inbound_ipv6.saturating_add(1);
                        if dropped_inbound_ipv6 == 1 || dropped_inbound_ipv6 % 100 == 0 {
                            let _ = tx.send(UiEvent::Log(format!(
                                "[QUIC] dropped unsupported IPv6/non-IPv4 packet from Gateway; count={dropped_inbound_ipv6}"
                            )));
                        }
                        continue;
                    }
                    Err(error) => break Err(Box::new(error) as Box<dyn Error + Send + Sync>),
                };
                let packet_bytes = packet.bytes();
                let mut send_packet = wintun_session.allocate_send_packet(
                    u16::try_from(packet_bytes.len())?
                )?;
                send_packet.bytes_mut().copy_from_slice(packet_bytes);
                wintun_session.send_packet(send_packet);
            }
        }
    }
    }.await;

    drop(packet_rx);
    if let Err(error) = dns_manager.restore() {
        let _ = tx.send(UiEvent::Log(format!(
            "WARNING: could not restore Wintun DNS settings: {error}"
        )));
    } else {
        let _ = tx.send(UiEvent::Log("Wintun DNS settings restored".into()));
    }
    drop(dns_manager);
    drop(route_manager); // remove temporary routes before tearing down Wintun
    if let Err(error) = ipv6_protection.restore() {
        let _ = tx.send(UiEvent::Log(format!(
            "WARNING: could not remove temporary Windows Firewall IPv6 block: {error}"
        )));
    } else {
        let _ = tx.send(UiEvent::Log(
            "Temporary Windows Firewall IPv6 block removed".into(),
        ));
    }
    drop(ipv6_protection);
    let _ = wintun_session.shutdown();
    let _ = reader_thread.join();
    drop(wintun_session);
    drop(adapter);
    drop(wintun);
    endpoint.close(0u32.into(), b"client session ended");
    session_result?;
    endpoint.wait_idle().await;
    Ok(())
}

/// Loads only the Wintun DLL placed next to the executable. The caller must
/// deploy the official Wintun DLL for the same architecture as this process.
#[allow(unsafe_code)]
#[cfg(windows)]
fn load_wintun_library() -> Result<wintun::Wintun, Box<dyn Error + Send + Sync>> {
    let executable = std::env::current_exe()?;
    let directory = executable
        .parent()
        .ok_or("cannot determine executable directory")?;
    let dll_path = directory.join("wintun.dll");
    if !dll_path.is_file() {
        return Err(format!(
            "wintun.dll not found beside the executable: {}",
            dll_path.display()
        )
        .into());
    }

    // SAFETY: the DLL is loaded from an explicit application directory path.
    // Deployment must use the official, Authenticode-signed Wintun release.
    let library = unsafe { wintun::load_from_path(&dll_path) }?;
    Ok(library)
}

#[cfg(windows)]
fn setup_wintun(
    address: Ipv4Addr,
    netmask: Ipv4Addr,
    mtu: usize,
) -> Result<
    (wintun::Wintun, std::sync::Arc<WintunAdapter>, WintunSession),
    Box<dyn Error + Send + Sync>,
> {
    let library = load_wintun_library()?;
    let adapter = match WintunAdapter::open(&library, WINTUN_ADAPTER_NAME) {
        Ok(adapter) => adapter,
        Err(open_error) => WintunAdapter::create(
            &library,
            WINTUN_ADAPTER_NAME,
            WINTUN_TUNNEL_TYPE,
            None,
        )
        .map_err(|create_error| {
            format!(
                "cannot open existing Wintun adapter ({open_error}) or create it ({create_error}); run as Administrator"
            )
        })?,
    };

    adapter.set_network_addresses_tuple(IpAddr::V4(address), IpAddr::V4(netmask), None)?;
    adapter.set_mtu(mtu)?;
    let session = adapter.start_session(WINTUN_RING_CAPACITY)?;
    Ok((library, adapter, session))
}

#[cfg(windows)]
async fn send_oneway_frame(
    connection: &Connection,
    frame: &Frame,
) -> Result<(), Box<dyn Error + Send + Sync>> {
    let (mut send, _recv) = connection.open_bi().await?;
    send.write_all(&frame.encode()?).await?;
    send.finish()?;
    Ok(())
}

#[cfg(windows)]
async fn exchange_frame(
    connection: &Connection,
    frame: &Frame,
) -> Result<Frame, Box<dyn Error + Send + Sync>> {
    // Gateway replies on the same bidirectional stream initiated by the client.
    let (mut send, mut recv) = connection.open_bi().await?;
    send.write_all(&frame.encode()?).await?;
    send.finish()?;
    let response = recv.read_to_end(MAX_FRAME_SIZE).await?;
    Ok(Frame::decode(&response)?)
}

#[cfg(windows)]
fn ensure_message_type(
    frame: &Frame,
    expected: MessageType,
) -> Result<(), Box<dyn Error + Send + Sync>> {
    if frame.message_type != expected {
        return Err(format!(
            "unexpected Nexus message: {:?}; expected {:?}",
            frame.message_type, expected
        )
        .into());
    }
    Ok(())
}

#[cfg(windows)]
fn load_certificates(
    path: &Path,
) -> Result<Vec<CertificateDer<'static>>, Box<dyn Error + Send + Sync>> {
    let bytes = fs::read(path)?;
    if bytes.starts_with(b"-----BEGIN") {
        let mut reader = std::io::BufReader::new(bytes.as_slice());
        let certificates = rustls_pemfile::certs(&mut reader).collect::<Result<Vec<_>, _>>()?;
        Ok(certificates)
    } else {
        Ok(vec![CertificateDer::from(bytes)])
    }
}

#[cfg(windows)]
fn load_private_key(path: &Path) -> Result<PrivateKeyDer<'static>, Box<dyn Error + Send + Sync>> {
    let bytes = fs::read(path)?;
    if bytes.starts_with(b"-----BEGIN") {
        let mut reader = std::io::BufReader::new(bytes.as_slice());
        rustls_pemfile::private_key(&mut reader)?
            .ok_or_else(|| "no supported private key found in PEM file".into())
    } else {
        Ok(PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(bytes)))
    }
}

#[cfg(windows)]
fn uuid_text(bytes: &[u8; 16]) -> String {
    let mut out = String::with_capacity(36);
    for (index, byte) in bytes.iter().enumerate() {
        if matches!(index, 4 | 6 | 8 | 10) {
            out.push('-');
        }
        out.push_str(&format!("{byte:02x}"));
    }
    out
}
