# Nexus VPN Roadmap

## Completed milestones
- v0.1: Nexus frame codec.
- v0.2: local QUIC + TLS 1.3 transport lab.
- v0.3: device identity, registry, and session manager.
- v0.3.3: session lifecycle and heartbeat.
- v0.4.0: Session Resume and one-time token rotation.
- v0.4.1: concurrent QUIC session handling.
- v0.5.0: IPv4 packet validation and QUIC packet echo.
- v0.5.1: Linux TUN adapter and gateway diagnostic executable.

## Next: v0.5.2 — TUN/QUIC data-plane bridge
- Bind an authenticated QUIC session to a TUN packet path.
- Forward client-originated IPv4 datagrams into TUN.
- Return packets from TUN to the correct authenticated client.
- Add bounded queues, backpressure, packet counters, and disconnect cleanup.
- Test using network namespaces and veth pairs on Linux.

## Later
- Linux IP forwarding, NAT, firewall and DNS integration.
- Per-device address assignment and routing policy.
- Windows Wintun client integration.
- Android `VpnService` integration.
- IPv6 support and operational hardening.


## v0.5.2 — multi-client bridge routing core

- [x] Session-to-IPv4 route table and unique address assignment checks
- [x] TUN destination dispatch to bounded per-session queues
- [x] Client source-IP and frame-session anti-spoofing validation
- [ ] Wire route registration into authenticated QUIC handshake and resume
- [ ] Run bidirectional TUN/QUIC forwarding tasks in nexus-gateway
- [ ] Configure Linux forwarding, firewalling, and NAT in a later release


## v0.5.3 — Integrated Linux Gateway (implementation candidate)

Server-side integration of mTLS QUIC sessions, TUN packet I/O, BridgeHub destination routing, bounded per-session queues, source-IP validation, and session-resume route rebinding. Desktop/mobile client integration and Internet egress are subsequent increments.


## v0.6.0 — Windows QUIC/mTLS handshake client

The first `apps/nexus-windows` desktop shell uses Rust + egui. It connects to
the integrated v0.5.3 Gateway, validates the Gateway certificate against a
configured CA, presents a registered client certificate, performs the Nexus
ClientHello/ServerHello/ClientAuth/SessionAccept exchange, and displays the
assigned IPv4 configuration. This milestone does not yet include Wintun,
Windows route management, or an IP packet data plane.


## v0.7.0 — Linux IPv4 Internet egress foundation
- [x] Idempotent helper scripts for IPv4 forwarding, scoped FORWARD rules, and MASQUERADE.
- [x] External-interface detection and non-destructive firewall behavior.
- [ ] Windows endpoint bypass route, split-default routes, DNS capture/restore.
- [ ] End-to-end external IPv4 and DNS verification.


## v0.7.1 — Automatic Windows IPv4 routing

Windows client installs temporary full-tunnel IPv4 routes and a physical Gateway endpoint exception, discovers interface indices dynamically, and removes routes on normal disconnect. DNS and IPv6 remain out of scope.


## v0.7.3 — Windows IPv6 leak protection
- [x] Verify active Windows Firewall profiles before connecting.
- [x] Install an outbound IPv6 block in PersistentStore and remove it on disconnect.
- [x] Remove the block on normal disconnect and handled early-return paths.
- [ ] Validate behavior on Windows 10/11 with physical IPv6 connectivity and third-party firewall policies.
- [ ] Implement full IPv6 tunnel support as a separate milestone.
