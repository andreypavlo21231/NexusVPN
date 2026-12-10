# Nexus VPN

Rust workspace for the Nexus VPN protocol, core session management, IPv4 packet
engine, Linux TUN adapter, and QUIC laboratory.

## Workspace
- `crates/nexus-protocol` — Nexus frame codec and message types.
- `crates/nexus-core` — device identity, registry, sessions, and resume tokens.
- `crates/nexus-packet` — IPv4 validation and `IpPacket` framing.
- `crates/nexus-tun` — Linux TUN device adapter with packet validation.
- `apps/nexus-lab` — protocol codec demonstration.
- `apps/nexus-quic-lab` — local mTLS, QUIC, session resume, and packet echo lab.
- `apps/nexus-gateway` — Linux TUN interface diagnostic gateway.

## Development checks
```bash
cargo fmt --all
cargo metadata --format-version 1 --no-deps
cargo test --workspace
cargo run -p nexus-lab
cargo run -p nexus-quic-lab
```

## Linux TUN adapter
TUN creation requires root or `CAP_NET_ADMIN`:
```bash
sudo -E cargo run -p nexus-gateway
```

Defaults: `nexus0`, `10.77.0.1/24`, MTU `1400`. Override with
`NEXUS_TUN_NAME`, `NEXUS_TUN_ADDRESS`, `NEXUS_TUN_NETMASK`, and
`NEXUS_TUN_MTU`.

**Important:** v0.5.1 adds real Linux TUN packet I/O, but the diagnostic
executable does not yet connect the TUN device to the QUIC data plane or
configure forwarding/NAT/DNS. It is not yet a complete Internet VPN gateway.


## v0.5.2 multi-client bridge routing core

The new `nexus-bridge` crate provides session-to-virtual-IPv4 routing, bounded per-session frame queues, destination-based TUN packet dispatch, and source/session anti-spoofing checks. See [`docs/BRIDGE-v0.5.2.md`](docs/BRIDGE-v0.5.2.md) for the packet flow and current scope. This is the routing core, not yet a live QUIC/TUN forwarding gateway.


## v0.5.3 Integrated Gateway

See [`docs/GATEWAY-v0.5.3.md`](docs/GATEWAY-v0.5.3.md) for the mTLS/QUIC gateway configuration, multi-client TUN routing, session resume behavior, and current limitations.


## Windows Client v0.6.1

The Windows egui client now integrates Wintun with the existing QUIC session. It sends validated IPv4 packets as `IpPacket` frames and injects Gateway-originated IPv4 packets into Wintun. This milestone configures only the assigned `10.77.0.0/24` connected subnet; it does not install a default route or configure DNS/IPv6/NAT. See `apps/nexus-windows/README.md`.


## v0.7.0 — Linux IPv4 Internet egress foundation

See [`docs/GATEWAY-v0.7.0.md`](docs/GATEWAY-v0.7.0.md). The helper scripts enable IPv4 forwarding, narrowly scoped FORWARD rules, and MASQUERADE for `10.77.0.0/24`. Windows full-tunnel routes and DNS are deliberately not installed in this increment; endpoint bypass and route rollback must be implemented first.


## v0.7.1 — Automatic Windows IPv4 routing

Windows client installs temporary full-tunnel IPv4 routes and a physical Gateway endpoint exception, discovers interface indices dynamically, and removes routes on normal disconnect. DNS and IPv6 remain out of scope.


## v0.7.3 — Windows IPv6 leak protection

The Windows client temporarily blocks outbound IPv6 through Windows Firewall while the IPv4-only Nexus tunnel is active. The rule is removed on normal disconnect. IPv6 tunneling is not implemented; see `docs/WINDOWS-v0.7.3-ipv6-protection.md`.
