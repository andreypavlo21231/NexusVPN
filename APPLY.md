# Applying Nexus v0.5.3 — Integrated Gateway

1. Stop the previous `nexus-gateway` process.
2. Back up the current project directory.
3. Extract this archive and replace the project files with the contents of `nexus-vpn/`.
4. From the workspace root, run:

```bash
cargo fmt --all
cargo metadata --format-version 1 --no-deps
cargo test --workspace
```

5. Prepare DER certificate files as described in `docs/GATEWAY-v0.5.3.md`.
6. Start the gateway with the required environment variables:

```bash
export NEXUS_BIND_ADDR="0.0.0.0:4433"
export NEXUS_SERVER_CERT_DER="/etc/nexus/server-cert.der"
export NEXUS_SERVER_KEY_PKCS8_DER="/etc/nexus/server-key.pk8.der"
export NEXUS_CLIENT_CA_CERT_DER="/etc/nexus/client-ca.der"
export NEXUS_ALLOWED_CLIENT_CERT_DER="/etc/nexus/clients/device-01.der"
cargo run -p nexus-gateway
```

Allow inbound UDP/4433 in the VPS firewall. The gateway creates `nexus0`
itself; do not start a second process that tries to own the same interface.

The gateway requires root or `CAP_NET_ADMIN` to create/configure TUN. Protect
the server private key and do not upload private keys to chat.

## Scope of this increment

This is the first server-side integration of TUN, `BridgeHub`, IPv4 validation,
mTLS, and QUIC session handling. It includes a bounded per-session outbound
queue, destination-based multi-client routing, client source-IP validation,
and IP reservation/rebinding across Session Resume.

A compatible desktop/mobile client is not yet included. Internet egress,
forwarding, NAT, DNS, IPv6 tunneling, production load testing, and operational
hardening are also not included. Do not treat this build as production-ready.
