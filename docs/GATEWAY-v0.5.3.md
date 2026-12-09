# Nexus v0.5.3 — Integrated Linux Gateway

## Scope

This version connects the existing Linux TUN adapter, `BridgeHub`, the Nexus
IPv4 packet engine, and an mTLS-authenticated QUIC listener.

A session receives one virtual IPv4 address from `10.77.0.2` through
`10.77.0.254`. The gateway address is `10.77.0.1/24`. The bridge binds each
address to one logical Session ID and one bounded outbound queue.

## Data path

- Kernel-to-client: TUN read -> IPv4 validation -> destination lookup in
  `BridgeHub` -> session queue -> server-initiated QUIC bidirectional stream.
- Client-to-kernel: QUIC bidirectional stream -> Nexus frame validation ->
  Session ID validation -> source-IP ownership validation -> TUN write.
- Resume: a suspended logical session keeps its virtual IP reservation.
  A successful `SessionResume` replaces the queue bound to that session, so
  packets are sent through the replacement QUIC transport.

The SessionAccept payload in this gateway is 42 bytes:
- bytes 0..32: 32-byte resume token;
- bytes 32..36: assigned client IPv4 address;
- bytes 36..40: IPv4 netmask (`255.255.255.0`);
- bytes 40..42: MTU as big-endian u16.

This is a gateway-side extension for the v0.5.3 client integration. Existing
v0.5.0 lab clients that expect a 32-byte SessionAccept payload are not
compatible with this gateway response until their TunnelConfig parsing is
updated.

## TLS material

The gateway reads DER files; no PEM parser is used.

Required environment variables:
- `NEXUS_SERVER_CERT_DER`: server certificate in DER.
- `NEXUS_SERVER_KEY_PKCS8_DER`: server private key in PKCS#8 DER.
- `NEXUS_CLIENT_CA_CERT_DER`: CA certificate in DER used to validate client
  certificate chains.
- `NEXUS_ALLOWED_CLIENT_CERT_DER`: comma-separated paths to allowed client
  leaf certificates in DER. Device authorization uses SHA-256 of the leaf
  certificate DER.

Optional environment variables:
- `NEXUS_BIND_ADDR` (default `0.0.0.0:4433`; QUIC uses UDP).
- `NEXUS_TUN_NAME` (default `nexus0`).
- `NEXUS_TUN_ADDRESS` (default `10.77.0.1`).
- `NEXUS_TUN_NETMASK` (default `255.255.255.0`; v0.5.3 currently requires this exact /24 network and gateway address `10.77.0.1`).
- `NEXUS_TUN_MTU` (default `1400`).

Protect the server private key (for example, filesystem mode `0600`). Do not
expose it in logs, archives, or source control.

## Current limitations

- This version implements the server-side TUN/QUIC bridge and multi-session
  routing. A compatible Windows/Android client data plane is not included.
- Internet egress is not configured: no IP forwarding, NAT, DNS forwarding,
  or firewall policy is installed.
- IPv6 is not tunneled; the TUN adapter rejects non-IPv4 packets and continues.
- The gateway currently accepts one client leaf certificate per allowlist
  entry. Certificate rotation requires updating the allowlist and restarting.
- SessionAccept carries the address configuration in its payload for this
  integration stage; a later protocol revision should formalize a dedicated
  TunnelConfig exchange.
- QUIC connection-level flow control and application queue bounds are in
  effect, but production load testing and rate limiting remain outstanding.

## Build and test

```bash
cargo fmt --all
cargo metadata --format-version 1 --no-deps
cargo test --workspace
cargo run -p nexus-gateway
```

The gateway exits early with a clear configuration error if required
certificate environment variables are missing.

## Creating a temporary test PKI with OpenSSL

Run these commands in a protected directory. Replace `vpn.example.com` and
`203.0.113.10` with the DNS name and public IP that clients will actually use.
The example uses a single CA to sign both server and client certificates.

```bash
umask 077
mkdir -p /etc/nexus/pki
cd /etc/nexus/pki

openssl genrsa -out ca.key 4096
openssl req -x509 -new -key ca.key -sha256 -days 3650 \
  -subj "/CN=Nexus Test CA" -out ca.crt

openssl genrsa -out server.key 3072
openssl req -new -key server.key -subj "/CN=vpn.example.com" -out server.csr
cat > server.ext <<'EOF'
subjectAltName=DNS:vpn.example.com,IP:203.0.113.10
extendedKeyUsage=serverAuth
keyUsage=digitalSignature,keyEncipherment
EOF
openssl x509 -req -in server.csr -CA ca.crt -CAkey ca.key -CAcreateserial \
  -out server.crt -days 825 -sha256 -extfile server.ext
openssl pkcs8 -topk8 -nocrypt -in server.key -outform DER -out server-key.pk8.der
openssl x509 -in server.crt -outform DER -out server-cert.der
openssl x509 -in ca.crt -outform DER -out ca.der

openssl genrsa -out device-01.key 3072
openssl req -new -key device-01.key -subj "/CN=Nexus Device 01" -out device-01.csr
cat > client.ext <<'EOF'
extendedKeyUsage=clientAuth
keyUsage=digitalSignature,keyEncipherment
EOF
openssl x509 -req -in device-01.csr -CA ca.crt -CAkey ca.key -CAcreateserial \
  -out device-01.crt -days 825 -sha256 -extfile client.ext
openssl x509 -in device-01.crt -outform DER -out device-01.der
chmod 600 ca.key server.key server-key.pk8.der device-01.key
```

The example SAN must match the host/IP used by the client when verifying the
server certificate. `NEXUS_CLIENT_CA_CERT_DER` points to `ca.der`;
`NEXUS_ALLOWED_CLIENT_CERT_DER` points to the client leaf certificate
`device-01.der`. Never distribute `ca.key`, `server.key`, or
`device-01.key` through source archives.
