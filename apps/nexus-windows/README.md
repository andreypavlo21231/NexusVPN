# Nexus Windows Client v0.7.3 — IPv4 full tunnel, DNS, and IPv6 leak protection

This milestone adds automatic IPv4 full-tunnel route management on top of the existing QUIC + TLS 1.3 + mTLS and Wintun data plane:

- Wintun adapter `NexusVPN` (open existing adapter or create it);
- adapter IPv4 address and netmask from the 42-byte `SessionAccept`;
- adapter MTU from `SessionAccept`;
- Wintun-to-QUIC IPv4 packet transmission using `MessageType::IpPacket`;
- QUIC-to-Wintun IPv4 packet injection;
- packet validation with the shared `nexus-packet` engine;
- bounded queue between the blocking Wintun reader and the async QUIC loop;
- orderly Wintun reader shutdown on disconnect;
- automatic discovery of the Wintun interface index from the assigned virtual IPv4 address;
- a physical-uplink /32 exception for the QUIC Gateway endpoint;
- two temporary /1 routes through the tunnel gateway to cover all IPv4 destinations;
- route cleanup on normal disconnect and handled errors.

## Scope and limitations

This milestone configures full-tunnel IPv4 routing using `0.0.0.0/1` and `128.0.0.0/1`, plus a physical-uplink `/32` exception for the Gateway endpoint. DNS and IPv6 tunneling remain out of scope. The routes are temporary (not persistent) and are removed on normal disconnect or handled errors. A forced process termination or system crash can leave temporary routes behind; remove them manually or restart Windows before reconnecting if that occurs.

The Gateway must be running the matching v0.5.3 integrated build with TUN `10.77.0.1/24`, MTU 1400, and the same client certificate allowlisted.

## Wintun runtime

1. Download the official Wintun release from [wintun.net](https://www.wintun.net/).
2. Extract the `wintun.dll` matching the process architecture (normally `amd64` for x64 Windows).
3. Place `wintun.dll` beside `nexus-windows.exe`. For a development run, place it in `target\debug\wintun.dll` before running `cargo run`.
4. Verify the DLL's Authenticode signature using Windows PowerShell before deploying it:
   ```powershell
   Get-AuthenticodeSignature .\wintun.dll
   ```
   Confirm `Status` is `Valid` and the signer is the expected Wintun publisher.
5. Run the application as Administrator. Creating/configuring a virtual network adapter requires elevated privileges.

The application loads `wintun.dll` by an explicit path next to its executable, rather than relying on the general DLL search path.

## Build and run

From the workspace root:

```powershell
cargo fmt --all
cargo test --workspace
cargo check -p nexus-windows
cargo run -p nexus-windows
```

Configure the Gateway address, TLS server name/IP, CA certificate, client certificate, and client private key in the UI. The default Gateway is `168.113.186.164:4433`; the default TLS name is `168.113.186.164`.

The TLS server name must match a DNS SAN or IP SAN in the server certificate. The client certificate must be the same leaf certificate whose DER fingerprint is present in `NEXUS_ALLOWED_CLIENT_CERT_DER` on the Gateway.

Keep the client private key secret. Never copy `ca.key`, `server.key`, or the CA private key to Windows.

## Initial data-plane test

After connecting, open an elevated or regular PowerShell window and test the Gateway's virtual interface:

```powershell
ping 10.77.0.1
```

A successful ping verifies a basic bidirectional IPv4 packet path through Wintun, QUIC, Gateway TUN, and back. It does not verify Internet forwarding or DNS.


## Automatic route behavior

The client discovers the current physical default route and the Wintun interface index at connection time. It does not hard-code the interface index. It adds a host route for the configured Gateway IP through the physical uplink (unless a matching host route already exists), then adds:

```powershell
route ADD 0.0.0.0 MASK 128.0.0.0 10.77.0.1 IF <wintun-index>
route ADD 128.0.0.0 MASK 128.0.0.0 10.77.0.1 IF <wintun-index>
```

On disconnect, only routes created by this client instance are deleted. Existing unrelated host routes are not overwritten. Run the application as Administrator.

## Validation

After connection:

```powershell
route print -4
curl.exe -4 --connect-timeout 10 https://ifconfig.me
ping 1.1.1.1
```

The public IP should be the Gateway VPS egress IP. DNS is not yet configured by this milestone; test using an IPv4 literal first.


## v0.7.2-dns

On connection, the Windows client temporarily assigns `10.77.0.1` as the IPv4 DNS server on the Nexus Wintun interface only. It saves the Wintun interface's previous IPv4 DNS configuration and restores it on disconnect or an early shutdown path. Physical network adapters are not modified. IPv6 tunneling remains unsupported.


## v0.7.3 — IPv6 leak protection

See [`../../docs/WINDOWS-v0.7.3-ipv6-protection.md`](../../docs/WINDOWS-v0.7.3-ipv6-protection.md) for implementation details, limitations, and Windows validation commands. The client installs a temporary outbound IPv6 block in Windows Firewall PersistentStore; IPv4 routing and Wintun DNS behavior remain unchanged. IPv6 is blocked, not tunneled.
