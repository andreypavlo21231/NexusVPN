# Nexus VPN v0.6.1 — IPv6 packet handling hotfix

This patch is based on the uploaded v0.6.1 source tree.

## Change
- Wintun-to-QUIC: `PacketError::NotIpv4` is treated as an unsupported packet and dropped. The session remains active.
- QUIC-to-Wintun: an incoming non-IPv4 `IpPacket` is dropped without terminating the session.
- The first dropped packet and each 100th subsequent dropped packet are logged to avoid flooding the UI.
- Other packet validation errors still terminate the data-plane loop and are reported. QUIC, frame decoding, and Wintun errors are not silently ignored.

IPv6 tunneling is NOT implemented. This change only prevents unsupported IPv6 packets from tearing down an otherwise healthy IPv4 VPN session.

## Apply and test on Windows
1. Back up the current project and extract the archive.
2. Place the official, architecture-matching `wintun.dll` beside `target\\debug\\nexus-windows.exe`.
3. Run PowerShell as Administrator.
4. Execute:

```powershell
cargo fmt --all
cargo test --workspace
cargo check -p nexus-windows
cargo run -p nexus-windows
```

After connection, generate IPv4 traffic (for example `ping 10.77.0.1`) and confirm the client stays connected. Expected diagnostic, if Windows emits IPv6 packets:

```text
[Wintun] dropped unsupported IPv6/non-IPv4 packet; count=1, length=...
```

This archive was structurally patched and ZIP-integrity checked; it was not compiled in the authoring environment.
