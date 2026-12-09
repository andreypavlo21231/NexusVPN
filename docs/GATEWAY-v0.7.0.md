# Nexus VPN v0.7.0 — Linux IPv4 Internet Egress Foundation

This increment adds explicit Linux Gateway egress setup for the existing
`nexus0` TUN interface and `10.77.0.0/24` client subnet. It does not modify
the QUIC protocol, session handshake, packet framing, or Windows client.

## What it configures

- Enables kernel IPv4 forwarding (`net.ipv4.ip_forward=1`).
- Allows client-subnet traffic from `nexus0` to the detected external interface.
- Allows established/related return traffic back to `nexus0`.
- Adds IPv4 source NAT (MASQUERADE) for `10.77.0.0/24`.
- Detects the external interface using `ip -4 route get 1.1.1.1`.
- Is idempotent for its own iptables rules.

## Requirements

- Linux Gateway is running and `nexus0` exists.
- `iproute2`, `iptables` (including iptables-nft), and conntrack match support.
- Run as root.
- The VPS provider/network allows forwarding and outbound traffic.
- Existing firewall policy must permit forwarding. The script does not flush
  firewall rules or change the global FORWARD chain policy.

## Enable

From the repository root:

```bash
sudo ./scripts/nexus-egress-up.sh
```

If the route probe address is not suitable for this VPS:

```bash
sudo NEXUS_ROUTE_PROBE_IP=8.8.8.8 ./scripts/nexus-egress-up.sh
```

Optional environment variables:

- `NEXUS_TUN_IFACE` (default `nexus0`)
- `NEXUS_VPN_SUBNET` (default `10.77.0.0/24`)
- `NEXUS_ROUTE_PROBE_IP` (default `1.1.1.1`)

Inspect the resulting state:

```bash
sysctl net.ipv4.ip_forward
ip -4 route
iptables -S FORWARD
iptables -t nat -S POSTROUTING
```

## Disable

```bash
sudo ./scripts/nexus-egress-down.sh
```

The down script removes only the three matching rules. It deliberately does
not set `net.ipv4.ip_forward=0`, because that setting may be shared with other
services on the VPS.

## Important scope boundary

This is **Gateway-side egress preparation only**. The Windows v0.6.1 client
still installs only the connected `10.77.0.0/24` route. It does not install
full-tunnel routes or configure DNS. Therefore, after this patch alone,
Windows Internet traffic will not automatically use Nexus VPN.

The next client increment must add:
1. Endpoint `/32` bypass route via the physical Windows gateway, before any
   full-tunnel route is installed (to prevent QUIC transport recursion).
2. Two IPv4 split-default routes (`0.0.0.0/1` and `128.0.0.0/1`) via Wintun.
3. DNS configuration with prior settings captured and restored on disconnect.
4. Cleanup on normal disconnect and connection failure.
5. Tests proving the physical path to the QUIC endpoint remains reachable.

Do not deploy full-tunnel routing until route rollback and endpoint bypass are
implemented and tested. A routing mistake can cut off remote access to the
Windows machine.

## Verification sequence

1. Start `nexus-gateway`; verify `nexus0` is UP.
2. Run `nexus-egress-up.sh`; confirm the detected external interface is the
   VPS's actual public-facing interface.
3. From Windows, continue testing `ping 10.77.0.1` (this validates the existing
   tunnel, not Internet egress).
4. Do not claim Internet VPN success until the Windows full-tunnel route and
   DNS stage is implemented and external IPv4/DNS tests pass.
