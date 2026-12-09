#!/usr/bin/env bash
set -euo pipefail

TUN_IFACE="${NEXUS_TUN_IFACE:-nexus0}"
VPN_SUBNET="${NEXUS_VPN_SUBNET:-10.77.0.0/24}"
PROBE_IP="${NEXUS_ROUTE_PROBE_IP:-1.1.1.1}"

if [[ "${EUID}" -ne 0 ]]; then
  echo "Run as root: sudo $0" >&2
  exit 1
fi
command -v ip >/dev/null || { echo "iproute2 is required" >&2; exit 1; }
command -v iptables >/dev/null || { echo "iptables is required (iptables-nft is supported)" >&2; exit 1; }
ip link show "$TUN_IFACE" >/dev/null 2>&1 || {
  echo "TUN interface '$TUN_IFACE' not found. Start nexus-gateway first." >&2
  exit 1
}

EXT_IFACE="$(ip -4 route get "$PROBE_IP" | awk '{for (i=1;i<=NF;i++) if ($i=="dev") {print $(i+1); exit}}')"
if [[ -z "$EXT_IFACE" ]]; then
  echo "Could not detect external interface from route to $PROBE_IP" >&2
  exit 1
fi
if [[ "$EXT_IFACE" == "$TUN_IFACE" ]]; then
  echo "Detected external interface equals TUN interface; refusing to continue." >&2
  exit 1
fi

sysctl -w net.ipv4.ip_forward=1 >/dev/null

# Idempotent rules: add only when absent.
iptables -C FORWARD -i "$TUN_IFACE" -o "$EXT_IFACE" -s "$VPN_SUBNET" -j ACCEPT 2>/dev/null ||
  iptables -A FORWARD -i "$TUN_IFACE" -o "$EXT_IFACE" -s "$VPN_SUBNET" -j ACCEPT
iptables -C FORWARD -i "$EXT_IFACE" -o "$TUN_IFACE" -d "$VPN_SUBNET" -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT 2>/dev/null ||
  iptables -A FORWARD -i "$EXT_IFACE" -o "$TUN_IFACE" -d "$VPN_SUBNET" -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
iptables -t nat -C POSTROUTING -s "$VPN_SUBNET" -o "$EXT_IFACE" -j MASQUERADE 2>/dev/null ||
  iptables -t nat -A POSTROUTING -s "$VPN_SUBNET" -o "$EXT_IFACE" -j MASQUERADE

echo "Nexus IPv4 egress enabled"
echo "TUN: $TUN_IFACE"
echo "VPN subnet: $VPN_SUBNET"
echo "External interface: $EXT_IFACE"
echo "IPv4 forwarding: $(sysctl -n net.ipv4.ip_forward)"
echo "NAT: MASQUERADE"
echo "Note: existing firewall policy may still block forwarding; inspect iptables -S FORWARD."
