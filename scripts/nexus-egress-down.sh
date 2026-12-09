#!/usr/bin/env bash
set -euo pipefail

TUN_IFACE="${NEXUS_TUN_IFACE:-nexus0}"
VPN_SUBNET="${NEXUS_VPN_SUBNET:-10.77.0.0/24}"
PROBE_IP="${NEXUS_ROUTE_PROBE_IP:-1.1.1.1}"

if [[ "${EUID}" -ne 0 ]]; then
  echo "Run as root: sudo $0" >&2
  exit 1
fi
command -v iptables >/dev/null || { echo "iptables is required" >&2; exit 1; }

EXT_IFACE="$(ip -4 route get "$PROBE_IP" 2>/dev/null | awk '{for (i=1;i<=NF;i++) if ($i=="dev") {print $(i+1); exit}}' || true)"
if [[ -z "$EXT_IFACE" ]]; then
  echo "Could not detect external interface. Set NEXUS_ROUTE_PROBE_IP to a reachable public IPv4." >&2
  exit 1
fi

iptables -D FORWARD -i "$TUN_IFACE" -o "$EXT_IFACE" -s "$VPN_SUBNET" -j ACCEPT 2>/dev/null || true
iptables -D FORWARD -i "$EXT_IFACE" -o "$TUN_IFACE" -d "$VPN_SUBNET" -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT 2>/dev/null || true
iptables -t nat -D POSTROUTING -s "$VPN_SUBNET" -o "$EXT_IFACE" -j MASQUERADE 2>/dev/null || true

echo "Nexus IPv4 egress rules removed."
echo "net.ipv4.ip_forward was intentionally left unchanged; restore it manually if appropriate."
