# Nexus VPN v0.7.2-dns — DNS integration

## Changes
- Configure `10.77.0.1` as the IPv4 DNS server on the Nexus Wintun interface after full-tunnel routes are installed.
- Save the Wintun interface's prior IPv4 DNS server list and restore it on normal disconnect.
- Use a Drop fallback to attempt restoration on early-return/error paths.
- Do not change DNS settings on physical adapters.
- Leave the existing route manager and full-tunnel route commands unchanged.

## Server prerequisite
The Gateway host must answer DNS on `10.77.0.1:53` over both UDP and TCP. This was verified separately with `dig` and `dig +tcp`.

## Build / run
Build and run the Windows client elevated (Administrator), as required by the existing Wintun and route setup. Check the connection log for `Nexus DNS configured on Wintun: 10.77.0.1`. On disconnect, check for `Wintun DNS settings restored`.

## Scope
IPv4 DNS only. IPv6 tunneling and DNS-over-HTTPS behavior in individual applications are outside this change.
