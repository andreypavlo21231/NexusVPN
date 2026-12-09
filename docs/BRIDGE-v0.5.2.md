# Nexus v0.5.2 — multi-client bridge routing core

This release introduces the session-aware IPv4 routing core used by the future
Linux TUN ↔ QUIC data-plane bridge.

## Address allocation

The default virtual subnet is `10.77.0.0/24`:

- Gateway: `10.77.0.1`
- Client pool: `10.77.0.2` through `10.77.0.254`
- MTU: `1400`

Each active logical session must own exactly one client address. The bridge can
automatically allocate the first free address or register a caller-selected one.
Duplicate addresses and duplicate session registrations are rejected.

## Packet direction

### Gateway TUN → client QUIC session

1. Validate the IPv4 datagram and its MTU.
2. Read its destination address.
3. Find the active session assigned that destination.
4. Wrap the datagram in an `IpPacket` Nexus frame with that session ID.
5. Enqueue the frame to that session's bounded QUIC-writer channel.

### Client QUIC session → gateway TUN

1. Require `MessageType::IpPacket`.
2. Require the frame session ID to match the authenticated session.
3. Validate IPv4 framing and MTU.
4. Require the packet source address to equal the address assigned to that session.
5. Only then may the caller inject the packet into TUN.

## Disconnect and resume safety

A route is registered against the logical session ID, not a QUIC connection ID.
The caller must retain the route across a successful transport resume. A route
must be removed only when the logical session is closed or expires. The
`unregister_session` operation is keyed by session ID so a stale handler cannot
remove another session's route.

## Scope and limitations

This release provides the multi-session routing primitive and its tests. It does
**not yet start a production QUIC listener, bind client IPs during the TLS/Nexus
handshake, run the TUN/QUIC forwarding tasks, configure Linux forwarding/NAT, or
provide a client implementation**. Those are the next integration steps. The
existing `nexus-gateway` remains a TUN diagnostic application in this release.
