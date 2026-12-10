# Nexus VPN v0.7.3 — IPv6 leak protection

## Purpose

The current Nexus data plane transports IPv4 only. Windows full-tunnel routes and DNS are configured for IPv4, while IPv6 packets are not transported through the Nexus Gateway. Without an additional control, Windows or applications may send IPv6 traffic directly through the physical uplink.

## Implementation

- Before installing the IPv4 full-tunnel routes, the client verifies that Windows Firewall is enabled for each active network profile.
- The client installs a temporary outbound Windows Firewall block rule in `PersistentStore`:
  - Name: `NexusVPN_v073_Block_Outgoing_IPv6`
  - Direction: `Outbound`
  - Action: `Block`
  - Remote address: `::/0`
  - Profile: `Any`
- The rule blocks outbound IPv6 while leaving IPv4, Wintun, IPv4 DNS, and the physical adapter bindings unchanged.
- The client removes the rule during normal disconnect and through the manager's `Drop` fallback on handled early-return/error paths.
- If an earlier process instance was forcibly terminated, a stale rule with this exact Nexus-owned name is removed before a new rule is installed.
- The client refuses to proceed if it cannot determine the active Windows network profile, if Windows Firewall is disabled for an active profile, or if rule installation fails.

## Important limitations

- This is IPv6 leak protection, not IPv6 tunneling. IPv6 connectivity is intentionally unavailable while connected.
- The rule is installed in `PersistentStore`. A forced process termination can leave the block active until the next Nexus connection replaces it or an administrator removes it manually. Because `PersistentStore` survives reboot, a stale rule can remain active after a restart.
- The rule blocks outbound IPv6 globally for the machine while active, including IPv6 LAN destinations. IPv4 connectivity is unaffected by this rule.
- Windows Firewall policy, endpoint security, or Group Policy may prevent local rule creation. In that case the client fails the connection setup rather than silently proceeding without protection.
- This does not prevent application-level DNS-over-HTTPS over IPv4, nor does it provide IPv6 DNS through the tunnel.

## Windows validation

Run the client as Administrator. While connected, inspect the rule:

```powershell
Get-NetFirewallRule -PolicyStore PersistentStore -Name 'NexusVPN_v073_Block_Outgoing_IPv6'
Get-NetFirewallAddressFilter -AssociatedNetFirewallRule (Get-NetFirewallRule -PolicyStore PersistentStore -Name 'NexusVPN_v073_Block_Outgoing_IPv6')
```

Verify IPv4 still uses the Gateway egress:

```powershell
curl.exe -4 --connect-timeout 10 https://ifconfig.me
ping 1.1.1.1
```

If the ISP/network provides IPv6, this should fail while connected:

```powershell
curl.exe -6 --connect-timeout 10 https://ifconfig.me
```

After normal disconnect, verify the temporary rule is gone:

```powershell
Get-NetFirewallRule -PolicyStore PersistentStore -Name 'NexusVPN_v073_Block_Outgoing_IPv6' -ErrorAction SilentlyContinue
```

If a forced termination leaves the rule behind, remove it manually from an elevated PowerShell session:

```powershell
Remove-NetFirewallRule -PolicyStore PersistentStore -Name 'NexusVPN_v073_Block_Outgoing_IPv6'
```
