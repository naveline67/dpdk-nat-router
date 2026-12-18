# Features to implement

Suggested order for a home router. [Section 8 of the design](SPEC.md#8-status)
tracks hardware validation and measurements. For changes to packet ownership,
keep ordinary TCP and UDP on the worker selected by RSS and verify
`rss_mismatch = 0`.

## First — address configuration and connectivity

- [x] Advertise IPv6 DNS servers on each LAN using RDNSS, including updates when provider DNS changes.
- [x] Run IPv6 duplicate address detection before using an automatically configured WAN address.
- [x] Probe a new WAN IPv4 lease with ARP and decline it if the address is already in use.
- [x] Match ICMPv6 errors that quote packets with extension headers so Path MTU Discovery works for those flows.
- [x] Handle IPv6 extension headers, fragments and protocols such as ESP between LAN networks under the same firewall rules as unfragmented traffic.
- [x] Show DHCP pool occupancy per network in Grafana and alert when a pool is nearly full.

## Next — firewall and live configuration

- [ ] Enforce a single rate limit across workers for a firewall rule.
- [ ] Add per-source rate limits with bounded memory and expiry.
- [ ] Persist live rule, forward and DMZ changes across restarts.
- [ ] Reload configuration atomically and keep the active configuration if validation fails.
- [ ] Let an administrator grant control socket access to a Unix group.
- [ ] Change timeouts, shaper rates and port mapping policy through `natrouter ctl`.
- [ ] Add and remove DHCP reservations and revoke leases through `natrouter ctl`. Lease listing already works.

## LAN services and discovery

- [ ] Resolve local hostnames from DHCP leases and reservations, and expire stale records.
- [ ] Relay mDNS and SSDP between explicitly selected LAN networks.
- [ ] Support static routes to subnets behind another LAN router.
- [ ] Configure DHCP options per host and provide a readable syntax for classless routes (option 121).
- [ ] Add DHCP relay support and handle requests from relays.
- [ ] Offer DHCPv6 addresses and DNS configuration to LAN clients.

## NAT and inbound connections

- [ ] Reassemble fragmented IPv4 echo requests to the router and fragmented ICMP errors with bounded storage and timeouts.
- [ ] Rewrite IPv4 identification values to prevent collisions when multiple LAN hosts send fragments to the same remote.
- [ ] Support several public IPv4 addresses per uplink.
- [ ] Preserve source port parity when allocating a public port where possible.
- [ ] Track DMZ sessions after proving both directions reach the same worker with the revised RSS keys.
- [ ] Support PCP MAP for IPv6 firewall openings with expiry.
- [ ] Add the PCP PEER operation.
- [ ] Integrate UPnP IGD with the control socket for clients that require it.

## Multiple uplinks and LAN ports

- [ ] Probe multiple destinations per uplink so one silent target cannot trigger failover.
- [ ] Move forwards and pinned mappings to the backup uplink and define their failback behavior.
- [ ] Select an uplink by destination network or transport port as well as LAN host.
- [ ] Support IPv6 across several uplinks. Choose between provider-specific LAN prefixes and prefix translation.
- [ ] Handle ports with different RSS redirection table sizes while preserving flow ownership.
- [ ] Choose a live LAN port for new flows and remember the return port for inter-LAN flows.
- [ ] Support IPv6 on a second LAN port sharing a subnet, including advertisements and return traffic.
- [ ] Add link aggregation with LACP for switches that support it.

## Features that depend on provider or hardware evidence

- [ ] Authenticate DHCP and DHCPv6 replies using a verified provider exchange to establish the required options.
- [ ] Support a provider-assigned WAN IPv6 address via DHCPv6 IA_NA or a delegated prefix when required.
- [ ] Support authenticated DHCP FORCERENEW and DHCPv6 Reconfigure where the provider supplies keys.
- [ ] Add rapid commit for providers that support it.
- [ ] Add NIC VLAN insertion only where measured transmit cost improves. Evaluate tag removal on ports shared by multiple uplinks.
- [ ] Add an optional idle wake latency limit and tune shaper wake-ups if measurements justify the power cost.
