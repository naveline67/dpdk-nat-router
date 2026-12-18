# dpdk-nat-router: specification

A router on DPDK, written in C++20: NAT for IPv4, and forwarding
behind a stateful firewall for IPv6. In its simplest form one port faces
the LAN and one faces the WAN; it takes up to 8 ports, with LAN networks
and up to 4 uplinks on any of them, the LAN hosts shared between the
uplinks by priority and weight, and a watch that moves them off a dead
one (section 3, "Several uplinks, and networks on any port"). Several
worker cores each own a private NAT table and a private IPv6
session table; an optional extra core shapes traffic. Port forwards, a DMZ
host and firewall rules are settings, from a configuration file or the
command line, and can be changed while the router runs through a control
socket; a LAN host may also ask the router for a public
port itself (NAT-PMP, PCP). Each port may
be on an 802.1Q VLAN, with a priority or two stacked tags, and the LAN port may
carry several networks, each on its own VLAN with its own subnet, routed
to each other when asked.

This document started from three design conversations (a single-core NAT
starter with ARP, a multi-core RSS design for endpoint-independent mapping on
an Intel X710, and a QoS/shaping design). Section 2 lists what was changed
from those conversations and why. Section 8 says what is built and tested
today and what is not. Section 9 covers running it: telemetry, the systemd
service, and the build for another machine.

## 1. Target machine

- DPDK 26.07 installed under `/usr/local` (`PKG_CONFIG_PATH=/usr/local/lib/pkgconfig`).
  This is the machine the router is developed on. A build for another
  machine is made separately (section 9, "The build for another machine").
- One Intel X710 10GBASE-T card with two ports: `0000:04:00.0` and `0000:04:00.1`.
  Both ports are on the same card. Since 2026-12-12 neither carries the
  workstation's own uplink (a USB adapter does). Check `ip route show default`
  before binding a port all the same: binding the uplink to DPDK cuts the
  machine off the network.

## 2. Amendments to the original design

| # | Original design | This specification | Reason |
|---|---|---|---|
| 1 | The NIC steers each packet to its owner by hashing only the source on the LAN port and only the destination on the WAN port, configured as two different RSS *input sets*. | Same goal, reached with two different RSS *keys* (section 3). The NIC keeps hashing the usual four fields; each key is zero wherever an unwanted field could influence the queue. | On the X710 the hash input set is written to card-wide registers (`I40E_GLQF_HASH_INSET`, through `i40e_check_write_global_reg`), so two ports of one card cannot have different input sets. The key and the redirection table are per port (`I40E_PFQF_HKEY`, `I40E_PFQF_HLUT`). |
| 2 | Software steering between cores as an optional fallback. | Kept, but only for what a NIC cannot place: ICMP, hairpinned packets, and ports without RSS (TAP devices in tests). TCP and UDP never use it on an RSS-capable NIC. | ICMP has no ports to hash, and a hairpinned packet's second owner is only known after the first translation. |
| 3 | Public port pools built by replaying the NIC hash for every port. | Same, using the WAN key: port `p` belongs to the worker that the WAN port will deliver `(public address, p)` to. | Follows from 1. The pools depend on the key and the table, so neither may change while mappings are live. |
| 4 | Hairpinning not covered. | LAN host to public address is translated twice, with a hand-off to the worker that owns the destination mapping. | Required by RFC 4787 (REQ-9); two LAN hosts that learned each other's public endpoint must be able to talk. |
| 5 | Mapping behaviour specified, filtering left open. | Two modes: address-and-port-dependent filtering (default) and endpoint-independent filtering (`--filtering eif`). Mapping is endpoint-independent in both. | Mapping and filtering are separate choices. The default does not let arbitrary Internet hosts reach a mapped port. |
| 6 | One table keyed by the full tuple or by the inside endpoint. | Two levels: a mapping per inside endpoint, and a session per remote endpoint under it. | TCP state and timers are per connection even when connections share one mapping. Filtering needs the remote endpoint; mapping must not include it. |
| 7 | Checksums recomputed from scratch on every packet. | Incremental update (RFC 1624). A UDP checksum of zero is left at zero. | Cost independent of packet size; no need for the whole packet to be in one buffer. |
| 8 | ARP: learn from any sender, answer only for the interface address, `std::unordered_map`, a request per dropped packet. | Learn only from senders inside the port's subnet; create an entry only when the frame is addressed to the router; also answer for the NAT address on the WAN side; shared table with lock-free readers; one request per second per target; entries refreshed while in use. | The original table could be poisoned by any host, did not answer for a NAT address different from the interface address, and was not safe with several workers. |
| 9 | Routing through `rte_lpm` / `rte_lpm6`. | Two connected subnets and one default gateway, decided by two comparisons. | A two-port NAT router has exactly these routes. LPM returns when static routes are needed. |
| 10 | Shaper: token bucket in front of a plain FIFO ring, using `rte_ring_peek()`; tokens refilled as `elapsed * rate / hz` with the clock reset every loop. | Token bucket in front of FQ-CoDel (RFC 8290). The bucket may go negative by one packet, so no peek is needed. The clock only advances by the time actually converted into tokens. | `rte_ring_peek()` does not exist. The refill loses the fraction of a byte earned per loop and the shaper starves at ordinary rates. A FIFO behind a rate limit adds as much delay as it has buffer; the point of shaping your own link is to keep latency low under load. |
| 11 | "Only one subscriber, me" read as one subscriber among many. | By default all forwarded traffic is shaped; `--shape-host` restricts shaping to one LAN host. | Covers both readings. |
| 12 | IPv6 forwarding with static next-hop MACs in the first version. | IPv6 added after IPv4, with neighbour discovery, router advertisements and a stateful firewall (sections 3 to 5). | Forwarding IPv6 without NDP only works in a lab with hand-set MACs, and a LAN whose hosts all have public addresses needs the filtering that NAT gave IPv4 as a side effect. |
| 13 | "IPv6 needs its own key ranges", one key per direction as for IPv4. | The key bits that IPv4 leaves free are solved so that both ports select the same queue for the two directions of an IPv6 flow (section 3). | An IPv6 flow is not translated: its state belongs to the flow, not to an endpoint. Steering by endpoint is impossible anyway: the bits IPv4 fixes in the WAN key make the WAN queue depend on the remote IPv6 address. |
| 14 | Port forwards and a DMZ host not covered; the natural way is a permanent mapping in the NAT table, with sessions. | A forward and the DMZ host are read-only rules, translated without any session (section 4). | The WAN port delivers public port P to the worker that owns P, the LAN port delivers the inside host's answers to the worker that owns that host's endpoint, and the two are different workers in general. A session would live on one of them and every packet of the other direction would cross cores. A rule that never changes can be read by both. |
| 15 | A port opened at the request of a LAN host (UPnP and the like) not covered; the natural way is a forward added while the router runs. | The host's own mapping, pinned on the worker that owns its inside endpoint, with a public port of that worker's pool (section 4, "Port mappings on request"). NAT-PMP and PCP, not UPnP IGD. | A forward added at run time means a rule table that changes under the workers, and a public port taken from the pool of another worker that may be using it. A pinned mapping is ordinary NAT state on one worker: both directions of its traffic arrive there by the NIC's hash, it has sessions, and nothing shared changes. The price is that the router chooses the public port. NAT-PMP and PCP leave that choice to the router; UPnP IGD's usual request names the port, and needs an HTTP server besides. |
| 16 | One LAN port and one WAN port. Several uplinks not covered; the usual way to share them is per connection, by a hash of the flow. | Up to 8 ports, each carrying LAN networks or uplinks, and up to 4 uplinks. The uplink is chosen per LAN host, from priorities, weights and rules, among the uplinks a watch finds alive (section 3, "Several uplinks, and networks on any port"). | A mapping is endpoint-independent on one public address: connections of one inside endpoint spread over two addresses would break what the mapping promises, and applications that open several connections (and the sites they log in to) expect one address. Per host, each mapping still lives on one worker and both its directions reach that worker by the NIC's hash, with one key per side as before. |
| 17 | One idle timeout for every UDP flow. | Two kinds of UDP flow are forgotten sooner: one seen in one direction only (30 s) and one to port 53 (10 s). Every other UDP flow keeps the 120 s (section 4). | A UDP flow holds a session and, through its mapping, one public port of one worker's pool for its whole idle time, and a pool cannot borrow from another worker's. Most short UDP flows are DNS queries, each from a new port: at 120 s a worker with 16 000 ports is out of them at 134 new ports per second. RFC 4787 allows a shorter timer for a well-known destination port (REQ-5a); for unanswered flows it does not (REQ-5 asks for two minutes), and the router follows what Linux does there (30 s until the first reply). Both are settings and can be turned off. |
| 18 | Every lcore polls all the time, as a DPDK program does: each worker and the shaper keep a core at 100 % with or without traffic. | A worker or the shaper that has had nothing to do for a while sleeps between two rounds of its loop, up to `idle-sleep` microseconds at a time (100 by default; 0 = never). Under traffic it polls as before (section 3, "Idle sleep"). | On a home line the router is idle most of the day, and five busy cores are heat and noise for nothing: on TAP devices each lcore went from 100 % to 2.4 % of a core. The price is a wait of one sleep at most for the first packet after a quiet moment. A plain timed sleep, not receive interrupts: a sleeping worker must also wake for the hand-off rings and its timers, and the shaper has no receive queue, so interrupts would need a wake-up signal between cores, which is state shared between workers. |
| 19 | The addresses of an uplink are settings: the WAN address, its gateway and the LAN's IPv6 prefix are fixed at start, and everything computed from them (who owns which public port, each worker's pools) is computed once. The MAC address is the card's. | An uplink may take its IPv4 address by DHCP, the LAN's IPv6 prefix by DHCPv6 prefix delegation and its IPv6 gateway from the provider's router advertisement, with clients built into the router; the MAC address of its port, the options these clients send and the 802.1p priority of their messages are settings (section 3, "Addresses from the provider"). | Without it the router cannot replace the box of a provider that gives addresses by DHCP, and some providers answer only to what looks like their box (its MAC address, its options, a priority on DHCP). A client outside the router is not possible: a port taken by DPDK has no kernel interface for `dhclient` to use. The price is settings that change while the workers run. They are written by one worker while the others wait between two rounds of their loop, so the packet path still reads them as plain fields; a changed public address ends every mapping on that uplink, as it does on any NAT. |
| 20 | A packet from the WAN is judged by where it goes: its source address is not looked at. A new mapping takes the public port at the head of its worker's queue, so the ports come in the order of the pool. A session is a session, whoever caused it: one table and one set of TCP states for all. | A WAN port does not hear a source address that is on the inside, the router's own, or no host's. The public port of a new mapping is chosen at random among the free ones. The sessions that packets from outside create take half of a worker's table at most, and a TCP connection opened from outside is kept 30 s until the outside has acknowledged the answer of the LAN host (section 4, "What the outside may not do"). | A review of the router as the gateway of a home, where anyone can send to the WAN port (2026-12-13). Three things cost the sender little and the LAN much: packets under made-up sources to an open mapping filled a worker's session table, and the LAN hosts then got no new flow; a public port could be told from the one before it, which is most of what a forged DNS answer or a forged reset needs; and a forward or the DMZ host passed on packets that claimed to come from the LAN or from the router. |
| 21 | The LAN networks do not reach each other. Routing them is one of two things: forwarding without state, which is easy and cannot tell who opened a flow, or sessions, which need both directions of a flow on one worker. | With `lan-routing on` they are routed, always with state, and no packet changes worker for it: each worker keeps the half of a flow that it receives, and the two workers of a flow tell each other with small notes over the hand-off ring that it exists, that the other end answers and that it is closing (section 3, "Between LAN networks"). | A rule that lets the main network open flows to the guests and not the reverse has to know who opened a flow. The LAN key steers by source address and port, so the two directions of a flow between two LAN hosts arrive on two workers, and one worker cannot be given both without passing every packet of one direction between cores: ordinary traffic on the hand-off rings, which the requirement of section 3 rules out. A note is a few bytes when a flow opens, when its state changes and every 5 s of traffic. |
| 22 | Forwards, the DMZ host and the rules are read at start and never change (amendment 14: "a rule that never changes can be read by both"). A forward added at run time was refused in amendment 15 for two reasons: a table that changes under the workers, and a public port taken from the pool of a worker that may be using it. | They change through a control socket (section 4, "Rules and forwards that change while the router runs"). The main lcore makes the new set beside the one in use; worker 0 puts it in place while every other worker waits between two rounds of its loop; each worker then takes the public ports of the forwards out of its pools and looks at its sessions again under the new rules. | A restart to change one rule ends every flow of the house and asks the provider for the addresses again. The way was already there since amendment 19: settings written by one worker while the others wait, read as plain fields on the packet path. The two reasons of amendment 15 are answered by it: nothing reads the table while it is exchanged, and a mapping that holds the public port of a new forward is ended on its own worker. A port a host asks for itself is still a pinned mapping, not a forward. |
| 23 | Wherever checking would cost state, the router believes what a packet says about itself. A reset or a FIN ends a TCP session, whoever sent it. The first fragment of a datagram is remembered before anything is known of its fate, in the one table. A NAT-PMP request is the host's because it carries the host's address. An answer to the router's own DHCP clients is the server's because it carries the identifier of the exchange. One LAN host may take all the sessions and public ports of a worker. The tables hash with CRC32. | Each is checked against something the sender cannot know or cannot choose: the sequence number the inside host waits for; a second part of the fragment table for the datagrams that were accepted; the nonce; the server that was asked, the address that was asked for, the link-local destination, and an identifier from a key of the kernel; a share per host (`host-share`); a hash under a key made at start (section 4, "What the outside may not do", "Fragments", "Port mappings on request"; section 3, "Addresses from the provider"). | The review of 2026-12-13 (section 8). None of these was a way into the LAN. Each was a way for someone who only sends packets, from outside or from one LAN host, to end or to starve what the others have. |
| 24 | Every LAN network is a link of its own with a subnet of its own: two LAN networks with the same subnet are refused. A LAN host has one gateway. | A LAN subnet may be on several ports of one link (the ports plugged into one switch), each port with an address of the router of its own: its hosts have a gateway per port, and what a host sends by one gateway is answered by the port of that gateway. A session remembers the port its host last used; without a session, the port on which the host last spoke to the router decides (section 3, "One subnet on several ports"). | The user's wish, 2026-12-13: two LAN ports of a card with four, and a machine that uses both. It does not touch the steering: every LAN port has the LAN key already, so an inside endpoint has the same owner whichever port its packets come in by, and the return path is chosen by the worker that owns the session, from the session. It is not link aggregation: the router answers by the port a flow came in by and shares nothing itself; which gateway a flow uses is the host's choice. |
| 25 | The router gives the LAN hosts no addresses: a home network is expected to have a DHCP server of its own, and the DNS servers of the provider's lease are not used (amendments 19 and 24 both say "the router has no DHCP server"). | A DHCP server for the LAN networks, built into the router (`lan-dhcp`). It runs on worker 0, off the packet path, like the clients of amendment 19; the requests of the hosts reach it over the ring those clients use; its leases are worker 0's own, and the main lcore gets a copy for a file and for the control socket (section 3, "A DHCP server for the LAN networks"). | The router is to take the place of a provider's box, and that box is the DHCP server of the house. A server on another machine works, but it is a second thing to keep running, and only the router knows two of the things the hosts should be told: both gateways of a subnet on two ports (amendment 24), and the DNS servers its own DHCP client was given. The price is one more exception on the hand-off ring: a few frames per host and half lease, at most 200 a second from each worker, never the traffic. |
| 26 | VLAN tags are the router's work at both edges: it takes them off a received frame and writes them on a sent one, and asks nothing of the NIC (section 3: "The router does not ask a NIC to do that", "Nothing is left to the NIC on transmission"). | The NIC removes the tag of the frames it receives on a port whose frames leave untagged, as those of an uplink on a VLAN do when the LAN has none (`vlan-strip`, `auto` by default; section 3, "VLAN tags and the NIC"). The tag of a sent frame stays the router's. | Measured on 2026-12-14. Removal by the NIC saves 39 instructions and 1.5 to 2 ns per packet from the uplink, 3 % of the worker's time for it, and on the X710 changes neither the driver's receive function nor the queue or the hash of a frame. It is a loss of 2.5 to 3.5 ns when the frame leaves with a tag, hence the condition. Insertion by the NIC saves the worker about 5 ns per packet and takes the X710 driver to its scalar transmit function, which costs 4.5 ns more per frame: nothing is left, so it is not built. |
| 27 | An lcore without packets sleeps between two rounds of its loop, by the clock. Receive interrupts were refused in amendment 18: "a sleeping worker must also wake for the hand-off rings and its timers, and the shaper has no receive queue, so interrupts would need a wake-up signal between cores, which is state shared between workers". | Where every port can raise an interrupt for a received frame, an lcore that has had nothing to do for `idle-sleep` microseconds waits until something comes: a frame on one of its queues, work another lcore left it (the lcores wake each other, each through an eventfd of its own), or 10 ms for its timers. The router finds out at start whether its ports can (`idle-interrupt auto`, the default) and sleeps by the clock as before where one cannot; under traffic an lcore polls as before (section 3, "Waiting for an interrupt"). | The user's wish, 2026-12-15: idling by interrupts, chosen by the router itself. The sleep by the clock wakes each lcore 9 500 times a second, which costs little processor time but keeps its core out of the deep idle states (C1E at best, measured); an lcore that waits comes back 100 times a second and its core is in C6 for 90 to 97 % of the time. The shared state amendment 18 would not have is one word per lcore, "about to wait": its owner writes it twice per wait, the others read it after they left it work, once per buffer of packets handed over and never per packet. Nothing of a NAT table is shared, the steering is not concerned, and the packet path costs what it did (`bench 3 instr`). The price is the wake-up of a core from a deeper sleep in front of the first packet after a quiet moment, and of one core after another where a packet crosses several lcores: measured, section 3. |
| 28 | The NAT tables, the IPv6 firewall's and the one of the flows between LAN networks were DPDK's `rte_hash`, there since the first version and never compared with anything. An uplink's watch believed any echo reply under the probe address; an ICMPv6 error that quoted a known flow went wherever its sender said; a neighbour entry took the hardware address of the last frame that named it. | A table of the router's own for the packet path (`src/tagtable.hpp`): it keeps no keys, the entries do. One fold per checksum, IPv6 prefixes compared as two words, the owner of an IPv6 flow taken from its session (section 3, "The packet path of a burst"). The echo request of the watch carries a number of 64 bits that its answer must bring back; an ICMPv6 error passes only to the host of the flow it quotes; an address that has a neighbour entry changes hands only when its holder, asked alone, stays silent for a second (section 5). The service can no longer write the kernel's settings nor open a device other than VFIO's (section 9). | A review of 2026-12-15, for speed and for security. A quarter of the instructions of a packet were inside `rte_hash`, most of them for a store of keys the router has no use for: each session and mapping holds its own key and the packet path compares there anyway. The three faults let someone outside end a healthy uplink with one packet a second, write to any LAN address through the IPv6 firewall, and take the gateway's traffic with one ARP frame. |
| 29 | The IPv6 firewall knows TCP, UDP and the echo of a LAN host, and drops the rest on purpose: packets with extension headers, fragments, other protocols, echo requests from outside. The uplink has an IPv6 address only when one is written in the configuration. A host's share (amendment 23) is for the NAT tables alone. A fragment that comes when the 128 places are full is the one dropped. | The firewall reads past extension headers to the protocol behind them, follows fragments as the IPv4 path does (the first one judged, the others behind it, nothing reassembled), keeps ESP and any other protocol as a flow of two addresses, and lets a rule open echo requests from outside (section 4, "IPv6: forwarding and firewall"). With `wan-ip6 auto` the uplink makes its address from the prefix its router advertises (section 3, "Addresses from the provider"). A LAN station has a share of the IPv6 table and of the table of flows between LAN networks; the oldest held fragment makes room for a new one. | What was left of items 3 and 11 of section 8 (2026-12-16). A router in the place of a provider's box meets all four: DNS answers in fragments, a VPN in ESP, hosts that are to answer a ping, and an uplink whose address is not known in advance. None of it is on the path of a packet without extension headers: such a packet is sorted out by one test of its next header, which was there already. |
| 30 | The December 15 review identified gaps in source validation, resource limits and packaging. | Check LAN errors and mapping requests against their endpoints, validate gateway advertisements, bound DHCP work and lease writes, key neighbour hashes, rotate the waiting queue and harden both builds. | Keep one station from acting for another or monopolising shared resources. See section 8, item 17. |

## 3. Threads and ownership

```
                 LAN port                          WAN port
      RSS key A: queue = f(src ip, src port)   RSS key B: queue = f(dst ip, dst port)
            RXq0 .. RXq(N-1)                  RXq0 .. RXq(N-1)
                 |                                  |
      worker 0 .. worker N-1   (one lcore each, own NAT table, own TXq on both ports)
                 |
                 +--> TX directly, or
                 +--> shaper ring --> shaper lcore --> TXq N
```

The drawing shows two ports. With more, every LAN port has key A and every
WAN port has key B, and each worker has its RX queue and its TX queue on
each of them.

Lcores: the number of workers N is fixed by `--workers` (default 4); it is
never derived from the lcore list, so enabling the shaper cannot change it.
The main lcore prints statistics, the next N lcores are the workers, and
the one after them is the shaper when shaping is enabled. The router
refuses to start with fewer lcores than that; further lcores stay idle.
A worker or the shaper without packets sleeps most of the time ("Idle
sleep" below); the main lcore sleeps between two looks at the links.

### Steering by the NIC

The NIC must deliver every TCP and UDP packet to the worker that owns its NAT
state, with no software step in between:

- outbound, all packets of one inside endpoint to one worker, whatever the
  destination (this is what endpoint-independent mapping needs);
- inbound, all packets to one public endpoint to the worker that created the
  mapping, whatever the sender.

RSS picks the queue as `table[hash & (size - 1)]`, with a Toeplitz hash over
(src ip, dst ip, src port, dst port). Toeplitz is linear: every input bit XORs
a 32-bit window of the key into the hash, and input bit `i` puts key bit `k`
at hash bit `i + 31 - k`. A key bit can therefore reach the low `b` bits
(`b` = log2 of the table size, 9 on the X710) only for input bits
`k - 31 .. k - 32 + b`. The keys are built from that rule:

| Port | Key bits that may be non-zero (b = 9) | Queue depends on |
|---|---|---|
| LAN | 23..54 and 95..102 | source address, source port |
| WAN | 63..86 and 111..126 | destination address, destination port |

The other hash bits still depend on all four fields; only the bits that
select the queue are constrained. The redirection table is filled in
contiguous blocks, because the low-order bits of addresses and ports (the
ones that differ between hosts and flows) end up in the high bits of the
index. Both ends of each usable key range are set to 1 so that every bit of
the steering fields takes part.

Consequences:

- A public port belongs to the worker the WAN port delivers it to. Each
  worker's pool is computed at start from the WAN key; with 4 workers each
  gets a quarter of the ports within 5 %.
- Only the key and the table are programmed, and the key is read back at
  start. Nothing card-wide is modified, with one exception: the type of
  the outer tag when a network has stacked tags (VLANs, below).
- The key, the table and the number of workers must not change while
  mappings exist.
- The workers run the same arithmetic. A packet that is not on its owner's
  queue is passed over a single-producer/single-consumer ring (dropped and
  counted if the ring is full; a worker never waits). On an RSS NIC this
  happens for: ICMP echo replies (the NIC has only the addresses to hash, so
  all of them arrive on one queue), ICMP errors, hairpinned packets, and
  the request of a host for a port mapping (section 4), which the NIC puts
  on the queue of the endpoint it was sent from, not of the one it is about.
  Outbound ICMP echo needs no hand-off: its owner is defined as the queue
  the NIC picks from the addresses alone.
- `rss_mismatch` counts TCP/UDP packets whose NIC hash would select another
  queue than the software model. It must stay at 0; anything else means the
  NIC does not hash as assumed.
- A port forward and the DMZ host need no hand-off either, although their
  two directions arrive on two different workers: neither worker keeps
  state for them (amendment 14). The steering table therefore lists the
  owner of all 65536 public ports, not only those of the NAT pool.

What is verified:

- The arithmetic, against DPDK's reference `rte_softrss`, for table sizes of
  64, 128 and 512 entries and 2 to 16 workers (unit tests).
- The whole path with a simulated NIC: 1280 flows, several remotes each,
  replies and packets from strangers, zero hand-offs (unit tests).
- Forwards and the DMZ host with the same simulated NIC and 4 workers:
  inbound packets and their answers, TCP and UDP, zero hand-offs and
  `rss_mismatch` 0; all inbound packets of one public port on one worker and
  all answers of one inside endpoint on one worker (unit tests).
- The X710's behaviour, on the live port under the kernel driver and without
  changing it: `tests/nic-rss-check.py` predicted the RX queue of 18 UDP
  flows from the key and table reported by `ethtool -x`; all 18 arrived on
  the predicted queue. So this card hashes as the model says: standard
  Toeplitz, 52-byte key, four-field input, low 9 bits into a 512-entry table.

- The steering on the X710 itself, through DPDK: `build/hw-steer-test`
  programs both ports as the router does (LAN key on port 0, WAN key on
  port 1), switches them to internal loopback and sends UDP, TCP and ICMP
  frames, each endpoint talking to 8 random peers. With 3, 4 and 8 workers
  every frame arrived on the predicted queue, the hash reported by the NIC
  equalled the model, and no endpoint was ever split over two queues
  (24,000 frames in the 4-worker run).

- The router itself on real traffic (2026-12-12, `tests/live-wan-test.sh`):
  X710 port 1 as the WAN port on a home network at 1 Gbit/s, a TAP device
  and a network namespace as the LAN side, 4 workers. Ping, DNS, 60 UDP
  sockets with three remotes each, and 8 parallel HTTPS downloads (200 MB
  in 1.8 s, 876 to 899 Mbit/s, against 883 Mbit/s measured without the
  router). `rss_mismatch` stayed at 0 in every run, and the only hand-offs
  from the WAN port were the 3 to 8 ICMP echo replies.

Not verified yet: both physical ports at once (the LAN side above was
virtual), and throughput above 1 Gbit/s (section 8).

### Steering IPv6

IPv6 packets are not translated, so there is no public endpoint to own.
What a worker owns is a flow (the firewall session, section 4), and the NIC
must deliver both directions of a flow to it.

Each port has one RSS key for IPv4 and IPv6 alike, and its first 127 bits
are fixed by the IPv4 rules above. On an IPv6 packet those same bits bring
parts of the source address into the queue index: on the LAN port bits of
the inside host, on the WAN port bits of the remote host. An IPv6 queue
that depends on one endpoint only is therefore not available on the WAN
port. A queue that is the same for both directions is:

- An IPv6 tuple is 288 bits (source address, destination address, source
  port, destination port). Input bit `i` contributes key bit `i + 31 - h` to
  hash bit `h`.
- "The LAN port's queue for a packet equals the WAN port's queue for the
  same packet with source and destination exchanged" is then a list of
  equalities between bits of the two keys: LAN key bit `i + 31 - h` equals
  WAN key bit `mirror(i) + 31 - h`, for every input bit and every low hash
  bit.
- The equalities tie the key bits into groups. A group that reaches into
  the first 127 bits takes the value IPv4 fixed there; no group contains two
  such bits, so there is never a conflict. Every other group gets a
  pseudo-random value, so all address and port bits take part.
- Key bits from 127 on cannot bring any IPv4 field into the low hash bits
  (an IPv4 tuple ends at input bit 95), so IPv4 steering is unchanged.

Consequences:

- `owner6(inside address, remote address, inside port, remote port)` is the
  owner of an IPv6 flow. Flows of one host spread over the workers by remote
  address and by port.
- ICMPv6 has no ports; the NIC hashes the addresses only, and the equalities
  hold for that shorter tuple as well. Echo requests and replies need no
  hand-off in either direction (IPv4 echo replies do).
- ICMPv6 errors are hashed on the address of the router that sent them and
  are handed to the owner of the quoted flow.
- The construction needs the same redirection table size on both ports.
  With two different NICs only the LAN port follows `owner6`; packets from
  the WAN port then use the hand-off ring.
- With the firewall off there is no state and no owner: whichever worker
  receives a packet forwards it.

What is verified for IPv6:

- The arithmetic: for 20,000 random flows per configuration, 2 to 16
  workers, key lengths of 52 and 40 bytes, the LAN queue, the WAN queue of
  the mirrored packet and `owner6` are equal, with and without ports; one
  host's source ports, the hosts of a LAN and the servers one host talks to
  each spread evenly over the workers; and all IPv4 checks still pass on
  the same keys (unit tests).
- The whole path with a simulated NIC: 1280 flows and their answers, echo
  both ways, zero hand-offs, `rss_mismatch` 0 (unit tests).

- The X710 itself, in loopback (`build/hw-steer-test`, 2026-12-12, 4
  workers, 500 endpoints): UDP, TCP and ICMPv6 echo over IPv6 on both
  ports, every frame that came back on the queue of `owner6` with the
  predicted hash (port 0: 12,000 of 12,000; port 1: 11,976, the others did
  not come back before the test moved on, section 8). So the card hashes
  IPv6 the standard way, Toeplitz over the 36-byte tuple.

Not verified yet: IPv6 through the router on the X710 (no live traffic).

Nothing in a NAT table or in an IPv6 session table is shared. The only
shared state is the two neighbour tables (seqlock, written on ARP and
neighbour discovery traffic only). A packet that waits for a neighbour to
be resolved waits on the worker that owns its flow (section 5).

### VLANs and LAN networks

A *network* is what the router has on one link: a subnet with the router's
address in it, optionally an IPv6 prefix, and the tags its frames carry.
An uplink is one network. The LAN side has one or several: on the LAN
port each on its own VLAN, or on other ports ("Several uplinks, and
networks on any port", below).

```
--wan-vlan VLAN      --lan-vlan VLAN      --lan-net VLAN=ADDR/LEN[,ADDR6/LEN] [port=P] [name=NAME]
VLAN = [OUTER.]ID[:PRIO|:dscp]            --lan-net untagged=ADDR/LEN[,ADDR6/LEN] port=P [name=NAME]
--lan-routing on|off
```

- `--lan-vlan` and `--wan-vlan` tag the networks of `--lan-ip` and
  `--wan-ip`. Without them those networks use untagged frames.
- `--lan-net` adds a LAN network (up to 16 in all):
  `--lan-net 20=192.168.20.1/24,fd00:20::1/64`. On the port of `--lan-port`
  it is always on a VLAN; `port=P` puts it on another port, where it may
  also be `untagged`.
- `ID` is the VLAN, 1 to 4094. `PRIO`, 0 to 7, is the priority written in
  the tags of every frame sent on that network (default 0). `dscp` in its
  place takes the priority of each frame from its packet ("Priority from
  DSCP", below).
- A LAN network has a name, for the rules that name a network (section 4,
  "Firewall rules") and for the messages: `name=NAME`, or else `lan` for
  the network of `--lan-ip`, `vlan20` (`vlan7-40` with two tags) for one
  on a VLAN, `lan2`, `lan3`... for an untagged one on another port. Two
  networks with one name are refused.
- `OUTER.ID` is two stacked tags, e.g. `--wan-vlan 100.832:6`: VLAN 100
  outside, VLAN 832 inside, priority 6 in both. The inner tag has
  EtherType 0x8100. The outer one has 0x88a8, or 0x8100 with
  `--outer-tpid 8100`; this is one setting for the whole router.
- Refused at start: two networks with the same tags on one port, networks
  whose subnets or prefixes overlap (LAN with LAN, LAN with an uplink;
  two uplinks may have the same subnet, as two access boxes of the same
  make do).

Reception:

- The tags are the first thing looked at. A frame belongs to the network
  of its port that uses exactly its tags: the same number of tags, the
  same VLANs in the same order, the outer tag of a pair with the
  configured type. An untagged network also takes priority-tagged frames
  (one tag, VLAN 0). Priority bits are ignored.
- A frame that matches no network is dropped and counted as `wrong_vlan`.
  A frame with more tags than its network has (three, or a 0x88a8 tag when
  the outer type is 0x8100) is dropped as `not_ip`.
- A tag the NIC removed itself and reported beside the frame counts as the
  first tag. The router asks the NIC for that where it is a gain ("VLAN
  tags and the NIC", below).

Several networks on the LAN port:

- Each has its own router address, answers ARP and neighbour
  solicitations for it on its own VLAN only, and learns neighbours only
  from senders inside its own subnet or prefix.
- A source address is accepted only on the VLAN of its subnet (`spoof`
  otherwise). This is what keeps a host of one VLAN from posing as a host
  of another.
- All of them go out through the same NAT, the same public address and
  the same port pools. Inbound packets, forwards and the DMZ host reach a
  host on whichever network its address belongs to.
- **They are not routed to each other unless `--lan-routing on` says so**
  ("Between LAN networks", below). Without it a packet from one LAN
  network to an address of another is dropped (`not_for_us`), IPv4 and
  IPv6, and the public address is the one way across: a host reaches a
  forward, the DMZ host or (with `eif`) a mapping of another network
  through it, like a host outside would.
- A ping to any LAN address of the router is answered on the network it
  came from. Time Exceeded comes from the router's address on the sender's
  network.
- IPv6: a network with a prefix gets its own router advertisements, on its
  VLAN, with its prefix. A network without one gets none and its IPv6
  packets are dropped. The link-local address of the LAN port is the same
  on all of them. IPv6 is on as soon as one LAN network has a prefix.
- Forwards and the DMZ host name hosts by address. A firewall rule may
  name a network instead (`from net guests`).

How it is built:

- Tags exist at the two edges only. `Worker::untag` takes them off as the
  first step on a received frame; `Shared::tag` writes them as the last
  step, in the worker, just before the frame is transmitted or handed to
  the shaper. Everything between sees plain Ethernet frames, so NAT, IPv6
  and the hand-off rings are the same code with and without VLANs.
- Between the two edges the frame carries the index of its LAN network in
  `m->vlan_tci`: the network it arrived on, then, once the next hop is
  known, the network it leaves on (the one whose subnet holds the next
  hop). A frame handed to another worker keeps it.
- Steering: tags are not part of what RSS hashes. Keys, redirection
  tables, port pools and the owner of every packet are the same with any
  tags, and the LAN port's queue depends on the source address and port
  whatever network the host is on.
- Frame size: a 1500-byte packet makes a 1518-byte frame with one tag and
  a 1522-byte one with two (FCS not counted). The MTU is not reduced by
  the tags: 1500, or what `lan-mtu` says on the LAN.
- Stacked tags and the X710. In its normal mode the card finds no IP
  header behind two tags and computes no RSS hash: every frame arrives on
  queue 0 (measured, both outer types). In double-VLAN mode
  (`RTE_ETH_RX_OFFLOAD_VLAN_EXTEND`) with the outer type declared, it
  hashes the packet as usual. The router therefore puts a port in that
  mode when one of its networks has stacked tags, and says so at start.
  On the X710 the outer type is written to the switch configuration, which
  belongs to the whole card: this is the one card-wide setting the router
  touches, and only with stacked tags. A NIC without that mode gets a
  warning at start.

What is verified:

- Unit tests on the real worker code: NAT both ways with one tag, with a
  tag on the WAN only, with priorities, with stacked tags of both outer
  types; three LAN networks (untagged, single tag, stacked) with NAT, ARP,
  pings, Time Exceeded, forwards, the DMZ host, hairpin from one network
  to another, IPv6 forwarding, neighbour discovery and one advertisement
  per prefix; refusal of every wrong combination of tags, of a source on
  the wrong VLAN and of traffic between LAN networks; hand-off between
  four workers keeping the network; with the simulated NIC, tagged flows
  with zero hand-offs and `rss_mismatch` 0.
- End to end through TAP devices, the hosts being kernel VLAN interfaces:
  LAN on VLAN 10 and WAN on VLAN 832; then three LAN networks in three
  namespaces (VLAN 10, VLAN 20, VLAN 30 inside 802.1ad VLAN 7) with the
  WAN behind VLAN 832 inside 802.1ad VLAN 100: ping and a 20 MB download
  from each, IPv6 addresses from each network's own advertisement, no
  path from one LAN network to another, and the types, priorities and
  VLANs of the tags read on the wire from the bare taps; then a tag on the
  WAN only with the shaper, download and upload at the configured rate.
- On the X710, `build/hw-steer-test` in loopback (2026-12-12), 4 workers:
  - one tag (VLAN 832), 500 endpoints: every frame that came back was on
    the predicted queue with the predicted hash, on both ports, IPv4 and
    IPv6 (port 0: 24,000 of 24,000; port 1: 23,976, see the open point in
    section 8 for the 24 others). The card leaves the tag in the frame.
  - two tags (0x88a8 VLAN 100, then VLAN 832) in double-VLAN mode, 100
    endpoints: the same, 4,800 of 4,800 on port 0 and 4,792 on port 1.
  - port 0, without promiscuous mode: frames to its own address come back
    200 of 200, untagged, with one tag and with two, at 64 bytes and at
    full size (1518 and 1522 bytes with the tags).

Not verified:

- The router itself on the X710 with any VLAN: only the card's behaviour
  was tested, with the test program.
- Double-VLAN mode with outer type 0x8100.
- A port in double-VLAN mode receiving single-tagged or untagged frames,
  which is what a LAN port with a stacked network beside others does.
  Whether the card still hashes those as the model says is unknown.
- Reception without promiscuous mode on port 1 (the untagged control
  frames did not all come back either).

Not built: more than two tags; tag insertion or filtering by the NIC
(removal is: "VLAN tags and the NIC", below, which also says why
insertion is not); forwards that name a network instead of addresses.

#### VLAN tags and the NIC

A NIC can take the tag off a received frame and write the tag of a sent
one. Both were measured on 2026-12-14, the worker's code with
`build/bench` and the card with its driver by `build/hw-steer-test ...
cost` on the X710. Removal is used, where it is a gain. Insertion is not
built: on this card it gains nothing.

**Removal** (`RTE_ETH_RX_OFFLOAD_VLAN_STRIP`). The NIC leaves the VLAN
beside the frame, where `Worker::untag` reads it as it always could; the
rest of the router sees no difference. Which ports ask for it is
`Config::nic_strip`, from the setting `vlan-strip auto|on|off`:

- Never: a port without a VLAN; a port with stacked tags (it is in
  double-VLAN mode, where the driver has other receive functions and
  removes another tag); a port that several uplinks share (the look-ahead
  tells them apart by the tag it finds in the frame, and reading the VLAN
  beside the frame there as well cost two instructions per packet in
  every configuration, with one uplink too).
- `auto` (the default): a port whose tagged frames leave untagged. That
  is: no network of the other side has a VLAN and, for a LAN port,
  `lan-routing` is off. An uplink on VLAN 832 with an untagged LAN, which
  is the Orange line, is the case it is made for.
- `on`: every port the first list leaves. `off`: none.
- A NIC that cannot do it is not asked, and the start says so.

Why the condition: a frame whose tag the router removes itself keeps the
4 bytes of the tag free in front of it, in a cache line the processor
already holds, and a tag written there on the way out costs little.
Without them the tag on the way out is written into the buffer's
headroom, a cache line nothing has touched (a received frame begins at
the start of a line), and that costs more than the removal saved. For
the same reason a frame that comes in untagged and leaves tagged, as
every packet from the LAN to an uplink on a VLAN does, pays for that
line whatever the NIC removes: 5.5 ns in the first column below.

`build/bench 3 huge`, 960,000 flows, nanoseconds per packet (two runs)
and, from `build/bench 3 instr`, instructions per packet. The driver is
not in these numbers.

| Tags | IPv4 out | IPv4 in | IPv6 out | IPv6 in |
|---|---|---|---|---|
| none | 57.6, 57.7 / 1219.3 | 48.3, 48.5 / 968.9 | 65.4, 65.7 / 1255.0 | 64.1, 64.5 / 1226.0 |
| uplink on VLAN 832 (`vlan`), removed by the router | 63.2, 63.8 / 1269.7 | 49.4, 49.8 / 1006.9 | 72.1, 72.2 / 1305.3 | 66.2, 66.7 / 1264.0 |
| the same, removed by the NIC (`strip`) | 63.9, 64.1 / 1269.7 | 48.0, 48.3 / 967.9 | 72.0, 72.4 / 1305.3 | 64.2, 64.7 / 1225.0 |
| LAN on VLAN 10 as well (`lanvlan`), removed by the router | 60.5, 60.5 / 1307.7 | 51.3, 51.4 / 1056.3 | 69.6, 69.7 / 1343.3 | 68.3, 69.0 / 1313.3 |
| the same, removed by the NIC (`lanvlan strip`) | 63.7, 63.8 / 1268.7 | 54.4, 54.8 / 1017.3 | 72.3, 72.5 / 1304.3 | 71.2, 71.7 / 1274.3 |

- Uplink tagged, LAN not: a packet from the uplink costs 39 instructions
  and 1.5 to 2 ns less with removal by the NIC, 3 % of the worker's time
  for it, and then costs what it costs with no VLAN at all. The other
  direction does not change.
- Both sides tagged: 39 instructions less and 2.5 to 3.5 ns more, in
  both directions. Hence the condition; `vlan-strip on` there is a loss.

On the X710 (port 0 alone, in loopback, 4 queues, hugepages; port 1
carried the workstation's connections that day and was left to the
kernel, which `hw-steer-test` allows since then):

- With removal asked, the driver keeps its receive function ("Vector
  AVX2", as without).
- Steering does not see it: VLAN 832, 100 endpoints, once with the LAN
  key and once with the WAN key (`swap`), 4,800 frames each: every frame
  on the predicted queue with the predicted hash, IPv4 and IPv6, the tag
  reported beside the frame on every one, VLAN and priority as sent.
  Without promiscuous mode, frames to the port's own address come back
  200 of 200 at 64 and at 1518 bytes.
- The router itself, port 0 as an uplink on VLAN 832 and a TAP device as
  LAN: the start line reads `WAN port 0: VLAN tag of received frames
  removed by the NIC, receive path "Vector AVX2"`, and the untagged
  broadcasts of the home network are received and counted as `wrong_vlan`
  as they are with `vlan-strip off` (6 and 6). No tagged frame went
  through the router there: the home switch does not carry VLAN 832
  between its ports (a ping from a VLAN interface on the workstation's
  uplink found no neighbour).

**Insertion** (`RTE_ETH_TX_OFFLOAD_VLAN_INSERT`) is not built. Tried in
the worker (the VLAN in the buffer's fields in the place of the tag in
the frame), it saved 20 instructions and 4.6 to 5 ns per packet towards
the uplink, the cost of the cache line above. But the i40e driver has no
vector transmit function with any offload but the bulk freeing
(`I40E_TX_VECTOR_OFFLOADS`), and its scalar one costs as much as was
saved. `hw-steer-test ... cost` forwards frames that go round through
the port in loopback, on one core, in bursts of 32: receive call, the
tag off, new addresses, the tag on, transmit call. Nanoseconds per
frame, the median of 11 windows of 200 ms, two or three runs:

| Frames | Removed by | Written by | Transmit function | ns per frame |
|---|---|---|---|---|
| no tag | | | Vector AVX2 | 5.1, 5.1 |
| no tag, insertion asked for and not used | | | Scalar | 9.6, 9.7 |
| VLAN 832 | the test | the test | Vector AVX2 | 9.4 to 9.6 |
| VLAN 832 | the NIC | the test | Vector AVX2 | 10.9 to 11.4 |
| VLAN 832 | the test | the NIC | Scalar | 12.3, 12.3, 12.3 |
| VLAN 832 | the NIC | the NIC | Scalar | 10.7, 10.7, 10.8 |

- The scalar transmit function costs 4.5 ns more per frame than the
  vector one (the first two lines), for every frame the port sends,
  tagged or not. That is what insertion saves the worker, so nothing is
  left, and a port that also sends untagged frames would lose 4.5 ns on
  each.
- The loop is not the router: it writes the tag right after the
  addresses, which the router does a burst later, and a frame that comes
  back tagged has room in front that a frame from an untagged LAN has
  not. The third and fourth lines show the cache line of the condition
  above once more (removal by the NIC and a tag written by software:
  slower than both by software); the last two show what removal by
  software costs with the same functions on both sides, 1.6 ns.
- On a card whose driver keeps a vector transmit function with insertion
  the 5 ns would be a gain. `hw-steer-test -- 4 100 0 cost`, `... 0
  insert cost` and `... 832 strip insert cost` tell for a card; the
  transmit function chosen is printed at the top of each run.

#### Priority from DSCP

`--lan-vlan 10:dscp`, `--wan-vlan 832:dscp`, `--lan-net 20:dscp=...`: the
priority in the tags of a frame sent on that network is the class
selector of its packet, the three high bits of the DSCP field (IPv4: the
TOS byte; IPv6: the traffic class). DSCP 46 (EF) gives priority 5, DSCP
0 gives 0. With two tags both carry it.

- It is read where the tag is written (`Shared::tag`, `dscp_prio`), from
  the packet as it leaves: the router does not change DSCP, so this is
  the field as the sender wrote it. A frame that is not IP (ARP) gets 0.
- A frame of the router's own that has a priority of its own (the DHCP
  messages of an uplink, `wan-dhcp-prio`) keeps it.
- Nothing else uses the priority: the shaper does not look at DSCP, and
  the priority of a received frame is ignored as before.
- Whose word it is: on a LAN network, the LAN host's for what goes
  between LAN networks and the Internet's for what comes in; on an
  uplink, the LAN host's. A provider that polices by priority sees what
  any LAN host chose to write. A fixed priority is the setting for an
  uplink where that matters.

Verified, on TAP devices (`tests/e2e-lan.sh`, the tag read on the bare
tap): to VLAN 20, an IPv4 packet with DSCP 46 priority 5, one without
priority 0, an IPv6 packet with DSCP 26 priority 3, and an answer from
the far host with DSCP 46 priority 5; on an uplink on VLAN 832, 5 and 0.
Unit tests: every class, both families, two tags, a frame that is not IP,
a frame with its own priority, the fixed priority untouched. Not
verified: on the X710, where no VLAN tag has gone through the router at
all.

### Between LAN networks

```
--lan-routing on       --fw "lan allow|deny ... [from net NAME] [to net NAME] ..."
```

Off by default: each LAN network reaches the Internet and nothing else,
as before. With `lan-routing on` a host of one LAN network reaches the
hosts of the others, IPv4 and IPv6, through the router: nothing is
translated, the hop limit goes down by one. The `lan` rules (section 4,
"Firewall rules") say who may open a flow to whom; without any, every
host may open a flow to every other.

What is carried, and what is not:

- TCP, UDP and echo (ping), each as a flow with the states and idle
  timeouts of the NAT. The answers of a flow pass whatever the rules say
  about their direction: a rule judges who opens.
- ICMP errors (IPv4: unreachable, time exceeded, parameter problem;
  IPv6: types 1 to 4) when the packet they quote belongs to a flow that
  exists, and the error goes to the host that sent that packet. They
  never open or refresh a flow.
- IPv4 fragments: the first fragment is judged like a whole packet, the
  later ones follow it as they do through the NAT (section 4,
  "Fragments").
- IPv6 uses the same bounded header walk and fragment table as the
  uplink firewall. The LAN rules judge the first fragment after pending
  flow notes have been read. Later fragments follow the accepted first
  one to the destination LAN. ESP and other protocols use the two
  addresses and protocol number. Multicast and broadcast stay on their network.
- An address of the router on another network is the router: a ping to
  it is answered, nothing is forwarded. The network and broadcast
  addresses of another network are dropped (`not_for_us`).
- A host still cannot use an address of another network than its own
  (`spoof`), and the Time Exceeded for a packet that ends at the router
  comes from the router's address on the sender's network.
- Nothing between LAN networks goes through the shaper: it limits the
  line to the provider, and this traffic never leaves the house.
- A packet for a host that is on the sender's own network is not
  forwarded (`not_for_us`): the router sends no redirects.

How it is built (`src/lan.cpp`):

- The two directions of a flow between hosts A and B arrive on two
  workers in general: the LAN key steers a packet by its source address
  and port (steering, above), so A's packets go to the worker of A's
  endpoint and B's to the worker of B's. No packet is passed between
  them for that (amendment 21).
- Each worker has one more session table, of the kind the IPv6 firewall
  uses (`Fw6`, IPv4 addresses kept as `::ffff:a.b.c.d`), and keeps in it
  the *half* of a flow that it receives: "inside" is the host whose
  packets come to this worker, "remote" the host they go to. A flow is
  two halves, one on each of two workers, or both on one worker when the
  hash says so. The statistics count halves.
- A worker that opens a half sends a *note* to the worker of the other
  half: a few bytes in a buffer over the hand-off ring (EtherType 0x88B5,
  never sent on a wire), with the flow and the TCP flags of the packet.
  The worker that gets it opens its own half, marked as opened by the
  other end, or brings the state of its half up to date. Notes follow
  when the state of a half changes (the other end answered, a FIN, a
  reset) and every 5 s while packets go by, so the two halves expire
  together and a TCP connection closes on both. A note is counted in
  `lan_note`, not in `handoff`.
- A packet that finds no half is not judged at once. The note that
  would open its half may be in the ring while the packet itself is in
  the burst of the port, which is read first. The packet is kept (64 per
  worker and round at most) until the rings have been read at the end of
  the same round, and only when there is still no half is it the first
  packet of a new flow, for the `lan` rules to judge. The note of a flow
  is put in the ring before the packet that opened it is sent, so an
  answer cannot overtake it.
- A note that would open a half is judged again by the worker that gets
  it, under the rules of that moment. Without that, a note on its way
  while the rules change could open again what the new rules had just
  ended.
- An ICMP error names its flow by the packet it quotes; the half that
  the answers of that flow come to is on the worker of the quoted
  packet's destination, so an error received by another worker is handed
  to it (`handoff`, `icmp_err`). This is the one kind of traffic between
  LAN networks that crosses cores, like ICMP errors through the NAT.
- An error is forwarded only when that half exists, and it is kept as a
  packet without a half is, until the rings have been read at the end of
  the round, before it is dropped (`filtered`): the "port unreachable"
  that a host answers the first datagram of a flow with is about the
  very half the note makes. Until 2026-12-15 such an error was dropped
  at once, and whether it got through was a race between the note and
  the error, on the worker's own port or in the ring of a third worker
  that is read before the ring the note is in. Counted that day on TAP
  devices, 300 datagrams to a closed port of another network, 20 ms
  apart: with workers that poll all 300 errors came back; with the
  sleep by the clock 265; with workers that wait for an interrupt, which
  the note and the error wake at the same moment, 95. With the rule, 300
  in each of the three. `test_lan_rules` has the four cases (IPv4 and
  IPv6, on the port and through a third worker) and fails in each
  without it; `tests/e2e-lan.sh` sends 40 such datagrams over each
  family.
- Routing is on or off for the whole router; the table exists on each
  worker only when it is on, and the packet path to and from the
  Internet does not look at it.

What it costs, and its limits:

- A flow takes an entry on each of two workers, in tables of
  `--max-sessions` entries each, apart from the NAT's and the IPv6
  firewall's. A worker whose table is full drops the new flow
  (`no_session`).
- The flows are followed even when there is no `lan` rule at all: the
  rules may come later through the control socket, and must then find
  who opened what.
- Only TCP says in a packet who opens. A TCP packet that is not a SYN
  and has no half (the router restarted, or the rules ended the
  connection) passes only where the rules let either end open towards
  the other, and the same holds for a note about such a packet; a SYN
  with an ACK is such a packet too. So between two networks without a
  one-way rule a connection survives a restart of the router, as it does
  through the NAT, and under a one-way rule it does not: a connection
  that a change of the rules ended is not back with the next packet of
  the end that may still open. Refused packets of that kind are counted
  in `lan` among the firewall drops, and not reported by `log`.
- UDP and echo have no such word. After a change of the rules that
  forbids A to open towards B, a flow A had opened is ended on both
  workers, and A's packets are refused; but a packet of B on the same
  ports, coming after, is the first packet of a flow of B's when B may
  open towards A, and A's packets then pass as its answers.
- A first fragment is judged at once, not kept for the end of the round:
  the first fragment of an answer that overtakes its note is judged as a
  new flow, and dropped when the rules do not let that side open.
- The same for what goes beyond the 64 packets kept in a round: only
  packets without a half are kept, so first packets, and the 65th of one
  worker in one round is judged without waiting for the notes.

Verified:

- Unit tests (the real worker code, a simulated NIC with the LAN key, 4
  workers): flows of each kind in both families with the two halves on
  two workers and on one; no hand-off for TCP and UDP; an answer in the
  same burst as the note; TCP closing on both halves; the idle timeouts;
  rules that let one side open and not the other; TCP packets from the
  middle of a connection with and without a one-way rule; ICMP errors
  for a flow and for none; fragments; what is not carried; the spoof
  check; routing off.
- `tests/e2e-lan.sh`, three LAN networks in three namespaces on one TAP
  device (one untagged, VLAN 20, VLAN 30), kernel stacks as hosts: ping
  both ways in both families, a flood of 2000 pings without a loss,
  20 MB over TCP in IPv4 and IPv6 with the file compared, 40 downloads
  at once, UDP, a 4000-byte datagram in fragments both ways, Time
  Exceeded from the router, port unreachable from a closed port of the
  other network, and two `lan` rules: the guests open nothing towards
  the main network while it downloads 20 MB from them, and one port
  closed in one direction. With `lan-routing off` the same hosts do not
  reach each other.
- That test shows the behaviour, not the steering. On a TAP device the
  kernel chooses the queue of a packet, and sends a flow to the queue
  the router last wrote that flow's packets from; with both ends of a
  flow behind one TAP device that is one worker or the other in turn, so
  about four packets in ten changed worker there (`handoff` 320,789 of
  853,622 received). That TCP and UDP between LAN networks need no
  hand-off on a card that hashes as the keys say is shown by the unit
  tests only, on the simulated NIC.

Not verified: anything on the X710 (it needs two LAN networks, so VLAN
tags through the router on the card, which have never been tried: "Not
verified" under "VLANs and LAN networks"); LAN networks on two ports of
a card; speed (the benchmark has no flow between LAN networks); hosts
that are separate machines.

Not built: routing only between some of the networks (the rules do
that); static routes to networks behind a LAN host; redirects; multicast between networks (mDNS, SSDP:
a printer or a television on another network is not found by name).

### Several uplinks, and networks on any port

```
--uplink "NAME port=P ip=ADDR/LEN gw=ADDR [priority=N] [weight=N] [probe=ADDR]
               [vlan=VLAN] [nat=ADDR] [up=MBIT] [down=MBIT] [ip6=ADDR/LEN] [gw6=ADDR]"
--uplink-rule "ADDR[/LEN] NAME [only]"       --failback keep|move
--lan-net ... port=P                          --forward ...@NAME    --dmz-host ADDR@NAME
```

An *uplink* is a network on the WAN side with a gateway and a public
address: `--wan-ip`, `--wan-gw` and the other `--wan-...` settings
describe one, named `wan`, and each `--uplink` line one more (or the
first, when no `--wan-...` setting is given). Up to 4 uplinks, up to 8
ports, up to 16 LAN networks. A port carries LAN networks or uplinks,
never both, which is what gives it its RSS key. Two uplinks on one port
must be on different VLANs. Ports are numbered in the order the EAL
gives them and named by number or by device.

Which uplink a host uses:

- The choice is per LAN host (amendment 16), by `Config::pick(host,
  alive)`, a pure function of the host's address and of the set of alive
  uplinks. All workers compute the same answer without sharing anything
  but that set, one atomic word.
- A rule that names the host decides first (the first that matches). If
  its uplink is dead the host is treated like any other, unless the rule
  says `only`: then its packets are dropped and counted (`no_uplink`).
- Otherwise the host goes to one of the alive uplinks with the lowest
  `priority` number, in proportion to their `weight`s. The share is made
  by rendezvous hashing, as a table of 256 entries for each of the 16
  sets of alive uplinks, built at start: when an uplink dies only its own
  hosts move, and they come back to it afterwards.
- With no uplink alive, the choice is made as if all were, rules
  included. The watch can be wrong (a probe address that stopped
  answering); a wrong verdict on every uplink must not stop everything.

Steering, which is the part that had to stay true:

- One LAN key and one WAN key, as before: every LAN port is programmed
  with the first and every WAN port with the second. An inside endpoint
  therefore has the same owner whichever LAN port its network is on.
- The owner of a public endpoint is computed from the WAN key and the
  public address, so each uplink has its own table of 65536 owners
  (`Steer::pub[uplink][port]`) and each worker has one pool of public
  ports per uplink: the ports of that uplink's address the WAN ports
  deliver to it. A mapping is (uplink, public port); it is made by the
  worker that owns the inside endpoint, from its own pool on the chosen
  uplink, so both directions arrive on that worker on every uplink.
- The ports of one side must have redirection tables of the same size,
  because one key is built for one size. The router refuses to start
  otherwise ("the ports of one side must have RSS redirection tables of
  the same size"). Ports of one card always qualify.
- IPv6 is not affected: a flow enters and leaves by fixed ports, and the
  solved key bits make both select the same queue (above).

The watch (`src/uplink.cpp`), on worker 0, once per second, only when
there is more than one uplink:

- Each round asks every uplink's gateway by ARP and, with `probe=`, sends
  one echo request; the next round reads the answers. An uplink is alive
  while its port has link, its gateway confirmed its address since the
  last question, and the probe address answered the last echo request. The request goes from the
  router's address on that uplink to the uplink's gateway whatever the
  address, with a fixed identifier (0x4e52, kept out of the ICMP pools
  of NAT), a sequence number per round and, since 2026-12-15, a number of
  64 bits nobody outside can guess, new for each request
  (`Shared::probe_want`): an answer counts only when it brings that
  number back. Before, any echo reply under the probe address was
  stored, the last one winning, and one made-up reply a second after the
  true one ended a healthy uplink in three rounds (the probe address is
  often a well-known one, the identifier is in the source). Only the answer to the last
  round counts, and only when it arrives on the uplink it was sent on.
- Three rounds in a row without an answer and the uplink is dead; link
  down makes it dead at once. Three rounds in a row with an answer and
  it is alive again. Between the two, nothing changes: a single lost
  probe moves no host.
- The result is one word, `Shared::up_mask`, written by worker 0 and read
  by all. The main lcore prints the changes with the reason (no link, the
  gateway does not answer, the probe address does not answer).
- Without `probe=`, an access box that is itself up but has lost its line
  looks alive. That is the configuration's choice; the manual says so.

Failover and failback:

- Nothing walks the tables when an uplink dies. The next outbound packet
  of each inside endpoint finds its mapping on a dead uplink, asks for
  the uplink the host has now, and if there is an alive one, *orphans*
  the old mapping and makes a new one there (`Worker::uplink_of`,
  `Nat::orphan`; counter `failover`). The orphan loses its inside
  endpoint at once, takes no more inbound packets, and keeps its public
  port until its sessions have been removed by the next expiry round, so
  that the port is not given to another host while the outside still
  sends to it.
- Connections open on the dead uplink are lost: their public address is
  gone with it. New ones work from the host's next packet.
- When the better uplink is alive again: with `--failback keep` (the
  default) a mapping stays where it is for as long as its uplink is
  alive, and only new mappings use the better one; with `--failback
  move` each mapping moves back at its next packet, which cuts the
  connections made meanwhile. Keep is the default because it breaks
  nothing; its price is that a long-lived mapping can stay on a backup
  (a metered LTE line) until it ends.
- A pinned mapping (NAT-PMP, PCP) is orphaned like the others and is no
  longer pinned. The host learns the new public address and port when it
  renews. A NAT-PMP renewal uses the uplink that an address query
  selects, even with `failback keep`. PCP can keep a live backup because
  it includes the address in the mapping reply. A move checks the old
  pin's nonce before releasing it. Both protocols refuse a grant while
  the chosen uplink is waiting for its DHCP address.

What belongs to one uplink:

- A forward and the DMZ host: `@NAME`, the first uplink without it. They
  are rules, not mappings (amendment 14), so nothing moves them by
  itself: on a dead uplink they are simply not reachable (the control
  socket can put one on another uplink by hand). The same public port may be
  forwarded on each uplink, to the same host or to different ones. The
  answers of a forwarded endpoint leave by the forward's uplink, whichever
  uplink the host uses for its own traffic.
- Hairpinning: a LAN host reaches the public address of any uplink, alive
  or not, whichever uplink it uses itself.
- Neighbours: one table per link (the LAN side, and each uplink), so two
  uplinks may have the same subnet and the same gateway address.
- IPv6: one uplink, the one with `gw6=`. The LAN prefixes are routed to
  the router by one provider; sharing IPv6 between providers needs
  either provider-independent addresses or prefix translation, and
  neither is built.
- The shaper: one FQ-CoDel and one rate per uplink and direction
  (section 6).

Not handled, by design or not yet: balancing per connection (amendment
16); forwards that follow failover; uplinks whose address comes from DHCP
or PPPoE; two uplinks with the same public address (possible with two
access boxes that both do NAT with the same settings: inbound traffic is
told apart by the link, but a hairpinned packet goes to the first);
sides whose ports have redirection tables of different sizes.

What is verified:

- Unit tests, with the simulated NIC and 4 workers over two uplinks on
  two ports: 240 inside endpoints of 60 hosts with two remotes each (480
  flows), replies and packets from strangers on both uplinks, zero
  hand-offs and `rss_mismatch` 0; ICMP echo and ICMP errors per uplink; failover with
  the orphan refusing inbound packets and its port coming back after
  expiry; failback keep and move; no uplink alive; a backup by priority;
  `only` rules; forwards on each uplink, the DMZ host on one, hairpinning
  across uplinks; two uplinks with the same subnet and gateway address;
  two uplinks as two VLANs of one port; the watch round by round (silent
  gateway, silent probe, an answer to an old round, an answer by the
  other uplink, link down); LAN networks on two ports, the same VLAN on
  both; the shaper rings per uplink; IPv6 on the second uplink;
  fragments; port mappings on request following a failover; the metrics.
  The choice itself, over 1024 hosts: three equal uplinks each get more
  than a quarter, a weight of 3 against 1 gives between 68 % and 82 %
  (the table has 256 entries, so a share is not exact), only the hosts of
  a dead uplink move, and 32 kinds of wrong configuration are refused.
- `tests/e2e-dualwan.sh`, through the kernel: four TAP ports, two LAN
  networks on two of them and two uplinks on the others, each uplink with
  a gateway in its own namespace and "the Internet" behind it. A main
  uplink and a backup, a host tied to the backup, a forward on the
  backup; the probe address going silent, then the gateway; 20 hosts
  shared between two equal uplinks; failback keep and move with a
  connection held open across each. 37 checks. One thing it cannot show
  is a link that goes down and comes back: the TAP driver reads the link
  state by interface index in the router's namespace, and the kernel end
  is in another one by then, so the router keeps the state it read last
  (the test pauses the router while it moves the devices, because a read
  at that moment gives "down" for good). Link down is covered by the unit
  tests only.
- Not on hardware. This machine has one X710 with two ports: a router
  with two uplinks needs three, with a LAN port. The classic two-port
  router runs the same new code (uplink 0, port tables) and has been
  through the unit tests, the namespace test and the service test, but
  the two-port live test on the card has not been repeated since. What a
  card with four ports would show first: that its ports really have the
  same table size, and `rss_mismatch` 0 with a LAN key on two of them.

### One subnet on several ports

```
--lan-ip 192.168.10.1/24      --lan-net "untagged=192.168.10.2/24 port=2"
```

A LAN network whose subnet is the subnet of an earlier LAN network, on
another port, with another address of the router (amendment 24). The
ports are meant to be on one link: plugged into the same switch, in the
same VLAN there. The hosts of that link then have a gateway on each port,
and a host that is told of both (two default routes, or routes shared
between the two) sends by both. The router's DHCP server, when it is on
for the subnet, tells every host of both, each host with one of the two
first ("A DHCP server for the LAN networks" below); without it nothing
tells a host of the second one.

What is refused: the same address on both ports; subnets that overlap
without being the same (another prefix length); two such networks on one
port; an IPv6 prefix or `pd` on the later one, which is an IPv4 address
on a port and nothing more (IPv6 stays on the first network of the
subnet, with its advertisements and its neighbours); a forward or the DMZ
host on any of the router's addresses.

How it works:

- **ARP.** Each port answers for its own address only, with its own MAC
  address. That is all that makes a host's frames for one gateway arrive
  on that gateway's port: the switch learns each MAC address behind one
  of its ports. A request is a broadcast and both ports hear it; the port
  whose address is not asked for stays silent. Each port also hears what
  the other asks: the router's own addresses are never learnt as
  neighbours.
- **Out.** Nothing changes. Every LAN port has the LAN key, so the card
  gives the packets of an inside endpoint to the same worker whichever
  port they come in by, and the endpoint has one mapping and one public
  port. The session keeps the LAN network of the last packet its host
  sent on it (`Session::lan_net`, one byte, in the place the list of
  free sessions uses while a session is free).
- **Back.** The worker that owns the session sends the answer by the
  network the session names (`Worker::lan_via`, reached from `emit_in`
  only when `Config::twins` says some subnet is on several ports). A
  host that moves a connection to the other gateway takes its answers
  with it at its next packet. The later fragments of a datagram follow
  the first (`FragEntry::via`), an ICMP error about a flow follows the
  flow.
- **Without a session of the host to follow** (a forward, the DMZ host,
  a flow the outside opened on a mapping until the host answers, a packet
  from another LAN network): the network on which the host last spoke to
  the router itself, which the neighbour table keeps with the host's MAC
  address. "Spoke to the router" is an ARP request for one of the
  router's addresses, or the host's answer to a request of the router; a
  request about anyone else is heard on every port and says nothing.
  Before the host has done either, the first network of the subnet. All
  of them reach the host, the ports being one link: the choice is about
  which port carries the load, not about whether the packet arrives.
- **One network to the rest of the router.** `Config::lan_of` gives the
  first network of the subnet for any address of it, and that one stands
  for the subnet: in the rules (`net lan2` and `net lan` are the same
  condition, `Firewall::fold_nets`; the text of a rule stays as typed),
  between LAN networks (a packet from one host of the subnet to another
  is not the router's business, whichever gateway it was sent to), in
  what the start says ("the 2 LAN subnets are routed to each other").
- **One neighbour table for the LAN side**, as before: a host has the
  same MAC address whichever port asks. A request for a host goes out by
  the port the packet is about to leave by, from the address the router
  has there.

What it is not:

- Not link aggregation (802.3ad). The router shares nothing by itself
  between the ports: it answers where it was asked. A host that knows
  one gateway uses one port.
- Not a bridge. The router forwards nothing from one of the ports to the
  other; the switch is what joins them. Two ports with the same subnet
  on two links that are not joined would each see half of the hosts, and
  a flow without a session would look for a host on the wrong one.
- No sharing per connection for one host unless the host does it. Linux
  does with a multipath route (per destination by default, per
  connection with `net.ipv4.fib_multipath_hash_policy=1`). Windows, as
  far as I know, takes one default gateway and keeps the other for when
  the first stops answering, which with this gives a second port in
  reserve and no more; routes of its own to chosen destinations by the
  second gateway do work there. Not tried with a Windows machine.
- A LAN host that sends under the router's address on the other port is
  not counted as `spoof` (that would be a comparison more for every
  packet from the LAN). It is treated as a host that sends under any
  free address of its subnet: translated, and never answered, since the
  router does not learn its own addresses as neighbours.
- The link state of the ports is not looked at: with the cable of one
  port pulled, a flow without a session may still be sent there until the
  host asks for the router on the other one. A flow with a session
  follows its host at once.

What it costs when it is not used, in instructions per packet
(`build/bench 3 instr`, commit 9f52b85 → with it): IPv4 out 1218.6 →
1222.6, IPv4 in 970.1 → 973.1, IPv6 1257.3 → 1258.3 and 1228.2 → 1229.2;
with `tcp`, 1228.6 → 1232.6, 971.1 → 974.1, 1273.3 → 1274.3, 1238.2 →
1239.2. In time nothing beyond the noise (55.9 / 49.8 / 58.8 / 61.4 ns at
1,000 flows against 55.7 / 49.9 / 58.4 / 61.8). The first try cost 11 and
18: a seventh argument to `emit` (hence `emit_in`), a test of
`Config::twins` on the source of every LAN packet and one where the
destination is on the LAN (now `tn.has(src)`, which says "the same
subnet" with or without several ports), and a default value in the
neighbour entry that every lookup then wrote.

What is verified:

- Unit tests (`test_twin_lans`), 4 workers and the simulated NIC: the
  settings and the refusals; ARP on each port, the router's own requests
  heard on the other port, a ping to each address; one host with two
  flows, one by each gateway, each answered by its port, with one
  mapping, one public port, one worker, no hand-off and `rss_mismatch`
  0; a flow that changes gateways; TCP; an ICMP error; a datagram in
  fragments; a neighbour nobody knows, asked for by the right port; a
  forward before and after the host asks for each address; a session
  opened from outside, until the host answers; rules that name either
  network, at start and through the control socket; with `lan-routing`,
  the two ports as one network and another network reaching their hosts.
  Each of the 13 things the change consists of was taken out in turn,
  and each time a check failed.
- `tests/e2e-twin-lan.sh`, through the kernel: the two LAN ports as TAP
  devices on a kernel bridge (the switch), the host on the bridge with
  routes by each gateway. A 2 MB download by each gateway comes back
  whole by that gateway's port and not a byte by the other (the bytes
  each TAP device receives from the router); 60 downloads to 60
  destinations shared between the gateways by a multipath route all
  arrive, 3.7 MB of answers by one port and 2.6 MB by the other; a
  connection moved to the other gateway while open goes on, its answers
  by the new port; a forward reaches the host; `rss_mismatch` 0, `spoof`
  0. 17 checks. With the session's port ignored the test fails.
- Not on hardware: this machine's X710 has two ports, and a subnet on two
  LAN ports beside an uplink needs three. Not with a real switch (what
  it does when it sees the router's two MAC addresses is what any switch
  does with two stations, but the SG300 here has not seen it). Not with a
  Windows host.

### Addresses from the provider

An uplink can get from the provider what the sections above take from
the settings (`src/dhcp.cpp`, amendment 19):

| What | How | Setting |
|---|---|---|
| IPv4 address, subnet, gateway | DHCP (RFC 2131) | `wan-ip dhcp`, `ip=dhcp` |
| the IPv6 prefix of the LAN networks | DHCPv6 prefix delegation (RFC 8415, IA_PD only) | `wan-dhcp6 on`, and `lan-ip6 pd[:N]` on each network that takes a /64 of it |
| the IPv6 gateway | the first router of the uplink that advertises itself as a default router | `wan-gw6 auto` (the default with `wan-dhcp6`) |
| an IPv6 address for the uplink itself | autoconfiguration from the prefix that router advertises (RFC 4862) | `wan-ip6 auto`, `ip6=auto` |

and can be made to look like the provider's own box:

| What | Setting |
|---|---|
| the MAC address of the port | `wan-mac` (`rte_eth_dev_default_mac_addr_set`, before the port starts) |
| options sent as given, in DHCP and DHCPv6 | `wan-dhcp-option CODE=VALUE`, `wan-dhcp6-option CODE=VALUE` |
| the 802.1p priority of the router's own DHCP and DHCPv6 messages | `wan-dhcp-prio` |
| the same for its ARP and neighbour discovery on the uplink | `wan-nd-prio` |

**Who does it.** Worker 0, in its periodic work between two bursts
(`Worker::tick`, every 100 ms for the timers). The clients are state
machines over frames it builds and reads itself; there is no socket and
no thread. Their answers arrive on whichever worker the NIC gives them
to: a DHCP answer to the address being offered or to everyone, one to
UDP port 68 of the address in use (a renewal), a DHCPv6 answer to the
link-local address, a router advertisement. Each is recognised on a path
that was already a slow one (a frame not for the router's MAC address, a
destination that is not the public address, public port 68 with no
mapping, the router's own IPv6 address, neighbour discovery) and passed
to worker 0 over one ring (`Shared::ctl`, many producers, one consumer).
This is a new exception to the rule that only ICMP, hairpins and
fragments cross cores; it concerns a few frames per lease, never the
traffic, and they are counted in `handoff` like the others. UDP port 68
of a DHCP uplink is the client's: it must be outside `nat-ports` and no
forward may name it, and with a DMZ host it still goes to the client.

**What an answer is believed for** (amendment 23). The answers come by
the uplink, where anyone on the access network can send, and a renewal
is answered to the public address, which the whole Internet can send to.
Before, an answer was the server's when it carried the identifier of the
exchange, the MAC address of the port and, for DHCPv6, the client's
DUID, and the identifier came from the MAC address and the time of
start. Now:

- The identifiers (32 bits for DHCP, 24 for DHCPv6) are SipHash of a
  counter under a key the kernel gives at start (`Dyn::ids`, the
  generator of the public ports). Who is not on the uplink never sees
  one. The waits between two tries still use the simple generator:
  nobody needs to be unable to guess those.
- DHCP: the ACK or NAK to a REQUEST made to one server (the one that
  offered, and at a renewal the one that gave the lease) must name that
  server in its server identifier, which RFC 2131 requires of both. One
  that names another, or none, is not counted as an answer. Where
  everyone is asked (the address of the last run, a lease past T2)
  anyone may answer.
- DHCP: an ACK is for the address asked for: the one offered, or at a
  renewal the one in use. An answer to a renewal never moves the lease
  to another address; a server that wants that refuses, and the client
  starts again.
- DHCPv6: an answer must be addressed to the link-local address the
  client speaks from. No router forwards to a link-local address, so
  that is a sender on the uplink's own link, whatever source it wrote.
  (An answer to a global address of the uplink was taken before.)
- DHCPv6: the REPLY to a REQUEST or a RENEW must carry the DUID of the
  server it was sent to (RFC 8415, 18.3). A REBIND is for anyone.

What does not pass is counted (`dhcp_stray`, "not believed" in the line
of the statistics) and changes nothing. What is left: someone on the
uplink's own link who sees the client's messages, which go to everyone,
can answer in the server's name, as on any network with DHCP; the
authentication of RFC 3118 and RFC 8415 is not checked (the option a
provider wants is sent as given, what comes back is not looked at). And
a provider whose renewals are answered by another server than the one
that gave the lease, under another identifier, now keeps its customer
through the REBIND at T2 instead of the RENEW at T1: later, with the
same lease. Whether any provider does that is not known here; the two
servers of the tests do not.

**Checking an IPv4 lease.** Worker 0 holds a new address in
`Dhcp4::pending` and sends one broadcast ARP request from 0.0.0.0.
A claim or a simultaneous probe by another station on any receive queue
of that uplink clears the candidate in `Shared::checking4`. After one
second the client either installs the lease or broadcasts DHCPDECLINE
with the server and requested address and waits ten seconds before
starting again. The lease clock runs from the ACK. A restored address
also goes through the check, even when the server is silent. Renewing
an address already in use skips it.

**How a setting changes under running workers.** The packet path reads
the address, mask and gateway of an uplink, its public address, the
table of who owns which public port (`steer.pub`), the IPv6 gateway and
the LAN prefixes as plain fields. Worker 0 is their only writer, through
`Shared::change`: it raises a counter (`pause_seq`, odd while writing),
waits until every other worker has acknowledged it at the top of its
loop, writes, and lowers it. A worker therefore never reads a half
written value, and pays for it with one comparison per round of its loop
(`Worker::sync`). Nothing is added per packet except one test of the
public address in `nat_out`. After a change each worker makes again what
it had derived from the old values (`Worker::resync`): the bits of its
own addresses, and, when a public address changed, its pools of public
ports for that uplink, which follow from the new table of owners
(`Steering::calc_pub`, computed by worker 0 before anyone waits). Every
mapping and session of that uplink ends (`Nat::rehome`): they were of
the address that is gone. Hosts that asked for port mappings are told by
a new epoch (section 4). The wait is as long as the longest burst in
progress, some microseconds; it happens when a lease or a prefix comes,
changes or goes, not at each renewal.

While an uplink has no address it carries nothing: the packets of its
hosts are dropped before any state is made (`no_addr`), nothing is
answered by ARP for 0.0.0.0, and with several uplinks it is dead from
the start ("no address yet"), so its hosts use the others; it becomes
alive when it has its address and its gateway answers (the watch above).

**DHCP.** DISCOVER, the first OFFER that can be used, REQUEST, ACK; no
broadcast flag (the answer to the offered address at the port's MAC
address is accepted, and so is one to everyone). Asked again after 4, 8,
16, 32 and then 64 s, a second more or less. The lease is renewed at T1
with the server itself, through the gateway if it is not on the link,
and at T2 with anyone; T1 and T2 are the server's, or a half and seven
eighths of the lease. At the end of the lease the address is taken away
and the client starts again. A NAK takes it away at once and the client
starts again after 10 s. A lease that names no gateway, or whose subnet
overlaps a LAN network, is said and not used, and asked again a minute
later. When the link of the port comes back the client starts again
from DISCOVER, naming the address it has, which stays in use meanwhile
until its lease ends: given again, nothing changes for the traffic. The
client sends its message type, the client identifier (01 and the MAC
address) and a parameter list (1, 3, 6, 15, 28, 51, 58, 59) by itself;
an option given in the settings with one of these codes replaces it, any
other is added, and 50, 51, 53 and 54 are refused, being the exchange's.
Its messages have DSCP CS6. The DNS servers of the lease are kept for one
use: they are what the DHCP server of a LAN network tells its hosts
(`dns=uplink`, below). The router asks them nothing itself, it has no
resolver.

**DHCPv6.** Only a prefix is asked for (one IA_PD, IAID 1; no address
for the uplink, which uses its link-local one). SOLICIT to ff02::1:2
with hop limit 1, the first ADVERTISE that has a usable prefix, REQUEST,
REPLY; RENEW at T1 to the server that delegated, REBIND at T2 to any;
retransmissions as RFC 8415 section 15 says (1 s doubling to 120 s for
SOLICIT, 10 s doubling to 600 s for RENEW and REBIND). The client
identifier is DUID-LL of the port's MAC address unless option 1 is
given; the option request (23, 24) likewise for option 6; the length
wished for is `wan-pd-hint` (56). When the uplink takes its IPv4 address
by DHCP, DHCPv6 starts only once that address is there. A reply without
a usable prefix (a status, or a valid lifetime of 0) starts the client
again from SOLICIT 10 s later; the prefix it has stays until its valid
lifetime ends, except when the server took back that very prefix. A
reply that takes the prefix back and gives another one is a change.

**The LAN prefixes.** A network with `lan-ip6 pd:N` gets the /64 number N
(hexadecimal, 0 by default) of the delegated prefix, the router at `::1`;
a number that does not fit (N of 1 or more in a delegated /64) leaves
that network without IPv6, and the router says so. The router
advertisements carry what is left of the lifetimes of the delegation
(the RFC 4861 defaults for a static prefix, as before). A renewal
triggers an early advertisement if the previous preferred or valid
lifetime could expire before the next advertisement or the provider
shortens either deadline. When the prefix changes or goes, the hosts
are told at once. For two hours the router advertises the old /64
with a preferred lifetime of 0, so that the hosts stop
using addresses the provider no longer routes (RFC 9096). A packet from
outside for a part of the delegated prefix that is on no network is
dropped, not sent back to the provider, who would send it again.

**The IPv6 gateway.** With `wan-gw6 auto` the router solicits the routers
of the uplink (three times at 4 s, then every 30 s while it knows none)
and takes the first one whose advertisement has a router lifetime above
0 and a link-local source, with the link-layer address it gives. It is
forgotten when it advertises a lifetime of 0, or has not advertised
itself for the lifetime it gave; another router is not taken while one
is in use. While the router has no IPv6 gateway, or a
network has no prefix, it advertises itself to the LAN with a router
lifetime of 0, so the hosts do not send it what it would drop.

**An IPv6 address for the uplink itself** (2026-12-16, `Worker::ra_prefix`).
The router needs none to forward: its link-local address is enough for
the provider to route the delegated prefix to, and that is how it ran
until now. An address is for what the router itself sends and answers
with a global source, which today is a ping of the uplink from
outside. With `wan-ip6
auto` it makes one from the first prefix its gateway advertises with the
"autonomous" flag and a length of 64: the prefix, then the 64 bits of
the port's link-local address (made from its MAC address, the cloned one
when `wan-mac` is set).

- Only the gateway's advertisements count: the one named by `wan-gw6
  ADDR` (which must then be a link-local address), or with `wan-gw6
  auto` the router in use. Another router of the link cannot give the
  uplink an address.
- The prefix is on the link (`/64`) when its "on-link" flag says so, and
  the address alone (`/128`) when not: everything then goes through the
  gateway.
- A prefix that is one of the LAN's is not taken, nor a second prefix
  while the address of the first is valid.
- The address lasts the valid lifetime of the prefix, counted again at
  each advertisement, and is taken away when it runs out. An
  advertisement cannot shorten what is left to less than two hours
  unless what is left is less already (RFC 4862, 5.5.3: one forged
  advertisement with a lifetime of 0 does not take the address away).
  The preferred lifetime is read and not used: the router has one
  address and nothing to prefer.
- It is written the way the DHCP address is, by worker 0 through
  `Shared::change`, and is not kept in the lease file: the next
  advertisement gives it again.

The address stays tentative during duplicate address detection. Worker 0
sends a neighbour solicitation from `::` to the solicited-node group
without a source link-layer option. A neighbour advertisement for the
target or another station probing it during the next second cancels
the address. The next prefix advertisement can start a fresh check.

Still open are an address by DHCPv6 (IA_NA) and
an address cut from the delegated prefix, which is what a box does when
its provider advertises no prefix on the link. Which of the three Orange
wants is not known here; the public guides suggest the link-local
address alone is enough, which is the case that already worked.
`test_wan_ip6_auto` has each rule above. On the X710 it took an
address from the advertisement of the home's Livebox and answered a
ping of it (2026-12-16, section 8); it has not met a provider's router.

**From one run to the next.** With `lease-file PATH` the leases outlive
the router (`src/lease.cpp`, 2026-12-13). Without it every start asks
from the beginning, which is right as long as the provider answers and
gives the same again; the file is for the two cases where it does not.
A provider that gives another prefix after a restart leaves the LAN
hosts with addresses nobody routes any more, and a router that has
forgotten the old prefix cannot tell them (the case RFC 9096 is about,
which the running router already handles). And a provider that is
silent when the router starts leaves the LAN without an address that
was still leased a minute before.

- *Who writes.* A worker never touches a file. Worker 0 keeps a copy of
  what it holds in `Shared::leases`, under the lock the status lines
  already had, and moves a counter when it changed
  (`Worker::status_update`, which every change of a lease already went
  through); the main lcore sees the counter in its loop and writes the
  file: a temporary file, `fsync`, `rename`, so that a reader or a power
  cut finds the old text or the new one. A renewal moves the end of the
  lease, so the file is written at each. A file that cannot be written
  is said once and nothing else changes.
- *What is in it.* Text, one line per lease (the manual has an example):
  address, mask, gateway, server and length of a DHCP lease and its end;
  prefix, server identifier and the ends of both lifetimes of a
  delegation. The ends are dates in seconds since 1970, because the
  router's clock starts anew with every run. Each line names the uplink
  and what the provider knows the client by, the MAC address of the port
  or the DHCPv6 client identifier.
- *What is taken from it at start* (`leases_parse`, before the workers
  run): a lease that has not run out, of an uplink of that name that
  asks for one, given to the identity the uplink has now. Nothing at all
  when the machine's clock is before the moment the file was written:
  such a clock says nothing of how old a lease is, and asking from the
  beginning costs one exchange. An end further away than the lease is
  long is cut to the lease. What is left out is printed with its reason.
- *The address* (`Dhcp4::REBOOT`). A REQUEST to everyone that names the
  address in option 50 and no server, from no address (RFC 2131, 3.2 and
  4.3.2: a client that restarts), after 0, 2, 5 and 9 s. An ACK for that
  address, from any server, is a lease like any other. A NAK from any
  server ends it, and a DISCOVER follows at once. After 13 s without an
  answer the lease is taken into use as the file had it, for what is
  left of it (RFC 2131, 4.4.2), unless this configuration could not take
  it (no gateway, a LAN network in its subnet), and the client goes to
  DISCOVER, naming the address: the state of a client whose link came
  back, which already existed. A link seen up for the first time starts
  the 13 s again.
- *The prefix* (`Dhcp6::REBOOT`). A REBIND that names the prefix, sent
  again as a CONFIRM would be: after 1 s, then twice the wait before, 4 s
  at most, for 10 s in all (RFC 8415, 18.2.12, which asks for a REBIND
  and not a CONFIRM when prefixes are delegated). A reply with that
  prefix is a delegation like any other. A reply that refuses it, or
  gives another prefix, settles it the other way: the /64 each LAN
  network had in the old prefix is advertised for two hours with a
  preferred lifetime of 0 (`Worker::pd_old`, the same fields as a change
  seen while the router runs), and a refusal is followed by a SOLICIT at
  once. After 10 s without an answer the prefix is given to the LAN with
  the lifetimes it had left, and the client goes to SOLICIT, naming it.
  When the address comes by DHCP too, the prefix waits for it as at any
  start.
- *Not before the provider has answered.* Neither is used while it is
  being asked for. A router moved to another line, or a provider that
  gave the address to someone else, would otherwise send traffic from an
  address that is not its own for some seconds; and the wait is short
  beside the time a port takes to get its link.

**Given back at stop.** With `wan-dhcp-release on` (`dhcp-release=on`,
per uplink, off by default), worker 0 sends on its way out of its loop
(`Worker::release`) one DHCPRELEASE to the server of the lease, from the
address, and one DHCPv6 RELEASE that names the server and the prefix;
then both are taken away through `Shared::change` like a lease that ran
out, so the last router advertisement tells the hosts that the prefix is
not to be used, and the lease file is written without them. The answer
to the DHCPv6 RELEASE is not waited for and neither message is sent
again: a service that stops must stop, and a message that is lost leaves
the provider where it is without this setting, with a binding that runs
out by itself. The DHCPRELEASE carries options 53, 54 and 61, and of the
options given only an authentication (90): RFC 2131 (table 5) allows a
RELEASE nothing else, and RFC 3118 wants the authentication in every
message. The DHCPv6 RELEASE carries the options given, except an option
request. Off by default because it works against the lease file: a
router that gives its address and prefix back at every stop of the
service may get others at the next start, and every host is renumbered.
It is for a line that is given up, or a provider that counts bindings.
A DHCPRELEASE goes to the server through its next hop, whose MAC
address the router must know at that moment: if not, it is said and the
address is given up all the same. Nothing is given back by a router
that is killed, or one the watchdog ends.

**A priority per frame.** A worker hands a frame to its port with the
number of its network in `vlan_tci`; `Shared::tag` writes the tags. The
four high bits of that field now carry a priority of the frame's own,
plus one, for the frames the router sends for itself; 0 means the
priority of the network, as before. Only frames that go straight to the
port use it, never one that passes through the shaper. A priority needs
a VLAN on the uplink and is refused without one.

**What it says.** Worker 0 writes one line per event into a small ring
that the main lcore prints (`uplink wan: address 100.64.3.7/22, gateway
100.64.0.1, by DHCP from 100.64.0.1, lease 3600 s`), and the statistics
get a line `from the provider:` with the address, the prefix and the
gateway of the moment, and the counters `dhcp tx`, `dhcp rx`, `no_addr`.

Verified, and not:

- Unit tests (`test_dhcp4`, `test_dhcp6_pd`, `test_provider_box`,
  `test_dhcp_config`): the whole life of a lease and of a delegation on
  the real worker code with a manual clock, every message checked field
  by field; four workers and the simulated NIC before and after each
  change of address, with `rss_mismatch` 0, no hand-off for the traffic,
  and the table of owners equal to one built from scratch for the new
  address; the hand-off of the answers; priorities per frame, stacked
  tags included; the settings and what is refused.
- `tests/e2e-dhcp.sh`: the router itself on TAP devices against
  `tests/fake-provider.py`, which answers only a client with the MAC
  address, the options and the priority 6 of the box it knows. First
  without `wan-dhcp-prio`: ignored, no address. Then with it: address,
  prefix, gateway; IPv4 and IPv6 traffic of a LAN host that configured
  itself from the router's advertisement; priority 6 on DHCP, DHCPv6,
  ARP and neighbour discovery and 0 on the traffic, read from the tags
  on the provider's side; renewals, with a TCP connection that stays
  open across two of them; an address and a prefix changed by the
  provider; a provider that goes silent until both run out, and comes
  back. Leases of 20 and 40 s.
- From one run to the next, and given back at stop (2026-12-13). Unit
  tests (`test_saved_leases`, `test_release`, `test_lease_file`, and
  more of `test_dhcp_config`), on the real worker code: the REQUEST of a
  restart field by field, its four times, an ACK, a NAK from another
  server, 13 s of silence and what follows until the lease ends, a link
  seen up late, leases that cannot be used; the same for the REBIND, a
  reply that confirms, one that gives another prefix, one that refuses
  and a server that then gives the same prefix after all, 10 s of
  silence; address and prefix together; both RELEASE messages field by
  field, with the options of a box, and what the LAN is told; the text
  of the file there and back, every reason a line is left out, 15 kinds
  of text that is not a lease, the file on a disk. `tests/e2e-dhcp.sh`
  restarts the router four times on its lease file: the provider still
  has both leases (no DISCOVER, no SOLICIT); it has given both to
  someone else (refusal, a new address, the LAN host told of the old
  prefix with a preferred lifetime of 0); it does not answer (the
  address in use after 13 s with traffic through it, the prefix after
  10 more, both confirmed when it answers again, without a change for
  the router); and a stop with `wan-dhcp-release on`, which the provider
  sees as one DHCPRELEASE and one DHCPv6 RELEASE with priority 6, after
  which the file holds no lease and the next start sends a DISCOVER. 102
  checks in all, about 3 minutes. The packet path is untouched: the
  benchmark counts the same instructions per packet as before (1265.6,
  1000.2, 1271.3, 1245.3 for the four columns of `build/bench 3 instr`).
  Not verified: any of it on the X710 or against a real provider, and in
  particular whether a provider's server answers the REQUEST of a
  restart and a REBIND for a delegation it made (a server that stays
  silent costs 13 s and 10 s at each start, after which the router does
  what it did before this); what a provider does with a RELEASE; the
  file after a power cut; the service with its state directory
  (`systemd-analyze verify` accepts the unit, the installed service has
  not run with it).
- What an answer is believed for (2026-12-13): unit tests only
  (`test_dhcp_answers`: each kind of answer that is no longer taken, in
  each state, for both protocols; two routers alike in MAC address and
  time of start asking under different identifiers), each failing when
  its rule is taken out, and `tests/e2e-dhcp.sh` passing as before
  against its provider, whose renewals come from the server that gave
  the lease.
- Not verified: anything on the X710. The MAC address has been set
  through the TAP driver only; the i40e driver has the operation
  (`i40e_set_default_mac_addr`) but it has not run here. Nothing has
  been tried against a real provider. The settings in the manual's
  example for Orange (VLAN 832, the options 60, 61, 77 and 90, DHCPv6
  11, 15 and 16, priority 6) come from the user's notes and public
  guides, not from a capture of a box: the encoding of each option is to
  be compared with what the box sends before trusting it. DHCP and
  DHCPv6 servers other than the test's (relays, several servers
  answering, a server that changes T1 and T2 at each renewal) have not
  been tried.
- Not built: PPPoE; DHCPv6 IA_NA;
  Reconfigure (DHCPv6) and FORCERENEW, which need a key from the server
  and the Reconfigure Accept option the client does not send; rapid
  commit. Of the leases kept from one run to the next: the IPv6
  gateway is learnt again at each start (the provider's router
  advertises itself, or answers a solicitation, within seconds); a lease
  of the last run that is still being asked for when the router stops is
  not given back.

### A DHCP server for the LAN networks

```
lan-dhcp lan range=192.168.10.100-192.168.10.199 lease=12h dns=uplink domain=home.example
lan-dhcp-host aa:bb:cc:dd:ee:ff 192.168.10.5 printer
lan-dhcp-leases /var/lib/natrouter/dhcp-leases
```

The hosts of a LAN network get their address, the subnet, the gateway and
the DNS servers from the router (amendment 25; RFC 2131 with the options
of RFC 2132; `src/dhcpd.cpp`). It is off for a network until a `lan-dhcp`
line names it, and it is IPv4 only: for IPv6 the hosts configure
themselves from the router's advertisements, as before.

**Where it runs.** On worker 0, between two bursts and in its periodic
work, like the clients of "Addresses from the provider": no socket, no
thread, frames it reads and builds itself. A host without an address
asks everyone, from 0.0.0.0 port 68, and the NIC gives such a frame to
whichever worker its hash names; a renewal is sent to the router's own
address. Both are recognised where the packet path already leaves the
fast way (a frame to everyone; a packet for an address of the router),
and passed to worker 0 over `Shared::ctl`, the ring the answers of the
provider take. The frames of that ring are told apart by the port they
came in by. This is one more exception to the rule that only ICMP,
hairpins and fragments cross cores: a host sends two frames to get an
address and one every half lease, they are counted in `handoff`, and a
worker passes on at most 200 requests a second. Each of 256 keyed
buckets of source MAC and network gets up to 16 of those. Stations that
share a bucket share its limit. Excess requests count in `dhcpd_drop`.
Each worker also limits incoming WAN DHCP, DHCPv6 and router advertisements
to 32 combined per uplink per second. With the LAN server enabled, WAN
traffic stops entering the ring when less than half its capacity is free.
The WAN drops count in `dhcp_stray`. IPv4 replies must come from UDP 67.

Nothing of it is shared with the packet path. The leases are worker 0's
own data. What must leave it (the list for `natrouter ctl leases` and
the file below) is a copy that worker 0 makes when a lease has changed,
once a second at most, and that the main lcore takes under the lock the
status already uses (`Shared::dhcpd_rows`). A worker still never touches
a file.

**What it costs the packet path.** One test of a flag that is false
without a server, in a branch the fast path does not take (a packet
whose destination is the router), and behind it a function that is kept
out of line and cold (`Worker::dhcpd_unicast`). A frame sent to everyone
was already off the path. Measured with `build/bench 3 instr`: 1219.6,
968.2, 1257.3 and 1228.3 instructions per packet for the four columns,
against 1222.6, 973.1, 1258.3 and 1229.2 before (TCP: 1229.6, 969.2,
1273.3, 1238.3 against 1232.6, 974.1, 1274.3, 1239.2). It is less than
before because of what the first attempt taught: with the server's code
in the program, the compiler had stopped inlining `Worker::parse` into
the IPv4 path and `Worker::tx` into the end of it (8 and 3 instructions
per packet), the third time a small function of the path was lost that
way. Both are now defined in the header and always inlined.

**What a host is told.** Its address and the lease (option 51, with T1 at
half and T2 at seven eighths), the server (54), the subnet mask (1), the
broadcast address (28), the gateway (3), the DNS servers (6), the domain
(15) when `domain=` gives one, and whatever `opt=CODE=VALUE` adds, with
the same pieces as the options of the clients (`hex:`, `str:`, `ip:`).
All of it is sent whether the host asked for it or not: a host ignores
what it does not know, and a list of what each host asked for is state
for nothing. A host that says how long a message it takes (option 57)
gets no more than that, 576 bytes when it says nothing; an option that
does not fit is left out whole, the ones the server makes itself first
in line.

- The gateway is the router's address on the network. `router=A[,B]`
  names others, `router=none` leaves the option out (a network that
  should reach nothing).
- On a subnet that is on several ports (amendment 24) the server belongs
  to the first network of the subnet, a `lan-dhcp` line for a later one
  is refused, and every host is told all the addresses of the router on
  the subnet. The first of the list goes round with the host's address
  (an even address gets 192.168.10.1 first, an odd one 192.168.10.2), so
  the hosts are shared between the ports even though most hosts use the
  first gateway of the list and keep the others as spares. Every port of
  the subnet hears a host that asks everyone; the frames heard by the
  later ports are dropped as not for the router (`not_for_us`), so a
  host is answered once.
- The DNS servers: `dns=A[,B...]` (four at most), `dns=none`, or
  `dns=uplink`, the servers the router's own DHCP client was given by
  the provider (three at most, kept in `Dhcp4::dns` and in the lease
  file of the uplinks). With several uplinks a host is told the servers
  of the uplink it leaves by, since a provider's servers may answer its
  own customers only, and those of the first uplink that has some when
  its own has none. Without a `dns=` key it is `uplink` when an uplink
  takes its address by DHCP and `none` otherwise, with a warning at
  start: the router has no resolver to offer.
- While `dns=uplink` has nothing to say because no uplink has a lease
  yet (a router that has just started, hosts that renew in its first
  seconds), a lease is 60 s whatever `lease=` says: the host asks again
  30 s later and is told the servers then. Without that rule a host that
  renewed at the wrong moment had an address and no name resolution for
  half its lease.

**VLANs.** A server belongs to a LAN network, not to a port, and a
`lan-dhcp` line names the network as the rules do: `lan` for the one of
`lan-ip` (tagged or not, `lan-vlan`), the `name=` of a `lan-net` line, or
`vlan20` when that line gives none. Each network that has a line has its
own range, leases, gateway and options, and a network without a line has
no server. Nothing in the server knows about tags: a request arrives with
the index of the network its tags named (a tag that is no network's
never gets that far, `wrong_vlan`), the pool is the one of that index,
and the answer and the question by ARP leave through the same function
as every frame the router sends to that network, which puts on its tag,
its priority and, for a stacked pair, both tags. A host is known per
network: the same machine on two VLANs has a lease on each, and an
address of one network asked for on another is refused by the server of
the network the host is on.

**Which address.** In this order: the address the configuration gives the
host (`lan-dhcp-host MAC ADDR [NAME]`, inside the range or outside it,
never given to anyone else); the address the host has or had, while
nobody else needed it; the address it names (option 50) when that is in
the range and free; the first free address of the range, looked for from
a place that depends on the host's identifier, so that a host tends to
get the same address from a server that has forgotten everything; the
address whose lease ran out longest ago. A host is known by its client
identifier (option 61) or, without one, by its MAC address. The range is
the upper half of the subnet unless `range=FIRST-LAST` says otherwise
(65536 addresses at most: the last 65535 of a subnet that is larger);
the router's own addresses and the gateways of `router=` are never
given. A range that has nothing left is said once a minute (`no address
left to give to ...`), counted in `dhcpd_full`, and not searched more
than once a second.

A lease that has run out is not forgotten: its address stays the one its
host had, and goes to someone else only when nothing else is free. An
offer that is not taken lapses after a minute.

**Asking before offering.** An address that the host never had is asked
for by ARP before it is offered, and the offer follows `probe=` later
(500 ms by default, 0 to 3000, 0 = no question). When someone answers
who is not the host itself, the address is someone's who set it by hand:
it is left alone for 10 minutes (`... is used by MAC, which has no lease
for it`, counted in `dhcpd_conflict`) and the host is found another one.
The answer is read from the neighbour table, which every worker writes,
so it does not matter which worker the answer reaches. A host that
finds the address in use itself and says so (DECLINE) has the same
effect. Reserved addresses and addresses the host already had are not
asked about.

**The messages.** DISCOVER is answered by an OFFER. A REQUEST is one of
three things (RFC 2131, 4.3.2): the answer to an offer, which names a
server (ours: the lease begins; another: our offer is free again and
nothing is said); a host that comes back and names the address it
remembers; a renewal, sent from the address itself. When no lease says
the address is the host's, the server gives it if it is free (which is
what a server that lost its leases has to do, for the hosts go on using
their addresses) and refuses otherwise (NAK), and the host starts from
the beginning. `authoritative=off` is for a network with another DHCP
server: there the router says nothing about a host or an address it
does not know. RELEASE ends the lease, and only the lease of the address
it names. INFORM is answered with everything but an address. An answer
goes to the host's address when it has one, to everyone when it asks for
that (the broadcast flag) and for every NAK, and else to the address
being given, at the host's MAC address. Not served: requests that came
through a relay (`giaddr`), BOOTP without a message type, option
overload. They are counted in `dhcpd_drop`, with every malformed one.

**From one run to the next.** `lan-dhcp-leases PATH` keeps the leases in
a file of their own (not the one of the uplinks: its lines are many and
change often): one line per lease with the network, the address, the MAC
address, the identifier, the name the host gave and the date it runs out,
written by the main lcore at most every ten seconds during operation
and again at shutdown. Both lease files use exclusive, randomly named
temporary files with mode 0600, synced before atomic replacement. At start it is
read before the workers run; a lease whose network has no server any
more, whose address is out of the range now, or whose host has an
address of its own now is left out, and the start says how many. As for
the uplinks' file, a clock that is before the moment the file was
written cannot say how old a lease is, and the file is not used; a lease
never lasts longer than `lease=` after a restart, whatever the dates
say. Without the file a router that starts again knows nothing, and the
rules above make that mild: a host that names its address gets it, and
the others tend to be offered what they had.

**Station identity.** The Ethernet source must match the hardware
address in the request. Each station gets one dynamic address per pool
even if its client identifier changes. Another station cannot use that
identifier to manage the lease. A DECLINE must name this server and
the station's active lease. Each station can quarantine one address at
a time for ten minutes. A station able to spoof Ethernet addresses can
still present multiple identities. DHCP provides no proof of identity.

**Verified.**

- Unit tests (`test_dhcp_server`, 228 checks, the real worker code with
  1, 2 and 4 workers behind the simulated NIC): the settings and what is
  refused; a whole exchange with every field and option of the OFFER and
  the ACK, the event, the renewal, `rss_mismatch` 0 and a hand-off for
  each request the NIC gave another worker; the broadcast flag; the
  choice of an address in each of the cases above; the question by ARP,
  its answer by a stranger and by the host itself; DECLINE, RELEASE, a
  lease that runs out, a range of three addresses with four hosts; the
  three kinds of REQUEST with and without `authoritative`; hosts of the
  configuration; INFORM; the options, the message size, `router=none`;
  `dns=uplink` before and after the uplink's lease; a subnet on two
  ports; a network on a VLAN beside one without a server; three
  networks with a server each (untagged, VLAN 20 with a priority, the
  stacked pair 7.30) with the tags of every answer and question, a
  renewal, a refusal and an address in use on the VLAN, the same machine
  on two of them, a restart; the network of `lan-ip` on a VLAN; malformed
  requests, a relay, a flood; the text of the file, what is read from it
  and what a restarted router does with it; the metrics. Thirty-three
  rules were taken out one at a time and the tests run again: each time at
  least one check failed.
- `tests/e2e-lan-dhcp.sh`, through the kernel, with busybox `udhcpc` as
  the hosts on a bridge in front of the router's TAP device: a host gets
  an address of the range with everything it should be told, reaches
  the router and the Internet; a host of the configuration gets its own;
  a host that names an address, asks for answers to everyone and sends
  no identifier gets the one it named; `natrouter ctl leases` and the
  file list them; a renewal, a release and a new request keep the
  address; a router that starts again reads the file, confirms a host
  that renews and gives a host that starts over the address it had; and
  with a range of two addresses, one of them in use by a host that set
  it by hand, the first host gets the other one, the second gets none,
  and the router says both; and with a second network on VLAN 20 (the
  hosts on a VLAN interface, the bridge passing the tagged frames), each
  host gets the address, gateway and DNS server of its own network, a
  host of the configuration its own on the VLAN, a renewal is answered
  there, and the leases of both networks survive a restart. 72 checks,
  about 25 seconds.
- Not verified: anything on the X710 (a frame to everyone on a real card
  should reach a worker like any other, but it has not been seen
  there). Clients other than busybox's and the tests' own: Windows,
  Android, iOS, a printer, a PXE boot. A network with a second DHCP
  server. A range of thousands of addresses (the search for a free one
  is linear, and the copy for the main lcore is the whole list).
  The dashboard displays active leases divided by capacity per network.
  The Prometheus alert fires at 90% for five minutes.
- Not built: a relay or requests from one; BOOTP; DHCPv6 for the hosts
  (addresses or DNS servers); a DNS resolver or cache in the router, and with it names for
  the hosts it gave addresses to; classless static routes (option 121)
  as a ready-made key, though `opt=121=hex:...` sends it; different
  options for different hosts; a change of the reserved hosts while the
  router runs; the leases given back or ended through the control
  socket.

### The packet path of a burst

A worker takes up to 32 frames from a port at a time and goes over them
twice (`Worker::burst`):

1. **Look-ahead.** The headers of all the frames are fetched, then read, and
   the tables are asked for the flows of all the TCP and UDP packets at
   once: IPv4 from the LAN, the mapping of the source endpoint and then the
   session; IPv4 from the WAN, the session (the mapping is an array entry,
   which is fetched); IPv6, the firewall session. The hash table fetches the
   memory of all the keys before it compares any, so the cache misses of a
   burst overlap instead of following each other.
2. **The packet path proper**, one packet after the other, unchanged, which
   finds its lookups answered.

- What the first pass finds is a guess and nothing more. The second pass
  checks each guess against the entry it names (the mapping or the session
  holds its own key) and makes the plain lookup when it does not fit. So
  the first pass decides nothing and changes no packet; a frame it
  misreads, a flow created or removed earlier in the same burst, a
  hairpinned packet: each only costs a second lookup. A new flow costs one
  lookup more than before.
- A session entry is 32 bytes (IPv4) or 64 bytes (IPv6) and aligned, so
  that it never crosses a cache line: one fetch per entry is enough. Per
  worker that is 8 MB and 16 MB of ordinary memory for the default 262144
  sessions.
- The look-ahead only helps a worker that receives real bursts. Packets
  handed over by another worker and held packets do not go through it.

The IPv4 header checksum is verified (it was not before; RFC 1812, 5.2.2)
and the NIC does the work:

- The X710 verifies it on reception and marks each buffer. A buffer marked
  "good" whose packet the NIC recognised as plain IPv4 is accepted without
  computing anything. A tunnelled packet is not taken on that mark, which
  is then about the inner header.
- Everything else is computed by the worker, on 20 bytes: no mark (TAP, or
  a device without the feature), and also "bad", so that a NIC that is
  wrong about a packet cannot make the router drop it.
- A wrong checksum drops the packet before it creates any state
  (`bad_csum`). `csum_sw` counts the headers the worker had to compute: on
  the X710 it should stay near zero.
- Nothing is left to the NIC on transmission. NAT patches the checksums
  incrementally (RFC 1624), a few additions per packet; preparing a packet
  for the offload costs as much, and on the X710 any transmit offload
  other than the one below moves the driver from its vector transmit path
  to the slow one (`I40E_TX_VECTOR_OFFLOADS` in the driver), which costs
  4.5 ns per frame (measured for the VLAN tag: "VLAN tags and the NIC"
  above).

Two smaller things:

- Sent buffers are returned to the pool in bulk (`MBUF_FAST_FREE`), when
  the device offers it. The condition is the router's to keep: every
  buffer comes from the one pool, is never shared and has one segment.
  Jumbo frames keep to it by making every buffer larger ("Jumbo frames on
  the LAN" below).
- The clock is the TSC times a constant, shifted (as the Linux kernel does
  it), in place of a 128-bit division: 5.3 ns per reading against 6.7 ns,
  most of which is reading the TSC. It runs slow by less than one part in
  10^9, 0.1 ms per day.

Measured with `build/bench`: the worker code on one core of the w7-2595X,
synthetic UDP packets of established flows picked at random, from
`Worker::burst` to the end of `Worker::flush`, buffers in random order.
Nanoseconds per packet, before and after this work:

| Flows | IPv4 LAN to WAN | IPv4 WAN to LAN | IPv6 out | IPv6 in |
|---|---|---|---|---|
| 1,000 | 102 → 56 | 83 → 47 | 84 → 59 | 90 → 62 |
| 60,000 | 174 → 61 | 119 → 52 | 112 → 63 | 111 → 66 |
| 960,000 (60,000 mappings, 16 remotes each) | 246 → 67 | 192 → 56 | 216 → 75 | 200 → 76 |

Where the gain comes from: fetching the headers of the burst first gives
about 30 ns with few flows (102 to 73 for IPv4 out) and little with many;
the lookups of the burst at once give the rest, and almost everything with
many flows (246 to 73); aligning the entries takes IPv6 with 960,000 flows
from 120 to 76. Without the NIC's mark the worker's own checksum adds
1.5 ns.

Several uplinks and ports on any card (2026-12-12) cost about 2 ns per
packet in the same benchmark, with one uplink and two ports as before:

| Flows | IPv4 LAN to WAN | IPv4 WAN to LAN | IPv6 out | IPv6 in |
|---|---|---|---|---|
| 1,000 | 57.9 → 59.7 | 47.7 → 49.8 | 58.0 → 60.1 | 61.5 → 63.4 |
| 60,000 | 62.5 → 65.3 | 52.6 → 54.4 | 61.9 → 64.1 | 65.3 → 67.3 |
| 960,000 | 67.5 → 70.0 | 57.1 → 58.8 | 74.3 → 76.2 | 75.9 → 77.6 |

It is not one thing that could be taken out: the worker executes 5 to 6 %
more instructions per packet (IPv4 out 1352 → 1422, in 1049 → 1106; IPv6
out 1246 → 1326, in 1236 → 1299), spread over the places where a constant
became a table read: the port and the MAC address of a network, the
neighbour table of a link, the pool and the owner table of an uplink, the
uplink in the session key. `build/bench LCORE instr` prints that count
(from the processor's own counter, through `perf_event_open`), which does
not move from run to run as the nanoseconds do. Not measured: the cost
with two uplinks configured, where each outbound packet also reads the
word that says which uplinks are alive.

Link-time optimisation and no assertions of the standard library are the
defaults of the build since 2026-12-13 (`b_lto=true`, `b_ndebug=true` in
`meson.build`; before, `-O3 -march=native` alone, with
`-D_GLIBCXX_ASSERTIONS`). Same benchmark, same day, before and after:

| Flows | IPv4 LAN to WAN | IPv4 WAN to LAN | IPv6 out | IPv6 in |
|---|---|---|---|---|
| 1,000 | 59.8 → 55.5 | 49.4 → 46.5 | 60.1 → 59.4 | 63.4 → 61.1 |
| 60,000 | 65.4 → 61.1 | 54.5 → 51.7 | 64.3 → 63.6 | 67.2 → 64.9 |
| 960,000 | 70.4 → 66.0 | 59.0 → 56.2 | 76.3 → 75.1 | 77.6 → 75.1 |

In instructions per packet: IPv4 out 1422.7 → 1259.6, in 1108.2 → 978.2,
IPv6 out 1333.3 → 1270.3, in 1301.3 → 1244.3. The assertions alone are
about 2 % of them (1394.5, 1083.0, 1313.1, 1281.1 without them and without
link-time optimisation) and 1 % of the time; the rest is the link step
inlining across source files, which the compiler cannot do one file at a
time. It reaches the router's own code only: the DPDK libraries are not
compiled for it. The sources have no `assert()`, so `b_ndebug` takes out
nothing else. Also tried, and not kept:

- A position-dependent binary (`-fno-pie -no-pie`, no `-fPIC`): the same
  within 0.4 % of the instructions, no difference in time.
- Profile-guided optimisation, with the benchmark as the training run:
  48.6, 41.5, 51.5 and 56.7 ns at 1,000 flows (1092.5, 819.7, 1100.1 and
  1109.1 instructions). The largest gain, and the least sure: the profile
  was made by the load that then measured it, real traffic takes other
  branches, and the build would need a training run each time the packet
  path changes. Worth another look with a profile taken from the router
  under real traffic.
- `-march=native` puts no 512-bit instruction in the worker's code (GCC
  prefers 256-bit vectors on this processor), so the lower frequency this
  machine runs AVX-512 at does not come into it. The 512-bit code in the
  binary is all in the libraries linked in; of those the router runs,
  the i40e driver has AVX-512 receive and transmit functions, which it
  chooses or not when the port starts. Read in its source, not seen on
  the card: it takes the widest functions the EAL allows, and the EAL
  allows 256 bits unless started with `--force-max-simd-bitwidth=512`,
  which the router never gives. So the AVX2 functions, as wanted here.
- The DPDK installed on this machine (sources and build directory in
  `~/Téléchargements/dpdk-26.07`, the same files as in `/usr/local`) was
  built `release`, `-O3 -march=native`, static, with no debug switch on
  (no `RTE_ENABLE_ASSERT`, no mbuf or mempool debug, no fast-path trace
  points). Left as it is: no link-time optimisation, which would tie its
  libraries to the exact compiler that made them, and 32-byte receive
  descriptors (`RTE_NET_INTEL_USE_16BYTE_DESC` not set). Neither can be
  measured here: `bench` has no driver in it, and the switch stops at
  1 Gbit/s.

Checked with the new defaults: the unit tests, the three end-to-end tests
on TAP devices and the package build (section 9). Not run again: anything
on the X710.

Hugepages (2026-12-13). Every number above was measured with the EAL on
ordinary memory (`--no-huge`), which is not how a router in service runs.
`build/bench LCORE huge` gives the EAL the machine's hugepages instead:
the packet buffers and the hash tables are then on 2 MB pages; the session
and mapping arrays are ordinary memory either way, in the router as in
the benchmark. Same build, same day, without → with (the median of three
runs each, which agree within 2 ns):

| Flows | IPv4 LAN to WAN | IPv4 WAN to LAN | IPv6 out | IPv6 in |
|---|---|---|---|---|
| 1,000 | 55.8 → 46.9 | 48.7 → 38.9 | 58.6 → 50.5 | 60.8 → 50.5 |
| 60,000 | 61.1 → 51.5 | 52.6 → 42.9 | 63.0 → 55.0 | 64.7 → 54.7 |
| 960,000 | 66.1 → 55.9 | 56.9 → 46.7 | 74.6 → 67.0 | 74.7 → 64.8 |

8 to 10 ns per packet in every cell, for the same instructions per packet
(1265.6, 1000.2, 1271.3 and 1245.3 both ways): what is saved is the
translation of addresses, not work. The gain is the same with 1,000 flows
as with 960,000, so it is not the size of the tables that makes it; which
part comes from the buffers and which from the hash tables was not
separated. To compare a change with the reference numbers of this
section, run the benchmark without `huge`, as they were. The router
itself started with hugepages and without root on two null devices (four
workers and the shaper, default buffers) takes 122 pages of 2 MB and
gives them all back when it ends. On the X710, the two-port live test
with hugepages (`HUGE=1`) passed the same day, every check: TCP at 928
and 927 Mbit/s (IPv6 912), `rss_mismatch` 0, `rx missed` 0, no drop
counter moved. At the 1 Gbit/s of the switch that shows the router
works on the card with hugepages, not what they gain there. Not run
with them: the one-cable live test and `hw-steer-test`.

What these numbers are not: a throughput of the router. The benchmark has
no NIC in it (no driver, no buffer recycling), and its packets sit in the
L2 or L3 cache when the worker reaches them, about where a NIC leaves
them. Not verified on the X710: that it marks the buffers as its driver's
source says
(`csum_sw` will tell), the bulk freeing, and any gain in packets per second
(section 8, item 1).

**The tables of the packet path, and three smaller things** (2026-12-15,
amendment 28). A review measured where the instructions of a packet go
(a sampler in a copy of the benchmark): a quarter of an IPv4 packet from
the LAN was inside `rte_hash`, DPDK's cuckoo table, which had been there
since the first version without ever being compared with anything.

- **A table without keys** (`src/tagtable.hpp`, `TagTable`) in place of
  `rte_hash` for the mappings, the sessions, the IPv6 firewall and the
  flows between LAN networks. A line of 64 bytes holds eight tags of 16
  bits and eight values of 32 bits; the value names the entry, and the
  entry holds the key (a session has its addresses and ports), where the
  packet path compares anyway since everything the look-ahead finds is a
  guess. A lookup reads one line and then the entry; `rte_hash` read a
  line of buckets, a line of its own copy of the keys, and then the
  entry. The look-ahead is as before: the lines of a whole burst are
  fetched, then read.
  - The hash is the keyed one of `src/hash.hpp`, as amendment 23 wants:
    its low bits choose the line, its high 16 the tag. A key has a
    second line, chosen from the first and the tag, for when the first
    is full; a line counts the keys it sent away, so the second is read
    only then. The table has four places per entry. A key that finds
    both lines full is refused like a key in a full table (sixteen keys
    would have to fall together under a key nobody outside knows).
  - A guess whose tag fits by chance (one in 65,536 per place taken in
    the line) costs the plain lookup, as any stale guess.
  - Memory as before: 32 MB for a table of a million sessions.
  - The table of the hosts (`host-share`) stays `rte_hash`: it is asked
    when a session is made, not per packet.
  - `test_tag_table`: against a map, 600,000 steps, with tables so
    small and hashes so alike that second lines and refusals happen.
- **One fold per checksum** (`csum_delta16`, `csum_delta32`,
  `csum_apply` in `src/net.hpp`; `rewrite` in `src/worker.cpp`, now
  always inline and taking the TTL with it). The changes of address,
  port and TTL are added up and folded once into the IPv4 checksum and
  once into the TCP or UDP one, where there were six rounds of load,
  fold and store. The same bits come out.
- **IPv6 prefixes compared as two words** (`in6_match`): with a length
  the compiler does not know, `memcmp` was a call into the C library for
  every prefix a packet is compared with.
- **The owner of an IPv6 flow from its session** (`Fw6::known`,
  `Worker::ip6_in`). Only the owner of a flow opens a session, after the
  owner check; so a guess that holds in this worker's table says the
  flow is this worker's, and the 36 table reads of `owner6()` are for
  the packets without a session. `rss_mismatch` still compares the
  card's queue with that owner. The rule it rests on, to keep: nothing
  may open an IPv6 session before the owner check.

Instructions per packet (`build/bench 3 instr`), before → after:

| | IPv4 LAN to WAN | IPv4 WAN to LAN | IPv6 out | IPv6 in |
|---|---|---|---|---|
| UDP | 1217.1 → 947.8 | 966.6 → 785.9 | 1251.7 → 956.3 | 1222.7 → 965.2 |
| `tcp` | 1227.1 → 955.8 | 967.6 → 786.9 | 1267.7 → 975.3 | 1232.7 → 978.3 |
| `vlan` | 1267.4 → 998.1 | 1004.6 → 823.9 | 1302.1 → 1006.6 | 1260.7 → 1003.2 |

Nanoseconds per packet (`build/bench 3 huge`, the same hour, the
unchanged tree three times and the new one five; the runs of one build
are within 0.4 ns of each other), before → after:

| Flows | IPv4 LAN to WAN | IPv4 WAN to LAN | IPv6 out | IPv6 in |
|---|---|---|---|---|
| 1,000 | 44.5 → 34.2 | 37.5 → 29.6 | 48.2 → 34.8 | 48.8 → 36.1 |
| 960,000 | 56.9 → 42.2 | 47.7 → 35.9 | 65.9 → 40.7 | 64.6 → 41.1 |

Measured by the same review and not taken: a fast path for frames
without a tag (44 instructions, almost no time, and 7 to 8 instructions
more on tagged frames from the uplink); the last next hop kept per
worker (2 to 3 ns out, but the hardware address of an evicted entry
could be used a millisecond longer); a build trained on the benchmark
(about 10 % more, with a profile that knows only established flows on
one worker); no stack protector (1 ns on IPv6). Tried without gain:
bursts of 64, `route4`, `nat_out` and `nat_in` forced inline, the
neighbour lookup rewritten, `-fno-plt`, a mapping padded to 16 bytes.
Only on the benchmark and on TAP devices so far: nothing of this has run
on the X710 (section 8, item 17).

### Idle sleep

A DPDK loop never blocks: it asks the card for packets again and again, so
each worker and the shaper kept a core at 100 % whether packets came or
not. Since 2026-12-12 a loop that has had nothing to do sleeps
(`src/idle.hpp`; setting `idle-sleep`, microseconds, default 100, 0 to
1000, 0 = never sleep, which is the behaviour before). Since 2026-12-15
the sleep is what such a loop does only where it cannot wait for an
interrupt: the next part, "Waiting for an interrupt". When a loop stops
polling is the same rule in both.

The rule, the same for a worker and for the shaper, with S the setting:

- a round that had work is followed by the next round at once. Work, for a
  worker, is a packet taken from a port or from a hand-off ring; for the
  shaper, a packet taken from a worker's ring, a packet sent, or a packet
  still in a queue (it waits for tokens and must leave the moment they are
  there: the shaper never sleeps on a backlog);
- a loop without work for less than S goes on polling. Traffic with gaps
  shorter than S never meets a sleep;
- after that it sleeps between two rounds: a quarter of the time it has
  been idle, so S/4 first, and S once it has been idle for 4 S;
- the first round with work puts it back to polling.

What a sleeping loop still does, once per round: everything a round does.
A round sends all it buffered before it ends (`flush`), so nothing waits
in a buffer over a sleep. The timers (expiry of the tables, router
advertisements, the watch on the uplinks, held packets) are looked at once
a round; they count in milliseconds, and the expiry goes one step forward
per millisecond seen, which is why S cannot be above 1000: at 1000 a round
comes about every 1.007 ms and the expiry round takes a few per cent
longer than its 8 s. The sign of life for the watchdog is stored every
round as before.

What it costs:

- **The first packet after a quiet moment waits for the end of a sleep**:
  S at most, plus the time the core takes to wake. A packet that crosses
  two sleeping lcores (a hand-off, or a worker then the shaper) can wait
  twice.
- **A core that sleeps is clocked down by the processor.** Here the
  sleeping lcores sit near 900 MHz and climb to 3 to 4.6 GHz within some
  tens of milliseconds of traffic (governor `powersave` of `intel_pstate`
  with hardware P-states). The first packets of a burst are processed at
  the low clock.
- **The receive ring must hold what arrives during a sleep.** It has 1024
  descriptors per queue. The longest sleep seen for S = 100 was 281 us; at
  1 Gbit/s, minimum-size frames all on one queue are 1.488 million per
  second, 418 in that time: it fits. On a 10 Gbit/s link the same burst is
  1488 frames in 100 us and would be lost in part (`rx missed`): there,
  set `idle-sleep` to 50 or less, or to 0.

The steering is not concerned: which worker owns a packet does not change,
only when the worker looks.

Two things the sleep itself needs. The kernel wakes a thread up to 50 us
late to group timers; each sleeping thread asks for none of that
(`PR_SET_TIMERSLACK`), or a sleep of 20 us takes 75. And the time asleep is
counted, per worker and for the shaper: the statistics print the share of
the time since the statistics before (`asleep, of the time since the last
statistics: workers 99 99 99 99 %, shaper 99 %`), and the metrics
`natrouter.worker.sleep.time` and `natrouter.shaper.sleep.time` carry it
(section 9). A worker near 0 % asleep is busy, or receives packets less
than S apart.

Measured on the w7-2595X, 2026-12-12:

| Sleep asked | Real sleep, median | Worst of 2 s | Wake-ups per second |
|---|---|---|---|
| 50 us | 54 us | 179 us | 18 000 |
| 100 us | 106 us | 281 us | 9 400 |
| 250 us | 257 us | 586 us | 3 900 |
| 1000 us | 1007 us | 1215 us | 990 |

The router itself, on two TAP devices without traffic (4 workers and the
shaper, processor time of each thread over 5 s):

| `idle-sleep` | Each worker and the shaper |
|---|---|
| 0 | 100.4 % |
| 100 | 2.4 % |
| 1000 | 0.4 % |

A TAP device costs a system call per look; a look at a queue of the X710
is a read of memory, so the 2.4 % should be lower there. Not measured.

The delay, as a LAN host on a TAP device sees it pinging the router:

| `idle-sleep` | One ping every 10 ms, mean round trip | Flood ping, mean round trip |
|---|---|---|
| 0 | 0.147 ms | 3 us |
| 100 | 0.212 ms | 3 us (5 to 6 us in the first flood after a quiet moment: the clock of the core) |
| 1000 | 0.771 ms | 3 us |

Sparse packets each find the worker asleep and wait 65 us on average at
S = 100; packets that follow each other closely meet no sleep at all.
`build/bench` does not see any of this: it calls the packet path, not the
loop.

Considered and not taken:

- the wait instructions of the processor (`UMWAIT`, `TPAUSE`, through
  `rte_power`): the thread never leaves user mode, so the core still shows
  100 % and saves little;
- receive interrupts (`rte_eth_dev_rx_intr_enable` and `rte_epoll_wait`):
  a core then sleeps until a packet comes, nearer to 0 %, with a wake-up
  that is not shorter (290 us from the deepest sleep state of this
  processor). The reason against was in amendment 18. Taken on
  2026-12-15, at the user's wish: the next part, and amendment 27.

On the X710 with the sleep on (the default, 100 us): one run of the
two-port live test on 2026-12-13, every check passed, with TCP at the
speed of the link as before the sleep (16 streams, 928 Mbit/s up and
925 Mbit/s down in IPv4, 913 and 912 in IPv6), `rx missed`, `rx
no-buffer` and `tx_drop` 0 on both ports, `rss_mismatch` 0; and one run of
the one-cable live test, the same. The share of time the lcores sleep on
the card when it is idle, and the delay of a packet after a quiet moment,
were measured on 2026-12-15: the table of the next part. Not looked at:
anything above 1 Gbit/s.

### Waiting for an interrupt

The sleep above wakes each lcore 9 500 times a second to look at empty
queues. That is little processor time, but a core that is woken that often
never reaches its deep idle states: on this machine it stays in C1E. Since
2026-12-15 an lcore with nothing to do waits instead, where the ports allow
it, until something happens (`src/idle.hpp`, `src/idle.cpp`: `Waiter`;
amendment 27). Nothing is to be set for it. The router chooses twice:

- **at start, between waiting and sleeping.** Every port is set up with
  interrupts for received frames asked for (`intr_conf.rxq`), and every
  receive queue a worker polls is added to that worker's epoll instance
  (`rte_eth_dev_rx_intr_ctl_q`; `waiters_open` in `src/main.cpp`). If every
  port takes both, the lcores wait. If one does not, all of them sleep by
  the clock as before, and the start message names the port and what it
  answered. All or nothing: a worker polls a queue of each port, and one
  queue it must look at by the clock makes the wait on the others useless.
  A port that does not start with interrupts asked for is set up again
  without them. Setting `idle-interrupt`: `auto` (the default) is the
  above, `on` makes the fall-back a start error, `off` is the sleep on any
  port; `on` with `idle-sleep 0` is refused;
- **while it runs, between polling and waiting.** Under traffic nothing has
  changed: a round that took packets in is followed by the next at once.
  `idle-sleep` (S, 100 us) is now the time a loop goes on polling after its
  last packet; then it waits, and the first packet puts it back to
  polling. Traffic with gaps shorter than S never meets a wait.

At start: `idle: an lcore without packets for 100 us waits until one
comes, woken by an interrupt of its port (and every 10 ms for its timers)`,
or the line of the sleep with the reason (`idle sleep: ... (no interrupts
for received frames: the driver of the LAN2 port has none for its receive
queues)`). The X710 on `vfio-pci` and TAP devices have them; a null device
has not.

What a loop does once it has been idle for S (`Worker::run`,
`shaper_loop`), in this order:

1. `arm()`: it sets a word, "about to wait", and arms the interrupts of its
   queues;
2. one whole round more: the last look;
3. if that round found nothing either, `wait()`: `epoll_wait`, for 10 ms
   at most (`IDLE_WAIT_MAX_MS`);
4. `disarm()`: the word is taken back; then the next round.

What ends a wait:

- a frame on one of its receive queues: the X710 has an interrupt per
  queue, which `vfio-pci` hands over as an eventfd; a queue of a TAP device
  is a descriptor that becomes readable;
- another lcore that left it work, through an eventfd each lcore has for
  that (`Shared::wake`): a packet in its hand-off ring (`flush_handoff`), a
  message for the DHCP clients or server passed to worker 0 (`Shared::ctl`),
  a packet for the shaper (`flush_shape`), a change of the configuration
  for which every worker stops (`Shared::change`), a question of the main
  lcore to worker 0, the stop;
- its time, 10 ms, for the timers.

The shaper has no receive queue: it waits on its eventfd alone, and never
with a packet in a queue (a backlog is work, as before).

**Nothing may be lost between the last look and the wait.** The order is
fixed on both sides. The one that waits says so first and looks after. The
one that leaves work does the work first (the ring) and reads the word
after, and each side has a full memory barrier between its write and its
read (`Waiter::arm`, `Waiter::wake`): one of the two then always sees the
other. The interrupts have the same hole and the same answer: arming one
makes the card forget the frames that came before, so they are armed
before the last look, not after it. A `wake()` writes to the eventfd only
when the other lcore is waiting or about to; the eventfd is
level-triggered and read empty when the wait returns, so a wake-up that
came for nothing costs one round.

That word is the shared state amendment 18 would not have: one cache line
per lcore, written by its owner twice per wait and read by the others at
the end of `flush_handoff` and `flush_shape`, once per buffer of packets
handed over, never per packet. Under load nobody waits, so nobody writes
it. `bench 3 instr` after the change: 1217.1 / 966.6 / 1251.7 / 1222.7
(before: 1218.6 / 968.2 / 1254.3 / 1225.3); with `tcp` 1227.1 / 967.6 /
1267.7 / 1232.7; with `vlan` 1267.4 / 1004.6 / 1302.1 / 1260.7; with
`strip` 1267.4 / 965.6 / 1302.1 / 1221.7. Two things it took to stay
there, both of the kind section 3 already knows: `flush()` tests its
buffers before it calls `flush_handoff` and `flush_shape` (with the wake
in them they were no longer inlined: 1.1 instructions per packet), and
`NeighTableT::lookup` is always inline (the code added for the interrupts'
processors, far from the path, had the compiler leave the IPv4 lookup out
of line: 37 instructions per packet out, 27 in).

**What a wait changes for the timers.** A round still does everything a
round does, but the rounds of an idle lcore come 10 ms apart instead of
100 us:

- the expiry of the tables goes one step forward per millisecond seen. The
  steps a wait jumped over are made right after it
  (`Worker::expire_missed`, 11 at most), or a table would take ten times
  its 8 s to be gone through;
- a worker that holds something whose time is shorter than that does not
  wait but sleeps by the clock as before (`Worker::settled`): a packet
  held until a neighbour answers (another worker may learn the neighbour,
  and wakes nobody for it), a review of its sessions after a change of the
  rules (paced by rounds);
- the rest counts in tens of milliseconds or more and is 10 ms late at
  most: router advertisements, the watch on the uplinks, the DHCP clients
  and server, the fragments held, the sign of life for the watchdog.

**What the wait brought to light beside it.** A worker that polls finds
the things that come to it in the order they came, a few to a round. A
worker that waits is woken by several at once, and reads them in the
order of its round: its ports, then the rings, by the number of the
worker they come from. One rule had counted on the first without saying
so: an ICMP error between LAN networks whose half was not there yet was
dropped at once, although the note that makes the half was already in a
ring. It is now kept until the rings have been read, as an answer is
("Between LAN networks" above has the rule and the count: 95 of 300 such
errors got through with the wait before it, 300 after). Anything new that
one lcore tells another must be read with that in mind: what is told
first is not what is read first.

**What the X710 needs** (found on the card, 2026-12-15; none of it shows on
TAP devices):

- *The interrupt of a queue is armed before a wait and never turned off.*
  The first version turned it off after each wait, as the library's
  example does (`rte_eth_dev_rx_intr_disable`). With the interrupt of a
  queue off, the X710 keeps a received frame to itself until the interrupt
  is armed again or more frames come. Seen three ways: a ping of the
  router's own address took 18.3 ms on average, with 0.9 % lost, where
  the lcores slept by the clock beside a port without interrupts (0.74 ms
  with the interrupts left on); the live test in that setup gave 313 ms
  for a sparse ping, 16 of 60 UDP sockets answered and 124 Mbit/s for the
  downloads (1.2 ms, 60 of 60 and 900 Mbit/s with them on); and with
  `idle-sleep 1000`, an answer that came 0.6 or 0.8 ms after another one,
  to an lcore still polling, was seen only when that lcore armed again
  (1.74 and 1.56 ms, against 1.05 and 1.02). Left on, the card raises one
  interrupt per arming and no more (1 interrupt for 5 000 frames on a
  queue never armed again; 2 100 interrupts for 2 098 waits that a frame
  ended), so a loop that polls is not interrupted. Under 8 parallel
  downloads the live test counted 5 508 interrupts for 138 000 frames:
  the waits of lcores between two bursts. `rte_eth_dev_rx_intr_disable`
  is called nowhere, also not at start and not where the lcores end up
  sleeping by the clock. A card that goes on raising interrupts while
  armed would pay for their handling under a loop that polls; the live
  test counts them for that.
- *Each queue's interrupt is handled on the processor of its lcore.* The
  kernel puts the interrupt of a queue on a processor of its choice, and
  that one then wakes the lcore's: two processors come out of C6 one after
  the other in front of the frame. At start the router writes the lcore's
  processor into `/proc/irq/N/smp_affinity_list` for the vector of each
  queue (`irq_pin`; vector q + 1 for queue q, as the Intel drivers count;
  found in `/proc/interrupts` by the name `vfio-pci` gives it), and says
  so: `WAN port 0: the interrupt of each receive queue is handled on the
  processor of its lcore`, or that it could not and why. Measured before
  it was built in, by hand: 1.41 ms to 1.30 ms for a sparse ping, 1.35
  to 1.28 ms for one every 10 ms. It needs root, which the service has;
  nothing is to be undone at stop, the interrupts go with the device.
- With interrupts asked for, the driver takes its own events (the link)
  by an interrupt in place of an alarm every 50 ms. The link messages
  come as before; seen for the link coming up at start only.

**What a TAP device needs.** Its driver reads a queue only after the
handler of a signal has run, which the kernel sends to the process when a
frame comes. The wait can be over before that handler ran on another
thread: the round after it then read nothing and the lcore waited again,
for all of its 10 ms (seen as pings of 10 ms through an idle router while
every check of the end-to-end test passed). `Waiter::wait` raises that
signal on its own thread when something ended the wait.

**What it costs: the first packet after a quiet moment waits for a core to
wake from a deeper sleep**, and for one core after the other when it
crosses several lcores (a hand-off, a worker then the shaper). Packets
that follow each other closely meet none of it, and the throughput is
what it was.

On the X710 (port 0 as the uplink, a TAP device as the LAN, 4 workers; an
idle router for 5 s, then pings from the LAN host through the router to a
host of the home network, the kernel on port 1; `tests/idle-report.py` for
the first three columns):

| How the lcores idle | Each worker, of a core | Back from a wait or a sleep | Idle state of its core | Ping every 200 ms | Ping every 10 ms |
|---|---|---|---|---|---|
| wait for an interrupt (the default there) | 0.35 % | 99 /s | C6, 97 to 99 % | 1.31 ms | 1.21 ms |
| sleep, `idle-interrupt off` | 1.36 to 1.40 % | 9 555 /s | C1E, 95 % | 1.06 ms | 1.04 ms |
| polling, `idle-sleep 0` | 99.9 % | 0 | none | 0.90 ms | 0.89 ms |

The downloads of the live test ran at 890 and 895 Mbit/s with the wait
and at 900 Mbit/s with the sleep (the run with a third port), `rx missed`
0, `rss_mismatch` 0; they were not run that day with every lcore
polling. A ping is the worst case here: its
request comes in by the TAP device, which has no RSS, and its answer is
ICMP, so both are handed from one worker to another, and each hand-off
wakes one more core. TCP and UDP between two ports of the card reach
their worker without that (not measured: the second port was in use).

On two TAP devices (4 workers; pings from the LAN host to the far side):

| How the lcores idle | Each worker, of a core | Back from a wait or a sleep | Idle state of its core | Ping every second | Ping every 10 ms |
|---|---|---|---|---|---|
| wait for an interrupt | 0.19 to 0.26 % | 100 /s | C6, 90 to 97 % | 0.32 to 0.35 ms | 0.28 to 0.31 ms |
| sleep, `idle-sleep 100` | 1.34 to 1.41 % | 9 550 /s | C1E, 95 % | 0.42 to 0.44 ms | 0.33 ms |
| sleep, `idle-sleep 1000` | 0.3 % | 992 /s | C1E | 0.87 ms | 0.75 ms |
| polling | 99.8 % | 0 | none | 0.21 ms | 0.16 ms |

With the shaper in the path (5 lcores) the wait costs more than the sleep:
0.87 to 1.0 ms against 0.53 to 0.58 ms for a sparse ping, four cores
woken from C6 one after the other. C6 has an exit latency of 290 us in
this processor's table; about 100 us per core is what the pings show.

Counted: the statistics print, under the line of the time asleep, `waits
for an interrupt, ended by a frame or another lcore / all: workers
48/1835 312/2103 252/2043 206/1997, shaper 161/1955` (the rest ran out of
time: 100 a second on an lcore with nothing to do), and the metrics
`natrouter.worker.waits` and `natrouter.shaper.waits` carry the same
(section 9). The time waited is in the time asleep.

One rule here has no test that fails without it: the memory barrier in
`Waiter::wake`. The two sides must meet within some tens of nanoseconds
for its absence to show. A model of the two sides alone, with real waits,
lost wake-ups in 2 of 13 runs without the barrier (5 of 39 540 exchanges,
1 of 60 000) and in none of 4 runs with it; the unit test of the order
(`test_idle_wait`) passed without it in every run. It rests on the
reasoning above, and the comment at the barrier says so.

Late and lost answers that are not the wait's: port 0 damages a few
received frames, mostly the first after a short pause (section 8, the
live tests; `rx_crc_errors`). A probe that sends pings in pairs, 250 to
500 us apart (`tests/ping-pairs.py`), saw it in the same numbers with every lcore polling
(`idle-sleep 0`: 9 second answers later than 20 ms and 24 lost of 1 200,
38 damaged frames) and with the wait (9 and 14, 38 damaged frames). The
same probe on TAP devices: 800 pairs, none late, none lost.

### Jumbo frames on the LAN

`lan-mtu N` (1500 to 9000, default 1500) sets the largest IP packet of the
LAN link, for all its networks. Above 1500 the LAN port takes jumbo frames.
The WAN link stays at 1500 bytes, always.

What it is for, and what it is not for:

- It makes nothing faster towards the Internet: the WAN link and the path
  behind it carry 1500 bytes. TCP sorts this out by itself, each end
  announces the segment size its own link takes and the smaller one is
  used, so a LAN host with an MTU of 9000 sends 1500-byte packets to an
  Internet server whatever the router does.
- It is for a LAN whose hosts use jumbo frames among themselves (a NAS and
  the machines that read from it). That traffic does not pass through the
  router, but every device on a link must agree on its MTU, the router
  included. A router left at 1500 on such a LAN silently loses every long
  packet a host sends it (its NIC drops the frame), and the host never
  learns why. With `lan-mtu` the router receives the packet and does what a
  router must: fragments it or answers with the size that passes.
- Through the router, only what stays on the LAN keeps its size:
  hairpinned packets and pings to the router. Routing between LAN networks
  (section 8, item 6) would be the first real carrier of jumbo frames.

The buffers:

- One frame is still one buffer, from the one pool: the packet path reads
  headers at fixed places in the first segment and the bulk freeing of
  sent buffers needs it (above). So with `lan-mtu` above 1500 every buffer
  of the pool grows to hold the longest frame, 9088 bytes for an MTU of
  9000 against 2048, wherever the buffer is used. Two pools (large
  buffers for the LAN port's reception only) would save memory and lose
  the bulk freeing, since a transmit queue that frees in bulk takes
  buffers of one pool; frames over several buffers would also take the
  X710 off its vector transmit path.
- The cost is memory: the default pool for 4 workers is 49152 buffers,
  about 115 MB at 1500 and about 460 MB at 9000. With hugepages that is
  nothing. Without them (`--no-huge` under VFIO allows about 250 MB in
  all) the pool has to be made smaller: `mbufs N` sets the number of
  buffers. The floor is what the rings of the two ports can hold (4096
  per worker, 2048 more with the shaper) plus 2048; the router refuses
  less.
- At start the router checks that the driver does not split frames over
  buffers after all, and prints the receive and transmit functions the
  driver chose, so that a slower path would be seen.
- The default, `lan-mtu 1500`, changes nothing: same buffers, same port
  configuration as before the setting existed.

A packet from the LAN that is longer than 1500 bytes and has to leave by
the WAN port (the test is one comparison on the frame length; it is the IP
length that decides, and bytes after the packet are cut off):

- IPv4, "don't fragment" set (TCP and most UDP today): dropped and
  answered with ICMP "fragmentation needed" carrying the MTU 1500 (RFC
  1191). This is decided before NAT: the packet creates no mapping and no
  session, and it is quoted as the host sent it, which the host needs to
  recognise its own packet.
- IPv4, "don't fragment" not set: translated as usual, then sent as
  fragments, 1500 bytes each and a shorter last one (RFC 791). Each
  fragment is a new buffer filled by copy. The identification field is the
  sender's, unchanged: two LAN hosts that fragment towards the same remote
  with the same identification at the same moment would collide; not
  handled (RFC 6864 discusses it).
- IPv4 with header options that would need fragmenting: dropped, counted,
  no error unless "don't fragment" is set. Copying options into fragments
  has rules of its own, and packets with options are not expected here.
- IPv6: answered with Packet Too Big, MTU 1500, by whichever worker
  received it and before the firewall creates any state. A router never
  fragments IPv6.
- These errors share the limit of 100 per second per worker with Time
  Exceeded.
- Whatever the path, nothing longer than 1500 bytes is ever given to the
  WAN port: a last check sits where forwarded packets leave (`emit`).
- Counters: `too_big` (not forwarded, with or without an error sent) and
  `frag_out` (packets sent as fragments).

Related, and not changed by this:

- The answers to a fragmented packet may come back as fragments. They
  pass (section 4, "Fragments").
- No rewriting of the TCP segment size (MSS clamping). It would only
  matter towards a server that itself announces more than 1460 bytes,
  where the first long segment gets the "fragmentation needed" above.
- The router advertisement announces `lan-mtu` as the MTU of the link. A
  host whose interface is set to less ignores a larger value (RFC 4861,
  6.3.4), so hosts left at 1500 are not disturbed.

Verified:

- Unit tests (`test_jumbo`): each case above, the fragments put together
  again and compared byte for byte with a valid checksum, the sizes on
  both sides of 1500, the rate limit, four workers with the simulated NIC
  (no hand-off, the owner of the flow fragments), the advertisement, the
  settings.
- End-to-end test (TAP devices, the LAN host at MTU 9000): 8000-byte
  pings to the router over IPv4 and IPv6, a 3000-byte datagram fragmented
  by the router and put together by the far host, both errors as the
  host's `ping` prints them, TCP downloads unchanged.
- On the X710 (2026-12-12): the two-port live test with `--lan-mtu 9000
  --workers 2 --mbufs 12288`, every check passed at the speed of the link
  as with the default (926 and 909 Mbit/s), `rss_mismatch` 0, no drop
  counter moved. The card took the MTU on the LAN port, kept one frame
  per buffer and stayed on its "Vector AVX2" receive and transmit
  functions on both ports. `build/bench` is unchanged (57, 47, 58 and
  62 ns with 1,000 flows).
- Not verified: a jumbo frame actually received or sent by the X710. The
  LAN host of the live test sits on the workstation's uplink at MTU 1500,
  and the switch (jumbo frames are a global setting of the SG300, off by
  default) has not been set up for it.

## 4. NAT behaviour

- Protocols: TCP, UDP, ICMP echo. ICMP errors (types 3, 11, 12) are translated
  in both directions, including the quoted packet. Anything else is dropped.
  Their fragments are followed ("Fragments" below).
- Mapping: endpoint-independent for all three protocols.
  `(protocol, inside address, inside port)` maps to one public port for as
  long as at least one session uses it, or for as long as its host asked
  ("Port mappings on request" below).
- Sessions: `(protocol, public port, remote address, remote port)`.
- Filtering: `apdf` (default) accepts inbound packets only for an existing
  session. `eif` accepts any inbound packet for an existing mapping and
  creates the session; so does a mapping its host asked for, in either
  mode. What neither accepts may still go to a port forward or to the DMZ
  host (below). The sessions created that way have a limit ("What the
  outside may not do", below).
- TCP state from flags: transitory until both directions were seen;
  established afterwards; transitory again after one FIN; closed after a
  reset or both FINs. A reset or a FIN from outside counts only with a
  sequence number the inside host could take ("What the outside may not
  do", below). A new SYN on a closed session restarts it. A packet
  without SYN and without session still creates one (connections survive a
  router restart). A connection that a packet from outside opened is not
  believed on its flags alone ("What the outside may not do", below).
- Idle timeouts (defaults): UDP 120 s, TCP established 7440 s, TCP transitory
  240 s, TCP closed 10 s, ICMP 60 s. Both directions refresh a session.
- UDP has no state to read, so two kinds of UDP flow are forgotten sooner
  than the 120 s (amendment 17):
  - a flow seen in one direction only, after 30 s
    (`udp-unanswered-timeout`): a question nobody answered or, with `eif`
    or on a mapping its host asked for, a packet from outside the host
    did not reply to. The first packet the other way gives the flow the
    120 s, for good;
  - a flow whose remote port is 53, after 10 s (`udp-dns-timeout`),
    answered or not: a DNS query is over with its answer, and its sender
    takes a new port for the next one.

  The shorter of those that apply counts, and never more than
  `udp-timeout`: given its value, either is off. Packets refresh these
  flows like any other, so a stream that only goes one way lives as long
  as it sends, and a mapping with another session that lasts longer keeps
  its public port meanwhile. TCP to port 53 is a connection like any
  other. The IPv6 firewall follows the same rule (`track` in `src/nat.hpp`
  and `idle_timeout_ms` in `src/nat.cpp` serve both). The rule is read by the
  expiry rounds only, never on the packet path; a round goes through a
  worker's table in 8 s at most, so a session ends that much after its
  timeout at the latest.

  What it is for: every flow holds its mapping, and the mapping one public
  port of the worker's pool, until the flow expires. With four workers a
  pool has about 16 000 ports for each protocol. At 120 s it is empty when
  a worker sees 134 new inside UDP ports per second; at 10 s, 1 600 (900
  counting the round). What it costs: a reply that comes later than the
  timeout after the last packet of its flow is dropped (`no_mapping` or
  `filtered`), and the flow's next packet may leave from another public
  port. That is nothing to a DNS client. It does matter to a tunnel that
  uses port 53 to get through other people's firewalls and keeps quiet
  for more than 10 s (WireGuard's usual keepalive is 25 s): for such a
  LAN, `udp-dns-timeout 120`. An application that sends one datagram and
  waits more than 30 s for the first reply without sending again needs
  `udp-unanswered-timeout 120`; the usual ones (STUN, ICE, QUIC, DNS)
  repeat within seconds.
- ICMP errors never create or refresh state and must match an existing session.
  For errors originating on a LAN, both outer addresses must reverse
  the quoted addresses, including between LANs and for ICMPv6. IPv4
  quotes of non-initial fragments cannot identify ports and are dropped.
- The public port of a new mapping is chosen at random among the older
  half of its worker's queue of free ports, and a freed port goes to the
  tail of that queue ("What the outside may not do", below).
- When a worker's pool is empty the packet is dropped and counted
  (`no_port`). Ports are never borrowed from another worker: the NIC would
  deliver the replies to the wrong core. So a pool runs dry on its own,
  while the other workers still have ports: the statistics show, for each
  protocol, the pool with the smallest share of free ports (`public ports
  free, in the fullest pool`), and the metrics give the free ports and the
  size of every pool (`natrouter.nat.ports.free`, `.limit`, by worker,
  protocol and uplink). `no_session` is the same for a worker's session
  table. A dashboard panel and three alert rules watch both (section 9).
  `in_limit` is something else: packets from outside refused because the
  sessions made from outside have their half of the table. So is
  `host_limit`: new flows refused to one LAN host that holds its share of
  the worker's sessions or of a pool (`host-share`, "What the outside may
  not do", below), while the others go on.
- Hairpinning: see amendment 4. The second translation follows the configured
  filtering mode.
- The router answers pings to its own addresses and sends ICMP Time Exceeded
  to LAN hosts (100 per second per worker). With jumbo frames on the LAN it
  also sends "fragmentation needed", within the same limit (section 3,
  "Jumbo frames on the LAN").
- Dropped on purpose: packets whose IPv4 header checksum is wrong (section
  3, "The packet path of a burst"), packets from the LAN whose source is outside
  the subnet of the LAN network (the VLAN) they arrive on, packets from the
  WAN whose source cannot be outside (below), packets from one
  LAN network to another, packets not addressed to the router's MAC, frames
  whose tags are not those of a network of their port (section 3).

### What the outside may not do

Anyone can send a packet to the WAN port, under any source address. Three
rules exist only because of that (2026-12-13, amendment 20). None of them
changes what a LAN host can do.

**Source addresses.** A packet that a WAN port received is dropped
(`spoof`) when its source is an address of a LAN network, an address of
the router (on a LAN network, on an uplink, or a public address), or an
address no host has: 0.0.0.0/8, 127.0.0.0/8, 224.0.0.0 and above (RFC
3704). The check comes before every other decision about the packet, so
it holds for what goes to a mapping, to a forward, to the DMZ host and to
the router itself. A forward and the DMZ host pass a packet on with its
source unchanged; without the check, a packet from the Internet that says
it comes from 192.168.10.26 or from 127.0.0.1 reaches a LAN host that may
trust such a source, and the answer goes to the neighbour. IPv6 had the
rule already (a source inside the LAN prefix, below).

- Private ranges pass otherwise: the network of the provider may use them.
- A hairpinned packet has the public address as its source. It did not
  come in by a WAN port, and is not checked.
- Nearly every packet is settled by the first byte of its source: each
  worker has a bit for every first byte that a refused address can have
  (`Worker::src_top_`, made again in `resync` when an address of the
  router changes), and compares with the networks only when the bit is
  set.
- What it costs the user: a gateway or a DHCP server of the provider whose
  own address lies inside one of the LAN networks is no longer heard. A
  LAN network that overlaps a static WAN subnet is refused at start; with
  an address by DHCP the subnet is not known then, and the remedy is
  another LAN network.

**Public ports.** The port of a new mapping is taken at random among the
older half of the worker's queue of free ports (`PortFifo::pop_random`),
with numbers from SipHash-2-4 of a counter under a key the kernel gives
each worker at start (`src/rand.hpp`). Before, it was the head of the
queue: ports came in the order of the pool, and the pool of a worker can
be computed by anyone from the RSS key, which is in the sources. Whoever
saw one public port of a host, by being visited once, could tell the
next ones. The port is most of what a forged DNS answer needs besides
the 16 bits of the query, and it was all a forged reset needed here
while the router believed a RST without a look at its sequence number
("The end of a connection", below). With four workers and the default
range a choice is one of about 8,000 (RFC 6056).

- A freed port still goes to the tail, and can be chosen only once it has
  moved into the older half: with n ports free, not before about n more
  were given out or freed. Before, it waited for all n to be given out. A
  late reply to the former owner of a port must not reach the next one,
  and that is what the wait is for.
- At start the queue is in the order of the pool, so the first choices
  are in the lower half of the range.
- A port a host suggests by NAT-PMP or PCP is given as asked when it is
  free, as before; its other ports are chosen like any.
- It costs the packet path nothing: a mapping is created once.
- The unit tests give every worker a fixed key (`Nat::reseed`), so that a
  run is like the one before; `test_port_choice` also builds two tables
  with keys from the kernel.

**Sessions made from outside.** A packet from outside creates a session
in three places: on a mapping with `eif`, on a mapping its host asked for,
and for IPv6 where an `in allow` rule says so. Each such packet with a new
source address or port took a session, for 30 s (UDP nobody answers) or
240 s (TCP), and for 7,440 s when the LAN host answered a SYN, because
both directions were then seen. The sources cost nothing to make up. The
table of a worker (262,144 sessions) was full with 1,100 SYN packets per
second to one open port, with 35 per second when the host answers them,
and from then on the LAN hosts got no new flow on that worker
(`no_session`). Two limits:

- Sessions created by packets from outside take at most half of a
  worker's table (`max-sessions / 2`), in the IPv4 table and in the IPv6
  one. A packet that would create one more is dropped and counted
  (`in_limit`). A session counts for as long as it lives (`Session::used`
  says who created it). The other half is always there for the flows the
  LAN hosts open, which may use the whole table when the outside does
  not.
- A TCP connection opened from outside has the flag `S_NEW_IN` until the
  outside acknowledges something the LAN host sent: the acknowledgment
  number of a packet from outside must be the sequence number of the last
  packet the LAN host sent (plus one for a SYN), or up to 65,535 beyond
  it. Until then its idle timeout is 30 s (`TCP_NEW_IN_TIMEOUT_S`, or
  `tcp-trans-timeout` when that is shorter), and every packet still
  refreshes it. Who never receives the answers must guess the number, and
  is right one time in 65,536. Flags alone would not do: an ACK is as
  easy to make up as a SYN. The number takes four bytes that were padding
  in the session entry (32 bytes for IPv4, 64 for IPv6, as before).

What is left to someone outside: the half of the table itself. At 30 s a
session, about 4,400 packets per second to one open mapping keep it full
on the worker of that mapping, and new peers from outside are then
refused there until sessions expire. The flows the LAN hosts open are not
touched, and neither is anything in the default mode without a mapping
asked for, where no packet from outside creates a session. A limit per
source address would not help against made-up sources. A connection the
router forgot (it restarted) and that the outside takes up first is in
the same state: it is believed at the first acknowledgment of what the
host sends next, and has 30 s of idle time until then.

Cost on the packet path (`build/bench 3 instr`, before → after):
IPv4 out 1259.6 → 1265.6 instructions per packet, IPv4 in 978.2 →
1000.2, IPv6 out 1270.3 → 1271.3, in 1244.3 → 1245.3. The 22 of IPv4 in
are the source check. In time, IPv4 in is 0 to 2 ns slower and the rest
within the noise (55.5 / 48.4 / 59.0 / 60.9 ns at 1,000 flows, 66.3 /
56.5 / 74.8 / 74.8 at 960,000). Two things learnt on the way: `track`
and the two `touch` functions must stay in the headers, as functions
defined in `nat.cpp` they were no longer inlined once `track` had grown
(18 instructions per packet); and the part for `S_NEW_IN` is a function
of its own for the same reason.

Verified by the unit tests only (`test_port_choice`, `test_wan_source`,
`test_outside_sessions`, and the connections from outside of
`test_firewall6`; each fails when its rule is taken out), and by the
three end-to-end tests on TAP devices passing as before. Nothing of it
has run on the X710 or against real traffic from outside.

Four more rules of the same kind came later the same day (amendment 23).
The first is about the outside; the next two are as much about one LAN
host among the others.

**The end of a connection.** A session with a reset, or with a FIN from
each side, is forgotten after 10 s, and a packet for it that comes later
is dropped. So whoever writes the two addresses and the two ports of
someone else's connection on a RST ended that connection for the router,
whatever its sequence number, and the host's own TCP, which would have
ignored such a packet, was never asked. Now the router remembers of each
TCP session the sequence number and the acknowledgment number of the last
packet the inside host sent (`TcpSeen`, eight bytes where the number for
`S_NEW_IN` and four spare bytes were: a session is still 32 bytes, 64 for
IPv6), and believes the end of a connection from outside only when it
fits them:

- The inside host has acknowledged something (its last packet had ACK). A
  RST counts when its sequence number is the host's acknowledgment number
  or up to 1 MiB beyond (`TCP_END_WINDOW`). A FIN counts in the same
  range, and up to 65,535 before it: a FIN that is sent again, or that
  ends a segment the host has acknowledged meanwhile.
- The inside host has sent its SYN and nothing since. Only a packet that
  acknowledges that SYN counts (its number plus one, or up to 65,535
  beyond): the RST with ACK of a server that refuses the connection.
- The inside host has sent nothing: a session someone outside made (`eif`,
  a mapping asked for, an IPv6 `in allow` rule). There is nothing of the
  host to compare with and nothing of the host to protect; the end is
  believed.

A packet that does not fit is forwarded like any other and refreshes the
session: the host is the judge of its own connection, and the router only
declines to shorten the session on that packet's word. What the inside
host sends is believed as before. Each such packet is counted
(`end_doubted`, per worker, in `NatStats` and in `Fw6`; the metric
`natrouter.tcp.ends.doubted`, and a `tcp:` line in the statistics once
there is one): a count that grows without an attack is true resets from
beyond the megabyte, below. Not counted: an end that comes for a
connection already closed. The first runs on the X710 counted 3 to 6 in
a test without an attacker, and a capture showed what they were: a LAN
host that resets its own connection in the middle of a download (a reset
carries no acknowledgment), and the server answering that host's last
packets with resets of its own. There was nothing left for them to end.

- The numbers come from the inside host's packets alone. A number taken
  from what the outside sent could be set by the forger with one packet
  more.
- Who does not see the traffic has to guess: one RST in 4,096 falls in
  the megabyte (it was every one). On top of that come the public port,
  one of about 8,000 since the same day, and the remote's own port.
- A megabyte, not the host's real window, which the router does not know
  (the scale factor is in a SYN it may never have seen). It is 8 ms of a
  gigabit per second. A true reset from further ahead, in the middle of a
  fast transfer whose acknowledgments are late, is not believed at once;
  a host that follows RFC 5961 answers a reset that is in its window but
  not at its edge with an ACK, the other end resets again at exactly that
  number, and that one fits. With a host that does not, the session stays
  until its idle timeout (7,440 s when established): one entry of the
  table and perhaps one public port, counted in the host's share below,
  and nothing a packet depends on.
- The work for an ordinary packet is in `track`, in the header: one
  eight-byte copy and one flag for a TCP packet from inside, nothing for
  one from outside. Everything about SYN, FIN, RST and `S_NEW_IN` is one
  function elsewhere (`track_rare`), behind one test.
- The IPv6 firewall has the same rule (`track` serves both). The flows
  between LAN networks do not: both ends are LAN hosts there.

**A host's share.** A worker's session table and its pools of public
ports are one for all the LAN hosts it serves, and one host could take
all of either: a scan of the Internet, a program gone wrong, anything
that opens flows faster than they expire. The others then got `no_port`
or `no_session`. Now a host holds at most `host-share` per cent (default
50) of a worker's table, counting the sessions it opened itself, and the
same share of each pool (one per protocol and uplink), counting its
mappings, those asked by NAT-PMP or PCP among them. What it asks beyond
is dropped and counted (`host_limit`); a NAT-PMP or PCP request is
answered as out of resources.

- Counted where the tables are: per worker, like the limits of the
  rules, with no count shared on the packet path. The flows of a host
  are spread over the workers by their source ports, so over the whole
  router a host can hold that share of everything, and never more of one
  worker.
- Sessions someone outside made on a host's mapping are not the host's
  doing. They count in the outside's half (`in_limit`), not in the
  host's share.
- A table of hosts per worker (`Nat::host_h_`, an entry for as long as
  the host has a mapping there), looked at when a mapping or a session is
  made. Nothing per packet.
- With the default and four workers a single host still has 131,072
  sessions and about 8,000 public ports per protocol on each worker. A
  LAN of one machine that needs more: `host-share 100`, which turns the
  limit off.
- A host is an address. A machine that sends from addresses of the LAN
  that are not its own gets a share for each; keeping a machine to its
  address is for the switch.
- The IPv6 firewall's table and the table of the flows between LAN
  networks have the same share since 2026-12-16 (`Fw6::open`,
  `host_limit` again). There a host is a **hardware address**: an IPv6
  host has as many addresses as it likes (a /64 of them, and a new one
  every day with the privacy extensions), so a share per address would
  limit nothing. A worker counts 4,096 stations, in 1,024 groups of four
  found by the keyed hash; when the four places of a group are taken,
  further stations of that group share a last count between them (never
  seen in a house; said so that the rule has no hole). The flows someone
  outside opened by a rule are not the station's, as for IPv4. What this
  does not stop is a station that also makes up hardware addresses: the
  switch again.
- Not covered: the IPv6 firewall's table and the flows between LAN
  networks, which have no pools and whose tables one host can still
  fill (section 8, item 11).

**Tables that cannot be filled on purpose.** Every table hashed its keys
with CRC32, which anyone can compute. A cuckoo table (`rte_hash`) refuses
a key when the two groups of eight it may go to are full, so someone who
chooses the keys (a LAN host chooses remote addresses and ports; the
outside does where packets from outside make sessions) could make a
table refuse flows while it was nearly empty, and the fragment table
forget what it held. A seed would not have helped: CRC is linear, and two
keys that collide under one seed collide under all. Now every table
hashes with a function of its own kind (`src/hash.hpp`): the words of
the key mixed with 256 bits the kernel gives when the program starts,
through multiplications of 64 by 64 bits whose two halves are folded
together. The NAT tables, the hosts, the IPv6 firewall, the flows between
LAN networks, the fragment table, the look-ahead and the choice of a
queue in the shaper all use it.

- It is not a cryptographic function. SipHash-2-4, which is one, takes
  eight rounds of fourteen operations for a key of 12 bytes (two blocks
  of two rounds, four to finish), for every lookup of every packet; this
  takes two multiplications. What it rests
  on is that the key stays in the program and that nobody sees a hash
  value. Nothing sends one out. Whether the time a packet takes says
  enough about a table to matter was not studied.
- The unit tests and the benchmark set a key of their own
  (`hash_key_for_tests`), so that a run is like the one before and the
  benchmark counts the same instructions each time.
- It made the packet path shorter, not longer: the general CRC function
  took its length as an argument and looped over it; these are one
  function per length of key.

**Fragments nobody asked for** are in "Fragments" below, **requests
without a nonce** in "Port mappings on request", and **answers to the
router's own DHCP clients** in section 3, "Addresses from the provider".

Cost of the four on the packet path, in instructions per packet
(`build/bench 3 instr`, before → after; the benchmark verifies that every
packet is forwarded):

| | IPv4 out | IPv4 in | IPv6 out | IPv6 in |
|---|---|---|---|---|
| UDP | 1267.6 → 1224.6 | 999.2 → 970.1 | 1274.3 → 1257.3 | 1241.3 → 1228.2 |
| TCP (`build/bench 3 instr tcp`, new) | 1275.6 → 1234.6 | 1008.2 → 971.1 | 1285.3 → 1273.3 | 1252.3 → 1238.2 |

The benchmark had UDP flows only, and the sequence numbers are kept for
TCP: it got a `tcp` argument (segments with ACK alone, the middle of a
connection), and the commit before was built with it for the left-hand
numbers. A TCP packet from inside now costs 10 instructions more than a
UDP one for IPv4 and 16 for IPv6 (8 and 11 before); the rest of the
difference is the hash. In time nothing moved beyond the noise of one
nanosecond: 54.5 / 48.0 / 56.7 / 59.5 ns per packet at 1,000 UDP flows
and 66.4 / 57.4 / 73.8 / 74.6 at 960,000 (56.6 / 49.1 / 58.8 / 61.9 and
66.3 / 57.1 / 74.8 / 76.0 for the commit before, measured in the same
minutes); TCP 54.9 / 48.5 / 59.1 / 60.9 and 66.8 / 57.7 / 77.4 / 77.0
(before: 56.8 / 49.4 / 60.8 / 62.9 and 67.1 / 57.1 / 76.9 / 77.2).
The times are of the build just before the counter of ends not believed
was added; the build with it, measured alone later, gave 55.1 / 48.5 /
57.1 / 59.8 for UDP and 55.3 / 48.4 / 59.6 / 61.6 for TCP at 1,000
flows.

Verified on the X710 for the first of the three (2026-12-13,
`tests/live-two-port-test.sh`, which got a check for it): on a TCP
connection from the LAN host to the outside host, three resets are sent
in the server's name with sequence numbers far ahead, one byte behind and
half the number space away (the server's real number is read on the
wire, so none is right by chance). Twenty seconds later the connection
still carries data both ways, and the router has counted three ends not
believed and none among the hundred real connections of the test. The
same check against the router of the commit before: the connection is
dead after those 20 s (the session was forgotten, the server's next
segment went to the DMZ host, which reset it). The hash and the share
were on the card only as part of everything else: all traffic of the
live tests goes through the keyed tables, at the speeds of before
(item 1 of section 8), and no host of those tests comes near its share.

Verified by the unit tests (`test_tcp_end_checked`,
`test_host_share`, `test_keyed_hash`; each was run against a build with
its rule taken out, and fails there), and by the end-to-end tests on TAP
devices passing as before. That the megabyte suits real traffic is still
reasoning more than measurement: the live test's connections are a
hundred, on one switch, and all of their ends were believed.

### Fragments

IPv4 fragments are translated and forwarded in both directions, without
being reassembled (`src/frag.hpp`, `Worker::frag_in`).

- Only the first fragment of a datagram has the ports, and the checksum of
  the whole datagram is in it too. So the first fragment is an ordinary
  packet: it finds or creates the mapping and the session, the rules judge
  it, its ports and its checksum are rewritten, and that one correction of
  the checksum covers the translation of the whole datagram. A later
  fragment needs nothing but the new address and a new IP header checksum.
- What was decided for the first fragment is remembered for 3 seconds
  under what all fragments of the datagram share: source, destination,
  protocol and identification (and the port they came in by). The later
  fragments get the same address and leave the same way. Those of a
  datagram whose first fragment was refused are dropped.
- Fragments may come in any order. One that comes before the first
  fragment is held, up to 128 per worker and for 1 second, and leaves
  right behind the first one when it comes; otherwise it is dropped.
  When the 128 places are taken, the fragment held longest is dropped
  for the new one (since 2026-12-16; before, the new one was).
- The table is private to the worker, like the NAT tables. It has two
  parts of 4096 entries each, in 1024 groups of four: the datagrams whose
  first fragment was *seen*, and those whose first fragment was
  *accepted* (translated and sent on). A first fragment is remembered
  before anything is known of its fate, and anyone can send first
  fragments, from any source and to any port: in one table they pushed
  out the datagrams the router was forwarding, whose later fragments were
  then held for a second and dropped (amendment 23). Now a first fragment
  only ever takes the place of another in the part of those seen, and a
  datagram moves to the other part when its first fragment is accepted.
  What is accepted makes room for what is accepted after it, and for
  nothing else. When a group is full of datagrams still remembered, the
  one closest to its end makes room. Which datagrams share a group is
  decided by the keyed hash ("What the outside may not do"), not by their
  sender.
- A new first fragment under the same source, destination, protocol and
  identification is a new datagram, and replaces what was remembered,
  accepted or not: a sender may use an identification again.

Which core:

- The NIC cannot steer a fragment to the owner of its flow. The X710
  hashes every fragment by its two addresses alone, the first one
  included, although that one has the ports (packet type "IPv4 fragment").
  So all the fragments of a datagram arrive on one worker: the one the
  port selects for a packet without ports, which is the worker of the
  host's address on the LAN port (the same as for its pings) and one fixed
  worker on the WAN port, since the destination is always the public
  address.
- That worker reads the ports of the first fragment, hands it to the
  worker that owns the flow when that is another one, and remembers which
  one it was; the later fragments follow through the same ring, so they
  stay in order behind it. The owner translates the first fragment and
  remembers the translation. Both memories are the same table, used in
  two roles; no state is shared between workers.
- The worker that hands a first fragment over does not know what becomes
  of it, and it is that worker's memory the later fragments need first.
  So the owner tells it when it accepts the fragment: a note of 12 bytes
  (the key of the datagram) back over the hand-off ring
  (`Worker::frag_note`, a buffer marked by an EtherType of its own, like
  the notes between LAN networks; counted in `frag_note`). On the note
  the first worker moves the datagram to the part of those accepted, or
  makes its entry again when it is gone, and sends on the fragments it
  was holding for it. One note per datagram accepted on another worker
  than the one that received it; none for what is refused.
- So fragments are one more kind of traffic that uses the hand-off rings,
  with ICMP replies and hairpinned packets: about (workers - 1) out of
  workers fragments cross once. Nothing else could be done short of a
  shared table: the card gives no way to hash a later fragment by ports it
  does not carry.
- `rss_mismatch` also counts a fragment the card put on another queue than
  this model says, with or without a hash attached to it.

Limits:

- IPv4 fragments whose offset in bytes plus total length exceeds
  65535 are dropped before lookup or further fragmentation.
- Followed: fragments of TCP, UDP and echo. An ICMP error that arrives in
  fragments is dropped.
- The router reassembles nothing for itself: a ping to one of its own
  addresses that arrives in fragments gets no answer.
- A hairpinned datagram in fragments works (each fragment is translated
  twice, like any hairpinned packet).
- A fragment longer than the WAN link takes, from a LAN with jumbo frames,
  is cut further (section 3, "Jumbo frames on the LAN").
- The identification is not rewritten. Two LAN hosts sending fragments to
  the same remote with the same identification within the reassembly time
  of that remote would be mixed up there (RFC 6864); the router's own
  table keeps them apart, their sources differ.
- A session is refreshed by first fragments only.
- IPv6 fragments are a different matter (section 8, item 3): with the
  firewall on they are dropped, with it off they are forwarded like any
  packet.
- Counters: `frag_fwd` (fragments translated and forwarded, first and
  later ones), `frag_wait` (held for their first fragment), `frag`
  (dropped: no first fragment within a second, first fragment refused or
  forgotten, no room to hold), `frag_note` (notes sent by the owner of a
  datagram to the worker that received it).
- What is left to someone who sends fragments: the 128 places for
  fragments that came before their first one are still one queue per
  worker. Later fragments of datagrams that do not exist used to keep it
  full for a second at a time, and every real fragment that came early
  meanwhile was dropped. Now the oldest goes: a real early fragment
  waits for a first fragment that is on the wire right behind it, so it
  is lost only when 128 others come in between, which takes someone who
  sends about as fast as the link carries (`test_fragments`: an early
  fragment, a hundred of nothing, then its first one, and it leaves).
  Fragments in order are not held and do not care. And first
  fragments that *are* accepted (to a forward, to the DMZ host, on a
  mapping open to the sender) compete with each other in the second
  part, as they should.

Verified:

- Unit tests (`test_fragments`): both directions, every order, mixed
  datagrams, refused and lost first fragments, the time limits, a rule,
  echo with its identifier, forwards, hairpin, TTL, the limit of held
  fragments, jumbo fragments cut again, and four workers behind the
  simulated NIC with the count of hand-offs. The fragments sent are put
  together again as the receiver would and the checksum of the datagram
  verified. `test_frag_flood` (2026-12-13): a datagram whose first
  fragment was forwarded, then 20,000 first fragments that belong to
  nothing on one worker, 80,000 on four, then its later fragments, which
  arrive whole; the note counted; and the case where the receiving worker
  has forgotten the datagram before the note comes back, with a fragment
  held meanwhile. It fails without the second part of the table, and
  without the note. Only on the simulated NIC: the note has not crossed a
  ring on the X710.
- End-to-end test: 4000-byte pings, and datagrams of 5000 and 65000 bytes
  (44 fragments) sent back whole by the far host, also with VLAN tags, the
  shaper, and a jumbo LAN.
- On the X710 (2026-12-12, two-port live test): 4000-byte pings to the
  outside host and to the gateway; 128 datagrams of 4000 bytes from 16
  addresses and 32 of 60000 bytes (41 fragments each), all back whole;
  `rss_mismatch` 0, which is the proof of the hashing described above
  (all the fragments from the WAN reached one worker, those from the LAN
  were spread by source address); TCP at the same speed as before. In a
  longer run of fragments only, the two hosts' own counters agreed with
  the router's: 8528 fragments sent, 8525 received, the 3 missing being
  one frame the card received damaged and the 2 fragments that waited for
  it.

### Port forwards and the DMZ host

- `--forward tcp|udp|both:PUBLIC[-LAST]:HOST[:PORT]` publishes ports of a LAN
  host on the public address. A range keeps its offsets: public port
  `PUBLIC + k` is inside port `PORT + k`. Without `PORT` the numbers are the
  same on both sides.
- `--dmz-host` names the LAN host that receives every inbound TCP or UDP
  packet, and every ICMP echo reply or error, that nothing else claims. Its
  port numbers (and echo identifiers) are the same on both sides.
- Order for an inbound packet: a session of a dynamic mapping; with `eif`,
  a new session on a mapped port; a forward; the DMZ host. With `apdf`, a
  packet for a mapped port that matches no session goes to the DMZ host
  when there is one.
- Neither has sessions (amendment 14). Outbound, a packet from the inside
  endpoint of a forward always leaves from the forward's public port, and a
  packet from the DMZ host from its own port number, whether it answers
  something or starts something. Inbound, the destination is rewritten from
  the rule. Nothing is created, counted against `--max-sessions` or expired.
- A forwarded public port is removed from every worker's pool for its
  protocol, so it is never given to a dynamic mapping. It may be any port,
  inside the `--nat-ports` range or not.
- Refused at start: two forwards for one public port; two forwards that
  publish the same inside endpoint (without a session nothing could tell
  which public port its answers leave from); a host outside the LAN subnet.
- Two packets are dropped (`filtered`) because their answer could not be
  translated back: an inbound packet for a port of the DMZ host that a
  forward publishes under another number, and a packet the DMZ host sends
  from a port number that a forward gives to another host.
- ICMP errors about such a flow are translated like the others. With no
  session to check them against, they are accepted when the firewall rules
  would accept a packet of the quoted flow coming the same way.
- Hairpinning works for both: a LAN host reaches a forward or the DMZ host
  through the public address.
- Pings to the public address are still answered by the router.
- Limit of the DMZ host. It shares the public ports with the dynamic
  mappings, and the worker that owns a public port cannot know that the DMZ
  host is using the same number (that packet left through another worker).
  If the DMZ host sends from port `p` to a remote endpoint while another
  host's mapping on public port `p` has a session with that same endpoint,
  the answers go to the other host. With `eif` the remote does not need to
  be the same: every packet for a mapped port goes to the mapping's host.
  To rule this out, keep the pool away from the ports the DMZ host sends
  from, e.g. `--nat-ports 1024-32767` for a Linux DMZ host (which picks its
  source ports from 32768 up). Forwards have no such limit.

### Port mappings on request (NAT-PMP, PCP)

A LAN host that wants to be reached from outside, a torrent client for
one, asks the router for a public port instead of waiting for someone to
configure a forward.

- `--portmap on|off|ADDR[/LEN]` names the hosts that may ask: `on` is every
  LAN network; a range, which may be repeated, must lie inside a LAN subnet
  (one VLAN and not another, or one host). Off by default: a datagram for
  port 5351 of the router is then dropped like anything else sent to it
  (`not_for_us`).
- Two protocols, both on UDP port 5351 of the router's address on the
  host's network: NAT-PMP (RFC 6886, version 0) and PCP (RFC 6887, version
  2: MAP and ANNOUNCE). UPnP IGD is not implemented (section 8).
- What the host gets is a pinned mapping (amendment 15): the mapping of
  `(TCP or UDP, its address, the inside port it names)`, kept for the time
  asked whether it has sessions or not, on which a packet from anyone
  outside creates a session, as with `eif`, whatever the filtering mode.
  In everything else it is an ordinary mapping: sessions and their timers,
  hairpinning, ICMP errors, fragments, and the `in` rules of the firewall,
  which judge each new flow from outside.
- A host asks for itself only: the inside address is the source address of
  the request. A change requires a usable ARP entry for that address
  matching the Ethernet source. On a miss the router requests ARP and
  drops the request so the client can retry. In PCP the address written in the request must be that
  source (ADDRESS_MISMATCH otherwise), and the THIRD_PARTY option is
  refused.
- The router chooses the public port, in the pool of the worker that owns
  the inside endpoint, in this order: the port the endpoint has already,
  when it has sent something; the port the request suggests, when that
  worker owns it and it is free; the port the same endpoint has in the
  other protocol, so that a client that asks for TCP and UDP gets one
  number; the next free port. With four workers a suggested port can be
  given one time in four. Both protocols say that the client must use the
  port of the answer, and the clients do (verified with libtorrent, below).
- Time: what is asked, kept between 120 s and 86400 s. The client asks
  again before it is over (the protocols say at half of it) and gets the
  same port for a new time. When the time is over, or when the host asks
  with a time of 0, the pin ends: the mapping goes on while it has
  sessions, without accepting new flows from outside, and ends with the
  last one like any other.
- Refused: a host outside the ranges of `--portmap`; an inside port below
  1024; more than 16 pinned mappings of one host on one worker, or 256 in
  all on one worker; no free public port. A worker answers at most 100
  requests per second and drops the rest (a request that suggests a port
  makes it search its pool).
- The endpoint of a forward, and the DMZ host, are open already: the
  answer is the public port they have by their rule, and nothing is
  created.
- PCP: the mapping remembers the nonce of the request that made it, and
  only a request with that nonce renews or removes it (NOT_AUTHORIZED
  otherwise). That holds for NAT-PMP too, which has no nonce to show
  (amendment 23; before, such a request was taken as the host's own, and
  any LAN host that wrote another's address on it moved or ended what
  that host had asked by PCP): a NAT-PMP request for a mapping made with
  a nonce is refused (result 2), and "every mapping of the host" leaves
  those made with one. A mapping NAT-PMP made has no nonce and is
  NAT-PMP's to change, as the protocol is; the first PCP request for it
  gives it one. No option is implemented: one the sender requires
  (code below 128) refuses the request, the others are ignored. PEER, a
  request for every protocol at once (protocol 0) and protocols other than
  TCP and UDP are answered as not supported. A refusal tells the client to
  wait 30 minutes before asking the same again, 30 s when it was for want
  of room.
- NAT-PMP, a removal without a port: every mapping of the host in that
  protocol, on every worker. The worker that receives it answers and sends
  each other worker a copy over the hand-off ring.
- The router forgets every pinned mapping when it stops. The "seconds since
  the start of the epoch" of both protocols count from the start of the
  router, and for about two minutes after it worker 0 says ten times, on
  each network whose hosts may ask (to 224.0.0.1, port 5350, 250 ms apart
  at first and twice as long each time), that its epoch is new: the public
  address for NAT-PMP, ANNOUNCE for PCP. A client that listens asks again
  at once, the others when their mapping is due for renewal. One that
  suggests the port it had gets it back: the pools are the same after a
  restart with the same public address and number of workers.
- Steering. A pinned mapping is on the worker the LAN port delivers its
  inside endpoint to, and its public port is one the WAN port delivers to
  that same worker: no packet of its traffic changes cores. The request
  itself is an exception packet: the NIC places it by the endpoint it was
  sent from, and the worker that receives it hands it to the owner of the
  endpoint it is about, which pins the mapping and answers (three requests
  in four with four workers; counted in `handoff`). The answer is the
  request's own buffer, rewritten.
- Counters, on the `port mappings on request:` line: `granted` (requests
  answered with a success, the public address and ANNOUNCE included),
  `refused` (answered with an error), `dropped` (not answered: malformed, a
  wrong UDP checksum, or over the limit), and `pinned`, the mappings held
  at that moment. In the telemetry: `portmap` and `portmap_refused` among
  the handled packets, `portmap_drop` among the drops, and the gauge
  `natrouter.nat.mappings.pinned`.

Verified, in the unit tests: every case above on the real worker code, with
a simulated NIC that places the requests and the traffic as the X710 would
(`rss_mismatch` 0, no hand-off but the requests). In the end-to-end test,
through the kernel: a listener on the LAN host is reached from outside on
the port NAT-PMP gave it, TCP and UDP, and no longer once it removed the
mapping; a PCP mapping and its nonce; and libtorrent 2.1.3 (the library of
qBittorrent) with nothing set but "use NAT-PMP": it finds the router by the
default route, asks by PCP for its listening port in TCP and UDP, is given
another number than the one it listens on (6890, 1026), reports that
number, and accepts a connection made to it from outside.

Not verified: on the X710 (nothing here depends on the card beyond what the
loopback test and the live tests already show, but no request has crossed
it); a client that speaks only NAT-PMP other than the test's own; what a
client announces to a tracker or to the DHT when its public port is not its
listening port.

### Firewall rules

```
--fw "out|in|lan allow|deny [tcp|udp|icmp|esp|all] [from WHO [port N[-M]]] [to WHO [port N[-M]]]
      [via UPLINK] [time [DAYS] [HH:MM-HH:MM]] [limit N/s|m|h [burst B]] [log]"
WHO = ADDR[/LEN] | any | net NAME
```

As many as needed, 1024 at most. `ADDR` is an IPv4 or IPv6 address.

- `out` rules judge what comes from the LAN, `in` rules what comes from the
  WAN, `lan` rules what goes from one LAN network to another (section 3,
  "Between LAN networks"). In each list the first rule that matches
  decides.
- A rule sees a packet as the LAN host sends or receives it: the inside
  address and port on one end, the remote ones on the other. An `in` rule
  for a forward of public port 8080 to port 80 of a host matches
  `to HOST port 80`.
- A rule with an IPv4 address applies to IPv4 only, one with an IPv6
  address to IPv6 only, one with no address to both. `port` matches TCP and
  UDP only; `icmp` means echo, of either family. `esp` is IPv6 only (the
  IPv4 path knows TCP, UDP and echo), takes no `port`, and is not a
  word for `lan` rules. The other protocols of the IPv6 firewall have no
  word of their own: `all` is what matches them.
- Rules judge what would start a flow. Packets of an existing session pass
  without being judged, in both directions: this is what keeps the cost of
  a long rule list off established flows.
- IPv4, when no rule matches, the packet is accepted:
  - from the LAN, each new session is judged (a new destination on an
    existing mapping is a new session). A refused packet creates no mapping
    and uses no port;
  - from the WAN, only three things can start a flow at all, and each is
    judged: a new session under `eif`, a forward, the DMZ host;
  - a forward and the DMZ host have no session, so every one of their
    packets is judged, `in` rules inbound and `out` rules outbound. A rule
    that refuses what the host sends also refuses its answers.
- IPv6, when no rule matches, a LAN host may open a flow and the outside
  may not (as before the rules existed). An `in allow` rule lets the
  outside open a TCP or UDP flow to a LAN host; the flow then has a session
  like any other. Both directions of an IPv6 flow reach the same worker
  whoever opened it (section 3), so this needs no hand-off. Echo requests
  from outside to LAN hosts stay closed whatever the rules say.
- A ping from the WAN to the router itself is judged by the `in` rules as
  an `icmp` packet, and answered when no rule matches.
- With `--ip6-firewall off` IPv6 has no sessions and the rules are not
  applied to it; the router says so at start.
- Refused packets are counted in `firewall drops out` / `in`. Nothing is
  sent back to the sender.
- A packet hairpinned to a forward or to the DMZ host is judged by the `in`
  rules like one from outside; its source is the public address.

Conditions that are not in the packet (2026-12-13; they were item 8 of
section 8):

- `net NAME` in the place of an address: the hosts of that LAN network
  (its name: section 3, "VLANs and LAN networks"), IPv4 and IPv6. It is
  the network the packet came in on or goes out to, not a comparison of
  addresses, though the two agree since a source is only accepted on the
  network of its subnet. It names the inside end: after `from` in an
  `out` rule, after `to` in an `in` rule, after either in a `lan` rule.
  A network must exist when the rule is read; a name that no network has
  is refused.
- `via UPLINK`: the flow leaves or arrives by that uplink (`wan` when
  there is one). Not in a `lan` rule. For an `out` rule the uplink is
  the one already chosen for the host: a rule does not choose an uplink
  (that is `uplink-rule`).
- `time [DAYS] [HH:MM-HH:MM]`: the rule exists only at these times. Days
  are `mon` to `sun`, a range (`mon-fri`, `fri-mon`) or a list
  (`sat,sun`); without days, every day; without hours, the whole day.
  The end is not included. Hours that pass midnight (`22:00-07:00`)
  belong to the day they begin on: `fri 22:00-07:00` is Friday evening
  and Saturday morning. The time is the local time of the machine, with
  its time zone and its summer time, read by the main lcore ten times a
  second (the workers get the minute of the week as one number,
  `Shared::tow`). A machine with a wrong clock has wrong hours: nothing
  in the router sets the clock.
- `limit N/s`, `N/m` or `N/h`, optionally `burst B`: the rule decides no
  more than N packets in that time, with B at once after a quiet moment
  (default: N). Beyond that it does not match, and the rules after it
  decide: an `allow` with a limit is followed by the `deny` that takes
  the rest, or by nothing when the rest may pass (which only makes sense
  with `log`). Only on `allow` rules; 64 rules with a limit at most. As
  rules judge what starts a flow, the limit is one of new flows (new
  connections, new UDP exchanges, each new `ping` command), except for a
  forward and the DMZ host, whose every packet is judged: there it is a
  limit of packets.
- **A limit is per worker.** Each worker has its own count (a token
  bucket), since a count shared between workers would be written by
  all of them on the packet path. From the WAN, and from one LAN host,
  the flows spread over the workers by their ports, so `limit 6/m` lets
  through up to 6 a minute on each worker, 24 with four. Seen from one
  remote host trying one port it is less regular: it depends on which
  workers its source ports fall on.
- `log`: each packet the rule decides, allowed or refused, is reported
  as a line of the router's output:
  `fw: in deny tcp 203.0.113.9:51234 -> 192.168.10.5:22 (rule 3)`, with
  the number the rule has in `natrouter ctl fw list`. A worker writes
  nothing itself: it leaves a small record in a queue of its own (256
  records) that the main lcore prints, and no more than `fw-log-rate` of
  them in a second (default 20, per worker); the rest is counted (`log
  lines lost`). Addresses are those the rule saw: the inside address of
  the LAN host, not the public one.

Built in `src/rules.cpp` (the rules, `Firewall::match_extra`) and
`src/policy.cpp` (what a worker gives them: `Worker::fw_judge`). The
cost: a router without rules of a direction does not call the rules for
it, as before; the benchmark, which has no rules, counts the same
instructions per packet as before these conditions within 4, either
way (section 8).

Verified: unit tests for each condition alone and together, in both
families, the hours at their edges and across midnight and the end of
the week, the buckets, the log queue and its rate; `tests/e2e-lan.sh`
for a rule by network, one by uplink, one by time (refusing inside its
minutes, another one silent outside its hours, and the first one ending
by itself with the minute), a limit of 3 a minute (of 40 connections at
once 12 pass: 3 on each of the 4 workers) and the log lines of a `deny`
and of an `allow` rule. Not verified: a change of summer time; a rule by
uplink with two uplinks outside the unit tests.

### Rules and forwards that change while the router runs

```
control-socket PATH              natrouter ctl [-s PATH] COMMAND...
```

With `control-socket` the router listens on a Unix socket, and
`natrouter ctl` (the same program, which then starts no EAL) sends it
one command and prints the answer:

```
fw list | fw add RULE | fw insert N RULE | fw del N | fw flush
forward list | forward add SPEC[@UPLINK] | forward del tcp|udp|both:PUBLIC[-LAST][@UPLINK]
dmz show | dmz ADDR[@UPLINK] | dmz off
stats | help
```

- A rule and a forward are written as in the configuration. `fw list`
  numbers the rules of the three lists together, in the order they were
  given; `fw insert N` puts a rule before rule N, `fw del N` removes
  rule N. `stats` prints the statistics as SIGUSR1 does, to the caller.
- The exit status of `natrouter ctl` is 0 when the router took the
  command, 1 when it refused it (the reason is printed), 2 when no
  router answers on the socket. Without `-s` the socket is
  `/run/natrouter/control`, the path of the service.
- What is checked at start is checked here: a forward or a DMZ host
  that is not a host of a LAN network, a public port another forward
  has, UDP port 68 of an uplink that takes its address by DHCP, a
  network or an uplink nobody has. A refused command changes nothing.
- **A change lasts until the router stops.** The configuration file is
  not written: what should stay goes into the file as well.
- The protocol is one line in, lines out, the last one `ok` or `error:
  ...`, one command per connection, so `socat` or a few lines of any
  language do as well as `natrouter ctl`. The newline must arrive within
  250 ms and fit within 4096 bytes including the command. An incomplete
  command changes nothing.
- Who may: the socket is created for its owner only (mode 0600), and the
  router runs as root. There is no other check: whoever can write to
  the socket can open the firewall.
- A socket file left by a router that died is replaced at start. One
  that another process still answers on is a start error, as is a path
  that holds something else than a socket.

How a change is made (amendment 22):

- Everything about the socket runs on the main lcore, between two
  looks at the statistics (it waits there instead of sleeping): a
  command is parsed and checked there, on a copy of the rules and
  forwards in use (`RuleSet`), with the same code as at start.
- The main lcore then leaves the new set for worker 0
  (`Shared::rules_new`). Worker 0 exchanges it with the set in use
  inside `Shared::change`, the gate of amendment 19: every other worker
  is between two rounds of its loop and has said so. Exchanging two
  sets moves a few pointers; nothing is allocated or freed by a worker,
  and the old set goes back to the main lcore, which frees it.
- No worker reads the rules while they are exchanged, and none needs a
  lock or an atomic to read them afterwards: the packet path is the one
  of before.
- The main lcore waits for worker 0 to say it is done (2 s at most; a
  router whose workers do not go round answers `error`), then answers
  the caller. The change is printed in the router's output (`control:
  fw add ...`).
- At its next round each worker (`Worker::resync`) updates the public
  port pools when forwards change. It retires mappings, pins and sessions
  if a forward takes their public port or a forward or the DMZ setting
  takes their inside endpoint. This keeps replies on the public port the
  sender used. Each rule change resets rate limits and starts a review
  of the remaining sessions.

Sessions after a change:

- A flow that the rules now refuse is ended, not left to run out: each
  worker goes through its session tables (NAT, IPv6 firewall, between
  LAN networks) and asks the rules again for each session, as for its
  first packet: with the direction it was opened in, without using up
  a limit, without reporting anything. A session of the NAT or between
  LAN networks is ended when the answer is `deny`; an IPv6 session
  opened from outside when it is no longer `allow`.
- This is paced: a share of the table each millisecond, the whole table
  within about a second, so a change of the rules does not stop a
  worker. Until a session has been looked at, its packets pass.
- An ended session is gone as if it had run out: the next packet of
  the flow is a first packet, which the rules refuse. Nothing is sent
  to either end (no reset). Counted in `sessions ended by a change of
  the rules`.
- A flow of a forward or of the DMZ host has no session: the new rules
  judge its next packet.
- The same review runs when a rule with `time` begins or ends: the main
  lcore sees that what the rules say has changed with the minute, and
  asks worker 0 for a review without a new set. A rule that begins ends
  the flows it refuses; one that ends has nothing to end.
- What a review does not do: bring anything back (a flow that was
  refused starts again with its next first packet), or end a flow
  because of a limit.

Verified:

- Unit tests: each command and each refusal; the socket itself with a
  client (its mode, a dead socket replaced, a live one refused,
  something that is not a socket left alone, a path nobody listens
  on); a set taken by worker 0; pools after a forward comes and goes; a
  mapping that held the port; sessions ended in the three tables and
  kept when the rules still allow them; a rule with hours that begins;
  a note between LAN networks that is late; a TCP connection between
  LAN networks that the rules ended and its other end goes on sending
  on.
- `tests/e2e-lan.sh`, through `natrouter ctl` on a running router with
  kernel traffic: a rule added and removed (a ping refused, then
  answered again); a rule inserted before the others that silences a
  TCP connection in use; rules by network, by uplink, by time, with a
  limit; a forward and the DMZ host added (a connection from outside
  arrives) and removed (it no longer does); the refusals and the three
  exit statuses; `stats`; the socket's mode, its removal at stop, and a
  start over a dead socket.

Not verified, not built: the service with the socket (the unit has the
directory, `tests/systemd-test.sh` does not use it); anything on the
X710; changes to anything but rules, forwards and the DMZ host
(uplinks, timeouts, shaper rates still need a restart); writing the
changes back to a file; reading the rules again from the file on a
signal; a group or a second user for the socket; several commands in
one change (two `fw add` are two reviews).

### IPv6: forwarding and firewall

IPv6 is off unless `--lan-ip6` is given. It is never translated: the LAN
hosts use addresses of the LAN prefix end to end, and a forwarded packet
changes only in its hop limit.

- Routes: the LAN prefix on the LAN port; everything else on the WAN port,
  directly when the destination is inside the `--wan-ip6` prefix, through
  `--wan-gw6` otherwise. The gateway may be a link-local address, and
  `--wan-ip6` is optional (the router then has only its link-local address
  on the WAN, and the provider must route the LAN prefix to it).
- Addresses are static. Each port also has the link-local address derived
  from its MAC.
- Firewall (on by default, `--ip6-firewall off` disables it): a session
  `(protocol, inside address, inside port, remote address, remote port)` is
  created by a packet from the LAN, or by one from the WAN that an
  `in allow` rule accepts (firewall rules, above). Any other packet from
  the WAN is forwarded only if its session exists. TCP states and all idle
  timeouts are those of IPv4; `--max-sessions` is the size of each worker's
  IPv6 table too. The sessions an `in allow` rule creates have the two
  limits of IPv4 ("What the outside may not do", above): half of the
  table, and 30 s for a TCP connection until the outside has acknowledged
  the answer.
- Protocols through the firewall: TCP, UDP, ICMPv6 echo (the identifier
  plays the role of the inside port). ICMPv6 errors (types 1 to 4, which
  includes Packet Too Big) pass in both directions when the packet they
  quote belongs to a session; they never create or refresh one.
  An error is for the sender of what it quotes: from outside its
  destination must be the inside host of that session, from inside the
  remote one (since 2026-12-15; before, whoever knew a flow, and every
  host a LAN host talks to does, could send a packet of its choice to
  any address of the LAN under the cover of an error about it).
- **ESP and every other protocol** (since 2026-12-16) are a flow of two
  addresses and the protocol number, without ports. A LAN host opens
  one as it opens anything; the outside opens one only where an `in
  allow` rule says so (`esp`, or `all`). The two directions of ESP have
  nothing in common but the addresses (each has its own SPI), so
  nothing more can be asked of an answer than to come from where the
  host sent to. They last as UDP flows do: 30 s unanswered, 120 s once
  both sides have sent. Their owner comes from the addresses alone, as
  the card hashes them: no hand-off.
- **Echo requests from outside** (since 2026-12-16) are a flow of their
  own, apart from the echo of a LAN host under the same identifier, and
  only a rule opens it: `in allow icmp [to ...]`. Without one they are
  dropped as before. An echo reply opens nothing in either direction,
  whatever the rules say: a reply from a LAN host to a request nobody
  sent is dropped (`filtered`).
  **What changed for existing rules:** `in allow all` and `in allow
  icmp` used to open TCP and UDP only, the rest being dropped before
  the rules. They now also let the outside ping the hosts they name,
  and `in allow all` lets any protocol in. A configuration that has one
  of them without a `to` should be read again.
- **Extension headers** (since 2026-12-16, `Worker::ext6_in`). The
  firewall reads past hop-by-hop options, a routing header, destination
  options and a fragment header to the protocol behind them, and then
  judges the packet as it would without them. It forwards them as they
  are and acts on none: an option that asks a router for something is
  not obeyed. Refused (`unsupported`): more than eight of them; a chain
  that does not end within the packet (every first fragment must hold
  the whole chain, RFC 7112); hop-by-hop options anywhere but first; two
  fragment headers; a routing header of type 0 or 1 (RFC 5095: the
  source-routed detour). An authentication header and the newer ones
  are not walked: the packet is then a flow of that protocol number, as
  above, which is the honest reading of something the router cannot see
  into. For an ICMPv6 error the same walk stops at the shorter of the
  quote and the original packet length. It must reach eight bytes of
  upper-layer data. A non-initial fragment cannot identify the flow.
  Packet Too Big messages can therefore reach the sender of a known
  flow even when its packet carried extension headers.
  A packet without any takes none of this: one test of its next header
  (`is_ext6`), and the function behind it is out of line and cold.
- **Fragments** (since 2026-12-16) go as the IPv4 ones do ("Fragments",
  above), without the translation and with a table of their own
  (`Frag6Table`, the same two parts). The first fragment is a packet:
  the worker that owns its flow judges it. The worker the card gave it
  to remembers who that is and passes the later ones there; the owner
  forwards them when it accepted the first and drops them when it did
  not. Those that come before their first one wait in the same 128
  places as the IPv4 ones. Nothing is reassembled, so a datagram whose
  first fragment does not hold the ports is refused with it. A packet
  with a fragment header that is the whole of its datagram (offset 0,
  nothing to follow: what a host sends after a Packet Too Big below
  1280) is not a fragment and is judged as a packet. The card hashes a
  fragment by its addresses alone, so about three in four change worker
  once, as for IPv4; `handoff` grows with them and with nothing else of
  this.
- Between LAN networks the `lan` rules apply independently of the
  uplink firewall setting. With that firewall off all routable traffic
  between a LAN and the uplink passes.
- Dropped always: packets from the LAN whose source is outside the LAN
  prefix (which includes link-local sources), packets from the WAN whose
  source is inside it or whose destination is outside it, multicast other
  than neighbour discovery.
- The router answers pings to its own addresses (from the LAN: both global
  addresses and the LAN link-local one; from the WAN: the WAN addresses) and
  sends ICMPv6 Time Exceeded to LAN hosts, within the same limit of 100 per
  second per worker as IPv4. It sends no other error: filtered packets are
  dropped silently.
- Packet Too Big comes from the router itself only with jumbo frames on the
  LAN (section 3, "Jumbo frames on the LAN"); by default both ports have
  the same MTU (1500) and none is ever needed.

## 5. Neighbours (ARP)

There is one table of neighbours per link: one for the LAN side (its
networks have different subnets, or the same one on ports of one link:
section 3, "One subnet on several ports") and one for each uplink, so
that two uplinks may have the same subnet and the same gateway address.
An entry of the LAN side also keeps the LAN network on which its host
last spoke to the router, for the hosts of a subnet that is on several
ports. With
several uplinks worker 0 asks every gateway once per second, which is
also how it knows the gateway is there (section 3, "Several uplinks, and
networks on any port").

- Entry usable for 20 minutes after its last confirmation. When an entry
  older than 30 s is used, a request is sent and the entry stays in use.
- No usable entry: a request is sent and the packet waits for the answer
  (below). Worker 0 resolves the gateway at start.
- Requests are padded to 60 bytes.
- An address that has a usable entry does not change hands on the word
  of one frame (2026-12-15, amendment 28). Before, any ARP frame from
  inside the subnet, and any neighbour advertisement, wrote its hardware
  address over the entry: one broadcast frame took the traffic of the
  gateway, or of a LAN host. Now a frame that names another hardware
  address is a claim (`NeighTableT::learn`, `claim`): the entry stays,
  and the router asks the station it knows, alone (an ARP request or a
  neighbour solicitation to its hardware address, not to everyone, so
  that the claimant cannot answer it by being faster). The holder
  answers: its entry is confirmed and the claim is worth nothing, each
  time it is made. The holder says nothing: the claim is taken when it
  is made again a second or more after the first time. Sixteen claims
  are remembered per table, each for a minute.
  - Worker 0 checks the pending claims every 100 ms. After a second
    of silence from the holder it sends one unicast ARP request or
    neighbour solicitation to the claimant. The reply confirms the move.
  - The IPv4 and IPv6 tables use the process hash key. A router
    advertisement must pass the neighbour claim check before changing
    any prefix or gateway. Any source link-layer option must match the
    Ethernet source. A withdrawal must also match the MAC of the last
    accepted advertisement for the current gateway.
  - What it does not stop: someone on the link who answers in the
    holder's place when the holder is truly gone, or who sends frames
    with the holder's own hardware address. ARP has no answer to that;
    the switch has (port security, DHCP snooping).
  - A claim does not confirm the entry: the watch of an uplink no
    longer sees a gateway as alive because someone else spoke under its
    address. A hardware address that is not one station's (multicast,
    broadcast, zero) is never learnt.
  - `neigh_claim` counts the frames refused that way. A few after a
    device changed; many, someone is trying.

Packets waiting for a neighbour (IPv4 and IPv6 alike):

- The packet waits on the worker that owns its flow, finished except for
  its Ethernet addresses (translated, TTL decremented, LAN network chosen),
  and that worker sends it on its own TX queue, through the shaper when its
  direction is shaped. Nothing is passed to another core.
- A worker holds at most 64 packets, and at most 8 for one neighbour.
  At the per-neighbour limit it keeps the first eight. At the global
  limit it drops the oldest packet to make room for a new arrival.
- A packet is held for 3 s at most. Meanwhile the request is repeated once
  per second; then the packet is dropped.
- The answer usually arrives on another worker (the NIC gives ARP to queue
  0). Each table has a counter that moves when an address is learnt. A
  worker that holds packets reads it once per loop and looks its packets up
  again when it has moved, or after 100 ms without it moving (this is what
  repeats the request). A worker that holds nothing pays one comparison per
  loop.
- Order is kept. The held packets of a neighbour leave in the order they
  came, and before any later packet for it: a worker that finds a usable
  entry while it holds packets sends those first when the counter has moved.
- Counters: `neigh_wait`, packets that were held; `neigh_miss`, packets
  dropped for want of a neighbour, at once (no room) or after 3 s.

IPv6 neighbour discovery (RFC 4861) uses a second table with the same
rules and timers:

- Solicitations for the router's addresses (global and link-local, unicast
  or to the solicited-node group) are answered. A solicitation from the
  unspecified address, which is a host checking that an address is free, is
  answered to all nodes.
- Learning: from the source link-layer option of a solicitation, only when
  the sender can be a neighbour on that port (link-local, inside the port's
  prefix, or the gateway), and a new entry only when it asked for one of the
  router's addresses. From an advertisement, only for an address the router
  is itself resolving.
- Messages with a hop limit other than 255, a non-zero code or a wrong
  checksum are dropped.
- The router solicits with its link-local address as source. Worker 0
  resolves the IPv6 gateway at start.
- Both ports are put in all-multicast mode when IPv6 is on.

Router advertisements (LAN only, `--ra off` disables them):

- One per LAN network that has a prefix, sent on that network (section 3).
- Content: this router as default router (lifetime 1800 s), hop limit 64,
  the MTU of the LAN link (`lan-mtu`, 1500 by default), the prefix of the network as on-link and, when it is a /64, usable for
  address autoconfiguration (valid 30 days, preferred 7 days), and the DNS
  servers selected by `--ra-dns` (RFC 8106). A named network overrides
  the default. With `uplink`, the accepted DHCPv6 prefix reply supplies
  up to three unicast servers from option 23. Link-local addresses stay
  on the uplink. A changed list triggers an immediate advertisement
  with lifetime zero for removed addresses. The lifetime of the others
  is at most 1800 seconds and ends by the delegation deadline. Provider
  DNS is learned afresh after restart.
- Sent by worker 0: three in the first 32 seconds, then one every
  `--ra-interval` seconds (default 200). A router solicitation is answered
  at once by the worker that received it, at most once per second on each
  network.
- At shutdown a last advertisement with lifetime 0 tells the hosts to stop
  using the router.
- Advertisements of other routers are ignored.

## 6. Shaper

- Enabled per direction with `--shape-up` / `--shape-down` (Mbit/s).
- Workers classify and rewrite the packet completely, then enqueue it with a
  flow hash. All IPv4 fragments use the addresses and protocol alone
  because only the first fragment contains ports. Fragmented flows with
  the same addresses and protocol therefore share a queue. The shaper
  core only queues and transmits.
- FQ-CoDel: 1024 flow queues, quantum 1514 bytes, target 5 ms, interval
  100 ms, hard limit 10240 packets (the packet is taken from the fattest flow).
- Token bucket: burst of 4 ms of traffic (minimum 3200 bytes), per-packet
  overhead configurable (default 24 bytes: preamble, inter-frame gap, FCS).
  VLAN tags are written before the shaper, so they are part of the size it
  counts.
- Download shaping acts on packets already received; it controls the rate
  only through the senders' congestion control.
- IPv4 and IPv6 share the shaper and its rate. `--shape-host` names an IPv4
  host: when it is given, IPv6 is not shaped.
- With several uplinks each has its own rates (`up=`, `down=` on its
  line; `--shape-up` and `--shape-down` are those of the uplink `wan`),
  and its own FQ-CoDel and token bucket per direction: a line is shaped
  to its own speed, and a full one does not delay the other. All of them
  run on the one shaper core. The rings are as before, one per worker and
  direction: the worker writes the uplink and the port to send on in the
  buffer, and the shaper core puts the packet in that uplink's queues.

## 7. Configuration

See `natrouter -- --help` or the [manual](MANUAL.md) for the settings. Required:
`lan-ip`, and either `wan-ip` (both with prefix length) and `wan-gw`, or
at least one `uplink` line with `port=`, `ip=` and `gw=`. `wan-ip dhcp`
(`ip=dhcp`) stands for the address and the gateway when the provider
gives them (section 3, "Addresses from the provider").

- The router is configured from a file, `natrouter -- --config FILE`: one
  setting per line, a name and its value up to the end of the line, `#`
  for comments. Every setting is also a command line option of the same
  name (`--lan-ip` for `lan-ip`).
- There is one list of settings and one function that applies a value
  (`src/config.cpp`), used for both, so the file and the command line
  cannot drift apart: a new setting is added once. The format has no
  sections and no quoting because no setting needs them; a firewall rule
  is simply the rest of its line.
- Settings apply in the order they are read, the file at the place where
  `--config` stands. An option after it overrides the file, a repeatable
  one (`forward`, `fw`, `lan-net`, `uplink-rule`) adds to it, and `--config` may be given
  more than once. A file cannot name another file. The checks that need
  the whole configuration (overlapping networks, a forward to a host of
  no LAN network) run once at the end, whatever the source.
- `uplink` is the one setting with keys: a name, then `key=value` words.
  A second line with a name already used changes that uplink, key by
  key, so an option can adjust what the file says (`--uplink "lte
  priority=1"`). A LAN network names its port the same way (`lan-net
  20=192.168.20.1/24 port=2`). The roles of the ports are not a setting:
  they follow from which networks and uplinks name them. `lan-dhcp` works
  as `uplink` does: the name of a LAN network, then `key=value` words,
  and a later line for the same network changes it key by key (`opt=`
  adds; `--lan-dhcp "lan off"` turns off what the file turned on).
- Lines named `eal` carry EAL options (lcores, devices, memory), so that
  one file describes a whole run. The EAL must start before the settings
  can be applied (a port given by device name is looked up in it), so
  the file is read twice: once before `rte_eal_init`, for these lines
  only, and once after. They are put in front of the EAL options of the
  command line. The EAL of DPDK 26.07 refuses some options given twice
  (`-l`, `-m`), so the command line does not override the file there.
- A value that is not valid stops the start; in a file the message names
  the file and the line. Numbers are checked strictly (`30s` is refused,
  it used to be read as 30), and so is an argument that is not an option.
- The file is read at start only. Forwards, the DMZ host and the rules
  can be changed afterwards through the control socket (section 4,
  "Rules and forwards that change while the router runs"); the file is
  not written by it, and every other setting still means a restart.
- Two settings size the packet buffers: `lan-mtu` (how long a frame is)
  and `mbufs` (how many buffers); section 3, "Jumbo frames on the LAN".
- One kind of value is a credential: the authentication option a provider
  wants of the DHCP clients (90, and 11 in DHCPv6). A command line shows
  it to every user of the machine (`ps`, `/proc`), and whatever started
  the program may have logged it. So the value of an option can be
  `file:PATH`, alone or among the other pieces: the first line of that
  file, written as the value would be (`hex:...`, `str:...`), read once
  at start by the process that reads the configuration. The
  configuration file itself, which the installer makes readable by root
  alone, is as good a place; the file is for a configuration that is
  shown around or kept in a repository. A nested `file:` is refused, and
  a file anyone can read gets a warning. Given as an argument all the
  same, the values of these two options are written over with `x` in
  the program's arguments once they are read (`hide_secret_args`): that
  shortens the time they can be seen to the start of the EAL, about a
  second, and does nothing for a shell history or a journal that has the
  command. An error message about such an option shows it the same way,
  never its value. (Amendment 23; `test_secret_options`.)

## 8. Status

Built and covered by tests (unit tests on the real worker code, plus an
end-to-end test through kernel network namespaces and TAP devices):

- port forwards, the DMZ host and the firewall rules (section 4). In the
  end-to-end test a host outside reaches a forwarded TCP port and a
  forwarded UDP port, reaches the DMZ host on an arbitrary port, and is
  refused where an `in` rule says so; an `out` rule stops one LAN host and
  not the other; an IPv6 `in allow` rule opens one port of the LAN host
  from outside. On the X710 (two-port live test, item 1 below): a TCP and
  a UDP forward, the DMZ host, one `in deny` rule and hairpinning to a
  forward; the other rule kinds have only seen TAP devices and the
  simulated NIC of the unit tests.
- everything in sections 3 to 6, IPv6 included. In the end-to-end test the
  LAN host takes its IPv6 address and default route from the router's
  advertisement, then pings, downloads over TCP (alone and 40 in parallel),
  exchanges UDP, is refused an unsolicited inbound connection, and accepts
  one with the firewall off; the shaper limits an IPv6 download as it does
  an IPv4 one.

- VLANs with priorities and stacked tags, and several networks on the LAN
  port (section 3), in the unit tests and in three runs of the end-to-end
  test.
- the tag of received frames removed by the NIC (2026-12-14, amendment
  26; section 3, "VLAN tags and the NIC"): the rule that says which ports
  ask for it and the setting in the unit tests (`test_vlan`; frames a NIC
  untagged were already there), the gain with `build/bench`, the card's
  part on X710 port 0 in loopback, and a start of the router on that
  port. `tests/e2e-netns.sh` passed with it (TAP devices cannot remove
  tags: there it only shows that nothing else moved). Not done: a tagged
  frame through the router on the card (item 15 below).

- the configuration file (section 7), in the unit tests (the format, the
  order of file and options, every kind of refused line, the EAL lines,
  and the example file of the repository). The end-to-end test starts
  every router from a file that also holds the EAL options, with the
  settings of each run added as options.

- the queue of packets waiting for ARP or neighbour discovery (section 5).
  Unit tests: release in order on the answer, on the worker that holds the
  packet whichever worker received the answer, with no hand-off; the
  request repeated and the packet dropped after 3 s; both limits; the right
  VLAN; the shaper. In the end-to-end test a single ping to a neighbour the
  router has never heard of is answered, IPv4 and IPv6, with and without
  the shaper. On the X710: the two-port live test was repeated with it on
  2026-12-12, twice; 44 packets were held for a neighbour each time
  (`neigh_wait`), none was lost (`neigh_miss` 0), and all 512 UDP flows
  of each family were answered at the first try.

- the fast path (section 3, "The packet path of a burst"): look-ahead and
  bulk lookups, the NIC's verdict on the IPv4 header checksum, bulk
  freeing of sent buffers, the cheaper clock. Unit tests: 6400 random
  packets of every kind give the same frames and the same counters taken
  one by one and in bursts of 32, in three configurations; guesses that
  went stale or name another flow's entry are not used; each case of the
  checksum rule; the clock against the division. Every other unit test and
  the end-to-end test now run through the burst path as well. The gain is
  measured by `build/bench` only. On the X710: the two-port live test was
  repeated with it on 2026-12-12, every check passed at the speed of the
  link as before (927 Mbit/s both ways), the card marked every IPv4 header
  (`csum_sw` 0, `bad_csum` 0) and nothing was lost with the bulk freeing
  (2.47 million packets, `tx_drop` 0, no buffer shortage). What is still
  not measured is a gain in packets per second: the link is the limit
  (item 1 below).

- IPv4 fragments (section 4, "Fragments", with what was verified, on the
  X710 too).

- jumbo frames on the LAN (section 3, "Jumbo frames on the LAN", with what
  was verified and what was not): `lan-mtu`, buffers that hold a whole
  frame, fragmentation and the "too big" errors towards the 1500-byte WAN
  link.

- telemetry, the service and the portable build (section 9, with what was
  verified for each and what was not).

- port mappings on request, NAT-PMP and PCP (section 4, "Port mappings on
  request", with what was verified and what was not; not on the X710 yet).

- several uplinks with priorities, weights, rules, the watch, failover
  and failback, and LAN networks and uplinks on up to 8 ports (section 3,
  "Several uplinks, and networks on any port", with what was verified):
  unit tests and `tests/e2e-dualwan.sh`. Never on hardware: it needs at
  least three ports (item 10 below). The router with one uplink and two
  ports runs through the same code now; the two-port live test on the
  X710 has not been repeated since that change.

- one LAN subnet on several ports, each with an address of the router,
  2026-12-13 (section 3, "One subnet on several ports", amendment 24,
  with what was verified): unit tests and `tests/e2e-twin-lan.sh`, on
  TAP devices. Never on hardware (it needs three ports), never with a
  real switch or a Windows host (item 13 below).

- a DHCP server for the LAN networks, 2026-12-14 (section 3, "A DHCP
  server for the LAN networks", amendment 25, with what was verified):
  unit tests and `tests/e2e-lan-dhcp.sh` with real clients, on TAP
  devices. Never on hardware, never with the hosts of a real house
  (item 14 below).

- the addresses of an uplink from the provider, 2026-12-13: IPv4 by
  DHCP, the LAN prefix by DHCPv6 prefix delegation, the IPv6 gateway from
  its advertisement, with the MAC address of the port, the options sent
  and the priority of the router's own messages as settings (section 3,
  "Addresses from the provider", with what was verified and what was
  not; amendment 19). Unit tests and `tests/e2e-dhcp.sh`, on TAP devices.
  Never on the X710, and never against a real provider. Cost on the
  packet path, in instructions per packet (`build/bench 3 instr`, before
  → after): IPv4 out 1421.7 → 1422.7, IPv4 in 1106.2 → 1108.2, IPv6 out
  1326.3 → 1333.3, IPv6 in 1299.3 → 1301.3; the nanoseconds did not move
  out of their noise (1,000 flows: 59.2, 49.0, 59.9, 63.5). IPv4 out is
  the test of the public address before a mapping is made. Where the 7
  instructions of IPv6 out come from was not found: not from the one
  statement added on that path (the count is the same without it), and
  not from the size of the uplink structure (padded to 256 bytes it was
  worse); taking the DHCPv6 test out of `ip6_in` into a function of its
  own brought it from +9 to +7, which suggests how the compiler lays the
  function out rather than work added.

- the leases of an uplink kept from one run to the next (`lease-file`)
  and given back at stop (`wan-dhcp-release`), 2026-12-13 (section 3,
  "Addresses from the provider", "From one run to the next" and "Given
  back at stop", with what was verified and what was not). Unit tests
  and `tests/e2e-dhcp.sh`, on TAP devices. Never on the X710, never
  against a real provider.

- shorter UDP timeouts for unanswered flows and for DNS, and the free
  public ports in the statistics and the metrics (section 4, amendment
  17; section 9, "Telemetry"), 2026-12-12. Unit tests: the rule for every
  kind of session and for the settings turned off; on the real worker
  code, an unanswered flow gone after 30 s with its mapping and its port,
  kept by packets one way, given the 120 s by the first reply; a DNS flow
  gone after 10 s answered or not; TCP to port 53 untouched; a mapping
  kept by its other session; a packet from outside under `eif`; the
  expiry round of production; the IPv6 firewall; the two metrics with one
  uplink and with two. End-to-end test: two UDP flows nobody answers take
  two ports in the exported metrics, the one to port 53 gave its port
  back after 13 s and the other still held its own. The benchmark counts
  the same instructions per IPv4 packet as before (1421.7 out, 1106.2
  in): the rule runs in the expiry rounds only. Per IPv6 packet it counts
  4 fewer (1322.3 out, 1295.3 in, against the 1326 and 1299 of section
  3); a build with the rule taken out and the new fields kept counts
  those 4 fewer too, so they come from the two settings and the pool
  size added to the structures, not from the rule. Not done: nothing of it
  on the X710, no run with the DNS traffic of a real LAN, and the
  defaults (30 s, 10 s) are chosen from what other routers do, not
  measured here.

- waiting for an interrupt (section 3, "Waiting for an interrupt",
  amendment 27), 2026-12-15, chosen by the router where every port has
  interrupts. Unit tests (`test_idle_wait`, and the settings and the
  metrics in their own): one waiter alone and woken from another thread;
  the order of the two sides over a ring; a hand-off, a packet for the
  shaper, a DHCP request for worker 0 and `Shared::change` each end a
  wait; `settled`; `expire_missed` and its limit; the interrupt of a
  queue found in a list of the kernel's and written to a made-up `/proc`.
  Each of those rules was taken out once and a check seen to fail, except
  the barrier in `Waiter::wake` (section 3 says why). `tests/e2e-netns.sh`
  has ten checks for it (152 in all): the start line, four idle workers
  back about 100 times a second (99 seen; 9 550 with `idle-interrupt
  off`, checked too), sparse pings under 5 ms also when the shaper is in
  the path (0.37 and 1.05 ms), the waits in the metrics and in the
  statistics. The five other TAP suites and the service test passed with
  it, the service under the unit's system call filter: `e2e-twin-lan.sh`
  17, `e2e-lan-dhcp.sh` 72, `e2e-dualwan.sh` 37, `e2e-dhcp.sh` 102,
  `e2e-lan.sh` 104, `systemd-test.sh` 18, on the last build of the day.
  One of them found something first: `e2e-lan.sh` failed its check of an
  ICMP error between LAN networks, one run in two, on a race that was
  older than the wait (section 3, "Between LAN networks" and "What the
  wait brought to light beside it"). The check sent one datagram and had
  passed by luck before; it now sends 40 over each family and wants every
  error back, and against a build without the rule it gets 13 and 35.
  On the X710
  (port 0 alone as the uplink, a TAP device as the LAN; port 1 carried
  the workstation's connections): `tests/live-wan-test.sh` passed with
  the lcores waiting (890 Mbit/s over 8 downloads, `rx missed` 0,
  `rss_mismatch` 0, 0.32 to 0.35 % of a core per idle worker, C6 for 94
  to 99 % of the time; again on the last build of the day, after the
  rule for the ICMP errors: 884 Mbit/s, 0.37 to 0.38 %, C6 for 98 to
  99 %, a sparse ping in 1.33 ms) and with `MIXED=1`, a third port without
  interrupts that makes the lcores sleep by the clock (900 Mbit/s). The
  test has two checks of its own for this: a sparse ping under 3 ms on
  average in either mode, and under the downloads fewer interrupts of
  the card than a fifth of the frames. The first was seen to fail with
  the queue interrupts turned off (313 ms), in the mixed run; the second
  has never failed (the X710 raises one interrupt per arming whatever is
  done). Not done:
  both ports of the card at once with the wait (`live-two-port-test.sh`),
  so no TCP or UDP timing without a hand-off; the shaper on the card; a
  link that goes down and comes back while the lcores wait (the driver
  serves the link by interrupt then: seen coming up at start only); a
  card other than the X710; the power itself (only the idle states were
  read); a service started by the installed unit, and with it the
  interrupts' processors set under the unit's restrictions (set as root
  from a shell only).

- the idle sleep of the workers and the shaper (section 3, "Idle sleep",
  amendment 18), 2026-12-12, on by default at 100 us. Unit tests: the
  rule (no sleep before the idle time reaches the setting, then a quarter
  of the idle time, never above the setting, never with the setting at
  0), a loop on a manual clock (polling for 100 us, at the longest sleep
  within half a millisecond, back to polling at the first packet), the
  real sleep of 50 us (within 49 to 90), what a worker reports as taken
  from the hand-off rings, the setting and its limits, the two metrics.
  On TAP devices: the processor time of each lcore (100.4 % to 2.4 %),
  the ping delays of section 3, the line of the statistics, and
  `tests/e2e-dualwan.sh`, all 37 checks with the sleep on. The benchmark
  counts the same instructions per IPv4 packet (1421.7 out, 1106.2 in);
  per IPv6 packet it counts 4 more than just before (1326.3 out, 1299.3
  in), which are the 4 of the item above coming back with a field added
  to the settings: the loop the sleep is in is not in the benchmark.
  **Not settled: `tests/e2e-netns.sh`.** Two whole runs with the sleep on:
  122 and 133 checks passed, and in each run one section failed whole, a
  different one each time (the three LAN networks, then the shaper;
  every section passed in at least one run). In the one whose router log
  was kept, the router had died at start (`fatal: rx queue setup`, after
  the TAP driver was refused `TUNSETCARRIER`): the test moves a TAP
  device to its namespace as soon as it exists, and the router was still
  setting up its queues. That is before any worker runs, so before any
  sleep, and the two sections pass when started alone; but whether the
  test failed this way before the change was not checked (no run of the
  test with `idle-sleep 0` or with the build before it). Settled on
  2026-12-14 in the test: that day two runs of two lost a router this
  way, and `start_router` now waits for the router's line
  `dpdk-nat-router: ...` and pauses the router while its devices move,
  as the later tests always did. Three whole runs in a row then passed,
  142 checks each. The comparison was never made, and why the race was
  lost more often that day (the build with the DHCP server, or a busier
  machine) was not looked into: it was the test's race either way. On the X710: the
  two live tests passed with the sleep on (2026-12-13, section 3, "Idle
  sleep"). Not done: `tests/systemd-test.sh`, and a measurement of
  power.

- what the outside may not do (section 4, 2026-12-13): the source
  addresses a WAN port does not hear, the public port chosen at random,
  the half of a table for sessions made from outside and the 30 s of a
  TCP connection opened from outside. Unit tests only, plus the three
  end-to-end tests on TAP devices passing as before; nothing on the X710.

- rules and forwards changed while the router runs, rule conditions,
  routing between LAN networks and the priority from DSCP, 2026-12-13
  (amendments 21 and 22; they were items 5, 6 and 8 of the list below):
  - the control socket and `natrouter ctl` for the rules, the forwards
    and the DMZ host (section 4, "Rules and forwards that change while
    the router runs");
  - rules by LAN network, by uplink and by time, with a limit, with a
    log of what they decide (section 4, "Firewall rules");
  - `lan-routing` and the `lan` rules (section 3, "Between LAN
    networks");
  - `VLAN:dscp` (section 3, "Priority from DSCP").

  Each of these sections says what was verified and what was not. In
  short: unit tests (46,650 checks in all, 1,194 more than before) and a
  new end-to-end test on TAP devices, `tests/e2e-lan.sh` (103 checks).
  Of the older tests, `tests/e2e-dualwan.sh` (37 checks),
  `tests/e2e-dhcp.sh` (102) and `tests/systemd-test.sh` pass with it.
  `tests/e2e-netns.sh` passed whole in 7 runs of 9 on the final build
  (142 checks); in the two others one section failed whole because the
  router's TAP device was not there (the telemetry section, then the two
  with the shaper), which is how the start race described under the
  idle sleep above shows. Its router log was not kept in those two runs,
  and the seven runs made to catch it again all passed, so that it was
  the same race is likely, not shown. No section that failed uses the
  control socket or `lan-routing`. The new test waits for the router's
  last line of start before it moves the devices, as that item says
  `start_router` should, and lost no router in 5 runs.
  **Nothing of it on the X710**,
  and routing between LAN networks cannot be tried there before VLAN
  tags have gone through the router on the card at all. Cost on the
  packet path, in instructions per packet (`build/bench 3 instr`, before
  → after): IPv4 out 1265.6 → 1267.6, IPv4 in 1000.2 → 999.2, IPv6 out
  1271.3 → 1274.3, IPv6 in 1245.3 → 1241.3. The benchmark has no rule
  and no flow between LAN networks: these numbers say that a router
  which uses none of this pays nothing for it, not what a rule or such
  a flow costs, which is not measured. The first build cost 40
  instructions more per IPv4 packet, and none of them was new work: the
  compiler had been inlining the test of the look-ahead's guess at the
  head of `Nat::session`, and stopped when the program grew. That test
  is now in the header (`Nat::session`, with `Nat::session_lookup`
  behind it), as `track` and `touch` already were for the same reason.

- what the review of 2026-12-13 had left (amendment 23), the same day,
  **on TAP devices and in the unit tests only**:
  - the end of a TCP connection said from outside is checked against the
    inside host's sequence numbers; a host's share of a worker's
    sessions and public ports (`host-share`, a new default: 50 per
    cent); a keyed hash for every table (section 4, "What the outside
    may not do");
  - the fragment table in two parts and the owner's note (section 4,
    "Fragments");
  - a NAT-PMP request no longer changes a mapping made with a PCP nonce
    (section 4, "Port mappings on request");
  - what an answer to the DHCP and DHCPv6 clients is believed for, and
    identifiers from the kernel's key (section 3, "Addresses from the
    provider");
  - the value of a DHCP option from a file, and the authentication
    options written over in the arguments (section 7);
  - the service with one capability, a system call filter and three
    address families (section 9, "The service").

  Each of these sections says what was verified and how. In short:
  46,910 checks in the unit tests, 260 more than before, in six new
  tests and in `test_portmap`; every new rule was taken out in turn in a
  scratch copy of the tree, and its test fails there. `build/bench` got
  a `tcp` argument, the packet path got shorter (the table in section 4).
  `tests/systemd-test.sh` runs the router under the unit's new lines.
  The four end-to-end tests on TAP devices pass on the final build as
  they did before: `e2e-netns.sh` 142 checks, `e2e-dualwan.sh` 37,
  `e2e-dhcp.sh` 102, `e2e-lan.sh` 103, `systemd-test.sh` 18. They prove
  that nothing they covered broke (real kernel TCP through the reset
  rule, a real DHCP exchange through the new checks, PCP and NAT-PMP,
  fragments); none of them attacks the router, so the rules themselves
  rest on the unit tests. A first run of `e2e-netns.sh`, on the build
  just before the counter of ends not believed, lost one router at start
  (20 checks of one section, the three LAN networks, "Cannot find
  device nrtap-lan": how the start race of that test, described under
  the idle sleep above, shows; it is not fixed and its router log was
  again not kept); the same configuration started by hand three times
  out of three.
  **On the X710** (the same day, both ports on the home switch, with
  hugepages): `tests/live-two-port-test.sh` passed five times on this
  code, TCP at 884 to 928 Mbit/s for IPv4 and 869 to 913 for IPv6 as
  before, `rss_mismatch` 0, `rx missed` 0, 247 to 250 notes for 3,430
  fragments; `tests/live-wan-test.sh` passed (its downloads skipped, the
  test server was limiting); `build/hw-steer-test` as on the days
  before (port 0 whole, port 1 with 8 frames of 4,000 held back in its
  three IPv6 parts, item 1). The live test got two things for this
  work, both described where they belong: three forged resets that must
  not end a connection (section 4; they end it on the commit before),
  and `SERVICE=1`, the router as a service with the unit's restrictions
  (section 9). The card found two faults that nothing else had: the
  counter of ends not believed counted the answers to a LAN host's own
  resets, and the unit could not start the router at all since it had a
  second runtime directory (the commit before; section 9).
  **Not on the card**: a host at its share, a flood of first fragments,
  NAT-PMP against a PCP mapping (the live tests have no `--portmap`),
  the option value from a file, and the installed unit with its two
  helpers. **Nothing against a real provider**: the checks on DHCP
  answers have only seen the made-up one.
  Two defaults changed with it: `host-share 50`, which a LAN of one busy
  machine may want at 100, and a renewal answered by another DHCP server
  than the one that gave the lease, which is now taken at T2 and not at
  T1.

- **What was left of IPv6 and of the review of 2026-12-13** (2026-12-16,
  amendment 29; items 3 and 11 below for what still is). In the IPv6
  firewall: extension headers read past, fragments followed, ESP and
  any other protocol as a flow of two addresses, echo requests from
  outside under a rule (section 4, "IPv6: forwarding and firewall"). An
  address for the uplink from its router's advertisement (`wan-ip6
  auto`, section 3). A station's share of the IPv6 table and of the
  flows between LAN networks, and the oldest held fragment dropped for
  a new one (section 4). A drop-in for the service as a user of its own
  (section 9).
  **Tests.** Unit tests `test_fw6_ext`, `test_lan_share`,
  `test_wan_ip6_auto` and more in `test_fw6`, `test_firewall6` and
  `test_fragments`: 47,771 checks in all. Twenty-five rules of the new
  code were each taken out once (the walk's five refusals, the fragment
  that is a whole datagram, the three echo rules, the error's
  destination, an extension header never read as a protocol, the share,
  the oldest fragment, the seven rules of the advertised prefix, the
  two of `esp` rules, the idle time), and each time a check failed.
  `tests/e2e-netns.sh` (157 checks) got, through the kernel's own
  stack: an IPv6 ping of 3,000 bytes, datagrams of 5,000 and 60,000
  bytes each way (224 fragments forwarded, none dropped), a ping from
  outside refused, then answered under `in allow icmp to ...`. The
  other namespace tests pass unchanged.
  **Under the sanitizers** (`tests/fuzz-sanitizers.sh`, new: the
  scratch build of the review, now in the tree). A second build with
  the address and undefined-behaviour sanitizers runs the unit tests,
  then `unit-tests fuzz`: 600,000 frames, each a good one of the tests
  (88 to 95 of them: every protocol above, the provider's answers, the
  hosts' DHCP requests, NAT-PMP and PCP) with bytes changed, cut short
  or made longer, through one to four workers of four configurations.
  Each is in a buffer that ends where the frame ends, or a little
  after, with what follows poisoned. No report. To know that silence
  means something, the two length checks of the header walk were taken
  out: the fuzz reported the read past the end at once. (Its first
  version poisoned everything behind the frame and reported the
  NAT-PMP answer, which grows the request's frame after asking the
  buffer for the room: right, and the reason some buffers now have
  room left.)
  **Cost.** Nothing of it is on the path of a packet without extension
  headers. `bench 3 instr`: 945.8 / 783.9 / 938.2 / 945.2; with `tcp`:
  953.8 / 786.9 / 959.2 / 959.2; with `vlan`: 996.1 / 821.9 / 988.6 /
  983.2; with `strip`: 996.1 / 782.9 / 988.6 / 944.2 (before: 947.8 /
  785.9 / 956.3 / 965.2 without a word). `bench 3 huge` at 1,000
  flows: 34.1 / 29.8 / 34.2 / 35.9 ns. The IPv6 columns are 18 to 20
  instructions lower for a reason that has nothing to do with IPv6:
  `Worker::drop` is marked cold. On the way there the columns had gone
  up by 20 (`Fw6::touch` no longer inlined once `open` had grown: it is
  forced now) and then by 11 with the code for the advertised prefix,
  which no packet of the benchmark reaches: the same calls, another
  use of the registers in `ip6_in`. Taking the new pieces out one at a
  time named no single one; telling the compiler that a drop is the
  rare end of a packet did more than undo it.
  **On the X710** (the same day, both ports on the home switch, with
  hugepages, the router as a service under the unit's restrictions):
  `tests/live-two-port-test.sh` passed three times: as it was (44
  checks), then twice with eight more (52). The eight: an IPv6 ping of 3,000 bytes, 128 datagrams of 4,000 bytes
  and 32 of 60,000 in IPv6 fragments each way, all whole at the first
  try; a ping from outside dropped, and answered under `in allow icmp
  to ...`; ESP (raw sockets) from the LAN host and back, dropped from
  outside, and passed under `in allow esp to ...`. TCP at 925 to 927
  Mbit/s for IPv4 and 911 to 912 for IPv6 as before, `rss_mismatch` 0,
  `rx missed` 0, 6,902 fragments forwarded (2 had waited for a first
  fragment the card received damaged). The third run was the service
  **as an ordinary user** (`USERSVC=1`, new: `natrouter-bind own`, the
  ambient capability, `--in-memory`): everything passed, and the only
  thing refused was the one expected, the processor of the interrupts.
  Then the router by hand with `--wan-gw6 auto --wan-ip6 auto`, port 1
  on the home network, advertisements off: it learnt the Livebox as its
  gateway, made `2a01:cb00:...:62cf:84ff:fe85:8405` from the prefix the
  box advertises (valid 86,400 s), and answered a ping of that address
  from the workstation. That is the box's LAN side, not Orange's
  network: what Orange advertises to a router in the box's place is
  still not known. **Not on the card**: a station at its share, the
  128 places full, the installed unit with the drop-in in its place
  (the transient service has the same lines).

On the X710, IPv6 has been through the loopback test of the steering
(section 3) and through the router with live traffic between two private
prefixes (two-port live test, item 1 below; no IPv6 from the Internet, see
item 3). VLAN tags have only been through the loopback test: no live
traffic through the router.

**2026-12-18, address configuration and connectivity.** The simulated
NIC tests cover RDNSS replacement and withdrawal, IPv6 duplicate address
detection, DHCPDECLINE after an ARP conflict, Packet Too Big messages
with extension headers in the quote, and IPv6 fragments and ESP under LAN
rules. The DHCP pool alert has a two-network test in
`tests/dhcp-alert.yml` for `promtool test rules`. These changes have
not been tested on the X710 or with a live provider.

At 1000 flows, `bench 3 instr` measured 990.8 / 820.1 / 972.3 / 984.4
instructions per UDP packet (IPv4 out/in and IPv6 out/in), compared with
986.8 / 822.1 / 966.3 / 981.4 at 269aa27. The corresponding TCP numbers
were 999.8 / 818.1 / 999.3 / 1004.4 and 995.8 / 820.1 / 991.3 / 999.4.

Not built yet, in the order I would do them:

1. **A load test above 1 Gbit/s, and a second machine.** Both X710 ports
   have now carried real traffic together (2026-12-12,
   `tests/live-two-port-test.sh`, twice, every check passed): the two
   ports and the workstation's uplink on one 1 Gbit/s switch, a LAN host
   and an outside host as two isolated macvlan interfaces on the uplink,
   each in its own namespace, so every packet crosses the wire and both
   ports. Through the router: 512 UDP flows from 16 LAN addresses, each
   with its own public port; TCP with 16 streams at 925 Mbit/s in each
   direction (IPv4) and 910 Mbit/s (IPv6), which is what the switch and
   the USB uplink give; 200 MB from the Internet at 811 Mbit/s; a TCP and
   a UDP port forward, the DMZ host, an `in deny` rule, hairpinning to a
   forward; IPv6 between private prefixes with the firewall, one port
   opened by a rule. `rss_mismatch` 0, no drop counter moved, the four
   workers each handled between 21 % and 29 % of 2.4 million packets, and
   hand-offs stayed at the hairpinned packets and a few ICMP replies.
   What this does not show: more than 1 Gbit/s (needs hugepages and a
   faster path than this switch), and hosts that are separate machines.
   The first runs failed for reasons outside the router, worth knowing
   before the next one: port 0's cable was in a switch port of another
   VLAN (the switch, a Cisco SG300-10, announced port gi9 with native
   VLAN 836 by CDP, against VLAN 1 for the uplink); the workstation's own
   firewall drops inbound connections, hence the outside host in a
   namespace; and a Python echo server loses most of a burst of 512
   datagrams in its socket buffer, hence the paced sending.
   Open points on port 1 (`0000:04:00.1`):
   - On 2026-12-12 port 1 stopped initialising under DPDK (`Failed to
     reset pf: -15`, the driver's `PF reset polling failed to complete`)
     right after the first `hw-steer-test` run in double-VLAN mode, in
     which port 1 itself had passed; port 0 went through the same run and
     kept working. After a reboot of the machine the port initialises
     again and passed the loopback test (untagged and VLAN 832) and the
     live WAN test. The cause is not known and the double-VLAN run has not
     been repeated: until it is understood, a run of the router with
     stacked tags on the X710 may leave a port in that state until the
     next reboot.
   - In loopback, port 1 holds back some frames until later ones are sent
     (seen with the IPv6 frames of the steering part and with every kind
     of frame in the reception check, never with the IPv4 frames of the
     steering part; with and without tags; whichever key the port has). The card's counters show every frame received, and every
     frame that came back was on the predicted queue. `hw-steer-test`
     counts the ones still held when a part ends as missing (8 of 4000 in
     each IPv6 part on 2026-12-12) and prints FAIL for port 1; port 0
     never does this.
   - Port 0 (`0000:04:00.0`) receives damaged frames now and then
     (`rx_crc_errors`, 0 to 8 per live test on 2026-12-12; port 1 none).
     They are lost before the router sees them. In the three runs with
     fragments, 4 of 8, 1 of 1 and 4 of 5 of them were the first fragment
     of a datagram sent after a pause of 3 ms (counted from the fragments
     left waiting for it), while more than a million frames of continuous
     TCP on the same port gave at most one. A first frame after the line
     was idle is what Energy Efficient Ethernet problems between a card
     and a switch look like; not verified, and the cable has not been
     changed either.
   The `rx_length_errors` both ports count, about one every 2 s whatever
   the traffic, are explained: they are the switch's spanning-tree frames
   (802.3 frames with a length field of 39, padded to 60 bytes, one every
   2 s, seen with a capture on the uplink). The card counts and drops them;
   nothing is lost.
   Then, with VLANs: tagged traffic through the router on the card (it
   has started there with an uplink on a VLAN, item 15), a port in
   double-VLAN mode that also receives single-tagged and untagged frames,
   and outer type 0x8100 (section 3, "Not verified").
2. **IPv4 fragments, what remains** (they are forwarded now: section 4,
   "Fragments"). A ping to the router itself in fragments, which needs
   reassembly; ICMP errors that arrive in fragments; rewriting the
   identification so that two LAN hosts cannot collide at a remote.
3. **IPv6, what remains.** A live IPv6 test needs a prefix routed to
   the router, which the home network does not provide without prefix
   delegation. The prefix by DHCPv6 prefix delegation is built (section
   3, "Addresses from the provider"), on TAP devices only. Built on
   2026-12-16 (amendment 29): extension
   headers, fragments, ESP and the other protocols through the firewall,
   echo requests from outside under a rule (section 4, "IPv6: forwarding
   and firewall"), and an address for the uplink by autoconfiguration
   (`wan-ip6 auto`, section 3). What is left of it, in the order I would
   take it: IPv6 from the Internet (the two-port live test has IPv6 between
   two private prefixes, and since that day fragments each way, a ping
   and ESP from outside under a rule: passed, the entry of that day
   above; the Internet side stays untested); the uplink's address by
   DHCPv6 (IA_NA), or cut from the delegated prefix, once a provider is
   seen to want one of them; ESP
   through the IPv4 NAT, which nobody asked for (IPsec over IPv4 goes in
   UDP port 4500 behind a NAT, and that works).
4. **Several public addresses**, port parity. (A limit of sessions and
   ports per LAN host is built: `host-share`, section 4.)
5. **WAN address by PPPoE** (by DHCP it is built: section 3, "Addresses
   from the provider"; what that leaves open is listed there, first of
   all a run on the X710 and against a real provider). The control
   socket that was here is built (section 4, "Rules and forwards that
   change while the router runs"); item 12 has what it leaves open.
6. A jumbo frame through the X710 itself (section 3: the setting is built
   and the card accepts it, but no long frame has crossed it; it needs the
   switch and a LAN host set to the same MTU). Routing between the LAN
   networks and the priority from DSCP, which were here, are built
   (section 3, "Between LAN networks" and "Priority from DSCP"; item 12).
7. **A DMZ host with sessions**, which would remove the limit described in
   section 4. It needs both directions of the DMZ host's traffic on one
   worker, that is `inside(DMZ host, p)` equal to the owner of public port
   `p` for every `p`. The two keys can probably be built for that: give the
   port the same key window on both ports, and solve the LAN key's address
   bits for the DMZ host's address. Not attempted: it changes keys that
   were verified on the card. Forwards cannot be helped the same way, since
   their two port numbers differ.
8. Rules by interface or by time, logging, rate limits: built (section 4,
   "Firewall rules"; item 12).
9. **Port mappings on request, what remains.** A run on the X710 (add a
   request and an inbound connection to `tests/live-two-port-test.sh`).
   PCP for IPv6, which opens a port in the firewall instead of making a
   mapping: the session table of the IPv6 firewall is per flow, so a port
   open to anyone needs an entry of another kind on the worker the WAN
   port delivers that flow to. PEER. UPnP IGD, for the devices that speak
   nothing else (game consoles, Windows): SSDP and SOAP over HTTP need a
   TCP server, which the router does not have; the way would be
   `miniupnpd` on a kernel interface fed by the router, giving its orders
   through the control socket (built since). Its `AddAnyPortMapping` fits a
   pinned mapping; `AddPortMapping` names the public port, and would get
   it one time in `workers`, or need a forward added at run time
   (amendment 15).
10. **Several uplinks, what remains** (last in this list only to keep the
   numbers of the items above, which other places refer to). First a run
   on hardware, with a card of four ports or a second card: the same
   table size on the ports of a side, `rss_mismatch` 0 with two LAN ports
   and two WAN ports, a cable pulled and put back. Before that, the
   two-port live test again on the X710. Then: the cost in the benchmark
   with two uplinks configured; IPv6 on more than one uplink (prefix
   translation, RFC 6296, or a prefix of each provider on the LAN);
   forwards and pinned mappings that follow a failover by themselves;
   more than one probe address per uplink, so that one address going
   silent does not condemn a line; rules by destination or by port
   besides by host; an uplink configured by PPPoE (item 5; one by DHCP
   beside a static one is in the unit tests only);
   sides whose ports have different table sizes (the owner of an
   endpoint is read from the high bits of the table index, which are
   not the same hash bits for two sizes: it needs more than a common key).
11. **The review of 2026-12-13, what remains.** The review looked at
   the router as something anyone can send to. All of what it found is
   built (section 4, "What the outside may not do", and amendment 23),
   and the live tests passed with it on the X710, also as a service
   under the unit's restrictions (the entry of that day above says what
   the card saw and what it did not). Built since, on 2026-12-16
   (amendment 29; the entry of that day): a station's share in the IPv6
   firewall's table and in the flows between LAN networks; the oldest
   held fragment dropped for a new one; the drop-in for a service under
   a user of its own (section 9); and the damaged packets under the
   sanitizers as a script of the tree (`tests/fuzz-sanitizers.sh`).
   What remains, first on the card: the unit installed for good
   (`systemctl start natrouter`, with its two helpers and a
   configuration file), which only the day the router takes the place of
   the box will show, and with it the drop-in for the user in its place
   (its lines ran on the card as a transient service, the entry of that
   day). Then three things that
   wait for something this machine does not have:
   a look at real resets: how often the end of a real connection falls
   outside the megabyte and leaves a session to its idle timeout (the
   counter of ends not believed, `natrouter.tcp.ends.doubted`, says how
   many; what it cannot say is which were true, and that needs a
   capture beside it, on a router in service);
   the authentication of DHCP answers (RFC 3118, and RFC 8415's), which
   needs to know what a provider's server really sends: a capture of
   one exchange with the provider, which nobody has made here. Written
   from the RFCs alone it would be code that has met no server, in the
   one place where a mistake means no address at all;
   and whether the time a packet takes can tell anyone enough about a
   table to choose keys that collide in spite of the key (not studied:
   it wants a second machine that sends and times, item 1, since on one
   machine the sender shares the caches it would be measuring).
12. **The control socket, the rules and the LAN networks, what
   remains** (built 2026-12-13, on TAP devices only). First a run on the
   X710: `natrouter ctl` in `tests/live-two-port-test.sh` (a forward
   added and removed, a rule with `log`), then two LAN networks on VLANs
   with `lan-routing`, which is also the first run of VLAN tags through
   the router on the card; `rss_mismatch` must stay 0 and `handoff` must
   not grow with TCP or UDP between the networks. Then, in the order I
   would take them:
   the service with the socket in `tests/systemd-test.sh`; a limit that
   is one count for the router and not one per worker (it needs a count
   the workers share, or the main lcore dealing out shares); a limit per
   source address, which is what a limit on a port open to the Internet
   is usually wanted for; the changes written back to a file, or the
   file read again on a signal; other settings through the socket
   (timeouts, the shaper's rates, `portmap`); multicast between LAN
   networks for discovery (an mDNS and SSDP relay); what a rule or a flow
   between LAN networks costs per packet, which needs them in the
   benchmark; a group for the socket instead of root alone.
13. **One subnet on several ports, what remains** (built 2026-12-13, on
   TAP devices only). First a run on a card with three ports or more,
   both LAN ports in one VLAN of a real switch: `rss_mismatch` 0 with
   traffic by both, and the answers by the port they were asked on (the
   counters of the two ports say it). Then a Windows machine with the
   two gateways, to see what it does with them. Then, in the order I
   would take them: the link state of the ports in the choice of a port
   for a flow without a session; a half of a flow between LAN networks
   that remembers the port as a session does; IPv6 by the second port
   (an advertisement from each port for the one prefix, and the same
   memory in the IPv6 sessions); what real hosts do with the two
   gateways the DHCP server now tells them (built 2026-12-14: most use
   the first and keep the second as a spare, which shares the hosts and
   not the flows of one host; classless routes, option 121, would let a
   host use both at once); link aggregation proper (802.3ad), which is
   the other answer to the same wish and needs the switch's part.
14. **The DHCP server, what remains** (built 2026-12-14, on TAP devices
   only). First on the X710 with the hosts of the house behind it, the
   provider's box no longer answering them: phones, a Windows machine, a
   printer, each seen to get and to renew a lease, and the leases
   surviving a restart of the service (`lan-dhcp-leases` in
   `/var/lib/natrouter`). Still open are names for the hosts, which
   need a small DNS answerer in the router; the reserved hosts and the
   leases through the control socket; a relay.
15. **VLAN tags and the NIC, what remains** (removal built 2026-12-14,
   section 3). First a tagged frame through the router on the X710 with
   the card removing the tag: the home switch does not carry a VLAN
   between two of its ports as it is set, so it needs the VLAN made on
   the switch, or a cable between the two ports and a second test host,
   or the provider's line itself. Port 1 has not been through the
   loopback test with removal (port 0 only). Then: insertion on a card
   whose driver has a vector transmit function for it (the planned
   four-port card, if it is not an X710: `hw-steer-test ... insert cost`
   tells in a minute), which would save the 5 ns that a packet towards a
   tagged uplink pays for the tag; and removal on a port that several
   uplinks share, which needs the look-ahead to read the VLAN beside the
   frame at no cost for everyone else.

16. **Waiting for an interrupt, what remains** (built 2026-12-15, section
   3). First the two-port live test with the wait, when port 1 is free:
   it is the only place where TCP and UDP reach their worker straight
   from the card on both sides, and so the only honest number for what a
   first packet waits. Then, by what the measurements say would pay:
   - a limit on how deep the lcores' cores may sleep. The delay of a
     first packet is the wake-up from C6, about 100 us per core crossed.
     The kernel takes a limit per processor
     (`/sys/devices/system/cpu/cpuN/power/pm_qos_resume_latency_us`):
     with C6 ruled out a waiting core would sit in C1E, as the sleep by
     the clock leaves it, and should then answer faster than that sleep
     does, at 100 wake-ups a second in place of 9 500. Not tried. It
     would be a setting (a delay against a deeper sleep is the user's
     choice), written at start and taken back at stop;
   - the same question for the shaper, where four cores wake in a row
     for one packet (0.9 ms against 0.55 ms on TAP devices): the worker
     that passes a packet to the shaper could go on polling for the time
     the shaper needs, in place of waiting for its turn again;
   - another card. Two things here are the X710's: its interrupt is
     never turned off, because the card then holds frames back, and it
     raises one interrupt per arming. A card that raises one per frame
     while armed needs it turned off after a wait and must not hold
     frames back for that; the live test's count of interrupts under the
     downloads and its sparse ping tell which kind a card is. The vector
     of a queue (q + 1) is the Intel drivers' numbering too;
   - a link that goes down and up while the lcores wait, on the card;
   - the power: read at the wall or from the processor's counters, for
     an idle router in each of the three ways.

17. **The review of 2026-12-15, what remains** (amendment 28). Built
    that day: the table of the packet path, the checksum fold, the IPv6
    prefix test and owner (section 3, "The packet path of a burst"); the
    number in the uplink's probe; the destination of an ICMPv6 error
    (section 4); neighbour entries that do not change hands on one frame
    (section 5); the option 90 value written over whole; the unit's
    device and kernel-settings lines (section 9). Unit tests, each new
    one seen to fail with its rule taken out, and the TAP tests
    (`e2e-netns`, `-dualwan`, `-twin-lan`, `-lan-dhcp`, `-lan`, `-dhcp`,
    `systemd-test`). On the X710 the same evening: `hw-steer-test` on
    port 0 alone (all OK), the one-cable live test on port 0 (903
    Mbit/s, `rss_mismatch` 0, lcores waiting for interrupts), and the
    two-port live test as a service under the unit's lines, hugepages
    (TCP 895 to 926 Mbit/s, `rss_mismatch` 0, `rx missed` 0, the 3
    forged resets not believed, nothing refused). In the one-cable test
    `neigh_claim` was 2 and 0 in the two-port one: not looked into; the
    workstation had three interfaces in the uplink's subnet then, and a
    Linux host answers ARP for an address by any of them, which is one
    address under several hardware addresses.

    **2026-12-18, amendment 30.** The remaining software findings are
    addressed in sections 3 to 5 and 9. The hugepage helper limits
    automatic reservations to 16384 MB. The build container uses a pinned
    Debian image digest. The router uses strong stack protection,
    `_FORTIFY_SOURCE=3`, PIE, RELRO and immediate binding. The package
    runs as a static PIE on the host and under Nehalem emulation.

    Synthetic UDP benchmark, instructions per packet at 1000 flows
    (IPv4 out/in and IPv6 out/in), before and after the combined changes:
    945.8 / 783.9 / 938.2 / 945.2 and 986.8 / 822.1 / 966.3 / 981.4.
    Physical NIC validation and throughput above 1 Gbit/s remain open.

## 9. Operation

### Telemetry

The counters of the statistics are also pushed as OpenTelemetry metrics
(`src/telemetry.cpp`; the list is in the manual, "Telemetry").

- **Push, as OTLP over HTTP with a JSON body.** It is the one form of the
  protocol that needs no library: the request is a JSON document and an
  HTTP POST. A Prometheus server takes it directly on
  `/api/v1/otlp/v1/metrics` (started with `--web.enable-otlp-receiver`),
  and so does any OpenTelemetry Collector on port 4318.
- **No OpenTelemetry SDK.** The C++ SDK brings protobuf, abseil and an
  HTTP or gRPC client into a binary that otherwise links DPDK and nothing
  else, and that has to be linked statically for another machine (below).
  What the router sends is small and fixed: about 260 data points, 55 kB,
  built from counters that already exist. What is given up: the protobuf
  encoding, gRPC, TLS, compression, retries with back-off. A collector on
  the machine provides all of them when they are needed.
- **Export on the main lcore.** Each worker and the shaper publish a
  snapshot between rounds every 5 ms. If the main lcore is copying a
  snapshot, that update can be skipped. A final update at shutdown waits
  for the reader. Both statistics and telemetry use these snapshots.
  The main lcore builds the document and sends it with a deadline of one
  second for the whole exchange. A dead endpoint therefore costs the
  main lcore at most one second per interval, and nothing on the packet path.
- **Cumulative sums and gauges.** Every counter is a monotonic sum with
  the start of the process as its start time, which is what Prometheus
  wants; table sizes, link state and the shaper's backlog are gauges.
  Counters are sent per worker, because the spread over the workers is
  what shows whether the NIC steers as designed.
- **Names.** `reason` (drops) and `kind` (other paths) take the names the
  counters have in the printed statistics, so there is one vocabulary.
  The resource is `service.name=natrouter` and `service.instance.id`, the
  host name unless `otlp-attr` sets it; Prometheus turns them into `job`
  and `instance`.
- **The endpoint is an address, not a name**, and plain HTTP. The packaged
  binary is static, where the C library's resolver does not work, and TLS
  would mean a TLS library. `localhost` is accepted as 127.0.0.1.
- A failure is logged when it starts and when it ends, not at every
  attempt: the journal of a router whose collector is down for a day gets
  two lines.

Verified: unit tests for the endpoint syntax, the settings, the document
(well-formed, each kind of counter at its place, escaping), and the request
against a server on the loopback (headers, a 3 MB body, a refusal, an answer
that is not HTTP, no answer, no listener, the deadline). End-to-end test:
the document received by an HTTP server follows real traffic (packets,
bytes, sessions, shaper), a receiver that disappears and comes back gives
one line each, and SIGUSR1 prints the statistics once. `tests/telemetry-check.sh`
checks the result in a Prometheus server: series present and fresh,
`rss_mismatch` 0, every query of the dashboard.

On the X710 and the workstation's own services (2026-12-12): the router on
both ports for 150 s, exporting every 5 s to the installed Prometheus 3.16
(OTLP receiver turned on that day in `/etc/conf.d/prometheus`). The first
export was accepted (HTTP 200, 41 kB), `telemetry-check.sh` passed (series
fresh, both links up, `rss_mismatch` 0, all 23 dashboard queries), and the
dashboard, imported into the installed Grafana 13.3, showed the run: both
links at 1 Gbit/s, 700 pings to the WAN address as `local_echo` on one
worker, the switch's spanning-tree frames as `rx_errors` at one every 2 s
per port. Not seen there: the shaper panels (no shaper in that run) and
traffic through the router. Since then the dashboard file has two more
panels, for uplinks (alive, and mappings by uplink), and the shaper
panels name the uplink; that version has not been imported into Grafana
nor seen with data, and the metrics behind it are covered by the unit
tests only.

Watching for exhaustion (2026-12-12). A worker runs out of room for new
flows in two ways, each counted where it drops the packet: `no_port`, no
public port left in its pool for a new inside endpoint, and `no_session`,
its session table full. Both were exported already, as reasons of
`natrouter.packets.dropped`. What was missing is the warning before:
`natrouter.nat.ports.free` and `natrouter.nat.ports.limit`, per worker,
protocol and uplink, because a pool is a worker's own (section 4). The
main lcore reads two numbers the worker keeps anyway; nothing was added
to the packet path. The dashboard file has two more panels for it (the
share of free ports in the fullest pool by protocol; packets refused for
`no_port` and `no_session` by worker), and `dist/prometheus/natrouter-alerts.yml`
three alert rules: packets dropped for `no_port` in the last 5 minutes,
the same for `no_session`, and a pool under a tenth of its ports free for
5 minutes. Verified: the unit tests for the two metrics (one uplink and
two), the end-to-end test for their values in a real export (two new UDP
flows take two ports, one comes back), `promtool check rules` for the
alert file. Not done: this version of the dashboard is not in the
installed Grafana, the alert file is not in the installed Prometheus
(both need access I do not have), and no alert has been seen firing.

Waiting for an interrupt (section 3) added two sums of events,
`natrouter.worker.waits` per worker and `natrouter.shaper.waits`, each
with an attribute `end`: `woken` (a frame or another lcore ended the
wait) or `timeout` (its 10 ms ran out). They are sent only where the
lcores wait. An lcore with nothing to do shows 100 timeouts a second and
no more; `woken` near the packet rate means the traffic comes in gaps
longer than `idle-sleep`, each packet paying a wake-up. The time waited
is counted in the two sums below, with the time slept. No panel yet.
Verified: the unit test of the document and `tests/e2e-netns.sh` (the
values of a run, and the line of the statistics).

The idle sleep (section 3) added two sums, `natrouter.worker.sleep.time`
per worker and `natrouter.shaper.sleep.time`, in microseconds: the time
the loop slept. Their rate is the share of time an lcore is idle, the
nearest thing the router has to a load figure, and the dashboard file has
one more panel for it (one minus that rate, per worker and for the
shaper). They are not sent with `idle-sleep 0`. A worker adds to its
counter after each sleep, outside the packet path; the main lcore reads
it as it reads the others. Verified: the unit test of the document (the
values, and their absence with the sleep off) and the line of the printed
statistics in a run on TAP devices. Not done: this version of the
dashboard is not in the installed Grafana either, and the two series have
not been through the installed Prometheus (`tests/telemetry-check.sh`
accepts their queries empty).

### The service

- **`Type=notify`, without libsystemd.** The notification is one datagram
  to the socket named in `NOTIFY_SOCKET` (`src/sdnotify.hpp`). The router
  says `READY=1` after the ports are started and the workers launched, so
  `systemctl start` returns when the router forwards, or fails. The status
  line carries the number of workers and the state of both links.
- **The watchdog watches the workers, not the main lcore.** A router whose
  main loop runs while a worker hangs is a router that drops a quarter of
  its flows. Each worker and the shaper store the time at every round of
  their loop (`Worker::alive_ms`, one store per round, outside `poll()`
  and so outside what the benchmark measures). Once a second the main
  lcore sends `WATCHDOG=1` only if every one of them moved in the last
  2 s. A stalled lcore is named in the log; with `WatchdogSec=30` systemd
  then ends the process and `Restart=on-failure` starts it again. A
  restart loses the NAT tables, which is still better than a worker that
  forwards nothing.
- **Binding the ports is a step of the service** (`ExecStartPre`,
  `dist/natrouter-bind`), read from the same configuration file, so there
  is one place that names the devices. It keeps the rule of section 1: a
  port that carries a default route is refused unless
  `NATROUTER_ALLOW_DEFAULT_ROUTE=yes` says the router is meant to take it.
  The ports are not given back when the service stops: a router that
  restarts should find them where it left them.
- **So is reserving the hugepages** (`dist/natrouter-hugepages`, the step
  before the bind, so that a machine without the memory keeps its ports).
  The amount is `NATROUTER_HUGEPAGES_MB`, else the `-m` of the `eal`
  lines, else 512 MB: only the packet buffers, the rings and the driver's
  memory are in hugepages (about 250 MB for four workers and the shaper),
  the NAT tables are ordinary memory. The helper compares the amount with
  all the hugepages of the machine, used or free, and adds 2 MB pages for
  what is missing. Used pages count because the EAL, unless told
  `--in-memory` or `--huge-unlink=always`, leaves its page files in
  `/dev/hugepages` when it ends and removes them only at its next start,
  after this step has run: counting free pages only would add the
  router's own share a second time at the first restart. (That is the
  EAL's documented behaviour; it was not observed here, the directory
  being root's.) The price: where another program takes pages from
  the same pools, its share has to be added to the amount by hand. It
  never lowers a pool: the pages may be someone else's. A pool that does
  not grow to the number asked for stops the start, with the line that
  reserves the pages at boot, rather than letting the EAL fail later with
  a less clear message. `--no-huge` or an amount of 0 turn the step off.
- **Restrictions.** Root, because of VFIO, with the file system read-only
  apart from `/run/dpdk`, `/run/natrouter` and `/var/lib/natrouter`
  (`StateDirectory=`, for the lease file of section 3). No
  `PrivateDevices`, which would hide `/dev/vfio` and `/dev/hugepages`.
- **What root's files still gave** (2026-12-15, amendment 28). A root
  process without capabilities opens what root owns: `ProtectSystem`
  does not cover `/proc`, `/sys` or `/dev`. Someone who got into the
  router could write `/proc/sys/kernel/core_pattern` (a program there
  runs as full root, outside the unit, at the next crash), the SysRq
  trigger, and the disks by their device files. Now
  `ReadOnlyPaths=/proc/sys /proc/sysrq-trigger`, `UMask=0077` (the lease
  files held every LAN host's name and address for all to read) and
  `DevicePolicy=closed` with `/dev/vfio/vfio` and the `vfio` character
  devices allowed. That last one is a rule on opening, not a private
  `/dev`. `ProtectKernelTunables` was not taken: it makes `/proc/irq`
  read-only, where the router pins its interrupts. TAP devices want
  `DeviceAllow=/dev/net/tun rw` in the drop-in.
  Run on the X710 the same evening, as a transient service with every
  line of the unit (`SERVICE=1 HUGE=1 tests/live-two-port-test.sh`): the
  whole test passed, nothing refused. A service with those lines was
  refused a disk and `core_pattern`, and opened `/dev/vfio/vfio`. The
  installed unit itself has still never been started on the card.
- **A user of its own** (2026-12-16; `dist/systemd/natrouter-user.conf.in`,
  a drop-in, not the unit's default). What the lines below leave of
  root is its files: a process of root's without capabilities still
  opens whatever root owns and the unit leaves in sight. With
  `User=natrouter` the router has neither. Three things had to move:
  - the VFIO device of each port's IOMMU group (`/dev/vfio/N`) is
    root's: a third step before the start, `natrouter-bind own
    natrouter`, gives it to the user (mode 600). Who opens it has every
    device of the group; on this machine the two ports of the X710 are a
    group each;
  - a user has no capability unless given: `AmbientCapabilities=
    CAP_IPC_LOCK`, the one the bounding set lets through;
  - `/dev/hugepages` is root's, and the EAL makes a file there for each
    page unless told `--in-memory`, which the configuration must then
    have (`eal --in-memory`). Seen here: without it, as an ordinary
    user, "rtemap_0_0: Permission denied"; with it the router starts as
    an ordinary user, on hugepages, on null devices.

  What it costs: `irq_pin` cannot write `/proc/irq`, so the interrupt
  of a queue is not put on the processor of its lcore (section 3,
  "Waiting for an interrupt": 0.1 ms on the first packet after a quiet
  moment; the router says so at start). The configuration and an option
  file must be readable by the group. It is a drop-in and not the unit
  because it is one day old and takes three steps by hand.
  `tests/bind-helper-test.sh` has the new step against a made-up `/sys`
  and `/dev` (six checks). **On the X710** (2026-12-16): the two-port
  live test with `SERVICE=1 USERSVC=1`, the router a transient service
  of the user who called sudo, under every line of the unit: 52 checks
  passed, 926 Mbit/s, `rss_mismatch` 0, the lcores waiting for
  interrupts, and one refusal, the expected one (`/proc/irq`). VFIO
  lets a user without `CAP_SYS_RAWIO` map the card, as DPDK's guide
  says. The drop-in file itself, on an installed unit with a user
  `natrouter`, has only been read by `systemd-analyze verify`.
- **What is left of root** (2026-12-13, amendment 23). The router reads
  packets anyone can send, and ran with everything root can do. Now:
  - `CapabilityBoundingSet=CAP_IPC_LOCK`. The router opens its devices
    and files as their owner, which takes no capability, and a DPDK
    program on vfio-pci with an IOMMU is documented to run without root
    at all; `CAP_IPC_LOCK` is kept for memory that must stay in RAM (the
    hugepages, the pages VFIO pins for the card) whatever the limits say.
    The two helpers (`ExecStartPre=+`) run outside of this, as before.
    Two setups need more, in a drop-in: TAP devices (`CAP_NET_ADMIN`),
    and a machine without IOMMU, where the EAL reads physical addresses
    (`CAP_SYS_RAWIO CAP_SYS_ADMIN`).
  - `SystemCallFilter=@system-service` with `SystemCallErrorNumber=EPERM`:
    no call that mounts, loads a module, sets the clock, opens the I/O
    ports, reboots, swaps or traces. A call left out fails instead of
    ending the process: the EAL tries `iopl()` at start and goes on
    without it.
  - `RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK`,
    `RestrictRealtime=yes`, `MemoryDenyWriteExecute=yes`.

  `systemd-analyze security` rates the unit 2.7 ("OK") where it rated it
  6.8 ("MEDIUM"). `tests/systemd-test.sh`
  starts the router under these lines as the unit has them (it reads
  them from the unit): the filter, the socket families and the flags set
  by the user's service manager, and the capabilities of the unit plus
  `CAP_NET_ADMIN`, set inside the user namespace where the router is
  root; with hugepages; it runs, answers SIGUSR1, stops cleanly, and
  nothing it asked for was refused. What that cannot show is the one
  thing the capabilities were kept broad for: opening the VFIO group of
  a real card and mapping its memory.
  **On the X710** (2026-12-13): `tests/live-two-port-test.sh` with
  `SERVICE=1` starts the router as a transient service of the system's
  service manager with every line of the unit's `[Service]` section but
  the ones that name the program, start it again and make
  `/var/lib/natrouter`, both ports on vfio-pci, hugepages, the EAL's
  files in `/run/dpdk`. The whole live test passes through it at the
  speeds of the plain run (item 1 of section 8); the process has
  `CAP_IPC_LOCK` alone in force and as its limit, the filter is on,
  nothing it asked for was refused, and it ran 85 s under the watchdog
  of 30 s and stopped cleanly. If the router does not start on a card
  with this unit all the same, the journal names what was refused, and a
  drop-in with `CapabilityBoundingSet=~`, `SystemCallFilter=` and
  `RestrictAddressFamilies=` gives back what it had (the manual has it).
- **`UnsetEnvironment=RUNTIME_DIRECTORY`** (2026-12-13). That first run
  on the card did not start, and not for the new lines: the service
  manager gives a service the names of its runtime directories in
  `RUNTIME_DIRECTORY`, the EAL makes its own directory under what that
  variable says, and since the unit has two of them (`dpdk natrouter`,
  the second for the control socket, added the same day) the variable is
  `/run/dpdk:/run/natrouter`, which is no directory: "Cannot create
  runtime directory". The unit as it was could not have started the
  router, on any machine. No test had seen it: the service test gives
  the EAL `--in-memory`, with which it forgives that failure. Without
  the variable the EAL uses `/run/dpdk`, which is what the unit's
  comment said it did. (With `RuntimeDirectory=dpdk` alone, before, it
  was `/run/dpdk/dpdk`.) `tests/systemd-test.sh` now reads what a
  service with the unit's two lines finds in its environment, and fails
  on a unit without the fix.
- Standard output is line-buffered, so the journal gets each line when it
  is printed.

Verified: `tests/systemd-test.sh` runs the router as a transient service
of the user's service manager (TAP devices, user namespace): READY
received, the status line, three watchdog periods survived, statistics on
SIGUSR1, a clean stop with exit status 0, and a frozen router ended by the
watchdog. The end-to-end test stops one worker thread with ptrace for 4 s:
the stall is reported, then its end, and the router forwards afterwards.
`tests/bind-helper-test.sh` and `tests/hugepages-helper-test.sh` run the
two helpers against a made-up `/sys`.
`systemd-analyze verify` accepts the unit. On the X710 the unit's lines
were tried as a transient service (above). **Not verified: the installed
unit itself** (`make install`, `systemctl start natrouter`), that is the
configuration file read under `ProtectSystem`, the lease file in
`/var/lib/natrouter`, a real bind by the helper, and the hugepages
helper raising a real pool (on the workstation it only ever found enough
pages and changed nothing).

### The build for another machine

`packaging/build-package.sh` (manual, "Install on another machine").

- **Two things tie the ordinary build to this machine**: `-march=native`,
  in the router and in the DPDK installed here, and shared libraries (the
  installed DPDK pulls 30 of them, from libarchive to libsystemd).
- **Its own DPDK**, built from the released sources for a named
  instruction set (`cpu_instruction_set`), static, with a short list of
  drivers and no optional library except libnuma. The router is built for
  the same level (`-Dmarch`) and linked with `-static-pie`. The package
  omits DPDK's `--export-dynamic` flag because exporting thread-local
  symbols prevents static PIE relocation at startup.
- **In a Debian container.** The first attempt linked the static libraries
  of this workstation and stopped with "illegal instruction" at the first
  instruction of the C library on an emulated Nehalem: CachyOS compiles
  glibc for x86-64-v4 and libstdc++ for x86-64-v3. A static binary carries
  its C library, so the library must come from a distribution compiled
  for every x86-64 processor.
- **The level is tested, not assumed**: the unit tests run again under
  qemu-user with the oldest processor model the level allows. That run is
  what found the problem above. It covers the router, the EAL start and
  the C library; a NIC driver's code is not executed by it (the drivers
  choose their vector paths from the processor's flags at run time).
- x86-64-v2 is the default level: every x86-64 processor since about 2009
  has it, the Atom-class processors of small router boxes included.
  Measured with `bench` on this workstation (2026-12-12), against the
  native build: IPv4 the same within 2 % (58.7 against 57.2 ns per packet
  outbound at 1000 flows), IPv6 5 to 8 % slower (62.8 against 58.0). The
  two builds also differ in compiler (GCC 14 in the container, 16 here).
  `--march x86-64-v3` is there for targets known to have AVX2; it was not
  measured.
- A plain tarball with an install script, on the user's choice
  (2026-12-12): `/usr/local`, the configuration in `/etc/natrouter`,
  nothing enabled or started by the installation.

Verified: the container build, the unit tests natively and on the emulated
Nehalem, the end-to-end test and the service test run with the packaged
binary, the install and uninstall scripts into a scratch directory. **Not
verified: the package on a second machine**, and no driver other than
i40e has carried traffic under the router.
