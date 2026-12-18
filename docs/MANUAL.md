# dpdk-nat-router: the manual

Every command and every setting. The short introduction is the
[README](../README.md); the design and the reasons behind it are in
[SPEC.md](SPEC.md).

A router on DPDK (C++20), on two ports or more. IPv4 goes through NAT:
endpoint-independent mapping, one private NAT table per worker core, ARP,
ICMP, hairpinning, port forwards and a DMZ host, ports opened at a host's
request (NAT-PMP, PCP), fragments translated without reassembly. IPv6 is forwarded
untranslated behind a stateful firewall, with neighbour discovery and
router advertisements. Firewall rules cover both, and can be changed
while the router runs. An optional FQ-CoDel
traffic shaper runs on its own core. Each port can be on an 802.1Q VLAN,
with a priority or two stacked tags, and a LAN port can carry several
networks, each on its own VLAN with its own subnet, routed to each other
when asked.

It can have several uplinks (dual WAN, up to four): the LAN hosts are
shared between them by priority and weight, tied to one by rules, and moved
to another when theirs dies. LAN networks and uplinks go on whichever ports
of the machine they are given, so a four-port card can be two LAN ports and
two uplinks.

The NIC itself delivers every TCP and UDP packet to the core that owns its
NAT state: each port gets a crafted RSS key, so a LAN port steers on the
source endpoint and a WAN port on the destination endpoint. This works with
all ports on the same Intel X710. For IPv6, where the state belongs to a
flow, the same two keys make both ports select the same core for the two
directions of a flow.

The design, the reasons behind it and the list of what is not built yet are
in [SPEC.md](SPEC.md).

## Build

Needs DPDK 26.07, meson, ninja and a C++20 compiler.

```sh
export PKG_CONFIG_PATH=/usr/local/lib/pkgconfig   # where libdpdk.pc lives
meson setup build
ninja -C build
```

DPDK is linked statically, so `build/natrouter` runs without any library path.
This build is for the machine it is made on (`-march=native`, like the DPDK
installed here). For another machine, see "Install on another machine".

The build is `-O3` with link-time optimisation and without the assertions of
the standard library (`b_lto=true`, `b_ndebug=true`, the defaults in
`meson.build` since 2026-12-13; what they give is in SPEC, section 3). A
build directory made before that date keeps its old options until told:

```sh
meson configure build -Db_lto=true -Db_ndebug=true
```

## Test

```sh
./build/unit-tests              # no privileges, no hugepages, no NIC
tests/fuzz-sanitizers.sh       # the same, then 600,000 damaged packets, under the address and
                               # undefined-behaviour sanitizers (a second build, in build-san/; 3 minutes)
./build/bench [LCORE] [instr] [huge] [tcp] [vlan] [lanvlan] [strip]
                                # cost of the packet path per packet, no NIC; instr: in instructions;
                                # huge: with the EAL's memory in hugepages, as in a router (SPEC, section 3);
                                # tcp: TCP segments in place of UDP datagrams;
                                # vlan: the uplink on VLAN 832; lanvlan: the LAN on VLAN 10 as well;
                                # strip: frames as a NIC leaves them that removes the tag (--vlan-strip)
sudo tests/e2e-netns.sh         # real traffic through TAP devices and network namespaces
sudo tests/e2e-dualwan.sh       # the same for two uplinks and two LAN ports: sharing, rules, failover, failback
sudo tests/e2e-dhcp.sh          # an uplink by DHCP and DHCPv6 prefix delegation, against a made-up provider (3 minutes)
sudo tests/e2e-lan.sh           # three LAN networks routed to each other, and rules, forwards and the DMZ host
                                # changed through the control socket (2 minutes)
sudo tests/e2e-twin-lan.sh      # one LAN subnet on two ports behind a bridge: answers by the port they were asked on
sudo tests/e2e-lan-dhcp.sh      # the DHCP server of the LAN with real clients (busybox udhcpc): leases, renewals,
                                # a restart on the file of leases, an address someone set by hand, a network on a VLAN (25 seconds)

# the same end-to-end test without root, inside a user namespace
unshare -Urnm bash -c 'mount -t tmpfs tmpfs /run && tests/e2e-netns.sh'

# read-only check that a NIC hashes the way the steering assumes (kernel driver)
sudo ethtool -x eno3np0 | tests/nic-rss-check.py eno3np0 192.168.1.15

# read-only, no root: how the lcores of a running router idle, over 5 seconds: processor time,
# how often each came back from a wait or a sleep, the idle states of its processor
tests/idle-report.py [PID [SECONDS]]

# a probe, as root from the LAN host: pings in pairs a few hundred microseconds apart, so the second
# answer reaches the router while an lcore still polls; says how many answers came late or not at all
sudo tests/ping-pairs.py TARGET PAIRS GAP_US [GAP_US...]

tests/systemd-test.sh           # the router as a service of the user's systemd: READY, status, watchdog, stop;
                                # then under what the unit leaves of root (capabilities, system call filter)
tests/bind-helper-test.sh       # natrouter-bind against a made-up /sys
tests/hugepages-helper-test.sh  # natrouter-hugepages against a made-up /sys
tests/telemetry-check.sh        # read-only: the router's series in the Prometheus it exports to
```

With the NIC bound to DPDK, `hw-steer-test` proves the steering on the
hardware itself, with no cable (internal loopback):

```sh
sudo modprobe vfio-pci
sudo dpdk-devbind.py -b vfio-pci 0000:04:00.0 0000:04:00.1
sudo build/hw-steer-test -l 2 --no-huge -m 200 --iova-mode=va --in-memory \
    -a 0000:04:00.0 -a 0000:04:00.1 -- 4 500        # 4 workers, 500 endpoints
sudo build/hw-steer-test -l 2 --no-huge -m 200 --iova-mode=va --in-memory \
    -a 0000:04:00.0 -a 0000:04:00.1 -- 4 500 832    # the same with every frame tagged, VLAN 832
sudo build/hw-steer-test -l 2 --no-huge -m 200 --iova-mode=va --in-memory \
    -a 0000:04:00.0 -a 0000:04:00.1 -- 4 100 100.832 qinq   # two stacked tags, port in double-VLAN mode
sudo build/hw-steer-test -l 2 --in-memory \
    -a 0000:04:00.0 -- 4 100 832 strip cost         # one port alone; the NIC removes the tag; time per forwarded frame
sudo dpdk-devbind.py -b i40e 0000:04:00.0 0000:04:00.1   # give the ports back to the kernel
```

With one port cabled to a real network, `live-wan-test.sh` runs the router
with that port as WAN and a TAP device plus a namespace as the LAN side, then
checks ping, DNS, many UDP sockets and parallel downloads through it:

```sh
ip route show default                               # must NOT be the port you bind
sudo dpdk-devbind.py -b vfio-pci 0000:04:00.1
sudo tests/live-wan-test.sh 0000:04:00.1 192.168.1.250/24 192.168.1.1
#                           port         free address/len  gateway
```

It waits for the link and for the gateway to answer (a switch port can take
several seconds after link-up), and fails if `rss_mismatch` is not 0. The
download step uses speed.cloudflare.com, which answers HTTP 429 after a few
gigabytes; the script then reports `skip`.

It also shows how the lcores idle on the card (the start line, then
`tests/idle-report.py` over five quiet seconds) and what a ping waits
after a pause, and checks two things about it: a sparse ping is answered
in under 3 ms on average (a frame that the card receives reaches its
lcore at once), and under the downloads the card raises far fewer
interrupts than it receives frames (the lcores poll then). On a card that
has not run the router before, run it twice more:

```sh
sudo MIXED=1 tests/live-wan-test.sh 0000:04:00.1 192.168.1.250/24 192.168.1.1
#   a third port without interrupts: the lcores sleep by the clock, the card still started for interrupts
sudo IDLE_PING=192.168.1.19 tests/live-wan-test.sh 0000:04:00.1 192.168.1.250/24 192.168.1.1
#   the pings after a pause go to this host in place of the gateway (one that answers evenly)
```

With both ports cabled to the same switch as another interface of the
machine, `live-two-port-test.sh` runs the router on both and needs no second
machine. A LAN host and an outside host are two macvlan interfaces on that
other interface, each alone in a namespace and isolated from the other, so
what they exchange leaves on the wire, enters the LAN port and comes back
from the WAN port; Internet checks go on to the gateway:

```sh
ip route show default                               # must be the third interface, not a port you bind
sudo dpdk-devbind.py -b vfio-pci 0000:04:00.0 0000:04:00.1
sudo tests/live-two-port-test.sh 0000:04:00.0 0000:04:00.1 enp0s20f0u5 192.168.1.250/24 192.168.1.1 192.168.1.251
#                                LAN port     WAN port     host interface  router's address  gateway    outside host
```

The last two addresses must be free on the WAN network. It checks ping, DNS,
512 UDP flows, TCP in both directions at the speed of the wire, three resets
with made-up sequence numbers that must not end a connection (a pause of
20 s comes with them), downloads from the Internet, port forwards, the DMZ host, a firewall rule,
hairpinning, and IPv6 between the two namespaces (private prefixes, router
advertisements off, since the LAN port sits on the real network during this
test). It ends on the counters: `rss_mismatch` 0, no drops, every worker
used. The three switch ports must be in the same VLAN; the test stops at
once, saying so, when the LAN host cannot reach the LAN port. Nothing is
configured on the host interface itself, and the machine's firewall is not
in the path. Results on the X710: SPEC, section 8, item 1.

With `USERSVC=1` beside `SERVICE=1`, that service runs as the user who
called `sudo` instead of root (the VFIO devices given to that user, one
ambient capability, `--in-memory`): what the drop-in of "Run as a service"
does, without installing it.

With `SERVICE=1` in its environment (`sudo SERVICE=1 HUGE=1
tests/live-two-port-test.sh ...`) the same test runs the router as a
service of the system's systemd, under every restriction of the unit
(`build/natrouter.service`): one capability, the system call filter, the
read-only file system, the watchdog. Nothing is installed for it: the unit
is a transient one (`natrouter-live-test`), and the program is copied to
`/run` for the time of the test. It is the way to try the unit's
restrictions on a card before installing the service.

`--no-huge -m 200` runs the EAL on ordinary memory, so that these tests
work on a machine that has no hugepages; VFIO then limits DPDK to about
250 MB. The two live tests take the machine's hugepages instead when
`HUGE=1` is in their environment (`sudo HUGE=1 tests/live-two-port-test.sh
...`). The router itself should have them: see "Hugepages" under "Run".

The end-to-end test creates two namespaces (`nr-lan`, `nr-wan`), runs the
router between them and removes everything when it ends. It does not touch
any physical interface. It covers IPv4 and IPv6; the LAN namespace gets its
IPv6 address from the router's advertisement. One of its runs has port
forwards, a DMZ host and firewall rules; three have VLANs, with kernel VLAN
interfaces on the taps as the hosts, one of them with three LAN networks
in three namespaces and stacked tags on both ports.

`hw-steer-test` sends IPv4 and IPv6 frames, untagged or with the tags given
as third argument (`ID` or `OUTER.ID`); further words: `8100` for the type
of the outer tag, `qinq` to put the ports in double-VLAN mode as the router
does for stacked tags, `swap` to exchange the roles of the two ports,
`strip` to have the NIC remove the tag of received frames as the router
asks it to (`--vlan-strip`), `insert` to have it write the tag of sent
ones (which the router does not do), `cost` to time a forwarded frame,
driver included, with the tags done that way (VLAN `0`: frames without
a tag). It prints the receive and transmit functions the driver chose.
With one `-a` it tests that port alone, with the LAN key (the WAN key
with `swap`): the other port can stay with the kernel. With
tags it ends with a reception check without promiscuous mode. When frames
are missing it names the flows and prints the driver's counters. What it
showed on the X710, and two open points on port 1 (one of them: the port
has not initialised under DPDK since the first double-VLAN run), are in
the SPEC, sections 3 and 8.

## Run

The configuration is a file:

```sh
cp natrouter.conf.example natrouter.conf     # then edit it
sudo build/natrouter -- --config natrouter.conf
```

```
# natrouter.conf
eal -l 0-5 -a 0000:04:00.0 -a 0000:04:00.1   # EAL options: lcores and ports

lan-port 0
wan-port 1
lan-ip 192.168.10.1/24
wan-ip 203.0.113.2/24
wan-gw 203.0.113.1
shape-up 90                                  # Mbit/s
shape-down 900
```

That is a whole router. A fuller file, for a home network with a guest
VLAN, a server reachable from outside and metrics:

```
# natrouter.conf

# EAL options, on as many "eal" lines as wanted. Six lcores: lcore 0 prints
# the statistics, 1 to 4 are the four workers, 5 is the shaper.
eal -l 0-5
eal -a 0000:04:00.0 -a 0000:04:00.1          # the two ports; the service binds these to vfio-pci

lan-port 0                                   # a port number, or a device name such as 0000:04:00.0
wan-port 1
workers 4

lan-ip 192.168.10.1/24
lan-net 20=192.168.20.1/24                   # one more LAN network, for guests, on VLAN 20
wan-ip 203.0.113.2/24
wan-gw 203.0.113.1

shape-up 90                                  # Mbit/s; either one takes the extra lcore
shape-down 900

# A setting that may be given several times is one line each time.
forward tcp:443:192.168.10.5                 # public port 443 to the same port of that host
forward tcp:2222:192.168.10.5:22             # public port 2222 to its port 22
portmap 192.168.10.0/24                      # these hosts may ask for a port themselves; guests may not

# Firewall rules, the first match decides. The value runs to the end of the
# line, so nothing is quoted. A rule names a LAN host by its inside address.
fw out deny tcp to any port 25
fw in allow tcp from 198.51.100.0/24 to 192.168.10.5 port 22
fw in deny tcp to 192.168.10.5 port 22

otlp-endpoint http://127.0.0.1:9090/api/v1/otlp/v1/metrics
stats-interval 0                             # statistics only on SIGUSR1 and at the end
```

`natrouter.conf.example` has the remaining settings (IPv6, jumbo frames, the
DMZ host), commented out, and `build/natrouter -- --help` lists them all.

**Hugepages.** The EAL takes its memory (the packet buffers, the hash
tables, the rings, the driver's memory) from the machine's hugepages
unless told `--no-huge`: about 250 MB for four workers and the shaper with
the default buffers, more with jumbo frames, more workers or more buffers.
The service reserves them itself ("Run as a service"). By hand:

```sh
grep Huge /proc/meminfo                  # what the machine has: HugePages_Total, HugePages_Free

# 256 pages of 2 MB = 512 MB, until the next boot
echo 256 | sudo tee /sys/kernel/mm/hugepages/hugepages-2048kB/nr_hugepages

# the same at every boot, when the memory is still easy to find
echo 'vm.nr_hugepages = 256' | sudo tee /etc/sysctl.d/40-natrouter-hugepages.conf
sudo sysctl --system

dist/natrouter-hugepages status natrouter.conf   # the pools, and what the service would add for this file
```

- The pool is the machine's: where another program takes hugepages, add
  its share to the number. On a machine that has been up for long the
  kernel may give fewer pages than asked: read the number back.
- Add `eal --in-memory` when the router is started by hand, so that it
  leaves no page files behind in `/dev/hugepages`.
- Without any hugepages, `eal --no-huge -m 240 --iova-mode=va --in-memory`
  runs the router on ordinary memory. That is for a first try at low
  rates: VFIO then allows about 250 MB in all, and the packet path is
  slower, by 8 to 10 ns per packet in the benchmark, where it costs 39 to
  67 ns with hugepages (SPEC, section 3).

- One setting per line: its name, then its value up to the end of the
  line. A `#` at the start of a line or after a space starts a comment. A
  setting that may be given several times (`forward`, `fw`, `lan-net`) is
  one line each time. An unknown name or a wrong value stops the start,
  with the file and line in the message.
- Every setting is also a command line option of the same name, and the
  text below writes them that way: `--lan-ip 192.168.10.1/24` and the line
  `lan-ip 192.168.10.1/24` are the same thing. Without a file, everything
  goes on the command line:

  ```sh
  sudo build/natrouter -l 0-5 -a 0000:04:00.0 -a 0000:04:00.1 -- \
      --lan-ip 192.168.10.1/24 --wan-ip 203.0.113.2/24 --wan-gw 203.0.113.1
  ```

- File and options can be mixed. Settings apply in the order they are
  read, the file at the place of `--config`: an option after it overrides
  the file (`--config natrouter.conf --shape-up 50`), and a repeated one
  adds to what the file has.
- `eal` lines hold the options of DPDK's EAL, split at spaces, and are
  given to it before those written on the command line in front of `--`.
  The EAL takes some options only once (`-l`, `-m`): put those in one of
  the two places, not both.
- The number of NAT workers is fixed by `--workers` (default 4) and does not
  follow the lcore list. The first lcore prints statistics, the next ones
  are the workers, and one more is the shaper when `--shape-up` or
  `--shape-down` is given: 5 lcores without shaping, 6 with it, as in the
  example above. With too few lcores the router refuses to start; lcores
  beyond what is needed stay idle.
- A worker or the shaper that gets no packets stops polling. For
  `--idle-sleep` microseconds after its last packet (default 100, at most
  1000) it polls on, as a DPDK program does, and traffic with shorter gaps
  never meets anything else. Then:
  - where every port can raise an interrupt for a received frame (the X710
    on `vfio-pci` and TAP devices can), it **waits for one**. Its core
    sleeps for good; the thread comes back when a frame arrives, when
    another lcore leaves it a packet, and 100 times a second for its
    timers. At start: `idle: an lcore without packets for 100 us waits
    until one comes, woken by an interrupt of its port (and every 10 ms
    for its timers)`;
  - where a port cannot, it **sleeps between two looks** at its queues, up
    to `--idle-sleep` microseconds at a time, 9 500 times a second with the
    default. At start: `idle sleep: an lcore without packets sleeps up to
    100 us between two rounds (no interrupts for received frames: ...)`,
    with the port and what it answered.

  The router finds out at start which of the two the ports allow
  (`--idle-interrupt auto`, the default). `--idle-interrupt off` asks for
  the sleep whatever the ports can do, `--idle-interrupt on` refuses to
  start without interrupts. `--idle-sleep 0` turns both off: every lcore
  polls all the time and shows 100 %.

  Measured on the X710, an idle router with 4 workers, and a ping every
  200 ms from a LAN host through it to a host of the home network:

  | The lcores | Each worker, of a core | Its core | The ping |
  |---|---|---|---|
  | wait for an interrupt | 0.35 % | in C6 for 97 to 99 % of the time | 1.31 ms |
  | sleep (`--idle-interrupt off`) | 1.4 % | in C1E, never deeper | 1.06 ms |
  | poll (`--idle-sleep 0`) | 100 % | never idle | 0.90 ms |

  What idling costs is the first packet after a quiet moment: it waits for
  a core to wake up, and a core that waited for an interrupt was in a
  deeper sleep than one that slept 100 us. A packet that crosses several
  lcores wakes one after the other (a ping does; so does every packet
  with the shaper on). Packets that follow each other closely meet none
  of it, and the throughput is what it was (890 to 900 Mbit/s over 8
  downloads with the wait and with the sleep). A core that idles
  is also clocked down by the processor until traffic has run for some
  milliseconds. With the sleep, not with the wait, the receive ring (1024
  frames per queue) must hold what comes during one sleep: on a 10 Gbit/s
  link without interrupts use `--idle-sleep 50` or less, or 0.

  Where the lcores wait, the router also has the interrupt of each receive
  queue of a card handled on the processor of the lcore that waits for it
  (`WAN port 0: the interrupt of each receive queue is handled on the
  processor of its lcore`; it writes `/proc/irq/N/smp_affinity_list`,
  which needs root). Without it a frame wakes two processors in a row,
  0.1 ms more; the start line then says that it could not and why. A
  service that balances interrupts (`irqbalance`) may move them again:
  leave these out of it.

  The statistics say how much of the time each lcore was idle (`asleep,
  ...: workers 99 99 99 99 %`) and, where the lcores wait, how many of
  their waits something ended (`waits for an interrupt, ended by a frame
  or another lcore / all: workers 48/1835 ...`: the rest ran out of time,
  100 a second on an lcore with nothing to do). `tests/idle-report.py`
  shows from outside what the lcores of a running router cost. SPEC
  section 3, "Idle sleep" and "Waiting for an interrupt".
- Each port needs one RX queue per worker and one TX queue per worker, plus
  one TX queue for the shaper.
- At start the router prints, for each port, whether its RSS key was
  installed. In the statistics, `rss_mismatch` must stay at 0 and `handoff`
  should only grow with ICMP and hairpinned traffic.
- The IPv4 header checksum is verified by the NIC when it can (the router
  prints which at start); `bad_csum` counts the packets dropped for it and
  `csum_sw` the headers the router had to compute itself, which on the
  X710 should stay near zero.
- A UDP flow is forgotten after 120 s without a packet (`--udp-timeout`),
  and sooner in two cases: after 30 s when only one side ever sent
  (`--udp-unanswered-timeout`), and after 10 s when it goes to port 53,
  a DNS query (`--udp-dns-timeout`). Each flow holds a public port of its
  worker until then, and DNS makes most of the short ones. Neither is ever
  longer than `--udp-timeout`; give them its value to treat every UDP flow
  alike, for instance `--udp-dns-timeout 120` on a LAN with a VPN that
  runs over port 53 (SPEC, section 4).
- Each worker has its own pool of public ports for each protocol (and each
  uplink), a quarter of the range with four workers, and cannot use
  another worker's. The statistics show the pool closest to empty: `public
  ports free, in the fullest pool: tcp 16101 of 16128 (worker 2), udp ...`.
  At 0 that worker drops the packets of new inside endpoints (`no_port`
  among the drops); `no_session` is the same for its session table
  (`--max-sessions`). Both should stay at 0.
- What the router does not let the outside do (SPEC, section 4, "What
  the outside may not do"):
  - A packet from the WAN is dropped (`spoof`) when its source is an
    address of a LAN network, one of the router's own, or 0.x.x.x,
    127.x.x.x, 224.0.0.0 and above. Private sources pass otherwise. So
    the gateway and the DHCP server of the provider must not have an
    address inside one of the LAN networks: choose another LAN network if
    they do.
  - The public port of a new flow is chosen at random among the free
    ports of its worker. Do not expect ports in order, nor the same
    ports after a restart.
  - Where a packet from outside may open a flow (`--filtering eif`, a
    port a host asked for with `--portmap`, an IPv6 `in allow` rule),
    such flows take at most half of each worker's session table
    (`--max-sessions`); beyond that their packets are dropped
    (`in_limit`), and the flows the LAN hosts open go on. `in_limit`
    growing means someone outside sends to an open port under many
    source addresses, or that the table is small for the peers a host
    has. A TCP connection opened from outside is forgotten after 30 s
    without a packet for as long as the outside has not acknowledged
    the answer of the LAN host, then it is a connection like any other.
  - A reset or a FIN from outside ends a TCP session for the router only
    when its sequence number is one the LAN host would take (where the
    host stands, or up to a megabyte further). Any other is forwarded
    to the host, which decides for itself, and changes nothing in the
    router. When there are any, the statistics say how many: `tcp: N
    reset(s) or FIN from outside forwarded but not believed`. Ordinary
    traffic gives none or few (one that comes for a connection already
    closed is not counted); many, on connections that go on, are someone
    guessing.
- One LAN host holds at most half of what a worker has: half of its
  session table, counting the flows the host opened, and half of each of
  its pools of public ports. What the host asks beyond that is dropped
  (`host_limit` among the drops) and the other hosts go on, where before
  one machine that opened flows without end (a scan, a program gone
  wrong) left `no_port` or `no_session` to everyone.

  ```sh
      --host-share 50      # per cent, the default; 1 to 100
      --host-share 100     # no limit: one host may take everything
  ```

  With four workers and the defaults that is 131,072 sessions and about
  8,000 ports per protocol and uplink on each worker for one host. A LAN of one
  machine, or of one machine that does nearly all the traffic (a server
  behind the router, a crawler), wants `--host-share 100`. `host_limit`
  growing names no host: look for the one with the most flows. The IPv6
  firewall and the flows between LAN networks have the same share, per
  hardware address (an IPv6 host has as many addresses as it likes).
- The first packets to a neighbour whose address is not resolved yet wait
  for the ARP or neighbour discovery answer, up to 8 per worker and
  neighbour, for 3 s at most. When all 64 slots on a worker are full,
  a new neighbour can displace the oldest packet.
  `neigh_wait` counts the packets that waited,
  `neigh_miss` those dropped because no answer came or there was no room
  (SPEC, section 5).
- `neigh_claim` (in the `arp` line of the statistics) counts ARP and
  neighbour discovery frames that named another hardware address for an
  address the router already knows. They are not believed at once: the
  router asks the station it knows, and takes the new address only when
  that one stays silent for a second and the claimant confirms its
  address. The router asks the claimant directly after that second.
  A few claims are normal when a device is replaced.
- `--lan-port` and `--wan-port` take a port number or a device name
  (`0000:04:00.1`, `net_tap0`): any two ports of a card with more. Ports
  the router is not given are left alone. The router prints each link change
  (`WAN port link up, 1000 Mbit/s`).
- Several uplinks (dual WAN), and networks on any port. A router with one
  uplink is described by `--wan-port`, `--wan-ip` and `--wan-gw`, as above.
  With more, each uplink is a line: its name, then what it has.

  ```
  eal -l 0-5 -a 0000:04:00.0 -a 0000:04:00.1 -a 0000:04:00.2 -a 0000:04:00.3

  lan-port 0
  lan-ip 192.168.10.1/24
  lan-net untagged=192.168.20.1/24 port=1       # a second LAN network, on a port of its own

  uplink fibre port=2 ip=203.0.113.2/24  gw=203.0.113.1  probe=1.1.1.1 up=90 down=900
  uplink lte   port=3 ip=198.51.100.2/24 gw=198.51.100.1 probe=1.1.1.1 priority=2

  uplink-rule 192.168.10.50 lte only            # this host by lte and by nothing else
  uplink-rule 192.168.20.0/24 fibre             # these hosts by fibre, while it is alive
  forward tcp:8080:192.168.10.5:80@fibre
  ```

  | Key of an uplink | Meaning |
  |---|---|
  | `port=` `ip=` `gw=` | its port (number or device name), the router's address and subnet there, the gateway. Required |
  | `priority=` | 1 to 255, default 1. The alive uplinks with the lowest number carry the traffic; the others are backups |
  | `weight=` | 1 to 1000, default 1. Uplinks of the same priority share the LAN hosts in proportion to their weights |
  | `probe=ADDR` | an address behind the uplink that answers ping; the uplink is alive only while it does |
  | `vlan=` `nat=` | its VLAN (as `--wan-vlan`), and the public address NAT uses when it is not `ip=` |
  | `up=` `down=` | shaping of this uplink, in Mbit/s (as `--shape-up`, `--shape-down`) |
  | `ip6=` `gw6=` | IPv6 (as `--wan-ip6`, `--wan-gw6`); on one uplink only |

  A second line with the same name changes that uplink (`--config
  natrouter.conf --uplink "lte priority=1"`). `--wan-ip` and the other
  `--wan-...` settings describe an uplink named `wan`, and `--shape-up`
  and `--shape-down` are its limits. Up to 4 uplinks and 8 ports.

  - The traffic is shared by LAN host, not by connection: every flow of a
    host leaves by the same uplink, with one public address, so the
    mappings stay endpoint-independent and an application that opens
    several connections is seen from one address. `priority=2` on one of
    two uplinks makes it a backup; the same priority on both shares the
    hosts, half each or by `weight=`.
  - `--uplink-rule "ADDR[/LEN] NAME"` ties hosts to an uplink; the first
    rule that matches decides. When that uplink is dead they go where the
    other hosts go, unless the rule ends with `only`: then they wait for
    it (`no_uplink` counts their packets).
  - An uplink is alive while its port has link, its gateway answers ARP
    and, with `probe=`, that address answers ping. The router asks every
    second: three rounds without an answer and the uplink is dead (at once
    when the link goes down), three good rounds and it is alive again.
    Give a probe address: without one, an access box whose own line is
    down still looks alive. The router says what it finds (`uplink lte is
    down: the probe address does not answer`), and with no uplink alive it
    carries on as if all were, so a wrong verdict never cuts everything.
  - When an uplink dies its hosts get new mappings on another one at their
    next packet. Connections that were open through the dead uplink are
    lost, as they would be anyway; new ones work at once. When it comes
    back, `--failback keep` (the default) leaves the existing mappings
    where they are and only new ones use the better uplink again;
    `--failback move` moves each mapping back at its next packet, which
    cuts the connections made meanwhile.
  - A forward and the DMZ host belong to one uplink, named after an `@`
    (`--forward tcp:8080:192.168.10.5:80@lte`, `--dmz-host
    192.168.10.9@lte`), the first uplink without one. They stay there,
    dead or alive. The same public port can be forwarded on each uplink.
    A port a host asks for (`--portmap`) is on the uplink the host uses,
    and the host is told the new public address when it asks again after
    a failover.
  - IPv6 leaves by one uplink, the one with `gw6=`: the LAN prefix is
    routed to the router by one provider.
  - `port=P` after a `--lan-net` puts that network on another port than
    `--lan-port`, and `untagged=ADDR/LEN` instead of a VLAN number gives
    it untagged frames there. A port carries LAN networks or uplinks,
    never both; two uplinks on one port need different VLANs. The LAN
    ports must have RSS tables of the same size, and so must the WAN
    ports (those of one card do); the router refuses to start otherwise.
  - The statistics get an `uplinks:` line: each uplink `up` or `DOWN` with
    its mappings, then `failover` (mappings moved), `no_uplink` and
    `probe_tx`. `rss_mismatch` stays 0 with any number of ports.
- One LAN subnet on two ports (or more), for hosts that should have a
  gateway on each: a `--lan-net` with the subnet of another LAN network,
  on another port, with another address of the router.

  ```
  eal -l 0-5 -a 0000:04:00.0 -a 0000:04:00.1 -a 0000:04:00.2

  lan-port 0
  lan-ip 192.168.10.1/24
  lan-net untagged=192.168.10.2/24 port=2      # the same subnet, a second address, another port
  wan-port 1
  wan-ip 203.0.113.2/24
  wan-gw 203.0.113.1
  ```

  - Plug both ports into the same switch, in the same VLAN. The router
    does not join them itself: the switch does.
  - Each port answers for its own address. What a host sends to
    192.168.10.1 arrives on port 0 and is answered by port 0; what it
    sends to 192.168.10.2 arrives on port 2 and is answered by port 2,
    flow by flow. A connection that the host moves to the other gateway
    is answered there from its next packet.
  - The router shares nothing between the ports by itself: a host uses
    the second port only when it is told of the second gateway. The
    router's DHCP server tells every host of both, half of the hosts
    with one first and half with the other (`--lan-dhcp`, below); most
    hosts then use the first of the two and keep the second as a spare.
    A host with a fixed address is told by hand. On Linux, `ip route add default nexthop via 192.168.10.1 nexthop via
    192.168.10.2` shares the destinations between the two. A host with
    one default gateway uses one port, as before. It is not link
    aggregation (LACP), which is not built.
  - To the Internet the host is one host either way: one mapping, one
    public port, one uplink.
  - What comes in without the host having sent anything on that flow (a
    forward, the DMZ host) goes by the port on which the host last asked
    for the router (ARP), and by the first one before it ever did.
  - The second network takes no IPv6 prefix: IPv6 stays on the first one.
    In the rules, `net lan` and `net lan2` mean the same hosts. With
    `--lan-routing on`, the two ports are one network.
  - Refused: the same address on both ports, another prefix length, both
    on one port. SPEC, section 3, "One subnet on several ports".
- A DHCP server for the LAN hosts, off unless asked for: `--lan-dhcp "NET
  [KEY=VALUE ...]"` turns it on for the LAN network of that name (`lan`
  for the one of `--lan-ip`). Its hosts then get their address, the
  subnet, the gateway and the DNS servers from the router. IPv4 only.

  ```
  lan-dhcp lan range=192.168.10.100-192.168.10.199 lease=12h dns=uplink domain=home.example
  lan-dhcp guests lease=1h dns=9.9.9.9,149.112.112.112
  lan-dhcp-host aa:bb:cc:dd:ee:ff 192.168.10.5 printer
  lan-dhcp-leases /var/lib/natrouter/dhcp-leases
  ```

  | Key of `lan-dhcp` | |
  |---|---|
  | `range=FIRST-LAST` | the addresses it gives. Default: the upper half of the subnet (192.168.10.128 to .254 for a /24). 65536 addresses at most. The router's own addresses are never given |
  | `lease=TIME` | how long a lease lasts: seconds, or `90m`, `12h`, `7d`; 60 s to 365 days, default `12h`. A host that asks for less gets less |
  | `dns=A[,B...]` | the DNS servers the hosts are told, four at most. `dns=uplink`: those the router's own DHCP client was given by the provider (`--wan-ip dhcp`). `dns=none`: none. Default: `uplink` when an uplink takes its address by DHCP, else `none`, with a warning at start |
  | `router=A[,B]` | the gateway the hosts are told, when it is not the router's address on the network. `router=none`: none |
  | `domain=NAME` | the domain name of the network (option 15) |
  | `opt=CODE=VALUE` | any other option, as often as wanted: `opt=42=ip:192.168.10.1` (NTP server), `opt=26=hex:05dc`, `opt=66=str:boot.example`; pieces joined by commas. The options the server fills in itself (1, 3, 6, 15, 28, 50 to 59, 61, 82) are refused |
  | `probe=MS` | before an address is offered to a host that never had it, the router asks by ARP whether someone uses it, and waits this long for an answer: 0 to 3000, default 500, 0 = no question |
  | `authoritative=off` | for a network that has another DHCP server too: the router then says nothing about a host or an address it does not know. Default `on`: it is the only one, and refuses what it cannot confirm so that the host starts over at once |
  | `off` | no server on that network (for an option after a file that has one) |

  - A second `lan-dhcp` line for the same network changes it key by key
    (`opt=` adds to the options).
  - VLANs: each LAN network has its own server, or none. NET is the name
    the rules use: `lan` (also when `--lan-vlan` puts it on a VLAN), the
    `name=` of its `--lan-net` line, or `vlan20` for VLAN 20 without a
    name. The answers carry the tag and the priority of the network,
    both tags of a stacked pair. A network without a `lan-dhcp` line is
    not served, and the hosts of one network never get an address of
    another.
  - `--lan-dhcp-host "MAC ADDR [NAME]"`: this host always gets this
    address, and nobody else does. The address may be inside the range
    or outside it, on a network that has a server. The name is for the
    list and the log.
  - `--lan-dhcp-leases PATH`: the leases are kept in this file, written
    at most once every ten seconds as leases change, again at shutdown,
    and read at start
    (`DHCP server: leases kept in ...: 14 of the last run`). Without it
    a router that starts again has forgotten who has which address; the
    hosts mostly get theirs again all the same (a host that names its
    address gets it when it is free), but an address given during the
    first minutes may be one a silent host still uses. The service has
    `/var/lib/natrouter` for it. It is another file than `--lease-file`,
    which holds what the provider gave the router. It may be deleted
    while the router is stopped.
  - **Turn off the DHCP server the network had before** (the provider's
    box, when it stays in the house as a modem): two servers that both
    think they are the only one give the hosts two sets of answers.
  - Use the same Ethernet source and DHCP hardware address. Changing
    the client identifier reuses the station's dynamic address on that
    network. A client can decline one active lease every ten minutes.
    Each worker accepts up to 200 LAN requests per second, with a limit
    of 16 per bucket of source MAC and network.
  - Which address a host gets: its own from `lan-dhcp-host`; else the
    one it has or had, as long as nobody else needed it; else the one it
    asks for, when free; else a free one of the range; else the one
    whose lease ran out longest ago. A lease that has run out is
    remembered, so a host that was away for a week usually finds its
    address again.
  - An address someone set by hand inside the range is found by the
    question before the offer, left alone for ten minutes at a time,
    and said (`DHCP server, lan: 192.168.10.137 is used by
    aa:bb:cc:dd:ee:01, which has no lease for it: not given for 600
    s`). Better: keep fixed addresses outside the range.
  - With `dns=uplink`, a host that asks before the provider has answered
    the router (the first seconds after a start) gets a lease of one
    minute without DNS servers, and the whole of it at its next
    request, half a minute later.
  - On a subnet that is on two ports, the server is the first network's
    (`lan-dhcp lan`, not `lan2`), and it tells every host both gateways:
    a host with an even address gets 192.168.10.1 first, one with an odd
    address 192.168.10.2.
  - At start: `DHCP server on LAN network lan: addresses 192.168.10.100
    to 192.168.10.199, lease 43200 s; gateway 192.168.10.1; DNS: the
    servers the provider names in the lease of the uplink`. While it runs, one line when a host gets an address
    (`DHCP server, lan: 192.168.10.137 to aa:bb:cc:dd:ee:ff (laptop),
    lease 43200 s`), gives it back, or declines it; a renewal is not
    said. `natrouter ctl leases` (with `--control-socket`) lists them:

    ```
    lan  192.168.10.5    aa:bb:cc:dd:ee:ff  printer  41873 s left  (lan-dhcp-host)
    lan  192.168.10.137  aa:bb:cc:dd:ee:01  laptop   43102 s left
    lan  192.168.10.141  aa:bb:cc:dd:ee:02  -        ran out 5210 s ago
    ```

  - In the statistics: `dhcp server: lan 14 lease(s) of 100 | rx 250 tx
    249 (refusals 1), dhcpd_drop 0 dhcpd_full 0, conflicts 0`. Leases
    that run now, of the addresses it has to give; requests and answers;
    `refusals` are NAKs (a host that came back with an address that is
    not its own any more); `dhcpd_drop` counts requests that were
    malformed, came through a relay, or were more than 200 a second on
    one worker; `dhcpd_full` requests that found no address left (the
    range is too small, or someone is taking it all); `conflicts`
    addresses found in use by someone without a lease.
  - Not built: a relay, BOOTP, DHCPv6 for the hosts, a DNS resolver in
    the router, names for the hosts. The LAN is trusted: any of its
    hosts can take the whole range under made-up names, as with every
    DHCP server. SPEC, section 3, "A DHCP server for the LAN networks".
- Addresses from the provider, in place of `--wan-ip ADDR` and `--wan-gw`:
  the router has its own DHCP client, DHCPv6 client (prefix delegation)
  and reads the provider's router advertisement. A port taken by DPDK has
  no kernel interface, so `dhclient` and the like cannot do it for it.

  | Setting (`uplink` key) | |
  |---|---|
  | `--wan-ip dhcp` (`ip=dhcp`) | IPv4 address, subnet and gateway by DHCP. `--wan-gw` and `--nat-ip` are then not given |
  | `--wan-dhcp6 on` (`dhcp6=on`) | ask for an IPv6 prefix by DHCPv6 prefix delegation |
  | `--lan-ip6 pd[:N]`, `--lan-net 20=192.168.20.1/24,pd:N` | this LAN network takes the /64 number N (hexadecimal, default 0) of the delegated prefix, the router at `::1`. Each network its own number |
  | `--wan-pd-hint LEN` (`pd-hint=`) | the length asked for, 48 to 64, or 0 to name none (default 56) |
  | `--wan-gw6 auto` (`gw6=auto`) | the IPv6 gateway is the router of the uplink that advertises itself. The default with `--wan-dhcp6`; a `--wan-gw6 ADDR` is used as given |
  | `--wan-ip6 auto` (`ip6=auto`) | an IPv6 address for the uplink itself, made from the /64 prefix its gateway advertises and the port's MAC address (autoconfiguration with a one-second duplicate address check). The router forwards without one; it is for pings of the uplink from outside. With `--wan-gw6 ADDR` the gateway must be given by its link-local address. Seen on an X710 behind a home router; never in the place of a provider's box |
  | `--wan-mac AA:BB:CC:DD:EE:FF` (`mac=`) | the MAC address of the uplink's port, instead of the card's own |
  | `--wan-dhcp-option CODE=VALUE` (`opt=`) | an option the DHCP client sends as given; several times for several options. VALUE is `str:TEXT`, `hex:BYTES` or `file:PATH` (the value is the first line of that file, written the same way), or several of them joined by commas |
  | `--wan-dhcp6-option CODE=VALUE` (`opt6=`) | the same for DHCPv6 |
  | `--wan-dhcp-prio N` (`dhcp-prio=`) | 802.1p priority (0 to 7) of the DHCP and DHCPv6 messages the router sends, when it is not the priority of the VLAN |
  | `--wan-nd-prio N` (`nd-prio=`) | the same for its ARP and neighbour discovery on the uplink |
  | `--lease-file PATH` | keep the leases of the uplinks in this file from one run to the next (below). One file for all the uplinks |
  | `--wan-dhcp-release on` (`dhcp-release=on`) | when the router stops, give the address and the prefix of this uplink back to the provider (default off) |

  - A VALUE is made of pieces joined by commas, each `str:TEXT` or
    `hex:BYTES` (colons allowed between bytes): `60=str:sagem`,
    `77=hex:2b,str:some-class` (a length byte, then text). The client
    adds the option's code and length, nothing else. An option given
    twice is the last one.
  - By itself the DHCP client sends the client identifier (option 61: 01,
    then the MAC address) and a parameter list (option 55: 1, 3, 6, 15,
    28, 51, 58, 59); the DHCPv6 client sends its identifier (option 1:
    DUID-LL of the MAC address, `00:03:00:01:` then the address) and an
    option request (option 6: 23, 24). Giving one of these options
    replaces what the client would send. The options of the exchange
    itself (DHCP 50, 51, 53, 54; DHCPv6 2, 3, 8, 25, 26) cannot be given.
  - A priority needs a VLAN on the uplink (`--wan-vlan 832`), and the
    traffic keeps the priority of the VLAN (`832` is 0, `832:1` is 1).
  - UDP port 68 of the public address is the DHCP client's: keep it out
    of `--nat-ports` (the default range starts at 1024) and `--forward`.
  - The router says what it gets and loses (`uplink wan: address
    100.64.3.7/22, gateway 100.64.0.1, by DHCP from 100.64.0.1, lease
    3600 s`, `... IPv6 prefix 2001:db8:aa00::/56 delegated by DHCPv6,
    ...`, `LAN network 0: IPv6 address 2001:db8:aa00::1/64, ...`), and
    the statistics have a line `from the provider:` with the address,
    the prefix and the gateway of the moment, `dhcp tx` and `dhcp rx`.
  - Not every answer is taken (`not believed N` in that line,
    `dhcp_stray` in the metrics): an answer to a request made to one
    server must name that server; an answer to a renewal must be for
    the address in use; a DHCPv6 answer must be sent to the link-local
    address of the port. A few of these are harmless (two servers that
    answer for each other: the lease is then renewed a little later, by
    the request to everyone); many of them are someone answering in the
    provider's place (SPEC, section 3, "Addresses from the provider").
  - Before using a new or restored IPv4 lease the router sends one ARP
    probe and waits one second. A conflict triggers DHCPDECLINE and a
    ten-second wait before another request. Same-address renewals skip
    the probe. With `--wan-ip6 auto` the router checks the tentative
    address by neighbour solicitation and logs any duplicate.
  - Until the address is there, and again if the lease runs out, nothing
    is forwarded by that uplink (`no_addr` among the drops); with several
    uplinks its hosts use the others meanwhile. When the provider gives
    another address, every connection through the old one is lost, as
    behind any NAT. A renewal of the same address changes nothing.
  - When the delegated prefix changes, the LAN hosts are told at once and
    the old one is advertised as not to be used for two hours.
  - From one run to the next, with `--lease-file PATH`. The router
    writes the leases it holds into that file each time one changes
    (every renewal moves its end), and reads the file when it starts:

    ```
    written 1765620000
    dhcp wan mac 02:11:22:33:44:55 address 100.64.3.7/22 gateway 100.64.0.1 server 100.64.0.1 lease 3600 until 1765623600
    dhcp6 wan duid 00030001021122334455 prefix 2001:db8:aa00::/56 server 000300010200005100ff preferred-until 1765620600 valid-until 1765621200
    ```

    A router that starts with a lease of its last run asks for the same
    again before anything else, as a box that restarts does: for the
    address a REQUEST that names it (`asking for 100.64.3.7 again by
    DHCP, the address of the last run`), for the prefix a REBIND. Neither
    is used before the provider has answered.
    - The provider confirms: the router has its address and its prefix
      as after any exchange, without a DISCOVER or a SOLICIT.
    - The provider refuses, or gives another prefix: the router asks
      from the beginning at once, and the LAN hosts are told for two
      hours that the prefix of the last run is not to be used (`the
      prefix ... of the last run is gone, the LAN hosts are told not to
      use it any more`). Without the file the router would not know
      which prefix the hosts still have addresses in.
    - Nobody answers, for 13 s (the address: REQUESTs after 0, 2, 5 and
      9 s) or 10 s (the prefix, once the address is there): the lease of
      the last run is used for what is left of it (`no DHCP server
      answers for 100.64.3.7/22, gateway 100.64.0.1, the lease of the
      last run: used for what is left of it, 2710 s`), and the router
      goes on asking, from the beginning and naming what it uses. It
      ends when it would have ended.

    A lease of the file is left out, and the start says why (`lease
    file: ...`), when it has run out, when it was given to another MAC
    address or DHCPv6 client identifier than the uplink has now, when
    no uplink of that name asks for one, or when the clock of the
    machine is before the moment the file was written (the times in
    the file are dates: a machine that starts without the right date
    cannot tell how old a lease is). The file may be deleted at any
    time: the next start then asks from the beginning. A file that
    cannot be written is said once (`lease file: cannot be written
    ...`) and the router runs on without it. The service has
    `/var/lib/natrouter` for it (`lease-file /var/lib/natrouter/leases`).
  - `--wan-dhcp-release on`: when the router stops (SIGTERM, SIGINT,
    `systemctl stop`), it sends one DHCPRELEASE for the address to the
    server that leased it and one DHCPv6 RELEASE for the prefix, says so
    (`uplink wan: 100.64.3.7 given back to the DHCP server 100.64.0.1`),
    tells the LAN hosts in its last advertisement that the prefix is not
    to be used any more, and takes the leases out of the lease file: the
    next start asks from the beginning. It does not wait for an answer.
    The DHCPRELEASE carries options 54 and 61, and 90 when one is given,
    and nothing else of `--wan-dhcp-option`; the DHCPv6 RELEASE carries
    the options given, except an option request. Off by default: every
    stop then gives up an address and a prefix that the provider may
    give to someone else, where a router that keeps them comes back with
    the same ones. Nothing is given back by a router that is killed or
    ended by the watchdog.
  - Not built: PPPoE, an IPv6 address for the uplink itself (SPEC,
    section 3, "Addresses from the provider").

  In place of the box of a provider that hands out addresses only to
  what looks like its box, the settings are of this kind (here what
  public guides give for Orange in France on fibre; **none of it has
  been tried on that network, or on any real one**, only against the
  made-up provider of `tests/e2e-dhcp.sh`):

  ```
  wan-vlan 832                      # the traffic: priority 0
  wan-mac AA:BB:CC:DD:EE:FF         # the MAC address of the box
  wan-ip dhcp
  wan-dhcp-prio 6                   # DHCP and DHCPv6 with priority 6
  wan-dhcp-option 60=str:sagem
  wan-dhcp-option 77=hex:2b,str:FSVDSL_livebox.Internet.softathome.Livebox7
  wan-dhcp-option 90=file:/etc/natrouter/option90   # the authentication string of the line, kept secret
  wan-dhcp6 on
  wan-dhcp6-option 11=file:/etc/natrouter/option90  # the same bytes as option 90
  wan-dhcp6-option 15=hex:002b,str:FSVDSL_livebox.Internet.softathome.Livebox7
  wan-dhcp6-option 16=hex:0000040E0005736167656D
  lan-ip6 pd
  lease-file /var/lib/natrouter/leases   # the same address and prefix after a restart
  ```

  The authentication string is a credential of the line: whoever has it
  can be you to the provider. Keep it out of the command line, which
  `ps` shows to every user of the machine and which a shell history or a
  journal may keep. Two places are right for it: the configuration file
  of the service (the installer makes it readable by root alone), or a
  file of its own, named as above, which lets the configuration be shown
  around or kept in a repository:

  ```sh
  sudo install -m 600 /dev/null /etc/natrouter/option90
  sudoedit /etc/natrouter/option90      # one line: hex:00:00:... (or str:..., or both joined by commas)
  ```

  The router reads the first line once, at start, and warns when the
  file can be read by everyone. It never prints the value: an error
  about option 90 or 11 shows `x` in its place. Given as an argument all
  the same, the value is written over in what `ps` shows once the router
  has read it, about a second after start; that is a last resort, not a
  place to keep it.

  Options 61 and 1 need no line: what the client sends by itself is the
  `01:` and `00:03:00:01:` followed by the MAC address that such guides
  ask for. Compare every option with a capture of what the box really
  sends before relying on it (the length byte in front of the class
  names, `2b` and `002b`, is one of the things guides write in several
  ways), and keep the file readable by root only: option 90 is a
  credential. Some guides also want priority 6 on ARP and neighbour
  discovery; that is `wan-nd-prio 6`.
- VLANs. `--wan-vlan` and `--lan-vlan` put the networks of `--wan-ip` and
  `--lan-ip` on a VLAN, and each `--lan-net` adds one more network to the
  LAN port, on its own VLAN, with its own subnet and optionally its own
  IPv6 prefix:

  ```sh
      --wan-vlan 832:6 \
      --lan-ip 192.168.10.1/24 \
      --lan-net 20=192.168.20.1/24,2001:db8:20::1/64 \
      --lan-net 30:5=192.168.30.1/24
  ```

  A VLAN is written `[OUTER.]ID[:PRIO]`: `832` is VLAN 832, `832:6` writes
  priority 6 in the tag of every frame sent there, `100.832` is two
  stacked tags (VLAN 100 outside, of type 0x88a8, or 0x8100 with
  `--outer-tpid 8100`). A network sends every frame with its tags and
  accepts only frames that carry exactly them; without a VLAN it uses
  untagged frames. Other frames are counted as `wrong_vlan`.

  Where it saves time the NIC removes the tag of the frames it receives,
  in the router's place: on a port whose frames leave untagged on the
  other side, as an uplink on a VLAN in front of an untagged LAN (3 % of
  the time a packet from the uplink costs). The start then prints `WAN
  port 0: VLAN tag of received frames removed by the NIC`, with the
  driver's receive function. `--vlan-strip on` asks for it on every port
  with a VLAN, which is slower when both sides have one; `--vlan-strip
  off` never. Never asked: a port with stacked tags, a port two uplinks
  share, a NIC that cannot. The tags of sent frames are always written by
  the router (SPEC, section 3, "VLAN tags and the NIC", has the numbers).

  `dscp` in the place of the priority (`832:dscp`, `--lan-net
  20:dscp=192.168.20.1/24`) takes the priority of each frame from its
  packet: the three high bits of the DSCP field, so DSCP 46 (EF) goes
  out with priority 5 and an unmarked packet with 0. The router does not
  change DSCP itself, and the shaper does not look at it. On an uplink
  this lets every LAN host choose the priority the provider sees.

  A LAN network has a name, which the firewall rules use (`from net
  guests`): `name=` after the network, as in `--lan-net
  "20=192.168.20.1/24 name=guests"`. Without one it is `lan` for the
  network of `--lan-ip`, `vlan20` for one on VLAN 20, `lan2` and so on
  for an untagged one on another port.

  All LAN networks go out through the same NAT, and a host's address is
  only accepted on the VLAN of its subnet. They are not routed to each
  other unless `--lan-routing on` is given:

  ```sh
      --lan-net "20=192.168.20.1/24 name=iot" \
      --lan-net "30=192.168.30.1/24 name=guests" \
      --lan-routing on \
      --fw "lan deny from net guests" \
      --fw "lan allow tcp from net iot to 192.168.10.5 port 8883" \
      --fw "lan deny from net iot to net lan"
  ```

  The hosts of the LAN networks then reach each other through the
  router, IPv4 and IPv6, untranslated. `lan` rules say who may open a
  flow to whom, first match decides, and the answers of a flow always
  pass: above, the guests reach the Internet only, the main network
  reaches everything, and the IoT network reaches one port of one host
  of the main network. Without `lan` rules every host reaches every
  other. IPv4 carries TCP, UDP, ping, related errors and fragments.
  IPv6 also carries ESP and other protocols. The router reads past IPv6
  extension headers and applies the rules to the first fragment. The
  remaining fragments follow that decision. For example, `--fw "lan deny
  esp from net iot"` blocks new ESP flows from IoT. Multicast stays on
  each network, including mDNS and SSDP. Traffic between
  LAN networks is never shaped. The statistics get a `between LAN
  networks:` line: packets forwarded, flows (each counted on the two
  workers that see it), and the notes the workers sent each other about
  them (SPEC, section 3, "Between LAN networks"). At start the router lists its networks and their tags. With
  stacked tags on an X710 it puts the port in double-VLAN mode, without
  which the card does not steer such frames (SPEC, section 3; read the
  open point about port 1 in section 8 first).
- IPv4 fragments pass in both directions; nothing is to be set. The
  statistics have a `fragments:` line: `frag_fwd` (forwarded), `frag_wait`
  (held because they came before the first fragment of their datagram),
  and `frag` among the drops (the first fragment never came, or was
  refused). Fragments reach their core through the hand-off rings, so
  `handoff` grows with them (SPEC, section 4, "Fragments"). `frag_note`
  counts what one worker tells another about a datagram it accepted: at
  most one per datagram, none for what is refused. First fragments that
  belong to nothing, however many, do not make the router forget a
  datagram it is forwarding.
- Jumbo frames on the LAN: `--lan-mtu 9000` (1500 to 9000; the WAN stays at
  1500). Use it when the hosts of the LAN run with that MTU among
  themselves, so that the router is not the one device on the link that
  loses long packets; it makes nothing faster towards the Internet. A
  packet too long for the WAN is fragmented, or answered with
  "fragmentation needed" (IPv6: "packet too big") when it must not be;
  the statistics count them as `frag_out` and `too_big`. The switch and
  the hosts must be set to the same MTU. Every packet buffer grows to
  hold a jumbo frame (about 460 MB for 4 workers): give the EAL hugepages,
  or lower the number of buffers with `--mbufs`, e.g. `--workers 2 --mbufs
  12288` under `--no-huge -m 240`. Details: SPEC, section 3.
- IPv6 is off unless `--lan-ip6` is given. With it, `--wan-gw6` is required
  and `--wan-ip6` is optional:

  ```sh
      --lan-ip6 2001:db8:1::1/64 --wan-gw6 fe80::1 --ra-dns 2001:db8::53
  ```

  The LAN prefix must be routed to the router by the network on the WAN
  side; nothing is translated. Hosts on the LAN configure themselves from
  the router advertisements. `--ip6-firewall off` forwards inbound packets
  without requiring a flow opened from the LAN; `--ra off` stops the
  advertisements.

  Use `--ra-dns` to announce up to three IPv6 DNS servers in the RDNSS
  option. A setting without a network name applies to every IPv6 LAN
  unless overridden. Define the network before its override.

  ```sh
      --ra-dns uplink --ra-dns "lan fd00::53,fd00::54" --ra-dns "guests none"
  ```

  `uplink` uses DNS option 23 from the provider's DHCPv6 prefix replies
  and requires `--wan-dhcp6 on`. Changes trigger an immediate advertisement
  that withdraws removed servers. After restart the router waits for a
  fresh reply before announcing provider DNS. The default is no DNS.
- What the IPv6 firewall lets through (since 2026-12-16; SPEC, section 4,
  "IPv6: forwarding and firewall"): TCP, UDP and pings of the LAN hosts
  as before; also ESP and any other protocol, each as a flow between two
  addresses that a LAN host opens; packets with extension headers, read
  past to the protocol they carry (a routing header of type 0, hop-by-hop
  options out of their place and a chain that does not fit in the packet
  are refused); and fragments, the first of which must hold the ports.
  Packet Too Big and other ICMPv6 errors can quote packets with extension
  headers when the quote identifies an existing flow.
  From outside nothing begins without a rule:

  ```sh
      --fw "in allow icmp to 2001:db8:1::5"     # this host answers pings from outside
      --fw "in allow esp to 2001:db8:1::7"      # a VPN gateway behind the router
      --fw "in allow all to 2001:db8:1::9"      # everything: TCP, UDP, pings, any protocol
  ```

  **If you have `in allow all` or `in allow icmp` rules from before that
  day, read them again:** they opened TCP and UDP only, and now also let
  the outside ping the hosts they name (and `all`, send them any
  protocol).
- A LAN station (a hardware address) holds at most `--host-share` of a
  worker's IPv6 flows, as an IPv4 host does of its sessions.
- In the statistics, the `ipv6:` line counts forwarded packets, open
  sessions, and neighbour discovery traffic.
- Port forwards, a DMZ host and firewall rules, each option as often as
  needed:

  ```sh
      --forward tcp:8080:192.168.10.5:80 \
      --forward both:5000-5010:192.168.10.7 \
      --dmz-host 192.168.10.9 \
      --fw "out deny tcp to any port 25" \
      --fw "out deny from 192.168.10.66" \
      --fw "in allow tcp from 198.51.100.0/24 to any port 22" \
      --fw "in deny tcp to any port 22" \
      --fw "in allow tcp to 2001:db8:1::10 port 443"
  ```

  The first forward sends public port 8080 to port 80 of that host; the
  second publishes a range, TCP and UDP, under the same numbers. The DMZ
  host gets every inbound packet nothing else claims.
- Ports the LAN hosts ask for themselves, as torrent clients do (NAT-PMP
  and PCP; not UPnP):

  ```sh
      --portmap on                 # every LAN network
      --portmap 192.168.10.0/24    # or only these hosts (may be repeated; one address for one host)
  ```

  Off by default. In the client, turn on "NAT-PMP" (qBittorrent: "Use UPnP
  / NAT-PMP port forwarding from my router"; one box for both). A host
  gets a public port for one of its own ports, 1024 or above, for as long
  as it keeps asking; the router picks the number, which is usually not
  the client's listening port, and the client is told. `--fw in` rules
  still apply to what comes in. The statistics get a `port mappings on
  request:` line: granted, refused, dropped, and how many are held (SPEC,
  section 4, "Port mappings on request"). A mapping asked by PCP belongs
  to whoever has the nonce of that request: a NAT-PMP request for it is
  refused, since NAT-PMP has nothing to show and any LAN host can write
  another's address on one. A client that speaks both keeps to one of
  them for a port. A mapping also counts in its host's share of the
  public ports (`--host-share`).

  Creating, renewing or removing a mapping requires the source MAC
  to match the router's ARP entry. If the entry is missing, the router
  asks for the address and the client must retry.
  A mapping request needs a public address. While DHCP is pending the
  client gets an error and can retry. NAT-PMP learns the address and port
  separately, so a renewal follows the same uplink as an address query,
  even with `--failback keep`. A fixed forward on another uplink can
  be reported by PCP, which returns both values in one answer.

  A rule is `out|in|lan allow|deny [tcp|udp|icmp|esp|all] [from WHO [port
  N[-M]]] [to WHO [port N[-M]]]`, then any of the conditions below. `WHO`
  is `ADDR[/LEN]`, `any` or `net NAME`. `out` judges what the LAN sends,
  `in` what arrives from the WAN, `lan` what goes from one LAN network to
  another (with `--lan-routing on`); the first matching rule decides, and a
  rule names the LAN host by its inside address and port. Rules judge what
  starts a flow: the answers of an accepted flow always pass. Without a
  matching rule IPv4 is accepted (from the WAN only a forward, the DMZ
  host or `--filtering eif` lets anything in to begin with), and IPv6 is
  accepted from the LAN and refused from the WAN, so an `in allow` rule is
  how a port of an IPv6 host is opened (`esp` is IPv6 only, without
  `port`, and not for `lan` rules; `icmp` in an `in` rule lets the outside
  ping IPv6 hosts). Forwards and the DMZ host keep no
  session: every one of their packets is judged, in both directions. The
  statistics get a `rules:` line with packet and drop counts. The details,
  and one limit of the DMZ host, are in the SPEC, section 4.

  What a rule may add after its addresses, in this order or any other:

  ```sh
      --fw "out deny from net guests to any time mon-fri 22:00-07:00" \
      --fw "in allow tcp to any port 22 limit 6/m log" \
      --fw "in deny tcp to any port 22 log" \
      --fw "out deny udp to any port 53 via lte"
  ```

  | Condition | Meaning |
  |---|---|
  | `net NAME` instead of an address | the hosts of that LAN network: after `from` in an `out` rule, after `to` in an `in` rule, after either in a `lan` rule |
  | `via UPLINK` | only flows that leave or arrive by that uplink (`wan` when there is one). Not in a `lan` rule |
  | `time [DAYS] [HH:MM-HH:MM]` | only at these times. Days: `mon` ... `sun`, a range (`mon-fri`), a list (`sat,sun`); none = every day. Hours that pass midnight belong to the day they begin on. The machine's local time |
  | `limit N/s`, `N/m`, `N/h` `[burst B]` | on `allow` rules: the rule lets that many new flows through, B at once (default N), and does not match beyond, so the rules after it decide. All workers share one bucket, including both address families. For a forward and the DMZ host it counts packets |
  | `per-source` after the rate and optional burst | give each source address its own bucket across workers. For example, `limit 6/m burst 2 per-source` allows two immediately, then one every ten seconds per source |
  | `log` | each packet the rule decides is a line of the router's output (the journal, as a service): `fw: in deny tcp 203.0.113.9:51234 -> 192.168.10.5:22 (rule 3)`. At most `--fw-log-rate` lines a second from each worker (default 20); the rest is counted as `log lines lost` |

  A rule that names a network or an uplink comes after the line that
  defines it. When a rule with `time` begins, the flows it refuses are
  ended, within about a second.
  A per-source rule has space for 1,024 sources in 256 groups of four.
  When a group fills, a new source falls through to the next rule. Follow
  a limited allow with a matching deny to block excess traffic. A slot can
  be reused once its bucket is full and idle for at least one minute.

### Live configuration

  Enable `control-socket /run/natrouter/control`. For another path use
  `natrouter ctl -s PATH`. The socket belongs to the router user (0600).
  Optional `control-group GROUP` grants the group all commands (0660).
  The router user must be able to set this group, and clients need search
  permission on the parent directories. Keep the directory writable only
  by the administrator and router user. For the packaged systemd service,
  add `SupplementaryGroups=netadmin` in a `[Service]` drop-in if the router
  user needs membership in the group named by `control-group netadmin`.

  ```sh
  natrouter ctl fw list                          # the rules, numbered
  natrouter ctl fw add in deny tcp to any port 23 log
  natrouter ctl fw insert 1 out deny from 192.168.10.66     # before rule 1
  natrouter ctl fw del 4
  natrouter ctl fw flush                         # every rule away
  natrouter ctl forward list
  natrouter ctl forward add tcp:8080:192.168.10.5:80        # as the forward setting, @UPLINK included
  natrouter ctl forward del tcp:8080             # by protocol and public ports
  natrouter ctl dmz 192.168.10.9                 # or: dmz off, dmz show
  natrouter ctl stats                            # the statistics, here instead of in the router's output
  natrouter ctl leases                           # the leases of the DHCP server of the LAN (lan-dhcp)
  natrouter ctl set udp-timeout 90
  natrouter ctl set shape-down 95@wan
  natrouter ctl set portmap 192.168.10.0/24
  natrouter ctl reservation list
  natrouter ctl reservation add 02:00:00:00:00:05 192.168.10.5 printer
  natrouter ctl lease revoke 192.168.10.5
  natrouter ctl reservation del 192.168.10.5
  natrouter ctl save
  natrouter ctl reload
  natrouter ctl help
  ```

  It exits with 0 when the router took the command, 1 when it refused it
  (with the reason), 2 when no router answers. A command is checked as
  the configuration is at start, and a refused one changes nothing.
  Within about a second the router ends flows refused by the new rules
  (counted as
  `sessions ended by a change of the rules`). A new forward also retires
  any mapping and sessions that used its public port or its inside
  endpoint. Making a host the DMZ host retires its dynamic mappings.

  **Saving and reloading.** Set `control-state /var/lib/natrouter/policy`
  to enable `ctl save`. It atomically replaces a private file containing
  the complete firewall, forwards and DMZ, including deletions. A missing
  file leaves the startup policy in place. A malformed snapshot stops
  startup. A valid snapshot replaces only those three parts at startup.

  `ctl reload` rereads the original configuration files with command-line
  options in their original order, ignoring the snapshot. It replaces the
  live policy, timeout settings, port mapping policy, existing shaper rates
  and DHCP reservations together. Invalid input, a busy reservation or a
  change requiring restart leaves the active configuration intact. Run
  `ctl save` after reload to update an existing snapshot. Keep permanent
  changes to other settings in the startup configuration.

  **Runtime settings.** `set` accepts `udp-timeout`, `udp-unanswered-timeout`,
  `udp-dns-timeout`, `tcp-est-timeout`, `tcp-trans-timeout`, `tcp-closed-timeout`
  and `icmp-timeout` in seconds. Use `shape-up` or `shape-down` in Mbit/s,
  optionally followed by `@UPLINK` (default first). Starting or stopping a
  shaper or editing an `uplink` line requires restart. `set portmap` replaces
  the allowlist with `on`, `off` or one LAN address or prefix. Disallowed
  hosts lose their pins. Existing sessions follow normal expiry.

  **DHCP.** A reservation uses the syntax of `lan-dhcp-host`. A conflicting
  lease, offer or quarantined address blocks the change. Revoking a lease
  removes the server record immediately. It leaves the reservation intact
  and cannot force a client to stop using the address. Disconnect or
  reconfigure the client before reassigning it.

- `build/natrouter -- --help` lists every setting.

**Before binding a NIC to DPDK, check it is not the one the machine is
using** (`ip route show default`).

## Telemetry

Each worker and the shaper publish a copy of their counters every 5 ms
and once more at shutdown. Printed statistics, `ctl stats` and telemetry
use these copies. Different cores can report slightly different instants.

The router pushes its counters as OpenTelemetry metrics: OTLP over HTTP with
a JSON body, to a collector or straight to a Prometheus server. It is off
until an endpoint is set:

```
otlp-endpoint http://127.0.0.1:9090/api/v1/otlp/v1/metrics   # a Prometheus server
otlp-interval 10                                             # seconds, the default
otlp-attr service.instance.id=edge-1                         # default: the host name
```

- The endpoint is `http://HOST[:PORT][/PATH]`, with HOST an IPv4 address,
  an IPv6 address in brackets or `localhost`; port 4318 and path
  `/v1/metrics` when left out (an OpenTelemetry Collector). No TLS and no
  host names: for either, export to a collector on the machine.
- Prometheus takes OTLP only when started with `--web.enable-otlp-receiver`
  (on Arch: `PROMETHEUS_ARGS` in `/etc/conf.d/prometheus`, then restart
  it). The receiver has no authentication: keep the server's port closed
  to other machines. `tests/telemetry-check.sh` checks the flag, the
  series and the dashboard's queries against the server.
- The export runs on the main lcore, where the statistics are printed; no
  worker takes part. An endpoint that does not answer costs that lcore at
  most one second per interval and is reported once, not every time.
- `--stats-interval 0` stops the periodic printing; `kill -USR1` (or
  `systemctl kill -s USR1 natrouter`) prints the statistics once.

In Prometheus the series belong to `job="natrouter"`, with the instance
from `service.instance.id`. Counters are per worker; the values of `reason`
and `kind` are the names of the printed statistics (explained under "Run",
above).

| Metric (OpenTelemetry name) | In Prometheus | Attributes |
|---|---|---|
| `natrouter.packets.received`, `.sent` | `natrouter_packets_received_total`, `..._sent_total` | `worker` |
| `natrouter.packets.dropped` | `natrouter_packets_dropped_total` | `worker`, `reason` (`filtered`, `no_mapping`, `spoof`, `in_limit`, `host_limit`, `tx_drop`, `fw_in`, `fw_lan`, `no_uplink`, `no_addr`, `dhcp_stray`, `dhcpd_drop`, `dhcpd_full`, ...) |
| `natrouter.packets.handled` | `natrouter_packets_handled_total` | `worker`, `kind` (`hairpin`, `neigh_wait`, `neigh_claim`, `frag_fwd`, `frag_note`, `forward`, `v6_fwd`, `csum_sw`, `portmap`, `failover`, `probe_tx`, `dhcp_tx`, `dhcp_rx`, `lan_fwd`, `lan_note`, `fw_log_lost`, `dhcpd_rx`, `dhcpd_tx`, `dhcpd_nak`, `dhcpd_conflict`, ...) |
| `natrouter.rss.mismatches` | `natrouter_rss_mismatches_total` | `worker`. Must stay 0 |
| `natrouter.handoff.packets` | `natrouter_handoff_packets_total` | `worker`, `port` (where it was received) |
| `natrouter.nat.sessions`, `.mappings`, `.mappings.pinned`, `.sessions.limit` | `natrouter_nat_sessions`, `..._mappings`, `..._mappings_pinned`, `..._sessions_limit` | `worker` (the limit: none). Pinned: kept because their host asked (`--portmap`) |
| `natrouter.nat.ports.free`, `.limit` | `natrouter_nat_ports_free`, `..._limit` | `worker`, `protocol` (`tcp`, `udp`, `icmp`), `uplink` (`wan` when there is one). Public ports of the worker's pool that no mapping holds, and the size of the pool: at 0 free the worker refuses new inside endpoints (`no_port`) |
| `natrouter.ipv6.sessions` | `natrouter_ipv6_sessions` | `worker`; with IPv6 on |
| `natrouter.lan.sessions` | `natrouter_lan_sessions` | `worker`; with `lan-routing on`. Flows between LAN networks, the direction of each that the worker receives: a flow counts on two workers |
| `natrouter.sessions.cut` | `natrouter_sessions_cut_total` | `worker`. Sessions ended because the rules changed or a rule with hours began |
| `natrouter.tcp.ends.doubted` | `natrouter_tcp_ends_doubted_total` | `worker`. TCP resets and FINs from outside that were forwarded but not believed: their sequence number was not one the LAN host waits for |
| `natrouter.dhcp.leases`, `.limit` | `natrouter_dhcp_leases`, `..._limit` | `network` (its name). Leases of the router's DHCP server that run now, and the addresses it has to give; with `lan-dhcp` |
| `natrouter.uplink.up` | `natrouter_uplink_up` | `uplink` (its name). 1 while it is found alive; with several uplinks |
| `natrouter.uplink.mappings` | `natrouter_uplink_mappings` | `worker`, `uplink`; with several uplinks |
| `natrouter.port.packets`, `natrouter.port.io` | `natrouter_port_packets_total`, `natrouter_port_io_bytes_total` | `port` (`lan`, `wan`; with more ports `lan2`, ... and the name of the uplink), `direction` |
| `natrouter.port.errors` | `natrouter_port_errors_total` | `port`, `kind` (`rx_missed`, `rx_errors`, `rx_nombuf`, `tx_errors`) |
| `natrouter.port.link.up`, `.speed` | `natrouter_port_link_up`, `natrouter_port_link_speed_bit_per_second` | `port` |
| `natrouter.shaper.packets`, `.io`, `.dropped`, `.backlog`, `.rate` | `natrouter_shaper_packets_total`, `..._io_bytes_total`, `..._dropped_total`, `..._backlog`, `..._rate_bit_per_second` | `direction` (`up`, `down`), `uplink` (`wan` when there is one), `reason` for the drops; with a shaper |
| `natrouter.mbufs.in_use`, `.limit` | `natrouter_mbufs_in_use`, `natrouter_mbufs_limit` | |
| `natrouter.worker.sleep.time`, `natrouter.shaper.sleep.time` | `natrouter_worker_sleep_time_microseconds_total`, `natrouter_shaper_sleep_time_microseconds_total` | `worker` (the shaper: none). Time the lcore slept or waited for want of packets; `rate(...[1m]) / 1e6` is the share of time it is idle. Not sent with `idle-sleep 0` |
| `natrouter.worker.waits`, `natrouter.shaper.waits` | `natrouter_worker_waits_total`, `natrouter_shaper_waits_total` | `worker` (the shaper: none), `end`: `woken` (a received frame or another lcore ended the wait) or `timeout` (its 10 ms ran out: the round an idle lcore makes for its timers, 100 a second on an lcore with nothing to do). Only where the lcores wait for an interrupt |

`dist/grafana/natrouter-dashboard.json` is a Grafana dashboard over these
series: RSS mismatches, links, throughput by port, packets by worker, drops
by reason, hand-offs, sessions, NIC errors, buffers, shaper, free public
ports, new flows refused, uplinks, how busy each lcore is, and DHCP pool
occupancy by network. Import it (Dashboards, New, Import) and pick the
Prometheus data source, or let Grafana load it from a directory
(`dist/grafana/provisioning-example.yaml`).

`dist/prometheus/natrouter-alerts.yml` covers dropped packets for
`no_port` and `no_session`, a worker with less than a tenth of its public
ports free for five minutes, and `NatRouterDhcpPoolNearlyFull`. The latter
fires when active leases reach 90% of a network's capacity for five
minutes. Capacity includes reservations. Name the file under
`rule_files:` in `prometheus.yml` and reload the server; `promtool check
rules` verifies it.

## Run as a service

`dist/systemd/natrouter.service.in` becomes `natrouter.service` at build
time, with the paths of the installation. `meson install` (or the package,
next section) puts it in `PREFIX/lib/systemd/system`.

```sh
sudo systemctl enable --now natrouter
systemctl status natrouter              # "4 worker(s), LAN link up 10000 Mbit/s, WAN link up ..."
journalctl -u natrouter -f              # what the router prints
sudo systemctl kill -s USR1 natrouter   # the statistics, once, into the journal
```

- The service reads `/etc/natrouter/natrouter.conf`, EAL options included
  (`eal` lines), and does not start without that file.
- Before each start, `natrouter-hugepages ensure` makes sure the machine
  has hugepages for the EAL: 512 MB, or the `-m` of the `eal` lines, or
  `NATROUTER_HUGEPAGES_MB=...` in `/etc/natrouter/environment` (four
  workers and the shaper with the default buffers take about 250 MB; jumbo
  frames, more workers or more buffers take more). It counts the pages of
  every size, used or free, and when they hold less it adds 2 MB pages for
  the difference; it never takes pages away, at start or at stop. The
  helper accepts up to 16384 MB. For larger pools reserve them at boot
  and set `NATROUTER_HUGEPAGES_MB=0`. Where other programs use hugepages, add their
  share to the number. It does nothing with `eal --no-huge` or with
  `NATROUTER_HUGEPAGES_MB=0`. On a machine that has been up for long the
  kernel may not find the memory: the start then fails with the line to
  put in `/etc/sysctl.d` to reserve the pages at boot. `natrouter-hugepages
  status` shows the pools and what a start would add.
- Then `natrouter-bind bind` gives the PCI devices of the
  `eal -a` lines to `vfio-pci`. It refuses a port that carries a default
  route of the machine, since binding it cuts the machine off the network.
  Where that is wanted, put `NATROUTER_ALLOW_DEFAULT_ROUTE=yes` in
  `/etc/natrouter/environment`. `natrouter-bind status` shows who holds
  the ports, `natrouter-bind release` gives them back to the kernel (the
  service does not do that when it stops).
- The unit is `Type=notify`: the router says it is ready once its ports
  are up and its workers run, and `systemctl start` returns then, or fails
  with the router's own message in the journal.
- `WatchdogSec=30`: the router gives a sign of life every second, but only
  while every worker and the shaper keep going round their loops. An lcore
  that hangs for 2 s is named in the journal; after 30 s systemd ends the
  router and starts it again (`Restart=on-failure`).
- The router runs as root with the file system read-only (`/run/dpdk`,
  `/dev` and `/sys` apart). Its output goes to the journal line by line.
- Of what root can do it keeps little: one capability (`CAP_IPC_LOCK`,
  memory that stays in RAM), the system calls of an ordinary service
  (none that mounts, loads a module, sets the clock or opens the I/O
  ports), and unix, IPv4, IPv6 and netlink sockets. The two steps before
  the start are not concerned. These lines have run on TAP devices
  (`tests/systemd-test.sh`) and on an Intel X710 on vfio-pci, the
  two-port live test passing whole with the router as a service under
  them (`SERVICE=1`, below); the installed unit itself, with its two
  helpers, has not been started on a card yet. Should the router not
  start with them on your machine, the journal shows what was refused;
  `sudo systemctl edit natrouter`, then

  ```ini
  [Service]
  CapabilityBoundingSet=~
  SystemCallFilter=
  RestrictAddressFamilies=
  ```

  gives back what the service had before, and I would like to know.
  Two setups need more than the unit gives, the same way: TAP devices
  among the ports (`CapabilityBoundingSet=CAP_IPC_LOCK CAP_NET_ADMIN`),
  and a machine without an IOMMU, where vfio runs in its no-IOMMU mode
  (`CapabilityBoundingSet=CAP_IPC_LOCK CAP_SYS_RAWIO CAP_SYS_ADMIN`).
- Since 2026-12-15 the service also cannot write the kernel's settings
  (`/proc/sys`, the SysRq trigger), makes its files for root alone
  (`UMask=0077`), and can open no device but VFIO's and the usual few
  (`DevicePolicy=closed`, `DeviceAllow=/dev/vfio/vfio rw`,
  `DeviceAllow=char-vfio rw`): no disk, no terminal. They have run on an
  Intel X710 on vfio-pci the same way as the others (`SERVICE=1`). On
  another machine, a router they stop says at start which device it
  could not open; a drop-in with

  ```ini
  [Service]
  DevicePolicy=auto
  ReadOnlyPaths=
  ```

  gives back what it had, and I would like to know. With TAP devices
  among the ports, add `DeviceAllow=/dev/net/tun rw` to the drop-in.
- **As a user of its own instead of root** (since 2026-12-16; its lines
  ran on an Intel X710 as a transient service, `SERVICE=1 USERSVC=1`
  below, the installed drop-in has not). `PREFIX/share/natrouter/natrouter-user.conf` is a drop-in
  for that, with its three steps written at its head: make the user
  `natrouter`, give its group the configuration to read (`chgrp -R
  natrouter /etc/natrouter`, the option file of a DHCP client with it),
  put `eal --in-memory` in the configuration, then copy the file to
  `/etc/systemd/system/natrouter.service.d/user.conf` and `systemctl
  daemon-reload`. Root then does three things before each start, and
  the router none: the hugepages, the ports to vfio-pci, and
  `natrouter-bind own natrouter`, which gives the user the VFIO device
  of each port (`/dev/vfio/N`; it needs an IOMMU). What the router loses
  is the processor of each queue's interrupt, which only root may set:
  about 0.1 ms more on the first packet after a quiet moment, and a line
  at start that says so. `/var/lib/natrouter` and `/run/natrouter` become
  the user's by themselves; `sudo natrouter ctl ...` works as before.
- The one directory it may write to is `/var/lib/natrouter`, which
  systemd makes for it (`StateDirectory=`): the place for the leases of
  uplinks by DHCP (`lease-file /var/lib/natrouter/leases`, section
  "Run").
- `/run/natrouter` is made for the control socket (`control-socket
  /run/natrouter/control` in the configuration): `sudo natrouter ctl fw
  list` then reaches the running service. Lines of rules with `log` go
  to the journal with the rest of the output.

## Install on another machine

The build above does not travel: it is compiled for this processor, and so
is the DPDK it links. `packaging/build-package.sh` makes a build that does:

```sh
packaging/build-package.sh                    # for any x86-64 processor with SSE4.2 (x86-64-v2)
packaging/build-package.sh --march x86-64-v3  # targets with AVX2: faster router code, fewer machines
# -> build-pkg/out/natrouter-0.1.0-linux-x86_64-v2.tar.gz  (and its .sha256)
```

- It runs in a Debian container (`packaging/Dockerfile`; docker, or podman
  with `CONTAINER=podman`), because the static libraries must come from a
  distribution built for every x86-64 processor. Those of this workstation
  are not: CachyOS builds glibc for x86-64-v4, and a binary linked with it
  stops with "illegal instruction" on a processor without AVX-512.
- It downloads the DPDK sources (checksum verified), builds a small static
  DPDK for the chosen instruction set with a short list of drivers (i40e,
  ice, ixgbe, e1000 with igb and igc, virtio, vmxnet3, tap, af_packet;
  `--drivers` changes it), and the router against it. The result is one
  position-independent static binary with strong stack protection,
  fortified library calls and full RELRO.
- It runs the unit tests with that binary, then once more on an emulated
  processor of the lowest kind the level allows (qemu-user, a Nehalem for
  x86-64-v2), which fails on any instruction above the level.
- The tarball holds the binary, `hw-steer-test`, the service unit,
  `natrouter-bind`, `natrouter-hugepages`, the example configuration, the
  Grafana dashboard, the README, this
  manual and the SPEC, under `root/usr/local`, with `install.sh` and
  `uninstall.sh`.

On the target machine:

```sh
tar xzf natrouter-0.1.0-linux-x86_64-v2.tar.gz && cd natrouter-0.1.0-linux-x86_64-v2
sudo ./install.sh                       # copies the files, creates /etc/natrouter/natrouter.conf, starts nothing
sudoedit /etc/natrouter/natrouter.conf  # ports, lcores, memory, addresses
/usr/local/lib/natrouter/natrouter-bind status
sudo systemctl enable --now natrouter
```

What the target needs: a kernel with `vfio-pci` and the IOMMU on
(`intel_iommu=on` or the AMD equivalent), memory for 512 MB of hugepages,
which the service reserves itself at each start (see "Run as a service";
`eal --no-huge -m 240 --iova-mode=va --in-memory` does without them, for a
first try at low rates), and systemd.
The NIC steering was verified on the Intel X710 only: on another card, run
`/usr/local/lib/natrouter/hw-steer-test` first (see "Test") and watch
`rss_mismatch`.

## Layout

| File | Content |
|---|---|
| `src/main.cpp` | EAL and port setup, lcore launch, statistics |
| `src/worker.cpp` | packet path: look-ahead over a burst, VLAN tag off and on, ARP, IPv4 checks, steering, NAT, ICMP, hairpin |
| `src/worker6.cpp` | IPv6 packet path: neighbour discovery, router advertisements, firewall, forwarding |
| `src/nat.cpp` | per-worker mappings, sessions, port pools, expiry, connection tracking |
| `src/fw6.cpp` | per-worker IPv6 firewall sessions |
| `src/rules.cpp` | port forwards, DMZ host and firewall rules: parsing and lookup |
| `src/policy.cpp` | what a worker does with the rules: networks, uplinks, hours, limits, the log, a new set taken from the control socket, sessions looked at again |
| `src/lan.cpp` | packets between LAN networks (`lan-routing`): the half of a flow each worker keeps, the notes between workers |
| `src/control.cpp` | the control socket and `natrouter ctl` |
| `src/uplink.cpp` | several uplinks: which one a LAN host uses, and the watch that tells the alive ones from the dead |
| `src/portmap.cpp` | port mappings a LAN host asks for: NAT-PMP and PCP requests, answers, announcements |
| `src/dhcp.cpp` | addresses from the provider: the DHCP client, the DHCPv6 prefix delegation client, the IPv6 gateway learnt from its advertisement |
| `src/dhcpd.cpp` | the DHCP server of the LAN networks: requests, leases, the question by ARP before an offer |
| `src/lease.cpp` | the lease file: what the provider gave, kept from one run to the next; and the file of the leases the router's own DHCP server gave |
| `src/frag.hpp` | IPv4 fragments: what a worker remembers of the first fragment of a datagram |
| `src/steer.hpp` | RSS key construction and which worker owns a packet or an IPv6 flow |
| `src/neigh.hpp` | shared neighbour caches (ARP and IPv6) |
| `src/shaper.cpp` | token bucket, FQ-CoDel, shaper lcore |
| `src/idle.hpp`, `src/idle.cpp` | what an lcore without packets does: when it stops polling, the sleep between two rounds, the wait for an interrupt and the wake-up between lcores, the processor a queue's interrupt is handled on |
| `src/config.cpp` | settings: configuration file and command line |
| `src/telemetry.cpp` | OpenTelemetry metrics: the OTLP document and its HTTP export |
| `src/sdnotify.hpp` | notifications to systemd: ready, status, watchdog |
| `dist/` | service unit, its helpers `natrouter-bind` and `natrouter-hugepages`, Grafana dashboard, Prometheus alert rules |
| `packaging/` | portable build in a container, tarball, install script |
| `natrouter.conf.example` | a configuration file to start from |
| `src/net.hpp` | byte access, checksums, the clock |
| `tests/bench_main.cpp` | benchmark of the packet path on synthetic traffic |
