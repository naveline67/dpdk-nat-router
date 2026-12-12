# dpdk-nat-router

A two-port router on DPDK (C++20). IPv4 goes through NAT:
endpoint-independent mapping, one private NAT table per worker core, ARP,
ICMP, hairpinning, port forwards and a DMZ host, ports opened at a host's
request (NAT-PMP, PCP), fragments translated without reassembly. IPv6 is forwarded
untranslated behind a stateful firewall, with neighbour discovery and
router advertisements. Firewall rules cover both. An optional FQ-CoDel
traffic shaper runs on its own core. Each port can be on an 802.1Q VLAN,
with a priority or two stacked tags, and the LAN port can carry several
networks, each on its own VLAN with its own subnet.

The NIC itself delivers every TCP and UDP packet to the core that owns its
NAT state: each port gets a crafted RSS key, so the LAN port steers on the
source endpoint and the WAN port on the destination endpoint. This works with
both ports on the same Intel X710. For IPv6, where the state belongs to a
flow, the same two keys make both ports select the same core for the two
directions of a flow.

The design, the reasons behind it and the list of what is not built yet are
in [docs/SPEC.md](docs/SPEC.md).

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

## Test

```sh
./build/unit-tests              # no privileges, no hugepages, no NIC
./build/bench [LCORE]           # cost of the packet path per packet, no NIC (SPEC, section 3)
sudo tests/e2e-netns.sh         # real traffic through TAP devices and network namespaces

# the same end-to-end test without root, inside a user namespace
unshare -Urnm bash -c 'mount -t tmpfs tmpfs /run && tests/e2e-netns.sh'

# read-only check that a NIC hashes the way the steering assumes (kernel driver)
sudo ethtool -x eno3np0 | tests/nic-rss-check.py eno3np0 192.168.1.15

tests/systemd-test.sh           # the router as a service of the user's systemd: READY, status, watchdog, stop
tests/bind-helper-test.sh       # natrouter-bind against a made-up /sys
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
512 UDP flows, TCP in both directions at the speed of the wire, downloads
from the Internet, port forwards, the DMZ host, a firewall rule,
hairpinning, and IPv6 between the two namespaces (private prefixes, router
advertisements off, since the LAN port sits on the real network during this
test). It ends on the counters: `rss_mismatch` 0, no drops, every worker
used. The three switch ports must be in the same VLAN; the test stops at
once, saying so, when the LAN host cannot reach the LAN port. Nothing is
configured on the host interface itself, and the machine's firewall is not
in the path. Results on the X710: SPEC, section 8, item 1.

`--no-huge -m 200` is for a machine whose hugepages are taken (here, by a
VM). Without hugepages VFIO limits DPDK to about 250 MB.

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
does for stacked tags, `swap` to exchange the roles of the two ports. With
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
- Each port needs one RX queue per worker and one TX queue per worker, plus
  one TX queue for the shaper.
- At start the router prints, for each port, whether its RSS key was
  installed. In the statistics, `rss_mismatch` must stay at 0 and `handoff`
  should only grow with ICMP and hairpinned traffic.
- The IPv4 header checksum is verified by the NIC when it can (the router
  prints which at start); `bad_csum` counts the packets dropped for it and
  `csum_sw` the headers the router had to compute itself, which on the
  X710 should stay near zero.
- The first packets to a neighbour whose address is not resolved yet wait
  for the ARP or neighbour discovery answer, up to 8 per worker and
  neighbour, for 3 s at most. `neigh_wait` counts the packets that waited,
  `neigh_miss` those dropped because no answer came or there was no room
  (SPEC, section 5).
- `--lan-port` and `--wan-port` take a port number or a device name
  (`0000:04:00.1`, `net_tap0`). The router prints each link change
  (`WAN port link up, 1000 Mbit/s`).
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

  All LAN networks go out through the same NAT. They are not routed to
  each other, and a host's address is only accepted on the VLAN of its
  subnet. At start the router lists its networks and their tags. With
  stacked tags on an X710 it puts the port in double-VLAN mode, without
  which the card does not steer such frames (SPEC, section 3; read the
  open point about port 1 in section 8 first).
- IPv4 fragments pass in both directions; nothing is to be set. The
  statistics have a `fragments:` line: `frag_fwd` (forwarded), `frag_wait`
  (held because they came before the first fragment of their datagram),
  and `frag` among the drops (the first fragment never came, or was
  refused). Fragments reach their core through the hand-off rings, so
  `handoff` grows with them (SPEC, section 4, "Fragments").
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
  section 4, "Port mappings on request").

  A rule is `out|in allow|deny [tcp|udp|icmp|all] [from ADDR[/LEN] [port
  N[-M]]] [to ADDR[/LEN] [port N[-M]]]`. `out` judges what the LAN sends,
  `in` what arrives from the WAN; the first matching rule decides, and a
  rule names the LAN host by its inside address and port. Rules judge what
  starts a flow: the answers of an accepted flow always pass. Without a
  matching rule IPv4 is accepted (from the WAN only a forward, the DMZ
  host or `--filtering eif` lets anything in to begin with), and IPv6 is
  accepted from the LAN and refused from the WAN, so an `in allow` rule is
  how a port of an IPv6 host is opened. Forwards and the DMZ host keep no
  session: every one of their packets is judged, in both directions. The
  statistics get a `rules:` line with packet and drop counts. The details,
  and one limit of the DMZ host, are in the SPEC, section 4.
- `build/natrouter -- --help` lists every setting.

**Before binding a NIC to DPDK, check it is not the one the machine is
using** (`ip route show default`).

## Telemetry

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
and `kind` are the names of the printed statistics ("Reading a run" in the
SPEC and above).

| Metric (OpenTelemetry name) | In Prometheus | Attributes |
|---|---|---|
| `natrouter.packets.received`, `.sent` | `natrouter_packets_received_total`, `..._sent_total` | `worker` |
| `natrouter.packets.dropped` | `natrouter_packets_dropped_total` | `worker`, `reason` (`filtered`, `no_mapping`, `tx_drop`, `fw_in`, ...) |
| `natrouter.packets.handled` | `natrouter_packets_handled_total` | `worker`, `kind` (`hairpin`, `neigh_wait`, `frag_fwd`, `forward`, `v6_fwd`, `csum_sw`, `portmap`, ...) |
| `natrouter.rss.mismatches` | `natrouter_rss_mismatches_total` | `worker`. Must stay 0 |
| `natrouter.handoff.packets` | `natrouter_handoff_packets_total` | `worker`, `port` (where it was received) |
| `natrouter.nat.sessions`, `.mappings`, `.mappings.pinned`, `.sessions.limit` | `natrouter_nat_sessions`, `..._mappings`, `..._mappings_pinned`, `..._sessions_limit` | `worker` (the limit: none). Pinned: kept because their host asked (`--portmap`) |
| `natrouter.ipv6.sessions` | `natrouter_ipv6_sessions` | `worker`; with IPv6 on |
| `natrouter.port.packets`, `natrouter.port.io` | `natrouter_port_packets_total`, `natrouter_port_io_bytes_total` | `port` (`lan`, `wan`), `direction` |
| `natrouter.port.errors` | `natrouter_port_errors_total` | `port`, `kind` (`rx_missed`, `rx_errors`, `rx_nombuf`, `tx_errors`) |
| `natrouter.port.link.up`, `.speed` | `natrouter_port_link_up`, `natrouter_port_link_speed_bit_per_second` | `port` |
| `natrouter.shaper.packets`, `.io`, `.dropped`, `.backlog`, `.rate` | `natrouter_shaper_packets_total`, `..._io_bytes_total`, `..._dropped_total`, `..._backlog`, `..._rate_bit_per_second` | `direction` (`up`, `down`), `reason` for the drops; with a shaper |
| `natrouter.mbufs.in_use`, `.limit` | `natrouter_mbufs_in_use`, `natrouter_mbufs_limit` | |

`dist/grafana/natrouter-dashboard.json` is a Grafana dashboard over these
series: RSS mismatches, links, throughput by port, packets by worker, drops
by reason, hand-offs, sessions, NIC errors, buffers, shaper. Import it
(Dashboards, New, Import) and pick the Prometheus data source, or let
Grafana load it from a directory (`dist/grafana/provisioning-example.yaml`).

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
- Before each start, `natrouter-bind bind` gives the PCI devices of the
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
  static binary with no library dependency at all.
- It runs the unit tests with that binary, then once more on an emulated
  processor of the lowest kind the level allows (qemu-user, a Nehalem for
  x86-64-v2), which fails on any instruction above the level.
- The tarball holds the binary, `hw-steer-test`, the service unit,
  `natrouter-bind`, the example configuration, the Grafana dashboard, this
  file and the SPEC, under `root/usr/local`, with `install.sh` and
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
(`intel_iommu=on` or the AMD equivalent), hugepages for the EAL (for
example `vm.nr_hugepages = 1024` in `/etc/sysctl.d`, or `eal --no-huge -m
240 --iova-mode=va --in-memory` for a first try at low rates), and systemd.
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
| `src/rules.cpp` | port forwards, DMZ host and firewall rules: parsing and lookup, read-only at run time |
| `src/portmap.cpp` | port mappings a LAN host asks for: NAT-PMP and PCP requests, answers, announcements |
| `src/frag.hpp` | IPv4 fragments: what a worker remembers of the first fragment of a datagram |
| `src/steer.hpp` | RSS key construction and which worker owns a packet or an IPv6 flow |
| `src/neigh.hpp` | shared neighbour caches (ARP and IPv6) |
| `src/shaper.cpp` | token bucket, FQ-CoDel, shaper lcore |
| `src/config.cpp` | settings: configuration file and command line |
| `src/telemetry.cpp` | OpenTelemetry metrics: the OTLP document and its HTTP export |
| `src/sdnotify.hpp` | notifications to systemd: ready, status, watchdog |
| `dist/` | service unit, `natrouter-bind`, Grafana dashboard |
| `packaging/` | portable build in a container, tarball, install script |
| `natrouter.conf.example` | a configuration file to start from |
| `src/net.hpp` | byte access, checksums, the clock |
| `tests/bench_main.cpp` | benchmark of the packet path on synthetic traffic |
