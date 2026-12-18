# dpdk-nat-router

A home and small-office router that runs in user space on
[DPDK](https://www.dpdk.org/), written in C++20. Give it two ports of a
network card and a few lines of configuration, and it does the job of the
box your provider gave you.

## What it does

- **IPv4 NAT** with endpoint-independent mappings, hairpinning, port
  forwards, a DMZ host, and ports opened at a host's request (NAT-PMP, PCP).
- **IPv6** forwarded untranslated behind a stateful firewall, with router
  advertisements for the LAN.
- **Firewall rules** for both, first match decides: by address, port, LAN
  network, uplink or time of day, with router-wide or per-source limits and logging.
  `natrouter ctl` can save rules, forwards and the DMZ host, reload configuration,
  adjust rates, timeouts and port mapping policy, and manage DHCP reservations.
- **Traffic shaping** with FQ-CoDel, on a core of its own.
- **VLANs**: tagged ports, priorities (fixed or from DSCP), stacked tags,
  several LAN networks, routed to each other or kept apart.
- **Several uplinks** (up to four) with sharing by host, backups and failover.
- **A LAN subnet on two ports** of one switch: a gateway on each, answers
  by the port they were asked on.
- **Addresses from the provider**: built-in DHCP and DHCPv6 prefix
  delegation clients.
- **A DHCP server** for the LAN networks, with reserved addresses and
  leases that survive a restart.
- **Metrics** pushed as OpenTelemetry, a Grafana dashboard, and a systemd
  service with a watchdog.

## The idea

Each worker core owns a private NAT table, and nothing in it is shared.
The network card itself delivers every TCP and UDP packet to the core that
owns its state: each port gets a crafted RSS key, so a LAN port steers on
the source endpoint and a WAN port on the destination endpoint. No locks
and no passing of packets between cores on the ordinary path.

## Quick start

You need DPDK 26.07, meson, ninja and a C++20 compiler.

```sh
export PKG_CONFIG_PATH=/usr/local/lib/pkgconfig   # where libdpdk.pc lives
meson setup build
ninja -C build
```

Try it without touching any hardware:

```sh
./build/unit-tests         # no root, no hugepages, no NIC
sudo tests/e2e-netns.sh    # real traffic through TAP devices and namespaces
```

Then on a real card. Bind the two ports to `vfio-pci`, write a
configuration and start:

```sh
ip route show default      # must NOT be a port you are about to bind
sudo modprobe vfio-pci
sudo dpdk-devbind.py -b vfio-pci 0000:04:00.0 0000:04:00.1
echo 256 | sudo tee /sys/kernel/mm/hugepages/hugepages-2048kB/nr_hugepages   # 512 MB of hugepages

cp natrouter.conf.example natrouter.conf     # then edit it
sudo build/natrouter -- --config natrouter.conf
```

A whole router is this much:

```
eal -l 0-5 -a 0000:04:00.0 -a 0000:04:00.1   # lcores and ports

lan-port 0
wan-port 1
lan-ip 192.168.10.1/24
wan-ip 203.0.113.2/24
wan-gw 203.0.113.1
shape-up 90                                  # Mbit/s
shape-down 900
```

In the statistics it prints, `rss_mismatch` must stay at 0: that is the
proof that the card steers as the router expects.

The router takes its memory from hugepages (about 250 MB). The line above
reserves them until the next boot; the manual has the lasting way, and
the way to run without any ("Hugepages" in [docs/MANUAL.md](docs/MANUAL.md)).

## Where it stands

- The steering and the two-port router are verified on an Intel X710, at
  1 Gbit/s. Other cards should work when they take an RSS key and a
  redirection table; run `build/hw-steer-test` on them first.
- Speed, from the benchmark of the packet path (`build/bench`, one core of
  a Xeon w7-2595X, no card in it): 39 to 67 ns per packet of an established
  flow with hugepages, about 10 ns more without. Not measured on a card
  above 1 Gbit/s.
- Several uplinks, the DHCP clients and server, routing between LAN
  networks and the control socket have only run on TAP devices so far,
  never on a real card or against a real provider.
- Not built: PPPoE, UPnP IGD.

## Documentation

- [docs/MANUAL.md](docs/MANUAL.md): every command, setting and counter,
  the tests on hardware, telemetry, the service, and the package for
  another machine.
- [docs/SPEC.md](docs/SPEC.md): the design, why it is that way, what is
  verified and how, and what is left to build.
- [Feature checklist](docs/TODO.md) with suggested priorities and dependencies.
- [natrouter.conf.example](natrouter.conf.example): a configuration to
  start from. `build/natrouter -- --help` lists every setting.
