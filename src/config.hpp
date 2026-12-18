#pragma once
#include "net.hpp"
#include "rules.hpp"

#include <rte_config.h>

#include <array>
#include <string>
#include <utility>
#include <vector>

namespace nr {

// The 802.1Q tag of a network, or two of them stacked.
struct Tag {
    uint16_t vid = 0;    // VLAN, 0 = untagged frames
    uint16_t outer = 0;  // VLAN of a second tag in front of the first, 0 = one tag only
    uint8_t prio = 0;    // priority written in the tags of sent frames; ignored on reception
    // The priority of a sent frame is taken from the packet in it instead:
    // the three high bits of its DSCP field (the class selector, RFC 2474),
    // 0 for a frame that carries no IP packet.
    bool dscp = false;
    bool carries(uint16_t v, uint16_t o) const { return vid == v && outer == o; }
    unsigned bytes() const { return (vid ? 4u : 0u) + (outer ? 4u : 0u); }
};

using Dns6 = std::array<In6, 3>;
struct RaDns {
    bool configured = false, uplink = false;
    Dns6 servers{};
};

// What the router has on one link: its addresses there, the tag of the link
// and the port the link is on. A LAN network is one of these; an uplink is
// one with a gateway behind it (Uplink).
struct Net {
    Tag tag;
    std::string name;             // what firewall rules call it (`net NAME`, `via NAME`); an uplink always has one
    rte_be32_t ip = 0, mask = 0;  // router address and subnet
    In6 ip6{};                    // router IPv6 address; optional on an uplink
    uint8_t plen6 = 0;            // prefix length, 0 = no IPv6 address on this network
    uint16_t dev = 0;             // DPDK port id of the port the network is on
    uint8_t port = 0;             // index of that port in Config::ports (Config::build_ports)
    bool dev_set = false;         // the port was named for this network (parse_args)
    // A LAN network whose prefix is cut from the prefix the provider
    // delegates (dhcp.cpp): the /64 number pd_id of it, the router at ::1.
    // ip6 and plen6 are then written when a prefix comes, changes or is lost.
    bool pd = false;
    uint16_t pd_id = 0;
    // Until when (clock_ms) the hosts may use that prefix, as the lease says;
    // 0 = a prefix of the configuration, advertised with the usual lifetimes.
    uint64_t valid6_ms = 0, pref6_ms = 0;
    // The prefix the network had before, advertised as no longer to be used
    // until old6_until_ms (0 = none).
    In6 old6{};
    uint8_t old_plen6 = 0;
    uint64_t old6_until_ms = 0;
    bool has(rte_be32_t a) const { return ((a ^ ip) & mask) == 0; }
    bool has6(const In6& a) const { return plen6 && in6_match(a, ip6, plen6); }
};

// An option a DHCP or DHCPv6 client sends as it is given: the provider's
// identification of the access box (dhcp.cpp).
struct DhcpOpt {
    uint16_t code = 0;
    std::vector<uint8_t> data;
};

// One way out to the Internet: a WAN network, its gateway, the public address
// NAT uses on it, and what decides how much of the traffic it gets.
struct Uplink : Net {
    Uplink() { dev = 1; port = 1; name = "wan"; }
    rte_be32_t gw = 0;
    rte_be32_t nat_ip = 0;        // public address used for NAT (default: the address of the uplink)
    In6 gw6{};                    // IPv6 next hop; at most one uplink has one (Config::up6)
    // Among the uplinks found alive, those with the lowest priority number
    // carry the traffic, and share the LAN hosts in proportion to their weights.
    uint8_t priority = 1;
    uint16_t weight = 1;
    rte_be32_t probe = 0;         // address pinged through this uplink to know that it works; 0 = link and gateway only
    uint64_t shape_bps[2] = {0, 0};  // indexed by egress Side: [WAN] = upload, [LAN] = download
    bool set = false;             // some setting named this uplink (parse_args)
    // Addresses the provider gives (dhcp.cpp). With `dhcp`, ip, mask, gw and
    // nat_ip are 0 until a lease comes and are written when one does; with
    // `gw6_auto`, gw6 is the router that advertises itself on the link; with
    // `dhcp6`, the LAN networks marked `pd` get their prefixes from the one
    // delegated here.
    bool dhcp = false, dhcp6 = false, gw6_auto = false;
    uint8_t pd_hint = 56;         // length of the prefix asked for, 0 = none named
    std::vector<DhcpOpt> dhcp_opts, dhcp6_opts;
    // Priority written in the tags of the frames the router sends for itself
    // on this uplink, instead of the one of the tag: its DHCP and DHCPv6
    // messages, and its ARP and neighbour discovery messages. -1 = the tag's.
    int8_t dhcp_prio = -1, nd_prio = -1;
    // At stop, the address and the prefix are given back to the provider
    // (DHCPRELEASE, DHCPv6 RELEASE) instead of being kept for the next run.
    bool dhcp_release = false;
    // The MAC address the port of this uplink takes, instead of the card's own.
    bool mac_set = false;
    rte_ether_addr mac{};
    // The IPv6 address of the uplink itself is made from the prefix its
    // router advertises and the hardware address of the port (RFC 4862):
    // ip6 and plen6 are then written when a prefix comes, and when it ends.
    bool ip6_auto = false;
    rte_be32_t next_hop(rte_be32_t dst) const { return has(dst) ? dst : gw; }
};

// A host that always gets the same address from the DHCP server of its LAN
// network, whatever the range of the others is.
struct DhcpHost {
    rte_ether_addr mac{};
    rte_be32_t ip = 0;
    std::string name;             // what the list of leases calls it; may be empty
};

// The DHCP server of a LAN network (dhcpd.hpp): what it gives the hosts.
struct DhcpServer {
    bool on = false;
    // The addresses given to the hosts that have none of their own below,
    // both ends included. 0 = the upper half of the subnet (parse_args).
    rte_be32_t first = 0, last = 0;
    uint32_t lease_s = 43200;
    // Option 3. Empty and not `no_router`: every address the router has on
    // the subnet, in an order that depends on the host when there are several.
    std::vector<rte_be32_t> routers;
    bool no_router = false;
    // Option 6. DNS_UPLINK: the servers the provider named in the DHCP lease
    // of the uplink the host leaves by, which the router learns as its client.
    enum Dns : uint8_t { DNS_DEFAULT, DNS_UPLINK, DNS_GIVEN, DNS_NONE };
    Dns dns_from = DNS_DEFAULT;
    std::vector<rte_be32_t> dns;
    std::string domain;           // option 15
    std::vector<DhcpOpt> opts;    // any other option, sent as given
    std::vector<DhcpHost> hosts;
    // A REQUEST for an address this server cannot confirm is refused (NAK)
    // rather than left to another server: right when it is the only one.
    bool authoritative = true;
    // Before an address is offered to a host that never had it, the router
    // asks by ARP whether someone uses it and waits this long. 0 = it does not ask.
    uint32_t probe_ms = 500;
};

// A range of IPv4 addresses.
struct Prefix4 {
    bool operator==(const Prefix4&) const = default;
    rte_be32_t ip = 0, mask = 0;
    bool has(rte_be32_t a) const { return ((a ^ ip) & mask) == 0; }
};

// LAN hosts tied to an uplink: they use it while it is alive. When it is not,
// they go where the other hosts go, or nowhere with `only`.
struct UplinkRule {
    Prefix4 src;
    uint8_t up = 0;
    bool only = false;
};

constexpr unsigned MAX_LAN = 16;
constexpr int NO_UPLINK = -1;
// Identifier of the echo requests the router sends to watch its uplinks
// (Uplink::probe). With several uplinks it is kept out of the NAT pool.
constexpr uint16_t PROBE_ID = 0x4e52;
// The largest IP packet each link takes. A WAN link is plain Ethernet; the
// LAN links may use jumbo frames (--lan-mtu).
constexpr unsigned WAN_MTU = 1500, MAX_LAN_MTU = 9000;

// A port the router uses. It carries LAN networks or uplinks, never both: the
// RSS key of a port is the one of its side.
struct Port {
    uint16_t id = 0;  // DPDK port id
    Side side = LAN;
};

struct Timeouts {
    uint32_t udp_timeout_s = 120;
    // Two kinds of UDP flow are forgotten sooner (nat.hpp, idle_timeout_ms).
    // Neither is ever kept longer than udp_timeout_s.
    uint32_t udp_unanswered_timeout_s = 30;  // packets seen in one direction only
    uint32_t udp_dns_timeout_s = 10;         // the remote port is 53
    uint32_t tcp_est_timeout_s = 7440;
    uint32_t tcp_trans_timeout_s = 240;
    uint32_t tcp_closed_timeout_s = 10;
    uint32_t icmp_timeout_s = 60;
};

struct Config : Timeouts {
    Config() { lan[0].name = "lan"; }
    Port ports[MAX_PORTS] = {{0, LAN}, {1, WAN}};  // built from the networks: build_ports()
    unsigned nports = 2;
    uint8_t dev_side[RTE_MAX_ETHPORTS] = {LAN, WAN};  // DPDK port id -> Side
    uint32_t workers = 4;               // NAT worker lcores: fixed, never derived from the lcore list
    Uplink wan[MAX_WAN];                // wan[0]: --wan-ip, --wan-gw, ... (named "wan") or the first --uplink
    unsigned nwan = 1;
    Net lan[MAX_LAN];                   // lan[0]: --lan-ip, --lan-ip6, --lan-vlan; the others: --lan-net
    unsigned nlan = 1;
    // Some LAN subnet is on several ports: LAN networks with the same subnet,
    // each on a port of its own with an address of its own (parse_args).
    // The first of them stands for the subnet (lan_of, lan_seg); a host of
    // it is reached by the port it sends by (Worker::lan_via).
    bool twins = false;
    std::vector<UplinkRule> up_rules;   // --uplink-rule, first match decides
    bool failback_move = false;         // --failback move: a mapping follows its host back to the preferred uplink
    uint16_t outer_tpid = 0x88a8;       // EtherType of the outer tag of a stacked pair (the inner one is 0x8100)
    // The tag of a received frame removed by the NIC, which then leaves the
    // VLAN beside the frame (Worker::untag reads it there): where that is a
    // gain (nic_strip below), on every port that has a VLAN, or nowhere.
    enum VlanStrip : uint8_t { STRIP_AUTO, STRIP_ON, STRIP_OFF };
    VlanStrip vlan_strip = STRIP_AUTO;
    uint32_t lan_mtu = WAN_MTU;         // largest IP packet on the LAN links, all networks alike; above 1500 = jumbo frames
    uint32_t mbufs = 0;                 // packet buffers in the pool; 0 = as many as the workers and the shaper call for
    uint16_t nat_port_first = 1024, nat_port_last = 65535;
    bool eif = false;                   // endpoint-independent filtering (full cone)
    uint32_t max_sessions = 1u << 18;   // per worker
    // The most one LAN host may hold of a worker's session table and of each
    // of its pools of public ports, in percent (nat.hpp, HostUse). 100 = no
    // limit: a single host may then take all of them.
    uint32_t host_share = 50;
    rte_be32_t shape_host = 0;          // 0 = shape everything, else only this LAN host
    uint32_t shape_overhead = 24;       // per-packet bytes added for rate accounting
    uint32_t stats_interval_s = 10;
    // The longest time a worker or the shaper sleeps between two rounds of
    // its loop when no packet comes (idle.hpp), in microseconds. 0 = never
    // sleep: every lcore polls all the time.
    uint32_t idle_sleep_us = 100;
    // In place of that sleep, an lcore waits until a frame comes: the port
    // raises an interrupt for it (idle.hpp, Waiter). Where every port can
    // (auto, and the sleep where one cannot), or it is a start error (on),
    // or never (off). With it, idle_sleep_us is how long a loop goes on
    // polling after its last packet. Nothing of this with idle_sleep_us 0.
    enum IdleIntr : uint8_t { INTR_AUTO, INTR_ON, INTR_OFF };
    IdleIntr idle_intr = INTR_AUTO;
    bool want_intr() const { return idle_sleep_us && idle_intr != INTR_OFF; }
    // Metrics pushed to an OpenTelemetry backend (telemetry.hpp). Empty endpoint = off.
    std::string otlp_endpoint;          // http://HOST[:PORT][/PATH]
    uint32_t otlp_interval_s = 10;
    std::vector<std::pair<std::string, std::string>> otlp_attrs;  // resource attributes added to the defaults
    StaticNat snat;                     // port forwards and the DMZ host, each on one uplink
    // LAN hosts that may ask the router for port mappings (NAT-PMP and PCP,
    // portmap.cpp). Empty = the router does not answer such requests.
    std::vector<Prefix4> portmap;
    bool portmap_all = false;           // --portmap on: parse_args turns it into one range per LAN network
    Firewall fw;                        // rules that judge new flows, IPv4 and IPv6
    // Packets from one LAN network to a host of another are forwarded, behind
    // the `lan` rules and with sessions (Worker::lan4). Off: the LAN networks
    // do not reach each other through the router.
    bool lan_routing = false;
    // At most so many lines per second and per worker for the packets that
    // rules with `log` decide; the others are counted (fw_log_lost).
    uint32_t fw_log_rate = 20;
    // Unix socket on which forwards, the DMZ host and rules are changed while
    // the router runs (control.hpp). Empty = none.
    std::string control_socket, control_group, control_state;
    // File settings that require a restart, in startup order (including EAL).
    std::vector<std::pair<std::string, std::string>> fixed_settings;

    // IPv6: forwarded, never translated. Enabled by --lan-ip6. It leaves by
    // one uplink, the one that has an IPv6 gateway.
    bool v6 = false;
    unsigned up6 = 0;                   // that uplink
    bool fw6 = true;                    // stateful firewall: inbound only for flows opened from the LAN
    bool ra = true;                     // send router advertisements on the LAN
    uint32_t ra_interval_s = 200;
    RaDns ra_dns, lan_dns6[MAX_LAN];
    Dns6 provider_dns{}, withdrawn_dns{};
    uint64_t dns_until = 0, withdraw_until = 0;
    const RaDns& dns6(unsigned i) const {
        const auto& local = lan_dns6[i];
        return local.configured ? local : ra_dns;
    }
    // Where the leases of the uplinks are kept from one run to the next
    // (lease.hpp). Empty = they are not: every start asks from the beginning.
    std::string lease_file;
    // Some address comes from the provider while the router runs (an uplink
    // with dhcp, dhcp6 or gw6_auto): worker 0 runs the clients (dhcp.cpp).
    bool dyn = false;
    // The DHCP server of each LAN network (dhcpd.hpp), by the index of the
    // network; `dhcpd`: some network has one, and worker 0 runs it. The
    // server of a subnet that is on several ports is the one of the first
    // of its networks (lan_seg), where its hosts are answered.
    bool dhcpd = false;
    DhcpServer dhcp_srv[MAX_LAN];
    // Where the leases the servers gave are kept from one run to the next. Empty = they are not.
    std::string dhcpd_leases;
    // How many hosts the DHCP server of a LAN network can give an address
    // at once: the addresses of its range that the configuration gives
    // nobody, and the hosts it names (lan-dhcp-host).
    uint32_t dhcp_capacity(unsigned net) const;

    // The network of a frame: lan[i] on the LAN side, uplink i on the WAN side.
    const Net& net(Side s, unsigned i) const { return s == WAN ? static_cast<const Net&>(wan[i]) : lan[i]; }
    unsigned nets(Side s) const { return s == WAN ? nwan : nlan; }
    Side side_of(uint16_t dev) const { return static_cast<Side>(dev_side[dev]); }
    // Index of the LAN network an address belongs to, or -1. When its subnet
    // is on several ports (twins), the first network that has it.
    int lan_of(rte_be32_t a) const {
        for (unsigned i = 0; i < nlan; i++) if (lan[i].has(a)) return static_cast<int>(i);
        return -1;
    }
    // The network that stands for the subnet of LAN network i: i itself,
    // unless an earlier network has the same subnet on another port.
    unsigned lan_seg(unsigned i) const { return static_cast<unsigned>(lan_of(lan[i].ip)); }
    // The rules name a subnet that is on several ports by any of its networks (Firewall::fold_nets).
    void fold_rule_nets(Firewall& f) const {
        if (!twins) return;
        uint8_t seg[MAX_LAN];
        for (unsigned i = 0; i < nlan; i++) seg[i] = static_cast<uint8_t>(lan_seg(i));
        f.fold_nets(seg, nlan);
    }
    // How many different subnets the LAN networks have.
    unsigned lan_segs() const {
        unsigned n = 0;
        for (unsigned i = 0; i < nlan; i++) n += lan_seg(i) == i;
        return n;
    }
    int lan_of6(const In6& a) const {
        for (unsigned i = 0; i < nlan; i++) if (lan[i].has6(a)) return static_cast<int>(i);
        return -1;
    }
    bool on_lan(rte_be32_t a) const { return lan_of(a) >= 0; }
    bool on_lan6(const In6& a) const { return lan_of6(a) >= 0; }
    // Is it one of the router's own LAN addresses?
    bool lan_ip(rte_be32_t a) const {
        for (unsigned i = 0; i < nlan; i++) if (lan[i].ip == a) return true;
        return false;
    }
    bool lan_ip6(const In6& a) const {
        for (unsigned i = 0; i < nlan; i++) if (lan[i].plen6 && lan[i].ip6 == a) return true;
        return false;
    }
    // The uplink whose public (NAT) address this is, or NO_UPLINK.
    int nat_up(rte_be32_t a) const {
        for (unsigned i = 0; i < nwan; i++) if (wan[i].nat_ip == a) return static_cast<int>(i);
        return NO_UPLINK;
    }
    // Is it an address of the router on an uplink?
    bool wan_ip(rte_be32_t a) const {
        for (unsigned i = 0; i < nwan; i++) if (wan[i].ip == a) return true;
        return false;
    }
    bool portmap_ok(rte_be32_t a) const {
        for (const Prefix4& p : portmap) if (p.has(a)) return true;
        return false;
    }
    // Does any host of that LAN network have the right to ask?
    bool portmap_net(unsigned i) const {
        for (const Prefix4& p : portmap) if (lan[i].has(p.ip)) return true;
        return false;
    }
    // Does any frame of that side carry a tag?
    bool tagged(Side s) const {
        for (unsigned i = 0; i < nets(s); i++) if (net(s, i).tag.vid) return true;
        return false;
    }
    // Is the NIC of that port (an index in `ports`) asked to remove the tag
    // of received frames? Never on a port without a VLAN, nor on one with
    // stacked tags (the port is then in double-VLAN mode, where the driver
    // has other receive functions and removes another tag), nor on a port
    // that several uplinks share (Worker::look_ahead tells them apart by the
    // tag it finds in the frame; reading it beside the frame as well cost
    // every packet of every configuration two instructions).
    //
    // Otherwise by the setting, and by default only where it is a gain: a
    // frame whose tag the router removes itself keeps 4 free bytes in front,
    // in memory the processor already holds, and a tag written there on the
    // way out is cheap. Without them the tag on the way out goes into the
    // buffer's headroom, memory nobody has touched, and that costs more than
    // the removal saved (SPEC section 3, "VLAN tags and the NIC"). So the NIC
    // removes the tags of a port when the frames that come in there leave
    // without one: no network of the other side has a VLAN and, for a LAN
    // port, the LAN networks are not routed to each other.
    bool nic_strip(unsigned pi) const {
        const Side s = ports[pi].side;
        bool vlan = false;
        unsigned here = 0;
        for (unsigned i = 0; i < nets(s); i++) {
            if (net(s, i).port != pi) continue;
            if (net(s, i).tag.outer) return false;
            vlan = vlan || net(s, i).tag.vid;
            here++;
        }
        if (!vlan || vlan_strip == STRIP_OFF || (s == WAN && here > 1)) return false;
        if (vlan_strip == STRIP_ON) return true;
        return !tagged(s == LAN ? WAN : LAN) && !(s == LAN && lan_routing);
    }
    // Is that direction shaped on some uplink?
    bool shaped(Side egress) const {
        for (unsigned i = 0; i < nwan; i++) if (wan[i].shape_bps[egress]) return true;
        return false;
    }
    uint32_t all_up() const { return (1u << nwan) - 1; }
    // What firewall rules may name: the LAN networks and the uplinks defined so far.
    FwNames names() const {
        FwNames n;
        for (unsigned i = 0; i < nlan; i++) n.lan.push_back(lan[i].name);
        for (unsigned i = 0; i < nwan; i++) n.up.push_back(wan[i].set ? wan[i].name : std::string());
        return n;
    }

    // The uplink for the traffic of a LAN host, given which uplinks are alive
    // (bit i = uplink i). A rule decides first; then the alive uplinks of the
    // best priority share the hosts by weight, each host always on the same
    // one. With no uplink alive the choice is made as if all were, rules
    // included: a verdict on the uplinks must never be what cuts everything
    // off. NO_UPLINK only for a host a rule ties with `only` to an uplink
    // that is dead while another is alive.
    int pick(rte_be32_t host, uint32_t alive) const {
        alive &= all_up();
        if (!alive) alive = all_up();
        for (const UplinkRule& r : up_rules)
            if (r.src.has(host)) {
                if (alive >> r.up & 1) return r.up;
                if (r.only) return NO_UPLINK;
                break;
            }
        return pick_tab_[alive][(host * 0x9E3779B1u) >> 24];
    }

    // Builds `ports`, the port index of every network and `dev_side` from the
    // DPDK port ids of the networks. False, with the reason, when a port
    // would carry both LAN networks and uplinks, or there are too many.
    bool build_ports(std::string& err);
    // Builds the table behind pick() from the priorities and weights.
    void build_pick();

private:
    uint8_t pick_tab_[1u << MAX_WAN][256] = {};  // [alive uplinks][hash of the host] -> uplink
};

// What forwards and a DMZ host must respect, whatever their source (the
// settings at start, the control socket later): each names a host address of
// a LAN subnet, on an uplink that exists, and leaves UDP port 68 to the DHCP
// client of an uplink that has one. False, with the reason, otherwise.
bool check_static(const Config& c, const StaticNat& snat, std::string& err);

// Parses the application arguments (those after "--"), among them
// --config FILE, whose lines are the same settings under the same names.
// Settings apply in the order they are read. Returns false and prints the
// problem on error.
bool parse_args(int argc, char** argv, Config& cfg, const Config* running = nullptr);
bool live_setting(Config& next, const std::string& key, const std::string& value, std::string& err);
bool restore_policy(Config& c, const std::string& text, std::string& err);
bool check_dhcp_servers(Config& c, std::string& err);
bool parse_dhcp_host(const char* v, Config& c, std::string& err);

// Writes over, in the arguments the last parse_args read, the values that
// are credentials (the authentication option of DHCP, 90, and of DHCPv6,
// 11): `ps` and /proc show the command line of a process to every user of
// the machine. It shortens the time they can be read there to the start of
// the program, no more; the place for such a value is a file (file:PATH).
void hide_secret_args();

// A configuration file may also carry EAL options, on lines named "eal", and
// those are needed before the EAL starts. Takes the whole command line, finds
// the files named after "--" and appends their EAL options to `out`. Returns
// false and prints the problem when a file cannot be read.
bool eal_args_from_config(int argc, char** argv, std::vector<std::string>& out);

}  // namespace nr
