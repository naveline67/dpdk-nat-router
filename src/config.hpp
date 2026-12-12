#pragma once
#include "net.hpp"
#include "rules.hpp"

#include <string>
#include <utility>
#include <vector>

namespace nr {

// The 802.1Q tag of a network, or two of them stacked.
struct Tag {
    uint16_t vid = 0;    // VLAN, 0 = untagged frames
    uint16_t outer = 0;  // VLAN of a second tag in front of the first, 0 = one tag only
    uint8_t prio = 0;    // priority written in the tags of sent frames; ignored on reception
    bool carries(uint16_t v, uint16_t o) const { return vid == v && outer == o; }
    unsigned bytes() const { return (vid ? 4u : 0u) + (outer ? 4u : 0u); }
};

// What the router has on one link: its addresses there and the tag of the link.
// The WAN port has one network; the LAN port has one per VLAN.
struct Net {
    Tag tag;
    rte_be32_t ip = 0, mask = 0;  // router address and subnet
    In6 ip6{};                    // router IPv6 address; optional on the WAN
    uint8_t plen6 = 0;            // prefix length, 0 = no IPv6 address on this network
    bool has(rte_be32_t a) const { return ((a ^ ip) & mask) == 0; }
    bool has6(const In6& a) const { return plen6 && in6_match(a, ip6, plen6); }
};

// A range of IPv4 addresses.
struct Prefix4 {
    rte_be32_t ip = 0, mask = 0;
    bool has(rte_be32_t a) const { return ((a ^ ip) & mask) == 0; }
};

constexpr unsigned MAX_LAN = 16;
// The largest IP packet each link takes. The WAN link is plain Ethernet; the
// LAN link may use jumbo frames (--lan-mtu).
constexpr unsigned WAN_MTU = 1500, MAX_LAN_MTU = 9000;

struct Config {
    uint16_t port[2] = {0, 1};          // DPDK port ids, indexed by Side
    uint32_t workers = 4;               // NAT worker lcores: fixed, never derived from the lcore list
    Net wan;                            // --wan-ip, --wan-ip6, --wan-vlan
    Net lan[MAX_LAN];                   // lan[0]: --lan-ip, --lan-ip6, --lan-vlan; the others: --lan-net
    unsigned nlan = 1;
    uint16_t outer_tpid = 0x88a8;       // EtherType of the outer tag of a stacked pair (the inner one is 0x8100)
    uint32_t lan_mtu = WAN_MTU;         // largest IP packet on the LAN link, all its networks alike; above 1500 = jumbo frames
    uint32_t mbufs = 0;                 // packet buffers in the pool; 0 = as many as the workers and the shaper call for
    rte_be32_t wan_gw = 0;
    rte_be32_t nat_ip = 0;              // public address used for NAT (default: WAN address)
    uint16_t nat_port_first = 1024, nat_port_last = 65535;
    bool eif = false;                   // endpoint-independent filtering (full cone)
    uint32_t udp_timeout_s = 120;
    uint32_t tcp_est_timeout_s = 7440;
    uint32_t tcp_trans_timeout_s = 240;
    uint32_t tcp_closed_timeout_s = 10;
    uint32_t icmp_timeout_s = 60;
    uint32_t max_sessions = 1u << 18;   // per worker
    uint64_t shape_bps[2] = {0, 0};     // indexed by egress Side: [WAN] = upload, [LAN] = download
    rte_be32_t shape_host = 0;          // 0 = shape everything, else only this LAN host
    uint32_t shape_overhead = 24;       // per-packet bytes added for rate accounting
    uint32_t stats_interval_s = 10;
    // Metrics pushed to an OpenTelemetry backend (telemetry.hpp). Empty endpoint = off.
    std::string otlp_endpoint;          // http://HOST[:PORT][/PATH]
    uint32_t otlp_interval_s = 10;
    std::vector<std::pair<std::string, std::string>> otlp_attrs;  // resource attributes added to the defaults
    StaticNat snat;                     // port forwards and the DMZ host
    // LAN hosts that may ask the router for port mappings (NAT-PMP and PCP,
    // portmap.cpp). Empty = the router does not answer such requests.
    std::vector<Prefix4> portmap;
    bool portmap_all = false;           // --portmap on: parse_args turns it into one range per LAN network
    Firewall fw;                        // rules that judge new flows, IPv4 and IPv6

    // IPv6: forwarded, never translated. Enabled by --lan-ip6.
    bool v6 = false;
    In6 gw6{};                          // next hop for everything outside both prefixes
    bool fw6 = true;                    // stateful firewall: inbound only for flows opened from the LAN
    bool ra = true;                     // send router advertisements on the LAN
    uint32_t ra_interval_s = 200;
    In6 ra_dns{};                       // recursive DNS server announced in the RA; zero = none

    // The network of a frame: lan[i] on the LAN side, the only one on the WAN side.
    const Net& net(Side s, unsigned i) const { return s == WAN ? wan : lan[i]; }
    // Index of the LAN network an address belongs to, or -1.
    int lan_of(rte_be32_t a) const {
        for (unsigned i = 0; i < nlan; i++) if (lan[i].has(a)) return static_cast<int>(i);
        return -1;
    }
    int lan_of6(const In6& a) const {
        for (unsigned i = 0; i < nlan; i++) if (lan[i].has6(a)) return static_cast<int>(i);
        return -1;
    }
    // Is the address inside a subnet (prefix) of that side? On the LAN: of any of its networks.
    bool in_subnet(Side s, rte_be32_t a) const { return s == WAN ? wan.has(a) : lan_of(a) >= 0; }
    bool on_link6(Side s, const In6& a) const { return s == WAN ? wan.has6(a) : lan_of6(a) >= 0; }
    // Is it one of the router's own LAN addresses?
    bool lan_ip(rte_be32_t a) const {
        for (unsigned i = 0; i < nlan; i++) if (lan[i].ip == a) return true;
        return false;
    }
    bool lan_ip6(const In6& a) const {
        for (unsigned i = 0; i < nlan; i++) if (lan[i].plen6 && lan[i].ip6 == a) return true;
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
    bool tagged(Side s) const { return s == WAN ? wan.tag.vid != 0 : nlan > 1 || lan[0].tag.vid != 0; }
};

// Parses the application arguments (those after "--"), among them
// --config FILE, whose lines are the same settings under the same names.
// Settings apply in the order they are read. Returns false and prints the
// problem on error.
bool parse_args(int argc, char** argv, Config& cfg);

// A configuration file may also carry EAL options, on lines named "eal", and
// those are needed before the EAL starts. Takes the whole command line, finds
// the files named after "--" and appends their EAL options to `out`. Returns
// false and prints the problem when a file cannot be read.
bool eal_args_from_config(int argc, char** argv, std::vector<std::string>& out);

}  // namespace nr
