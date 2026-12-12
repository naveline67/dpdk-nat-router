// What the administrator configures on top of plain NAT: port forwards, a DMZ
// host and firewall rules. All of it is read-only once the router runs, which
// is what lets every worker use it without sharing any state.
//
// Forwards and the DMZ host are translated without a session. The WAN port
// delivers a packet for public port P to the worker that owns P, and the LAN
// port delivers the answers of the inside host to the worker that owns that
// host's endpoint; these are two different workers in general. A session
// would have to live on one of them and the other direction would then cross
// cores for every packet. A fixed rule needs no session: both workers read it
// here and translate their own direction.
#pragma once
#include <string>
#include <vector>

#include "net.hpp"

namespace nr {

// One forward: public ports pub_first..pub_last of one protocol, on the public
// address of one uplink, go to the same number of ports of one inside host,
// starting at in_first.
struct Forward {
    Proto proto;
    uint16_t pub_first, pub_last, in_first;  // host order
    rte_be32_t host;
    uint8_t up = 0;  // the uplink it is published on
};

class StaticNat {
public:
    rte_be32_t dmz = 0;        // host that receives what nothing else claims; 0 = none
    uint8_t dmz_up = 0;        // on that uplink only
    // Each inside endpoint appears once, and each public port once per uplink.
    // A forward or the DMZ host belongs to one uplink: without a session,
    // nothing but the rule itself tells which uplink an answer must leave by.
    std::vector<Forward> fwd;

    // Adds a forward. Returns false, with the reason in err, when it overlaps an earlier one.
    bool add(const Forward& f, std::string& err);
    bool active() const { return dmz || !fwd.empty(); }
    // True when a forward owns that public port of that uplink: it is then never used for a dynamic mapping.
    bool reserved(unsigned up, Proto p, uint16_t pub_port) const {
        return p < 2 && !by_pub_[up][p].empty() && by_pub_[up][p][pub_port];
    }

    enum Kind : uint8_t { NONE, FORWARD, DMZ, CLASH };
    // Inbound: where a packet for a public port of an uplink (an echo
    // identifier for ICMP) goes when no dynamic mapping claims it. Ports in
    // host order.
    Kind in(unsigned up, Proto p, uint16_t pub_port, rte_be32_t& host, uint16_t& port) const {
        if (p < 2 && !by_pub_[up][p].empty())
            if (uint16_t i = by_pub_[up][p][pub_port]) {
                const Forward& f = fwd[i - 1];
                host = f.host;
                port = static_cast<uint16_t>(f.in_first + (pub_port - f.pub_first));
                return FORWARD;
            }
        if (!dmz || up != dmz_up) return NONE;
        // The DMZ host keeps its port numbers. An endpoint of it that a forward
        // publishes under another port cannot be reached under its own number:
        // its answers would leave from the forward's port.
        uint16_t other;
        unsigned other_up;
        if (forward_of(p, dmz, pub_port, other, other_up)) return CLASH;
        host = dmz;
        port = pub_port;
        return DMZ;
    }
    // Outbound: the fixed public port of an inside endpoint, when it has one,
    // and the uplink it is on.
    Kind out(Proto p, rte_be32_t host, uint16_t port, uint16_t& pub_port, unsigned& up) const {
        if (forward_of(p, host, port, pub_port, up)) return FORWARD;
        if (host != dmz || !dmz) return NONE;
        // A public port that a forward gives to another host is not the DMZ host's to send from.
        if (reserved(dmz_up, p, port)) return CLASH;
        pub_port = port;
        up = dmz_up;
        return DMZ;
    }

private:
    bool forward_of(Proto p, rte_be32_t host, uint16_t port, uint16_t& pub_port, unsigned& up) const {
        if (p >= 2 || by_in_[p].empty() || !(by_in_[p][port >> 6] >> (port & 63) & 1)) return false;
        for (const Forward& f : fwd)
            if (f.proto == p && f.host == host && port >= f.in_first && port - f.in_first <= f.pub_last - f.pub_first) {
                pub_port = static_cast<uint16_t>(f.pub_first + (port - f.in_first));
                up = f.up;
                return true;
            }
        return false;
    }
    std::vector<uint16_t> by_pub_[MAX_WAN][2];  // [uplink][TCP, UDP][public port] -> index in fwd plus one
    std::vector<uint64_t> by_in_[2];   // one bit per inside port that some forward targets
};

// A firewall rule. Rules always see a packet as the LAN host sends or
// receives it: the inside address and port on one end, the remote ones on the
// other, whatever NAT does in between.
struct FwRule {
    bool allow = false;
    bool ports = false;        // has a port condition: matches TCP and UDP only
    uint8_t proto = P_COUNT;   // a Proto value, or P_COUNT for all
    uint8_t family = 0;        // 4 or 6 when an address fixes it, 0 for both
    uint8_t len[2] = {0, 0};   // prefix lengths, [0] = from, [1] = to; 0 = any
    rte_be32_t ip4[2] = {0, 0}, mask4[2] = {0, 0};
    In6 ip6[2]{};
    uint16_t port_lo[2] = {0, 0}, port_hi[2] = {65535, 65535};  // host order
};

enum FwDir : uint8_t { FW_OUT = 0, FW_IN = 1 };  // out: from the LAN; in: from the WAN
enum Verdict : uint8_t { V_NONE, V_ALLOW, V_DENY };

class Firewall {
public:
    // Parses "out|in allow|deny [tcp|udp|icmp|all] [from ADDR[/LEN] [port N[-M]]] [to ADDR[/LEN] [port N[-M]]]".
    bool add(const char* text, std::string& err);
    bool empty() const { return rules4_[0].empty() && rules4_[1].empty() && rules6_[0].empty() && rules6_[1].empty(); }
    size_t count() const { return count_; }
    bool has6() const { return !rules6_[0].empty() || !rules6_[1].empty(); }

    // First rule that matches decides; V_NONE when none does. Addresses in
    // network order, ports in host order (ignored for ICMP).
    Verdict judge(FwDir d, Proto p, rte_be32_t src, uint16_t sport, rte_be32_t dst, uint16_t dport) const {
        for (const FwRule& r : rules4_[d]) {
            if (!match_l4(r, p, sport, dport)) continue;
            if (((src ^ r.ip4[0]) & r.mask4[0]) || ((dst ^ r.ip4[1]) & r.mask4[1])) continue;
            return r.allow ? V_ALLOW : V_DENY;
        }
        return V_NONE;
    }
    Verdict judge6(FwDir d, Proto p, const In6& src, uint16_t sport, const In6& dst, uint16_t dport) const {
        for (const FwRule& r : rules6_[d]) {
            if (!match_l4(r, p, sport, dport)) continue;
            if (!in6_match(src, r.ip6[0], r.len[0]) || !in6_match(dst, r.ip6[1], r.len[1])) continue;
            return r.allow ? V_ALLOW : V_DENY;
        }
        return V_NONE;
    }

private:
    static bool match_l4(const FwRule& r, Proto p, uint16_t sport, uint16_t dport) {
        if (r.proto != P_COUNT && r.proto != p) return false;
        if (!r.ports) return true;
        return p != P_ICMP && sport >= r.port_lo[0] && sport <= r.port_hi[0] && dport >= r.port_lo[1] &&
               dport <= r.port_hi[1];
    }
    std::vector<FwRule> rules4_[2], rules6_[2];  // by direction, in the order given
    size_t count_ = 0;
};

// Parses "tcp|udp|both:PUBLIC[-LAST]:HOST[:PORT]" into one or two forwards on uplink `up`.
bool parse_forward(const char* text, StaticNat& nat, std::string& err, unsigned up = 0);

}  // namespace nr
