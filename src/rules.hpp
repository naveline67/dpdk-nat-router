// What the administrator configures on top of plain NAT: port forwards, a DMZ
// host and firewall rules. All of it is read-only for the workers, which is
// what lets every one of them use it without sharing any state. It changes
// only through the control socket (control.hpp), and then as every setting
// that changes while the router runs does: written by worker 0 while the
// others wait between two rounds of their loops (Shared::change).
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
    bool operator==(const Forward&) const = default;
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
    // Removes the forward of exactly these public ports. False when there is none.
    bool del(Proto p, unsigned up, uint16_t pub_first, uint16_t pub_last);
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
    void index(const Forward& f, uint16_t no);
    std::vector<uint16_t> by_pub_[MAX_WAN][2];  // [uplink][TCP, UDP][public port] -> index in fwd plus one
    std::vector<uint64_t> by_in_[2];   // one bit per inside port that some forward targets
};

// A firewall rule. Rules always see a packet as the LAN host sends or
// receives it: the inside address and port on one end, the remote ones on the
// other, whatever NAT does in between.
//
// Besides addresses and ports a rule may name: the LAN network of an end
// (`net`), the uplink the flow leaves or comes in by (`via`), the hours of the
// week it applies in (`time`), and a rate above which it stops matching
// (`limit`). `log` has every packet the rule decides reported.
struct FwRule {
    bool allow = false;
    bool ports = false;        // has a port condition: matches TCP and UDP only
    bool log = false;          // each packet this rule decides is reported (Worker::fw_log)
    bool extra = false;        // has one of net, via, time, limit: looked at after the addresses (match_extra)
    uint8_t proto = P_COUNT;   // a Proto value, P_ESP (IPv6 only: nothing of IPv4 is judged as ESP), or P_COUNT for all
    uint8_t family = 0;        // 4 or 6 when an address fixes it, 0 for both
    uint8_t len[2] = {0, 0};   // prefix lengths, [0] = from, [1] = to; 0 = any
    int8_t net[2] = {-1, -1};  // the LAN network (index in Config::lan) that end must be on; -1 = any
    int8_t up = -1;            // the uplink (index in Config::wan); -1 = any
    int8_t lim = -1;           // index of its token bucket (FwBucket), -1 = no limit
    uint8_t days = 0;          // time: bit d = day d of the week, Monday 0; 0 = at any time
    uint16_t t0 = 0, t1 = 1440;  // time: from minute t0 of the day to minute t1; t0 > t1 goes over midnight
    uint16_t no = 0;           // its number in the list of rules, from 1
    rte_be32_t ip4[2] = {0, 0}, mask4[2] = {0, 0};
    In6 ip6[2]{};
    uint16_t port_lo[2] = {0, 0}, port_hi[2] = {65535, 65535};  // host order
    double rate = 0, burst = 0;  // limit: packets per millisecond, and how many at once

    // Does the rule apply at that minute of the week (0 = Monday 00:00)? A
    // window that goes over midnight belongs to the day it begins on.
    bool at(unsigned tow) const {
        const unsigned d = tow / 1440 % 7, t = tow % 1440;
        if (t0 < t1) return (days >> d & 1) && t >= t0 && t < t1;
        return ((days >> d & 1) && t >= t0) || ((days >> ((d + 6) % 7) & 1) && t < t1);
    }
};

// out: from the LAN to an uplink; in: from an uplink; lan: from one LAN
// network to another (lan-routing).
enum FwDir : uint8_t { FW_OUT = 0, FW_IN = 1, FW_LAN = 2 };
constexpr unsigned FW_DIRS = 3;
enum Verdict : uint8_t { V_NONE, V_ALLOW, V_DENY };
constexpr unsigned FW_MAX_RULES = 1024, FW_MAX_LIMITS = 64;

// The names a rule may use, by index: the LAN networks and the uplinks. An
// empty name is one that cannot be named.
struct FwNames {
    std::vector<std::string> lan, up;
};

// The token bucket of a rule with a limit. Each worker has its own set, like
// everything else it counts with: a limit is a limit per worker.
struct FwBucket {
    double tokens = 0;
    uint64_t last_ms = 0;
    bool primed = false;
};

// What a rule is judged with besides the packet: where its two ends are, the
// time, and the buckets of the worker. `hit` comes back: the rule that decided.
struct FwCtx {
    int8_t net[2] = {-1, -1};   // LAN network of the source and of the destination; -1 = not on the LAN
    int8_t up = -1;             // the uplink of the flow
    uint16_t tow = 0;           // minute of the week
    uint64_t now_ms = 0;
    // Null = a look that must change nothing (the review of the sessions,
    // Worker::review): a rule with a limit then matches as if under it.
    FwBucket* lim = nullptr;
    const FwRule* hit = nullptr;
};

class Firewall {
public:
    // One rule of the list, with its text as `list` shows it.
    struct Item {
        FwDir dir;
        FwRule r;
        std::string text;
    };
    // Parses
    //   out|in|lan allow|deny [tcp|udp|icmp|esp|all]
    //     [from [ADDR[/LEN] | any | net NAME] [port N[-M]]] [to [ADDR[/LEN] | any | net NAME] [port N[-M]]]
    //     [via UPLINK] [time [DAYS] [HH:MM-HH:MM]] [limit N/s|m|h [burst B]] [log]
    // and puts the rule at the end of the list, or before the rule number
    // `before` (from 1). names: what `net` and `via` may name; without them
    // neither can be used.
    bool add(const char* text, std::string& err, const FwNames* names = nullptr, size_t before = 0);
    bool del(size_t no);  // rule number `no`, from 1
    void clear();
    // A LAN subnet that is on several ports is several LAN networks, and one
    // thing to the rules: seg[i] is the network that stands for the subnet
    // of network i (Config::lan_seg), and every rule that names network i
    // names that one from now on. The text of the rule stays as it was typed.
    void fold_nets(const uint8_t* seg, unsigned n);
    const std::vector<Item>& list() const { return all_; }
    bool empty() const { return all_.empty(); }
    size_t count() const { return all_.size(); }
    // Is there a rule of that direction for IPv4, for IPv6, at all?
    bool has4(FwDir d) const { return !rules4_[d].empty(); }
    bool has6(FwDir d) const { return !rules6_[d].empty(); }
    bool has(FwDir d) const { return has4(d) || has6(d); }
    bool has6() const { return has6(FW_OUT) || has6(FW_IN); }  // rules for IPv6 between the LAN and an uplink
    bool nets() const { return nets_; }    // some rule names a LAN network
    bool timed() const { return timed_; }  // some rule has hours
    // A number that changes when a rule with hours begins or ends to apply.
    uint64_t time_state(unsigned tow) const;

    // First rule that matches decides; V_NONE when none does. Addresses in
    // network order, ports in host order (ignored for ICMP).
    Verdict judge(FwDir d, Proto p, rte_be32_t src, uint16_t sport, rte_be32_t dst, uint16_t dport, FwCtx& x) const {
        for (const FwRule& r : rules4_[d]) {
            if (!match_l4(r, p, sport, dport)) continue;
            if (((src ^ r.ip4[0]) & r.mask4[0]) || ((dst ^ r.ip4[1]) & r.mask4[1])) continue;
            if (unlikely(r.extra) && !match_extra(r, x)) continue;
            x.hit = &r;
            return r.allow ? V_ALLOW : V_DENY;
        }
        return V_NONE;
    }
    Verdict judge6(FwDir d, Proto p, const In6& src, uint16_t sport, const In6& dst, uint16_t dport, FwCtx& x) const {
        for (const FwRule& r : rules6_[d]) {
            if (!match_l4(r, p, sport, dport)) continue;
            if (!in6_match(src, r.ip6[0], r.len[0]) || !in6_match(dst, r.ip6[1], r.len[1])) continue;
            if (unlikely(r.extra) && !match_extra(r, x)) continue;
            x.hit = &r;
            return r.allow ? V_ALLOW : V_DENY;
        }
        return V_NONE;
    }
    // The same for a packet about which nothing else is known: on no named
    // network, by no named uplink, on a Monday at midnight.
    Verdict judge(FwDir d, Proto p, rte_be32_t src, uint16_t sport, rte_be32_t dst, uint16_t dport) const {
        FwCtx x;
        return judge(d, p, src, sport, dst, dport, x);
    }
    Verdict judge6(FwDir d, Proto p, const In6& src, uint16_t sport, const In6& dst, uint16_t dport) const {
        FwCtx x;
        return judge6(d, p, src, sport, dst, dport, x);
    }

private:
    static bool match_l4(const FwRule& r, Proto p, uint16_t sport, uint16_t dport) {
        if (r.proto != P_COUNT && r.proto != p) return false;
        if (!r.ports) return true;
        return p <= P_UDP && sport >= r.port_lo[0] && sport <= r.port_hi[0] && dport >= r.port_lo[1] &&
               dport <= r.port_hi[1];
    }
    static bool match_extra(const FwRule& r, FwCtx& x);
    bool parse(const char* text, Item& it, std::string& err, const FwNames* names) const;
    void rebuild();
    std::vector<Item> all_;                             // in the order they are judged in
    std::vector<FwRule> rules4_[FW_DIRS], rules6_[FW_DIRS];  // what judge reads: by direction and family
    bool nets_ = false, timed_ = false;
};

// Parses "tcp|udp|both:PUBLIC[-LAST]:HOST[:PORT]" into one or two forwards on uplink `up`.
bool parse_forward(const char* text, StaticNat& nat, std::string& err, unsigned up = 0);

}  // namespace nr
