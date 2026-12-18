#include "rules.hpp"
#include "hash.hpp"
#include <mutex>

#include <arpa/inet.h>
#include <algorithm>
#include <cctype>
#include <cstdio>
#include <cstdlib>
#include <sstream>

namespace nr {

namespace {
// "N" or "N-M", both within 1..65535.
bool parse_range(const std::string& s, uint16_t& lo, uint16_t& hi) {
    char* end;
    unsigned long a = std::strtoul(s.c_str(), &end, 10), b = a;
    if (end == s.c_str()) return false;
    if (*end == '-') {
        const char* second = end + 1;
        b = std::strtoul(second, &end, 10);
        if (end == second) return false;
    }
    if (*end || a < 1 || b > 65535 || a > b) return false;
    lo = static_cast<uint16_t>(a);
    hi = static_cast<uint16_t>(b);
    return true;
}

// "any", an IPv4 or IPv6 address, or one of them with a prefix length.
bool parse_net(const std::string& s, FwRule& r, int end_, std::string& err) {
    if (s == "any") return true;
    auto slash = s.find('/');
    std::string addr = s.substr(0, slash);
    in_addr a4;
    uint8_t family;
    unsigned max;
    if (inet_pton(AF_INET, addr.c_str(), &a4) == 1) {
        family = 4; max = 32;
        r.ip4[end_] = a4.s_addr;
    } else if (inet_pton(AF_INET6, addr.c_str(), r.ip6[end_].b) == 1) {
        family = 6; max = 128;
    } else {
        err = "not an address: " + s;
        return false;
    }
    unsigned len = max;
    if (slash != std::string::npos) {
        char* e;
        unsigned long v = std::strtoul(s.c_str() + slash + 1, &e, 10);
        if (e == s.c_str() + slash + 1 || *e || v > max) { err = "bad prefix length: " + s; return false; }
        len = static_cast<unsigned>(v);
    }
    if (r.family && r.family != family) { err = "a rule cannot mix IPv4 and IPv6 addresses"; return false; }
    r.family = family;
    r.len[end_] = static_cast<uint8_t>(len);
    if (family == 4) r.mask4[end_] = len ? rte_cpu_to_be_32(0xffffffffu << (32 - len)) : 0;
    return true;
}


// "N/s", "N/m" or "N/h": so many packets per second, minute or hour.
bool parse_rate(const std::string& s, FwRule& r) {
    char* end;
    const unsigned long n = std::strtoul(s.c_str(), &end, 10);
    if (end == s.c_str() || n < 1 || n > 1000000 || end[0] != '/' || !end[1] || end[2]) return false;
    const double ms = end[1] == 's' ? 1e3 : end[1] == 'm' ? 60e3 : end[1] == 'h' ? 3600e3 : 0;
    if (ms == 0) return false;
    r.rate = static_cast<double>(n) / ms;
    r.burst = static_cast<double>(n);
    return true;
}

// "mon", "mon-fri", or several of them joined by commas. A range may go round the end of the week.
bool parse_days(const std::string& s, uint8_t& days) {
    static const char* const name[7] = {"mon", "tue", "wed", "thu", "fri", "sat", "sun"};
    auto day = [](const std::string& w) {
        for (int d = 0; d < 7; d++) if (w == name[d]) return d;
        return -1;
    };
    days = 0;
    for (size_t a = 0; a <= s.size();) {
        const size_t e = std::min(s.find(',', a), s.size());
        const std::string piece = s.substr(a, e - a);
        const size_t dash = piece.find('-');
        const int from = day(piece.substr(0, dash)), to = dash == std::string::npos ? from : day(piece.substr(dash + 1));
        if (from < 0 || to < 0) return false;
        for (int d = from;; d = (d + 1) % 7) {
            days |= static_cast<uint8_t>(1u << d);
            if (d == to) break;
        }
        a = e + 1;
    }
    return true;
}

// "HH:MM-HH:MM"; the end may be 24:00.
bool parse_hours(const std::string& s, FwRule& r) {
    unsigned h0, m0, h1, m1;
    int end = 0;
    if (std::sscanf(s.c_str(), "%2u:%2u-%2u:%2u%n", &h0, &m0, &h1, &m1, &end) != 4 || s[end] || s.size() != 11) return false;
    if (h0 > 23 || m0 > 59 || m1 > 59 || h1 > 24 || (h1 == 24 && m1)) return false;
    r.t0 = static_cast<uint16_t>(h0 * 60 + m0);
    r.t1 = static_cast<uint16_t>(h1 * 60 + m1);
    return r.t0 != r.t1;
}

bool keyword(const std::string& w) {
    return w == "from" || w == "to" || w == "port" || w == "via" || w == "time" || w == "limit" || w == "log";
}
}  // namespace

bool Firewall::parse(const char* text, Item& it, std::string& err, const FwNames* names) const {
    std::istringstream in(text);
    std::vector<std::string> t;
    for (std::string w; in >> w;) t.push_back(w);
    size_t i = 0;
    FwRule& r = it.r;
    if (t.size() < 2 || (t[0] != "out" && t[0] != "in" && t[0] != "lan") || (t[1] != "allow" && t[1] != "deny")) {
        err = "a rule starts with out, in or lan, then allow or deny";
        return false;
    }
    it.dir = t[0] == "in" ? FW_IN : t[0] == "lan" ? FW_LAN : FW_OUT;
    r.allow = t[1] == "allow";
    i = 2;
    if (i < t.size() && !keyword(t[i])) {
        if (t[i] == "tcp") r.proto = P_TCP;
        else if (t[i] == "udp") r.proto = P_UDP;
        else if (t[i] == "icmp") r.proto = P_ICMP;
        else if (t[i] == "esp") r.proto = P_ESP;
        else if (t[i] != "all") { err = "unknown protocol: " + t[i]; return false; }
        i++;
    }
    // The index of a name in a list, or -1.
    auto named = [](const std::vector<std::string>* list, const std::string& name) {
        for (size_t k = 0; list && k < list->size(); k++)
            if (!name.empty() && (*list)[k] == name) return static_cast<int>(k);
        return -1;
    };
    bool seen[2] = {false, false}, via = false, timed = false, limited = false;
    while (i < t.size()) {
        const std::string& w = t[i];
        if (w == "from" || w == "to") {
            const int e = w == "to";
            if (seen[e]) { err = w + " is given twice"; return false; }
            seen[e] = true;
            size_t start = ++i;
            if (i < t.size() && t[i] == "net") {
                // The LAN network of that end. Which end of a rule is on the LAN follows from its direction.
                if (it.dir != FW_LAN && e != (it.dir == FW_IN)) {
                    err = it.dir == FW_IN ? "an in rule comes from outside: a LAN network is named after to"
                                          : "an out rule goes outside: a LAN network is named after from";
                    return false;
                }
                const int n = i + 1 < t.size() ? named(names ? &names->lan : nullptr, t[i + 1]) : -1;
                if (n < 0) {
                    err = i + 1 < t.size() ? "unknown LAN network: " + t[i + 1] + " (a network is defined above the rules that name it)"
                                           : "net needs the name of a LAN network";
                    return false;
                }
                r.net[e] = static_cast<int8_t>(n);
                i += 2;
            } else if (i < t.size() && !keyword(t[i])) {
                if (!parse_net(t[i], r, e, err)) return false;
                i++;
            }
            if (i < t.size() && t[i] == "port") {
                if (i + 1 >= t.size() || !parse_range(t[i + 1], r.port_lo[e], r.port_hi[e])) {
                    err = "port needs a number or a range N-M";
                    return false;
                }
                r.ports = true;
                i += 2;
            }
            if (i == start) { err = w + " needs an address, a network or a port"; return false; }
        } else if (w == "via") {
            if (via) { err = "via is given twice"; return false; }
            via = true;
            if (it.dir == FW_LAN) { err = "a lan rule is about two LAN networks: no uplink is involved"; return false; }
            const int u = i + 1 < t.size() ? named(names ? &names->up : nullptr, t[i + 1]) : -1;
            if (u < 0) {
                err = i + 1 < t.size() ? "unknown uplink: " + t[i + 1] + " (an uplink is defined above the rules that name it)"
                                       : "via needs the name of an uplink";
                return false;
            }
            r.up = static_cast<int8_t>(u);
            i += 2;
        } else if (w == "time") {
            if (timed) { err = "time is given twice"; return false; }
            timed = true;
            size_t start = ++i;
            r.days = 0x7f;
            if (i < t.size() && std::isalpha(static_cast<unsigned char>(t[i][0])) && !keyword(t[i])) {
                if (!parse_days(t[i], r.days)) { err = "days are mon, tue, wed, thu, fri, sat, sun, a range (mon-fri) or a list (sat,sun)"; return false; }
                i++;
            }
            if (i < t.size() && std::isdigit(static_cast<unsigned char>(t[i][0]))) {
                if (!parse_hours(t[i], r)) { err = "hours are HH:MM-HH:MM, the two different"; return false; }
                i++;
            }
            if (i == start) { err = "time needs days, hours, or both"; return false; }
        } else if (w == "limit") {
            if (limited) { err = "limit is given twice"; return false; }
            limited = true;
            // What a refusal up to a rate would mean for a flow that exists is anyone's guess.
            if (!r.allow) { err = "limit goes with allow: the rule lets that many new flows through, then stops matching"; return false; }
            if (i + 1 >= t.size() || !parse_rate(t[i + 1], r)) { err = "limit needs a rate: N/s, N/m or N/h"; return false; }
            i += 2;
            if (i < t.size() && t[i] == "burst") {
                char* end = nullptr;
                const unsigned long b = i + 1 < t.size() ? std::strtoul(t[i + 1].c_str(), &end, 10) : 0;
                if (!end || *end || b < 1 || b > 1000000) { err = "burst needs a number, 1 to 1000000"; return false; }
                r.burst = static_cast<double>(b);
                i += 2;
            }
            if (i < t.size() && t[i] == "per-source") {
                r.per_source = true;
                i++;
            }
        } else if (w == "log") {
            if (r.log) { err = "log is given twice"; return false; }
            r.log = true;
            i++;
        } else {
            err = "expected from, to, via, time, limit or log at: " + w;
            return false;
        }
    }
    if (r.ports && r.proto == P_ICMP) { err = "icmp has no ports"; return false; }
    if (r.ports && r.proto == P_ESP) { err = "esp has no ports"; return false; }
    r.extra = r.net[0] >= 0 || r.net[1] >= 0 || r.up >= 0 || timed || limited;
    if (!timed) r.days = 0;
    it.text.clear();
    for (const std::string& w : t) it.text += (it.text.empty() ? "" : " ") + w;
    return true;
}

bool Firewall::add(const char* text, std::string& err, const FwNames* names, size_t before) {
    Item it;
    if (!parse(text, it, err, names)) return false;
    if (all_.size() >= FW_MAX_RULES) { err = "too many rules (" + std::to_string(FW_MAX_RULES) + " at most)"; return false; }
    if (it.r.rate > 0) {
        size_t limits = 1;
        for (const Item& o : all_) limits += o.r.rate > 0;
        if (limits > FW_MAX_LIMITS) { err = "too many rules with a limit (" + std::to_string(FW_MAX_LIMITS) + " at most)"; return false; }
    }
    if (before > all_.size()) { err = "there is no rule " + std::to_string(before); return false; }
    all_.insert(before ? all_.begin() + static_cast<std::ptrdiff_t>(before - 1) : all_.end(), std::move(it));
    rebuild();
    return true;
}

bool Firewall::del(size_t no) {
    if (no < 1 || no > all_.size()) return false;
    all_.erase(all_.begin() + static_cast<std::ptrdiff_t>(no - 1));
    rebuild();
    return true;
}

void Firewall::clear() {
    all_.clear();
    rebuild();
}

void Firewall::fold_nets(const uint8_t* seg, unsigned n) {
    for (Item& it : all_)
        for (int8_t& net : it.r.net)
            if (net >= 0 && static_cast<unsigned>(net) < n) net = static_cast<int8_t>(seg[net]);
    rebuild();
}

// A limited rule alone pays for synchronization. Each source hashes to
// four slots under one lock. Never evict a partially depleted bucket to
// admit another address, even when the table is under pressure.
struct FwLimit {
    struct Bucket {
        In6 addr{};
        size_t len = 0;
        double tokens = 0;
        uint64_t last = 0;
    };
    struct Set {
        std::mutex lock;
        Bucket slots[4];
    };
    explicit FwLimit(bool sources) : sets(sources ? 256 : 1) {}
    std::vector<Set> sets;

    bool take(const FwRule& r, uint64_t now, const void* src, size_t len) {
        In6 key{};
        if (r.per_source) std::memcpy(key.b, src, len);
        else len = 1;
        Set& set = sets[r.per_source ? keyed_hash(hash_detail::w64(key.b), hash_detail::w64(key.b + 8)) % sets.size() : 0];
        std::lock_guard guard(set.lock);
        Bucket* free = nullptr;
        for (Bucket& b : set.slots) {
            const double refill = static_cast<double>(now > b.last ? now - b.last : 0) * r.rate;
            if (b.len == len && b.addr == key) {
                b.tokens = std::min(r.burst, b.tokens + refill);
                b.last = std::max(now, b.last);  // worker clocks can arrive out of order
                if (b.tokens < 1) return false;
                b.tokens -= 1;
                return true;
            }
            if (!b.len || (now >= b.last && now - b.last >= 60000 && b.tokens + refill >= r.burst)) free = &b;
        }
        if (!free) return false;
        *free = {key, len, r.burst - 1, now};
        return true;
    }
};

// Both family lists get the same limiter for a rule.
void Firewall::rebuild() {
    for (unsigned d = 0; d < FW_DIRS; d++) {
        rules4_[d].clear();
        rules6_[d].clear();
    }
    nets_ = timed_ = false;

    for (size_t i = 0; i < all_.size(); i++) {
        FwRule& r = all_[i].r;
        r.no = static_cast<uint16_t>(i + 1);
        // While parsing a file the previous family lists have just
        // released their references. A live edit instead has another
        // owner (the running policy) and must start with fresh buckets.
        if (r.rate > 0 && r.limit.use_count() != 1) r.limit = std::make_shared<FwLimit>(r.per_source);
        nets_ = nets_ || r.net[0] >= 0 || r.net[1] >= 0;
        timed_ = timed_ || r.days;
        if (r.family != 6) rules4_[all_[i].dir].push_back(r);
        if (r.family != 4) rules6_[all_[i].dir].push_back(r);
    }
}

// The conditions of a rule that are not in the packet. The limit comes last:
// it counts the packets the rule would otherwise decide.
bool Firewall::match_extra(const FwRule& r, FwCtx& x, const void* src, size_t len) {
    if ((r.net[0] >= 0 && r.net[0] != x.net[0]) || (r.net[1] >= 0 && r.net[1] != x.net[1])) return false;
    if (r.up >= 0 && r.up != x.up) return false;
    if (r.days && !r.at(x.tow)) return false;
    return !r.limit || !x.count || r.limit->take(r, x.now_ms, src, len);
}

uint64_t Firewall::time_state(unsigned tow) const {
    uint64_t h = 1469598103934665603ull;
    for (const Item& it : all_)
        if (it.r.days) h = (h ^ (it.r.at(tow) ? 2u : 1u)) * 1099511628211ull;
    return h;
}

bool StaticNat::add(const Forward& f, std::string& err) {
    unsigned span = f.pub_last - f.pub_first;
    if (f.proto >= 2 || !f.pub_first || !f.in_first || f.pub_last < f.pub_first || f.in_first + span > 65535) {
        err = "port range out of bounds";
        return false;
    }
    if (f.up >= MAX_WAN) { err = "no such uplink"; return false; }
    for (const Forward& o : fwd) {
        if (o.proto != f.proto) continue;
        if (o.up == f.up && f.pub_first <= o.pub_last && o.pub_first <= f.pub_last) {
            err = "public port already forwarded";
            return false;
        }
        // One inside endpoint, one public port on one uplink: without a
        // session, nothing else could tell which public port its answers
        // must leave from, or by which uplink.
        if (o.host == f.host && f.in_first <= o.in_first + (o.pub_last - o.pub_first) && o.in_first <= f.in_first + span) {
            err = "inside port already published by another forward";
            return false;
        }
    }
    if (fwd.size() >= 65535) { err = "too many forwards"; return false; }
    fwd.push_back(f);
    index(f, static_cast<uint16_t>(fwd.size()));
    return true;
}

// Enters forward number `no` (its place in fwd plus one) in the two tables the packet path reads.
void StaticNat::index(const Forward& f, uint16_t no) {
    if (by_pub_[f.up][f.proto].empty()) by_pub_[f.up][f.proto].assign(65536, 0);
    if (by_in_[f.proto].empty()) by_in_[f.proto].assign(1024, 0);
    for (unsigned k = 0; k <= static_cast<unsigned>(f.pub_last - f.pub_first); k++) {
        by_pub_[f.up][f.proto][f.pub_first + k] = no;
        unsigned in = f.in_first + k;
        by_in_[f.proto][in >> 6] |= 1ull << (in & 63);
    }
}

bool StaticNat::del(Proto p, unsigned up, uint16_t pub_first, uint16_t pub_last) {
    size_t at = fwd.size();
    for (size_t i = 0; i < fwd.size(); i++)
        if (fwd[i].proto == p && fwd[i].up == up && fwd[i].pub_first == pub_first && fwd[i].pub_last == pub_last) at = i;
    if (at == fwd.size()) return false;
    fwd.erase(fwd.begin() + static_cast<std::ptrdiff_t>(at));
    // The places of the forwards behind it moved: both tables are made again.
    for (auto& per_up : by_pub_)
        for (auto& v : per_up) std::fill(v.begin(), v.end(), 0);
    for (auto& v : by_in_) std::fill(v.begin(), v.end(), 0);
    for (size_t i = 0; i < fwd.size(); i++) index(fwd[i], static_cast<uint16_t>(i + 1));
    return true;
}

bool parse_forward(const char* text, StaticNat& nat, std::string& err, unsigned up) {
    std::vector<std::string> t;
    std::istringstream in(text);
    for (std::string w; std::getline(in, w, ':');) t.push_back(w);
    Forward f{};
    in_addr a;
    if (t.size() < 3 || t.size() > 4 || (t[0] != "tcp" && t[0] != "udp" && t[0] != "both") ||
        !parse_range(t[1], f.pub_first, f.pub_last) || inet_pton(AF_INET, t[2].c_str(), &a) != 1) {
        err = "expected tcp|udp|both:PUBLIC[-LAST]:HOST[:PORT]";
        return false;
    }
    f.host = a.s_addr;
    f.up = static_cast<uint8_t>(up);
    f.in_first = f.pub_first;
    uint16_t in_last;
    if (t.size() == 4 && (!parse_range(t[3], f.in_first, in_last) || in_last != f.in_first)) {
        err = "the inside port is one number: the first port of the range";
        return false;
    }
    for (Proto p : {P_TCP, P_UDP}) {
        if (t[0] != "both" && t[0] != (p == P_TCP ? "tcp" : "udp")) continue;
        f.proto = p;
        if (!nat.add(f, err)) return false;
    }
    return true;
}

}  // namespace nr
