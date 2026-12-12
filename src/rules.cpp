#include "rules.hpp"

#include <arpa/inet.h>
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
}  // namespace

bool Firewall::add(const char* text, std::string& err) {
    std::istringstream in(text);
    std::vector<std::string> t;
    for (std::string w; in >> w;) t.push_back(w);
    size_t i = 0;
    FwRule r;
    if (t.size() < 2 || (t[0] != "out" && t[0] != "in") || (t[1] != "allow" && t[1] != "deny")) {
        err = "a rule starts with out or in, then allow or deny";
        return false;
    }
    FwDir dir = t[0] == "in" ? FW_IN : FW_OUT;
    r.allow = t[1] == "allow";
    i = 2;
    if (i < t.size() && t[i] != "from" && t[i] != "to") {
        if (t[i] == "tcp") r.proto = P_TCP;
        else if (t[i] == "udp") r.proto = P_UDP;
        else if (t[i] == "icmp") r.proto = P_ICMP;
        else if (t[i] != "all") { err = "unknown protocol: " + t[i]; return false; }
        i++;
    }
    bool seen[2] = {false, false};
    while (i < t.size()) {
        int e = t[i] == "from" ? 0 : t[i] == "to" ? 1 : -1;
        if (e < 0 || seen[e]) { err = "expected from or to, once each, at: " + t[i]; return false; }
        seen[e] = true;
        size_t start = ++i;
        if (i < t.size() && t[i] != "port" && t[i] != "from" && t[i] != "to") {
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
        if (i == start) { err = std::string(e ? "to" : "from") + " needs an address or a port"; return false; }
    }
    if (r.ports && r.proto == P_ICMP) { err = "icmp has no ports"; return false; }
    if (r.family != 6) rules4_[dir].push_back(r);
    if (r.family != 4) rules6_[dir].push_back(r);
    count_++;
    return true;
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
    if (by_pub_[f.up][f.proto].empty()) by_pub_[f.up][f.proto].assign(65536, 0);
    if (by_in_[f.proto].empty()) by_in_[f.proto].assign(1024, 0);
    for (unsigned k = 0; k <= span; k++) {
        by_pub_[f.up][f.proto][f.pub_first + k] = static_cast<uint16_t>(fwd.size());
        unsigned in = f.in_first + k;
        by_in_[f.proto][in >> 6] |= 1ull << (in & 63);
    }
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
