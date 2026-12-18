// The lease file: its text, and reading and writing it (lease.hpp).
#include "lease.hpp"

#include <arpa/inet.h>
#include <fcntl.h>
#include <unistd.h>

#include <algorithm>
#include <cctype>
#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <map>
#include <sstream>

namespace nr {

namespace {
constexpr uint64_t FOREVER = UINT64_MAX;

std::string hex(const uint8_t* p, size_t n) {
    static const char d[] = "0123456789abcdef";
    std::string s;
    for (size_t i = 0; i < n; i++) {
        s += d[p[i] >> 4];
        s += d[p[i] & 15];
    }
    return s;
}

bool unhex(const std::string& s, uint8_t* out, size_t room, size_t& n) {
    if (s.size() % 2 || s.size() / 2 > room) return false;
    n = s.size() / 2;
    for (size_t i = 0; i < s.size(); i++) {
        const char ch = s[i];
        const int v = ch >= '0' && ch <= '9' ? ch - '0' : ch >= 'a' && ch <= 'f' ? ch - 'a' + 10 : ch >= 'A' && ch <= 'F' ? ch - 'A' + 10 : -1;
        if (v < 0) return false;
        out[i / 2] = static_cast<uint8_t>(i % 2 ? out[i / 2] | v : v << 4);
    }
    return true;
}

std::string mac_text(const rte_ether_addr& a) {
    char b[RTE_ETHER_ADDR_FMT_SIZE];
    rte_ether_format_addr(b, sizeof b, &a);
    for (char* p = b; *p; p++) *p = static_cast<char>(std::tolower(static_cast<unsigned char>(*p)));
    return b;
}

std::string ip4_text(rte_be32_t a) {
    char b[INET_ADDRSTRLEN];
    inet_ntop(AF_INET, &a, b, sizeof b);
    return b;
}

// The moment `end` of the router's clock, in seconds since 1970.
std::string until_text(uint64_t end, uint64_t now_ms, int64_t wall_s) {
    if (end == FOREVER) return "never";
    const int64_t left = end > now_ms ? static_cast<int64_t>((end - now_ms) / 1000) : 0;
    return std::to_string(wall_s + left);
}

bool number(const std::string& s, int64_t& v) {
    if (s.empty() || s.size() > 18) return false;
    for (char ch : s) if (ch < '0' || ch > '9') return false;
    v = std::strtoll(s.c_str(), nullptr, 10);
    return true;
}

// An "until" as written: the seconds from wall_s to it (none or less when it
// is past), or that it never comes. False when it is no time.
struct Until {
    bool never = false;
    int64_t left = 0;
    bool past() const { return !never && left <= 0; }
    uint64_t end(uint64_t now_ms) const { return never ? FOREVER : past() ? now_ms : now_ms + static_cast<uint64_t>(left) * 1000; }
};
bool until_of(const std::string& s, int64_t wall_s, Until& u) {
    u = Until{};
    if (s == "never") { u.never = true; return true; }
    int64_t t;
    if (!number(s, t)) return false;
    u.left = t - wall_s;
    return true;
}

int uplink_named(const Config& c, const std::string& name) {
    for (unsigned u = 0; u < c.nwan; u++)
        if (c.wan[u].name == name) return static_cast<int>(u);
    return -1;
}
}  // namespace

std::string leases_text(const Config& c, const rte_ether_addr* mac, const Leases& l, uint64_t now_ms, int64_t wall_s) {
    std::string s =
        "# dpdk-nat-router: what the provider gave each uplink. The router writes this file whenever a\n"
        "# lease changes and reads it when it starts, to ask for the same address and prefix again.\n"
        "# Times are seconds since 1970. Without this file the router asks from the beginning.\n";
    s += "written " + std::to_string(wall_s) + "\n";
    for (unsigned u = 0; u < c.nwan; u++) {
        const Lease4& a = l.v4[u];
        if (!a.addr) continue;
        s += "dhcp " + c.wan[u].name + " mac " + mac_text(mac[c.wan[u].port]) + " address " + ip4_text(a.addr) + "/" +
             std::to_string(__builtin_popcount(a.mask)) + " gateway " + ip4_text(a.gw) + " server " + ip4_text(a.server);
        // The DNS servers the lease named, for the DHCP server of the LAN networks (dns=uplink).
        for (unsigned k = 0; k < RTE_DIM(a.dns) && a.dns[k]; k++) s += (k ? "," : " dns ") + ip4_text(a.dns[k]);
        // The date stays the last word of the line: scripts read it there.
        s += " lease " + std::to_string(a.lease_s) + " until " + until_text(a.end, now_ms, wall_s) + "\n";
    }
    if (l.v6.plen) {
        const Uplink& u = c.wan[c.up6];
        uint8_t duid[130];
        const unsigned dl = dhcp6_duid(u, mac[u.port], duid);
        char p[INET6_ADDRSTRLEN];
        inet_ntop(AF_INET6, l.v6.prefix.b, p, sizeof p);
        s += "dhcp6 " + u.name + " duid " + hex(duid, dl) + " prefix " + p + "/" + std::to_string(l.v6.plen) + " server " +
             (l.v6.server_len ? hex(l.v6.server_id, l.v6.server_len) : std::string("-")) + " preferred-until " +
             until_text(l.v6.pref_end, now_ms, wall_s) + " valid-until " + until_text(l.v6.valid_end, now_ms, wall_s) + "\n";
    }
    return s;
}

Leases leases_parse(const std::string& text, const Config& c, const rte_ether_addr* mac, uint64_t now_ms, int64_t wall_s,
                    std::vector<std::string>& notes) {
    Leases out;
    std::vector<std::vector<std::string>> lines;
    int64_t written = -1;
    std::istringstream in(text);
    for (std::string line; std::getline(in, line);) {
        if (const auto hash = line.find('#'); hash != std::string::npos) line.resize(hash);
        std::istringstream ws(line);
        std::vector<std::string> w;
        for (std::string x; ws >> x;) w.push_back(x);
        if (w.empty()) continue;
        if (w[0] == "written" && w.size() == 2 && number(w[1], written)) continue;
        lines.push_back(std::move(w));
    }
    if (lines.empty()) return out;
    // How old a lease is cannot be told from a clock that is before the
    // moment the file was written (a machine without a clock of its own,
    // before it has the time from the network): better to ask from the start.
    if (written < 0) {
        notes.push_back("no line says when it was written: not used");
        return out;
    }
    if (wall_s < written) {
        notes.push_back("it was written " + std::to_string(written - wall_s) + " s after what the clock of this machine says now: not used");
        return out;
    }
    for (const auto& w : lines) {
        const bool v6 = w[0] == "dhcp6";
        if ((w[0] != "dhcp" && !v6) || w.size() < 2 || w.size() % 2) {
            notes.push_back("a line that is no lease (" + w[0] + " ...): not used");
            continue;
        }
        const std::string who = std::string(v6 ? "the prefix" : "the lease") + " of uplink " + w[1];
        std::map<std::string, std::string> kv;
        for (size_t i = 2; i + 1 < w.size(); i += 2) kv[w[i]] = w[i + 1];
        const int up = uplink_named(c, w[1]);
        if (up < 0 || (!v6 && !c.wan[up].dhcp) || (v6 && (!c.v6 || static_cast<unsigned>(up) != c.up6 || !c.wan[up].dhcp6))) {
            notes.push_back(who + ": this configuration has no such uplink that asks for one, not used");
            continue;
        }
        const Uplink& u = c.wan[up];
        if (!v6) {
            Lease4 a;
            int64_t lease = 0;
            Until end;
            const std::string addr = kv["address"];
            const auto slash = addr.find('/');
            int64_t len = 0;
            const bool ok = slash != std::string::npos && inet_pton(AF_INET, addr.substr(0, slash).c_str(), &a.addr) == 1 &&
                            number(addr.substr(slash + 1), len) && len >= 1 && len <= 32 &&
                            inet_pton(AF_INET, kv["gateway"].c_str(), &a.gw) == 1 &&
                            inet_pton(AF_INET, kv["server"].c_str(), &a.server) == 1 && number(kv["lease"], lease) &&
                            lease >= 1 && lease <= UINT32_MAX && until_of(kv["until"], wall_s, end) && a.addr && a.gw;
            if (!ok) {
                notes.push_back(who + ": the line cannot be read, not used");
                continue;
            }
            if (kv["mac"] != mac_text(mac[u.port])) {
                notes.push_back(who + ": it was given to the MAC address " + kv["mac"] + ", the port has " + mac_text(mac[u.port]) +
                                " now, not used");
                continue;
            }
            if (end.past()) {
                notes.push_back(who + ": it ran out " + std::to_string(-end.left) + " s ago, not used");
                continue;
            }
            a.mask = rte_cpu_to_be_32(static_cast<uint32_t>(0xffffffffull << (32 - len)));
            a.lease_s = static_cast<uint32_t>(lease);
            // Never more than the lease itself was: a clock that was set back since.
            if (a.lease_s != UINT32_MAX && (end.never || end.left > lease)) end = Until{false, lease};
            a.end = end.end(now_ms);
            // The DNS servers the lease named (a file of before they were kept has none).
            if (const auto it = kv.find("dns"); it != kv.end()) {
                std::istringstream list(it->second);
                unsigned k = 0;
                for (std::string one; k < RTE_DIM(a.dns) && std::getline(list, one, ',');)
                    if (inet_pton(AF_INET, one.c_str(), &a.dns[k]) == 1 && a.dns[k]) k++;
                    else a.dns[k] = 0;
            }
            out.v4[up] = a;
        } else {
            Lease6 a;
            Until pref, valid;
            const std::string pfx = kv["prefix"];
            const auto slash = pfx.find('/');
            int64_t len = 0;
            size_t sl = 0;
            const bool ok = slash != std::string::npos && inet_pton(AF_INET6, pfx.substr(0, slash).c_str(), a.prefix.b) == 1 &&
                            number(pfx.substr(slash + 1), len) && len >= 1 && len <= 64 &&
                            (kv["server"] == "-" || unhex(kv["server"], a.server_id, sizeof a.server_id, sl)) &&
                            until_of(kv["preferred-until"], wall_s, pref) && until_of(kv["valid-until"], wall_s, valid) &&
                            !a.prefix.zero() && !a.prefix.multicast() && !a.prefix.link_local();
            if (!ok) {
                notes.push_back(who + ": the line cannot be read, not used");
                continue;
            }
            uint8_t duid[130];
            const unsigned dl = dhcp6_duid(u, mac[u.port], duid);
            if (kv["duid"] != hex(duid, dl)) {
                notes.push_back(who + ": it was delegated to the client identifier " + kv["duid"] + ", this router is " +
                                hex(duid, dl) + " now, not used");
                continue;
            }
            if (valid.past()) {
                notes.push_back(who + ": it ran out " + std::to_string(-valid.left) + " s ago, not used");
                continue;
            }
            a.plen = static_cast<uint8_t>(len);
            a.server_len = static_cast<uint16_t>(sl);
            a.valid_end = valid.end(now_ms);
            a.pref_end = RTE_MIN(pref.end(now_ms), a.valid_end);
            out.v6 = a;
        }
    }
    return out;
}

std::string dhcpd_text(const Config& c, const DhcpdRows& rows, uint64_t now_ms, int64_t wall_s) {
    std::string s =
        "# dpdk-nat-router: the addresses its DHCP server gave the hosts of the LAN. The router writes this\n"
        "# file whenever a lease changes and reads it when it starts, to know which address is whose.\n"
        "# Times are seconds since 1970; a lease that has run out stays here while nobody else needed its\n"
        "# address. Without this file a router that starts again gives the addresses anew.\n";
    s += "written " + std::to_string(wall_s) + "\n";
    std::vector<const DhcpdRow*> sorted;
    for (const DhcpdRow& r : rows) if (r.net < c.nlan && !r.id.empty()) sorted.push_back(&r);
    std::sort(sorted.begin(), sorted.end(), [](const DhcpdRow* a, const DhcpdRow* b) {
        return a->net != b->net ? a->net < b->net : rte_be_to_cpu_32(a->ip) < rte_be_to_cpu_32(b->ip);
    });
    for (const DhcpdRow* r : sorted) {
        s += "host " + c.lan[r->net].name + " address " + ip4_text(r->ip) + " mac " + mac_text(r->mac) + " id " +
             hex(reinterpret_cast<const uint8_t*>(r->id.data()), r->id.size()) + " until " + until_text(r->end, now_ms, wall_s);
        if (!r->name.empty()) s += " name " + r->name;
        s += "\n";
    }
    return s;
}

DhcpdRows dhcpd_parse(const std::string& text, const Config& c, uint64_t now_ms, int64_t wall_s, std::vector<std::string>& notes) {
    DhcpdRows out;
    std::vector<std::vector<std::string>> lines;
    int64_t written = -1;
    std::istringstream in(text);
    for (std::string line; std::getline(in, line);) {
        if (const auto hash = line.find('#'); hash != std::string::npos) line.resize(hash);
        std::istringstream ws(line);
        std::vector<std::string> w;
        for (std::string x; ws >> x;) w.push_back(x);
        if (w.empty()) continue;
        if (w[0] == "written" && w.size() == 2 && number(w[1], written)) continue;
        lines.push_back(std::move(w));
    }
    if (lines.empty()) return out;
    // As for the leases of the uplinks: a clock that is before the moment
    // the file was written cannot say how old a lease is.
    if (written < 0) {
        notes.push_back("no line says when it was written: not used");
        return out;
    }
    if (wall_s < written) {
        notes.push_back("it was written " + std::to_string(written - wall_s) + " s after what the clock of this machine says now: not used");
        return out;
    }
    unsigned unread = 0, no_server = 0;
    for (const auto& w : lines) {
        if (w[0] != "host" || w.size() < 2 || w.size() % 2) { unread++; continue; }
        std::map<std::string, std::string> kv;
        for (size_t i = 2; i + 1 < w.size(); i += 2) kv[w[i]] = w[i + 1];
        int net = -1;
        for (unsigned i = 0; i < c.nlan; i++) if (c.lan[i].name == w[1]) net = static_cast<int>(i);
        if (net < 0 || !c.dhcp_srv[net].on) { no_server++; continue; }
        DhcpdRow r;
        r.net = static_cast<uint8_t>(net);
        uint8_t id[255];
        size_t idl = 0;
        Until end;
        const bool ok = inet_pton(AF_INET, kv["address"].c_str(), &r.ip) == 1 && c.lan[net].has(r.ip) &&
                        rte_ether_unformat_addr(kv["mac"].c_str(), &r.mac) == 0 && unhex(kv["id"], id, sizeof id, idl) && idl &&
                        until_of(kv["until"], wall_s, end);
        if (!ok) { unread++; continue; }
        r.id.assign(reinterpret_cast<const char*>(id), idl);
        // A name is letters, digits, '-', '.' and '_': anything else was not written by the router.
        const std::string& name = kv["name"];
        bool good = name.size() <= 31;
        for (char ch : name) good = good && (std::isalnum(static_cast<unsigned char>(ch)) || ch == '-' || ch == '.' || ch == '_');
        if (good) r.name = name;
        // Never more than a lease of this network lasts: a clock that was set back since.
        const int64_t most = c.dhcp_srv[net].lease_s;
        if (end.never || end.left > most) end = Until{false, most};
        r.end = end.end(now_ms);
        out.push_back(std::move(r));
    }
    if (unread) notes.push_back(std::to_string(unread) + " line(s) cannot be read: not used");
    if (no_server) notes.push_back(std::to_string(no_server) + " lease(s) of a network that has no DHCP server in this configuration: not used");
    return out;
}

bool leases_read(const std::string& path, std::string& text, bool& missing, size_t most) {
    missing = false;
    text.clear();
    FILE* f = std::fopen(path.c_str(), "re");
    if (!f) {
        missing = errno == ENOENT;
        return false;
    }
    char buf[4096];
    size_t n;
    while ((n = std::fread(buf, 1, sizeof buf, f)) > 0 && text.size() < most) text.append(buf, n);
    const bool ok = !std::ferror(f);
    std::fclose(f);
    return ok;
}

bool leases_write(const std::string& path, const std::string& text, std::string& err) {
    std::string tmp = path + ".tmp.XXXXXX";
    auto fail = [&](const char* what, int fd) {
        err = std::string(what) + ": " + std::strerror(errno);
        if (fd >= 0) {
            close(fd);
            unlink(tmp.c_str());
        }
        return false;
    };
    const int fd = mkostemp(tmp.data(), O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0) return fail(tmp.c_str(), -1);
    for (size_t done = 0; done < text.size();) {
        const ssize_t n = write(fd, text.data() + done, text.size() - done);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) return fail(tmp.c_str(), fd);
        done += static_cast<size_t>(n);
    }
    // On the disk before it takes the place of the old one: after a power
    // cut the file is the old text or the new one, never an empty one.
    if (fsync(fd) != 0) return fail(tmp.c_str(), fd);
    if (close(fd) != 0) {
        fail(tmp.c_str(), -1);
        unlink(tmp.c_str());
        return false;
    }
    if (rename(tmp.c_str(), path.c_str()) != 0) {
        err = path + ": " + std::strerror(errno);
        unlink(tmp.c_str());
        return false;
    }
    return true;
}

}  // namespace nr
