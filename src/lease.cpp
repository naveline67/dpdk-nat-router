// The lease file: its text, and reading and writing it (lease.hpp).
#include "lease.hpp"

#include <arpa/inet.h>
#include <fcntl.h>
#include <unistd.h>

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
             std::to_string(__builtin_popcount(a.mask)) + " gateway " + ip4_text(a.gw) + " server " + ip4_text(a.server) +
             " lease " + std::to_string(a.lease_s) + " until " + until_text(a.end, now_ms, wall_s) + "\n";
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

bool leases_read(const std::string& path, std::string& text, bool& missing) {
    missing = false;
    text.clear();
    FILE* f = std::fopen(path.c_str(), "re");
    if (!f) {
        missing = errno == ENOENT;
        return false;
    }
    char buf[4096];
    size_t n;
    while ((n = std::fread(buf, 1, sizeof buf, f)) > 0 && text.size() < 65536) text.append(buf, n);
    const bool ok = !std::ferror(f);
    std::fclose(f);
    return ok;
}

bool leases_write(const std::string& path, const std::string& text, std::string& err) {
    const std::string tmp = path + ".tmp";
    auto fail = [&](const char* what, int fd) {
        err = std::string(what) + ": " + std::strerror(errno);
        if (fd >= 0) {
            close(fd);
            unlink(tmp.c_str());
        }
        return false;
    };
    const int fd = open(tmp.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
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
    if (close(fd) != 0) return fail(tmp.c_str(), -1);
    if (rename(tmp.c_str(), path.c_str()) != 0) {
        err = path + ": " + std::strerror(errno);
        unlink(tmp.c_str());
        return false;
    }
    return true;
}

}  // namespace nr
