#include "control.hpp"
#include "lease.hpp"
#include <grp.h>

#include <arpa/inet.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

#include <algorithm>
#include <cctype>
#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <sstream>
#include <vector>

namespace nr {

namespace {
const char* HELP =
    "fw list                         the firewall rules, numbered in the order they are judged in\n"
    "fw add RULE                     a rule at the end of the list (the syntax of fw)\n"
    "fw insert N RULE                a rule before rule N\n"
    "fw del N                        rule N away\n"
    "fw flush                        every rule away\n"
    "forward list                    the port forwards\n"
    "forward add tcp|udp|both:PUBLIC[-LAST]:HOST[:PORT][@UPLINK]\n"
    "forward del tcp|udp|both:PUBLIC[-LAST][@UPLINK]\n"
    "dmz show | dmz ADDR[@UPLINK] | dmz off\n"
    "leases                          the leases the DHCP server gave the LAN hosts (lan-dhcp): network, address,\n"
    "                                MAC address, host name, and how long the lease still runs\n"
    "stats                           the statistics, as the router prints them\n"
    "set SETTING VALUE               UDP, TCP or ICMP timeout, shape-up/down MBIT[@UPLINK], portmap on|off|CIDR\n"
    "reservation list | add MAC ADDR [NAME] | del ADDR\n"
    "lease revoke ADDR               forget a DHCP lease on the server\n"
    "save                            save rules, forwards and DMZ to control-state\n"
    "reload                          reread startup settings, ignoring the saved snapshot\n";

std::string fail(const std::string& why) { return "error: " + why + "\n"; }

std::string ip4(rte_be32_t a) {
    char b[INET_ADDRSTRLEN];
    inet_ntop(AF_INET, &a, b, sizeof b);
    return b;
}

// "VALUE@UPLINK": the uplink a forward or the DMZ host is on; without a name, the first.
bool split_uplink(const Config& c, std::string& v, unsigned& up, std::string& err) {
    up = 0;
    const auto at = v.rfind('@');
    if (at == std::string::npos) return true;
    const std::string name = v.substr(at + 1);
    v.resize(at);
    for (unsigned u = 0; u < c.nwan; u++)
        if (c.wan[u].name == name) {
            up = u;
            return true;
        }
    err = "unknown uplink " + name;
    return false;
}

std::string on_uplink(const Config& c, unsigned up) { return c.nwan > 1 ? "@" + c.wan[up].name : std::string(); }

std::string forward_text(const Config& c, const Forward& f) {
    std::string out = std::string(f.proto == P_TCP ? "tcp:" : "udp:") + std::to_string(f.pub_first);
    if (f.pub_last != f.pub_first) out += "-" + std::to_string(f.pub_last);
    return out + ":" + ip4(f.host) + ":" + std::to_string(f.in_first) + on_uplink(c, f.up);
}

// Avoid copying addresses and prefixes being updated by the provider clients.
void copy_networks(const Config& c, Config& next) {
    next.nlan = c.nlan;
    next.nwan = c.nwan;
    for (unsigned i = 0; i < c.nlan; i++) {
        next.lan[i].name = c.lan[i].name;
        next.lan[i].ip = c.lan[i].ip;
        next.lan[i].mask = c.lan[i].mask;
        next.dhcp_srv[i] = c.dhcp_srv[i];
    }
    for (unsigned i = 0; i < c.nwan; i++) {
        next.wan[i].name = c.wan[i].name;
        next.wan[i].set = c.wan[i].set;
        next.wan[i].dhcp = c.wan[i].dhcp;
        for (unsigned s = 0; s < 2; s++) next.wan[i].shape_bps[s] = c.wan[i].shape_bps[s];
    }
    static_cast<Timeouts&>(next) = c;
    next.portmap = c.portmap;
    next.portmap_all = c.portmap_all;
}

bool parse_ports(const std::string& s, uint16_t& lo, uint16_t& hi) {
    char* end = nullptr;
    const unsigned long a = std::strtoul(s.c_str(), &end, 10);
    unsigned long b = a;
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
}  // namespace

std::string control_exec(Shared& sh, const std::string& line, const ControlHooks& hooks, bool* changed) {
    const Config& c = sh.cfg;
    if (changed) *changed = false;
    if (line.find('\0') != std::string::npos) return fail("invalid command");
    std::vector<std::string> w;
    std::istringstream in(line);
    for (std::string t; in >> t;) w.push_back(t);
    if (w.empty()) return fail("no command (try: help)");
    // The words from the n-th on, as one text.
    auto rest = [&w](size_t n) {
        std::string s;
        for (size_t i = n; i < w.size(); i++) s += (s.empty() ? "" : " ") + w[i];
        return s;
    };
    // The set in use, copied: the command changes the copy, which then takes the place of the original.
    auto commit = [&](RuleSet& next, const std::string& note = std::string()) {
        std::string err;
        if (!check_static(c, next.snat, err)) return fail(err);
        if (!hooks.apply || !hooks.apply(next)) return fail("the workers did not take the change: nothing was changed");
        if (!next.error.empty()) return fail(next.error);
        if (changed) *changed = true;
        return note + "ok\n";
    };

    if (w[0] == "help") return std::string(HELP) + "ok\n";
    if (w[0] == "stats" && w.size() == 1) return (hooks.stats ? hooks.stats() : std::string()) + "ok\n";

    if (w[0] == "save" && w.size() == 1) {
        if (c.control_state.empty()) return fail("configure control-state first");
        std::string text = "natrouter-policy 1\n", err;
        for (const auto& it : c.fw.list()) text += "fw " + it.text + "\n";
        for (const auto& f : c.snat.fwd) text += "forward " + forward_text(c, f) + "\n";
        if (c.snat.dmz) text += "dmz-host " + ip4(c.snat.dmz) + on_uplink(c, c.snat.dmz_up) + "\n";
        text += "end\n";
        Config check;
        copy_networks(c, check);
        if (text.size() > POLICY_MAX || !restore_policy(check, text, err)) return fail("cannot serialize policy");
        if (!leases_write(c.control_state, text, err)) return fail(err);
        return "ok\n";
    }

    if (w[0] == "reservation" && w.size() == 2 && w[1] == "list") {
        std::string out;
        for (unsigned i = 0; i < c.nlan; i++)
            for (const auto& h : c.dhcp_srv[i].hosts) {
                char mac[RTE_ETHER_ADDR_FMT_SIZE];
                rte_ether_format_addr(mac, sizeof mac, &h.mac);
                out += c.lan[i].name + " " + mac + " " + ip4(h.ip) + (h.name.empty() ? "" : " " + h.name) + "\n";
            }
        return out + "ok\n";
    }
    if (w[0] == "lease" && w.size() == 3 && w[1] == "revoke") {
        RuleSet next;
        next.policy = false;
        if (inet_pton(AF_INET, w[2].c_str(), &next.revoke) != 1 || !next.revoke) return fail("lease revoke ADDR");
        return commit(next);
    }
    if (w[0] == "set" || w[0] == "reservation" || w[0] == "reload") {
        Config candidate;
        RuleSet next;
        next.settings = &candidate;
        next.policy = w[0] == "reload";
        std::string err;
        if (next.policy) {
            if (w.size() != 1 || !hooks.reload || !hooks.reload(candidate))
                return fail("configuration invalid or change requires restart (see router log)");
            if (candidate.nwan != c.nwan || candidate.nlan != c.nlan) return fail("network change requires restart");
            next.fw = std::move(candidate.fw);
            next.snat = std::move(candidate.snat);
        } else {
            copy_networks(c, candidate);
            if (w[0] == "set") {
                if (w.size() != 3) return fail("set SETTING VALUE");
                if (!live_setting(candidate, w[1], w[2], err)) return fail(err);
            } else {
                if (w.size() >= 4 && w[1] == "add") {
                    if (!parse_dhcp_host(rest(2).c_str(), candidate, err)) return fail(err);
                } else if (w.size() == 3 && w[1] == "del") {
                    rte_be32_t ip;
                    if (inet_pton(AF_INET, w[2].c_str(), &ip) != 1 || c.lan_of(ip) < 0) return fail("expected a LAN address");
                    auto& hosts = candidate.dhcp_srv[c.lan_of(ip)].hosts;
                    auto it = std::find_if(hosts.begin(), hosts.end(), [ip](const auto& h) { return h.ip == ip; });
                    if (it == hosts.end()) return fail("no such reservation");
                    hosts.erase(it);
                } else return fail("reservation list | add MAC ADDR [NAME] | del ADDR");
                if (!check_dhcp_servers(candidate, err)) return fail(err);
            }
        }
        for (unsigned u = 0; u < c.nwan; u++) {
            if (c.wan[u].name != candidate.wan[u].name) return fail("changing uplinks requires restart");
            for (unsigned s = 0; s < 2; s++)
                if (!!candidate.wan[u].shape_bps[s] != !!c.wan[u].shape_bps[s])
                    return fail("starting or stopping a shaper requires restart");
        }
        return commit(next);
    }

    if (w[0] == "leases" && w.size() == 1) {
        if (!c.dhcpd) return fail("no LAN network has a DHCP server (lan-dhcp)");
        // What worker 0 last copied for the main lcore: a second or two old at most.
        rte_spinlock_lock(&sh.status_lock);
        const std::shared_ptr<const DhcpdRows> rows = sh.dhcpd_rows;
        rte_spinlock_unlock(&sh.status_lock);
        std::vector<const DhcpdRow*> sorted;
        if (rows) for (const DhcpdRow& r : *rows) sorted.push_back(&r);
        std::sort(sorted.begin(), sorted.end(), [](const DhcpdRow* a, const DhcpdRow* b) {
            return a->net != b->net ? a->net < b->net : rte_be_to_cpu_32(a->ip) < rte_be_to_cpu_32(b->ip);
        });
        const uint64_t now = hooks.clock ? hooks.clock() : clock_ms();
        std::string out;
        for (const DhcpdRow* r : sorted) {
            char mac[RTE_ETHER_ADDR_FMT_SIZE];
            rte_ether_format_addr(mac, sizeof mac, &r->mac);
            for (char* p = mac; *p; p++) *p = static_cast<char>(std::tolower(static_cast<unsigned char>(*p)));
            out += c.lan[r->net].name + "  " + ip4(r->ip) + "  " + mac + "  " + (r->name.empty() ? "-" : r->name) + "  ";
            if (r->end > now) out += std::to_string((r->end - now) / 1000) + " s left";
            else out += "ran out " + std::to_string((now - r->end) / 1000) + " s ago";
            out += r->fixed ? "  (lan-dhcp-host)\n" : "\n";
        }
        return out + "ok\n";
    }

    if (w[0] == "fw" && w.size() >= 2) {
        if (w[1] == "list" && w.size() == 2) {
            std::string out;
            size_t n = 0;
            for (const Firewall::Item& it : c.fw.list()) out += std::to_string(++n) + "  " + it.text + "\n";
            return out + "ok\n";
        }
        RuleSet next{c.fw, c.snat};
        const FwNames names = c.names();
        std::string err;
        if ((w[1] == "add" && w.size() > 2) || (w[1] == "insert" && w.size() > 3)) {
            size_t before = 0;
            if (w[1] == "insert") {
                char* end = nullptr;
                before = std::strtoul(w[2].c_str(), &end, 10);
                if (*end || before < 1) return fail("insert needs the number of the rule the new one goes before");
            }
            if (!next.fw.add(rest(w[1] == "insert" ? 3 : 2).c_str(), err, &names, before)) return fail(err);
            c.fold_rule_nets(next.fw);
            const bool lan = next.fw.list()[before ? before - 1 : next.fw.count() - 1].dir == FW_LAN;
            return commit(next, lan && !c.lan_routing
                                    ? "note: lan-routing is off, the LAN networks do not reach each other: this rule has nothing to judge\n"
                                    : "");
        }
        if (w[1] == "del" && w.size() == 3) {
            char* end = nullptr;
            const size_t no = std::strtoul(w[2].c_str(), &end, 10);
            if (*end || !next.fw.del(no)) return fail("there is no rule " + w[2]);
            return commit(next);
        }
        if (w[1] == "flush" && w.size() == 2) {
            next.fw.clear();
            return commit(next);
        }
        return fail("fw list | fw add RULE | fw insert N RULE | fw del N | fw flush");
    }

    if (w[0] == "forward" && w.size() >= 2) {
        if (w[1] == "list" && w.size() == 2) {
            std::string out;
            for (const Forward& f : c.snat.fwd) out += forward_text(c, f) + "\n";
            return out + "ok\n";
        }
        if ((w[1] != "add" && w[1] != "del") || w.size() != 3) return fail("forward list | forward add SPEC[@UPLINK] | forward del PROTO:PUBLIC[-LAST][@UPLINK]");
        RuleSet next{c.fw, c.snat};
        std::string spec = w[2], err;
        unsigned up;
        if (!split_uplink(c, spec, up, err)) return fail(err);
        if (w[1] == "add") {
            if (!parse_forward(spec.c_str(), next.snat, err, up)) return fail(err);
            // A dynamic mapping that holds one of these public ports ends, with its sessions (Nat::sync_reserved).
            return commit(next);
        }
        const auto colon = spec.find(':');
        const std::string proto = spec.substr(0, colon);
        uint16_t lo, hi;
        if (colon == std::string::npos || (proto != "tcp" && proto != "udp" && proto != "both") ||
            !parse_ports(spec.substr(colon + 1), lo, hi))
            return fail("expected tcp|udp|both:PUBLIC[-LAST]");
        for (Proto p : {P_TCP, P_UDP})
            if ((proto == "both" || proto == (p == P_TCP ? "tcp" : "udp")) && !next.snat.del(p, up, lo, hi))
                return fail(std::string("there is no ") + (p == P_TCP ? "tcp" : "udp") + " forward of exactly these public ports");
        return commit(next);
    }

    if (w[0] == "dmz" && w.size() == 2) {
        if (w[1] == "show")
            return (c.snat.dmz ? "dmz " + ip4(c.snat.dmz) + on_uplink(c, c.snat.dmz_up) : std::string("dmz off")) + "\nok\n";
        RuleSet next{c.fw, c.snat};
        if (w[1] == "off") {
            next.snat.dmz = 0;
            next.snat.dmz_up = 0;
            return commit(next);
        }
        std::string host = w[1], err;
        unsigned up;
        in_addr a;
        if (!split_uplink(c, host, up, err)) return fail(err);
        if (inet_pton(AF_INET, host.c_str(), &a) != 1 || !a.s_addr) return fail("dmz ADDR[@UPLINK] | dmz off | dmz show");
        next.snat.dmz = a.s_addr;
        next.snat.dmz_up = static_cast<uint8_t>(up);
        return commit(next);
    }
    return fail("unknown command (try: help)");
}

bool Control::open(const std::string& path, std::string& err, const std::string& group) {
    gid_t gid = 0;
    if (!group.empty()) {
        auto* entry = getgrnam(group.c_str());
        if (!entry) { err = "unknown control-group " + group; return false; }
        gid = entry->gr_gid;
    }
    sockaddr_un sa{};
    sa.sun_family = AF_UNIX;
    if (path.empty() || path.size() >= sizeof sa.sun_path) { err = "the path is empty or too long"; return false; }
    std::memcpy(sa.sun_path, path.c_str(), path.size());
    // A socket that is there already: a router that listens on it is left
    // alone, the leftover of one that died is removed.
    if (int probe = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0); probe >= 0) {
        const bool alive = connect(probe, reinterpret_cast<const sockaddr*>(&sa), sizeof sa) == 0;
        ::close(probe);
        if (alive) { err = "another process answers on it"; return false; }
    }
    struct stat st;
    if (lstat(path.c_str(), &st) == 0) {
        if (!S_ISSOCK(st.st_mode)) { err = "something that is not a socket is in its place"; return false; }
        unlink(path.c_str());
    }
    const int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
    if (fd < 0) { err = std::strerror(errno); return false; }
    // Bind privately before granting the selected group access.
    const mode_t old = umask(0177);
    const int rc = bind(fd, reinterpret_cast<const sockaddr*>(&sa), sizeof sa);
    const int bind_errno = errno;
    umask(old);
    if (rc != 0 || (!group.empty() && (chown(path.c_str(), static_cast<uid_t>(-1), gid) != 0 ||
                                        chmod(path.c_str(), 0660) != 0)) || listen(fd, 8) != 0) {
        err = std::strerror(rc != 0 ? bind_errno : errno);
        ::close(fd);
        if (rc == 0) unlink(path.c_str());
        return false;
    }
    fd_ = fd;
    path_ = path;
    return true;
}

void Control::close() {
    if (fd_ < 0) return;
    ::close(fd_);
    unlink(path_.c_str());
    fd_ = -1;
}

void Control::serve(Shared& sh, const ControlHooks& hooks, int wait_ms) {
    pollfd lp{fd_, POLLIN, 0};
    if (fd_ < 0 || poll(&lp, 1, wait_ms) <= 0) return;
    for (int served = 0; served < 4; served++) {
        const int cl = accept4(fd_, nullptr, nullptr, SOCK_CLOEXEC | SOCK_NONBLOCK);
        if (cl < 0) return;
        // The command: one line, within a quarter of a second. The main loop has other things to do.
        std::string line;
        char buf[1024];
        const uint64_t deadline = clock_ms() + 250;
        while (line.find('\n') == std::string::npos && line.size() < 4096) {
            const auto now = clock_ms();
            if (now >= deadline) break;
            pollfd cp{cl, POLLIN, 0};
            if (poll(&cp, 1, static_cast<int>(deadline - now)) <= 0) break;
            const ssize_t n = read(cl, buf, sizeof buf);
            if (n <= 0) break;
            line.append(buf, static_cast<size_t>(n));
        }
        const auto nl = line.find('\n');
        const bool complete = nl < 4096;  // includes the newline, rejects npos
        if (complete) line.resize(nl);
        bool changed = false;
        const std::string reply = !complete ? fail("expected one line of at most 4096 bytes") :
                                  line.empty() ? fail("no command came") : control_exec(sh, line, hooks, &changed);
        if (changed) std::printf("control: %s\n", line.c_str());
        for (size_t off = 0, tries = 0; off < reply.size() && tries < 20;) {
            const ssize_t n = send(cl, reply.data() + off, reply.size() - off, MSG_NOSIGNAL);
            if (n > 0) { off += static_cast<size_t>(n); continue; }
            if (n < 0 && errno != EAGAIN && errno != EINTR) break;
            pollfd cp{cl, POLLOUT, 0};  // a client that does not read is given up on after a second
            poll(&cp, 1, 50);
            tries++;
        }
        ::close(cl);
    }
}

bool control_request(const std::string& path, const std::string& line, std::string& reply, std::string& err) {
    sockaddr_un sa{};
    sa.sun_family = AF_UNIX;
    if (path.empty() || path.size() >= sizeof sa.sun_path) { err = "the path is empty or too long"; return false; }
    std::memcpy(sa.sun_path, path.c_str(), path.size());
    const int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) { err = std::strerror(errno); return false; }
    if (connect(fd, reinterpret_cast<const sockaddr*>(&sa), sizeof sa) != 0) {
        err = std::strerror(errno);
        ::close(fd);
        return false;
    }
    const std::string out = line + "\n";
    bool ok = send(fd, out.data(), out.size(), MSG_NOSIGNAL) == static_cast<ssize_t>(out.size());
    reply.clear();
    char buf[4096];
    pollfd p{fd, POLLIN, 0};
    while (ok && poll(&p, 1, 5000) > 0) {  // the router answers within the time it gives its workers, 2 s
        const ssize_t n = read(fd, buf, sizeof buf);
        if (n <= 0) break;
        reply.append(buf, static_cast<size_t>(n));
    }
    ::close(fd);
    if (!ok || reply.empty()) { err = "no answer"; return false; }
    return true;
}

int control_client(int argc, char** argv) {
    std::string path = CONTROL_DEFAULT_PATH, line;
    int i = 0;
    if (i + 1 < argc && !std::strcmp(argv[i], "-s")) {
        path = argv[i + 1];
        i += 2;
    }
    for (; i < argc; i++) line += (line.empty() ? "" : " ") + std::string(argv[i]);
    if (line.empty()) {
        std::fprintf(stderr, "usage: natrouter ctl [-s SOCKET] COMMAND...   (natrouter ctl help; the socket is the router's "
                             "control-socket, %s when not given)\n", CONTROL_DEFAULT_PATH);
        return 2;
    }
    std::string reply, err;
    if (!control_request(path, line, reply, err)) {
        std::fprintf(stderr, "natrouter ctl: %s: %s\n", path.c_str(), err.c_str());
        return 2;
    }
    // The verdict is the last line; what comes before it is the answer proper.
    const size_t end = reply.find_last_not_of('\n');
    const size_t start = end == std::string::npos ? std::string::npos : reply.rfind('\n', end);
    const std::string last = end == std::string::npos ? "" : reply.substr(start == std::string::npos ? 0 : start + 1, end - (start == std::string::npos ? 0 : start + 1) + 1);
    const std::string body = start == std::string::npos ? "" : reply.substr(0, start + 1);
    std::fputs(body.c_str(), stdout);
    if (last == "ok") return 0;
    std::fprintf(stderr, "%s\n", last.c_str());
    return 1;
}

}  // namespace nr
