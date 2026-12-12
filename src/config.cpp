#include "config.hpp"
#include "telemetry.hpp"

#include <arpa/inet.h>
#include <getopt.h>
#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <string>

#include <rte_ethdev.h>

namespace nr {

static void usage(const char* prog) {
    std::fprintf(stderr,
        "usage: %s [EAL options] -- [--config FILE] [options]\n"
        "  --config FILE           read the settings from FILE, one per line: the name of an option without\n"
        "                          its dashes, then its value, e.g. \"lan-ip 192.168.10.1/24\". A '#' starts\n"
        "                          a comment. Lines named \"eal\" carry EAL options, e.g. \"eal -l 2-6\",\n"
        "                          given to the EAL before those of the command line. Settings apply in\n"
        "                          the order read: an option after --config overrides the file\n"
        "Required, in the file or as options: lan-ip, wan-ip (both A.B.C.D/len) and wan-gw (A.B.C.D)\n"
        "  --lan-port P            LAN side: DPDK port id or device name (default 0)\n"
        "  --wan-port P            WAN side: DPDK port id or device name, e.g. 0000:04:00.1 (default 1)\n"
        "  --lan-vlan VLAN         802.1Q VLAN of the LAN network of --lan-ip (default: untagged frames)\n"
        "  --wan-vlan VLAN         802.1Q VLAN of the WAN side (default: untagged frames)\n"
        "                          VLAN is [OUTER.]ID[:PRIO]: ID 1-4094; PRIO 0-7 is the priority written\n"
        "                          in sent frames (default 0); OUTER.ID is two stacked tags, e.g. 100.832:6\n"
        "  --lan-net VLAN=A.B.C.D/len[,ADDR6/LEN]\n"
        "                          one more network on the LAN port, on its own VLAN, with its own subnet\n"
        "                          and optionally its own IPv6 prefix (may be repeated), e.g. 20=192.168.20.1/24\n"
        "  --outer-tpid 88a8|8100  EtherType of the outer tag of stacked tags (default 88a8)\n"
        "  --lan-mtu BYTES         largest IP packet on the LAN link, 1500 (default) to 9000. Above 1500 the\n"
        "                          LAN port takes jumbo frames and every packet buffer grows to hold one;\n"
        "                          the WAN link stays at 1500\n"
        "  --mbufs N               packet buffers (default 16384, 8192 more per worker, 24576 more when shaping)\n"
        "  --workers N             NAT worker lcores, each with its own NAT table and RX queues (default 4).\n"
        "                          -l must list the main lcore, N more, and one more when shaping\n"
        "  --nat-ip A.B.C.D        public address for NAT (default: the WAN address)\n"
        "  --nat-ports FIRST-LAST  public port range (default 1024-65535)\n"
        "  --filtering apdf|eif    inbound filtering: address-and-port dependent (default)\n"
        "                          or endpoint independent (full cone)\n"
        "  --forward SPEC          publish ports of a LAN host: tcp|udp|both:PUBLIC[-LAST]:HOST[:PORT],\n"
        "                          e.g. tcp:8080:192.168.10.5:80 (may be repeated)\n"
        "  --dmz-host A.B.C.D      LAN host that receives every inbound packet nothing else claims\n"
        "  --portmap on|off|ADDR[/LEN]\n"
        "                          LAN hosts that may ask the router to open a port for them (NAT-PMP and\n"
        "                          PCP, UDP port 5351), as torrent clients do: on = every LAN network, or\n"
        "                          a range of addresses (may be repeated), e.g. 192.168.10.0/24 (default off)\n"
        "  --fw RULE               firewall rule, first match decides (may be repeated):\n"
        "                          out|in allow|deny [tcp|udp|icmp|all] [from ADDR[/LEN] [port N[-M]]]\n"
        "                          [to ADDR[/LEN] [port N[-M]]], e.g. \"out deny tcp to any port 25\"\n"
        "  --udp-timeout S         (default 120)\n"
        "  --tcp-est-timeout S     (default 7440)\n"
        "  --tcp-trans-timeout S   (default 240)\n"
        "  --icmp-timeout S        (default 60)\n"
        "  --max-sessions N        per worker (default 262144)\n"
        "  --shape-up MBIT         shape LAN->WAN traffic; uses one extra lcore\n"
        "  --shape-down MBIT       shape WAN->LAN traffic; uses one extra lcore\n"
        "  --shape-host A.B.C.D    shape only this LAN host (default: all traffic)\n"
        "  --shape-overhead BYTES  per-packet framing overhead (default 24)\n"
        "  --stats-interval S      0 disables periodic statistics (default 10); SIGUSR1 prints them once\n"
        "  --otlp-endpoint URL     push the counters as OpenTelemetry metrics (OTLP over HTTP, JSON) to\n"
        "                          http://HOST[:PORT][/PATH]; HOST is an address or localhost, e.g. a\n"
        "                          Prometheus server: http://127.0.0.1:9090/api/v1/otlp/v1/metrics\n"
        "  --otlp-interval S       seconds between two exports, 1 to 3600 (default 10)\n"
        "  --otlp-attr KEY=VALUE   resource attribute sent with the metrics (may be repeated), e.g.\n"
        "                          service.instance.id=edge-1 (default: the host name)\n"
        "IPv6 (forwarded without translation; enabled by --lan-ip6):\n"
        "  --lan-ip6 ADDR/LEN      router address and prefix on the LAN, e.g. 2001:db8:1::1/64\n"
        "  --wan-gw6 ADDR          IPv6 next hop on the WAN, link-local or inside the WAN prefix\n"
        "  --wan-ip6 ADDR/LEN      router address on the WAN (optional: link-local only without it)\n"
        "  --ip6-firewall on|off   on (default): inbound packets only for flows opened from the LAN\n"
        "  --ra on|off             router advertisements on the LAN (default on)\n"
        "  --ra-interval S         seconds between advertisements (default 200)\n"
        "  --ra-dns ADDR           recursive DNS server announced in the advertisements\n"
        "  --help                  this text\n",
        prog);
}

// A port is given as a DPDK port id or as a device name (0000:04:00.1, net_tap0).
static bool parse_port(const char* s, uint16_t& out) {
    char* end;
    unsigned long v = std::strtoul(s, &end, 10);
    if (*s && !*end) { out = static_cast<uint16_t>(v); return true; }
    return rte_eth_dev_get_port_by_name(s, &out) == 0;
}

static bool parse_ip(const char* s, rte_be32_t& out) {
    in_addr a;
    if (inet_pton(AF_INET, s, &a) != 1) return false;
    out = a.s_addr;
    return true;
}

static bool parse_ip6(const char* s, In6& out) { return inet_pton(AF_INET6, s, out.b) == 1; }

static bool parse_cidr6(const char* s, In6& ip, uint8_t& len) {
    std::string str(s);
    auto slash = str.find('/');
    if (slash == std::string::npos) return false;
    int l = std::atoi(str.c_str() + slash + 1);
    if (l < 1 || l > 126) return false;
    if (!parse_ip6(str.substr(0, slash).c_str(), ip) || ip.multicast() || ip.link_local() || ip.zero()) return false;
    len = static_cast<uint8_t>(l);
    return true;
}

static bool parse_onoff(const char* s, bool& out) {
    std::string v(s);
    if (v != "on" && v != "off") return false;
    out = v == "on";
    return true;
}

static bool parse_u32(const char* s, uint32_t& out) {
    char* end;
    errno = 0;
    unsigned long long v = std::strtoull(s, &end, 10);
    if (*s < '0' || *s > '9' || *end || errno || v > UINT32_MAX) return false;
    out = static_cast<uint32_t>(v);
    return true;
}

static bool parse_mbit(const char* s, uint64_t& bps) {
    char* end;
    double v = std::strtod(s, &end);
    if (end == s || *end || !(v >= 0) || v > 1e6) return false;
    bps = static_cast<uint64_t>(v * 1e6);
    return true;
}

// [OUTER.]ID[:PRIO]
static bool parse_tag(const char* s, Tag& t) {
    unsigned a = 0, b = 0, p = 0;
    int end = 0;
    Tag r;
    if (std::sscanf(s, "%4u.%4u%n", &a, &b, &end) == 2) {
        r.outer = static_cast<uint16_t>(a);
        r.vid = static_cast<uint16_t>(b);
        if (a < 1 || a > 4094) return false;
    } else if (end = 0, std::sscanf(s, "%4u%n", &b, &end) == 1) {
        r.vid = static_cast<uint16_t>(b);
    } else {
        return false;
    }
    if (b < 1 || b > 4094 || s[0] < '0' || s[0] > '9') return false;
    if (s[end] == ':') {
        int e2 = 0;
        if (std::sscanf(s + end + 1, "%1u%n", &p, &e2) != 1 || p > 7 || s[end + 1 + e2]) return false;
        r.prio = static_cast<uint8_t>(p);
    } else if (s[end]) {
        return false;
    }
    t = r;
    return true;
}

static bool parse_cidr(const char* s, rte_be32_t& ip, rte_be32_t& mask) {
    std::string str(s);
    auto slash = str.find('/');
    if (slash == std::string::npos) return false;
    int len = std::atoi(str.c_str() + slash + 1);
    if (len < 1 || len > 30) return false;
    if (!parse_ip(str.substr(0, slash).c_str(), ip)) return false;
    mask = rte_cpu_to_be_32(0xffffffffu << (32 - len));
    return true;
}

enum { LANP = 256, WANP, LANIP, WANIP, GW, NATIP, NATPORTS, FILT, UDPT, TCPE, TCPT, ICMPT,
       MAXS, UP, DOWN, HOST, OVH, STATS, LANIP6, WANIP6, GW6, FW6, RA, RAINT, RADNS, WORKERS, FORWARD, DMZ, FWRULE,
       LANVLAN, WANVLAN, LANNET, TPID, LANMTU, MBUFS, OTLPEP, OTLPINT, OTLPATTR, PORTMAP, CONFIG, HELP };

// The settings. On the command line each is an option; in a configuration
// file each is a line that starts with the same name.
static const option opts[] = {
    {"lan-port", required_argument, nullptr, LANP}, {"wan-port", required_argument, nullptr, WANP},
    {"lan-ip", required_argument, nullptr, LANIP}, {"wan-ip", required_argument, nullptr, WANIP},
    {"wan-gw", required_argument, nullptr, GW}, {"nat-ip", required_argument, nullptr, NATIP},
    {"nat-ports", required_argument, nullptr, NATPORTS}, {"filtering", required_argument, nullptr, FILT},
    {"udp-timeout", required_argument, nullptr, UDPT}, {"tcp-est-timeout", required_argument, nullptr, TCPE},
    {"tcp-trans-timeout", required_argument, nullptr, TCPT}, {"icmp-timeout", required_argument, nullptr, ICMPT},
    {"max-sessions", required_argument, nullptr, MAXS}, {"shape-up", required_argument, nullptr, UP},
    {"shape-down", required_argument, nullptr, DOWN}, {"shape-host", required_argument, nullptr, HOST},
    {"shape-overhead", required_argument, nullptr, OVH}, {"stats-interval", required_argument, nullptr, STATS},
    {"lan-ip6", required_argument, nullptr, LANIP6}, {"wan-ip6", required_argument, nullptr, WANIP6},
    {"wan-gw6", required_argument, nullptr, GW6}, {"ip6-firewall", required_argument, nullptr, FW6},
    {"ra", required_argument, nullptr, RA}, {"ra-interval", required_argument, nullptr, RAINT},
    {"ra-dns", required_argument, nullptr, RADNS}, {"workers", required_argument, nullptr, WORKERS},
    {"forward", required_argument, nullptr, FORWARD}, {"dmz-host", required_argument, nullptr, DMZ},
    {"fw", required_argument, nullptr, FWRULE}, {"lan-vlan", required_argument, nullptr, LANVLAN},
    {"wan-vlan", required_argument, nullptr, WANVLAN}, {"lan-net", required_argument, nullptr, LANNET},
    {"outer-tpid", required_argument, nullptr, TPID}, {"lan-mtu", required_argument, nullptr, LANMTU},
    {"mbufs", required_argument, nullptr, MBUFS}, {"otlp-endpoint", required_argument, nullptr, OTLPEP},
    {"otlp-interval", required_argument, nullptr, OTLPINT}, {"otlp-attr", required_argument, nullptr, OTLPATTR},
    {"portmap", required_argument, nullptr, PORTMAP},
    {"config", required_argument, nullptr, CONFIG},
    {"help", no_argument, nullptr, HELP},
    {nullptr, 0, nullptr, 0}};

// Where a setting was read, for the error messages: a line of a file, or the command line.
struct Origin {
    const char* file = nullptr;
    unsigned line = 0;
};

// Applies one setting. Prints the problem and returns false when the value is not valid.
static bool apply(int id, const char* v, Config& c, const Origin& at) {
    auto bad = [&](const std::string& why = "") {
        const char* name = "?";
        for (const option* o = opts; o->name; o++) if (o->val == id) name = o->name;
        const char* sep = why.empty() ? "" : ": ";
        if (at.file) std::fprintf(stderr, "%s:%u: invalid %s: %s%s%s\n", at.file, at.line, name, v, sep, why.c_str());
        else std::fprintf(stderr, "invalid --%s: %s%s%s\n", name, v, sep, why.c_str());
        return false;
    };
    std::string err;
    switch (id) {
    case LANP: if (!parse_port(v, c.port[LAN])) return bad(); break;
    case WANP: if (!parse_port(v, c.port[WAN])) return bad(); break;
    case LANIP: if (!parse_cidr(v, c.lan[0].ip, c.lan[0].mask)) return bad(); break;
    case WANIP: if (!parse_cidr(v, c.wan.ip, c.wan.mask)) return bad(); break;
    case GW: if (!parse_ip(v, c.wan_gw)) return bad(); break;
    case NATIP: if (!parse_ip(v, c.nat_ip)) return bad(); break;
    case NATPORTS: {
        unsigned a = 0, b = 0;
        if (std::sscanf(v, "%u-%u", &a, &b) != 2 || a < 1 || b > 65535 || a > b) return bad();
        c.nat_port_first = static_cast<uint16_t>(a);
        c.nat_port_last = static_cast<uint16_t>(b);
        break;
    }
    case FILT:
        if (std::string(v) == "eif") c.eif = true;
        else if (std::string(v) == "apdf") c.eif = false;
        else return bad();
        break;
    case UDPT: if (!parse_u32(v, c.udp_timeout_s)) return bad(); break;
    case TCPE: if (!parse_u32(v, c.tcp_est_timeout_s)) return bad(); break;
    case TCPT: if (!parse_u32(v, c.tcp_trans_timeout_s)) return bad(); break;
    case ICMPT: if (!parse_u32(v, c.icmp_timeout_s)) return bad(); break;
    case MAXS: if (!parse_u32(v, c.max_sessions)) return bad(); break;
    case UP: if (!parse_mbit(v, c.shape_bps[WAN])) return bad(); break;
    case DOWN: if (!parse_mbit(v, c.shape_bps[LAN])) return bad(); break;
    case HOST: if (!parse_ip(v, c.shape_host)) return bad(); break;
    case OVH: if (!parse_u32(v, c.shape_overhead)) return bad(); break;
    case STATS: if (!parse_u32(v, c.stats_interval_s)) return bad(); break;
    case LANIP6: if (!parse_cidr6(v, c.lan[0].ip6, c.lan[0].plen6)) return bad(); break;
    case WANIP6: if (!parse_cidr6(v, c.wan.ip6, c.wan.plen6)) return bad(); break;
    case GW6: if (!parse_ip6(v, c.gw6) || c.gw6.multicast()) return bad(); break;
    case FW6: if (!parse_onoff(v, c.fw6)) return bad(); break;
    case RA: if (!parse_onoff(v, c.ra)) return bad(); break;
    case RAINT: {
        uint32_t s;
        if (!parse_u32(v, s) || s < 4 || s > 1800) return bad();
        c.ra_interval_s = s;
        break;
    }
    case RADNS: if (!parse_ip6(v, c.ra_dns)) return bad(); break;
    case WORKERS: {
        uint32_t n;
        if (!parse_u32(v, n) || n < 1 || n > 255) return bad();
        c.workers = n;
        break;
    }
    case FORWARD: if (!parse_forward(v, c.snat, err)) return bad(err); break;
    case DMZ: if (!parse_ip(v, c.snat.dmz) || !c.snat.dmz) return bad(); break;
    case PORTMAP: {  // on, off, or ADDR[/LEN]
        std::string s(v);
        if (s == "on" || s == "off") {
            c.portmap_all = s == "on";
            c.portmap.clear();
            break;
        }
        auto slash = s.find('/');
        uint32_t len = 32;
        Prefix4 r;
        if (!parse_ip(s.substr(0, slash).c_str(), r.ip) ||
            (slash != std::string::npos && (!parse_u32(s.c_str() + slash + 1, len) || len < 1 || len > 32)))
            return bad();
        r.mask = rte_cpu_to_be_32(0xffffffffu << (32 - len));
        r.ip &= r.mask;
        c.portmap_all = false;
        c.portmap.push_back(r);
        break;
    }
    case LANVLAN: if (!parse_tag(v, c.lan[0].tag)) return bad(); break;
    case WANVLAN: if (!parse_tag(v, c.wan.tag)) return bad(); break;
    case LANNET: {  // VLAN=ADDR/LEN[,ADDR6/LEN]
        std::string s(v);
        auto eq = s.find('='), comma = s.find(',');
        if (eq == std::string::npos) return bad();
        if (c.nlan == MAX_LAN) return bad("too many LAN networks");
        Net n;
        if (!parse_tag(s.substr(0, eq).c_str(), n.tag) ||
            !parse_cidr(s.substr(eq + 1, comma == std::string::npos ? comma : comma - eq - 1).c_str(), n.ip, n.mask) ||
            (comma != std::string::npos && !parse_cidr6(s.c_str() + comma + 1, n.ip6, n.plen6)))
            return bad();
        c.lan[c.nlan++] = n;
        break;
    }
    case TPID:
        if (std::string(v) == "88a8") c.outer_tpid = 0x88a8;
        else if (std::string(v) == "8100") c.outer_tpid = 0x8100;
        else return bad();
        break;
    case LANMTU: {
        uint32_t n;
        if (!parse_u32(v, n) || n < WAN_MTU || n > MAX_LAN_MTU) return bad("1500 to 9000");
        c.lan_mtu = n;
        break;
    }
    case MBUFS: {
        uint32_t n;
        if (!parse_u32(v, n) || n < 1024 || n > (1u << 24)) return bad();
        c.mbufs = n;
        break;
    }
    case FWRULE: if (!c.fw.add(v, err)) return bad(err); break;
    case OTLPEP: {
        OtlpEndpoint e;
        if (!otlp_parse_endpoint(v, e, err)) return bad(err);
        c.otlp_endpoint = v;
        break;
    }
    case OTLPINT: {
        uint32_t n;
        if (!parse_u32(v, n) || n < 1 || n > 3600) return bad("1 to 3600");
        c.otlp_interval_s = n;
        break;
    }
    case OTLPATTR: {  // KEY=VALUE
        std::string s(v);
        auto eq = s.find('=');
        if (eq == std::string::npos || eq == 0) return bad("expected KEY=VALUE");
        c.otlp_attrs.emplace_back(s.substr(0, eq), s.substr(eq + 1));
        break;
    }
    default: return false;
    }
    return true;
}

struct Line {
    unsigned no;
    std::string key, value;
};

// Reads a configuration file: one setting per line, its name, then its value
// up to the end of the line. A '#' at the start of a line or after a space
// starts a comment.
static bool read_file(const char* path, std::vector<Line>& out) {
    errno = 0;
    std::ifstream in(path);
    std::string s;
    const char* ws = " \t\r";
    for (unsigned no = 1; std::getline(in, s); no++) {
        for (size_t i = 0; i < s.size(); i++)
            if (s[i] == '#' && (i == 0 || std::strchr(ws, s[i - 1]))) {
                s.resize(i);
                break;
            }
        size_t first = s.find_first_not_of(ws);
        if (first == std::string::npos) continue;
        s = s.substr(first, s.find_last_not_of(ws) - first + 1);
        size_t gap = s.find_first_of(ws);
        out.push_back({no, s.substr(0, gap), gap == std::string::npos ? "" : s.substr(s.find_first_not_of(ws, gap))});
    }
    if (!in.is_open() || in.bad()) {  // bad: a directory, or a read error
        std::fprintf(stderr, "%s: cannot read the configuration file: %s\n", path, errno ? std::strerror(errno) : "read error");
        return false;
    }
    return true;
}

static bool apply_file(const char* path, Config& c) {
    std::vector<Line> lines;
    if (!read_file(path, lines)) return false;
    for (const Line& l : lines) {
        if (l.key == "eal") continue;  // taken by eal_args_from_config before the EAL started
        int id = -1;
        for (const option* o = opts; o->name; o++) if (l.key == o->name) id = o->val;
        if (id < 0 || id == CONFIG || id == HELP) {
            std::fprintf(stderr, "%s:%u: unknown setting: %s\n", path, l.no, l.key.c_str());
            return false;
        }
        if (l.value.empty()) {
            std::fprintf(stderr, "%s:%u: %s needs a value\n", path, l.no, l.key.c_str());
            return false;
        }
        if (!apply(id, l.value.c_str(), c, {path, l.no})) return false;
    }
    return true;
}

bool eal_args_from_config(int argc, char** argv, std::vector<std::string>& out) {
    int first = 1;
    while (first < argc && std::strcmp(argv[first], "--") != 0) first++;
    if (first >= argc) return true;
    // The same option table as parse_args, so that both agree on which
    // argument names a file. Anything wrong with the other options is
    // reported by parse_args, once the EAL runs.
    bool ok = true;
    int o;
    optind = 1;
    opterr = 0;
    while ((o = getopt_long(argc - first, argv + first, "", opts, nullptr)) != -1) {
        if (o != CONFIG || !ok) continue;
        std::vector<Line> lines;
        ok = read_file(optarg, lines);
        for (const Line& l : lines) {
            if (l.key != "eal") continue;
            for (size_t a = 0, e; (a = l.value.find_first_not_of(" \t", a)) != std::string::npos; a = e) {
                e = RTE_MIN(l.value.find_first_of(" \t", a), l.value.size());
                out.push_back(l.value.substr(a, e - a));
            }
        }
    }
    opterr = 1;
    return ok;
}

bool parse_args(int argc, char** argv, Config& c) {
    optind = 1;
    int o;
    while ((o = getopt_long(argc, argv, "", opts, nullptr)) != -1) {
        if (o == CONFIG) {
            if (!apply_file(optarg, c)) return false;
        } else if (o == HELP || o == '?') {
            usage(argv[0]);
            return false;
        } else if (!apply(o, optarg, c, {})) {
            return false;
        }
    }
    if (optind < argc) {
        std::fprintf(stderr, "unexpected argument: %s\n", argv[optind]);
        return false;
    }
    c.v6 = false;
    for (unsigned i = 0; i < c.nlan; i++) c.v6 = c.v6 || c.lan[i].plen6 != 0;
    if (!c.v6 && (c.wan.plen6 || !c.gw6.zero())) {
        std::fprintf(stderr, "--wan-ip6 and --wan-gw6 need an IPv6 prefix on the LAN (--lan-ip6 or --lan-net)\n");
        return false;
    }
    if (c.v6) {
        if (c.gw6.zero()) {
            std::fprintf(stderr, "an IPv6 prefix on the LAN needs --wan-gw6\n");
            return false;
        }
        if (!c.gw6.link_local() && !c.on_link6(WAN, c.gw6)) {
            std::fprintf(stderr, "--wan-gw6 must be link-local or inside the --wan-ip6 prefix\n");
            return false;
        }
    }
    if (!c.lan[0].ip || !c.wan.ip || !c.wan_gw) {
        std::fprintf(stderr, "--lan-ip, --wan-ip and --wan-gw are required\n");
        return false;
    }
    // Every network of the router is a different link with different addresses.
    auto overlap4 = [](const Net& a, const Net& b) { return ((a.ip ^ b.ip) & a.mask & b.mask) == 0; };
    auto overlap6 = [](const Net& a, const Net& b) {
        return a.plen6 && b.plen6 && in6_match(a.ip6, b.ip6, RTE_MIN(a.plen6, b.plen6));
    };
    for (unsigned i = 0; i < c.nlan; i++) {
        if (overlap4(c.lan[i], c.wan) || overlap6(c.lan[i], c.wan)) {
            std::fprintf(stderr, "a LAN network overlaps the WAN subnet or prefix\n");
            return false;
        }
        for (unsigned j = 0; j < i; j++) {
            if (c.lan[i].tag.carries(c.lan[j].tag.vid, c.lan[j].tag.outer)) {
                std::fprintf(stderr, "two LAN networks on the same VLAN%s\n", c.lan[i].tag.vid ? "" : " (untagged)");
                return false;
            }
            if (overlap4(c.lan[i], c.lan[j]) || overlap6(c.lan[i], c.lan[j])) {
                std::fprintf(stderr, "two LAN networks have overlapping subnets or prefixes\n");
                return false;
            }
        }
    }
    if (!c.nat_ip) c.nat_ip = c.wan.ip;
    if (!c.in_subnet(WAN, c.wan_gw)) {
        std::fprintf(stderr, "--wan-gw must be inside the WAN subnet\n");
        return false;
    }
    if (c.port[LAN] == c.port[WAN]) {
        std::fprintf(stderr, "LAN and WAN must be different ports\n");
        return false;
    }
    // A forward or the DMZ host names a host the router reaches on the LAN.
    auto lan_host = [&c](rte_be32_t a) {
        int i = c.lan_of(a);
        return i >= 0 && a != c.lan[i].ip && (a & ~c.lan[i].mask) && (a | c.lan[i].mask) != 0xffffffffu;
    };
    for (const Forward& f : c.snat.fwd)
        if (!lan_host(f.host)) {
            std::fprintf(stderr, "--forward: the host must be a host address of a LAN subnet\n");
            return false;
        }
    if (c.snat.dmz && !lan_host(c.snat.dmz)) {
        std::fprintf(stderr, "--dmz-host must be a host address of a LAN subnet\n");
        return false;
    }
    // Who may ask for port mappings: hosts of the LAN, never a wider range.
    for (const Prefix4& r : c.portmap) {
        int i = c.lan_of(r.ip);
        if (i < 0 || (r.mask & c.lan[i].mask) != c.lan[i].mask) {
            std::fprintf(stderr, "--portmap: the range must be inside a LAN subnet\n");
            return false;
        }
    }
    if (c.portmap_all) {
        c.portmap.clear();
        for (unsigned i = 0; i < c.nlan; i++) c.portmap.push_back({c.lan[i].ip & c.lan[i].mask, c.lan[i].mask});
    }
    if (c.v6 && !c.fw6 && c.fw.has6())
        std::fprintf(stderr, "warning: --ip6-firewall off: the --fw rules do not apply to IPv6\n");
    if (c.max_sessions < 16) c.max_sessions = 16;
    return true;
}

}  // namespace nr
