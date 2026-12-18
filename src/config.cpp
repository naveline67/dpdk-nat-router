#include "config.hpp"
#include "idle.hpp"
#include "telemetry.hpp"

#include <algorithm>
#include <arpa/inet.h>
#include <getopt.h>
#include <cctype>
#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <strings.h>
#include <fstream>
#include <sstream>
#include <cmath>
#include <string>
#include <utility>
#include <vector>

#include <sys/stat.h>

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
        "Required, in the file or as options: lan-ip (A.B.C.D/len) and one uplink: wan-ip (A.B.C.D/len) and\n"
        "wan-gw (A.B.C.D), or an uplink line\n"
        "  --lan-port P            LAN side: DPDK port id or device name (default 0)\n"
        "  --wan-port P            WAN side: DPDK port id or device name, e.g. 0000:04:00.1 (default 1)\n"
        "                          The wan-* settings, nat-ip and shape-up/down describe the uplink named \"wan\"\n"
        "  --uplink \"NAME KEY=VALUE ...\"\n"
        "                          an uplink (a way out to the Internet), up to 4; may be repeated, and a\n"
        "                          second line for one name changes its keys. Keys:\n"
        "                            port=P ip=A.B.C.D/len gw=A.B.C.D   required (port: id or device name);\n"
        "                                         ip=dhcp instead of both: address and gateway from the provider\n"
        "                            mac=AA:BB:CC:DD:EE:FF  MAC address the port takes instead of the card's own\n"
        "                            opt=CODE=VALUE opt6=CODE=VALUE  options the DHCP / DHCPv6 client sends (see\n"
        "                                         --wan-dhcp-option); dhcp-prio=N nd-prio=N (see --wan-dhcp-prio);\n"
        "                                         dhcp-release=on (see --wan-dhcp-release)\n"
        "                            dhcp6=on pd-hint=LEN gw6=auto   IPv6 from the provider (see --wan-dhcp6)\n"
        "                            vlan=VLAN nat=A.B.C.D               tag of the link, public address for NAT\n"
        "                            priority=N   1-255, default 1: among the uplinks found alive, those\n"
        "                                         with the lowest number carry the traffic\n"
        "                            weight=N     1-1000, default 1: share of the LAN hosts among the\n"
        "                                         uplinks of one priority\n"
        "                            probe=A.B.C.D  address pinged through the uplink once per second; the\n"
        "                                         uplink is alive while it answers (default: link and gateway)\n"
        "                            up=MBIT down=MBIT   shape what leaves and what comes in by this uplink\n"
        "                            ip6=ADDR/LEN gw6=ADDR   IPv6, on one uplink only\n"
        "                          e.g. \"fibre port=0000:04:00.1 ip=203.0.113.2/24 gw=203.0.113.1 weight=3\"\n"
        "  --uplink-rule \"ADDR[/LEN] NAME [only]\"\n"
        "                          LAN hosts tied to an uplink while it is alive (may be repeated, first match\n"
        "                          decides); with \"only\" they are cut off when it is not, e.g.\n"
        "                          \"192.168.20.0/24 cable\"\n"
        "  --failback keep|move    when a better uplink is alive again: keep (default) leaves the existing\n"
        "                          mappings where they are, only new ones use it; move takes them back at\n"
        "                          once, which ends their connections\n"
        "Addresses from the provider, for the uplink named \"wan\" (an --uplink line has a key for each):\n"
        "  --wan-ip dhcp           IPv4 address, subnet and gateway by DHCP, instead of --wan-ip ADDR and --wan-gw\n"
        "  --wan-mac AA:BB:CC:DD:EE:FF\n"
        "                          MAC address the WAN port takes instead of the card's own, e.g. the one of the\n"
        "                          provider's box. The DHCP client identifier and the DHCPv6 DUID follow it\n"
        "  --wan-dhcp-option CODE=VALUE\n"
        "                          an option the DHCP client sends in every message (may be repeated). VALUE is\n"
        "                          str:TEXT or hex:BYTES (colons allowed), or several of them joined by commas,\n"
        "                          e.g. 60=str:sagem or 77=hex:2b,str:FSVDSL_livebox.Internet.softathome.Livebox7\n"
        "                          file:PATH takes the value from the first line of a file, written the same way:\n"
        "                          the place for a value that is a credential (the authentication option, 90\n"
        "                          here and 11 in DHCPv6), which a command line shows to every user of the machine\n"
        "                          An option the client sends by itself (55, 61) is replaced by the one given\n"
        "  --wan-dhcp6 on|off      ask the provider for an IPv6 prefix (DHCPv6 prefix delegation); the LAN\n"
        "                          networks whose IPv6 is \"pd\" get a /64 of it each (default off)\n"
        "  --wan-dhcp6-option CODE=VALUE\n"
        "                          the same for the DHCPv6 client, e.g. 16=hex:0000040e0005736167656d. The\n"
        "                          client identifier (option 1) is the DUID of the MAC address unless given\n"
        "  --wan-pd-hint LEN       length of the prefix asked for, 48 to 64, or 0 to name none (default 56)\n"
        "  --wan-dhcp-prio N       802.1p priority, 0 to 7, of the DHCP and DHCPv6 messages the router sends,\n"
        "                          whatever the priority of the WAN VLAN tag (default: the one of the tag).\n"
        "                          Needs --wan-vlan: the priority is carried by the tag\n"
        "  --wan-nd-prio N         the same for its ARP and neighbour discovery messages on the WAN\n"
        "  --wan-dhcp-release on|off\n"
        "                          when the router stops, give the address and the prefix back to the provider\n"
        "                          (DHCPRELEASE, DHCPv6 RELEASE) instead of keeping them for the next start\n"
        "                          (default off)\n"
        "  --lease-file PATH       keep the leases of the uplinks in this file from one run to the next: the\n"
        "                          router then asks for the same address and prefix again when it starts, and\n"
        "                          uses them for what is left of them when the provider does not answer\n"
        "The DHCP server for the hosts of a LAN network (off unless asked for):\n"
        "  --lan-dhcp \"NET [KEY=VALUE ...]\"\n"
        "                          give the hosts of LAN network NET their addresses by DHCP. NET is the name\n"
        "                          of the network: \"lan\" for the one of --lan-ip, else as --lan-net says. May\n"
        "                          be repeated; a second line for one network changes its keys, and\n"
        "                          \"NET off\" turns its server off again. Keys:\n"
        "                            range=FIRST-LAST  the addresses given out (default: the upper half of\n"
        "                                         the subnet, 192.168.10.128-192.168.10.254 for a /24)\n"
        "                            lease=TIME   how long a lease lasts: seconds, or with m, h or d, 60 s to\n"
        "                                         365 d (default 12h)\n"
        "                            dns=A[,B...] the DNS servers the hosts are told (four at most); dns=uplink:\n"
        "                                         those the provider named in the DHCP lease of the uplink (the\n"
        "                                         default when an uplink takes its address by DHCP); dns=none\n"
        "                            router=A[,B] the gateways the hosts are told (default: the router's own\n"
        "                                         address on the network, or its addresses when the subnet\n"
        "                                         is on several ports); router=none\n"
        "                            domain=NAME  the domain name of the network (option 15)\n"
        "                            opt=CODE=VALUE  one more option, sent as given (may be repeated). VALUE as\n"
        "                                         in --wan-dhcp-option, and ip:A.B.C.D for an address, e.g.\n"
        "                                         opt=42=ip:192.168.10.5 (NTP) or opt=26=hex:05dc (MTU 1500)\n"
        "                            probe=MS     before an address is offered to a host that never had it,\n"
        "                                         ask by ARP whether someone uses it and wait that long,\n"
        "                                         0 to 3000 ms (default 500; 0 = do not ask)\n"
        "                            authoritative=on|off  on (default): a host that asks for an address\n"
        "                                         this server cannot confirm is refused at once and asks\n"
        "                                         anew; off: it gets no answer, for a network that has\n"
        "                                         another DHCP server too\n"
        "                          e.g. \"lan range=192.168.10.100-192.168.10.199 lease=24h dns=9.9.9.9,1.1.1.1\"\n"
        "  --lan-dhcp-host \"MAC ADDR [NAME]\"\n"
        "                          the host with this MAC address always gets this address, inside or outside\n"
        "                          the range (may be repeated), e.g. \"aa:bb:cc:dd:ee:ff 192.168.10.5 printer\"\n"
        "  --lan-dhcp-leases PATH  keep the leases given to the hosts in this file from one run to the next,\n"
        "                          so that a router that starts again knows which address is whose\n"
        "  --lan-vlan VLAN         802.1Q VLAN of the LAN network of --lan-ip (default: untagged frames)\n"
        "  --wan-vlan VLAN         802.1Q VLAN of the WAN side (default: untagged frames)\n"
        "                          VLAN is [OUTER.]ID[:PRIO]: ID 1-4094; PRIO 0-7 is the priority written\n"
        "                          in sent frames (default 0), or \"dscp\": the priority of each frame is\n"
        "                          the class of its packet (the three high bits of its DSCP field), e.g.\n"
        "                          832:dscp; OUTER.ID is two stacked tags, e.g. 100.832:6\n"
        "  --lan-net \"VLAN=A.B.C.D/len[,ADDR6/LEN] [port=P] [name=NAME]\"\n"
        "                          one more LAN network, with its own subnet and optionally its own IPv6\n"
        "                          prefix (may be repeated): on its own VLAN of the LAN port, e.g.\n"
        "                          20=192.168.20.1/24, or on another port, where VLAN may be \"untagged\",\n"
        "                          e.g. \"untagged=192.168.30.1/24 port=0000:04:00.3\". NAME is what firewall\n"
        "                          rules call it (default: vlan20 for VLAN 20, else lan2, lan3, ... by its\n"
        "                          place; the network of --lan-ip is \"lan\")\n"
        "  --lan-routing on|off    forward packets between the LAN networks (default off: they do not reach\n"
        "                          each other). The \"lan\" firewall rules judge each new flow; without a\n"
        "                          matching rule it is accepted\n"
        "  --outer-tpid 88a8|8100  EtherType of the outer tag of stacked tags (default 88a8)\n"
        "  --vlan-strip auto|on|off  the tag of received frames removed by the NIC instead of the router.\n"
        "                          auto (default): on a port whose frames leave untagged on the other side,\n"
        "                          where it is a gain; on: on every port that has a VLAN; off: never\n"
        "  --lan-mtu BYTES         largest IP packet on the LAN link, 1500 (default) to 9000. Above 1500 the\n"
        "                          LAN port takes jumbo frames and every packet buffer grows to hold one;\n"
        "                          the WAN link stays at 1500\n"
        "  --mbufs N               packet buffers (default 16384, 4096 more per worker and port, 24576 more when\n"
        "                          shaping)\n"
        "  --workers N             NAT worker lcores, each with its own NAT table and RX queues (default 4).\n"
        "                          -l must list the main lcore, N more, and one more when shaping\n"
        "  --nat-ip A.B.C.D        public address for NAT (default: the WAN address)\n"
        "  --nat-ports FIRST-LAST  public port range (default 1024-65535)\n"
        "  --filtering apdf|eif    inbound filtering: address-and-port dependent (default)\n"
        "                          or endpoint independent (full cone)\n"
        "  --forward SPEC          publish ports of a LAN host: tcp|udp|both:PUBLIC[-LAST]:HOST[:PORT][@UPLINK],\n"
        "                          e.g. tcp:8080:192.168.10.5:80 (may be repeated). On one uplink: the\n"
        "                          first one, or the one named, which must be defined above\n"
        "  --dmz-host A.B.C.D[@UPLINK]\n"
        "                          LAN host that receives every inbound packet nothing else claims (on one uplink)\n"
        "  --portmap on|off|ADDR[/LEN]\n"
        "                          LAN hosts that may ask the router to open a port for them (NAT-PMP and\n"
        "                          PCP, UDP port 5351), as torrent clients do: on = every LAN network, or\n"
        "                          a range of addresses (may be repeated), e.g. 192.168.10.0/24 (default off)\n"
        "  --fw RULE               firewall rule, first match decides (may be repeated):\n"
        "                          out|in|lan allow|deny [tcp|udp|icmp|all]\n"
        "                          [from ADDR[/LEN]|net NAME [port N[-M]]] [to ADDR[/LEN]|net NAME [port N[-M]]]\n"
        "                          [via UPLINK] [time [DAYS] [HH:MM-HH:MM]] [limit N/s|m|h [burst B] [per-source]] [log]\n"
        "                          e.g. \"out deny tcp to any port 25\", \"lan deny from net vlan20 to net lan\",\n"
        "                          \"out deny from 192.168.10.50 time mon-fri 22:00-07:00\",\n"
        "                          \"in allow icmp limit 5/s\", \"in deny tcp to any port 22 log\".\n"
        "                          out: from the LAN to an uplink; in: from an uplink; lan: between two\n"
        "                          LAN networks (--lan-routing). net: a LAN network by its name; via: the\n"
        "                          uplink of the flow; time: only then (local time; a rule that begins or\n"
        "                          ends to apply also ends the flows it now refuses); limit: the rule\n"
        "                          matches that often across all workers; log: say each packet it decides\n"
        "  --fw-log-rate N         lines per second and per worker for the rules with \"log\", 1 to 10000\n"
        "                          (default 20); what is over is counted, not said\n"
        "  --control-socket PATH   Unix socket on which rules, forwards and the DMZ host are changed while\n"
        "                          the router runs: natrouter ctl [-s PATH] help\n"
        "  --control-group GROUP   also grant this Unix group control access (mode 0660)\n"
        "  --control-state PATH    restore the rules, forwards and DMZ written by ctl save\n"
        "  --tcp-closed-timeout S  idle timeout of closed TCP flows (default 10)\n"
        "  --udp-timeout S         idle time after which a UDP flow is forgotten (default 120)\n"
        "  --udp-unanswered-timeout S\n"
        "                          the same for a UDP flow seen in one direction only (default 30)\n"
        "  --udp-dns-timeout S     the same for a UDP flow to port 53 (default 10). Neither is ever longer\n"
        "                          than --udp-timeout: give them its value to treat every UDP flow alike\n"
        "  --tcp-est-timeout S     (default 7440)\n"
        "  --tcp-trans-timeout S   (default 240)\n"
        "  --icmp-timeout S        (default 60)\n"
        "  --max-sessions N        per worker (default 262144)\n"
        "  --host-share PERCENT    the most one LAN host may hold of a worker's sessions and of each of its pools\n"
        "                          of public ports; what it asks beyond is refused, the other hosts go on\n"
        "                          (default 50; 100 = no limit, as a network of one host wants)\n"
        "  --shape-up MBIT         shape LAN->WAN traffic; uses one extra lcore\n"
        "  --shape-down MBIT       shape WAN->LAN traffic; uses one extra lcore\n"
        "  --shape-host A.B.C.D    shape only this LAN host (default: all traffic)\n"
        "  --shape-overhead BYTES  per-packet framing overhead (default 24)\n"
        "  --stats-interval S      0 disables periodic statistics (default 10); SIGUSR1 prints them once\n"
        "  --idle-sleep US         longest sleep of a worker or the shaper while no packet comes, in\n"
        "                          microseconds, 0 to 1000 (default 100). The first packet after a quiet\n"
        "                          moment waits that long at most; 0 = never sleep, every lcore always busy\n"
        "  --idle-interrupt auto|on|off  in place of that sleep, an lcore without packets waits until one\n"
        "                          comes: the port wakes it by an interrupt. auto (default): where every port\n"
        "                          can, the sleep otherwise; on: a start error where one cannot; off: the\n"
        "                          sleep. --idle-sleep is then the time it goes on polling after a packet\n"
        "  --otlp-endpoint URL     push the counters as OpenTelemetry metrics (OTLP over HTTP, JSON) to\n"
        "                          http://HOST[:PORT][/PATH]; HOST is an address or localhost, e.g. a\n"
        "                          Prometheus server: http://127.0.0.1:9090/api/v1/otlp/v1/metrics\n"
        "  --otlp-interval S       seconds between two exports, 1 to 3600 (default 10)\n"
        "  --otlp-attr KEY=VALUE   resource attribute sent with the metrics (may be repeated), e.g.\n"
        "                          service.instance.id=edge-1 (default: the host name)\n"
        "IPv6 (forwarded without translation; enabled by --lan-ip6):\n"
        "  --lan-ip6 ADDR/LEN      router address and prefix on the LAN, e.g. 2001:db8:1::1/64\n"
        "  --lan-ip6 pd[:N]        instead: the /64 number N (hexadecimal, default 0) of the prefix the provider\n"
        "                          delegates (--wan-dhcp6), the router at ::1. The same in --lan-net, e.g.\n"
        "                          20=192.168.20.1/24,pd:20\n"
        "  --wan-gw6 ADDR|auto     IPv6 next hop on the WAN, link-local or inside the WAN prefix; auto = the\n"
        "                          router that advertises itself there (the default with --wan-dhcp6)\n"
        "  --wan-ip6 ADDR/LEN|auto router address on the WAN (auto checks for duplicates before use)\n"
        "  --ip6-firewall on|off   on (default): inbound packets only for flows opened from the LAN\n"
        "  --ra on|off             router advertisements on the LAN (default on)\n"
        "  --ra-interval S         seconds between advertisements (default 200)\n"
        "  --ra-dns \"[NET] ADDR[,ADDR...]|uplink|none\"   IPv6 DNS in LAN advertisements\n"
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

static bool parse_mac(const char* s, rte_ether_addr& out) {
    return rte_ether_unformat_addr(s, &out) == 0 && rte_is_unicast_ether_addr(&out) && !rte_is_zero_ether_addr(&out);
}

static bool parse_prio(const char* s, int8_t& out) {
    uint32_t n;
    if (!parse_u32(s, n) || n > 7) return false;
    out = static_cast<int8_t>(n);
    return true;
}

// The IPv6 of a LAN network: ADDR/LEN, or pd[:N], the /64 number N of the delegated prefix.
static bool parse_lan6(const char* s, Net& n) {
    if (std::strncmp(s, "pd", 2) != 0) {
        n.pd = false;
        return parse_cidr6(s, n.ip6, n.plen6);
    }
    unsigned long id = 0;
    if (s[2] == ':') {
        char* end;
        id = std::strtoul(s + 3, &end, 16);
        if (!std::isxdigit(static_cast<unsigned char>(s[3])) || *end || id > 0xffff) return false;
    } else if (s[2]) {
        return false;
    }
    n.pd = true;
    n.pd_id = static_cast<uint16_t>(id);
    n.ip6 = In6{};
    n.plen6 = 0;
    return true;
}

// CODE=VALUE: an option a DHCP (v6 == false) or DHCPv6 client sends as given.
// The authentication option of DHCP and of DHCPv6: what it carries is a
// credential of the subscriber.
static bool secret_opt(unsigned long code, bool v6) { return code == (v6 ? 11u : 90u); }

// The value of an option, pieces joined by commas: str:TEXT, hex:BYTES, or
// (not from within a file) file:PATH, the first line of that file being
// pieces again. Appends the bytes to `data`.
static bool opt_pieces(const std::string& rest, bool in_file, std::vector<uint8_t>& data, std::string& err) {
    for (size_t a = 0; a <= rest.size();) {
        size_t e = RTE_MIN(rest.find(',', a), rest.size());
        const std::string piece = rest.substr(a, e - a);
        if (piece.compare(0, 4, "str:") == 0) {
            data.insert(data.end(), piece.begin() + 4, piece.end());
        } else if (piece.compare(0, 3, "ip:") == 0) {
            in_addr a;
            if (inet_pton(AF_INET, piece.c_str() + 3, &a) != 1) { err = "bad IPv4 address"; return false; }
            const auto* b = reinterpret_cast<const uint8_t*>(&a);
            data.insert(data.end(), b, b + 4);
        } else if (piece.compare(0, 5, "file:") == 0 && !in_file) {
            // Nothing of what the file holds is ever printed, not even when it is wrong.
            const std::string path = piece.substr(5);
            std::ifstream f(path);
            std::string line;
            if (!f || !std::getline(f, line)) { err = "cannot read a value from " + path; return false; }
            while (!line.empty() && std::isspace(static_cast<unsigned char>(line.back()))) line.pop_back();
            std::string why;
            if (line.empty() || !opt_pieces(line, true, data, why)) {
                err = path + ": its first line is not str:TEXT, hex:BYTES or ip:A.B.C.D, or several joined by commas";
                return false;
            }
            struct stat st;
            if (stat(path.c_str(), &st) == 0 && (st.st_mode & S_IROTH))
                std::fprintf(stderr, "warning: %s can be read by every user of this machine (chmod 600 or 640)\n", path.c_str());
        } else if (piece.compare(0, 4, "hex:") == 0) {
            int hi = -1;
            for (size_t i = 4; i < piece.size(); i++) {
                const char ch = piece[i];
                if (ch == ':' && hi < 0) continue;
                if (!std::isxdigit(static_cast<unsigned char>(ch))) { err = "bad hexadecimal value"; return false; }
                const int d = std::isdigit(static_cast<unsigned char>(ch)) ? ch - '0' : (ch | 0x20) - 'a' + 10;
                if (hi < 0) hi = d;
                else { data.push_back(static_cast<uint8_t>(hi << 4 | d)); hi = -1; }
            }
            if (hi >= 0) { err = "an odd number of hexadecimal digits"; return false; }
        } else {
            err = "a value is str:TEXT, hex:BYTES, ip:A.B.C.D or file:PATH, or several joined by commas";
            return false;
        }
        a = e + 1;
    }
    return true;
}

// The text of a setting with the values of the authentication options
// written over (the kind of piece and its length stay): `s` is CODE=VALUE,
// up to the first blank among the keys of an uplink, and to the end of the
// text when the setting is the option alone (`whole`: a `str:` piece may
// hold blanks there). What comes from a file is not in the text.
static void hide_opt(char* s, bool v6, bool whole) {
    char* end;
    const unsigned long code = std::strtoul(s, &end, 10);
    if (end == s || *end != '=' || !secret_opt(code, v6)) return;
    auto stop = [whole](char ch) { return !ch || (!whole && (ch == ' ' || ch == '\t')); };
    for (char* p = end + 1; !stop(*p);) {
        char* e = p;
        while (!stop(*e) && *e != ',') e++;
        if (std::strncmp(p, "file:", 5) != 0)
            for (char* q = p + RTE_MIN(e - p, 4); q < e; q++) *q = 'x';
        p = *e == ',' ? e + 1 : e;
    }
}
static void hide_secrets(int id, char* v);

// --wan-dhcp-option CODE=VALUE, and the same for DHCPv6. A second one with
// the same code replaces the first. Refused: the options the client itself
// fills in for each message.
static bool parse_dhcp_opt(const char* s, bool v6, std::vector<DhcpOpt>& opts, std::string& err) {
    char* end;
    const unsigned long code = std::strtoul(s, &end, 10);
    if (end == s || *end != '=' || code < 1 || code > (v6 ? 65535u : 254u)) { err = "expected CODE=VALUE"; return false; }
    static const unsigned own4[] = {50, 51, 53, 54}, own6[] = {2, 3, 8, 25, 26};
    for (unsigned c : own4) if (!v6 && code == c) { err = "the client fills in that option itself"; return false; }
    for (unsigned c : own6) if (v6 && code == c) { err = "the client fills in that option itself"; return false; }
    DhcpOpt o;
    o.code = static_cast<uint16_t>(code);
    if (!opt_pieces(end + 1, false, o.data, err)) return false;
    if (o.data.empty() || o.data.size() > (v6 ? 1024u : 255u)) { err = "the value is empty or too long"; return false; }
    for (DhcpOpt& have : opts)
        if (have.code == o.code) { have = o; return true; }
    opts.push_back(o);
    return true;
}

// [OUTER.]ID[:PRIO], PRIO being 0 to 7 or "dscp"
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
    if (s[end] == ':' && !std::strcmp(s + end + 1, "dscp")) {
        r.dscp = true;
    } else if (s[end] == ':') {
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

// The uplink a setting names, made when it is new. The first uplink named
// takes the first place; null when there is no place left.
static Uplink* uplink_named(Config& c, const std::string& name, bool create) {
    for (unsigned i = 0; i < c.nwan; i++)
        if (c.wan[i].set && c.wan[i].name == name) return &c.wan[i];
    if (!create) return nullptr;
    Uplink* u;
    if (!c.wan[0].set) u = &c.wan[0];
    else if (c.nwan == MAX_WAN) return nullptr;
    else u = &c.wan[c.nwan++];
    *u = Uplink{};
    u->name = name;
    u->set = true;
    return u;
}

// Splits "VALUE@UPLINK": the uplink a forward or the DMZ host is on. Without
// a name, the first uplink.
static bool split_uplink(Config& c, std::string& v, unsigned& up, std::string& err) {
    up = 0;
    auto at = v.rfind('@');
    if (at == std::string::npos) return true;
    const Uplink* u = uplink_named(c, v.substr(at + 1), false);
    if (!u) {
        err = "unknown uplink " + v.substr(at + 1) + " (an uplink is defined above the settings that name it)";
        return false;
    }
    up = static_cast<unsigned>(u - c.wan);
    v.resize(at);
    return true;
}

static bool parse_prefix4(const std::string& s, Prefix4& r) {
    auto slash = s.find('/');
    uint32_t len = 32;
    if (!parse_ip(s.substr(0, slash).c_str(), r.ip) ||
        (slash != std::string::npos && (!parse_u32(s.c_str() + slash + 1, len) || len < 1 || len > 32)))
        return false;
    r.mask = rte_cpu_to_be_32(0xffffffffu << (32 - len));
    r.ip &= r.mask;
    return true;
}

static std::vector<std::string> words(const char* v) {
    std::vector<std::string> t;
    std::string s(v);
    for (size_t a = 0, e; (a = s.find_first_not_of(" \t", a)) != std::string::npos; a = e) {
        e = RTE_MIN(s.find_first_of(" \t", a), s.size());
        t.push_back(s.substr(a, e - a));
    }
    return t;
}

// The name of an uplink or of a LAN network: a letter, then letters, digits, - or _, 15 characters at most.
static bool good_name(const std::string& name) {
    bool good = !name.empty() && name.size() <= 15 && std::isalpha(static_cast<unsigned char>(name[0]));
    for (char ch : name) good = good && (std::isalnum(static_cast<unsigned char>(ch)) || ch == '-' || ch == '_');
    return good;
}

// "NAME KEY=VALUE ...": makes the uplink NAME or changes it.
static bool parse_uplink(const char* v, Config& c, std::string& err) {
    std::vector<std::string> t = words(v);
    if (t.empty()) { err = "expected NAME KEY=VALUE ..."; return false; }
    const std::string& name = t[0];
    if (!good_name(name)) { err = "an uplink name starts with a letter and has up to 15 letters, digits, - or _"; return false; }
    Uplink* u = uplink_named(c, name, true);
    if (!u) { err = "too many uplinks (" + std::to_string(MAX_WAN) + " at most)"; return false; }
    for (size_t i = 1; i < t.size(); i++) {
        auto eq = t[i].find('=');
        const std::string k = t[i].substr(0, eq), val = eq == std::string::npos ? "" : t[i].substr(eq + 1);
        const char* x = val.c_str();
        uint32_t n = 0;
        bool ok;
        std::string oerr;
        if (k == "port") ok = u->dev_set = parse_port(x, u->dev);
        else if (k == "ip" && val == "dhcp") { ok = u->dhcp = true; u->ip = u->mask = 0; }
        else if (k == "ip") { ok = parse_cidr(x, u->ip, u->mask); u->dhcp = false; }
        else if (k == "mac") ok = u->mac_set = parse_mac(x, u->mac);
        else if (k == "opt" || k == "opt6") {
            ok = parse_dhcp_opt(x, k == "opt6", k == "opt6" ? u->dhcp6_opts : u->dhcp_opts, oerr);
            if (!ok) {
                std::string shown = t[i];
                hide_opt(shown.data() + k.size() + 1, k == "opt6", false);
                err = "bad value: " + shown + ": " + oerr;
                return false;
            }
        }
        else if (k == "dhcp6") ok = parse_onoff(x, u->dhcp6);
        else if (k == "pd-hint") { ok = parse_u32(x, n) && (n == 0 || (n >= 48 && n <= 64)); if (ok) u->pd_hint = static_cast<uint8_t>(n); }
        else if (k == "dhcp-prio") ok = parse_prio(x, u->dhcp_prio);
        else if (k == "nd-prio") ok = parse_prio(x, u->nd_prio);
        else if (k == "dhcp-release") ok = parse_onoff(x, u->dhcp_release);
        else if (k == "gw6" && val == "auto") { ok = u->gw6_auto = true; u->gw6 = In6{}; }
        else if (k == "gw") ok = parse_ip(x, u->gw);
        else if (k == "nat") ok = parse_ip(x, u->nat_ip);
        else if (k == "vlan") ok = parse_tag(x, u->tag);
        else if (k == "probe") ok = parse_ip(x, u->probe) && u->probe;
        else if (k == "priority") { ok = parse_u32(x, n) && n >= 1 && n <= 255; if (ok) u->priority = static_cast<uint8_t>(n); }
        else if (k == "weight") { ok = parse_u32(x, n) && n >= 1 && n <= 1000; if (ok) u->weight = static_cast<uint16_t>(n); }
        else if (k == "up") ok = parse_mbit(x, u->shape_bps[WAN]);
        else if (k == "down") ok = parse_mbit(x, u->shape_bps[LAN]);
        else if (k == "ip6" && val == "auto") { ok = u->ip6_auto = true; u->ip6 = In6{}; u->plen6 = 0; }
        else if (k == "ip6") { ok = parse_cidr6(x, u->ip6, u->plen6); u->ip6_auto = false; }
        else if (k == "gw6") { ok = parse_ip6(x, u->gw6) && !u->gw6.multicast(); u->gw6_auto = false; }
        else { err = "unknown key: " + k; return false; }  // the key alone: its value may be a credential under a mistyped name
        if (!ok) { err = "bad value: " + t[i]; return false; }
    }
    return true;
}

// A time: seconds, or a number followed by s, m, h or d.
static bool parse_time(const std::string& s, uint32_t& out) {
    if (s.empty() || s[0] < '0' || s[0] > '9') return false;
    char* end;
    errno = 0;
    const unsigned long long v = std::strtoull(s.c_str(), &end, 10);
    unsigned long long unit = 1;
    if (*end == 's' || *end == 'm' || *end == 'h' || *end == 'd') unit = *end == 's' ? 1 : *end == 'm' ? 60 : *end == 'h' ? 3600 : 86400, end++;
    if (*end || errno || v > UINT32_MAX || v * unit > UINT32_MAX) return false;
    out = static_cast<uint32_t>(v * unit);
    return true;
}

// Addresses joined by commas, `most` at most, none of them 0.
static bool parse_ip_list(const std::string& s, std::vector<rte_be32_t>& out, size_t most) {
    out.clear();
    for (size_t a = 0; a <= s.size();) {
        const size_t e = RTE_MIN(s.find(',', a), s.size());
        rte_be32_t ip;
        if (!parse_ip(s.substr(a, e - a).c_str(), ip) || !ip || out.size() == most) return false;
        out.push_back(ip);
        a = e + 1;
    }
    return true;
}

// The name of a host or of a domain, as it may be written in a file of
// leases and sent in an option: letters, digits, '-', '.' and '_'.
static bool good_host_name(const std::string& s, size_t most) {
    if (s.empty() || s.size() > most) return false;
    for (char ch : s) if (!std::isalnum(static_cast<unsigned char>(ch)) && ch != '-' && ch != '.' && ch != '_') return false;
    return true;
}

// --lan-dhcp "NET [off] [KEY=VALUE ...]": the DHCP server of a LAN network.
static bool parse_lan_dhcp(const char* v, Config& c, std::string& err) {
    const std::vector<std::string> t = words(v);
    if (t.empty()) { err = "expected NET [KEY=VALUE ...]"; return false; }
    int net = -1;
    for (unsigned i = 0; i < c.nlan; i++) if (c.lan[i].name == t[0]) net = static_cast<int>(i);
    if (net < 0) {
        err = "unknown LAN network " + t[0] + " (a network is defined above the settings that name it; the one of --lan-ip is \"lan\")";
        return false;
    }
    DhcpServer& d = c.dhcp_srv[net];
    d.on = true;
    for (size_t i = 1; i < t.size(); i++) {
        if (t[i] == "off" || t[i] == "on") { d.on = t[i] == "on"; continue; }
        const auto eq = t[i].find('=');
        const std::string k = t[i].substr(0, eq), val = eq == std::string::npos ? "" : t[i].substr(eq + 1);
        bool ok = false;
        if (k == "range") {
            const auto dash = val.find('-');
            ok = dash != std::string::npos && parse_ip(val.substr(0, dash).c_str(), d.first) &&
                 parse_ip(val.c_str() + dash + 1, d.last) && d.first && d.last;
        } else if (k == "lease") {
            ok = parse_time(val, d.lease_s) && d.lease_s >= 60 && d.lease_s <= 365 * 86400u;
        } else if (k == "dns") {
            if (val == "uplink" || val == "none") {
                d.dns.clear();
                d.dns_from = val == "none" ? DhcpServer::DNS_NONE : DhcpServer::DNS_UPLINK;
                ok = true;
            } else if ((ok = parse_ip_list(val, d.dns, 4))) {
                d.dns_from = DhcpServer::DNS_GIVEN;
            }
        } else if (k == "router") {
            d.no_router = val == "none";
            if (d.no_router) d.routers.clear();
            ok = d.no_router || parse_ip_list(val, d.routers, 4);
        } else if (k == "domain") {
            ok = good_host_name(val, 63);
            d.domain = val;
        } else if (k == "opt") {
            char* end;
            const unsigned long code = std::strtoul(val.c_str(), &end, 10);
            if (end == val.c_str() || *end != '=' || code < 1 || code > 254) { err = "bad value: " + t[i] + ": expected opt=CODE=VALUE"; return false; }
            // What the server fills in itself, or what a key of its own sets.
            for (unsigned own : {1u, 3u, 6u, 15u, 28u, 50u, 51u, 52u, 53u, 54u, 55u, 56u, 57u, 58u, 59u, 61u, 82u})
                if (code == own) {
                    err = "bad value: " + t[i] + ": the server fills in that option itself" +
                          (own == 3 ? " (router=)" : own == 6 ? " (dns=)" : own == 15 ? " (domain=)" : own == 51 ? " (lease=)" : "");
                    return false;
                }
            DhcpOpt o;
            o.code = static_cast<uint16_t>(code);
            std::string why;
            if (!opt_pieces(end + 1, false, o.data, why)) { err = "bad value: " + t[i] + ": " + why; return false; }
            if (o.data.empty() || o.data.size() > 255) { err = "bad value: " + t[i] + ": the value is empty or too long"; return false; }
            ok = true;
            bool have = false;
            for (DhcpOpt& x : d.opts) if (x.code == o.code) { x = o; have = true; }
            if (!have) d.opts.push_back(o);
        } else if (k == "probe") {
            ok = parse_u32(val.c_str(), d.probe_ms) && d.probe_ms <= 3000;
        } else if (k == "authoritative") {
            ok = parse_onoff(val.c_str(), d.authoritative);
        } else {
            err = "unknown key: " + t[i];
            return false;
        }
        if (!ok) { err = "bad value: " + t[i]; return false; }
    }
    return true;
}

// --lan-dhcp-host "MAC ADDR [NAME]": on the LAN network that has the address.
bool parse_dhcp_host(const char* v, Config& c, std::string& err) {
    const std::vector<std::string> t = words(v);
    DhcpHost h;
    if (t.size() < 2 || t.size() > 3 || !parse_mac(t[0].c_str(), h.mac) || !parse_ip(t[1].c_str(), h.ip)) {
        err = "expected MAC ADDR [NAME], e.g. aa:bb:cc:dd:ee:ff 192.168.10.5 printer";
        return false;
    }
    if (t.size() == 3) {
        if (!good_host_name(t[2], 31)) { err = "a host name has up to 31 letters, digits, '-', '.' or '_'"; return false; }
        h.name = t[2];
    }
    const int net = c.lan_of(h.ip);
    if (net < 0) { err = "the address is in no LAN subnet (a network is defined above the settings that name its hosts)"; return false; }
    c.dhcp_srv[net].hosts.push_back(h);
    return true;
}

enum { LANP = 256, WANP, LANIP, WANIP, GW, NATIP, NATPORTS, FILT, UDPT, UDPU, UDPD, TCPE, TCPT, ICMPT,
       MAXS, UP, DOWN, HOST, OVH, STATS, IDLE, IDLEINTR, LANIP6, WANIP6, GW6, FW6, RA, RAINT, RADNS, WORKERS, FORWARD, DMZ, FWRULE,
       LANVLAN, WANVLAN, LANNET, TPID, VLANSTRIP, LANMTU, MBUFS, OTLPEP, OTLPINT, OTLPATTR, PORTMAP, UPLINK, UPRULE, FAILBACK,
       WANMAC, DHCPOPT, DHCP6, DHCP6OPT, PDHINT, DHCPPRIO, NDPRIO, DHCPREL, LEASEFILE,
       LANROUTE, FWLOGRATE, CTLSOCK, CTLGROUP, CTLSTATE, TCPCLOSED, HOSTSHARE, LANDHCP, LANDHCPHOST, LANDHCPLEASES,
       CONFIG, HELP };

// The settings. On the command line each is an option; in a configuration
// file each is a line that starts with the same name.
static const option opts[] = {
    {"lan-port", required_argument, nullptr, LANP}, {"wan-port", required_argument, nullptr, WANP},
    {"lan-ip", required_argument, nullptr, LANIP}, {"wan-ip", required_argument, nullptr, WANIP},
    {"wan-gw", required_argument, nullptr, GW}, {"nat-ip", required_argument, nullptr, NATIP},
    {"nat-ports", required_argument, nullptr, NATPORTS}, {"filtering", required_argument, nullptr, FILT},
    {"udp-timeout", required_argument, nullptr, UDPT}, {"tcp-est-timeout", required_argument, nullptr, TCPE},
    {"udp-unanswered-timeout", required_argument, nullptr, UDPU}, {"udp-dns-timeout", required_argument, nullptr, UDPD},
    {"tcp-trans-timeout", required_argument, nullptr, TCPT}, {"icmp-timeout", required_argument, nullptr, ICMPT},
    {"max-sessions", required_argument, nullptr, MAXS}, {"host-share", required_argument, nullptr, HOSTSHARE},
    {"shape-up", required_argument, nullptr, UP},
    {"shape-down", required_argument, nullptr, DOWN}, {"shape-host", required_argument, nullptr, HOST},
    {"shape-overhead", required_argument, nullptr, OVH}, {"stats-interval", required_argument, nullptr, STATS},
    {"idle-sleep", required_argument, nullptr, IDLE}, {"idle-interrupt", required_argument, nullptr, IDLEINTR},
    {"lan-ip6", required_argument, nullptr, LANIP6}, {"wan-ip6", required_argument, nullptr, WANIP6},
    {"wan-gw6", required_argument, nullptr, GW6}, {"ip6-firewall", required_argument, nullptr, FW6},
    {"ra", required_argument, nullptr, RA}, {"ra-interval", required_argument, nullptr, RAINT},
    {"ra-dns", required_argument, nullptr, RADNS}, {"workers", required_argument, nullptr, WORKERS},
    {"forward", required_argument, nullptr, FORWARD}, {"dmz-host", required_argument, nullptr, DMZ},
    {"fw", required_argument, nullptr, FWRULE}, {"lan-vlan", required_argument, nullptr, LANVLAN},
    {"wan-vlan", required_argument, nullptr, WANVLAN}, {"lan-net", required_argument, nullptr, LANNET},
    {"outer-tpid", required_argument, nullptr, TPID}, {"lan-mtu", required_argument, nullptr, LANMTU},
    {"vlan-strip", required_argument, nullptr, VLANSTRIP},
    {"mbufs", required_argument, nullptr, MBUFS}, {"otlp-endpoint", required_argument, nullptr, OTLPEP},
    {"otlp-interval", required_argument, nullptr, OTLPINT}, {"otlp-attr", required_argument, nullptr, OTLPATTR},
    {"portmap", required_argument, nullptr, PORTMAP}, {"uplink", required_argument, nullptr, UPLINK},
    {"uplink-rule", required_argument, nullptr, UPRULE}, {"failback", required_argument, nullptr, FAILBACK},
    {"wan-mac", required_argument, nullptr, WANMAC}, {"wan-dhcp-option", required_argument, nullptr, DHCPOPT},
    {"wan-dhcp6", required_argument, nullptr, DHCP6}, {"wan-dhcp6-option", required_argument, nullptr, DHCP6OPT},
    {"wan-pd-hint", required_argument, nullptr, PDHINT}, {"wan-dhcp-prio", required_argument, nullptr, DHCPPRIO},
    {"wan-nd-prio", required_argument, nullptr, NDPRIO}, {"wan-dhcp-release", required_argument, nullptr, DHCPREL},
    {"lease-file", required_argument, nullptr, LEASEFILE},
    {"lan-routing", required_argument, nullptr, LANROUTE}, {"fw-log-rate", required_argument, nullptr, FWLOGRATE},
    {"control-group", required_argument, nullptr, CTLGROUP}, {"control-state", required_argument, nullptr, CTLSTATE},
    {"tcp-closed-timeout", required_argument, nullptr, TCPCLOSED},
    {"control-socket", required_argument, nullptr, CTLSOCK},
    {"lan-dhcp", required_argument, nullptr, LANDHCP}, {"lan-dhcp-host", required_argument, nullptr, LANDHCPHOST},
    {"lan-dhcp-leases", required_argument, nullptr, LANDHCPLEASES},
    {"config", required_argument, nullptr, CONFIG},
    {"help", no_argument, nullptr, HELP},
    {nullptr, 0, nullptr, 0}};

// Where a setting was read, for the error messages: a line of a file, or the command line.
struct Origin {
    const char* file = nullptr;
    unsigned line = 0;
};

// The value of a setting with what is a credential in it written over: the
// authentication options of the DHCP clients, given by themselves or among
// the keys of an uplink.
static void hide_secrets(int id, char* v) {
    if (id == DHCPOPT || id == DHCP6OPT) return hide_opt(v, id == DHCP6OPT, true);
    if (id != UPLINK) return;
    // In any case of letters: a key typed "Opt=" is refused, and the refusal prints the line.
    for (char* p = v; *p;) {
        while (*p == ' ' || *p == '\t') p++;
        if (strncasecmp(p, "opt=", 4) == 0) hide_opt(p + 4, false, false);
        else if (strncasecmp(p, "opt6=", 5) == 0) hide_opt(p + 5, true, false);
        while (*p && *p != ' ' && *p != '\t') p++;
    }
}

// Applies one setting. Prints the problem and returns false when the value is not valid.
static bool apply(int id, const char* v, Config& c, const Origin& at) {
    auto bad = [&](const std::string& why = "") {
        const char* name = "?";
        for (const option* o = opts; o->name; o++) if (o->val == id) name = o->name;
        const char* sep = why.empty() ? "" : ": ";
        std::string shown(v);  // what is printed ends in the journal: not a credential
        hide_secrets(id, shown.data());
        if (at.file) std::fprintf(stderr, "%s:%u: invalid %s: %s%s%s\n", at.file, at.line, name, shown.c_str(), sep, why.c_str());
        else std::fprintf(stderr, "invalid --%s: %s%s%s\n", name, shown.c_str(), sep, why.c_str());
        return false;
    };
    std::string err;
    // The settings that describe the one uplink of a router without uplink lines: it is named "wan".
    Uplink* wan = nullptr;
    switch (id) {
    case WANP: case WANIP: case GW: case NATIP: case UP: case DOWN: case WANIP6: case GW6: case WANVLAN:
    case WANMAC: case DHCPOPT: case DHCP6: case DHCP6OPT: case PDHINT: case DHCPPRIO: case NDPRIO: case DHCPREL:
        if (!(wan = uplink_named(c, "wan", true))) return bad("too many uplinks");
        break;
    default: break;
    }
    switch (id) {
    case LANP: if (!parse_port(v, c.lan[0].dev)) return bad(); break;
    case WANP: if (!parse_port(v, wan->dev)) return bad(); wan->dev_set = true; break;
    case LANIP: if (!parse_cidr(v, c.lan[0].ip, c.lan[0].mask)) return bad(); break;
    case WANIP:
        if (std::string(v) == "dhcp") { wan->dhcp = true; wan->ip = wan->mask = 0; break; }
        if (!parse_cidr(v, wan->ip, wan->mask)) return bad();
        wan->dhcp = false;
        break;
    case WANMAC: if (!parse_mac(v, wan->mac)) return bad("a unicast MAC address, AA:BB:CC:DD:EE:FF"); wan->mac_set = true; break;
    case DHCPOPT: if (!parse_dhcp_opt(v, false, wan->dhcp_opts, err)) return bad(err); break;
    case DHCP6OPT: if (!parse_dhcp_opt(v, true, wan->dhcp6_opts, err)) return bad(err); break;
    case DHCP6: if (!parse_onoff(v, wan->dhcp6)) return bad(); break;
    case PDHINT: {
        uint32_t n;
        if (!parse_u32(v, n) || (n != 0 && (n < 48 || n > 64))) return bad("0, or 48 to 64");
        wan->pd_hint = static_cast<uint8_t>(n);
        break;
    }
    case DHCPPRIO: if (!parse_prio(v, wan->dhcp_prio)) return bad("0 to 7"); break;
    case NDPRIO: if (!parse_prio(v, wan->nd_prio)) return bad("0 to 7"); break;
    case DHCPREL: if (!parse_onoff(v, wan->dhcp_release)) return bad(); break;
    case LEASEFILE:
        if (!*v) return bad("a path");
        c.lease_file = v;
        break;
    case GW: if (!parse_ip(v, wan->gw)) return bad(); break;
    case NATIP: if (!parse_ip(v, wan->nat_ip)) return bad(); break;
    case UPLINK: if (!parse_uplink(v, c, err)) return bad(err); break;
    case UPRULE: {  // ADDR[/LEN] NAME [only]
        std::vector<std::string> t = words(v);
        UplinkRule r;
        if (t.size() < 2 || t.size() > 3 || !parse_prefix4(t[0], r.src) || (t.size() == 3 && t[2] != "only"))
            return bad("expected ADDR[/LEN] UPLINK [only]");
        const Uplink* u = uplink_named(c, t[1], false);
        if (!u) return bad("unknown uplink " + t[1] + " (an uplink is defined above the settings that name it)");
        r.up = static_cast<uint8_t>(u - c.wan);
        r.only = t.size() == 3;
        c.up_rules.push_back(r);
        break;
    }
    case FAILBACK:
        if (std::string(v) == "move") c.failback_move = true;
        else if (std::string(v) == "keep") c.failback_move = false;
        else return bad("keep or move");
        break;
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
    case UDPU: if (!parse_u32(v, c.udp_unanswered_timeout_s)) return bad(); break;
    case UDPD: if (!parse_u32(v, c.udp_dns_timeout_s)) return bad(); break;
    case TCPE: if (!parse_u32(v, c.tcp_est_timeout_s)) return bad(); break;
    case TCPT: if (!parse_u32(v, c.tcp_trans_timeout_s)) return bad(); break;
    case ICMPT: if (!parse_u32(v, c.icmp_timeout_s)) return bad(); break;
    case MAXS: if (!parse_u32(v, c.max_sessions)) return bad(); break;
    case HOSTSHARE: if (!parse_u32(v, c.host_share) || c.host_share < 1 || c.host_share > 100) return bad("1 to 100 (per cent)"); break;
    case UP: if (!parse_mbit(v, wan->shape_bps[WAN])) return bad(); break;
    case DOWN: if (!parse_mbit(v, wan->shape_bps[LAN])) return bad(); break;
    case HOST: if (!parse_ip(v, c.shape_host)) return bad(); break;
    case OVH: if (!parse_u32(v, c.shape_overhead)) return bad(); break;
    case STATS: if (!parse_u32(v, c.stats_interval_s)) return bad(); break;
    case IDLE: if (!parse_u32(v, c.idle_sleep_us) || c.idle_sleep_us > IDLE_SLEEP_MAX_US) return bad("0 to 1000"); break;
    case IDLEINTR:
        if (std::string(v) == "auto") c.idle_intr = Config::INTR_AUTO;
        else if (std::string(v) == "on") c.idle_intr = Config::INTR_ON;
        else if (std::string(v) == "off") c.idle_intr = Config::INTR_OFF;
        else return bad("auto, on or off");
        break;
    case LANIP6: if (!parse_lan6(v, c.lan[0])) return bad(); break;
    case WANIP6:
        if (std::string(v) == "auto") { wan->ip6_auto = true; wan->ip6 = In6{}; wan->plen6 = 0; break; }
        if (!parse_cidr6(v, wan->ip6, wan->plen6)) return bad();
        wan->ip6_auto = false;
        break;
    case GW6:
        if (std::string(v) == "auto") { wan->gw6_auto = true; wan->gw6 = In6{}; break; }
        if (!parse_ip6(v, wan->gw6) || wan->gw6.multicast()) return bad();
        wan->gw6_auto = false;
        break;
    case FW6: if (!parse_onoff(v, c.fw6)) return bad(); break;
    case RA: if (!parse_onoff(v, c.ra)) return bad(); break;
    case RAINT: {
        uint32_t s;
        if (!parse_u32(v, s) || s < 4 || s > 1800) return bad();
        c.ra_interval_s = s;
        break;
    }
    case RADNS: {
        const auto t = words(v);
        if (t.empty() || t.size() > 2) return bad();
        RaDns* dst = &c.ra_dns;
        if (t.size() == 2) {
            unsigned i = 0;
            while (i < c.nlan && c.lan[i].name != t.front()) i++;
            if (i == c.nlan) return bad("unknown LAN network");
            dst = &c.lan_dns6[i];
        }
        RaDns d;
        d.configured = true;
        const auto& list = t.back();
        d.uplink = list == "uplink";
        if (!d.uplink && list != "none") {
            size_t pos = 0;
            unsigned n = 0;
            do {
                const auto end = list.find(',', pos);
                if (n == d.servers.size()) return bad();
                auto& a = d.servers[n++];
                if (!parse_ip6(list.substr(pos, end - pos).c_str(), a) || a.zero() || a.multicast()) return bad();
                if (end == std::string::npos) break;
                pos = end + 1;
            } while (true);
        }
        *dst = d;
        break;
    }
    case WORKERS: {
        uint32_t n;
        if (!parse_u32(v, n) || n < 1 || n > 255) return bad();
        c.workers = n;
        break;
    }
    case FORWARD: {  // SPEC[@UPLINK]
        std::string spec(v);
        unsigned up;
        if (!split_uplink(c, spec, up, err) || !parse_forward(spec.c_str(), c.snat, err, up)) return bad(err);
        break;
    }
    case DMZ: {  // ADDR[@UPLINK]
        std::string host(v);
        unsigned up;
        if (!split_uplink(c, host, up, err)) return bad(err);
        if (!parse_ip(host.c_str(), c.snat.dmz) || !c.snat.dmz) return bad();
        c.snat.dmz_up = static_cast<uint8_t>(up);
        break;
    }
    case PORTMAP: {  // on, off, or ADDR[/LEN]
        std::string s(v);
        if (s == "on" || s == "off") {
            c.portmap_all = s == "on";
            c.portmap.clear();
            break;
        }
        Prefix4 r;
        if (!parse_prefix4(s, r)) return bad();
        c.portmap_all = false;
        c.portmap.push_back(r);
        break;
    }
    case LANDHCP: if (!parse_lan_dhcp(v, c, err)) return bad(err); break;
    case LANDHCPHOST: if (!parse_dhcp_host(v, c, err)) return bad(err); break;
    case LANDHCPLEASES:
        if (!*v) return bad("a path");
        c.dhcpd_leases = v;
        break;
    case LANVLAN: if (!parse_tag(v, c.lan[0].tag)) return bad(); break;
    case WANVLAN: if (!parse_tag(v, wan->tag)) return bad(); break;
    case LANNET: {  // VLAN=ADDR/LEN[,ADDR6/LEN] [port=P] [name=NAME]
        std::vector<std::string> t = words(v);
        if (t.empty() || t.size() > 3) return bad();
        const std::string& s = t[0];
        auto eq = s.find('='), comma = s.find(',');
        if (eq == std::string::npos) return bad();
        if (c.nlan == MAX_LAN) return bad("too many LAN networks");
        Net n;
        const std::string vlan = s.substr(0, eq);
        if ((vlan != "untagged" && !parse_tag(vlan.c_str(), n.tag)) ||
            !parse_cidr(s.substr(eq + 1, comma == std::string::npos ? comma : comma - eq - 1).c_str(), n.ip, n.mask) ||
            (comma != std::string::npos && !parse_lan6(s.c_str() + comma + 1, n)))
            return bad();
        auto taken = [&c](const std::string& name) {
            for (unsigned i = 0; i < c.nlan; i++) if (c.lan[i].name == name) return true;
            return false;
        };
        for (size_t i = 1; i < t.size(); i++) {
            if (t[i].compare(0, 5, "port=") == 0 && !n.dev_set) {
                if (!parse_port(t[i].c_str() + 5, n.dev)) return bad("port=P: a DPDK port id or a device name");
                n.dev_set = true;
            } else if (t[i].compare(0, 5, "name=") == 0 && n.name.empty()) {
                n.name = t[i].substr(5);
                if (!good_name(n.name)) return bad("a network name starts with a letter and has up to 15 letters, digits, - or _");
                if (taken(n.name)) return bad("another LAN network has the name " + n.name);
            } else {
                return bad("expected port=P or name=NAME after the network");
            }
        }
        // Without a name of its own: that of its VLAN, or of its place when that one is taken.
        if (n.name.empty() && n.tag.vid)
            n.name = "vlan" + (n.tag.outer ? std::to_string(n.tag.outer) + "-" : "") + std::to_string(n.tag.vid);
        for (unsigned k = c.nlan + 1; n.name.empty() || taken(n.name); k++) n.name = "lan" + std::to_string(k);
        c.lan[c.nlan++] = n;
        break;
    }
    case TPID:
        if (std::string(v) == "88a8") c.outer_tpid = 0x88a8;
        else if (std::string(v) == "8100") c.outer_tpid = 0x8100;
        else return bad();
        break;
    case VLANSTRIP:
        if (std::string(v) == "auto") c.vlan_strip = Config::STRIP_AUTO;
        else if (std::string(v) == "on") c.vlan_strip = Config::STRIP_ON;
        else if (std::string(v) == "off") c.vlan_strip = Config::STRIP_OFF;
        else return bad("auto, on or off");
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
    case FWRULE: {
        const FwNames names = c.names();
        if (!c.fw.add(v, err, &names)) return bad(err);
        break;
    }
    case LANROUTE: if (!parse_onoff(v, c.lan_routing)) return bad(); break;
    case FWLOGRATE: if (!parse_u32(v, c.fw_log_rate) || c.fw_log_rate < 1 || c.fw_log_rate > 10000) return bad("1 to 10000"); break;
    case CTLGROUP: if (!*v) return bad(); c.control_group = v; break;
    case CTLSTATE: if (!*v) return bad(); c.control_state = v; break;
    case TCPCLOSED: if (!parse_u32(v, c.tcp_closed_timeout_s)) return bad(); break;
    case CTLSOCK:
        // sockaddr_un holds 108 bytes, the final zero among them.
        if (!*v || std::strlen(v) > 107) return bad("a path of 107 characters at most");
        c.control_socket = v;
        break;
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
        if (s.find('\0') != std::string::npos) return false;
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

static int setting_id(const std::string& key) {
    for (const option* o = opts; o->name; o++) if (key == o->name) return o->val;
    return -1;
}

static bool tunable(int id) {
    switch (id) {
    case UDPT: case UDPU: case UDPD: case TCPE: case TCPT: case TCPCLOSED: case ICMPT:
    case UP: case DOWN: case PORTMAP: return true;
    default: return false;
    }
}

static bool check_portmap(Config& c) {
    for (const Prefix4& r : c.portmap) {
        int i = c.lan_of(r.ip);
        if (i < 0 || (r.mask & c.lan[i].mask) != c.lan[i].mask) return false;
    }
    if (c.portmap_all) {
        c.portmap.clear();
        for (unsigned i = 0; i < c.nlan; i++) c.portmap.push_back({c.lan[i].ip & c.lan[i].mask, c.lan[i].mask});
    }
    return true;
}

bool live_setting(Config& next, const std::string& key, const std::string& value, std::string& err) {
    const int id = setting_id(key);
    if (!tunable(id)) { err = "unknown runtime setting"; return false; }
    if (id == UP || id == DOWN) {
        std::string rate = value;
        unsigned up;
        if (!split_uplink(next, rate, up, err)) return false;
        if (parse_mbit(rate.c_str(), next.wan[up].shape_bps[id == UP ? WAN : LAN])) return true;
    } else {
        if (id == PORTMAP) next.portmap.clear();
        if (apply(id, value.c_str(), next, {}) && (id != PORTMAP || check_portmap(next))) return true;
    }
    err = "invalid value for " + key;
    return false;
}

// Only the three policy settings may appear in a saved snapshot. Require
// the trailer even for an intentionally empty firewall.
bool restore_policy(Config& c, const std::string& text, std::string& err) {
    std::istringstream input(text);
    std::string line;
    err = "invalid or incomplete control state";
    if (text.find('\0') != std::string::npos || !std::getline(input, line) || line != "natrouter-policy 1") return false;
    Config next;
    next.nlan = c.nlan;
    next.nwan = c.nwan;
    for (unsigned i = 0; i < c.nlan; i++) next.lan[i].name = c.lan[i].name;
    for (unsigned i = 0; i < c.nwan; i++) {
        next.wan[i].name = c.wan[i].name;
        next.wan[i].set = c.wan[i].set;
    }
    while (std::getline(input, line)) {
        if (line == "end") {
            if (input.peek() != EOF || !check_static(c, next.snat, err)) return false;
            c.fold_rule_nets(next.fw);
            c.fw = std::move(next.fw);
            c.snat = std::move(next.snat);
            return true;
        }
        const size_t gap = line.find(' ');
        if (gap == std::string::npos) return false;
        const int id = setting_id(line.substr(0, gap));
        if ((id != FWRULE && id != FORWARD && id != DMZ) || !apply(id, line.c_str() + gap + 1, next, {})) return false;
    }
    return false;
}

static bool apply_file(const char* path, Config& c, const Config* running) {
    std::vector<Line> lines;
    if (!read_file(path, lines)) return false;
    for (const Line& l : lines) {
        const int id = setting_id(l.key);
        if (!tunable(id) && id != FWRULE && id != FORWARD && id != DMZ && id != LANDHCPHOST) {
            const size_t n = c.fixed_settings.size();
            c.fixed_settings.emplace_back(l.key, l.value);
            if (running && (n >= running->fixed_settings.size() || running->fixed_settings[n] != c.fixed_settings[n])) {
                std::fprintf(stderr, "%s:%u: change requires a restart\n", path, l.no);
                return false;
            }
        }
        if (l.key == "eal") continue;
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

// The arguments of the last parse_args that may hold a credential.
static std::vector<std::pair<int, char*>> g_secret_args;

void hide_secret_args() {
    for (auto& [id, v] : g_secret_args) hide_secrets(id, v);
    g_secret_args.clear();
}

bool parse_args(int argc, char** argv, Config& c, const Config* running) {
    optind = 1;
    int o;
    g_secret_args.clear();
    std::vector<std::string> files;
    while ((o = getopt_long(argc, argv, "", opts, nullptr)) != -1) {
        if (o == DHCPOPT || o == DHCP6OPT || o == UPLINK) g_secret_args.emplace_back(o, optarg);
        if (o == CONFIG) {
            files.emplace_back(optarg);
            if (!apply_file(optarg, c, running)) return false;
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
    if (running && c.fixed_settings != running->fixed_settings) return false;
    if (!c.control_state.empty() && (c.control_state == c.control_socket || c.control_state == c.lease_file ||
                                     c.control_state == c.dhcpd_leases ||
                                     std::find(files.begin(), files.end(), c.control_state) != files.end())) {
        std::fprintf(stderr, "control-state needs its own path\n");
        return false;
    }
    // The ports. A LAN network without a port of its own is on the LAN port.
    for (unsigned i = 1; i < c.nlan; i++)
        if (!c.lan[i].dev_set) c.lan[i].dev = c.lan[0].dev;
    for (unsigned i = 0; i < c.nwan; i++) {
        const Uplink& u = c.wan[i];
        if (!c.lan[0].ip || (!u.dhcp && (!u.ip || !u.gw))) {
            if (c.nwan == 1 && u.name == "wan") std::fprintf(stderr, "--lan-ip, --wan-ip and --wan-gw are required\n");
            else if (!c.lan[0].ip) std::fprintf(stderr, "--lan-ip is required\n");
            else std::fprintf(stderr, "uplink %s needs ip= and gw=\n", u.name.c_str());
            return false;
        }
        if (!u.dev_set && u.name != "wan") {
            std::fprintf(stderr, "uplink %s needs port=\n", u.name.c_str());
            return false;
        }
        // An address by DHCP: the gateway and the public address come with it.
        if (u.dhcp && (u.gw || u.nat_ip)) {
            std::fprintf(stderr, "uplink %s takes its address by DHCP: the gateway and the public address come with it, "
                                 "name neither\n", u.name.c_str());
            return false;
        }
        if (!u.dhcp && !u.dhcp_opts.empty()) {
            std::fprintf(stderr, "uplink %s: DHCP options without an address by DHCP (--wan-ip dhcp, ip=dhcp)\n", u.name.c_str());
            return false;
        }
        if (!u.dhcp6 && !u.dhcp6_opts.empty()) {
            std::fprintf(stderr, "uplink %s: DHCPv6 options without --wan-dhcp6 on (dhcp6=on)\n", u.name.c_str());
            return false;
        }
        // What is given must fit in one message with what the client adds itself.
        size_t len4 = 0, len6 = 0;
        for (const DhcpOpt& o : u.dhcp_opts) len4 += 2 + o.data.size();
        for (const DhcpOpt& o : u.dhcp6_opts) {
            if (o.code == 1 && o.data.size() > 130) {
                std::fprintf(stderr, "uplink %s: a DHCPv6 client identifier (option 1) has 130 bytes at most\n", u.name.c_str());
                return false;
            }
            if (o.code != 1) len6 += 4 + o.data.size();
        }
        if (len4 > 1000 || len6 > 900) {
            std::fprintf(stderr, "uplink %s: the %s options given are too long for one message (%zu bytes, %d at most)\n",
                         u.name.c_str(), len4 > 1000 ? "DHCP" : "DHCPv6", len4 > 1000 ? len4 : len6, len4 > 1000 ? 1000 : 900);
            return false;
        }
        // A priority is carried by the VLAN tag: without one there is nowhere to put it.
        if ((u.dhcp_prio >= 0 || u.nd_prio >= 0) && !u.tag.vid) {
            std::fprintf(stderr, "uplink %s: an 802.1p priority (--wan-dhcp-prio, --wan-nd-prio) needs a VLAN on the uplink\n",
                         u.name.c_str());
            return false;
        }
        if (u.dhcp_prio >= 0 && !u.dhcp && !u.dhcp6) {
            std::fprintf(stderr, "uplink %s: --wan-dhcp-prio without DHCP or DHCPv6 on the uplink\n", u.name.c_str());
            return false;
        }
        if (u.dhcp_release && !u.dhcp && !u.dhcp6) {
            std::fprintf(stderr, "uplink %s: --wan-dhcp-release (dhcp-release=on) without DHCP or DHCPv6 on the uplink\n",
                         u.name.c_str());
            return false;
        }
        // The answers of the DHCP server come to UDP port 68 of the address it gave.
        if (u.dhcp && c.nat_port_first <= 68) {
            std::fprintf(stderr, "uplink %s takes its address by DHCP: UDP port 68 is the client's, keep it out of "
                                 "--nat-ports\n", u.name.c_str());
            return false;
        }
        // The MAC address is the port's: two uplinks of one port (two VLANs) cannot differ.
        for (unsigned j = 0; j < c.nwan; j++)
            if (j != i && c.wan[j].dev == u.dev && u.mac_set &&
                (!c.wan[j].mac_set || !rte_is_same_ether_addr(&c.wan[j].mac, &u.mac))) {
                std::fprintf(stderr, "uplinks %s and %s are on the same port: give both the same mac=\n", u.name.c_str(),
                             c.wan[j].name.c_str());
                return false;
            }
        if (!u.dhcp && !u.has(u.gw)) {
            if (u.name == "wan") std::fprintf(stderr, "--wan-gw must be inside the WAN subnet\n");
            else std::fprintf(stderr, "uplink %s: gw= must be inside the subnet of ip=\n", u.name.c_str());
            return false;
        }
        // Two uplinks may well have the same subnet and the same gateway
        // address (two access boxes with the same factory settings): what
        // tells them apart is the link, so that must differ.
        for (unsigned j = 0; j < i; j++)
            if (c.wan[j].dev == u.dev && c.wan[j].tag.carries(u.tag.vid, u.tag.outer)) {
                std::fprintf(stderr, "uplinks %s and %s are on the same port and the same VLAN\n", c.wan[j].name.c_str(),
                             u.name.c_str());
                return false;
            }
        if (!u.nat_ip) c.wan[i].nat_ip = u.ip;
        if (u.dhcp6 && u.gw6.zero()) c.wan[i].gw6_auto = true;
        c.dyn = c.dyn || u.dhcp || u.dhcp6 || c.wan[i].gw6_auto || u.ip6_auto;
    }
    if (c.idle_intr == Config::INTR_ON && !c.idle_sleep_us) {
        std::fprintf(stderr, "--idle-interrupt on with --idle-sleep 0: an lcore that never stops polling waits for nothing\n");
        return false;
    }
    if (!c.lease_file.empty()) {
        bool leases = false;
        for (unsigned i = 0; i < c.nwan; i++) leases = leases || c.wan[i].dhcp || c.wan[i].dhcp6;
        if (!leases) {
            std::fprintf(stderr, "--lease-file: no uplink takes an address by DHCP or a prefix by DHCPv6, there is no lease to keep\n");
            return false;
        }
    }
    std::string perr;
    if (!c.build_ports(perr)) {
        std::fprintf(stderr, "%s\n", perr.c_str());
        return false;
    }
    c.build_pick();
    // IPv6 leaves by one uplink: the LAN prefixes are routed to the router by one provider.
    c.v6 = false;
    bool pd = false;
    for (unsigned i = 0; i < c.nlan; i++) {
        c.v6 = c.v6 || c.lan[i].plen6 != 0 || c.lan[i].pd;
        pd = pd || c.lan[i].pd;
        for (unsigned j = 0; j < i; j++)
            if (c.lan[i].pd && c.lan[j].pd && c.lan[i].pd_id == c.lan[j].pd_id) {
                std::fprintf(stderr, "two LAN networks take the same /64 (pd:%x) of the delegated prefix\n", c.lan[i].pd_id);
                return false;
            }
    }
    unsigned with6 = 0;
    c.up6 = 0;
    for (unsigned i = 0; i < c.nwan; i++) {
        const Uplink& u = c.wan[i];
        const bool has6 = !u.gw6.zero() || u.gw6_auto;
        if (!c.v6 && (u.plen6 || u.ip6_auto || has6)) {
            std::fprintf(stderr, "--wan-ip6, --wan-gw6 and --wan-dhcp6 need an IPv6 prefix on the LAN (--lan-ip6 or --lan-net)\n");
            return false;
        }
        if (!has6 && (u.plen6 || u.ip6_auto)) {
            std::fprintf(stderr, "uplink %s: an IPv6 address needs an IPv6 gateway\n", u.name.c_str());
            return false;
        }
        if (!has6) continue;
        if (with6++) {
            std::fprintf(stderr, "IPv6 on more than one uplink is not supported: the LAN prefixes belong to one provider\n");
            return false;
        }
        c.up6 = i;
        if (u.dhcp6 && !pd) {
            std::fprintf(stderr, "--wan-dhcp6: no LAN network uses the delegated prefix (--lan-ip6 pd, or \",pd:N\" in --lan-net)\n");
            return false;
        }
        if (u.gw6_auto) continue;
        if (u.ip6_auto && !u.gw6.link_local()) {
            std::fprintf(stderr, "uplink %s: with --wan-ip6 auto the gateway is link-local, or learnt too (--wan-gw6 auto)\n", u.name.c_str());
            return false;
        }
        if (!u.gw6.link_local() && !u.has6(u.gw6)) {
            std::fprintf(stderr, "--wan-gw6 must be link-local or inside the --wan-ip6 prefix\n");
            return false;
        }
    }
    if (c.v6 && !with6) {
        std::fprintf(stderr, "an IPv6 prefix on the LAN needs --wan-gw6\n");
        return false;
    }
    for (unsigned i = 0; i < c.nlan; i++)
        if (c.dns6(i).uplink && !c.wan[c.up6].dhcp6) {
            std::fprintf(stderr, "--ra-dns uplink needs --wan-dhcp6 on\n");
            return false;
        }
    if (pd && !c.wan[c.up6].dhcp6) {
        std::fprintf(stderr, "a LAN network takes its prefix from the provider (pd): the uplink needs --wan-dhcp6 on (dhcp6=on)\n");
        return false;
    }
    // Every LAN network is a different link with different addresses, and none of them is an uplink's.
    // (An uplink that takes its address by DHCP has none yet: the lease is checked when it comes.)
    // One exception: the same subnet on several ports of one link, each port
    // with an address of the router of its own. The hosts of that link then
    // have as many gateways as it has ports, and what they send by one comes
    // back by the same one (Worker::lan_via). Such a network is an IPv4
    // address on a port and nothing more: IPv6 stays with the first one.
    c.twins = false;
    auto overlap4 = [](const Net& a, const Net& b) { return a.ip && b.ip && ((a.ip ^ b.ip) & a.mask & b.mask) == 0; };
    auto overlap6 = [](const Net& a, const Net& b) {
        return a.plen6 && b.plen6 && in6_match(a.ip6, b.ip6, RTE_MIN(a.plen6, b.plen6));
    };
    for (unsigned i = 0; i < c.nlan; i++) {
        for (unsigned j = 0; j < c.nwan; j++)
            if (overlap4(c.lan[i], c.wan[j]) || overlap6(c.lan[i], c.wan[j])) {
                std::fprintf(stderr, "a LAN network overlaps the WAN subnet or prefix\n");
                return false;
            }
        for (unsigned j = 0; j < i; j++) {
            if (c.lan[i].dev == c.lan[j].dev && c.lan[i].tag.carries(c.lan[j].tag.vid, c.lan[j].tag.outer)) {
                std::fprintf(stderr, "two LAN networks on the same VLAN%s of one port\n", c.lan[i].tag.vid ? "" : " (untagged)");
                return false;
            }
            const Net& a = c.lan[i], & b = c.lan[j];
            if (overlap6(a, b)) {
                std::fprintf(stderr, "two LAN networks have overlapping subnets or prefixes\n");
                return false;
            }
            if (!overlap4(a, b)) continue;
            if (a.mask != b.mask || a.dev == b.dev) {
                std::fprintf(stderr, "two LAN networks have overlapping subnets or prefixes (the same subnet may be on "
                                     "two ports: with the same prefix length, and an address of the router on each)\n");
                return false;
            }
            if (a.ip == b.ip) {
                std::fprintf(stderr, "LAN networks %s and %s have the same subnet and the same address: on two ports "
                                     "of one link the router needs an address on each\n", b.name.c_str(), a.name.c_str());
                return false;
            }
            if (a.plen6 || a.pd) {
                std::fprintf(stderr, "LAN network %s has the subnet of %s, on another port: it is a second IPv4 "
                                     "address of the router there and takes no IPv6 prefix\n", a.name.c_str(), b.name.c_str());
                return false;
            }
            c.twins = true;
        }
    }
    c.fold_rule_nets(c.fw);
    if (!check_dhcp_servers(c, perr)) {
        std::fprintf(stderr, "%s\n", perr.c_str());
        return false;
    }
    // An uplink rule names LAN hosts.
    for (const UplinkRule& r : c.up_rules) {
        bool lan = false;
        for (unsigned i = 0; i < c.nlan; i++) lan = lan || ((r.src.ip ^ c.lan[i].ip) & r.src.mask & c.lan[i].mask) == 0;
        if (!lan) {
            std::fprintf(stderr, "--uplink-rule: the addresses are in no LAN subnet\n");
            return false;
        }
    }
    if (c.snat.dmz && c.snat.dmz_up >= c.nwan) c.snat.dmz_up = 0;
    if (!check_static(c, c.snat, perr)) {
        std::fprintf(stderr, "%s\n", perr.c_str());
        return false;
    }
    // Rules between LAN networks judge nothing while those are not routed to each other.
    if (c.fw.has(FW_LAN) && !c.lan_routing)
        std::fprintf(stderr, "warning: lan rules without --lan-routing on: the LAN networks do not reach each other, "
                             "the rules judge nothing\n");
    if (c.lan_routing && c.lan_segs() < 2)
        std::fprintf(stderr, "warning: --lan-routing on with one LAN %s: there is nothing to route\n",
                     c.nlan < 2 ? "network" : "subnet");
    if (!check_portmap(c)) {
        std::fprintf(stderr, "--portmap: the range must be inside a LAN subnet\n");
        return false;
    }
    if (c.v6 && !c.fw6 && c.fw.has6())
        std::fprintf(stderr, "warning: --ip6-firewall off: the out and in rules of --fw do not apply to IPv6\n");
    if (c.max_sessions < 16) c.max_sessions = 16;
    return true;
}

// The DHCP servers of the LAN networks: fills in what was left to the
// defaults and refuses what cannot be served.
bool check_dhcp_servers(Config& c, std::string& err) {
    auto text = [](rte_be32_t a) {
        char b[INET_ADDRSTRLEN];
        inet_ntop(AF_INET, &a, b, sizeof b);
        return std::string(b);
    };
    bool uplink_dhcp = false;
    for (unsigned u = 0; u < c.nwan; u++) uplink_dhcp = uplink_dhcp || c.wan[u].dhcp;
    c.dhcpd = false;
    for (unsigned i = 0; i < c.nlan; i++) {
        DhcpServer& d = c.dhcp_srv[i];
        const Net& n = c.lan[i];
        const std::string who = "--lan-dhcp " + n.name;
        if (!d.on) {
            if (!d.hosts.empty()) {
                err = "--lan-dhcp-host " + text(d.hosts[0].ip) + ": LAN network " + n.name + " has no DHCP server (--lan-dhcp " + n.name + ")";
                return false;
            }
            continue;
        }
        // A subnet on several ports is one link: its hosts are served once, by the first of its networks.
        if (c.lan_seg(i) != i) {
            err = who + ": this network has the subnet of " + c.lan[c.lan_seg(i)].name + ", on another port of the same link: "
                  "the DHCP server of the subnet is the one of " + c.lan[c.lan_seg(i)].name;
            return false;
        }
        const uint32_t base = rte_be_to_cpu_32(n.ip & n.mask), size = ~rte_be_to_cpu_32(n.mask) + 1;
        auto host_addr = [&](rte_be32_t a) {
            const uint32_t x = rte_be_to_cpu_32(a);
            return n.has(a) && x != base && x != base + size - 1;
        };
        if (!d.first) {  // the upper half of the subnet, or its last addresses when that is more than a range may have
            d.first = rte_cpu_to_be_32(base + size - RTE_MIN(size / 2, 65536u));
            d.last = rte_cpu_to_be_32(base + size - 2);
        }
        const uint32_t first = rte_be_to_cpu_32(d.first), last = rte_be_to_cpu_32(d.last);
        if (!host_addr(d.first) || !host_addr(d.last) || first > last) {
            err = who + ": range=" + text(d.first) + "-" + text(d.last) + " is not a range of host addresses of " +
                  text(n.ip & n.mask) + "/" + std::to_string(__builtin_popcount(n.mask));
            return false;
        }
        if (last - first >= 65536) { err = who + ": a range has 65536 addresses at most"; return false; }
        for (rte_be32_t r : d.routers)
            if (!host_addr(r)) { err = who + ": router=" + text(r) + " is not a host address of the network"; return false; }
        if (d.dns_from == DhcpServer::DNS_DEFAULT) d.dns_from = uplink_dhcp ? DhcpServer::DNS_UPLINK : DhcpServer::DNS_NONE;
        else if (d.dns_from == DhcpServer::DNS_UPLINK && !uplink_dhcp) {
            err = who + ": dns=uplink, but no uplink takes its address by DHCP: there is no provider to learn the servers from";
            return false;
        }
        size_t len = 0;
        for (const DhcpOpt& o : d.opts) len += 2 + o.data.size();
        if (len > 800) { err = who + ": the options given are too long for one message (" + std::to_string(len) + " bytes, 800 at most)"; return false; }
        for (size_t a = 0; a < d.hosts.size(); a++) {
            const DhcpHost& h = d.hosts[a];
            const std::string hw = "--lan-dhcp-host " + text(h.ip);
            if (!host_addr(h.ip) || c.lan_ip(h.ip)) { err = hw + ": not a host address of the network, or the router's own"; return false; }
            for (size_t b = 0; b < a; b++)
                if (d.hosts[b].ip == h.ip || rte_is_same_ether_addr(&d.hosts[b].mac, &h.mac)) {
                    err = hw + ": the address or the MAC address is in another --lan-dhcp-host of the network";
                    return false;
                }
        }
        c.dhcpd = true;
    }
    if (!c.dhcpd_leases.empty() && !c.dhcpd) {
        err = "--lan-dhcp-leases: no LAN network has a DHCP server (--lan-dhcp), there is no lease to keep";
        return false;
    }
    return true;
}

bool check_static(const Config& c, const StaticNat& snat, std::string& err) {
    // A forward or the DMZ host names a host the router reaches on the LAN.
    auto lan_host = [&c](rte_be32_t a) {
        int i = c.lan_of(a);
        return i >= 0 && !c.lan_ip(a) && (a & ~c.lan[i].mask) && (a | c.lan[i].mask) != 0xffffffffu;
    };
    for (const Forward& f : snat.fwd) {
        if (!lan_host(f.host)) { err = "forward: the host must be a host address of a LAN subnet"; return false; }
        if (f.up >= c.nwan) { err = "forward: no such uplink"; return false; }
    }
    if (snat.dmz && !lan_host(snat.dmz)) { err = "dmz-host must be a host address of a LAN subnet"; return false; }
    if (snat.dmz && snat.dmz_up >= c.nwan) { err = "dmz-host: no such uplink"; return false; }
    // The answers of a DHCP server come to UDP port 68 of the address it gave.
    for (unsigned u = 0; u < c.nwan; u++)
        if (c.wan[u].dhcp && snat.reserved(u, P_UDP, 68)) {
            err = "uplink " + c.wan[u].name + " takes its address by DHCP: UDP port 68 is the client's, keep it out of the forwards";
            return false;
        }
    return true;
}

uint32_t Config::dhcp_capacity(unsigned net) const {
    const DhcpServer& s = dhcp_srv[net];
    if (!s.on) return 0;
    const uint32_t first = rte_be_to_cpu_32(s.first), last = rte_be_to_cpu_32(s.last);
    // Not given from the range (Worker::dhcpd_make): the router's addresses
    // on the subnet, the gateways the hosts are told, the hosts with an address of their own.
    std::vector<uint32_t> kept;
    auto keep = [&](rte_be32_t a) {
        const uint32_t x = rte_be_to_cpu_32(a);
        if (x >= first && x <= last) kept.push_back(x);
    };
    for (unsigned j = 0; j < nlan; j++) if (lan[net].has(lan[j].ip)) keep(lan[j].ip);
    for (rte_be32_t r : s.routers) keep(r);
    for (const DhcpHost& h : s.hosts) keep(h.ip);
    std::sort(kept.begin(), kept.end());
    kept.erase(std::unique(kept.begin(), kept.end()), kept.end());
    return last - first + 1 - static_cast<uint32_t>(kept.size()) + static_cast<uint32_t>(s.hosts.size());
}

bool Config::build_ports(std::string& err) {
    nports = 0;
    std::memset(dev_side, LAN, sizeof dev_side);
    auto place = [&](Net& n, Side side, const char* what) {
        for (unsigned i = 0; i < nports; i++)
            if (ports[i].id == n.dev) {
                if (ports[i].side != side) {
                    err = "port " + std::to_string(n.dev) + " carries both a LAN network and an uplink: " + what +
                          " needs a port of its own side";
                    return false;
                }
                n.port = static_cast<uint8_t>(i);
                return true;
            }
        if (n.dev >= RTE_MAX_ETHPORTS) { err = "port " + std::to_string(n.dev) + " does not exist"; return false; }
        if (nports == MAX_PORTS) { err = "too many ports (" + std::to_string(MAX_PORTS) + " at most)"; return false; }
        ports[nports] = Port{n.dev, side};
        dev_side[n.dev] = side;
        n.port = static_cast<uint8_t>(nports++);
        return true;
    };
    // The LAN port first, then the first uplink's: the order of a router with two ports.
    if (!place(lan[0], LAN, "the LAN") || !place(wan[0], WAN, ("uplink " + wan[0].name).c_str())) return false;
    for (unsigned i = 1; i < nlan; i++)
        if (!place(lan[i], LAN, "a LAN network")) return false;
    for (unsigned i = 1; i < nwan; i++)
        if (!place(wan[i], WAN, ("uplink " + wan[i].name).c_str())) return false;
    return true;
}

// For each set of alive uplinks, which uplink each of 256 groups of hosts
// uses. Every (group, uplink) pair has a fixed score, a random number drawn
// once and stretched by the weight of the uplink; a group goes to the best
// score among the uplinks it may use. So an uplink that dies moves its own
// hosts only, they come back to it when it returns, and the shares follow
// the weights (weighted rendezvous hashing).
void Config::build_pick() {
    for (uint32_t alive = 0; alive < (1u << MAX_WAN); alive++) {
        const uint32_t use = alive & all_up() ? alive & all_up() : all_up();  // none alive: as if all were
        unsigned best = 255;
        for (unsigned u = 0; u < nwan; u++)
            if ((use >> u & 1) && wan[u].priority < best) best = wan[u].priority;
        for (unsigned g = 0; g < 256; g++) {
            double top = -1;
            uint8_t who = 0;
            for (unsigned u = 0; u < nwan; u++) {
                if (!(use >> u & 1) || wan[u].priority != best) continue;
                uint32_t h = (g * 0x9E3779B1u) ^ ((u + 1) * 0x85EBCA6Bu);
                h ^= h >> 15; h *= 0xC2B2AE35u; h ^= h >> 13; h *= 0x27D4EB2Fu; h ^= h >> 16;
                const double x = (h + 1.0) / 4294967297.0;  // in (0, 1)
                const double score = -static_cast<double>(wan[u].weight) / std::log(x);
                if (score > top) { top = score; who = static_cast<uint8_t>(u); }
            }
            pick_tab_[alive][g] = who;
        }
    }
}

}  // namespace nr
