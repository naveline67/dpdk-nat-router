// The DHCP server of the LAN networks (RFC 2131, options of RFC 2132): the
// hosts of a network that has one (--lan-dhcp) get their address, the subnet,
// the gateway and the DNS servers from the router.
//
// All of it is worker 0's, off the packet path, like the clients of dhcp.cpp.
// A host that has no address asks everyone, from 0.0.0.0 port 68: the NIC
// gives such a frame to the worker its hash names, which passes it to worker
// 0 over the ring the answers of the provider take (Shared::ctl), at a
// limited rate. A renewal is sent to the router's address and comes the same
// way. Worker 0 answers between two bursts (dhcpd_in) and looks at its
// timers in tick(). The leases are its own; the main lcore gets a copy when
// they change (Shared::dhcpd_rows), for the file that keeps them from one run
// to the next and for the list the control socket prints.
//
// What is not served: requests that came through a relay (giaddr), BOOTP
// without a message type, and option overload.
#include <arpa/inet.h>
#include <netinet/in.h>

#include <algorithm>
#include <cctype>
#include <cstdio>
#include <memory>

#include <rte_ip.h>
#include <rte_ring.h>

#include "worker.hpp"

namespace nr {

namespace {
constexpr unsigned ETH = sizeof(rte_ether_hdr);
constexpr rte_be16_t BE_IPV4 = RTE_BE16(RTE_ETHER_TYPE_IPV4);
constexpr uint8_t TOS_CONTROL = 0xc0;  // DSCP CS6, as the clients of dhcp.cpp
constexpr unsigned BOOTP = 236, BOOTP_MIN = 300;
constexpr uint32_t COOKIE = 0x63825363;
enum : uint8_t { DISCOVER = 1, OFFER = 2, REQUEST = 3, DECLINE = 4, ACK = 5, NAK = 6, RELEASE = 7, INFORM = 8 };
enum : uint8_t { O_MASK = 1, O_ROUTER = 3, O_DNS = 6, O_HOSTNAME = 12, O_DOMAIN = 15, O_BROADCAST = 28, O_REQUESTED = 50,
                 O_LEASE = 51, O_TYPE = 53, O_SERVER = 54, O_MAX_MSG = 57, O_T1 = 58, O_T2 = 59, O_CLIENT_ID = 61 };
// How long an offer is kept for the host it was made to, and how long an
// address that someone uses without a lease is left alone.
constexpr uint64_t OFFER_MS = 60000, CONFLICT_MS = 600000;
// The requests a worker passes to worker 0 in a second: what a network that
// comes back from a power cut sends, not what a host that floods does.
constexpr unsigned PASS_PER_S = 200;
// The longest message a host takes when it does not say (RFC 2131, section 2).
constexpr unsigned MSG_DEFAULT = 576;
// The lease of a host that could not be told any DNS server, because the
// servers are the provider's (dns=uplink) and the uplink has no lease yet: a
// router that has just started. The host asks again half that time later,
// and is told them then, instead of half a day without.
constexpr uint32_t DNS_WAIT_S = 60;

uint32_t be32(const uint8_t* p) { return rte_be_to_cpu_32(ld32(p)); }
uint16_t be16(const uint8_t* p) { return rte_be_to_cpu_16(ld16(p)); }
void w16(uint8_t* p, uint16_t v) { put<uint16_t>(p, rte_cpu_to_be_16(v)); }
void w32(uint8_t* p, uint32_t v) { put<uint32_t>(p, rte_cpu_to_be_32(v)); }

struct Ip4Text {
    char s[INET_ADDRSTRLEN];
    explicit Ip4Text(rte_be32_t a) { inet_ntop(AF_INET, &a, s, sizeof s); }
};
struct MacText {
    char s[RTE_ETHER_ADDR_FMT_SIZE];
    explicit MacText(const rte_ether_addr& a) {
        rte_ether_format_addr(s, sizeof s, &a);
        for (char* p = s; *p; p++) *p = static_cast<char>(std::tolower(static_cast<unsigned char>(*p)));
    }
};

struct Freed {
    rte_mbuf* m;
    ~Freed() { rte_pktmbuf_free(m); }
};

// A host name as a host gives it, made fit for a line of text: letters,
// digits, '-', '.' and '_', 31 characters at most.
std::string host_name(const uint8_t* v, unsigned len) {
    std::string s;
    for (unsigned i = 0; i < len && v[i] && s.size() < 31; i++) {
        const char ch = static_cast<char>(v[i]);
        s += std::isalnum(static_cast<unsigned char>(ch)) || ch == '-' || ch == '.' || ch == '_' ? ch : '-';
    }
    return s;
}

// Where a host starts to look for a free address of the range: the same
// place at every run, so that a host gets its address again when it is free
// even if nothing remembered it. (Not the hash of a table: which keys fall
// together gains nobody anything here.)
uint32_t start_of(const std::string& id) {
    uint32_t h = 2166136261u;
    for (const char ch : id) h = (h ^ static_cast<uint8_t>(ch)) * 16777619u;
    return h ^ h >> 15;
}
}  // namespace

// What a request says.
struct Worker::DhcpdReq {
    uint8_t type = 0;
    bool bcast = false;        // the host cannot take a frame sent to an address it does not have yet
    bool has_server = false;
    uint32_t xid = 0;
    rte_be32_t ciaddr = 0, requested = 0, server = 0;
    uint32_t lease_want = 0;   // seconds, 0 = none named
    uint16_t max_msg = MSG_DEFAULT;
    rte_ether_addr mac{};      // the client hardware address of the message
    rte_ether_addr from{};     // the sender of the frame
    uint8_t chaddr[16] = {};
    std::string id, name;
};

// Worker 0 of a router with a DHCP server: one pool per network that has one.
void Worker::dhcpd_make() {
    const Config& c = sh_.cfg;
    dhcpd_ = std::make_unique<Dhcpd>();
    Dhcpd& d = *dhcpd_;
    for (int8_t& x : d.of_net) x = -1;
    for (unsigned i = 0; i < c.nlan; i++) {
        const DhcpServer& s = c.dhcp_srv[i];
        if (!s.on) continue;
        d.of_net[i] = static_cast<int8_t>(d.pool.size());
        DhcpdPool& p = d.pool.emplace_back();
        p.net = i;
        p.first = rte_be_to_cpu_32(s.first);
        p.last = rte_be_to_cpu_32(s.last);
        p.range.resize(p.last - p.first + 1);
        p.fixed.resize(s.hosts.size());
        // Not given from the range: the addresses of the router on the
        // subnet, the gateways the hosts are told, and the hosts that have
        // an address of their own.
        auto keep = [&p](rte_be32_t a) {
            const uint32_t x = rte_be_to_cpu_32(a);
            if (x >= p.first && x <= p.last) p.range[x - p.first].fixed = true;
        };
        for (unsigned j = 0; j < c.nlan; j++) if (c.lan[i].has(c.lan[j].ip)) keep(c.lan[j].ip);
        for (rte_be32_t r : s.routers) keep(r);
        for (size_t h = 0; h < s.hosts.size(); h++) {
            keep(s.hosts[h].ip);
            p.fixed[h].fixed = true;
            p.fixed[h].mac = s.hosts[h].mac;
            p.fixed[h].name = s.hosts[h].name;
        }
    }
}

// An IPv4 frame sent to everyone on a LAN network that has a server: a
// request to it? True when the frame was taken (dhcp4_for_us).
bool Worker::dhcpd_wants(rte_mbuf* m) {
    Pkt p;
    if (!parse(m, p) || p.ip[IPH_PROTO] != IPPROTO_UDP || (ld16(p.ip + IPH_FRAG) & RTE_BE16(0x3fff)) || p.l4_len < 8 ||
        ld16(p.l4 + 2) != RTE_BE16(DHCP_SERVER_PORT))
        return false;
    dhcpd_pass(m);
    return true;
}

// A packet from a LAN host to an address of the router (ip4_in): a renewal,
// which a host sends to the server itself? True when the packet was taken.
bool Worker::dhcpd_unicast(rte_mbuf* m, const Pkt& p) {
    const Config& c = sh_.cfg;
    if (!c.dhcp_srv[m->vlan_tci].on || ld32(p.ip + IPH_DST) != c.lan[m->vlan_tci].ip || p.ip[IPH_PROTO] != IPPROTO_UDP ||
        (ld16(p.ip + IPH_FRAG) & RTE_BE16(0x3fff)) || p.l4_len < 8 || ld16(p.l4 + 2) != RTE_BE16(DHCP_SERVER_PORT))
        return false;
    dhcpd_pass(m);
    return true;
}

// A request for the server, from whichever worker has it, to worker 0, which
// queues its own too: the server runs between two bursts.
void Worker::dhcpd_pass(rte_mbuf* m) {
    if (now_ - ds_window_ >= 1000) {
        ds_window_ = now_;
        ds_count_ = 0;
        std::memset(ds_station_, 0, sizeof ds_station_);
    }
    // Keyed buckets bound memory even when source addresses keep changing.
    const auto& src = rte_pktmbuf_mtod(m, const rte_ether_hdr*)->src_addr;
    uint64_t mac = 0;
    std::memcpy(&mac, src.addr_bytes, RTE_ETHER_ADDR_LEN);
    auto& count = ds_station_[keyed_hash(mac, m->vlan_tci) % RTE_DIM(ds_station_)];
    if (count >= 16 || ds_count_ >= PASS_PER_S) return drop(m, st.dhcpd_drop);
    ++count;
    ++ds_count_;
    if (id != 0) st.handoff++;
    if (!sh_.ctl || rte_ring_mp_enqueue(sh_.ctl, m) != 0) return drop(m, st.handoff_drop);
    if (id != 0) sh_.wake(0);
}

// The address of a lease.
static rte_be32_t lease_ip(const Config& c, const DhcpdPool& p, uint32_t ref) {
    if (ref & DhcpdPool::FIXED) return c.dhcp_srv[p.net].hosts[ref & ~DhcpdPool::FIXED].ip;
    return rte_cpu_to_be_32(p.first + ref);
}

static std::string station(const rte_ether_addr& mac) {
    return std::string(reinterpret_cast<const char*>(mac.addr_bytes), RTE_ETHER_ADDR_LEN);
}

// Nobody's again. (A host of the configuration keeps its place and its name.)
void Worker::dhcpd_free(DhcpdPool& p, uint32_t ref) {
    DhcpdLease& l = p.at(ref);
    if (l.state == DhcpdLease::PROBING) {
        auto& pr = dhcpd_->probes;
        pr.erase(std::remove(pr.begin(), pr.end(), std::make_pair(static_cast<uint32_t>(&p - dhcpd_->pool.data()), ref)), pr.end());
    }
    if (l.state == DhcpdLease::BOUND) dhcpd_->dirty = true;
    if (!(ref & DhcpdPool::FIXED)) {
        if (auto it = p.by_id.find(l.id); it != p.by_id.end() && it->second == ref) p.by_id.erase(it);
        const auto key = station(l.mac);
        if (auto it = p.by_mac.find(key); it != p.by_mac.end() && it->second == ref) p.by_mac.erase(it);
        if (auto it = p.declined.find(key); it != p.declined.end() && it->second == ref) p.declined.erase(it);
        l.mac = rte_ether_addr{};
        l.name.clear();
    }
    l.id.clear();
    l.state = DhcpdLease::FREE;
    l.end = 0;
}

bool Worker::dhcpd_revoke(rte_be32_t ip) {
    if (!dhcpd_) return false;
    for (auto& p : dhcpd_->pool) {
        const auto& hosts = sh_.cfg.dhcp_srv[p.net].hosts;
        uint32_t ref = DHCPD_NONE;
        const uint32_t addr = rte_be_to_cpu_32(ip);
        if (addr >= p.first && addr <= p.last) ref = addr - p.first;
        for (uint32_t i = 0; i < hosts.size(); i++)
            if (hosts[i].ip == ip) ref = DhcpdPool::FIXED | i;
        if (ref == DHCPD_NONE || p.at(ref).state != DhcpdLease::BOUND) continue;
        dhcpd_free(p, ref);
        p.full_until = 0;
        dhcpd_publish();
        return true;
    }
    return false;
}

// Only worker 0 uses the reservations and their lease indices. Stage all
// networks first. Unrelated leases, probes and declines stay in place.
bool Worker::dhcpd_update(Config& next) {
    if (!dhcpd_) return true;
    auto busy = [this](const DhcpdLease& l) {
        return l.state == DhcpdLease::PROBING || (l.state != DhcpdLease::FREE && l.end > now_);
    };
    std::vector<DhcpdLease> fixed[MAX_LAN];
    bool changed[MAX_LAN]{};
    for (auto& p : dhcpd_->pool) {
        const auto& old = sh_.cfg.dhcp_srv[p.net].hosts;
        const auto& hosts = next.dhcp_srv[p.net].hosts;
        auto same = [](const DhcpHost& a, const DhcpHost& b) {
            return a.ip == b.ip && rte_is_same_ether_addr(&a.mac, &b.mac);
        };
        if (std::equal(old.begin(), old.end(), hosts.begin(), hosts.end(), [&](const auto& a, const auto& b) {
                return same(a, b) && a.name == b.name;
            })) continue;
        changed[p.net] = true;
        for (size_t i = 0; i < old.size(); i++)
            if (busy(p.fixed[i]) && std::none_of(hosts.begin(), hosts.end(), [&](const auto& h) { return same(old[i], h); }))
                return false;
        for (const auto& h : hosts) {
            auto& l = fixed[p.net].emplace_back();
            const auto it = std::find_if(old.begin(), old.end(), [&](const auto& a) { return same(a, h); });
            if (it != old.end()) l = p.fixed[it - old.begin()];
            else {
                const uint32_t addr = rte_be_to_cpu_32(h.ip);
                if (addr >= p.first && addr <= p.last && busy(p.range[addr - p.first])) return false;
                const auto m = p.by_mac.find(station(h.mac));
                if (m != p.by_mac.end() && busy(p.at(m->second))) return false;
            }
            l.fixed = true;
            l.mac = h.mac;
            l.name = h.name;
        }
    }
    for (auto& p : dhcpd_->pool) {
        if (!changed[p.net]) continue;
        auto& s = sh_.cfg.dhcp_srv[p.net];
        auto mark = [&](rte_be32_t ip, bool reserve) {
            const uint32_t addr = rte_be_to_cpu_32(ip);
            if (addr < p.first || addr > p.last) return;
            if (reserve) dhcpd_free(p, addr - p.first);
            p.range[addr - p.first].fixed = reserve;
        };
        for (const auto& h : s.hosts) mark(h.ip, false);
        for (const auto& h : next.dhcp_srv[p.net].hosts) {
            mark(h.ip, true);
            const auto it = p.by_mac.find(station(h.mac));
            if (it != p.by_mac.end()) dhcpd_free(p, it->second);
        }
        for (auto ip : s.routers) mark(ip, true);
        p.fixed.swap(fixed[p.net]);
        p.full_until = 0;
        dhcpd_->dirty = true;
    }
    // The configuration vectors follow at the worker barrier before publication.
    return true;
}

// The lease this host has or is being offered: NONE when it has none. A host
// of the configuration has the one of its address, and nothing else.
uint32_t Worker::dhcpd_find(DhcpdPool& p, const DhcpdReq& r) {
    const DhcpServer& s = sh_.cfg.dhcp_srv[p.net];
    const auto it = p.by_id.find(r.id);
    for (size_t h = 0; h < s.hosts.size(); h++)
        if (rte_is_same_ether_addr(&s.hosts[h].mac, &r.mac)) {
            if (it != p.by_id.end()) dhcpd_free(p, it->second);  // what it had before the configuration named it
            return DhcpdPool::FIXED | static_cast<uint32_t>(h);
        }
    return it == p.by_id.end() ? DHCPD_NONE : it->second;
}

// Can this address of the range be given to a host that asks for one? One
// whose offer nobody took, or that was left alone long enough, is free again.
bool Worker::dhcpd_usable(DhcpdPool& p, uint32_t i) {
    DhcpdLease& l = p.range[i];
    if (l.fixed) return false;
    if ((l.state == DhcpdLease::OFFERED || l.state == DhcpdLease::CONFLICT) && now_ >= l.end) dhcpd_free(p, i);
    return l.state == DhcpdLease::FREE;
}

// An address of the range for a host that has none: the one it names when
// that is free, else the first free one from the place its identifier gives,
// else the one whose lease ran out longest ago. NONE when there is none.
uint32_t Worker::dhcpd_choose(DhcpdPool& p, const DhcpdReq& r) {
    const uint32_t n = static_cast<uint32_t>(p.range.size());
    uint32_t got = DHCPD_NONE;
    const uint32_t want = rte_be_to_cpu_32(r.requested);
    if (r.requested && want >= p.first && want <= p.last && dhcpd_usable(p, want - p.first)) got = want - p.first;
    // A pool that had nothing a moment ago is not searched again at once:
    // the search looks at every address.
    if (got == DHCPD_NONE && now_ >= p.full_until) {
        const uint32_t start = start_of(r.id) % n;
        for (uint32_t k = 0; k < n && got == DHCPD_NONE; k++)
            if (const uint32_t i = start + k < n ? start + k : start + k - n; dhcpd_usable(p, i)) got = i;
        if (got == DHCPD_NONE) {
            uint64_t oldest = now_;
            for (const auto& [key, ref] : p.by_id) {
                const DhcpdLease& l = p.at(ref);
                if (!(ref & DhcpdPool::FIXED) && l.state == DhcpdLease::BOUND && l.end <= oldest) {
                    oldest = l.end;
                    got = ref;
                }
            }
            if (got != DHCPD_NONE) dhcpd_free(p, got);
            else p.full_until = now_ + 1000;
        }
    }
    if (got == DHCPD_NONE) {
        st.dhcpd_full++;
        if (now_ >= p.full_said) {
            p.full_said = now_ + 60000;
            sh_.events.say("DHCP server, %s: no address left to give to %s, every address of the range is someone's",
                           sh_.cfg.lan[p.net].name.c_str(), MacText(r.mac).s);
        }
        return got;
    }
    DhcpdLease& l = p.range[got];
    l.id = r.id;
    l.mac = r.mac;
    l.name = r.name;
    p.by_id[r.id] = got;
    p.by_mac[station(r.mac)] = got;
    return got;
}

// A request, on worker 0.
void Worker::dhcpd_in(rte_mbuf* m) {
    const Config& c = sh_.cfg;
    const Freed done{m};
    const unsigned net = m->vlan_tci;
    Pkt p;
    if (!dhcpd_ || net >= c.nlan || dhcpd_->of_net[net] < 0) return;
    auto bad = [this] { st.dhcpd_drop++; };
    if (m->nb_segs != 1 || !parse(m, p) || !ip_hdr_csum_ok(p.ip) || p.ip[IPH_PROTO] != IPPROTO_UDP ||
        (ld16(p.ip + IPH_FRAG) & RTE_BE16(0x3fff)) || p.l4_len < 8)
        return bad();
    const unsigned ulen = be16(p.l4 + 4);
    if (ulen < 8 + BOOTP + 4 || ulen > p.l4_len || ld16(p.l4 + 2) != RTE_BE16(DHCP_SERVER_PORT)) return bad();
    if (ld16(p.l4 + UDP_CSUM) && rte_ipv4_udptcp_cksum_verify(reinterpret_cast<const rte_ipv4_hdr*>(p.ip), p.l4) != 0) return bad();
    const Net& n = c.lan[net];
    const rte_be32_t dip = ld32(p.ip + IPH_DST);
    if (dip != 0xffffffff && dip != n.ip && dip != (n.ip | ~n.mask)) return bad();
    const uint8_t* b = p.l4 + 8;
    const unsigned blen = ulen - 8;
    // A request, on Ethernet, with options, not through a relay.
    if (b[0] != 1 || b[1] != 1 || b[2] != RTE_ETHER_ADDR_LEN || be32(b + BOOTP) != COOKIE || ld32(b + 24) != 0) return bad();
    DhcpdReq r;
    std::memcpy(r.mac.addr_bytes, b + 28, RTE_ETHER_ADDR_LEN);
    std::memcpy(r.chaddr, b + 28, 16);
    if (!rte_is_unicast_ether_addr(&r.mac) || rte_is_zero_ether_addr(&r.mac)) return bad();
    r.from = rte_pktmbuf_mtod(m, const rte_ether_hdr*)->src_addr;
    if (!rte_is_same_ether_addr(&r.from, &r.mac)) return bad();
    r.xid = be32(b + 4);
    r.bcast = b[10] & 0x80;
    r.ciaddr = ld32(b + 12);
    const uint8_t* cid = nullptr;
    unsigned cid_len = 0;
    for (unsigned o = BOOTP + 4; o < blen;) {
        const uint8_t code = b[o];
        if (code == 0) { o++; continue; }
        if (code == 255 || o + 2 > blen) break;
        const unsigned len = b[o + 1];
        if (o + 2 + len > blen) break;
        const uint8_t* v = b + o + 2;
        if (code == O_TYPE && len >= 1) r.type = v[0];
        else if (code == O_REQUESTED && len >= 4) r.requested = ld32(v);
        else if (code == O_SERVER && len >= 4) { r.server = ld32(v); r.has_server = true; }
        else if (code == O_LEASE && len >= 4) r.lease_want = be32(v);
        else if (code == O_MAX_MSG && len >= 2) r.max_msg = be16(v);
        else if (code == O_CLIENT_ID) { cid = v; cid_len = len; }
        else if (code == O_HOSTNAME) r.name = host_name(v, len);
        o += 2 + len;
    }
    r.id = Dhcpd::key_of(cid, cid_len, r.mac);
    r.max_msg = static_cast<uint16_t>(RTE_MIN(RTE_MAX(r.max_msg, MSG_DEFAULT), WAN_MTU));
    st.dhcpd_rx++;
    DhcpdPool& pool = dhcpd_->pool[dhcpd_->of_net[net]];
    const DhcpServer& s = c.dhcp_srv[net];
    const auto key = station(r.mac);
    if (auto it = pool.by_id.find(r.id); it != pool.by_id.end() && !rte_is_same_ether_addr(&pool.at(it->second).mac, &r.mac))
        return bad();
    // Changing option 61 cannot allocate another address for the same station.
    if (auto it = pool.by_mac.find(key); it != pool.by_mac.end() && !pool.by_id.contains(r.id)) {
        auto& lease = pool.at(it->second);
        if (r.type != DISCOVER && r.type != REQUEST) return bad();
        pool.by_id.erase(lease.id);
        lease.id = r.id;
        pool.by_id[r.id] = it->second;
        if (lease.state == DhcpdLease::BOUND) dhcpd_->dirty = true;
    }
    switch (r.type) {
    case DISCOVER:
        return dhcpd_discover(pool, r);
    case REQUEST: {
        // Three kinds (RFC 2131, 4.3.2). With a server named: the answer to
        // an offer, ours or someone else's. Without: the host asks for the
        // address it remembers (option 50) or the one it has (ciaddr).
        uint32_t ref = dhcpd_find(pool, r);
        if (r.has_server && r.server != n.ip) {  // it took the offer of another server
            if (ref != DHCPD_NONE && (pool.at(ref).state == DhcpdLease::OFFERED || pool.at(ref).state == DhcpdLease::PROBING))
                dhcpd_free(pool, ref);
            return;
        }
        const rte_be32_t addr = r.requested ? r.requested : r.ciaddr;
        if (!addr) return bad();
        const bool mine = ref != DHCPD_NONE && lease_ip(c, pool, ref) == addr &&
                          (pool.at(ref).state == DhcpdLease::OFFERED || pool.at(ref).state == DhcpdLease::BOUND);
        if (mine) return dhcpd_bind(pool, ref, r);
        // No lease says the address is this host's. When it answers an
        // offer, the offer is gone. Otherwise, a server that is the only one
        // of its network (authoritative) gives the address when it is free,
        // which is what a server that lost its leases has to do, and says no
        // when it is not; one that is not the only one says nothing.
        if (!r.has_server) {
            if (!s.authoritative) return;
            const uint32_t x = rte_be_to_cpu_32(addr);
            if (ref == DHCPD_NONE && x >= pool.first && x <= pool.last && dhcpd_usable(pool, x - pool.first)) {
                ref = x - pool.first;
                DhcpdLease& l = pool.range[ref];
                l.id = r.id;
                l.mac = r.mac;
                pool.by_id[r.id] = ref;
                pool.by_mac[station(r.mac)] = ref;
                return dhcpd_bind(pool, ref, r);
            }
        }
        st.dhcpd_nak++;
        return dhcpd_send(pool, NAK, r, 0, 0);
    }
    case DECLINE: {
        // The host found someone else with the address it was given.
        const uint32_t ref = dhcpd_find(pool, r);
        if (ref == DHCPD_NONE || !r.requested || lease_ip(c, pool, ref) != r.requested) return;
        if (!pool.at(ref).active(now_) || !r.has_server || r.server != n.ip) return bad();
        if (auto it = pool.declined.find(key); it != pool.declined.end() && pool.at(it->second).end > now_) return bad();
        sh_.events.say("DHCP server, %s: %s declines %s, someone else uses it: not given for %lu s", n.name.c_str(),
                       MacText(r.mac).s, Ip4Text(r.requested).s, CONFLICT_MS / 1000);
        dhcpd_conflict(pool, ref);
        pool.at(ref).mac = r.mac;
        pool.declined[key] = ref;
        return;
    }
    case RELEASE: {
        // Given back: the lease has run out, and stays the address this host had.
        const uint32_t ref = dhcpd_find(pool, r);
        if (ref == DHCPD_NONE || lease_ip(c, pool, ref) != r.ciaddr) return;
        DhcpdLease& l = pool.at(ref);
        if (!l.active(now_)) return;
        l.end = now_;
        dhcpd_->dirty = true;
        sh_.events.say("DHCP server, %s: %s gives %s back", n.name.c_str(), MacText(r.mac).s, Ip4Text(r.ciaddr).s);
        return;
    }
    case INFORM:
        // A host with an address of its own asks for the rest.
        if (!r.ciaddr || !n.has(r.ciaddr)) return;
        return dhcpd_send(pool, ACK, r, 0, 0);
    default:
        return bad();
    }
}

// A host asks who has an address for it.
void Worker::dhcpd_discover(DhcpdPool& pool, const DhcpdReq& r) {
    const Config& c = sh_.cfg;
    const DhcpServer& s = c.dhcp_srv[pool.net];
    uint32_t ref = dhcpd_find(pool, r);
    const bool fresh = ref == DHCPD_NONE;
    if (fresh && (ref = dhcpd_choose(pool, r)) == DHCPD_NONE) return;
    DhcpdLease& l = pool.at(ref);
    const rte_be32_t ip = lease_ip(c, pool, ref);
    if (l.state == DhcpdLease::CONFLICT) {  // the address of a host of the configuration, in someone else's hands
        if (now_ < l.end) return;
        l.state = DhcpdLease::FREE;
    }
    if (l.state == DhcpdLease::PROBING || (fresh && s.probe_ms)) {
        // An address this host never had: before it is offered, whoever may
        // use it without a lease is asked (RFC 2131, 4.4.1 asks the same of
        // the host). The offer follows when nobody has answered (dhcpd_tick).
        if (l.state != DhcpdLease::PROBING) {
            l.state = DhcpdLease::PROBING;
            l.since = now_;
            l.end = now_ + s.probe_ms;
            dhcpd_->probes.emplace_back(static_cast<uint32_t>(&pool - dhcpd_->pool.data()), ref);
            dhcpd_->next = RTE_MIN(dhcpd_->next, l.end);
            send_arp_req(LAN, pool.net, ip);
        }
        l.xid = r.xid;
        l.bcast = r.bcast;
        l.max_msg = r.max_msg;
        l.want = r.lease_want;
        if (!r.name.empty()) l.name = r.name;
        return;
    }
    if (l.state != DhcpdLease::BOUND) {
        l.state = DhcpdLease::OFFERED;
        l.end = now_ + OFFER_MS;
        l.id = r.id;
        if (!(ref & DhcpdPool::FIXED) && !r.name.empty()) l.name = r.name;
    }
    dhcpd_send(pool, OFFER, r, ip, dhcpd_lease_s(s, r));
}

// How long the lease is: what the network gives, or less when the host asks
// for less; a short one while the DNS servers are still to come from the provider.
uint32_t Worker::dhcpd_lease_s(const DhcpServer& s, const DhcpdReq& r) {
    uint32_t lease = r.lease_want ? RTE_MAX(RTE_MIN(r.lease_want, s.lease_s), 60u) : s.lease_s;
    if (s.dns_from == DhcpServer::DNS_UPLINK && dyn_) {
        bool leased = false;
        for (unsigned u = 0; u < sh_.cfg.nwan; u++) leased = leased || dyn_->v4[u].addr;
        if (!leased) lease = RTE_MIN(lease, DNS_WAIT_S);
    }
    return lease;
}

// The address is this host's from now on: ACK.
void Worker::dhcpd_bind(DhcpdPool& pool, uint32_t ref, const DhcpdReq& r) {
    const Config& c = sh_.cfg;
    const DhcpServer& s = c.dhcp_srv[pool.net];
    DhcpdLease& l = pool.at(ref);
    const rte_be32_t ip = lease_ip(c, pool, ref);
    const uint32_t lease = dhcpd_lease_s(s, r);
    const bool news = !l.active(now_);
    l.state = DhcpdLease::BOUND;
    l.end = now_ + lease * 1000ull;
    l.id = r.id;
    l.mac = r.mac;
    if (!(ref & DhcpdPool::FIXED) && !r.name.empty()) l.name = r.name;
    dhcpd_->dirty = true;
    if (news)
        sh_.events.say("DHCP server, %s: %s to %s%s%s%s, lease %u s", c.lan[pool.net].name.c_str(), Ip4Text(ip).s, MacText(r.mac).s,
                       l.name.empty() ? "" : " (", l.name.c_str(), l.name.empty() ? "" : ")", lease);
    dhcpd_send(pool, ACK, r, ip, lease);
}

// Someone uses the address without a lease: it is left alone for a while.
void Worker::dhcpd_conflict(DhcpdPool& pool, uint32_t ref) {
    dhcpd_free(pool, ref);
    DhcpdLease& l = pool.at(ref);
    l.state = DhcpdLease::CONFLICT;
    l.end = now_ + CONFLICT_MS;
    st.dhcpd_conflict++;
}

// The DNS servers a host of that network is told (at most four; returns how many).
unsigned Worker::dhcpd_dns(const DhcpServer& s, rte_be32_t host, rte_be32_t* out) {
    const Config& c = sh_.cfg;
    unsigned n = 0;
    if (s.dns_from == DhcpServer::DNS_GIVEN) {
        for (rte_be32_t a : s.dns) out[n++] = a;
    } else if (s.dns_from == DhcpServer::DNS_UPLINK && dyn_) {
        // Those of the uplink the host leaves by: a provider's servers may
        // answer its own customers only. Else those of the first uplink that has some.
        const int mine = c.pick(host, sh_.up_mask.load(std::memory_order_relaxed));
        for (int pass = 0; pass < 2 && !n; pass++)
            for (unsigned u = 0; u < c.nwan && !n; u++) {
                if (pass == 0 && static_cast<int>(u) != mine) continue;
                for (rte_be32_t a : dyn_->v4[u].dns) if (a) out[n++] = a;
            }
    }
    return n;
}

// OFFER, ACK or NAK. `yi`: the address given (0 in a NAK, and in the ACK to an INFORM).
void Worker::dhcpd_send(DhcpdPool& pool, uint8_t type, const DhcpdReq& r, rte_be32_t yi, uint32_t lease) {
    const Config& c = sh_.cfg;
    const Net& n = c.lan[pool.net];
    const DhcpServer& s = c.dhcp_srv[pool.net];
    const rte_be32_t host = yi ? yi : r.ciaddr;  // whom the answer is about
    // What the message may hold: the host's limit is on the IP packet.
    uint8_t opt[1500];
    const unsigned room = r.max_msg - 20 - 8 - BOOTP - 4 - 1;
    unsigned k = 0;
    auto add = [&](uint8_t code, const void* data, size_t len) {
        if (!len || len > 255 || k + 2 + len > room) return;
        opt[k++] = code;
        opt[k++] = static_cast<uint8_t>(len);
        std::memcpy(opt + k, data, len);
        k += static_cast<unsigned>(len);
    };
    auto add32 = [&](uint8_t code, uint32_t v) {
        const rte_be32_t be = rte_cpu_to_be_32(v);
        add(code, &be, 4);
    };
    add(O_TYPE, &type, 1);
    add(O_SERVER, &n.ip, 4);
    if (type != NAK) {
        if (yi) {
            add32(O_LEASE, lease);
            add32(O_T1, lease / 2);
            add32(O_T2, static_cast<uint32_t>(lease * 7ull / 8));
        }
        add(O_MASK, &n.mask, 4);
        // The gateways. Those of the configuration as they are given. Else
        // the router's own address; when the subnet is on several ports, its
        // address on each, and the first of the list goes round with the
        // address of the host, so that the hosts share the ports.
        rte_be32_t gw[MAX_LAN];
        unsigned ngw = 0;
        if (!s.routers.empty()) {
            for (rte_be32_t a : s.routers) gw[ngw++] = a;
        } else if (!s.no_router) {
            rte_be32_t own[MAX_LAN];
            unsigned no = 0;
            for (unsigned j = 0; j < c.nlan; j++) if (n.has(c.lan[j].ip)) own[no++] = c.lan[j].ip;
            for (unsigned j = 0; j < no; j++) gw[ngw++] = own[(rte_be_to_cpu_32(host) + j) % no];
        }
        add(O_ROUTER, gw, 4 * ngw);
        rte_be32_t dns[4];
        add(O_DNS, dns, 4 * dhcpd_dns(s, host, dns));
        const rte_be32_t bc = n.ip | ~n.mask;
        add(O_BROADCAST, &bc, 4);
        add(O_DOMAIN, s.domain.data(), s.domain.size());
        for (const DhcpOpt& o : s.opts) add(static_cast<uint8_t>(o.code), o.data.data(), o.data.size());
    }
    opt[k++] = 255;

    // To whom (RFC 2131, 4.1): a refusal to everyone; an answer to a host
    // that has an address, to that address; to one that has none, to
    // everyone when it asks for that, else to the address it is being given,
    // at its MAC address, which no ARP could find yet.
    rte_ether_addr dmac;
    std::memset(&dmac, 0xff, sizeof dmac);
    rte_be32_t dip = 0xffffffff;
    if (type != NAK && r.ciaddr) {
        dip = r.ciaddr;
        dmac = r.from;
    } else if (type != NAK && !r.bcast) {
        dip = yi;
        dmac = r.mac;
    }
    const unsigned bootp = RTE_MAX(BOOTP + 4 + k, BOOTP_MIN), len = ETH + 20 + 8 + bootp;
    rte_mbuf* m = rte_pktmbuf_alloc(sh_.pool);
    auto* f = m ? reinterpret_cast<uint8_t*>(rte_pktmbuf_append(m, static_cast<uint16_t>(len))) : nullptr;
    if (!f) return rte_pktmbuf_free(m);
    std::memset(f, 0, len);
    m->vlan_tci = static_cast<uint16_t>(pool.net);
    auto* eth = reinterpret_cast<rte_ether_hdr*>(f);
    eth->dst_addr = dmac;
    eth->src_addr = mac_of(m, LAN);
    eth->ether_type = BE_IPV4;
    uint8_t* ip = f + ETH;
    ip[0] = 0x45;
    ip[1] = TOS_CONTROL;
    w16(ip + IPH_TOTLEN, static_cast<uint16_t>(20 + 8 + bootp));
    ip[IPH_TTL] = 64;
    ip[IPH_PROTO] = IPPROTO_UDP;
    put(ip + IPH_SRC, n.ip);
    put(ip + IPH_DST, dip);
    put<uint16_t>(ip + IPH_CSUM, static_cast<uint16_t>(~rte_raw_cksum(ip, 20)));
    uint8_t* udp = ip + 20;
    w16(udp, DHCP_SERVER_PORT);
    w16(udp + 2, DHCP_CLIENT_PORT);
    w16(udp + 4, static_cast<uint16_t>(8 + bootp));
    uint8_t* b = udp + 8;
    b[0] = 2;  // reply
    b[1] = 1;  // Ethernet
    b[2] = RTE_ETHER_ADDR_LEN;
    w32(b + 4, r.xid);
    b[10] = r.bcast ? 0x80 : 0;
    if (type != NAK) put(b + 12, r.ciaddr);
    put(b + 16, yi);
    std::memcpy(b + 28, r.chaddr, 16);
    w32(b + BOOTP, COOKIE);
    std::memcpy(b + BOOTP + 4, opt, k);
    put<uint16_t>(udp + UDP_CSUM, rte_ipv4_udptcp_cksum(reinterpret_cast<const rte_ipv4_hdr*>(ip), udp));
    st.dhcpd_tx++;
    tx(LAN, m);
}

// The timers of the server, on worker 0: the addresses that were asked
// about, and the copy of the leases for the main lcore.
void Worker::dhcpd_tick(uint64_t now) {
    const Config& c = sh_.cfg;
    Dhcpd& d = *dhcpd_;
    now_ = now;
    if (now < d.next) return;
    d.next = now + 1000;
    for (size_t i = 0; i < d.probes.size();) {
        const auto [pi, ref] = d.probes[i];
        DhcpdPool& pool = d.pool[pi];
        DhcpdLease& l = pool.at(ref);
        if (now < l.end) {
            d.next = RTE_MIN(d.next, l.end);
            i++;
            continue;
        }
        d.probes.erase(d.probes.begin() + static_cast<long>(i));
        // The offer this lease was to become, for the host that waits for it.
        DhcpdReq r;
        r.type = DISCOVER;
        r.xid = l.xid;
        r.bcast = l.bcast;
        r.max_msg = l.max_msg;
        r.lease_want = l.want;
        r.mac = l.mac;
        std::memcpy(r.chaddr, l.mac.addr_bytes, RTE_ETHER_ADDR_LEN);
        r.id = l.id;
        r.name = l.name;
        const rte_be32_t ip = lease_ip(c, pool, ref);
        l.state = DhcpdLease::OFFERED;
        l.end = now + OFFER_MS;
        rte_ether_addr who;
        bool want;
        const uint64_t heard = sh_.neigh.confirmed(link_of(LAN, pool.net), ip);
        if (heard && heard >= l.since && sh_.neigh.lookup(link_of(LAN, pool.net), ip, who, now, want) &&
            !rte_is_same_ether_addr(&who, &r.mac)) {
            // Someone answered for it: left alone, and the host is found another one.
            sh_.events.say("DHCP server, %s: %s is used by %s, which has no lease for it: not given for %lu s",
                           c.lan[pool.net].name.c_str(), Ip4Text(ip).s, MacText(who).s, CONFLICT_MS / 1000);
            dhcpd_conflict(pool, ref);
            dhcpd_discover(pool, r);
            continue;
        }
        dhcpd_send(pool, OFFER, r, ip, dhcpd_lease_s(c.dhcp_srv[pool.net], r));
    }
    if (d.dirty && now - d.told >= 1000) dhcpd_publish();
}

// The leases as they are now, for the main lcore: those that are someone's,
// run out or not.
void Worker::dhcpd_publish() {
    const Config& c = sh_.cfg;
    Dhcpd& d = *dhcpd_;
    auto rows = std::make_shared<DhcpdRows>();
    for (DhcpdPool& p : d.pool) {
        auto row = [&](uint32_t ref) {
            const DhcpdLease& l = p.at(ref);
            if (l.state != DhcpdLease::BOUND) return;
            DhcpdRow& r = rows->emplace_back();
            r.net = static_cast<uint8_t>(p.net);
            r.fixed = ref & DhcpdPool::FIXED;
            r.ip = lease_ip(c, p, ref);
            r.mac = l.mac;
            r.id = l.id;
            r.name = l.name;
            r.end = l.end;
        };
        for (uint32_t h = 0; h < p.fixed.size(); h++) row(DhcpdPool::FIXED | h);
        for (const auto& [key, ref] : p.by_id) row(ref);
    }
    d.dirty = false;
    d.told = now_;
    std::shared_ptr<const DhcpdRows> next = std::move(rows);
    rte_spinlock_lock(&sh_.status_lock);
    sh_.dhcpd_rows.swap(next);
    rte_spinlock_unlock(&sh_.status_lock);
    sh_.dhcpd_gen.fetch_add(1, std::memory_order_release);
}

// Before the first round: the leases the last run left in its file. Returns
// how many were taken; a lease this configuration has no place for is left out.
unsigned Worker::dhcpd_restore(const DhcpdRows& rows, uint64_t now_ms) {
    const Config& c = sh_.cfg;
    if (!dhcpd_) return 0;
    now_ = now_ms;
    unsigned taken = 0;
    for (const DhcpdRow& r : rows) {
        if (r.net >= c.nlan || dhcpd_->of_net[r.net] < 0 || r.id.empty()) continue;
        DhcpdPool& p = dhcpd_->pool[dhcpd_->of_net[r.net]];
        const DhcpServer& s = c.dhcp_srv[r.net];
        uint32_t ref = DHCPD_NONE;
        bool named = false;  // a host of the configuration has its own address and no other
        for (size_t h = 0; h < s.hosts.size(); h++)
            if (rte_is_same_ether_addr(&s.hosts[h].mac, &r.mac)) {
                named = true;
                if (s.hosts[h].ip == r.ip) ref = DhcpdPool::FIXED | static_cast<uint32_t>(h);
            }
        const uint32_t x = rte_be_to_cpu_32(r.ip);
        if (!named && x >= p.first && x <= p.last && !p.range[x - p.first].fixed &&
            p.range[x - p.first].state == DhcpdLease::FREE && !p.by_id.count(r.id))
            ref = x - p.first;
        if (ref == DHCPD_NONE) continue;
        DhcpdLease& l = p.at(ref);
        l.state = DhcpdLease::BOUND;
        l.id = r.id;
        l.mac = r.mac;
        if (!(ref & DhcpdPool::FIXED)) {
            l.name = r.name;
            p.by_id[r.id] = ref;
            p.by_mac[station(r.mac)] = ref;
        }
        l.end = r.end;
        taken++;
    }
    dhcpd_publish();
    return taken;
}

}  // namespace nr
