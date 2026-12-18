// The addresses a provider gives while the router runs, and the clients that
// ask for them. All of it is worker 0's, off the packet path:
//
//   DHCP (RFC 2131)            the IPv4 address, subnet and gateway of an uplink
//   DHCPv6 (RFC 8415), IA_PD   a delegated prefix, cut into /64s for the LAN networks
//   router advertisements      the IPv6 gateway on the uplink
//
// The answers arrive on whichever worker the NIC gives them to, which passes
// them to worker 0 over one ring (Shared::ctl); worker 0 reads it and looks at
// its timers in tick(), between two bursts. What an answer changes (an
// address, a gateway, a prefix) is written through Shared::change, with every
// other worker waiting between two rounds.
//
// A provider that identifies the access box by what it sends (its MAC
// address, vendor and user classes, an authentication option) is served by
// --wan-mac and by options given as they are to be sent (--wan-dhcp-option,
// --wan-dhcp6-option): the client adds only what belongs to the exchange.
// Its own messages may carry another 802.1p priority than the traffic
// (--wan-dhcp-prio), which some providers require.
#include <arpa/inet.h>
#include <netinet/in.h>

#include <algorithm>
#include <cstdarg>
#include <cstdio>

#include <rte_ip.h>
#include <rte_ring.h>

#include "worker.hpp"

namespace nr {

namespace {
constexpr unsigned ETH = sizeof(rte_ether_hdr);
constexpr rte_be16_t BE_IPV4 = RTE_BE16(RTE_ETHER_TYPE_IPV4);
constexpr rte_be16_t BE_IPV6 = RTE_BE16(RTE_ETHER_TYPE_IPV6);
constexpr uint8_t TOS_CONTROL = 0xc0;  // DSCP CS6, network control: what a router marks its own protocols with

// DHCP: the fixed part of a message, then the magic cookie, then the options.
constexpr unsigned BOOTP = 236, BOOTP_MIN = 300;
constexpr uint32_t COOKIE = 0x63825363;
enum : uint8_t { DISCOVER = 1, OFFER = 2, REQUEST = 3, DECLINE = 4, ACK = 5, NAK = 6, RELEASE = 7 };
enum : uint8_t { O_MASK = 1, O_ROUTER = 3, O_DNS = 6, O_REQUESTED = 50, O_LEASE = 51, O_TYPE = 53, O_SERVER = 54, O_PARAMS = 55,
                 O_T1 = 58, O_T2 = 59, O_CLIENT_ID = 61, O_AUTH = 90 };
constexpr uint64_t FOREVER = UINT64_MAX;

// DHCPv6.
enum : uint8_t { D6_SOLICIT = 1, D6_ADVERTISE = 2, D6_REQUEST = 3, D6_RENEW = 5, D6_REBIND = 6, D6_REPLY = 7, D6_RELEASE = 8 };
enum : uint16_t { O6_CLIENTID = 1, O6_SERVERID = 2, O6_ORO = 6, O6_ELAPSED = 8, O6_STATUS = 13, O6_DNS = 23, O6_IA_PD = 25,
                  O6_IAPREFIX = 26 };
constexpr uint32_t IAID = 1;  // the one prefix asked for
const In6 ALL_DHCP_SERVERS{{0xff, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 2}};
const rte_ether_addr ALL_DHCP_SERVERS_MAC{{0x33, 0x33, 0, 1, 0, 2}};
const In6 ALL_ROUTERS{{0xff, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2}};
const rte_ether_addr ALL_ROUTERS_MAC{{0x33, 0x33, 0, 0, 0, 2}};
// How long the hosts are told not to use a prefix that is gone (RFC 4862, 5.5.3: two hours).
constexpr uint64_t OLD_PREFIX_MS = 7200000;

uint32_t be32(const uint8_t* p) { return rte_be_to_cpu_32(ld32(p)); }
uint16_t be16(const uint8_t* p) { return rte_be_to_cpu_16(ld16(p)); }
void w16(uint8_t* p, uint16_t v) { put<uint16_t>(p, rte_cpu_to_be_16(v)); }
void w32(uint8_t* p, uint32_t v) { put<uint32_t>(p, rte_cpu_to_be_32(v)); }

// A time `s` seconds from now; a lifetime of all ones never ends.
uint64_t after(uint64_t now, uint32_t s) { return s == UINT32_MAX ? FOREVER : now + s * 1000ull; }
// The other way: the seconds left until `end`.
uint32_t left_s(uint64_t now, uint64_t end) {
    if (end == FOREVER) return UINT32_MAX;
    return end <= now ? 0 : static_cast<uint32_t>(RTE_MIN((end - now) / 1000, uint64_t{UINT32_MAX - 1}));
}
// How long the lease of the last run is asked for again before the client
// does without an answer: the REQUESTs of DHCP leave after 0, 2, 5 and 9 s;
// the REBIND of DHCPv6 is sent as a CONFIRM would be (RFC 8415, 18.2.12).
constexpr unsigned REBOOT_TRIES = 4;
constexpr uint64_t REBOOT6_MS = 10000;

struct Ip4Text {
    char s[INET_ADDRSTRLEN];
    explicit Ip4Text(rte_be32_t a) { inet_ntop(AF_INET, &a, s, sizeof s); }
};
struct Ip6Text {
    char s[INET6_ADDRSTRLEN];
    explicit Ip6Text(const In6& a) { inet_ntop(AF_INET6, a.b, s, sizeof s); }
};

// A lifetime as the events say it.
struct LifeText {
    char s[24];
    explicit LifeText(uint32_t v) {
        if (v == UINT32_MAX) std::snprintf(s, sizeof s, "for ever");
        else std::snprintf(s, sizeof s, "%u s", v);
    }
};

bool given(const std::vector<DhcpOpt>& opts, uint16_t code) {
    for (const DhcpOpt& o : opts) if (o.code == code) return true;
    return false;
}

// The /64 number `id` of a delegated prefix, the router at ::1. False when the number does not fit.
bool pd_cut(const In6& prefix, uint8_t plen, uint16_t id, In6& a) {
    if (!plen || plen > 64 || (id >> RTE_MIN(64u - plen, 16u)) != 0) return false;
    a = In6{};
    for (unsigned k = 0; k < 8; k++) {
        const unsigned keep = plen >= 8 * (k + 1) ? 8 : plen > 8 * k ? plen - 8 * k : 0;
        a.b[k] = static_cast<uint8_t>(prefix.b[k] & (0xff00 >> keep));
    }
    a.b[6] |= static_cast<uint8_t>(id >> 8);
    a.b[7] |= static_cast<uint8_t>(id);
    a.b[15] = 1;
    return true;
}

// Frees the packet when the function that looks at it returns, whichever way.
struct Freed {
    rte_mbuf* m;
    ~Freed() { rte_pktmbuf_free(m); }
};
}  // namespace

// The one given, else DUID-LL: type 3, hardware type 1, the MAC address.
unsigned dhcp6_duid(const Uplink& u, const rte_ether_addr& mac, uint8_t* out) {
    for (const DhcpOpt& o : u.dhcp6_opts)
        if (o.code == O6_CLIENTID) {
            const unsigned n = static_cast<unsigned>(RTE_MIN(o.data.size(), size_t{130}));
            std::memcpy(out, o.data.data(), n);
            return n;
        }
    const uint8_t ll[4] = {0, 3, 0, 1};
    std::memcpy(out, ll, 4);
    std::memcpy(out + 4, mac.addr_bytes, RTE_ETHER_ADDR_LEN);
    return 10;
}

void EventLog::say(const char* fmt, ...) {
    const uint32_t h = head_.load(std::memory_order_relaxed);
    if (h - tail_.load(std::memory_order_acquire) == N) return;  // nobody reads: the oldest lines are the ones kept
    va_list ap;
    va_start(ap, fmt);
    std::vsnprintf(text_[h % N], LEN, fmt, ap);
    va_end(ap);
    head_.store(h + 1, std::memory_order_release);
}

bool EventLog::take(char* out) {
    const uint32_t t = tail_.load(std::memory_order_relaxed);
    if (t == head_.load(std::memory_order_acquire)) return false;
    std::memcpy(out, text_[t % N], LEN);
    out[LEN - 1] = 0;
    tail_.store(t + 1, std::memory_order_release);
    return true;
}

uint32_t Worker::rnd() {
    uint32_t& x = dyn_->rng;
    if (!x) x = ld32(sh_.mac[sh_.cfg.wan[0].port].addr_bytes + 2) ^ static_cast<uint32_t>(now_ * 0x9E3779B1u) ^ 0x85EBCA6Bu;
    x ^= x << 13; x ^= x >> 17; x ^= x << 5;
    return x;
}

// A transaction identifier: 32 bits that only the kernel's key gives.
uint32_t Worker::new_xid() { return static_cast<uint32_t>(dyn_->ids.next() >> 32); }

// A packet for the clients, from whichever worker has it, to worker 0. Worker
// 0 itself queues what it receives too: the clients run between two bursts.
void Worker::ctl_pass(rte_mbuf* m) {
    // Bound WAN traffic before it can crowd LAN requests out of the shared ring.
    if (now_ - wan_ctl_window_ >= 1000) {
        wan_ctl_window_ = now_;
        for (auto& count : wan_ctl_count_) count = 0;
    }
    auto& count = wan_ctl_count_[m->vlan_tci];
    if (count >= 32 || (sh_.cfg.dhcpd && sh_.ctl && rte_ring_free_count(sh_.ctl) < rte_ring_get_capacity(sh_.ctl) / 2))
        return drop(m, st.dhcp_stray);
    ++count;
    if (id != 0) {
        st.handoff++;
        st.handoff_wan++;
    }
    if (!sh_.ctl || rte_ring_mp_enqueue(sh_.ctl, m) != 0) return drop(m, st.handoff_drop);
    if (id != 0) sh_.wake(0);
}

// An IPv4 frame that is not addressed to the router as it is now: one sent to
// everyone, or to an address the uplink does not have yet. A DHCP server
// answers in both ways. True when the frame was taken.
bool Worker::dhcp4_for_us(rte_mbuf* m, Side side) {
    // On a LAN network that has a DHCP server: a host that asks for an address (dhcpd.cpp).
    if (side == LAN) return sh_.cfg.dhcp_srv[m->vlan_tci].on && dhcpd_wants(m);
    if (!sh_.cfg.wan[m->vlan_tci].dhcp) return false;
    Pkt p;
    if (!parse(m, p) || p.ip[IPH_PROTO] != IPPROTO_UDP || (ld16(p.ip + IPH_FRAG) & RTE_BE16(0x3fff)) || p.l4_len < 8 ||
        ld16(p.l4 + 2) != RTE_BE16(DHCP_CLIENT_PORT))
        return false;
    if (ld16(p.l4) != RTE_BE16(DHCP_SERVER_PORT)) drop(m, st.dhcp_stray);
    else ctl_pass(m);
    return true;
}

void Worker::dyn_tick(uint64_t now) {
    const Config& c = sh_.cfg;
    now_ = now;
    if (sh_.ctl && !rte_ring_empty(sh_.ctl)) {
        rte_mbuf* pk[BURST];
        while (unsigned n = rte_ring_sc_dequeue_burst(sh_.ctl, reinterpret_cast<void**>(pk), BURST, nullptr))
            for (unsigned i = 0; i < n; i++) ctl_in(pk[i]);
    }
    if (dhcpd_) dhcpd_tick(now);
    if (!dyn_) return;
    Dyn& d = *dyn_;
    if (now < d.next) return;
    d.next = now + 100;
    for (unsigned u = 0; u < c.nwan; u++)
        if (c.wan[u].dhcp) dhcp4_run(u);
    if (!c.v6) return;
    const Uplink& u6 = c.wan[c.up6];
    if (u6.dhcp6) dhcp6_run();
    if (d.dad_end && now >= d.dad_end) {
        const In6 a = sh_.checking6;
        sh_.change(id, [&] { sh_.checking6 = {}; });
        sync();
        d.dad_end = 0;
        if (sh_.duplicate6.load())
            sh_.events.say("uplink %s: duplicate IPv6 address %s, not used", u6.name.c_str(), Ip6Text(a).s);
        else if (now < d.dad_valid && sh_.link_state[u6.port].load() != 2 && !c.on_lan6(a)) {
            sh_.events.say("uplink %s: IPv6 address %s, from the prefix its router advertises, valid %s", u6.name.c_str(),
                           Ip6Text(a).s, LifeText(left_s(now, d.dad_valid)).s);
            wan6_set(a, d.dad_plen, d.dad_valid);
        }
    }
    if (d.ip6_until && now >= d.ip6_until) {
        sh_.events.say("uplink %s: the prefix of its IPv6 address %s is no longer advertised, the address is gone", u6.name.c_str(),
                       Ip6Text(u6.ip6).s);
        wan6_set(In6{}, 0, 0);
    }
    if (!u6.gw6_auto) return;
    // The gateway is the router that advertises itself: forgotten when it
    // has not done so for the lifetime it gave, asked for while unknown.
    if (!u6.gw6.zero() && now >= d.gw6_until) {
        sh_.events.say("uplink %s: the IPv6 gateway %s no longer advertises itself", u6.name.c_str(), Ip6Text(u6.gw6).s);
        gw6_set(In6{});
    }
    if (u6.gw6.zero() && now >= d.rs_next && sh_.link_state[u6.port].load(std::memory_order_relaxed) != 2) {
        send_rs(c.up6);
        d.rs_next = now + (d.rs_sent++ < 3 ? 4000 : 30000);
    }
}

void Worker::ctl_in(rte_mbuf* m) {
    const rte_be16_t type = rte_pktmbuf_mtod(m, rte_ether_hdr*)->ether_type;
    // From a LAN port: a host asks the router's DHCP server (dhcpd.cpp).
    if (sh_.cfg.side_of(m->port) == LAN) return type == BE_IPV4 ? dhcpd_in(m) : rte_pktmbuf_free(m);
    if (!dyn_) return rte_pktmbuf_free(m);
    if (type == BE_IPV4) return dhcp4_in(m);
    if (type == BE_IPV6 && rte_pktmbuf_data_len(m) >= ETH + V6_HDR) {
        if (rte_pktmbuf_mtod_offset(m, const uint8_t*, ETH)[V6_NH] == IPPROTO_UDP) return dhcp6_in(m);
        return ra_in(m);
    }
    rte_pktmbuf_free(m);
}

// What the provider gave, as the lease file is to have it: what is in use, or
// the lease of the last run while it is still being asked for again.
Leases Worker::leases_now() const {
    const Config& c = sh_.cfg;
    Leases l;
    for (unsigned i = 0; i < c.nwan; i++) {
        const Dhcp4& d = dyn_->v4[i];
        if (!c.wan[i].dhcp) continue;
        if (d.addr) l.v4[i] = Lease4{d.addr, d.mask, d.gw, d.server, d.lease_s, d.end, {d.dns[0], d.dns[1], d.dns[2]}};
        else l.v4[i] = d.saved;
    }
    const Dhcp6& d = dyn_->v6;
    if (c.v6 && c.wan[c.up6].dhcp6) {
        if (d.plen) {
            l.v6.prefix = d.prefix;
            l.v6.plen = d.plen;
            l.v6.server_len = d.server_len;
            std::memcpy(l.v6.server_id, d.server_id, d.server_len);
            l.v6.pref_end = d.pref_end;
            l.v6.valid_end = d.valid_end;
        } else {
            l.v6 = d.saved;
        }
    }
    return l;
}

// The lines of the statistics that say which addresses the router has now,
// and the leases for the main lcore to write down when they changed
// (Shared::leases). Called at every change of either.
void Worker::status_update() {
    const Config& c = sh_.cfg;
    const Leases l = leases_now();
    rte_spinlock_lock(&sh_.status_lock);
    if (!(l == sh_.leases)) {
        sh_.leases = l;
        sh_.lease_gen.fetch_add(1, std::memory_order_release);
    }
    for (unsigned i = 0; i < c.nwan; i++) {
        const Uplink& u = c.wan[i];
        if (!u.dhcp) continue;
        if (!u.ip) std::snprintf(sh_.status4[i], sizeof sh_.status4[i], "%s no address yet (DHCP)", u.name.c_str());
        else
            std::snprintf(sh_.status4[i], sizeof sh_.status4[i], "%s %s/%d gateway %s (DHCP, lease %s)", u.name.c_str(),
                          Ip4Text(u.ip).s, __builtin_popcount(u.mask), Ip4Text(u.gw).s, LifeText(dyn_->v4[i].lease_s).s);
    }
    const Uplink& u6 = c.wan[c.up6];
    if (c.v6 && (u6.dhcp6 || u6.gw6_auto || u6.ip6_auto)) {
        char pfx[160] = "", gw[80];
        const Dhcp6& d = dyn_->v6;
        if (u6.dhcp6 && d.plen) std::snprintf(pfx, sizeof pfx, "prefix %s/%u (DHCPv6), ", Ip6Text(d.prefix).s, d.plen);
        else if (u6.dhcp6) std::snprintf(pfx, sizeof pfx, "no prefix yet (DHCPv6), ");
        if (u6.ip6_auto) {
            const size_t at = std::strlen(pfx);
            if (u6.plen6) std::snprintf(pfx + at, sizeof pfx - at, "address %s (advertised prefix), ", Ip6Text(u6.ip6).s);
            else std::snprintf(pfx + at, sizeof pfx - at, "no address yet (advertised prefix), ");
        }
        if (u6.gw6.zero()) std::snprintf(gw, sizeof gw, "no IPv6 gateway yet");
        else std::snprintf(gw, sizeof gw, "IPv6 gateway %s", Ip6Text(u6.gw6).s);
        std::snprintf(sh_.status6, sizeof sh_.status6, "%s %s%s", u6.name.c_str(), pfx, gw);
    }
    rte_spinlock_unlock(&sh_.status_lock);
}

// ---- DHCP ------------------------------------------------------------------

// Writes the address of an uplink, or takes it away (all 0). When the public
// address changes, so does the table of who owns which public port, and
// every worker ends what it had on that uplink (Worker::resync).
void Worker::wan4_set(unsigned up, rte_be32_t ip, rte_be32_t mask, rte_be32_t gw) {
    Uplink& u = sh_.cfg.wan[up];
    const bool moved = u.nat_ip != ip;
    std::vector<uint8_t> owners;
    if (moved) {  // worked out before anyone is made to wait
        owners.resize(65536);
        sh_.steer.calc_pub(ip, owners.data());
    }
    sh_.change(id, [&] {
        u.ip = ip;
        u.mask = mask;
        u.gw = gw;
        u.nat_ip = ip;
        if (!moved) return;
        std::memcpy(sh_.steer.pub[up], owners.data(), owners.size());
        sh_.addr_gen[up]++;
        // The hosts that asked for port mappings lost them with the address:
        // a new epoch is what tells them (RFC 6886, 3.6).
        sh_.portmap_epoch_ms = now_;
    });
    sync();
    if (moved && !sh_.cfg.portmap.empty()) {
        pm_ann_left_ = 10;
        pm_ann_next_ = now_;
    }
    if (gw) {  // the gateway is needed by the first packet: ask for it now
        rte_ether_addr mac;
        bool want;
        sh_.neigh.lookup(link_of(WAN, up), gw, mac, now_, want);
        if (want) send_arp_req(WAN, up, gw);
    }
    status_update();
}

void Worker::dhcp4_start(unsigned up, uint64_t delay_ms) {
    Dhcp4& d = dyn_->v4[up];
    sh_.checking4[up].store(0);
    d.state = Dhcp4::INIT;
    d.next = now_ + delay_ms;
    d.tries = 0;
}

// A tentative lease stays out of the configuration, lease file and NAT tables.
// T1 and T2 are absolute deadlines. Both are zero for an unconfirmed saved lease.
void Worker::dhcp4_check(unsigned up, const Lease4& lease, uint64_t t1, uint64_t t2) {
    Dhcp4& d = dyn_->v4[up];
    d.pending = lease;
    d.pending_t1 = t1;
    d.pending_t2 = t2;
    if (lease.addr == d.addr) return dhcp4_bind(up);  // renewal
    d.state = Dhcp4::PROBING;
    d.next = now_ + 1000;
    sh_.checking4[up].store(lease.addr);
    if (!send_arp_req(WAN, up, lease.addr, nullptr, true)) dhcp4_start(up, 1000);
}

void Worker::dhcp4_bind(unsigned up) {
    const Uplink& u = sh_.cfg.wan[up];
    Dhcp4& d = dyn_->v4[up];
    const Lease4& s = d.pending;
    const bool changed = u.ip != s.addr || u.mask != s.mask || u.gw != s.gw;
    d.addr = s.addr;
    d.mask = s.mask;
    d.gw = s.gw;
    d.server = s.server;
    d.lease_s = s.lease_s;
    d.end = s.end;
    d.t1 = d.pending_t1;
    d.t2 = d.pending_t2;
    std::memcpy(d.dns, s.dns, sizeof d.dns);
    d.state = Dhcp4::BOUND;
    if (changed && d.t1)
        sh_.events.say("uplink %s: address %s/%d, gateway %s, by DHCP from %s, lease %s", u.name.c_str(), Ip4Text(s.addr).s,
                       __builtin_popcount(s.mask), Ip4Text(s.gw).s, Ip4Text(s.server).s, LifeText(s.lease_s).s);
    else if (!d.t1)
        sh_.events.say("uplink %s: no DHCP server answers for %s/%d, gateway %s, the lease of the last run: used for what is "
                       "left of it, %s", u.name.c_str(), Ip4Text(s.addr).s, __builtin_popcount(s.mask),
                       Ip4Text(s.gw).s, LifeText(left_s(now_, s.end)).s);
    if (changed) wan4_set(up, s.addr, s.mask, s.gw);
    else status_update();
    if (!d.t1) dhcp4_start(up, 0);
}

// The timers of one uplink.
void Worker::dhcp4_run(unsigned up) {
    const Uplink& u = sh_.cfg.wan[up];
    Dhcp4& d = dyn_->v4[up];
    // A link that comes back may lead to another network, or to a provider
    // that forgot the lease: the address is asked for again from the start,
    // and stays in use meanwhile, until its lease ends. A link seen up for
    // the first time restarts a client that was still asking into the void.
    const uint8_t link = sh_.link_state[u.port].load(std::memory_order_relaxed);
    if (link != d.link) {
        const bool again = link == 1 && (d.link == 2 || d.state == Dhcp4::INIT || d.state == Dhcp4::REBOOT ||
                                         d.state == Dhcp4::SELECTING);
        d.link = link;
        if (again) dhcp4_start(up, 0);
    }
    if (d.saved.addr && now_ >= d.saved.end) {  // the lease of the last run ended before anyone confirmed it
        d.saved = Lease4{};
        status_update();
    }
    if (d.addr && now_ >= d.end) {
        sh_.events.say("uplink %s: the DHCP lease of %s ran out and was not renewed, the address is gone", u.name.c_str(),
                       Ip4Text(d.addr).s);
        d.addr = d.mask = d.gw = 0;
        wan4_set(up, 0, 0, 0);
        if (d.state >= Dhcp4::BOUND) dhcp4_start(up, 0);
    }
    if (link == 2) return;  // nothing leaves a port without a link
    // 4, 8, 16, 32 and then 64 seconds between two tries, a second more or less.
    auto backoff = [this](unsigned tries) { return (4000ull << RTE_MIN(tries, 4u)) - 1000 + rnd() % 2001; };
    switch (d.state) {
    case Dhcp4::PROBING: {
        const Lease4& s = d.pending;
        if (now_ < d.next) return;
        if (sh_.checking4[up].exchange(0) != s.addr) {
            sh_.events.say("uplink %s: DHCP address %s already in use, declining", u.name.c_str(), Ip4Text(s.addr).s);
            dhcp4_send(up, DECLINE);
            status_update();
            return dhcp4_start(up, 10000);
        }
        if (now_ >= s.end) {
            status_update();
            return dhcp4_start(up, 0);
        }
        return dhcp4_bind(up);
    }
    case Dhcp4::OFF:
        return;
    case Dhcp4::INIT:
        if (now_ < d.next) return;
        d.xid = new_xid();
        d.since = now_;
        d.tries = 0;
        if (d.saved.addr) {
            // The lease of the last run: the server is asked whether it still
            // holds, with a REQUEST that names the address and no server
            // (RFC 2131, 3.2). The address is not used before it answers.
            d.state = Dhcp4::REBOOT;
            d.offer = d.saved.addr;
            d.server = d.saved.server;
            sh_.events.say("uplink %s: asking for %s again by DHCP, the address of the last run", u.name.c_str(),
                           Ip4Text(d.offer).s);
            return dhcp4_run(up);
        }
        d.state = Dhcp4::SELECTING;
        if (!d.addr) sh_.events.say("uplink %s: asking for an address by DHCP", u.name.c_str());
        [[fallthrough]];
    case Dhcp4::SELECTING:
        if (now_ < d.next) return;
        dhcp4_send(up, DISCOVER);
        d.next = now_ + backoff(d.tries);
        if (d.tries < 255) d.tries++;
        return;
    case Dhcp4::REBOOT:
        if (now_ < d.next) return;
        if (!d.saved.addr) return dhcp4_start(up, 0);
        if (d.tries >= REBOOT_TRIES) return dhcp4_saved(up);  // nobody answers
        dhcp4_send(up, REQUEST);
        d.next = now_ + 2000 + 1000 * RTE_MIN(d.tries, 2u);
        d.tries++;
        return;
    case Dhcp4::REQUESTING:
        if (now_ < d.next) return;
        if (d.tries >= 4) return dhcp4_start(up, 1000);  // the server that offered went silent
        dhcp4_send(up, REQUEST);
        d.next = now_ + backoff(d.tries++);
        return;
    case Dhcp4::BOUND:
        if (now_ < d.t1) return;
        d.state = Dhcp4::RENEWING;
        d.xid = new_xid();
        d.since = now_;
        d.next = now_;
        [[fallthrough]];
    case Dhcp4::RENEWING:
        if (now_ < d.t2) {
            if (now_ < d.next) return;
            // To the server itself; while its way there is not resolved, in a second.
            if (!dhcp4_send(up, REQUEST)) d.next = now_ + 1000;
            else d.next = now_ + RTE_MAX((d.t2 - now_) / 2, uint64_t{60000});
            return;
        }
        d.state = Dhcp4::REBINDING;
        d.next = now_;
        [[fallthrough]];
    case Dhcp4::REBINDING:
        if (now_ < d.next) return;
        dhcp4_send(up, REQUEST);
        d.next = now_ + RTE_MAX((d.end - now_) / 2, uint64_t{60000});
        return;
    }
}

// Nobody answered for the lease of the last run: it is used for what is left
// of it (RFC 2131, 4.4.2), unless the configuration of this run cannot take
// it, and an address is asked for from the start, naming that one.
void Worker::dhcp4_saved(unsigned up) {
    const Config& c = sh_.cfg;
    Dhcp4& d = dyn_->v4[up];
    const Lease4 s = d.saved;
    d.saved = Lease4{};
    bool usable = s.addr && s.gw && s.gw != s.addr && now_ < s.end;
    for (unsigned i = 0; i < c.nlan; i++)
        if (((c.lan[i].ip ^ s.addr) & c.lan[i].mask & s.mask) == 0) usable = false;
    if (usable) return dhcp4_check(up, s, 0, 0);
    status_update();
    dhcp4_start(up, 0);
}

// Sends a DISCOVER or a REQUEST as the state of the client calls for, or a
// RELEASE of the address in use. False when it could not leave: a renewal
// and a release go to the server itself, whose next hop may still have to
// answer ARP.
bool Worker::dhcp4_send(unsigned up, uint8_t type) {
    const Uplink& u = sh_.cfg.wan[up];
    Dhcp4& d = dyn_->v4[up];
    const rte_ether_addr& mac = sh_.mac[u.port];
    const bool release = type == RELEASE, decline = type == DECLINE;
    const bool renew = !release && d.state == Dhcp4::RENEWING, rebind = !release && d.state == Dhcp4::REBINDING;
    rte_ether_addr dmac;
    std::memset(&dmac, 0xff, sizeof dmac);
    rte_be32_t sip = 0, dip = 0xffffffff;
    if (renew || rebind || release) sip = d.addr;
    if (renew || release) {
        dip = d.server;
        const rte_be32_t hop = u.next_hop(dip);
        bool want;
        const bool ok = sh_.neigh.lookup(link_of(WAN, up), hop, dmac, now_, want);
        if (want) send_arp_req(WAN, up, hop);
        if (!ok) return false;
    }
    uint8_t opt[1100];
    unsigned n = 0;
    auto add = [&](uint8_t code, const void* data, size_t len) {
        if (n + 2 + len + 1 > sizeof opt) return;
        opt[n++] = code;
        opt[n++] = static_cast<uint8_t>(len);
        std::memcpy(opt + n, data, len);
        n += static_cast<unsigned>(len);
    };
    add(O_TYPE, &type, 1);
    if (!given(u.dhcp_opts, O_CLIENT_ID)) {  // hardware type 1, then the MAC address
        uint8_t cid[7] = {1};
        std::memcpy(cid + 1, mac.addr_bytes, RTE_ETHER_ADDR_LEN);
        add(O_CLIENT_ID, cid, sizeof cid);
    }
    if (type == DISCOVER && d.addr) add(O_REQUESTED, &d.addr, 4);  // the address it has: the same again, if possible
    if (type == REQUEST && (d.state == Dhcp4::REQUESTING || d.state == Dhcp4::REBOOT)) add(O_REQUESTED, &d.offer, 4);
    if (decline) {
        add(O_REQUESTED, &d.pending.addr, 4);
        add(O_SERVER, &d.pending.server, 4);
    }
    if (release || (type == REQUEST && d.state == Dhcp4::REQUESTING)) add(O_SERVER, &d.server, 4);
    if (!release && !decline && !given(u.dhcp_opts, O_PARAMS)) {
        static const uint8_t want[] = {O_MASK, O_ROUTER, O_DNS, 15, 28, O_LEASE, O_T1, O_T2};
        add(O_PARAMS, want, sizeof want);
    }
    // A RELEASE carries nothing but who gives the address back, to whom
    // (RFC 2131, table 5), and the proof of who it is when the provider
    // wants one in every message (RFC 3118).
    for (const DhcpOpt& o : u.dhcp_opts)
        if ((!release && !decline) || o.code == O_CLIENT_ID || o.code == O_AUTH) add(static_cast<uint8_t>(o.code), o.data.data(), o.data.size());
    opt[n++] = 255;

    const unsigned bootp = RTE_MAX(BOOTP + 4 + n, BOOTP_MIN), len = ETH + 20 + 8 + bootp;
    rte_mbuf* m = rte_pktmbuf_alloc(sh_.pool);
    auto* f = m ? reinterpret_cast<uint8_t*>(rte_pktmbuf_append(m, static_cast<uint16_t>(len))) : nullptr;
    if (!f) {
        rte_pktmbuf_free(m);
        return false;
    }
    std::memset(f, 0, len);
    auto* eth = reinterpret_cast<rte_ether_hdr*>(f);
    eth->dst_addr = dmac;
    eth->src_addr = mac;
    eth->ether_type = BE_IPV4;
    uint8_t* ip = f + ETH;
    ip[0] = 0x45;
    ip[1] = TOS_CONTROL;
    w16(ip + IPH_TOTLEN, static_cast<uint16_t>(20 + 8 + bootp));
    ip[IPH_TTL] = 64;
    ip[IPH_PROTO] = IPPROTO_UDP;
    put(ip + IPH_SRC, sip);
    put(ip + IPH_DST, dip);
    put<uint16_t>(ip + IPH_CSUM, static_cast<uint16_t>(~rte_raw_cksum(ip, 20)));
    uint8_t* udp = ip + 20;
    w16(udp, DHCP_CLIENT_PORT);
    w16(udp + 2, DHCP_SERVER_PORT);
    w16(udp + 4, static_cast<uint16_t>(8 + bootp));
    uint8_t* b = udp + 8;
    b[0] = 1;  // request
    b[1] = 1;  // Ethernet
    b[2] = RTE_ETHER_ADDR_LEN;
    w32(b + 4, d.xid);
    if (!decline) w16(b + 8, static_cast<uint16_t>(RTE_MIN((now_ - d.since) / 1000, uint64_t{65535})));
    put(b + 12, sip);  // ciaddr: the address in use, when renewing it
    std::memcpy(b + 28, mac.addr_bytes, RTE_ETHER_ADDR_LEN);
    w32(b + BOOTP, COOKIE);
    std::memcpy(b + BOOTP + 4, opt, n);
    put<uint16_t>(udp + UDP_CSUM, rte_ipv4_udptcp_cksum(reinterpret_cast<const rte_ipv4_hdr*>(ip), udp));
    m->vlan_tci = static_cast<uint16_t>(up);
    own_prio(m, u.dhcp_prio);
    st.dhcp_tx++;
    tx(WAN, m);
    return true;
}

// An answer of a DHCP server, on worker 0.
void Worker::dhcp4_in(rte_mbuf* m) {
    const Config& c = sh_.cfg;
    const Freed done{m};
    const unsigned up = m->vlan_tci;
    Pkt p;
    if (up >= c.nwan || !c.wan[up].dhcp || m->nb_segs != 1 || !parse(m, p) || !ip_hdr_csum_ok(p.ip)) return;
    const Uplink& u = c.wan[up];
    Dhcp4& d = dyn_->v4[up];
    if (p.ip[IPH_PROTO] != IPPROTO_UDP || p.l4_len < 8) return;
    const unsigned ulen = be16(p.l4 + 4);
    if (ulen < 8 + BOOTP + 4 || ulen > p.l4_len || ld16(p.l4) != RTE_BE16(DHCP_SERVER_PORT)) return;
    if (ld16(p.l4 + UDP_CSUM) && rte_ipv4_udptcp_cksum_verify(reinterpret_cast<const rte_ipv4_hdr*>(p.ip), p.l4) != 0) return;
    const uint8_t* b = p.l4 + 8;
    const unsigned blen = ulen - 8;
    // A reply, on Ethernet, to the exchange in progress, for this MAC address.
    if (b[0] != 2 || b[1] != 1 || b[2] != RTE_ETHER_ADDR_LEN || be32(b + 4) != d.xid ||
        std::memcmp(b + 28, sh_.mac[u.port].addr_bytes, RTE_ETHER_ADDR_LEN) != 0 || be32(b + BOOTP) != COOKIE)
        return;
    uint8_t type = 0;
    rte_be32_t server = 0, mask = 0xffffffff, gw = 0, dns[3] = {};
    uint32_t lease = 0, t1 = 0, t2 = 0;
    for (unsigned o = BOOTP + 4; o < blen;) {
        const uint8_t code = b[o];
        if (code == 0) { o++; continue; }
        if (code == 255 || o + 2 > blen) break;
        const unsigned len = b[o + 1];
        if (o + 2 + len > blen) break;
        const uint8_t* v = b + o + 2;
        if (code == O_TYPE && len >= 1) type = v[0];
        else if (code == O_SERVER && len >= 4) server = ld32(v);
        else if (code == O_MASK && len >= 4) mask = ld32(v);
        else if (code == O_ROUTER && len >= 4) gw = ld32(v);  // the first of the list
        else if (code == O_LEASE && len >= 4) lease = be32(v);
        else if (code == O_T1 && len >= 4) t1 = be32(v);
        else if (code == O_T2 && len >= 4) t2 = be32(v);
        else if (code == O_DNS)
            for (unsigned i = 0; i < RTE_DIM(dns) && 4 * i + 4 <= len; i++) dns[i] = ld32(v + 4 * i);
        o += 2 + len;
    }
    st.dhcp_rx++;
    const rte_be32_t yi = ld32(b + 16);
    const unsigned top = rte_be_to_cpu_32(yi) >> 24;
    const bool usable = yi && top != 0 && top != 127 && top < 224;
    if (d.state == Dhcp4::SELECTING) {
        if (type != OFFER || !usable || !server) return;
        d.offer = yi;
        d.server = server;
        d.state = Dhcp4::REQUESTING;
        d.tries = 0;
        d.next = now_;
        return dhcp4_run(up);  // asked for at once
    }
    const bool reboot = d.state == Dhcp4::REBOOT;  // any server may answer for the lease of the last run
    if (!reboot && d.state != Dhcp4::REQUESTING && d.state != Dhcp4::RENEWING && d.state != Dhcp4::REBINDING) return;
    const bool asked = reboot || d.state == Dhcp4::REQUESTING;  // for d.offer, which is not in use
    // A REQUEST to one server (the one that offered, the one that gave the
    // lease) is answered by that server, which names itself (RFC 2131, table
    // 3: the server identifier is a MUST in both answers). An answer that
    // names another, or none, is not an answer to it. Where everyone was
    // asked (the address of the last run, a lease past T2) anyone may answer.
    if ((type == ACK || type == NAK) && (d.state == Dhcp4::REQUESTING || d.state == Dhcp4::RENEWING) && server != d.server) {
        st.dhcp_stray++;
        return;
    }
    if (type == NAK) {
        sh_.events.say("uplink %s: the DHCP server %s refused %s", u.name.c_str(), Ip4Text(server ? server : d.server).s,
                       Ip4Text(asked ? d.offer : d.addr).s);
        d.saved = Lease4{};
        if (d.addr) {
            d.addr = d.mask = d.gw = 0;
            wan4_set(up, 0, 0, 0);
        } else {
            status_update();
        }
        return dhcp4_start(up, reboot ? 0 : 10000);  // the lease of the last run is gone: from the start, at once
    }
    // The address is the one asked for: the one offered, or the one in use.
    // A lease is never moved to another address by the answer to a renewal
    // (a server that wants that refuses, and the client starts again).
    if (type != ACK || !usable || !lease) return;
    if (yi != (asked ? d.offer : d.addr)) {
        st.dhcp_stray++;
        return;
    }
    d.saved = Lease4{};
    // What makes a lease unusable here is said, and asked again later: the
    // provider's answer may change, the router's configuration will not.
    if (!gw || gw == yi) {
        sh_.events.say("uplink %s: the DHCP lease of %s names no gateway, not used", u.name.c_str(), Ip4Text(yi).s);
        if (reboot) status_update();
        return dhcp4_start(up, 60000);
    }
    for (unsigned i = 0; i < c.nlan; i++)
        if (((c.lan[i].ip ^ yi) & c.lan[i].mask & mask) == 0) {
            sh_.events.say("uplink %s: the DHCP lease of %s/%d overlaps a LAN network, not used", u.name.c_str(),
                           Ip4Text(yi).s, __builtin_popcount(mask));
            if (reboot) status_update();
            return dhcp4_start(up, 60000);
        }
    if (!t1 || !t2 || t1 >= t2 || t2 >= lease) {  // the defaults (RFC 2131, 4.4.5)
        t1 = lease / 2;
        t2 = static_cast<uint32_t>(lease * 7ull / 8);
    }
    const Lease4 accepted{yi, mask, gw, server ? server : d.server, lease, after(now_, lease), {dns[0], dns[1], dns[2]}};
    dhcp4_check(up, accepted, after(now_, lease == UINT32_MAX ? lease : t1), after(now_, lease == UINT32_MAX ? lease : t2));
}

// ---- IPv6: the gateway -------------------------------------------------------

void Worker::gw6_set(const In6& gw) {
    Uplink& u = sh_.cfg.wan[sh_.cfg.up6];
    sh_.change(id, [&] { u.gw6 = gw; });
    sync();
    next_ra_ = now_;  // the hosts are told at once whether the router is a way out
    ra_sent_ = 0;
    if (gw.zero()) {  // ask who is there
        dyn_->rs_next = now_;
        dyn_->rs_sent = 0;
    } else {
        rte_ether_addr mac;
        bool want;
        sh_.neigh6.lookup(link_of(WAN, sh_.cfg.up6), gw, mac, now_, want);
        if (want) send_ns(WAN, sh_.cfg.up6, gw);
    }
    status_update();
}

// Router solicitation on an uplink: the provider's router answers with an advertisement.
void Worker::send_rs(unsigned up) {
    const unsigned port = sh_.cfg.wan[up].port;
    rte_mbuf* m;
    uint8_t* ic = icmp6_new(m, WAN, up, sh_.ll6[port], ALL_ROUTERS, ALL_ROUTERS_MAC, 16);
    if (!ic) return;
    ic[ICMP_TYPE] = I6_RS;
    ic[8] = 1;  // option: our link-layer address
    ic[9] = 1;
    std::memcpy(ic + 10, sh_.mac[port].addr_bytes, RTE_ETHER_ADDR_LEN);
    put<uint16_t>(ic + ICMP_CSUM, csum6(ic - V6_HDR, IPPROTO_ICMPV6, ic, 16));
    nd_prio(m, WAN);
    tx(WAN, m);
}

// A router advertisement received on the uplink whose gateway is to be
// learnt; nd_in checked that it comes from the link and is whole. The first
// router that offers itself as a default route is the gateway, for as long
// as it keeps saying so.
void Worker::ra_in(rte_mbuf* m) {
    const Config& c = sh_.cfg;
    const Freed done{m};
    const unsigned up = m->vlan_tci;
    Pkt6 p;
    if (!c.v6 || up != c.up6 || !(c.wan[up].gw6_auto || c.wan[up].ip6_auto) || !parse6(m, p) || p.l4_len < 16 ||
        p.l4[ICMP_TYPE] != I6_RA)
        return;
    const Uplink& u = c.wan[up];
    const In6 src = ld6(p.ip + V6_SRC);
    if (!src.link_local()) return;
    const auto& sender = rte_pktmbuf_mtod(m, const rte_ether_hdr*)->src_addr;
    if (!rte_is_valid_assigned_ether_addr(&sender)) return;
    bool have_mac = false;
    for (unsigned o = 16; o < p.l4_len;) {
        if (o + 2 > p.l4_len) return;
        const unsigned len = p.l4[o + 1] * 8u;
        if (!len || o + len > p.l4_len) return;
        if (p.l4[o] == 1) {
            if (len != 8 || std::memcmp(sender.addr_bytes, p.l4 + o + 2, RTE_ETHER_ADDR_LEN)) return;
            have_mac = true;
        }
        o += len;
    }
    if (u.gw6_auto && !u.gw6.zero() && !(u.gw6 == src)) return;
    if (!u.gw6_auto && u.gw6.link_local() && !(u.gw6 == src)) return;
    const uint16_t life = be16(p.l4 + 6);
    if (u.gw6_auto && !life && u.gw6.zero()) return;
    // A withdrawal must come from the station that advertised this gateway,
    // even if its neighbour entry has expired or been displaced.
    if (u.gw6_auto && !life && !rte_is_same_ether_addr(&sender, &dyn_->gateway_mac)) return;
    rte_ether_addr holder;
    if (!sh_.neigh6.learn(link_of(WAN, up), src, sender, now_, have_mac, NO_NET, &holder)) {
        st.neigh_claim++;
        send_ns(WAN, up, src, &holder);
        return;
    }
    if (!u.gw6_auto) {
        // The gateway is given: only the address is to be made, from what
        // that router advertises (any router of the link when the gateway
        // was given by a global address, which no advertisement comes from).
        ra_prefix(p);
        return;
    }
    if (!life) {
        if (u.gw6 == src) {
            sh_.events.say("uplink %s: the IPv6 gateway %s says it is going away", u.name.c_str(), Ip6Text(src).s);
            gw6_set(In6{});
        }
        return;
    }
    if (u.ip6_auto) ra_prefix(p);
    dyn_->gateway_mac = sender;
    dyn_->gw6_until = now_ + life * 1000ull;
    if (u.gw6.zero()) {
        sh_.events.say("uplink %s: IPv6 gateway %s, from its router advertisement", u.name.c_str(), Ip6Text(src).s);
        gw6_set(src);
    }
}

// Writes the IPv6 address of the uplink that makes it from an advertised
// prefix, or takes it away (plen 0).
void Worker::wan6_set(const In6& ip, uint8_t plen, uint64_t until) {
    Uplink& u = sh_.cfg.wan[sh_.cfg.up6];
    dyn_->ip6_until = until;
    if (u.plen6 == plen && u.ip6 == ip) return;
    sh_.change(id, [&] {
        u.ip6 = ip;
        u.plen6 = plen;
    });
    sync();
    status_update();
}

// The prefixes of a router advertisement that the uplink may make its
// address from (RFC 4862, 5.5.3): a /64 with the "autonomous" flag, and the
// address is that prefix followed by the interface identifier the
// link-local address has, the one of the port's hardware address. The first
// such prefix is taken and kept; another one is looked at when that one has
// ended. With the "on-link" flag the hosts of the prefix are neighbours;
// without it everything goes through the gateway.
//
// A lifetime is taken as the router gives it when it is longer than what is
// left or than two hours; a shorter one cuts what is left to two hours and
// no further, so that one forged advertisement does not take the address
// away at once (the same paragraph of RFC 4862).
void Worker::ra_prefix(const Pkt6& p) {
    const Config& c = sh_.cfg;
    const Uplink& u = c.wan[c.up6];
    Dyn& d = *dyn_;
    for (unsigned o = 16; o + 8 <= p.l4_len;) {
        const unsigned len = p.l4[o + 1] * 8u;
        if (!len || o + len > p.l4_len) break;
        const uint8_t* x = p.l4 + o;
        o += len;
        if (x[0] != 3 || len != 32 || x[2] != 64 || !(x[3] & 0x40)) continue;
        const uint32_t valid = be32(x + 4), pref = be32(x + 8);
        In6 a;
        std::memcpy(a.b, x + 16, 8);
        std::memcpy(a.b + 8, sh_.ll6[u.port].b + 8, 8);
        if (pref > valid || a.link_local() || a.multicast() || !(a.b[0] | a.b[1] | a.b[2] | a.b[3] | a.b[4] | a.b[5] | a.b[6] | a.b[7]))
            continue;
        if (c.on_lan6(a)) continue;  // a prefix of the LAN is not the uplink's as well
        const uint8_t plen = x[3] & 0x80 ? 64 : 128;
        if (u.plen6 && !in6_match(a, u.ip6, 64)) continue;  // it has one: that one stays
        const uint64_t until = after(now_, valid), two_hours = now_ + 7200000;
        if (!u.plen6) {
            if (d.dad_end) {
                if (a == sh_.checking6) d.dad_valid = until;
                continue;
            }
            if (!valid) continue;
            // RFC 4862 DAD: one NS from :: without a source MAC option.
            sh_.change(id, [&] {
                sh_.duplicate6.store(false);
                sh_.checking6 = a;
            });
            sync();
            if (!send_ns(WAN, c.up6, a, nullptr, true)) {
                sh_.change(id, [&] { sh_.checking6 = {}; });
                sync();
                return;
            }
            d.dad_end = now_ + 1000;
            d.dad_valid = until;
            d.dad_plen = plen;
            return;
        }
        if (until >= d.ip6_until || until >= two_hours) return wan6_set(a, plen, until);
        if (d.ip6_until > two_hours) return wan6_set(a, plen, two_hours);
        return;
    }
}

// ---- DHCPv6 prefix delegation ---------------------------------------------------

// Gives the LAN networks that take their prefix from the provider the /64
// each has in the delegated prefix, with the router at ::1, or takes it away
// (plen 0). A network whose number does not fit in the prefix gets none.
void Worker::pd_set(const In6& prefix, uint8_t plen, uint32_t pref_s, uint32_t valid_s, Dns6 dns) {
    Config& c = sh_.cfg;
    bool moved = false, refresh = false;
    // RAs give lifetimes in whole seconds. Refresh before the last advertised
    // deadline can pass between regular advertisements, or on a reduction.
    auto needs_ra = [&](uint64_t old_end, uint64_t end) {
        return end < old_end || (end > old_end && old_end <= next_ra_ + 1000 && end > now_);
    };
    sh_.change(id, [&] {
        if (dns != c.provider_dns) {
            // Withdraw only addresses absent from the replacement list.
            c.withdrawn_dns = {};
            unsigned count = 0;
            for (const auto& a : c.provider_dns)
                if (!a.zero() && std::find(dns.begin(), dns.end(), a) == dns.end())
                    c.withdrawn_dns[count++] = a;
            c.withdraw_until = now_ + RA_LIFETIME_S * 1000ull;
            c.provider_dns = dns;
            for (unsigned i = 0; i < c.nlan; i++) refresh |= c.dns6(i).uplink;
        }
        c.dns_until = after(now_, valid_s);
        for (unsigned i = 0; i < c.nlan; i++) {
            Net& n = c.lan[i];
            if (!n.pd) continue;
            In6 a{};
            const uint8_t len = pd_cut(prefix, plen, n.pd_id, a) ? 64 : 0;
            if (len != n.plen6 || (len && !(a == n.ip6))) {
                if (n.plen6) {  // what the hosts have: to be advertised as gone
                    n.old6 = n.ip6;
                    n.old_plen6 = n.plen6;
                    n.old6_until_ms = now_ + OLD_PREFIX_MS;
                }
                n.ip6 = a;
                n.plen6 = len;
                moved = true;
            }
            if (len && n.old6_until_ms && in6_match(n.old6, a, 64)) n.old6_until_ms = 0;  // the same prefix is back
            const auto valid = len ? RTE_MAX(after(now_, valid_s), uint64_t{1}) : 0;
            const auto pref = len ? RTE_MAX(after(now_, pref_s), uint64_t{1}) : 0;
            if (len && (needs_ra(n.valid6_ms, valid) || needs_ra(n.pref6_ms, pref))) refresh = true;
            n.valid6_ms = valid;
            n.pref6_ms = pref;
        }
    });
    sync();
    if (moved || refresh) next_ra_ = now_;
    if (moved) {  // the hosts are told at once, and twice more
        ra_sent_ = 0;
        for (unsigned i = 0; i < c.nlan; i++) {
            const Net& n = c.lan[i];
            if (!n.pd) continue;
            if (n.plen6) sh_.events.say("LAN network %u: IPv6 address %s/64, from the delegated prefix", i, Ip6Text(n.ip6).s);
            else if (plen) sh_.events.say("LAN network %u: its number pd:%x does not fit in the delegated /%u, no IPv6 there", i,
                                          n.pd_id, plen);
        }
    }
    status_update();
}

// The prefix of the last run is not the router's any more, and the hosts may
// still have addresses in it from then: the LAN networks that have no prefix
// now advertise the /64 they had in it as not to be used, as after a change
// seen while the router runs.
void Worker::pd_old(const In6& prefix, uint8_t plen) {
    Config& c = sh_.cfg;
    bool any = false;
    sh_.change(id, [&] {
        for (unsigned i = 0; i < c.nlan; i++) {
            Net& n = c.lan[i];
            In6 a;
            if (!n.pd || n.plen6 || !pd_cut(prefix, plen, n.pd_id, a)) continue;
            n.old6 = a;
            n.old_plen6 = 64;
            n.old6_until_ms = now_ + OLD_PREFIX_MS;
            any = true;
        }
    });
    sync();
    if (!any) return;
    next_ra_ = now_;
    ra_sent_ = 0;
    sh_.events.say("uplink %s: the prefix %s/%u of the last run is gone, the LAN hosts are told not to use it any more",
                   c.wan[c.up6].name.c_str(), Ip6Text(prefix).s, plen);
}

// Nobody answered for the prefix of the last run: it is used with the
// lifetimes it had left (RFC 8415, 18.2.12), and a prefix is asked for from
// the start, naming that one.
void Worker::dhcp6_saved() {
    Dhcp6& d = dyn_->v6;
    const Lease6 s = d.saved;
    d.saved = Lease6{};
    if (s.plen && now_ < s.valid_end) {
        d.prefix = s.prefix;
        d.plen = s.plen;
        d.server_len = s.server_len;
        std::memcpy(d.server_id, s.server_id, s.server_len);
        d.pref_end = RTE_MIN(s.pref_end, s.valid_end);
        d.valid_end = s.valid_end;
        d.pref_s = left_s(now_, d.pref_end);
        d.valid_s = left_s(now_, d.valid_end);
        sh_.events.say("uplink %s: no DHCPv6 server answers for %s/%u, the prefix of the last run: used for what is left of "
                       "it, valid %s, preferred %s", sh_.cfg.wan[sh_.cfg.up6].name.c_str(), Ip6Text(s.prefix).s, s.plen,
                       LifeText(d.valid_s).s, LifeText(d.pref_s).s);
        pd_set(d.prefix, d.plen, d.pref_s, d.valid_s);
    } else {
        status_update();
    }
    dhcp6_start(0);
}

void Worker::dhcp6_start(uint64_t delay_ms) {
    Dhcp6& d = dyn_->v6;
    // The provider may answer for IPv6 only to a box it knows by its IPv4
    // lease: when the uplink takes its address by DHCP, that comes first.
    const unsigned up = sh_.cfg.up6;
    d.state = sh_.cfg.wan[up].dhcp && !dyn_->v4[up].addr ? Dhcp6::WAIT4 : Dhcp6::INIT;
    d.next = now_ + delay_ms;
    d.tries = 0;
}

void Worker::dhcp6_run() {
    const unsigned up = sh_.cfg.up6;
    const Uplink& u = sh_.cfg.wan[up];
    Dhcp6& d = dyn_->v6;
    const uint8_t link = sh_.link_state[u.port].load(std::memory_order_relaxed);
    if (link != d.link) {  // as for DHCP: a link that comes back is asked again, the prefix stays meanwhile
        const bool again = link == 1 && (d.link == 2 || d.state <= Dhcp6::SOLICIT);
        d.link = link;
        if (again) dhcp6_start(0);
    }
    if (d.saved.plen && now_ >= d.saved.valid_end) {  // the prefix of the last run ended before anyone confirmed it
        d.saved = Lease6{};
        status_update();
    }
    if (d.plen && now_ >= d.valid_end) {
        sh_.events.say("uplink %s: the delegated prefix %s/%u ran out and was not renewed, it is gone", u.name.c_str(),
                       Ip6Text(d.prefix).s, d.plen);
        d.plen = 0;
        pd_set(In6{}, 0, 0, 0);
        if (d.state >= Dhcp6::BOUND) dhcp6_start(0);
    }
    if (link == 2) return;
    // The wait before a message is sent again (RFC 8415, 15): the first one
    // `irt`, then twice the one before, `mrt` at most, each a tenth more or less.
    auto wait = [this, &d](uint32_t irt, uint32_t mrt) {
        uint32_t rt = d.rt_ms ? 2 * d.rt_ms : irt;
        if (rt > mrt) rt = mrt;
        d.rt_ms = rt - rt / 10 + rnd() % (rt / 5 + 1);
        d.next = now_ + d.rt_ms;
        if (d.tries < 255) d.tries++;
    };
    auto begin = [this, &d](Dhcp6::State s) {
        d.state = s;
        d.xid = new_xid() & 0xffffff;
        d.since = now_;
        d.tries = 0;
        d.rt_ms = 0;
        d.next = now_;
    };
    switch (d.state) {
    case Dhcp6::OFF:
        return;
    case Dhcp6::WAIT4:
        if (dyn_->v4[up].addr) dhcp6_start(0);
        return;
    case Dhcp6::INIT:
        if (now_ < d.next) return;
        if (d.saved.plen) {
            // The prefix of the last run: the servers are asked whether it
            // still holds, with a REBIND (RFC 8415, 18.2.12). It is not given
            // to the LAN before one answers.
            begin(Dhcp6::REBOOT);
            d.want = d.saved.prefix;
            d.want_len = d.saved.plen;
            sh_.events.say("uplink %s: asking for %s/%u again by DHCPv6, the prefix of the last run", u.name.c_str(),
                           Ip6Text(d.want).s, d.want_len);
            return dhcp6_run();
        }
        begin(Dhcp6::SOLICIT);
        if (!d.plen) sh_.events.say("uplink %s: asking for an IPv6 prefix by DHCPv6", u.name.c_str());
        [[fallthrough]];
    case Dhcp6::SOLICIT:
        if (now_ < d.next) return;
        dhcp6_send(D6_SOLICIT);
        return wait(1000, 120000);
    case Dhcp6::REBOOT:
        if (now_ < d.next) return;
        if (!d.saved.plen) return dhcp6_start(0);
        if (now_ - d.since >= REBOOT6_MS) return dhcp6_saved();  // nobody answers
        dhcp6_send(D6_REBIND);
        wait(1000, 4000);
        d.next = RTE_MIN(d.next, d.since + REBOOT6_MS);
        return;
    case Dhcp6::REQUEST:
        if (now_ < d.next) return;
        if (d.tries >= 10) return dhcp6_start(1000);  // the server that advertised went silent
        dhcp6_send(D6_REQUEST);
        return wait(1000, 30000);
    case Dhcp6::BOUND:
        if (now_ < d.t1) return;
        begin(Dhcp6::RENEW);
        [[fallthrough]];
    case Dhcp6::RENEW:
        if (now_ < d.t2) {
            if (now_ < d.next) return;
            dhcp6_send(D6_RENEW);
            return wait(10000, 600000);
        }
        begin(Dhcp6::REBIND);
        [[fallthrough]];
    case Dhcp6::REBIND:
        if (now_ < d.next) return;
        dhcp6_send(D6_REBIND);
        return wait(10000, 600000);
    }
}

// Sends a SOLICIT, REQUEST, RENEW, REBIND or RELEASE, to all DHCPv6 servers of the link.
void Worker::dhcp6_send(uint8_t type) {
    const unsigned up = sh_.cfg.up6;
    const Uplink& u = sh_.cfg.wan[up];
    Dhcp6& d = dyn_->v6;
    const rte_ether_addr& mac = sh_.mac[u.port];
    uint8_t b[1300];
    unsigned n = 4;
    b[0] = type;
    b[1] = static_cast<uint8_t>(d.xid >> 16);
    b[2] = static_cast<uint8_t>(d.xid >> 8);
    b[3] = static_cast<uint8_t>(d.xid);
    auto add = [&](uint16_t code, const void* data, size_t len) {
        if (n + 4 + len > sizeof b) return;
        w16(b + n, code);
        w16(b + n + 2, static_cast<uint16_t>(len));
        std::memcpy(b + n + 4, data, len);
        n += 4 + static_cast<unsigned>(len);
    };
    uint8_t duid[130];
    add(O6_CLIENTID, duid, dhcp6_duid(u, mac, duid));
    if ((type == D6_REQUEST || type == D6_RENEW || type == D6_RELEASE) && d.server_len) add(O6_SERVERID, d.server_id, d.server_len);
    uint8_t el[2];
    w16(el, static_cast<uint16_t>(RTE_MIN((now_ - d.since) / 10, uint64_t{65535})));  // hundredths of a second
    add(O6_ELAPSED, el, 2);
    if (type != D6_RELEASE && !given(u.dhcp6_opts, O6_ORO)) {  // a RELEASE asks for nothing
        uint8_t want[4];
        w16(want, O6_DNS);  // DNS servers
        w16(want + 2, 24);  // search list
        add(O6_ORO, want, sizeof want);
    }
    // The prefix: the one it has, or was offered; before any, the length wished for.
    uint8_t ia[12 + 29] = {};
    unsigned ial = 12;
    w32(ia, IAID);
    const In6* pfx = nullptr;
    uint8_t plen = 0;
    const In6 none{};
    if (type == D6_REQUEST || d.state == Dhcp6::REBOOT) { pfx = &d.want; plen = d.want_len; }
    else if (d.plen) { pfx = &d.prefix; plen = d.plen; }
    else if (u.pd_hint) { pfx = &none; plen = u.pd_hint; }
    if (pfx) {
        w16(ia + 12, O6_IAPREFIX);
        w16(ia + 14, 25);
        ia[24] = plen;
        std::memcpy(ia + 25, pfx->b, 16);
        ial += 29;
    }
    add(O6_IA_PD, ia, ial);
    for (const DhcpOpt& o : u.dhcp6_opts)
        if (o.code != O6_CLIENTID && (type != D6_RELEASE || o.code != O6_ORO)) add(o.code, o.data.data(), o.data.size());

    const unsigned len = ETH + V6_HDR + 8 + n;
    rte_mbuf* m = rte_pktmbuf_alloc(sh_.pool);
    auto* f = m ? reinterpret_cast<uint8_t*>(rte_pktmbuf_append(m, static_cast<uint16_t>(len))) : nullptr;
    if (!f) return rte_pktmbuf_free(m);
    std::memset(f, 0, ETH + V6_HDR + 8);
    auto* eth = reinterpret_cast<rte_ether_hdr*>(f);
    eth->dst_addr = ALL_DHCP_SERVERS_MAC;
    eth->src_addr = mac;
    eth->ether_type = BE_IPV6;
    uint8_t* ip = f + ETH;
    ip[0] = static_cast<uint8_t>(0x60 | TOS_CONTROL >> 4);  // version, then the traffic class over two bytes
    ip[1] = static_cast<uint8_t>(TOS_CONTROL << 4);
    w16(ip + V6_PLEN, static_cast<uint16_t>(8 + n));
    ip[V6_NH] = IPPROTO_UDP;
    ip[V6_HLIM] = 1;  // the servers of this link, or its relay
    put(ip + V6_SRC, sh_.ll6[u.port]);
    put(ip + V6_DST, ALL_DHCP_SERVERS);
    uint8_t* udp = ip + V6_HDR;
    w16(udp, DHCP6_CLIENT_PORT);
    w16(udp + 2, DHCP6_SERVER_PORT);
    w16(udp + 4, static_cast<uint16_t>(8 + n));
    std::memcpy(udp + 8, b, n);
    uint16_t sum = csum6(ip, IPPROTO_UDP, udp, 8 + n);
    put<uint16_t>(udp + UDP_CSUM, sum ? sum : static_cast<uint16_t>(0xffff));
    m->vlan_tci = static_cast<uint16_t>(up);
    own_prio(m, u.dhcp_prio);
    st.dhcp_tx++;
    tx(WAN, m);
}

// An answer of a DHCPv6 server, on worker 0.
void Worker::dhcp6_in(rte_mbuf* m) {
    const Config& c = sh_.cfg;
    const Freed done{m};
    const unsigned up = m->vlan_tci;
    Pkt6 p;
    if (!c.v6 || up != c.up6 || !c.wan[up].dhcp6 || m->nb_segs != 1 || !parse6(m, p) || p.nh != IPPROTO_UDP || p.l4_len < 8)
        return;
    const Uplink& u = c.wan[up];
    Dhcp6& d = dyn_->v6;
    const unsigned ulen = be16(p.l4 + 4);
    if (ulen < 8 + 4 || ulen > p.l4_len || ld16(p.l4) != RTE_BE16(DHCP6_SERVER_PORT) ||
        csum6(p.ip, IPPROTO_UDP, p.l4, ulen) != 0)
        return;
    const uint8_t* b = p.l4 + 8;
    const unsigned blen = ulen - 8;
    const uint8_t type = b[0];
    if ((static_cast<uint32_t>(b[1]) << 16 | b[2] << 8 | b[3]) != d.xid) return;
    uint8_t duid[130];
    const unsigned duid_len = dhcp6_duid(u, sh_.mac[u.port], duid);
    bool mine = false, have = false;
    const uint8_t* server = nullptr;
    unsigned server_len = 0, status = 0, ia_status = 0;
    uint32_t t1 = 0, t2 = 0, pref = 0, valid = 0;
    Dns6 dns{};
    In6 prefix{};
    uint8_t plen = 0;
    for (unsigned o = 4; o + 4 <= blen;) {
        const unsigned code = be16(b + o), len = be16(b + o + 2);
        if (o + 4 + len > blen) break;
        const uint8_t* v = b + o + 4;
        if (code == O6_CLIENTID) mine = len == duid_len && std::memcmp(v, duid, len) == 0;
        else if (code == O6_SERVERID && len >= 1 && len <= sizeof d.server_id) { server = v; server_len = len; }
        else if (code == O6_STATUS && len >= 2) status = be16(v);
        else if (code == O6_DNS && len % 16 == 0 && dns.front().zero()) {
            unsigned n = 0;
            for (unsigned j = 0; j < len && n < dns.size(); j += 16) {
                const In6 a = ld6(v + j);
                if (!a.zero() && !a.multicast() && !a.link_local()) dns[n++] = a;
            }
        } else if (code == O6_IA_PD && len >= 12 && be32(v) == IAID) {
            t1 = be32(v + 4);
            t2 = be32(v + 8);
            for (unsigned q = 12; q + 4 <= len;) {  // the options inside: the prefix, or why there is none
                const unsigned qc = be16(v + q), ql = be16(v + q + 2);
                if (q + 4 + ql > len) break;
                const uint8_t* x = v + q + 4;
                if (qc == O6_STATUS && ql >= 2) ia_status = be16(x);
                // The first prefix that is given; one that is taken back (valid 0) only when there is no other.
                else if (qc == O6_IAPREFIX && ql >= 25 && (!have || !valid)) {
                    pref = be32(x);
                    valid = be32(x + 4);
                    plen = x[8];
                    std::memcpy(prefix.b, x + 9, 16);
                    have = true;
                }
                q += 4 + ql;
            }
        }
        o += 4 + len;
    }
    if (!mine || !server) return;
    st.dhcp_rx++;
    // The client speaks from its link-local address, and a server or a relay
    // answers to it: an answer to any other address of the router did not
    // come that way. No router forwards to a link-local address, so one
    // sent to it comes from the uplink's own link.
    if (std::memcmp(p.ip + V6_DST, sh_.ll6[u.port].b, 16) != 0) {
        st.dhcp_stray++;
        return;
    }
    const bool usable = have && !status && !ia_status && valid && pref <= valid && plen >= 1 && plen <= 64 &&
                        !prefix.multicast() && !prefix.link_local() && !prefix.zero();
    if (d.state == Dhcp6::SOLICIT) {
        if (type != D6_ADVERTISE || !usable) return;  // the first server that has a prefix is taken
        std::memcpy(d.server_id, server, server_len);
        d.server_len = static_cast<uint16_t>(server_len);
        d.want = prefix;
        d.want_len = plen;
        d.state = Dhcp6::REQUEST;
        d.xid = new_xid() & 0xffffff;
        d.since = now_;
        d.tries = 0;
        d.rt_ms = 0;
        d.next = now_;
        return dhcp6_run();  // asked for at once
    }
    const bool reboot = d.state == Dhcp6::REBOOT;
    if ((!reboot && d.state != Dhcp6::REQUEST && d.state != Dhcp6::RENEW && d.state != Dhcp6::REBIND) || type != D6_REPLY) return;
    // A REQUEST and a RENEW name the server they are for, and only that one
    // answers them (RFC 8415, 18.3.2 and 18.3.4). A REBIND is for anyone.
    if ((d.state == Dhcp6::REQUEST || d.state == Dhcp6::RENEW) &&
        (server_len != d.server_len || std::memcmp(server, d.server_id, server_len) != 0)) {
        st.dhcp_stray++;
        return;
    }
    // An answer about the prefix of the last run settles it: the same prefix
    // again, or it is gone, with or without another one in its place.
    const Lease6 last = d.saved;
    d.saved = Lease6{};
    if (reboot && !(usable && plen == last.plen && prefix == last.prefix)) pd_old(last.prefix, last.plen);
    if (!usable) {
        // Refused: the server knows of no such delegation, has no prefix, or
        // ends this one (a valid lifetime of 0). Asked again from the start.
        if (have && !valid && !status && !ia_status)
            sh_.events.say("uplink %s: the DHCPv6 server ended the delegation of %s/%u", u.name.c_str(), Ip6Text(prefix).s, plen);
        else
            sh_.events.say("uplink %s: the DHCPv6 server gave no usable prefix (status %u)", u.name.c_str(),
                           status ? status : ia_status);
        if (d.plen && have && !valid && plen == d.plen && prefix == d.prefix) {
            d.plen = 0;
            pd_set(In6{}, 0, 0, 0);
        } else if (reboot) {
            status_update();
        }
        return dhcp6_start(reboot ? 0 : 10000);  // the prefix of the last run is gone: from the start, at once
    }
    std::memcpy(d.server_id, server, server_len);  // a REBIND may be answered by another server
    d.server_len = static_cast<uint16_t>(server_len);
    if (!t1 || !t2 || t1 > t2) {  // left to the client: half and four fifths of the preferred lifetime
        t1 = pref == UINT32_MAX ? pref : pref / 2;
        t2 = pref == UINT32_MAX ? pref : static_cast<uint32_t>(pref * 4ull / 5);
    }
    const bool first = d.plen != plen || !(d.prefix == prefix);
    d.prefix = prefix;
    d.plen = plen;
    d.pref_s = pref;
    d.valid_s = valid;
    d.t1 = after(now_, t1);
    d.t2 = after(now_, t2);
    d.pref_end = after(now_, pref);
    d.valid_end = after(now_, valid);
    d.state = Dhcp6::BOUND;
    if (first)
        sh_.events.say("uplink %s: IPv6 prefix %s/%u delegated by DHCPv6, valid %s, preferred %s", u.name.c_str(),
                       Ip6Text(prefix).s, plen, LifeText(valid).s, LifeText(pref).s);
    pd_set(prefix, plen, pref, valid, dns);
}

// ---- from one run to the next ----------------------------------------------

// Before the first round: the leases the last run left in the lease file.
// Each is asked for again, as it was, before anything else is tried.
void Worker::restore(const Leases& l, uint64_t now_ms) {
    const Config& c = sh_.cfg;
    if (!dyn_) return;
    for (unsigned u = 0; u < c.nwan; u++)
        if (c.wan[u].dhcp && l.v4[u].addr && now_ms < l.v4[u].end) dyn_->v4[u].saved = l.v4[u];
    if (c.v6 && c.wan[c.up6].dhcp6 && l.v6.plen && now_ms < l.v6.valid_end) dyn_->v6.saved = l.v6;
    const Leases have = leases_now();
    rte_spinlock_lock(&sh_.status_lock);
    sh_.leases = have;
    rte_spinlock_unlock(&sh_.status_lock);
}

// At stop, on the uplinks that ask for it (dhcp-release): the address and the
// prefix are given back to the provider, who may then give them to someone
// else, and are no longer the router's. One message each, whose answer is
// not waited for. The LAN hosts are told that the prefix is gone by the
// advertisement that follows (Worker::run).
void Worker::release(uint64_t now_ms) {
    const Config& c = sh_.cfg;
    if (!dyn_) return;
    now_ = now_ms;
    for (unsigned up = 0; up < c.nwan; up++) {
        const Uplink& u = c.wan[up];
        Dhcp4& d = dyn_->v4[up];
        if (!u.dhcp || !u.dhcp_release || !d.addr) continue;
        d.xid = new_xid();
        d.since = now_;
        if (d.server && dhcp4_send(up, RELEASE))
            sh_.events.say("uplink %s: %s given back to the DHCP server %s", u.name.c_str(), Ip4Text(d.addr).s, Ip4Text(d.server).s);
        else
            sh_.events.say("uplink %s: %s could not be given back, the way to the DHCP server %s is not known", u.name.c_str(),
                           Ip4Text(d.addr).s, Ip4Text(d.server).s);
        d.addr = d.mask = d.gw = 0;
        d.state = Dhcp4::INIT;
        d.next = FOREVER;
        wan4_set(up, 0, 0, 0);
    }
    const Uplink& u6 = c.wan[c.up6];
    Dhcp6& d = dyn_->v6;
    if (c.v6 && u6.dhcp6 && u6.dhcp_release && d.plen) {
        d.xid = new_xid() & 0xffffff;
        d.since = now_;
        if (d.server_len) {
            dhcp6_send(D6_RELEASE);
            sh_.events.say("uplink %s: the prefix %s/%u given back to its DHCPv6 server", u6.name.c_str(), Ip6Text(d.prefix).s, d.plen);
        }
        d.plen = 0;
        d.state = Dhcp6::INIT;
        d.next = FOREVER;
        pd_set(In6{}, 0, 0, 0);
    }
}

}  // namespace nr
