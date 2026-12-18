// Unit tests. They run the real worker code single-threaded with a captured
// TX function and a manual clock, on an EAL started without hugepages or
// devices, so no privileges or NICs are needed.
#include <algorithm>
#include <fcntl.h>
#include <fstream>
#include <iterator>
#include <set>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <functional>
#include <memory>
#include <string>
#include <thread>
#include <random>
#include <vector>

#include <rte_arp.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <thread>
#include <unistd.h>

#include <rte_eal.h>
#include <rte_ip.h>
#include <rte_mempool.h>
#include <rte_ring.h>
#include <rte_tcp.h>
#include <rte_thash.h>
#include <rte_udp.h>

#include "control.hpp"
#include "idle.hpp"
#include "lease.hpp"
#include "sdnotify.hpp"
#include "shaper.hpp"
#include "telemetry.hpp"
#include "worker.hpp"

using namespace nr;

static int g_fail = 0, g_checks = 0;
#define CHECK(c) \
    do { g_checks++; if (!(c)) { g_fail++; std::printf("FAIL %s:%d  %s\n", __func__, __LINE__, #c); } } while (0)

static rte_mempool* g_pool;
static rte_mempool* g_big;  // buffers that hold a jumbo frame, for the frames a test feeds in (test_jumbo)
static rte_be32_t IP4(unsigned a, unsigned b, unsigned c, unsigned d) { return rte_cpu_to_be_32(RTE_IPV4(a, b, c, d)); }
static rte_ether_addr MAC(uint8_t last) { return rte_ether_addr{{0x02, 0, 0, 0, 0xaa, last}}; }

static const rte_be32_t LAN_IP = IP4(192, 168, 10, 1), WAN_IP = IP4(203, 0, 113, 2), GW = IP4(203, 0, 113, 1);
static const rte_be32_t A = IP4(192, 168, 10, 25), B = IP4(192, 168, 10, 26), R1 = IP4(8, 8, 8, 8), R2 = IP4(1, 1, 1, 1);

static In6 IP6(const char* s) { In6 a{}; inet_pton(AF_INET6, s, a.b); return a; }
static const In6 LAN6 = IP6("fd00:10::1"), WAN6 = IP6("2001:db8:113::2"), GW6 = IP6("fe80::99");
static const In6 A6 = IP6("fd00:10::25"), B6 = IP6("fd00:10::26");
static const In6 R6a = IP6("2001:4860:4860::8888"), R6b = IP6("2606:4700:4700::1111");

struct Out { uint16_t port; rte_mbuf* m; };

struct Harness {
    Shared sh;
    std::vector<std::unique_ptr<Worker>> w;
    std::vector<Out> out;
    uint64_t now = 1000000;

    // setup may add forwards, a DMZ host and firewall rules before the workers are built.
    explicit Harness(unsigned nw, bool eif = false, uint16_t first = 1024, uint16_t last = 65535, bool fw6 = true,
                     void (*setup)(Config&) = nullptr) {
        static unsigned inst = 0;
        Config& c = sh.cfg;
        c.lan[0].ip = LAN_IP; c.lan[0].mask = IP4(255, 255, 255, 0);
        c.wan[0].ip = WAN_IP; c.wan[0].mask = IP4(255, 255, 255, 0);
        c.wan[0].gw = GW; c.wan[0].nat_ip = WAN_IP; c.eif = eif;
        c.nat_port_first = first; c.nat_port_last = last; c.max_sessions = 4096;
        c.host_share = 100;  // one host may fill a worker here; test_host_share has the limit
        c.v6 = true; c.fw6 = fw6;
        c.lan[0].ip6 = LAN6; c.lan[0].plen6 = 64;
        c.wan[0].ip6 = WAN6; c.wan[0].plen6 = 64;
        c.wan[0].gw6 = GW6;  // link-local next hop, as an access router usually is
        if (setup) setup(c);
        sh.pool = g_pool;
        // The ports as Config::ports lists them: the LAN port, the port of
        // the first uplink, then any other. Their MAC addresses end in 1, 2, ...
        sh.nworkers = nw;
        rte_be32_t nat_ips[MAX_WAN];
        for (unsigned u = 0; u < c.nwan; u++) nat_ips[u] = c.wan[u].nat_ip;
        sh.steer.init(nw, 9, 9, nat_ips, c.nwan);
        for (unsigned p = 0; p < c.nports; p++) {
            sh.mac[p] = MAC(static_cast<uint8_t>(1 + p));
            for (unsigned u = 0; u < c.nwan; u++)  // --wan-mac, as the router sets it on the port
                if (c.wan[u].port == p && c.wan[u].mac_set) sh.mac[p] = c.wan[u].mac;
            sh.ll6[p] = link_local_of(sh.mac[p]);
            sh.steer.v6_nic[p] = true;  // the simulated NIC (nic_rx6) hashes IPv6 too
        }
        sh.tx = [](void* ctx, uint16_t port, uint16_t, rte_mbuf** p, uint16_t n) {
            for (uint16_t i = 0; i < n; i++) static_cast<Harness*>(ctx)->out.push_back({port, p[i]});
            return n;
        };
        sh.tx_ctx = this;
        inst++;
        for (unsigned a = 0; a < nw; a++)
            for (unsigned b = 0; b < nw; b++) {
                if (a == b) continue;
                char name[32];
                std::snprintf(name, sizeof name, "t%u_%u_%u", inst, a, b);
                sh.handoff[a][b] = rte_ring_create(name, 256, SOCKET_ID_ANY, RING_F_SP_ENQ | RING_F_SC_DEQ);
            }
        if (c.dyn || c.dhcpd) {  // to worker 0 from any worker: what the provider answers the router, what the hosts ask its DHCP server
            char name[32];
            std::snprintf(name, sizeof name, "t%u_ctl", inst);
            sh.ctl = rte_ring_create(name, c.dhcpd ? 1024 : 64, SOCKET_ID_ANY, RING_F_SC_DEQ);
        }
        for (unsigned i = 0; i < nw; i++) w.push_back(std::make_unique<Worker>(i, sh, SOCKET_ID_ANY));
        // The public ports are chosen at random, under a key that is new at
        // every start. Here the key is given: a run is like the one before,
        // and two routers that get the same packets choose the same ports.
        // (test_port_choice has routers with keys of their own.)
        for (unsigned i = 0; i < nw; i++) w[i]->nat.reseed(0x6e61742d74657374ull, i);
        // The gateway of uplink u has the MAC address that ends in 0x99 - u.
        // (One that is to come from the provider is not known yet.)
        for (unsigned u = 0; u < c.nwan; u++)
            if (c.wan[u].gw) sh.neigh.learn(1 + u, c.wan[u].gw, gw_mac(u), now, true);
        sh.neigh.learn(LAN, A, MAC(0x25), now, true);
        sh.neigh.learn(LAN, B, MAC(0x26), now, true);
        if (!c.wan[c.up6].gw6.zero()) sh.neigh6.learn(1 + c.up6, c.wan[c.up6].gw6, gw_mac(c.up6), now, true);
        sh.neigh6.learn(LAN, A6, MAC(0x25), now, true);
        sh.neigh6.learn(LAN, B6, MAC(0x26), now, true);
    }
    static rte_ether_addr gw_mac(unsigned up) { return MAC(static_cast<uint8_t>(0x99 - up)); }
    ~Harness() {
        clear();
        w.clear();
        for (auto& row : sh.handoff) for (rte_ring* r : row) rte_ring_free(r);
        for (rte_mbuf* m; sh.ctl && rte_ring_sc_dequeue(sh.ctl, reinterpret_cast<void**>(&m)) == 0;) rte_pktmbuf_free(m);
        rte_ring_free(sh.ctl);
    }
    void clear() { for (Out& o : out) rte_pktmbuf_free(o.m); out.clear(); }
    void pump() {
        for (auto& x : w) x->sync();  // as Worker::poll does at the top of every round
        for (int round = 0; round < 4; round++) {
            for (auto& x : w) x->flush();
            for (auto& x : w) x->drain_handoff(now);
            for (auto& x : w) x->lan_retry(now);  // as Worker::poll: right after the rings
            for (auto& x : w) x->retry_waiting(now);
        }
        for (auto& x : w) x->flush();
    }
    // Through Worker::burst, as the router's loop does: every test also goes
    // through the look-ahead pass, with a burst of one frame.
    void in(unsigned worker, rte_mbuf* m) { w[worker]->sync(); w[worker]->burst(&m, 1, now); pump(); }
    // The periodic work of worker 0 (the clients of dhcp.cpp among it), then what it sent.
    void step() { w[0]->sync(); w[0]->tick(now); pump(); }
    std::vector<std::string> events() {
        std::vector<std::string> v;
        for (char line[EventLog::LEN]; sh.events.take(line);) v.push_back(line);
        return v;
    }
    void in_burst(unsigned worker, std::vector<rte_mbuf*>& ms) {
        w[worker]->burst(ms.data(), static_cast<unsigned>(ms.size()), now);
        ms.clear();
        pump();
    }
    WorkerStats total() const {
        WorkerStats t;
        for (auto& x : w) {
            t.handoff += x->st.handoff; t.filtered += x->st.filtered; t.no_mapping += x->st.no_mapping;
            t.frag += x->st.frag; t.spoof += x->st.spoof; t.no_port += x->st.no_port; t.neigh_miss += x->st.neigh_miss;
            t.neigh_wait += x->st.neigh_wait; t.neigh_claim += x->st.neigh_claim;
            t.hairpin += x->st.hairpin; t.icmp_err += x->st.icmp_err; t.ttl += x->st.ttl;
            t.unsupported += x->st.unsupported; t.not_for_us += x->st.not_for_us; t.bad_ip += x->st.bad_ip;
            t.not_ip += x->st.not_ip; t.rss_mismatch += x->st.rss_mismatch; t.ns_tx += x->st.ns_tx;
            t.ra_tx += x->st.ra_tx; t.v6_fwd += x->st.v6_fwd; t.no_session += x->st.no_session;
            t.fwd += x->st.fwd; t.dmz += x->st.dmz; t.fw_out += x->st.fw_out; t.fw_in += x->st.fw_in;
            t.wrong_vlan += x->st.wrong_vlan; t.bad_csum += x->st.bad_csum; t.csum_sw += x->st.csum_sw;
            t.too_big += x->st.too_big; t.frag_out += x->st.frag_out; t.local_echo += x->st.local_echo;
            t.frag_fwd += x->st.frag_fwd; t.frag_wait += x->st.frag_wait; t.frag_note += x->st.frag_note;
            t.no_uplink += x->st.no_uplink; t.failover += x->st.failover; t.probe_tx += x->st.probe_tx;
            t.no_addr += x->st.no_addr; t.dhcp_tx += x->st.dhcp_tx; t.dhcp_rx += x->st.dhcp_rx; t.dhcp_stray += x->st.dhcp_stray;
            t.handoff_drop += x->st.handoff_drop; t.arp_req_tx += x->st.arp_req_tx;
            t.in_limit += x->st.in_limit; t.host_limit += x->st.host_limit; t.portmap_refused += x->st.portmap_refused;
            t.fw_lan += x->st.fw_lan; t.lan_fwd += x->st.lan_fwd; t.lan_note += x->st.lan_note;
            t.fw_log_lost += x->st.fw_log_lost;
        }
        return t;
    }
    unsigned sessions() const { unsigned n = 0; for (auto& x : w) n += x->nat.sessions_in_use(); return n; }
    unsigned mappings() const { unsigned n = 0; for (auto& x : w) n += x->nat.mappings_in_use(); return n; }
    unsigned sessions6() const { unsigned n = 0; for (auto& x : w) n += x->fw6.sessions_in_use(); return n; }
    // Between LAN networks: the halves of flows the workers keep (two per flow), and the sessions a review ended.
    unsigned lan_halves() const { unsigned n = 0; for (auto& x : w) n += x->lan.sessions_in_use(); return n; }
    uint64_t cut() const { uint64_t n = 0; for (auto& x : w) n += x->nat.st.sess_cut + x->fw6.cut + x->lan.cut; return n; }
    // A command of the control socket, the workers of the harness taking the
    // change as those of the router do: worker 0 at its next round, the others at theirs.
    // What the control socket hands over, taken by worker 0 at its next
    // round. That round also does worker 0's other periodic work (a router
    // advertisement, say): what it sends is not what a test of the rules looks at.
    bool take(RuleSet& next) {
        const size_t had = out.size();
        sh.rules_new.store(&next);
        sh.ctl_ask.store(true);
        step();
        for (size_t i = had; i < out.size(); i++) rte_pktmbuf_free(out[i].m);
        out.resize(had);
        return sh.rules_new.load() == nullptr;
    }
    std::string ctl(const std::string& line) {
        ControlHooks k;
        k.apply = [this](RuleSet& next) { return take(next); };
        k.stats = [] { return std::string("the statistics\n"); };
        k.clock = [this] { return now; };
        return control_exec(sh, line, k);
    }
    // The workers look at their sessions again until all have been seen, a millisecond at a time.
    void review() {
        for (int i = 0; i < 5000; i++) {
            bool any = false;
            now++;
            for (auto& x : w) {
                x->sync();
                if (!x->reviewing()) continue;
                x->review(now);
                any = true;
            }
            if (!any) return;
        }
    }
    // Moves the clock; the known hosts keep answering ARP meanwhile.
    void advance(uint64_t ms) {
        now += ms;
        for (unsigned u = 0; u < sh.cfg.nwan; u++)
            if (sh.cfg.wan[u].gw) sh.neigh.learn(1 + u, sh.cfg.wan[u].gw, gw_mac(u), now, false);
        sh.neigh.learn(LAN, A, MAC(0x25), now, false);
        sh.neigh.learn(LAN, B, MAC(0x26), now, false);
        const auto up = sh.cfg.up6;
        const auto& gateway = sh.cfg.wan[up];
        if (!gateway.gw6.zero()) {
            rte_ether_addr mac;
            bool request;
            if (sh.neigh6.lookup(1 + up, gateway.gw6, mac, now - ms, request))
                sh.neigh6.learn(1 + up, gateway.gw6, mac, now, false);
        }
        sh.neigh6.learn(LAN, A6, MAC(0x25), now, false);
        sh.neigh6.learn(LAN, B6, MAC(0x26), now, false);
    }
    void expire_all() { for (auto& x : w) { x->nat.expire(now, true); x->fw6.expire(now, true); x->lan.expire(now, true); } }
};

// ---- packet builders and accessors -----------------------------------------

static rte_mbuf* mk_ip(Harness& h, Side side, uint8_t smac, rte_be32_t sip, rte_be32_t dip, uint8_t proto,
                       const void* l4, unsigned l4len, uint8_t ttl = 64, uint16_t frag = 0) {
    rte_mbuf* m = rte_pktmbuf_alloc(g_pool);
    auto* d = reinterpret_cast<uint8_t*>(rte_pktmbuf_append(m, static_cast<uint16_t>(14 + 20 + l4len)));
    auto* eth = reinterpret_cast<rte_ether_hdr*>(d);
    eth->dst_addr = h.sh.mac[side];
    eth->src_addr = MAC(smac);
    eth->ether_type = RTE_BE16(RTE_ETHER_TYPE_IPV4);
    uint8_t* ip = d + 14;
    std::memset(ip, 0, 20);
    ip[0] = 0x45;
    put<uint16_t>(ip + IPH_TOTLEN, rte_cpu_to_be_16(static_cast<uint16_t>(20 + l4len)));
    put<uint16_t>(ip + IPH_FRAG, rte_cpu_to_be_16(frag));
    ip[IPH_TTL] = ttl;
    ip[IPH_PROTO] = proto;
    put(ip + IPH_SRC, sip);
    put(ip + IPH_DST, dip);
    put<uint16_t>(ip + IPH_CSUM, static_cast<uint16_t>(~rte_raw_cksum(ip, 20)));
    std::memcpy(ip + 20, l4, l4len);
    m->port = h.sh.cfg.ports[side].id;
    return m;
}
static uint8_t* iph(rte_mbuf* m) { return rte_pktmbuf_mtod_offset(m, uint8_t*, 14); }
static uint8_t* l4h(rte_mbuf* m) { return iph(m) + (iph(m)[0] & 0xf) * 4; }
static rte_be32_t src(rte_mbuf* m) { return ld32(iph(m) + IPH_SRC); }
static rte_be32_t dst(rte_mbuf* m) { return ld32(iph(m) + IPH_DST); }
static uint16_t sport(rte_mbuf* m) { return rte_be_to_cpu_16(ld16(l4h(m))); }
static uint16_t dport(rte_mbuf* m) { return rte_be_to_cpu_16(ld16(l4h(m) + 2)); }
static uint16_t etype(rte_mbuf* m) { return rte_be_to_cpu_16(rte_pktmbuf_mtod(m, rte_ether_hdr*)->ether_type); }

static rte_mbuf* mk_udp(Harness& h, Side side, uint8_t smac, rte_be32_t sip, uint16_t sp, rte_be32_t dip, uint16_t dp,
                        uint8_t ttl = 64, uint16_t frag = 0) {
    uint8_t l4[8 + 16] = {};
    put<uint16_t>(l4, rte_cpu_to_be_16(sp));
    put<uint16_t>(l4 + 2, rte_cpu_to_be_16(dp));
    put<uint16_t>(l4 + 4, rte_cpu_to_be_16(sizeof l4));
    for (int i = 8; i < 24; i++) l4[i] = static_cast<uint8_t>(i * 7);
    rte_mbuf* m = mk_ip(h, side, smac, sip, dip, IPPROTO_UDP, l4, sizeof l4, ttl, frag);
    put<uint16_t>(l4h(m) + UDP_CSUM, rte_ipv4_udptcp_cksum(reinterpret_cast<rte_ipv4_hdr*>(iph(m)), l4h(m)));
    return m;
}
static rte_mbuf* mk_tcp(Harness& h, Side side, uint8_t smac, rte_be32_t sip, uint16_t sp, rte_be32_t dip, uint16_t dp,
                        uint8_t flags, uint32_t seq = 0, uint32_t ack = 0) {
    uint8_t l4[20] = {};
    put<uint16_t>(l4, rte_cpu_to_be_16(sp));
    put<uint16_t>(l4 + 2, rte_cpu_to_be_16(dp));
    put<uint32_t>(l4 + TCP_SEQ, rte_cpu_to_be_32(seq));
    put<uint32_t>(l4 + TCP_ACKNO, rte_cpu_to_be_32(ack));
    l4[12] = 0x50;
    l4[TCP_FLAGS] = flags;
    rte_mbuf* m = mk_ip(h, side, smac, sip, dip, IPPROTO_TCP, l4, sizeof l4);
    put<uint16_t>(l4h(m) + TCP_CSUM, rte_ipv4_udptcp_cksum(reinterpret_cast<rte_ipv4_hdr*>(iph(m)), l4h(m)));
    return m;
}
static rte_mbuf* mk_echo(Harness& h, Side side, uint8_t smac, rte_be32_t sip, rte_be32_t dip, uint8_t type, uint16_t id) {
    uint8_t l4[8 + 32] = {};
    l4[0] = type;
    put<uint16_t>(l4 + ICMP_ID, rte_cpu_to_be_16(id));
    for (int i = 8; i < 40; i++) l4[i] = static_cast<uint8_t>(i);
    put<uint16_t>(l4 + ICMP_CSUM, static_cast<uint16_t>(~rte_raw_cksum(l4, sizeof l4)));
    return mk_ip(h, side, smac, sip, dip, IPPROTO_ICMP, l4, sizeof l4);
}
// Recomputes every checksum of a packet from scratch and compares.
static bool csums_ok(rte_mbuf* m) {
    uint8_t* ip = iph(m);
    unsigned ihl = (ip[0] & 0xf) * 4, tot = rte_be_to_cpu_16(ld16(ip + IPH_TOTLEN));
    if (rte_raw_cksum(ip, ihl) != 0xffff) return false;
    if (ip[IPH_PROTO] == IPPROTO_ICMP) return rte_raw_cksum(ip + ihl, tot - ihl) == 0xffff;
    return rte_ipv4_udptcp_cksum_verify(reinterpret_cast<rte_ipv4_hdr*>(ip), ip + ihl) == 0;
}

// ---- tests -----------------------------------------------------------------

static void test_csum() {
    uint8_t buf[20];
    for (int i = 0; i < 20; i++) buf[i] = static_cast<uint8_t>(i * 37 + 1);
    put<uint16_t>(buf + 10, 0);
    put<uint16_t>(buf + 10, static_cast<uint16_t>(~rte_raw_cksum(buf, 20)));
    uint32_t o = ld32(buf + 12), n = 0xdeadbeef;
    csum_replace32(buf + 10, o, n);
    put(buf + 12, n);
    CHECK(rte_raw_cksum(buf, 20) == 0xffff);
    uint16_t o16 = ld16(buf + 4);
    csum_replace16(buf + 10, o16, 0x1234);
    put<uint16_t>(buf + 4, 0x1234);
    CHECK(rte_raw_cksum(buf, 20) == 0xffff);
}

// An ARP request as a host on the LAN sends it (broadcast, padded to 60 bytes).
static rte_mbuf* mk_arp(rte_be32_t sip, rte_be32_t tip, uint8_t smac) {
    rte_mbuf* m = rte_pktmbuf_alloc(g_pool);
    auto* eth = rte_pktmbuf_mtod(m, rte_ether_hdr*);
    rte_pktmbuf_append(m, 60);
    std::memset(rte_pktmbuf_mtod(m, void*), 0, 60);
    std::memset(&eth->dst_addr, 0xff, 6);
    eth->src_addr = MAC(smac);
    eth->ether_type = RTE_BE16(RTE_ETHER_TYPE_ARP);
    auto* arp = reinterpret_cast<rte_arp_hdr*>(eth + 1);
    arp->arp_hardware = RTE_BE16(RTE_ARP_HRD_ETHER);
    arp->arp_protocol = RTE_BE16(RTE_ETHER_TYPE_IPV4);
    arp->arp_hlen = 6; arp->arp_plen = 4;
    arp->arp_opcode = RTE_BE16(RTE_ARP_OP_REQUEST);
    arp->arp_data.arp_sha = MAC(smac);
    put(&arp->arp_data.arp_sip, sip);
    put(&arp->arp_data.arp_tip, tip);
    m->port = 0;
    return m;
}

static void test_arp() {
    Harness h(1);
    rte_be32_t C = IP4(192, 168, 10, 77);
    h.in(0, mk_arp(C, LAN_IP, 0x77));
    CHECK(h.out.size() == 1);
    if (h.out.size() == 1) {
        auto* eth = rte_pktmbuf_mtod(h.out[0].m, rte_ether_hdr*);
        auto* arp = reinterpret_cast<rte_arp_hdr*>(eth + 1);
        CHECK(h.out[0].port == 0);
        CHECK(arp->arp_opcode == RTE_BE16(RTE_ARP_OP_REPLY));
        CHECK(ld32(&arp->arp_data.arp_sip) == LAN_IP && ld32(&arp->arp_data.arp_tip) == C);
        rte_ether_addr sha = arp->arp_data.arp_sha, want = MAC(1), dstm = eth->dst_addr, req = MAC(0x77);
        CHECK(rte_is_same_ether_addr(&sha, &want) && rte_is_same_ether_addr(&dstm, &req));
    }
    rte_ether_addr mac; bool want_req;
    CHECK(h.sh.neigh.lookup(LAN, C, mac, h.now, want_req));
    h.clear();
    // A request for somebody else is not answered and does not create an entry.
    rte_be32_t D = IP4(192, 168, 10, 78);
    h.in(0, mk_arp(D, A, 0x78));
    CHECK(h.out.empty());
    CHECK(!h.sh.neigh.lookup(LAN, D, mac, h.now, want_req));
    // A sender outside the subnet is never learned.
    h.in(0, mk_arp(IP4(10, 1, 1, 1), LAN_IP, 0x79));
    CHECK(!h.sh.neigh.lookup(LAN, IP4(10, 1, 1, 1), mac, h.now, want_req));
}

// An ARP reply as a neighbour on the WAN sends it to the router.
static rte_mbuf* mk_arp_reply(Harness& h, rte_be32_t sip, uint8_t smac) {
    rte_mbuf* m = mk_arp(sip, WAN_IP, smac);
    auto* eth = rte_pktmbuf_mtod(m, rte_ether_hdr*);
    eth->dst_addr = h.sh.mac[WAN];
    auto* arp = reinterpret_cast<rte_arp_hdr*>(eth + 1);
    arp->arp_opcode = RTE_BE16(RTE_ARP_OP_REPLY);
    arp->arp_data.arp_tha = h.sh.mac[WAN];
    m->port = h.sh.cfg.ports[WAN].id;
    return m;
}

// Packets to a neighbour that is not resolved yet wait for the answer.
static void test_unresolved_gateway() {
    auto wan_host = [](unsigned n) { return IP4(203, 0, 113, n); };  // on the WAN subnet, never learned
    auto to_mac = [](rte_mbuf* m, uint8_t last) {
        rte_ether_addr d = rte_pktmbuf_mtod(m, rte_ether_hdr*)->dst_addr, want = MAC(last);
        return rte_is_same_ether_addr(&d, &want);
    };
    {
        Harness h(1);
        rte_be32_t far = wan_host(50);
        h.in(0, mk_udp(h, LAN, 0x25, A, 5000, far, 1));
        CHECK(h.out.size() == 1 && etype(h.out[0].m) == RTE_ETHER_TYPE_ARP && h.out[0].port == 1);
        CHECK(h.total().neigh_wait == 1 && h.total().neigh_miss == 0);
        h.clear();
        h.in(0, mk_udp(h, LAN, 0x25, A, 5000, far, 2));
        CHECK(h.out.empty() && h.total().neigh_wait == 2);  // one request per second per target
        // The answer releases both, in the order they came, complete and translated.
        h.in(0, mk_arp_reply(h, far, 0x50));
        CHECK(h.out.size() == 2 && h.total().neigh_miss == 0);
        for (unsigned i = 0; i < h.out.size(); i++) {
            rte_mbuf* o = h.out[i].m;
            CHECK(h.out[i].port == 1 && to_mac(o, 0x50) && src(o) == WAN_IP && dst(o) == far && dport(o) == i + 1 &&
                  iph(o)[IPH_TTL] == 63 && csums_ok(o));
        }
        h.clear();
        h.in(0, mk_udp(h, LAN, 0x25, A, 5000, far, 3));
        CHECK(h.out.size() == 1 && to_mac(h.out[0].m, 0x50) && h.total().neigh_wait == 2);  // resolved: no more waiting
        h.clear();

        // No answer: the request is repeated every second, and after three
        // seconds the packet is dropped.
        rte_be32_t dead = wan_host(51);
        h.in(0, mk_udp(h, LAN, 0x25, A, 5000, dead, 1));
        CHECK(h.out.size() == 1 && etype(h.out[0].m) == RTE_ETHER_TYPE_ARP);
        h.clear();
        h.advance(500); h.pump();
        CHECK(h.out.empty());
        h.advance(500); h.pump();
        CHECK(h.out.size() == 1 && etype(h.out[0].m) == RTE_ETHER_TYPE_ARP);
        h.advance(1900); h.pump();
        CHECK(h.total().neigh_miss == 0);
        h.advance(100); h.pump();
        CHECK(h.total().neigh_miss == 1);
        for (Out& o : h.out) CHECK(etype(o.m) == RTE_ETHER_TYPE_ARP);
        h.clear();
        // An answer that comes too late finds nothing to send.
        h.in(0, mk_arp_reply(h, dead, 0x51));
        CHECK(h.out.empty());
    }
    {   // Limits: WAIT_PER_HOP packets for one neighbour, WAIT_SLOTS in all;
        // keep the first packets per hop, evict the oldest at global capacity.
        Harness h(1);
        for (unsigned i = 0; i < WAIT_PER_HOP + 2; i++) h.in(0, mk_udp(h, LAN, 0x25, A, 5000, wan_host(50), 1 + i));
        CHECK(h.total().neigh_wait == WAIT_PER_HOP && h.total().neigh_miss == 2);
        for (unsigned n = 100; n < 100 + WAIT_SLOTS; n++) h.in(0, mk_udp(h, LAN, 0x25, A, 5000, wan_host(n), 9));
        CHECK(h.total().neigh_wait == WAIT_SLOTS + WAIT_PER_HOP && h.total().neigh_miss == 2 + WAIT_PER_HOP);
        h.clear();
        // The first and last new neighbours both have a place.
        h.in(0, mk_arp_reply(h, wan_host(100), 0x64));
        CHECK(h.out.size() == 1 && dst(h.out[0].m) == wan_host(100) && to_mac(h.out[0].m, 0x64));
        h.clear();
        h.in(0, mk_arp_reply(h, wan_host(50), 0x50));
        CHECK(h.out.empty());
        h.in(0, mk_arp_reply(h, wan_host(99 + WAIT_SLOTS), 0x51));
        CHECK(h.out.size() == 1 && dst(h.out[0].m) == wan_host(99 + WAIT_SLOTS));
        h.clear();
        // The places they left can be taken again.
        h.in(0, mk_udp(h, LAN, 0x25, A, 5000, wan_host(99), 9));
        CHECK(h.total().neigh_wait == WAIT_SLOTS + WAIT_PER_HOP + 1);
    }   // the packets still held are freed with the worker (the leak check at the end of main)
    {   // Order: the cache learns the address (on another core, in the router)
        // and the next packet of the flow arrives before the worker has looked
        // at its held packets. They still leave first.
        Harness h(1);
        rte_be32_t far = wan_host(50);
        for (uint16_t i = 1; i <= 2; i++) h.in(0, mk_udp(h, LAN, 0x25, A, 5000, far, i));
        h.clear();
        h.sh.neigh.learn(WAN, far, MAC(0x50), h.now, false);
        h.w[0]->ingress(mk_udp(h, LAN, 0x25, A, 5000, far, 3), h.now);
        h.w[0]->flush();
        CHECK(h.out.size() == 3);
        for (unsigned i = 0; i < h.out.size(); i++) CHECK(dport(h.out[i].m) == i + 1 && to_mac(h.out[i].m, 0x50));
    }
    {   // Several workers: each holds the packets of its own flows and sends
        // them itself, whichever worker receives the answer. No hand-off.
        Harness h(4);
        rte_be32_t far = wan_host(50);
        unsigned held = 0;
        for (uint16_t sp = 5000; sp < 5016; sp++) {
            unsigned owner = h.sh.steer.inside(A, rte_cpu_to_be_16(sp));
            if (h.w[owner]->st.neigh_wait == 2) continue;  // two per worker are enough
            h.in(owner, mk_udp(h, LAN, 0x25, A, sp, far, 53));
            held++;
        }
        CHECK(held == 8 && h.total().neigh_wait == 8 && h.out.size() == 1);  // one request, whoever asked first
        h.clear();
        h.in(0, mk_arp_reply(h, far, 0x50));  // ARP is not hashed: the NIC gives it to queue 0
        CHECK(h.out.size() == 8 && h.total().handoff == 0 && h.total().neigh_miss == 0);
        for (Out& o : h.out) CHECK(to_mac(o.m, 0x50) && dst(o.m) == far && csums_ok(o.m));
    }
    {   // A held packet of a shaped direction goes to the shaper, as it would have at once.
        Harness h(1);
        rte_ring* ring = rte_ring_create("t_wait_shape", 64, SOCKET_ID_ANY, RING_F_SP_ENQ | RING_F_SC_DEQ);
        h.sh.shape[0][WAN] = ring;
        h.sh.cfg.wan[0].shape_bps[WAN] = 1000000;
        rte_be32_t far = wan_host(50);
        h.in(0, mk_udp(h, LAN, 0x25, A, 5000, far, 1));
        h.clear();
        CHECK(rte_ring_count(ring) == 0);
        h.in(0, mk_arp_reply(h, far, 0x50));
        CHECK(h.out.empty() && rte_ring_count(ring) == 1);
        void* got = nullptr;
        if (rte_ring_dequeue(ring, &got) == 0) {
            auto* m = static_cast<rte_mbuf*>(got);
            CHECK(to_mac(m, 0x50) && dst(m) == far && csums_ok(m));
            rte_pktmbuf_free(m);
        }
        h.sh.shape[0][WAN] = nullptr;
        rte_ring_free(ring);
    }
}

static void test_udp_eim(bool eif) {
    Harness h(1, eif);
    h.in(0, mk_udp(h, LAN, 0x25, A, 5000, R1, 53));
    CHECK(h.out.size() == 1);
    if (h.out.size() != 1) return;
    rte_mbuf* o = h.out[0].m;
    CHECK(h.out[0].port == 1 && src(o) == WAN_IP && dst(o) == R1 && dport(o) == 53 && iph(o)[IPH_TTL] == 63);
    CHECK(csums_ok(o));
    rte_ether_addr dm = rte_pktmbuf_mtod(o, rte_ether_hdr*)->dst_addr, gw = MAC(0x99);
    CHECK(rte_is_same_ether_addr(&dm, &gw));
    uint16_t pp = sport(o);
    CHECK(pp >= 1024);
    h.clear();

    // Same inside endpoint, other remotes: same public port (endpoint-independent mapping).
    h.in(0, mk_udp(h, LAN, 0x25, A, 5000, R2, 123));
    CHECK(h.out.size() == 1 && sport(h.out[0].m) == pp);
    h.clear();
    // Other inside port or other inside host: a different public port.
    h.in(0, mk_udp(h, LAN, 0x25, A, 5001, R1, 53));
    CHECK(h.out.size() == 1 && sport(h.out[0].m) != pp);
    h.in(0, mk_udp(h, LAN, 0x26, B, 5000, R1, 53));
    CHECK(h.out.size() == 2 && sport(h.out[1].m) != pp && sport(h.out[1].m) != sport(h.out[0].m));
    h.clear();
    CHECK(h.mappings() == 3 && h.sessions() == 4);

    // Reply from a remote we talked to.
    h.in(0, mk_udp(h, WAN, 0x99, R1, 53, WAN_IP, pp));
    CHECK(h.out.size() == 1);
    if (h.out.size() == 1) {
        o = h.out[0].m;
        CHECK(h.out[0].port == 0 && src(o) == R1 && dst(o) == A && dport(o) == 5000 && sport(o) == 53);
        CHECK(csums_ok(o));
        rte_ether_addr d2 = rte_pktmbuf_mtod(o, rte_ether_hdr*)->dst_addr, am = MAC(0x25);
        CHECK(rte_is_same_ether_addr(&d2, &am));
    }
    h.clear();
    // Packet from a remote we never talked to: depends on the filtering mode.
    h.in(0, mk_udp(h, WAN, 0x99, IP4(9, 9, 9, 9), 4444, WAN_IP, pp));
    if (eif) CHECK(h.out.size() == 1 && dst(h.out[0].m) == A && dport(h.out[0].m) == 5000);
    else CHECK(h.out.empty() && h.total().filtered == 1);
    h.clear();
    // Port without mapping.
    h.in(0, mk_udp(h, WAN, 0x99, R1, 53, WAN_IP, 40000));
    CHECK(h.out.empty() && h.total().no_mapping == 1);
}

static void test_udp_zero_checksum() {
    Harness h(1);
    rte_mbuf* m = mk_udp(h, LAN, 0x25, A, 5000, R1, 53);
    put<uint16_t>(l4h(m) + UDP_CSUM, 0);
    h.in(0, m);
    CHECK(h.out.size() == 1 && ld16(l4h(h.out[0].m) + UDP_CSUM) == 0);
}

static void test_multi_worker() {
    Harness h(4);
    unsigned handoffs = 0;
    for (uint16_t p = 5000; p < 5064; p++) {
        unsigned owner = h.sh.steer.inside(A, rte_cpu_to_be_16(p));
        unsigned rx = (p % 4);  // whatever queue the NIC picked
        if (rx != owner) handoffs++;
        h.in(rx, mk_udp(h, LAN, 0x25, A, p, R1, 53));
        CHECK(h.out.size() == 1);
        if (h.out.size() != 1) return;
        uint16_t pp = sport(h.out[0].m);
        CHECK(csums_ok(h.out[0].m));
        CHECK(h.sh.steer.pub[0][pp] == owner);                 // port comes from the owner's pool
        CHECK(h.w[owner]->nat.mapping(P_UDP, pp) != nullptr);
        h.clear();
        h.in((rx + 1) % 4, mk_udp(h, WAN, 0x99, R1, 53, WAN_IP, pp));
        CHECK(h.out.size() == 1 && dst(h.out[0].m) == A && dport(h.out[0].m) == p);
        h.clear();
    }
    CHECK(h.mappings() == 64);
    CHECK(h.total().handoff >= handoffs);
    unsigned used = 0;
    for (auto& x : h.w) used += x->nat.mappings_in_use() > 0;
    CHECK(used == 4);  // the load spreads over all workers
}

// What a NIC programmed with our key and table does with a frame: hash the
// 4-tuple (addresses only when there are no ports), pick the queue from the
// low bits, hand the frame to that queue's worker with the hash attached.
static unsigned nic_rx(Harness& h, Side side, rte_mbuf* m) {
    uint8_t* ip = iph(m);
    uint8_t t[12];
    std::memcpy(t, ip + IPH_SRC, 8);
    bool ports = ip[IPH_PROTO] == IPPROTO_TCP || ip[IPH_PROTO] == IPPROTO_UDP;
    if (ports) std::memcpy(t + 8, l4h(m), 4);
    m->hash.rss = toeplitz(h.sh.steer.key[side], 52, t, ports ? 12 : 8);
    m->ol_flags |= RTE_MBUF_F_RX_RSS_HASH;
    unsigned q = h.sh.steer.queue_of(side, m->hash.rss);
    h.in(q, m);
    return q;
}

static void test_steering() {
    uint32_t rng = 12345;
    auto rnd = [&rng] { rng ^= rng << 13; rng ^= rng >> 17; rng ^= rng << 5; return rng; };
    for (unsigned nw : {2u, 3u, 4u, 7u, 16u}) {
        Steering st;
        st.init(nw, 9, 9, WAN_IP);
        // Our Toeplitz is the reference one.
        for (int i = 0; i < 200; i++) {
            uint32_t words[3] = {rnd(), rnd(), rnd()};
            uint8_t t[12];
            for (int w = 0; w < 3; w++) put<uint32_t>(t + 4 * w, rte_cpu_to_be_32(words[w]));
            CHECK(toeplitz(st.key[LAN], 52, t, 12) == rte_softrss(words, 3, st.key[LAN]));
            CHECK(toeplitz(st.key[WAN], 40, t, 12) == rte_softrss(words, 3, st.key[WAN]));
        }
        // LAN key: the queue ignores destination address and port.
        // WAN key: the queue ignores source address and port.
        bool lan_ok = true, wan_ok = true, icmp_ok = true;
        for (int i = 0; i < 20000; i++) {
            uint8_t t[12];
            for (int b = 0; b < 12; b++) t[b] = static_cast<uint8_t>(rnd());
            lan_ok &= st.queue_of(LAN, toeplitz(st.key[LAN], 52, t, 12)) == st.inside(ld32(t), ld16(t + 8));
            icmp_ok &= st.queue_of(LAN, toeplitz(st.key[LAN], 52, t, 8)) == st.inside(ld32(t), 0);
            put(t + 4, WAN_IP);
            uint16_t port = static_cast<uint16_t>(t[10] << 8 | t[11]);
            if (port >= 1024) wan_ok &= st.queue_of(WAN, toeplitz(st.key[WAN], 52, t, 12)) == st.pub[0][port];
        }
        CHECK(lan_ok);
        CHECK(wan_ok);
        CHECK(icmp_ok);
        // Every worker gets its share of public ports, of one host's source
        // ports, and of the hosts of a /24.
        std::vector<unsigned> pool(nw), ports(nw), hosts(nw);
        for (unsigned p = 1024; p <= 65535; p++) {
            pool[st.pub[0][p]]++;
            ports[st.inside(A, rte_cpu_to_be_16(static_cast<uint16_t>(p)))]++;
        }
        for (unsigned hst = 1; hst < 255; hst++) hosts[st.inside(IP4(192, 168, 10, hst), RTE_BE16(5000))]++;
        double mean = 64512.0 / nw;
        for (unsigned w = 0; w < nw; w++) {
            CHECK(pool[w] > mean * 0.95 && pool[w] < mean * 1.05);
            CHECK(ports[w] > mean * 0.95 && ports[w] < mean * 1.05);
            CHECK(hosts[w] > 254.0 / nw * 0.5);
        }
    }
    // Smaller redirection tables (other NICs) work the same way.
    Steering st;
    st.init(4, 7, 6, WAN_IP);
    bool ok = true;
    for (int i = 0; i < 5000; i++) {
        uint8_t t[12];
        for (int b = 0; b < 12; b++) t[b] = static_cast<uint8_t>(rnd());
        ok &= st.queue_of(LAN, toeplitz(st.key[LAN], 40, t, 12)) == st.inside(ld32(t), ld16(t + 8));
        put(t + 4, WAN_IP);
        uint16_t port = static_cast<uint16_t>(t[10] << 8 | t[11]);
        if (port >= 1024) ok &= st.queue_of(WAN, toeplitz(st.key[WAN], 40, t, 12)) == st.pub[0][port];
    }
    CHECK(ok);
}

// The point of the design: with the NIC doing the steering, TCP and UDP never
// need a hand-off, in either direction, whatever the remote endpoint is.
static void test_nic_steering() {
    Harness h(4, true);
    rte_be32_t remotes[] = {R1, R2, IP4(9, 9, 9, 9), IP4(151, 101, 1, 69)};
    unsigned used[4] = {};
    for (unsigned host = 20; host < 60; host++) {
        rte_be32_t ip = IP4(192, 168, 10, host);
        h.sh.neigh.learn(LAN, ip, MAC(static_cast<uint8_t>(host)), h.now, true);
        for (uint16_t sp = 40000; sp < 40008; sp++) {
            uint16_t pp = 0;
            for (rte_be32_t r : remotes) {
                bool tcp = sp & 1;
                rte_mbuf* m = tcp ? mk_tcp(h, LAN, static_cast<uint8_t>(host), ip, sp, r, 443, TCP_SYN)
                                  : mk_udp(h, LAN, static_cast<uint8_t>(host), ip, sp, r, 443);
                unsigned q = nic_rx(h, LAN, m);
                CHECK(h.out.size() == 1);
                if (h.out.size() != 1) return;
                if (!pp) pp = sport(h.out[0].m);
                CHECK(sport(h.out[0].m) == pp);        // one mapping whatever the remote
                CHECK(h.sh.steer.pub[0][pp] == q);        // its public port belongs to the same worker
                used[q]++;
                h.clear();
                // The reply, and a packet from a stranger, both land on that worker.
                for (rte_be32_t from : {r, IP4(77, 1, 2, static_cast<unsigned>(host))}) {
                    rte_mbuf* in = tcp ? mk_tcp(h, WAN, 0x99, from, 443, WAN_IP, pp, TCP_SYN | TCP_ACK)
                                       : mk_udp(h, WAN, 0x99, from, 443, WAN_IP, pp);
                    CHECK(nic_rx(h, WAN, in) == q);
                    CHECK(h.out.size() == 1 && dst(h.out[0].m) == ip && dport(h.out[0].m) == sp);
                    h.clear();
                }
            }
        }
    }
    WorkerStats t = h.total();
    CHECK(t.handoff == 0);
    unsigned mism = 0;
    for (auto& x : h.w) mism += x->st.rss_mismatch;
    CHECK(mism == 0);
    for (unsigned q = 0; q < 4; q++) CHECK(used[q] > 100);  // 1280 flows over 4 workers
    // ICMP echo: no hand-off on the way out; the reply needs one, because
    // the NIC has no identifier to hash.
    nic_rx(h, LAN, mk_echo(h, LAN, 0x25, A, R1, 8, 77));
    CHECK(h.out.size() == 1 && h.total().handoff == 0);
}

static void test_tcp_and_expiry() {
    Harness h(1);
    h.in(0, mk_tcp(h, LAN, 0x25, A, 40000, R1, 443, TCP_SYN));
    CHECK(h.out.size() == 1 && csums_ok(h.out[0].m));
    if (h.out.size() != 1) return;
    uint16_t pp = sport(h.out[0].m);
    h.clear();
    // Only a SYN seen: transitory timeout (240 s).
    h.advance(239000); h.expire_all();
    CHECK(h.sessions() == 1);
    h.in(0, mk_tcp(h, WAN, 0x99, R1, 443, WAN_IP, pp, TCP_SYN | TCP_ACK));
    CHECK(h.out.size() == 1 && dst(h.out[0].m) == A && dport(h.out[0].m) == 40000 && csums_ok(h.out[0].m));
    h.clear();
    h.in(0, mk_tcp(h, LAN, 0x25, A, 40000, R1, 443, TCP_ACK));
    h.clear();
    // Established: survives well past the transitory timeout.
    h.advance(3600000); h.expire_all();
    CHECK(h.sessions() == 1);
    // Reset: gone after the short closed timeout, mapping and port released.
    size_t free_before = h.w[0]->nat.free_ports(P_TCP);
    h.in(0, mk_tcp(h, WAN, 0x99, R1, 443, WAN_IP, pp, TCP_RST));
    h.clear();
    h.advance(11000); h.expire_all();
    CHECK(h.sessions() == 0 && h.mappings() == 0);
    CHECK(h.w[0]->nat.free_ports(P_TCP) == free_before + 1);
    h.in(0, mk_tcp(h, WAN, 0x99, R1, 443, WAN_IP, pp, TCP_ACK));
    CHECK(h.out.empty());

    // UDP idle timeout (120 s) of a flow that was answered. The shorter ones: test_udp_timeouts.
    h.in(0, mk_udp(h, LAN, 0x25, A, 5000, R1, 4000));
    if (h.out.size() == 1) h.in(0, mk_udp(h, WAN, 0x99, R1, 4000, WAN_IP, sport(h.out[0].m)));
    CHECK(h.out.size() == 2);
    h.clear();
    h.advance(119000); h.expire_all();
    CHECK(h.sessions() == 1);
    h.advance(2000); h.expire_all();
    CHECK(h.sessions() == 0 && h.mappings() == 0);

    // The incremental scan used in production reaches every session too.
    h.in(0, mk_udp(h, LAN, 0x25, A, 5000, R1, 53));
    h.clear();
    h.advance(121000);
    for (int i = 0; i < 400; i++) h.w[0]->nat.expire(h.now + i);
    CHECK(h.sessions() == 0);
}

static void test_port_exhaustion() {
    Harness h(1, false, 2000, 2003);
    for (uint16_t p = 0; p < 5; p++) h.in(0, mk_udp(h, LAN, 0x25, A, static_cast<uint16_t>(6000 + p), R1, 53));
    CHECK(h.out.size() == 4 && h.total().no_port == 1);
    for (Out& o : h.out) CHECK(sport(o.m) >= 2000 && sport(o.m) <= 2003);
    // What the metrics show of it: no free port left in that pool, the others untouched.
    CHECK(h.w[0]->nat.free_ports(P_UDP) == 0 && h.w[0]->nat.pool_ports(P_UDP) == 4);
    CHECK(h.w[0]->nat.free_ports(P_TCP) == 4 && h.w[0]->nat.free_ports(P_ICMP) == 4);
}

static void test_icmp_echo() {
    Harness h(2);
    h.in(0, mk_echo(h, LAN, 0x25, A, R1, 8, 0x1234));
    CHECK(h.out.size() == 1);
    if (h.out.size() != 1) return;
    rte_mbuf* o = h.out[0].m;
    uint16_t pid = rte_be_to_cpu_16(ld16(l4h(o) + ICMP_ID));
    CHECK(src(o) == WAN_IP && csums_ok(o) && pid >= 1024);
    h.clear();
    h.in(1, mk_echo(h, WAN, 0x99, R1, WAN_IP, 0, pid));
    CHECK(h.out.size() == 1);
    if (h.out.size() == 1) {
        o = h.out[0].m;
        CHECK(dst(o) == A && rte_be_to_cpu_16(ld16(l4h(o) + ICMP_ID)) == 0x1234 && csums_ok(o));
    }
    h.clear();
    // Ping to the router itself, from both sides.
    h.in(0, mk_echo(h, LAN, 0x25, A, LAN_IP, 8, 7));
    CHECK(h.out.size() == 1 && h.out[0].port == 0 && src(h.out[0].m) == LAN_IP && dst(h.out[0].m) == A &&
          l4h(h.out[0].m)[0] == 0 && csums_ok(h.out[0].m));
    h.clear();
    h.in(1, mk_echo(h, WAN, 0x99, R1, WAN_IP, 8, 7));
    CHECK(h.out.size() == 1 && h.out[0].port == 1 && src(h.out[0].m) == WAN_IP && dst(h.out[0].m) == R1 &&
          csums_ok(h.out[0].m));
}

static void test_icmp_error() {
    Harness h(2);
    rte_mbuf* orig = mk_udp(h, LAN, 0x25, A, 5000, R1, 53);
    uint16_t orig_udp_csum = ld16(l4h(orig) + UDP_CSUM);
    h.in(0, orig);
    CHECK(h.out.size() == 1);
    if (h.out.size() != 1) return;
    // "Port unreachable" from the remote, quoting the packet as it left us.
    uint8_t l4[8 + 28] = {};
    l4[0] = 3; l4[1] = 3;
    std::memcpy(l4 + 8, iph(h.out[0].m), 28);
    put<uint16_t>(l4 + ICMP_CSUM, static_cast<uint16_t>(~rte_raw_cksum(l4, sizeof l4)));
    h.clear();
    h.in(1, mk_ip(h, WAN, 0x99, R1, WAN_IP, IPPROTO_ICMP, l4, sizeof l4));
    CHECK(h.out.size() == 1 && h.total().icmp_err == 1);
    if (h.out.size() == 1) {
        rte_mbuf* o = h.out[0].m;
        uint8_t* in = l4h(o) + 8;
        CHECK(h.out[0].port == 0 && dst(o) == A && src(o) == R1 && csums_ok(o));
        CHECK(ld32(in + IPH_SRC) == A && ld32(in + IPH_DST) == R1);
        CHECK(rte_be_to_cpu_16(ld16(in + 20)) == 5000);
        CHECK(rte_raw_cksum(in, 20) == 0xffff);                 // quoted IP header still valid
        CHECK(ld16(in + 20 + UDP_CSUM) == orig_udp_csum);       // host sees its own packet again
    }
    h.clear();
    // An error about a flow we do not know is dropped.
    put<uint16_t>(l4 + 8 + 20, rte_cpu_to_be_16(1999));
    put<uint16_t>(l4 + ICMP_CSUM, 0);
    put<uint16_t>(l4 + ICMP_CSUM, static_cast<uint16_t>(~rte_raw_cksum(l4, sizeof l4)));
    h.in(0, mk_ip(h, WAN, 0x99, R1, WAN_IP, IPPROTO_ICMP, l4, sizeof l4));
    CHECK(h.out.empty());
}

static void test_hairpin() {
    Harness h(3, true);
    h.in(0, mk_udp(h, LAN, 0x25, A, 5000, R1, 53));
    CHECK(h.out.size() == 1);
    if (h.out.size() != 1) return;
    uint16_t pa = sport(h.out[0].m);
    h.clear();
    h.in(1, mk_udp(h, LAN, 0x26, B, 6000, WAN_IP, pa));
    CHECK(h.out.size() == 1 && h.total().hairpin == 1);
    if (h.out.size() == 1) {
        rte_mbuf* o = h.out[0].m;
        CHECK(h.out[0].port == 0 && dst(o) == A && dport(o) == 5000 && src(o) == WAN_IP && csums_ok(o));
    }
}

static void test_drops_and_ttl() {
    Harness h(1);
    // A fragment whose first fragment never comes: held for a second, then dropped (test_fragments has the rest).
    h.in(0, mk_udp(h, LAN, 0x25, A, 5000, R1, 53, 64, 185));
    CHECK(h.out.empty() && h.total().frag_wait == 1 && h.total().frag == 0);
    h.advance(1000);
    h.w[0]->frag_expire(h.now);
    CHECK(h.out.empty() && h.total().frag == 1);
    h.in(0, mk_udp(h, LAN, 0x25, IP4(10, 9, 9, 9), 5000, R1, 53));
    CHECK(h.out.empty() && h.total().spoof == 1);
    h.in(0, mk_udp(h, LAN, 0x25, A, 5000, R1, 53, 1));
    CHECK(h.total().ttl == 1 && h.out.size() == 1);
    if (h.out.size() == 1) {
        rte_mbuf* o = h.out[0].m;
        CHECK(h.out[0].port == 0 && src(o) == LAN_IP && dst(o) == A && l4h(o)[0] == 11 && csums_ok(o));
        CHECK(ld32(l4h(o) + 8 + IPH_SRC) == A);
    }
    CHECK(h.mappings() == 0);
}

static rte_mbuf* shaper_pkt(uint32_t flow, uint16_t len) {
    rte_mbuf* m = rte_pktmbuf_alloc(g_pool);
    if (!m) return nullptr;
    rte_pktmbuf_append(m, len);
    m->hash.usr = flow;
    return m;
}

static void test_shaper() {
    {   // Rate: 40 Mbit/s offered, 10 Mbit/s allowed, for two seconds.
        Shaper s(10000000, 0);
        uint64_t now = 5000000000ull, bytes = 0;
        rte_mbuf* out[BURST];
        for (int ms = 0; ms < 2000; ms++, now += 1000000) {
            for (int i = 0; i < 5; i++) s.enqueue(shaper_pkt(1, 1000), now);
            unsigned n = s.dequeue_burst(out, BURST, now);
            for (unsigned i = 0; i < n; i++) { bytes += rte_pktmbuf_pkt_len(out[i]); rte_pktmbuf_free(out[i]); }
        }
        CHECK(bytes > 2500000 * 0.97 && bytes < 2500000 * 1.03);
        CHECK(s.q.drops_codel > 0);
        CHECK(s.q.backlog_pkts <= 10240);    // a flood that ignores drops is bounded by the hard limit
    }
    {   // Retune a nonempty shaper without flushing it or minting a second burst.
        Shaper s(10000000, 0);
        rte_mbuf* out[BURST];
        for (int i = 0; i < 20; i++) s.enqueue(shaper_pkt(1, 1000), 1);
        unsigned n = s.dequeue_burst(out, BURST, 1);
        CHECK(n == 5);
        rte_pktmbuf_free_bulk(out, n);
        s.set_rate(8000000);
        CHECK(s.dequeue_burst(out, BURST, 1) == 0 && s.q.backlog_pkts == 15);
        n = s.dequeue_burst(out, BURST, 2000001);
        CHECK(n == 2);
        rte_pktmbuf_free_bulk(out, n);
    }
    {   // Tiny time steps must not lose tokens (the refill bug in the first draft).
        Shaper s(1000000, 0);
        uint64_t now = 7000000000ull, bytes = 0;
        rte_mbuf* out[BURST];
        for (int i = 0; i < 400; i++) s.enqueue(shaper_pkt(1, 500), now);
        for (int us = 0; us < 200000; us++, now += 1000) {
            unsigned n = s.dequeue_burst(out, BURST, now);
            for (unsigned i = 0; i < n; i++) { bytes += rte_pktmbuf_pkt_len(out[i]); rte_pktmbuf_free(out[i]); }
        }
        // 1 Mbit/s for 0.2 s = 25000 bytes, plus the initial burst allowance.
        CHECK(bytes >= 25000 && bytes <= 25000 + 3200 + 500);
    }
    {   // Fairness: a light flow is not hurt by a heavy one.
        Shaper s(10000000, 0);
        uint64_t now = 9000000000ull, light = 0, heavy = 0;
        rte_mbuf* out[BURST];
        for (int ms = 0; ms < 2000; ms++, now += 1000000) {
            for (int i = 0; i < 5; i++) s.enqueue(shaper_pkt(1, 1000), now);  // 40 Mbit/s
            s.enqueue(shaper_pkt(2, 250), now);                               // 2 Mbit/s
            unsigned n = s.dequeue_burst(out, BURST, now);
            for (unsigned i = 0; i < n; i++) {
                (out[i]->hash.usr == 2 ? light : heavy) += rte_pktmbuf_pkt_len(out[i]);
                rte_pktmbuf_free(out[i]);
            }
        }
        CHECK(light >= 500000 * 0.98);  // everything the light flow offered got through
        CHECK(heavy > 1900000 && heavy < 2100000);
    }
}


// ---- IPv6 --------------------------------------------------------------------

static rte_mbuf* mk_ip6(Harness& h, Side side, uint8_t smac, const In6& sip, const In6& dip, uint8_t nh,
                        const void* l4, unsigned l4len, uint8_t hlim = 64, const rte_ether_addr* dmac = nullptr) {
    rte_mbuf* m = rte_pktmbuf_alloc(g_pool);
    auto* d = reinterpret_cast<uint8_t*>(rte_pktmbuf_append(m, static_cast<uint16_t>(14 + 40 + l4len)));
    auto* eth = reinterpret_cast<rte_ether_hdr*>(d);
    eth->dst_addr = dmac ? *dmac : h.sh.mac[side];
    eth->src_addr = MAC(smac);
    eth->ether_type = RTE_BE16(RTE_ETHER_TYPE_IPV6);
    uint8_t* ip = d + 14;
    std::memset(ip, 0, 40);
    ip[0] = 0x60;
    put<uint16_t>(ip + V6_PLEN, rte_cpu_to_be_16(static_cast<uint16_t>(l4len)));
    ip[V6_NH] = nh;
    ip[V6_HLIM] = hlim;
    put(ip + V6_SRC, sip);
    put(ip + V6_DST, dip);
    std::memcpy(ip + 40, l4, l4len);
    m->port = h.sh.cfg.ports[side].id;
    return m;
}
static uint8_t* l6h(rte_mbuf* m) { return iph(m) + 40; }
static In6 src6(rte_mbuf* m) { return ld6(iph(m) + V6_SRC); }
static In6 dst6(rte_mbuf* m) { return ld6(iph(m) + V6_DST); }
static unsigned plen6(rte_mbuf* m) { return rte_be_to_cpu_16(ld16(iph(m) + V6_PLEN)); }
static rte_ether_addr edst(rte_mbuf* m) { return rte_pktmbuf_mtod(m, rte_ether_hdr*)->dst_addr; }
static bool same_mac(const rte_ether_addr& a, const rte_ether_addr& b) { return rte_is_same_ether_addr(&a, &b); }
static unsigned csum_off6(uint8_t nh) { return nh == IPPROTO_TCP ? TCP_CSUM : nh == IPPROTO_UDP ? UDP_CSUM : ICMP_CSUM; }
// Writes the upper-layer checksum of a packet built by mk_ip6.
static rte_mbuf* seal6(rte_mbuf* m) {
    uint8_t* ip = iph(m);
    put<uint16_t>(l6h(m) + csum_off6(ip[V6_NH]), 0);
    put<uint16_t>(l6h(m) + csum_off6(ip[V6_NH]), csum6(ip, ip[V6_NH], l6h(m), plen6(m)));
    return m;
}
// Recomputes the upper-layer checksum over the pseudo-header and compares.
static bool csum6_ok(rte_mbuf* m) { return csum6(iph(m), iph(m)[V6_NH], l6h(m), plen6(m)) == 0; }

static rte_mbuf* mk_udp6(Harness& h, Side side, uint8_t smac, const In6& sip, uint16_t sp, const In6& dip, uint16_t dp,
                         uint8_t hlim = 64) {
    uint8_t l4[8 + 16] = {};
    put<uint16_t>(l4, rte_cpu_to_be_16(sp));
    put<uint16_t>(l4 + 2, rte_cpu_to_be_16(dp));
    put<uint16_t>(l4 + 4, rte_cpu_to_be_16(sizeof l4));
    for (int i = 8; i < 24; i++) l4[i] = static_cast<uint8_t>(i * 7);
    return seal6(mk_ip6(h, side, smac, sip, dip, IPPROTO_UDP, l4, sizeof l4, hlim));
}
static rte_mbuf* mk_tcp6(Harness& h, Side side, uint8_t smac, const In6& sip, uint16_t sp, const In6& dip, uint16_t dp,
                         uint8_t flags, uint32_t seq = 0, uint32_t ack = 0) {
    uint8_t l4[20] = {};
    put<uint16_t>(l4, rte_cpu_to_be_16(sp));
    put<uint16_t>(l4 + 2, rte_cpu_to_be_16(dp));
    put<uint32_t>(l4 + TCP_SEQ, rte_cpu_to_be_32(seq));
    put<uint32_t>(l4 + TCP_ACKNO, rte_cpu_to_be_32(ack));
    l4[12] = 0x50;
    l4[TCP_FLAGS] = flags;
    return seal6(mk_ip6(h, side, smac, sip, dip, IPPROTO_TCP, l4, sizeof l4));
}
static rte_mbuf* mk_echo6(Harness& h, Side side, uint8_t smac, const In6& sip, const In6& dip, uint8_t type, uint16_t id) {
    uint8_t l4[8 + 32] = {};
    l4[0] = type;
    put<uint16_t>(l4 + ICMP_ID, rte_cpu_to_be_16(id));
    for (int i = 8; i < 40; i++) l4[i] = static_cast<uint8_t>(i);
    return seal6(mk_ip6(h, side, smac, sip, dip, IPPROTO_ICMPV6, l4, sizeof l4));
}
// An ICMPv6 error of the given type quoting the packet q, which is consumed.
static rte_mbuf* mk_err6(Harness& h, Side side, uint8_t smac, const In6& sip, const In6& dip, uint8_t type, rte_mbuf* q) {
    uint8_t l4[8 + 40 + 64] = {};
    unsigned quote = RTE_MIN(40u + plen6(q), 104u);
    l4[0] = type;
    std::memcpy(l4 + 8, iph(q), quote);
    rte_pktmbuf_free(q);
    return seal6(mk_ip6(h, side, smac, sip, dip, IPPROTO_ICMPV6, l4, 8 + quote));
}
static In6 solicited_node(const In6& a) { In6 d = IP6("ff02::1:ff00:0"); std::memcpy(d.b + 13, a.b + 13, 3); return d; }
static rte_ether_addr mcast_mac(const In6& group) { return rte_ether_addr{{0x33, 0x33, group.b[12], group.b[13], group.b[14], group.b[15]}}; }
// Neighbour solicitation; to the solicited-node group of the target unless unicast is set.
static rte_mbuf* mk_ns(Harness& h, Side side, uint8_t smac, const In6& sip, const In6& target, bool with_lladdr = true,
                       bool unicast = false, uint8_t hlim = 255) {
    uint8_t l4[32] = {};
    l4[0] = I6_NS;
    put(l4 + 8, target);
    l4[24] = 1; l4[25] = 1;
    std::memcpy(l4 + 26, MAC(smac).addr_bytes, 6);
    In6 dip = unicast ? target : solicited_node(target);
    rte_ether_addr dm = mcast_mac(dip);
    return seal6(mk_ip6(h, side, smac, sip, dip, IPPROTO_ICMPV6, l4, with_lladdr ? 32 : 24, hlim, unicast ? nullptr : &dm));
}
static rte_mbuf* mk_na(Harness& h, Side side, uint8_t smac, const In6& sip, const In6& dip, const In6& target) {
    uint8_t l4[32] = {};
    l4[0] = I6_NA;
    l4[4] = 0x60;
    put(l4 + 8, target);
    l4[24] = 2; l4[25] = 1;
    std::memcpy(l4 + 26, MAC(smac).addr_bytes, 6);
    return seal6(mk_ip6(h, side, smac, sip, dip, IPPROTO_ICMPV6, l4, 32, 255));
}
static rte_mbuf* mk_rs(Harness& h, Side side, uint8_t smac) {
    uint8_t l4[8] = {I6_RS};
    In6 all_routers = IP6("ff02::2");
    rte_ether_addr dm = mcast_mac(all_routers);
    return seal6(mk_ip6(h, side, smac, link_local_of(MAC(smac)), all_routers, IPPROTO_ICMPV6, l4, 8, 255, &dm));
}
// The value of the first option of the given type in a neighbour discovery message, or null.
static const uint8_t* nd_opt(rte_mbuf* m, unsigned from, uint8_t type) {
    const uint8_t* l4 = l6h(m);
    for (unsigned o = from; o + 8 <= plen6(m); o += l4[o + 1] * 8u) {
        if (!l4[o + 1]) break;
        if (l4[o] == type) return l4 + o + 2;
    }
    return nullptr;
}
static bool known6(Harness& h, Side side, const In6& a, uint8_t mac_last) {
    rte_ether_addr mac{};
    bool want;
    return h.sh.neigh6.lookup(side, a, mac, h.now, want) && same_mac(mac, MAC(mac_last));
}

// The keys of the two ports agree on every IPv6 flow, in both directions,
// while the IPv4 rules (test_steering) still hold on the same keys.
static void test_steering6() {
    uint32_t rng = 777;
    auto rnd = [&rng] { rng ^= rng << 13; rng ^= rng >> 17; rng ^= rng << 5; return rng; };
    for (unsigned nw : {2u, 3u, 4u, 7u, 16u}) {
        Steering st;
        st.init(nw, 9, 9, WAN_IP);
        CHECK(st.v6_sym);
        for (int i = 0; i < 200; i++) {  // our Toeplitz is the reference one on 36-byte tuples too
            uint32_t words[9];
            uint8_t t[36];
            for (int w = 0; w < 9; w++) { words[w] = rnd(); put<uint32_t>(t + 4 * w, rte_cpu_to_be_32(words[w])); }
            CHECK(toeplitz(st.key[LAN], 52, t, 36) == rte_softrss(words, 9, st.key[LAN]));
            CHECK(toeplitz(st.key[WAN], 40, t, 36) == rte_softrss(words, 9, st.key[WAN]));
        }
        bool sym = true, model = true, noports = true;
        for (int i = 0; i < 20000; i++) {
            uint8_t t[36], r[36];  // t: as the LAN port sees the flow; r: as the WAN port sees the answer
            for (int b = 0; b < 36; b++) t[b] = static_cast<uint8_t>(rnd());
            if (i & 1) std::memcpy(t, LAN6.b, 8);  // half of them from one site prefix
            std::memcpy(r, t + 16, 16); std::memcpy(r + 16, t, 16);
            std::memcpy(r + 32, t + 34, 2); std::memcpy(r + 34, t + 32, 2);
            unsigned own = st.owner6(ld6(t), ld6(t + 16), ld16(t + 32), ld16(t + 34));
            for (unsigned kl : {52u, 40u}) {  // X710 key length, and the common one
                unsigned ql = st.queue_of(LAN, toeplitz(st.key[LAN], kl, t, 36));
                sym &= ql == st.queue_of(WAN, toeplitz(st.key[WAN], kl, r, 36));
                model &= ql == own;
                unsigned qn = st.queue_of(LAN, toeplitz(st.key[LAN], kl, t, 32));  // ICMPv6: addresses only
                noports &= qn == st.queue_of(WAN, toeplitz(st.key[WAN], kl, r, 32));
                noports &= qn == st.owner6(ld6(t), ld6(t + 16), 0, 0);
            }
        }
        CHECK(sym);
        CHECK(model);
        CHECK(noports);
        // One host talking to one server spreads over the workers by source
        // port; so do the hosts of a LAN, and the servers one host talks to.
        std::vector<unsigned> ports(nw), hosts(nw), remotes(nw);
        for (unsigned p = 1024; p <= 65535; p++) ports[st.owner6(A6, R6a, rte_cpu_to_be_16(static_cast<uint16_t>(p)), RTE_BE16(443))]++;
        for (unsigned i = 0; i < 4096; i++) {
            In6 a = A6, r = R6a;
            a.b[14] = r.b[14] = static_cast<uint8_t>(i >> 8);
            a.b[15] = r.b[15] = static_cast<uint8_t>(i);
            hosts[st.owner6(a, R6a, RTE_BE16(5000), RTE_BE16(443))]++;
            remotes[st.owner6(A6, r, RTE_BE16(5000), RTE_BE16(443))]++;
        }
        for (unsigned w = 0; w < nw; w++) {
            CHECK(ports[w] > 64512.0 / nw * 0.9 && ports[w] < 64512.0 / nw * 1.1);
            CHECK(hosts[w] > 4096.0 / nw * 0.8 && hosts[w] < 4096.0 / nw * 1.2);
            CHECK(remotes[w] > 4096.0 / nw * 0.8 && remotes[w] < 4096.0 / nw * 1.2);
        }
    }
    // Two NICs with different table sizes cannot agree; the LAN port still follows the model.
    Steering st;
    st.init(4, 7, 6, WAN_IP);
    CHECK(!st.v6_sym);
    bool ok = true;
    for (int i = 0; i < 5000; i++) {
        uint8_t t[36];
        for (int b = 0; b < 36; b++) t[b] = static_cast<uint8_t>(rnd());
        ok &= st.queue_of(LAN, toeplitz(st.key[LAN], 40, t, 36)) == st.owner6(ld6(t), ld6(t + 16), ld16(t + 32), ld16(t + 34));
    }
    CHECK(ok);
}

static void test_nd() {
    Harness h(2);
    const In6 LL_LAN = h.sh.ll6[LAN], C6 = IP6("fd00:10::77"), D6 = IP6("fd00:10::78");
    CHECK(LL_LAN == IP6("fe80::ff:fe00:aa01"));
    // A host asks for the router's address: answered, and the asker is learnt.
    h.in(1, mk_ns(h, LAN, 0x77, C6, LAN6));
    CHECK(h.out.size() == 1);
    if (h.out.size() != 1) return;
    rte_mbuf* m = h.out[0].m;
    CHECK(h.out[0].port == h.sh.cfg.ports[LAN].id && etype(m) == RTE_ETHER_TYPE_IPV6 && same_mac(edst(m), MAC(0x77)));
    CHECK(src6(m) == LAN6 && dst6(m) == C6 && iph(m)[V6_HLIM] == 255 && iph(m)[V6_NH] == IPPROTO_ICMPV6);
    CHECK(l6h(m)[0] == I6_NA && l6h(m)[4] == 0xe0 && ld6(l6h(m) + 8) == LAN6 && csum6_ok(m));
    CHECK(nd_opt(m, 24, 2) && std::memcmp(nd_opt(m, 24, 2), h.sh.mac[LAN].addr_bytes, 6) == 0);
    CHECK(known6(h, LAN, C6, 0x77));
    h.clear();
    // The link-local address is answered too, here to a unicast probe.
    h.in(0, mk_ns(h, LAN, 0x25, A6, LL_LAN, true, true));
    CHECK(h.out.size() == 1 && src6(h.out[0].m) == LL_LAN && csum6_ok(h.out[0].m));
    h.clear();
    // A host checking that the router's address is free (unspecified source) is told it is not, on the group.
    h.in(0, mk_ns(h, LAN, 0x55, In6{}, LAN6, false));
    CHECK(h.out.size() == 1 && dst6(h.out[0].m) == IP6("ff02::1") && l6h(h.out[0].m)[4] == 0xa0);
    CHECK(h.out.size() == 1 && same_mac(edst(h.out[0].m), rte_ether_addr{{0x33, 0x33, 0, 0, 0, 1}}));
    h.clear();
    // Not answered: another host's address, a hop limit that could have crossed a router, a bad checksum.
    h.in(0, mk_ns(h, LAN, 0x78, D6, B6));
    h.in(0, mk_ns(h, LAN, 0x25, A6, LAN6, true, false, 64));
    m = mk_ns(h, LAN, 0x25, A6, LAN6);
    l6h(m)[30] ^= 1;
    h.in(0, m);
    CHECK(h.out.empty() && h.total().bad_ip == 2);
    CHECK(!known6(h, LAN, D6, 0x78));  // and whoever was not asking for us is not learnt
    // A source that cannot be on this link is answered but never learnt.
    h.in(0, mk_ns(h, LAN, 0x66, IP6("2001:db8:66::6"), LAN6));
    CHECK(h.out.size() == 1 && !known6(h, LAN, IP6("2001:db8:66::6"), 0x66));
    h.clear();

    // Resolution: the first packets to an unknown neighbour wait and one
    // solicitation goes out; the advertisement releases them, on the worker
    // that holds them, whichever worker received it.
    const In6 W6 = IP6("2001:db8:113::abcd");
    h.sh.neigh6.learn(WAN, W6, MAC(0x50), h.now, false);  // an advertisement nobody asked for creates nothing
    CHECK(!known6(h, WAN, W6, 0x50));
    h.advance(2000);
    unsigned ns0 = h.total().ns_tx;
    for (int i = 0; i < 2; i++) h.in(0, mk_udp6(h, LAN, 0x25, A6, 5000, W6, 53));
    CHECK(h.out.size() == 1 && h.total().neigh_wait == 2 && h.total().neigh_miss == 0 && h.total().ns_tx == ns0 + 1);
    if (h.out.size() != 1) return;
    m = h.out[0].m;
    CHECK(h.out[0].port == h.sh.cfg.ports[WAN].id && src6(m) == h.sh.ll6[WAN] && dst6(m) == IP6("ff02::1:ff00:abcd"));
    CHECK(same_mac(edst(m), rte_ether_addr{{0x33, 0x33, 0xff, 0x00, 0xab, 0xcd}}) && iph(m)[V6_HLIM] == 255);
    CHECK(l6h(m)[0] == I6_NS && ld6(l6h(m) + 8) == W6 && csum6_ok(m));
    CHECK(nd_opt(m, 24, 1) && std::memcmp(nd_opt(m, 24, 1), h.sh.mac[WAN].addr_bytes, 6) == 0);
    h.clear();
    h.in(1, mk_na(h, WAN, 0x50, W6, h.sh.ll6[WAN], W6));
    CHECK(h.out.size() == 2 && h.total().neigh_miss == 0 && h.total().handoff == 0);
    for (Out& o : h.out)
        CHECK(o.port == h.sh.cfg.ports[WAN].id && same_mac(edst(o.m), MAC(0x50)) && src6(o.m) == A6 && dst6(o.m) == W6 &&
              iph(o.m)[V6_HLIM] == 63);
    h.clear();
    h.in(0, mk_udp6(h, LAN, 0x25, A6, 5000, W6, 53));
    CHECK(h.out.size() == 1 && same_mac(edst(h.out[0].m), MAC(0x50)));  // on-link: not through the gateway
    h.clear();
    // Without an answer the solicitation is repeated and the packet is given up after three seconds.
    const In6 X6 = IP6("2001:db8:113::dead");
    h.in(0, mk_udp6(h, LAN, 0x25, A6, 5000, X6, 53));
    h.advance(1000); h.pump();
    CHECK(h.out.size() == 2 && l6h(h.out[1].m)[0] == I6_NS && h.total().ns_tx == ns0 + 3 && h.total().neigh_miss == 0);
    h.advance(2000); h.pump();
    CHECK(h.total().neigh_miss == 1);
    h.clear();

    // Router solicitation: one advertisement, with the prefix; at most one per second.
    h.in(1, mk_rs(h, LAN, 0x25));
    h.in(0, mk_rs(h, LAN, 0x26));
    CHECK(h.out.size() == 1);
    if (h.out.size() != 1) return;
    m = h.out[0].m;
    CHECK(h.out[0].port == h.sh.cfg.ports[LAN].id && src6(m) == LL_LAN && dst6(m) == IP6("ff02::1") && iph(m)[V6_HLIM] == 255);
    CHECK(l6h(m)[0] == I6_RA && l6h(m)[4] == 64 && rte_be_to_cpu_16(ld16(l6h(m) + 6)) == 1800 && csum6_ok(m));
    const uint8_t* pi = nd_opt(m, 16, 3);
    CHECK(pi && pi[0] == 64 && pi[1] == 0xc0 && ld6(pi + 14) == IP6("fd00:10::"));
    CHECK(nd_opt(m, 16, 1) && std::memcmp(nd_opt(m, 16, 1), h.sh.mac[LAN].addr_bytes, 6) == 0);
    CHECK(nd_opt(m, 16, 5) && rte_be_to_cpu_32(ld32(nd_opt(m, 16, 5) + 2)) == 1500);
    CHECK(!nd_opt(m, 16, 25));
    h.clear();
    h.in(0, mk_rs(h, WAN, 0x99));  // the WAN side is never advertised to
    CHECK(h.out.empty());
    // Periodic advertisements come from worker 0 only: three quick ones, then one per interval.
    h.sh.cfg.ra_dns.servers[0] = IP6("2001:db8::53");
    h.advance(5000);
    h.w[1]->tick(h.now); h.w[0]->tick(h.now); h.w[0]->tick(h.now); h.pump();
    CHECK(h.out.size() == 1);
    CHECK(h.out.size() == 1 && nd_opt(h.out[0].m, 16, 25) && ld6(nd_opt(h.out[0].m, 16, 25) + 6) == IP6("2001:db8::53"));
    CHECK(h.out.size() == 1 && csum6_ok(h.out[0].m));
    for (uint64_t step : {15000u, 1000u, 16000u, 150000u, 50000u}) { h.advance(step); h.w[0]->tick(h.now); h.pump(); }
    CHECK(h.out.size() == 4 && h.total().ra_tx == 5);
    h.clear();
    h.sh.cfg.ra = false;
    h.advance(1000000);
    h.w[0]->tick(h.now); h.in(0, mk_rs(h, LAN, 0x25));
    CHECK(h.out.empty());

    // Pings to the router's own addresses.
    struct { Side side; uint8_t mac; In6 from, to; } pings[] = {
        {LAN, 0x25, A6, LAN6}, {LAN, 0x25, link_local_of(MAC(0x25)), LL_LAN}, {LAN, 0x25, A6, WAN6}, {WAN, 0x99, R6a, WAN6}};
    for (auto& pg : pings) {
        h.in(0, mk_echo6(h, pg.side, pg.mac, pg.from, pg.to, I6_ECHO_REQ, 9));
        CHECK(h.out.size() == 1);
        if (h.out.size() != 1) return;
        m = h.out[0].m;
        CHECK(h.out[0].port == h.sh.cfg.ports[pg.side].id && same_mac(edst(m), MAC(pg.mac)));
        CHECK(src6(m) == pg.to && dst6(m) == pg.from && l6h(m)[0] == I6_ECHO_REP && csum6_ok(m));
        h.clear();
    }
    h.in(0, mk_echo6(h, WAN, 0x99, R6a, LAN6, I6_ECHO_REQ, 9));  // the LAN address is not served to the outside
    CHECK(h.out.empty());
}

static void test_fw6() {
    Harness h(1);
    const uint16_t LANP = h.sh.cfg.ports[LAN].id, WANP = h.sh.cfg.ports[WAN].id;
    // Out: forwarded as it is, only the hop limit changes.
    h.in(0, mk_udp6(h, LAN, 0x25, A6, 5000, R6a, 53));
    CHECK(h.out.size() == 1 && h.sessions6() == 1 && h.sessions() == 0);
    if (h.out.size() != 1) return;
    rte_mbuf* m = h.out[0].m;
    CHECK(h.out[0].port == WANP && same_mac(edst(m), MAC(0x99)) && etype(m) == RTE_ETHER_TYPE_IPV6);
    CHECK(src6(m) == A6 && dst6(m) == R6a && iph(m)[V6_HLIM] == 63 && csum6_ok(m));
    CHECK(rte_be_to_cpu_16(ld16(l6h(m))) == 5000 && rte_be_to_cpu_16(ld16(l6h(m) + 2)) == 53);
    h.clear();
    // The answer comes in; nobody else does, not even the same server from another port.
    h.in(0, mk_udp6(h, WAN, 0x99, R6a, 53, A6, 5000));
    CHECK(h.out.size() == 1 && h.out[0].port == LANP && same_mac(edst(h.out[0].m), MAC(0x25)));
    CHECK(h.out.size() == 1 && dst6(h.out[0].m) == A6 && iph(h.out[0].m)[V6_HLIM] == 63 && csum6_ok(h.out[0].m));
    h.clear();
    h.in(0, mk_udp6(h, WAN, 0x99, R6b, 53, A6, 5000));
    h.in(0, mk_udp6(h, WAN, 0x99, R6a, 54, A6, 5000));
    h.in(0, mk_udp6(h, WAN, 0x99, R6a, 53, A6, 5001));
    h.in(0, mk_tcp6(h, WAN, 0x99, R6a, 40000, B6, 22, TCP_SYN));
    CHECK(h.out.empty() && h.total().filtered == 4 && h.sessions6() == 1);

    // ICMPv6 errors pass only when they quote a packet of a known flow, and create nothing.
    const In6 HOP = IP6("2001:db8:ffff::1");
    h.in(0, mk_err6(h, WAN, 0x99, HOP, A6, I6_TOO_BIG, mk_udp6(h, LAN, 0x25, A6, 5000, R6a, 53)));
    CHECK(h.out.size() == 1 && h.out[0].port == LANP && src6(h.out[0].m) == HOP && csum6_ok(h.out[0].m));
    h.clear();
    h.in(0, mk_err6(h, WAN, 0x99, HOP, A6, I6_UNREACH, mk_udp6(h, LAN, 0x25, A6, 5999, R6a, 53)));
    CHECK(h.out.empty() && h.total().filtered == 5);
    h.in(0, mk_err6(h, LAN, 0x26, B6, R6a, I6_UNREACH, mk_udp6(h, WAN, 0x99, R6a, 53, A6, 5000)));
    CHECK(h.out.empty());
    h.in(0, mk_err6(h, LAN, 0x25, A6, R6a, I6_UNREACH, mk_udp6(h, WAN, 0x99, R6a, 53, A6, 5000)));
    CHECK(h.out.size() == 1 && h.out[0].port == WANP && h.total().icmp_err == 2 && h.sessions6() == 1);
    h.clear();
    // An error about a known flow goes to the host of that flow, not to whoever its sender names:
    // another host of the LAN from outside, another remote from inside.
    h.in(0, mk_err6(h, WAN, 0x99, HOP, B6, I6_UNREACH, mk_udp6(h, LAN, 0x25, A6, 5000, R6a, 53)));
    h.in(0, mk_err6(h, LAN, 0x25, A6, HOP, I6_UNREACH, mk_udp6(h, WAN, 0x99, R6a, 53, A6, 5000)));
    CHECK(h.out.empty() && h.total().filtered == 7 && h.total().icmp_err == 2);
    h.w[0]->st.filtered -= 2;  // (the checks below count on)

    // Idle UDP flows close after the UDP timeout.
    h.advance(121000);
    h.expire_all();
    CHECK(h.sessions6() == 0);
    h.in(0, mk_udp6(h, WAN, 0x99, R6a, 53, A6, 5000));
    CHECK(h.out.empty());

    // TCP follows the same states as for IPv4.
    h.in(0, mk_tcp6(h, LAN, 0x25, A6, 40000, R6a, 443, TCP_SYN));
    h.in(0, mk_tcp6(h, WAN, 0x99, R6a, 443, A6, 40000, TCP_SYN | TCP_ACK));
    CHECK(h.out.size() == 2 && h.out[1].port == LANP && csum6_ok(h.out[1].m));
    h.clear();
    h.advance(300000);  // established: outlives the transitory timeout
    h.expire_all();
    CHECK(h.sessions6() == 1);
    h.in(0, mk_tcp6(h, LAN, 0x25, A6, 40000, R6a, 443, TCP_RST | TCP_ACK));
    h.advance(11000);
    h.expire_all();
    CHECK(h.sessions6() == 0);
    h.in(0, mk_tcp6(h, LAN, 0x25, A6, 40001, R6a, 443, TCP_SYN));  // never answered
    h.advance(241000);
    h.expire_all();
    CHECK(h.sessions6() == 0);
    h.clear();

    // Echo: the identifier stands in for the port.
    h.in(0, mk_echo6(h, LAN, 0x25, A6, R6a, I6_ECHO_REQ, 7));
    h.in(0, mk_echo6(h, WAN, 0x99, R6a, A6, I6_ECHO_REP, 7));
    CHECK(h.out.size() == 2 && h.out[1].port == LANP && dst6(h.out[1].m) == A6);
    h.clear();
    h.in(0, mk_echo6(h, WAN, 0x99, R6a, A6, I6_ECHO_REP, 8));
    h.in(0, mk_echo6(h, WAN, 0x99, R6a, A6, I6_ECHO_REQ, 7));  // pings from outside do not reach LAN hosts
    CHECK(h.out.empty());

    // Hop limit 1: Time Exceeded to the LAN host, and no state.
    unsigned before = h.sessions6();
    h.in(0, mk_udp6(h, LAN, 0x25, A6, 6000, R6a, 53, 1));
    CHECK(h.out.size() == 1 && h.sessions6() == before && h.total().ttl == 1);
    if (h.out.size() != 1) return;
    m = h.out[0].m;
    CHECK(h.out[0].port == LANP && same_mac(edst(m), MAC(0x25)) && src6(m) == LAN6 && dst6(m) == A6);
    CHECK(l6h(m)[0] == I6_TIME_EXCEEDED && l6h(m)[1] == 0 && csum6_ok(m) && plen6(m) == 8 + 40 + 24);
    CHECK(ld6(l6h(m) + 8 + V6_SRC) == A6 && ld6(l6h(m) + 8 + V6_DST) == R6a);
    h.clear();

    // Dropped on purpose.
    unsigned spoof0 = h.total().spoof;
    h.in(0, mk_udp6(h, LAN, 0x25, IP6("fd00:11::25"), 5000, R6a, 53));            // source outside the LAN prefix
    h.in(0, mk_udp6(h, LAN, 0x25, link_local_of(MAC(0x25)), 5000, R6a, 53));      // link-local source, routed destination
    h.in(0, mk_udp6(h, WAN, 0x99, IP6("fd00:10::99"), 53, A6, 5000));             // LAN source arriving from outside
    CHECK(h.total().spoof == spoof0 + 3);
    h.in(0, mk_udp6(h, LAN, 0x25, A6, 5000, B6, 53));                             // on-link destination
    h.in(0, mk_udp6(h, WAN, 0x99, R6a, 53, IP6("2001:db8:1::1"), 5000));          // not our prefix
    uint8_t frag[16] = {IPPROTO_UDP, 0, 0, 9};
    h.in(0, mk_ip6(h, LAN, 0x25, A6, R6a, IPPROTO_FRAGMENT, frag, sizeof frag));  // a fragment whose first one never came
    h.w[0]->frag_expire(h.now + 1100);
    uint8_t hbh[16] = {IPPROTO_UDP, 1};
    h.in(0, mk_ip6(h, LAN, 0x25, A6, R6a, IPPROTO_HOPOPTS, hbh, sizeof hbh));     // extension headers, and nothing behind them
    uint8_t mdns[8] = {0x14, 0xe9, 0x14, 0xe9, 0, 8};
    rte_ether_addr grp = mcast_mac(IP6("ff02::fb"));
    h.in(0, mk_ip6(h, LAN, 0x25, link_local_of(MAC(0x25)), IP6("ff02::fb"), IPPROTO_UDP, mdns, 8, 255, &grp));
    CHECK(h.out.empty() && h.total().frag == 1 && h.total().unsupported >= 1);

    // Firewall off: plain forwarding in both directions, no state.
    Harness open(2, false, 1024, 65535, false);
    open.in(1, mk_tcp6(open, WAN, 0x99, R6a, 40000, A6, 22, TCP_SYN));
    CHECK(open.out.size() == 1 && open.out[0].port == LANP && same_mac(edst(open.out[0].m), MAC(0x25)));
    open.in(0, mk_ip6(open, LAN, 0x25, A6, R6a, IPPROTO_FRAGMENT, frag, sizeof frag));
    CHECK(open.out.size() == 2 && open.sessions6() == 0 && open.total().handoff == 0 && open.total().v6_fwd == 2);
    open.in(0, mk_udp6(open, WAN, 0x99, R6a, 53, IP6("2001:db8:1::1"), 5000));    // the routes still apply
    CHECK(open.out.size() == 2);

    // Without --lan-ip6 the router does not speak IPv6 at all.
    Harness off(1);
    off.sh.cfg.v6 = false;
    off.in(0, mk_udp6(off, LAN, 0x25, A6, 5000, R6a, 53));
    off.in(0, mk_ns(off, LAN, 0x25, A6, LAN6));
    CHECK(off.out.empty() && off.total().not_ip == 2);
}

// UDP has no state to follow, so two kinds of flow are forgotten sooner than
// the others: one seen in one direction only, and one to the DNS port.
static void test_udp_timeouts() {
    {   // The rule, for every kind of session.
        Config c;
        const rte_be16_t dns = RTE_BE16(53), other = RTE_BE16(4000);
        const uint8_t both = S_OUT | S_IN;
        CHECK(idle_timeout_ms(c, P_UDP, both, other) == 120000);
        CHECK(idle_timeout_ms(c, P_UDP, S_OUT, other) == 30000 && idle_timeout_ms(c, P_UDP, S_IN, other) == 30000);
        CHECK(idle_timeout_ms(c, P_UDP, both, dns) == 10000 && idle_timeout_ms(c, P_UDP, S_OUT, dns) == 10000);
        CHECK(idle_timeout_ms(c, P_UDP, both, RTE_BE16(5353)) == 120000 && idle_timeout_ms(c, P_UDP, both, 53) == 120000);
        // Nothing of it reaches TCP or echo, whatever the port.
        CHECK(idle_timeout_ms(c, P_TCP, S_OUT, dns) == 240000 && idle_timeout_ms(c, P_TCP, both, dns) == 7440000);
        CHECK(idle_timeout_ms(c, P_ICMP, S_OUT, dns) == 60000 && idle_timeout_ms(c, P_ICMP, both, 0) == 60000);
        // The shorter of those that apply, and never longer than the UDP timeout.
        c.udp_dns_timeout_s = 45;
        CHECK(idle_timeout_ms(c, P_UDP, S_OUT, dns) == 30000 && idle_timeout_ms(c, P_UDP, both, dns) == 45000);
        c.udp_timeout_s = 20;
        CHECK(idle_timeout_ms(c, P_UDP, both, other) == 20000 && idle_timeout_ms(c, P_UDP, S_OUT, other) == 20000 &&
              idle_timeout_ms(c, P_UDP, both, dns) == 20000);
        // With the value of the UDP timeout, every UDP flow is treated alike.
        c.udp_timeout_s = c.udp_unanswered_timeout_s = c.udp_dns_timeout_s = 120;
        CHECK(idle_timeout_ms(c, P_UDP, S_OUT, dns) == 120000 && idle_timeout_ms(c, P_UDP, S_IN, other) == 120000);
    }
    Harness h(1);
    Nat& nat = h.w[0]->nat;
    const size_t free0 = nat.free_ports(P_UDP);
    CHECK(free0 == 64512 && nat.pool_ports(P_UDP) == free0);
    auto out_port = [&h]() { return h.out.empty() ? uint16_t(0) : sport(h.out.back().m); };

    // A question nobody answers: 30 s, then the session, the mapping and the public port are free again.
    h.in(0, mk_udp(h, LAN, 0x25, A, 5000, R1, 4000));
    uint16_t pp = out_port();
    CHECK(h.out.size() == 1 && pp);
    h.clear();
    h.advance(29000); h.expire_all();
    CHECK(h.sessions() == 1 && h.mappings() == 1 && nat.free_ports(P_UDP) == free0 - 1 && nat.pool_ports(P_UDP) == free0);
    h.advance(2000); h.expire_all();
    CHECK(h.sessions() == 0 && h.mappings() == 0 && nat.free_ports(P_UDP) == free0);
    h.in(0, mk_udp(h, WAN, 0x99, R1, 4000, WAN_IP, pp));  // an answer that comes after that
    CHECK(h.out.empty() && h.total().no_mapping == 1);

    // Sending refreshes it: a stream that goes one way lives as long as it sends.
    for (int i = 0; i < 6; i++) {
        h.in(0, mk_udp(h, LAN, 0x25, A, 5000, R1, 4000));
        h.advance(25000); h.expire_all();
    }
    CHECK(h.out.size() == 6 && h.sessions() == 1 && h.mappings() == 1 && nat.st.map_created == 2);
    pp = out_port();
    for (Out& o : h.out) CHECK(sport(o.m) == pp);
    h.clear();
    // Once answered it has the two minutes of any UDP flow, whichever side spoke last.
    h.in(0, mk_udp(h, WAN, 0x99, R1, 4000, WAN_IP, pp));
    CHECK(h.out.size() == 1 && dst(h.out[0].m) == A && dport(h.out[0].m) == 5000);
    h.clear();
    h.advance(119000); h.expire_all();
    CHECK(h.sessions() == 1);
    h.in(0, mk_udp(h, LAN, 0x25, A, 5000, R1, 4000));
    h.clear();
    h.advance(119000); h.expire_all();
    CHECK(h.sessions() == 1);
    h.advance(2000); h.expire_all();
    CHECK(h.sessions() == 0 && h.mappings() == 0);

    // A DNS query: 10 s, answered ...
    h.in(0, mk_udp(h, LAN, 0x25, A, 5001, R1, 53));
    pp = out_port();
    h.in(0, mk_udp(h, WAN, 0x99, R1, 53, WAN_IP, pp));
    CHECK(h.out.size() == 2 && dst(h.out[1].m) == A && dport(h.out[1].m) == 5001);
    h.clear();
    h.advance(9000); h.expire_all();
    CHECK(h.sessions() == 1 && h.mappings() == 1);
    h.advance(2000); h.expire_all();
    CHECK(h.sessions() == 0 && h.mappings() == 0 && nat.free_ports(P_UDP) == free0);
    // ... or not, and the query repeated in between counts from its last packet.
    h.in(0, mk_udp(h, LAN, 0x25, A, 5001, R1, 53));
    h.advance(6000); h.expire_all();
    h.in(0, mk_udp(h, LAN, 0x25, A, 5001, R1, 53));
    h.advance(6000); h.expire_all();
    CHECK(h.out.size() == 2 && sport(h.out[0].m) == sport(h.out[1].m) && h.sessions() == 1);
    h.clear();
    h.advance(5000); h.expire_all();
    CHECK(h.sessions() == 0 && h.mappings() == 0);
    // The same port number over TCP is a connection like any other.
    h.in(0, mk_tcp(h, LAN, 0x25, A, 5001, R1, 53, TCP_SYN));
    h.clear();
    h.advance(239000); h.expire_all();
    CHECK(h.sessions() == 1);
    h.advance(2000); h.expire_all();
    CHECK(h.sessions() == 0);

    // One socket that asks a DNS server and talks to a peer: the session of the
    // query goes, the mapping stays for the other one, with its public port.
    h.in(0, mk_udp(h, LAN, 0x25, A, 5002, R1, 53));
    h.in(0, mk_udp(h, LAN, 0x25, A, 5002, R2, 4000));
    pp = out_port();
    h.in(0, mk_udp(h, WAN, 0x99, R2, 4000, WAN_IP, pp));
    CHECK(h.out.size() == 3 && sport(h.out[0].m) == pp && h.sessions() == 2 && h.mappings() == 1);
    h.clear();
    h.advance(11000); h.expire_all();
    CHECK(h.sessions() == 1 && h.mappings() == 1);
    h.in(0, mk_udp(h, WAN, 0x99, R1, 53, WAN_IP, pp));  // the DNS server, too late: the filtering no longer knows it
    CHECK(h.out.empty() && h.total().filtered == 1);
    h.in(0, mk_udp(h, LAN, 0x25, A, 5002, R1, 53));
    CHECK(h.out.size() == 1 && sport(h.out[0].m) == pp && h.sessions() == 2);
    h.clear();

    {   // A packet from outside that the inside host does not answer (endpoint-independent filtering lets it in).
        Harness e(1, true);
        e.in(0, mk_udp(e, LAN, 0x25, A, 5000, R1, 4000));
        pp = e.out.empty() ? 0 : sport(e.out[0].m);
        e.in(0, mk_udp(e, WAN, 0x99, R1, 4000, WAN_IP, pp));
        e.in(0, mk_udp(e, WAN, 0x99, IP4(9, 9, 9, 9), 4444, WAN_IP, pp));
        CHECK(e.out.size() == 3 && e.sessions() == 2 && e.mappings() == 1);
        e.advance(31000); e.expire_all();
        CHECK(e.sessions() == 1 && e.mappings() == 1);
        e.advance(90000); e.expire_all();
        CHECK(e.sessions() == 0 && e.mappings() == 0);
    }
    {   // Both settings at the value of the UDP timeout: as it was before them.
        Harness o(1, false, 1024, 65535, true, [](Config& c) { c.udp_unanswered_timeout_s = c.udp_dns_timeout_s = 120; });
        o.in(0, mk_udp(o, LAN, 0x25, A, 5000, R1, 53));
        o.clear();
        o.advance(119000); o.expire_all();
        CHECK(o.sessions() == 1);
        o.advance(2000); o.expire_all();
        CHECK(o.sessions() == 0);
    }
    {   // The round that runs in production, a slice of the table per millisecond, finds them as well.
        Harness p(1);
        for (uint16_t i = 0; i < 200; i++) p.in(0, mk_udp(p, LAN, 0x25, A, static_cast<uint16_t>(6000 + i), R1, 53));
        p.clear();
        CHECK(p.sessions() == 200);
        p.advance(9000);
        for (int i = 0; i < 400; i++) p.w[0]->nat.expire(++p.now);
        CHECK(p.sessions() == 200);
        p.advance(1000);
        for (int i = 0; i < 400; i++) p.w[0]->nat.expire(++p.now);
        CHECK(p.sessions() == 0 && p.mappings() == 0 && p.w[0]->nat.free_ports(P_UDP) == free0);
    }

    // The IPv6 firewall follows the same rule.
    h.in(0, mk_udp6(h, LAN, 0x25, A6, 5000, R6a, 4000));   // never answered
    h.in(0, mk_udp6(h, LAN, 0x25, A6, 5001, R6a, 53));     // a DNS query and its answer
    h.in(0, mk_udp6(h, WAN, 0x99, R6a, 53, A6, 5001));
    h.in(0, mk_udp6(h, LAN, 0x25, A6, 5002, R6b, 4000));   // a flow both ways
    h.in(0, mk_udp6(h, WAN, 0x99, R6b, 4000, A6, 5002));
    CHECK(h.out.size() == 5 && h.sessions6() == 3);
    h.clear();
    const uint64_t refused = h.total().filtered;
    h.advance(11000); h.expire_all();
    CHECK(h.sessions6() == 2);
    h.in(0, mk_udp6(h, WAN, 0x99, R6a, 53, A6, 5001));
    CHECK(h.out.empty() && h.total().filtered == refused + 1);
    h.advance(20000); h.expire_all();
    CHECK(h.sessions6() == 1);
    h.in(0, mk_udp6(h, WAN, 0x99, R6a, 4000, A6, 5000));
    CHECK(h.out.empty() && h.total().filtered == refused + 2);
    h.in(0, mk_udp6(h, WAN, 0x99, R6b, 4000, A6, 5002));
    CHECK(h.out.size() == 1);
    h.clear();
    h.advance(121000); h.expire_all();
    CHECK(h.sessions6() == 0);
}

// What the NIC does with an IPv6 frame, as nic_rx for IPv4.
static unsigned nic_rx6(Harness& h, Side side, rte_mbuf* m) {
    uint8_t t[36];
    std::memcpy(t, iph(m) + V6_SRC, 32);
    bool ports = iph(m)[V6_NH] == IPPROTO_TCP || iph(m)[V6_NH] == IPPROTO_UDP;
    if (ports) std::memcpy(t + 32, l6h(m), 4);
    m->hash.rss = toeplitz(h.sh.steer.key[side], 52, t, ports ? 36 : 32);
    m->ol_flags |= RTE_MBUF_F_RX_RSS_HASH;
    unsigned q = h.sh.steer.queue_of(side, m->hash.rss);
    h.in(q, m);
    return q;
}

// IPv6 flows are not translated, so the state belongs to the flow: the NIC
// must put both directions on one worker. No hand-off for TCP, UDP or echo.
static void test_nic_steering6() {
    Harness h(4);
    In6 remotes[] = {R6a, R6b, IP6("2620:fe::fe"), IP6("2a00:1450:4007:80e::200e")};
    unsigned used[4] = {};
    for (unsigned host = 0x20; host < 0x48; host++) {
        In6 ip = A6;
        ip.b[8] = static_cast<uint8_t>(host * 37);  // privacy-style interface identifiers
        ip.b[15] = static_cast<uint8_t>(host);
        h.sh.neigh6.learn(LAN, ip, MAC(static_cast<uint8_t>(host)), h.now, true);
        for (uint16_t sp = 40000; sp < 40008; sp++)
            for (const In6& r : remotes) {
                bool tcp = sp & 1;
                rte_mbuf* m = tcp ? mk_tcp6(h, LAN, static_cast<uint8_t>(host), ip, sp, r, 443, TCP_SYN)
                                  : mk_udp6(h, LAN, static_cast<uint8_t>(host), ip, sp, r, 443);
                unsigned q = nic_rx6(h, LAN, m);
                CHECK(h.out.size() == 1 && h.w[q]->fw6.sessions_in_use() > 0);
                used[q]++;
                h.clear();
                rte_mbuf* in = tcp ? mk_tcp6(h, WAN, 0x99, r, 443, ip, sp, TCP_SYN | TCP_ACK)
                                   : mk_udp6(h, WAN, 0x99, r, 443, ip, sp);
                CHECK(nic_rx6(h, WAN, in) == q);
                CHECK(h.out.size() == 1 && dst6(h.out[0].m) == ip);
                h.clear();
            }
    }
    CHECK(h.sessions6() == 1280);
    for (unsigned q = 0; q < 4; q++) CHECK(used[q] > 220);  // 1280 flows over 4 workers
    // Echo: the NIC hashes the addresses only, the same on both ports.
    for (uint16_t id = 1; id < 40; id++) {
        In6 r = R6a;
        r.b[15] = static_cast<uint8_t>(id);
        unsigned q = nic_rx6(h, LAN, mk_echo6(h, LAN, 0x25, A6, r, I6_ECHO_REQ, id));
        CHECK(nic_rx6(h, WAN, mk_echo6(h, WAN, 0x99, r, A6, I6_ECHO_REP, id)) == q);
        CHECK(h.out.size() == 2);
        h.clear();
    }
    WorkerStats t = h.total();
    CHECK(t.handoff == 0 && t.rss_mismatch == 0 && t.filtered == 0);
    // An error from a router on the path is hashed on that router's address:
    // it may arrive anywhere and is handed to the worker that owns the flow.
    unsigned delivered = 0;
    for (unsigned i = 0; i < 32; i++) {
        In6 hop = IP6("2001:db8:ffff::1");
        hop.b[15] = static_cast<uint8_t>(i);
        nic_rx6(h, WAN, mk_err6(h, WAN, 0x99, hop, A6, I6_TIME_EXCEEDED, mk_echo6(h, LAN, 0x25, A6, R6a, I6_ECHO_REQ, 0)));
        In6 r = R6a;
        r.b[15] = 1;
        nic_rx6(h, WAN, mk_err6(h, WAN, 0x99, hop, A6, I6_TIME_EXCEEDED, mk_echo6(h, LAN, 0x25, A6, r, I6_ECHO_REQ, 1)));
        delivered += h.out.size();
        h.clear();
    }
    CHECK(delivered == 32 && h.total().handoff > 0 && h.total().rss_mismatch == 0);  // id 0 was never sent: filtered
    // Without a NIC hash (TAP): the software finds the owner, whatever queue the packet came in on.
    Harness sw(4);
    for (uint16_t sp = 1; sp <= 64; sp++) {
        sw.in(sp % 4, mk_udp6(sw, LAN, 0x25, A6, sp, R6a, 53));
        sw.in((sp + 1) % 4, mk_udp6(sw, WAN, 0x99, R6a, 53, A6, sp));
        CHECK(sw.out.size() == 2);
        sw.clear();
    }
    CHECK(sw.sessions6() == 64 && sw.total().handoff > 0);
}

// ---- port forwards, DMZ host, firewall rules -----------------------------------

static void must(bool ok, const std::string& err) { if (!ok) std::printf("test setup: %s\n", err.c_str()); CHECK(ok); }
static void add_fwd(Config& c, const char* spec) { std::string e; must(parse_forward(spec, c.snat, e), e); }
static void add_fw(Config& c, const char* rule) { std::string e; must(c.fw.add(rule, e), e); }
// An ICMP "port unreachable" quoting the packet q (IP header and 8 bytes), which is consumed.
static rte_mbuf* mk_err(Harness& h, Side side, uint8_t smac, rte_be32_t sip, rte_be32_t dip, rte_mbuf* q) {
    uint8_t l4[8 + 28] = {};
    l4[0] = 3; l4[1] = 3;
    std::memcpy(l4 + 8, iph(q), 28);
    rte_pktmbuf_free(q);
    put<uint16_t>(l4 + ICMP_CSUM, static_cast<uint16_t>(~rte_raw_cksum(l4, sizeof l4)));
    return mk_ip(h, side, smac, sip, dip, IPPROTO_ICMP, l4, sizeof l4);
}
static uint64_t mismatches(Harness& h) { uint64_t n = 0; for (auto& x : h.w) n += x->st.rss_mismatch; return n; }

// ---- VLAN ----------------------------------------------------------------------

// Puts a tag in front of a frame built by the helpers above, as the wire
// carries it. Called twice it stacks two tags, the second call giving the outer one.
static rte_mbuf* tagged(rte_mbuf* m, uint16_t vid, unsigned prio = 0, uint16_t type = RTE_ETHER_TYPE_VLAN) {
    m->vlan_tci = static_cast<uint16_t>(prio << 13 | vid);
    rte_vlan_insert(&m);
    rte_pktmbuf_mtod(m, rte_ether_hdr*)->ether_type = rte_cpu_to_be_16(type);
    return m;
}
// Takes the first tag off a transmitted frame and returns its 16 bits
// (priority and VLAN), or -1 when the frame does not start with a tag of that type.
static int pop(rte_mbuf* m, uint16_t type = RTE_ETHER_TYPE_VLAN) {
    if (etype(m) != type) return -1;
    auto* d = rte_pktmbuf_mtod(m, uint8_t*);
    int tci = rte_be_to_cpu_16(ld16(d + 14));
    std::memmove(d + 4, d, 12);
    rte_pktmbuf_adj(m, 4);
    return tci;
}
// Checks that a transmitted frame carries exactly this tag (priority 0) and
// takes it off, so that the accessors written for plain frames apply.
static bool take_tag(rte_mbuf* m, uint16_t vid) { return pop(m) == vid; }
// The simulated NIC of nic_rx for a tagged frame: the hash covers the packet
// inside, the tag takes no part in it.
static unsigned nic_rx_tagged(Harness& h, Side side, rte_mbuf* m) {
    uint8_t* ip = iph(m);
    uint8_t t[12];
    std::memcpy(t, ip + IPH_SRC, 8);
    std::memcpy(t + 8, l4h(m), 4);
    uint32_t hash = toeplitz(h.sh.steer.key[side], 52, t, 12);
    m = tagged(m, h.sh.cfg.net(side, 0).tag.vid);
    m->hash.rss = hash;
    m->ol_flags |= RTE_MBUF_F_RX_RSS_HASH;
    unsigned q = h.sh.steer.queue_of(side, hash);
    h.in(q, m);
    return q;
}

static void test_vlan() {
    const uint16_t VL = 10, VW = 832;
    auto both = [](Config& c) { c.lan[0].tag.vid = 10; c.wan[0].tag.vid = 832; };
    {   // A tag on each side: NAT works as before, and every frame leaves with the tag of its port.
        Harness h(1, false, 1024, 65535, true, both);
        h.in(0, tagged(mk_udp(h, LAN, 0x25, A, 5000, R1, 53), VL));
        CHECK(h.out.size() == 1);
        if (h.out.size() != 1) return;
        rte_mbuf* o = h.out[0].m;
        CHECK(h.out[0].port == 1 && rte_pktmbuf_pkt_len(o) == 14 + 4 + 20 + 24);
        CHECK(take_tag(o, VW) && etype(o) == RTE_ETHER_TYPE_IPV4);
        CHECK(src(o) == WAN_IP && dst(o) == R1 && dport(o) == 53 && csums_ok(o));
        CHECK(same_mac(edst(o), MAC(0x99)));
        uint16_t pp = sport(o);
        h.clear();
        h.in(0, tagged(mk_udp(h, WAN, 0x99, R1, 53, WAN_IP, pp), VW, 5));  // the priority bits are not part of the VLAN
        CHECK(h.out.size() == 1);
        if (h.out.size() == 1) {
            o = h.out[0].m;
            CHECK(h.out[0].port == 0 && take_tag(o, VL) && dst(o) == A && dport(o) == 5000 && csums_ok(o));
            CHECK(same_mac(edst(o), MAC(0x25)));
        }
        h.clear();
        CHECK(h.total().wrong_vlan == 0);

        // Refused: no tag, or the tag of another VLAN, on either side.
        h.in(0, mk_udp(h, LAN, 0x25, A, 5001, R1, 53));
        h.in(0, tagged(mk_udp(h, LAN, 0x25, A, 5001, R1, 53), 11));
        h.in(0, tagged(mk_udp(h, LAN, 0x25, A, 5001, R1, 53), VW));
        h.in(0, mk_udp(h, WAN, 0x99, R1, 53, WAN_IP, pp));
        h.in(0, tagged(mk_udp(h, WAN, 0x99, R1, 53, WAN_IP, pp), VL));
        CHECK(h.out.empty() && h.total().wrong_vlan == 5 && h.mappings() == 1);
        // Two tags where one is expected.
        h.in(0, tagged(tagged(mk_udp(h, LAN, 0x25, A, 5001, R1, 53), 7), VL));
        h.in(0, tagged(tagged(mk_udp(h, LAN, 0x25, A, 5001, R1, 53), VL), 7, 0, 0x88a8));
        CHECK(h.out.empty() && h.total().wrong_vlan == 7 && h.total().not_ip == 0);
        // A frame cut inside the tag.
        rte_mbuf* cut = tagged(mk_udp(h, LAN, 0x25, A, 5001, R1, 53), VL);
        rte_pktmbuf_trim(cut, static_cast<uint16_t>(rte_pktmbuf_pkt_len(cut) - 16));
        h.in(0, cut);
        CHECK(h.out.empty() && h.total().wrong_vlan == 8);

        // ARP: a tagged request is answered with the tag; an untagged one is
        // neither answered nor learnt from.
        rte_be32_t C = IP4(192, 168, 10, 77), D = IP4(192, 168, 10, 78);
        rte_ether_addr mac;
        bool want;
        h.in(0, tagged(mk_arp(C, LAN_IP, 0x77), VL));
        CHECK(h.out.size() == 1 && h.out[0].port == 0 && take_tag(h.out[0].m, VL) && etype(h.out[0].m) == RTE_ETHER_TYPE_ARP);
        CHECK(h.sh.neigh.lookup(LAN, C, mac, h.now, want));
        h.clear();
        h.in(0, mk_arp(D, LAN_IP, 0x78));
        CHECK(h.out.empty() && !h.sh.neigh.lookup(LAN, D, mac, h.now, want));
        // The router's own requests carry the tag too.
        h.in(0, tagged(mk_udp(h, LAN, 0x25, A, 5000, IP4(203, 0, 113, 50), 53), VL));
        CHECK(h.out.size() == 1 && h.out[0].port == 1 && take_tag(h.out[0].m, VW) && etype(h.out[0].m) == RTE_ETHER_TYPE_ARP);
        h.clear();

        // Frames the router writes itself: echo reply, Time Exceeded.
        h.in(0, tagged(mk_echo(h, LAN, 0x25, A, LAN_IP, 8, 7), VL));
        CHECK(h.out.size() == 1 && h.out[0].port == 0 && take_tag(h.out[0].m, VL) && src(h.out[0].m) == LAN_IP &&
              l4h(h.out[0].m)[0] == 0 && csums_ok(h.out[0].m));
        h.clear();
        h.in(0, tagged(mk_echo(h, WAN, 0x99, R1, WAN_IP, 8, 7), VW));
        CHECK(h.out.size() == 1 && h.out[0].port == 1 && take_tag(h.out[0].m, VW) && dst(h.out[0].m) == R1);
        h.clear();
        h.in(0, tagged(mk_udp(h, LAN, 0x25, A, 5000, R1, 53, 1), VL));
        CHECK(h.out.size() == 1 && h.out[0].port == 0 && take_tag(h.out[0].m, VL) && l4h(h.out[0].m)[0] == 11 &&
              same_mac(edst(h.out[0].m), MAC(0x25)));
        h.clear();

        // A NIC that takes the tag off itself reports it beside the frame.
        auto nic_stripped = [&](uint16_t vid) {
            rte_mbuf* m = mk_udp(h, LAN, 0x25, A, 5000, R1, 53);
            m->vlan_tci = vid;
            m->ol_flags |= RTE_MBUF_F_RX_VLAN | RTE_MBUF_F_RX_VLAN_STRIPPED;
            return m;
        };
        h.in(0, nic_stripped(VL));
        CHECK(h.out.size() == 1 && h.out[0].port == 1 && take_tag(h.out[0].m, VW) && sport(h.out[0].m) == pp);
        h.clear();
        h.in(0, nic_stripped(11));
        CHECK(h.out.empty() && h.total().wrong_vlan == 10);

        // IPv6: forwarding, neighbour discovery and router advertisements.
        h.in(0, tagged(mk_udp6(h, LAN, 0x25, A6, 5000, R6a, 53), VL));
        CHECK(h.out.size() == 1 && h.out[0].port == 1 && take_tag(h.out[0].m, VW) && etype(h.out[0].m) == RTE_ETHER_TYPE_IPV6 &&
              src6(h.out[0].m) == A6 && csum6_ok(h.out[0].m));
        h.clear();
        h.in(0, tagged(mk_udp6(h, WAN, 0x99, R6a, 53, A6, 5000), VW));
        CHECK(h.out.size() == 1 && h.out[0].port == 0 && take_tag(h.out[0].m, VL) && dst6(h.out[0].m) == A6);
        h.clear();
        h.in(0, tagged(mk_ns(h, LAN, 0x77, IP6("fd00:10::77"), LAN6), VL));
        CHECK(h.out.size() == 1 && take_tag(h.out[0].m, VL) && l6h(h.out[0].m)[0] == I6_NA && csum6_ok(h.out[0].m));
        h.clear();
        h.in(0, mk_ns(h, LAN, 0x78, IP6("fd00:10::78"), LAN6));
        CHECK(h.out.empty() && !known6(h, LAN, IP6("fd00:10::78"), 0x78));
        h.w[0]->tick(h.now);
        h.w[0]->flush();
        CHECK(h.out.size() == 1 && h.out[0].port == 0 && take_tag(h.out[0].m, VL) && l6h(h.out[0].m)[0] == I6_RA);
        h.clear();

        // A frame without room in front for the tag is dropped, not sent bare.
        rte_mbuf* full = mk_udp(h, LAN, 0x25, A, 5000, R1, 53);
        rte_pktmbuf_prepend(full, rte_pktmbuf_headroom(full));
        CHECK(h.sh.tag(WAN, &full, 1) == 0);
    }
    {   // No VLAN configured: a tagged frame is refused, a priority tag (VLAN 0) is accepted.
        Harness h(1);
        h.in(0, tagged(mk_udp(h, LAN, 0x25, A, 5000, R1, 53), 5));
        CHECK(h.out.empty() && h.total().wrong_vlan == 1 && h.total().not_ip == 0);
        h.in(0, tagged(mk_udp(h, LAN, 0x25, A, 5000, R1, 53), 0, 6));
        CHECK(h.out.size() == 1 && etype(h.out[0].m) == RTE_ETHER_TYPE_IPV4 && src(h.out[0].m) == WAN_IP && csums_ok(h.out[0].m));
    }
    {   // A tag on the WAN side only, as an access provider asks for.
        Harness h(1, false, 1024, 65535, true, [](Config& c) { c.wan[0].tag.vid = 832; });
        h.in(0, mk_udp(h, LAN, 0x25, A, 5000, R1, 53));
        CHECK(h.out.size() == 1 && h.out[0].port == 1 && take_tag(h.out[0].m, VW));
        if (h.out.size() != 1) return;
        uint16_t pp = sport(h.out[0].m);
        h.clear();
        h.in(0, tagged(mk_udp(h, WAN, 0x99, R1, 53, WAN_IP, pp), VW));
        CHECK(h.out.size() == 1 && h.out[0].port == 0 && etype(h.out[0].m) == RTE_ETHER_TYPE_IPV4 && dst(h.out[0].m) == A);
        h.clear();
        h.in(0, tagged(mk_udp(h, LAN, 0x25, A, 5000, R1, 53), VW));
        CHECK(h.out.empty() && h.total().wrong_vlan == 1);
    }
    {   // Steering does not see the tag: with the simulated NIC, tagged flows
        // reach their owner directly, in both directions.
        Harness h(4, false, 1024, 65535, true, both);
        unsigned used[4] = {};
        for (unsigned host = 20; host < 40; host++) {
            rte_be32_t ip = IP4(192, 168, 10, host);
            h.sh.neigh.learn(LAN, ip, MAC(static_cast<uint8_t>(host)), h.now, true);
            for (uint16_t sp = 40000; sp < 40008; sp++) {
                bool tcp = sp & 1;
                unsigned q = nic_rx_tagged(h, LAN, tcp ? mk_tcp(h, LAN, static_cast<uint8_t>(host), ip, sp, R1, 443, TCP_SYN)
                                                       : mk_udp(h, LAN, static_cast<uint8_t>(host), ip, sp, R1, 443));
                CHECK(h.out.size() == 1 && take_tag(h.out[0].m, VW));
                if (h.out.size() != 1) return;
                uint16_t pp = sport(h.out[0].m);
                CHECK(h.sh.steer.pub[0][pp] == q);
                used[q]++;
                h.clear();
                CHECK(nic_rx_tagged(h, WAN, tcp ? mk_tcp(h, WAN, 0x99, R1, 443, WAN_IP, pp, TCP_SYN | TCP_ACK)
                                                : mk_udp(h, WAN, 0x99, R1, 443, WAN_IP, pp)) == q);
                CHECK(h.out.size() == 1 && take_tag(h.out[0].m, VL) && dst(h.out[0].m) == ip && dport(h.out[0].m) == sp);
                h.clear();
            }
        }
        CHECK(h.total().handoff == 0 && h.total().rss_mismatch == 0);
        for (unsigned q = 0; q < 4; q++) CHECK(used[q] > 10);
        // What does cross cores keeps working: a hairpinned packet comes back
        // on the LAN with the LAN tag, an echo reply finds its owner.
        h.in(0, tagged(mk_udp(h, LAN, 0x25, A, 5000, R1, 53), VL));
        CHECK(h.out.size() == 1);
        if (h.out.size() != 1) return;
        take_tag(h.out[0].m, VW);
        uint16_t pa = sport(h.out[0].m);
        h.clear();
        for (uint16_t sp = 6000; sp < 6008; sp++) {
            h.in(sp % 4, tagged(mk_udp(h, LAN, 0x26, B, sp, WAN_IP, pa), VL));
            // Address-and-port-dependent filtering refuses the hairpinned packet; with a session it passes.
            CHECK(h.out.empty());
        }
        CHECK(h.total().hairpin == 8 && h.total().handoff > 0);
        h.in(1, tagged(mk_echo(h, LAN, 0x25, A, R1, 8, 0x1234), VL));
        CHECK(h.out.size() == 1 && take_tag(h.out[0].m, VW));
        if (h.out.size() != 1) return;
        uint16_t pid = rte_be_to_cpu_16(ld16(l4h(h.out[0].m) + ICMP_ID));
        h.clear();
        for (unsigned q = 0; q < 4; q++) {
            h.in(q, tagged(mk_echo(h, WAN, 0x99, R1, WAN_IP, 0, pid), VW));
            CHECK(h.out.size() == 1 && h.out[0].port == 0 && take_tag(h.out[0].m, VL) && dst(h.out[0].m) == A);
            h.clear();
        }
    }
    {   // Hairpin with endpoint-independent filtering: delivered, with the LAN tag.
        Harness h(3, true, 1024, 65535, true, both);
        h.in(0, tagged(mk_udp(h, LAN, 0x25, A, 5000, R1, 53), VL));
        CHECK(h.out.size() == 1 && take_tag(h.out[0].m, VW));
        if (h.out.size() != 1) return;
        uint16_t pa = sport(h.out[0].m);
        h.clear();
        h.in(1, tagged(mk_udp(h, LAN, 0x26, B, 6000, WAN_IP, pa), VL));
        CHECK(h.out.size() == 1 && h.total().hairpin == 1);
        if (h.out.size() == 1)
            CHECK(h.out[0].port == 0 && take_tag(h.out[0].m, VL) && dst(h.out[0].m) == A && dport(h.out[0].m) == 5000 &&
                  src(h.out[0].m) == WAN_IP && csums_ok(h.out[0].m));
    }
    {   // Command line.
        auto parse = [](std::vector<const char*> extra, Config& c) {
            std::vector<const char*> a = {"t", "--lan-ip", "192.168.10.1/24", "--wan-ip", "203.0.113.2/24", "--wan-gw", "203.0.113.1"};
            a.insert(a.end(), extra.begin(), extra.end());
            return parse_args(static_cast<int>(a.size()), const_cast<char**>(a.data()), c);
        };
        Config c;
        CHECK(parse({}, c) && c.lan[0].tag.vid == 0 && c.wan[0].tag.vid == 0 && c.nlan == 1);
        Config d;
        CHECK(parse({"--lan-vlan", "10", "--wan-vlan", "832"}, d) && d.lan[0].tag.vid == 10 && d.wan[0].tag.vid == 832 &&
              d.wan[0].tag.outer == 0 && d.wan[0].tag.prio == 0 && d.outer_tpid == 0x88a8);
        for (const char* bad : {"0", "4095", "-1", "ten", "10x", "", "10:8", "10:", "10:1x", "0.10", "4095.10", "100.", ".10",
                                "100.0", "100.20.30", "12345"}) {
            Config e;
            CHECK(!parse({"--wan-vlan", bad}, e));
        }
        // Priority, stacked tags, the type of the outer tag.
        Config f;
        CHECK(parse({"--wan-vlan", "100.832:6", "--lan-vlan", "10:3", "--outer-tpid", "8100"}, f));
        CHECK(f.wan[0].tag.vid == 832 && f.wan[0].tag.outer == 100 && f.wan[0].tag.prio == 6 && f.wan[0].tag.bytes() == 8);
        CHECK(f.lan[0].tag.vid == 10 && f.lan[0].tag.outer == 0 && f.lan[0].tag.prio == 3 && f.outer_tpid == 0x8100);
        Config g;
        CHECK(!parse({"--outer-tpid", "9100"}, g));
        // Where the NIC is asked to remove the tag of received frames (Config::nic_strip).
        auto strip = [](const Config& c, Side s) {
            for (unsigned i = 0; i < c.nports; i++)
                if (c.ports[i].side == s) return c.nic_strip(i);
            return false;
        };
        auto strips = [&](std::vector<const char*> a, bool lan, bool wan) {
            Config c;
            return parse(a, c) && strip(c, LAN) == lan && strip(c, WAN) == wan;
        };
        CHECK(strips({}, false, false));                                   // no VLAN: nothing to remove
        CHECK(strips({"--wan-vlan", "832"}, false, true));                 // its frames leave untagged on the LAN
        CHECK(strips({"--lan-vlan", "10"}, true, false));
        CHECK(strips({"--wan-vlan", "832", "--lan-vlan", "10"}, false, false));  // they leave with a tag: no gain
        CHECK(strips({"--wan-vlan", "832", "--lan-net", "20=192.168.20.1/24"}, false, false));
        CHECK(strips({"--lan-vlan", "10", "--lan-net", "20=192.168.20.1/24"}, true, false));
        CHECK(strips({"--lan-vlan", "10", "--lan-net", "20=192.168.20.1/24", "--lan-routing", "on"}, false, false));
        CHECK(strips({"--wan-vlan", "832", "--lan-routing", "on", "--lan-net", "untagged=192.168.20.1/24 port=2"}, false, true));
        CHECK(strips({"--wan-vlan", "100.832"}, false, false));            // stacked tags: never
        CHECK(strips({"--wan-vlan", "100.832", "--vlan-strip", "on"}, false, false));
        CHECK(strips({"--wan-vlan", "100.832", "--lan-vlan", "10", "--vlan-strip", "on"}, true, false));
        CHECK(strips({"--wan-vlan", "832", "--lan-vlan", "10", "--vlan-strip", "on"}, true, true));
        CHECK(strips({"--wan-vlan", "832", "--vlan-strip", "on"}, false, true));  // a port without a VLAN: never
        CHECK(strips({"--wan-vlan", "832", "--vlan-strip", "off"}, false, false));
        CHECK(strips({"--wan-vlan", "832", "--vlan-strip", "auto"}, false, true));
        Config vs;
        CHECK(!parse({"--vlan-strip", "yes"}, vs));
        // More networks on the LAN port.
        Config n;
        CHECK(parse({"--lan-ip6", "fd00:10::1/64", "--wan-gw6", "fe80::1", "--lan-net", "20=192.168.20.1/24",
                     "--lan-net", "7.30:5=10.30.0.1/16,fd00:30::1/64", "--forward", "tcp:80:10.30.4.4",
                     "--dmz-host", "192.168.20.9"}, n));
        CHECK(n.nlan == 3 && n.lan[1].tag.vid == 20 && n.lan[1].ip == IP4(192, 168, 20, 1) && n.lan[1].plen6 == 0);
        CHECK(n.lan[2].tag.vid == 30 && n.lan[2].tag.outer == 7 && n.lan[2].tag.prio == 5 &&
              n.lan[2].mask == IP4(255, 255, 0, 0) && n.lan[2].ip6 == IP6("fd00:30::1") && n.lan[2].plen6 == 64);
        CHECK(n.lan_of(IP4(10, 30, 9, 9)) == 2 && n.lan_of(A) == 0 && n.lan_of(R1) == -1 && n.lan_of6(IP6("fd00:30::5")) == 2);
        CHECK(n.tagged(LAN) && !n.tagged(WAN));
        Config v6only;  // IPv6 on a second network only
        CHECK(parse({"--lan-net", "20=192.168.20.1/24,fd00:20::1/64", "--wan-gw6", "fe80::1"}, v6only) && v6only.v6);
        const std::vector<std::vector<const char*>> refused = {
            {"--lan-net", "192.168.20.1/24"},                                    // no VLAN
            {"--lan-net", "0=192.168.20.1/24"},                                  // a second untagged network
            {"--lan-net", "20=192.168.20.1"},                                    // no prefix length
            {"--lan-net", "20=192.168.20.1/24,fd00:20::1"},
            {"--lan-net", "20=192.168.10.129/25"},                               // inside the first LAN subnet
            {"--lan-net", "20=203.0.113.129/25"},                                // inside the WAN subnet
            {"--lan-net", "20=192.168.20.1/24", "--lan-net", "20=192.168.21.1/24"},      // one VLAN twice
            {"--lan-vlan", "20", "--lan-net", "20=192.168.20.1/24"},
            {"--lan-net", "20=192.168.20.1/24", "--lan-net", "21=192.168.20.129/25"},    // overlapping subnets
            {"--lan-ip6", "fd00:10::1/64", "--wan-gw6", "fe80::1", "--lan-net", "20=192.168.20.1/24,fd00:10::2/64"},
            {"--lan-net", "20=192.168.20.1/24", "--forward", "tcp:80:192.168.20.1"},     // the router's own address
            {"--lan-net", "20=192.168.20.1/24", "--dmz-host", "192.168.30.5"},           // on no LAN network
        };
        for (const auto& args : refused) {
            Config e;
            CHECK(!parse(args, e));
        }
        Config two;  // a single tag and a stacked pair with the same inner VLAN are different networks
        CHECK(parse({"--lan-net", "20=192.168.20.1/24", "--lan-net", "5.20=192.168.21.1/24"}, two) && two.nlan == 3);
        Config many;
        std::vector<std::string> nets;
        std::vector<const char*> args;
        for (unsigned i = 0; i < MAX_LAN; i++) nets.push_back(std::to_string(100 + i) + "=10." + std::to_string(i) + ".0.1/24");
        for (unsigned i = 0; i < MAX_LAN; i++) { args.push_back("--lan-net"); args.push_back(nets[i].c_str()); }
        CHECK(!parse(args, many));  // one more than fits beside the network of --lan-ip
        args.resize(args.size() - 2);
        Config fits;
        CHECK(parse(args, fits) && fits.nlan == MAX_LAN);
    }
}

// A configuration file: the same settings as the command line, read in order.
static void test_config_file() {
    // Writes a temporary file and returns its path.
    std::vector<std::string> made;
    auto file = [&made](const std::string& text) {
        char path[] = "/tmp/nr-conf-XXXXXX";
        int fd = mkstemp(path);
        CHECK(fd >= 0 && write(fd, text.data(), text.size()) == static_cast<ssize_t>(text.size()));
        if (fd >= 0) close(fd);
        made.push_back(path);
        return made.back();
    };
    auto parse = [](std::vector<const char*> a, Config& c) {
        a.insert(a.begin(), "t");
        return parse_args(static_cast<int>(a.size()), const_cast<char**>(a.data()), c);
    };
    const std::string base = "lan-ip 192.168.10.1/24\nwan-ip 203.0.113.2/24\nwan-gw 203.0.113.1\n";

    {   // Everything from the file: comments, blank lines, tabs, a CR at the end of a line, repeated settings.
        std::string f = file("# a router\n\n  \t\n" + base +
                             "eal -l 0-5 --no-huge\n"
                             "\tworkers\t3   # after a tab\n"
                             "wan-vlan 100.832:6\r\n"
                             "lan-net 20=192.168.20.1/24,fd00:20::1/64\n"
                             "lan-net 30:5=192.168.30.1/24\n"
                             "wan-gw6 fe80::1\n"
                             "forward tcp:8080:192.168.10.5:80\n"
                             "forward both:5000-5010:192.168.20.7\n"
                             "dmz-host 192.168.10.9\n"
                             "fw out deny tcp to any port 25   # no mail\n"
                             "fw in allow tcp from 198.51.100.0/24 to any port 22\n"
                             "filtering eif\nshape-up 1.5\nshape-down 900\nudp-timeout 30\nmax-sessions 4096\nra off\n"
                             "udp-unanswered-timeout 15\nudp-dns-timeout 5\n"
                             "#fw in deny\n");
        Config c;
        CHECK(parse({"--config", f.c_str()}, c));
        CHECK(c.lan[0].ip == IP4(192, 168, 10, 1) && c.wan[0].ip == IP4(203, 0, 113, 2) && c.wan[0].gw == IP4(203, 0, 113, 1));
        CHECK(c.workers == 3 && c.wan[0].tag.vid == 832 && c.wan[0].tag.outer == 100 && c.wan[0].tag.prio == 6);
        CHECK(c.nlan == 3 && c.lan[1].tag.vid == 20 && c.lan[1].plen6 == 64 && c.lan[2].tag.prio == 5 && c.v6);
        CHECK(c.snat.fwd.size() == 3 && c.snat.dmz == IP4(192, 168, 10, 9) && c.fw.count() == 2);
        CHECK(c.eif && c.wan[0].shape_bps[WAN] == 1500000 && c.wan[0].shape_bps[LAN] == 900000000 && c.udp_timeout_s == 30 &&
              c.max_sessions == 4096 && !c.ra);
        CHECK(c.udp_unanswered_timeout_s == 15 && c.udp_dns_timeout_s == 5);
        Config d, o;  // left out: the defaults; as options
        const std::string b = file(base);
        CHECK(parse({"--config", b.c_str()}, d) && d.udp_timeout_s == 120 && d.udp_unanswered_timeout_s == 30 &&
              d.udp_dns_timeout_s == 10);
        CHECK(parse({"--config", b.c_str(), "--udp-unanswered-timeout", "120", "--udp-dns-timeout", "60"}, o) &&
              o.udp_unanswered_timeout_s == 120 && o.udp_dns_timeout_s == 60 && o.udp_timeout_s == 120);
        CHECK(!parse({"--config", b.c_str(), "--udp-dns-timeout", "10s"}, o) &&
              !parse({"--config", b.c_str(), "--udp-unanswered-timeout", ""}, o));
    }
    {   // Read in order: an option after the file overrides it, one before it does not; repeated ones add up.
        std::string f = file(base + "udp-timeout 30\nfw out deny udp\n");
        Config after, before, twice;
        CHECK(parse({"--config", f.c_str(), "--udp-timeout", "40", "--fw", "in deny tcp"}, after) &&
              after.udp_timeout_s == 40 && after.fw.count() == 2);
        CHECK(parse({"--udp-timeout", "40", "--config", f.c_str()}, before) && before.udp_timeout_s == 30);
        std::string g = file("udp-timeout 50\nicmp-timeout 5\n");
        CHECK(parse({"--config", f.c_str(), "--config", g.c_str()}, twice) && twice.udp_timeout_s == 50 &&
              twice.icmp_timeout_s == 5 && twice.fw.count() == 1);
        Config part;  // the file and the command line complete each other; what is missing is still required
        std::string h = file("lan-ip 192.168.10.1/24\n");
        CHECK(!parse({"--config", h.c_str()}, part));
        Config whole;
        CHECK(parse({"--config", h.c_str(), "--wan-ip", "203.0.113.2/24", "--wan-gw", "203.0.113.1"}, whole));
    }
    // Refused, each with the line named on stderr.
    for (const char* bad : {"lan-ipp 10.0.0.1/24\n",      // unknown name
                            "--udp-timeout 30\n",          // the dashes belong to the command line
                            "udp-timeout\n",               // no value
                            "udp-timeout = 30\n",
                            "udp-timeout 30s\n",
                            "udp-timeout 30 40\n",
                            "wan-vlan 4095\n",
                            "fw out bogus\n",
                            "shape-up fast\n",
                            "config /dev/null\n",          // a file does not name another file
                            "help\n",
                            "dmz-host 192.168.99.9\n"}) {  // checked against the whole configuration
        std::string f = file(base + bad);
        Config c;
        CHECK(!parse({"--config", f.c_str()}, c));
    }
    {
        Config c, d, e, g;
        CHECK(!parse({"--config", "/nonexistent/natrouter.conf"}, c));
        CHECK(!parse({"--config", "/tmp"}, d));  // a directory
        // The command line is as strict as the file.
        std::string f = file(base);
        CHECK(!parse({"--config", f.c_str(), "--max-sessions", "4k"}, e));
        CHECK(!parse({"--config", f.c_str(), "stray"}, g));
    }
    {   // The EAL options of a file, taken from the whole command line before the EAL starts.
        std::string f = file(base + "eal -l 2-6  --no-huge\t-m 240\nworkers 4\neal -a 0000:04:00.0 # LAN\neal\n");
        std::string g = file("eal --in-memory\n");
        auto eal = [](std::vector<const char*> a, std::vector<std::string>& out) {
            a.insert(a.begin(), "t");
            return eal_args_from_config(static_cast<int>(a.size()), const_cast<char**>(a.data()), out);
        };
        std::vector<std::string> out;
        CHECK(eal({"--log-level", "5", "--", "--udp-timeout", "40", "--config", f.c_str(), "--config", g.c_str()}, out));
        CHECK(out == std::vector<std::string>({"-l", "2-6", "--no-huge", "-m", "240", "-a", "0000:04:00.0", "--in-memory"}));
        out.clear();
        std::string eq = "--config=" + f;
        CHECK(eal({"--", "--conf", g.c_str(), eq.c_str(), "--no-such-option"}, out) && out.size() == 8 && out[0] == "--in-memory");
        out.clear();
        CHECK(eal({"--config", f.c_str()}, out) && out.empty());  // before "--" it is the EAL's business
        CHECK(eal({}, out) && eal({"--"}, out) && out.empty());
        CHECK(!eal({"--", "--config", "/nonexistent/natrouter.conf"}, out));
        // The rest of such a file is still read by parse_args, which skips the eal lines.
        Config c;
        CHECK(parse({"--config", f.c_str()}, c) && c.workers == 4);
    }
    {   // The example file of the repository stays valid.
        Config c;
        CHECK(parse({"--config", NR_EXAMPLE_CONF}, c));
        CHECK(c.ports[LAN].id == 0 && c.ports[WAN].id == 1 && c.workers == 4 && c.snat.fwd.size() == 3 && c.fw.count() == 3 &&
              c.wan[0].shape_bps[WAN] == 90000000);
        std::vector<std::string> out;
        const char* a[] = {"t", "--", "--config", NR_EXAMPLE_CONF};
        CHECK(eal_args_from_config(4, const_cast<char**>(a), out) && out.size() == 6 && out[1] == "0-5");
    }
    for (const std::string& p : made) unlink(p.c_str());
}

// Priority bits, stacked tags, several networks on the LAN port.
static void test_vlan_more() {
    {   // Priority: written in every sent frame of that network, ignored on reception.
        Harness h(1, false, 1024, 65535, true, [](Config& c) {
            c.lan[0].tag.vid = 10; c.lan[0].tag.prio = 2;
            c.wan[0].tag.vid = 832; c.wan[0].tag.prio = 6;
        });
        h.in(0, tagged(mk_udp(h, LAN, 0x25, A, 5000, R1, 53), 10));
        CHECK(h.out.size() == 1 && h.out[0].port == 1 && pop(h.out[0].m) == (6 << 13 | 832) && src(h.out[0].m) == WAN_IP);
        if (h.out.size() != 1) return;
        uint16_t pp = sport(h.out[0].m);
        h.clear();
        h.in(0, tagged(mk_udp(h, WAN, 0x99, R1, 53, WAN_IP, pp), 832, 1));
        CHECK(h.out.size() == 1 && h.out[0].port == 0 && pop(h.out[0].m) == (2 << 13 | 10) && dst(h.out[0].m) == A);
        h.clear();
        h.in(0, tagged(mk_arp(IP4(192, 168, 10, 77), LAN_IP, 0x77), 10, 7));
        CHECK(h.out.size() == 1 && pop(h.out[0].m) == (2 << 13 | 10) && etype(h.out[0].m) == RTE_ETHER_TYPE_ARP);
        h.clear();
        h.in(0, tagged(mk_udp(h, LAN, 0x25, A, 5000, IP4(203, 0, 113, 50), 53), 10));  // the router's own ARP request
        CHECK(h.out.size() == 1 && h.out[0].port == 1 && pop(h.out[0].m) == (6 << 13 | 832) && etype(h.out[0].m) == RTE_ETHER_TYPE_ARP);
        CHECK(h.total().wrong_vlan == 0);
    }
    for (uint16_t tpid : {0x88a8, 0x8100}) {  // Stacked tags on the WAN: outer VLAN 100, inner VLAN 832.
        static uint16_t s_tpid;
        s_tpid = tpid;
        Harness h(1, false, 1024, 65535, true, [](Config& c) {
            c.wan[0].tag.vid = 832; c.wan[0].tag.outer = 100; c.wan[0].tag.prio = 3;
            c.outer_tpid = s_tpid;
        });
        const uint16_t other = tpid == 0x88a8 ? 0x8100 : 0x88a8;
        h.in(0, mk_udp(h, LAN, 0x25, A, 5000, R1, 53));
        CHECK(h.out.size() == 1);
        if (h.out.size() != 1) return;
        rte_mbuf* o = h.out[0].m;
        CHECK(h.out[0].port == 1 && rte_pktmbuf_pkt_len(o) == 14 + 8 + 20 + 24);
        CHECK(pop(o, tpid) == (3 << 13 | 100) && pop(o) == (3 << 13 | 832) && etype(o) == RTE_ETHER_TYPE_IPV4);
        CHECK(src(o) == WAN_IP && dst(o) == R1 && csums_ok(o) && same_mac(edst(o), MAC(0x99)));
        uint16_t pp = sport(o);
        h.clear();
        auto reply = [&] { return mk_udp(h, WAN, 0x99, R1, 53, WAN_IP, pp); };
        h.in(0, tagged(tagged(reply(), 832), 100, 0, tpid));
        CHECK(h.out.size() == 1 && h.out[0].port == 0 && etype(h.out[0].m) == RTE_ETHER_TYPE_IPV4 && dst(h.out[0].m) == A &&
              dport(h.out[0].m) == 5000 && csums_ok(h.out[0].m));
        h.clear();
        // The NIC took the outer tag off and reports it beside the frame.
        rte_mbuf* m = tagged(reply(), 832);
        m->vlan_tci = 100;
        m->ol_flags |= RTE_MBUF_F_RX_VLAN | RTE_MBUF_F_RX_VLAN_STRIPPED;
        h.in(0, m);
        CHECK(h.out.size() == 1 && dst(h.out[0].m) == A);
        h.clear();
        // Refused: one tag only (either of the two), no tag, the two VLANs in
        // the wrong order, another outer or inner VLAN, three tags.
        h.in(0, tagged(reply(), 832));
        h.in(0, tagged(reply(), 100, 0, tpid));
        h.in(0, reply());
        h.in(0, tagged(tagged(reply(), 100), 832, 0, tpid));
        h.in(0, tagged(tagged(reply(), 832), 101, 0, tpid));
        h.in(0, tagged(tagged(reply(), 833), 100, 0, tpid));
        CHECK(h.out.empty() && h.total().wrong_vlan == 6);
        h.in(0, tagged(tagged(tagged(reply(), 5), 832), 100, 0, tpid));
        CHECK(h.out.empty() && h.total().not_ip == 1);
        // The outer tag must have the configured type. With 0x88a8 configured,
        // 0x8100 outside is refused; with 0x8100 configured, a 0x88a8 tag is
        // not a tag at all and the frame is not IP.
        h.in(0, tagged(tagged(reply(), 832), 100, 0, other));
        if (tpid == 0x88a8) CHECK(h.out.empty() && h.total().wrong_vlan == 7);
        else CHECK(h.out.empty() && h.total().wrong_vlan == 7 && h.total().not_ip == 1);
        // The router's own frames carry both tags too.
        h.in(0, tagged(tagged(mk_echo(h, WAN, 0x99, R1, WAN_IP, 8, 7), 832), 100, 0, tpid));
        CHECK(h.out.size() == 1 && h.out[0].port == 1 && pop(h.out[0].m, tpid) == (3 << 13 | 100) &&
              pop(h.out[0].m) == (3 << 13 | 832) && dst(h.out[0].m) == R1 && l4h(h.out[0].m)[0] == 0);
        h.clear();
        // IPv6 the same way.
        h.in(0, mk_udp6(h, LAN, 0x25, A6, 5000, R6a, 53));
        CHECK(h.out.size() == 1 && pop(h.out[0].m, tpid) == (3 << 13 | 100) && pop(h.out[0].m) == (3 << 13 | 832) &&
              etype(h.out[0].m) == RTE_ETHER_TYPE_IPV6 && src6(h.out[0].m) == A6);
        h.clear();
        h.in(0, tagged(tagged(mk_udp6(h, WAN, 0x99, R6a, 53, A6, 5000), 832), 100, 0, tpid));
        CHECK(h.out.size() == 1 && h.out[0].port == 0 && etype(h.out[0].m) == RTE_ETHER_TYPE_IPV6 && dst6(h.out[0].m) == A6);
    }

    // Three networks on the LAN port: untagged 192.168.10.0/24 (hosts A, B),
    // VLAN 20 with 192.168.20.0/24 and fd00:20::/64 (host C), and the stacked
    // pair 7.30 with 10.30.0.0/16 and no IPv6 (host D).
    static const rte_be32_t LAN2 = IP4(192, 168, 20, 1), C = IP4(192, 168, 20, 25), LAN3 = IP4(10, 30, 0, 1), D = IP4(10, 30, 4, 4);
    static const In6 LAN2_6 = IP6("fd00:20::1"), C6 = IP6("fd00:20::25");
    auto three = [](Config& c) {
        c.nlan = 3;
        c.lan[1].tag.vid = 20; c.lan[1].tag.prio = 4;
        c.lan[1].ip = LAN2; c.lan[1].mask = IP4(255, 255, 255, 0);
        c.lan[1].ip6 = LAN2_6; c.lan[1].plen6 = 64;
        c.lan[2].tag.vid = 30; c.lan[2].tag.outer = 7;
        c.lan[2].ip = LAN3; c.lan[2].mask = IP4(255, 255, 0, 0);
    };
    auto learn = [](Harness& h) {
        h.sh.neigh.learn(LAN, C, MAC(0x35), h.now, true);
        h.sh.neigh.learn(LAN, D, MAC(0x44), h.now, true);
        h.sh.neigh6.learn(LAN, C6, MAC(0x35), h.now, true);
    };
    // The frame as it leaves the LAN port for each network; false when the tags are not that network's.
    auto on_net = [](rte_mbuf* m, unsigned net) {
        if (net == 0) return etype(m) != RTE_ETHER_TYPE_VLAN && etype(m) != 0x88a8;
        if (net == 1) return pop(m) == (4 << 13 | 20);
        return pop(m, 0x88a8) == 7 && pop(m) == 30;
    };
    auto from_net = [](rte_mbuf* m, unsigned net) {
        if (net == 1) return tagged(m, 20);
        if (net == 2) return tagged(tagged(m, 30), 7, 0, 0x88a8);
        return m;
    };
    {
        Harness h(1, true, 1024, 65535, true, three);
        learn(h);
        struct HostOn { rte_be32_t ip; uint8_t mac; unsigned net; } hosts[] = {{A, 0x25, 0}, {C, 0x35, 1}, {D, 0x44, 2}};
        uint16_t pub[3] = {};
        for (const HostOn& x : hosts) {
            // Out through NAT from each network, and the answer back on the VLAN of that host.
            h.in(0, from_net(mk_udp(h, LAN, x.mac, x.ip, 5000, R1, 53), x.net));
            CHECK(h.out.size() == 1 && h.out[0].port == 1 && etype(h.out[0].m) == RTE_ETHER_TYPE_IPV4 && src(h.out[0].m) == WAN_IP);
            if (h.out.size() != 1) return;
            pub[x.net] = sport(h.out[0].m);
            h.clear();
            h.in(0, mk_udp(h, WAN, 0x99, R1, 53, WAN_IP, pub[x.net]));
            CHECK(h.out.size() == 1 && h.out[0].port == 0 && on_net(h.out[0].m, x.net) && dst(h.out[0].m) == x.ip &&
                  dport(h.out[0].m) == 5000 && csums_ok(h.out[0].m) && same_mac(edst(h.out[0].m), MAC(x.mac)));
            h.clear();
        }
        CHECK(pub[0] != pub[1] && pub[1] != pub[2] && h.mappings() == 3);

        // A source address is only accepted on the VLAN of its own subnet.
        for (const HostOn& x : hosts)
            for (unsigned net = 0; net < 3; net++) {
                if (net == x.net) continue;
                h.in(0, from_net(mk_udp(h, LAN, x.mac, x.ip, 5001, R1, 53), net));
            }
        CHECK(h.out.empty() && h.total().spoof == 6 && h.mappings() == 3);
        // The networks are not routed to each other.
        h.in(0, mk_udp(h, LAN, 0x25, A, 5001, C, 53));
        h.in(0, from_net(mk_udp(h, LAN, 0x35, C, 5001, A, 53), 1));
        h.in(0, from_net(mk_udp(h, LAN, 0x44, D, 5001, C, 53), 2));
        CHECK(h.out.empty() && h.total().not_for_us == 3);
        // But the public address is reachable from all of them: host D reaches
        // the mapping of host A, and the packet arrives on A's network.
        h.in(0, from_net(mk_udp(h, LAN, 0x44, D, 6000, WAN_IP, pub[0]), 2));
        CHECK(h.out.size() == 1 && h.total().hairpin == 1 && h.out[0].port == 0 && on_net(h.out[0].m, 0) &&
              dst(h.out[0].m) == A && dport(h.out[0].m) == 5000 && src(h.out[0].m) == WAN_IP);
        h.clear();

        // ARP: each address is answered on its own VLAN only, and the answer goes back there.
        const rte_be32_t router[3] = {LAN_IP, LAN2, LAN3};
        const rte_be32_t asker[3] = {IP4(192, 168, 10, 77), IP4(192, 168, 20, 77), IP4(10, 30, 0, 77)};
        for (unsigned net = 0; net < 3; net++)
            for (unsigned want = 0; want < 3; want++) {
                h.in(0, from_net(mk_arp(asker[net], router[want], 0x77), net));
                if (want != net) { CHECK(h.out.empty()); continue; }
                CHECK(h.out.size() == 1 && h.out[0].port == 0 && on_net(h.out[0].m, net) && etype(h.out[0].m) == RTE_ETHER_TYPE_ARP);
                if (h.out.size() == 1) {
                    auto* arp = reinterpret_cast<rte_arp_hdr*>(rte_pktmbuf_mtod(h.out[0].m, rte_ether_hdr*) + 1);
                    CHECK(arp->arp_opcode == RTE_BE16(RTE_ARP_OP_REPLY) && ld32(&arp->arp_data.arp_sip) == router[net]);
                }
                h.clear();
            }
        rte_ether_addr mac;
        bool want_req;
        for (rte_be32_t a : asker) CHECK(h.sh.neigh.lookup(LAN, a, mac, h.now, want_req));
        // A sender whose address belongs to another network of the port is
        // answered like any sender outside the subnet, but not learnt.
        h.in(0, from_net(mk_arp(IP4(192, 168, 10, 99), LAN2, 0x79), 1));
        CHECK(h.out.size() == 1 && on_net(h.out[0].m, 1) && !h.sh.neigh.lookup(LAN, IP4(192, 168, 10, 99), mac, h.now, want_req));
        h.clear();
        // The router asks for an unknown host on the VLAN of that host, with its address there as source.
        const rte_be32_t unknown[3] = {IP4(192, 168, 10, 200), IP4(192, 168, 20, 200), IP4(10, 30, 200, 200)};
        for (unsigned net = 0; net < 3; net++) {
            h.sh.cfg.snat.dmz = unknown[net];  // the DMZ host gets what nothing else claims
            h.in(0, mk_udp(h, WAN, 0x99, R1, 53, WAN_IP, 7777));
            CHECK(h.out.size() == 1 && h.out[0].port == 0 && on_net(h.out[0].m, net) && etype(h.out[0].m) == RTE_ETHER_TYPE_ARP);
            if (h.out.size() == 1) {
                auto* arp = reinterpret_cast<rte_arp_hdr*>(rte_pktmbuf_mtod(h.out[0].m, rte_ether_hdr*) + 1);
                CHECK(arp->arp_opcode == RTE_BE16(RTE_ARP_OP_REQUEST) && ld32(&arp->arp_data.arp_sip) == router[net] &&
                      ld32(&arp->arp_data.arp_tip) == unknown[net]);
            }
            h.clear();
            // The packet waited: once the host has made itself known (here by
            // asking for the router), it is sent on the VLAN of that host.
            h.in(0, from_net(mk_arp(unknown[net], router[net], static_cast<uint8_t>(0xc0 + net)), net));
            CHECK(h.out.size() == 2 && h.total().neigh_miss == 0);
            if (h.out.size() == 2)
                CHECK(h.out[1].port == 0 && on_net(h.out[1].m, net) && etype(h.out[1].m) == RTE_ETHER_TYPE_IPV4 &&
                      dst(h.out[1].m) == unknown[net] && dport(h.out[1].m) == 7777 &&
                      same_mac(edst(h.out[1].m), MAC(static_cast<uint8_t>(0xc0 + net))) && csums_ok(h.out[1].m));
            h.clear();
        }
        h.sh.cfg.snat.dmz = 0;

        // The router's own answers: a ping to its address on that network, a
        // ping to its address on another one (answered where it was asked),
        // and Time Exceeded, sent from its address on the sender's network.
        for (const HostOn& x : hosts) {
            for (rte_be32_t target : router) {
                h.in(0, from_net(mk_echo(h, LAN, x.mac, x.ip, target, 8, 7), x.net));
                CHECK(h.out.size() == 1 && h.out[0].port == 0 && on_net(h.out[0].m, x.net) && src(h.out[0].m) == target &&
                      dst(h.out[0].m) == x.ip && l4h(h.out[0].m)[0] == 0 && csums_ok(h.out[0].m));
                h.clear();
            }
            h.in(0, from_net(mk_udp(h, LAN, x.mac, x.ip, 5000, R1, 53, 1), x.net));
            CHECK(h.out.size() == 1 && h.out[0].port == 0 && on_net(h.out[0].m, x.net) && src(h.out[0].m) == router[x.net] &&
                  dst(h.out[0].m) == x.ip && l4h(h.out[0].m)[0] == 11 && csums_ok(h.out[0].m));
            h.clear();
        }

        // IPv6. Each network with a prefix gets its own advertisement, on its VLAN.
        h.w[0]->tick(h.now);
        h.w[0]->flush();
        CHECK(h.out.size() == 2 && h.total().ra_tx == 2);
        if (h.out.size() == 2) {
            CHECK(on_net(h.out[0].m, 0) && l6h(h.out[0].m)[0] == I6_RA && nd_opt(h.out[0].m, 16, 3) &&
                  std::memcmp(nd_opt(h.out[0].m, 16, 3) + 14, IP6("fd00:10::").b, 16) == 0 && csum6_ok(h.out[0].m));
            CHECK(on_net(h.out[1].m, 1) && l6h(h.out[1].m)[0] == I6_RA && nd_opt(h.out[1].m, 16, 3) &&
                  std::memcmp(nd_opt(h.out[1].m, 16, 3) + 14, IP6("fd00:20::").b, 16) == 0 && csum6_ok(h.out[1].m));
        }
        h.clear();
        // A router solicitation is answered on its own network; one from the network without a prefix is not.
        h.advance(2000);
        h.in(0, from_net(mk_rs(h, LAN, 0x35), 1));
        CHECK(h.out.size() == 1 && on_net(h.out[0].m, 1) && l6h(h.out[0].m)[0] == I6_RA &&
              std::memcmp(nd_opt(h.out[0].m, 16, 3) + 14, IP6("fd00:20::").b, 16) == 0);
        h.clear();
        h.in(0, from_net(mk_rs(h, LAN, 0x44), 2));
        CHECK(h.out.empty());
        // Neighbour solicitations: the address of a network is defended on that network only.
        h.in(0, from_net(mk_ns(h, LAN, 0x35, C6, LAN2_6), 1));
        CHECK(h.out.size() == 1 && on_net(h.out[0].m, 1) && l6h(h.out[0].m)[0] == I6_NA && src6(h.out[0].m) == LAN2_6 &&
              csum6_ok(h.out[0].m));
        h.clear();
        h.in(0, from_net(mk_ns(h, LAN, 0x35, C6, LAN6), 1));
        h.in(0, mk_ns(h, LAN, 0x25, A6, LAN2_6));
        CHECK(h.out.empty());
        // Forwarding: out from VLAN 20, the answer back on VLAN 20.
        h.in(0, from_net(mk_udp6(h, LAN, 0x35, C6, 5000, R6a, 53), 1));
        CHECK(h.out.size() == 1 && h.out[0].port == 1 && etype(h.out[0].m) == RTE_ETHER_TYPE_IPV6 && src6(h.out[0].m) == C6);
        h.clear();
        h.in(0, mk_udp6(h, WAN, 0x99, R6a, 53, C6, 5000));
        CHECK(h.out.size() == 1 && h.out[0].port == 0 && on_net(h.out[0].m, 1) && dst6(h.out[0].m) == C6 &&
              same_mac(edst(h.out[0].m), MAC(0x35)));
        h.clear();
        // An IPv6 source on the wrong VLAN, and one LAN network to another: dropped.
        unsigned spoof = h.total().spoof, nfu = h.total().not_for_us;
        h.in(0, mk_udp6(h, LAN, 0x35, C6, 5001, R6a, 53));
        h.in(0, from_net(mk_udp6(h, LAN, 0x25, A6, 5001, R6a, 53), 1));
        h.in(0, from_net(mk_udp6(h, LAN, 0x44, IP6("fd00:30::4"), 5001, R6a, 53), 2));  // that network has no prefix
        CHECK(h.out.empty() && h.total().spoof == spoof + 3);
        h.in(0, from_net(mk_udp6(h, LAN, 0x35, C6, 5001, A6, 53), 1));
        h.in(0, mk_udp6(h, LAN, 0x25, A6, 5001, C6, 53));
        CHECK(h.out.empty() && h.total().not_for_us == nfu + 2);
        // A ping to the router's address on VLAN 20.
        h.in(0, from_net(mk_echo6(h, LAN, 0x35, C6, LAN2_6, I6_ECHO_REQ, 9), 1));
        CHECK(h.out.size() == 1 && on_net(h.out[0].m, 1) && l6h(h.out[0].m)[0] == I6_ECHO_REP && src6(h.out[0].m) == LAN2_6);
        h.clear();
        // Hop limit 1 from VLAN 20: Time Exceeded from the router's address on that network.
        h.in(0, from_net(mk_udp6(h, LAN, 0x35, C6, 5000, R6a, 53, 1), 1));
        CHECK(h.out.size() == 1 && on_net(h.out[0].m, 1) && l6h(h.out[0].m)[0] == I6_TIME_EXCEEDED &&
              src6(h.out[0].m) == LAN2_6 && dst6(h.out[0].m) == C6 && csum6_ok(h.out[0].m));
    }
    {   // An unknown IPv6 neighbour on VLAN 20 is solicited there (firewall off, so that the packet gets that far).
        Harness h(1, false, 1024, 65535, false, three);
        h.in(0, mk_udp6(h, WAN, 0x99, R6a, 53, IP6("fd00:20::99"), 5000));
        CHECK(h.out.size() == 1 && h.out[0].port == 0 && on_net(h.out[0].m, 1) && l6h(h.out[0].m)[0] == I6_NS &&
              ld6(l6h(h.out[0].m) + 8) == IP6("fd00:20::99") && h.total().ns_tx == 1);
    }
    {   // A forward to a host of another network, and the DMZ host on a third one.
        Harness h(1, false, 1024, 65535, true, [](Config& c) {
            c.nlan = 3;
            c.lan[1].tag.vid = 20; c.lan[1].tag.prio = 4;
            c.lan[1].ip = LAN2; c.lan[1].mask = IP4(255, 255, 255, 0);
            c.lan[2].tag.vid = 30; c.lan[2].tag.outer = 7;
            c.lan[2].ip = LAN3; c.lan[2].mask = IP4(255, 255, 0, 0);
            std::string err;
            parse_forward("tcp:8080:192.168.20.25:80", c.snat, err);
            c.snat.dmz = D;
        });
        learn(h);
        h.in(0, mk_tcp(h, WAN, 0x99, R1, 40000, WAN_IP, 8080, TCP_SYN));
        CHECK(h.out.size() == 1 && h.out[0].port == 0 && on_net(h.out[0].m, 1) && dst(h.out[0].m) == C && dport(h.out[0].m) == 80);
        h.clear();
        h.in(0, from_net(mk_tcp(h, LAN, 0x35, C, 80, R1, 40000, TCP_SYN | TCP_ACK), 1));
        CHECK(h.out.size() == 1 && h.out[0].port == 1 && sport(h.out[0].m) == 8080 && src(h.out[0].m) == WAN_IP);
        h.clear();
        h.in(0, mk_udp(h, WAN, 0x99, R1, 53, WAN_IP, 9999));
        CHECK(h.out.size() == 1 && h.out[0].port == 0 && on_net(h.out[0].m, 2) && dst(h.out[0].m) == D && dport(h.out[0].m) == 9999);
    }
    {   // Four workers: a packet handed to its owner keeps the network it came
        // in on, and with the simulated NIC nothing is handed over at all.
        Harness h(4, false, 1024, 65535, true, three);
        learn(h);
        for (uint16_t sp = 5000; sp < 5032; sp++) {
            unsigned owner = h.sh.steer.inside(C, rte_cpu_to_be_16(sp));
            h.in((owner + 1) % 4, from_net(mk_udp(h, LAN, 0x35, C, sp, R1, 53), 1));  // not on its owner's queue
            CHECK(h.out.size() == 1 && h.out[0].port == 1);
            if (h.out.size() != 1) return;
            uint16_t pp = sport(h.out[0].m);
            CHECK(h.sh.steer.pub[0][pp] == owner);
            h.clear();
            h.in((owner + 2) % 4, mk_udp(h, WAN, 0x99, R1, 53, WAN_IP, pp));
            CHECK(h.out.size() == 1 && h.out[0].port == 0 && on_net(h.out[0].m, 1) && dst(h.out[0].m) == C && dport(h.out[0].m) == sp);
            h.clear();
            // TTL 1 seen by the owner after a hand-off: the error still goes back on VLAN 20.
            h.in((owner + 1) % 4, from_net(mk_udp(h, LAN, 0x35, C, sp, R1, 53, 1), 1));
            CHECK(h.out.size() == 1 && on_net(h.out[0].m, 1) && l4h(h.out[0].m)[0] == 11 && src(h.out[0].m) == LAN2);
            h.clear();
            // A spoofed source is refused before any hand-off.
            h.in((owner + 1) % 4, mk_udp(h, LAN, 0x35, C, sp, R1, 53));
            CHECK(h.out.empty());
        }
        CHECK(h.total().spoof == 32 && h.total().handoff >= 96);
        unsigned before = h.total().handoff;
        for (unsigned host = 30; host < 50; host++) {
            rte_be32_t ip = IP4(10, 30, 7, host);
            h.sh.neigh.learn(LAN, ip, MAC(static_cast<uint8_t>(host)), h.now, true);
            for (uint16_t sp = 40000; sp < 40008; sp++) {
                rte_mbuf* m = mk_udp(h, LAN, static_cast<uint8_t>(host), ip, sp, R1, 443);
                uint8_t t[12];
                std::memcpy(t, iph(m) + IPH_SRC, 8);
                std::memcpy(t + 8, l4h(m), 4);
                m = from_net(m, 2);
                m->hash.rss = toeplitz(h.sh.steer.key[LAN], 52, t, 12);  // the NIC hashes behind both tags
                m->ol_flags |= RTE_MBUF_F_RX_RSS_HASH;
                unsigned q = h.sh.steer.queue_of(LAN, m->hash.rss);
                h.in(q, m);
                CHECK(h.out.size() == 1 && h.out[0].port == 1);
                if (h.out.size() != 1) return;
                uint16_t pp = sport(h.out[0].m);
                h.clear();
                CHECK(nic_rx(h, WAN, mk_udp(h, WAN, 0x99, R1, 443, WAN_IP, pp)) == q);
                CHECK(h.out.size() == 1 && on_net(h.out[0].m, 2) && dst(h.out[0].m) == ip && dport(h.out[0].m) == sp);
                h.clear();
            }
        }
        CHECK(h.total().handoff == before && h.total().rss_mismatch == 0);
    }
}

static void test_rule_parsing() {
    Firewall fw;
    std::string e;
    for (const char* good : {"out deny tcp to any port 25", "in allow tcp from 198.51.100.7 to any port 22",
                             "in deny from 203.0.113.0/24", "out deny from 192.168.10.66", "in deny icmp",
                             "out allow udp from 192.168.10.0/24 port 1024-65535 to 1.1.1.1 port 53",
                             "in allow tcp to 2001:db8:1::10 port 443", "out deny all to 2001:db8::/32",
                             "out deny to port 6881-6889", "in deny from 0.0.0.0/0"})
        CHECK(fw.add(good, e));
    CHECK(fw.count() == 10);
    for (const char* bad : {"", "deny tcp", "out drop tcp", "out deny gre", "out deny tcp port 25", "out deny icmp to any port 8",
                            "out deny from 10.0.0.1 to 2001:db8::1", "out deny to 10.0.0.0/33", "out deny to any port 0",
                            "out deny to any port 90-80", "out deny to", "out deny to 1.1.1.1 to 2.2.2.2",
                            "in allow tcp to nowhere", "out deny to any port"})
        CHECK(!fw.add(bad, e));
    CHECK(fw.count() == 10);
    // First match decides; a rule with an address belongs to that family only.
    Firewall f2;
    CHECK(f2.add("out allow udp from 192.168.10.26 to 1.1.1.1 port 53", e) && f2.add("out deny udp from 192.168.10.26", e) &&
          f2.add("out deny to port 25", e));
    CHECK(f2.judge(FW_OUT, P_UDP, B, 4000, R2, 53) == V_ALLOW);
    CHECK(f2.judge(FW_OUT, P_UDP, B, 4000, R1, 53) == V_DENY);
    CHECK(f2.judge(FW_OUT, P_UDP, A, 4000, R1, 53) == V_NONE);
    CHECK(f2.judge(FW_OUT, P_TCP, A, 4000, R1, 25) == V_DENY && f2.judge(FW_OUT, P_ICMP, A, 0, R1, 0) == V_NONE);
    CHECK(f2.judge(FW_IN, P_TCP, R1, 4000, A, 25) == V_NONE);
    CHECK(f2.judge6(FW_OUT, P_TCP, A6, 4000, R6a, 25) == V_DENY && f2.judge6(FW_OUT, P_UDP, A6, 4000, R6a, 53) == V_NONE);

    StaticNat sn;
    CHECK(parse_forward("tcp:8080:192.168.10.25:80", sn, e) && parse_forward("udp:5000-5003:192.168.10.26:6000", sn, e) &&
          parse_forward("both:53:192.168.10.25", sn, e));
    CHECK(sn.fwd.size() == 4);
    for (const char* bad : {"tcp:8080:192.168.10.26:81",      // public port taken
                            "tcp:8081:192.168.10.25:80",      // inside endpoint already published
                            "udp:5003-5010:192.168.10.30", "udp:7000-7010:192.168.10.26:5995", "icmp:1:192.168.10.25",
                            "tcp:0:192.168.10.25", "tcp:80:example", "tcp:65000-65535:192.168.10.25:65000-65535",
                            "tcp:65000-65535:192.168.10.25:65001", "tcp:80", "tcp:80:192.168.10.25:80:9"})
        CHECK(!parse_forward(bad, sn, e));
    CHECK(sn.fwd.size() == 4);
    CHECK(sn.reserved(0, P_TCP, 8080) && !sn.reserved(0, P_UDP, 8080) && sn.reserved(0, P_UDP, 5003) && !sn.reserved(0, P_UDP, 5004) &&
          !sn.reserved(0, P_ICMP, 8080));
    rte_be32_t host; uint16_t port; unsigned up = 9;
    CHECK(sn.in(0, P_UDP, 5002, host, port) == StaticNat::FORWARD && host == B && port == 6002);
    CHECK(sn.in(0, P_UDP, 6002, host, port) == StaticNat::NONE);
    CHECK(sn.out(P_UDP, B, 6003, port, up) == StaticNat::FORWARD && port == 5003);
    CHECK(sn.out(P_UDP, B, 6004, port, up) == StaticNat::NONE && sn.out(P_UDP, A, 6003, port, up) == StaticNat::NONE &&
          sn.out(P_TCP, B, 6003, port, up) == StaticNat::NONE);
}

// A forward is a fixed rule, not a session: the worker that gets the inbound
// packet and the worker that gets the answer both translate from the rule, so
// the NIC's steering is enough and nothing crosses cores.
static void test_forward() {
    Harness h(4, false, 1024, 65535, true, [](Config& c) {
        add_fwd(c, "tcp:8080:192.168.10.25:80");
        add_fwd(c, "udp:5000-5003:192.168.10.26:6000");
        add_fwd(c, "both:53:192.168.10.25");
    });
    const uint16_t LANP = h.sh.cfg.ports[LAN].id, WANP = h.sh.cfg.ports[WAN].id;
    // Forwarded ports are out of every pool, for their protocol only.
    size_t tcp = 0, udp = 0, icmp = 0;
    for (auto& x : h.w) { tcp += x->nat.free_ports(P_TCP); udp += x->nat.free_ports(P_UDP); icmp += x->nat.free_ports(P_ICMP); }
    CHECK(tcp == 64512 - 1 && udp == 64512 - 4 && icmp == 64512);
    for (auto& x : h.w)  // and they do not count in the size of a pool
        for (Proto p : {P_TCP, P_UDP, P_ICMP}) CHECK(x->nat.pool_ports(p) == x->nat.free_ports(p));

    rte_be32_t remotes[] = {R1, R2, IP4(9, 9, 9, 9), IP4(151, 101, 1, 69)};
    unsigned in_q[4] = {}, out_q[4] = {};
    for (rte_be32_t r : remotes)
        for (uint16_t rp = 40000; rp < 40016; rp++) {
            in_q[nic_rx(h, WAN, mk_tcp(h, WAN, 0x99, r, rp, WAN_IP, 8080, TCP_SYN))]++;
            CHECK(h.out.size() == 1);
            if (h.out.size() != 1) return;
            rte_mbuf* o = h.out[0].m;
            CHECK(h.out[0].port == LANP && src(o) == r && sport(o) == rp && dst(o) == A && dport(o) == 80);
            CHECK(csums_ok(o) && iph(o)[IPH_TTL] == 63 && same_mac(edst(o), MAC(0x25)));
            h.clear();
            out_q[nic_rx(h, LAN, mk_tcp(h, LAN, 0x25, A, 80, r, rp, TCP_SYN | TCP_ACK))]++;
            CHECK(h.out.size() == 1);
            if (h.out.size() != 1) return;
            o = h.out[0].m;
            CHECK(h.out[0].port == WANP && src(o) == WAN_IP && sport(o) == 8080 && dst(o) == r && dport(o) == rp && csums_ok(o));
            h.clear();
        }
    // One public port: one worker inbound. One inside endpoint: one worker outbound.
    CHECK(in_q[h.sh.steer.pub[0][8080]] == 64 && out_q[h.sh.steer.inside(A, RTE_BE16(80))] == 64);
    CHECK(h.sessions() == 0 && h.mappings() == 0);
    // A range keeps its offsets, in both directions.
    for (uint16_t k = 0; k < 4; k++) {
        nic_rx(h, WAN, mk_udp(h, WAN, 0x99, R1, 7000, WAN_IP, static_cast<uint16_t>(5000 + k)));
        nic_rx(h, LAN, mk_udp(h, LAN, 0x26, B, static_cast<uint16_t>(6000 + k), R1, 7000));
        CHECK(h.out.size() == 2);
        if (h.out.size() != 2) return;
        CHECK(dst(h.out[0].m) == B && dport(h.out[0].m) == 6000 + k && csums_ok(h.out[0].m));
        CHECK(src(h.out[1].m) == WAN_IP && sport(h.out[1].m) == 5000 + k && csums_ok(h.out[1].m));
        h.clear();
    }
    // A port below the NAT pool, both protocols.
    nic_rx(h, WAN, mk_udp(h, WAN, 0x99, R1, 7000, WAN_IP, 53));
    nic_rx(h, WAN, mk_tcp(h, WAN, 0x99, R1, 7000, WAN_IP, 53, TCP_SYN));
    CHECK(h.out.size() == 2 && dst(h.out[0].m) == A && dport(h.out[0].m) == 53 && dst(h.out[1].m) == A);
    h.clear();
    WorkerStats t = h.total();
    CHECK(t.handoff == 0 && mismatches(h) == 0 && t.fwd == 64 * 2 + 8 + 2 && h.sessions() == 0);

    // The rest is as before: other ports are closed, and the same host's
    // other ports still get dynamic mappings, never a forwarded port.
    nic_rx(h, WAN, mk_tcp(h, WAN, 0x99, R1, 7000, WAN_IP, 8081, TCP_SYN));
    nic_rx(h, WAN, mk_udp(h, WAN, 0x99, R1, 7000, WAN_IP, 8080));  // the forward is TCP only
    CHECK(h.out.empty() && h.total().no_mapping == 2);
    nic_rx(h, LAN, mk_tcp(h, LAN, 0x25, A, 81, R1, 443, TCP_SYN));
    CHECK(h.out.size() == 1 && sport(h.out[0].m) != 8080 && sport(h.out[0].m) >= 1024 && h.mappings() == 1);
    h.clear();

    // ICMP errors about a forwarded flow, from either side.
    h.in(0, mk_err(h, WAN, 0x99, R1, WAN_IP, mk_tcp(h, WAN, 0x99, WAN_IP, 8080, R1, 40000, TCP_ACK)));
    CHECK(h.out.size() == 1);
    if (h.out.size() != 1) return;
    rte_mbuf* o = h.out[0].m;
    uint8_t* q = l4h(o) + 8;
    CHECK(h.out[0].port == LANP && dst(o) == A && src(o) == R1 && csums_ok(o));
    CHECK(ld32(q + IPH_SRC) == A && rte_be_to_cpu_16(ld16(q + 20)) == 80 && rte_raw_cksum(q, 20) == 0xffff);
    h.clear();
    h.in(0, mk_err(h, LAN, 0x26, B, R1, mk_tcp(h, LAN, 0x25, R1, 40000, A, 80, TCP_SYN)));
    h.in(0, mk_err(h, LAN, 0x25, A, R2, mk_tcp(h, LAN, 0x25, R1, 40000, A, 80, TCP_SYN)));
    CHECK(h.out.empty());
    h.in(0, mk_err(h, LAN, 0x25, A, R1, mk_tcp(h, LAN, 0x25, R1, 40000, A, 80, TCP_SYN)));
    CHECK(h.out.size() == 1);
    if (h.out.size() != 1) return;
    o = h.out[0].m;
    q = l4h(o) + 8;
    CHECK(h.out[0].port == WANP && src(o) == WAN_IP && dst(o) == R1 && csums_ok(o));
    CHECK(ld32(q + IPH_DST) == WAN_IP && rte_be_to_cpu_16(ld16(q + 22)) == 8080 && rte_raw_cksum(q, 20) == 0xffff);
    h.clear();

    // Hairpin: a LAN host reaches the forward through the public address, and gets the answer.
    h.in(0, mk_tcp(h, LAN, 0x26, B, 41000, WAN_IP, 8080, TCP_SYN));
    CHECK(h.out.size() == 1);
    if (h.out.size() != 1) return;
    o = h.out[0].m;
    uint16_t pb = sport(o);
    CHECK(h.out[0].port == LANP && dst(o) == A && dport(o) == 80 && src(o) == WAN_IP && csums_ok(o));
    h.clear();
    h.in(0, mk_tcp(h, LAN, 0x25, A, 80, WAN_IP, pb, TCP_SYN | TCP_ACK));
    CHECK(h.out.size() == 1);
    if (h.out.size() != 1) return;
    o = h.out[0].m;
    CHECK(h.out[0].port == LANP && dst(o) == B && dport(o) == 41000 && src(o) == WAN_IP && sport(o) == 8080 && csums_ok(o));
}

// The DMZ host receives what nothing else claims and keeps its port numbers
// in both directions, again without a session.
static void test_dmz(bool eif) {
    Harness h(4, eif, 1024, 65535, true, [](Config& c) {
        c.snat.dmz = B;
        add_fwd(c, "tcp:2222:192.168.10.25:22");  // to another host: wins over the DMZ host
        add_fwd(c, "tcp:8022:192.168.10.26:22");  // the DMZ host's own port 22, published as 8022
    });
    const uint16_t LANP = h.sh.cfg.ports[LAN].id, WANP = h.sh.cfg.ports[WAN].id;
    // Unsolicited inbound, any port, TCP and UDP; and the answers.
    for (uint16_t port : {443, 80, 51820, 30000}) {
        nic_rx(h, WAN, mk_tcp(h, WAN, 0x99, R1, 40000, WAN_IP, port, TCP_SYN));
        nic_rx(h, WAN, mk_udp(h, WAN, 0x99, R2, 40001, WAN_IP, port));
        CHECK(h.out.size() == 2);
        if (h.out.size() != 2) return;
        for (Out& o : h.out) CHECK(o.port == LANP && dst(o.m) == B && dport(o.m) == port && csums_ok(o.m) && same_mac(edst(o.m), MAC(0x26)));
        CHECK(src(h.out[0].m) == R1 && sport(h.out[1].m) == 40001);
        h.clear();
        nic_rx(h, LAN, mk_tcp(h, LAN, 0x26, B, port, R1, 40000, TCP_SYN | TCP_ACK));
        nic_rx(h, LAN, mk_udp(h, LAN, 0x26, B, port, R2, 40001));
        CHECK(h.out.size() == 2);
        if (h.out.size() != 2) return;
        for (Out& o : h.out) CHECK(o.port == WANP && src(o.m) == WAN_IP && sport(o.m) == port && csums_ok(o.m));
        h.clear();
    }
    // What the DMZ host starts itself leaves from its own port number too.
    nic_rx(h, LAN, mk_udp(h, LAN, 0x26, B, 50000, R1, 53));
    nic_rx(h, WAN, mk_udp(h, WAN, 0x99, R1, 53, WAN_IP, 50000));
    CHECK(h.out.size() == 2 && sport(h.out[0].m) == 50000 && dst(h.out[1].m) == B && dport(h.out[1].m) == 50000);
    h.clear();
    WorkerStats t = h.total();
    CHECK(t.handoff == 0 && mismatches(h) == 0 && t.dmz == 18 && h.sessions() == 0 && h.mappings() == 0);

    // Forwards come first.
    nic_rx(h, WAN, mk_tcp(h, WAN, 0x99, R1, 40000, WAN_IP, 2222, TCP_SYN));
    nic_rx(h, WAN, mk_tcp(h, WAN, 0x99, R1, 40000, WAN_IP, 8022, TCP_SYN));
    nic_rx(h, LAN, mk_tcp(h, LAN, 0x26, B, 22, R1, 40000, TCP_SYN | TCP_ACK));
    CHECK(h.out.size() == 3);
    if (h.out.size() != 3) return;
    CHECK(dst(h.out[0].m) == A && dport(h.out[0].m) == 22 && dst(h.out[1].m) == B && dport(h.out[1].m) == 22);
    CHECK(sport(h.out[2].m) == 8022);
    h.clear();
    // Two cases that could not be answered correctly are refused: the DMZ
    // host's port 22 under its own number (its answers leave from 8022), and
    // the DMZ host sending from a port number that is forwarded to another host.
    unsigned f0 = h.total().filtered;
    nic_rx(h, WAN, mk_tcp(h, WAN, 0x99, R1, 40000, WAN_IP, 22, TCP_SYN));
    nic_rx(h, LAN, mk_tcp(h, LAN, 0x26, B, 2222, R1, 443, TCP_SYN));
    CHECK(h.out.empty() && h.total().filtered == f0 + 2);
    nic_rx(h, LAN, mk_udp(h, LAN, 0x26, B, 2222, R1, 443));  // that forward is TCP only
    CHECK(h.out.size() == 1 && sport(h.out[0].m) == 2222);
    h.clear();

    // Other hosts keep their dynamic mappings, and a session wins over the DMZ host.
    nic_rx(h, LAN, mk_udp(h, LAN, 0x25, A, 5000, R1, 53));
    CHECK(h.out.size() == 1 && h.mappings() == 1);
    if (h.out.size() != 1) return;
    uint16_t pa = sport(h.out[0].m);
    h.clear();
    nic_rx(h, WAN, mk_udp(h, WAN, 0x99, R1, 53, WAN_IP, pa));
    CHECK(h.out.size() == 1 && dst(h.out[0].m) == A && dport(h.out[0].m) == 5000);
    h.clear();
    // A stranger on that port: the mapping's host with endpoint-independent
    // filtering, the DMZ host otherwise.
    nic_rx(h, WAN, mk_udp(h, WAN, 0x99, IP4(9, 9, 9, 9), 4444, WAN_IP, pa));
    CHECK(h.out.size() == 1);
    if (h.out.size() != 1) return;
    if (eif) CHECK(dst(h.out[0].m) == A && dport(h.out[0].m) == 5000);
    else CHECK(dst(h.out[0].m) == B && dport(h.out[0].m) == pa);
    h.clear();
    CHECK(h.total().handoff == 0 && mismatches(h) == 0);

    // Ping from the DMZ host: the identifier is kept, the reply comes back.
    h.in(0, mk_echo(h, LAN, 0x26, B, R1, 8, 77));
    h.in(1, mk_echo(h, WAN, 0x99, R1, WAN_IP, 0, 77));
    CHECK(h.out.size() == 2);
    if (h.out.size() != 2) return;
    CHECK(src(h.out[0].m) == WAN_IP && rte_be_to_cpu_16(ld16(l4h(h.out[0].m) + ICMP_ID)) == 77 && csums_ok(h.out[0].m));
    CHECK(h.out[1].port == LANP && dst(h.out[1].m) == B && csums_ok(h.out[1].m));
    h.clear();
    // The router still answers pings to its own address itself.
    h.in(0, mk_echo(h, WAN, 0x99, R1, WAN_IP, 8, 5));
    CHECK(h.out.size() == 1 && h.out[0].port == WANP && l4h(h.out[0].m)[0] == 0);
    h.clear();
    // ICMP error about a DMZ flow.
    h.in(0, mk_err(h, WAN, 0x99, R1, WAN_IP, mk_udp(h, WAN, 0x99, WAN_IP, 50000, R1, 53)));
    CHECK(h.out.size() == 1 && dst(h.out[0].m) == B && ld32(l4h(h.out[0].m) + 8 + IPH_SRC) == B && csums_ok(h.out[0].m));
    h.clear();
    // A LAN host reaches the DMZ host through the public address.
    h.in(0, mk_tcp(h, LAN, 0x25, A, 41000, WAN_IP, 443, TCP_SYN));
    CHECK(h.out.size() == 1 && h.out[0].port == LANP && dst(h.out[0].m) == B && dport(h.out[0].m) == 443 &&
          src(h.out[0].m) == WAN_IP);
    if (h.out.size() != 1) return;
    uint16_t pp = sport(h.out[0].m);
    h.clear();
    h.in(0, mk_tcp(h, LAN, 0x26, B, 443, WAN_IP, pp, TCP_SYN | TCP_ACK));
    CHECK(h.out.size() == 1 && dst(h.out[0].m) == A && dport(h.out[0].m) == 41000 && sport(h.out[0].m) == 443);
}

// Rules judge what would start a flow; what belongs to a session passes.
static void test_firewall() {
    auto rules = [](Config& c) {
        add_fwd(c, "tcp:8080:192.168.10.25:80");
        add_fw(c, "out deny tcp to any port 25");
        add_fw(c, "out allow udp from 192.168.10.26 to 1.1.1.1 port 53");
        add_fw(c, "out deny udp from 192.168.10.26");
        add_fw(c, "out deny icmp to 9.9.9.9");
        add_fw(c, "in deny from 77.0.0.0/8");
        add_fw(c, "in allow tcp from 8.8.8.8 to 192.168.10.25 port 80");
        add_fw(c, "in deny tcp to any port 80");
        add_fw(c, "in deny icmp from 9.9.9.9");
    };
    Harness h(2, false, 1024, 65535, true, rules);
    const rte_be32_t BAD = IP4(77, 1, 2, 3), Q9 = IP4(9, 9, 9, 9);
    // Out, refused: nothing leaves, and no mapping or port is spent on it.
    h.in(0, mk_tcp(h, LAN, 0x25, A, 40000, R1, 25, TCP_SYN));
    h.in(0, mk_udp(h, LAN, 0x26, B, 4000, R1, 53));
    h.in(0, mk_echo(h, LAN, 0x25, A, Q9, 8, 1));
    CHECK(h.out.empty() && h.total().fw_out == 3 && h.mappings() == 0 && h.sessions() == 0);
    // Out, accepted: by the first matching rule, or because no rule matches.
    h.in(0, mk_udp(h, LAN, 0x26, B, 4000, R2, 53));
    h.in(0, mk_tcp(h, LAN, 0x25, A, 40000, R1, 443, TCP_SYN));
    h.in(0, mk_echo(h, LAN, 0x25, A, R1, 8, 1));
    CHECK(h.out.size() == 3 && h.total().fw_out == 3);
    h.clear();
    // A mapping that exists does not exempt a new destination from the rules.
    h.in(0, mk_udp(h, LAN, 0x26, B, 4000, R1, 53));
    CHECK(h.out.empty() && h.total().fw_out == 4 && h.sessions() == 3);
    // The answers of a flow the LAN opened pass whatever the in rules say about their source.
    h.in(0, mk_tcp(h, LAN, 0x25, A, 40001, BAD, 443, TCP_SYN));
    CHECK(h.out.size() == 1);
    if (h.out.size() != 1) return;
    uint16_t pp = sport(h.out[0].m);
    h.in(0, mk_tcp(h, WAN, 0x99, BAD, 443, WAN_IP, pp, TCP_SYN | TCP_ACK));
    CHECK(h.out.size() == 2 && dst(h.out[1].m) == A && h.total().fw_in == 0);
    h.clear();

    // In, through the forward: the rules see the inside address and port (80, not 8080).
    h.in(0, mk_tcp(h, WAN, 0x99, R1, 40000, WAN_IP, 8080, TCP_SYN));
    CHECK(h.out.size() == 1 && dst(h.out[0].m) == A);
    h.clear();
    h.in(0, mk_tcp(h, WAN, 0x99, R2, 40000, WAN_IP, 8080, TCP_SYN));
    h.in(0, mk_tcp(h, WAN, 0x99, BAD, 40000, WAN_IP, 8080, TCP_SYN));
    CHECK(h.out.empty() && h.total().fw_in == 2);
    // Every packet of a forward is judged, the answers too: there is no session to vouch for them.
    h.in(0, mk_tcp(h, LAN, 0x25, A, 80, R1, 25, TCP_SYN | TCP_ACK));
    CHECK(h.out.empty() && h.total().fw_out == 5);
    h.in(0, mk_tcp(h, LAN, 0x25, A, 80, R1, 40000, TCP_SYN | TCP_ACK));
    CHECK(h.out.size() == 1 && sport(h.out[0].m) == 8080);
    h.clear();
    // An error about a forwarded flow passes only if a packet of that flow would.
    h.in(0, mk_err(h, WAN, 0x99, R2, WAN_IP, mk_tcp(h, WAN, 0x99, WAN_IP, 8080, R2, 40000, TCP_ACK)));
    CHECK(h.out.empty() && h.total().fw_in == 3);
    // Pings to the router from outside.
    h.in(0, mk_echo(h, WAN, 0x99, Q9, WAN_IP, 8, 5));
    CHECK(h.out.empty() && h.total().fw_in == 4);
    h.in(0, mk_echo(h, WAN, 0x99, R1, WAN_IP, 8, 5));
    CHECK(h.out.size() == 1);
    h.clear();

    // Endpoint-independent filtering lets strangers reach a mapped port: the in rules apply to them.
    Harness e(1, true, 1024, 65535, true, rules);
    e.in(0, mk_udp(e, LAN, 0x25, A, 5000, R1, 53));
    CHECK(e.out.size() == 1);
    if (e.out.size() != 1) return;
    pp = sport(e.out[0].m);
    e.clear();
    e.in(0, mk_udp(e, WAN, 0x99, BAD, 4444, WAN_IP, pp));
    CHECK(e.out.empty() && e.total().fw_in == 1 && e.sessions() == 1);
    e.in(0, mk_udp(e, WAN, 0x99, Q9, 4444, WAN_IP, pp));
    CHECK(e.out.size() == 1 && dst(e.out[0].m) == A && e.sessions() == 2);
    e.clear();

    // The DMZ host is judged packet by packet as well.
    Harness d(1, false, 1024, 65535, true, [](Config& c) {
        c.snat.dmz = B;
        add_fw(c, "in allow tcp to any port 443");
        add_fw(c, "in deny tcp");
        add_fw(c, "out deny to 10.0.0.0/8");
    });
    d.in(0, mk_tcp(d, WAN, 0x99, R1, 40000, WAN_IP, 443, TCP_SYN));
    d.in(0, mk_tcp(d, WAN, 0x99, R1, 40000, WAN_IP, 22, TCP_SYN));
    d.in(0, mk_udp(d, WAN, 0x99, R1, 40000, WAN_IP, 22));
    d.in(0, mk_udp(d, LAN, 0x26, B, 22, IP4(10, 1, 1, 1), 40000));
    CHECK(d.out.size() == 2 && d.total().fw_in == 1 && d.total().fw_out == 1);
    if (d.out.size() != 2) return;
    CHECK(dport(d.out[0].m) == 443 && iph(d.out[1].m)[IPH_PROTO] == IPPROTO_UDP);
}

// IPv6 has no translation, so the rules are all there is: out rules as for
// IPv4, and an allow rule is what lets the outside open a flow to a LAN host.
static void test_firewall6() {
    auto rules = [](Config& c) {
        add_fw(c, "out deny tcp to any port 25");  // no address: both families
        add_fw(c, "out deny udp to 2606:4700:4700::1111");
        add_fw(c, "in deny from 2001:db8:bad::/48");
        add_fw(c, "in allow tcp to fd00:10::26 port 22");
        add_fw(c, "in allow udp to fd00:10::26 port 5000-5010");
        add_fw(c, "in allow icmp to fd00:10::26");  // lets the outside ping that host (below)
        add_fw(c, "in deny icmp from 2001:db8:bad::/48");
    };
    Harness h(4, false, 1024, 65535, true, rules);
    const In6 BAD = IP6("2001:db8:bad::1");
    const uint16_t LANP = h.sh.cfg.ports[LAN].id, WANP = h.sh.cfg.ports[WAN].id;
    nic_rx6(h, LAN, mk_tcp6(h, LAN, 0x25, A6, 40000, R6a, 25, TCP_SYN));
    nic_rx6(h, LAN, mk_udp6(h, LAN, 0x25, A6, 5000, R6b, 53));
    nic_rx(h, LAN, mk_tcp(h, LAN, 0x25, A, 40000, R1, 25, TCP_SYN));
    CHECK(h.out.empty() && h.total().fw_out == 3 && h.sessions6() == 0);
    nic_rx6(h, LAN, mk_udp6(h, LAN, 0x25, A6, 5000, R6a, 53));
    nic_rx6(h, WAN, mk_udp6(h, WAN, 0x99, R6a, 53, A6, 5000));
    CHECK(h.out.size() == 2 && h.sessions6() == 1);
    h.clear();

    // Opened from outside by an allow rule: a session, and the answers pass.
    for (uint16_t rp = 40000; rp < 40032; rp++) {
        unsigned q = nic_rx6(h, WAN, mk_tcp6(h, WAN, 0x99, R6a, rp, B6, 22, TCP_SYN));
        CHECK(h.out.size() == 1);
        if (h.out.size() != 1) return;
        CHECK(h.out[0].port == LANP && dst6(h.out[0].m) == B6 && same_mac(edst(h.out[0].m), MAC(0x26)) && csum6_ok(h.out[0].m));
        CHECK(nic_rx6(h, LAN, mk_tcp6(h, LAN, 0x26, B6, 22, R6a, rp, TCP_SYN | TCP_ACK, 70000u + rp, 501)) == q);
        CHECK(h.out.size() == 2 && h.out[1].port == WANP && dst6(h.out[1].m) == R6a);
        // The outside goes on. Half of them acknowledge what B sent; the
        // others acknowledge a number they made up, as someone who never
        // got B's answer would. Both packets are forwarded.
        CHECK(nic_rx6(h, WAN, mk_tcp6(h, WAN, 0x99, R6a, rp, B6, 22, TCP_ACK, 501, rp % 2 ? 1 : 70001u + rp)) == q);
        CHECK(h.out.size() == 3 && h.out[2].port == LANP);
        h.clear();
    }
    CHECK(h.sessions6() == 33 && h.total().handoff == 0 && mismatches(h) == 0);
    unsigned used = 0;
    for (auto& x : h.w) used += x->fw6.sessions_in_use() > 0;
    CHECK(used == 4);
    nic_rx6(h, WAN, mk_udp6(h, WAN, 0x99, R6b, 7000, B6, 5010));
    CHECK(h.out.size() == 1 && h.sessions6() == 34);
    h.clear();
    // Everything else from outside stays closed: other port, other host, a
    // refused source, and an echo reply whatever the rules say.
    unsigned f0 = h.total().filtered;
    nic_rx6(h, WAN, mk_tcp6(h, WAN, 0x99, R6a, 40000, B6, 23, TCP_SYN));
    nic_rx6(h, WAN, mk_tcp6(h, WAN, 0x99, R6a, 40000, A6, 22, TCP_SYN));
    nic_rx6(h, WAN, mk_udp6(h, WAN, 0x99, R6b, 7000, B6, 5011));
    nic_rx6(h, WAN, mk_echo6(h, WAN, 0x99, R6a, B6, I6_ECHO_REP, 9));
    CHECK(h.out.empty() && h.total().filtered == f0 + 4 && h.total().fw_in == 0);
    nic_rx6(h, WAN, mk_tcp6(h, WAN, 0x99, BAD, 40000, B6, 22, TCP_SYN));
    CHECK(h.out.empty() && h.total().fw_in == 1 && h.sessions6() == 34);
    // A connection opened from outside is believed when the outside has
    // acknowledged the answer of the LAN host, which shows that it receives
    // what is sent to its address. Until then it is kept 30 s: the 16 that
    // made their number up are gone, as is the UDP flow nobody answered.
    unsigned outside = 0;
    for (auto& x : h.w) outside += x->fw6.sessions_from_outside();
    CHECK(outside == 33);
    h.advance(31000);
    h.expire_all();
    CHECK(h.sessions6() == 16);
    // The others end like any other session: established, they outlive the UDP ones.
    h.advance(210000);
    h.expire_all();
    CHECK(h.sessions6() == 16);
    h.advance(7440000);
    h.expire_all();
    CHECK(h.sessions6() == 0);
    for (auto& x : h.w) CHECK(x->fw6.sessions_from_outside() == 0);
    nic_rx6(h, LAN, mk_tcp6(h, LAN, 0x26, B6, 22, R6a, 40000, TCP_ACK));  // B may still open flows itself
    CHECK(h.out.size() == 1);
    h.clear();
    // An echo request from outside, to the host a rule opens to them: it and
    // its answer are a flow of their own, on one worker, without a hand-off.
    {
        const uint64_t fl0 = h.total().filtered, un0 = h.total().unsupported, s0 = h.sessions6();
        unsigned q = nic_rx6(h, WAN, mk_echo6(h, WAN, 0x99, R6a, B6, I6_ECHO_REQ, 9));
        CHECK(h.out.size() == 1 && h.out[0].port == LANP && dst6(h.out[0].m) == B6 && l6h(h.out[0].m)[0] == I6_ECHO_REQ);
        CHECK(nic_rx6(h, LAN, mk_echo6(h, LAN, 0x26, B6, R6a, I6_ECHO_REP, 9)) == q);
        CHECK(h.out.size() == 2 && h.out[1].port == WANP && dst6(h.out[1].m) == R6a && h.sessions6() == s0 + 1);
        unsigned outside_now = 0;
        for (auto& x : h.w) outside_now += x->fw6.sessions_from_outside();
        CHECK(outside_now == 1 && h.total().handoff == 0 && mismatches(h) == 0);
        h.clear();
        // Not to a host no rule names, not from a source a rule refuses, and
        // the flow does not let the outside answer a ping nobody sent.
        nic_rx6(h, WAN, mk_echo6(h, WAN, 0x99, R6a, A6, I6_ECHO_REQ, 9));
        nic_rx6(h, WAN, mk_echo6(h, WAN, 0x99, R6a, B6, I6_ECHO_REP, 9));
        CHECK(h.out.empty() && h.total().filtered == fl0 + 2);
        nic_rx6(h, WAN, mk_echo6(h, WAN, 0x99, BAD, B6, I6_ECHO_REQ, 9));
        CHECK(h.out.empty() && h.total().fw_in == 2);
        // An answer from inside to a request nobody sent opens nothing.
        nic_rx6(h, LAN, mk_echo6(h, LAN, 0x25, A6, R6a, I6_ECHO_REP, 4));
        CHECK(h.out.empty() && h.total().filtered == fl0 + 3 && h.sessions6() == s0 + 1 && h.total().unsupported == un0);
        // The ping the LAN host sends under the same identifier is another flow.
        nic_rx6(h, LAN, mk_echo6(h, LAN, 0x26, B6, R6a, I6_ECHO_REQ, 9));
        nic_rx6(h, WAN, mk_echo6(h, WAN, 0x99, R6a, B6, I6_ECHO_REP, 9));
        CHECK(h.out.size() == 2 && h.sessions6() == s0 + 2);
        h.clear();
        // An error about the ping from outside goes back to its sender.
        nic_rx6(h, LAN, mk_err6(h, LAN, 0x26, B6, R6a, I6_UNREACH, mk_echo6(h, WAN, 0x99, R6a, B6, I6_ECHO_REQ, 9)));
        CHECK(h.out.size() == 1 && h.out[0].port == WANP);
        h.clear();
        h.advance(61000);
        h.expire_all();
        CHECK(h.sessions6() == s0);
    }
    // Pings to the router's WAN address.
    h.in(0, mk_echo6(h, WAN, 0x99, BAD, WAN6, I6_ECHO_REQ, 3));
    CHECK(h.out.empty() && h.total().fw_in == 3);
    h.in(0, mk_echo6(h, WAN, 0x99, R6a, WAN6, I6_ECHO_REQ, 3));
    CHECK(h.out.size() == 1 && h.out[0].port == WANP && l6h(h.out[0].m)[0] == I6_ECHO_REP);
}


// ---- IPv6 at the firewall: extension headers, fragments, other protocols, a host's share ----

// An extension header of 8 bytes of that kind, to put in front of what `next` names.
static std::vector<uint8_t> xh(uint8_t kind, uint8_t next, uint8_t b2 = 0, uint8_t b3 = 0) {
    std::vector<uint8_t> v{next, 0, b2, b3, 0, 0, 0, 0};
    if (kind == X6_HOP || kind == X6_DSTOPTS) { v[2] = 1; v[3] = 4; }  // PadN, 6 bytes in all
    return v;
}
// Puts extension headers between the fixed header of a packet and what it
// carries: kinds in the order they come, each 8 bytes.
static rte_mbuf* with_ext(rte_mbuf* m, std::initializer_list<uint8_t> kinds, uint8_t rtype = 2) {
    const unsigned add = 8 * static_cast<unsigned>(kinds.size());
    const unsigned len = rte_pktmbuf_data_len(m);
    auto* d = reinterpret_cast<uint8_t*>(rte_pktmbuf_append(m, static_cast<uint16_t>(add))) - len;
    std::memmove(d + 54 + add, d + 54, len - 54);
    uint8_t* ip = d + 14;
    uint8_t next = ip[V6_NH];
    unsigned at = 54 + add;
    std::vector<uint8_t> ks(kinds);
    for (size_t i = ks.size(); i-- > 0;) {
        at -= 8;
        const std::vector<uint8_t> x = xh(ks[i], next, ks[i] == X6_ROUTING ? rtype : 0, 0);
        std::memcpy(d + at, x.data(), 8);
        next = ks[i];
    }
    ip[V6_NH] = next;
    put<uint16_t>(ip + V6_PLEN, rte_cpu_to_be_16(static_cast<uint16_t>(plen6(m) + add)));
    return m;
}
// The protocol behind the extension headers of a frame the router sent, and where it begins.
static uint8_t behind6(rte_mbuf* m, const uint8_t*& l4) {
    uint8_t nh = iph(m)[V6_NH];
    l4 = l6h(m);
    while (is_ext6(nh)) {
        const unsigned len = nh == X6_FRAGMENT ? 8 : (l4[1] + 1u) * 8;
        nh = l4[0];
        l4 += len;
    }
    return nh;
}
// A UDP datagram of l4len bytes from sip:sp to dip:dp, as its sender cuts it
// into fragments that carry `step` bytes each.
static std::vector<rte_mbuf*> cut6(Harness& h, Side side, uint8_t smac, const In6& sip, uint16_t sp, const In6& dip, uint16_t dp,
                                   unsigned l4len, uint32_t ident, unsigned step = 1232) {
    std::vector<uint8_t> l4(l4len);
    for (unsigned i = 8; i < l4len; i++) l4[i] = static_cast<uint8_t>(i * 13 + ident);
    put<uint16_t>(l4.data(), rte_cpu_to_be_16(sp));
    put<uint16_t>(l4.data() + 2, rte_cpu_to_be_16(dp));
    put<uint16_t>(l4.data() + 4, rte_cpu_to_be_16(static_cast<uint16_t>(l4len)));
    std::vector<rte_mbuf*> out;
    for (unsigned off = 0; off < l4len; off += step) {
        const unsigned n = RTE_MIN(step, l4len - off);
        std::vector<uint8_t> b(8 + n);
        b[0] = IPPROTO_UDP;
        put<uint16_t>(b.data() + 2, rte_cpu_to_be_16(static_cast<uint16_t>(off | (off + n < l4len ? 1 : 0))));
        put<uint32_t>(b.data() + 4, rte_cpu_to_be_32(ident));
        std::memcpy(b.data() + 8, l4.data() + off, n);
        out.push_back(mk_ip6(h, side, smac, sip, dip, X6_FRAGMENT, b.data(), static_cast<unsigned>(b.size())));
    }
    return out;
}
// What the NIC does with an IPv6 fragment, or with a packet without ports: the addresses alone.
static unsigned nic_rx6_addr(Harness& h, Side side, rte_mbuf* m) {
    uint8_t t[32];
    std::memcpy(t, iph(m) + V6_SRC, 32);
    m->hash.rss = toeplitz(h.sh.steer.key[side], 52, t, 32);
    m->ol_flags |= RTE_MBUF_F_RX_RSS_HASH;
    unsigned q = h.sh.steer.queue_of(side, m->hash.rss);
    h.in(q, m);
    return q;
}
// The bytes the fragments the router sent on a port carry, put together by their offsets; empty when a piece is missing.
static std::vector<uint8_t> joined6(Harness& h, uint16_t port, uint32_t ident) {
    std::vector<uint8_t> d;
    unsigned total = 0, got = 0;
    for (Out& o : h.out) {
        if (o.port != port || iph(o.m)[V6_NH] != X6_FRAGMENT || rte_be_to_cpu_32(ld32(l6h(o.m) + 4)) != ident) continue;
        const unsigned fo = rte_be_to_cpu_16(ld16(l6h(o.m) + 2)), off = fo & 0xfff8, n = plen6(o.m) - 8;
        if (d.size() < off + n) d.resize(off + n);
        std::memcpy(d.data() + off, l6h(o.m) + 8, n);
        got += n;
        if (!(fo & 1)) total = off + n;
    }
    return total && got == total ? d : std::vector<uint8_t>{};
}
static uint16_t jsport(const std::vector<uint8_t>& d) { return d.size() < 8 ? 0 : rte_be_to_cpu_16(ld16(d.data())); }

static void test_fw6_ext() {
    {   // Extension headers: read past, and the packet treated as without them.
        Harness h(1);
        const uint16_t LANP = h.sh.cfg.ports[LAN].id, WANP = h.sh.cfg.ports[WAN].id;
        h.in(0, with_ext(mk_udp6(h, LAN, 0x25, A6, 5000, R6a, 4500), {X6_HOP, X6_DSTOPTS}));
        CHECK(h.out.size() == 1 && h.sessions6() == 1);
        if (h.out.size() != 1) return;
        const uint8_t* l4;
        CHECK(h.out[0].port == WANP && iph(h.out[0].m)[V6_NH] == X6_HOP && plen6(h.out[0].m) == 40 &&
              behind6(h.out[0].m, l4) == IPPROTO_UDP && rte_be_to_cpu_16(ld16(l4)) == 5000 && iph(h.out[0].m)[V6_HLIM] == 63);
        h.clear();
        // The answer, with headers of its own or without, belongs to the same flow.
        h.in(0, with_ext(mk_udp6(h, WAN, 0x99, R6a, 4500, A6, 5000), {X6_DSTOPTS, X6_ROUTING}));
        h.in(0, mk_udp6(h, WAN, 0x99, R6a, 4500, A6, 5000));
        CHECK(h.out.size() == 2 && h.out[0].port == LANP && h.out[1].port == LANP && h.sessions6() == 1);
        h.clear();
        // Nobody else comes in for having headers, and TCP states are read behind them.
        h.in(0, with_ext(mk_udp6(h, WAN, 0x99, R6b, 4500, A6, 5000), {X6_DSTOPTS}));
        CHECK(h.out.empty() && h.total().filtered == 1);
        h.in(0, with_ext(mk_tcp6(h, LAN, 0x25, A6, 40000, R6a, 443, TCP_SYN), {X6_DSTOPTS}));
        h.in(0, with_ext(mk_tcp6(h, WAN, 0x99, R6a, 443, A6, 40000, TCP_SYN | TCP_ACK), {X6_DSTOPTS}));
        h.in(0, with_ext(mk_tcp6(h, LAN, 0x25, A6, 40000, R6a, 443, TCP_RST | TCP_ACK), {X6_DSTOPTS}));
        CHECK(h.out.size() == 3 && h.sessions6() == 2);
        h.advance(11000);
        h.expire_all();
        CHECK(h.sessions6() == 1);  // the connection its sender reset is gone after 10 s, the UDP flow is not
        h.clear();
        // A fragment header on a packet that is whole is no fragment.
        h.in(0, with_ext(mk_udp6(h, LAN, 0x25, A6, 5001, R6a, 4500), {X6_FRAGMENT}));
        CHECK(h.out.size() == 1 && h.sessions6() == 2 && h.total().frag_fwd == 0);
        h.clear();
        // An error that quotes the flow passes when it has headers itself.
        h.in(0, with_ext(mk_err6(h, WAN, 0x99, IP6("2001:db8:ffff::1"), A6, I6_TOO_BIG, with_ext(mk_udp6(h, LAN, 0x25, A6, 5000, R6a, 4500), {X6_HOP, X6_DSTOPTS})),
                         {X6_DSTOPTS}));
        CHECK(h.out.size() == 1 && h.out[0].port == LANP && h.total().icmp_err == 1);
        h.clear();
        auto* bad_quote = with_ext(mk_udp6(h, LAN, 0x25, A6, 5000, R6a, 4500), {X6_DSTOPTS});
        l6h(bad_quote)[1] = 255;
        h.in(0, mk_err6(h, WAN, 0x99, R6a, A6, I6_TOO_BIG, bad_quote));
        auto* later = with_ext(mk_udp6(h, LAN, 0x25, A6, 5000, R6a, 4500), {X6_FRAGMENT});
        l6h(later)[3] = 8;
        h.in(0, mk_err6(h, WAN, 0x99, R6a, A6, I6_TOO_BIG, later));
        CHECK(h.out.empty() && h.total().icmp_err == 1);
        // Time Exceeded quotes the packet from its fixed header on, headers included.
        rte_mbuf* low = with_ext(mk_udp6(h, LAN, 0x25, A6, 5000, R6a, 4500), {X6_DSTOPTS});
        iph(low)[V6_HLIM] = 1;
        h.in(0, low);
        CHECK(h.out.size() == 1 && h.out[0].port == LANP && l6h(h.out[0].m)[0] == I6_TIME_EXCEEDED && plen6(h.out[0].m) == 8 + 40 + 8 + 24 &&
              l6h(h.out[0].m)[8 + V6_NH] == X6_DSTOPTS && csum6_ok(h.out[0].m));
        h.clear();

        // Refused: a routing header of type 0, hop-by-hop options that are not
        // first, two fragment headers, a chain longer than eight, a chain
        // that runs out of the packet, and "no next header".
        const uint64_t u0 = h.total().unsupported;
        const unsigned s0 = h.sessions6();
        h.in(0, with_ext(mk_udp6(h, LAN, 0x25, A6, 5010, R6a, 4500), {X6_ROUTING}, 0));
        h.in(0, with_ext(mk_udp6(h, LAN, 0x25, A6, 5011, R6a, 4500), {X6_DSTOPTS, X6_HOP}));
        h.in(0, with_ext(mk_udp6(h, LAN, 0x25, A6, 5012, R6a, 4500), {X6_FRAGMENT, X6_FRAGMENT}));
        h.in(0, with_ext(mk_udp6(h, LAN, 0x25, A6, 5013, R6a, 4500),
                         {X6_DSTOPTS, X6_DSTOPTS, X6_DSTOPTS, X6_DSTOPTS, X6_DSTOPTS, X6_DSTOPTS, X6_DSTOPTS, X6_DSTOPTS, X6_DSTOPTS}));
        rte_mbuf* shortm = with_ext(mk_udp6(h, LAN, 0x25, A6, 5014, R6a, 4500), {X6_DSTOPTS});
        l6h(shortm)[1] = 9;  // says 80 bytes, and the packet has 32 behind its fixed header
        h.in(0, shortm);
        rte_mbuf* none = with_ext(mk_udp6(h, LAN, 0x25, A6, 5015, R6a, 4500), {X6_DSTOPTS});
        l6h(none)[0] = IPPROTO_NONE;
        h.in(0, none);
        CHECK(h.out.empty() && h.total().unsupported == u0 + 6 && h.sessions6() == s0);
        // Eight headers are read.
        h.in(0, with_ext(mk_udp6(h, LAN, 0x25, A6, 5016, R6a, 4500),
                         {X6_HOP, X6_DSTOPTS, X6_DSTOPTS, X6_DSTOPTS, X6_DSTOPTS, X6_DSTOPTS, X6_DSTOPTS, X6_DSTOPTS}));
        CHECK(h.out.size() == 1 && h.sessions6() == s0 + 1);
    }
    {   // Fragments, one worker.
        Harness h(1);
        const uint16_t LANP = h.sh.cfg.ports[LAN].id, WANP = h.sh.cfg.ports[WAN].id;
        std::vector<rte_mbuf*> f = cut6(h, LAN, 0x25, A6, 5000, R6a, 53, 3000, 100);
        CHECK(f.size() == 3);
        for (rte_mbuf* m : f) h.in(0, m);
        std::vector<uint8_t> d = joined6(h, WANP, 100);
        CHECK(h.out.size() == 3 && d.size() == 3000 && jsport(d) == 5000 && h.sessions6() == 1 && h.total().frag_fwd == 3 && h.total().frag == 0);
        for (Out& o : h.out) CHECK(iph(o.m)[V6_HLIM] == 63 && same_mac(edst(o.m), MAC(0x99)) && src6(o.m) == A6);
        h.clear();
        // The answer in fragments reaches the host; so does one whose later fragments come first.
        for (rte_mbuf* m : cut6(h, WAN, 0x99, R6a, 53, A6, 5000, 4000, 200)) h.in(0, m);
        d = joined6(h, LANP, 200);
        CHECK(h.out.size() == 4 && d.size() == 4000 && jsport(d) == 53);
        for (Out& o : h.out) CHECK(same_mac(edst(o.m), MAC(0x25)) && dst6(o.m) == A6);
        h.clear();
        f = cut6(h, WAN, 0x99, R6a, 53, A6, 5000, 3000, 201);
        h.in(0, f[2]);
        h.in(0, f[1]);
        CHECK(h.out.empty() && h.total().frag_wait == 2);
        h.in(0, f[0]);
        d = joined6(h, LANP, 201);
        CHECK(h.out.size() == 3 && d.size() == 3000 && l6h(h.out[0].m)[2] == 0 && l6h(h.out[0].m)[3] == 1);  // the first one first
        h.clear();
        // Fragments of a flow nobody opened: the first is refused, and the others with it.
        const uint64_t fl0 = h.total().filtered, fr0 = h.total().frag;
        for (rte_mbuf* m : cut6(h, WAN, 0x99, R6b, 53, A6, 5000, 3000, 300)) h.in(0, m);
        CHECK(h.out.empty() && h.total().filtered == fl0 + 1 && h.total().frag == fr0 + 2 && h.sessions6() == 1);
        // Later fragments whose first never comes wait a second, IPv4 and IPv6 in the same places.
        f = cut6(h, WAN, 0x99, R6a, 53, A6, 5000, 3000, 301);
        h.in(0, f[1]);
        h.in(0, f[2]);
        rte_pktmbuf_free(f[0]);
        CHECK(h.out.empty() && h.total().frag_wait == 4);
        h.advance(1100);
        h.w[0]->frag_expire(h.now);
        CHECK(h.total().frag == fr0 + 4);
        // What is remembered of a datagram lasts 3 s: a fragment that comes after that is alone.
        f = cut6(h, LAN, 0x25, A6, 5000, R6a, 53, 3000, 302);
        h.in(0, f[0]);
        h.advance(3100);
        h.in(0, f[1]);
        CHECK(h.out.size() == 1 && h.total().frag_wait == 5);
        rte_pktmbuf_free(f[2]);
        h.clear();
        // A first fragment too short to hold the ports opens nothing.
        f = cut6(h, LAN, 0x25, A6, 5020, R6a, 53, 12, 303, 8);
        // (cut at 8 bytes the first one has the ports and no more: UDP's header is whole; cut the header itself short)
        rte_pktmbuf_trim(f[0], 4);
        put<uint16_t>(iph(f[0]) + V6_PLEN, rte_cpu_to_be_16(12));
        const uint64_t u0 = h.total().unsupported;
        h.in(0, f[0]);
        h.in(0, f[1]);
        CHECK(h.out.empty() && h.total().unsupported == u0 + 1 && h.sessions6() == 1);
    }
    {   // Fragments, four workers. The NIC gives every fragment of a datagram
        // to one worker, by the addresses; the flow is another worker's three
        // times in four. The first goes to its owner, the others after it,
        // and the owner's word comes back.
        Harness h(4);
        const uint16_t LANP = h.sh.cfg.ports[LAN].id, WANP = h.sh.cfg.ports[WAN].id;
        unsigned sent = 0, others = 0;
        for (uint16_t i = 0; i < 32; i++) {
            const uint16_t sp = static_cast<uint16_t>(6000 + i);
            const unsigned owner = h.sh.steer.owner6(A6, R6a, rte_cpu_to_be_16(sp), RTE_BE16(53));
            unsigned q = 0;
            for (rte_mbuf* m : cut6(h, LAN, 0x25, A6, sp, R6a, 53, 3000, 1000u + i)) q = nic_rx6_addr(h, LAN, m);
            others += q != owner;
            std::vector<uint8_t> d = joined6(h, WANP, 1000u + i);
            CHECK(h.out.size() == 3 && d.size() == 3000 && jsport(d) == sp && h.w[owner]->fw6.sessions_in_use() > 0);
            h.clear();
            // The answer: in one piece on the owner's queue, then in fragments.
            CHECK(nic_rx6(h, WAN, mk_udp6(h, WAN, 0x99, R6a, 53, A6, sp)) == owner && h.out.size() == 1);
            h.clear();
            for (rte_mbuf* m : cut6(h, WAN, 0x99, R6a, 53, A6, sp, 3000, 2000u + i)) nic_rx6_addr(h, WAN, m);
            d = joined6(h, LANP, 2000u + i);
            CHECK(h.out.size() == 3 && d.size() == 3000 && jsport(d) == 53);
            h.clear();
            sent += 2;
        }
        CHECK(h.sessions6() == 32 && mismatches(h) == 0 && others >= 16 && h.total().frag_fwd == 3 * sent);
        CHECK(h.total().frag_note == 2 * others && h.total().handoff == 6 * others && h.total().frag == 0);
        // A packet with extension headers that the card puts on another queue than its flow's is passed on, and not counted.
        const unsigned owner = h.sh.steer.owner6(A6, R6a, RTE_BE16(6000), RTE_BE16(53));
        const uint64_t ho = h.total().handoff;
        h.in((owner + 1) % 4, with_ext(mk_udp6(h, LAN, 0x25, A6, 6000, R6a, 53), {X6_DSTOPTS}));
        CHECK(h.out.size() == 1 && h.total().handoff == ho + 1 && mismatches(h) == 0);
        h.clear();
        // First fragments of nothing do not push out what the owner said it accepted.
        std::vector<rte_mbuf*> f = cut6(h, WAN, 0x99, R6a, 53, A6, 6001, 3000, 3000);
        unsigned q = nic_rx6_addr(h, WAN, f[0]);
        CHECK(h.out.size() == 1);
        for (uint32_t i = 0; i < 20000; i++) {
            std::vector<rte_mbuf*> junk = cut6(h, WAN, 0x99, R6a, 53, A6, 9, 2000, 50000u + i);
            h.in(q, junk[0]);
            rte_pktmbuf_free(junk[1]);
        }
        nic_rx6_addr(h, WAN, f[1]);
        nic_rx6_addr(h, WAN, f[2]);
        CHECK(h.out.size() == 3 && joined6(h, LANP, 3000).size() == 3000);
    }
    {   // ESP, and any other protocol: a flow of two addresses, opened from inside.
        auto rules = [](Config& c) {
            add_fw(c, "in allow esp to fd00:10::26");
            add_fw(c, "out deny esp to 2606:4700:4700::1111");
        };
        Harness h(4, false, 1024, 65535, true, rules);
        const uint16_t LANP = h.sh.cfg.ports[LAN].id, WANP = h.sh.cfg.ports[WAN].id;
        const uint8_t spi[16] = {0, 0, 0x10, 0x01, 0, 0, 0, 1, 9, 9, 9, 9, 9, 9, 9, 9};
        const uint8_t ips[16] = {0, 0, 0x20, 0x02, 0, 0, 0, 1, 7, 7, 7, 7, 7, 7, 7, 7};  // the other direction has another SPI
        nic_rx6(h, WAN, mk_ip6(h, WAN, 0x99, R6a, A6, X6_ESP, ips, 16));
        CHECK(h.out.empty() && h.total().filtered == 1 && h.sessions6() == 0);
        unsigned q = nic_rx6(h, LAN, mk_ip6(h, LAN, 0x25, A6, R6a, X6_ESP, spi, 16));
        CHECK(h.out.size() == 1 && h.out[0].port == WANP && h.sessions6() == 1);
        CHECK(nic_rx6(h, WAN, mk_ip6(h, WAN, 0x99, R6a, A6, X6_ESP, ips, 16)) == q);
        CHECK(h.out.size() == 2 && h.out[1].port == LANP && dst6(h.out[1].m) == A6 && h.total().handoff == 0);
        h.clear();
        // Another protocol between the same two hosts is another flow, which ESP does not open.
        const uint8_t gre[8] = {0, 0, 0x86, 0xdd, 1, 2, 3, 4};
        nic_rx6(h, WAN, mk_ip6(h, WAN, 0x99, R6a, A6, 47, gre, 8));
        CHECK(h.out.empty() && h.total().filtered == 2);
        nic_rx6(h, LAN, mk_ip6(h, LAN, 0x25, A6, R6a, 47, gre, 8));
        nic_rx6(h, WAN, mk_ip6(h, WAN, 0x99, R6a, A6, 47, gre, 8));
        nic_rx6(h, WAN, mk_ip6(h, WAN, 0x99, R6a, A6, 132, gre, 8));  // nor does it open SCTP
        CHECK(h.out.size() == 2 && h.sessions6() == 2 && h.total().filtered == 3);
        h.clear();
        // The rules: a host the outside may open ESP to, a remote the LAN may not.
        nic_rx6(h, WAN, mk_ip6(h, WAN, 0x99, R6b, B6, X6_ESP, ips, 16));
        CHECK(h.out.size() == 1 && h.out[0].port == LANP && h.sessions6() == 3);
        nic_rx6(h, WAN, mk_ip6(h, WAN, 0x99, R6b, B6, 47, gre, 8));  // the rule says esp
        nic_rx6(h, LAN, mk_ip6(h, LAN, 0x25, A6, R6b, X6_ESP, spi, 16));
        CHECK(h.out.size() == 1 && h.total().filtered == 4 && h.total().fw_out == 1);
        h.clear();
        // Behind destination options too.
        nic_rx6_addr(h, LAN, with_ext(mk_ip6(h, LAN, 0x25, A6, R6a, X6_ESP, spi, 16), {X6_DSTOPTS}));
        CHECK(h.out.size() == 1 && h.sessions6() == 3 && h.total().handoff == 0);
        h.clear();
        // An error about such a flow passes. They last as UDP flows do:
        // 120 s when both sides spoke, 30 s when one did.
        nic_rx6_addr(h, WAN, mk_err6(h, WAN, 0x99, IP6("2001:db8:ffff::1"), A6, I6_UNREACH, mk_ip6(h, LAN, 0x25, A6, R6a, X6_ESP, spi, 16)));
        CHECK(h.out.size() == 1 && h.out[0].port == LANP && h.total().icmp_err == 1);
        h.clear();
        h.advance(31000);
        h.expire_all();
        CHECK(h.sessions6() == 2);  // the one from outside to B was never answered
        h.advance(90000);
        h.expire_all();
        CHECK(h.sessions6() == 0);
    }
    {   // A rule with ports does not match what has none.
        Harness h(1, false, 1024, 65535, true, [](Config& c) { add_fw(c, "in allow to fd00:10::26 port 1-65535"); });
        const uint8_t spi[16] = {0, 0, 0x10, 0x01};
        h.in(0, mk_ip6(h, WAN, 0x99, R6a, B6, X6_ESP, spi, 16));
        h.in(0, mk_echo6(h, WAN, 0x99, R6a, B6, I6_ECHO_REQ, 5));
        CHECK(h.out.empty() && h.total().filtered == 2);
        h.in(0, mk_udp6(h, WAN, 0x99, R6a, 9, B6, 9));
        CHECK(h.out.size() == 1);
        std::string e;
        Firewall fw;
        CHECK(!fw.add("in allow esp to any port 500", e) && fw.add("lan allow esp", e) && fw.add("in allow esp", e));
    }
    {   // A LAN station's share of a worker's IPv6 sessions: by its hardware
        // address, whatever addresses of the prefix it sends from.
        Harness h(1, false, 1024, 65535, true, [](Config& c) { c.max_sessions = 64; c.host_share = 50; add_fw(c, "in allow udp to fd00:10::26 port 7000-7100"); });
        Fw6& fw = h.w[0]->fw6;
        for (uint16_t i = 0; i < 40; i++) {
            In6 from = A6;
            from.b[14] = static_cast<uint8_t>(i);  // forty addresses of one machine
            h.in(0, mk_udp6(h, LAN, 0x25, from, 5000, R6a, static_cast<uint16_t>(1000 + i)));
        }
        CHECK(h.out.size() == 32 && h.total().host_limit == 8 && h.total().no_session == 0 && fw.host_sessions(MAC(0x25)) == 32);
        h.clear();
        // Its flows go on, and another station opens its own.
        h.in(0, mk_udp6(h, LAN, 0x25, A6, 5000, R6a, 1000));
        h.in(0, mk_udp6(h, WAN, 0x99, R6a, 1000, A6, 5000));
        for (uint16_t i = 0; i < 20; i++) h.in(0, mk_udp6(h, LAN, 0x26, B6, 5000, R6a, static_cast<uint16_t>(2000 + i)));
        CHECK(h.out.size() == 22 && h.total().host_limit == 8 && fw.host_sessions(MAC(0x26)) == 20);
        h.clear();
        // What the outside opens to a host is not in that host's share.
        for (uint16_t i = 0; i < 10; i++) h.in(0, mk_udp6(h, WAN, 0x99, R6a, 9, B6, static_cast<uint16_t>(7000 + i)));
        CHECK(h.out.size() == 10 && fw.host_sessions(MAC(0x26)) == 20 && fw.sessions_in_use() == 62);
        h.clear();
        // A flow that ends gives its place back.
        h.advance(31000);  // the unanswered ones; the one that was answered stays
        h.expire_all();
        CHECK(fw.sessions_in_use() == 1 && fw.host_sessions(MAC(0x25)) == 1 && fw.host_sessions(MAC(0x26)) == 0);
        for (uint16_t i = 0; i < 40; i++) h.in(0, mk_udp6(h, LAN, 0x25, A6, static_cast<uint16_t>(6000 + i), R6a, 53));
        CHECK(h.out.size() == 31 && h.total().host_limit == 17);
        h.clear();
        // Stations whose group of four places is taken share one more: many
        // made-up hardware addresses do not get a share each.
        Harness g(1, false, 1024, 65535, true, [](Config& c) { c.max_sessions = 16384; c.host_share = 1; });
        unsigned passed = 0;
        for (unsigned i = 0; i < 6000; i++) {
            rte_mbuf* m = mk_udp6(g, LAN, 0x25, A6, static_cast<uint16_t>(1024 + i), R6a, 53);
            rte_ether_addr& sm = rte_pktmbuf_mtod(m, rte_ether_hdr*)->src_addr;
            sm.addr_bytes[2] = static_cast<uint8_t>(i >> 8);
            sm.addr_bytes[3] = static_cast<uint8_t>(i);
            g.in(0, m);
            passed += static_cast<unsigned>(g.out.size());
            g.clear();
        }
        // 6000 stations, one flow each: 4096 places and the crowd's 163 flows at most.
        CHECK(passed < 6000 && passed >= 163 && passed <= 4096 + 163 && g.total().host_limit == 6000 - passed && g.total().no_session == 0);
        // No share at 100 per cent.
        Harness n(1, false, 1024, 65535, true, [](Config& c) { c.max_sessions = 64; });
        for (uint16_t i = 0; i < 70; i++) n.in(0, mk_udp6(n, LAN, 0x25, A6, static_cast<uint16_t>(6000 + i), R6a, 53));
        CHECK(n.out.size() == 64 && n.total().host_limit == 0 && n.total().no_session == 6);
    }
}


// ---- fast path: bursts, guesses, checksum verdict, clock ---------------------

static rte_mbuf* copy_of(rte_mbuf* m) {
    rte_mbuf* c = rte_pktmbuf_alloc(g_pool);
    std::memcpy(rte_pktmbuf_append(c, rte_pktmbuf_data_len(m)), rte_pktmbuf_mtod(m, void*), rte_pktmbuf_data_len(m));
    c->port = m->port;
    c->ol_flags = m->ol_flags;
    c->packet_type = m->packet_type;
    return c;
}

// The same traffic through two routers: one takes it frame by frame, without
// the look-ahead pass (Worker::ingress), the other in bursts of 32. Every
// frame sent and every counter must be the same. The traffic is random but
// repeatable, and mixes what the look-ahead has guesses for (established TCP
// and UDP flows) with what it must not get wrong: new flows, two packets of a
// new flow in one burst, replies, unsolicited packets, hairpins, ICMP, ARP,
// IPv6, tagged and broken frames, and sessions that expire between bursts.
static void test_burst_equals_single(bool eif, void (*setup)(Config&)) {
    Harness one(1, eif, 1024, 65535, true, setup), many(1, eif, 1024, 65535, true, setup);
    struct Seen { uint8_t proto; uint16_t pp; rte_be32_t rip; uint16_t rport; };
    std::vector<Seen> seen;         // translated packets that left by the WAN port: replies are made from them
    struct Seen6 { In6 inside, remote; uint16_t iport, rport; };
    std::vector<Seen6> seen6;
    std::vector<rte_mbuf*> pending;  // copies waiting for the router that works in bursts
    uint64_t rng = 0x9E3779B97F4A7C15ull + eif;
    auto rnd = [&rng](unsigned n) { rng ^= rng << 13; rng ^= rng >> 7; rng ^= rng << 17; return static_cast<unsigned>(rng % n); };
    const rte_be32_t hosts[2] = {A, B}, remotes[3] = {R1, R2, IP4(9, 9, 9, 9)};
    const In6 hosts6[2] = {A6, B6}, remotes6[2] = {R6a, R6b};
    unsigned compared = 0, mismatches = 0;
    // Gives the burst to the second router and compares what the two have
    // sent since the last time: the same frames in the same order on each
    // port. (Between the ports the order differs: a burst is flushed port by
    // port.)
    auto compare = [&] {
        many.in_burst(0, pending);
        for (uint16_t port = 0; port < 2; port++) {
            std::vector<rte_mbuf*> a, b;
            for (Out& o : one.out) if (o.port == port) a.push_back(o.m);
            for (Out& o : many.out) if (o.port == port) b.push_back(o.m);
            if (a.size() != b.size()) mismatches++;
            for (size_t i = 0; i < a.size() && i < b.size(); i++, compared++)
                if (rte_pktmbuf_data_len(a[i]) != rte_pktmbuf_data_len(b[i]) ||
                    std::memcmp(rte_pktmbuf_mtod(a[i], void*), rte_pktmbuf_mtod(b[i], void*), rte_pktmbuf_data_len(a[i])) != 0)
                    mismatches++;
        }
        one.clear(); many.clear();
    };

    for (unsigned k = 0; k < 6400; k++) {
        if (k % 32 == 0 && k) {
            compare();
            if (k % 640 == 0) {  // let some sessions expire: UDP after 120 s, closed TCP after 10 s
                unsigned step = k % 1280 == 0 ? 130000 : 11000;
                one.advance(step); many.advance(step);
                one.expire_all(); many.expire_all();
            }
        }
        unsigned h = rnd(2), r = rnd(3), kind = rnd(100);
        uint8_t hmac = h ? 0x26 : 0x25;
        uint16_t sp = static_cast<uint16_t>(5000 + rnd(12)), dp = static_cast<uint16_t>(rnd(2) ? 53 : 443);
        rte_mbuf* m;
        if (kind < 35) {
            m = mk_udp(one, LAN, hmac, hosts[h], sp, remotes[r], dp);
        } else if (kind < 50) {
            static const uint8_t flags[] = {TCP_SYN, TCP_ACK, TCP_ACK, TCP_ACK, TCP_FIN | TCP_ACK, TCP_RST};
            m = mk_tcp(one, LAN, hmac, hosts[h], sp, remotes[r], dp, flags[rnd(6)]);
        } else if (kind < 72 && !seen.empty()) {  // a reply to something that went out
            const Seen& x = seen[rnd(static_cast<unsigned>(seen.size()))];
            if (x.proto == IPPROTO_UDP) m = mk_udp(one, WAN, 0x99, x.rip, x.rport, WAN_IP, x.pp);
            else m = mk_tcp(one, WAN, 0x99, x.rip, x.rport, WAN_IP, x.pp, rnd(8) ? TCP_ACK : TCP_FIN | TCP_ACK);
        } else if (kind < 77 && !seen.empty()) {  // from another remote to a mapped port: filtering decides
            const Seen& x = seen[rnd(static_cast<unsigned>(seen.size()))];
            m = mk_udp(one, WAN, 0x99, IP4(77, 1, 2, 3), 4000, WAN_IP, x.pp);
        } else if (kind < 80) {                   // to a port that may be nobody's, or a forward
            m = mk_udp(one, WAN, 0x99, R1, 53, WAN_IP, static_cast<uint16_t>(rnd(2) ? 5353 : 2000 + rnd(60000)));
        } else if (kind < 83) {
            m = mk_echo(one, LAN, hmac, hosts[h], remotes[r], 8, static_cast<uint16_t>(100 + rnd(4)));
        } else if (kind < 85 && !seen.empty()) {  // hairpin: a LAN host talks to a mapped public port
            const Seen& x = seen[rnd(static_cast<unsigned>(seen.size()))];
            m = mk_udp(one, LAN, hmac, hosts[h], sp, WAN_IP, x.pp);
        } else if (kind < 87) {
            m = mk_arp(hosts[h], LAN_IP, hmac);
        } else if (kind < 92) {
            m = mk_udp6(one, LAN, hmac, hosts6[h], sp, remotes6[r % 2], dp);
        } else if (kind < 96 && !seen6.empty()) {
            const Seen6& x = seen6[rnd(static_cast<unsigned>(seen6.size()))];
            m = mk_udp6(one, WAN, 0x99, x.remote, x.rport, x.inside, x.iport);
        } else if (kind < 97) {                   // IPv6 from outside that nobody asked for
            m = mk_udp6(one, WAN, 0x99, remotes6[0], 53, hosts6[h], 6000);
        } else if (kind == 97) {                  // header checksum wrong
            m = mk_udp(one, LAN, hmac, hosts[h], sp, remotes[r], dp);
            iph(m)[IPH_CSUM] ^= 0x40;
        } else if (kind == 98) {
            m = mk_udp(one, LAN, hmac, hosts[h], sp, remotes[r], dp, rnd(2) ? 1 : 64, rnd(2) ? (rnd(2) ? 0x2000 : 185) : 0);  // TTL 1, or a first or a later fragment
        } else {                                  // a tag on an untagged network
            m = tagged(mk_udp(one, LAN, hmac, hosts[h], sp, remotes[r], dp), 77);
        }
        pending.push_back(copy_of(m));
        size_t before = one.out.size();
        one.w[0]->ingress(m, one.now);
        one.pump();
        for (size_t i = before; i < one.out.size(); i++) {
            rte_mbuf* o = one.out[i].m;
            if (one.out[i].port != 1) continue;
            if (etype(o) == RTE_ETHER_TYPE_IPV4 && (iph(o)[IPH_PROTO] == IPPROTO_UDP || iph(o)[IPH_PROTO] == IPPROTO_TCP)) {
                if (seen.size() < 4096) seen.push_back({iph(o)[IPH_PROTO], sport(o), dst(o), dport(o)});
            } else if (etype(o) == RTE_ETHER_TYPE_IPV6 && iph(o)[V6_NH] == IPPROTO_UDP && seen6.size() < 1024) {
                const uint8_t* l4 = iph(o) + V6_HDR;
                seen6.push_back({ld6(iph(o) + V6_SRC), ld6(iph(o) + V6_DST), rte_be_to_cpu_16(ld16(l4)), rte_be_to_cpu_16(ld16(l4 + 2))});
            }
        }
    }
    compare();
    CHECK(mismatches == 0);
    CHECK(compared > 3000);  // the traffic did get through, so there was something to compare
    CHECK(std::memcmp(&one.w[0]->st, &many.w[0]->st, sizeof(WorkerStats)) == 0);
    CHECK(one.sessions() == many.sessions() && one.mappings() == many.mappings() && one.sessions6() == many.sessions6());
    CHECK(one.sessions() > 0 && one.sessions6() > 0);
    const WorkerStats& st = one.w[0]->st;  // every kind of packet above did occur
    CHECK(st.hairpin && st.bad_csum && st.frag_fwd && st.frag_wait && st.ttl && st.wrong_vlan && st.v6_fwd && st.filtered && st.local_echo == 0);
    CHECK(one.w[0]->nat.st.sess_expired > 0 && one.w[0]->nat.st.map_freed > 0);
}

static void test_bursts() {
    test_burst_equals_single(false, nullptr);
    test_burst_equals_single(true, nullptr);
    test_burst_equals_single(false, [](Config& c) {  // with rules that have no sessions, and a firewall
        add_fwd(c, "udp:5353:192.168.10.25:53");
        c.snat.dmz = B;
        add_fw(c, "out deny udp to 9.9.9.9 port 443");
        add_fw(c, "in deny from 77.0.0.0/8");
    });

    {   // Several workers, each given the bursts of its own flows as the NIC
        // gives them: everything is forwarded, nothing is handed over.
        Harness h(4);
        std::vector<rte_mbuf*> q[4];
        for (int round = 0; round < 3; round++) {  // new flows, then established ones twice
            for (uint16_t sp = 5000; sp < 5128; sp++) {
                unsigned owner = h.sh.steer.inside(A, rte_cpu_to_be_16(sp));
                q[owner].push_back(mk_udp(h, LAN, 0x25, A, sp, R1, 53));
                if (q[owner].size() == BURST) h.in_burst(owner, q[owner]);
            }
            for (unsigned w = 0; w < 4; w++) if (!q[w].empty()) h.in_burst(w, q[w]);
            CHECK(h.out.size() == 128 && h.total().handoff == 0 && h.sessions() == 128);
            for (Out& o : h.out) CHECK(src(o.m) == WAN_IP && csums_ok(o.m));
            h.clear();
        }
    }
    {   // A guess is only a guess. One that names an entry which has since
        // gone, or been given to another flow, is not used.
        Harness h(1);
        Nat& nat = h.w[0]->nat;
        rte_be16_t ip5000 = rte_cpu_to_be_16(5000), ip5001 = rte_cpu_to_be_16(5001), r53 = rte_cpu_to_be_16(53);
        uint16_t pp = nat.map_out(P_UDP, A, ip5000);
        Session* s = nat.session(P_UDP, pp, R1, r53, true, h.now);
        CHECK(pp && s);
        MapKey mk{A, ip5000, P_UDP, 0};
        SesKey sk{R1, r53, static_cast<uint16_t>(pp), P_UDP, 0, {0, 0}};
        PubRef gpp = 0;
        const Session* gs = nullptr;
        nat.guess_out(&mk, 1, &gpp);
        nat.guess_sessions(&sk, 1, &gs);
        CHECK(gpp == pp && gs == s);
        CHECK(nat.find_out(P_UDP, A, ip5000, gpp) == pp && nat.session(P_UDP, pp, R1, r53, false, h.now, gs) == s);
        // A guess for another key: the right answer still comes out.
        CHECK(nat.find_out(P_UDP, A, ip5001, gpp) == 0 && nat.find_out(P_UDP, B, ip5000, gpp) == 0);
        CHECK(nat.session(P_UDP, pp, R2, r53, false, h.now, gs) == nullptr);
        CHECK(nat.session(P_TCP, pp, R1, r53, false, h.now, gs) == nullptr);
        // The session expires, and the mapping with it: the old guesses name free entries.
        h.now += 121000;
        nat.expire(h.now, true);
        CHECK(nat.sessions_in_use() == 0 && nat.mappings_in_use() == 0);
        CHECK(nat.find_out(P_UDP, A, ip5000, gpp) == 0 && nat.session(P_UDP, pp, R1, r53, false, h.now, gs) == nullptr);
        // The same session entry now serves another flow: the old guess must not give it to the old key.
        uint16_t pp2 = nat.map_out(P_UDP, B, ip5001);
        Session* s2 = nat.session(P_UDP, pp2, R2, r53, true, h.now);
        CHECK(s2 == s && pp2 != pp);  // the entry was reused (most recently freed first), the port was not (FIFO)
        CHECK(nat.session(P_UDP, pp, R1, r53, false, h.now, gs) == nullptr);
        CHECK(nat.session(P_UDP, pp2, R2, r53, false, h.now, gs) == s2);
        // Keys that are not in the tables give no guess.
        MapKey none{IP4(192, 168, 10, 99), ip5000, P_TCP, 0};
        nat.guess_out(&none, 1, &gpp);
        nat.guess_sessions(&sk, 1, &gs);
        CHECK(gpp == 0 && gs == nullptr);
    }
    {   // The same for the IPv6 firewall table.
        Harness h(1);
        Fw6& fw = h.w[0]->fw6;
        Flow6Key k{}, other{};
        k.inside = A6; k.remote = R6a; k.inside_port = rte_cpu_to_be_16(5000); k.remote_port = rte_cpu_to_be_16(53); k.proto = P_UDP;
        other = k; other.remote = R6b;
        Session6* s = fw.open(k, h.now);
        const Session6* g = nullptr;
        fw.guess(&k, 1, &g);
        CHECK(s && g == s && fw.find(k, g) == s && fw.find(other, g) == nullptr);
        fw.guess(&other, 1, &g);
        CHECK(g == nullptr);
        h.now += 121000;
        fw.expire(h.now, true);
        CHECK(fw.find(k, s) == nullptr);
        CHECK(fw.open(other, h.now) == s && fw.find(k, s) == nullptr && fw.find(other, s) == s);
    }
    // The entries are laid out so that one never crosses a cache line: the look-ahead fetches one line per entry.
    CHECK(sizeof(Session) == 32 && alignof(Session) == 32 && sizeof(Session6) == 64 && alignof(Session6) == 64);
}

// The IPv4 header checksum: the NIC's "good" is taken when it is about the
// header the router reads; everything else is computed.
static void test_ip_checksum() {
    Harness h(1);
    const uint32_t v4 = RTE_PTYPE_L2_ETHER | RTE_PTYPE_L3_IPV4_EXT_UNKNOWN | RTE_PTYPE_L4_UDP;
    auto pkt = [&h](bool right, uint64_t flags, uint32_t ptype) {
        rte_mbuf* m = mk_udp(h, LAN, 0x25, A, 5000, R1, 53);
        if (!right) iph(m)[IPH_TTL] ^= 1;  // header changed, checksum not
        m->ol_flags = flags;
        m->packet_type = ptype;
        return m;
    };
    auto passes = [&h](rte_mbuf* m) {
        h.in(0, m);
        bool sent = h.out.size() == 1;
        h.clear();
        return sent;
    };
    // No verdict (a device that does not verify): computed.
    CHECK(passes(pkt(true, 0, 0)));
    CHECK(!passes(pkt(false, 0, 0)) && h.total().bad_csum == 1);
    CHECK(!passes(pkt(false, RTE_MBUF_F_RX_IP_CKSUM_NONE, v4)) && h.total().bad_csum == 2 && h.total().csum_sw == 3);
    // "Good" from a NIC that saw an IPv4 packet: taken, nothing is computed.
    // (A wrong header marked good only shows here that the flag is what decides.)
    CHECK(passes(pkt(true, RTE_MBUF_F_RX_IP_CKSUM_GOOD, v4)));
    CHECK(passes(pkt(false, RTE_MBUF_F_RX_IP_CKSUM_GOOD, v4)) && h.total().bad_csum == 2 && h.total().csum_sw == 3);
    // "Good" without the NIC saying it saw IPv4, or about a tunnelled packet
    // (then the flag is about the inner header): computed.
    CHECK(!passes(pkt(false, RTE_MBUF_F_RX_IP_CKSUM_GOOD, 0)));
    CHECK(!passes(pkt(false, RTE_MBUF_F_RX_IP_CKSUM_GOOD, RTE_PTYPE_L2_ETHER | RTE_PTYPE_L3_IPV6)));
    CHECK(!passes(pkt(false, RTE_MBUF_F_RX_IP_CKSUM_GOOD, v4 | RTE_PTYPE_TUNNEL_GRE | RTE_PTYPE_INNER_L3_IPV4)));
    CHECK(passes(pkt(true, RTE_MBUF_F_RX_IP_CKSUM_GOOD, v4 | RTE_PTYPE_TUNNEL_GRE | RTE_PTYPE_INNER_L3_IPV4)));
    CHECK(h.total().bad_csum == 5);
    // "Bad" is checked before it is believed: a NIC that is wrong cannot make the router drop a good packet.
    CHECK(passes(pkt(true, RTE_MBUF_F_RX_IP_CKSUM_BAD, v4)));
    CHECK(!passes(pkt(false, RTE_MBUF_F_RX_IP_CKSUM_BAD, v4)) && h.total().bad_csum == 6 && h.total().csum_sw == 9);
    // From the WAN too, and a wrong checksum creates no state.
    rte_mbuf* m = mk_udp(h, WAN, 0x99, R1, 53, WAN_IP, 40000);
    iph(m)[IPH_CSUM] ^= 0xff;
    h.in(0, m);
    CHECK(h.out.empty() && h.total().bad_csum == 7 && h.total().no_mapping == 0);
    // A hairpinned packet goes through the WAN side of the path with the
    // verdict of its reception still on it; it is verified once, on arrival.
    Harness e(1, true);
    e.in(0, mk_udp(e, LAN, 0x25, A, 5000, R1, 53));
    uint16_t pa = e.out.size() == 1 ? sport(e.out[0].m) : 0;
    e.clear();
    rte_mbuf* hp = mk_udp(e, LAN, 0x26, B, 6000, WAN_IP, pa);
    hp->ol_flags = RTE_MBUF_F_RX_IP_CKSUM_NONE;
    hp->packet_type = v4;
    unsigned sw = e.total().csum_sw;
    e.in(0, hp);
    CHECK(e.out.size() == 1 && e.total().hairpin == 1 && e.total().bad_csum == 0 && csums_ok(e.out[0].m) &&
          e.total().csum_sw == sw + 1);

    // The 20-byte sum against the general one, on headers with and without options.
    uint64_t rng = 12345;
    unsigned wrong = 0;
    for (int i = 0; i < 20000; i++) {
        uint8_t hd[24];
        for (uint8_t& b : hd) { rng = rng * 6364136223846793005ull + 1442695040888963407ull; b = static_cast<uint8_t>(rng >> 56); }
        hd[0] = i % 4 == 0 ? 0x46 : 0x45;
        unsigned len = (hd[0] & 0xf) * 4u;
        if (i % 2) { put<uint16_t>(hd + IPH_CSUM, 0); put<uint16_t>(hd + IPH_CSUM, static_cast<uint16_t>(~rte_raw_cksum(hd, len))); }
        if (i % 16 == 1) {  // a sum without carries
            std::memset(hd + 1, 0, len - 1);
            put<uint16_t>(hd + IPH_CSUM, static_cast<uint16_t>(~rte_raw_cksum(hd, len)));
        }
        wrong += ip_hdr_csum_ok(hd) != (rte_raw_cksum(hd, len) == 0xffff);
        if (i % 2) wrong += !ip_hdr_csum_ok(hd);
    }
    CHECK(wrong == 0);
}

// The clock: the multiplication that replaces the division stays within one
// part in 10^9 of it, below, and never goes backwards.
// ---- jumbo frames on the LAN -------------------------------------------------

// An IPv4 packet of ip_len bytes from a LAN host, in a buffer that holds a
// jumbo frame: UDP from port sp to port dp, or an echo request with
// identifier sp when dp is 0. opt: bytes of IP options (no-operation ones).
// trailer: bytes in the frame after the packet.
static rte_mbuf* mk_big(Harness& h, uint8_t smac, rte_be32_t sip, uint16_t sp, rte_be32_t dip, uint16_t dp, unsigned ip_len,
                        bool df, unsigned opt = 0, unsigned trailer = 0) {
    rte_mbuf* m = rte_pktmbuf_alloc(g_big);
    auto* d = reinterpret_cast<uint8_t*>(rte_pktmbuf_append(m, static_cast<uint16_t>(14 + ip_len + trailer)));
    std::memset(d, 0xee, 14 + ip_len + trailer);
    auto* eth = reinterpret_cast<rte_ether_hdr*>(d);
    eth->dst_addr = h.sh.mac[LAN];
    eth->src_addr = MAC(smac);
    eth->ether_type = RTE_BE16(RTE_ETHER_TYPE_IPV4);
    uint8_t* ip = d + 14;
    const unsigned ihl = 20 + opt, l4len = ip_len - ihl;
    std::memset(ip, 0, 20);
    std::memset(ip + 20, 1, opt);
    ip[0] = static_cast<uint8_t>(0x40 | ihl / 4);
    put<uint16_t>(ip + IPH_TOTLEN, rte_cpu_to_be_16(static_cast<uint16_t>(ip_len)));
    put<uint16_t>(ip + 4, RTE_BE16(0x1234));
    put<uint16_t>(ip + IPH_FRAG, rte_cpu_to_be_16(df ? 0x4000 : 0));
    ip[IPH_TTL] = 64;
    ip[IPH_PROTO] = dp ? IPPROTO_UDP : IPPROTO_ICMP;
    put(ip + IPH_SRC, sip);
    put(ip + IPH_DST, dip);
    put<uint16_t>(ip + IPH_CSUM, static_cast<uint16_t>(~rte_raw_cksum(ip, ihl)));
    uint8_t* l4 = ip + ihl;
    for (unsigned i = 0; i < l4len; i++) l4[i] = static_cast<uint8_t>(i * 31 + 7);
    if (dp) {
        put<uint16_t>(l4, rte_cpu_to_be_16(sp));
        put<uint16_t>(l4 + 2, rte_cpu_to_be_16(dp));
        put<uint16_t>(l4 + 4, rte_cpu_to_be_16(static_cast<uint16_t>(l4len)));
        put<uint16_t>(l4 + UDP_CSUM, 0);
        put<uint16_t>(l4 + UDP_CSUM, rte_ipv4_udptcp_cksum(reinterpret_cast<rte_ipv4_hdr*>(ip), l4));
    } else {
        l4[0] = 8; l4[1] = 0;
        put<uint16_t>(l4 + ICMP_ID, rte_cpu_to_be_16(sp));
        put<uint16_t>(l4 + ICMP_CSUM, 0);
        put<uint16_t>(l4 + ICMP_CSUM, static_cast<uint16_t>(~rte_raw_cksum(l4, l4len)));
    }
    m->port = h.sh.cfg.ports[LAN].id;
    return m;
}
static rte_mbuf* mk_big_udp6(Harness& h, uint8_t smac, const In6& sip, uint16_t sp, const In6& dip, uint16_t dp,
                             unsigned ip_len, unsigned trailer = 0) {
    rte_mbuf* m = rte_pktmbuf_alloc(g_big);
    auto* d = reinterpret_cast<uint8_t*>(rte_pktmbuf_append(m, static_cast<uint16_t>(14 + ip_len + trailer)));
    std::memset(d, 0xee, 14 + ip_len + trailer);
    auto* eth = reinterpret_cast<rte_ether_hdr*>(d);
    eth->dst_addr = h.sh.mac[LAN];
    eth->src_addr = MAC(smac);
    eth->ether_type = RTE_BE16(RTE_ETHER_TYPE_IPV6);
    uint8_t* ip = d + 14;
    std::memset(ip, 0, 40);
    ip[0] = 0x60;
    put<uint16_t>(ip + V6_PLEN, rte_cpu_to_be_16(static_cast<uint16_t>(ip_len - 40)));
    ip[V6_NH] = IPPROTO_UDP;
    ip[V6_HLIM] = 64;
    put(ip + V6_SRC, sip);
    put(ip + V6_DST, dip);
    uint8_t* l4 = ip + 40;
    for (unsigned i = 0; i < ip_len - 40; i++) l4[i] = static_cast<uint8_t>(i * 31 + 7);
    put<uint16_t>(l4, rte_cpu_to_be_16(sp));
    put<uint16_t>(l4 + 2, rte_cpu_to_be_16(dp));
    put<uint16_t>(l4 + 4, rte_cpu_to_be_16(static_cast<uint16_t>(ip_len - 40)));
    m->port = h.sh.cfg.ports[LAN].id;
    return seal6(m);
}

// The LAN takes jumbo frames, the WAN link does not: what fits is forwarded
// untouched, what does not is fragmented once translated, or refused with the
// ICMP error that tells the sender the size to use. Nothing longer than 1500
// bytes is ever sent on the WAN port; what stays on the LAN keeps its size.
static void test_jumbo() {
    auto setup = [](Config& c) {
        c.lan_mtu = 9000;
        add_fwd(c, "udp:7000:192.168.10.26:7000");
    };
    Harness h(1, false, 1024, 65535, true, setup);
    const uint16_t LANP = h.sh.cfg.ports[LAN].id, WANP = h.sh.cfg.ports[WAN].id;

    // "Don't fragment" set: fragmentation needed, with the MTU of the WAN link and the packet as it was sent. No state.
    h.in(0, mk_big(h, 0x25, A, 5000, R1, 53, 3000, true));
    CHECK(h.out.size() == 1 && h.total().too_big == 1 && h.mappings() == 0 && h.sessions() == 0);
    if (h.out.size() == 1) {
        rte_mbuf* o = h.out[0].m;
        CHECK(h.out[0].port == LANP && src(o) == LAN_IP && dst(o) == A && same_mac(edst(o), MAC(0x25)) && csums_ok(o));
        CHECK(l4h(o)[0] == 3 && l4h(o)[1] == 4 && rte_be_to_cpu_16(ld16(l4h(o) + 6)) == 1500);
        const uint8_t* q = l4h(o) + 8;
        CHECK(ld32(q + IPH_SRC) == A && ld32(q + IPH_DST) == R1 && rte_be_to_cpu_16(ld16(q + IPH_TOTLEN)) == 3000 &&
              rte_be_to_cpu_16(ld16(q + 20)) == 5000 && q[IPH_TTL] == 64);
        CHECK(rte_be_to_cpu_16(ld16(iph(o) + IPH_TOTLEN)) == 20 + 8 + 28);
    }
    h.clear();

    // Allowed to be fragmented: translated, then three fragments that together are the datagram.
    h.in(0, mk_big(h, 0x25, A, 5000, R1, 53, 3000, false));
    CHECK(h.out.size() == 3 && h.total().frag_out == 1 && h.total().too_big == 1 && h.mappings() == 1 && h.sessions() == 1);
    uint16_t pub = 0;
    if (h.out.size() == 3) {
        std::vector<uint8_t> whole(20);
        const unsigned want_len[3] = {1500, 1500, 40}, want_frag[3] = {0x2000, 0x2000 | 185, 370};
        for (unsigned i = 0; i < 3; i++) {
            rte_mbuf* o = h.out[i].m;
            uint8_t* ip = iph(o);
            CHECK(h.out[i].port == WANP && o->nb_segs == 1 && rte_pktmbuf_pkt_len(o) == RTE_MAX(14u + want_len[i], 60u));
            CHECK(same_mac(edst(o), MAC(0x99)) && etype(o) == RTE_ETHER_TYPE_IPV4 && ip[0] == 0x45);
            CHECK(rte_be_to_cpu_16(ld16(ip + IPH_TOTLEN)) == want_len[i] && rte_be_to_cpu_16(ld16(ip + IPH_FRAG)) == want_frag[i]);
            CHECK(src(o) == WAN_IP && dst(o) == R1 && ip[IPH_TTL] == 63 && ld16(ip + 4) == RTE_BE16(0x1234) &&
                  ip[IPH_PROTO] == IPPROTO_UDP && rte_raw_cksum(ip, 20) == 0xffff);
            if (i == 0) std::memcpy(whole.data(), ip, 20);
            whole.insert(whole.end(), ip + 20, ip + want_len[i]);
        }
        CHECK(whole.size() == 3000);
        // Put together again: a valid datagram from the public endpoint, the payload untouched.
        put<uint16_t>(whole.data() + IPH_TOTLEN, rte_cpu_to_be_16(3000));
        put<uint16_t>(whole.data() + IPH_FRAG, 0);
        const uint8_t* l4 = whole.data() + 20;
        pub = rte_be_to_cpu_16(ld16(l4));
        CHECK(pub >= 1024 && rte_be_to_cpu_16(ld16(l4 + 2)) == 53 && rte_be_to_cpu_16(ld16(l4 + 4)) == 2980);
        CHECK(rte_ipv4_udptcp_cksum_verify(reinterpret_cast<const rte_ipv4_hdr*>(whole.data()), l4) == 0);
        bool same = true;
        for (unsigned i = 8; i < 2980; i++) same = same && l4[i] == static_cast<uint8_t>(i * 31 + 7);
        CHECK(same);
    }
    h.clear();
    // The answer finds the mapping the fragmented datagram created.
    h.in(0, mk_udp(h, WAN, 0x99, R1, 53, WAN_IP, pub));
    CHECK(h.out.size() == 1 && h.out[0].port == LANP && dst(h.out[0].m) == A && dport(h.out[0].m) == 5000);
    h.clear();

    // The limit is the IP packet, not the frame: 1500 bytes pass whole, also
    // with bytes after the packet (they are cut off); 1501 do not.
    h.in(0, mk_big(h, 0x25, A, 5001, R1, 53, 1500, true));
    CHECK(h.out.size() == 1 && h.out[0].port == WANP && rte_pktmbuf_pkt_len(h.out[0].m) == 1514 && csums_ok(h.out[0].m) &&
          src(h.out[0].m) == WAN_IP);
    h.clear();
    h.in(0, mk_big(h, 0x25, A, 5001, R1, 53, 1500, true, 0, 600));
    CHECK(h.out.size() == 1 && h.out[0].port == WANP && rte_pktmbuf_pkt_len(h.out[0].m) == 1514 && csums_ok(h.out[0].m));
    h.clear();
    h.in(0, mk_big(h, 0x25, A, 5001, R1, 53, 1501, true));
    CHECK(h.out.size() == 1 && h.out[0].port == LANP && l4h(h.out[0].m)[0] == 3 && h.total().too_big == 2);
    h.clear();
    h.in(0, mk_big(h, 0x25, A, 5001, R1, 53, 1501, false));  // one byte too long: a second fragment of 21 bytes
    CHECK(h.out.size() == 2 && h.total().frag_out == 2);
    if (h.out.size() == 2)
        CHECK(rte_be_to_cpu_16(ld16(iph(h.out[1].m) + IPH_TOTLEN)) == 21 && rte_be_to_cpu_16(ld16(iph(h.out[1].m) + IPH_FRAG)) == 185 &&
              rte_pktmbuf_pkt_len(h.out[1].m) == 60);
    h.clear();
    // The largest packet of the LAN link: seven fragments, none above 1500.
    h.in(0, mk_big(h, 0x25, A, 5001, R1, 53, 9000, false));
    CHECK(h.out.size() == 7);
    unsigned sum = 0;
    for (Out& o : h.out) {
        CHECK(o.port == WANP && rte_pktmbuf_pkt_len(o.m) <= 1514);
        sum += rte_be_to_cpu_16(ld16(iph(o.m) + IPH_TOTLEN)) - 20;
    }
    CHECK(sum == 8980);
    h.clear();

    // A header with options is not cut: dropped when it may be fragmented, refused with the error when it may not.
    h.in(0, mk_big(h, 0x25, A, 5002, R1, 53, 3000, false, 4));
    CHECK(h.out.empty() && h.total().too_big == 3 && h.total().frag_out == 3);
    h.in(0, mk_big(h, 0x25, A, 5002, R1, 53, 3000, true, 4));
    CHECK(h.out.size() == 1 && h.total().too_big == 4);
    if (h.out.size() == 1) {
        rte_mbuf* o = h.out[0].m;
        CHECK(l4h(o)[0] == 3 && l4h(o)[1] == 4 && csums_ok(o) && rte_be_to_cpu_16(ld16(iph(o) + IPH_TOTLEN)) == 20 + 8 + 24 + 8);
        CHECK(rte_be_to_cpu_16(ld16(l4h(o) + 8 + 24)) == 5002);
    }
    h.clear();
    CHECK(h.mappings() == 2);  // ports 5000 and 5001: none of the refused packets left a trace

    // A ping too long for the WAN link, "don't fragment" set and not set.
    h.in(0, mk_big(h, 0x25, A, 77, R1, 0, 4000, true));
    CHECK(h.out.size() == 1 && h.out[0].port == LANP && l4h(h.out[0].m)[0] == 3 && l4h(h.out[0].m)[1] == 4);
    h.clear();
    h.in(0, mk_big(h, 0x25, A, 77, R1, 0, 4000, false));
    CHECK(h.out.size() == 3 && h.out[0].port == WANP && l4h(h.out[0].m)[0] == 8 && src(h.out[0].m) == WAN_IP);
    h.clear();

    // What stays on the LAN keeps its size: a hairpinned datagram to a forwarded port, a ping to the router.
    h.in(0, mk_big(h, 0x25, A, 5003, WAN_IP, 7000, 8000, true));
    CHECK(h.out.size() == 1 && h.total().hairpin == 1);
    if (h.out.size() == 1) {
        rte_mbuf* o = h.out[0].m;
        CHECK(h.out[0].port == LANP && src(o) == WAN_IP && dst(o) == B && dport(o) == 7000 && csums_ok(o));
        CHECK(rte_pktmbuf_pkt_len(o) == 8014 && rte_be_to_cpu_16(ld16(iph(o) + IPH_TOTLEN)) == 8000 && same_mac(edst(o), MAC(0x26)));
    }
    h.clear();
    h.in(0, mk_big(h, 0x25, A, 78, LAN_IP, 0, 9000, true));
    CHECK(h.out.size() == 1 && h.total().local_echo == 1);
    if (h.out.size() == 1) {
        rte_mbuf* o = h.out[0].m;
        CHECK(h.out[0].port == LANP && src(o) == LAN_IP && dst(o) == A && l4h(o)[0] == 0 && csums_ok(o) &&
              rte_pktmbuf_pkt_len(o) == 9014);
    }
    h.clear();
    const uint64_t too_big4 = h.total().too_big;

    // IPv6 is never fragmented by a router: Packet Too Big, before the firewall keeps anything.
    h.in(0, mk_big_udp6(h, 0x25, A6, 5000, R6a, 53, 3000));
    CHECK(h.out.size() == 1 && h.total().too_big == too_big4 + 1 && h.sessions6() == 0 && h.total().v6_fwd == 0);
    if (h.out.size() == 1) {
        rte_mbuf* o = h.out[0].m;
        CHECK(h.out[0].port == LANP && src6(o) == LAN6 && dst6(o) == A6 && same_mac(edst(o), MAC(0x25)) && csum6_ok(o));
        CHECK(l6h(o)[0] == I6_TOO_BIG && l6h(o)[1] == 0 && rte_be_to_cpu_32(ld32(l6h(o) + 4)) == 1500);
        CHECK(plen6(o) == 1240 && 40 + plen6(o) == 1280);  // as much of the packet as the minimum MTU allows
        const uint8_t* q = l6h(o) + 8;
        CHECK(ld6(q + V6_SRC) == A6 && ld6(q + V6_DST) == R6a && q[V6_HLIM] == 64 && rte_be_to_cpu_16(ld16(q + 40)) == 5000);
    }
    h.clear();
    h.in(0, mk_big_udp6(h, 0x25, A6, 5000, R6a, 53, 1500));
    CHECK(h.out.size() == 1 && h.out[0].port == WANP && rte_pktmbuf_pkt_len(h.out[0].m) == 1514 && csum6_ok(h.out[0].m));
    h.clear();
    h.in(0, mk_big_udp6(h, 0x25, A6, 5000, R6a, 53, 1500, 300));
    CHECK(h.out.size() == 1 && h.out[0].port == WANP && rte_pktmbuf_pkt_len(h.out[0].m) == 1514 && csum6_ok(h.out[0].m));
    h.clear();
    h.in(0, mk_big_udp6(h, 0x25, A6, 5000, R6a, 53, 1501));
    CHECK(h.out.size() == 1 && h.out[0].port == LANP && l6h(h.out[0].m)[0] == I6_TOO_BIG && h.total().too_big == too_big4 + 2);
    h.clear();

    // The advertisement announces the MTU of the LAN link.
    h.in(0, mk_rs(h, LAN, 0x25));
    CHECK(h.out.size() == 1);
    if (h.out.size() == 1)
        CHECK(nd_opt(h.out[0].m, 16, 5) && rte_be_to_cpu_32(ld32(nd_opt(h.out[0].m, 16, 5) + 2)) == 9000);
    h.clear();

    // The errors the router sends are limited: 100 per second for this worker.
    h.advance(2000);
    for (int i = 0; i < 150; i++) h.in(0, mk_big(h, 0x25, A, 5000, R1, 53, 3000, true));
    CHECK(h.out.size() == 100 && h.total().too_big == too_big4 + 2 + 150);
    h.clear();

    // Several workers: the packet is fragmented by the worker the NIC gave it
    // to, the owner of its flow, and by no other; IPv6 needs no owner at all.
    Harness h4(4, false, 1024, 65535, true, [](Config& c) { c.lan_mtu = 9000; });
    for (uint16_t sp = 6000; sp < 6032; sp++) {
        nic_rx(h4, LAN, mk_big(h4, 0x25, A, sp, R1, 53, 4000, false));
        nic_rx(h4, LAN, mk_big(h4, 0x25, B, sp, R2, 53, 4000, true));
        nic_rx6(h4, LAN, mk_big_udp6(h4, 0x25, A6, sp, R6a, 53, 4000));
    }
    unsigned frags = 0, errs = 0, errs6 = 0;
    for (Out& o : h4.out) {
        if (o.port == WANP) frags += rte_pktmbuf_pkt_len(o.m) <= 1514 && src(o.m) == WAN_IP;
        else if (etype(o.m) == RTE_ETHER_TYPE_IPV4) errs += l4h(o.m)[0] == 3 && dst(o.m) == B;
        else errs6 += l6h(o.m)[0] == I6_TOO_BIG;
    }
    CHECK(h4.out.size() == 32 * 5 && frags == 32 * 3 && errs == 32 && errs6 == 32);
    CHECK(h4.total().handoff == 0 && h4.total().rss_mismatch == 0 && h4.mappings() == 32 && h4.total().frag_out == 32);

    // The setting.
    auto parse = [](std::vector<const char*> a, Config& c) {
        a.insert(a.begin(), {"t", "--lan-ip", "192.168.10.1/24", "--wan-ip", "203.0.113.2/24", "--wan-gw", "203.0.113.1"});
        return parse_args(static_cast<int>(a.size()), const_cast<char**>(a.data()), c);
    };
    Config c0, c1, c2;
    CHECK(parse({}, c0) && c0.lan_mtu == 1500 && c0.mbufs == 0);
    CHECK(parse({"--lan-mtu", "9000", "--mbufs", "20000"}, c1) && c1.lan_mtu == 9000 && c1.mbufs == 20000);
    CHECK(parse({"--lan-mtu", "1500"}, c2) && c2.lan_mtu == 1500);
    for (const char* bad : {"1499", "9001", "9k", "", "-9000"}) {
        Config c;
        CHECK(!parse({"--lan-mtu", bad}, c));
    }
    Config c3;
    CHECK(!parse({"--mbufs", "100"}, c3));
}

// ---- IPv4 fragments ----------------------------------------------------------

// A whole IPv4 datagram in memory, valid checksums included: UDP from port sp
// to port dp, or an echo message of the given type with identifier sp when dp
// is 0. l4len: bytes behind the IP header.
static std::vector<uint8_t> datagram(rte_be32_t sip, uint16_t sp, rte_be32_t dip, uint16_t dp, unsigned l4len, uint16_t id,
                                     uint8_t echo_type = 8) {
    std::vector<uint8_t> d(20 + l4len);
    uint8_t* ip = d.data();
    ip[0] = 0x45;
    put<uint16_t>(ip + IPH_TOTLEN, rte_cpu_to_be_16(static_cast<uint16_t>(d.size())));
    put<uint16_t>(ip + 4, rte_cpu_to_be_16(id));
    ip[IPH_TTL] = 64;
    ip[IPH_PROTO] = dp ? IPPROTO_UDP : IPPROTO_ICMP;
    put(ip + IPH_SRC, sip);
    put(ip + IPH_DST, dip);
    put<uint16_t>(ip + IPH_CSUM, static_cast<uint16_t>(~rte_raw_cksum(ip, 20)));
    uint8_t* l4 = ip + 20;
    for (unsigned i = 0; i < l4len; i++) l4[i] = static_cast<uint8_t>(i * 13 + id);
    if (dp) {
        put<uint16_t>(l4, rte_cpu_to_be_16(sp));
        put<uint16_t>(l4 + 2, rte_cpu_to_be_16(dp));
        put<uint16_t>(l4 + 4, rte_cpu_to_be_16(static_cast<uint16_t>(l4len)));
        put<uint16_t>(l4 + UDP_CSUM, 0);
        put<uint16_t>(l4 + UDP_CSUM, rte_ipv4_udptcp_cksum(reinterpret_cast<rte_ipv4_hdr*>(ip), l4));
    } else {
        l4[0] = echo_type; l4[1] = 0;
        put<uint16_t>(l4 + ICMP_ID, rte_cpu_to_be_16(sp));
        put<uint16_t>(l4 + ICMP_CSUM, 0);
        put<uint16_t>(l4 + ICMP_CSUM, static_cast<uint16_t>(~rte_raw_cksum(l4, l4len)));
    }
    return d;
}
// The checksum of a whole datagram, as its receiver verifies it after reassembly.
static bool datagram_ok(const std::vector<uint8_t>& d) {
    if (d.size() < 28 || rte_raw_cksum(d.data(), 20) != 0xffff) return false;
    if (d[IPH_PROTO] == IPPROTO_ICMP) return rte_raw_cksum(d.data() + 20, d.size() - 20) == 0xffff;
    return rte_ipv4_udptcp_cksum_verify(reinterpret_cast<const rte_ipv4_hdr*>(d.data()), d.data() + 20) == 0;
}
// Cuts a datagram into fragments the way its sender does: `step` bytes of
// payload each (a multiple of 8) and the rest in the last one.
static std::vector<rte_mbuf*> cut(Harness& h, Side side, uint8_t smac, const std::vector<uint8_t>& d, unsigned step = 1480) {
    std::vector<rte_mbuf*> out;
    const unsigned payload = static_cast<unsigned>(d.size()) - 20;
    for (unsigned off = 0; off < payload; off += step) {
        unsigned len = RTE_MIN(step, payload - off);
        rte_mbuf* m = rte_pktmbuf_alloc(len > 1480 ? g_big : g_pool);
        auto* f = reinterpret_cast<uint8_t*>(rte_pktmbuf_append(m, static_cast<uint16_t>(14 + 20 + len)));
        auto* eth = reinterpret_cast<rte_ether_hdr*>(f);
        eth->dst_addr = h.sh.mac[side];
        eth->src_addr = MAC(smac);
        eth->ether_type = RTE_BE16(RTE_ETHER_TYPE_IPV4);
        uint8_t* ip = f + 14;
        std::memcpy(ip, d.data(), 20);
        put<uint16_t>(ip + IPH_TOTLEN, rte_cpu_to_be_16(static_cast<uint16_t>(20 + len)));
        put<uint16_t>(ip + IPH_FRAG, rte_cpu_to_be_16(static_cast<uint16_t>((off >> 3) | (off + len < payload ? 0x2000 : 0))));
        put<uint16_t>(ip + IPH_CSUM, 0);
        put<uint16_t>(ip + IPH_CSUM, static_cast<uint16_t>(~rte_raw_cksum(ip, 20)));
        std::memcpy(ip + 20, d.data() + 20 + off, len);
        m->port = h.sh.cfg.ports[side].id;
        out.push_back(m);
    }
    return out;
}
// Puts together the fragments with that identification among the frames sent
// on a port, as the receiver would. Empty when they are not exactly one whole
// datagram, when a header is wrong, or when one is longer than `mtu`.
static std::vector<uint8_t> reassemble(Harness& h, uint16_t port, uint16_t id, unsigned mtu = 1500, unsigned* pieces = nullptr) {
    std::vector<uint8_t> d(20);
    std::vector<bool> have;
    unsigned total = 0, n = 0;
    for (Out& o : h.out) {
        if (o.port != port || etype(o.m) != RTE_ETHER_TYPE_IPV4 || ld16(iph(o.m) + 4) != rte_cpu_to_be_16(id)) continue;
        const uint8_t* ip = iph(o.m);
        unsigned tot = rte_be_to_cpu_16(ld16(ip + IPH_TOTLEN)), fr = rte_be_to_cpu_16(ld16(ip + IPH_FRAG));
        unsigned off = (fr & 0x1fff) * 8, len = tot - 20;
        if (ip[0] != 0x45 || rte_raw_cksum(ip, 20) != 0xffff || tot > mtu || rte_pktmbuf_pkt_len(o.m) < 14 + tot) return {};
        if (n++ == 0) std::memcpy(d.data(), ip, 20);
        if (ld32(ip + IPH_SRC) != ld32(d.data() + IPH_SRC) || ld32(ip + IPH_DST) != ld32(d.data() + IPH_DST) ||
            ip[IPH_PROTO] != d[IPH_PROTO] || ip[IPH_TTL] != d[IPH_TTL])
            return {};
        if ((fr & 0x2000) ? len % 8 != 0 : total != 0) return {};
        if (!(fr & 0x2000)) total = off + len;
        if (d.size() < 20 + off + len) { d.resize(20 + off + len); have.resize(off + len, false); }
        for (unsigned i = 0; i < len; i++) {
            if (have[off + i]) return {};
            have[off + i] = true;
        }
        std::memcpy(d.data() + 20 + off, ip + 20, len);
    }
    if (!total || d.size() != 20 + total) return {};
    for (bool b : have) if (!b) return {};
    put<uint16_t>(d.data() + IPH_TOTLEN, rte_cpu_to_be_16(static_cast<uint16_t>(d.size())));
    put<uint16_t>(d.data() + IPH_FRAG, 0);
    put<uint16_t>(d.data() + IPH_CSUM, 0);
    put<uint16_t>(d.data() + IPH_CSUM, static_cast<uint16_t>(~rte_raw_cksum(d.data(), 20)));
    if (pieces) *pieces = n;
    return d;
}
static rte_be32_t dsrc(const std::vector<uint8_t>& d) { return d.size() < 20 ? 0 : ld32(d.data() + IPH_SRC); }
static rte_be32_t ddst(const std::vector<uint8_t>& d) { return d.size() < 20 ? 0 : ld32(d.data() + IPH_DST); }
static uint16_t dsport(const std::vector<uint8_t>& d) { return d.size() < 28 ? 0 : rte_be_to_cpu_16(ld16(d.data() + 20)); }
static uint16_t ddport(const std::vector<uint8_t>& d) { return d.size() < 28 ? 0 : rte_be_to_cpu_16(ld16(d.data() + 22)); }
static uint16_t dident(const std::vector<uint8_t>& d) { return d.size() < 28 ? 0 : rte_be_to_cpu_16(ld16(d.data() + 20 + ICMP_ID)); }
// Same bytes behind the first 8 of the payload (the UDP or ICMP header, which is translated)?
static bool same_data(const std::vector<uint8_t>& a, const std::vector<uint8_t>& b) {
    return a.size() == b.size() && a.size() > 28 && std::memcmp(a.data() + 28, b.data() + 28, a.size() - 28) == 0;
}
// What the NIC does with a fragment: it hashes the two addresses and nothing
// else, also for the first fragment, which has the ports.
static unsigned nic_rx_frag(Harness& h, Side side, rte_mbuf* m) {
    m->hash.rss = toeplitz(h.sh.steer.key[side], 52, iph(m) + IPH_SRC, 8);
    m->ol_flags |= RTE_MBUF_F_RX_RSS_HASH;
    unsigned q = h.sh.steer.queue_of(side, m->hash.rss);
    h.in(q, m);
    return q;
}

// Fragments are translated without being reassembled: the first one as an
// ordinary packet, the others by what was remembered of it.
static void test_fragments() {
    {
        Harness h(1, false, 1024, 65535, true, [](Config& c) {
            add_fwd(c, "udp:7000:192.168.10.26:7000");
            std::string e;
            must(c.fw.add("out deny udp to any port 9", e), e);
        });
        const uint16_t LANP = h.sh.cfg.ports[LAN].id, WANP = h.sh.cfg.ports[WAN].id;

        // From the LAN: three fragments leave as three fragments, from the public address, and make a valid datagram.
        std::vector<uint8_t> d = datagram(A, 5000, R1, 53, 3000, 100);
        for (rte_mbuf* m : cut(h, LAN, 0x25, d)) h.in(0, m);
        unsigned pieces = 0;
        std::vector<uint8_t> r = reassemble(h, WANP, 100, 1500, &pieces);
        CHECK(h.out.size() == 3 && pieces == 3 && datagram_ok(r) && dsrc(r) == WAN_IP && ddst(r) == R1 && ddport(r) == 53 &&
              same_data(r, d) && r[IPH_TTL] == 63);
        const uint16_t pub = dsport(r);
        CHECK(pub >= 1024 && h.mappings() == 1 && h.sessions() == 1 && h.total().frag_fwd == 3 && h.total().frag == 0);
        for (Out& o : h.out) CHECK(same_mac(edst(o.m), MAC(0x99)));
        h.clear();

        // The answer, in fragments, reaches the inside host.
        d = datagram(R1, 53, WAN_IP, pub, 4000, 200);
        for (rte_mbuf* m : cut(h, WAN, 0x99, d)) h.in(0, m);
        r = reassemble(h, LANP, 200, 1500, &pieces);
        CHECK(h.out.size() == 3 && pieces == 3 && datagram_ok(r) && dsrc(r) == R1 && ddst(r) == A && ddport(r) == 5000 &&
              dsport(r) == 53 && same_data(r, d));
        for (Out& o : h.out) CHECK(same_mac(edst(o.m), MAC(0x25)));
        h.clear();

        // Any order: fragments that come before the first one wait for it, and leave behind it in the order they came.
        d = datagram(R1, 53, WAN_IP, pub, 4000, 201);
        std::vector<rte_mbuf*> f = cut(h, WAN, 0x99, d);
        h.in(0, f[2]);
        h.in(0, f[1]);
        CHECK(h.out.empty() && h.total().frag_wait == 2);
        h.in(0, f[0]);
        r = reassemble(h, LANP, 201);
        CHECK(h.out.size() == 3 && datagram_ok(r) && ddst(r) == A && ddport(r) == 5000 && same_data(r, d));
        if (h.out.size() == 3)
            CHECK(rte_be_to_cpu_16(ld16(iph(h.out[0].m) + IPH_FRAG)) == 0x2000 &&
                  rte_be_to_cpu_16(ld16(iph(h.out[1].m) + IPH_FRAG)) == 370 &&
                  rte_be_to_cpu_16(ld16(iph(h.out[2].m) + IPH_FRAG)) == (0x2000 | 185));
        h.clear();

        // Two datagrams from one remote with their fragments mixed: each fragment follows its own datagram.
        h.in(0, mk_udp(h, LAN, 0x26, B, 6000, R1, 53));
        CHECK(h.out.size() == 1);
        const uint16_t pub_b = h.out.size() == 1 ? sport(h.out[0].m) : 0;
        h.clear();
        std::vector<uint8_t> da = datagram(R1, 53, WAN_IP, pub, 3000, 300), db = datagram(R1, 53, WAN_IP, pub_b, 3000, 301);
        std::vector<rte_mbuf*> fa = cut(h, WAN, 0x99, da), fb = cut(h, WAN, 0x99, db);
        for (rte_mbuf* m : {fa[0], fb[0], fb[1], fa[1], fa[2], fb[2]}) h.in(0, m);
        std::vector<uint8_t> ra = reassemble(h, LANP, 300), rb = reassemble(h, LANP, 301);
        CHECK(h.out.size() == 6 && datagram_ok(ra) && ddst(ra) == A && same_data(ra, da) && datagram_ok(rb) && ddst(rb) == B &&
              ddport(rb) == 6000 && same_data(rb, db));
        h.clear();

        // Nothing is waiting for it inside: the first fragment is refused, the others are dropped, at once or after a second.
        const uint64_t dropped = h.total().frag;
        f = cut(h, WAN, 0x99, datagram(R1, 53, WAN_IP, 40000, 3000, 400));
        h.in(0, f[2]);
        h.in(0, f[0]);
        h.in(0, f[1]);
        CHECK(h.out.empty() && h.total().no_mapping == 1 && h.total().frag == dropped + 2);
        f = cut(h, WAN, 0x99, datagram(R1, 53, WAN_IP, pub, 3000, 401));
        h.in(0, f[1]);
        h.in(0, f[2]);
        rte_pktmbuf_free(f[0]);  // the first fragment was lost on the way
        CHECK(h.out.empty() && h.total().frag == dropped + 2);
        h.advance(999);
        h.w[0]->frag_expire(h.now);
        CHECK(h.total().frag == dropped + 2);
        h.advance(100);  // the held fragments are looked at every 100 ms
        h.w[0]->frag_expire(h.now);
        CHECK(h.total().frag == dropped + 4);
        // What was decided for a datagram is forgotten after three seconds.
        f = cut(h, WAN, 0x99, datagram(R1, 53, WAN_IP, pub, 3000, 402));
        h.in(0, f[0]);
        h.in(0, f[1]);
        CHECK(h.out.size() == 2);
        h.clear();
        h.advance(3000);
        h.in(0, f[2]);
        CHECK(h.out.empty() && h.total().frag_wait == 6);
        h.advance(1000);
        h.w[0]->frag_expire(h.now);
        CHECK(h.total().frag == dropped + 5);

        // A rule refuses the flow: no fragment of it leaves.
        const uint64_t before = h.total().frag;
        for (rte_mbuf* m : cut(h, LAN, 0x25, datagram(A, 5001, R1, 9, 3000, 500))) h.in(0, m);
        CHECK(h.out.empty() && h.total().fw_out == 1 && h.total().frag == before + 2 && h.mappings() == 2);

        // A ping longer than the link, and its answer: the identifier is translated in the first fragment only.
        d = datagram(A, 77, R1, 0, 3000, 600);
        for (rte_mbuf* m : cut(h, LAN, 0x25, d)) h.in(0, m);
        r = reassemble(h, WANP, 600);
        CHECK(h.out.size() == 3 && datagram_ok(r) && dsrc(r) == WAN_IP && r[20] == 8 && same_data(r, d));
        const uint16_t pid = dident(r);
        h.clear();
        d = datagram(R1, pid, WAN_IP, 0, 3000, 601, 0);
        for (rte_mbuf* m : cut(h, WAN, 0x99, d)) h.in(0, m);
        r = reassemble(h, LANP, 601);
        CHECK(h.out.size() == 3 && datagram_ok(r) && ddst(r) == A && r[20] == 0 && dident(r) == 77 && same_data(r, d));
        h.clear();
        // The router itself reassembles nothing: a ping to it in fragments gets no answer.
        for (rte_mbuf* m : cut(h, LAN, 0x25, datagram(A, 78, LAN_IP, 0, 3000, 602))) h.in(0, m);
        CHECK(h.out.empty() && h.total().local_echo == 0);

        // A forwarded port, from outside and hairpinned from the LAN.
        d = datagram(R2, 4000, WAN_IP, 7000, 3000, 700);
        for (rte_mbuf* m : cut(h, WAN, 0x99, d)) h.in(0, m);
        r = reassemble(h, LANP, 700);
        CHECK(h.out.size() == 3 && datagram_ok(r) && dsrc(r) == R2 && ddst(r) == B && ddport(r) == 7000 && same_data(r, d));
        h.clear();
        d = datagram(A, 5002, WAN_IP, 7000, 3000, 701);
        f = cut(h, LAN, 0x25, d);
        h.in(0, f[1]);  // also out of order
        h.in(0, f[0]);
        h.in(0, f[2]);
        r = reassemble(h, LANP, 701);
        CHECK(h.out.size() == 3 && datagram_ok(r) && dsrc(r) == WAN_IP && ddst(r) == B && ddport(r) == 7000 && same_data(r, d) &&
              r[IPH_TTL] == 62);
        for (Out& o : h.out) CHECK(same_mac(edst(o.m), MAC(0x26)));
        h.clear();

        // A fragment with TTL 1 goes no further; the first one gets the usual answer.
        f = cut(h, LAN, 0x25, datagram(A, 5000, R1, 53, 3000, 800));
        for (rte_mbuf* m : f) { iph(m)[IPH_TTL] = 1; put<uint16_t>(iph(m) + IPH_CSUM, 0);
                                put<uint16_t>(iph(m) + IPH_CSUM, static_cast<uint16_t>(~rte_raw_cksum(iph(m), 20))); }
        const uint64_t ttl0 = h.total().ttl;
        h.in(0, f[0]);
        CHECK(h.out.size() == 1 && h.out[0].port == LANP && l4h(h.out[0].m)[0] == 11 && h.total().ttl == ttl0 + 1);
        h.clear();
        h.in(0, f[1]);
        h.in(0, f[2]);
        CHECK(h.out.empty());

        // No more than 128 fragments are held, and the oldest make room for the ones that come.
        const uint64_t f0 = h.total().frag, w0 = h.total().frag_wait;
        for (uint16_t i = 0; i < 140; i++) h.in(0, mk_udp(h, WAN, 0x99, IP4(9, 9, static_cast<uint8_t>(i), 9), 53, WAN_IP, pub, 64, 185));
        CHECK(h.out.empty() && h.total().frag_wait == w0 + 140 && h.total().frag == f0 + 12);
        // So a fragment that comes before its first one, with every place
        // taken by fragments of nothing, is still there when the first comes.
        d = datagram(A, 5003, R1, 53, 3000, 801);
        f = cut(h, LAN, 0x25, d);
        h.in(0, f[1]);
        for (uint16_t i = 0; i < 100; i++) h.in(0, mk_udp(h, WAN, 0x99, IP4(9, 8, static_cast<uint8_t>(i), 9), 53, WAN_IP, pub, 64, 185));
        h.in(0, f[0]);
        h.in(0, f[2]);
        r = reassemble(h, WANP, 801);
        CHECK(h.out.size() == 3 && datagram_ok(r) && dsrc(r) == WAN_IP && same_data(r, d));
        h.clear();
        // The ones of nothing wait their second and go, in the order they came.
        const uint64_t f1 = h.total().frag;
        h.advance(1200);
        h.w[0]->frag_expire(h.now);
        CHECK(h.total().frag == f1 + 127 && h.out.empty());  // (128 less the one that left with its datagram)
    }
    {
        // A LAN with jumbo frames: fragments longer than the WAN link takes are cut further, at the right offsets.
        Harness h(1, false, 1024, 65535, true, [](Config& c) { c.lan_mtu = 9000; });
        std::vector<uint8_t> d = datagram(A, 5000, R1, 53, 20000, 900);
        std::vector<rte_mbuf*> f = cut(h, LAN, 0x25, d, 8976);
        CHECK(f.size() == 3);
        for (rte_mbuf* m : f) h.in(0, m);
        unsigned pieces = 0;
        std::vector<uint8_t> r = reassemble(h, h.sh.cfg.ports[WAN].id, 900, 1500, &pieces);
        CHECK(pieces == 16 && h.out.size() == 16 && datagram_ok(r) && dsrc(r) == WAN_IP && same_data(r, d));
        CHECK(h.total().frag_fwd == 3 && h.total().frag_out == 3);
        h.clear();
        auto* invalid = mk_big(h, 0x25, A, 5000, R1, 53, 3000, false);
        put<uint16_t>(iph(invalid) + IPH_FRAG, RTE_BE16(8100));
        put<uint16_t>(iph(invalid) + IPH_CSUM, 0);
        put<uint16_t>(iph(invalid) + IPH_CSUM, static_cast<uint16_t>(~rte_raw_cksum(iph(invalid), 20)));
        h.in(0, invalid);
        CHECK(h.out.empty() && h.total().unsupported == 1 && !h.total().frag_wait);
    }
    {
        // Four workers and the NIC: every fragment of a datagram arrives on the
        // worker the NIC picks from the addresses, and only what another worker
        // owns crosses to it. Outbound, then the answers.
        Harness h(4);
        const uint16_t LANP = h.sh.cfg.ports[LAN].id, WANP = h.sh.cfg.ports[WAN].id;
        const unsigned lan_q = h.sh.steer.inside(A, 0), wan_q = h.sh.steer.pub[0][0];
        unsigned crossing = 0, owners = 0;
        std::vector<uint16_t> pub(64);
        for (uint16_t i = 0; i < 64; i++) {
            const uint16_t sp = static_cast<uint16_t>(5000 + i);
            std::vector<uint8_t> d = datagram(A, sp, R1, 53, 3000, static_cast<uint16_t>(1000 + i));
            std::vector<rte_mbuf*> f = cut(h, LAN, 0x25, d);
            if (i % 2) std::swap(f[0], f[2]);  // every other one with its fragments in reverse order
            for (rte_mbuf* m : f) CHECK(nic_rx_frag(h, LAN, m) == lan_q);
            std::vector<uint8_t> r = reassemble(h, WANP, static_cast<uint16_t>(1000 + i));
            CHECK(h.out.size() == 3 && datagram_ok(r) && dsrc(r) == WAN_IP && same_data(r, d));
            pub[i] = dsport(r);
            unsigned owner = h.sh.steer.inside(A, rte_cpu_to_be_16(sp));
            CHECK(h.sh.steer.pub[0][pub[i]] == owner && h.w[owner]->nat.mapping(P_UDP, pub[i]));
            crossing += owner != lan_q ? 3 : 0;
            owners |= 1u << owner;
            h.clear();
        }
        CHECK(owners == 15 && h.total().handoff == crossing && h.total().rss_mismatch == 0 && h.total().frag == 0);
        const uint64_t out_handoff = h.total().handoff;
        crossing = 0;
        for (uint16_t i = 0; i < 64; i++) {
            std::vector<uint8_t> d = datagram(R1, 53, WAN_IP, pub[i], 3000, static_cast<uint16_t>(2000 + i));
            std::vector<rte_mbuf*> f = cut(h, WAN, 0x99, d);
            if (i % 2) std::swap(f[0], f[2]);
            for (rte_mbuf* m : f) CHECK(nic_rx_frag(h, WAN, m) == wan_q);
            std::vector<uint8_t> r = reassemble(h, LANP, static_cast<uint16_t>(2000 + i));
            CHECK(h.out.size() == 3 && datagram_ok(r) && ddst(r) == A && ddport(r) == 5000 + i && same_data(r, d));
            crossing += h.sh.steer.pub[0][pub[i]] != wan_q ? 3 : 0;
            h.clear();
        }
        CHECK(h.total().handoff == out_handoff + crossing && h.total().rss_mismatch == 0 && h.total().frag == 0);
        CHECK(h.total().frag_fwd == 2 * 64 * 3 && h.mappings() == 64);
        // A fragment the NIC delivers anywhere else is counted: the model of the NIC would be wrong.
        std::vector<rte_mbuf*> f = cut(h, LAN, 0x25, datagram(A, 5000, R1, 53, 3000, 3000));
        rte_mbuf* m = f[0];
        rte_pktmbuf_free(f[1]);
        rte_pktmbuf_free(f[2]);
        m->hash.rss = toeplitz(h.sh.steer.key[LAN], 52, iph(m) + IPH_SRC, 8) ^ 0x100;
        m->ol_flags |= RTE_MBUF_F_RX_RSS_HASH;
        h.in(h.sh.steer.queue_of(LAN, m->hash.rss), m);
        CHECK(h.total().rss_mismatch == 1);
    }
}

// ---- telemetry and the service manager ---------------------------------------

// Is the text one well-formed JSON value? Enough of a parser to refuse a
// missing comma, an open bracket or a raw control character in a string.
static bool json_ok(const std::string& s) {
    size_t i = 0;
    std::function<bool()> value = [&]() -> bool {
        if (i >= s.size()) return false;
        if (s[i] == '{' || s[i] == '[') {
            const bool obj = s[i] == '{';
            const char close = obj ? '}' : ']';
            i++;
            if (i < s.size() && s[i] == close) { i++; return true; }
            for (;;) {
                if (obj) {
                    if (i >= s.size() || s[i] != '"' || !value()) return false;
                    if (i >= s.size() || s[i++] != ':') return false;
                }
                if (!value()) return false;
                if (i >= s.size()) return false;
                if (s[i] == ',') { i++; continue; }
                return s[i++] == close;
            }
        }
        if (s[i] == '"') {
            for (i++; i < s.size() && s[i] != '"'; i++) {
                if (static_cast<unsigned char>(s[i]) < 0x20) return false;
                if (s[i] == '\\') {
                    if (++i >= s.size()) return false;
                    if (s[i] == 'u') { if (i + 4 >= s.size()) return false; i += 4; }
                    else if (!std::strchr("\"\\/bfnrt", s[i])) return false;
                }
            }
            return i < s.size() && s[i++] == '"';
        }
        for (const char* word : {"true", "false", "null"})
            if (s.compare(i, std::strlen(word), word) == 0) { i += std::strlen(word); return true; }
        size_t start = i;
        while (i < s.size() && (std::isdigit(static_cast<unsigned char>(s[i])) || s[i] == '-' || s[i] == '.')) i++;
        return i > start;
    };
    return value() && i == s.size();
}

// A one-connection HTTP server on a loopback port: keeps the request it
// received and answers with `reply` (nothing when it is empty).
struct HttpOnce {
    int lfd = -1;
    uint16_t port = 0;
    std::string request, reply;
    std::thread th;
    explicit HttpOnce(std::string r) : reply(std::move(r)) {
        lfd = socket(AF_INET, SOCK_STREAM, 0);
        sockaddr_in a{};
        a.sin_family = AF_INET;
        a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        socklen_t len = sizeof a;
        if (bind(lfd, reinterpret_cast<sockaddr*>(&a), sizeof a) != 0 || listen(lfd, 1) != 0 ||
            getsockname(lfd, reinterpret_cast<sockaddr*>(&a), &len) != 0)
            return;
        port = ntohs(a.sin_port);
        th = std::thread([this] {
            int c = accept(lfd, nullptr, nullptr);
            if (c < 0) return;
            timeval tv{2, 0};
            setsockopt(c, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
            char buf[4096];
            size_t want = SIZE_MAX;
            while (request.size() < want) {
                ssize_t n = recv(c, buf, sizeof buf, 0);
                if (n <= 0) break;
                request.append(buf, static_cast<size_t>(n));
                size_t h = request.find("\r\n\r\n"), cl = request.find("Content-Length: ");
                if (h != std::string::npos && cl != std::string::npos)
                    want = h + 4 + std::strtoul(request.c_str() + cl + 16, nullptr, 10);
            }
            if (!reply.empty()) send(c, reply.data(), reply.size(), MSG_NOSIGNAL);
            else usleep(600000);  // the client gives up first
            close(c);
        });
    }
    ~HttpOnce() {
        if (th.joinable()) th.join();
        if (lfd >= 0) close(lfd);
    }
    std::string url(const char* path = "/v1/metrics") const { return "http://127.0.0.1:" + std::to_string(port) + path; }
};

static void test_telemetry() {
    std::string err;
    {   // The endpoint.
        OtlpEndpoint e;
        CHECK(otlp_parse_endpoint("http://127.0.0.1:9090/api/v1/otlp/v1/metrics", e, err));
        auto* a4 = reinterpret_cast<sockaddr_in*>(&e.addr);
        CHECK(e.addr.ss_family == AF_INET && ntohs(a4->sin_port) == 9090 && a4->sin_addr.s_addr == IP4(127, 0, 0, 1));
        CHECK(e.host == "127.0.0.1:9090" && e.path == "/api/v1/otlp/v1/metrics");
        CHECK(otlp_parse_endpoint("http://localhost", e, err));  // the protocol's own port and path
        a4 = reinterpret_cast<sockaddr_in*>(&e.addr);
        CHECK(ntohs(a4->sin_port) == 4318 && a4->sin_addr.s_addr == IP4(127, 0, 0, 1) && e.path == "/v1/metrics" && e.host == "localhost");
        CHECK(otlp_parse_endpoint("http://[fd00::5]:4318/v1/metrics", e, err));
        auto* a6 = reinterpret_cast<sockaddr_in6*>(&e.addr);
        CHECK(e.addr.ss_family == AF_INET6 && ntohs(a6->sin6_port) == 4318 && !std::memcmp(&a6->sin6_addr, IP6("fd00::5").b, 16));
        CHECK(e.host == "[fd00::5]:4318");
        CHECK(otlp_parse_endpoint("http://[::1]", e, err) && e.addr.ss_family == AF_INET6);
        for (const char* bad : {"", "127.0.0.1:4318", "https://127.0.0.1:4318", "http://", "http://collector.example:4318",
                                "http://127.0.0.1:0", "http://127.0.0.1:65536", "http://127.0.0.1:x", "http://127.0.0.1:",
                                "http://[::1", "http://[::1]4318", "http://127.0.0.1/a b", "ftp://127.0.0.1"}) {
            err.clear();
            CHECK(!otlp_parse_endpoint(bad, e, err) && !err.empty());
        }
    }
    {   // The settings, from the command line and from a file.
        auto parse = [](std::vector<const char*> a, Config& c) {
            a.insert(a.begin(), {"t", "--lan-ip", "192.168.10.1/24", "--wan-ip", "203.0.113.2/24", "--wan-gw", "203.0.113.1"});
            return parse_args(static_cast<int>(a.size()), const_cast<char**>(a.data()), c);
        };
        Config off;
        CHECK(parse({}, off) && off.otlp_endpoint.empty() && off.otlp_interval_s == 10);  // off unless asked for
        Config c;
        CHECK(parse({"--otlp-endpoint", "http://127.0.0.1:9090/api/v1/otlp/v1/metrics", "--otlp-interval", "5",
                     "--otlp-attr", "service.instance.id=edge-1", "--otlp-attr", "site=a=b"}, c));
        CHECK(c.otlp_endpoint == "http://127.0.0.1:9090/api/v1/otlp/v1/metrics" && c.otlp_interval_s == 5);
        CHECK(c.otlp_attrs.size() == 2 && c.otlp_attrs[1].first == "site" && c.otlp_attrs[1].second == "a=b");
        // The attributes of the process, with the instance replaced and one added.
        auto res = otlp_resource(c);
        auto get = [&res](const char* k) {
            for (auto& [key, v] : res) if (key == k) return v;
            return std::string("<none>");
        };
        CHECK(get("service.name") == "natrouter" && get("service.instance.id") == "edge-1" && get("site") == "a=b");
        CHECK(get("host.name") != "<none>" && get("service.version") != "<none>" && res.size() == 5);
        Config d;
        CHECK(!parse({"--otlp-endpoint", "https://127.0.0.1"}, d));
        CHECK(!parse({"--otlp-endpoint", "http://prometheus:9090"}, d));
        CHECK(!parse({"--otlp-interval", "0"}, d) && !parse({"--otlp-interval", "3601"}, d) && !parse({"--otlp-interval", "5s"}, d));
        CHECK(!parse({"--otlp-attr", "novalue"}, d) && !parse({"--otlp-attr", "=x"}, d));
        char path[] = "/tmp/nr-conf-XXXXXX";
        int fd = mkstemp(path);
        const std::string text = "lan-ip 192.168.10.1/24\nwan-ip 203.0.113.2/24\nwan-gw 203.0.113.1\n"
                                 "otlp-endpoint http://[::1]:4318   # a collector\notlp-interval 30\notlp-attr deployment.environment=lab\n";
        CHECK(fd >= 0 && write(fd, text.data(), text.size()) == static_cast<ssize_t>(text.size()));
        if (fd >= 0) close(fd);
        Config f;
        const char* fa[] = {"t", "--config", path};
        CHECK(parse_args(3, const_cast<char**>(fa), f) && f.otlp_endpoint == "http://[::1]:4318" && f.otlp_interval_s == 30);
        CHECK(f.otlp_attrs.size() == 1 && f.otlp_attrs[0].second == "lab");
        unlink(path);
    }
    {   // The builder: one sum, one gauge, strings that need escaping.
        OtlpMetrics m({{"service.name", "nat\"router\\"}, {"note", "a\nb\tc"}}, "1.2", 1000, 2000);
        m.sum("x.count", "{packet}", "A sum");
        m.point(7, {{"worker", "0"}});
        m.point(18446744073709551615ull, {{"worker", "1"}, {"reason", "ttl"}});
        m.gauge("x.level", "", "A gauge");
        m.point(3);
        std::string j = m.finish();
        CHECK(json_ok(j));
        CHECK(j.find(R"({"key":"service.name","value":{"stringValue":"nat\"router\\"}})") != std::string::npos);
        CHECK(j.find(R"("stringValue":"a\u000ab\u0009c")") != std::string::npos);
        CHECK(j.find(R"("scope":{"name":"natrouter","version":"1.2"})") != std::string::npos);
        // A sum says when it started and that it only grows; values are strings, as the protocol wants 64-bit integers.
        CHECK(j.find(R"({"name":"x.count","unit":"{packet}","description":"A sum","sum":{"dataPoints":[{"attributes":[{"key":"worker","value":{"stringValue":"0"}}],"startTimeUnixNano":"1000","timeUnixNano":"2000","asInt":"7"},)") != std::string::npos);
        CHECK(j.find(R"({"key":"reason","value":{"stringValue":"ttl"}}],"startTimeUnixNano":"1000","timeUnixNano":"2000","asInt":"18446744073709551615"}],"aggregationTemporality":2,"isMonotonic":true}})") != std::string::npos);
        CHECK(j.find(R"({"name":"x.level","unit":"","description":"A gauge","gauge":{"dataPoints":[{"attributes":[],"timeUnixNano":"2000","asInt":"3"}]}})") != std::string::npos);
        CHECK(!json_ok(j + "]") && !json_ok(j.substr(0, j.size() - 1)));  // the checker itself refuses a damaged document
    }
    {   // The router's document, from the counters of two workers.
        Harness h(2);
        h.w[0]->st.rx = 100; h.w[1]->st.rx = 250; h.w[1]->st.tx = 240;
        h.w[1]->st.filtered = 9; h.w[0]->st.rss_mismatch = 2;
        h.w[0]->st.handoff = 12; h.w[0]->st.handoff_wan = 5; h.w[1]->st.hairpin = 4;
        h.w[1]->st.sleep_ns = 2500999;  // exported in microseconds
        h.w[1]->st.waits = 40; h.w[1]->st.wait_woken = 7;
        h.sh.cfg.wan[0].shape_bps[WAN] = 50000000;
        Shaper up(50000000, 24);
        up.sent_pkts = 77; up.sent_bytes = 7700; up.q.drops_codel = 3;
        MetricsInput in;
        in.cfg = &h.sh.cfg;
        for (auto& w : h.w) {
            w->publish_stats();
            in.workers.push_back(w->stats.read());
        }
        up.publish_stats();
        in.shaper[0][WAN] = up.stats.read();
        in.port[LAN].valid = true; in.port[LAN].link_up = true; in.port[LAN].speed_mbps = 10000;
        in.port[LAN].st.ipackets = 350; in.port[LAN].st.ibytes = 35000; in.port[LAN].st.imissed = 1;
        in.port[WAN].valid = false;  // statistics that could not be read: the port is left out
        in.mbufs_in_use = 64; in.mbufs_total = 16383;
        in.shaper_sleep_ns = 9000000;
        in.resource = {{"service.name", "natrouter"}};
        in.start_ns = 5; in.now_ns = 6;
        std::string j = otlp_metrics_json(in);
        CHECK(json_ok(j));
        {   // The time asleep is exported while the lcores may sleep, and not when they never do.
            CHECK(j.find("natrouter.worker.sleep.time") != std::string::npos && j.find("natrouter.shaper.sleep.time") != std::string::npos);
            h.sh.cfg.idle_sleep_us = 0;
            std::string never = otlp_metrics_json(in);
            CHECK(json_ok(never) && never.find("sleep.time") == std::string::npos);
            h.sh.cfg.idle_sleep_us = 100;
        }
        {   // The waits for an interrupt, by what ended them: only where the lcores wait for one.
            CHECK(j.find("natrouter.worker.waits") == std::string::npos && j.find("natrouter.shaper.waits") == std::string::npos);
            in.intr = true;
            in.shaper_waits = 30; in.shaper_woken = 12;
            const std::string k = otlp_metrics_json(in);
            auto point = [&k](const std::string& name, const std::string& attrs, const std::string& value) {
                const size_t at = k.find("{\"name\":\"" + name + "\"");
                if (at == std::string::npos) return false;
                const size_t end = k.find("{\"name\":", at + 1);
                const std::string body = k.substr(at, end == std::string::npos ? end : end - at);
                return body.find(attrs + "],") != std::string::npos &&
                       body.find(attrs + "],\"startTimeUnixNano\":\"5\",\"timeUnixNano\":\"6\",\"asInt\":\"" + value + "\"") != std::string::npos;
            };
            auto at2 = [](const std::string& a, const std::string& av, const std::string& b, const std::string& bv) {
                return "{\"key\":\"" + a + "\",\"value\":{\"stringValue\":\"" + av + "\"}},{\"key\":\"" + b +
                       "\",\"value\":{\"stringValue\":\"" + bv + "\"}}";
            };
            CHECK(json_ok(k));
            CHECK(point("natrouter.worker.waits", at2("worker", "1", "end", "woken"), "7"));
            CHECK(point("natrouter.worker.waits", at2("worker", "1", "end", "timeout"), "33"));
            CHECK(point("natrouter.worker.waits", at2("worker", "0", "end", "woken"), "0"));
            CHECK(point("natrouter.shaper.waits", "{\"key\":\"end\",\"value\":{\"stringValue\":\"woken\"}}", "12"));
            CHECK(point("natrouter.shaper.waits", "{\"key\":\"end\",\"value\":{\"stringValue\":\"timeout\"}}", "18"));
            in.intr = false;
        }
        auto has = [&j](const std::string& name, const std::string& attrs, const std::string& value) {
            size_t at = j.find("{\"name\":\"" + name + "\"");
            if (at == std::string::npos) return false;
            size_t end = j.find("{\"name\":", at + 1);
            std::string body = j.substr(at, end == std::string::npos ? end : end - at);
            return body.find(attrs + "],") != std::string::npos &&
                   body.find(attrs + "],\"startTimeUnixNano\":\"5\",\"timeUnixNano\":\"6\",\"asInt\":\"" + value + "\"}") + 1 +
                   body.find(attrs + "],\"timeUnixNano\":\"6\",\"asInt\":\"" + value + "\"}") + 1 > 0;
        };
        auto attr = [](const char* k, const char* v) { return std::string("{\"key\":\"") + k + "\",\"value\":{\"stringValue\":\"" + v + "\"}}"; };
        CHECK(has("natrouter.packets.received", attr("worker", "0"), "100"));
        CHECK(has("natrouter.packets.received", attr("worker", "1"), "250"));
        CHECK(!has("natrouter.packets.received", attr("worker", "1"), "100"));
        CHECK(has("natrouter.packets.sent", attr("worker", "1"), "240"));
        CHECK(has("natrouter.packets.dropped", attr("worker", "1") + "," + attr("reason", "filtered"), "9"));
        CHECK(has("natrouter.packets.dropped", attr("worker", "0") + "," + attr("reason", "filtered"), "0"));
        CHECK(has("natrouter.packets.handled", attr("worker", "1") + "," + attr("kind", "hairpin"), "4"));
        CHECK(has("natrouter.rss.mismatches", attr("worker", "0"), "2"));
        CHECK(has("natrouter.worker.sleep.time", attr("worker", "1"), "2500") && has("natrouter.worker.sleep.time", attr("worker", "0"), "0"));
        CHECK(has("natrouter.shaper.sleep.time", "", "9000"));
        CHECK(has("natrouter.handoff.packets", attr("worker", "0") + "," + attr("port", "lan"), "7"));  // 12 in all, 5 of them from the WAN port
        CHECK(has("natrouter.handoff.packets", attr("worker", "0") + "," + attr("port", "wan"), "5"));
        CHECK(has("natrouter.nat.sessions.limit", "", "4096"));
        CHECK(has("natrouter.nat.sessions", attr("worker", "0"), "0"));
        CHECK(has("natrouter.ipv6.sessions", attr("worker", "1"), "0"));
        // The pools of public ports: per worker and protocol, on the one uplink. Nothing is mapped yet.
        size_t pool = 0;
        for (unsigned w = 0; w < 2; w++) {
            const std::string n = std::to_string(h.w[w]->nat.pool_ports(P_UDP));
            pool += h.w[w]->nat.pool_ports(P_UDP);
            for (const char* p : {"tcp", "udp", "icmp"}) {
                const std::string a = attr("worker", w ? "1" : "0") + "," + attr("protocol", p) + "," + attr("uplink", "wan");
                CHECK(has("natrouter.nat.ports.free", a, n) && has("natrouter.nat.ports.limit", a, n));
            }
        }
        CHECK(pool == 64512);
        CHECK(has("natrouter.port.packets", attr("port", "lan") + "," + attr("direction", "receive"), "350"));
        CHECK(has("natrouter.port.io", attr("port", "lan") + "," + attr("direction", "receive"), "35000"));
        CHECK(has("natrouter.port.errors", attr("port", "lan") + "," + attr("kind", "rx_missed"), "1"));
        CHECK(has("natrouter.port.link.up", attr("port", "lan"), "1"));
        CHECK(has("natrouter.port.link.speed", attr("port", "lan"), "10000000000"));
        CHECK(j.find(attr("port", "wan") + "," + attr("direction", "receive")) == std::string::npos);
        CHECK(has("natrouter.shaper.packets", attr("direction", "up") + "," + attr("uplink", "wan"), "77"));
        CHECK(has("natrouter.shaper.io", attr("direction", "up") + "," + attr("uplink", "wan"), "7700"));
        CHECK(has("natrouter.shaper.dropped", attr("direction", "up") + "," + attr("uplink", "wan") + "," + attr("reason", "codel"), "3"));
        CHECK(has("natrouter.shaper.rate", attr("direction", "up") + "," + attr("uplink", "wan"), "50000000"));
        CHECK(j.find(attr("direction", "down")) == std::string::npos);  // no download shaper
        CHECK(has("natrouter.mbufs.in_use", "", "64") && has("natrouter.mbufs.limit", "", "16383"));
        // Without IPv6 and without a shaper their metrics are not sent at all.
        h.sh.cfg.v6 = false;
        in.shaper[0][WAN].reset();
        j = otlp_metrics_json(in);
        CHECK(json_ok(j) && j.find("natrouter.ipv6.sessions") == std::string::npos && j.find("natrouter.shaper") == std::string::npos);
    }
    {   // The request, against a server on the loopback.
        const std::string body = "{\"resourceMetrics\":[]}";
        OtlpEndpoint e;
        {
            HttpOnce srv("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{}");
            CHECK(srv.port && otlp_parse_endpoint(srv.url("/api/v1/otlp/v1/metrics"), e, err));
            err.clear();
            CHECK(otlp_post(e, body, 2000, err) == 200 && err.empty());
            srv.th.join();
            CHECK(srv.request.rfind("POST /api/v1/otlp/v1/metrics HTTP/1.1\r\n", 0) == 0);
            CHECK(srv.request.find("\r\nHost: 127.0.0.1:" + std::to_string(srv.port) + "\r\n") != std::string::npos);
            CHECK(srv.request.find("\r\nContent-Type: application/json\r\n") != std::string::npos);
            CHECK(srv.request.find("\r\nContent-Length: " + std::to_string(body.size()) + "\r\n") != std::string::npos);
            CHECK(srv.request.size() > body.size() && srv.request.compare(srv.request.size() - body.size() - 4, std::string::npos, "\r\n\r\n" + body) == 0);
        }
        {   // A body larger than a socket buffer arrives whole.
            HttpOnce srv("HTTP/1.1 204 No Content\r\n\r\n");
            std::string big(3 << 20, 'x');
            CHECK(otlp_parse_endpoint(srv.url(), e, err) && otlp_post(e, big, 5000, err) == 204);
            srv.th.join();
            CHECK(srv.request.size() > big.size() && srv.request.compare(srv.request.size() - big.size(), std::string::npos, big) == 0);
        }
        {   // A refusal: the status, and the server's words for the log.
            HttpOnce srv("HTTP/1.1 400 Bad Request\r\nContent-Length: 21\r\n\r\nunsupported\r\nencoding");
            CHECK(otlp_parse_endpoint(srv.url(), e, err) && otlp_post(e, body, 2000, err) == 400);
            CHECK(err == "unsupported  encoding");
        }
        {   // Not HTTP at all.
            HttpOnce srv("hello\r\n");
            CHECK(otlp_parse_endpoint(srv.url(), e, err) && otlp_post(e, body, 2000, err) == -1 && !err.empty());
        }
        {   // A server that takes the request and says nothing: given up at the deadline.
            HttpOnce srv("");
            CHECK(otlp_parse_endpoint(srv.url(), e, err));
            uint64_t t0 = unix_ns();
            CHECK(otlp_post(e, body, 200, err) == -1 && err.find("timed out") != std::string::npos);
            uint64_t ms = (unix_ns() - t0) / 1000000;
            CHECK(ms >= 150 && ms < 500);
        }
        {   // Nothing listens there.
            int fd = socket(AF_INET, SOCK_STREAM, 0);  // a port of the loopback that is free: bound, never listening
            sockaddr_in a{};
            a.sin_family = AF_INET;
            a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
            socklen_t len = sizeof a;
            CHECK(bind(fd, reinterpret_cast<sockaddr*>(&a), sizeof a) == 0 && getsockname(fd, reinterpret_cast<sockaddr*>(&a), &len) == 0);
            uint16_t port = ntohs(a.sin_port);
            CHECK(otlp_parse_endpoint("http://127.0.0.1:" + std::to_string(port), e, err));
            CHECK(otlp_post(e, body, 500, err) == -1 && err.find("connect") != std::string::npos);
            close(fd);
        }
    }
}

static void test_sd_notify() {
    char saved[256] = "";
    if (const char* old = std::getenv("NOTIFY_SOCKET")) std::snprintf(saved, sizeof saved, "%s", old);
    unsetenv("NOTIFY_SOCKET");
    CHECK(!sd_notify("READY=1"));  // not under a service manager: nothing is sent
    auto listen_on = [](const std::string& name) {
        int fd = socket(AF_UNIX, SOCK_DGRAM | SOCK_NONBLOCK, 0);
        sockaddr_un sa{};
        sa.sun_family = AF_UNIX;
        std::memcpy(sa.sun_path, name.data(), name.size());
        if (name[0] == '@') sa.sun_path[0] = 0;
        CHECK(fd >= 0 && bind(fd, reinterpret_cast<sockaddr*>(&sa), static_cast<socklen_t>(offsetof(sockaddr_un, sun_path) + name.size())) == 0);
        return fd;
    };
    auto received = [](int fd) {
        char b[256];
        ssize_t n = recv(fd, b, sizeof b, 0);
        return n < 0 ? std::string("<nothing>") : std::string(b, static_cast<size_t>(n));
    };
    {   // A socket in the file system.
        std::string path = "/tmp/nr-notify-" + std::to_string(getpid());
        unlink(path.c_str());
        int fd = listen_on(path);
        setenv("NOTIFY_SOCKET", path.c_str(), 1);
        CHECK(sd_notify("READY=1") && received(fd) == "READY=1");
        CHECK(sd_notify("STATUS=4 worker(s), LAN link up 10000 Mbit/s") && received(fd) == "STATUS=4 worker(s), LAN link up 10000 Mbit/s");
        CHECK(received(fd) == "<nothing>");
        close(fd);
        unlink(path.c_str());
        CHECK(!sd_notify("WATCHDOG=1"));  // the socket is gone: reported, and no harm done
    }
    {   // An abstract socket, as systemd names it in a container.
        std::string name = "@nr-notify-" + std::to_string(getpid());
        int fd = listen_on(name);
        setenv("NOTIFY_SOCKET", name.c_str(), 1);
        CHECK(sd_notify("WATCHDOG=1") && received(fd) == "WATCHDOG=1");
        close(fd);
    }
    setenv("NOTIFY_SOCKET", "relative/path", 1);
    CHECK(!sd_notify("READY=1"));
    if (saved[0]) setenv("NOTIFY_SOCKET", saved, 1); else unsetenv("NOTIFY_SOCKET");

    unsetenv("WATCHDOG_USEC");
    unsetenv("WATCHDOG_PID");
    CHECK(sd_watchdog_ms() == 0);
    setenv("WATCHDOG_USEC", "30000000", 1);
    CHECK(sd_watchdog_ms() == 30000);
    setenv("WATCHDOG_PID", std::to_string(getpid()).c_str(), 1);
    CHECK(sd_watchdog_ms() == 30000);
    setenv("WATCHDOG_PID", "1", 1);  // meant for another process
    CHECK(sd_watchdog_ms() == 0);
    unsetenv("WATCHDOG_USEC");
    unsetenv("WATCHDOG_PID");
}

static void test_clock() {
    const uint64_t hz = rte_get_tsc_hz();
    uint64_t prev = 0;
    for (uint64_t tsc : {uint64_t(0), uint64_t(1), hz / 1000, hz, hz * 3600, hz * 86400 * 30, hz * 86400 * 3650, ~uint64_t(0)}) {
        uint64_t exact = static_cast<uint64_t>(static_cast<unsigned __int128>(tsc) * 1000000000ull / hz);
        uint64_t got = tsc_to_ns(tsc);
        CHECK(got <= exact && exact - got <= exact / 1000000000ull + 1);
        CHECK(got >= prev);
        prev = got;
    }
    uint64_t a = clock_ms(), b = clock_ns();
    CHECK(b / 1000000 >= a && b / 1000000 - a <= 1000);
}

// The sleep of a loop that has nothing to do (idle.hpp).
static void test_idle() {
    const uint64_t US = 1000;
    {   // How long: nothing until idle for as long as the longest sleep, then a quarter of the idle time, up to the setting.
        CHECK(idle_sleep_ns(0, 100 * US) == 0 && idle_sleep_ns(99 * US, 100 * US) == 0);
        CHECK(idle_sleep_ns(100 * US, 100 * US) == 25 * US && idle_sleep_ns(200 * US, 100 * US) == 50 * US);
        CHECK(idle_sleep_ns(400 * US, 100 * US) == 100 * US && idle_sleep_ns(3600ull * 1000000 * US, 100 * US) == 100 * US);
        uint64_t prev = 0;
        for (uint64_t idle = 0; idle < 2000 * US; idle += 7 * US) {  // never shorter for having waited longer, never above the setting
            uint64_t s = idle_sleep_ns(idle, 250 * US);
            CHECK(s >= prev && s <= 250 * US);
            prev = s;
        }
        for (uint64_t idle : {uint64_t(0), US, 1000 * US, ~uint64_t(0)}) CHECK(idle_sleep_ns(idle, 0) == 0);  // off
    }
    {   // A loop: polls on after work, then sleeps longer and longer, and one packet puts it back to polling.
        uint64_t now = 5000000 * US;
        Idle idle(100, now);
        CHECK(idle.on() && !Idle(0).on());
        CHECK(idle.after_round(now, true) == 0);
        unsigned rounds = 0;
        while (idle.after_round(now, false) == 0) { now += US / 10; rounds++; }  // rounds of 100 ns with nothing in them
        CHECK(rounds == 1000);  // 100 us of polling before the first sleep
        uint64_t slept = 0, longest = 0, naps = 0;
        for (uint64_t nap; (nap = idle.after_round(now, false)) < 100 * US; naps++) {
            CHECK(nap >= 25 * US && nap >= longest);
            longest = nap;
            slept += nap;
            now += nap + 5 * US;  // the sleep, a little late, and the next round
        }
        CHECK(naps >= 3 && naps <= 10 && slept < 400 * US);  // at the longest sleep within half a millisecond
        for (int i = 0; i < 1000; i++) { CHECK(idle.after_round(now, false) == 100 * US); now += 105 * US; }
        CHECK(idle.after_round(now, true) == 0);  // a packet
        CHECK(idle.after_round(now + 99 * US, false) == 0 && idle.after_round(now + 100 * US, false) == 25 * US);
        Idle off(0, now);
        for (int i = 0; i < 1000; i++) { CHECK(off.after_round(now, false) == 0); now += 1000 * US; }
    }
    {   // The sleep itself: about as long as asked, once the thread has given up the kernel's 50 us of slack.
        idle_thread_setup();
        uint64_t worst = 0, best = ~uint64_t(0);
        for (int i = 0; i < 200; i++) {
            uint64_t t0 = clock_ns();
            idle_sleep(50 * US);
            uint64_t d = clock_ns() - t0;
            worst = RTE_MAX(worst, d);
            best = RTE_MIN(best, d);
        }
        CHECK(best >= 49 * US && best < 90 * US);  // 54 us on this machine; 105 with the slack
        CHECK(worst < 20000 * US);                 // a busy machine may be late, not lost
    }
    {   // What a worker counts as work: packets from a port (the caller counts those) and from another worker.
        Harness h(4);
        for (unsigned rx = 0; rx < 4; rx++) {  // one flow, received by each worker in turn: three are not its owner
            rte_mbuf* m = mk_udp(h, LAN, 0x25, A, 5000, R1, 53);
            h.w[rx]->burst(&m, 1, h.now);
            h.w[rx]->flush();
        }
        unsigned took = 0;
        for (auto& x : h.w) took += x->drain_handoff(h.now);
        CHECK(took == 3 && h.total().handoff == 3);
        took = 0;
        for (auto& x : h.w) took += x->drain_handoff(h.now);
        CHECK(took == 0);
        h.pump();
        CHECK(h.out.size() == 4);
    }
    {   // The setting: 0 to 1000 microseconds, 100 when left out.
        Config d, c;
        const char* base[] = {"--lan-ip", "192.168.10.1/24", "--wan-ip", "203.0.113.2/24", "--wan-gw", "203.0.113.1"};
        auto parse = [&](std::vector<const char*> more, Config& out) {
            std::vector<const char*> a = {"t"};
            a.insert(a.end(), std::begin(base), std::end(base));
            a.insert(a.end(), more.begin(), more.end());
            out = Config{};
            return parse_args(static_cast<int>(a.size()), const_cast<char**>(a.data()), out);
        };
        CHECK(parse({}, d) && d.idle_sleep_us == 100);
        CHECK(parse({"--idle-sleep", "0"}, c) && c.idle_sleep_us == 0);
        CHECK(parse({"--idle-sleep", "250"}, c) && c.idle_sleep_us == 250);
        CHECK(parse({"--idle-sleep", "1000"}, c) && c.idle_sleep_us == 1000);
        CHECK(!parse({"--idle-sleep", "1001"}, c) && !parse({"--idle-sleep", "50us"}, c) && !parse({"--idle-sleep", "-1"}, c));
        // Waiting for an interrupt in place of the sleep: where the ports can, unless told otherwise.
        CHECK(d.idle_intr == Config::INTR_AUTO && d.want_intr());
        CHECK(parse({"--idle-interrupt", "off"}, c) && c.idle_intr == Config::INTR_OFF && !c.want_intr());
        CHECK(parse({"--idle-interrupt", "on"}, c) && c.idle_intr == Config::INTR_ON && c.want_intr());
        CHECK(parse({"--idle-interrupt", "auto"}, c) && c.idle_intr == Config::INTR_AUTO);
        CHECK(!parse({"--idle-interrupt", "yes"}, c) && !parse({"--idle-interrupt", ""}, c));
        // An lcore that never stops polling waits for nothing: not asked for by itself, refused when insisted on.
        CHECK(parse({"--idle-sleep", "0"}, c) && !c.want_intr());
        CHECK(!parse({"--idle-sleep", "0", "--idle-interrupt", "on"}, c));
    }
}

// ---- port mappings asked by LAN hosts (NAT-PMP, PCP) -------------------------

// A request to the router's port 5351, from a LAN host.
static rte_mbuf* mk_pm(Harness& h, uint8_t smac, rte_be32_t sip, uint16_t sp, const std::vector<uint8_t>& payload) {
    std::vector<uint8_t> l4(8 + payload.size());
    put<uint16_t>(l4.data(), rte_cpu_to_be_16(sp));
    put<uint16_t>(l4.data() + 2, rte_cpu_to_be_16(5351));
    put<uint16_t>(l4.data() + 4, rte_cpu_to_be_16(static_cast<uint16_t>(l4.size())));
    std::memcpy(l4.data() + 8, payload.data(), payload.size());
    rte_mbuf* m = mk_ip(h, LAN, smac, sip, LAN_IP, IPPROTO_UDP, l4.data(), static_cast<unsigned>(l4.size()));
    put<uint16_t>(l4h(m) + UDP_CSUM, rte_ipv4_udptcp_cksum(reinterpret_cast<rte_ipv4_hdr*>(iph(m)), l4h(m)));
    return m;
}
static void w16(std::vector<uint8_t>& v, unsigned o, uint16_t x) { put<uint16_t>(v.data() + o, rte_cpu_to_be_16(x)); }
static void w32(std::vector<uint8_t>& v, unsigned o, uint32_t x) { put<uint32_t>(v.data() + o, rte_cpu_to_be_32(x)); }
static uint16_t r16(const std::vector<uint8_t>& v, unsigned o) { return rte_be_to_cpu_16(ld16(v.data() + o)); }
static uint32_t r32(const std::vector<uint8_t>& v, unsigned o) { return rte_be_to_cpu_32(ld32(v.data() + o)); }
// NAT-PMP: op 1 = UDP, 2 = TCP.
static std::vector<uint8_t> pmp_map(uint8_t op, uint16_t iport, uint16_t eport, uint32_t life) {
    std::vector<uint8_t> v(12);
    v[1] = op;
    w16(v, 4, iport); w16(v, 6, eport); w32(v, 8, life);
    return v;
}
// PCP MAP; the nonce is twelve times one byte.
static std::vector<uint8_t> pcp_map(rte_be32_t client, uint8_t nonce, uint8_t proto, uint16_t iport, uint16_t eport,
                                    uint32_t life) {
    std::vector<uint8_t> v(60);
    v[0] = 2; v[1] = 1;
    w32(v, 4, life);
    v[18] = v[19] = 0xff;
    put(v.data() + 20, client);
    std::memset(v.data() + 24, nonce, 12);
    v[36] = proto;
    w16(v, 40, iport); w16(v, 42, eport);
    return v;
}
// The one frame the router sent, checked as its answer to (host, sp); gives the payload.
static std::vector<uint8_t> pm_answer(Harness& h, rte_be32_t host, uint16_t sp, uint8_t mac) {
    std::vector<uint8_t> r;
    CHECK(h.out.size() == 1);
    if (h.out.size() == 1) {
        rte_mbuf* o = h.out[0].m;
        unsigned ulen = rte_be_to_cpu_16(ld16(l4h(o) + 4));
        CHECK(h.out[0].port == h.sh.cfg.ports[LAN].id && etype(o) == RTE_ETHER_TYPE_IPV4 && same_mac(edst(o), MAC(mac)));
        CHECK(src(o) == LAN_IP && dst(o) == host && sport(o) == 5351 && dport(o) == sp && csums_ok(o));
        CHECK(rte_pktmbuf_pkt_len(o) == RTE_MAX(14 + 20 + ulen, 60u) && o->nb_segs == 1);
        CHECK(rte_be_to_cpu_16(ld16(iph(o) + IPH_TOTLEN)) == 20 + ulen && ulen >= 8);
        if (ulen >= 8) r.assign(l4h(o) + 8, l4h(o) + ulen);
    }
    h.clear();
    return r;
}
static unsigned pins(Harness& h) { unsigned n = 0; for (auto& x : h.w) n += x->nat.pins_in_use(); return n; }
static void portmap_lan(Config& c) { c.portmap.push_back({IP4(192, 168, 10, 0), IP4(255, 255, 255, 0)}); }
// An inside port of `host`, at or above `from`, whose endpoint the given worker owns.
static uint16_t port_of(Harness& h, rte_be32_t host, unsigned worker, uint16_t from) {
    while (h.sh.steer.inside(host, rte_cpu_to_be_16(from)) != worker) from++;
    return from;
}

static void test_portmap() {
    {   // Off unless configured: the request is not for the router.
        Harness h(4);
        nic_rx(h, LAN, mk_pm(h, 0x25, A, 4000, pmp_map(1, 6881, 6881, 3600)));
        CHECK(h.out.empty() && h.total().not_for_us == 1 && h.mappings() == 0);
    }
    Harness h(4, false, 1024, 65535, true, portmap_lan);
    const uint16_t LANP = h.sh.cfg.ports[LAN].id, WANP = h.sh.cfg.ports[WAN].id;
    auto ask = [&h](uint16_t sp, const std::vector<uint8_t>& q) {
        nic_rx(h, LAN, mk_pm(h, 0x25, A, sp, q));
        return pm_answer(h, A, sp, 0x25);
    };
    auto handled = [&h](uint64_t WorkerStats::* f) { uint64_t n = 0; for (auto& x : h.w) n += (*x).st.*f; return n; };

    // NAT-PMP: the public address, and the seconds since the router started.
    auto r = ask(4000, {0, 0});
    CHECK(r.size() == 12 && r[0] == 0 && r[1] == 128 && r16(r, 2) == 0 && r32(r, 4) == 1000 && ld32(r.data() + 8) == WAN_IP);

    // A UDP port for A:6881. The public port is one of the worker that owns
    // the inside endpoint: a suggested port of another worker is not given.
    const unsigned own = h.sh.steer.inside(A, RTE_BE16(6881));
    uint16_t foreign = 6881;
    while (h.sh.steer.pub[0][foreign] == own) foreign++;
    r = ask(4000, pmp_map(1, 6881, foreign, 3600));
    CHECK(r.size() == 16 && r[0] == 0 && r[1] == 129 && r16(r, 2) == 0 && r16(r, 8) == 6881 && r32(r, 12) == 3600);
    if (r.size() != 16) return;
    const uint16_t E = r16(r, 10);
    CHECK(E >= 1024 && E != foreign && h.sh.steer.pub[0][E] == own);
    CHECK(h.mappings() == 1 && h.sessions() == 0 && h.w[own]->nat.pins_in_use() == 1 && pins(h) == 1);
    // The request is the only thing that crossed, when the NIC put it on another queue than the owner's.
    CHECK(h.total().handoff == (h.sh.steer.inside(A, RTE_BE16(4000)) != own));
    CHECK(handled(&WorkerStats::portmap) == 2 && handled(&WorkerStats::portmap_refused) == 0);

    // Anyone reaches A:6881 from outside, A answers from the same public port,
    // and the NIC delivers both directions to the worker that has the mapping.
    const uint64_t crossed = h.total().handoff;
    for (rte_be32_t rem : {R1, R2}) {
        CHECK(nic_rx(h, WAN, mk_udp(h, WAN, 0x99, rem, 5000, WAN_IP, E)) == own);
        CHECK(h.out.size() == 1);
        if (h.out.size() != 1) return;
        rte_mbuf* o = h.out[0].m;
        CHECK(h.out[0].port == LANP && src(o) == rem && sport(o) == 5000 && dst(o) == A && dport(o) == 6881 && csums_ok(o));
        h.clear();
        CHECK(nic_rx(h, LAN, mk_udp(h, LAN, 0x25, A, 6881, rem, 5000)) == own);
        CHECK(h.out.size() == 1);
        if (h.out.size() != 1) return;
        o = h.out[0].m;
        CHECK(h.out[0].port == WANP && src(o) == WAN_IP && sport(o) == E && dst(o) == rem && dport(o) == 5000 && csums_ok(o));
        h.clear();
    }
    CHECK(h.total().handoff == crossed && h.total().rss_mismatch == 0 && h.sessions() == 2 && h.mappings() == 1);
    // Another LAN host reaches it through the public address.
    nic_rx(h, LAN, mk_udp(h, LAN, 0x26, B, 5555, WAN_IP, E));
    CHECK(h.out.size() == 1 && h.total().hairpin == 1);
    if (h.out.size() == 1) CHECK(h.out[0].port == LANP && src(h.out[0].m) == WAN_IP && dst(h.out[0].m) == A && dport(h.out[0].m) == 6881);
    h.clear();

    // The same number in TCP is closed until it is asked for; then it is the same number.
    nic_rx(h, WAN, mk_tcp(h, WAN, 0x99, R1, 5000, WAN_IP, E, TCP_SYN));
    CHECK(h.out.empty() && h.total().no_mapping == 1);
    r = ask(4001, pmp_map(2, 6881, 0, 3600));
    CHECK(r.size() == 16 && r[1] == 130 && r16(r, 2) == 0 && r16(r, 10) == E && pins(h) == 2);
    nic_rx(h, WAN, mk_tcp(h, WAN, 0x99, R1, 5000, WAN_IP, E, TCP_SYN));
    CHECK(h.out.size() == 1);
    if (h.out.size() == 1) CHECK(dst(h.out[0].m) == A && dport(h.out[0].m) == 6881 && csums_ok(h.out[0].m));
    h.clear();

    // The sessions end; the mappings stay for the time asked.
    h.advance(1800 * 1000);
    h.expire_all();
    CHECK(h.sessions() == 0 && h.mappings() == 2 && pins(h) == 2);
    // Asked again: the same port for a new time, whatever is suggested.
    r = ask(4002, pmp_map(1, 6881, foreign, 3600));
    CHECK(r.size() == 16 && r16(r, 2) == 0 && r16(r, 10) == E && r32(r, 4) == 2800 && pins(h) == 2);
    h.advance(1900 * 1000);  // the TCP one is over (3600 s), the UDP one has 1700 s left
    h.expire_all();
    CHECK(h.mappings() == 1 && pins(h) == 1);
    const uint64_t closed = h.total().no_mapping;
    nic_rx(h, WAN, mk_tcp(h, WAN, 0x99, R1, 5000, WAN_IP, E, TCP_SYN));
    CHECK(h.out.empty() && h.total().no_mapping == closed + 1);
    nic_rx(h, WAN, mk_udp(h, WAN, 0x99, R1, 5000, WAN_IP, E));
    CHECK(h.out.size() == 1 && h.sessions() == 1);
    h.clear();
    // Removed while a flow is alive: the flow goes on, nobody new comes in,
    // and the mapping ends with its last session like any other.
    r = ask(4003, pmp_map(1, 6881, 0, 0));
    CHECK(r.size() == 16 && r16(r, 2) == 0 && r16(r, 8) == 6881 && r16(r, 10) == 0 && r32(r, 12) == 0);
    CHECK(pins(h) == 0 && h.mappings() == 1);
    nic_rx(h, WAN, mk_udp(h, WAN, 0x99, R1, 5000, WAN_IP, E));
    CHECK(h.out.size() == 1);
    h.clear();
    nic_rx(h, WAN, mk_udp(h, WAN, 0x99, R2, 5000, WAN_IP, E));
    CHECK(h.out.empty() && h.total().filtered == 1);
    h.advance(121 * 1000);
    h.expire_all();
    CHECK(h.mappings() == 0 && h.sessions() == 0);
    r = ask(4003, pmp_map(1, 6881, 0, 0));  // removing what is not there is no error
    CHECK(r.size() == 16 && r16(r, 2) == 0);

    // An endpoint that already sent something keeps the public port it has.
    nic_rx(h, LAN, mk_udp(h, LAN, 0x25, A, 7000, R1, 53));
    CHECK(h.out.size() == 1);
    if (h.out.size() != 1) return;
    const uint16_t X = sport(h.out[0].m);
    h.clear();
    r = ask(4004, pmp_map(1, 7000, 7000, 600));
    CHECK(r.size() == 16 && r16(r, 2) == 0 && r16(r, 10) == X && r32(r, 12) == 600 && h.mappings() == 1 && pins(h) == 1);
    nic_rx(h, WAN, mk_udp(h, WAN, 0x99, R2, 9999, WAN_IP, X));
    CHECK(h.out.size() == 1);
    if (h.out.size() == 1) CHECK(dst(h.out[0].m) == A && dport(h.out[0].m) == 7000);
    h.clear();
    h.advance(601 * 1000);
    h.expire_all();
    CHECK(h.mappings() == 0 && pins(h) == 0);

    // A suggested port is given when the owner of the endpoint owns it and it is free.
    const unsigned own2 = h.sh.steer.inside(A, RTE_BE16(7100));
    uint16_t S = 20000;
    while (h.sh.steer.pub[0][S] != own2) S++;
    r = ask(4005, pmp_map(1, 7100, S, 600));
    CHECK(r.size() == 16 && r16(r, 2) == 0 && r16(r, 10) == S);
    r = ask(4005, pmp_map(1, port_of(h, A, own2, 7101), S, 600));  // taken now
    CHECK(r.size() == 16 && r16(r, 2) == 0 && r16(r, 10) != S && r16(r, 10) != 0 && h.sh.steer.pub[0][r16(r, 10)] == own2);

    // The time asked is kept between two minutes and a day.
    r = ask(4006, pmp_map(1, 7200, 0, 5));
    CHECK(r.size() == 16 && r32(r, 12) == 120);
    r = ask(4006, pmp_map(2, 7200, 0, 1000000));
    CHECK(r.size() == 16 && r32(r, 12) == 86400);

    // Refused: an inside port below 1024; an opcode that does not exist.
    const unsigned before = pins(h);
    r = ask(4007, pmp_map(2, 445, 445, 600));
    CHECK(r.size() == 16 && r[1] == 130 && r16(r, 2) == 2 && r16(r, 8) == 445 && r16(r, 10) == 0 && r32(r, 12) == 0);
    r = ask(4007, {0, 3, 0, 0});
    CHECK(r.size() == 8 && r[1] == 131 && r16(r, 2) == 5);
    CHECK(pins(h) == before && handled(&WorkerStats::portmap_refused) == 2);
    // Not answered: an answer, a request cut short, a wrong checksum.
    nic_rx(h, LAN, mk_pm(h, 0x25, A, 4008, {0, 129, 0, 0}));
    nic_rx(h, LAN, mk_pm(h, 0x25, A, 4008, {0, 1, 0, 0, 0x1b, 0x58}));
    rte_mbuf* bad = mk_pm(h, 0x25, A, 4008, pmp_map(1, 7300, 0, 600));
    l4h(bad)[8 + 5] ^= 1;
    nic_rx(h, LAN, bad);
    CHECK(h.out.empty() && handled(&WorkerStats::portmap_drop) == 3 && pins(h) == before);

    nic_rx(h, LAN, mk_pm(h, 0x26, A, 4008, pmp_map(1, 7300, 0, 600)));
    nic_rx(h, LAN, mk_pm(h, 0x26, A, 4008, pcp_map(A, 7, 17, 7301, 0, 600)));
    CHECK(h.out.empty() && handled(&WorkerStats::portmap_drop) == 5 && pins(h) == before);
    nic_rx(h, LAN, mk_pm(h, 0x30, IP4(192,168,10,30), 4008, pmp_map(1, 7300, 0, 600)));
    CHECK(h.out.size() == 1 && etype(h.out[0].m) == RTE_ETHER_TYPE_ARP && pins(h) == before);
    h.clear();

    // NAT-PMP, no port and no time: every mapping of the host in that
    // protocol, on whichever worker it is. One answer.
    {
        Harness g(4, false, 1024, 65535, true, portmap_lan);
        auto gask = [&g](uint8_t mac, rte_be32_t host, const std::vector<uint8_t>& q) {
            nic_rx(g, LAN, mk_pm(g, mac, host, 4000, q));
            return pm_answer(g, host, 4000, mac);
        };
        for (unsigned w = 0; w < 4; w++)
            for (uint16_t k = 0; k < 2; k++) {
                r = gask(0x25, A, pmp_map(1, port_of(g, A, w, static_cast<uint16_t>(9000 + 1000 * k)), 0, 600));
                CHECK(r.size() == 16 && r16(r, 2) == 0);
            }
        gask(0x25, A, pmp_map(2, 9000, 0, 600));
        gask(0x26, B, pmp_map(1, 9000, 0, 600));
        for (auto& x : g.w) CHECK(x->nat.pins_in_use() >= 2);
        CHECK(pins(g) == 10 && g.mappings() == 10);
        r = gask(0x25, A, pmp_map(1, 0, 0, 0));
        CHECK(r.size() == 16 && r[1] == 129 && r16(r, 2) == 0 && r16(r, 8) == 0 && r16(r, 10) == 0 && r32(r, 12) == 0);
        CHECK(pins(g) == 2 && g.mappings() == 2);  // A's TCP one and B's are not concerned
    }

    // A host has at most PIN_PER_HOST of them on a worker; another host is not affected.
    {
        Harness g(4, false, 1024, 65535, true, portmap_lan);
        uint16_t ip = 10000;
        for (unsigned k = 0; k <= PIN_PER_HOST; k++, ip++) {
            ip = port_of(g, A, 2, ip);
            nic_rx(g, LAN, mk_pm(g, 0x25, A, 4000, pmp_map(1, ip, 0, 600)));
            r = pm_answer(g, A, 4000, 0x25);
            CHECK(r.size() == 16 && r16(r, 2) == (k < PIN_PER_HOST ? 0 : 4) && (r16(r, 10) != 0) == (k < PIN_PER_HOST));
        }
        nic_rx(g, LAN, mk_pm(g, 0x26, B, 4000, pmp_map(1, port_of(g, B, 2, 10000), 0, 600)));
        r = pm_answer(g, B, 4000, 0x26);
        CHECK(r.size() == 16 && r16(r, 2) == 0 && g.w[2]->nat.pins_in_use() == PIN_PER_HOST + 1);
    }

    // A port given on request is out of the pool, and back in it afterwards.
    {
        Harness g(1, false, 2000, 2003, true, portmap_lan);
        nic_rx(g, LAN, mk_pm(g, 0x25, A, 4000, pmp_map(1, 6881, 2002, 600)));
        r = pm_answer(g, A, 4000, 0x25);
        CHECK(r.size() == 16 && r16(r, 10) == 2002);
        bool seen[4] = {};
        for (uint16_t k = 0; k < 4; k++) {
            g.in(0, mk_udp(g, LAN, 0x26, B, static_cast<uint16_t>(3000 + k), R1, 53));
            if (g.out.size() == 1) seen[sport(g.out[0].m) - 2000] = true;
            g.clear();
        }
        CHECK(seen[0] && seen[1] && !seen[2] && seen[3] && g.total().no_port == 1);
        nic_rx(g, LAN, mk_pm(g, 0x25, A, 4000, pmp_map(1, 6882, 0, 600)));  // no port left to give
        r = pm_answer(g, A, 4000, 0x25);
        CHECK(r.size() == 16 && r16(r, 2) == 4 && r16(r, 10) == 0);
        nic_rx(g, LAN, mk_pm(g, 0x25, A, 4000, pmp_map(1, 6881, 0, 0)));
        pm_answer(g, A, 4000, 0x25);
        g.in(0, mk_udp(g, LAN, 0x26, B, 3003, R1, 53));
        CHECK(g.out.size() == 1);
        if (g.out.size() == 1) CHECK(sport(g.out[0].m) == 2002);
        g.clear();
    }

    // Only the hosts named may ask. The endpoint of a forward and the DMZ host
    // are told the port they have already, and nothing is created. A firewall
    // rule still decides who comes in on a mapping a host asked for.
    {
        Harness g(4, false, 1024, 65535, true, [](Config& c) {
            c.portmap.push_back({IP4(192, 168, 10, 25), IP4(255, 255, 255, 255)});
            c.portmap.push_back({IP4(192, 168, 10, 30), IP4(255, 255, 255, 255)});
            add_fwd(c, "udp:5000-5003:192.168.10.25:6000");
            c.snat.dmz = IP4(192, 168, 10, 30);
            add_fw(c, "in deny udp from 8.8.8.8 to 192.168.10.25 port 6881");
        });
        g.sh.neigh.learn(LAN, IP4(192, 168, 10, 30), MAC(0x30), g.now, true);
        nic_rx(g, LAN, mk_pm(g, 0x26, B, 4000, pmp_map(1, 6881, 0, 600)));
        r = pm_answer(g, B, 4000, 0x26);
        CHECK(r.size() == 16 && r16(r, 2) == 2 && r16(r, 10) == 0 && pins(g) == 0);
        nic_rx(g, LAN, mk_pm(g, 0x26, B, 4000, {0, 0}));
        r = pm_answer(g, B, 4000, 0x26);
        CHECK(r.size() == 12 && r16(r, 2) == 2 && ld32(r.data() + 8) == 0);
        nic_rx(g, LAN, mk_pm(g, 0x25, A, 4000, pmp_map(1, 6002, 0, 600)));
        r = pm_answer(g, A, 4000, 0x25);
        CHECK(r.size() == 16 && r16(r, 2) == 0 && r16(r, 10) == 5002 && r32(r, 12) == 600);
        nic_rx(g, LAN, mk_pm(g, 0x30, IP4(192, 168, 10, 30), 4000, pmp_map(2, 7777, 0, 600)));
        r = pm_answer(g, IP4(192, 168, 10, 30), 4000, 0x30);
        CHECK(r.size() == 16 && r16(r, 2) == 0 && r16(r, 10) == 7777);
        CHECK(pins(g) == 0 && g.mappings() == 0);
        nic_rx(g, LAN, mk_pm(g, 0x25, A, 4000, pmp_map(1, 6881, 0, 600)));
        r = pm_answer(g, A, 4000, 0x25);
        CHECK(r.size() == 16 && r16(r, 2) == 0 && pins(g) == 1);
        if (r.size() != 16) return;
        nic_rx(g, WAN, mk_udp(g, WAN, 0x99, R1, 5000, WAN_IP, r16(r, 10)));
        CHECK(g.out.empty() && g.total().fw_in == 1 && g.sessions() == 0);
        nic_rx(g, WAN, mk_udp(g, WAN, 0x99, R2, 5000, WAN_IP, r16(r, 10)));
        CHECK(g.out.size() == 1 && g.sessions() == 1);
        g.clear();
    }

    // PCP (version 2) on the same port.
    {
        Harness g(4, false, 1024, 65535, true, portmap_lan);
        auto gask = [&g](const std::vector<uint8_t>& q) {
            nic_rx(g, LAN, mk_pm(g, 0x25, A, 4100, q));
            return pm_answer(g, A, 4100, 0x25);
        };
        uint8_t wan_mapped[16] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff};
        put(wan_mapped + 12, WAN_IP);
        auto q = pcp_map(A, 0x11, IPPROTO_UDP, 6900, 0, 7200);
        r = gask(q);
        CHECK(r.size() == 60 && r[0] == 2 && r[1] == 0x81 && r[2] == 0 && r[3] == 0 && r32(r, 4) == 7200 && r32(r, 8) == 1000);
        if (r.size() != 60) return;
        const uint16_t P = r16(r, 42);
        CHECK(std::all_of(r.begin() + 12, r.begin() + 24, [](uint8_t b) { return b == 0; }));
        CHECK(std::memcmp(r.data() + 24, q.data() + 24, 12) == 0 && r[36] == IPPROTO_UDP && r16(r, 40) == 6900);
        CHECK(P >= 1024 && g.sh.steer.pub[0][P] == g.sh.steer.inside(A, RTE_BE16(6900)));
        CHECK(std::memcmp(r.data() + 44, wan_mapped, 16) == 0 && pins(g) == 1);
        nic_rx(g, WAN, mk_udp(g, WAN, 0x99, R1, 5000, WAN_IP, P));
        CHECK(g.out.size() == 1);
        if (g.out.size() == 1) CHECK(dst(g.out[0].m) == A && dport(g.out[0].m) == 6900);
        g.clear();
        // Only the nonce it was made with renews or removes it.
        r = gask(pcp_map(A, 0x22, IPPROTO_UDP, 6900, 0, 7200));
        CHECK(r.size() == 60 && r[1] == 0x81 && r[3] == 2 && r32(r, 4) == 1800);
        r = gask(pcp_map(A, 0x22, IPPROTO_UDP, 6900, 0, 0));
        CHECK(r.size() == 60 && r[3] == 2 && pins(g) == 1);
        r = gask(pcp_map(A, 0x11, IPPROTO_UDP, 6900, 1, 600));
        CHECK(r.size() == 60 && r[3] == 0 && r16(r, 42) == P && r32(r, 4) == 600);
        r = gask(pcp_map(A, 0x11, IPPROTO_UDP, 6900, 0, 0));
        CHECK(r.size() == 60 && r[3] == 0 && r32(r, 4) == 0 && pins(g) == 0 && g.mappings() == 1);  // the session of R1 keeps it
        // A request must come from the address it names.
        r = gask(pcp_map(B, 0x11, IPPROTO_UDP, 6901, 0, 600));
        CHECK(r.size() == 60 && r[3] == 12);
        // Options: one the sender requires is refused, an optional one is ignored and not returned.
        q = pcp_map(A, 0x11, IPPROTO_TCP, 6901, 0, 600);
        q.resize(80);
        q[60] = 1; q[63] = 16;  // THIRD_PARTY
        r = gask(q);
        CHECK(r.size() == 80 && r[3] == 5);
        q.resize(64);
        q[60] = 200; q[63] = 0;
        r = gask(q);
        CHECK(r.size() == 60 && r[3] == 0 && r[36] == IPPROTO_TCP && r16(r, 42) != 0);
        q[63] = 8;  // longer than the request
        r = gask(q);
        CHECK(r.size() == 64 && r[3] == 6);
        // Every protocol at once, a protocol without ports: not implemented. No inside port: malformed.
        r = gask(pcp_map(A, 0x11, 0, 0, 0, 600));
        CHECK(r.size() == 60 && r[3] == 9);
        r = gask(pcp_map(A, 0x11, 47, 0, 0, 600));
        CHECK(r.size() == 60 && r[3] == 9);
        r = gask(pcp_map(A, 0x11, IPPROTO_TCP, 0, 0, 600));
        CHECK(r.size() == 60 && r[3] == 3);
        r = gask(pcp_map(A, 0x11, IPPROTO_TCP, 80, 0, 600));  // below 1024
        CHECK(r.size() == 60 && r[3] == 2);
        // ANNOUNCE is answered with the epoch, PEER is not implemented.
        q = pcp_map(A, 0, 0, 0, 0, 0);
        q.resize(24);
        q[1] = 0;
        r = gask(q);
        CHECK(r.size() == 24 && r[0] == 2 && r[1] == 0x80 && r[3] == 0 && r32(r, 4) == 0 && r32(r, 8) == 1000);
        q.resize(80);
        q[1] = 2;
        r = gask(q);
        CHECK(r.size() == 80 && r[1] == 0x82 && r[3] == 4);
        // A length that is not a multiple of four; a version that is neither protocol.
        q = pcp_map(A, 0x11, IPPROTO_UDP, 6902, 0, 600);
        q.resize(62);
        r = gask(q);
        CHECK(r.size() == 64 && r[3] == 3);
        r = gask({1, 1, 0, 0});
        CHECK(r.size() == 24 && r[0] == 2 && r[1] == 0x81 && r[3] == 1);
        CHECK(pins(g) == 1);  // the TCP one made with the optional option
        // NAT-PMP has no nonce to show, and anyone on the LAN can write A's address on such a request:
        // it neither renews nor removes what PCP made with a nonce, alone or with all the mappings of
        // the host. What NAT-PMP made itself it still removes.
        const uint64_t refused = g.total().portmap_refused;
        r = gask(pmp_map(2, 6901, 0, 300));
        CHECK(r.size() == 16 && r[1] == 130 && r16(r, 2) == 2 && pins(g) == 1 && g.total().portmap_refused == refused + 1);
        r = gask(pmp_map(2, 6901, 0, 0));
        CHECK(r.size() == 16 && r16(r, 2) == 2 && pins(g) == 1);
        r = gask(pmp_map(2, 6950, 0, 600));
        CHECK(r.size() == 16 && r16(r, 2) == 0 && pins(g) == 2);
        r = gask(pmp_map(2, 0, 0, 0));
        CHECK(r.size() == 16 && r16(r, 2) == 0 && pins(g) == 1);
        // PCP with another nonce does no better; with the nonce of the mapping it is removed.
        r = gask(pcp_map(A, 0x33, IPPROTO_TCP, 6901, 0, 0));
        CHECK(r.size() == 60 && r[3] == 2 && pins(g) == 1);
        r = gask(pcp_map(A, 0x11, IPPROTO_TCP, 6901, 0, 0));
        CHECK(r.size() == 60 && r[3] == 0 && pins(g) == 0);
        // A mapping NAT-PMP made has no nonce: the first PCP request for it gives it one, and from
        // then on it is that client's alone.
        r = gask(pmp_map(1, 6960, 0, 600));
        CHECK(r.size() == 16 && r16(r, 2) == 0 && pins(g) == 1);
        r = gask(pcp_map(A, 0x44, IPPROTO_UDP, 6960, 0, 600));
        CHECK(r.size() == 60 && r[3] == 0 && pins(g) == 1);
        r = gask(pmp_map(1, 6960, 0, 0));
        CHECK(r.size() == 16 && r16(r, 2) == 2 && pins(g) == 1);
    }

    // After its start the router tells the hosts, ten times, that it knows no
    // mapping any more: worker 0, on each network whose hosts may ask.
    {
        Harness g(2, false, 1024, 65535, true, portmap_lan);
        g.sh.cfg.ra = false;
        unsigned frames = 0, rounds = 0;
        uint64_t last = 0, gap = 0;
        for (unsigned ms = 0; ms < 300000; ms += 50, g.advance(50)) {
            g.w[1]->tick(g.now);
            g.w[0]->tick(g.now);
            g.pump();
            if (g.out.empty()) continue;
            CHECK(g.out.size() == 2);
            for (size_t i = 0; i < g.out.size(); i++) {
                rte_mbuf* o = g.out[i].m;
                const uint8_t* pl = l4h(o) + 8;
                CHECK(g.out[i].port == g.sh.cfg.ports[LAN].id && same_mac(edst(o), rte_ether_addr{{1, 0, 0x5e, 0, 0, 1}}));
                CHECK(src(o) == LAN_IP && dst(o) == IP4(224, 0, 0, 1) && sport(o) == 5351 && dport(o) == 5350 && csums_ok(o));
                CHECK(iph(o)[IPH_TTL] == 1 && rte_pktmbuf_pkt_len(o) >= 60);
                const unsigned n = rte_be_to_cpu_16(ld16(l4h(o) + 4)) - 8u;
                if (i == 0) CHECK(n == 12 && pl[0] == 0 && pl[1] == 128 && ld32(pl + 8) == WAN_IP);
                else CHECK(n == 24 && pl[0] == 2 && pl[1] == 0x80 && pl[3] == 0);
                CHECK(rte_be_to_cpu_32(ld32(pl + (i ? 8 : 4))) == (g.now - g.sh.portmap_epoch_ms) / 1000);
            }
            frames += static_cast<unsigned>(g.out.size());
            if (rounds) { CHECK(ms - last >= gap * 2 && ms - last >= 250); gap = ms - last; }
            last = ms;
            rounds++;
            g.clear();
        }
        CHECK(rounds == 10 && frames == 20 && gap == 64000);
    }

    // No more than 100 requests a second are answered by a worker.
    {
        Harness g(1, false, 1024, 65535, true, portmap_lan);
        for (int i = 0; i < 150; i++) g.in(0, mk_pm(g, 0x25, A, 4000, {0, 0}));
        CHECK(g.out.size() == 100 && g.w[0]->st.portmap == 100 && g.w[0]->st.portmap_drop == 50);
        g.clear();
        g.advance(1000);
        g.in(0, mk_pm(g, 0x25, A, 4000, {0, 0}));
        CHECK(g.out.size() == 1);
    }

    // The setting: off, every LAN network, or ranges inside them.
    {
        auto parse = [](std::vector<const char*> a, Config& c) {
            a.insert(a.begin(), "t");
            for (const char* x : {"--lan-ip", "192.168.10.1/24", "--wan-ip", "203.0.113.2/24", "--wan-gw", "203.0.113.1",
                                  "--lan-net", "20=192.168.20.1/24"})
                a.push_back(x);
            return parse_args(static_cast<int>(a.size()), const_cast<char**>(a.data()), c);
        };
        Config off, all, two, part, undone, narrowed;
        CHECK(parse({}, off) && off.portmap.empty());
        CHECK(parse({"--portmap", "on"}, all) && all.portmap.size() == 2 && all.portmap_net(0) && all.portmap_net(1));
        CHECK(all.portmap_ok(IP4(192, 168, 10, 7)) && all.portmap_ok(IP4(192, 168, 20, 7)) && !all.portmap_ok(IP4(192, 168, 30, 7)));
        CHECK(parse({"--portmap", "192.168.10.0/24", "--portmap", "192.168.20.7"}, two) && two.portmap.size() == 2);
        CHECK(two.portmap_ok(IP4(192, 168, 10, 200)) && two.portmap_ok(IP4(192, 168, 20, 7)) && !two.portmap_ok(IP4(192, 168, 20, 8)));
        CHECK(two.portmap_net(0) && two.portmap_net(1));
        CHECK(parse({"--portmap", "192.168.10.77/26"}, part) && part.portmap_net(0) && !part.portmap_net(1));
        CHECK(part.portmap_ok(IP4(192, 168, 10, 65)) && !part.portmap_ok(IP4(192, 168, 10, 5)));
        CHECK(parse({"--portmap", "on", "--portmap", "off"}, undone) && undone.portmap.empty());
        CHECK(parse({"--portmap", "on", "--portmap", "192.168.20.0/24"}, narrowed) && narrowed.portmap.size() == 1 &&
              !narrowed.portmap_net(0) && narrowed.portmap_net(1));
        for (const char* bad : {"192.168.0.0/16", "10.0.0.0/8", "203.0.113.0/24", "192.168.10.0/33", "192.168.10.0/0",
                                "192.168.10.0/", "yes", ""}) {
            Config c;
            CHECK(!parse({"--portmap", bad}, c));
        }
    }
}

// ---- several uplinks, networks on any port -------------------------------------

static const rte_be32_t WAN2_IP = IP4(198, 51, 100, 2), GW2 = IP4(198, 51, 100, 1);

// A configuration from settings, as the router reads them.
static bool conf(Config& c, std::vector<const char*> a) {
    a.insert(a.begin(), "t");
    Config n;
    if (!parse_args(static_cast<int>(a.size()), const_cast<char**>(a.data()), n)) return false;
    c = n;
    return true;
}
// One LAN, two uplinks on a port each: "fibre" has the addresses of the one
// uplink of the other tests, "lte" is the second. Then whatever a test adds.
static std::vector<const char*> dual_args(std::initializer_list<const char*> more = {}) {
    std::vector<const char*> a{"--lan-ip", "192.168.10.1/24", "--max-sessions", "4096",
                               "--uplink", "fibre port=1 ip=203.0.113.2/24 gw=203.0.113.1",
                               "--uplink", "lte port=2 ip=198.51.100.2/24 gw=198.51.100.1"};
    a.insert(a.end(), more);
    return a;
}
static void dual(Config& c) { must(conf(c, dual_args()), "dual"); }
static void dual_move(Config& c) { must(conf(c, dual_args({"--failback", "move"})), "dual_move"); }

static rte_ether_addr esrc(rte_mbuf* m) { return rte_pktmbuf_mtod(m, rte_ether_hdr*)->src_addr; }
// Turns a frame built for the WAN side into one that arrives by uplink u: on
// its port, to the router's MAC address there, with its tag.
static rte_mbuf* by(Harness& h, unsigned u, rte_mbuf* m) {
    const Uplink& up = h.sh.cfg.wan[u];
    m->port = up.dev;
    rte_pktmbuf_mtod(m, rte_ether_hdr*)->dst_addr = h.sh.mac[up.port];
    if (up.tag.vid) { m = tagged(m, up.tag.vid); m->port = up.dev; }
    return m;
}
// The same for a frame built for the LAN side and LAN network i.
static rte_mbuf* on_net(Harness& h, unsigned i, rte_mbuf* m) {
    const Net& n = h.sh.cfg.lan[i];
    m->port = n.dev;
    rte_pktmbuf_mtod(m, rte_ether_hdr*)->dst_addr = h.sh.mac[n.port];
    if (n.tag.vid) { m = tagged(m, n.tag.vid); m->port = n.dev; }
    return m;
}
// The simulated NIC of nic_rx for a frame that arrives by uplink u.
// With `strip` the frame is as a NIC leaves it that removes the tag itself: the VLAN beside the frame.
static unsigned nic_by(Harness& h, unsigned u, rte_mbuf* m, bool strip = false) {
    uint8_t* ip = iph(m);
    uint8_t t[12];
    std::memcpy(t, ip + IPH_SRC, 8);
    bool ports = ip[IPH_PROTO] == IPPROTO_TCP || ip[IPH_PROTO] == IPPROTO_UDP;
    if (ports) std::memcpy(t + 8, l4h(m), 4);
    uint32_t hash = toeplitz(h.sh.steer.key[WAN], 52, t, ports ? 12 : 8);
    m = by(h, u, m);
    if (strip && rte_vlan_strip(m) != 0) CHECK(!"a frame with a tag");
    m->hash.rss = hash;
    m->ol_flags |= RTE_MBUF_F_RX_RSS_HASH;
    unsigned q = h.sh.steer.queue_of(WAN, hash);
    h.in(q, m);
    return q;
}
// Did this sent frame leave by uplink u: on its port, from the router's MAC
// address there to the gateway's, with the public address of that uplink?
static bool left_by(Harness& h, const Out& o, unsigned u) {
    const Uplink& up = h.sh.cfg.wan[u];
    return o.port == up.dev && same_mac(esrc(o.m), h.sh.mac[up.port]) && same_mac(edst(o.m), Harness::gw_mac(u)) &&
           src(o.m) == up.nat_ip && csums_ok(o.m);
}
// A LAN host of 192.168.10.0/24 that the configuration puts on uplink u
// while the uplinks of `alive` are; the harness is told its MAC address
// (the last byte of its address).
static rte_be32_t host_on(Harness& h, unsigned u, uint32_t alive = 3, unsigned from = 30) {
    for (unsigned x = from; x < 255; x++)
        if (h.sh.cfg.pick(IP4(192, 168, 10, x), alive) == static_cast<int>(u)) {
            h.sh.neigh.learn(LAN, IP4(192, 168, 10, x), MAC(static_cast<uint8_t>(x)), h.now, true);
            return IP4(192, 168, 10, x);
        }
    CHECK(false);
    return 0;
}
static uint8_t last(rte_be32_t a) { return static_cast<uint8_t>(rte_be_to_cpu_32(a)); }
static unsigned on_uplink(Harness& h, unsigned u) { unsigned n = 0; for (auto& x : h.w) n += x->nat.mappings_on(u); return n; }

static void test_uplink_config() {
    auto parse = [](std::vector<const char*> a, Config& c) {
        a.insert(a.begin(), "t");
        return parse_args(static_cast<int>(a.size()), const_cast<char**>(a.data()), c);
    };
    {   // Everything an uplink can be given, networks on four ports, forwards and the DMZ host on a named uplink.
        Config c;
        CHECK(parse({"--lan-ip", "192.168.10.1/24", "--lan-port", "2",
                     "--uplink", "fibre port=0 ip=203.0.113.2/24 gw=203.0.113.1 priority=1 weight=3 probe=9.9.9.9 up=100 down=900",
                     "--uplink", "lte port=3 ip=198.51.100.2/24 gw=198.51.100.1 nat=198.51.100.7 vlan=832:6 priority=2",
                     "--uplink", "lte weight=5",  // a second line changes the uplink of that name
                     "--lan-net", "untagged=192.168.20.1/24 port=1", "--lan-net", "30=192.168.30.1/24",
                     "--lan-net", "30=192.168.40.1/24 port=1",
                     "--uplink-rule", "192.168.10.25 lte only", "--uplink-rule", "192.168.20.0/24 fibre",
                     "--failback", "move", "--forward", "tcp:8080:192.168.10.5:80@lte", "--forward", "udp:5000:192.168.10.6",
                     "--dmz-host", "192.168.20.9@lte"}, c));
        CHECK(c.nwan == 2 && c.wan[0].name == "fibre" && c.wan[1].name == "lte" && c.failback_move);
        CHECK(c.wan[0].dev == 0 && c.wan[0].ip == WAN_IP && c.wan[0].gw == GW && c.wan[0].nat_ip == WAN_IP &&
              c.wan[0].priority == 1 && c.wan[0].weight == 3 && c.wan[0].probe == IP4(9, 9, 9, 9) &&
              c.wan[0].shape_bps[WAN] == 100000000 && c.wan[0].shape_bps[LAN] == 900000000);
        CHECK(c.wan[1].dev == 3 && c.wan[1].ip == WAN2_IP && c.wan[1].gw == GW2 && c.wan[1].nat_ip == IP4(198, 51, 100, 7) &&
              c.wan[1].tag.vid == 832 && c.wan[1].tag.prio == 6 && c.wan[1].priority == 2 && c.wan[1].weight == 5 &&
              c.wan[1].probe == 0 && !c.shaped(WAN) == false && c.wan[1].shape_bps[WAN] == 0);
        // The ports: the LAN port, the port of the first uplink, then the others; each on one side.
        CHECK(c.nports == 4 && c.ports[0].id == 2 && c.ports[0].side == LAN && c.ports[1].id == 0 && c.ports[1].side == WAN &&
              c.ports[2].id == 1 && c.ports[2].side == LAN && c.ports[3].id == 3 && c.ports[3].side == WAN);
        CHECK(c.side_of(2) == LAN && c.side_of(1) == LAN && c.side_of(0) == WAN && c.side_of(3) == WAN);
        CHECK(c.nlan == 4 && c.lan[0].port == 0 && c.lan[1].dev == 1 && c.lan[1].port == 2 && c.lan[1].tag.vid == 0 &&
              c.lan[2].dev == 2 && c.lan[2].port == 0 && c.lan[2].tag.vid == 30 && c.lan[3].dev == 1 && c.lan[3].tag.vid == 30 &&
              c.wan[0].port == 1 && c.wan[1].port == 3);
        CHECK(c.up_rules.size() == 2 && c.up_rules[0].src.ip == A && c.up_rules[0].up == 1 && c.up_rules[0].only &&
              c.up_rules[1].src.ip == IP4(192, 168, 20, 0) && c.up_rules[1].src.mask == IP4(255, 255, 255, 0) &&
              c.up_rules[1].up == 0 && !c.up_rules[1].only);
        CHECK(c.snat.fwd.size() == 2 && c.snat.fwd[0].up == 1 && c.snat.fwd[1].up == 0 && c.snat.dmz == IP4(192, 168, 20, 9) &&
              c.snat.dmz_up == 1);
        // The same public port is free on the uplink that has no forward for it.
        CHECK(c.snat.reserved(1, P_TCP, 8080) && !c.snat.reserved(0, P_TCP, 8080) && c.snat.reserved(0, P_UDP, 5000) &&
              !c.snat.reserved(1, P_UDP, 5000));
    }
    {   // The settings of a router with one uplink describe an uplink named "wan"; more can be added to it.
        Config c;
        CHECK(parse({"--lan-ip", "192.168.10.1/24", "--wan-ip", "203.0.113.2/24", "--wan-gw", "203.0.113.1"}, c));
        CHECK(c.nwan == 1 && c.wan[0].name == "wan" && c.wan[0].dev == 1 && c.nports == 2 && c.ports[1].id == 1 &&
              c.ports[1].side == WAN && c.up_rules.empty() && !c.failback_move);
        for (unsigned x = 2; x < 255; x++) CHECK(c.pick(IP4(192, 168, 10, x), 1) == 0 && c.pick(IP4(192, 168, 10, x), 0) == 0);
        Config d;
        CHECK(parse({"--lan-ip", "192.168.10.1/24", "--wan-ip", "203.0.113.2/24", "--wan-gw", "203.0.113.1", "--shape-up", "50",
                     "--uplink", "lte port=2 ip=198.51.100.2/24 gw=198.51.100.1", "--forward", "tcp:80:192.168.10.5@wan",
                     "--forward", "tcp:81:192.168.10.5@lte"}, d));
        CHECK(d.nwan == 2 && d.wan[0].name == "wan" && d.wan[0].shape_bps[WAN] == 50000000 && d.wan[1].name == "lte" &&
              d.wan[1].shape_bps[WAN] == 0 && d.nports == 3 && d.snat.fwd[0].up == 0 && d.snat.fwd[1].up == 1);
        // Two uplinks on one port, each in its VLAN; and two that have the same subnet and gateway on two ports.
        Config e;
        CHECK(parse({"--lan-ip", "192.168.10.1/24", "--uplink", "a port=1 vlan=100 ip=192.168.1.2/24 gw=192.168.1.1",
                     "--uplink", "b port=1 vlan=200 ip=192.168.1.3/24 gw=192.168.1.1",
                     "--uplink", "c port=2 ip=192.168.1.2/24 gw=192.168.1.1"}, e));
        CHECK(e.nwan == 3 && e.nports == 3 && e.wan[1].port == 1 && e.wan[2].port == 2);
        // The NIC is not asked to remove the tags of a port that two uplinks share, whatever the setting.
        e.vlan_strip = Config::STRIP_ON;
        CHECK(!e.nic_strip(0) && !e.nic_strip(1) && !e.nic_strip(2));
        Config e1;
        CHECK(parse({"--lan-ip", "192.168.10.1/24", "--uplink", "a port=1 vlan=100 ip=192.168.1.2/24 gw=192.168.1.1",
                     "--uplink", "c port=2 ip=192.168.2.2/24 gw=192.168.2.1"}, e1) && e1.nic_strip(1) && !e1.nic_strip(2));
    }
    {   // In a file the same settings are lines.
        char path[] = "/tmp/nr-conf-XXXXXX";
        int fd = mkstemp(path);
        const std::string text = "lan-ip 192.168.10.1/24\n"
                                 "uplink fibre port=1 ip=203.0.113.2/24 gw=203.0.113.1   # the good one\n"
                                 "uplink lte   port=2 ip=198.51.100.2/24 gw=198.51.100.1 priority=2\n"
                                 "uplink-rule 192.168.10.64/26 lte only\n"
                                 "failback keep\n"
                                 "lan-net untagged=192.168.20.1/24 port=3\n";
        CHECK(fd >= 0 && write(fd, text.data(), text.size()) == static_cast<ssize_t>(text.size()));
        if (fd >= 0) close(fd);
        Config c;
        CHECK(parse({"--config", path}, c) && c.nwan == 2 && c.wan[1].priority == 2 && c.up_rules.size() == 1 &&
              c.up_rules[0].only && c.up_rules[0].src.ip == IP4(192, 168, 10, 64) && !c.failback_move && c.nlan == 2 &&
              c.lan[1].dev == 3 && c.nports == 4);
        unlink(path);
    }
    // What is refused, each time with the reason.
    const std::vector<std::vector<const char*>> bad = {
        {"--uplink", "fibre port=1 ip=203.0.113.2/24"},                                // no gateway
        {"--uplink", "fibre ip=203.0.113.2/24 gw=203.0.113.1"},                         // no port
        {"--uplink", "fibre port=1 ip=203.0.113.2/24 gw=203.0.114.1"},                  // gateway outside the subnet
        {"--uplink", "fibre port=1 ip=203.0.113.2/24 gw=203.0.113.1 speed=fast"},       // unknown key
        {"--uplink", "fibre port=1 ip=203.0.113.2/24 gw=203.0.113.1 priority=0"},
        {"--uplink", "fibre port=1 ip=203.0.113.2/24 gw=203.0.113.1 priority=256"},
        {"--uplink", "fibre port=1 ip=203.0.113.2/24 gw=203.0.113.1 weight=0"},
        {"--uplink", "fibre port=1 ip=203.0.113.2/24 gw=203.0.113.1 weight=1001"},
        {"--uplink", "fibre port=1 ip=203.0.113.2/24 gw=203.0.113.1 probe=0.0.0.0"},
        {"--uplink", "fibre port=1 ip=203.0.113.2/24 gw=203.0.113.1 probe"},
        {"--uplink", "2nd port=1 ip=203.0.113.2/24 gw=203.0.113.1"},                    // a name starts with a letter
        {"--uplink", "a-name-that-is-too-long port=1 ip=203.0.113.2/24 gw=203.0.113.1"},
        {"--uplink", ""},
        // Two uplinks on the same link.
        {"--uplink", "a port=1 ip=203.0.113.2/24 gw=203.0.113.1", "--uplink", "b port=1 ip=198.51.100.2/24 gw=198.51.100.1"},
        {"--uplink", "a port=1 vlan=7 ip=203.0.113.2/24 gw=203.0.113.1", "--uplink", "b port=1 vlan=7 ip=198.51.100.2/24 gw=198.51.100.1"},
        // A port carries LAN networks or uplinks, never both.
        {"--uplink", "a port=0 vlan=7 ip=203.0.113.2/24 gw=203.0.113.1"},
        {"--uplink", "a port=1 ip=203.0.113.2/24 gw=203.0.113.1", "--lan-net", "20=192.168.20.1/24 port=1"},
        // More uplinks than there is room for.
        {"--uplink", "a port=1 ip=10.1.0.2/24 gw=10.1.0.1", "--uplink", "b port=2 ip=10.2.0.2/24 gw=10.2.0.1",
         "--uplink", "c port=3 ip=10.3.0.2/24 gw=10.3.0.1", "--uplink", "d port=4 ip=10.4.0.2/24 gw=10.4.0.1",
         "--uplink", "e port=5 ip=10.5.0.2/24 gw=10.5.0.1"},
        // Rules, forwards and the DMZ host name an uplink that was defined above them, and LAN hosts.
        {"--uplink-rule", "192.168.10.25 lte", "--uplink", "lte port=1 ip=203.0.113.2/24 gw=203.0.113.1"},
        {"--uplink", "lte port=1 ip=203.0.113.2/24 gw=203.0.113.1", "--uplink-rule", "192.168.10.25 dsl"},
        {"--uplink", "lte port=1 ip=203.0.113.2/24 gw=203.0.113.1", "--uplink-rule", "192.168.10.25"},
        {"--uplink", "lte port=1 ip=203.0.113.2/24 gw=203.0.113.1", "--uplink-rule", "192.168.10.25 lte always"},
        {"--uplink", "lte port=1 ip=203.0.113.2/24 gw=203.0.113.1", "--uplink-rule", "192.168.10.0/33 lte"},
        {"--uplink", "lte port=1 ip=203.0.113.2/24 gw=203.0.113.1", "--uplink-rule", "10.9.0.0/16 lte"},
        {"--uplink", "lte port=1 ip=203.0.113.2/24 gw=203.0.113.1", "--forward", "tcp:80:192.168.10.5@dsl"},
        {"--uplink", "lte port=1 ip=203.0.113.2/24 gw=203.0.113.1", "--dmz-host", "192.168.10.5@dsl"},
        {"--uplink", "lte port=1 ip=203.0.113.2/24 gw=203.0.113.1", "--failback", "sometimes"},
        // A LAN network on the subnet of an uplink; a network line with something else than a port behind it.
        {"--uplink", "lte port=1 ip=192.168.10.2/24 gw=192.168.10.254"},
        {"--uplink", "lte port=1 ip=203.0.113.2/24 gw=203.0.113.1", "--lan-net", "20=192.168.20.1/24 dev=3"},
        // Two untagged LAN networks on one port.
        {"--uplink", "lte port=1 ip=203.0.113.2/24 gw=203.0.113.1", "--lan-net", "untagged=192.168.20.1/24"},
        // IPv6 leaves by one uplink.
        {"--lan-ip6", "fd00:10::1/64", "--uplink", "a port=1 ip=203.0.113.2/24 gw=203.0.113.1 gw6=fe80::1",
         "--uplink", "b port=2 ip=198.51.100.2/24 gw=198.51.100.1 gw6=fe80::2"},
        {"--lan-ip6", "fd00:10::1/64", "--uplink", "a port=1 ip=203.0.113.2/24 gw=203.0.113.1"},
    };
    for (const auto& b : bad) {
        std::vector<const char*> a{"--lan-ip", "192.168.10.1/24"};
        a.insert(a.end(), b.begin(), b.end());
        Config c;
        CHECK(!parse(a, c));
    }

    // Which uplink a host gets. Equal uplinks share the hosts; each host always has the same one.
    auto count = [](const Config& c, uint32_t alive, unsigned n[MAX_WAN], int* none = nullptr) {
        for (unsigned u = 0; u < MAX_WAN; u++) n[u] = 0;
        for (unsigned x = 0; x < 1024; x++) {
            int u = c.pick(IP4(192, 168, 8 + x / 256, x % 256), alive);
            CHECK(u == c.pick(IP4(192, 168, 8 + x / 256, x % 256), alive));
            if (u >= 0) n[u]++;
            else if (none) ++*none;
        }
    };
    unsigned n[MAX_WAN];
    {
        Config c;
        CHECK(conf(c, {"--lan-ip", "192.168.8.1/22", "--uplink", "a port=1 ip=10.1.0.2/24 gw=10.1.0.1",
                       "--uplink", "b port=2 ip=10.2.0.2/24 gw=10.2.0.1", "--uplink", "c port=3 ip=10.3.0.2/24 gw=10.3.0.1"}));
        count(c, 7, n);
        CHECK(n[0] + n[1] + n[2] == 1024 && n[0] > 260 && n[1] > 260 && n[2] > 260);
        // An uplink dies: its hosts are shared out between the others, and nobody else moves.
        unsigned moved = 0;
        for (unsigned x = 0; x < 1024; x++) {
            rte_be32_t ip = IP4(192, 168, 8 + x / 256, x % 256);
            int before = c.pick(ip, 7), after = c.pick(ip, 5);
            CHECK(after == 0 || after == 2);
            if (before != 1) CHECK(after == before);
            else moved++;
        }
        CHECK(moved == n[1]);
        count(c, 5, n);
        CHECK(n[1] == 0 && n[0] > 420 && n[2] > 420);
        count(c, 4, n);
        CHECK(n[2] == 1024);
        // With no uplink alive the choice is the one of a router whose uplinks all are: nothing is cut off by the verdict.
        for (unsigned x = 0; x < 1024; x++)
            CHECK(c.pick(IP4(192, 168, 8 + x / 256, x % 256), 0) == c.pick(IP4(192, 168, 8 + x / 256, x % 256), 7));
    }
    {   // Weights: three quarters of the hosts on the uplink that weighs three times the other.
        Config c;
        CHECK(conf(c, {"--lan-ip", "192.168.8.1/22", "--uplink", "a port=1 ip=10.1.0.2/24 gw=10.1.0.1 weight=3",
                       "--uplink", "b port=2 ip=10.2.0.2/24 gw=10.2.0.1"}));
        count(c, 3, n);
        CHECK(n[0] + n[1] == 1024 && n[0] > 700 && n[0] < 840);
    }
    {   // Priorities: the uplinks of the best priority that are alive carry everything, by their weights.
        Config c;
        CHECK(conf(c, {"--lan-ip", "192.168.8.1/22", "--uplink", "a port=1 ip=10.1.0.2/24 gw=10.1.0.1 priority=1",
                       "--uplink", "b port=2 ip=10.2.0.2/24 gw=10.2.0.1 priority=1", "--uplink", "c port=3 ip=10.3.0.2/24 gw=10.3.0.1 priority=2",
                       "--uplink", "d port=4 ip=10.4.0.2/24 gw=10.4.0.1 priority=3"}));
        count(c, 15, n);
        CHECK(n[0] > 420 && n[1] > 420 && n[2] == 0 && n[3] == 0);
        count(c, 14, n);
        CHECK(n[1] == 1024);
        count(c, 12, n);
        CHECK(n[2] == 1024);
        count(c, 8, n);
        CHECK(n[3] == 1024);
        count(c, 9, n);  // the backup of last resort and one of the best: the best
        CHECK(n[0] == 1024);
    }
    {   // Rules come first. A host tied to an uplink follows the others when that uplink is dead, unless the rule says "only".
        Config c;
        CHECK(conf(c, {"--lan-ip", "192.168.8.1/22", "--uplink", "a port=1 ip=10.1.0.2/24 gw=10.1.0.1",
                       "--uplink", "b port=2 ip=10.2.0.2/24 gw=10.2.0.1 priority=2",
                       "--uplink-rule", "192.168.9.7 a only", "--uplink-rule", "192.168.9.0/24 b", "--uplink-rule", "192.168.10.0/24 b only"}));
        int none = 0;
        count(c, 3, n, &none);
        CHECK(n[1] == 255 + 256 && n[0] == 1024 - 255 - 256 && none == 0 && c.pick(IP4(192, 168, 9, 7), 3) == 0 &&
              c.pick(IP4(192, 168, 9, 8), 3) == 1 && c.pick(IP4(192, 168, 10, 8), 3) == 1 && c.pick(IP4(192, 168, 8, 8), 3) == 0);
        count(c, 1, n, &none);  // b is dead: 192.168.9.0/24 goes with the others, 192.168.10.0/24 has no uplink
        CHECK(n[0] == 1024 - 256 && n[1] == 0 && none == 256 && c.pick(IP4(192, 168, 10, 8), 1) == NO_UPLINK);
        none = 0;
        count(c, 2, n, &none);  // a is dead: only its one tied host is cut off
        CHECK(n[1] == 1023 && none == 1 && c.pick(IP4(192, 168, 9, 7), 2) == NO_UPLINK);
        none = 0;
        count(c, 0, n, &none);  // nothing alive: as with everything alive, rules included
        CHECK(none == 0 && n[1] == 255 + 256 && n[0] == 1024 - 255 - 256 && c.pick(IP4(192, 168, 9, 7), 0) == 0);
    }
}

static rte_arp_hdr* arph(rte_mbuf* m) { return reinterpret_cast<rte_arp_hdr*>(rte_pktmbuf_mtod(m, rte_ether_hdr*) + 1); }
// The gateway of uplink u answers the router's ARP request.
static rte_mbuf* gw_arp(Harness& h, unsigned u) {
    const Uplink& up = h.sh.cfg.wan[u];
    rte_mbuf* m = mk_arp(up.gw, up.ip, static_cast<uint8_t>(0x99 - u));
    arph(m)->arp_opcode = RTE_BE16(RTE_ARP_OP_REPLY);
    arph(m)->arp_data.arp_tha = h.sh.mac[up.port];
    return by(h, u, m);
}
// The answer to the router's echo request number `seq` on uplink u (not yet on a port).
static rte_mbuf* probe_reply(Harness& h, unsigned u, uint16_t seq) {
    const Uplink& up = h.sh.cfg.wan[u];
    rte_mbuf* m = mk_echo(h, WAN, static_cast<uint8_t>(0x99 - u), up.probe, up.ip, 0, PROBE_ID);
    put<uint16_t>(l4h(m) + 6, rte_cpu_to_be_16(seq));
    put<uint64_t>(l4h(m) + 16, h.sh.probe_want[u].load());  // what the request carried, as a true answer brings it back
    put<uint16_t>(l4h(m) + ICMP_CSUM, 0);
    put<uint16_t>(l4h(m) + ICMP_CSUM, static_cast<uint16_t>(~rte_raw_cksum(l4h(m), 40)));
    return m;
}
// The simulated NIC for a frame of LAN network i.
static unsigned nic_on_net(Harness& h, unsigned i, rte_mbuf* m) {
    uint8_t t[12];
    std::memcpy(t, iph(m) + IPH_SRC, 8);
    std::memcpy(t + 8, l4h(m), 4);
    uint32_t hash = toeplitz(h.sh.steer.key[LAN], 52, t, 12);
    m = on_net(h, i, m);
    m->hash.rss = hash;
    m->ol_flags |= RTE_MBUF_F_RX_RSS_HASH;
    unsigned q = h.sh.steer.queue_of(LAN, hash);
    h.in(q, m);
    return q;
}

static void test_dual_wan() {
    {   // Two uplinks, four workers and the simulated NIC: every packet of both
        // directions arrives on the worker that owns it, whichever uplink it uses.
        Harness h(4, false, 1024, 65535, true, dual);
        const Config& c = h.sh.cfg;
        CHECK(c.nwan == 2 && c.nports == 3);
        unsigned hosts[2] = {}, used[4] = {};
        for (unsigned x = 20; x < 80; x++) {
            const rte_be32_t ip = IP4(192, 168, 10, x);
            // (A and B are neighbours of every harness, under their own hardware addresses.)
            const uint8_t mac = ip == A ? 0x25 : ip == B ? 0x26 : static_cast<uint8_t>(x);
            h.sh.neigh.learn(LAN, ip, MAC(mac), h.now, true);
            const unsigned u = static_cast<unsigned>(c.pick(ip, 3));
            hosts[u]++;
            for (uint16_t sp = 40000; sp < 40004; sp++) {
                const bool tcp = sp & 1;
                uint16_t pp = 0;
                for (rte_be32_t r : {R1, R2}) {
                    unsigned q = nic_rx(h, LAN, tcp ? mk_tcp(h, LAN, mac, ip, sp, r, 443, TCP_SYN) : mk_udp(h, LAN, mac, ip, sp, r, 443));
                    CHECK(h.out.size() == 1);
                    if (h.out.size() != 1) return;
                    // All the flows of a host leave by its uplink, from one public port per inside port.
                    CHECK(left_by(h, h.out[0], u) && dst(h.out[0].m) == r);
                    if (!pp) pp = sport(h.out[0].m);
                    CHECK(sport(h.out[0].m) == pp && h.sh.steer.pub[u][pp] == q);
                    used[q]++;
                    h.clear();
                    // The answer comes by that uplink, to its address, and the NIC gives it to the same worker.
                    rte_mbuf* in = tcp ? mk_tcp(h, WAN, 0x99, r, 443, c.wan[u].nat_ip, pp, TCP_SYN | TCP_ACK)
                                       : mk_udp(h, WAN, 0x99, r, 443, c.wan[u].nat_ip, pp);
                    CHECK(nic_by(h, u, in) == q);
                    CHECK(h.out.size() == 1 && h.out[0].port == c.lan[0].dev && dst(h.out[0].m) == ip && dport(h.out[0].m) == sp &&
                          same_mac(edst(h.out[0].m), MAC(mac)) && csums_ok(h.out[0].m));
                    h.clear();
                }
                // The same answer by the other uplink is for an address the router does not have there.
                const uint64_t nfu = h.total().not_for_us;
                nic_by(h, 1 - u, mk_udp(h, WAN, 0x99, R1, 443, c.wan[u].nat_ip, pp));
                CHECK(h.out.empty() && h.total().not_for_us == nfu + 1);
            }
        }
        CHECK(h.total().handoff == 0 && mismatches(h) == 0 && h.total().failover == 0 && h.total().no_uplink == 0);
        CHECK(hosts[0] >= 15 && hosts[1] >= 15);
        for (unsigned q = 0; q < 4; q++) CHECK(used[q] > 50);  // 480 flows over 4 workers
        CHECK(on_uplink(h, 0) == hosts[0] * 4 && on_uplink(h, 1) == hosts[1] * 4 && h.mappings() == 240);
        // ICMP: the echo leaves by the uplink of the host, and its answer by that uplink finds the host.
        for (unsigned u : {0u, 1u}) {
            const rte_be32_t H = host_on(h, u);
            nic_rx(h, LAN, mk_echo(h, LAN, last(H), H, R1, 8, 77));
            CHECK(h.out.size() == 1 && left_by(h, h.out[0], u));
            if (h.out.size() != 1) return;
            const uint16_t id = rte_be_to_cpu_16(ld16(l4h(h.out[0].m) + ICMP_ID));
            h.clear();
            nic_by(h, u, mk_echo(h, WAN, 0x99, R1, c.wan[u].nat_ip, 0, id));
            CHECK(h.out.size() == 1 && dst(h.out[0].m) == H && ld16(l4h(h.out[0].m) + ICMP_ID) == RTE_BE16(77) && csums_ok(h.out[0].m));
            h.clear();
            // An ICMP error about a packet that left by this uplink comes back to the host too.
            nic_rx(h, LAN, mk_udp(h, LAN, last(H), H, 5000, R2, 53));
            CHECK(h.out.size() == 1 && left_by(h, h.out[0], u));
            if (h.out.size() != 1) return;
            rte_mbuf* q = h.out[0].m;
            h.out.clear();
            nic_by(h, u, mk_err(h, WAN, 0x99, IP4(62, 1, 1, 1), c.wan[u].nat_ip, q));
            CHECK(h.out.size() == 1 && dst(h.out[0].m) == H && iph(h.out[0].m)[IPH_PROTO] == IPPROTO_ICMP && csums_ok(h.out[0].m) &&
                  ld32(l4h(h.out[0].m) + 8 + IPH_SRC) == H);
            h.clear();
        }
        CHECK(mismatches(h) == 0);
    }

    // An uplink dies and comes back. Its hosts move to the other one with new
    // mappings, on the same worker; what the dead uplink still delivers for
    // the old ones is dropped. Then, by --failback: the mappings stay (keep)
    // or move back at their next packet (move).
    for (bool move : {false, true}) {
        Harness h(2, false, 1024, 65535, true, move ? dual_move : dual);
        const rte_be32_t X = host_on(h, 0), Y = host_on(h, 1);
        auto send = [&h](rte_be32_t host, uint16_t sp) { return nic_rx(h, LAN, mk_udp(h, LAN, last(host), host, sp, R1, 53)); };
        const unsigned q = send(X, 5000);
        CHECK(h.out.size() == 1 && left_by(h, h.out[0], 0));
        if (h.out.size() != 1) return;
        const uint16_t pp0 = sport(h.out[0].m);
        h.clear();
        send(Y, 5000);
        CHECK(h.out.size() == 1 && left_by(h, h.out[0], 1));
        if (h.out.size() != 1) return;
        const uint16_t ppy = sport(h.out[0].m);
        h.clear();
        CHECK(on_uplink(h, 0) == 1 && on_uplink(h, 1) == 1 && h.sessions() == 2);

        h.sh.up_mask.store(2);  // fibre is dead
        CHECK(send(X, 5000) == q && h.out.size() == 1 && left_by(h, h.out[0], 1));
        if (h.out.size() != 1) return;
        const uint16_t pp1 = sport(h.out[0].m);
        CHECK(h.sh.steer.pub[1][pp1] == q && h.total().failover == 1 && h.w[q]->nat.st.map_moved == 1);
        h.clear();
        // The old mapping keeps its port until its sessions are gone, but it is nobody's any more.
        CHECK(on_uplink(h, 0) == 1 && on_uplink(h, 1) == 2 && h.sessions() == 3 && h.mappings() == 3);
        CHECK(nic_by(h, 1, mk_udp(h, WAN, 0x98, R1, 53, WAN2_IP, pp1)) == q);
        CHECK(h.out.size() == 1 && dst(h.out[0].m) == X && dport(h.out[0].m) == 5000);
        h.clear();
        const uint64_t lost = h.total().no_mapping + h.total().filtered;
        nic_by(h, 0, mk_udp(h, WAN, 0x99, R1, 53, WAN_IP, pp0));
        CHECK(h.out.empty() && h.total().no_mapping + h.total().filtered == lost + 1);
        // Nobody else moved, and X moved once: its next packets and its new flows use lte without more ado.
        send(Y, 5000);
        CHECK(h.out.size() == 1 && left_by(h, h.out[0], 1) && sport(h.out[0].m) == ppy);
        h.clear();
        send(X, 5000);
        CHECK(h.out.size() == 1 && left_by(h, h.out[0], 1) && sport(h.out[0].m) == pp1);
        h.clear();
        send(X, 5001);
        CHECK(h.out.size() == 1 && left_by(h, h.out[0], 1) && sport(h.out[0].m) != pp1 && h.total().failover == 1);
        h.clear();
        // The expiry scan takes the sessions of the abandoned mapping, and its port goes back to the pool.
        const size_t free0 = h.w[q]->nat.free_ports(P_UDP, 0);
        for (auto& x : h.w) x->nat.expire(h.now, true);
        CHECK(on_uplink(h, 0) == 0 && on_uplink(h, 1) == 3 && h.sessions() == 3 && h.mappings() == 3 &&
              h.w[q]->nat.free_ports(P_UDP, 0) == free0 + 1);

        h.sh.up_mask.store(3);  // fibre is back
        send(X, 5000);
        CHECK(h.out.size() == 1);
        if (h.out.size() != 1) return;
        if (!move) {
            // keep: what exists stays where it is; what is new goes where the host belongs.
            CHECK(left_by(h, h.out[0], 1) && sport(h.out[0].m) == pp1 && h.total().failover == 1);
            h.clear();
            send(X, 5002);
            CHECK(h.out.size() == 1 && left_by(h, h.out[0], 0));
        } else {
            // move: the mapping goes back with the next packet of its endpoint; the other one of X when it is used.
            CHECK(left_by(h, h.out[0], 0) && h.sh.steer.pub[0][sport(h.out[0].m)] == q && h.total().failover == 2);
            CHECK(on_uplink(h, 0) == 1 && on_uplink(h, 1) == 3);  // the one of X:5001, Y's, and the one just left (it has a session)
            h.clear();
            send(X, 5001);
            CHECK(h.out.size() == 1 && left_by(h, h.out[0], 0) && h.total().failover == 3);
            h.clear();
            send(Y, 5000);  // Y is where it belongs: nothing to move
            CHECK(h.out.size() == 1 && left_by(h, h.out[0], 1) && sport(h.out[0].m) == ppy && h.total().failover == 3);
        }
        h.clear();
        // With no uplink alive nothing moves and nothing is cut off.
        const uint64_t moves = h.total().failover;
        h.sh.up_mask.store(0);
        send(X, 5000);
        CHECK(h.out.size() == 1 && left_by(h, h.out[0], move ? 0 : 1));
        h.clear();
        send(Y, 5000);
        CHECK(h.out.size() == 1 && left_by(h, h.out[0], 1) && sport(h.out[0].m) == ppy);
        h.clear();
        const rte_be32_t N = host_on(h, 0, 3, 200);  // a host that has no mapping yet
        send(N, 5000);
        CHECK(h.out.size() == 1 && left_by(h, h.out[0], 0));
        CHECK(h.total().failover == moves && h.total().no_uplink == 0 && h.total().handoff == 0 && mismatches(h) == 0);
    }

    {   // A backup uplink (priority 2) and rules: A is tied to lte and to nothing else, B to lte while it is alive.
        Harness h(1, false, 1024, 65535, true, [](Config& c) {
            must(conf(c, dual_args({"--uplink", "lte priority=2", "--uplink-rule", "192.168.10.25 lte only",
                                    "--uplink-rule", "192.168.10.26 lte"})), "rules");
        });
        const rte_be32_t C = IP4(192, 168, 10, 40), D = IP4(192, 168, 10, 41);
        h.sh.neigh.learn(LAN, C, MAC(40), h.now, true);
        h.sh.neigh.learn(LAN, D, MAC(41), h.now, true);
        auto send = [&h](rte_be32_t host) { h.in(0, mk_udp(h, LAN, last(host), host, 5000, R1, 53)); };
        auto went = [&h](unsigned u) {
            bool ok = h.out.size() == 1 && left_by(h, h.out[0], u);
            h.clear();
            return ok;
        };
        send(A);
        CHECK(h.out.size() == 1 && left_by(h, h.out[0], 1));
        if (h.out.size() != 1) return;
        const uint16_t ppa = sport(h.out[0].m);
        h.clear();
        send(B); CHECK(went(1));
        send(C); CHECK(went(0));  // everybody else is on the uplink of the best priority
        send(D); CHECK(went(0));
        h.sh.up_mask.store(1);    // lte is dead: B follows the others, A has nowhere to go
        send(A);
        CHECK(h.out.empty() && h.total().no_uplink == 1 && h.total().failover == 0);
        send(B); CHECK(went(0) && h.total().failover == 1);
        send(C); CHECK(went(0));
        h.sh.up_mask.store(3);    // lte is back: A goes on with the mapping it had; B stays where it is (failback keep)
        send(A);
        CHECK(h.out.size() == 1 && left_by(h, h.out[0], 1) && sport(h.out[0].m) == ppa);
        h.clear();
        send(B); CHECK(went(0));
        h.sh.up_mask.store(2);    // fibre is dead: the backup takes everybody
        send(C); CHECK(went(1));
        send(B); CHECK(went(1));
        send(A); CHECK(went(1));
        CHECK(h.total().failover == 3 && h.total().no_uplink == 1);
        h.sh.up_mask.store(3);    // fibre is back: D never sent meanwhile and is where it was, C stays on the backup
        send(D); CHECK(went(0));
        send(C); CHECK(went(1));
        CHECK(h.total().failover == 3);
    }

    {   // Forwards belong to one uplink: the one named, or the first.
        Harness h(2, false, 1024, 65535, true, [](Config& c) {
            must(conf(c, dual_args({"--forward", "tcp:8080:192.168.10.25:80@lte", "--forward", "udp:5000:192.168.10.26:5000"})), "forwards");
        });
        const Config& c = h.sh.cfg;
        const uint16_t LANP = c.lan[0].dev;
        nic_by(h, 1, mk_tcp(h, WAN, 0x98, R1, 4000, WAN2_IP, 8080, TCP_SYN));
        CHECK(h.out.size() == 1 && h.out[0].port == LANP && dst(h.out[0].m) == A && dport(h.out[0].m) == 80 && src(h.out[0].m) == R1);
        h.clear();
        // On the other uplink that port is an ordinary one, and nothing has it.
        nic_by(h, 0, mk_tcp(h, WAN, 0x99, R1, 4000, WAN_IP, 8080, TCP_SYN));
        CHECK(h.out.empty());
        // A answers from the forwarded port by lte, wherever its other traffic goes, also while lte is taken for dead.
        for (uint32_t alive : {3u, 1u}) {
            h.sh.up_mask.store(alive);
            nic_rx(h, LAN, mk_tcp(h, LAN, 0x25, A, 80, R1, 4000, TCP_SYN | TCP_ACK));
            CHECK(h.out.size() == 1 && left_by(h, h.out[0], 1) && sport(h.out[0].m) == 8080);
            h.clear();
        }
        h.sh.up_mask.store(3);
        nic_by(h, 0, mk_udp(h, WAN, 0x99, R1, 4000, WAN_IP, 5000));
        CHECK(h.out.size() == 1 && h.out[0].port == LANP && dst(h.out[0].m) == B && dport(h.out[0].m) == 5000);
        h.clear();
        nic_by(h, 1, mk_udp(h, WAN, 0x98, R1, 4000, WAN2_IP, 5000));
        CHECK(h.out.empty());
        nic_rx(h, LAN, mk_udp(h, LAN, 0x26, B, 5000, R1, 4000));
        CHECK(h.out.size() == 1 && left_by(h, h.out[0], 0) && sport(h.out[0].m) == 5000);
        h.clear();
        CHECK(h.total().handoff == 0 && mismatches(h) == 0 && h.mappings() == 0);
        // Hairpin: a LAN host reaches the forward by the public address of lte,
        // whichever uplink it uses itself, and is seen with its own public address.
        for (unsigned u : {0u, 1u}) {
            const rte_be32_t H = host_on(h, u);
            nic_rx(h, LAN, mk_tcp(h, LAN, last(H), H, 41000, WAN2_IP, 8080, TCP_SYN));
            CHECK(h.out.size() == 1);
            if (h.out.size() != 1) return;
            rte_mbuf* o = h.out[0].m;
            const uint16_t pb = sport(o);
            CHECK(h.out[0].port == LANP && dst(o) == A && dport(o) == 80 && src(o) == c.wan[u].nat_ip && csums_ok(o) &&
                  same_mac(edst(o), MAC(0x25)));
            h.clear();
            nic_rx(h, LAN, mk_tcp(h, LAN, 0x25, A, 80, c.wan[u].nat_ip, pb, TCP_SYN | TCP_ACK));
            CHECK(h.out.size() == 1);
            if (h.out.size() != 1) return;
            o = h.out[0].m;
            CHECK(h.out[0].port == LANP && dst(o) == H && dport(o) == 41000 && src(o) == WAN2_IP && sport(o) == 8080 && csums_ok(o));
            h.clear();
        }
        CHECK(h.total().hairpin == 4 && mismatches(h) == 0);
    }
    {   // The DMZ host gets what arrives by its uplink, and leaves by it with its own ports.
        Harness h(1, false, 1024, 65535, true, [](Config& c) {
            must(conf(c, dual_args({"--dmz-host", "192.168.10.26@lte"})), "dmz");
        });
        h.in(0, by(h, 1, mk_udp(h, WAN, 0x98, R1, 4000, WAN2_IP, 7777)));
        CHECK(h.out.size() == 1 && h.out[0].port == 0 && dst(h.out[0].m) == B && dport(h.out[0].m) == 7777);
        h.clear();
        h.in(0, by(h, 0, mk_udp(h, WAN, 0x99, R1, 4000, WAN_IP, 7777)));
        CHECK(h.out.empty());
        h.in(0, mk_udp(h, LAN, 0x26, B, 7777, R1, 4000));
        CHECK(h.out.size() == 1 && left_by(h, h.out[0], 1) && sport(h.out[0].m) == 7777);
    }

    {   // Two access boxes with the same factory settings: the same subnet and
        // the same gateway address on both uplinks. The link tells them apart.
        Harness h(1, false, 1024, 65535, true, [](Config& c) {
            must(conf(c, {"--lan-ip", "192.168.10.1/24", "--max-sessions", "4096", "--uplink", "a port=1 ip=192.168.1.2/24 gw=192.168.1.1",
                          "--uplink", "b port=2 ip=192.168.1.3/24 gw=192.168.1.1"}), "twins");
        });
        const rte_be32_t G = IP4(192, 168, 1, 1), IPA = IP4(192, 168, 1, 2), IPB = IP4(192, 168, 1, 3);
        const rte_be32_t X = host_on(h, 0), Y = host_on(h, 1);
        h.in(0, mk_udp(h, LAN, last(X), X, 5000, R1, 53));
        CHECK(h.out.size() == 1 && left_by(h, h.out[0], 0) && h.out[0].port == 1 && src(h.out[0].m) == IPA && same_mac(edst(h.out[0].m), MAC(0x99)));
        h.clear();
        h.in(0, mk_udp(h, LAN, last(Y), Y, 5000, R1, 53));
        CHECK(h.out.size() == 1 && left_by(h, h.out[0], 1) && h.out[0].port == 2 && src(h.out[0].m) == IPB && same_mac(edst(h.out[0].m), MAC(0x98)));
        h.clear();
        // The box behind b is replaced: its ARP request teaches b, and b alone, the new MAC address.
        // Not at once: the old box is asked first, by b, and the new one is believed when it
        // asks again a second later and the old one has said nothing.
        h.now += 10;  // (the old box last spoke before, not in this very millisecond)
        h.in(0, by(h, 1, mk_arp(G, IPB, 0x55)));
        CHECK(h.out.size() == 2 && h.out[0].port == 2 && same_mac(edst(h.out[0].m), MAC(0x98)) &&
              arph(h.out[0].m)->arp_opcode == RTE_BE16(RTE_ARP_OP_REQUEST) && ld32(&arph(h.out[0].m)->arp_data.arp_tip) == G);
        CHECK(h.out.size() == 2 && h.out[1].port == 2 && etype(h.out[1].m) == RTE_ETHER_TYPE_ARP &&
              arph(h.out[1].m)->arp_opcode == RTE_BE16(RTE_ARP_OP_REPLY) && same_mac(arph(h.out[1].m)->arp_data.arp_sha, h.sh.mac[2]));
        h.clear();
        h.in(0, mk_udp(h, LAN, last(Y), Y, 5000, R1, 53));
        CHECK(h.out.size() == 1 && h.out[0].port == 2 && same_mac(edst(h.out[0].m), MAC(0x98)));
        h.clear();
        h.now += 1000;  // (not advance(): that would be the old box answering)
        h.in(0, by(h, 1, mk_arp(G, IPB, 0x55)));
        CHECK(h.out.size() == 1 && arph(h.out[0].m)->arp_opcode == RTE_BE16(RTE_ARP_OP_REPLY) && h.total().neigh_claim == 1);
        h.clear();
        h.in(0, mk_udp(h, LAN, last(Y), Y, 5000, R1, 53));
        CHECK(h.out.size() == 1 && h.out[0].port == 2 && same_mac(edst(h.out[0].m), MAC(0x55)));
        h.clear();
        h.in(0, mk_udp(h, LAN, last(X), X, 5000, R1, 53));
        CHECK(h.out.size() == 1 && h.out[0].port == 1 && same_mac(edst(h.out[0].m), MAC(0x99)));
        h.clear();
        // The address the router has on one uplink is not answered for on the other.
        h.in(0, by(h, 0, mk_arp(IP4(192, 168, 1, 77), IPB, 0x77)));
        CHECK(h.out.empty());
        h.in(0, by(h, 0, mk_arp(IP4(192, 168, 1, 77), IPA, 0x77)));
        CHECK(h.out.size() == 1 && h.out[0].port == 1 && same_mac(arph(h.out[0].m)->arp_data.arp_sha, h.sh.mac[1]));
        h.clear();
        // A destination inside that subnet is a neighbour on the uplink of the host that asks.
        h.in(0, mk_udp(h, LAN, last(Y), Y, 5001, IP4(192, 168, 1, 50), 53));
        CHECK(h.out.size() == 1 && h.out[0].port == 2 && etype(h.out[0].m) == RTE_ETHER_TYPE_ARP &&
              ld32(&arph(h.out[0].m)->arp_data.arp_tip) == IP4(192, 168, 1, 50) && ld32(&arph(h.out[0].m)->arp_data.arp_sip) == IPB);
        h.clear();
        h.in(0, by(h, 1, [&] {  // .50 answers on b: the held packet leaves there
            rte_mbuf* m = mk_arp(IP4(192, 168, 1, 50), IPB, 0x50);
            arph(m)->arp_opcode = RTE_BE16(RTE_ARP_OP_REPLY);
            return m;
        }()));
        CHECK(h.out.size() == 1 && h.out[0].port == 2 && same_mac(edst(h.out[0].m), MAC(0x50)) && src(h.out[0].m) == IPB &&
              dst(h.out[0].m) == IP4(192, 168, 1, 50));
    }

    {   // Two uplinks on one port, each in its VLAN.
        Harness h(4, false, 1024, 65535, true, [](Config& c) {
            must(conf(c, {"--lan-ip", "192.168.10.1/24", "--max-sessions", "4096", "--uplink", "a port=1 vlan=100 ip=203.0.113.2/24 gw=203.0.113.1",
                          "--uplink", "b port=1 vlan=200 ip=198.51.100.2/24 gw=198.51.100.1"}), "vlans");
        });
        const Config& c = h.sh.cfg;
        CHECK(c.nports == 2 && c.wan[1].port == 1);
        for (unsigned u : {0u, 1u}) {
            const uint16_t vid = u ? 200 : 100;
            const rte_be32_t H = host_on(h, u);
            const unsigned q = nic_rx(h, LAN, mk_udp(h, LAN, last(H), H, 5000, R1, 53));
            CHECK(h.out.size() == 1);
            if (h.out.size() != 1) return;
            CHECK(h.out[0].port == 1 && take_tag(h.out[0].m, vid) && left_by(h, h.out[0], u));
            const uint16_t pp = sport(h.out[0].m);
            CHECK(h.sh.steer.pub[u][pp] == q);
            h.clear();
            CHECK(nic_by(h, u, mk_udp(h, WAN, 0x99, R1, 53, c.wan[u].nat_ip, pp)) == q);
            CHECK(h.out.size() == 1 && h.out[0].port == 0 && dst(h.out[0].m) == H && dport(h.out[0].m) == 5000);
            h.clear();
            // The same from a NIC that removes the tag itself and reports the VLAN beside the frame. (The router
            // does not ask for that on a port several uplinks share, Config::nic_strip; a driver may do it unasked.)
            CHECK(nic_by(h, u, mk_udp(h, WAN, 0x99, R1, 53, c.wan[u].nat_ip, pp), true) == q);
            CHECK(h.out.size() == 1 && h.out[0].port == 0 && dst(h.out[0].m) == H && dport(h.out[0].m) == 5000);
            h.clear();
            const uint64_t nfu0 = h.total().not_for_us;
            nic_by(h, 1 - u, mk_udp(h, WAN, 0x99, R1, 53, c.wan[u].nat_ip, pp), true);
            CHECK(h.out.empty() && h.total().not_for_us == nfu0 + 1);
            // In the VLAN of the other uplink the address is not the router's; in a VLAN nobody has, the frame is nobody's.
            const uint64_t nfu = h.total().not_for_us, wv = h.total().wrong_vlan;
            nic_by(h, 1 - u, mk_udp(h, WAN, 0x99, R1, 53, c.wan[u].nat_ip, pp));
            rte_mbuf* m = tagged(mk_udp(h, WAN, 0x99, R1, 53, c.wan[u].nat_ip, pp), 300);
            m->port = 1;
            h.in(0, m);
            m = mk_udp(h, WAN, 0x99, R1, 53, c.wan[u].nat_ip, pp);  // and without a tag
            h.in(0, m);
            CHECK(h.out.empty() && h.total().not_for_us == nfu + 1 && h.total().wrong_vlan == wv + 2);
        }
        CHECK(h.total().handoff == 0 && mismatches(h) == 0);
    }

    {   // The watch on the uplinks: worker 0 asks every second, whoever receives the answers.
        Harness h(2, false, 1024, 65535, true, [](Config& c) {
            must(conf(c, dual_args({"--uplink", "fibre probe=9.9.9.9", "--uplink", "lte probe=9.9.9.10"})), "watch");
        });
        const Config& c = h.sh.cfg;
        // no answer; the answer; the answer to an older question; the answer by the other uplink;
        // the answer, and after it one that someone outside made up under the probe address
        enum Echo { NONE, GOOD, STALE, OTHER, FORGED };
        struct Ans { bool arp; Echo echo; };
        const Ans YES{true, GOOD}, NO{false, NONE};
        uint16_t seq[2] = {};
        bool asked_arp[2] = {}, asked_echo[2] = {};
        // One round: worker 0 judges the answers of the round before and asks
        // again, the test answers as it is told, and a second passes.
        unsigned rounds = 0;
        auto round = [&](Ans a0, Ans a1) {
            const Ans ans[2] = {a0, a1};
            rounds++;
            h.w[1]->tick(h.now);
            h.pump();
            CHECK(h.out.empty());  // only worker 0 watches
            h.w[0]->tick(h.now);
            h.pump();
            for (unsigned u = 0; u < 2; u++) asked_arp[u] = asked_echo[u] = false;
            for (Out& o : h.out) {
                const unsigned u = o.port == c.wan[0].dev ? 0 : 1;
                CHECK(o.port == c.wan[u].dev && same_mac(esrc(o.m), h.sh.mac[c.wan[u].port]));
                if (etype(o.m) == RTE_ETHER_TYPE_ARP) {
                    CHECK(arph(o.m)->arp_opcode == RTE_BE16(RTE_ARP_OP_REQUEST) && ld32(&arph(o.m)->arp_data.arp_tip) == c.wan[u].gw &&
                          ld32(&arph(o.m)->arp_data.arp_sip) == c.wan[u].ip);
                    asked_arp[u] = true;
                } else {
                    CHECK(etype(o.m) == RTE_ETHER_TYPE_IPV4 && iph(o.m)[IPH_PROTO] == IPPROTO_ICMP && src(o.m) == c.wan[u].ip &&
                          dst(o.m) == c.wan[u].probe && l4h(o.m)[ICMP_TYPE] == 8 && ld16(l4h(o.m) + ICMP_ID) == RTE_BE16(PROBE_ID) &&
                          same_mac(edst(o.m), Harness::gw_mac(u)) && csums_ok(o.m));
                    seq[u] = rte_be_to_cpu_16(ld16(l4h(o.m) + 6));
                    asked_echo[u] = true;
                }
            }
            h.clear();
            for (unsigned u = 0; u < 2; u++) {
                if (ans[u].arp) h.in(1, gw_arp(h, u));
                if (ans[u].echo == GOOD || ans[u].echo == FORGED) h.in(1, by(h, u, probe_reply(h, u, seq[u])));
                if (ans[u].echo == FORGED) {  // everything of a true answer but the number of the request, which never left the router's link
                    rte_mbuf* f = probe_reply(h, u, static_cast<uint16_t>(seq[u] + 7));
                    put<uint64_t>(l4h(f) + 16, 0x1122334455667788ull);
                    put<uint16_t>(l4h(f) + ICMP_CSUM, 0);
                    put<uint16_t>(l4h(f) + ICMP_CSUM, static_cast<uint16_t>(~rte_raw_cksum(l4h(f), 40)));
                    h.in(0, by(h, u, f));
                }
                if (ans[u].echo == STALE) h.in(0, by(h, u, probe_reply(h, u, static_cast<uint16_t>(seq[u] - 1))));
                if (ans[u].echo == OTHER) h.in(0, by(h, 1 - u, probe_reply(h, u, seq[u])));
            }
            CHECK(h.out.empty());  // the answers are for the router: nothing is forwarded, nothing answered
            h.now += 1000;
        };
        auto alive = [&h] { return h.sh.up_mask.load(); };
        auto why = [&h](unsigned u) { return h.sh.up_why[u].load(); };

        round(YES, YES);  // the first round only asks
        CHECK(asked_arp[0] && asked_arp[1] && asked_echo[0] && asked_echo[1] && alive() == 3 && h.total().probe_tx == 2);
        // Made-up answers after the true ones, round after round: they change nothing.
        for (int i = 0; i < 5; i++) round({true, FORGED}, {true, FORGED});
        CHECK(alive() == 3);
        round(YES, NO);   // from here on lte says nothing
        CHECK(alive() == 3);
        round(YES, NO);
        CHECK(alive() == 3);  // one round without an answer
        round(YES, NO);
        CHECK(alive() == 3);  // two
        round(YES, {true, NONE});
        CHECK(alive() == 1 && why(1) == UP_NO_GATEWAY);  // three: dead. Now its gateway answers, the probe address does not
        round(YES, YES);
        CHECK(alive() == 1 && why(1) == UP_NO_PROBE && asked_arp[1] && asked_echo[1]);  // a dead uplink is asked all the same
        round(YES, YES);
        CHECK(alive() == 1);  // one good round
        round(YES, YES);
        CHECK(alive() == 1);  // two
        round({true, STALE}, YES);
        CHECK(alive() == 3);  // three: alive again. Now fibre: an answer to an older question does not count
        round({true, OTHER}, YES);
        CHECK(alive() == 3);  // nor does the answer that comes by the other uplink
        round({true, STALE}, YES);
        CHECK(alive() == 3);
        round(YES, YES);
        CHECK(alive() == 2 && why(0) == UP_NO_PROBE);
        round(YES, YES);
        round(YES, YES);
        CHECK(alive() == 2);
        round(YES, YES);
        CHECK(alive() == 3);
        // A port without link: its uplinks are dead at once, and alive after three good rounds with it.
        h.sh.link_down[c.wan[1].port].store(true);
        round(YES, YES);
        CHECK(alive() == 1 && why(1) == UP_NO_LINK);
        h.sh.link_down[c.wan[1].port].store(false);
        round(YES, YES);
        round(YES, YES);
        CHECK(alive() == 1);
        round(YES, YES);
        CHECK(alive() == 3);
        CHECK(h.total().handoff == 0 && h.total().probe_tx == 2 * rounds && h.mappings() == 0 && h.sessions() == 0);
        // The identifier of these echo requests is no host's: it is out of the pools of both uplinks.
        for (unsigned u = 0; u < 2; u++) {
            size_t n = 0;
            for (auto& x : h.w) n += x->nat.free_ports(P_ICMP, u);
            CHECK(n == 65535 - 1024 + 1 - 1);
        }
        // A dead uplink loses its hosts, as when the test says so itself.
        const rte_be32_t Y = host_on(h, 1);
        h.in(0, mk_udp(h, LAN, last(Y), Y, 5000, R1, 53));
        CHECK(h.out.size() == 1 && left_by(h, h.out[0], 1));
        h.clear();
        for (int i = 0; i < 4; i++) round(YES, NO);
        CHECK(alive() == 1);
        h.in(0, mk_udp(h, LAN, last(Y), Y, 5000, R1, 53));
        CHECK(h.out.size() == 1 && left_by(h, h.out[0], 0) && h.total().failover == 1);
    }
    {   // A router with one uplink watches nothing and keeps the whole pool.
        Harness h(2);
        h.w[0]->tick(h.now);
        h.pump();
        for (Out& o : h.out) CHECK(etype(o.m) != RTE_ETHER_TYPE_ARP && etype(o.m) != RTE_ETHER_TYPE_IPV4);
        size_t n = 0;
        for (auto& x : h.w) n += x->nat.free_ports(P_ICMP, 0);
        CHECK(n == 65535 - 1024 + 1 && h.total().probe_tx == 0 && h.sh.up_mask.load() == (1u << MAX_WAN) - 1);
    }

    {   // LAN networks on two ports: untagged ones, and the same VLAN number on each for two different networks.
        Harness h(4, false, 1024, 65535, true, [](Config& c) {
            must(conf(c, {"--lan-ip", "192.168.10.1/24", "--wan-ip", "203.0.113.2/24", "--wan-gw", "203.0.113.1", "--max-sessions", "4096",
                          "--lan-net", "untagged=192.168.20.1/24 port=3", "--lan-net", "20=192.168.30.1/24",
                          "--lan-net", "20=192.168.40.1/24 port=3"}), "lans");
        });
        const Config& c = h.sh.cfg;
        CHECK(c.nports == 3 && c.ports[2].id == 3 && c.ports[2].side == LAN && c.nwan == 1);
        const rte_be32_t C = IP4(192, 168, 20, 5), E = IP4(192, 168, 30, 7), D = IP4(192, 168, 40, 7);
        // Each network answers for its address on its port, with the MAC address of that port.
        h.in(0, on_net(h, 1, mk_arp(C, IP4(192, 168, 20, 1), 0x45)));
        CHECK(h.out.size() == 1 && h.out[0].port == 3 && etype(h.out[0].m) == RTE_ETHER_TYPE_ARP &&
              same_mac(arph(h.out[0].m)->arp_data.arp_sha, MAC(3)) && same_mac(esrc(h.out[0].m), MAC(3)));
        h.clear();
        h.in(0, on_net(h, 3, mk_arp(D, IP4(192, 168, 40, 1), 0x48)));
        CHECK(h.out.size() == 1 && h.out[0].port == 3 && take_tag(h.out[0].m, 20) && same_mac(esrc(h.out[0].m), MAC(3)));
        h.clear();
        h.in(0, on_net(h, 2, mk_arp(E, IP4(192, 168, 30, 1), 0x47)));
        CHECK(h.out.size() == 1 && h.out[0].port == 0 && take_tag(h.out[0].m, 20) && same_mac(esrc(h.out[0].m), MAC(1)));
        h.clear();
        // Not for the address of a network that is on the other port, or in the other VLAN.
        h.in(0, on_net(h, 1, mk_arp(C, LAN_IP, 0x45)));
        h.in(0, mk_arp(A, IP4(192, 168, 20, 1), 0x25));
        h.in(0, on_net(h, 3, mk_arp(D, IP4(192, 168, 30, 1), 0x48)));
        CHECK(h.out.empty());
        // Out through NAT and back: the answer leaves on the port of the host's network, tagged as that network is.
        const struct { rte_be32_t ip; unsigned net; uint8_t mac; } hosts[] = {{A, 0, 0x25}, {C, 1, 0x45}, {E, 2, 0x47}, {D, 3, 0x48}};
        for (const auto& x : hosts) {
            const Net& n = c.lan[x.net];
            const unsigned q = nic_on_net(h, x.net, mk_udp(h, LAN, x.mac, x.ip, 5000, R1, 53));
            CHECK(h.out.size() == 1);
            if (h.out.size() != 1) return;
            CHECK(h.out[0].port == 1 && src(h.out[0].m) == WAN_IP && same_mac(edst(h.out[0].m), MAC(0x99)) && csums_ok(h.out[0].m));
            const uint16_t pp = sport(h.out[0].m);
            CHECK(h.sh.steer.pub[0][pp] == q);
            h.clear();
            CHECK(nic_rx(h, WAN, mk_udp(h, WAN, 0x99, R1, 53, WAN_IP, pp)) == q);
            CHECK(h.out.size() == 1);
            if (h.out.size() != 1) return;
            CHECK(h.out[0].port == n.dev && same_mac(esrc(h.out[0].m), h.sh.mac[n.port]) && same_mac(edst(h.out[0].m), MAC(x.mac)) &&
                  (n.tag.vid ? take_tag(h.out[0].m, n.tag.vid) : etype(h.out[0].m) == RTE_ETHER_TYPE_IPV4) &&
                  dst(h.out[0].m) == x.ip && dport(h.out[0].m) == 5000 && csums_ok(h.out[0].m));
            h.clear();
        }
        CHECK(h.total().handoff == 0 && mismatches(h) == 0 && h.mappings() == 4);
        // An address of one network arriving on the port of another is a spoof.
        uint64_t n0 = h.total().spoof;
        h.in(0, on_net(h, 1, mk_udp(h, LAN, 0x25, A, 5001, R1, 53)));
        h.in(0, on_net(h, 3, mk_udp(h, LAN, 0x47, E, 5001, R1, 53)));  // VLAN 20 of port 3 is 192.168.40.0/24, not 192.168.30.0/24
        CHECK(h.out.empty() && h.total().spoof == n0 + 2);
        // The LAN networks are not routed to each other, on one port or across two.
        n0 = h.total().not_for_us;
        h.in(0, mk_udp(h, LAN, 0x25, A, 5001, C, 53));
        h.in(0, on_net(h, 1, mk_udp(h, LAN, 0x45, C, 5001, A, 53)));
        h.in(0, on_net(h, 3, mk_udp(h, LAN, 0x48, D, 5001, C, 53)));
        CHECK(h.out.empty() && h.total().not_for_us == n0 + 3);
        // A VLAN that port does not have.
        n0 = h.total().wrong_vlan;
        rte_mbuf* m = tagged(mk_udp(h, LAN, 0x45, C, 5001, R1, 53), 30);
        m->port = 3;
        h.in(0, m);
        CHECK(h.out.empty() && h.total().wrong_vlan == n0 + 1);
    }

    {   // Shaping is per uplink: upload limited on fibre, download on lte.
        Harness h(1, false, 1024, 65535, true, [](Config& c) {
            must(conf(c, dual_args({"--uplink", "fibre up=10", "--uplink", "lte down=5"})), "shape");
        });
        rte_ring* up = rte_ring_create("t_shape_up2", 64, SOCKET_ID_ANY, RING_F_SP_ENQ | RING_F_SC_DEQ);
        rte_ring* down = rte_ring_create("t_shape_down2", 64, SOCKET_ID_ANY, RING_F_SP_ENQ | RING_F_SC_DEQ);
        h.sh.shape[0][WAN] = up;
        h.sh.shape[0][LAN] = down;
        const rte_be32_t X = host_on(h, 0), Y = host_on(h, 1);
        uint16_t ppx = 0, ppy = 0;
        void* got = nullptr;
        h.in(0, mk_udp(h, LAN, last(X), X, 5000, R1, 53));
        CHECK(h.out.empty() && rte_ring_count(up) == 1);
        if (rte_ring_dequeue(up, &got) == 0) {  // the shaper core finds the uplink and the port to send on in the buffer
            auto* m = static_cast<rte_mbuf*>(got);
            CHECK(m->port == 1 && m->vlan_tci_outer == 0 && src(m) == WAN_IP && same_mac(edst(m), MAC(0x99)));
            ppx = sport(m);
            rte_pktmbuf_free(m);
        }
        h.in(0, mk_udp(h, LAN, last(Y), Y, 5000, R1, 53));
        CHECK(h.out.size() == 1 && left_by(h, h.out[0], 1) && rte_ring_count(up) == 0);
        if (h.out.size() == 1) ppy = sport(h.out[0].m);
        h.clear();
        h.in(0, by(h, 1, mk_udp(h, WAN, 0x98, R1, 53, WAN2_IP, ppy)));
        CHECK(h.out.empty() && rte_ring_count(down) == 1);
        if (rte_ring_dequeue(down, &got) == 0) {
            auto* m = static_cast<rte_mbuf*>(got);
            CHECK(m->port == 0 && m->vlan_tci_outer == 1 && dst(m) == Y && same_mac(edst(m), MAC(last(Y))));
            rte_pktmbuf_free(m);
        }
        h.in(0, by(h, 0, mk_udp(h, WAN, 0x99, R1, 53, WAN_IP, ppx)));
        CHECK(h.out.size() == 1 && dst(h.out[0].m) == X && rte_ring_count(down) == 0);
        h.clear();
        h.sh.shape[0][WAN] = h.sh.shape[0][LAN] = nullptr;
        rte_ring_free(up);
        rte_ring_free(down);
    }

    {   // IPv6 leaves by the one uplink that has an IPv6 gateway, here the second.
        Harness h(1, false, 1024, 65535, true, [](Config& c) {
            must(conf(c, dual_args({"--lan-ip6", "fd00:10::1/64", "--uplink", "lte ip6=2001:db8:51::2/64 gw6=fe80::51"})), "v6");
        });
        const Config& c = h.sh.cfg;
        CHECK(c.v6 && c.up6 == 1);
        h.in(0, mk_udp6(h, LAN, 0x25, A6, 5000, R6a, 53));
        CHECK(h.out.size() == 1 && h.out[0].port == 2 && etype(h.out[0].m) == RTE_ETHER_TYPE_IPV6 && same_mac(edst(h.out[0].m), MAC(0x98)) &&
              same_mac(esrc(h.out[0].m), h.sh.mac[2]) && src6(h.out[0].m) == A6 && dst6(h.out[0].m) == R6a && csum6_ok(h.out[0].m));
        h.clear();
        h.in(0, by(h, 1, mk_udp6(h, WAN, 0x98, R6a, 53, A6, 5000)));
        CHECK(h.out.size() == 1 && h.out[0].port == 0 && dst6(h.out[0].m) == A6 && same_mac(edst(h.out[0].m), MAC(0x25)));
        h.clear();
        // The other uplink has no IPv6: what arrives there is not forwarded.
        const uint64_t nfu = h.total().not_for_us;
        h.in(0, by(h, 0, mk_udp6(h, WAN, 0x99, R6a, 53, A6, 5000)));
        CHECK(h.out.empty() && h.total().not_for_us == nfu + 1);
        // The gateway asks for the router's address on that uplink and is answered on its port.
        h.in(0, by(h, 1, mk_ns(h, WAN, 0x98, IP6("fe80::51"), IP6("2001:db8:51::2"))));
        CHECK(h.out.size() == 1 && h.out[0].port == 2 && same_mac(esrc(h.out[0].m), h.sh.mac[2]) && l6h(h.out[0].m)[0] == I6_NA);
        h.clear();
        // IPv4 of the same host goes by the uplink that is its own.
        h.in(0, mk_udp(h, LAN, 0x25, A, 5000, R1, 53));
        CHECK(h.out.size() == 1 && left_by(h, h.out[0], static_cast<unsigned>(c.pick(A, 3))));
    }

    {   // Fragments follow their datagram: out by the uplink of the host, in by the uplink they arrive on.
        Harness h(1, false, 1024, 65535, true, dual);
        const rte_be32_t Y = host_on(h, 1);
        std::vector<uint8_t> d = datagram(Y, 5000, R1, 53, 3000, 100);
        for (rte_mbuf* m : cut(h, LAN, last(Y), d)) h.in(0, m);
        unsigned pieces = 0;
        std::vector<uint8_t> r = reassemble(h, 2, 100, 1500, &pieces);
        CHECK(h.out.size() == 3 && pieces == 3 && datagram_ok(r) && dsrc(r) == WAN2_IP && ddst(r) == R1 && same_data(r, d));
        for (Out& o : h.out) CHECK(o.port == 2 && same_mac(edst(o.m), MAC(0x98)));
        const uint16_t pub = dsport(r);
        h.clear();
        d = datagram(R1, 53, WAN2_IP, pub, 4000, 200);
        std::vector<rte_mbuf*> fr = cut(h, WAN, 0x98, d);
        std::reverse(fr.begin(), fr.end());  // the first fragment last: the others wait for it
        for (rte_mbuf* m : fr) h.in(0, by(h, 1, m));
        r = reassemble(h, 0, 200, 1500, &pieces);
        CHECK(pieces == 3 && datagram_ok(r) && ddst(r) == Y && ddport(r) == 5000 && dsrc(r) == R1 && same_data(r, d));
        h.clear();
        // The same datagram by the other uplink is for an address the router does not have there.
        for (rte_mbuf* m : cut(h, WAN, 0x99, d)) h.in(0, by(h, 0, m));
        CHECK(h.out.empty());
    }

    {   // One burst with frames of both uplinks and of the LAN: the look-ahead guesses the uplink of each.
        Harness h(1, false, 1024, 65535, true, dual);
        const rte_be32_t X = host_on(h, 0), Y = host_on(h, 1);
        h.in(0, mk_udp(h, LAN, last(X), X, 5000, R1, 53));
        h.in(0, mk_udp(h, LAN, last(Y), Y, 5000, R1, 53));
        CHECK(h.out.size() == 2 && left_by(h, h.out[0], 0) && left_by(h, h.out[1], 1));
        if (h.out.size() != 2) return;
        const uint16_t pp[2] = {sport(h.out[0].m), sport(h.out[1].m)};
        h.clear();
        std::vector<rte_mbuf*> ms;
        for (unsigned i = 0; i < 8; i++) {
            const unsigned u = i & 1;
            ms.push_back(by(h, u, mk_udp(h, WAN, static_cast<uint8_t>(0x99 - u), R1, 53, h.sh.cfg.wan[u].nat_ip, pp[u])));
            if (i == 3) ms.push_back(mk_udp(h, LAN, last(Y), Y, 5000, R1, 53));
            if (i == 5) ms.push_back(mk_udp(h, LAN, last(X), X, 5000, R1, 53));
        }
        h.in_burst(0, ms);
        unsigned to_x = 0, to_y = 0, by0 = 0, by1 = 0;
        for (Out& o : h.out) {
            if (o.port == 0) { to_x += dst(o.m) == X && dport(o.m) == 5000; to_y += dst(o.m) == Y && dport(o.m) == 5000; }
            else { by0 += left_by(h, o, 0) && sport(o.m) == pp[0]; by1 += left_by(h, o, 1) && sport(o.m) == pp[1]; }
        }
        CHECK(h.out.size() == 10 && to_x == 4 && to_y == 4 && by0 == 1 && by1 == 1 && h.mappings() == 2 && h.sessions() == 2);
    }

    {   // Port mappings on request: the public address and the port are those of the uplink the host uses now.
        Harness h(2, false, 1024, 65535, true, [](Config& c) { must(conf(c, dual_args({"--portmap", "on"})), "portmap"); });
        const Config& c = h.sh.cfg;
        auto ask = [&h](rte_be32_t host, uint16_t sp, const std::vector<uint8_t>& q) {
            nic_rx(h, LAN, mk_pm(h, last(host), host, sp, q));
            return pm_answer(h, host, sp, last(host));
        };
        for (unsigned u : {0u, 1u}) {
            const rte_be32_t H = host_on(h, u);
            auto r = ask(H, 4000, {0, 0});
            CHECK(r.size() == 12 && r16(r, 2) == 0 && ld32(r.data() + 8) == c.wan[u].nat_ip);
        }
        const rte_be32_t X = host_on(h, 0);
        const unsigned own = h.sh.steer.inside(X, RTE_BE16(6881));
        auto r = ask(X, 4000, pmp_map(1, 6881, 0, 3600));
        CHECK(r.size() == 16 && r16(r, 2) == 0 && r16(r, 8) == 6881);
        if (r.size() != 16) return;
        const uint16_t E = r16(r, 10);
        CHECK(h.sh.steer.pub[0][E] == own && on_uplink(h, 0) == 1 && on_uplink(h, 1) == 0 && pins(h) == 1);
        CHECK(nic_by(h, 0, mk_udp(h, WAN, 0x99, R1, 5000, WAN_IP, E)) == own);
        CHECK(h.out.size() == 1 && dst(h.out[0].m) == X && dport(h.out[0].m) == 6881);
        h.clear();
        // Its uplink dies. The host asks again, as it does to renew, and is given a port on the other one.
        h.sh.up_mask.store(2);
        r = ask(X, 4000, {0, 0});
        CHECK(r.size() == 12 && ld32(r.data() + 8) == WAN2_IP);
        r = ask(X, 4000, pmp_map(1, 6881, E, 3600));
        CHECK(r.size() == 16 && r16(r, 2) == 0 && r16(r, 8) == 6881);
        if (r.size() != 16) return;
        const uint16_t E2 = r16(r, 10);
        CHECK(h.sh.steer.pub[1][E2] == own && pins(h) == 1 && h.total().failover == 1);
        CHECK(nic_by(h, 1, mk_udp(h, WAN, 0x98, R1, 5000, WAN2_IP, E2)) == own);
        CHECK(h.out.size() == 1 && dst(h.out[0].m) == X && dport(h.out[0].m) == 6881);
        h.clear();
        const uint64_t lost = h.total().no_mapping + h.total().filtered;
        nic_by(h, 0, mk_udp(h, WAN, 0x99, R1, 5000, WAN_IP, E));  // the old one is gone
        CHECK(h.out.empty() && h.total().no_mapping + h.total().filtered == lost + 1 && mismatches(h) == 0);
    }

    {   // What the metrics say about the uplinks.
        Harness h(2, false, 1024, 65535, true, dual);
        const rte_be32_t X = host_on(h, 0);
        const unsigned q = nic_rx(h, LAN, mk_udp(h, LAN, last(X), X, 5000, R1, 53));
        h.clear();
        h.w[1]->st.no_uplink = 7; h.w[0]->st.failover = 3; h.w[0]->st.probe_tx = 40;
        h.w[1]->st.no_addr = 5; h.w[0]->st.dhcp_tx = 9; h.w[0]->st.dhcp_rx = 4;  // an uplink by DHCP (dhcp.cpp)
        MetricsInput in;
        in.cfg = &h.sh.cfg;
        for (auto& w : h.w) {
            w->publish_stats();
            in.workers.push_back(w->stats.read());
        }
        in.nports = 3;
        const char* names[] = {"lan", "fibre", "lte"};
        for (unsigned p = 0; p < 3; p++) { in.port[p].valid = true; in.port[p].name = names[p]; in.port[p].link_up = p != 2; }
        in.port[2].st.ipackets = 11;
        in.up_mask = 1;
        in.mbufs_in_use = 1; in.mbufs_total = 2;
        in.resource = {{"service.name", "natrouter"}};
        in.start_ns = 5; in.now_ns = 6;
        const std::string j = otlp_metrics_json(in);
        CHECK(json_ok(j));
        auto has = [&j](const std::string& name, const std::string& attrs, const std::string& value) {
            size_t at = j.find("{\"name\":\"" + name + "\"");
            if (at == std::string::npos) return false;
            size_t end = j.find("{\"name\":", at + 1);
            std::string body = j.substr(at, end == std::string::npos ? end : end - at);
            return body.find(attrs + "],\"startTimeUnixNano\":\"5\",\"timeUnixNano\":\"6\",\"asInt\":\"" + value + "\"}") + 1 +
                   body.find(attrs + "],\"timeUnixNano\":\"6\",\"asInt\":\"" + value + "\"}") + 1 > 0;
        };
        auto attr = [](const char* k, const std::string& v) { return std::string("{\"key\":\"") + k + "\",\"value\":{\"stringValue\":\"" + v + "\"}}"; };
        CHECK(has("natrouter.uplink.up", attr("uplink", "fibre"), "1") && has("natrouter.uplink.up", attr("uplink", "lte"), "0"));
        CHECK(has("natrouter.uplink.mappings", attr("worker", std::to_string(q)) + "," + attr("uplink", "fibre"), "1"));
        CHECK(has("natrouter.uplink.mappings", attr("worker", std::to_string(q)) + "," + attr("uplink", "lte"), "0"));
        // The mapping took one UDP port of that worker's pool on its uplink, and of no other pool.
        const Nat& nq = h.w[q]->nat;
        auto pool_of = [&](const char* p, const char* up) {
            return attr("worker", std::to_string(q)) + "," + attr("protocol", p) + "," + attr("uplink", up);
        };
        CHECK(nq.pool_ports(P_UDP, 0) > 1 && nq.pool_ports(P_UDP, 1) > 1);
        CHECK(has("natrouter.nat.ports.limit", pool_of("udp", "fibre"), std::to_string(nq.pool_ports(P_UDP, 0))));
        CHECK(has("natrouter.nat.ports.free", pool_of("udp", "fibre"), std::to_string(nq.pool_ports(P_UDP, 0) - 1)));
        CHECK(has("natrouter.nat.ports.free", pool_of("tcp", "fibre"), std::to_string(nq.pool_ports(P_TCP, 0))));
        CHECK(has("natrouter.nat.ports.free", pool_of("udp", "lte"), std::to_string(nq.pool_ports(P_UDP, 1))));
        CHECK(has("natrouter.nat.ports.limit", pool_of("icmp", "lte"), std::to_string(nq.pool_ports(P_ICMP, 1))));
        CHECK(has("natrouter.port.packets", attr("port", "lte") + "," + attr("direction", "receive"), "11"));
        CHECK(has("natrouter.port.link.up", attr("port", "lte"), "0") && has("natrouter.port.link.up", attr("port", "fibre"), "1"));
        CHECK(has("natrouter.packets.dropped", attr("worker", "1") + "," + attr("reason", "no_uplink"), "7"));
        CHECK(has("natrouter.packets.handled", attr("worker", "0") + "," + attr("kind", "failover"), "3"));
        CHECK(has("natrouter.packets.handled", attr("worker", "0") + "," + attr("kind", "probe_tx"), "40"));
        CHECK(has("natrouter.packets.dropped", attr("worker", "1") + "," + attr("reason", "no_addr"), "5"));
        CHECK(has("natrouter.packets.handled", attr("worker", "0") + "," + attr("kind", "dhcp_tx"), "9"));
        CHECK(has("natrouter.packets.handled", attr("worker", "0") + "," + attr("kind", "dhcp_rx"), "4"));
        // A router with one uplink has no such metrics.
        Harness s(1);
        MetricsInput one;
        one.cfg = &s.sh.cfg;
        for (auto& w : s.w) {
            w->publish_stats();
            one.workers.push_back(w->stats.read());
        }
        const std::string k = otlp_metrics_json(one);
        CHECK(json_ok(k) && k.find("natrouter.uplink.") == std::string::npos);
    }
}

// ---- addresses from the provider: DHCP, DHCPv6 prefix delegation, the IPv6 gateway (dhcp.cpp) ----

using Bytes = std::vector<uint8_t>;
using Opts = std::vector<std::pair<unsigned, Bytes>>;
static uint16_t g16(const uint8_t* p) { return rte_be_to_cpu_16(ld16(p)); }
static uint32_t g32(const uint8_t* p) { return rte_be_to_cpu_32(ld32(p)); }
static Bytes ip_bytes(rte_be32_t a) { Bytes b(4); put(b.data(), a); return b; }
static Bytes u32_bytes(uint32_t v) { Bytes b(4); put<uint32_t>(b.data(), rte_cpu_to_be_32(v)); return b; }
static Bytes mac_bytes(const rte_ether_addr& a) { return Bytes(a.addr_bytes, a.addr_bytes + 6); }
static Bytes cat(Bytes a, const Bytes& b) { a.insert(a.end(), b.begin(), b.end()); return a; }
static const Bytes* opt_of(const Opts& o, unsigned code) {
    for (auto& x : o) if (x.first == code) return &x.second;
    return nullptr;
}
static bool opt_is(const Opts& o, unsigned code, const Bytes& v) { const Bytes* x = opt_of(o, code); return x && *x == v; }
static const rte_ether_addr BROADCAST{{0xff, 0xff, 0xff, 0xff, 0xff, 0xff}};
static bool has_event(const std::vector<std::string>& ev, const char* part) {
    for (const std::string& e : ev) if (e.find(part) != std::string::npos) return true;
    return false;
}
// The clock in steps of a tenth of a second, worker 0 looking at its timers at each.
static void run_for(Harness& h, uint64_t ms) {
    for (uint64_t t = 0; t < ms; t += 100) { h.advance(100); h.step(); }
}
// One jump of the clock, then the timers.
static void jump(Harness& h, uint64_t ms) { h.advance(ms); h.step(); }

// A DHCP message the router sent, taken apart. tci is the tag it left with
// (-1: none); the tag is taken off the frame.
struct Dhcp4Seen {
    bool ok = false;
    int tci = -1;
    uint8_t type = 0, tos = 0;
    uint32_t xid = 0;
    uint16_t secs = 0;
    rte_be32_t sip = 0, dip = 0, ciaddr = 0;
    rte_ether_addr smac{}, dmac{}, chaddr{};
    Opts opt;
};
static Dhcp4Seen rd_dhcp(rte_mbuf* m) {
    Dhcp4Seen d;
    if (etype(m) == RTE_ETHER_TYPE_VLAN) d.tci = pop(m);
    if (etype(m) != RTE_ETHER_TYPE_IPV4 || rte_pktmbuf_data_len(m) < 14 + 20 + 8 + 300) return d;
    const uint8_t* ip = iph(m);
    if (ip[0] != 0x45 || ip[IPH_PROTO] != IPPROTO_UDP || !csums_ok(m) || sport(m) != 68 || dport(m) != 67) return d;
    const uint8_t* b = l4h(m) + 8;
    const unsigned blen = g16(l4h(m) + 4) - 8u;
    if (blen < 300 || 14 + 20 + 8 + blen != rte_pktmbuf_pkt_len(m) || g16(ip + IPH_TOTLEN) != 20 + 8 + blen) return d;
    if (b[0] != 1 || b[1] != 1 || b[2] != 6 || g32(b + 236) != 0x63825363) return d;
    d.tos = ip[1];
    d.sip = src(m);
    d.dip = dst(m);
    d.smac = esrc(m);
    d.dmac = edst(m);
    d.xid = g32(b + 4);
    d.secs = g16(b + 8);
    d.ciaddr = ld32(b + 12);
    std::memcpy(d.chaddr.addr_bytes, b + 28, 6);
    for (unsigned o = 240; o < blen;) {
        if (b[o] == 0) { o++; continue; }
        if (b[o] == 255) { d.ok = true; break; }
        if (o + 2 > blen || o + 2 + b[o + 1] > blen) break;
        d.opt.push_back({b[o], Bytes(b + o + 2, b + o + 2 + b[o + 1])});
        o += 2 + b[o + 1];
    }
    if (const Bytes* t = opt_of(d.opt, 53); t && t->size() == 1) d.type = (*t)[0];
    else d.ok = false;
    return d;
}
// The DHCP messages of one type among what the router sent since the last clear().
static std::vector<Dhcp4Seen> sent4(Harness& h, uint8_t type) {
    std::vector<Dhcp4Seen> v;
    for (Out& o : h.out) {
        const uint8_t* d0 = rte_pktmbuf_mtod(o.m, const uint8_t*);
        const unsigned off = etype(o.m) == RTE_ETHER_TYPE_VLAN ? 4 : 0;  // a tag stays on a frame that is not DHCP
        if (g16(d0 + 12 + off) != RTE_ETHER_TYPE_IPV4 || d0[14 + off + IPH_PROTO] != IPPROTO_UDP || g16(d0 + 14 + off + 22) != 67)
            continue;
        Dhcp4Seen d = rd_dhcp(o.m);
        if (d.ok && d.type == type) v.push_back(d);
    }
    return v;
}
enum : uint8_t { DISCOVER = 1, OFFER = 2, REQUEST = 3, ACK = 5, NAK = 6 };
// What a lease says: subnet, gateway (0: none), its length, and T1 and T2 when t1 is not 0.
static Opts lease_opts(rte_be32_t mask, rte_be32_t gw, uint32_t lease_s, uint32_t t1 = 0, uint32_t t2 = 0) {
    Opts o{{1, ip_bytes(mask)}, {51, u32_bytes(lease_s)}, {6, ip_bytes(IP4(9, 9, 9, 9))}};
    if (gw) o.push_back({3, ip_bytes(gw)});
    if (t1) { o.push_back({58, u32_bytes(t1)}); o.push_back({59, u32_bytes(t2)}); }
    return o;
}
// What a DHCP server answers on uplink u: to everyone, or to the address it
// gives at the router's MAC address. Not yet on the uplink's port (by()).
static rte_mbuf* mk_dhcp(Harness& h, unsigned u, uint8_t type, uint32_t xid, rte_be32_t yi, rte_be32_t server, const Opts& more,
                         bool broadcast, const rte_ether_addr* chaddr = nullptr) {
    Bytes b(240, 0);
    b[0] = 2; b[1] = 1; b[2] = 6;
    put<uint32_t>(&b[4], rte_cpu_to_be_32(xid));
    put(&b[16], yi);
    std::memcpy(&b[28], (chaddr ? *chaddr : h.sh.mac[h.sh.cfg.wan[u].port]).addr_bytes, 6);
    put<uint32_t>(&b[236], rte_cpu_to_be_32(0x63825363));
    auto add = [&b](unsigned code, const Bytes& v) {
        b.push_back(static_cast<uint8_t>(code));
        b.push_back(static_cast<uint8_t>(v.size()));
        b.insert(b.end(), v.begin(), v.end());
    };
    add(53, {type});
    if (server) add(54, ip_bytes(server));
    for (auto& o : more) add(o.first, o.second);
    b.push_back(255);
    Bytes l4(8 + b.size());
    put<uint16_t>(&l4[0], RTE_BE16(67));
    put<uint16_t>(&l4[2], RTE_BE16(68));
    put<uint16_t>(&l4[4], rte_cpu_to_be_16(static_cast<uint16_t>(l4.size())));
    std::memcpy(&l4[8], b.data(), b.size());
    rte_mbuf* m = mk_ip(h, WAN, static_cast<uint8_t>(0x99 - u), server ? server : IP4(100, 64, 0, 1),
                        broadcast ? 0xffffffff : yi, IPPROTO_UDP, l4.data(), static_cast<unsigned>(l4.size()));
    put<uint16_t>(l4h(m) + UDP_CSUM, rte_ipv4_udptcp_cksum(reinterpret_cast<rte_ipv4_hdr*>(iph(m)), l4h(m)));
    return m;
}
// The simulated NIC for a frame that arrives by uplink u, as nic_by; `everyone` keeps it a broadcast frame.
static unsigned nic_wan(Harness& h, unsigned u, rte_mbuf* m, bool everyone = false) {
    uint8_t t[12];
    std::memcpy(t, iph(m) + IPH_SRC, 8);
    const bool ports = iph(m)[IPH_PROTO] == IPPROTO_TCP || iph(m)[IPH_PROTO] == IPPROTO_UDP;
    if (ports) std::memcpy(t + 8, l4h(m), 4);
    const uint32_t hash = toeplitz(h.sh.steer.key[WAN], 52, t, ports ? 12 : 8);
    m = by(h, u, m);
    if (everyone) rte_pktmbuf_mtod(m, rte_ether_hdr*)->dst_addr = BROADCAST;
    m->hash.rss = hash;
    m->ol_flags |= RTE_MBUF_F_RX_RSS_HASH;
    const unsigned q = h.sh.steer.queue_of(WAN, hash);
    h.in(q, m);
    return q;
}
// The same without a NIC that hashes: given to one worker, whichever.
static void to_worker(Harness& h, unsigned worker, unsigned u, rte_mbuf* m, bool everyone = false) {
    m = by(h, u, m);
    if (everyone) rte_pktmbuf_mtod(m, rte_ether_hdr*)->dst_addr = BROADCAST;
    h.in(worker, m);
}
static const rte_be32_t SRV = IP4(100, 64, 0, 1), LEASED = IP4(100, 64, 3, 7), MASK22 = IP4(255, 255, 252, 0);

// Plays the provider's DHCP server for one whole exchange, until uplink u has
// `addr`; the gateway is the server and answers ARP. False when the router did
// not ask, or did not take the lease.
static bool lease4(Harness& h, unsigned u, rte_be32_t addr, rte_be32_t mask, rte_be32_t gw, uint32_t lease_s = 3600) {
    h.clear();
    std::vector<Dhcp4Seen> disc;
    for (unsigned i = 0; i < 700 && disc.empty(); i++) {  // its next DISCOVER: at once, or when it asks again
        h.clear();
        run_for(h, 100);
        disc = sent4(h, DISCOVER);
    }
    if (disc.empty()) return false;
    h.clear();
    const Opts o = lease_opts(mask, gw, lease_s);
    to_worker(h, 0, u, mk_dhcp(h, u, OFFER, disc[0].xid, addr, gw, o, true), true);
    h.step();
    auto req = sent4(h, REQUEST);
    if (req.size() != 1 || !opt_is(req[0].opt, 50, ip_bytes(addr)) || !opt_is(req[0].opt, 54, ip_bytes(gw))) return false;
    h.clear();
    to_worker(h, 0, u, mk_dhcp(h, u, ACK, req[0].xid, addr, gw, o, false));
    h.step();
    h.clear();
    jump(h, 1000);
    h.sh.neigh.learn(1 + u, gw, Harness::gw_mac(u), h.now, true);
    h.clear();
    return h.sh.cfg.wan[u].ip == addr && h.sh.cfg.wan[u].nat_ip == addr && h.sh.cfg.wan[u].gw == gw;
}

static void dhcp_wan(Config& c) {
    must(conf(c, {"--lan-ip", "192.168.10.1/24", "--max-sessions", "4096", "--wan-ip", "dhcp"}), "dhcp_wan");
}
static void dhcp_dmz(Config& c) {
    must(conf(c, {"--lan-ip", "192.168.10.1/24", "--max-sessions", "4096", "--wan-ip", "dhcp", "--dmz-host", "192.168.10.26"}),
         "dhcp_dmz");
}
static void dhcp_dual(Config& c) {
    must(conf(c, {"--lan-ip", "192.168.10.1/24", "--max-sessions", "4096", "--uplink", "fibre port=1 ip=dhcp",
                  "--uplink", "lte port=2 ip=198.51.100.2/24 gw=198.51.100.1"}), "dhcp_dual");
}

// Flows of many hosts through the simulated NIC, both ways: each leaves from
// `pub`, with a public port of the worker that has it, and its answer comes
// back to that worker. Returns how many did.
static unsigned nat_round(Harness& h, rte_be32_t pub, unsigned flows, uint16_t first_port) {
    unsigned good = 0;
    for (unsigned i = 0; i < flows; i++) {
        const uint8_t x = static_cast<uint8_t>(30 + i % 200);
        const rte_be32_t host = IP4(192, 168, 10, x);
        const uint16_t sp = static_cast<uint16_t>(first_port + i * 7);
        h.sh.neigh.learn(LAN, host, MAC(x), h.now, true);
        const unsigned q = nic_rx(h, LAN, mk_udp(h, LAN, x, host, sp, R1, 443));
        if (h.out.size() != 1 || src(h.out[0].m) != pub || !csums_ok(h.out[0].m)) { h.clear(); continue; }
        const uint16_t pp = sport(h.out[0].m);
        const bool own = h.sh.steer.pub[0][pp] == q;
        h.clear();
        const unsigned q2 = nic_wan(h, 0, mk_udp(h, WAN, 0x99, R1, 443, pub, pp));
        if (own && q2 == q && h.out.size() == 1 && dst(h.out[0].m) == host && dport(h.out[0].m) == sp && csums_ok(h.out[0].m)) good++;
        h.clear();
    }
    return good;
}

static void test_dhcp4() {
    {   // A conflict on another receive queue prevents publication and starts a ten-second hold.
        Harness h(2, false, 1024, 65535, true, dhcp_wan);
        jump(h, 100);
        const auto xid = h.w[0]->dhcp4(0).xid;
        const auto opts = lease_opts(MASK22, SRV, 3600);
        to_worker(h, 0, 0, mk_dhcp(h, 0, OFFER, xid, LEASED, SRV, opts, true), true);
        h.step();
        to_worker(h, 0, 0, mk_dhcp(h, 0, ACK, xid, LEASED, SRV, opts, true), true);
        h.step();
        h.clear();
        to_worker(h, 1, 0, mk_arp(LEASED, LEASED, 0x77), true);
        jump(h, 1000);
        auto decline = sent4(h, 4);
        CHECK(!h.sh.cfg.wan[0].ip && !h.sh.leases.v4[0].addr && decline.size() == 1 && !decline[0].sip &&
              opt_is(decline[0].opt, 50, ip_bytes(LEASED)) && opt_is(decline[0].opt, 54, ip_bytes(SRV)));
        h.clear();
        jump(h, 9900);
        CHECK(sent4(h, DISCOVER).empty());
        jump(h, 100);
        CHECK(sent4(h, DISCOVER).size() == 1);
    }
    {   // The whole life of a lease, on four workers.
        Harness h(4, false, 1024, 65535, true, dhcp_wan);
        const Config& c = h.sh.cfg;
        const rte_ether_addr rmac = h.sh.mac[1];
        CHECK(c.dyn && c.wan[0].dhcp && !c.wan[0].ip && !c.wan[0].nat_ip && h.w[0]->dhcp4(0).state == Dhcp4::INIT);
        // Before the lease nothing leaves, no state is made, and nobody is answered as 0.0.0.0.
        nic_rx(h, LAN, mk_udp(h, LAN, 0x25, A, 5000, R1, 53));
        CHECK(h.out.empty() && h.total().no_addr == 1 && h.mappings() == 0 && h.sessions() == 0);
        to_worker(h, 0, 0, mk_arp(SRV, 0, 0x99));
        CHECK(h.out.empty());

        jump(h, 100);
        auto disc = sent4(h, DISCOVER);
        CHECK(h.out.size() == 1 && disc.size() == 1 && h.out[0].port == 1);
        if (disc.size() != 1) return;
        const uint32_t xid = disc[0].xid;
        CHECK(disc[0].tci == -1 && same_mac(disc[0].dmac, BROADCAST) && same_mac(disc[0].smac, rmac) &&
              same_mac(disc[0].chaddr, rmac) && disc[0].sip == 0 && disc[0].dip == 0xffffffff && disc[0].ciaddr == 0 &&
              disc[0].tos == 0xc0 && disc[0].secs == 0);
        CHECK(opt_is(disc[0].opt, 61, cat({1}, mac_bytes(rmac))) && opt_is(disc[0].opt, 55, {1, 3, 6, 15, 28, 51, 58, 59}) &&
              !opt_of(disc[0].opt, 50) && !opt_of(disc[0].opt, 54) && disc[0].opt.size() == 3);
        CHECK(has_event(h.events(), "uplink wan: asking for an address by DHCP"));
        CHECK(h.w[0]->dhcp4(0).state == Dhcp4::SELECTING);
        // Nobody answers: asked again after 4 seconds, a second more or less, in the same exchange.
        h.clear();
        run_for(h, 2800);
        CHECK(h.out.empty());
        run_for(h, 2300);
        disc = sent4(h, DISCOVER);
        CHECK(disc.size() == 1 && disc[0].xid == xid && disc[0].secs >= 3 && disc[0].secs <= 5);
        h.clear();

        // Answers that are not for this exchange, or are no offer, are ignored.
        const Opts lease = lease_opts(MASK22, SRV, 3600, 1800, 3150);
        const rte_ether_addr other = MAC(0x55);
        nic_wan(h, 0, mk_dhcp(h, 0, OFFER, xid + 1, LEASED, SRV, lease, true), true);
        nic_wan(h, 0, mk_dhcp(h, 0, OFFER, xid, LEASED, SRV, lease, true, &other), true);
        h.step();
        CHECK(h.total().dhcp_rx == 0);
        nic_wan(h, 0, mk_dhcp(h, 0, ACK, xid, LEASED, SRV, lease, true), true);
        nic_wan(h, 0, mk_dhcp(h, 0, OFFER, xid, IP4(127, 0, 0, 1), SRV, lease, true), true);
        {
            rte_mbuf* bad = mk_dhcp(h, 0, OFFER, xid, LEASED, SRV, lease, true);
            l4h(bad)[8 + 50] ^= 1;  // damaged on the way: the UDP checksum says so
            nic_wan(h, 0, bad, true);
        }
        h.step();
        CHECK(h.out.empty() && h.total().dhcp_rx == 2 && h.w[0]->dhcp4(0).state == Dhcp4::SELECTING && !c.wan[0].ip);

        // The offer, to everyone, received by worker 3: handed to worker 0, which asks for the address at once.
        const uint64_t ho = h.total().handoff;
        to_worker(h, 3, 0, mk_dhcp(h, 0, OFFER, xid, LEASED, SRV, lease, true), true);
        CHECK(h.out.empty() && h.total().handoff == ho + 1);
        h.step();
        auto req = sent4(h, REQUEST);
        CHECK(h.out.size() == 1 && req.size() == 1);
        if (req.size() != 1) return;
        CHECK(req[0].xid == xid && same_mac(req[0].dmac, BROADCAST) && req[0].sip == 0 && req[0].dip == 0xffffffff &&
              req[0].ciaddr == 0 && opt_is(req[0].opt, 50, ip_bytes(LEASED)) && opt_is(req[0].opt, 54, ip_bytes(SRV)) &&
              opt_of(req[0].opt, 61) && opt_of(req[0].opt, 55));
        CHECK(h.w[0]->dhcp4(0).state == Dhcp4::REQUESTING && !c.wan[0].ip);
        h.clear();
        // The lease, sent to the address itself, received by worker 2.
        const uint64_t t_bound = h.now;
        to_worker(h, 2, 0, mk_dhcp(h, 0, ACK, xid, LEASED, SRV, lease, false));
        CHECK(h.total().handoff == ho + 2 && !c.wan[0].ip);
        h.step();
        CHECK(!c.wan[0].ip && !h.sh.leases.v4[0].addr && h.out.size() == 1 && etype(h.out[0].m) == RTE_ETHER_TYPE_ARP &&
              !ld32(&arph(h.out[0].m)->arp_data.arp_sip) && ld32(&arph(h.out[0].m)->arp_data.arp_tip) == LEASED);
        h.clear();
        jump(h, 1000);
        CHECK(c.wan[0].ip == LEASED && c.wan[0].mask == MASK22 && c.wan[0].gw == SRV && c.wan[0].nat_ip == LEASED);
        CHECK(h.w[0]->dhcp4(0).state == Dhcp4::BOUND && h.w[0]->dhcp4(0).lease_s == 3600 && h.sh.addr_gen[0] == 1);
        CHECK(has_event(h.events(), "uplink wan: address 100.64.3.7/22, gateway 100.64.0.1, by DHCP from 100.64.0.1, lease 3600 s"));
        CHECK(std::string(h.sh.status4[0]) == "wan 100.64.3.7/22 gateway 100.64.0.1 (DHCP, lease 3600 s)");
        // The gateway is asked for at once, from the new address.
        CHECK(h.out.size() == 1 && etype(h.out[0].m) == RTE_ETHER_TYPE_ARP && h.out[0].port == 1);
        if (h.out.size() == 1)
            CHECK(arph(h.out[0].m)->arp_opcode == RTE_BE16(RTE_ARP_OP_REQUEST) && ld32(&arph(h.out[0].m)->arp_data.arp_sip) == LEASED &&
                  ld32(&arph(h.out[0].m)->arp_data.arp_tip) == SRV);
        h.clear();
        CHECK(h.total().dhcp_tx == 3 && h.total().dhcp_rx == 4);
        h.in(1, gw_arp(h, 0));
        rte_ether_addr mac;
        bool want;
        CHECK(h.sh.neigh.lookup(1, SRV, mac, h.now, want) && same_mac(mac, MAC(0x99)));

        // The table of who owns which public port is the one of the new address, on every worker:
        // traffic in both directions stays on its worker, without a hand-off.
        {
            auto ref = std::make_unique<Steering>();
            ref->init(4, 9, 9, &LEASED, 1);
            CHECK(std::memcmp(ref->pub[0], h.sh.steer.pub[0], 65536) == 0);
        }
        const uint64_t ho2 = h.total().handoff;
        CHECK(nat_round(h, LEASED, 300, 2000) == 300);
        CHECK(mismatches(h) == 0 && h.total().handoff == ho2 && h.mappings() == 300);
        for (unsigned i = 0; i < 4; i++) CHECK(h.w[i]->nat.mappings_in_use() > 30);
        // The router answers for its address: ARP and ping.
        to_worker(h, 0, 0, mk_arp(SRV, LEASED, 0x99));
        CHECK(h.out.size() == 1 && etype(h.out[0].m) == RTE_ETHER_TYPE_ARP && ld32(&arph(h.out[0].m)->arp_data.arp_sip) == LEASED);
        h.clear();
        to_worker(h, 0, 0, mk_echo(h, WAN, 0x99, R1, LEASED, 8, 5));
        CHECK(h.out.size() == 1 && src(h.out[0].m) == LEASED && dst(h.out[0].m) == R1 && l4h(h.out[0].m)[0] == 0 && csums_ok(h.out[0].m));
        h.clear();

        // T1: the lease is renewed with the server itself, from the address; the answer comes to the
        // address, port 68, on the worker the NIC gives it to. Nothing changes for the traffic.
        jump(h, t_bound + 1799000 - h.now);
        CHECK(sent4(h, REQUEST).empty() && h.w[0]->dhcp4(0).state == Dhcp4::BOUND);
        h.clear();
        jump(h, 1100);
        req = sent4(h, REQUEST);
        CHECK(req.size() == 1);
        if (req.size() != 1) return;
        CHECK(req[0].xid != xid && same_mac(req[0].dmac, MAC(0x99)) && req[0].sip == LEASED && req[0].dip == SRV &&
              req[0].ciaddr == LEASED && !opt_of(req[0].opt, 50) && !opt_of(req[0].opt, 54) && req[0].tos == 0xc0);
        CHECK(h.w[0]->dhcp4(0).state == Dhcp4::RENEWING);
        h.clear();
        const unsigned maps = h.mappings();
        const uint64_t rx = h.total().dhcp_rx;
        const unsigned q68 = nic_wan(h, 0, mk_dhcp(h, 0, ACK, req[0].xid, LEASED, SRV, lease, false));
        CHECK(q68 == h.sh.steer.pub[0][68] && h.out.empty());
        h.step();
        CHECK(h.total().dhcp_rx == rx + 1 && h.w[0]->dhcp4(0).state == Dhcp4::BOUND && h.sh.addr_gen[0] == 1 && c.wan[0].ip == LEASED);
        CHECK(h.events().empty() && h.mappings() == maps && mismatches(h) == 0);
        CHECK(nat_round(h, LEASED, 50, 2000) == 50 && h.mappings() == maps);  // the same flows, on the same mappings
        const uint64_t t_bound2 = h.now;
        h.clear();

        // The next renewal is refused: the address is gone at once, with all that was on it.
        jump(h, t_bound2 + 1801000 - h.now);
        req = sent4(h, REQUEST);
        CHECK(req.size() == 1);
        if (req.size() != 1) return;
        h.clear();
        nic_wan(h, 0, mk_dhcp(h, 0, NAK, req[0].xid, 0, IP4(100, 64, 0, 2), {}, false));  // not the server that was asked
        h.step();
        CHECK(c.wan[0].ip == LEASED && h.events().empty());
        nic_wan(h, 0, mk_dhcp(h, 0, NAK, req[0].xid, 0, SRV, {}, false));
        h.step();
        CHECK(!c.wan[0].ip && !c.wan[0].nat_ip && !c.wan[0].gw && h.sh.addr_gen[0] == 2 && h.mappings() == 0 && h.sessions() == 0);
        CHECK(has_event(h.events(), "uplink wan: the DHCP server 100.64.0.1 refused 100.64.3.7"));
        CHECK(std::string(h.sh.status4[0]) == "wan no address yet (DHCP)");
        const uint64_t na = h.total().no_addr, nfu = h.total().not_for_us;
        nic_rx(h, LAN, mk_udp(h, LAN, 0x25, A, 5000, R1, 53));
        CHECK(h.out.empty() && h.total().no_addr == na + 1);
        nic_wan(h, 0, mk_udp(h, WAN, 0x99, R1, 443, LEASED, 2000));
        CHECK(h.out.empty() && h.total().not_for_us == nfu + 1);
        // Ten seconds later it asks again, from the start, and gets another address from another server.
        run_for(h, 9800);
        CHECK(sent4(h, DISCOVER).empty());
        run_for(h, 400);
        disc = sent4(h, DISCOVER);
        CHECK(disc.size() == 1 && !opt_of(disc[0].opt, 50) && disc[0].xid != xid);
        if (disc.size() != 1) return;
        h.clear();
        const rte_be32_t NEW = IP4(100, 70, 1, 9), SRV2 = IP4(100, 70, 1, 1), MASK24 = IP4(255, 255, 255, 0);
        const Opts lease2 = lease_opts(MASK24, SRV2, 3600);  // T1 and T2 left to the client: half and seven eighths
        nic_wan(h, 0, mk_dhcp(h, 0, OFFER, disc[0].xid, NEW, SRV2, lease2, true), true);
        h.step();
        req = sent4(h, REQUEST);
        CHECK(req.size() == 1 && opt_is(req[0].opt, 50, ip_bytes(NEW)) && opt_is(req[0].opt, 54, ip_bytes(SRV2)));
        h.clear();
        nic_wan(h, 0, mk_dhcp(h, 0, ACK, disc[0].xid, NEW, SRV2, lease2, true), true);
        h.step();
        h.clear();
        jump(h, 1000);
        const uint64_t t3 = h.now;
        CHECK(c.wan[0].ip == NEW && c.wan[0].mask == MASK24 && c.wan[0].gw == SRV2 && h.sh.addr_gen[0] == 3);
        CHECK(has_event(h.events(), "uplink wan: address 100.70.1.9/24, gateway 100.70.1.1, by DHCP from 100.70.1.1, lease 3600 s"));
        h.clear();
        h.sh.neigh.learn(1, SRV2, MAC(0x99), h.now, true);
        const uint64_t ho3 = h.total().handoff;
        CHECK(nat_round(h, NEW, 300, 2000) == 300);
        CHECK(mismatches(h) == 0 && h.total().handoff == ho3 && h.mappings() == 300);
        {
            auto ref = std::make_unique<Steering>();
            ref->init(4, 9, 9, &NEW, 1);
            CHECK(std::memcmp(ref->pub[0], h.sh.steer.pub[0], 65536) == 0);
        }
        // What still comes for the old address is not the router's.
        const uint64_t nfu2 = h.total().not_for_us;
        nic_wan(h, 0, mk_udp(h, WAN, 0x99, R1, 443, LEASED, 2000));
        CHECK(h.out.empty() && h.total().not_for_us == nfu2 + 1);

        // The server stops answering. T1 (half): to the server, again later; T2 (seven eighths): to
        // everyone; the end: the address is gone, and the client starts again at once.
        jump(h, t3 + 1801000 - h.now);
        req = sent4(h, REQUEST);
        CHECK(req.size() == 1 && req[0].dip == SRV2 && same_mac(req[0].dmac, MAC(0x99)));
        h.clear();
        run_for(h, 60000);
        CHECK(sent4(h, REQUEST).empty());  // half of what is left until T2, a minute at least
        h.clear();
        jump(h, t3 + 2600000 - h.now);
        req = sent4(h, REQUEST);
        CHECK(req.size() == 1 && req[0].dip == SRV2 && req[0].ciaddr == NEW && h.w[0]->dhcp4(0).state == Dhcp4::RENEWING);
        h.clear();
        jump(h, t3 + 3151000 - h.now);
        req = sent4(h, REQUEST);
        CHECK(req.size() == 1 && req[0].dip == 0xffffffff && same_mac(req[0].dmac, BROADCAST) && req[0].sip == NEW &&
              req[0].ciaddr == NEW && !opt_of(req[0].opt, 54) && h.w[0]->dhcp4(0).state == Dhcp4::REBINDING);
        CHECK(c.wan[0].ip == NEW && h.mappings() == 300);
        h.clear();
        h.events();
        jump(h, t3 + 3600100 - h.now);
        CHECK(!c.wan[0].ip && h.sh.addr_gen[0] == 4 && h.mappings() == 0);
        CHECK(has_event(h.events(), "uplink wan: the DHCP lease of 100.70.1.9 ran out and was not renewed, the address is gone"));
        disc = sent4(h, DISCOVER);
        CHECK(disc.size() == 1 && !opt_of(disc[0].opt, 50));
        if (disc.size() != 1) return;
        h.clear();

        // A lease the router cannot use is said and left alone; it asks again a minute later.
        nic_wan(h, 0, mk_dhcp(h, 0, OFFER, disc[0].xid, NEW, SRV2, lease2, true), true);
        h.step();
        h.clear();
        nic_wan(h, 0, mk_dhcp(h, 0, ACK, disc[0].xid, NEW, SRV2, lease_opts(MASK24, 0, 3600), true), true);
        h.step();
        CHECK(!c.wan[0].ip && has_event(h.events(), "uplink wan: the DHCP lease of 100.70.1.9 names no gateway, not used"));
        run_for(h, 59000);
        CHECK(sent4(h, DISCOVER).empty());
        run_for(h, 1500);
        disc = sent4(h, DISCOVER);
        CHECK(disc.size() == 1);
        if (disc.size() != 1) return;
        h.clear();
        const rte_be32_t IN_LAN = IP4(192, 168, 10, 200);
        nic_wan(h, 0, mk_dhcp(h, 0, OFFER, disc[0].xid, IN_LAN, LAN_IP, lease_opts(MASK24, IP4(192, 168, 10, 254), 3600), true), true);
        h.step();
        h.clear();
        nic_wan(h, 0, mk_dhcp(h, 0, ACK, disc[0].xid, IN_LAN, LAN_IP, lease_opts(MASK24, IP4(192, 168, 10, 254), 3600), true), true);
        h.step();
        CHECK(!c.wan[0].ip && has_event(h.events(), "uplink wan: the DHCP lease of 192.168.10.200/24 overlaps a LAN network, not used"));
        CHECK(h.w[0]->dhcp4(0).state == Dhcp4::INIT);
        jump(h, 61000);
        CHECK(lease4(h, 0, LEASED, MASK22, SRV));
        h.events();

        // The link goes down and comes back: the address stays in use while it is asked for again
        // from the start, naming it; given again, nothing changes for the traffic.
        CHECK(nat_round(h, LEASED, 20, 9000) == 20);
        const unsigned maps2 = h.mappings();
        h.sh.link_state[1] = 2;
        run_for(h, 3000);
        CHECK(h.out.empty() && c.wan[0].ip == LEASED);
        h.sh.link_state[1] = 1;
        run_for(h, 200);
        disc = sent4(h, DISCOVER);
        CHECK(disc.size() == 1 && opt_is(disc[0].opt, 50, ip_bytes(LEASED)) && disc[0].sip == 0 && c.wan[0].ip == LEASED);
        if (disc.size() != 1) return;
        h.clear();
        CHECK(nat_round(h, LEASED, 20, 9000) == 20 && h.mappings() == maps2);
        const Opts lease3 = lease_opts(MASK22, SRV, 7200);
        nic_wan(h, 0, mk_dhcp(h, 0, OFFER, disc[0].xid, LEASED, SRV, lease3, false));
        h.step();
        req = sent4(h, REQUEST);
        CHECK(req.size() == 1 && req[0].ciaddr == 0 && opt_is(req[0].opt, 50, ip_bytes(LEASED)));
        h.clear();
        const uint32_t gen = h.sh.addr_gen[0];
        nic_wan(h, 0, mk_dhcp(h, 0, ACK, disc[0].xid, LEASED, SRV, lease3, false));
        h.step();
        CHECK(h.w[0]->dhcp4(0).state == Dhcp4::BOUND && h.w[0]->dhcp4(0).lease_s == 7200 && h.sh.addr_gen[0] == gen &&
              h.mappings() == maps2 && h.events().empty());
        CHECK(std::string(h.sh.status4[0]) == "wan 100.64.3.7/22 gateway 100.64.0.1 (DHCP, lease 7200 s)");
        CHECK(nat_round(h, LEASED, 20, 9000) == 20 && h.mappings() == maps2 && mismatches(h) == 0);
        // A link that stays down until the lease ends: the address goes, and nothing is sent into the void.
        h.sh.link_state[1] = 2;
        jump(h, 7201000);
        CHECK(!c.wan[0].ip && h.out.empty() && h.mappings() == 0);
        CHECK(h.total().handoff_drop == 0);
    }
    {   // With a DMZ host: UDP port 68 of the address stays the client's, the rest goes to the host.
        Harness h(2, false, 1024, 65535, true, dhcp_dmz);
        CHECK(lease4(h, 0, LEASED, MASK22, SRV));
        const uint64_t dmz = h.total().dmz;
        nic_wan(h, 0, mk_udp(h, WAN, 0x99, R1, 4000, LEASED, 68));
        h.step();
        CHECK(h.out.empty() && h.total().dmz == dmz);
        nic_wan(h, 0, mk_udp(h, WAN, 0x99, R1, 4000, LEASED, 69));
        CHECK(h.out.size() == 1 && dst(h.out[0].m) == B && dport(h.out[0].m) == 69 && h.total().dmz == dmz + 1);
        h.clear();
        CHECK(mismatches(h) == 0);
    }
    {   // Two uplinks, the first by DHCP: while it has no address its hosts use the other one; with
        // the address, and its gateway answering, it is alive and they come back to it.
        Harness h(2, false, 1024, 65535, true, dhcp_dual);
        const Config& c = h.sh.cfg;
        CHECK((h.sh.up_mask.load() & 3) == 2 && h.sh.up_why[0].load() == UP_NO_ADDR);
        rte_be32_t X = 0;
        for (unsigned x = 30; x < 255 && !X; x++)
            if (c.pick(IP4(192, 168, 10, x), 3) == 0) X = IP4(192, 168, 10, x);
        h.sh.neigh.learn(LAN, X, MAC(last(X)), h.now, true);
        nic_rx(h, LAN, mk_udp(h, LAN, last(X), X, 5000, R1, 53));
        CHECK(h.out.size() == 1 && left_by(h, h.out[0], 1) && h.total().no_addr == 0);
        h.clear();
        for (int i = 0; i < 3; i++) { h.advance(1000); h.step(); h.in(0, gw_arp(h, 1)); }
        h.clear();
        CHECK((h.sh.up_mask.load() & 3) == 2);
        CHECK(lease4(h, 0, LEASED, MASK22, SRV));
        for (int i = 0; i < 5; i++) {
            h.advance(1000);
            h.step();
            h.in(0, gw_arp(h, 0));
            h.in(0, gw_arp(h, 1));
        }
        h.clear();
        CHECK((h.sh.up_mask.load() & 3) == 3);
        const rte_be32_t Y = host_on(h, 0, 3, last(X) + 1);  // a host without a mapping yet
        nic_rx(h, LAN, mk_udp(h, LAN, last(Y), Y, 5000, R1, 53));
        CHECK(h.out.size() == 1 && left_by(h, h.out[0], 0) && src(h.out[0].m) == LEASED);
        h.clear();
        CHECK(mismatches(h) == 0);
    }
}

// What a tagged or untagged frame carries: the EtherType inside, and where its packet starts.
static uint16_t inner(rte_mbuf* m, const uint8_t*& l3) {
    const uint8_t* d = rte_pktmbuf_mtod(m, const uint8_t*);
    const unsigned off = etype(m) == RTE_ETHER_TYPE_VLAN ? 4 : 0;
    l3 = d + 14 + off;
    return g16(d + 12 + off);
}

// A DHCPv6 message the router sent, taken apart, with the prefix of its IA_PD when it names one.
struct Dhcp6Seen {
    bool ok = false;
    int tci = -1;
    uint8_t type = 0, tclass = 0, hlim = 0;
    uint32_t xid = 0;
    In6 sip{}, dip{};
    rte_ether_addr smac{}, dmac{};
    Opts opt;
    bool ia = false, pfx = false;
    uint32_t iaid = 0, t1 = 0, t2 = 0, pref = 0, valid = 0;
    In6 prefix{};
    uint8_t plen = 0;
};
static Dhcp6Seen rd_dhcp6(rte_mbuf* m) {
    Dhcp6Seen d;
    if (etype(m) == RTE_ETHER_TYPE_VLAN) d.tci = pop(m);
    if (etype(m) != RTE_ETHER_TYPE_IPV6 || rte_pktmbuf_data_len(m) < 14 + 40 + 12) return d;
    const uint8_t* ip = iph(m);
    const uint8_t* u = l6h(m);
    if (ip[V6_NH] != IPPROTO_UDP || !csum6_ok(m) || g16(u) != 546 || g16(u + 2) != 547 || g16(u + 4) != plen6(m) ||
        14 + 40 + plen6(m) != rte_pktmbuf_pkt_len(m) || g16(u + UDP_CSUM) == 0)
        return d;
    d.tclass = static_cast<uint8_t>(ip[0] << 4 | ip[1] >> 4);
    d.hlim = ip[V6_HLIM];
    d.sip = src6(m);
    d.dip = dst6(m);
    d.smac = esrc(m);
    d.dmac = edst(m);
    const uint8_t* b = u + 8;
    const unsigned blen = plen6(m) - 8;
    d.type = b[0];
    d.xid = static_cast<uint32_t>(b[1]) << 16 | b[2] << 8 | b[3];
    unsigned o = 4;
    while (o + 4 <= blen) {
        const unsigned code = g16(b + o), len = g16(b + o + 2);
        if (o + 4 + len > blen) return d;
        d.opt.push_back({code, Bytes(b + o + 4, b + o + 4 + len)});
        o += 4 + len;
    }
    if (o != blen) return d;
    if (const Bytes* ia = opt_of(d.opt, 25); ia && ia->size() >= 12) {
        d.ia = true;
        d.iaid = g32(ia->data());
        d.t1 = g32(ia->data() + 4);
        d.t2 = g32(ia->data() + 8);
        if (ia->size() == 12 + 4 + 25 && g16(ia->data() + 12) == 26 && g16(ia->data() + 14) == 25) {
            d.pfx = true;
            d.pref = g32(ia->data() + 16);
            d.valid = g32(ia->data() + 20);
            d.plen = (*ia)[24];
            std::memcpy(d.prefix.b, ia->data() + 25, 16);
        }
    }
    d.ok = true;
    return d;
}
enum : uint8_t { SOLICIT = 1, ADVERTISE = 2, REQUEST6 = 3, RENEW = 5, REBIND = 6, REPLY = 7 };
static std::vector<Dhcp6Seen> sent6(Harness& h, uint8_t type) {
    std::vector<Dhcp6Seen> v;
    for (Out& o : h.out) {
        const uint8_t* l3;
        if (inner(o.m, l3) != RTE_ETHER_TYPE_IPV6 || l3[V6_NH] != IPPROTO_UDP || g16(l3 + 40 + 2) != 547) continue;
        Dhcp6Seen d = rd_dhcp6(o.m);
        if (d.ok && d.type == type) v.push_back(d);
    }
    return v;
}
// The ICMPv6 messages of one type the router sent on a port, each with the
// tag it left with (-1: none), which is taken off.
struct Icmp6Seen { rte_mbuf* m; int tci; };
static std::vector<Icmp6Seen> sent_icmp6(Harness& h, uint16_t port, uint8_t type) {
    std::vector<Icmp6Seen> v;
    for (Out& o : h.out) {
        const uint8_t* l3;
        if (o.port != port || inner(o.m, l3) != RTE_ETHER_TYPE_IPV6 || l3[V6_NH] != IPPROTO_ICMPV6 || l3[40] != type) continue;
        const int tci = etype(o.m) == RTE_ETHER_TYPE_VLAN ? pop(o.m) : -1;
        if (csum6_ok(o.m)) v.push_back({o.m, tci});
    }
    return v;
}
// The router advertisements sent to the LAN, with their prefix options (each
// points at its type byte).
struct RaSeen { int tci; uint16_t life; std::vector<const uint8_t*> prefixes, dns; };
static std::vector<RaSeen> sent_ra(Harness& h) {
    std::vector<RaSeen> v;
    for (const Icmp6Seen& s : sent_icmp6(h, 0, I6_RA)) {
        RaSeen r{s.tci, g16(l6h(s.m) + 6), {}, {}};
        const uint8_t* l4 = l6h(s.m);
        for (unsigned q = 16; q + 8 <= plen6(s.m) && l4[q + 1]; q += l4[q + 1] * 8u)
            if (l4[q] == 3) r.prefixes.push_back(l4 + q);
            else if (l4[q] == 25) r.dns.push_back(l4 + q);
        v.push_back(r);
    }
    return v;
}
// A prefix option: this /64, on-link and autonomous, with lifetimes of at most these and at least 10 s less.
static bool pfx_is(const uint8_t* p, const In6& prefix, uint32_t valid, uint32_t pref) {
    const uint32_t v = g32(p + 4), q = g32(p + 8);
    return p[1] == 4 && p[2] == 64 && p[3] == 0xc0 && std::memcmp(p + 16, prefix.b, 16) == 0 && v <= valid && v + 10 >= valid &&
           q <= pref && q + 10 >= pref;
}

static void o6(Bytes& b, unsigned code, const Bytes& v) {
    b.push_back(static_cast<uint8_t>(code >> 8));
    b.push_back(static_cast<uint8_t>(code));
    b.push_back(static_cast<uint8_t>(v.size() >> 8));
    b.push_back(static_cast<uint8_t>(v.size()));
    b.insert(b.end(), v.begin(), v.end());
}
static Bytes ia_prefix(const In6& p, uint8_t plen, uint32_t pref, uint32_t valid) {
    Bytes v = cat(u32_bytes(pref), u32_bytes(valid));
    v.push_back(plen);
    v.insert(v.end(), p.b, p.b + 16);
    Bytes o;
    o6(o, 26, v);
    return o;
}
static Bytes status6(uint16_t code) {
    Bytes o;
    o6(o, 13, {static_cast<uint8_t>(code >> 8), static_cast<uint8_t>(code)});
    return o;
}
// An IA_PD option for the one prefix the router asks for (IAID 1), with what it holds.
static Bytes ia_pd(uint32_t t1, uint32_t t2, const Bytes& inside) {
    Bytes o;
    o6(o, 25, cat(cat(cat(u32_bytes(1), u32_bytes(t1)), u32_bytes(t2)), inside));
    return o;
}
static const Bytes SRV_DUID{0, 3, 0, 1, 2, 0, 0, 0, 0xaa, 0x99};
// What the provider's DHCPv6 server (at the link-local address `sip`) answers the router, on its IPv6 uplink.
static rte_mbuf* mk_dhcp6(Harness& h, uint8_t type, uint32_t xid, const Bytes& client, const Bytes& opts, uint8_t smac = 0x99,
                          const In6& sip = GW6, const Bytes& server = SRV_DUID, const In6* to = nullptr) {
    const unsigned up = h.sh.cfg.up6;
    Bytes b{type, static_cast<uint8_t>(xid >> 16), static_cast<uint8_t>(xid >> 8), static_cast<uint8_t>(xid)};
    o6(b, 1, client);
    o6(b, 2, server);
    b = cat(b, opts);
    Bytes l4(8 + b.size());
    put<uint16_t>(&l4[0], RTE_BE16(547));
    put<uint16_t>(&l4[2], RTE_BE16(546));
    put<uint16_t>(&l4[4], rte_cpu_to_be_16(static_cast<uint16_t>(l4.size())));
    std::memcpy(&l4[8], b.data(), b.size());
    return by(h, up, seal6(mk_ip6(h, WAN, smac, sip, to ? *to : h.sh.ll6[h.sh.cfg.wan[up].port], IPPROTO_UDP, l4.data(),
                                  static_cast<unsigned>(l4.size()))));
}
// A router advertisement of the provider's router, to all nodes of the uplink.
static rte_mbuf* mk_wan_ra(Harness& h, uint8_t smac, const In6& sip, uint16_t life, bool lladdr = true) {
    uint8_t l4[24] = {};
    l4[0] = I6_RA;
    l4[4] = 64;
    put<uint16_t>(l4 + 6, rte_cpu_to_be_16(life));
    l4[16] = 1; l4[17] = 1;
    std::memcpy(l4 + 18, MAC(smac).addr_bytes, 6);
    const In6 all = IP6("ff02::1");
    const rte_ether_addr dm = mcast_mac(all);
    rte_mbuf* m = by(h, h.sh.cfg.up6, seal6(mk_ip6(h, WAN, smac, sip, all, IPPROTO_ICMPV6, l4, lladdr ? 24 : 16, 255)));
    rte_pktmbuf_mtod(m, rte_ether_hdr*)->dst_addr = dm;
    return m;
}

static const In6 P56 = IP6("2a01:cb00:1234:5600::"), Q56 = IP6("2a01:cb00:9999:aa00::"), PGW = IP6("fe80::1");
static const In6 ALL_DHCP = IP6("ff02::1:2");

static void pd_conf(Config& c) {
    must(conf(c, {"--lan-ip", "192.168.10.1/24", "--lan-ip6", "pd", "--lan-net", "20=192.168.20.1/24,pd:a1",
                  "--max-sessions", "4096", "--wan-ip", "dhcp", "--wan-dhcp6", "on"}), "pd_conf");
}
static void pd_static(Config& c) {
    must(conf(c, {"--lan-ip", "192.168.10.1/24", "--lan-ip6", "pd", "--lan-net", "20=192.168.20.1/24,pd:a1",
                  "--max-sessions", "4096", "--wan-ip", "203.0.113.2/24", "--wan-gw", "203.0.113.1", "--wan-gw6", "fe80::99",
                  "--wan-dhcp6", "on", "--wan-pd-hint", "0", "--wan-dhcp6-option", "1=hex:000200000de9,str:box",
                  "--wan-dhcp6-option", "6=hex:0017"}), "pd_static");
}

static void test_dhcp6_pd() {
    {   // Global defaults, a network override, and invalid DNS settings.
        Config c;
        auto settings = [&](const char* value) {
            return conf(c, {"--lan-ip", "192.168.10.1/24", "--lan-ip6", "fd00:10::1/64",
                            "--wan-ip", "203.0.113.2/24", "--wan-gw", "203.0.113.1", "--wan-gw6", "fe80::1",
                            "--ra-dns", "fd00::53", "--ra-dns", value});
        };
        CHECK(settings("lan none") && c.dns6(0).servers[0].zero() && c.ra_dns.servers[0] == IP6("fd00::53"));
        CHECK(!settings("uplink"));  // no provider DHCPv6 client
        CHECK(!settings("missing fd00::53"));
        CHECK(!settings("lan ff02::1"));
        CHECK(!settings("fd00::1,fd00::2,fd00::3,fd00::4"));
    }
    {   // Address by DHCP, then the prefix, then the gateway from its advertisement; two LAN networks.
        Harness h(2, false, 1024, 65535, true, [](Config& cfg) {
            must(conf(cfg, {"--lan-ip", "192.168.10.1/24", "--lan-ip6", "pd", "--lan-net", "20=192.168.20.1/24,pd:a1",
                       "--max-sessions", "4096", "--wan-ip", "dhcp", "--wan-dhcp6", "on",
                       "--ra-dns", "uplink", "--ra-dns", "vlan20 fd00::53,fd00::54"}), "pd_dns");
        });
        const Config& c = h.sh.cfg;
        const rte_ether_addr rmac = h.sh.mac[1];
        const In6 ll = h.sh.ll6[1];
        const Bytes duid = cat({0, 3, 0, 1}, mac_bytes(rmac));
        CHECK(c.dyn && c.v6 && c.wan[0].dhcp6 && c.wan[0].gw6_auto && c.wan[0].gw6.zero() && c.wan[0].pd_hint == 56 && c.nlan == 2 &&
              c.lan[0].pd && c.lan[0].pd_id == 0 && c.lan[1].pd && c.lan[1].pd_id == 0xa1 && !c.lan[0].plen6 && !c.lan[1].plen6);
        CHECK(h.w[0]->dhcp6().state == Dhcp6::WAIT4);
        const In6 H = IP6("2a01:cb00:1234:5600::25"), H2 = IP6("2a01:cb00:1234:56a1::30");
        h.sh.neigh6.learn(LAN, H, MAC(0x25), h.now, true);
        h.sh.neigh6.learn(LAN, H2, MAC(0x30), h.now, true);
        // Without a prefix the LAN has no IPv6: nothing is advertised, nothing is routed.
        h.in(0, mk_udp6(h, LAN, 0x25, H, 5000, R6a, 53));
        CHECK(h.out.empty() && h.total().spoof == 1);
        h.in(0, mk_rs(h, LAN, 0x25));
        CHECK(h.out.empty());
        // The first thing asked: the IPv4 address, and who the router of the link is. No DHCPv6 yet.
        jump(h, 100);
        CHECK(sent4(h, DISCOVER).size() == 1 && sent6(h, SOLICIT).empty() && sent_ra(h).empty());
        auto rs = sent_icmp6(h, 1, I6_RS);
        CHECK(rs.size() == 1 && h.out.size() == 2);
        if (rs.size() == 1) {
            rte_mbuf* m = rs[0].m;
            const uint8_t* lla = nd_opt(m, 8, 1);
            CHECK(rs[0].tci == -1 && src6(m) == ll && dst6(m) == IP6("ff02::2") && iph(m)[V6_HLIM] == 255 && plen6(m) == 16 &&
                  same_mac(edst(m), rte_ether_addr{{0x33, 0x33, 0, 0, 0, 2}}) && same_mac(esrc(m), rmac) && lla &&
                  std::memcmp(lla, rmac.addr_bytes, 6) == 0);
        }
        h.clear();
        run_for(h, 2000);
        CHECK(sent6(h, SOLICIT).empty() && h.w[0]->dhcp6().state == Dhcp6::WAIT4);
        CHECK(lease4(h, 0, LEASED, MASK22, SRV));
        h.events();
        run_for(h, 300);
        auto sol = sent6(h, SOLICIT);
        CHECK(sol.size() == 1);
        if (sol.size() != 1) return;
        const uint32_t x1 = sol[0].xid;
        CHECK(sol[0].tci == -1 && same_mac(sol[0].dmac, rte_ether_addr{{0x33, 0x33, 0, 1, 0, 2}}) && same_mac(sol[0].smac, rmac) &&
              sol[0].sip == ll && sol[0].dip == ALL_DHCP && sol[0].hlim == 1 && sol[0].tclass == 0xc0 && x1 < (1u << 24));
        CHECK(sol[0].opt.size() == 4 && opt_is(sol[0].opt, 1, duid) && !opt_of(sol[0].opt, 2) && opt_is(sol[0].opt, 8, {0, 0}) &&
              opt_is(sol[0].opt, 6, {0, 23, 0, 24}));
        CHECK(sol[0].ia && sol[0].iaid == 1 && sol[0].t1 == 0 && sol[0].t2 == 0 && sol[0].pfx && sol[0].plen == 56 &&
              sol[0].prefix.zero() && sol[0].pref == 0 && sol[0].valid == 0);
        CHECK(has_event(h.events(), "uplink wan: asking for an IPv6 prefix by DHCPv6"));
        // Nobody answers: again after a second, a tenth more or less, saying how long it has been asking.
        h.clear();
        run_for(h, 1200);
        sol = sent6(h, SOLICIT);
        CHECK(sol.size() == 1 && sol[0].xid == x1);
        if (sol.size() == 1) {
            const Bytes* el = opt_of(sol[0].opt, 8);
            CHECK(el && el->size() == 2 && g16(el->data()) >= 80 && g16(el->data()) <= 120);
        }
        h.clear();

        // Answers for another client, without a prefix, or to another exchange are not taken.
        const Bytes offer = ia_pd(300, 480, ia_prefix(P56, 56, 600, 1200));
        const uint64_t rx = h.total().dhcp_rx;
        h.in(1, mk_dhcp6(h, ADVERTISE, x1, cat({0, 3, 0, 1}, mac_bytes(MAC(0x55))), offer));
        h.in(1, mk_dhcp6(h, ADVERTISE, x1, duid, ia_pd(0, 0, status6(6))));
        h.in(1, mk_dhcp6(h, ADVERTISE, x1 ^ 1, duid, offer));
        h.in(1, mk_dhcp6(h, REPLY, x1, duid, offer));
        h.step();
        CHECK(h.out.empty() && h.total().dhcp_rx == rx + 2 && h.w[0]->dhcp6().state == Dhcp6::SOLICIT);
        // The offer, received by worker 1: handed to worker 0, which asks that server for the prefix at once.
        const uint64_t ho = h.total().handoff;
        h.in(1, mk_dhcp6(h, ADVERTISE, x1, duid, offer));
        CHECK(h.out.empty() && h.total().handoff == ho + 1);
        h.step();
        auto rq = sent6(h, REQUEST6);
        CHECK(rq.size() == 1 && h.out.size() == 1);
        if (rq.size() != 1) return;
        CHECK(rq[0].xid != x1 && rq[0].dip == ALL_DHCP && opt_is(rq[0].opt, 1, duid) && opt_is(rq[0].opt, 2, SRV_DUID) &&
              rq[0].pfx && rq[0].plen == 56 && rq[0].prefix == P56 && h.w[0]->dhcp6().state == Dhcp6::REQUEST);
        h.clear();
        const uint64_t t_bound = h.now;
        Bytes with_dns = offer;
        o6(with_dns, 23, Bytes(R6a.b, R6a.b + 16));
        h.in(0, mk_dhcp6(h, REPLY, rq[0].xid, duid, with_dns));
        h.step();
        CHECK(h.w[0]->dhcp6().state == Dhcp6::BOUND && h.w[0]->dhcp6().plen == 56 && h.w[0]->dhcp6().prefix == P56);
        // Each LAN network has its /64 of the prefix, the router at ::1 ...
        CHECK(c.lan[0].plen6 == 64 && c.lan[0].ip6 == IP6("2a01:cb00:1234:5600::1") && c.lan[1].plen6 == 64 &&
              c.lan[1].ip6 == IP6("2a01:cb00:1234:56a1::1"));
        auto ev = h.events();
        CHECK(has_event(ev, "uplink wan: IPv6 prefix 2a01:cb00:1234:5600::/56 delegated by DHCPv6, valid 1200 s, preferred 600 s") &&
              has_event(ev, "LAN network 0: IPv6 address 2a01:cb00:1234:5600::1/64, from the delegated prefix") &&
              has_event(ev, "LAN network 1: IPv6 address 2a01:cb00:1234:56a1::1/64, from the delegated prefix"));
        CHECK(std::string(h.sh.status6) == "wan prefix 2a01:cb00:1234:5600::/56 (DHCPv6), no IPv6 gateway yet");
        // ... and its hosts are told at once, with the lifetimes of the delegation. The router is
        // not yet a way out: it has no gateway.
        auto ra = sent_ra(h);
        CHECK(ra.size() == 2 && h.out.size() == 2);
        if (ra.size() != 2) return;
        CHECK(ra[0].dns.size() == 1 && g32(ra[0].dns[0] + 4) == 1200 && ld6(ra[0].dns[0] + 8) == R6a);
        CHECK(ra[1].dns.size() == 1 && ra[1].dns[0][1] == 5 && ld6(ra[1].dns[0] + 24) == IP6("fd00::54"));
        CHECK(ra[0].tci == -1 && ra[0].life == 0 && ra[0].prefixes.size() == 1 && pfx_is(ra[0].prefixes[0], P56, 1200, 600));
        CHECK(ra[1].tci == 20 && ra[1].life == 0 && ra[1].prefixes.size() == 1 &&
              pfx_is(ra[1].prefixes[0], IP6("2a01:cb00:1234:56a1::"), 1200, 600));
        h.clear();
        const uint64_t na = h.total().no_addr;
        h.in(0, mk_udp6(h, LAN, 0x25, H, 5000, R6a, 53));
        CHECK(h.out.empty() && h.total().no_addr == na + 1);

        // The provider's router advertises itself: it is the gateway. One that says it is no default router is not.
        h.in(1, mk_wan_ra(h, 0x77, PGW, 0));
        h.in(1, mk_wan_ra(h, 0x76, IP6("2001:db8::1"), 1800));
        h.step();
        CHECK(c.wan[0].gw6.zero() && h.out.empty());
        h.in(1, mk_wan_ra(h, 0x77, PGW, 1800));
        h.step();
        CHECK(c.wan[0].gw6 == PGW && known6(h, WAN, PGW, 0x77));
        CHECK(has_event(h.events(), "uplink wan: IPv6 gateway fe80::1, from its router advertisement"));
        CHECK(std::string(h.sh.status6) == "wan prefix 2a01:cb00:1234:5600::/56 (DHCPv6), IPv6 gateway fe80::1");
        ra = sent_ra(h);
        CHECK(ra.size() == 2 && ra[0].life == 1800 && ra[1].life == 1800 && h.out.size() == 2);  // the hosts are told at once
        h.clear();
        // Routed both ways, addresses untouched; the answer finds the network of its host.
        h.in(0, mk_udp6(h, LAN, 0x25, H, 5000, R6a, 53));
        CHECK(h.out.size() == 1 && h.out[0].port == 1 && src6(h.out[0].m) == H && dst6(h.out[0].m) == R6a &&
              same_mac(edst(h.out[0].m), MAC(0x77)) && csum6_ok(h.out[0].m));
        h.clear();
        h.in(0, mk_udp6(h, WAN, 0x77, R6a, 53, H, 5000));
        CHECK(h.out.size() == 1 && h.out[0].port == 0 && dst6(h.out[0].m) == H && same_mac(edst(h.out[0].m), MAC(0x25)));
        h.clear();
        h.in(0, on_net(h, 1, mk_udp6(h, LAN, 0x30, H2, 5000, R6a, 53)));
        CHECK(h.out.size() == 1 && h.out[0].port == 1 && src6(h.out[0].m) == H2);
        h.clear();
        h.in(0, mk_udp6(h, WAN, 0x77, R6a, 53, H2, 5000));
        CHECK(h.out.size() == 1 && h.out[0].port == 0 && take_tag(h.out[0].m, 20) && dst6(h.out[0].m) == H2);
        h.clear();
        // The rest of the delegated prefix is on no network: not sent back to the provider, who would send it again.
        const uint64_t nfu = h.total().not_for_us, spoof = h.total().spoof;
        h.in(0, mk_udp6(h, WAN, 0x77, R6a, 53, IP6("2a01:cb00:1234:56ff::1"), 5000));
        CHECK(h.out.empty() && h.total().not_for_us == nfu + 1);
        h.in(0, mk_udp6(h, LAN, 0x25, A6, 5000, R6a, 53));  // a source that is not of the network
        CHECK(h.out.empty() && h.total().spoof == spoof + 1);
        CHECK(mismatches(h) == 0);

        // What the hosts are told goes down with the time left.
        h.advance(100000);
        h.in(0, mk_rs(h, LAN, 0x25));
        ra = sent_ra(h);
        CHECK(ra.size() == 1 && ra[0].prefixes.size() == 1 && pfx_is(ra[0].prefixes[0], P56, 1100, 500));
        h.clear();

        // T1: renewed with the server that delegated. The same prefix again changes nothing but the lifetimes.
        jump(h, t_bound + 299000 - h.now);
        CHECK(sent6(h, RENEW).empty() && h.w[0]->dhcp6().state == Dhcp6::BOUND);
        h.clear();
        jump(h, 1200);
        auto rn = sent6(h, RENEW);
        CHECK(rn.size() == 1 && h.w[0]->dhcp6().state == Dhcp6::RENEW);
        if (rn.size() != 1) return;
        CHECK(opt_is(rn[0].opt, 2, SRV_DUID) && opt_is(rn[0].opt, 1, duid) && rn[0].pfx && rn[0].plen == 56 && rn[0].prefix == P56 &&
              rn[0].xid != rq[0].xid);
        h.clear();
        h.events();
        Bytes changed = offer;
        o6(changed, 23, Bytes(R6b.b, R6b.b + 16));
        h.in(0, mk_dhcp6(h, REPLY, rn[0].xid, duid, changed));
        h.step();
        ra = sent_ra(h);
        CHECK(ra.size() == 2 && ra[0].dns.size() == 2 && g32(ra[0].dns[0] + 4) == 0 && ld6(ra[0].dns[0] + 8) == R6a &&
              g32(ra[0].dns[1] + 4) == 1200 && ld6(ra[0].dns[1] + 8) == R6b && ra[1].dns.size() == 1);
        h.clear();
        const uint64_t t_bound2 = h.now;
        CHECK(h.w[0]->dhcp6().state == Dhcp6::BOUND && h.events().empty() && h.out.empty() &&
              c.lan[0].ip6 == IP6("2a01:cb00:1234:5600::1") && !c.lan[0].old6_until_ms);
        h.advance(2000);
        h.in(0, mk_rs(h, LAN, 0x25));
        ra = sent_ra(h);
        CHECK(ra.size() == 1 && ra[0].prefixes.size() == 1 && pfx_is(ra[0].prefixes[0], P56, 1198, 598));
        h.clear();

        // The next renewal takes the prefix back and gives another one, for ever. The networks move
        // to it, and their hosts are told for two hours not to use the old addresses any more.
        jump(h, t_bound2 + 301000 - h.now);
        rn = sent6(h, RENEW);
        CHECK(rn.size() == 1);
        if (rn.size() != 1) return;
        h.clear();
        h.in(0, mk_dhcp6(h, REPLY, rn[0].xid, duid,
                         ia_pd(0, 0, cat(ia_prefix(P56, 56, 0, 0), ia_prefix(Q56, 56, 0xffffffff, 0xffffffff)))));
        h.step();
        CHECK(h.w[0]->dhcp6().state == Dhcp6::BOUND && h.w[0]->dhcp6().prefix == Q56);
        CHECK(c.lan[0].ip6 == IP6("2a01:cb00:9999:aa00::1") && c.lan[1].ip6 == IP6("2a01:cb00:9999:aaa1::1") &&
              c.lan[0].old6 == IP6("2a01:cb00:1234:5600::1") && c.lan[0].old_plen6 == 64 && c.lan[0].old6_until_ms == h.now + 7200000);
        ev = h.events();
        CHECK(has_event(ev, "uplink wan: IPv6 prefix 2a01:cb00:9999:aa00::/56 delegated by DHCPv6, valid for ever, preferred for ever") &&
              has_event(ev, "LAN network 0: IPv6 address 2a01:cb00:9999:aa00::1/64, from the delegated prefix"));
        ra = sent_ra(h);
        CHECK(ra.size() == 2);
        if (ra.size() != 2) return;
        CHECK(ra[0].life == 1800 && ra[0].prefixes.size() == 2 && pfx_is(ra[0].prefixes[0], Q56, 2592000, 604800) &&
              pfx_is(ra[0].prefixes[1], P56, 7200, 0));
        CHECK(ra[1].tci == 20 && ra[1].prefixes.size() == 2 && pfx_is(ra[1].prefixes[0], IP6("2a01:cb00:9999:aaa1::"), 2592000, 604800) &&
              pfx_is(ra[1].prefixes[1], IP6("2a01:cb00:1234:56a1::"), 7200, 0));
        h.clear();
        const In6 HQ = IP6("2a01:cb00:9999:aa00::25");
        h.sh.neigh6.learn(LAN, HQ, MAC(0x25), h.now, true);
        const uint64_t spoof2 = h.total().spoof;
        h.in(0, mk_udp6(h, LAN, 0x25, H, 5001, R6a, 53));
        CHECK(h.out.empty() && h.total().spoof == spoof2 + 1);
        h.in(0, mk_udp6(h, LAN, 0x25, HQ, 5001, R6a, 53));
        CHECK(h.out.size() == 1 && h.out[0].port == 1 && src6(h.out[0].m) == HQ);
        h.clear();
        // Two hours later the old prefix is no longer named, and a delegation without end is never renewed.
        h.in(1, mk_wan_ra(h, 0x77, PGW, 9000));
        h.step();
        h.clear();
        jump(h, 7201000);
        CHECK(sent6(h, RENEW).empty() && sent6(h, REBIND).empty() && sent6(h, SOLICIT).empty() &&
              h.w[0]->dhcp6().state == Dhcp6::BOUND);
        h.clear();
        h.advance(2000);
        h.in(0, mk_rs(h, LAN, 0x25));
        ra = sent_ra(h);
        CHECK(ra.size() == 1 && ra[0].life == 1800 && ra[0].prefixes.size() == 1 && pfx_is(ra[0].prefixes[0], Q56, 2592000, 604800));
        h.clear();
        h.events();

        // The gateway. Another router of the link is not taken while the one in use advertises itself.
        h.in(1, mk_wan_ra(h, 0x78, IP6("fe80::2"), 1800));
        h.step();
        CHECK(c.wan[0].gw6 == PGW && h.events().empty());
        for (bool option : {false, true}) {
            h.in(1, mk_wan_ra(h, 0x78, PGW, 0, option));
            h.step();
            CHECK(c.wan[0].gw6 == PGW && h.events().empty());
        }
        // It says it is going away: forgotten, the hosts are told, and the link is asked who is there.
        h.advance(200);
        h.in(1, mk_wan_ra(h, 0x77, PGW, 0));
        h.step();
        CHECK(c.wan[0].gw6.zero() && has_event(h.events(), "uplink wan: the IPv6 gateway fe80::1 says it is going away"));
        CHECK(sent_icmp6(h, 1, I6_RS).size() == 1);
        ra = sent_ra(h);
        CHECK(ra.size() == 2 && ra[0].life == 0 && ra[0].prefixes.size() == 1 && ra[1].life == 0);
        h.clear();
        const uint64_t na2 = h.total().no_addr;
        h.in(0, mk_udp6(h, LAN, 0x25, HQ, 5002, R6a, 53));
        CHECK(h.out.empty() && h.total().no_addr == na2 + 1);
        // Asked three times at 4 seconds, then every 30.
        run_for(h, 8300);
        CHECK(sent_icmp6(h, 1, I6_RS).size() == 2);
        h.clear();
        run_for(h, 25000);
        CHECK(sent_icmp6(h, 1, I6_RS).size() == 1);
        h.clear();
        run_for(h, 30000);
        CHECK(sent_icmp6(h, 1, I6_RS).size() == 1);
        h.clear();
        // The other router answers, without its link-layer address: taken, and asked for it.
        h.in(1, mk_wan_ra(h, 0x78, IP6("fe80::2"), 30, false));
        h.step();
        CHECK(c.wan[0].gw6 == IP6("fe80::2") && has_event(h.events(), "uplink wan: IPv6 gateway fe80::2, from its router advertisement"));
        auto ns = sent_icmp6(h, 1, I6_NS);
        CHECK(ns.size() == 1 && ld6(l6h(ns[0].m) + 8) == IP6("fe80::2"));
        ra = sent_ra(h);
        CHECK(ra.size() == 2 && ra[0].life == 1800);
        h.clear();
        run_for(h, 29000);
        CHECK(sent_icmp6(h, 1, I6_RS).empty() && c.wan[0].gw6 == IP6("fe80::2"));  // nothing to ask while there is one
        // It stops advertising itself: forgotten when the lifetime it gave is over, and the link is asked again.
        run_for(h, 2000);
        CHECK(sent_icmp6(h, 1, I6_RS).size() == 1);
        CHECK(c.wan[0].gw6.zero() && has_event(h.events(), "uplink wan: the IPv6 gateway fe80::2 no longer advertises itself"));
        CHECK(h.total().handoff_drop == 0 && mismatches(h) == 0);
    }
    {   // A static IPv4 address and gateway, an identifier and a list of wishes given, no length
        // wished for. Then: a server that forgot the delegation, one that stops answering, a
        // prefix too short for a network, the link down and up.
        Harness h(1, false, 1024, 65535, true, pd_static);
        const Config& c = h.sh.cfg;
        const Bytes duid = cat({0, 2, 0, 0, 0x0d, 0xe9}, {'b', 'o', 'x'});
        CHECK(c.dyn && !c.wan[0].dhcp && !c.wan[0].gw6_auto && c.wan[0].gw6 == GW6 && h.w[0]->dhcp6().state == Dhcp6::INIT);
        jump(h, 100);
        auto sol = sent6(h, SOLICIT);
        CHECK(sol.size() == 1 && sent_icmp6(h, 1, I6_RS).empty() && sent4(h, DISCOVER).empty());
        if (sol.size() != 1) return;
        CHECK(opt_is(sol[0].opt, 1, duid) && opt_is(sol[0].opt, 6, {0, 0x17}) && sol[0].ia && !sol[0].pfx && sol[0].opt.size() == 4);
        h.clear();
        // The lifetimes without T1 and T2: the client takes half and four fifths of the preferred one.
        const Bytes offer = ia_pd(0, 0, ia_prefix(P56, 56, 600, 1200));
        h.in(0, mk_dhcp6(h, ADVERTISE, sol[0].xid, duid, offer));
        h.step();
        auto rq = sent6(h, REQUEST6);
        CHECK(rq.size() == 1);
        if (rq.size() != 1) return;
        h.clear();
        h.in(0, mk_dhcp6(h, REPLY, rq[0].xid, duid, offer));
        h.step();
        uint64_t t0 = h.now;
        CHECK(h.w[0]->dhcp6().state == Dhcp6::BOUND && c.lan[0].ip6 == IP6("2a01:cb00:1234:5600::1"));
        auto ra = sent_ra(h);
        CHECK(ra.size() == 2 && ra[0].life == 1800 && ra[0].prefixes.size() == 1);  // the gateway is known: a way out at once
        h.clear();
        h.events();
        jump(h, t0 + 299000 - h.now);
        CHECK(sent6(h, RENEW).empty());
        jump(h, 1200);
        auto rn = sent6(h, RENEW);
        CHECK(rn.size() == 1);
        if (rn.size() != 1) return;
        h.clear();
        // The server knows of no such delegation: the prefix stays while it is asked for again from
        // the start, 10 seconds later, naming it.
        h.in(0, mk_dhcp6(h, REPLY, rn[0].xid, duid, ia_pd(0, 0, status6(3))));
        h.step();
        CHECK(has_event(h.events(), "uplink wan: the DHCPv6 server gave no usable prefix (status 3)") && c.lan[0].plen6 == 64 &&
              h.w[0]->dhcp6().plen == 56 && h.out.empty());
        run_for(h, 9700);
        CHECK(sent6(h, SOLICIT).empty());
        run_for(h, 500);
        sol = sent6(h, SOLICIT);
        CHECK(sol.size() == 1 && sol[0].pfx && sol[0].plen == 56 && sol[0].prefix == P56);
        if (sol.size() != 1) return;
        h.clear();
        h.in(0, mk_dhcp6(h, ADVERTISE, sol[0].xid, duid, offer));
        h.step();
        rq = sent6(h, REQUEST6);
        CHECK(rq.size() == 1);
        if (rq.size() != 1) return;
        h.clear();
        h.in(0, mk_dhcp6(h, REPLY, rq[0].xid, duid, offer));
        h.step();
        t0 = h.now;
        CHECK(h.w[0]->dhcp6().state == Dhcp6::BOUND && h.events().empty() && c.lan[0].ip6 == IP6("2a01:cb00:1234:5600::1") &&
              !c.lan[0].old6_until_ms && sent_ra(h).empty());
        h.clear();

        // Nobody answers any more. T1: to the server, again after 10 seconds and then twice as long
        // each time; T2: to any server; the end of the valid lifetime: the prefix is gone.
        jump(h, t0 + 301000 - h.now);
        CHECK(sent6(h, RENEW).size() == 1);
        h.clear();
        run_for(h, 8500);
        CHECK(sent6(h, RENEW).empty());
        run_for(h, 3000);
        CHECK(sent6(h, RENEW).size() == 1);
        h.clear();
        run_for(h, 13000);
        CHECK(sent6(h, RENEW).empty());
        run_for(h, 12000);
        rn = sent6(h, RENEW);
        CHECK(rn.size() == 1);
        if (rn.size() == 1) {
            const Bytes* el = opt_of(rn[0].opt, 8);
            CHECK(el && el->size() == 2 && g16(el->data()) >= 2400 && g16(el->data()) <= 3700);
        }
        h.clear();
        jump(h, t0 + 481000 - h.now);
        auto rb = sent6(h, REBIND);
        CHECK(rb.size() == 1 && sent6(h, RENEW).empty() && h.w[0]->dhcp6().state == Dhcp6::REBIND);
        if (rb.size() == 1) CHECK(!opt_of(rb[0].opt, 2) && opt_is(rb[0].opt, 1, duid) && rb[0].pfx && rb[0].prefix == P56);
        h.clear();
        jump(h, t0 + 1199000 - h.now);
        CHECK(c.lan[0].plen6 == 64);
        h.clear();
        h.events();
        jump(h, 1200);
        CHECK(c.lan[0].plen6 == 0 && c.lan[1].plen6 == 0 && c.lan[0].old6 == IP6("2a01:cb00:1234:5600::1") && h.w[0]->dhcp6().plen == 0);
        CHECK(has_event(h.events(), "uplink wan: the delegated prefix 2a01:cb00:1234:5600::/56 ran out and was not renewed, it is gone"));
        CHECK(std::string(h.sh.status6) == "wan no prefix yet (DHCPv6), IPv6 gateway fe80::99");
        sol = sent6(h, SOLICIT);
        CHECK(sol.size() == 1 && !sol[0].pfx);
        // The hosts are told: no way out by this router, and the addresses of the prefix are not to be used.
        ra = sent_ra(h);
        CHECK(ra.size() == 2);
        if (ra.size() == 2) CHECK(ra[0].life == 0 && ra[0].prefixes.size() == 1 && pfx_is(ra[0].prefixes[0], P56, 7200, 0) && ra[1].life == 0);
        h.clear();
        const In6 H = IP6("2a01:cb00:1234:5600::25");
        h.sh.neigh6.learn(LAN, H, MAC(0x25), h.now, true);
        h.in(0, mk_udp6(h, LAN, 0x25, H, 5000, R6a, 53));
        CHECK(h.out.empty() && h.total().spoof == 1);
        if (sol.size() != 1) return;

        // A /64 is delegated: the network numbered 0 has it, the one numbered a1 cannot.
        const In6 R64 = IP6("2a01:cb00:77:1::");
        const Bytes small = ia_pd(0, 0, ia_prefix(R64, 64, 600, 1200));
        h.in(0, mk_dhcp6(h, ADVERTISE, sol[0].xid, duid, small));
        h.step();
        rq = sent6(h, REQUEST6);
        CHECK(rq.size() == 1 && rq[0].plen == 64 && rq[0].prefix == R64);
        if (rq.size() != 1) return;
        h.clear();
        h.in(0, mk_dhcp6(h, REPLY, rq[0].xid, duid, small));
        h.step();
        CHECK(c.lan[0].plen6 == 64 && c.lan[0].ip6 == IP6("2a01:cb00:77:1::1") && c.lan[1].plen6 == 0);
        auto ev = h.events();
        CHECK(has_event(ev, "LAN network 0: IPv6 address 2a01:cb00:77:1::1/64, from the delegated prefix") &&
              has_event(ev, "LAN network 1: its number pd:a1 does not fit in the delegated /64, no IPv6 there"));
        ra = sent_ra(h);
        CHECK(ra.size() == 2);
        if (ra.size() == 2)
            CHECK(ra[0].life == 1800 && ra[0].prefixes.size() == 2 && pfx_is(ra[0].prefixes[0], R64, 1200, 600) &&
                  pfx_is(ra[0].prefixes[1], P56, 7200, 0) && ra[1].life == 0 && ra[1].prefixes.size() == 1);
        h.clear();

        // The link goes down and comes back: the prefix stays while it is asked for again, naming it.
        h.sh.link_state[1] = 2;
        run_for(h, 2000);
        CHECK(sent6(h, SOLICIT).empty() && sent6(h, RENEW).empty());
        h.sh.link_state[1] = 1;
        run_for(h, 300);
        sol = sent6(h, SOLICIT);
        CHECK(sol.size() == 1 && sol[0].pfx && sol[0].plen == 64 && sol[0].prefix == R64 && c.lan[0].plen6 == 64);
        h.clear();
        if (sol.size() != 1) return;
        h.events();
        h.in(0, mk_dhcp6(h, ADVERTISE, sol[0].xid, duid, small));
        h.step();
        rq = sent6(h, REQUEST6);
        CHECK(rq.size() == 1);
        if (rq.size() != 1) return;
        h.clear();
        h.in(0, mk_dhcp6(h, REPLY, rq[0].xid, duid, small));
        h.step();
        CHECK(h.w[0]->dhcp6().state == Dhcp6::BOUND && h.events().empty() && c.lan[0].ip6 == IP6("2a01:cb00:77:1::1"));
        h.clear();
        // The server ends the delegation itself: valid lifetime 0.
        jump(h, 301000);
        auto rn2 = sent6(h, RENEW);
        CHECK(rn2.size() == 1);
        if (rn2.size() != 1) return;
        h.clear();
        h.in(0, mk_dhcp6(h, REPLY, rn2[0].xid, duid, ia_pd(0, 0, ia_prefix(R64, 64, 0, 0))));
        h.step();
        CHECK(c.lan[0].plen6 == 0 && h.w[0]->dhcp6().plen == 0 &&
              has_event(h.events(), "uplink wan: the DHCPv6 server ended the delegation of 2a01:cb00:77:1::/64"));
    }
}

// A provider that knows its own box: the MAC address of the box on the uplink, the options it
// sends, and a priority of their own for what the router says itself, while the traffic keeps
// the priority of the VLAN. (The values of the authentication option are made up.)
static const char* const BOX_CLASS = "FSVDSL_livebox.Internet.softathome.Livebox7";
static void box_conf(Config& c) {
    must(conf(c, {"--lan-ip", "192.168.10.1/24", "--lan-ip6", "pd", "--max-sessions", "4096", "--wan-vlan", "832",
                  "--wan-mac", "02:11:22:33:44:55", "--wan-ip", "dhcp", "--wan-dhcp-prio", "6", "--wan-nd-prio", "6",
                  "--wan-dhcp-option", "60=str:sagem",
                  "--wan-dhcp-option", "77=hex:2b,str:FSVDSL_livebox.Internet.softathome.Livebox7",
                  "--wan-dhcp-option", "90=hex:00:00:00:00:00:00:00:00:00:00:00:1a:09:00:00:05:58:01:03:41:01:0d,str:fti/abcdefg",
                  "--wan-dhcp6", "on", "--wan-dhcp6-option", "11=hex:00000000000000000000001a0900000558010341010d,str:fti/abcdefg",
                  "--wan-dhcp6-option", "15=hex:002b,str:FSVDSL_livebox.Internet.softathome.Livebox7",
                  "--wan-dhcp6-option", "16=hex:0000040E0005736167656D"}), "box_conf");
}
static void prio_of_vlan(Config& c) {
    must(conf(c, {"--lan-ip", "192.168.10.1/24", "--max-sessions", "4096", "--wan-vlan", "832:3", "--wan-ip", "dhcp"}), "prio_of_vlan");
}
static void prio_stacked(Config& c) {
    must(conf(c, {"--lan-ip", "192.168.10.1/24", "--max-sessions", "4096", "--wan-vlan", "100.832", "--wan-ip", "dhcp",
                  "--wan-dhcp-prio", "5"}), "prio_stacked");
}
// The tag of a frame the router sent on the uplink, taken off: its 16 bits, or -1.
static int tag_of(Out& o) { return o.port == 1 ? pop(o.m) : -1; }

static void test_provider_box() {
    {
        Harness h(2, false, 1024, 65535, true, box_conf);
        const Config& c = h.sh.cfg;
        const rte_ether_addr box{{0x02, 0x11, 0x22, 0x33, 0x44, 0x55}};
        const int OWN = 6 << 13 | 832, TRAFFIC = 832;
        const Bytes auth = cat({0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x1a, 9, 0, 0, 5, 0x58, 1, 3, 0x41, 1, 0x0d},
                               {'f', 't', 'i', '/', 'a', 'b', 'c', 'd', 'e', 'f', 'g'});
        const Bytes cls(BOX_CLASS, BOX_CLASS + std::strlen(BOX_CLASS));
        CHECK(cls.size() == 43 && same_mac(h.sh.mac[1], box) && h.sh.ll6[1] == link_local_of(box));
        auto box_opts4 = [&](const Dhcp4Seen& d) {
            return opt_is(d.opt, 60, {'s', 'a', 'g', 'e', 'm'}) && opt_is(d.opt, 61, cat({1}, mac_bytes(box))) &&
                   opt_is(d.opt, 77, cat({0x2b}, cls)) && opt_is(d.opt, 90, auth) && opt_is(d.opt, 55, {1, 3, 6, 15, 28, 51, 58, 59});
        };
        auto box_opts6 = [&](const Dhcp6Seen& d) {
            return opt_is(d.opt, 1, cat({0, 3, 0, 1}, mac_bytes(box))) && opt_is(d.opt, 11, auth) && opt_is(d.opt, 15, cat({0, 0x2b}, cls)) &&
                   opt_is(d.opt, 16, {0, 0, 4, 0x0e, 0, 5, 's', 'a', 'g', 'e', 'm'}) && opt_is(d.opt, 6, {0, 23, 0, 24});
        };
        jump(h, 100);
        auto disc = sent4(h, DISCOVER);
        CHECK(disc.size() == 1 && h.out.size() == 2);
        if (disc.size() != 1) return;
        CHECK(disc[0].tci == OWN && same_mac(disc[0].smac, box) && same_mac(disc[0].chaddr, box) && box_opts4(disc[0]) &&
              disc[0].opt.size() == 6);
        auto rs = sent_icmp6(h, 1, I6_RS);
        CHECK(rs.size() == 1 && rs[0].tci == OWN && same_mac(esrc(rs[0].m), box));
        h.clear();
        const Opts lease = lease_opts(MASK22, SRV, 3600);
        nic_wan(h, 0, mk_dhcp(h, 0, OFFER, disc[0].xid, LEASED, SRV, lease, true), true);
        h.step();
        auto req = sent4(h, REQUEST);
        CHECK(req.size() == 1 && req[0].tci == OWN && box_opts4(req[0]) && opt_is(req[0].opt, 50, ip_bytes(LEASED)));
        h.clear();
        const uint64_t t0 = h.now;
        nic_wan(h, 0, mk_dhcp(h, 0, ACK, disc[0].xid, LEASED, SRV, lease, true), true);
        h.step();
        h.clear();
        jump(h, 1000);
        CHECK(c.wan[0].ip == LEASED);
        // ARP is the router's own too: the request for the gateway, and its answer to one.
        CHECK(h.out.size() == 1 && tag_of(h.out[0]) == OWN && etype(h.out[0].m) == RTE_ETHER_TYPE_ARP &&
              same_mac(esrc(h.out[0].m), box));
        h.clear();
        h.in(1, gw_arp(h, 0));
        to_worker(h, 0, 0, mk_arp(SRV, LEASED, 0x99));
        CHECK(h.out.size() == 1 && tag_of(h.out[0]) == OWN && etype(h.out[0].m) == RTE_ETHER_TYPE_ARP &&
              arph(h.out[0].m)->arp_opcode == RTE_BE16(RTE_ARP_OP_REPLY));
        h.clear();
        // The traffic, and a ping answered, have the priority of the VLAN.
        nic_rx(h, LAN, mk_udp(h, LAN, 0x25, A, 5000, R1, 53));
        CHECK(h.out.size() == 1 && tag_of(h.out[0]) == TRAFFIC && src(h.out[0].m) == LEASED && same_mac(esrc(h.out[0].m), box));
        h.clear();
        nic_wan(h, 0, mk_echo(h, WAN, 0x99, R1, LEASED, 8, 5));
        CHECK(h.out.size() == 1 && tag_of(h.out[0]) == TRAFFIC && l4h(h.out[0].m)[0] == 0);
        h.clear();

        // DHCPv6, once the address is there.
        run_for(h, 300);
        auto sol = sent6(h, SOLICIT);
        CHECK(sol.size() == 1);
        if (sol.size() != 1) return;
        CHECK(sol[0].tci == OWN && same_mac(sol[0].smac, box) && box_opts6(sol[0]) && sol[0].pfx && sol[0].plen == 56 &&
              sol[0].opt.size() == 7);
        h.clear();
        const Bytes duid = cat({0, 3, 0, 1}, mac_bytes(box));
        const Bytes offer = ia_pd(300, 480, ia_prefix(P56, 56, 600, 1200));
        h.in(0, mk_dhcp6(h, ADVERTISE, sol[0].xid, duid, offer));
        h.step();
        auto rq = sent6(h, REQUEST6);
        CHECK(rq.size() == 1 && rq[0].tci == OWN && box_opts6(rq[0]) && opt_is(rq[0].opt, 2, SRV_DUID));
        if (rq.size() != 1) return;
        h.clear();
        h.in(0, mk_dhcp6(h, REPLY, rq[0].xid, duid, offer));
        h.step();
        const uint64_t t6 = h.now;
        CHECK(c.lan[0].ip6 == IP6("2a01:cb00:1234:5600::1"));
        h.clear();
        // Neighbour discovery on the uplink: the solicitation for the gateway, and the answer to one.
        h.in(0, mk_wan_ra(h, 0x77, PGW, 1800, false));
        h.step();
        auto ns = sent_icmp6(h, 1, I6_NS);
        CHECK(c.wan[0].gw6 == PGW && ns.size() == 1 && ns[0].tci == OWN);
        h.clear();
        h.in(0, by(h, 0, mk_ns(h, WAN, 0x77, PGW, h.sh.ll6[1])));
        auto adv = sent_icmp6(h, 1, I6_NA);
        CHECK(adv.size() == 1 && adv[0].tci == OWN && known6(h, WAN, PGW, 0x77));
        h.clear();
        const In6 H = IP6("2a01:cb00:1234:5600::25");
        h.sh.neigh6.learn(LAN, H, MAC(0x25), h.now, true);
        h.in(0, mk_udp6(h, LAN, 0x25, H, 5000, R6a, 53));
        CHECK(h.out.size() == 1 && tag_of(h.out[0]) == TRAFFIC && etype(h.out[0].m) == RTE_ETHER_TYPE_IPV6 && src6(h.out[0].m) == H &&
              same_mac(edst(h.out[0].m), MAC(0x77)) && same_mac(esrc(h.out[0].m), box));
        h.clear();
        // The renewals as well, with the same options.
        jump(h, t6 + 301000 - h.now);
        auto rn = sent6(h, RENEW);
        CHECK(rn.size() == 1 && rn[0].tci == OWN && box_opts6(rn[0]));
        h.clear();
        jump(h, t0 + 1801000 - h.now);
        req = sent4(h, REQUEST);
        CHECK(req.size() == 1 && req[0].tci == OWN && box_opts4(req[0]) && req[0].dip == SRV && req[0].ciaddr == LEASED);
        h.clear();
        CHECK(mismatches(h) == 0 && h.total().wrong_vlan == 0);
    }
    {   // Without a priority of their own, the router's messages have the one of the VLAN.
        Harness h(1, false, 1024, 65535, true, prio_of_vlan);
        jump(h, 100);
        auto disc = sent4(h, DISCOVER);
        CHECK(disc.size() == 1 && disc[0].tci == (3 << 13 | 832));
    }
    {   // Two tags: both carry the priority.
        Harness h(1, false, 1024, 65535, true, prio_stacked);
        jump(h, 100);
        CHECK(h.out.size() == 1);
        if (h.out.size() == 1) {
            CHECK(pop(h.out[0].m, h.sh.cfg.outer_tpid) == (5 << 13 | 100));
            Dhcp4Seen d = rd_dhcp(h.out[0].m);
            CHECK(d.ok && d.type == DISCOVER && d.tci == (5 << 13 | 832));
        }
    }
}

// ---- from one run to the next: the lease file, and what is given back at stop (lease.hpp, dhcp.cpp) ----

static void pd_release(Config& c) {
    must(conf(c, {"--lan-ip", "192.168.10.1/24", "--lan-ip6", "pd", "--max-sessions", "4096", "--wan-vlan", "832",
                  "--wan-mac", "02:11:22:33:44:55", "--wan-ip", "dhcp", "--wan-dhcp-prio", "6",
                  "--wan-dhcp-option", "60=str:sagem", "--wan-dhcp-option", "90=hex:0102,str:fti/abc",
                  "--wan-dhcp6", "on", "--wan-dhcp6-option", "11=hex:0102,str:fti/abc",
                  "--wan-dhcp6-option", "16=hex:0000040E0005736167656D", "--wan-dhcp6-option", "6=hex:0017",
                  "--wan-dhcp-release", "on", "--lease-file", "/nowhere/leases"}), "pd_release");
}

// A router that starts with the leases of its last run.
static void test_saved_leases() {
    const rte_be32_t SRV2 = IP4(100, 64, 0, 2);
    const Opts lease = lease_opts(MASK22, SRV, 3600, 1800, 3150);
    {   // The address: asked for again as it was, and confirmed.
        Harness h(2, false, 1024, 65535, true, dhcp_wan);
        const Config& c = h.sh.cfg;
        Leases l;
        l.v4[0] = Lease4{LEASED, MASK22, SRV, SRV2, 3600, h.now + 2000000};
        h.w[0]->restore(l, h.now);
        CHECK(h.sh.leases == l && h.sh.lease_gen.load() == 0 && h.w[0]->dhcp4(0).saved == l.v4[0]);
        jump(h, 100);
        auto req = sent4(h, REQUEST);
        CHECK(h.out.size() == 1 && req.size() == 1 && sent4(h, DISCOVER).empty() && h.w[0]->dhcp4(0).state == Dhcp4::REBOOT);
        if (req.size() != 1) return;
        // To everyone, from no address, naming the address and no server (RFC 2131, 4.3.2).
        CHECK(same_mac(req[0].dmac, BROADCAST) && req[0].sip == 0 && req[0].dip == 0xffffffff && req[0].ciaddr == 0 &&
              opt_is(req[0].opt, 50, ip_bytes(LEASED)) && !opt_of(req[0].opt, 54) && opt_of(req[0].opt, 61) &&
              opt_of(req[0].opt, 55) && req[0].opt.size() == 4);
        CHECK(has_event(h.events(), "uplink wan: asking for 100.64.3.7 again by DHCP, the address of the last run"));
        // The address is not the router's before the server says so.
        CHECK(!c.wan[0].ip && !c.wan[0].nat_ip);
        nic_rx(h, LAN, mk_udp(h, LAN, 0x25, A, 5000, R1, 53));
        CHECK(h.out.size() == 1 && h.total().no_addr == 1);
        h.clear();
        // Asked again after 2 seconds, in the same exchange.
        run_for(h, 1800);
        CHECK(h.out.empty());
        run_for(h, 300);
        auto again = sent4(h, REQUEST);
        CHECK(again.size() == 1 && again[0].xid == req[0].xid && opt_is(again[0].opt, 50, ip_bytes(LEASED)));
        h.clear();
        // Answers that settle nothing: an offer, a lease of another address.
        nic_wan(h, 0, mk_dhcp(h, 0, OFFER, req[0].xid, LEASED, SRV, lease, true), true);
        nic_wan(h, 0, mk_dhcp(h, 0, ACK, req[0].xid, IP4(100, 64, 3, 8), SRV, lease, true), true);
        h.step();
        CHECK(h.w[0]->dhcp4(0).state == Dhcp4::REBOOT && !c.wan[0].ip && h.sh.leases == l);
        // The server still has it, and it need not be the one that gave it.
        nic_wan(h, 0, mk_dhcp(h, 0, ACK, req[0].xid, LEASED, SRV, lease, true), true);
        h.step();
        h.clear();
        jump(h, 1000);
        CHECK(c.wan[0].ip == LEASED && c.wan[0].mask == MASK22 && c.wan[0].gw == SRV && c.wan[0].nat_ip == LEASED);
        CHECK(h.w[0]->dhcp4(0).state == Dhcp4::BOUND && !h.w[0]->dhcp4(0).saved.addr && h.w[0]->dhcp4(0).server == SRV);
        CHECK(has_event(h.events(), "uplink wan: address 100.64.3.7/22, gateway 100.64.0.1, by DHCP from 100.64.0.1, lease 3600 s"));
        // What the file is to have now: the lease as renewed.
        CHECK(h.sh.lease_gen.load() == 1 && h.sh.leases.v4[0] == (Lease4{LEASED, MASK22, SRV, SRV, 3600, h.now + 3599000, {IP4(9, 9, 9, 9), 0, 0}}));
        h.clear();
        h.in(1, gw_arp(h, 0));
        CHECK(nat_round(h, LEASED, 20, 7000) == 20);
        // From here on a lease like any other: renewed with its server at T1.
        jump(h, 1800000);
        req = sent4(h, REQUEST);
        CHECK(req.size() == 1 && req[0].dip == SRV && req[0].ciaddr == LEASED && h.w[0]->dhcp4(0).state == Dhcp4::RENEWING);
        if (req.size() != 1) return;
        h.clear();
        nic_wan(h, 0, mk_dhcp(h, 0, ACK, req[0].xid, LEASED, SRV, lease, false));
        h.step();
        CHECK(h.sh.lease_gen.load() == 2 && h.sh.leases.v4[0].end == h.now + 3600000 && h.events().empty());
    }
    {   // Refused, by whichever server: forgotten, and an address asked for from the start, at once.
        Harness h(2, false, 1024, 65535, true, dhcp_wan);
        const Config& c = h.sh.cfg;
        Leases l;
        l.v4[0] = Lease4{LEASED, MASK22, SRV, SRV, 3600, h.now + 2000000};
        h.w[0]->restore(l, h.now);
        jump(h, 100);
        auto req = sent4(h, REQUEST);
        CHECK(req.size() == 1);
        if (req.size() != 1) return;
        h.clear();
        h.events();
        nic_wan(h, 0, mk_dhcp(h, 0, NAK, req[0].xid, 0, SRV2, {}, true), true);
        h.step();
        CHECK(has_event(h.events(), "uplink wan: the DHCP server 100.64.0.2 refused 100.64.3.7"));
        CHECK(!c.wan[0].ip && !h.w[0]->dhcp4(0).saved.addr && h.sh.lease_gen.load() == 1 && !h.sh.leases.v4[0].addr);
        jump(h, 100);
        auto disc = sent4(h, DISCOVER);
        CHECK(disc.size() == 1 && !opt_of(disc[0].opt, 50) && h.w[0]->dhcp4(0).state == Dhcp4::SELECTING);
        CHECK(has_event(h.events(), "uplink wan: asking for an address by DHCP"));
        CHECK(lease4(h, 0, IP4(100, 64, 3, 99), MASK22, SRV));
    }
    {   // Nobody answers: four REQUESTs in 13 seconds, then the lease is used for what is left of it.
        Harness h(4, false, 1024, 65535, true, dhcp_wan);
        const Config& c = h.sh.cfg;
        Leases l;
        const uint64_t end = h.now + 100000;
        l.v4[0] = Lease4{LEASED, MASK22, SRV, SRV, 3600, end};
        h.w[0]->restore(l, h.now);
        std::vector<uint64_t> at;
        const uint64_t t0 = h.now;
        for (unsigned i = 0; i < 129; i++) {
            jump(h, 100);
            if (!sent4(h, REQUEST).empty()) at.push_back(h.now - t0);
            CHECK(sent4(h, DISCOVER).empty());
            h.clear();
        }
        CHECK(at == (std::vector<uint64_t>{100, 2100, 5100, 9100}) && !c.wan[0].ip && h.w[0]->dhcp4(0).state == Dhcp4::REBOOT);
        h.events();
        run_for(h, 1300);
        CHECK(c.wan[0].ip == LEASED && c.wan[0].mask == MASK22 && c.wan[0].gw == SRV && c.wan[0].nat_ip == LEASED && h.sh.addr_gen[0] == 1);
        CHECK(has_event(h.events(), "uplink wan: no DHCP server answers for 100.64.3.7/22, gateway 100.64.0.1, the lease of the "
                                    "last run: used for what is left of it, 85 s"));
        CHECK(std::string(h.sh.status4[0]) == "wan 100.64.3.7/22 gateway 100.64.0.1 (DHCP, lease 3600 s)");
        // An address is asked for from the start meanwhile, naming that one; the gateway is asked for.
        auto disc = sent4(h, DISCOVER);
        CHECK(disc.size() == 1 && opt_is(disc[0].opt, 50, ip_bytes(LEASED)) && h.w[0]->dhcp4(0).state == Dhcp4::SELECTING &&
              !h.w[0]->dhcp4(0).saved.addr);
        bool arp = false;
        for (Out& o : h.out) arp = arp || (etype(o.m) == RTE_ETHER_TYPE_ARP && ld32(&arph(o.m)->arp_data.arp_tip) == SRV);
        CHECK(arp);
        // The file keeps the lease as it was, with the end it had.
        CHECK(h.sh.leases.v4[0] == l.v4[0]);
        h.clear();
        h.in(1, gw_arp(h, 0));
        CHECK(nat_round(h, LEASED, 40, 7000) == 40 && h.total().rss_mismatch == 0);
        // It ends when it would have ended.
        h.events();
        jump(h, end - h.now - 100);
        CHECK(c.wan[0].ip == LEASED);
        h.clear();
        jump(h, 200);
        CHECK(!c.wan[0].ip && has_event(h.events(), "uplink wan: the DHCP lease of 100.64.3.7 ran out and was not renewed") &&
              !h.sh.leases.v4[0].addr);
        // And a server that answers at last gives a lease as to any client.
        CHECK(lease4(h, 0, LEASED, MASK22, SRV) && h.w[0]->dhcp4(0).state == Dhcp4::BOUND);
    }
    {   // A link that is seen up after the start: asked again at once, and the 13 seconds count from there.
        Harness h(2, false, 1024, 65535, true, dhcp_wan);
        const Config& c = h.sh.cfg;
        Leases l;
        l.v4[0] = Lease4{LEASED, MASK22, SRV, SRV, 3600, h.now + 2000000};
        h.w[0]->restore(l, h.now);
        run_for(h, 12000);
        CHECK(sent4(h, REQUEST).size() == 4 && !c.wan[0].ip);
        h.clear();
        h.sh.link_state[1].store(1);
        jump(h, 100);
        auto req = sent4(h, REQUEST);
        CHECK(req.size() == 1 && req[0].secs == 0 && h.w[0]->dhcp4(0).state == Dhcp4::REBOOT);
        run_for(h, 12000);
        CHECK(!c.wan[0].ip && sent4(h, DISCOVER).empty());
        run_for(h, 2500);
        CHECK(c.wan[0].ip == LEASED && sent4(h, DISCOVER).size() == 1);
    }
    {   // Leases that cannot be used: one that has run out, one that this configuration cannot take.
        Harness h(2, false, 1024, 65535, true, dhcp_wan);
        const Config& c = h.sh.cfg;
        Leases l;
        l.v4[0] = Lease4{LEASED, MASK22, SRV, SRV, 3600, h.now};
        h.w[0]->restore(l, h.now);
        CHECK(!h.w[0]->dhcp4(0).saved.addr && !h.sh.leases.v4[0].addr);
        jump(h, 100);
        CHECK(sent4(h, DISCOVER).size() == 1 && sent4(h, REQUEST).empty() && !c.wan[0].ip);

        Harness g(2, false, 1024, 65535, true, dhcp_wan);
        l.v4[0] = Lease4{IP4(192, 168, 10, 77), IP4(255, 255, 255, 0), IP4(192, 168, 10, 254), SRV, 3600, g.now + 2000000};
        g.w[0]->restore(l, g.now);
        run_for(g, 13500);
        CHECK(sent4(g, REQUEST).size() == 4 && !g.sh.cfg.wan[0].ip && !g.sh.leases.v4[0].addr);
        auto disc = sent4(g, DISCOVER);
        CHECK(disc.size() == 1 && !opt_of(disc[0].opt, 50));
        // One that ends while it is still being asked for (after the REQUESTs at 0 and 2 s).
        Harness k(2, false, 1024, 65535, true, dhcp_wan);
        l.v4[0] = Lease4{LEASED, MASK22, SRV, SRV, 3600, k.now + 5000};
        k.w[0]->restore(l, k.now);
        run_for(k, 6000);
        CHECK(sent4(k, REQUEST).size() == 2 && sent4(k, DISCOVER).size() == 1 && !k.sh.cfg.wan[0].ip && !k.sh.leases.v4[0].addr);
        auto first = sent4(k, DISCOVER);
        CHECK(first.size() == 1 && !opt_of(first[0].opt, 50));
    }

    // ---- the delegated prefix ----
    const Bytes duid{0, 2, 0, 0, 0x0d, 0xe9, 'b', 'o', 'x'};
    const In6 N0 = IP6("2a01:cb00:1234:5600::"), N1 = IP6("2a01:cb00:1234:56a1::"), M0 = IP6("2a01:cb00:9999:aa00::");
    const Bytes offer = ia_pd(300, 480, ia_prefix(P56, 56, 600, 1200));
    auto saved6 = [](Harness& h, uint64_t pref_ms, uint64_t valid_ms) {
        Leases l;
        l.v6.prefix = P56;
        l.v6.plen = 56;
        l.v6.server_len = static_cast<uint16_t>(SRV_DUID.size());
        std::memcpy(l.v6.server_id, SRV_DUID.data(), SRV_DUID.size());
        l.v6.pref_end = h.now + pref_ms;
        l.v6.valid_end = h.now + valid_ms;
        return l;
    };
    {   // Asked for again with a REBIND, and confirmed.
        Harness h(2, false, 1024, 65535, true, pd_static);
        const Config& c = h.sh.cfg;
        const Leases l = saved6(h, 200000, 500000);
        h.w[0]->restore(l, h.now);
        CHECK(h.sh.leases == l && h.w[0]->dhcp6().saved == l.v6);
        jump(h, 100);
        auto rb = sent6(h, REBIND);
        CHECK(rb.size() == 1 && sent6(h, SOLICIT).empty() && h.w[0]->dhcp6().state == Dhcp6::REBOOT && sent_ra(h).empty());
        if (rb.size() != 1) return;
        CHECK(rb[0].dip == ALL_DHCP && rb[0].hlim == 1 && opt_is(rb[0].opt, 1, duid) && !opt_of(rb[0].opt, 2) &&
              opt_is(rb[0].opt, 6, {0, 23}) && rb[0].ia && rb[0].iaid == 1 && rb[0].pfx && rb[0].plen == 56 && rb[0].prefix == P56);
        CHECK(has_event(h.events(), "uplink wan: asking for 2a01:cb00:1234:5600::/56 again by DHCPv6, the prefix of the last run"));
        CHECK(!c.lan[0].plen6 && !c.lan[1].plen6);  // not the LAN's before a server says so
        h.clear();
        h.in(0, mk_dhcp6(h, REPLY, rb[0].xid, duid, offer));
        h.step();
        CHECK(h.w[0]->dhcp6().state == Dhcp6::BOUND && !h.w[0]->dhcp6().saved.plen && c.lan[0].ip6 == IP6("2a01:cb00:1234:5600::1") &&
              c.lan[0].plen6 == 64 && c.lan[1].ip6 == IP6("2a01:cb00:1234:56a1::1") && !c.lan[0].old6_until_ms);
        auto ev = h.events();
        CHECK(has_event(ev, "uplink wan: IPv6 prefix 2a01:cb00:1234:5600::/56 delegated by DHCPv6, valid 1200 s, preferred 600 s") &&
              !has_event(ev, "is gone"));
        auto ra = sent_ra(h);
        CHECK(ra.size() == 2 && ra[0].prefixes.size() == 1 && pfx_is(ra[0].prefixes[0], N0, 1200, 600));
        CHECK(h.sh.leases.v6.plen == 56 && h.sh.leases.v6.prefix == P56 && h.sh.leases.v6.valid_end == h.now + 1200000 &&
              h.sh.leases.v6.pref_end == h.now + 600000 && h.sh.leases.v6.server_len == SRV_DUID.size());
    }
    {   // The provider gives another prefix: the hosts are told that the one they had is gone.
        Harness h(2, false, 1024, 65535, true, pd_static);
        const Config& c = h.sh.cfg;
        h.w[0]->restore(saved6(h, 200000, 500000), h.now);
        jump(h, 100);
        auto rb = sent6(h, REBIND);
        CHECK(rb.size() == 1);
        if (rb.size() != 1) return;
        h.clear();
        h.events();
        h.in(0, mk_dhcp6(h, REPLY, rb[0].xid, duid, ia_pd(300, 480, cat(ia_prefix(P56, 56, 0, 0), ia_prefix(Q56, 56, 600, 1200)))));
        h.step();
        CHECK(h.w[0]->dhcp6().state == Dhcp6::BOUND && h.w[0]->dhcp6().prefix == Q56 && c.lan[0].ip6 == IP6("2a01:cb00:9999:aa00::1") &&
              c.lan[0].old6 == IP6("2a01:cb00:1234:5600::1") && c.lan[0].old_plen6 == 64 && c.lan[0].old6_until_ms == h.now + 7200000 &&
              c.lan[1].old6 == IP6("2a01:cb00:1234:56a1::1"));
        auto ev = h.events();
        CHECK(has_event(ev, "uplink wan: the prefix 2a01:cb00:1234:5600::/56 of the last run is gone, the LAN hosts are told not to use it any more") &&
              has_event(ev, "uplink wan: IPv6 prefix 2a01:cb00:9999:aa00::/56 delegated by DHCPv6"));
        auto ra = sent_ra(h);
        CHECK(ra.size() == 2);
        if (ra.size() == 2)
            CHECK(ra[0].tci == -1 && ra[0].life == 1800 && ra[0].prefixes.size() == 2 && pfx_is(ra[0].prefixes[0], M0, 1200, 600) &&
                  pfx_is(ra[0].prefixes[1], N0, 7200, 0) && ra[1].prefixes.size() == 2 && pfx_is(ra[1].prefixes[1], N1, 7200, 0));
        CHECK(h.sh.leases.v6.prefix == Q56);
    }
    {   // The server knows of no such delegation: the same, and a prefix is asked for from the start, at once.
        Harness h(2, false, 1024, 65535, true, pd_static);
        const Config& c = h.sh.cfg;
        h.w[0]->restore(saved6(h, 200000, 500000), h.now);
        jump(h, 100);
        auto rb = sent6(h, REBIND);
        CHECK(rb.size() == 1);
        if (rb.size() != 1) return;
        h.clear();
        h.events();
        h.in(0, mk_dhcp6(h, REPLY, rb[0].xid, duid, ia_pd(0, 0, status6(3))));
        h.step();
        auto ev = h.events();
        CHECK(has_event(ev, "uplink wan: the DHCPv6 server gave no usable prefix (status 3)") &&
              has_event(ev, "of the last run is gone, the LAN hosts are told"));
        CHECK(!c.lan[0].plen6 && c.lan[0].old6 == IP6("2a01:cb00:1234:5600::1") && c.lan[0].old6_until_ms && !h.sh.leases.v6.plen &&
              !h.w[0]->dhcp6().saved.plen);
        // A network left with a prefix that is gone: the router says it is no way out.
        auto ra = sent_ra(h);
        CHECK(ra.size() == 2 && ra[0].life == 0 && ra[0].prefixes.size() == 1 && pfx_is(ra[0].prefixes[0], N0, 7200, 0));
        h.clear();
        jump(h, 100);
        auto sol = sent6(h, SOLICIT);
        CHECK(sol.size() == 1 && !sol[0].pfx && h.w[0]->dhcp6().state == Dhcp6::SOLICIT);  // --wan-pd-hint 0: no prefix named
        if (sol.size() != 1) return;
        h.clear();
        // The server gives the same prefix after all: nothing is gone.
        h.in(0, mk_dhcp6(h, ADVERTISE, sol[0].xid, duid, offer));
        h.step();
        auto rq = sent6(h, REQUEST6);
        CHECK(rq.size() == 1);
        if (rq.size() != 1) return;
        h.clear();
        h.in(0, mk_dhcp6(h, REPLY, rq[0].xid, duid, offer));
        h.step();
        CHECK(c.lan[0].ip6 == IP6("2a01:cb00:1234:5600::1") && !c.lan[0].old6_until_ms && !c.lan[1].old6_until_ms);
        ra = sent_ra(h);
        CHECK(ra.size() == 2 && ra[0].life == 1800 && ra[0].prefixes.size() == 1 && pfx_is(ra[0].prefixes[0], N0, 1200, 600));
    }
    {   // Nobody answers for 10 seconds: the prefix is used with the lifetimes it had left.
        Harness h(2, false, 1024, 65535, true, pd_static);
        const Config& c = h.sh.cfg;
        const Leases l = saved6(h, 200000, 500000);
        h.w[0]->restore(l, h.now);
        std::vector<uint64_t> at;
        const uint64_t t0 = h.now;
        for (unsigned i = 0; i < 99; i++) {
            jump(h, 100);
            if (!sent6(h, REBIND).empty()) at.push_back(h.now - t0);
            CHECK(sent6(h, SOLICIT).empty() && sent_ra(h).empty());
            h.clear();
        }
        // As a CONFIRM is sent again: after 1 s, then twice the wait before, 4 s at most, each a tenth more or less.
        CHECK(at.size() >= 4 && at.size() <= 5 && at[0] == 100 && !c.lan[0].plen6 && h.w[0]->dhcp6().state == Dhcp6::REBOOT);
        if (at.size() >= 4)
            CHECK(at[1] >= 1000 && at[1] <= 1300 && at[2] - at[1] >= 1600 && at[2] - at[1] <= 2500 && at[3] - at[2] >= 2900 &&
                  at[3] - at[2] <= 4500);
        h.events();
        run_for(h, 300);
        CHECK(c.lan[0].ip6 == IP6("2a01:cb00:1234:5600::1") && c.lan[0].plen6 == 64 && c.lan[1].ip6 == IP6("2a01:cb00:1234:56a1::1") &&
              h.w[0]->dhcp6().plen == 56 && !h.w[0]->dhcp6().saved.plen);
        CHECK(has_event(h.events(), "uplink wan: no DHCPv6 server answers for 2a01:cb00:1234:5600::/56, the prefix of the last run: "
                                    "used for what is left of it, valid 489 s, preferred 189 s"));
        auto ra = sent_ra(h);
        CHECK(ra.size() >= 2 && ra[0].life == 1800 && ra[0].prefixes.size() == 1 && pfx_is(ra[0].prefixes[0], N0, 490, 190));
        // A prefix is asked for from the start meanwhile, naming that one.
        auto sol = sent6(h, SOLICIT);
        CHECK(sol.size() == 1 && sol[0].pfx && sol[0].plen == 56 && sol[0].prefix == P56 && h.w[0]->dhcp6().state == Dhcp6::SOLICIT);
        CHECK(h.sh.leases.v6 == l.v6);
        h.clear();
        // Traffic of the LAN goes out and comes back.
        const In6 H = IP6("2a01:cb00:1234:5600::25");
        h.sh.neigh6.learn(LAN, H, MAC(0x25), h.now, true);
        h.in(0, mk_udp6(h, LAN, 0x25, H, 5000, R6a, 53));
        CHECK(h.out.size() == 1 && h.out[0].port == 1 && src6(h.out[0].m) == H);
        h.clear();
        // It ends when it would have ended, and the hosts are told.
        h.events();
        jump(h, t0 + 500000 - h.now - 100);
        CHECK(c.lan[0].plen6 == 64);
        jump(h, 200);
        CHECK(!c.lan[0].plen6 && c.lan[0].old6 == IP6("2a01:cb00:1234:5600::1") && !h.sh.leases.v6.plen &&
              has_event(h.events(), "uplink wan: the delegated prefix 2a01:cb00:1234:5600::/56 ran out and was not renewed"));
    }
    {   // Address and prefix together: the prefix waits for the address, as at any start.
        Harness h(2, false, 1024, 65535, true, pd_conf);
        const Config& c = h.sh.cfg;
        const Bytes d2 = cat({0, 3, 0, 1}, mac_bytes(h.sh.mac[1]));
        Leases l = saved6(h, 200000, 500000);
        l.v4[0] = Lease4{LEASED, MASK22, SRV, SRV, 3600, h.now + 2000000};
        h.w[0]->restore(l, h.now);
        jump(h, 100);
        auto req = sent4(h, REQUEST);
        CHECK(req.size() == 1 && sent6(h, REBIND).empty() && h.w[0]->dhcp6().state == Dhcp6::WAIT4);
        if (req.size() != 1) return;
        h.clear();
        nic_wan(h, 0, mk_dhcp(h, 0, ACK, req[0].xid, LEASED, SRV, lease, true), true);
        h.step();
        h.clear();
        jump(h, 1000);
        h.in(1, gw_arp(h, 0));
        h.clear();
        run_for(h, 200);
        auto rb = sent6(h, REBIND);
        CHECK(c.wan[0].ip == LEASED && rb.size() == 1 && rb[0].pfx && rb[0].prefix == P56 && sent6(h, SOLICIT).empty());
        if (rb.size() != 1) return;
        h.clear();
        h.in(0, mk_dhcp6(h, REPLY, rb[0].xid, d2, offer));
        h.step();
        CHECK(c.lan[0].ip6 == IP6("2a01:cb00:1234:5600::1") && h.w[0]->dhcp6().state == Dhcp6::BOUND &&
              h.sh.leases.v4[0].addr == LEASED && h.sh.leases.v6.plen == 56);
    }
}

// What the provider gave is given back at stop, where that is asked for.
static void test_release() {
    enum : uint8_t { RELEASE4 = 7, RELEASE6 = 8 };
    {
        Harness h(2, false, 1024, 65535, true, pd_release);
        const Config& c = h.sh.cfg;
        const rte_ether_addr box{{0x02, 0x11, 0x22, 0x33, 0x44, 0x55}};
        const int OWN = 6 << 13 | 832;
        const Bytes duid = cat({0, 3, 0, 1}, mac_bytes(box));
        const Bytes auth{1, 2, 'f', 't', 'i', '/', 'a', 'b', 'c'};
        CHECK(c.wan[0].dhcp_release && c.lease_file == "/nowhere/leases");
        // Nothing to give back yet.
        h.w[0]->release(h.now);
        h.pump();
        CHECK(h.out.empty() && h.events().empty());
        jump(h, 100);
        auto disc = sent4(h, DISCOVER);
        CHECK(disc.size() == 1);
        if (disc.size() != 1) return;
        h.clear();
        const Opts lease = lease_opts(MASK22, SRV, 3600);
        nic_wan(h, 0, mk_dhcp(h, 0, OFFER, disc[0].xid, LEASED, SRV, lease, true), true);
        h.step();
        h.clear();
        nic_wan(h, 0, mk_dhcp(h, 0, ACK, disc[0].xid, LEASED, SRV, lease, true), true);
        h.step();
        h.clear();
        jump(h, 1000);
        h.in(1, gw_arp(h, 0));
        h.clear();
        run_for(h, 300);
        auto sol = sent6(h, SOLICIT);
        CHECK(c.wan[0].ip == LEASED && sol.size() == 1);
        if (sol.size() != 1) return;
        h.clear();
        const Bytes offer = ia_pd(300, 480, ia_prefix(P56, 56, 600, 1200));
        h.in(0, mk_dhcp6(h, ADVERTISE, sol[0].xid, duid, offer));
        h.step();
        auto rq = sent6(h, REQUEST6);
        CHECK(rq.size() == 1);
        if (rq.size() != 1) return;
        h.clear();
        h.in(0, mk_dhcp6(h, REPLY, rq[0].xid, duid, offer));
        h.step();
        CHECK(c.lan[0].ip6 == IP6("2a01:cb00:1234:5600::1") && h.sh.leases.v4[0].addr == LEASED && h.sh.leases.v6.plen == 56);
        h.advance(60000);
        h.clear();
        h.events();
        const uint32_t gen = h.sh.lease_gen.load();
        const uint64_t tx = h.total().dhcp_tx;

        h.w[0]->release(h.now);
        h.pump();
        // The address: to the server itself, from the address, with nothing but who gives it back,
        // to whom, and the proof of who it is (options 61, 54 and 90).
        auto r4 = sent4(h, RELEASE4);
        CHECK(r4.size() == 1 && h.total().dhcp_tx == tx + 2);
        if (r4.size() == 1)
            CHECK(r4[0].tci == OWN && same_mac(r4[0].dmac, Harness::gw_mac(0)) && same_mac(r4[0].smac, box) && r4[0].sip == LEASED &&
                  r4[0].dip == SRV && r4[0].ciaddr == LEASED && r4[0].secs == 0 && r4[0].xid != disc[0].xid &&
                  opt_is(r4[0].opt, 54, ip_bytes(SRV)) && opt_is(r4[0].opt, 61, cat({1}, mac_bytes(box))) && opt_is(r4[0].opt, 90, auth) &&
                  r4[0].opt.size() == 4);
        // The prefix: to the servers of the link, naming the one that delegated and the prefix; no option request.
        auto r6 = sent6(h, RELEASE6);
        CHECK(r6.size() == 1);
        if (r6.size() == 1)
            CHECK(r6[0].tci == OWN && r6[0].dip == ALL_DHCP && r6[0].hlim == 1 && opt_is(r6[0].opt, 1, duid) && opt_is(r6[0].opt, 2, SRV_DUID) &&
                  r6[0].ia && r6[0].iaid == 1 && r6[0].pfx && r6[0].plen == 56 && r6[0].prefix == P56 && r6[0].pref == 0 &&
                  r6[0].valid == 0 && !opt_of(r6[0].opt, 6) && opt_is(r6[0].opt, 11, auth) && opt_of(r6[0].opt, 16) &&
                  opt_of(r6[0].opt, 8) && r6[0].opt.size() == 6 && r6[0].xid != rq[0].xid);
        auto ev = h.events();
        CHECK(has_event(ev, "uplink wan: 100.64.3.7 given back to the DHCP server 100.64.0.1") &&
              has_event(ev, "uplink wan: the prefix 2a01:cb00:1234:5600::/56 given back to its DHCPv6 server"));
        // Neither is the router's any more, nor in the file.
        CHECK(!c.wan[0].ip && !c.wan[0].nat_ip && !c.lan[0].plen6 && c.lan[0].old6 == IP6("2a01:cb00:1234:5600::1") &&
              c.lan[0].old6_until_ms > h.now);
        CHECK(h.sh.lease_gen.load() > gen && !h.sh.leases.v4[0].addr && !h.sh.leases.v6.plen);
        h.clear();
        // What the LAN hosts are told on the way out: the prefix is not to be used any more.
        h.step();
        auto ra = sent_ra(h);
        CHECK(ra.size() == 1 && ra[0].life == 0 && ra[0].prefixes.size() == 1 &&
              pfx_is(ra[0].prefixes[0], IP6("2a01:cb00:1234:5600::"), 7200, 0));
        h.clear();
        // Nothing is asked for again by a router that is stopping, and nothing is given back twice.
        run_for(h, 20000);
        CHECK(sent4(h, DISCOVER).empty() && sent4(h, REQUEST).empty() && sent6(h, SOLICIT).empty());
        h.w[0]->release(h.now);
        h.pump();
        CHECK(sent4(h, RELEASE4).empty() && sent6(h, RELEASE6).empty());
    }
    {   // Not asked for: the lease stays the router's, for its next start.
        Harness h(2, false, 1024, 65535, true, dhcp_wan);
        CHECK(!h.sh.cfg.wan[0].dhcp_release && lease4(h, 0, LEASED, MASK22, SRV));
        h.events();
        h.w[0]->release(h.now);
        h.pump();
        CHECK(h.out.empty() && h.events().empty() && h.sh.cfg.wan[0].ip == LEASED && h.sh.leases.v4[0].addr == LEASED);
    }
    {   // The way to the server is not known (its gateway never answered): said, and the address is given up all the same.
        Harness h(2, false, 1024, 65535, true, pd_release);
        const Config& c = h.sh.cfg;
        jump(h, 100);
        auto disc = sent4(h, DISCOVER);
        CHECK(disc.size() == 1);
        if (disc.size() != 1) return;
        const Opts lease = lease_opts(MASK22, SRV, 3600);
        nic_wan(h, 0, mk_dhcp(h, 0, OFFER, disc[0].xid, LEASED, SRV, lease, true), true);
        h.step();
        nic_wan(h, 0, mk_dhcp(h, 0, ACK, disc[0].xid, LEASED, SRV, lease, true), true);
        h.step();
        h.clear();
        jump(h, 1000);
        CHECK(c.wan[0].ip == LEASED);
        h.clear();
        h.events();
        h.w[0]->release(h.now);
        h.pump();
        CHECK(sent4(h, RELEASE4).empty() && !c.wan[0].ip && !h.sh.leases.v4[0].addr &&
              has_event(h.events(), "uplink wan: 100.64.3.7 could not be given back, the way to the DHCP server 100.64.0.1 is not known"));
    }
}

// The lease file: its text, what is taken from it and what is not.
static void test_lease_file() {
    Config c;
    pd_release(c);
    rte_ether_addr mac[MAX_PORTS] = {};
    mac[c.wan[0].port] = rte_ether_addr{{0x02, 0x11, 0x22, 0x33, 0x44, 0x55}};
    const uint64_t now = 5000000;
    const int64_t wall = 1765620000;
    Leases l;
    l.v4[0] = Lease4{LEASED, MASK22, SRV, IP4(100, 64, 0, 2), 3600, now + 1800000};
    l.v6.prefix = P56;
    l.v6.plen = 56;
    l.v6.server_len = static_cast<uint16_t>(SRV_DUID.size());
    std::memcpy(l.v6.server_id, SRV_DUID.data(), SRV_DUID.size());
    l.v6.pref_end = now + 600000;
    l.v6.valid_end = now + 1200000;
    const std::string text = leases_text(c, mac, l, now, wall);
    auto has = [](const std::string& t, const char* line) { return t.find(std::string("\n") + line + "\n") != std::string::npos; };
    CHECK(text[0] == '#' && has(text, "written 1765620000"));
    CHECK(has(text, "dhcp wan mac 02:11:22:33:44:55 address 100.64.3.7/22 gateway 100.64.0.1 server 100.64.0.2 lease 3600 until 1765621800"));
    CHECK(has(text, "dhcp6 wan duid 00030001021122334455 prefix 2a01:cb00:1234:5600::/56 server 0003000102000000aa99 "
                    "preferred-until 1765620600 valid-until 1765621200"));
    std::vector<std::string> notes;
    auto none = [](const Leases& x) { return x == Leases{}; };
    {   // Read at the same moment, on a clock that started anew: the same leases.
        Leases r = leases_parse(text, c, mac, 777, wall, notes);
        Leases want = l;
        want.v4[0].end = 777 + 1800000;
        want.v6.pref_end = 777 + 600000;
        want.v6.valid_end = 777 + 1200000;
        CHECK(r == want && notes.empty());
        // A hundred seconds later there is that much less left.
        r = leases_parse(text, c, mac, 777, wall + 100, notes);
        CHECK(r.v4[0].end == 777 + 1700000 && r.v6.pref_end == 777 + 500000 && r.v6.valid_end == 777 + 1100000 && notes.empty());
        // The preferred lifetime is over, the valid one is not.
        r = leases_parse(text, c, mac, 777, wall + 700, notes);
        CHECK(r.v4[0].addr == LEASED && r.v6.plen == 56 && r.v6.pref_end == 777 && r.v6.valid_end == 777 + 500000 && notes.empty());
        // What has run out is not taken, and said.
        r = leases_parse(text, c, mac, 777, wall + 1200, notes);
        CHECK(r.v4[0].end == 777 + 600000 && !r.v6.plen && notes.size() == 1 &&
              notes[0] == "the prefix of uplink wan: it ran out 0 s ago, not used");
        notes.clear();
        r = leases_parse(text, c, mac, 777, wall + 1801, notes);
        CHECK(none(r) && notes.size() == 2 && notes[0] == "the lease of uplink wan: it ran out 1 s ago, not used");
        notes.clear();
    }
    {   // A clock that is before the moment the file was written says nothing of how old the leases are.
        const Leases r = leases_parse(text, c, mac, 777, wall - 1, notes);
        CHECK(none(r) && notes.size() == 1 && notes[0].find("after what the clock of this machine says now") != std::string::npos);
        notes.clear();
    }
    {   // Leases without an end.
        Leases e;
        e.v4[0] = Lease4{LEASED, MASK22, SRV, SRV, UINT32_MAX, UINT64_MAX};
        e.v6 = l.v6;
        e.v6.server_len = 0;
        std::memset(e.v6.server_id, 0, sizeof e.v6.server_id);
        e.v6.pref_end = e.v6.valid_end = UINT64_MAX;
        const std::string t = leases_text(c, mac, e, now, wall);
        CHECK(has(t, "dhcp wan mac 02:11:22:33:44:55 address 100.64.3.7/22 gateway 100.64.0.1 server 100.64.0.1 lease 4294967295 until never"));
        CHECK(t.find(" server - preferred-until never valid-until never\n") != std::string::npos);
        CHECK(leases_parse(t, c, mac, 777, wall + 100000000, notes) == e && notes.empty());
    }
    {   // A lease is the provider's answer to one client: another MAC address, another client identifier.
        rte_ether_addr other[MAX_PORTS] = {};
        other[c.wan[0].port] = MAC(0x77);
        const Leases r = leases_parse(text, c, other, 777, wall, notes);
        CHECK(none(r) && notes.size() == 2 &&
              notes[0] == "the lease of uplink wan: it was given to the MAC address 02:11:22:33:44:55, the port has 02:00:00:00:aa:77 now, not used" &&
              notes[1].find("the prefix of uplink wan: it was delegated to the client identifier 00030001021122334455") == 0);
        notes.clear();
    }
    {   // Another configuration: an uplink of another name, one that has a fixed address, no prefix asked for.
        Config d;
        must(conf(d, {"--lan-ip", "192.168.10.1/24", "--uplink", "fibre port=1 ip=dhcp mac=02:11:22:33:44:55"}), "lease file, fibre");
        CHECK(none(leases_parse(text, d, mac, 777, wall, notes)) && notes.size() == 2 &&
              notes[0] == "the lease of uplink wan: this configuration has no such uplink that asks for one, not used");
        notes.clear();
        Config e;
        must(conf(e, {"--lan-ip", "192.168.10.1/24", "--wan-ip", "dhcp", "--wan-mac", "02:11:22:33:44:55"}), "lease file, no prefix");
        const Leases r = leases_parse(text, e, mac, 777, wall, notes);
        CHECK(r.v4[0].addr == LEASED && !r.v6.plen && notes.size() == 1);
        notes.clear();
    }
    {   // Text that is not what the router wrote.
        CHECK(none(leases_parse("", c, mac, 777, wall, notes)) && notes.empty());
        CHECK(none(leases_parse("# nothing\n\nwritten 1765620000\n", c, mac, 777, wall, notes)) && notes.empty());
        const char* const head = "written 1765620000\n";
        const std::vector<std::string> bad = {
            "dhcp wan mac 02:11:22:33:44:55 address 100.64.3.7/22 gateway 100.64.0.1 server 100.64.0.1 lease 3600 until 1765621800\n",  // no "written"
            std::string(head) + "hello there\n",
            std::string(head) + "dhcp wan mac 02:11:22:33:44:55 address 100.64.3.7 gateway 100.64.0.1 server 100.64.0.1 lease 3600 until 1765621800\n",
            std::string(head) + "dhcp wan mac 02:11:22:33:44:55 address 100.64.3.7/33 gateway 100.64.0.1 server 100.64.0.1 lease 3600 until 1765621800\n",
            std::string(head) + "dhcp wan mac 02:11:22:33:44:55 address 100.64.3.7/22 gateway nowhere server 100.64.0.1 lease 3600 until 1765621800\n",
            std::string(head) + "dhcp wan mac 02:11:22:33:44:55 address 100.64.3.7/22 gateway 100.64.0.1 server 100.64.0.1 lease 3600 until soon\n",
            std::string(head) + "dhcp wan mac 02:11:22:33:44:55 address 100.64.3.7/22 gateway 100.64.0.1 server 100.64.0.1 lease 0 until 1765621800\n",
            std::string(head) + "dhcp wan mac 02:11:22:33:44:55 address 100.64.3.7/22 gateway 100.64.0.1 server 100.64.0.1 lease 3600\n",
            std::string(head) + "dhcp wan mac 02:11:22:33:44:55 address 100.64.3.7/22 gateway 100.64.0.1 server 100.64.0.1 lease 3600 until\n",
            std::string(head) + "dhcp wan mac 02:11:22:33:44:55 address 0.0.0.0/22 gateway 100.64.0.1 server 100.64.0.1 lease 3600 until 1765621800\n",
            std::string(head) + "dhcp6 wan duid 00030001021122334455 prefix 2a01:cb00:1234:5600::/72 server - preferred-until 1765620600 valid-until 1765621200\n",
            std::string(head) + "dhcp6 wan duid 00030001021122334455 prefix fe80::/56 server - preferred-until 1765620600 valid-until 1765621200\n",
            std::string(head) + "dhcp6 wan duid 00030001021122334455 prefix 2a01:cb00:1234:5600::/56 server xyz preferred-until 1765620600 valid-until 1765621200\n",
            std::string(head) + "dhcp6 wan duid 00030001021122334455 prefix 2a01:cb00:1234:5600::/56 server - valid-until 1765621200\n",
            std::string(head) + "dhcp6\n",
        };
        for (const std::string& t : bad) {
            notes.clear();
            const Leases r = leases_parse(t, c, mac, 777, wall, notes);
            CHECK(none(r) && notes.size() == 1);
            if (!none(r) || notes.size() != 1) std::printf("%s", t.c_str());
        }
        notes.clear();
        // A bad line takes nothing from a good one; a comment at the end of a line is no part of it.
        const Leases r = leases_parse(std::string(head) + "hello there\n" +
            "dhcp wan mac 02:11:22:33:44:55 address 100.64.3.7/22 gateway 100.64.0.1 server 100.64.0.1 lease 3600 until 1765621800  # ok\n",
            c, mac, 777, wall, notes);
        CHECK(r.v4[0].addr == LEASED && r.v4[0].mask == MASK22 && notes.size() == 1);
        notes.clear();
        // An end further away than the lease is long: the lease, no more.
        const Leases far = leases_parse(std::string(head) +
            "dhcp wan mac 02:11:22:33:44:55 address 100.64.3.7/22 gateway 100.64.0.1 server 100.64.0.1 lease 3600 until 1795621800\n",
            c, mac, 777, wall, notes);
        CHECK(far.v4[0].end == 777 + 3600000 && notes.empty());
    }
    {   // On the disk: written in one step, read back, and what happens when it cannot be.
        char dir[] = "/tmp/nr-lease-XXXXXX";
        CHECK(mkdtemp(dir) != nullptr);
        const std::string path = std::string(dir) + "/leases";
        std::string got, err;
        bool missing = false;
        CHECK(!leases_read(path, got, missing) && missing);
        const std::string trap = path + ".tmp";
        CHECK(symlink("victim", trap.c_str()) == 0);
        CHECK(leases_write(path, text, err) && err.empty());
        CHECK(access((std::string(dir) + "/victim").c_str(), F_OK) != 0);
        CHECK(unlink(trap.c_str()) == 0);
        CHECK(leases_read(path, got, missing) && !missing && got == text);
        CHECK(leases_write(path, "written 1\n", err) && leases_read(path, got, missing) && got == "written 1\n");
        CHECK(access((path + ".tmp").c_str(), F_OK) != 0);  // nothing left beside it
        CHECK(!leases_write(std::string(dir) + "/none/leases", text, err) && err.find("No such file") != std::string::npos);
        CHECK(!leases_read(dir, got, missing) && !missing);  // a directory
        unlink(path.c_str());
        rmdir(dir);
    }
}

// A router advertisement of the provider's router that names a prefix.
static rte_mbuf* mk_wan_ra_pfx(Harness& h, uint8_t smac, const In6& sip, uint16_t life, const In6& pfx, uint8_t flags, uint32_t valid,
                               uint32_t pref, uint8_t plen = 64) {
    uint8_t l4[56] = {};
    l4[0] = I6_RA;
    l4[4] = 64;
    put<uint16_t>(l4 + 6, rte_cpu_to_be_16(life));
    l4[16] = 1; l4[17] = 1;
    std::memcpy(l4 + 18, MAC(smac).addr_bytes, 6);
    l4[24] = 3; l4[25] = 4; l4[26] = plen; l4[27] = flags;
    put<uint32_t>(l4 + 28, rte_cpu_to_be_32(valid));
    put<uint32_t>(l4 + 32, rte_cpu_to_be_32(pref));
    std::memcpy(l4 + 40, pfx.b, 16);
    const In6 all = IP6("ff02::1");
    const rte_ether_addr dm = mcast_mac(all);
    rte_mbuf* m = by(h, h.sh.cfg.up6, seal6(mk_ip6(h, WAN, smac, sip, all, IPPROTO_ICMPV6, l4, sizeof l4, 255)));
    rte_pktmbuf_mtod(m, rte_ether_hdr*)->dst_addr = dm;
    return m;
}

// The IPv6 address of the uplink made from the prefix its router advertises (--wan-ip6 auto).
static void test_wan_ip6_auto() {
    const In6 P = IP6("2001:db8:77::"), Q = IP6("2001:db8:78::");
    auto learnt = [](Config& c) {
        must(conf(c, {"--lan-ip", "192.168.10.1/24", "--lan-ip6", "fd00:10::1/64", "--max-sessions", "4096", "--wan-ip", "203.0.113.2/24",
                      "--wan-gw", "203.0.113.1", "--wan-gw6", "auto", "--wan-ip6", "auto"}), "auto6");
    };
    auto given = [](Config& c) {
        must(conf(c, {"--lan-ip", "192.168.10.1/24", "--lan-ip6", "fd00:10::1/64", "--max-sessions", "4096", "--wan-ip", "203.0.113.2/24",
                      "--wan-gw", "203.0.113.1", "--wan-gw6", "fe80::1", "--wan-ip6", "auto"}), "auto6 given");
    };
    auto made = [](Harness& h, const In6& prefix) {
        In6 a = prefix;
        std::memcpy(a.b + 8, h.sh.ll6[h.sh.cfg.wan[0].port].b + 8, 8);
        return a;
    };
    {
        Harness h(2, false, 1024, 65535, true, learnt);
        const Config& c = h.sh.cfg;
        CHECK(c.dyn && c.wan[0].ip6_auto && c.wan[0].gw6_auto && c.wan[0].plen6 == 0);
        h.step();
        h.clear();
        h.events();
        // What is no prefix to make an address from: not autonomous, not a /64, link-local, the LAN's own, nothing valid.
        h.in(1, mk_wan_ra_pfx(h, 0x77, PGW, 1800, P, 0x80, 86400, 14400));
        h.in(1, mk_wan_ra_pfx(h, 0x77, PGW, 1800, P, 0xc0, 86400, 14400, 60));
        h.in(1, mk_wan_ra_pfx(h, 0x77, PGW, 1800, IP6("fe80::"), 0xc0, 86400, 14400));
        h.in(1, mk_wan_ra_pfx(h, 0x77, PGW, 1800, IP6("fd00:10::"), 0xc0, 86400, 14400));
        h.in(1, mk_wan_ra_pfx(h, 0x77, PGW, 1800, P, 0xc0, 0, 0));
        h.in(1, mk_wan_ra_pfx(h, 0x77, PGW, 1800, P, 0xc0, 600, 900));
        h.step();
        CHECK(c.wan[0].gw6 == PGW && c.wan[0].plen6 == 0);
        h.events();
        h.in(1, mk_wan_ra_pfx(h, 0x77, PGW, 1800, P, 0xc0, 86400, 14400));
        h.step();
        const In6 mine = made(h, P);
        auto ns = sent_icmp6(h, 1, I6_NS);
        CHECK(!c.wan[0].plen6 && ns.size() == 1 && src6(ns[0].m).zero() && dst6(ns[0].m) == solicited_node(mine) &&
              plen6(ns[0].m) == 24 && ld6(l6h(ns[0].m) + 8) == mine);
        jump(h, 1000);
        CHECK(c.wan[0].plen6 == 64 && c.wan[0].ip6 == mine && !mine.link_local() &&
              has_event(h.events(), "from the prefix its router advertises, valid 86399 s"));
        h.clear();
        // The address answers: a ping from outside, and the router's question about who has it.
        h.in(0, by(h, 0, mk_echo6(h, WAN, 0x99, R6a, mine, I6_ECHO_REQ, 3)));
        CHECK(h.out.size() == 1 && l6h(h.out[0].m)[0] == I6_ECHO_REP && src6(h.out[0].m) == mine);
        h.clear();
        h.in(0, by(h, 0, mk_ns(h, WAN, 0x77, PGW, mine)));
        CHECK(h.out.size() == 1 && l6h(h.out[0].m)[0] == I6_NA && ld6(l6h(h.out[0].m) + 8) == mine);
        h.clear();
        // The prefix is on the link: its hosts are neighbours, asked for themselves.
        const In6 nb = IP6("2001:db8:77::5");
        h.sh.neigh6.learn(1, nb, MAC(0x55), h.now, true);
        h.in(0, mk_udp6(h, LAN, 0x25, A6, 5000, nb, 4500));
        CHECK(h.out.size() == 1 && same_mac(edst(h.out[0].m), MAC(0x55)));
        h.clear();
        // Another router of the link, and another prefix of the same one: the address stays.
        h.in(1, mk_wan_ra_pfx(h, 0x78, IP6("fe80::2"), 1800, Q, 0xc0, 86400, 14400));
        h.in(1, mk_wan_ra_pfx(h, 0x77, PGW, 1800, Q, 0xc0, 86400, 14400));
        h.step();
        CHECK(c.wan[0].ip6 == mine);
        // A lifetime of a minute, when a day was left, cuts it to two hours and no further.
        h.in(1, mk_wan_ra_pfx(h, 0x77, PGW, 9000, P, 0xc0, 60, 60));
        h.step();
        jump(h, 61000);
        CHECK(c.wan[0].plen6 == 64 && c.wan[0].ip6 == mine);
        // A longer one is taken as it is.
        h.in(1, mk_wan_ra_pfx(h, 0x77, PGW, 9000, P, 0xc0, 10800, 60));
        h.step();
        jump(h, 7300000);
        CHECK(c.wan[0].plen6 == 64);
        h.events();
        jump(h, 3600000);
        CHECK(c.wan[0].plen6 == 0 && c.wan[0].ip6.zero() && has_event(h.events(), "is no longer advertised, the address is gone"));
        h.clear();
        h.in(0, by(h, 0, mk_echo6(h, WAN, 0x99, R6a, mine, I6_ECHO_REQ, 3)));
        CHECK(h.out.empty());
        // Then the next prefix is taken. Without the on-link flag the address alone: its prefix is reached by the gateway.
        h.in(1, mk_wan_ra_pfx(h, 0x77, PGW, 1800, Q, 0x40, 86400, 14400));
        h.step();
        jump(h, 1000);
        CHECK(c.wan[0].plen6 == 128 && c.wan[0].ip6 == made(h, Q) && c.wan[0].gw6 == PGW);
    }
    {   // A gateway that is given: its advertisements only.
        Harness h(2, false, 1024, 65535, true, given);
        const Config& c = h.sh.cfg;
        CHECK(c.dyn && c.wan[0].ip6_auto && !c.wan[0].gw6_auto);
        h.in(1, mk_wan_ra_pfx(h, 0x78, IP6("fe80::2"), 1800, Q, 0xc0, 86400, 14400));
        h.step();
        CHECK(c.wan[0].plen6 == 0);
        h.in(1, mk_wan_ra_pfx(h, 0x99, PGW, 0, P, 0xc0, 86400, 14400));  // (no default router: nobody asked that of it)
        h.step();
        h.in(1, by(h, 0, mk_na(h, WAN, 0x58, made(h, P), h.sh.ll6[1], made(h, P))));
        jump(h, 1000);
        CHECK(!c.wan[0].plen6 && has_event(h.events(), "duplicate IPv6 address"));
        h.in(1, mk_wan_ra_pfx(h, 0x99, PGW, 0, P, 0xc0, 86400, 14400));
        h.step();
        h.in(1, by(h, 0, mk_ns(h, WAN, 0x58, In6{}, made(h, P), false)));
        jump(h, 1000);
        CHECK(!c.wan[0].plen6 && has_event(h.events(), "duplicate IPv6 address"));
        h.in(1, mk_wan_ra_pfx(h, 0x99, PGW, 0, P, 0xc0, 86400, 14400));
        h.step();
        jump(h, 1000);
        CHECK(c.wan[0].plen6 == 64 && c.wan[0].ip6 == made(h, P) && c.wan[0].gw6 == PGW);
    }
    // The settings.
    Config c;
    CHECK(!conf(c, {"--lan-ip", "192.168.10.1/24", "--lan-ip6", "fd00:10::1/64", "--wan-ip", "203.0.113.2/24", "--wan-gw", "203.0.113.1",
                    "--wan-gw6", "2001:db8::1", "--wan-ip6", "auto"}));
    Config d;
    CHECK(!conf(d, {"--lan-ip", "192.168.10.1/24", "--lan-ip6", "fd00:10::1/64", "--wan-ip", "203.0.113.2/24", "--wan-gw", "203.0.113.1",
                    "--wan-ip6", "auto"}));
    Config e;
    CHECK(conf(e, {"--lan-ip", "192.168.10.1/24", "--lan-ip6", "fd00:10::1/64", "--uplink",
                   "fibre port=1 ip=203.0.113.2/24 gw=203.0.113.1 gw6=auto ip6=auto"}) && e.wan[0].ip6_auto && e.dyn);
    Config f;  // the last word counts
    CHECK(conf(f, {"--lan-ip", "192.168.10.1/24", "--lan-ip6", "fd00:10::1/64", "--wan-ip", "203.0.113.2/24", "--wan-gw", "203.0.113.1",
                   "--wan-gw6", "fe80::1", "--wan-ip6", "auto", "--wan-ip6", "2001:db8:113::2/64"}) && !f.wan[0].ip6_auto && !f.dyn);
}

static void test_dhcp_config() {
    auto parse = [](std::vector<const char*> a, Config& c) {
        a.insert(a.begin(), "t");
        return parse_args(static_cast<int>(a.size()), const_cast<char**>(a.data()), c);
    };
    const std::vector<const char*> base{"--lan-ip", "192.168.10.1/24"};
    auto with = [&base](std::initializer_list<const char*> more) {
        std::vector<const char*> a = base;
        a.insert(a.end(), more);
        return a;
    };
    {   // Everything, as options of a router with one uplink.
        Config c;
        box_conf(c);
        const Uplink& u = c.wan[0];
        const rte_ether_addr box{{0x02, 0x11, 0x22, 0x33, 0x44, 0x55}};
        CHECK(c.dyn && c.v6 && u.dhcp && !u.ip && !u.gw && !u.nat_ip && u.mac_set && same_mac(u.mac, box) && u.tag.vid == 832 &&
              u.tag.prio == 0 && u.dhcp_prio == 6 && u.nd_prio == 6 && u.dhcp6 && u.gw6_auto && u.gw6.zero() && u.pd_hint == 56);
        CHECK(u.dhcp_opts.size() == 3 && u.dhcp_opts[0].code == 60 && u.dhcp_opts[0].data == Bytes({'s', 'a', 'g', 'e', 'm'}) &&
              u.dhcp_opts[1].code == 77 && u.dhcp_opts[1].data.size() == 44 && u.dhcp_opts[1].data[0] == 0x2b &&
              u.dhcp_opts[1].data[1] == 'F' && u.dhcp_opts[1].data[43] == '7' && u.dhcp_opts[2].code == 90 &&
              u.dhcp_opts[2].data.size() == 33 && u.dhcp_opts[2].data[11] == 0x1a && u.dhcp_opts[2].data[22] == 'f');
        CHECK(u.dhcp6_opts.size() == 3 && u.dhcp6_opts[0].code == 11 && u.dhcp6_opts[0].data == u.dhcp_opts[2].data &&
              u.dhcp6_opts[1].code == 15 && u.dhcp6_opts[1].data.size() == 45 && u.dhcp6_opts[2].code == 16 &&
              u.dhcp6_opts[2].data == Bytes({0, 0, 4, 0x0e, 0, 5, 's', 'a', 'g', 'e', 'm'}));
        CHECK(c.lan[0].pd && c.lan[0].pd_id == 0 && !c.lan[0].plen6);
    }
    {   // The same as keys of an uplink, with a second uplink beside it; an option given twice is the last one.
        Config c;
        CHECK(parse(with({"--lan-ip6", "pd:1f", "--lan-net", "20=192.168.20.1/24,pd:20", "--lan-net", "30=192.168.30.1/24",
                          "--uplink", "fibre port=1 vlan=832 ip=dhcp mac=02:11:22:33:44:55 dhcp-prio=6 nd-prio=5 opt=60=str:sagem "
                                      "opt=60=hex:0102 opt6=16=hex:00:00:04:0e dhcp6=on pd-hint=60 gw6=auto",
                          "--uplink", "lte port=2 ip=198.51.100.2/24 gw=198.51.100.1"}), c));
        CHECK(c.nwan == 2 && c.wan[0].dhcp && !c.wan[1].dhcp && c.dyn && c.wan[0].dhcp_prio == 6 && c.wan[0].nd_prio == 5 &&
              c.wan[1].dhcp_prio == -1 && c.wan[1].nd_prio == -1 && c.wan[0].pd_hint == 60 && c.wan[0].gw6_auto && c.up6 == 0);
        CHECK(c.wan[0].dhcp_opts.size() == 1 && c.wan[0].dhcp_opts[0].data == Bytes({1, 2}) && c.wan[0].dhcp6_opts.size() == 1 &&
              c.wan[0].dhcp6_opts[0].data == Bytes({0, 0, 4, 0x0e}));
        CHECK(c.lan[0].pd && c.lan[0].pd_id == 0x1f && c.lan[1].pd && c.lan[1].pd_id == 0x20 && !c.lan[2].pd && c.v6);
        // A static address and gateway with a delegated prefix; the gateway given, not learnt.
        Config d;
        CHECK(parse(with({"--lan-ip6", "pd", "--wan-ip", "203.0.113.2/24", "--wan-gw", "203.0.113.1", "--wan-dhcp6", "on",
                          "--wan-gw6", "fe80::1", "--wan-pd-hint", "0"}), d));
        CHECK(d.dyn && !d.wan[0].dhcp && d.wan[0].dhcp6 && !d.wan[0].gw6_auto && d.wan[0].gw6 == IP6("fe80::1") && d.wan[0].pd_hint == 0);
        // Only the gateway learnt, the prefix of the LAN given.
        Config e;
        CHECK(parse(with({"--lan-ip6", "fd00:10::1/64", "--wan-ip", "203.0.113.2/24", "--wan-gw", "203.0.113.1", "--wan-gw6", "auto"}), e));
        CHECK(e.dyn && e.wan[0].gw6_auto && !e.wan[0].dhcp6 && e.lan[0].plen6 == 64 && !e.lan[0].pd);
        // Nothing of all this: a router as before.
        Config f;
        CHECK(parse(with({"--wan-ip", "203.0.113.2/24", "--wan-gw", "203.0.113.1", "--wan-mac", "02:00:00:00:00:07"}), f));
        CHECK(!f.dyn && f.wan[0].mac_set && f.wan[0].dhcp_prio == -1);
        // From one run to the next: the lease file, and the leases given back at stop on the uplinks that say so.
        CHECK(!c.wan[0].dhcp_release && c.lease_file.empty());
        Config g;
        CHECK(parse(with({"--wan-ip", "dhcp", "--wan-dhcp-release", "on", "--lease-file", "/var/lib/natrouter/leases"}), g));
        CHECK(g.wan[0].dhcp_release && g.lease_file == "/var/lib/natrouter/leases");
        Config k;
        CHECK(parse(with({"--lan-ip6", "pd", "--uplink", "fibre port=1 ip=dhcp dhcp6=on dhcp-release=on",
                          "--uplink", "cable port=2 ip=dhcp dhcp-release=off", "--lease-file", "leases"}), k));
        CHECK(k.wan[0].dhcp_release && !k.wan[1].dhcp_release && k.lease_file == "leases");
        Config m;  // a prefix by DHCPv6 beside a fixed address is a lease too
        CHECK(parse(with({"--lan-ip6", "pd", "--wan-ip", "203.0.113.2/24", "--wan-gw", "203.0.113.1", "--wan-dhcp6", "on",
                          "--wan-dhcp-release", "on", "--lease-file", "leases"}), m));
        CHECK(m.wan[0].dhcp_release && !m.wan[0].dhcp);
    }
    {   // In a file the same settings are lines.
        char path[] = "/tmp/nr-conf-XXXXXX";
        int fd = mkstemp(path);
        const std::string text = "lan-ip 192.168.10.1/24\nlan-ip6 pd\nwan-vlan 832\nwan-mac 02:11:22:33:44:55\nwan-ip dhcp\n"
                                 "wan-dhcp-prio 6\nwan-nd-prio 6\nwan-dhcp-option 60=str:sagem\n"
                                 "wan-dhcp-option 77=hex:2b,str:FSVDSL_livebox.Internet.softathome.Livebox7\n"
                                 "wan-dhcp6 on\nwan-dhcp6-option 16=hex:0000040E0005736167656D\nwan-pd-hint 56\n"
                                 "wan-dhcp-release on\nlease-file /var/lib/natrouter/leases   # kept across restarts\n";
        CHECK(fd >= 0 && write(fd, text.data(), text.size()) == static_cast<ssize_t>(text.size()));
        if (fd >= 0) close(fd);
        Config c;
        CHECK(parse({"--config", path}, c));
        CHECK(c.wan[0].dhcp && c.wan[0].mac_set && c.wan[0].dhcp_prio == 6 && c.wan[0].dhcp_opts.size() == 2 &&
              c.wan[0].dhcp_opts[1].data.size() == 44 && c.wan[0].dhcp6 && c.wan[0].dhcp6_opts.size() == 1 && c.lan[0].pd);
        CHECK(c.wan[0].dhcp_release && c.lease_file == "/var/lib/natrouter/leases");
        unlink(path);
    }
    // Refused, each with its reason on stderr. (Each from settings of its own: what a refused set leaves behind is not to be read.)
    auto fresh = [&parse](std::vector<const char*> a) { Config c; return parse(a, c); };
    const std::vector<std::vector<const char*>> bad = {
        with({"--wan-ip", "dhcp", "--wan-gw", "203.0.113.1"}),                      // the gateway comes with the lease
        with({"--wan-ip", "dhcp", "--nat-ip", "203.0.113.9"}),
        with({"--wan-ip", "203.0.113.2/24", "--wan-gw", "203.0.113.1", "--wan-dhcp-option", "60=str:x"}),  // options, no DHCP
        with({"--wan-ip", "203.0.113.2/24", "--wan-gw", "203.0.113.1", "--lan-ip6", "fd00::1/64", "--wan-gw6", "fe80::1",
              "--wan-dhcp6-option", "16=hex:00"}),
        with({"--wan-ip", "dhcp", "--wan-dhcp-option", "53=hex:01"}),               // the client's own
        with({"--wan-ip", "dhcp", "--wan-dhcp-option", "50=hex:01020304"}),
        with({"--wan-ip", "dhcp", "--wan-dhcp-option", "0=hex:01"}),
        with({"--wan-ip", "dhcp", "--wan-dhcp-option", "255=hex:01"}),
        with({"--wan-ip", "dhcp", "--wan-dhcp-option", "60"}),
        with({"--wan-ip", "dhcp", "--wan-dhcp-option", "60="}),
        with({"--wan-ip", "dhcp", "--wan-dhcp-option", "60=sagem"}),                // str: or hex:
        with({"--wan-ip", "dhcp", "--wan-dhcp-option", "60=hex:abc"}),              // half a byte
        with({"--wan-ip", "dhcp", "--wan-dhcp-option", "60=hex:zz"}),
        with({"--wan-ip", "dhcp", "--lan-ip6", "pd", "--wan-dhcp6", "on", "--wan-dhcp6-option", "25=hex:00"}),
        with({"--wan-ip", "dhcp", "--lan-ip6", "pd", "--wan-dhcp6", "on", "--wan-dhcp6-option", "2=hex:00"}),
        with({"--wan-ip", "dhcp", "--wan-mac", "01:00:5e:00:00:01"}),               // a group address
        with({"--wan-ip", "dhcp", "--wan-mac", "00:00:00:00:00:00"}),
        with({"--wan-ip", "dhcp", "--wan-mac", "02:11:22:33:44"}),
        with({"--wan-ip", "dhcp", "--wan-vlan", "832", "--wan-dhcp-prio", "8"}),
        with({"--wan-ip", "dhcp", "--wan-dhcp-prio", "6"}),                         // a priority needs a tag
        with({"--wan-ip", "203.0.113.2/24", "--wan-gw", "203.0.113.1", "--wan-nd-prio", "6"}),
        with({"--wan-ip", "203.0.113.2/24", "--wan-gw", "203.0.113.1", "--wan-vlan", "832", "--wan-dhcp-prio", "6"}),  // no DHCP at all
        with({"--wan-ip", "dhcp", "--nat-ports", "60-2000"}),                       // port 68 is the client's
        with({"--wan-ip", "dhcp", "--forward", "udp:68:192.168.10.5"}),
        with({"--wan-ip", "dhcp", "--lan-ip6", "pd"}),                              // a prefix from nowhere
        with({"--wan-ip", "dhcp", "--lan-ip6", "fd00::1/64", "--wan-dhcp6", "on"}),  // a delegation for nobody
        with({"--wan-ip", "dhcp", "--wan-dhcp6", "on"}),
        with({"--wan-ip", "dhcp", "--lan-ip6", "pd:5", "--lan-net", "20=192.168.20.1/24,pd:5", "--wan-dhcp6", "on"}),
        with({"--wan-ip", "dhcp", "--lan-ip6", "pd:10000", "--wan-dhcp6", "on"}),
        with({"--wan-ip", "dhcp", "--lan-ip6", "pd:", "--wan-dhcp6", "on"}),
        with({"--wan-ip", "dhcp", "--lan-ip6", "pdx", "--wan-dhcp6", "on"}),
        with({"--wan-ip", "dhcp", "--lan-ip6", "pd", "--wan-dhcp6", "on", "--wan-pd-hint", "40"}),
        with({"--wan-ip", "dhcp", "--lan-ip6", "pd", "--wan-dhcp6", "maybe"}),
        with({"--uplink", "a port=1 vlan=10 ip=dhcp mac=02:00:00:00:00:01", "--uplink", "b port=1 vlan=20 ip=dhcp"}),  // one port, one MAC
        with({"--uplink", "a port=1 ip=dhcp gw=10.0.0.1"}),
        with({"--wan-ip", "203.0.113.2/24", "--wan-gw", "203.0.113.1", "--wan-dhcp-release", "on"}),  // nothing to give back
        with({"--wan-ip", "dhcp", "--wan-dhcp-release", "maybe"}),
        with({"--uplink", "a port=1 ip=198.51.100.2/24 gw=198.51.100.1 dhcp-release=on"}),
        with({"--wan-ip", "203.0.113.2/24", "--wan-gw", "203.0.113.1", "--lease-file", "leases"}),    // no lease to keep
        with({"--wan-ip", "203.0.113.2/24", "--wan-gw", "203.0.113.1", "--lan-ip6", "fd00::1/64", "--wan-gw6", "auto",
              "--lease-file", "leases"}),
        with({"--wan-ip", "dhcp", "--lease-file", ""}),
    };
    for (const auto& a : bad) {
        const bool ok = fresh(a);
        CHECK(!ok);
        if (ok) { for (const char* x : a) std::printf("%s ", x); std::printf("\n"); }
    }
    {   // Too much for one message.
        std::string big = "200=hex:";
        for (int i = 0; i < 255; i++) big += "ab";
        std::string o1 = "201=" + big.substr(4), o2 = "202=" + big.substr(4), o3 = "203=" + big.substr(4);
        CHECK(fresh(with({"--wan-ip", "dhcp", "--wan-dhcp-option", big.c_str(), "--wan-dhcp-option", o1.c_str(),
                          "--wan-dhcp-option", o2.c_str()})));
        CHECK(!fresh(with({"--wan-ip", "dhcp", "--wan-dhcp-option", big.c_str(), "--wan-dhcp-option", o1.c_str(),
                           "--wan-dhcp-option", o2.c_str(), "--wan-dhcp-option", o3.c_str()})));
        CHECK(!fresh(with({"--wan-ip", "dhcp", "--wan-dhcp-option", (big + "ab").c_str()})));  // 255 bytes in one option
        std::string id = "1=hex:";
        for (int i = 0; i < 131; i++) id += "01";
        CHECK(!fresh(with({"--wan-ip", "dhcp", "--lan-ip6", "pd", "--wan-dhcp6", "on", "--wan-dhcp6-option", id.c_str()})));
        id.resize(id.size() - 2);
        CHECK(fresh(with({"--wan-ip", "dhcp", "--lan-ip6", "pd", "--wan-dhcp6", "on", "--wan-dhcp6-option", id.c_str()})));
    }
    // Two uplinks of one port with the same MAC address are fine.
    CHECK(fresh(with({"--uplink", "a port=1 vlan=10 ip=dhcp mac=02:00:00:00:00:01",
                      "--uplink", "b port=1 vlan=20 ip=dhcp mac=02:00:00:00:00:01"})));
}

// ---- what the outside may not do --------------------------------------------

// The public port of a new mapping is one of the free ports, chosen so that
// nobody outside can tell which (rand.hpp, PortFifo::pop_random).
static void test_port_choice() {
    // SipHash-2-4: the value its authors give for the message 00 01 .. 07 under the key 00 01 .. 0f.
    CHECK(Rng::sip(0x0706050403020100ull, 0x0f0e0d0c0b0a0908ull, 0x0706050403020100ull) == 0x93f5f5799a932462ull);
    {
        Rng a(1, 2), b(1, 2), c(1, 3);
        unsigned same = 0, other = 0, high = 0;
        bool in_range = true;
        for (uint32_t i = 0; i < 1000; i++) {
            const uint32_t n = 2 + i * 37 % 5000, x = a.below(n);
            in_range &= x < n;
            same += x == b.below(n);   // the same key: the same numbers
            other += x == c.below(n);  // another key: others
            high += x >= n / 2;
        }
        CHECK(in_range);
        CHECK(same == 1000);
        // Fixed keys and bounds give reproducible counts.
        CHECK(other == 1);
        CHECK(high == 518);
        CHECK(a.below(1) == 0);
    }
    {   // Four workers: each port is one of its worker's pool, none is given twice,
        // and they come neither in the order of the pool nor next to each other.
        Harness h(4);
        std::vector<int> got[4];
        std::vector<bool> given(65536);
        unsigned twice = 0;
        for (uint16_t sp = 5000; sp < 5400; sp++) {
            const unsigned q = nic_rx(h, LAN, mk_udp(h, LAN, 0x25, A, sp, R1, 4000));
            CHECK(h.out.size() == 1);
            if (h.out.size() != 1) return;
            const uint16_t pp = sport(h.out[0].m);
            CHECK(pp >= 1024 && h.sh.steer.pub[0][pp] == q);
            twice += given[pp];
            given[pp] = true;
            got[q].push_back(pp);
            h.clear();
        }
        CHECK(twice == 0 && h.mappings() == 400 && mismatches(h) == 0 && h.total().handoff == 0);
        for (auto& v : got) {
            unsigned down = 0, near = 0;
            for (size_t i = 1; i < v.size(); i++) {
                down += v[i] < v[i - 1];
                near += std::abs(v[i] - v[i - 1]) < 64;
            }
            CHECK(v.size() > 50 && down > v.size() / 4 && down < v.size() * 3 / 4 && near < v.size() / 8);
        }
    }
    {   // Two routers with the keys the kernel gave them (not the key of the
        // harness): the same inside endpoints, other public ports.
        Harness h(1);
        Nat a(0, h.sh.cfg, h.sh.steer, SOCKET_ID_ANY), b(0, h.sh.cfg, h.sh.steer, SOCKET_ID_ANY);
        unsigned same = 0;
        for (uint16_t sp = 5000; sp < 5064; sp++)
            same += a.map_out(P_UDP, A, rte_cpu_to_be_16(sp)) == b.map_out(P_UDP, A, rte_cpu_to_be_16(sp));
        CHECK(same < 4 && a.mappings_in_use() == 64 && b.mappings_in_use() == 64);
    }
    {   // A port that was just freed is at the tail of the queue and the choice
        // is among its older half: here it comes back last of all.
        Harness h(1, false, 2000, 2063);
        h.in(0, mk_udp(h, LAN, 0x25, A, 5000, R1, 4000));
        CHECK(h.out.size() == 1);
        if (h.out.size() != 1) return;
        const uint16_t freed = sport(h.out[0].m);
        h.clear();
        h.advance(31000);  // nobody answered: 30 s
        h.expire_all();
        CHECK(h.mappings() == 0 && h.w[0]->nat.free_ports(P_UDP) == 64);
        std::vector<bool> given(65536);
        unsigned again_at = 0;
        for (uint16_t i = 0; i < 64; i++) {
            h.in(0, mk_udp(h, LAN, 0x26, B, static_cast<uint16_t>(6000 + i), R1, 4000));
            CHECK(h.out.size() == 1);
            if (h.out.size() != 1) return;
            const uint16_t pp = sport(h.out[0].m);
            CHECK(pp >= 2000 && pp <= 2063 && !given[pp]);
            given[pp] = true;
            if (pp == freed) again_at = i;
            h.clear();
        }
        CHECK(again_at >= 61 && h.w[0]->nat.free_ports(P_UDP) == 0 && h.total().no_port == 0);
    }
}

// A packet from the WAN cannot have a source that is on the inside, the
// router itself, or no host at all. Without the check, whoever sends such a
// packet to a forward, to the DMZ host or to an open mapping makes a LAN
// host believe that a neighbour, the router or itself is speaking.
static void test_wan_source() {
    Harness h(1, true);  // filtering by endpoint alone: whatever passes the door reaches A
    h.in(0, mk_udp(h, LAN, 0x25, A, 5000, R1, 4000));
    h.in(0, mk_tcp(h, LAN, 0x25, A, 5000, R1, 443, TCP_SYN));
    CHECK(h.out.size() == 2);
    if (h.out.size() != 2) return;
    const uint16_t pu = sport(h.out[0].m), pt = sport(h.out[1].m);
    h.clear();
    const rte_be32_t bad[] = {B, A, IP4(192, 168, 10, 200), LAN_IP, IP4(192, 168, 10, 255), WAN_IP, IP4(127, 0, 0, 1),
                              IP4(0, 0, 0, 0), IP4(0, 1, 2, 3), IP4(224, 0, 0, 1), IP4(239, 255, 255, 250),
                              IP4(240, 0, 0, 1), IP4(255, 255, 255, 255)};
    uint64_t n = 0;
    for (rte_be32_t s : bad) {
        h.in(0, mk_udp(h, WAN, 0x99, s, 4444, WAN_IP, pu));
        h.in(0, mk_tcp(h, WAN, 0x99, s, 4444, WAN_IP, pt, TCP_SYN));
        h.in(0, mk_echo(h, WAN, 0x99, s, WAN_IP, 8, 7));  // a ping to the router: not answered either
        n += 3;
        CHECK(h.out.empty() && h.total().spoof == n);
    }
    CHECK(h.sessions() == 2 && h.w[0]->nat.sessions_from_outside() == 0);
    // Any other source passes, a private one too: the network of the provider may be private.
    const rte_be32_t good[] = {R2, GW, IP4(10, 1, 2, 3), IP4(192, 168, 11, 1), IP4(100, 64, 0, 1), IP4(172, 16, 0, 1),
                               IP4(126, 255, 255, 255), IP4(128, 0, 0, 1), IP4(223, 255, 255, 254)};
    for (rte_be32_t s : good) {
        h.in(0, mk_udp(h, WAN, 0x99, s, 4444, WAN_IP, pu));
        CHECK(h.out.size() == 1 && h.out[0].port == 0 && src(h.out[0].m) == s && dst(h.out[0].m) == A);
        h.clear();
    }
    h.in(0, mk_echo(h, WAN, 0x99, R2, WAN_IP, 8, 7));
    CHECK(h.out.size() == 1 && h.out[0].port == 1 && dst(h.out[0].m) == R2);
    h.clear();
    // A LAN host that talks to the public address did not come in by the
    // WAN port: its packet is turned round (hairpin) with the public address
    // as its source, and passes.
    h.in(0, mk_udp(h, LAN, 0x26, B, 6000, WAN_IP, pu));
    CHECK(h.out.size() == 1 && h.total().hairpin == 1 && h.total().spoof == n);
    if (h.out.size() == 1) CHECK(h.out[0].port == 0 && src(h.out[0].m) == WAN_IP && dst(h.out[0].m) == A && csums_ok(h.out[0].m));
    h.clear();

    // A forward and the DMZ host are behind the same door.
    Harness f(1, false, 1024, 65535, true, [](Config& c) {
        add_fwd(c, "udp:5353:192.168.10.25:5353");
        c.snat.dmz = B;
    });
    f.in(0, mk_udp(f, WAN, 0x99, B, 53, WAN_IP, 5353));
    f.in(0, mk_udp(f, WAN, 0x99, A, 53, WAN_IP, 9999));
    f.in(0, mk_udp(f, WAN, 0x99, IP4(127, 0, 0, 1), 53, WAN_IP, 9999));
    CHECK(f.out.empty() && f.total().spoof == 3 && f.total().fwd == 0 && f.total().dmz == 0);
    f.in(0, mk_udp(f, WAN, 0x99, R1, 53, WAN_IP, 5353));
    f.in(0, mk_udp(f, WAN, 0x99, R1, 53, WAN_IP, 9999));
    CHECK(f.out.size() == 2 && f.total().fwd == 1 && f.total().dmz == 1);
}

// Sessions that packets from outside create (on a mapping open to the
// outside, or by an IPv6 allow rule) take half of a worker's table at most,
// and a TCP connection opened from outside is kept 30 s until the outside
// shows that it receives the answers.
static void test_outside_sessions() {
    {   // IPv4, UDP: a mapping that anyone may write to, and someone who does under many addresses.
        Harness h(1, true);
        Nat& nat = h.w[0]->nat;
        const unsigned half = h.sh.cfg.max_sessions / 2;
        h.in(0, mk_udp(h, LAN, 0x25, A, 5000, R1, 4000));
        CHECK(h.out.size() == 1);
        if (h.out.size() != 1) return;
        const uint16_t pp = sport(h.out[0].m);
        h.clear();
        auto remote = [](unsigned i) { return IP4(77, static_cast<uint8_t>(i >> 8), static_cast<uint8_t>(i), 9); };
        unsigned passed = 0;
        for (unsigned i = 0; i < half + 500; i++) {
            h.in(0, mk_udp(h, WAN, 0x99, remote(i), 4000, WAN_IP, pp));
            passed += static_cast<unsigned>(h.out.size());
            h.clear();
        }
        CHECK(passed == half && h.total().in_limit == 500 && nat.st.in_full == 500 && nat.outside_full());
        CHECK(nat.sessions_from_outside() == half && h.sessions() == half + 1);
        CHECK(h.total().no_session == 0 && h.total().filtered == 0 && nat.st.sess_full == 0);
        // Who has a session goes on: one of those remotes, and the answer to A's own flow.
        h.in(0, mk_udp(h, WAN, 0x99, remote(0), 4000, WAN_IP, pp));
        h.in(0, mk_udp(h, WAN, 0x99, R1, 4000, WAN_IP, pp));
        CHECK(h.out.size() == 2);
        h.clear();
        // The LAN hosts open flows as before: the other half is theirs,
        // also towards a remote that was just refused.
        for (uint16_t sp = 6000; sp < 6200; sp++) h.in(0, mk_udp(h, LAN, 0x26, B, sp, R2, 443));
        h.in(0, mk_udp(h, LAN, 0x25, A, 5000, remote(half + 1), 4000));
        h.in(0, mk_udp(h, WAN, 0x99, remote(half + 1), 4000, WAN_IP, pp));
        CHECK(h.out.size() == 202 && h.sessions() == half + 202 && nat.sessions_from_outside() == half);
        CHECK(h.total().no_session == 0 && h.total().no_port == 0 && h.total().in_limit == 500);
        h.clear();
        // Nobody answered those packets: they are forgotten after 30 s, and the door is open again.
        h.advance(31000);
        h.expire_all();
        CHECK(nat.sessions_from_outside() == 0 && !nat.outside_full() && h.sessions() == 2);
        h.in(0, mk_udp(h, WAN, 0x99, remote(half + 2), 4000, WAN_IP, pp));
        CHECK(h.out.size() == 1 && nat.sessions_from_outside() == 1 && h.total().in_limit == 500);
    }
    {   // IPv4, TCP. Four connections to a mapping from outside:
        //   R2    sends a SYN and nothing else
        //   F     sends a SYN, then an ACK with a number it made up
        //   G     the same, but A sends its answer again after 20 s
        //   REAL  acknowledges what A answered
        Harness h(1, true);
        Nat& nat = h.w[0]->nat;
        const rte_be32_t F = IP4(9, 9, 9, 9), G = IP4(9, 9, 9, 10), REAL = IP4(9, 9, 9, 11);
        h.in(0, mk_tcp(h, LAN, 0x25, A, 6000, R1, 443, TCP_SYN));
        CHECK(h.out.size() == 1);
        if (h.out.size() != 1) return;
        const uint16_t pp = sport(h.out[0].m);
        h.clear();
        const uint32_t ISN = 0xfffffff0u;  // A's sequence number; the answer to it wraps round
        h.in(0, mk_tcp(h, WAN, 0x99, R2, 1111, WAN_IP, pp, TCP_SYN, 100));
        for (rte_be32_t r : {F, G, REAL}) {
            h.in(0, mk_tcp(h, WAN, 0x99, r, 2222, WAN_IP, pp, TCP_SYN, 100));
            h.in(0, mk_tcp(h, LAN, 0x25, A, 6000, r, 2222, TCP_SYN | TCP_ACK, ISN, 101));
        }
        h.in(0, mk_tcp(h, WAN, 0x99, F, 2222, WAN_IP, pp, TCP_ACK, 101, 0x12345678));
        h.in(0, mk_tcp(h, WAN, 0x99, F, 2222, WAN_IP, pp, TCP_ACK, 101, ISN));               // one short
        h.in(0, mk_tcp(h, WAN, 0x99, F, 2222, WAN_IP, pp, TCP_ACK, 101, ISN + 2 + 65535));   // one too far
        h.in(0, mk_tcp(h, WAN, 0x99, G, 2222, WAN_IP, pp, TCP_ACK, 101, 0x80000000u));
        h.in(0, mk_tcp(h, WAN, 0x99, REAL, 2222, WAN_IP, pp, TCP_ACK, 101, ISN + 1));
        CHECK(h.out.size() == 12 && h.sessions() == 5 && nat.sessions_from_outside() == 4);  // all of it is forwarded
        h.clear();
        h.advance(20000);
        h.in(0, mk_tcp(h, LAN, 0x25, A, 6000, G, 2222, TCP_SYN | TCP_ACK, ISN, 101));
        h.clear();
        h.advance(11000);
        h.expire_all();
        CHECK(h.sessions() == 3 && nat.sessions_from_outside() == 2);  // R2 and F are gone
        h.advance(20000);
        h.expire_all();
        CHECK(h.sessions() == 2 && nat.sessions_from_outside() == 1);  // G too, 30 s after its last packet
        // What is left: A's own SYN to R1, in the handshake for 240 s, and
        // the connection of REAL, which is established like any other.
        h.advance(200000);
        h.expire_all();
        CHECK(h.sessions() == 1 && nat.sessions_from_outside() == 1 && h.mappings() == 1);
        h.in(0, mk_tcp(h, WAN, 0x99, REAL, 2222, WAN_IP, pp, TCP_ACK, 101, ISN + 1));
        CHECK(h.out.size() == 1 && dst(h.out[0].m) == A);
        h.clear();
        h.advance(7441000);
        h.expire_all();
        CHECK(h.sessions() == 0 && nat.sessions_from_outside() == 0 && h.mappings() == 0);
    }
    {   // An ACK that acknowledges data A sent after its answer counts as well.
        Harness h(1, true);
        h.in(0, mk_tcp(h, LAN, 0x25, A, 6000, R1, 443, TCP_SYN));
        CHECK(h.out.size() == 1);
        if (h.out.size() != 1) return;
        const uint16_t pp = sport(h.out[0].m);
        h.in(0, mk_tcp(h, WAN, 0x99, R2, 1111, WAN_IP, pp, TCP_SYN, 100));
        h.in(0, mk_tcp(h, LAN, 0x25, A, 6000, R2, 1111, TCP_SYN | TCP_ACK, 5000, 101));
        h.in(0, mk_tcp(h, LAN, 0x25, A, 6000, R2, 1111, TCP_ACK, 5001, 101));  // 1400 bytes, were they there
        h.in(0, mk_tcp(h, WAN, 0x99, R2, 1111, WAN_IP, pp, TCP_ACK, 101, 6401));
        h.advance(241000);
        h.expire_all();
        CHECK(h.sessions() == 1 && h.w[0]->nat.sessions_from_outside() == 1);
    }
    {   // IPv6: an allow rule, and the same two limits.
        Harness h(1, false, 1024, 65535, true, [](Config& c) {
            add_fw(c, "in allow udp to fd00:10::26 port 5000");
            add_fw(c, "in allow tcp to fd00:10::26 port 22");
        });
        Fw6& fw = h.w[0]->fw6;
        const unsigned half = h.sh.cfg.max_sessions / 2;
        auto remote = [](unsigned i) {
            char a[48];
            std::snprintf(a, sizeof a, "2001:db8:77::%x", i + 1);
            return IP6(a);
        };
        unsigned passed = 0;
        for (unsigned i = 0; i < half + 300; i++) {
            h.in(0, mk_udp6(h, WAN, 0x99, remote(i), 4000, B6, 5000));
            passed += static_cast<unsigned>(h.out.size());
            h.clear();
        }
        CHECK(passed == half && h.total().in_limit == 300 && fw.outside_full() && fw.sessions_from_outside() == half);
        CHECK(h.sessions6() == half && h.total().no_session == 0);
        h.in(0, mk_tcp6(h, WAN, 0x99, remote(0), 4000, B6, 22, TCP_SYN));  // TCP is refused as well: one table
        CHECK(h.out.empty() && h.total().in_limit == 301);
        for (uint16_t sp = 6000; sp < 6200; sp++) h.in(0, mk_udp6(h, LAN, 0x25, A6, sp, R6a, 443));
        CHECK(h.out.size() == 200 && h.sessions6() == half + 200 && h.total().no_session == 0);
        h.clear();
        h.advance(31000);
        h.expire_all();
        CHECK(h.sessions6() == 0 && fw.sessions_from_outside() == 0 && !fw.outside_full());
        // TCP: a made-up acknowledgment, and a true one.
        const uint32_t ISN = 777000;
        for (unsigned i = 0; i < 2; i++) {
            h.in(0, mk_tcp6(h, WAN, 0x99, remote(i), 4000, B6, 22, TCP_SYN, 100));
            h.in(0, mk_tcp6(h, LAN, 0x26, B6, 22, remote(i), 4000, TCP_SYN | TCP_ACK, ISN, 101));
            h.in(0, mk_tcp6(h, WAN, 0x99, remote(i), 4000, B6, 22, TCP_ACK, 101, i ? ISN + 1 : 1));
        }
        CHECK(h.out.size() == 6 && h.sessions6() == 2 && fw.sessions_from_outside() == 2);
        h.clear();
        h.advance(31000);
        h.expire_all();
        CHECK(h.sessions6() == 1 && fw.sessions_from_outside() == 1);
        h.advance(7441000);
        h.expire_all();
        CHECK(h.sessions6() == 0 && fw.sessions_from_outside() == 0);
    }
}

// ---- rules by network, uplink and time; limits; log ---------------------------

static void test_fw_conditions() {
    FwNames names;
    names.lan = {"lan", "iot", "guest"};
    names.up = {"fibre", "lte"};
    auto ok = [&names](const char* rule) { Firewall f; std::string e; bool r = f.add(rule, e, &names); if (!r) std::printf("  %s: %s\n", rule, e.c_str()); return r; };
    auto bad = [&names](const char* rule) { Firewall f; std::string e; return !f.add(rule, e, &names) && !e.empty(); };
    CHECK(ok("out deny from net iot via lte"));
    CHECK(ok("in allow tcp to net lan port 22 via fibre log"));
    CHECK(ok("lan deny from net iot to net lan"));
    CHECK(ok("lan allow tcp from net lan to net iot port 80 time mon-fri 08:00-18:00 limit 10/s burst 20 log"));
    CHECK(ok("out deny time sat,sun"));
    CHECK(ok("out deny time 22:00-06:00"));
    CHECK(ok("in allow udp to any port 53 limit 100/m"));
    CHECK(ok("lan allow from 192.168.10.0/24 to net guest"));
    CHECK(ok("out deny from net lan to 8.8.8.8"));
    CHECK(ok("lan deny from fd00:10::/64 to fd00:20::/64"));
    CHECK(bad("out deny from net nowhere"));
    CHECK(bad("in deny from net lan"));          // from outside: the LAN network is the one it goes to
    CHECK(bad("out deny to net iot"));           // to outside: the LAN network is the one it comes from
    CHECK(bad("lan deny via fibre"));            // no uplink between two LAN networks
    CHECK(bad("out deny via cable"));
    CHECK(bad("out deny via"));
    CHECK(bad("in deny icmp limit 5/s"));        // a limit lets through, it does not refuse
    CHECK(bad("in allow icmp limit 0/s"));
    CHECK(bad("in allow icmp limit 5/x"));
    CHECK(bad("in allow icmp limit 5"));
    CHECK(bad("in allow icmp limit 5/s burst 0"));
    CHECK(bad("in allow icmp burst 5"));
    CHECK(bad("out deny time"));
    CHECK(bad("out deny time mon-fri 08:00-08:00"));
    CHECK(bad("out deny time 25:00-26:00"));
    CHECK(bad("out deny time funday"));
    CHECK(bad("out deny time mon time tue"));
    CHECK(bad("out deny log log"));
    CHECK(bad("sideways deny"));
    {   // Without names neither a network nor an uplink can be named.
        Firewall f;
        std::string e;
        CHECK(!f.add("out deny from net lan", e) && !f.add("out deny via fibre", e));
        CHECK(f.add("out deny time mon", e) && f.timed() && !f.nets());
    }
    {   // The list: numbers, texts, a rule put before another, a rule taken away.
        Firewall f;
        std::string e;
        CHECK(f.add("out deny tcp to any port 25", e, &names) && f.add("lan deny from net iot to net lan log", e, &names));
        CHECK(f.add("in  allow   icmp limit 5/s", e, &names, 1));
        CHECK(f.count() == 3 && f.list()[0].text == "in allow icmp limit 5/s" && f.list()[0].dir == FW_IN);
        CHECK(f.list()[1].text == "out deny tcp to any port 25" && f.list()[2].dir == FW_LAN && f.list()[2].r.log);
        CHECK(f.has4(FW_OUT) && f.has6(FW_OUT) && f.has(FW_LAN) && f.has4(FW_IN) && f.nets() && !f.timed());
        CHECK(!f.add("out deny", e, &names, 5) && !f.del(0) && !f.del(4) && f.del(1));
        CHECK(f.count() == 2 && f.list()[0].text == "out deny tcp to any port 25" && !f.has(FW_IN));
        // The number a rule is reported under is its place in the list.
        FwCtx x;
        x.net[0] = 1; x.net[1] = 0;
        CHECK(f.judge(FW_LAN, P_UDP, IP4(192, 168, 20, 5), 1, A, 2, x) == V_DENY && x.hit && x.hit->no == 2 && x.hit->log);
        f.clear();
        CHECK(f.empty() && !f.has(FW_LAN) && !f.nets());
    }
    {   // Days and hours. Minute 0 of the week is Monday 00:00.
        Firewall f;
        std::string e;
        CHECK(f.add("out deny time mon-fri 08:00-18:00", e) && f.add("out deny time fri 22:00-06:00", e) &&
              f.add("out deny time sat,sun", e) && f.add("out deny time 12:00-13:00", e) && f.add("out deny time sun-mon", e));
        const auto& l = f.list();
        auto at = [](unsigned day, unsigned h, unsigned m) { return day * 1440 + h * 60 + m; };
        CHECK(l[0].r.at(at(0, 8, 0)) && !l[0].r.at(at(0, 7, 59)) && l[0].r.at(at(4, 17, 59)) && !l[0].r.at(at(4, 18, 0)));
        CHECK(!l[0].r.at(at(5, 10, 0)) && !l[0].r.at(at(6, 10, 0)));
        // Over midnight: the window belongs to the day it begins on.
        CHECK(l[1].r.at(at(4, 23, 0)) && l[1].r.at(at(5, 5, 59)) && !l[1].r.at(at(5, 6, 0)) && !l[1].r.at(at(5, 22, 30)) &&
              !l[1].r.at(at(4, 5, 0)) && !l[1].r.at(at(4, 21, 59)));
        CHECK(l[2].r.at(at(5, 0, 0)) && l[2].r.at(at(6, 23, 59)) && !l[2].r.at(at(0, 0, 0)) && !l[2].r.at(at(4, 23, 59)));
        CHECK(l[3].r.at(at(2, 12, 30)) && l[3].r.at(at(6, 12, 0)) && !l[3].r.at(at(2, 13, 0)));
        CHECK(l[4].r.at(at(6, 3, 0)) && l[4].r.at(at(0, 3, 0)) && !l[4].r.at(at(1, 3, 0)));  // a range over the end of the week
        // The state of the hours moves exactly when a rule begins or ends to apply.
        CHECK(f.time_state(at(1, 7, 59)) != f.time_state(at(1, 8, 0)) && f.time_state(at(1, 8, 0)) == f.time_state(at(1, 11, 59)));
        CHECK(f.time_state(at(1, 11, 59)) != f.time_state(at(1, 12, 0)));
        // Judged with the time: the same packet, refused only in the hours.
        Firewall g;
        CHECK(g.add("out deny udp to 8.8.8.8 time mon 08:00-09:00", e));
        FwCtx x;
        x.tow = static_cast<uint16_t>(at(0, 8, 30));
        CHECK(g.judge(FW_OUT, P_UDP, A, 1, R1, 53, x) == V_DENY);
        x.tow = static_cast<uint16_t>(at(0, 9, 0));
        CHECK(g.judge(FW_OUT, P_UDP, A, 1, R1, 53, x) == V_NONE);
        x.tow = static_cast<uint16_t>(at(1, 8, 30));
        CHECK(g.judge(FW_OUT, P_UDP, A, 1, R1, 53, x) == V_NONE);
    }
    {   // Networks and uplinks: a rule that names one does not match a packet of another, or of none.
        Firewall f;
        std::string e;
        CHECK(f.add("out deny udp from net iot", e, &names) && f.add("out deny tcp via lte", e, &names) &&
              f.add("in deny udp to net guest via fibre", e, &names));
        FwCtx x;
        CHECK(f.judge(FW_OUT, P_UDP, A, 1, R1, 53, x) == V_NONE);  // nothing known of the packet
        x.net[0] = 1;
        CHECK(f.judge(FW_OUT, P_UDP, A, 1, R1, 53, x) == V_DENY);
        x.net[0] = 0;
        CHECK(f.judge(FW_OUT, P_UDP, A, 1, R1, 53, x) == V_NONE);
        x.up = 1;
        CHECK(f.judge(FW_OUT, P_TCP, A, 1, R1, 53, x) == V_DENY);
        x.up = 0;
        CHECK(f.judge(FW_OUT, P_TCP, A, 1, R1, 53, x) == V_NONE);
        x.net[1] = 2;
        CHECK(f.judge(FW_IN, P_UDP, R1, 53, A, 1, x) == V_DENY);
        x.up = 1;
        CHECK(f.judge(FW_IN, P_UDP, R1, 53, A, 1, x) == V_NONE);
        // IPv6 the same.
        x = FwCtx{};
        x.net[0] = 1;
        CHECK(f.judge6(FW_OUT, P_UDP, A6, 1, R6a, 53, x) == V_DENY);
        x.net[0] = 2;
        CHECK(f.judge6(FW_OUT, P_UDP, A6, 1, R6a, 53, x) == V_NONE);
    }
    {   // A limit: the rule lets a burst through, then as many per second as it says; what is over goes on to the next rule.
        Firewall f;
        std::string e;
        CHECK(f.add("in allow icmp limit 2/s burst 3", e) && f.add("in deny icmp", e) && f.add("in allow udp limit 60/m", e));
        FwCtx x;
        x.count = true;
        x.now_ms = 5000;
        unsigned allowed = 0;
        for (int i = 0; i < 10; i++) allowed += f.judge(FW_IN, P_ICMP, R1, 0, WAN_IP, 0, x) == V_ALLOW;
        CHECK(allowed == 3 && x.hit && x.hit->no == 2);
        x.now_ms += 1000;
        allowed = 0;
        for (int i = 0; i < 10; i++) allowed += f.judge(FW_IN, P_ICMP, R1, 0, WAN_IP, 0, x) == V_ALLOW;
        CHECK(allowed == 2);
        x.now_ms += 60000;  // never more than the burst, however long nothing came
        allowed = 0;
        for (int i = 0; i < 10; i++) allowed += f.judge(FW_IN, P_ICMP, R1, 0, WAN_IP, 0, x) == V_ALLOW;
        CHECK(allowed == 3);
        // Each rule counts for itself; without "burst" the burst is the rate's number.
        allowed = 0;
        for (int i = 0; i < 100; i++) allowed += f.judge(FW_IN, P_UDP, R1, 0, WAN_IP, 0, x) == V_ALLOW;
        CHECK(allowed == 60);
        x.now_ms += 2000;
        allowed = 0;
        for (int i = 0; i < 100; i++) allowed += f.judge(FW_IN, P_UDP, R1, 0, WAN_IP, 0, x) == V_ALLOW;
        CHECK(allowed == 2);
        // A look that must change nothing (no buckets given) counts nothing: the rule matches.
        FwCtx quiet;
        for (int i = 0; i < 10; i++) CHECK(f.judge(FW_IN, P_ICMP, R1, 0, WAN_IP, 0, quiet) == V_ALLOW);
        // No more rules with a limit than there are buckets.
        Firewall many;
        unsigned n = 0;
        while (many.add("in allow icmp limit 1/s", e)) n++;
        CHECK(n == FW_MAX_LIMITS && e.find("limit") != std::string::npos);
    }
}

// ---- routing between LAN networks ------------------------------------------------

// Three LAN networks routed to each other: "lan" untagged with hosts A and B,
// "iot" on VLAN 20 with host C (IPv4 and IPv6), "guest" on VLAN 30 with host D (IPv4 only).
static const rte_be32_t IOT_IP = IP4(192, 168, 20, 1), C = IP4(192, 168, 20, 25), GUEST_IP = IP4(10, 30, 0, 1), D = IP4(10, 30, 4, 4);
static const In6 IOT6 = IP6("fd00:20::1"), C6 = IP6("fd00:20::25");
static void routed(Config& c) {
    c.nlan = 3;
    c.lan[1].name = "iot";
    c.lan[1].tag.vid = 20;
    c.lan[1].ip = IOT_IP; c.lan[1].mask = IP4(255, 255, 255, 0);
    c.lan[1].ip6 = IOT6; c.lan[1].plen6 = 64;
    c.lan[2].name = "guest";
    c.lan[2].tag.vid = 30;
    c.lan[2].ip = GUEST_IP; c.lan[2].mask = IP4(255, 255, 0, 0);
    c.wan[0].set = true;  // so that rules may name it: "via wan"
    c.lan_routing = true;
}
static void add_rule(Config& c, const char* rule) {
    std::string e;
    const FwNames names = c.names();
    must(c.fw.add(rule, e, &names), e);
}
static void routed_learn(Harness& h) {
    h.sh.neigh.learn(LAN, C, MAC(0x35), h.now, true);
    h.sh.neigh.learn(LAN, D, MAC(0x44), h.now, true);
    h.sh.neigh6.learn(LAN, C6, MAC(0x35), h.now, true);
}
// A frame as the wire carries it from a host of LAN network `net`.
static rte_mbuf* from_lan(Harness& h, unsigned net, rte_mbuf* m) {
    const uint16_t vid = h.sh.cfg.lan[net].tag.vid;
    return vid ? tagged(m, vid) : m;
}
// A frame the router sent on the LAN port: true when it carries the tag of that network (taken off here).
static bool to_lan(Harness& h, const Out& o, unsigned net) {
    const Tag& t = h.sh.cfg.lan[net].tag;
    if (o.port != h.sh.cfg.ports[LAN].id) return false;
    if (!t.vid) return etype(o.m) != RTE_ETHER_TYPE_VLAN;
    return (pop(o.m) & 0xfff) == t.vid;
}
// What the LAN port's NIC does with a frame of network `net`: the hash covers
// the packet inside the tag. Returns the worker it was given to.
static unsigned nic_lan(Harness& h, unsigned net, rte_mbuf* m) {
    const uint8_t* ip = iph(m);
    uint8_t t[36];
    unsigned len;
    if ((ip[0] >> 4) == 6) {
        std::memcpy(t, ip + V6_SRC, 32);
        const bool ports = ip[V6_NH] == IPPROTO_TCP || ip[V6_NH] == IPPROTO_UDP;
        if (ports) std::memcpy(t + 32, l6h(m), 4);
        len = ports ? 36 : 32;
    } else {
        std::memcpy(t, ip + IPH_SRC, 8);
        const bool ports = (ip[IPH_PROTO] == IPPROTO_TCP || ip[IPH_PROTO] == IPPROTO_UDP) && !(ld16(ip + IPH_FRAG) & RTE_BE16(0x3fff));
        if (ports) std::memcpy(t + 8, l4h(m), 4);
        len = ports ? 12 : 8;
    }
    const uint32_t hash = toeplitz(h.sh.steer.key[LAN], 52, t, len);
    m = from_lan(h, net, m);
    m->hash.rss = hash;
    m->ol_flags |= RTE_MBUF_F_RX_RSS_HASH;
    const unsigned q = h.sh.steer.queue_of(LAN, hash);
    h.in(q, m);
    return q;
}

static void test_lan_routing() {
    {   // One worker, no rule: any host to any host, nothing translated.
        Harness h(1, false, 1024, 65535, true, routed);
        routed_learn(h);
        h.in(0, mk_udp(h, LAN, 0x25, A, 5000, C, 53));
        CHECK(h.out.size() == 1);
        if (h.out.size() != 1) return;
        rte_mbuf* o = h.out[0].m;
        CHECK(to_lan(h, h.out[0], 1) && src(o) == A && dst(o) == C && sport(o) == 5000 && dport(o) == 53 && csums_ok(o));
        CHECK(iph(o)[IPH_TTL] == 63 && same_mac(edst(o), MAC(0x35)) && same_mac(esrc(o), h.sh.mac[LAN]));
        CHECK(h.total().lan_fwd == 1 && h.sessions() == 0 && h.mappings() == 0);
        // The flow is known in both directions; with one worker no note crosses anything.
        CHECK(h.lan_halves() == 2 && h.total().lan_note == 0 && h.total().handoff == 0);
        h.clear();
        h.in(0, from_lan(h, 1, mk_udp(h, LAN, 0x35, C, 53, A, 5000)));
        CHECK(h.out.size() == 1 && to_lan(h, h.out[0], 0) && src(h.out[0].m) == C && dst(h.out[0].m) == A &&
              same_mac(edst(h.out[0].m), MAC(0x25)) && csums_ok(h.out[0].m));
        CHECK(h.lan_halves() == 2);
        h.clear();
        // From the stacked... third network to the second, and echo both ways.
        h.in(0, from_lan(h, 2, mk_tcp(h, LAN, 0x44, D, 40000, C, 80, TCP_SYN)));
        CHECK(h.out.size() == 1 && to_lan(h, h.out[0], 1) && src(h.out[0].m) == D && dport(h.out[0].m) == 80);
        h.clear();
        h.in(0, mk_echo(h, LAN, 0x25, A, C, 8, 77));
        CHECK(h.out.size() == 1 && to_lan(h, h.out[0], 1) && l4h(h.out[0].m)[0] == 8 && csums_ok(h.out[0].m));
        h.clear();
        h.in(0, from_lan(h, 1, mk_echo(h, LAN, 0x35, C, A, 0, 77)));
        CHECK(h.out.size() == 1 && to_lan(h, h.out[0], 0) && l4h(h.out[0].m)[0] == 0 && dst(h.out[0].m) == A);
        h.clear();
        CHECK(h.lan_halves() == 6 && h.total().lan_fwd == 5);

        // What is not forwarded.
        WorkerStats t0 = h.total();
        h.in(0, mk_udp(h, LAN, 0x25, A, 5001, B, 53));                         // the sender's own network
        h.in(0, mk_udp(h, LAN, 0x25, A, 5001, IP4(192, 168, 20, 255), 53));    // a whole network
        h.in(0, mk_udp(h, LAN, 0x25, A, 5001, IP4(192, 168, 20, 0), 53));
        CHECK(h.out.empty() && h.total().not_for_us == t0.not_for_us + 3);
        h.in(0, from_lan(h, 1, mk_udp(h, LAN, 0x25, A, 5001, D, 53)));         // a source that is not of the VLAN it comes on
        CHECK(h.out.empty() && h.total().spoof == t0.spoof + 1);
        uint8_t gre[8] = {};
        h.in(0, mk_ip(h, LAN, 0x25, A, C, 47, gre, sizeof gre));                // not TCP, UDP or ICMP
        uint8_t ts[20] = {13};
        h.in(0, mk_ip(h, LAN, 0x25, A, C, IPPROTO_ICMP, ts, sizeof ts));        // ICMP that is neither echo nor an error
        CHECK(h.out.empty() && h.total().unsupported == t0.unsupported + 2);
        // The router's address on another network answers a ping itself.
        h.in(0, mk_echo(h, LAN, 0x25, A, IOT_IP, 8, 5));
        CHECK(h.out.size() == 1 && to_lan(h, h.out[0], 0) && src(h.out[0].m) == IOT_IP && l4h(h.out[0].m)[0] == 0);
        h.clear();
        // TTL 1: Time Exceeded from the router's address on the sender's network.
        h.in(0, from_lan(h, 1, mk_udp(h, LAN, 0x35, C, 5002, A, 53, 1)));
        CHECK(h.out.size() == 1 && to_lan(h, h.out[0], 1) && src(h.out[0].m) == IOT_IP && dst(h.out[0].m) == C &&
              l4h(h.out[0].m)[0] == 11 && h.total().ttl == t0.ttl + 1);
        h.clear();
        // An ICMP error about a flow that exists goes to the host it is for; about anything else, nowhere.
        t0 = h.total();
        h.in(0, from_lan(h, 1, mk_err(h, LAN, 0x35, C, A, mk_udp(h, LAN, 0x25, A, 5000, C, 53))));
        CHECK(h.out.size() == 1 && to_lan(h, h.out[0], 0) && dst(h.out[0].m) == A && l4h(h.out[0].m)[0] == 3 &&
              csums_ok(h.out[0].m) && h.total().icmp_err == t0.icmp_err + 1);
        h.clear();
        h.in(0, from_lan(h, 1, mk_err(h, LAN, 0x35, C, A, mk_udp(h, LAN, 0x25, A, 6000, C, 53))));
        CHECK(h.out.empty() && h.total().filtered == t0.filtered + 1);
        // ... and only to the sender of what it quotes.
        h.in(0, from_lan(h, 1, mk_err(h, LAN, 0x35, C, B, mk_udp(h, LAN, 0x25, A, 5000, C, 53))));
        CHECK(h.out.empty() && h.total().unsupported == t0.unsupported + 1);
        h.in(0, from_lan(h, 1, mk_err(h, LAN, 0x36, IP4(192,168,20,36), A, mk_udp(h, LAN, 0x25, A, 5000, C, 53))));
        CHECK(h.out.empty() && h.total().unsupported == t0.unsupported + 2);
        // A host nobody has heard of yet: asked for on its own VLAN, and the packet waits for the answer.
        const rte_be32_t E = IP4(192, 168, 20, 99);
        h.in(0, mk_udp(h, LAN, 0x25, A, 5003, E, 53));
        CHECK(h.out.size() == 1 && to_lan(h, h.out[0], 1) && etype(h.out[0].m) == RTE_ETHER_TYPE_ARP &&
              ld32(&arph(h.out[0].m)->arp_data.arp_tip) == E && ld32(&arph(h.out[0].m)->arp_data.arp_sip) == IOT_IP);
        h.clear();
        h.sh.neigh.learn(LAN, E, MAC(0x63), h.now, true);
        h.pump();
        CHECK(h.out.size() == 1 && to_lan(h, h.out[0], 1) && dst(h.out[0].m) == E && same_mac(edst(h.out[0].m), MAC(0x63)));
        h.clear();
        // To the Internet nothing changed: translated, by the uplink.
        h.in(0, from_lan(h, 1, mk_udp(h, LAN, 0x35, C, 5000, R1, 53)));
        CHECK(h.out.size() == 1 && h.out[0].port == 1 && src(h.out[0].m) == WAN_IP && h.mappings() == 1);
        CHECK(h.total().rss_mismatch == 0);
    }
    {   // IPv6 between the two networks that have a prefix.
        Harness h(1, false, 1024, 65535, true, routed);
        routed_learn(h);
        h.in(0, mk_udp6(h, LAN, 0x25, A6, 5000, C6, 53));
        CHECK(h.out.size() == 1);
        if (h.out.size() != 1) return;
        CHECK(to_lan(h, h.out[0], 1) && src6(h.out[0].m) == A6 && dst6(h.out[0].m) == C6 && iph(h.out[0].m)[V6_HLIM] == 63 &&
              csum6_ok(h.out[0].m) && same_mac(edst(h.out[0].m), MAC(0x35)));
        CHECK(h.lan_halves() == 2 && h.sessions6() == 0 && h.total().lan_fwd == 1 && h.total().v6_fwd == 0);
        h.clear();
        h.in(0, from_lan(h, 1, mk_udp6(h, LAN, 0x35, C6, 53, A6, 5000)));
        CHECK(h.out.size() == 1 && to_lan(h, h.out[0], 0) && dst6(h.out[0].m) == A6 && same_mac(edst(h.out[0].m), MAC(0x25)));
        h.clear();
        h.in(0, from_lan(h, 1, mk_echo6(h, LAN, 0x35, C6, A6, I6_ECHO_REQ, 9)));
        CHECK(h.out.size() == 1 && to_lan(h, h.out[0], 0) && l6h(h.out[0].m)[0] == I6_ECHO_REQ);
        h.clear();
        h.in(0, mk_echo6(h, LAN, 0x25, A6, C6, I6_ECHO_REP, 9));
        CHECK(h.out.size() == 1 && to_lan(h, h.out[0], 1) && l6h(h.out[0].m)[0] == I6_ECHO_REP);
        h.clear();
        // Hop limit 1: Time Exceeded. An error about a flow that exists is forwarded, another is not.
        h.in(0, mk_udp6(h, LAN, 0x25, A6, 5001, C6, 53, 1));
        CHECK(h.out.size() == 1 && to_lan(h, h.out[0], 0) && l6h(h.out[0].m)[0] == I6_TIME_EXCEEDED && src6(h.out[0].m) == LAN6);
        h.clear();
        h.in(0, from_lan(h, 1, mk_err6(h, LAN, 0x35, C6, A6, I6_UNREACH, mk_udp6(h, LAN, 0x25, A6, 5000, C6, 53))));
        CHECK(h.out.size() == 1 && to_lan(h, h.out[0], 0) && dst6(h.out[0].m) == A6 && l6h(h.out[0].m)[0] == I6_UNREACH);
        h.clear();
        h.in(0, from_lan(h, 1, mk_err6(h, LAN, 0x35, C6, A6, I6_UNREACH, mk_udp6(h, LAN, 0x25, A6, 7000, C6, 53))));
        CHECK(h.out.empty() && h.total().filtered == 1);
        h.in(0, with_ext(mk_udp6(h, LAN, 0x25, A6, 5000, C6, 53), {X6_DSTOPTS}));
        CHECK(h.out.size() == 1 && to_lan(h, h.out[0], 1));
        h.clear();
        auto fragments = cut6(h, LAN, 0x25, A6, 5020, C6, 53, 3000, 123);
        h.in(0, fragments[1]);
        h.in(0, fragments[0]);
        h.in(0, fragments[2]);
        CHECK(h.out.size() == 3 && h.total().frag_fwd == 3);
        for (auto& frame : h.out) CHECK(to_lan(h, frame, 1));
        h.clear();
        uint8_t spi[16] = {};
        h.in(0, mk_ip6(h, LAN, 0x25, A6, C6, X6_ESP, spi, sizeof spi));
        h.in(0, from_lan(h, 1, mk_ip6(h, LAN, 0x35, C6, A6, X6_ESP, spi, sizeof spi)));
        CHECK(h.out.size() == 2 && to_lan(h, h.out[0], 1) && to_lan(h, h.out[1], 0));
        h.clear();
        // The router's own address on the other network: answered by the router.
        h.in(0, mk_echo6(h, LAN, 0x25, A6, IOT6, I6_ECHO_REQ, 3));
        CHECK(h.out.size() == 1 && to_lan(h, h.out[0], 0) && src6(h.out[0].m) == IOT6 && l6h(h.out[0].m)[0] == I6_ECHO_REP);
        h.clear();
        // To the Internet as before, through the IPv6 firewall.
        h.in(0, mk_udp6(h, LAN, 0x25, A6, 5000, R6a, 53));
        CHECK(h.out.size() == 1 && h.out[0].port == 1 && h.sessions6() == 1);
    }
    {   // Off (the default): the networks do not reach each other, and no table is kept for it.
        Harness h(1, false, 1024, 65535, true, [](Config& c) { routed(c); c.lan_routing = false; });
        routed_learn(h);
        h.in(0, mk_udp(h, LAN, 0x25, A, 5000, C, 53));
        h.in(0, mk_udp6(h, LAN, 0x25, A6, 5000, C6, 53));
        CHECK(h.out.empty() && h.total().not_for_us == 2 && h.lan_halves() == 0);
    }
    {   // Four workers and the NIC's steering: each direction of a flow comes
        // to the worker of its sender, no packet crosses to another worker,
        // and the two workers tell each other of the flow with notes.
        Harness h(4, false, 1024, 65535, true, routed);
        routed_learn(h);
        unsigned flows = 0, two_workers = 0, used[4] = {};
        for (unsigned host = 40; host < 60; host++) {
            const rte_be32_t a = IP4(192, 168, 10, host), c = IP4(192, 168, 20, host + 50);
            h.sh.neigh.learn(LAN, a, MAC(static_cast<uint8_t>(host)), h.now, true);
            h.sh.neigh.learn(LAN, c, MAC(static_cast<uint8_t>(host + 50)), h.now, true);
            for (uint16_t sp = 30000; sp < 30004; sp++) {
                const unsigned qa = nic_lan(h, 0, mk_udp(h, LAN, static_cast<uint8_t>(host), a, sp, c, 443));
                CHECK(h.out.size() == 1 && to_lan(h, h.out[0], 1) && src(h.out[0].m) == a && dst(h.out[0].m) == c);
                h.clear();
                const unsigned qc = nic_lan(h, 1, mk_udp(h, LAN, static_cast<uint8_t>(host + 50), c, 443, a, sp));
                CHECK(h.out.size() == 1 && to_lan(h, h.out[0], 0) && src(h.out[0].m) == c && dst(h.out[0].m) == a);
                h.clear();
                CHECK(qa == h.sh.steer.inside(a, rte_cpu_to_be_16(sp)) && qc == h.sh.steer.inside(c, RTE_BE16(443)));
                flows++;
                two_workers += qa != qc;
                used[qa]++;
            }
            // Echo has no ports: the NIC goes by the addresses, and so does the router.
            const unsigned qa = nic_lan(h, 0, mk_echo(h, LAN, static_cast<uint8_t>(host), a, c, 8, 1));
            const unsigned qc = nic_lan(h, 1, mk_echo(h, LAN, static_cast<uint8_t>(host + 50), c, a, 0, 1));
            CHECK(h.out.size() == 2 && qa == h.sh.steer.inside(a, 0) && qc == h.sh.steer.inside(c, 0));
            h.clear();
            flows++;
            two_workers += qa != qc;
        }
        WorkerStats t = h.total();
        CHECK(t.handoff == 0 && t.rss_mismatch == 0 && t.fw_lan == 0 && t.lan_fwd == 2 * flows);
        CHECK(h.lan_halves() == 2 * flows && two_workers > flows / 2);
        // A note when a flow opens and one when its other end first answers, for the flows on two workers.
        CHECK(t.lan_note == 2 * two_workers);
        for (unsigned u : used) CHECK(u > 0);
        // IPv6 the same.
        for (unsigned host = 0x40; host < 0x50; host++) {
            In6 a = A6, c = C6;
            a.b[15] = static_cast<uint8_t>(host);
            c.b[15] = static_cast<uint8_t>(host + 0x40);
            h.sh.neigh6.learn(LAN, a, MAC(static_cast<uint8_t>(host)), h.now, true);
            h.sh.neigh6.learn(LAN, c, MAC(static_cast<uint8_t>(host + 0x40)), h.now, true);
            nic_lan(h, 0, mk_tcp6(h, LAN, static_cast<uint8_t>(host), a, 50000, c, 22, TCP_SYN));
            CHECK(h.out.size() == 1 && to_lan(h, h.out[0], 1) && dst6(h.out[0].m) == c);
            h.clear();
            nic_lan(h, 1, mk_tcp6(h, LAN, static_cast<uint8_t>(host + 0x40), c, 22, a, 50000, TCP_SYN | TCP_ACK));
            CHECK(h.out.size() == 1 && to_lan(h, h.out[0], 0) && dst6(h.out[0].m) == a);
            h.clear();
        }
        CHECK(h.total().handoff == 0 && h.total().rss_mismatch == 0 && h.lan_halves() == 2 * flows + 32);
        // A frame the NIC did not place (a device without RSS): handed to the worker of its sender, which forwards it.
        const unsigned owner = h.sh.steer.inside(A, RTE_BE16(6000));
        h.in((owner + 1) % 4, mk_udp(h, LAN, 0x25, A, 6000, C, 53));
        CHECK(h.out.size() == 1 && to_lan(h, h.out[0], 1) && h.total().handoff == 1 && h.w[owner]->st.lan_fwd > 0);
    }
    {   // How long a flow is remembered, and that the half which only hears of
        // the flow through notes lives as long as the one that sees its packets.
        Harness h(4, false, 1024, 65535, true, routed);
        routed_learn(h);
        auto advance = [&h](uint64_t ms) { h.advance(ms); routed_learn(h); };  // the hosts keep answering ARP meanwhile
        // A TCP connection from A to C on two workers.
        uint16_t sp = 41000;
        while (h.sh.steer.inside(A, rte_cpu_to_be_16(sp)) == h.sh.steer.inside(C, RTE_BE16(80))) sp++;
        nic_lan(h, 0, mk_tcp(h, LAN, 0x25, A, sp, C, 80, TCP_SYN, 100));
        CHECK(h.out.size() == 1 && h.lan_halves() == 2);
        h.clear();
        // Never answered: forgotten after the time of a connection that is not established.
        advance(239000);
        h.expire_all();
        CHECK(h.lan_halves() == 2);
        advance(2000);
        h.expire_all();
        CHECK(h.lan_halves() == 0);
        // Established: both halves stay for hours, whichever side is silent.
        nic_lan(h, 0, mk_tcp(h, LAN, 0x25, A, sp, C, 80, TCP_SYN, 100));
        nic_lan(h, 1, mk_tcp(h, LAN, 0x35, C, 80, A, sp, TCP_SYN | TCP_ACK, 500, 101));
        nic_lan(h, 0, mk_tcp(h, LAN, 0x25, A, sp, C, 80, TCP_ACK, 101, 501));
        CHECK(h.out.size() == 3 && h.lan_halves() == 2);
        h.clear();
        advance(3600000);
        h.expire_all();
        CHECK(h.lan_halves() == 2);
        // Closed by both ends: each half learns of the other end's FIN and both go after the short time.
        nic_lan(h, 0, mk_tcp(h, LAN, 0x25, A, sp, C, 80, TCP_FIN | TCP_ACK, 101, 501));
        nic_lan(h, 1, mk_tcp(h, LAN, 0x35, C, 80, A, sp, TCP_FIN | TCP_ACK, 501, 102));
        nic_lan(h, 0, mk_tcp(h, LAN, 0x25, A, sp, C, 80, TCP_ACK, 102, 502));
        CHECK(h.out.size() == 3);
        h.clear();
        advance(11000);
        h.expire_all();
        CHECK(h.lan_halves() == 0);
        // A reset from one end closes both halves too.
        nic_lan(h, 0, mk_tcp(h, LAN, 0x25, A, sp, C, 80, TCP_SYN, 100));
        nic_lan(h, 1, mk_tcp(h, LAN, 0x35, C, 80, A, sp, TCP_RST | TCP_ACK, 0, 101));
        h.clear();
        advance(11000);
        h.expire_all();
        CHECK(h.lan_halves() == 0);
        // UDP in one direction only, a packet every 4 s for 3 minutes: the
        // half of the silent end is kept by the notes, one every 5 s at most.
        uint16_t up = 42000;
        while (h.sh.steer.inside(A, rte_cpu_to_be_16(up)) == h.sh.steer.inside(C, RTE_BE16(9000))) up++;
        const uint64_t notes0 = h.total().lan_note;
        for (int i = 0; i < 45; i++) {
            nic_lan(h, 0, mk_udp(h, LAN, 0x25, A, up, C, 9000));
            CHECK(h.out.size() == 1);
            h.clear();
            advance(4000);
            h.expire_all();
            CHECK(h.lan_halves() == 2);
        }
        const uint64_t notes = h.total().lan_note - notes0;
        CHECK(notes >= 180 / 8 - 1 && notes <= 180 / 5 + 2);
        // Silence: gone after the time of a UDP flow nobody answered.
        advance(31000);
        h.expire_all();
        CHECK(h.lan_halves() == 0);
        CHECK(h.total().handoff == 0 && h.total().rss_mismatch == 0);
    }
}

// The `lan` rules: who may open a flow to whom, the answers pass.
static void test_lan_rules() {
    auto guarded = [](Config& c) {
        routed(c);
        add_rule(c, "lan allow tcp from net iot to 192.168.10.26 port 8883");
        add_rule(c, "lan deny from net iot to net lan log");
        add_rule(c, "lan deny from net guest");
        c.fw_log_rate = 3;
    };
    {   // The WAN firewall setting does not disable LAN rules or fragment tracking.
        Harness h(4, false, 1024, 65535, true, [](Config& c) {
            routed(c);
            c.fw6 = false;
            add_rule(c, "lan deny esp from net iot");
            add_rule(c, "lan deny udp from net iot");
        });
        routed_learn(h);
        uint8_t spi[16] = {};
        h.in(1, from_lan(h, 1, mk_ip6(h, LAN, 0x35, C6, A6, X6_ESP, spi, sizeof spi)));
        h.in(1, from_lan(h, 1, with_ext(mk_udp6(h, LAN, 0x35, C6, 53, A6, 5000), {X6_DSTOPTS})));
        for (auto* m : cut6(h, LAN, 0x35, C6, 53, A6, 5000, 3000, 99)) h.in(1, from_lan(h, 1, m));
        CHECK(h.out.empty() && h.total().fw_lan == 3 && !h.lan_halves());
        for (auto* m : cut6(h, LAN, 0x25, A6, 5000, C6, 53, 3000, 100)) h.in(1, m);
        CHECK(h.out.size() == 3 && h.lan_halves() == 2 && mismatches(h) == 0);
        h.clear();
        for (auto* m : cut6(h, LAN, 0x35, C6, 53, A6, 5000, 3000, 101)) h.in(1, from_lan(h, 1, m));
        CHECK(h.out.size() == 3 && h.total().frag_fwd == 6 && mismatches(h) == 0);
    }
    // The next packet of the flow A:sp -> C:dp whose two directions come to two workers.
    auto split_port = [](Harness& h, rte_be32_t a, rte_be32_t c, uint16_t dp, uint16_t from) {
        uint16_t sp = from;
        while (h.sh.steer.inside(a, rte_cpu_to_be_16(sp)) == h.sh.steer.inside(c, rte_cpu_to_be_16(dp))) sp++;
        return sp;
    };
    {   // The answer that is read before the note. C's worker takes the
        // answer from its port while the note of the flow still waits in its
        // ring. The answer is kept until the ring has been read; judged at
        // once it would be a flow that C opens, which these rules refuse.
        Harness h(4, false, 1024, 65535, true, guarded);
        routed_learn(h);
        const uint16_t sp = split_port(h, A, C, 53, 5000);
        Worker& wa = *h.w[h.sh.steer.inside(A, rte_cpu_to_be_16(sp))];
        Worker& wc = *h.w[h.sh.steer.inside(C, RTE_BE16(53))];
        rte_mbuf* q = mk_udp(h, LAN, 0x25, A, sp, C, 53);
        wa.sync();
        wa.burst(&q, 1, h.now);
        wa.lan_retry(h.now);  // judged, opened, and the note written
        CHECK(wa.st.lan_note == 1 && wa.lan.sessions_in_use() == 1 && wc.lan.sessions_in_use() == 0);
        rte_mbuf* r = from_lan(h, 1, mk_udp(h, LAN, 0x35, C, 53, A, sp));
        wc.sync();
        wc.burst(&r, 1, h.now);
        CHECK(wc.lan.sessions_in_use() == 0 && h.total().fw_lan == 0 && h.total().lan_fwd == 1);
        wc.lan_retry(h.now);  // reads the ring itself before it judges
        CHECK(wc.lan.sessions_in_use() == 1 && h.total().fw_lan == 0 && h.total().lan_fwd == 2);
        h.pump();
        CHECK(h.out.size() == 2);
    }
    // The ICMP error that is read before the note: C answers the first
    // datagram of A with "port unreachable". The half the error is about is
    // the one the note makes on C's worker, and the note is in the ring
    // before the datagram leaves; an error judged before the ring was read
    // would be about nothing known, and dropped. It is kept as the answer
    // above is. Seen on the kernel's own answer to a closed port, with
    // workers that wait for an interrupt: woken by the note and the error
    // at once, the worker reads its port first. Both ways an error can come
    // ahead of the note: on the port of C's worker, and handed over by a
    // third worker whose ring is read before the one the note is in; and
    // for IPv4 and IPv6.
    for (int v6 = 0; v6 < 2; v6++)
        for (int third = 0; third < 2; third++) {
            Harness h(4, false, 1024, 65535, true, guarded);
            routed_learn(h);
            auto own_a = [&](uint16_t sp) {
                return v6 ? h.sh.steer.owner6(A6, C6, rte_cpu_to_be_16(sp), RTE_BE16(53)) : h.sh.steer.inside(A, rte_cpu_to_be_16(sp));
            };
            auto own_c = [&](uint16_t sp) {
                return v6 ? h.sh.steer.owner6(C6, A6, RTE_BE16(53), rte_cpu_to_be_16(sp)) : h.sh.steer.inside(C, RTE_BE16(53));
            };
            // A's worker, C's worker, and a third one whose ring C's worker reads before A's.
            uint16_t sp = 5000;
            unsigned ia = 0, ic = 0, ix = 0;
            bool found = false;
            for (; sp < 9000 && !found; sp += !found) {
                ia = own_a(sp), ic = own_c(sp), ix = ic == 0 ? 1 : 0;
                found = ia != ic && ia > ix;
            }
            CHECK(found);
            if (!found) continue;
            Worker &wa = *h.w[ia], &wc = *h.w[ic], &wx = *h.w[ix];
            auto datagram = [&] { return v6 ? mk_udp6(h, LAN, 0x25, A6, sp, C6, 53) : mk_udp(h, LAN, 0x25, A, sp, C, 53); };
            rte_mbuf* q = datagram();
            wa.sync();
            wa.burst(&q, 1, h.now);
            wa.lan_retry(h.now);  // judged, opened, and the note written
            CHECK(wa.st.lan_note == 1 && wa.lan.sessions_in_use() == 1 && wc.lan.sessions_in_use() == 0);
            rte_mbuf* e = from_lan(h, 1, v6 ? mk_err6(h, LAN, 0x35, C6, A6, I6_UNREACH, datagram()) : mk_err(h, LAN, 0x35, C, A, datagram()));
            if (third) {
                wx.sync();
                wx.burst(&e, 1, h.now);
                wx.flush();  // into its ring to C's worker
                CHECK(wx.st.handoff == 1);
                wc.sync();
                wc.drain_handoff(h.now);  // the error, then the note
            } else {
                wc.sync();
                wc.burst(&e, 1, h.now);
            }
            CHECK(h.total().filtered == 0 && h.total().icmp_err == 0);
            wc.lan_retry(h.now);  // reads the rings to their end before it judges
            CHECK(wc.lan.sessions_in_use() == 1 && h.total().filtered == 0 && h.total().icmp_err == 1 && h.total().lan_fwd == 2);
            h.pump();
            CHECK(h.out.size() == 2);
            unsigned errs = 0;
            for (Out& o : h.out) {
                if (etype(o.m) == RTE_ETHER_TYPE_VLAN) continue;  // the datagram, on C's VLAN
                errs += v6 ? dst6(o.m) == A6 && l6h(o.m)[0] == I6_UNREACH : dst(o.m) == A && l4h(o.m)[0] == 3;
            }
            CHECK(errs == 1);
            // An error about nothing known is still dropped, once the rings were read.
            h.clear();
            rte_mbuf* stray = v6 ? mk_udp6(h, LAN, 0x25, A6, static_cast<uint16_t>(sp + 1000), C6, 53)
                                 : mk_udp(h, LAN, 0x25, A, static_cast<uint16_t>(sp + 1000), C, 53);
            rte_mbuf* e2 = from_lan(h, 1, v6 ? mk_err6(h, LAN, 0x35, C6, A6, I6_UNREACH, stray) : mk_err(h, LAN, 0x35, C, A, stray));
            for (auto& x : h.w) x->sync();
            wc.burst(&e2, 1, h.now);
            h.pump();
            CHECK(h.out.empty() && h.total().filtered == 1 && h.total().icmp_err == 1);
        }
    {
        Harness h(4, false, 1024, 65535, true, guarded);
        routed_learn(h);
        // From the trusted network to the other: opened, and the answers come back.
        const uint16_t sp = split_port(h, A, C, 53, 5000);
        nic_lan(h, 0, mk_udp(h, LAN, 0x25, A, sp, C, 53));
        CHECK(h.out.size() == 1 && to_lan(h, h.out[0], 1));
        h.clear();
        nic_lan(h, 1, mk_udp(h, LAN, 0x35, C, 53, A, sp));
        CHECK(h.out.size() == 1 && to_lan(h, h.out[0], 0) && dst(h.out[0].m) == A && h.total().fw_lan == 0);
        h.clear();
        // The other way nothing opens: another port, another host, TCP, echo.
        nic_lan(h, 1, mk_udp(h, LAN, 0x35, C, 53, A, static_cast<uint16_t>(sp + 1)));
        nic_lan(h, 1, mk_udp(h, LAN, 0x35, C, 53, B, sp));
        nic_lan(h, 1, mk_tcp(h, LAN, 0x35, C, 40000, A, 22, TCP_SYN));
        nic_lan(h, 1, mk_echo(h, LAN, 0x35, C, A, 8, 3));
        nic_lan(h, 1, mk_echo(h, LAN, 0x35, C, A, 0, 3));  // an answer to a question nobody asked
        CHECK(h.out.empty() && h.total().fw_lan == 5);
        // Each refusal of the rule with "log" is reported, up to fw-log-rate a second and worker.
        unsigned lines = 0;
        FwLogRec r;
        for (auto& w : h.w)
            while (w->fwlog.take(r)) {
                lines++;
                CHECK(r.dir == FW_LAN && !r.allow && !r.v6 && r.rule == 2 && ld32(r.src.b) == C);
                CHECK(ld32(r.dst.b) == A || ld32(r.dst.b) == B);
                if (r.proto == P_TCP) CHECK(r.sport == 40000 && r.dport == 22);
            }
        CHECK(lines + h.total().fw_log_lost == 5 && lines >= 3);
        // The exception above the refusal: that one port of that one host.
        nic_lan(h, 1, mk_tcp(h, LAN, 0x35, C, 40001, B, 8883, TCP_SYN));
        CHECK(h.out.size() == 1 && to_lan(h, h.out[0], 0) && dst(h.out[0].m) == B);
        h.clear();
        nic_lan(h, 0, mk_tcp(h, LAN, 0x26, B, 8883, C, 40001, TCP_SYN | TCP_ACK));
        CHECK(h.out.size() == 1 && to_lan(h, h.out[0], 1));
        h.clear();
        // A ping from the trusted side, answered; an error about the first flow passes too.
        nic_lan(h, 0, mk_echo(h, LAN, 0x25, A, C, 8, 4));
        nic_lan(h, 1, mk_echo(h, LAN, 0x35, C, A, 0, 4));
        nic_lan(h, 1, mk_err(h, LAN, 0x35, C, A, mk_udp(h, LAN, 0x25, A, sp, C, 53)));
        CHECK(h.out.size() == 3 && h.total().fw_lan == 5);
        h.clear();
        // The guests open nothing to anybody, and are reached by everybody.
        nic_lan(h, 2, mk_udp(h, LAN, 0x44, D, 7000, A, 53));
        nic_lan(h, 2, mk_udp(h, LAN, 0x44, D, 7000, C, 53));
        CHECK(h.out.empty() && h.total().fw_lan == 7);
        const uint16_t gp = split_port(h, C, D, 80, 7100);
        nic_lan(h, 1, mk_tcp(h, LAN, 0x35, C, gp, D, 80, TCP_SYN));
        nic_lan(h, 2, mk_tcp(h, LAN, 0x44, D, 80, C, gp, TCP_SYN | TCP_ACK));
        CHECK(h.out.size() == 2 && to_lan(h, h.out[0], 2) && to_lan(h, h.out[1], 1) && h.total().fw_lan == 7);
        h.clear();
        // IPv6 under the same rules (they name networks, not addresses).
        nic_lan(h, 1, mk_udp6(h, LAN, 0x35, C6, 53, A6, 5000));
        CHECK(h.out.empty() && h.total().fw_lan == 8);
        nic_lan(h, 0, mk_udp6(h, LAN, 0x25, A6, 5000, C6, 53));
        nic_lan(h, 1, mk_udp6(h, LAN, 0x35, C6, 53, A6, 5000));
        CHECK(h.out.size() == 2 && to_lan(h, h.out[0], 1) && to_lan(h, h.out[1], 0) && h.total().fw_lan == 8);
        h.clear();
        nic_lan(h, 1, mk_echo6(h, LAN, 0x35, C6, A6, I6_ECHO_REQ, 1));
        CHECK(h.out.empty() && h.total().fw_lan == 9);
        // (The one ICMP error may have been handed to the worker that knows its flow.)
        CHECK(h.total().handoff <= 1 && h.total().rss_mismatch == 0);
        // The rules of the LAN say nothing about the way out: C reaches the Internet.
        nic_lan(h, 1, mk_udp(h, LAN, 0x35, C, 5000, R1, 53));
        CHECK(h.out.size() == 1 && h.out[0].port == 1 && src(h.out[0].m) == WAN_IP);
    }
    {   // The answer that comes before the note: the note is in the ring of
        // the worker, the answer in the burst of the port, which is read
        // first. The answer waits for the ring and is not taken for a new flow.
        Harness h(4, false, 1024, 65535, true, guarded);
        routed_learn(h);
        const uint16_t sp = split_port(h, A, C, 53, 5000);
        const unsigned qa = h.sh.steer.inside(A, rte_cpu_to_be_16(sp)), qc = h.sh.steer.inside(C, RTE_BE16(53));
        rte_mbuf* ask = mk_udp(h, LAN, 0x25, A, sp, C, 53);
        rte_mbuf* answer = from_lan(h, 1, mk_udp(h, LAN, 0x35, C, 53, A, sp));
        Worker& wa = *h.w[qa];
        Worker& wc = *h.w[qc];
        // A round of the sender's worker: the port, the rings, what waited, and everything out.
        wa.burst(&ask, 1, h.now);
        CHECK(h.out.empty());  // nothing is known of the flow: not judged before the rings are read
        wa.drain_handoff(h.now);
        wa.lan_retry(h.now);
        wa.flush();
        CHECK(h.out.size() == 1 && wa.st.lan_note == 1 && wc.lan.sessions_in_use() == 0);
        // A round of the other worker, the answer first.
        wc.burst(&answer, 1, h.now);
        CHECK(h.out.size() == 1 && wc.st.fw_lan == 0);
        wc.drain_handoff(h.now);
        wc.lan_retry(h.now);
        wc.flush();
        CHECK(h.out.size() == 2 && to_lan(h, h.out[1], 0) && dst(h.out[1].m) == A && wc.st.fw_lan == 0);
        CHECK(wc.lan.sessions_in_use() == 1 && wa.lan.sessions_in_use() == 1);
        h.clear();
        // More new flows in one round than a worker keeps waiting: the rest is judged at once, none is lost.
        std::vector<rte_mbuf*> many;
        for (uint16_t p = 0; p < 2 * LAN_HOLD; p++) many.push_back(mk_udp(h, LAN, 0x25, A, static_cast<uint16_t>(20000 + p), C, 99));
        h.in_burst(0, many);
        CHECK(h.out.size() == 2 * LAN_HOLD);
    }
    {   // Fragments between the networks: the first one names the flow, the others follow it, nothing is changed.
        Harness h(4, false, 1024, 65535, true, guarded);
        routed_learn(h);
        const uint16_t LANP = h.sh.cfg.ports[LAN].id;
        std::vector<uint8_t> d = datagram(A, 5000, C, 6000, 4000, 0x1234);
        for (rte_mbuf* m : cut(h, LAN, 0x25, d)) nic_lan(h, 0, m);
        CHECK(h.out.size() == 3);
        for (Out& o : h.out) CHECK(to_lan(h, o, 1) && same_mac(edst(o.m), MAC(0x35)) && iph(o.m)[IPH_TTL] == 63);
        std::vector<uint8_t> r = reassemble(h, LANP, 0x1234);
        CHECK(same_data(d, r) && dsrc(r) == A && ddst(r) == C && dsport(r) == 5000 && datagram_ok(r));
        CHECK(h.total().frag_fwd == 3 && h.total().lan_fwd == 3 && h.total().rss_mismatch == 0);
        h.clear();
        // The first fragment last: the others wait for it.
        d = datagram(A, 5001, C, 6000, 4000, 0x1235);
        std::vector<rte_mbuf*> f = cut(h, LAN, 0x25, d);
        nic_lan(h, 0, f[2]);
        nic_lan(h, 0, f[1]);
        CHECK(h.out.empty() && h.total().frag_wait == 2);
        nic_lan(h, 0, f[0]);
        CHECK(h.out.size() == 3);
        for (Out& o : h.out) CHECK(to_lan(h, o, 1));
        r = reassemble(h, LANP, 0x1235);
        CHECK(same_data(d, r) && datagram_ok(r));
        h.clear();
        // A datagram the rules refuse: its first fragment is dropped by the rule, the others because of it.
        d = datagram(C, 5000, A, 6000, 4000, 0x1236);
        for (rte_mbuf* m : cut(h, LAN, 0x35, d)) nic_lan(h, 1, m);
        CHECK(h.out.empty() && h.total().fw_lan == 1 && h.total().frag == 2);
        // The answer to the first datagram, in fragments as well.
        d = datagram(C, 6000, A, 5000, 3000, 0x1237);
        for (rte_mbuf* m : cut(h, LAN, 0x35, d)) nic_lan(h, 1, m);
        CHECK(h.out.size() == 3);
        for (Out& o : h.out) CHECK(to_lan(h, o, 0));
        CHECK(same_data(d, reassemble(h, LANP, 0x1237)) && h.total().rss_mismatch == 0);
    }
}

// ---- rules and forwards changed while the router runs ----------------------------

static bool ends_ok(const std::string& reply) { return reply.size() >= 3 && reply.compare(reply.size() - 3, 3, "ok\n") == 0; }
static bool is_error(const std::string& reply) { return reply.compare(0, 7, "error: ") == 0; }

static void test_control_rules() {
    {   // Source quotas cross workers and ports. An unseen source has its own budget.
        Harness h(4);
        CHECK(ends_ok(h.ctl("fw add out allow udp limit 1/m per-source")));
        CHECK(ends_ok(h.ctl("fw add out deny udp")));
        for (auto ip : {A, B})
            for (unsigned port = 5000; port < 5064; port++)
                nic_rx(h, LAN, mk_udp(h, LAN, ip == A ? 0x25 : 0x26, ip, port, R1, 53));
        CHECK(h.sessions() == 2 && h.out.size() == 2);
        CHECK(h.total().rss_mismatch == 0);
        FwCtx x;
        x.count = true;
        x.now_ms = h.now;
        auto& fw = h.sh.cfg.fw;
        CHECK(fw.judge6(FW_OUT, P_UDP, A6, 1, R6a, 53, x) == V_ALLOW);
        x.now_ms--;
        CHECK(fw.judge6(FW_OUT, P_UDP, A6, 2, R6a, 53, x) == V_DENY);
        x.now_ms += 60001;
        CHECK(fw.judge6(FW_OUT, P_UDP, A6, 2, R6a, 53, x) == V_ALLOW);
        CHECK(is_error(h.ctl("fw add out allow udp per-source")));
        CHECK(is_error(h.ctl("fw add out allow udp limit 1/s per-source per-source")));
    }
    {   // A full source table falls through without evicting an active bucket.
        Firewall f;
        std::string err;
        CHECK(f.add("in allow udp limit 1/s per-source", err));
        FwCtx x;
        x.count = true;
        auto allow = [&](unsigned i) { return f.judge(FW_IN, P_UDP, i, 1, A, 2, x) == V_ALLOW; };
        unsigned n = 0, refused = 0;
        for (unsigned i = 1; i <= 8192; i++) {
            if (allow(i)) n++;
            else refused = i;
        }
        CHECK(n <= 1024 && n >= 900 && refused && !allow(1));
        x.now_ms = 60000;
        CHECK(allow(refused));
    }
    {
        Harness h(1, false, 1024, 65535, true, [](Config& c) { c.wan[0].set = true; c.wan[0].shape_bps[WAN] = 10000000; });
        auto& c = h.sh.cfg;
        CHECK(ends_ok(h.ctl("set udp-timeout 17")) && c.udp_timeout_s == 17);
        CHECK(is_error(h.ctl("set udp-timeout -1")) && c.udp_timeout_s == 17);
        CHECK(ends_ok(h.ctl("set tcp-closed-timeout 5")) && c.tcp_closed_timeout_s == 5);
        CHECK(ends_ok(h.ctl("set shape-up 2.5@wan")) && c.wan[0].shape_bps[WAN] == 2500000);
        CHECK(is_error(h.ctl("set shape-down 30")) && is_error(h.ctl("set shape-up 0")));
        CHECK(ends_ok(h.ctl("set portmap on")) && c.portmap_ok(A) && c.portmap_ok(B));
        uint16_t pub = 0;
        auto& nat = h.w[0]->nat;
        CHECK(nat.pin(P_UDP, A, RTE_BE16(6100), 0, nullptr, h.now + 600000, pub, 0) == PinResult::OK);
        CHECK(ends_ok(h.ctl("set portmap 192.168.10.26")) && !c.portmap_ok(A) && c.portmap_ok(B));
        CHECK(nat.pins_in_use() == 0);
        CHECK(is_error(h.ctl("set portmap 0.0.0.0/1")) && c.portmap_ok(B));
        CHECK(ends_ok(h.ctl("set portmap off")) && c.portmap.empty());
        CHECK(is_error(h.ctl("save")));
        std::string err;
        CHECK(!restore_policy(c, "natrouter-policy 1\nfw out deny udp\n", err) && c.fw.empty());
        CHECK(!restore_policy(c, "natrouter-policy 1\nworkers 1\nend\n", err));
    }
    {   // Rules come and go; the sessions they now refuse end, the others stay.
        Harness h(4, true);
        CHECK(h.ctl("fw list") == "ok\n" && ends_ok(h.ctl("help")) && h.ctl("stats") == "the statistics\nok\n");
        nic_rx(h, LAN, mk_udp(h, LAN, 0x25, A, 5000, R1, 53));
        nic_rx(h, LAN, mk_udp(h, LAN, 0x25, A, 5000, R2, 53));
        nic_rx(h, LAN, mk_udp(h, LAN, 0x26, B, 5000, R1, 53));
        CHECK(h.out.size() == 3 && h.sessions() == 3);
        if (h.out.size() != 3) return;
        const uint16_t pub = sport(h.out[0].m);
        h.clear();
        // Endpoint-independent filtering: another remote opens a session from outside on A's port.
        nic_rx(h, WAN, mk_udp(h, WAN, 0x99, IP4(9, 9, 9, 9), 4000, WAN_IP, pub));
        CHECK(h.out.size() == 1 && dst(h.out[0].m) == A && h.sessions() == 4);
        h.clear();

        CHECK(h.ctl("fw add out deny udp from 192.168.10.25 to 8.8.8.8") == "ok\n");
        CHECK(h.ctl("fw list") == "1  out deny udp from 192.168.10.25 to 8.8.8.8\nok\n");
        CHECK(h.sessions() == 4);  // looked at in the rounds that follow, not in the change itself
        h.review();
        CHECK(h.sessions() == 3 && h.cut() == 1);
        nic_rx(h, LAN, mk_udp(h, LAN, 0x25, A, 5000, R1, 53));
        CHECK(h.out.empty() && h.total().fw_out == 1);
        nic_rx(h, LAN, mk_udp(h, LAN, 0x25, A, 5000, R2, 53));
        nic_rx(h, LAN, mk_udp(h, LAN, 0x26, B, 5000, R1, 53));
        CHECK(h.out.size() == 2);
        h.clear();
        // A rule for what comes in ends the session that was opened from outside, and only that one.
        CHECK(h.ctl("fw insert 1 in deny from 9.9.9.0/24 log") == "ok\n");
        CHECK(h.ctl("fw list") == "1  in deny from 9.9.9.0/24 log\n2  out deny udp from 192.168.10.25 to 8.8.8.8\nok\n");
        h.review();
        CHECK(h.sessions() == 2 && h.cut() == 2);
        nic_rx(h, WAN, mk_udp(h, WAN, 0x99, IP4(9, 9, 9, 9), 4000, WAN_IP, pub));
        CHECK(h.out.empty() && h.total().fw_in == 1);
        nic_rx(h, WAN, mk_udp(h, WAN, 0x99, R2, 53, WAN_IP, pub));
        CHECK(h.out.size() == 1);
        h.clear();
        // Taken away again: the flow opens as before. A review then finds nothing to end.
        CHECK(h.ctl("fw del 2") == "ok\n" && h.ctl("fw list") == "1  in deny from 9.9.9.0/24 log\nok\n");
        nic_rx(h, LAN, mk_udp(h, LAN, 0x25, A, 5000, R1, 53));
        CHECK(h.out.size() == 1 && sport(h.out[0].m) == pub && h.sessions() == 3);
        h.clear();
        h.review();
        CHECK(h.sessions() == 3 && h.cut() == 2);
        CHECK(h.ctl("fw flush") == "ok\n" && h.ctl("fw list") == "ok\n");
        nic_rx(h, WAN, mk_udp(h, WAN, 0x99, IP4(9, 9, 9, 9), 4000, WAN_IP, pub));
        CHECK(h.out.size() == 1);
        h.clear();
        // What is refused changes nothing.
        const uint32_t gen = h.sh.rules_gen;
        CHECK(is_error(h.ctl("fw add out refuse")) && is_error(h.ctl("fw del 1")) && is_error(h.ctl("fw insert 3 out deny")));
        CHECK(is_error(h.ctl("fw insert x out deny")) && is_error(h.ctl("fw")) && is_error(h.ctl("")) && is_error(h.ctl("reboot")));
        CHECK(is_error(h.ctl("fw add out deny from net nowhere")) && is_error(h.ctl("fw add")) && is_error(h.ctl("fw list all")));
        CHECK(h.sh.rules_gen == gen && h.sh.cfg.fw.empty());
        CHECK(h.total().handoff == 0 && h.total().rss_mismatch == 0);
    }
    {   // IPv6: a flow from the LAN ends when a rule refuses it; one from outside ends when the rule that let it in goes.
        Harness h(4);
        CHECK(h.ctl("fw add in allow tcp to fd00:10::26 port 22") == "ok\n");
        nic_rx6(h, LAN, mk_udp6(h, LAN, 0x25, A6, 5000, R6a, 53));
        nic_rx6(h, LAN, mk_udp6(h, LAN, 0x25, A6, 5000, R6b, 53));
        nic_rx6(h, WAN, mk_tcp6(h, WAN, 0x99, R6a, 40000, B6, 22, TCP_SYN));
        CHECK(h.out.size() == 3 && h.sessions6() == 3);
        h.clear();
        CHECK(h.ctl("fw add out deny to 2606:4700:4700::1111") == "ok\n");
        h.review();
        CHECK(h.sessions6() == 2 && h.cut() == 1);
        nic_rx6(h, LAN, mk_udp6(h, LAN, 0x25, A6, 5000, R6b, 53));
        CHECK(h.out.empty() && h.total().fw_out == 1);
        CHECK(h.ctl("fw del 1") == "ok\n");
        h.review();
        CHECK(h.sessions6() == 1 && h.cut() == 2);
        nic_rx6(h, WAN, mk_tcp6(h, WAN, 0x99, R6a, 40000, B6, 22, TCP_ACK, 1, 1));
        CHECK(h.out.empty());
        nic_rx6(h, LAN, mk_udp6(h, LAN, 0x25, A6, 5000, R6a, 53));
        CHECK(h.out.size() == 1 && h.total().rss_mismatch == 0);
    }
    {   // Between LAN networks: both halves of a flow end with the permission to open it; a rule about the other direction leaves it alone.
        Harness h(4, false, 1024, 65535, true, routed);
        routed_learn(h);
        for (uint16_t sp = 5000; sp < 5008; sp++) {
            nic_lan(h, 0, mk_udp(h, LAN, 0x25, A, sp, C, 53));
            nic_lan(h, 1, mk_udp(h, LAN, 0x35, C, 53, A, sp));
        }
        nic_lan(h, 1, mk_udp(h, LAN, 0x35, C, 6000, A, 6000));
        CHECK(h.out.size() == 17 && h.lan_halves() == 18);  // nine flows, two halves each
        h.clear();
        CHECK(h.ctl("fw add lan deny from net iot to net lan") == "ok\n");
        h.review();
        CHECK(h.lan_halves() == 16 && h.cut() == 2);  // what C had opened, in both its halves
        for (uint16_t sp = 5000; sp < 5008; sp++) nic_lan(h, 1, mk_udp(h, LAN, 0x35, C, 53, A, sp));
        CHECK(h.out.size() == 8 && h.total().fw_lan == 0);
        h.clear();
        nic_lan(h, 1, mk_udp(h, LAN, 0x35, C, 6000, A, 6000));
        CHECK(h.out.empty() && h.total().fw_lan == 1);
        nic_lan(h, 0, mk_udp(h, LAN, 0x25, A, 6000, C, 6000));  // the same flow, opened from the side that may
        nic_lan(h, 1, mk_udp(h, LAN, 0x35, C, 6000, A, 6000));
        CHECK(h.out.size() == 2 && h.lan_halves() == 18);
        h.clear();
        CHECK(h.ctl("fw insert 1 lan deny udp from net lan to 192.168.20.25 port 53") == "ok\n");
        h.review();
        CHECK(h.lan_halves() == 2 && h.cut() == 2 + 16);
        // A note that is late, written for a flow the rules have ended, does not bring its other half back.
        for (uint16_t sp = 5000; sp < 5008; sp++) nic_lan(h, 1, mk_udp(h, LAN, 0x35, C, 53, A, sp));
        CHECK(h.out.empty() && h.lan_halves() == 2);
        // ... and neither does a note that is late: written for a flow, read
        // after the rules have ended that flow. Here the note waits in the
        // ring of the other worker while the rules change and the sessions are
        // looked at again.
        {
            Harness g(4, false, 1024, 65535, true, routed);
            routed_learn(g);
            uint16_t sp = 5000;
            while (g.sh.steer.inside(A, rte_cpu_to_be_16(sp)) == g.sh.steer.inside(C, RTE_BE16(53))) sp++;
            nic_lan(g, 0, mk_udp(g, LAN, 0x25, A, sp, C, 53));
            nic_lan(g, 1, mk_udp(g, LAN, 0x35, C, 53, A, sp));
            CHECK(g.out.size() == 2 && g.lan_halves() == 2);
            g.clear();
            g.advance(6000);  // the next packet is one the other half is told about
            routed_learn(g);
            Worker& wa = *g.w[g.sh.steer.inside(A, rte_cpu_to_be_16(sp))];
            Worker& wc = *g.w[g.sh.steer.inside(C, RTE_BE16(53))];
            const uint64_t notes = wa.st.lan_note;
            rte_mbuf* m = mk_udp(g, LAN, 0x25, A, sp, C, 53);
            wa.burst(&m, 1, g.now);
            CHECK(wa.st.lan_note == notes + 1);
            RuleSet next{g.sh.cfg.fw, g.sh.cfg.snat};
            std::string e;
            const FwNames names = g.sh.cfg.names();
            must(next.fw.add("lan deny udp from net lan to 192.168.20.25 port 53", e, &names), e);
            g.sh.rules_new.store(&next);
            g.sh.ctl_ask.store(true);
            g.w[0]->sync();
            g.w[0]->tick(g.now);
            g.review();
            CHECK(g.lan_halves() == 0 && wc.lan.sessions_in_use() == 0);
            g.pump();  // now the note is read
            CHECK(g.lan_halves() == 0 && wc.lan.sessions_in_use() == 0);
        }
        // TCP says who opens, so a connection the rules have ended is not
        // back with the next packet of the end that may still open: a packet
        // from the middle of a connection nothing is known of passes only
        // where either end may open towards the other.
        {
            Harness g(4, false, 1024, 65535, true, routed);
            routed_learn(g);
            uint16_t sp = 41000;
            while (g.sh.steer.inside(A, rte_cpu_to_be_16(sp)) == g.sh.steer.inside(C, RTE_BE16(443))) sp++;
            // No rule: a connection from before a restart goes on, whichever
            // end sends first. That end counts as the one that opened it.
            nic_lan(g, 1, mk_tcp(g, LAN, 0x35, C, 8443, A, sp, TCP_ACK));
            nic_lan(g, 0, mk_tcp(g, LAN, 0x25, A, sp, C, 8443, TCP_ACK));
            nic_lan(g, 0, mk_tcp(g, LAN, 0x25, A, sp, C, 443, TCP_ACK));
            nic_lan(g, 1, mk_tcp(g, LAN, 0x35, C, 443, A, sp, TCP_ACK));
            CHECK(g.out.size() == 4 && g.lan_halves() == 4 && g.total().fw_lan == 0);
            g.clear();
            // A may no longer open towards C; C may still open towards A.
            CHECK(g.ctl("fw add lan deny tcp from net lan to net iot") == "ok\n");
            g.review();
            CHECK(g.lan_halves() == 2 && g.cut() == 2);  // the one C's packet began stays: C may open towards A
            nic_lan(g, 1, mk_tcp(g, LAN, 0x35, C, 443, A, sp, TCP_ACK));  // the server goes on sending
            nic_lan(g, 0, mk_tcp(g, LAN, 0x25, A, sp, C, 443, TCP_ACK));
            nic_lan(g, 1, mk_tcp(g, LAN, 0x35, C, 443, A, sp, TCP_SYN | TCP_ACK));  // an answer to nothing
            CHECK(g.out.empty() && g.lan_halves() == 2 && g.total().fw_lan == 3);
            // What C opens itself is a connection like any other, and may be reset and opened again.
            uint16_t cp = 40000;
            while (g.sh.steer.inside(C, rte_cpu_to_be_16(cp)) == g.sh.steer.inside(A, RTE_BE16(22))) cp++;
            nic_lan(g, 1, mk_tcp(g, LAN, 0x35, C, cp, A, 22, TCP_SYN));
            nic_lan(g, 0, mk_tcp(g, LAN, 0x25, A, 22, C, cp, TCP_SYN | TCP_ACK));
            nic_lan(g, 1, mk_tcp(g, LAN, 0x35, C, cp, A, 22, TCP_ACK));
            nic_lan(g, 0, mk_tcp(g, LAN, 0x25, A, 22, C, cp, TCP_ACK));
            CHECK(g.out.size() == 4 && g.lan_halves() == 4 && g.total().fw_lan == 3);
            g.clear();
            // UDP has no such word: after the same kind of change a packet of
            // the end that may open is the first packet of a flow of its own.
            CHECK(g.ctl("fw flush") == "ok\n");
            nic_lan(g, 0, mk_udp(g, LAN, 0x25, A, 7000, C, 7000));
            nic_lan(g, 1, mk_udp(g, LAN, 0x35, C, 7000, A, 7000));
            CHECK(g.out.size() == 2);
            g.clear();
            CHECK(g.ctl("fw add lan deny udp from net lan to net iot") == "ok\n");
            g.review();
            nic_lan(g, 0, mk_udp(g, LAN, 0x25, A, 7000, C, 7000));
            CHECK(g.out.empty());
            nic_lan(g, 1, mk_udp(g, LAN, 0x35, C, 7000, A, 7000));
            nic_lan(g, 0, mk_udp(g, LAN, 0x25, A, 7000, C, 7000));
            CHECK(g.out.size() == 2);
        }
        // The note of such a packet that is late. A's connection to C is
        // ended by a rule while A's worker has not yet read what C's worker
        // wrote about a packet of the middle of it. C may still open towards
        // A, but this note opens nothing: it makes no half for A's packets.
        {
            Harness g(4, false, 1024, 65535, true, routed);
            routed_learn(g);
            uint16_t sp = 41000;
            while (g.sh.steer.inside(A, rte_cpu_to_be_16(sp)) == g.sh.steer.inside(C, RTE_BE16(443))) sp++;
            nic_lan(g, 0, mk_tcp(g, LAN, 0x25, A, sp, C, 443, TCP_SYN));
            nic_lan(g, 1, mk_tcp(g, LAN, 0x35, C, 443, A, sp, TCP_SYN | TCP_ACK));
            nic_lan(g, 0, mk_tcp(g, LAN, 0x25, A, sp, C, 443, TCP_ACK));
            CHECK(g.out.size() == 3 && g.lan_halves() == 2);
            g.clear();
            g.advance(6000);
            routed_learn(g);
            Worker& wa = *g.w[g.sh.steer.inside(A, rte_cpu_to_be_16(sp))];
            Worker& wc = *g.w[g.sh.steer.inside(C, RTE_BE16(443))];
            const uint64_t notes = wc.st.lan_note;
            rte_mbuf* m = from_lan(g, 1, mk_tcp(g, LAN, 0x35, C, 443, A, sp, TCP_ACK));
            wc.burst(&m, 1, g.now);
            CHECK(wc.st.lan_note == notes + 1);
            RuleSet next{g.sh.cfg.fw, g.sh.cfg.snat};
            std::string e;
            const FwNames names = g.sh.cfg.names();
            must(next.fw.add("lan deny tcp from net lan to net iot", e, &names), e);
            g.sh.rules_new.store(&next);
            g.sh.ctl_ask.store(true);
            g.w[0]->sync();
            g.w[0]->tick(g.now);
            g.review();
            CHECK(g.lan_halves() == 0 && wa.lan.sessions_in_use() == 0);
            g.pump();  // now the note is read
            CHECK(g.lan_halves() == 0 && wa.lan.sessions_in_use() == 0);
            g.clear();
            nic_lan(g, 0, mk_tcp(g, LAN, 0x25, A, sp, C, 443, TCP_ACK));
            CHECK(g.out.empty() && g.total().fw_lan == 1);
        }
        // A lan rule on a router that does not route between its networks is taken, with a word about it.
        Harness plain(1);
        const std::string reply = plain.ctl("fw add lan deny");
        CHECK(ends_ok(reply) && reply.find("lan-routing is off") != std::string::npos);
    }
    {   // Hours: a rule that begins to apply ends the flows it refuses, as a new rule would.
        Harness h(1);
        auto at = [&h](unsigned day, unsigned hour, unsigned minute) {  // the clock of the main lcore
            h.sh.tow.store(day * 1440 + hour * 60 + minute);
        };
        at(0, 7, 59);
        CHECK(h.ctl("fw add out deny udp to 8.8.8.8 time mon-fri 08:00-17:00") == "ok\n");
        h.in(0, mk_udp(h, LAN, 0x25, A, 5000, R1, 53));
        h.in(0, mk_udp(h, LAN, 0x25, A, 5000, R2, 53));
        CHECK(h.out.size() == 2 && h.sessions() == 2);
        h.clear();
        const uint64_t before = h.sh.cfg.fw.time_state(h.sh.tow.load());
        at(0, 8, 0);
        CHECK(h.sh.cfg.fw.time_state(h.sh.tow.load()) != before);
        h.in(0, mk_udp(h, LAN, 0x25, A, 5000, R1, 53));  // the flow exists: the rules are not asked
        CHECK(h.out.size() == 1);
        h.clear();
        h.sh.review_ask.store(true);                     // what the main lcore does when the state of the hours moves
        h.sh.ctl_ask.store(true);
        h.step();
        h.clear();
        h.review();
        CHECK(h.sessions() == 1 && h.cut() == 1);
        h.in(0, mk_udp(h, LAN, 0x25, A, 5000, R1, 53));
        CHECK(h.out.empty() && h.total().fw_out == 1);
        at(0, 17, 0);
        h.in(0, mk_udp(h, LAN, 0x25, A, 5000, R1, 53));
        CHECK(h.out.size() == 1);
        h.clear();
        at(5, 9, 0);  // a Saturday
        h.in(0, mk_udp(h, LAN, 0x25, A, 5001, R1, 53));
        CHECK(h.out.size() == 1 && h.total().fw_out == 1);
    }
    {   // A limit and "log" on the packet path: pings to the router, a few a second.
        Harness h(1, false, 1024, 65535, true, [](Config& c) { c.fw_log_rate = 100; });
        CHECK(h.ctl("fw add in allow icmp limit 2/s burst 2") == "ok\n" && h.ctl("fw add in deny icmp log") == "ok\n");
        for (int i = 0; i < 6; i++) h.in(0, mk_echo(h, WAN, 0x99, R1, WAN_IP, 8, 1));
        CHECK(h.out.size() == 2 && h.total().fw_in == 4);
        h.clear();
        h.advance(1000);
        for (int i = 0; i < 6; i++) h.in(0, mk_echo(h, WAN, 0x99, R1, WAN_IP, 8, 1));
        CHECK(h.out.size() == 2 && h.total().fw_in == 8);
        h.clear();
        unsigned lines = 0;
        FwLogRec r;
        while (h.w[0]->fwlog.take(r)) {
            lines++;
            CHECK(r.dir == FW_IN && r.proto == P_ICMP && !r.allow && r.rule == 2 && ld32(r.src.b) == R1 && ld32(r.dst.b) == WAN_IP);
        }
        CHECK(lines == 8 && h.total().fw_log_lost == 0);
        // New rules: the limits count from nothing.
        CHECK(h.ctl("fw add out deny tcp to any port 25") == "ok\n");
        for (int i = 0; i < 6; i++) h.in(0, mk_echo(h, WAN, 0x99, R1, WAN_IP, 8, 1));
        CHECK(h.out.size() == 2);
    }
    {   // By network: what one LAN network may not do, another may. Out, and in to a forward.
        Harness h(1, false, 1024, 65535, true, [](Config& c) {
            routed(c);
            c.lan_routing = false;
            add_fwd(c, "udp:7000:192.168.20.25:7000");
            add_fwd(c, "udp:7001:192.168.10.25:7001");
            add_rule(c, "out deny udp from net iot to any port 53");
            add_rule(c, "in deny udp to net iot via wan");
        });
        routed_learn(h);
        h.in(0, from_lan(h, 1, mk_udp(h, LAN, 0x35, C, 5000, R1, 53)));
        CHECK(h.out.empty() && h.total().fw_out == 1);
        h.in(0, from_lan(h, 1, mk_udp(h, LAN, 0x35, C, 5000, R1, 123)));
        h.in(0, mk_udp(h, LAN, 0x25, A, 5000, R1, 53));
        CHECK(h.out.size() == 2 && h.total().fw_out == 1);
        h.clear();
        h.in(0, mk_udp(h, WAN, 0x99, R1, 9, WAN_IP, 7000));
        CHECK(h.out.empty() && h.total().fw_in == 1);
        h.in(0, mk_udp(h, WAN, 0x99, R1, 9, WAN_IP, 7001));
        CHECK(h.out.size() == 1 && dst(h.out[0].m) == A);
        h.clear();
        // IPv6: the same rule holds for the prefix of that network.
        h.in(0, from_lan(h, 1, mk_udp6(h, LAN, 0x35, C6, 5000, R6a, 53)));
        CHECK(h.out.empty() && h.total().fw_out == 2);
        h.in(0, mk_udp6(h, LAN, 0x25, A6, 5000, R6a, 53));
        CHECK(h.out.size() == 1);
    }
    {   // By uplink: the hosts that leave by one uplink are refused what the others may.
        Harness h(1, false, 1024, 65535, true, dual);
        const rte_be32_t on_fibre = host_on(h, 0), on_lte = host_on(h, 1);
        CHECK(h.ctl("fw add out deny udp to any port 53 via lte") == "ok\n");
        CHECK(is_error(h.ctl("fw add out deny via cable")));
        h.in(0, mk_udp(h, LAN, last(on_fibre), on_fibre, 5000, R1, 53));
        CHECK(h.out.size() == 1 && left_by(h, h.out[0], 0));
        h.clear();
        h.in(0, mk_udp(h, LAN, last(on_lte), on_lte, 5000, R1, 53));
        CHECK(h.out.empty() && h.total().fw_out == 1);
        h.in(0, mk_udp(h, LAN, last(on_lte), on_lte, 5000, R1, 123));
        CHECK(h.out.size() == 1 && left_by(h, h.out[0], 1));
    }
}

static void test_control_forwards() {
    {
        Harness h(4);
        // A forward added while the router runs works as one of the configuration.
        CHECK(h.ctl("forward list") == "ok\n" && h.ctl("dmz show") == "dmz off\nok\n");
        nic_rx(h, WAN, mk_tcp(h, WAN, 0x99, R1, 40000, WAN_IP, 8080, TCP_SYN));
        CHECK(h.out.empty() && h.total().no_mapping == 1);
        CHECK(h.ctl("forward add tcp:8080:192.168.10.26:80") == "ok\n");
        CHECK(h.ctl("forward list") == "tcp:8080:192.168.10.26:80\nok\n");
        nic_rx(h, WAN, mk_tcp(h, WAN, 0x99, R1, 40000, WAN_IP, 8080, TCP_SYN));
        CHECK(h.out.size() == 1 && h.out[0].port == 0 && dst(h.out[0].m) == B && dport(h.out[0].m) == 80 && csums_ok(h.out[0].m));
        h.clear();
        nic_rx(h, LAN, mk_tcp(h, LAN, 0x26, B, 80, R1, 40000, TCP_SYN | TCP_ACK));
        CHECK(h.out.size() == 1 && h.out[0].port == 1 && src(h.out[0].m) == WAN_IP && sport(h.out[0].m) == 8080);
        h.clear();
        CHECK(h.total().fwd == 2 && h.sessions() == 0);
        // A range for both protocols, then one of the two taken away.
        CHECK(h.ctl("forward add both:9000-9009:192.168.10.25:7000") == "ok\n");
        CHECK(h.ctl("forward list") == "tcp:8080:192.168.10.26:80\ntcp:9000-9009:192.168.10.25:7000\nudp:9000-9009:192.168.10.25:7000\nok\n");
        nic_rx(h, WAN, mk_udp(h, WAN, 0x99, R1, 53, WAN_IP, 9004));
        CHECK(h.out.size() == 1 && dst(h.out[0].m) == A && dport(h.out[0].m) == 7004);
        h.clear();
        CHECK(h.ctl("forward del udp:9000-9009") == "ok\n");
        nic_rx(h, WAN, mk_udp(h, WAN, 0x99, R1, 53, WAN_IP, 9004));
        CHECK(h.out.empty());
        nic_rx(h, WAN, mk_tcp(h, WAN, 0x99, R1, 40000, WAN_IP, 9004, TCP_SYN));
        CHECK(h.out.size() == 1 && dport(h.out[0].m) == 7004);
        h.clear();
        // What cannot be: nothing changes, and the reason is said.
        const uint32_t gen = h.sh.rules_gen;
        CHECK(is_error(h.ctl("forward add tcp:8080:192.168.10.25:81")));       // that public port is taken
        CHECK(is_error(h.ctl("forward add tcp:8081:192.168.10.26:80")));       // that inside endpoint is published already
        CHECK(is_error(h.ctl("forward add tcp:8082:10.9.9.9:80")));            // not a host of the LAN
        CHECK(is_error(h.ctl("forward add tcp:8082:192.168.10.1:80")));        // the router itself
        CHECK(is_error(h.ctl("forward add tcp:8082:192.168.10.26:80@cable")));
        CHECK(is_error(h.ctl("forward add sctp:1:192.168.10.26")) && is_error(h.ctl("forward add")));
        CHECK(is_error(h.ctl("forward del tcp:8081")) && is_error(h.ctl("forward del udp:9000-9009")));
        CHECK(is_error(h.ctl("forward del tcp:9000")) && is_error(h.ctl("forward del both:8080")) && is_error(h.ctl("forward del 8080")));
        CHECK(is_error(h.ctl("dmz 10.9.9.9")) && is_error(h.ctl("dmz 192.168.10.26@cable")) && is_error(h.ctl("dmz")));
        CHECK(h.sh.rules_gen == gen && h.sh.cfg.snat.fwd.size() == 2);
        // The DMZ host.
        CHECK(h.ctl("dmz 192.168.10.26") == "ok\n" && h.ctl("dmz show") == "dmz 192.168.10.26\nok\n");
        nic_rx(h, WAN, mk_udp(h, WAN, 0x99, R1, 53, WAN_IP, 12345));
        CHECK(h.out.size() == 1 && dst(h.out[0].m) == B && dport(h.out[0].m) == 12345 && h.total().dmz == 1);
        h.clear();
        CHECK(h.ctl("dmz off") == "ok\n" && h.ctl("dmz show") == "dmz off\nok\n");
        nic_rx(h, WAN, mk_udp(h, WAN, 0x99, R1, 53, WAN_IP, 12345));
        CHECK(h.out.empty());
        CHECK(h.total().handoff == 0 && h.total().rss_mismatch == 0);
    }
    {   // The public port of a new forward leaves the pool of the worker that
        // has it. A mapping that holds it ends there, with its sessions: the
        // port is the forward's from now on. Taken away, the port comes back.
        Harness h(4);
        auto free_udp = [&h] { size_t n = 0; for (auto& w : h.w) n += w->nat.free_ports(P_UDP); return n; };
        auto pool_udp = [&h] { size_t n = 0; for (auto& w : h.w) n += w->nat.pool_ports(P_UDP); return n; };
        const size_t pool0 = pool_udp(), free0 = free_udp();
        nic_rx(h, LAN, mk_udp(h, LAN, 0x25, A, 5000, R1, 53));
        nic_rx(h, LAN, mk_udp(h, LAN, 0x25, A, 5001, R1, 53));
        CHECK(h.out.size() == 2);
        if (h.out.size() != 2) return;
        const uint16_t p0 = sport(h.out[0].m), p1 = sport(h.out[1].m);
        h.clear();
        CHECK(h.mappings() == 2 && h.sessions() == 2 && free_udp() == free0 - 2 && pool_udp() == pool0);
        CHECK(h.ctl("forward add udp:" + std::to_string(p0) + ":192.168.10.26:9") == "ok\n");
        CHECK(h.mappings() == 1 && h.sessions() == 1 && pool_udp() == pool0 - 1 && free_udp() == free0 - 2);
        // The other mapping of the same host is untouched; the endpoint that lost its port gets another.
        nic_rx(h, WAN, mk_udp(h, WAN, 0x99, R1, 53, WAN_IP, p1));
        CHECK(h.out.size() == 1 && dst(h.out[0].m) == A && dport(h.out[0].m) == 5001);
        h.clear();
        nic_rx(h, WAN, mk_udp(h, WAN, 0x99, R1, 53, WAN_IP, p0));
        CHECK(h.out.size() == 1 && dst(h.out[0].m) == B && dport(h.out[0].m) == 9);
        h.clear();
        nic_rx(h, LAN, mk_udp(h, LAN, 0x25, A, 5000, R1, 53));
        CHECK(h.out.size() == 1 && sport(h.out[0].m) != p0 && sport(h.out[0].m) != p1 && h.mappings() == 2);
        h.clear();
        // No dynamic mapping is ever given the forward's port, however many are made.
        for (uint16_t sp = 6000; sp < 6400; sp++) {
            nic_rx(h, LAN, mk_udp(h, LAN, 0x25, A, sp, R1, 53));
            CHECK(h.out.size() == 1 && sport(h.out[0].m) != p0);
            h.clear();
        }
        CHECK(h.ctl("forward del udp:" + std::to_string(p0)) == "ok\n");
        CHECK(pool_udp() == pool0 && free_udp() == pool0 - h.mappings());
        nic_rx(h, WAN, mk_udp(h, WAN, 0x99, R1, 53, WAN_IP, p0));
        CHECK(h.out.empty());
        // A port of a range that no mapping held: only the pool changes.
        const size_t maps = h.mappings();
        CHECK(h.ctl("forward add udp:1024-1033:192.168.10.26:2000") == "ok\n");
        CHECK(pool_udp() + (maps - h.mappings()) >= pool0 - 10 && pool_udp() <= pool0 - 10 + 10 && pool_udp() < pool0);
        CHECK(free_udp() == pool_udp() - h.mappings());
        CHECK(h.ctl("forward del udp:1024-1033") == "ok\n" && pool_udp() == pool0 && free_udp() == pool0 - h.mappings());
        CHECK(h.total().handoff == 0 && h.total().rss_mismatch == 0);
    }
    {   // Several uplinks: a forward and the DMZ host on the uplink that is named.
        Harness h(1, false, 1024, 65535, true, dual);
        CHECK(h.ctl("forward add tcp:8080:192.168.10.26:80@lte") == "ok\n" && h.ctl("dmz 192.168.10.25@fibre") == "ok\n");
        CHECK(h.ctl("forward list") == "tcp:8080:192.168.10.26:80@lte\nok\n" && h.ctl("dmz show") == "dmz 192.168.10.25@fibre\nok\n");
        h.in(0, by(h, 1, mk_tcp(h, WAN, 0x98, R1, 40000, WAN2_IP, 8080, TCP_SYN)));
        CHECK(h.out.size() == 1 && dst(h.out[0].m) == B && dport(h.out[0].m) == 80);
        h.clear();
        h.in(0, by(h, 0, mk_tcp(h, WAN, 0x99, R1, 40000, WAN_IP, 8080, TCP_SYN)));
        CHECK(h.out.size() == 1 && dst(h.out[0].m) == A && dport(h.out[0].m) == 8080);  // on the other uplink the port is the DMZ host's
        h.clear();
        CHECK(is_error(h.ctl("forward del tcp:8080")) && h.ctl("forward del tcp:8080@lte") == "ok\n");
    }
}

// The socket itself: who may open it, a command and its answer, what is left behind.
static void test_control_socket() {
    Harness h(1);
    char dir[] = "/tmp/nr-ctl-XXXXXX";
    if (!mkdtemp(dir)) { CHECK(false); return; }
    const std::string path = std::string(dir) + "/control";
    ControlHooks hooks;
    hooks.apply = [&h](RuleSet& next) { return h.take(next); };
    hooks.stats = [] { return std::string("numbers\n"); };
    Control c;
    std::string err;
    CHECK(c.open(path, err));
    struct stat st{};
    CHECK(stat(path.c_str(), &st) == 0 && S_ISSOCK(st.st_mode) && (st.st_mode & 0777) == 0600);
    // One client at a time, each with one command; the router's loop serves them when it comes round.
    auto ask = [&](const std::string& line) {
        std::string reply, e;
        bool sent = false;
        std::atomic<bool> done{false};
        std::thread client([&] {
            sent = control_request(path, line, reply, e);
            done.store(true);
        });
        for (int i = 0; i < 100 && !done.load(); i++) c.serve(h.sh, hooks, 20);
        client.join();
        return sent ? reply : "no answer: " + e;
    };
    CHECK(ask("fw add out deny tcp to any port 25 log") == "ok\n");
    CHECK(ask("fw list") == "1  out deny tcp to any port 25 log\nok\n");
    CHECK(ask("stats") == "numbers\nok\n" && is_error(ask("nonsense")));
    h.in(0, mk_tcp(h, LAN, 0x25, A, 5000, R1, 25, TCP_SYN));
    CHECK(h.out.empty() && h.total().fw_out == 1);
    // A second router on the same path is refused while the first one answers...
    Control second;
    CHECK(!second.open(path, err) && !err.empty());
    // ... and takes the place of a socket nobody listens on any more.
    c.close();
    CHECK(stat(path.c_str(), &st) != 0);
    {
        sockaddr_un sa{};
        sa.sun_family = AF_UNIX;
        std::memcpy(sa.sun_path, path.c_str(), path.size());
        const int fd = socket(AF_UNIX, SOCK_STREAM, 0);
        CHECK(bind(fd, reinterpret_cast<const sockaddr*>(&sa), sizeof sa) == 0);
        close(fd);  // the file stays: what a router that was killed leaves
    }
    CHECK(stat(path.c_str(), &st) == 0 && second.open(path, err));
    std::string reply;
    CHECK(!control_request(std::string(dir) + "/nothing", "fw list", reply, err) && !err.empty());
    // Something that is not a socket is not removed.
    second.close();
    const std::string file = std::string(dir) + "/file";
    FILE* f = std::fopen(file.c_str(), "w");
    if (f) std::fclose(f);
    CHECK(!second.open(file, err) && stat(file.c_str(), &st) == 0);
    unlink(file.c_str());
    rmdir(dir);
}

// The priority of a VLAN tag taken from the packet (VLAN:dscp).
static void test_dscp_priority() {
    auto both = [](Config& c) {
        c.lan[0].tag.vid = 10; c.lan[0].tag.dscp = true; c.lan[0].tag.prio = 1;
        c.wan[0].tag.vid = 832; c.wan[0].tag.dscp = true;
        c.wan[0].nd_prio = 6;
    };
    Harness h(1, false, 1024, 65535, true, both);
    // tos: the second byte of the IPv4 header, the DSCP field in its six high bits.
    auto with_tos = [](rte_mbuf* m, uint8_t tos) {
        uint8_t* ip = iph(m);
        ip[1] = tos;
        put<uint16_t>(ip + IPH_CSUM, 0);
        put<uint16_t>(ip + IPH_CSUM, static_cast<uint16_t>(~rte_raw_cksum(ip, 20)));
        return m;
    };
    struct { uint8_t tos; int prio; } cases[] = {{0x00, 0}, {0xb8, 5}, {0x20, 1}, {0xe0, 7}, {0x28, 1}, {0x03, 0}, {0x88, 4}};
    uint16_t pub = 0;
    for (auto& k : cases) {
        h.in(0, tagged(with_tos(mk_udp(h, LAN, 0x25, A, 5000, R1, 53), k.tos), 10));
        CHECK(h.out.size() == 1 && h.out[0].port == 1);
        if (h.out.size() != 1) return;
        CHECK(pop(h.out[0].m) == (k.prio << 13 | 832) && iph(h.out[0].m)[1] == k.tos && csums_ok(h.out[0].m));
        pub = sport(h.out[0].m);
        h.clear();
        h.in(0, tagged(with_tos(mk_udp(h, WAN, 0x99, R1, 53, WAN_IP, pub), k.tos), 832));
        CHECK(h.out.size() == 1 && h.out[0].port == 0 && pop(h.out[0].m) == (k.prio << 13 | 10) && dst(h.out[0].m) == A);
        h.clear();
    }
    // IPv6: the traffic class is spread over the first two bytes.
    rte_mbuf* m = mk_udp6(h, LAN, 0x25, A6, 5000, R6a, 53);
    iph(m)[0] = 0x6b;  // class 0xb8: expedited forwarding
    iph(m)[1] = 0x80;
    h.in(0, tagged(m, 10));
    CHECK(h.out.size() == 1 && pop(h.out[0].m) == (5 << 13 | 832) && iph(h.out[0].m)[0] == 0x6b);
    h.clear();
    // What carries no IP packet has priority 0: the router's ARP answer on the LAN...
    h.in(0, tagged(mk_arp(A, LAN_IP, 0x25), 10));
    CHECK(h.out.size() == 1 && pop(h.out[0].m) == 10 && etype(h.out[0].m) == RTE_ETHER_TYPE_ARP);
    h.clear();
    // ... unless the frame is one the router gives a priority of its own (nd-prio on the uplink).
    rte_mbuf* q = mk_arp(GW, WAN_IP, 0x99);
    rte_pktmbuf_mtod(q, rte_ether_hdr*)->dst_addr = h.sh.mac[WAN];
    q->port = h.sh.cfg.ports[WAN].id;
    h.in(0, tagged(q, 832));
    CHECK(h.out.size() == 1 && pop(h.out[0].m) == (6 << 13 | 832) && etype(h.out[0].m) == RTE_ETHER_TYPE_ARP);
    h.clear();
    // The ping answered by the router itself is an IP packet like another.
    h.in(0, tagged(with_tos(mk_echo(h, LAN, 0x25, A, LAN_IP, 8, 1), 0xc0), 10));
    CHECK(h.out.size() == 1 && pop(h.out[0].m) == (6 << 13 | 10));
}

// The settings of all this, as the command line and the configuration file take them.
static void test_lan_config() {
    Config c;
    std::vector<const char*> base{"--lan-ip", "192.168.10.1/24", "--wan-ip", "203.0.113.2/24", "--wan-gw", "203.0.113.1"};
    auto with = [&base](std::initializer_list<const char*> more) {
        std::vector<const char*> a = base;
        a.insert(a.end(), more);
        return a;
    };
    CHECK(conf(c, with({})) && !c.lan_routing && c.fw_log_rate == 20 && c.control_socket.empty() && c.lan[0].name == "lan");
    CHECK(conf(c, with({"--lan-net", "20=192.168.20.1/24", "--lan-net", "30=10.30.0.1/16 name=guest", "--lan-net",
                        "7.40=10.40.0.1/16", "--lan-routing", "on", "--fw", "lan deny from net vlan20 to net lan log",
                        "--fw", "lan deny from net guest", "--fw", "out deny from net vlan7-40 via wan", "--fw-log-rate", "50",
                        "--control-socket", "/run/natrouter/control"})));
    CHECK(c.nlan == 4 && c.lan[1].name == "vlan20" && c.lan[2].name == "guest" && c.lan[3].name == "vlan7-40" && c.lan_routing);
    CHECK(c.fw.count() == 3 && c.fw.has(FW_LAN) && c.fw.nets() && c.fw_log_rate == 50 && c.control_socket == "/run/natrouter/control");
    CHECK(c.fw.list()[0].r.net[0] == 1 && c.fw.list()[0].r.net[1] == 0 && c.fw.list()[1].r.net[0] == 2 && c.fw.list()[2].r.up == 0);
    // A name is taken once, and is a word; a rule names only what is defined above it.
    CHECK(!conf(c, with({"--lan-net", "20=192.168.20.1/24 name=lan"})));
    CHECK(!conf(c, with({"--lan-net", "20=192.168.20.1/24 name=iot", "--lan-net", "30=10.30.0.1/16 name=iot"})));
    CHECK(!conf(c, with({"--lan-net", "20=192.168.20.1/24 name=2fast"})));
    CHECK(!conf(c, with({"--lan-net", "20=192.168.20.1/24 name=a,b"})));
    CHECK(!conf(c, with({"--fw", "lan deny from net iot", "--lan-net", "20=192.168.20.1/24 name=iot"})));
    CHECK(conf(c, with({"--lan-net", "20=192.168.20.1/24 name=iot", "--fw", "lan deny from net iot"})));
    CHECK(!conf(c, with({"--lan-routing", "maybe"})) && !conf(c, with({"--fw-log-rate", "0"})) &&
          !conf(c, with({"--fw-log-rate", "10001"})) && !conf(c, with({"--control-socket", ""})));
    const std::string longpath(108, 'x');
    CHECK(!conf(c, with({"--control-socket", longpath.c_str()})));
    // The priority from the DSCP field: a word in the place of the number.
    CHECK(conf(c, with({"--lan-vlan", "10:dscp", "--wan-vlan", "100.832:dscp", "--lan-net", "20:3=192.168.20.1/24"})));
    CHECK(c.lan[0].tag.vid == 10 && c.lan[0].tag.dscp && c.wan[0].tag.vid == 832 && c.wan[0].tag.outer == 100 && c.wan[0].tag.dscp);
    CHECK(c.lan[1].tag.prio == 3 && !c.lan[1].tag.dscp);
    CHECK(!conf(c, with({"--lan-vlan", "10:8"})) && !conf(c, with({"--lan-vlan", "10:dsc"})) && !conf(c, with({"--lan-vlan", "dscp"})));
    // A forward or a DMZ host the configuration cannot have is one the control socket cannot have either.
    CHECK(conf(c, with({})));
    StaticNat s;
    std::string err;
    CHECK(parse_forward("tcp:80:192.168.10.5", s, err) && check_static(c, s, err));
    s.dmz = IP4(192, 168, 11, 5);
    CHECK(!check_static(c, s, err) && !err.empty());
    s.dmz = IP4(192, 168, 10, 255);
    CHECK(!check_static(c, s, err));
    s.dmz = 0;
    CHECK(parse_forward("tcp:81:192.168.10.6", s, err, 1) && !check_static(c, s, err));  // an uplink that does not exist
}

// ---- what the security review left (SPEC section 8, item 11) -------------------

// The end of a TCP connection, said from outside, is believed only with a
// sequence number the inside host would take: anyone can write the two
// addresses and ports of someone else's connection on a packet. Such a
// packet is forwarded all the same (the host is the judge of its own
// connection); what it does not do is shorten the life of the session.
static void test_tcp_end_checked() {
    {
        Harness h(1);
        auto open = [&h](uint16_t sp, uint32_t isn) {
            h.clear();
            h.in(0, mk_tcp(h, LAN, 0x25, A, sp, R1, 443, TCP_SYN, isn));
            const uint16_t pp = h.out.size() == 1 ? sport(h.out[0].m) : 0;
            h.clear();
            return pp;
        };
        auto wan = [&h](uint16_t pp, uint8_t flags, uint32_t seq, uint32_t ack = 0) {
            h.in(0, mk_tcp(h, WAN, 0x99, R1, 443, WAN_IP, pp, flags, seq, ack));
        };
        auto later = [&h] { h.clear(); h.advance(11000); h.expire_all(); return h.sessions(); };  // past the 10 s of a closed connection
        // Its sequence numbers are A's 5000 and the server's 900000.
        const uint32_t NXT = 900001;
        auto established = [&](uint16_t sp) {
            const uint16_t pp = open(sp, 5000);
            wan(pp, TCP_SYN | TCP_ACK, 900000, 5001);
            h.in(0, mk_tcp(h, LAN, 0x25, A, sp, R1, 443, TCP_ACK, 5001, NXT));
            h.clear();
            return pp;
        };

        // A has sent its SYN and nothing else: only a reset that acknowledges that SYN is the server's.
        uint16_t pp = open(40001, 1000);
        CHECK(pp != 0);
        wan(pp, TCP_RST, 7);
        wan(pp, TCP_RST | TCP_ACK, 0, 0x12345678);
        wan(pp, TCP_RST | TCP_ACK, 0, 1000);  // one short
        CHECK(h.out.size() == 3);
        for (Out& o : h.out) CHECK(dst(o.m) == A && dport(o.m) == 40001 && (l4h(o.m)[TCP_FLAGS] & TCP_RST) && csums_ok(o.m));
        CHECK(later() == 1);
        wan(pp, TCP_RST | TCP_ACK, 0, 1001);  // "connection refused"
        CHECK(later() == 0);

        // An established connection: a reset from where A stands up to a megabyte further, and nowhere else.
        pp = established(40002);
        for (uint32_t seq : {NXT - 1, NXT + TCP_END_WINDOW + 1, NXT + 0x80000000u, 0u, 5001u}) wan(pp, TCP_RST, seq);
        // A FIN is taken a little behind as well (one sent again, which A has acknowledged since), no further.
        wan(pp, TCP_FIN | TCP_ACK, NXT - TCP_ACK_SLACK - 1, 5001);
        wan(pp, TCP_FIN | TCP_ACK, NXT + TCP_END_WINDOW + 1, 5001);
        CHECK(h.out.size() == 7);
        // A closes its side. Had one of those FIN been believed, the connection would now be closed for the router.
        h.in(0, mk_tcp(h, LAN, 0x25, A, 40002, R1, 443, TCP_FIN | TCP_ACK, 5001, NXT));
        CHECK(later() == 1);
        wan(pp, TCP_FIN | TCP_ACK, NXT, 5002);  // the server's own
        CHECK(later() == 0);

        pp = established(40003);
        wan(pp, TCP_RST, NXT + TCP_END_WINDOW);  // the far edge
        CHECK(later() == 0);
        pp = established(40004);
        h.in(0, mk_tcp(h, LAN, 0x25, A, 40004, R1, 443, TCP_FIN | TCP_ACK, 5001, NXT));
        wan(pp, TCP_FIN | TCP_ACK, NXT - TCP_ACK_SLACK, 5002);  // the near edge of a FIN
        CHECK(later() == 0);

        // The place moves with what A acknowledges: after three megabytes received, a reset at the
        // start of the connection is an old one, and one at the new place is taken.
        pp = established(40005);
        h.in(0, mk_tcp(h, LAN, 0x25, A, 40005, R1, 443, TCP_ACK, 5001, NXT + 3000000));
        wan(pp, TCP_RST, NXT);
        wan(pp, TCP_RST, NXT + 10);
        CHECK(later() == 1);
        wan(pp, TCP_RST, NXT + 3000000 + 10);
        CHECK(later() == 0);
        // Across the end of the sequence space.
        h.clear();
        h.in(0, mk_tcp(h, LAN, 0x25, A, 40006, R1, 443, TCP_SYN, 5000));
        pp = h.out.size() == 1 ? sport(h.out[0].m) : 0;
        wan(pp, TCP_SYN | TCP_ACK, 0xfffffff0u, 5001);
        h.in(0, mk_tcp(h, LAN, 0x25, A, 40006, R1, 443, TCP_ACK, 5001, 0xfffffff1u));
        wan(pp, TCP_RST, 0xfffffff0u);
        CHECK(later() == 1);
        wan(pp, TCP_RST, 0x00000100u);  // 0x10f past where A stands
        CHECK(later() == 0);
        // What the live test on the card showed: A resets its own connection (a reset carries no
        // acknowledgment), and the server answers A's last packets with resets of its own. The
        // connection is closed already: they are forwarded, and there is nothing in them to count.
        pp = established(40007);
        h.in(0, mk_tcp(h, LAN, 0x25, A, 40007, R1, 443, TCP_RST, 5001));
        const uint64_t counted = h.w[0]->nat.st.end_doubted;
        h.clear();
        wan(pp, TCP_RST, NXT);
        wan(pp, TCP_RST, 0x33333333);
        wan(pp, TCP_FIN | TCP_ACK, 0x33333333, 5001);
        CHECK(h.out.size() == 3 && h.w[0]->nat.st.end_doubted == counted);
        CHECK(later() == 0);
        CHECK(h.mappings() == 0);
        // Counted: 3 on the SYN, 5 resets and 2 FINs on the second connection, 2, and 1.
        CHECK(h.w[0]->nat.st.end_doubted == 13 && h.w[0]->fw6.end_doubted == 0);
    }
    {
        // A connection opened from outside that the inside host never answered: there is nothing
        // of the host to compare with, and nothing of the host to protect. The reset ends it.
        Harness h(1, true);
        h.in(0, mk_tcp(h, LAN, 0x25, A, 6000, R1, 443, TCP_SYN));
        CHECK(h.out.size() == 1);
        if (h.out.size() != 1) return;
        const uint16_t pp = sport(h.out[0].m);
        h.clear();
        h.in(0, mk_tcp(h, WAN, 0x99, R2, 1111, WAN_IP, pp, TCP_SYN, 100));
        CHECK(h.out.size() == 1 && h.sessions() == 2);
        h.in(0, mk_tcp(h, WAN, 0x99, R2, 1111, WAN_IP, pp, TCP_RST, 0x55555555));
        h.advance(11000);
        h.expire_all();
        CHECK(h.sessions() == 1);
    }
    {
        // The same rule in the IPv6 firewall.
        Harness h(1);
        const uint32_t NXT = 900001;
        h.in(0, mk_tcp6(h, LAN, 0x25, A6, 40000, R6a, 443, TCP_SYN, 5000));
        h.in(0, mk_tcp6(h, WAN, 0x99, R6a, 443, A6, 40000, TCP_SYN | TCP_ACK, 900000, 5001));
        h.in(0, mk_tcp6(h, LAN, 0x25, A6, 40000, R6a, 443, TCP_ACK, 5001, NXT));
        CHECK(h.out.size() == 3 && h.sessions6() == 1);
        h.clear();
        h.in(0, mk_tcp6(h, WAN, 0x99, R6a, 443, A6, 40000, TCP_RST, NXT + TCP_END_WINDOW + 1));
        h.in(0, mk_tcp6(h, WAN, 0x99, R6a, 443, A6, 40000, TCP_RST, NXT - 1));
        h.in(0, mk_tcp6(h, WAN, 0x99, R6a, 443, A6, 40000, TCP_FIN | TCP_ACK, NXT + 0x40000000u, 5001));
        CHECK(h.out.size() == 3);
        for (Out& o : h.out) CHECK(dst6(o.m) == A6 && csum6_ok(o.m));
        h.clear();
        h.in(0, mk_tcp6(h, LAN, 0x25, A6, 40000, R6a, 443, TCP_FIN | TCP_ACK, 5001, NXT));
        h.clear();
        h.advance(11000);
        h.expire_all();
        CHECK(h.sessions6() == 1);
        h.in(0, mk_tcp6(h, WAN, 0x99, R6a, 443, A6, 40000, TCP_RST, NXT + 5));
        h.clear();
        h.advance(11000);
        h.expire_all();
        CHECK(h.sessions6() == 0);
        // A SYN alone, then the server's refusal and a made-up one.
        h.in(0, mk_tcp6(h, LAN, 0x25, A6, 40001, R6a, 443, TCP_SYN, 1000));
        h.in(0, mk_tcp6(h, WAN, 0x99, R6a, 443, A6, 40001, TCP_RST | TCP_ACK, 0, 0x12345678));
        h.clear();
        h.advance(11000);
        h.expire_all();
        CHECK(h.sessions6() == 1);
        h.in(0, mk_tcp6(h, WAN, 0x99, R6a, 443, A6, 40001, TCP_RST | TCP_ACK, 0, 1001));
        h.clear();
        h.advance(11000);
        h.expire_all();
        CHECK(h.sessions6() == 0 && h.w[0]->fw6.end_doubted == 4 && h.w[0]->nat.st.end_doubted == 0);
    }
}

// First fragments of datagrams that belong to nothing, as many as one
// likes, do not make a worker forget a datagram it is forwarding.
static void test_frag_flood() {
    auto junk = [](Harness& h, unsigned i, uint16_t port) {  // a first fragment, from a source of its own
        return mk_udp(h, WAN, 0x99, IP4(9, static_cast<uint8_t>(i >> 16), static_cast<uint8_t>(i >> 8), static_cast<uint8_t>(i)), 53,
                      WAN_IP, port, 64, 0x2000);
    };
    {
        Harness h(1);
        const uint16_t LANP = h.sh.cfg.ports[LAN].id;
        h.in(0, mk_udp(h, LAN, 0x25, A, 5000, R1, 53));
        CHECK(h.out.size() == 1);
        if (h.out.size() != 1) return;
        const uint16_t pub = sport(h.out[0].m), dead = pub == 40000 ? 40001 : 40000;
        h.clear();
        const std::vector<uint8_t> d = datagram(R1, 53, WAN_IP, pub, 4000, 900);
        std::vector<rte_mbuf*> f = cut(h, WAN, 0x99, d);
        h.in(0, f[0]);
        CHECK(h.out.size() == 1);
        h.advance(1);  // the datagram is now the oldest of all: the first to go, were it among the others
        const uint64_t nm = h.total().no_mapping;
        for (unsigned i = 0; i < 20000; i++) h.in(0, junk(h, i, dead));  // five times what the table holds
        CHECK(h.out.size() == 1 && h.total().no_mapping == nm + 20000);
        h.in(0, f[1]);
        h.in(0, f[2]);
        const std::vector<uint8_t> r = reassemble(h, LANP, 900);
        CHECK(h.out.size() == 3 && datagram_ok(r) && ddst(r) == A && ddport(r) == 5000 && same_data(r, d));
        CHECK(h.total().frag_wait == 0 && h.total().frag == 0 && h.total().frag_note == 0);
    }
    // Four workers. The NIC gives the fragments of a datagram to one worker, by their addresses
    // alone; the flow belongs to another, which translates. Both remember, and both must keep it.
    auto setup = [](Harness& h, rte_be32_t& remote, unsigned& rxq, unsigned& owner, uint16_t& pub) {
        owner = h.sh.steer.inside(A, RTE_BE16(5000));
        rxq = owner;
        for (uint8_t x = 1; x < 250 && rxq == owner; x++) {
            remote = IP4(8, 8, 4, x);
            const rte_be32_t t[2] = {remote, WAN_IP};
            rxq = h.sh.steer.queue_of(WAN, toeplitz(h.sh.steer.key[WAN], 52, reinterpret_cast<const uint8_t*>(t), 8));
        }
        nic_rx(h, LAN, mk_udp(h, LAN, 0x25, A, 5000, remote, 53));
        pub = h.out.size() == 1 ? sport(h.out[0].m) : 0;
        h.clear();
        return rxq != owner && pub != 0;
    };
    {
        Harness h(4);
        const uint16_t LANP = h.sh.cfg.ports[LAN].id;
        rte_be32_t R = 0;
        unsigned rxq = 0, owner = 0;
        uint16_t pub = 0;
        CHECK(setup(h, R, rxq, owner, pub));
        const uint16_t dead = pub == 40000 ? 40001 : 40000;
        const std::vector<uint8_t> d = datagram(R, 53, WAN_IP, pub, 4000, 901);
        std::vector<rte_mbuf*> f = cut(h, WAN, 0x99, d);
        CHECK(nic_rx_frag(h, WAN, f[0]) == rxq);
        // The owner accepted it and said so to the worker that handed it over.
        CHECK(h.out.size() == 1 && h.total().frag_note == 1 && h.w[owner]->st.frag_note == 1);
        h.advance(1);
        for (unsigned i = 0; i < 80000; i++) nic_rx_frag(h, WAN, junk(h, i, dead));
        CHECK(h.out.size() == 1 && h.total().frag_note == 1);  // what is refused is told to nobody
        CHECK(nic_rx_frag(h, WAN, f[1]) == rxq);
        nic_rx_frag(h, WAN, f[2]);
        const std::vector<uint8_t> r = reassemble(h, LANP, 901);
        CHECK(h.out.size() == 3 && datagram_ok(r) && ddst(r) == A && ddport(r) == 5000 && same_data(r, d));
        CHECK(h.total().frag_wait == 0 && h.total().frag == 0 && mismatches(h) == 0 && h.total().handoff_drop == 0);
    }
    {
        // The worst moment: the worker that received the first fragment has forgotten it before the
        // owner's word comes back, and a later fragment arrives meanwhile. It is held, and the
        // owner's word sends it on. (Four datagrams made to fall where the first one is remembered:
        // with the key of the tests their place can be computed, outside the router it cannot.)
        Harness h(4);
        const uint16_t LANP = h.sh.cfg.ports[LAN].id;
        rte_be32_t R = 0;
        unsigned rxq = 0, owner = 0;
        uint16_t pub = 0;
        CHECK(setup(h, R, rxq, owner, pub));
        const uint16_t dead = pub == 40000 ? 40001 : 40000;
        const std::vector<uint8_t> d = datagram(R, 53, WAN_IP, pub, 4000, 902);
        std::vector<rte_mbuf*> f = cut(h, WAN, 0x99, d);
        auto group = [](rte_be32_t from, uint16_t ident) {
            const FragKey k{from, WAN_IP, rte_cpu_to_be_16(ident), IPPROTO_UDP, 1};
            return keyed_hash(hash_detail::w64(&k), hash_detail::w32(&k.id)) & 1023;
        };
        Worker& rx = *h.w[rxq];
        auto give = [&](rte_mbuf* m) { rx.sync(); rx.burst(&m, 1, h.now); };  // the worker alone: nothing crosses a ring yet
        give(f[0]);
        h.advance(1);
        unsigned fell = 0;
        for (unsigned i = 1; fell < 4 && i < 2000000; i++) {
            const rte_be32_t from = IP4(9, static_cast<uint8_t>(i >> 16), static_cast<uint8_t>(i >> 8), static_cast<uint8_t>(i));
            if (group(from, 0) != group(R, 902)) continue;
            give(junk(h, i, dead));
            fell++;
        }
        CHECK(fell == 4);
        give(f[1]);
        CHECK(h.out.empty() && rx.st.frag_wait == 1);
        h.pump();
        CHECK(h.out.size() == 2 && h.total().frag_note == 1 && h.total().frag == 0);
        nic_rx_frag(h, WAN, f[2]);
        const std::vector<uint8_t> r = reassemble(h, LANP, 902);
        CHECK(h.out.size() == 3 && datagram_ok(r) && ddst(r) == A && same_data(r, d));
        // A new datagram under the same identification, later: the old memory does not send it astray.
        h.clear();
        h.advance(500);
        const std::vector<uint8_t> d2 = datagram(R, 53, WAN_IP, pub, 3000, 902);
        for (rte_mbuf* m : cut(h, WAN, 0x99, d2)) nic_rx_frag(h, WAN, m);
        const std::vector<uint8_t> r2 = reassemble(h, LANP, 902);
        CHECK(h.out.size() == 3 && datagram_ok(r2) && same_data(r2, d2) && h.total().frag_note == 2);
    }
}

// What the router's own DHCP and DHCPv6 clients believe of an answer.
static void pd_fixed(Config& c) {
    must(conf(c, {"--lan-ip", "192.168.10.1/24", "--lan-ip6", "pd", "--max-sessions", "4096", "--wan-ip", "203.0.113.2/24",
                  "--wan-gw", "203.0.113.1", "--wan-ip6", "2001:db8:113::2/64", "--wan-gw6", "fe80::99", "--wan-dhcp6", "on"}),
         "pd_fixed");
}
static void test_dhcp_answers() {
    {
        Harness h(1, false, 1024, 65535, true, dhcp_wan);
        auto offer = [&] { to_worker(h, 0, 0, mk_dhcp(h, 0, OFFER, 1, LEASED, SRV, {}, true), true); };
        for (unsigned i = 0; i < 40; ++i) offer();
        CHECK(h.total().dhcp_stray == 8 && rte_ring_count(h.sh.ctl) == 32);
        h.advance(1000);
        offer();
        CHECK(rte_ring_count(h.sh.ctl) == 33);
        h.step();
    }
    const rte_be32_t OTHER = IP4(100, 64, 0, 2), ELSE = IP4(100, 64, 3, 8);
    {
        Harness h(1, false, 1024, 65535, true, dhcp_wan);
        const Config& c = h.sh.cfg;
        const Dhcp4& d = h.w[0]->dhcp4(0);
        const Opts lease = lease_opts(MASK22, SRV, 3600);
        auto say = [&h](rte_mbuf* m) { to_worker(h, 0, 0, m, true); };
        jump(h, 100);
        auto disc = sent4(h, DISCOVER);
        CHECK(disc.size() == 1);
        if (disc.size() != 1) return;
        h.clear();
        say(mk_dhcp(h, 0, OFFER, disc[0].xid, LEASED, SRV, lease, true));
        h.step();
        auto req = sent4(h, REQUEST);
        CHECK(req.size() == 1 && d.state == Dhcp4::REQUESTING);
        if (req.size() != 1) return;
        h.clear();
        h.events();
        // The address was asked of SRV: an answer that names another server, or none, is not its answer.
        say(mk_dhcp(h, 0, ACK, req[0].xid, LEASED, OTHER, lease, true));
        say(mk_dhcp(h, 0, ACK, req[0].xid, LEASED, 0, lease, true));
        say(mk_dhcp(h, 0, NAK, req[0].xid, 0, OTHER, {}, true));
        say(mk_dhcp(h, 0, NAK, req[0].xid, 0, 0, {}, true));
        h.step();
        CHECK(d.state == Dhcp4::REQUESTING && !c.wan[0].ip && h.total().dhcp_stray == 4 && h.events().empty());
        say(mk_dhcp(h, 0, ACK, req[0].xid, LEASED, SRV, lease, true));
        h.step();
        h.clear();
        jump(h, 1000);
        CHECK(d.state == Dhcp4::BOUND && c.wan[0].ip == LEASED && h.total().dhcp_stray == 4);
        h.sh.neigh.learn(1, SRV, Harness::gw_mac(0), h.now, true);
        h.clear();
        h.events();

        // The renewal is asked of SRV, for the address in use. Nobody else ends the lease, and
        // nobody at all moves it to another address.
        jump(h, 1801000);
        req = sent4(h, REQUEST);
        CHECK(req.size() == 1 && d.state == Dhcp4::RENEWING);
        if (req.size() != 1) return;
        h.clear();
        say(mk_dhcp(h, 0, ACK, req[0].xid, ELSE, SRV, lease, true));
        say(mk_dhcp(h, 0, ACK, req[0].xid, LEASED, OTHER, lease, true));
        say(mk_dhcp(h, 0, NAK, req[0].xid, 0, OTHER, {}, true));
        say(mk_dhcp(h, 0, NAK, req[0].xid, 0, 0, {}, true));
        h.step();
        CHECK(d.state == Dhcp4::RENEWING && c.wan[0].ip == LEASED && h.total().dhcp_stray == 8 && h.events().empty());
        // Past T2 everyone is asked, and anyone may answer: a provider whose servers answer for
        // each other keeps its customer, a little later. Still for that address and no other.
        h.clear();
        jump(h, 1350000);
        req = sent4(h, REQUEST);
        CHECK(!req.empty() && d.state == Dhcp4::REBINDING);
        if (req.empty()) return;
        say(mk_dhcp(h, 0, ACK, req.back().xid, ELSE, OTHER, lease, true));
        h.step();
        CHECK(d.state == Dhcp4::REBINDING && c.wan[0].ip == LEASED && h.total().dhcp_stray == 9);
        say(mk_dhcp(h, 0, ACK, req.back().xid, LEASED, OTHER, lease, true));
        h.step();
        CHECK(d.state == Dhcp4::BOUND && c.wan[0].ip == LEASED && d.server == OTHER && h.total().dhcp_stray == 9);
    }
    {
        // An answer is believed for the identifier of its exchange: two routers alike in everything
        // (MAC address, time of start) do not ask under the same one, nor one router twice.
        Harness a(1, false, 1024, 65535, true, dhcp_wan), b(1, false, 1024, 65535, true, dhcp_wan);
        jump(a, 100);
        jump(b, 100);
        auto da = sent4(a, DISCOVER), db = sent4(b, DISCOVER);
        CHECK(da.size() == 1 && db.size() == 1);
        if (da.size() == 1 && db.size() == 1) CHECK(da[0].xid != db[0].xid && same_mac(da[0].chaddr, db[0].chaddr));
        std::set<uint32_t> ids;
        for (unsigned i = 0; i < 200; i++) ids.insert(a.w[0]->new_xid());
        CHECK(ids.size() == 200);
    }
    {
        // DHCPv6. The uplink has a global address here: a packet to it can come from anywhere.
        Harness h(1, false, 1024, 65535, true, pd_fixed);
        const Dhcp6& d = h.w[0]->dhcp6();
        const Bytes duid = cat({0, 3, 0, 1}, mac_bytes(h.sh.mac[1]));
        const Bytes offer = ia_pd(300, 480, ia_prefix(P56, 56, 600, 1200));
        const Bytes other{0, 3, 0, 1, 2, 0, 0, 0, 0xaa, 0x98};
        const In6 global = IP6("2001:db8:113::2"), far = IP6("2001:db8:66::1");
        run_for(h, 300);
        auto sol = sent6(h, SOLICIT);
        CHECK(sol.size() == 1 && d.state == Dhcp6::SOLICIT);
        if (sol.size() != 1) return;
        h.clear();
        // The client speaks from its link-local address: an answer sent to another one is not an answer to it.
        h.in(0, mk_dhcp6(h, ADVERTISE, sol[0].xid, duid, offer, 0x99, far, SRV_DUID, &global));
        h.step();
        CHECK(d.state == Dhcp6::SOLICIT && h.total().dhcp_stray == 1 && h.out.empty());
        h.in(0, mk_dhcp6(h, ADVERTISE, sol[0].xid, duid, offer));
        h.step();
        auto rq = sent6(h, REQUEST6);
        CHECK(rq.size() == 1 && d.state == Dhcp6::REQUEST);
        if (rq.size() != 1) return;
        h.clear();
        // The prefix was asked of one server, by its name: no other gives it.
        h.in(0, mk_dhcp6(h, REPLY, rq[0].xid, duid, offer, 0x99, GW6, other));
        h.in(0, mk_dhcp6(h, REPLY, rq[0].xid, duid, offer, 0x99, far, SRV_DUID, &global));
        h.step();
        CHECK(d.state == Dhcp6::REQUEST && !d.plen && h.total().dhcp_stray == 3);
        h.in(0, mk_dhcp6(h, REPLY, rq[0].xid, duid, offer));
        h.step();
        CHECK(d.state == Dhcp6::BOUND && d.plen == 56 && d.prefix == P56);
        h.clear();
        h.events();
        // The renewal: another server neither moves the delegation to a prefix of its own nor ends it.
        jump(h, 300500);
        auto rn = sent6(h, RENEW);
        CHECK(rn.size() == 1 && d.state == Dhcp6::RENEW);
        if (rn.size() != 1) return;
        h.clear();
        h.in(0, mk_dhcp6(h, REPLY, rn[0].xid, duid, ia_pd(300, 480, ia_prefix(Q56, 56, 600, 1200)), 0x99, GW6, other));
        h.in(0, mk_dhcp6(h, REPLY, rn[0].xid, duid, ia_pd(0, 0, ia_prefix(P56, 56, 0, 0)), 0x99, GW6, other));
        h.step();
        CHECK(d.state == Dhcp6::RENEW && d.prefix == P56 && d.plen == 56 && h.total().dhcp_stray == 5 && h.events().empty());
        // Past T2 anyone is asked and anyone may answer, on the link.
        h.clear();
        jump(h, 180500);
        auto rb = sent6(h, REBIND);
        CHECK(!rb.empty() && d.state == Dhcp6::REBIND);
        if (rb.empty()) return;
        h.in(0, mk_dhcp6(h, REPLY, rb.back().xid, duid, offer, 0x99, far, other, &global));
        h.step();
        CHECK(d.state == Dhcp6::REBIND && h.total().dhcp_stray == 6);
        h.in(0, mk_dhcp6(h, REPLY, rb.back().xid, duid, offer, 0x99, GW6, other));
        h.step();
        CHECK(d.state == Dhcp6::BOUND && d.prefix == P56 && h.total().dhcp_stray == 6);
    }
    {
        Harness a(1, false, 1024, 65535, true, pd_fixed), b(1, false, 1024, 65535, true, pd_fixed);
        run_for(a, 300);
        run_for(b, 300);
        auto sa = sent6(a, SOLICIT), sb = sent6(b, SOLICIT);
        CHECK(sa.size() == 1 && sb.size() == 1);
        if (sa.size() == 1 && sb.size() == 1) CHECK(sa[0].xid != sb[0].xid);
    }
}

// One LAN host does not take more than its share of a worker's public ports
// and sessions (host-share, in per cent): what it asks beyond is refused
// and counted, and the others go on.
// A station's share of the flows between LAN networks (the share in the IPv6 firewall is in test_fw6_ext).
static void test_lan_share() {
    {   // The same share in the flows between LAN networks.
        Harness h(1, false, 1024, 65535, true, [](Config& c) { routed(c); c.max_sessions = 64; c.host_share = 50; });
        routed_learn(h);
        for (uint16_t i = 0; i < 40; i++) h.in(0, mk_udp(h, LAN, 0x25, A, static_cast<uint16_t>(5000 + i), C, 53));
        h.w[0]->lan_retry(h.now);
        CHECK(h.total().lan_fwd == 32 && h.total().host_limit == 8 && h.w[0]->lan.host_sessions(MAC(0x25)) == 32);
        h.clear();
        h.in(0, from_lan(h, 1, mk_udp(h, LAN, 0x35, C, 53, A, 5000)));  // an answer: C's own half of that flow
        h.w[0]->lan_retry(h.now);
        CHECK(h.total().lan_fwd == 33 && h.total().host_limit == 8);
    }
}

static void test_host_share() {
    const rte_be32_t C = IP4(192, 168, 10, 27);
    CHECK(Config{}.host_share == 50);
    {
        Harness h(1, false, 2000, 2009, true, [](Config& c) { c.host_share = 50; });
        Nat& nat = h.w[0]->nat;
        CHECK(nat.pool_ports(P_UDP) == 10 && nat.hosts_in_use() == 0);
        for (uint16_t p = 0; p < 7; p++) h.in(0, mk_udp(h, LAN, 0x25, A, static_cast<uint16_t>(6000 + p), R1, 53));
        CHECK(h.out.size() == 5 && h.total().host_limit == 2 && h.total().no_port == 0 && h.mappings() == 5);
        CHECK(nat.host_use(A).maps[0][P_UDP] == 5 && nat.host_use(A).sessions == 5 && nat.hosts_in_use() == 1 && nat.free_ports(P_UDP) == 5);
        // Each pool is counted by itself, and a flow more on a mapping it has costs no port.
        h.in(0, mk_tcp(h, LAN, 0x25, A, 6000, R1, 443, TCP_SYN));
        h.in(0, mk_udp(h, LAN, 0x25, A, 6000, R2, 53));
        CHECK(h.out.size() == 7 && h.total().host_limit == 2 && nat.host_use(A).maps[0][P_TCP] == 1);
        // A mapping asked by NAT-PMP or PCP is a port like another.
        uint16_t pub = 0;
        CHECK(nat.pin(P_UDP, A, RTE_BE16(6100), 0, nullptr, h.now + 600000, pub, 0) == PinResult::QUOTA && nat.pins_in_use() == 0);
        h.clear();
        // The other half is there for the others.
        for (uint16_t p = 0; p < 6; p++) h.in(0, mk_udp(h, LAN, 0x26, B, static_cast<uint16_t>(7000 + p), R1, 53));
        CHECK(h.out.size() == 5 && h.total().host_limit == 3 && nat.free_ports(P_UDP) == 0 && nat.hosts_in_use() == 2);
        h.clear();
        // With the pool empty a third host is refused for that reason, and is not counted as holding anything.
        h.in(0, mk_udp(h, LAN, 0x27, C, 8000, R1, 53));
        CHECK(h.out.empty() && h.total().no_port == 1 && h.total().host_limit == 3 && nat.hosts_in_use() == 2 && nat.host_use(C).none());
        // What a host held is its again once it is released.
        h.advance(300000);
        h.expire_all();
        CHECK(h.mappings() == 0 && h.sessions() == 0 && nat.hosts_in_use() == 0 && nat.host_use(A).none() && nat.free_ports(P_UDP) == 10);
        for (uint16_t p = 0; p < 7; p++) h.in(0, mk_udp(h, LAN, 0x25, A, static_cast<uint16_t>(6000 + p), R1, 53));
        CHECK(h.out.size() == 5 && h.total().host_limit == 5);
    }
    {
        // Sessions: 64 in the table, 32 for one host. Those made from outside to its mapping are
        // not its doing and are counted with the outside's (in_limit), not against it.
        Harness h(1, true, 1024, 65535, true, [](Config& c) { c.host_share = 50; c.max_sessions = 64; });
        Nat& nat = h.w[0]->nat;
        for (uint8_t i = 0; i < 40; i++) h.in(0, mk_udp(h, LAN, 0x25, A, 5000, IP4(9, 9, 9, static_cast<uint8_t>(i + 1)), 4000));
        CHECK(h.out.size() == 32 && h.total().host_limit == 8 && h.total().no_session == 0 && h.sessions() == 32 && h.mappings() == 1);
        CHECK(nat.host_use(A).sessions == 32 && nat.host_use(A).maps[0][P_UDP] == 1);
        if (h.out.size() != 32) return;
        const uint16_t pub = sport(h.out[0].m);
        h.clear();
        h.in(0, mk_udp(h, LAN, 0x25, A, 5000, IP4(9, 9, 9, 1), 4000));  // a flow it has
        CHECK(h.out.size() == 1 && h.total().host_limit == 8);
        // Refused from a port it has no mapping for yet: the mapping made for it is not left behind.
        h.in(0, mk_udp(h, LAN, 0x25, A, 5001, R1, 4000));
        CHECK(h.out.size() == 1 && h.total().host_limit == 9 && h.mappings() == 1 && nat.host_use(A).maps[0][P_UDP] == 1);
        h.clear();
        h.in(0, mk_udp(h, WAN, 0x99, R2, 4000, WAN_IP, pub));
        CHECK(h.out.size() == 1 && h.sessions() == 33 && nat.host_use(A).sessions == 32 && nat.sessions_from_outside() == 1);
        h.clear();
        for (uint8_t i = 0; i < 31; i++) h.in(0, mk_udp(h, LAN, 0x26, B, 5000, IP4(9, 9, 9, static_cast<uint8_t>(i + 1)), 4000));
        CHECK(h.out.size() == 31 && h.sessions() == 64 && h.total().host_limit == 9 && h.total().no_session == 0);
        h.clear();
        h.advance(31000);  // flows nobody answered: 30 s
        h.expire_all();
        CHECK(h.sessions() == 0 && nat.hosts_in_use() == 0);
        for (uint8_t i = 0; i < 33; i++) h.in(0, mk_udp(h, LAN, 0x25, A, 5000, IP4(9, 9, 9, static_cast<uint8_t>(i + 1)), 4000));
        CHECK(h.out.size() == 32 && h.total().host_limit == 10);
    }
    {
        // host-share 100: no limit, and nothing is refused for it (one host may have all there is).
        Harness h(1, false, 2000, 2009, true, [](Config& c) { c.host_share = 100; c.max_sessions = 64; });
        for (uint16_t p = 0; p < 11; p++) h.in(0, mk_udp(h, LAN, 0x25, A, static_cast<uint16_t>(6000 + p), R1, 53));
        CHECK(h.out.size() == 10 && h.total().host_limit == 0 && h.total().no_port == 1);
    }
    {
        // Four workers: each counts what the host holds with it, as each has its own table and pools.
        Harness h(4, false, 1024, 65535, true, [](Config& c) { c.host_share = 50; c.max_sessions = 64; });
        unsigned sent = 0;
        for (uint16_t p = 0; p < 400; p++) { nic_rx(h, LAN, mk_udp(h, LAN, 0x25, A, static_cast<uint16_t>(6000 + p), R1, 4000)); sent++; }
        uint64_t held = 0;
        for (auto& x : h.w) {
            CHECK(x->nat.host_use(A).sessions == 32 && x->st.host_limit > 0);
            held += x->nat.host_use(A).sessions;
        }
        CHECK(h.out.size() == held && held == 128 && h.total().host_limit == sent - held && mismatches(h) == 0);
        h.clear();
        nic_rx(h, LAN, mk_udp(h, LAN, 0x26, B, 7000, R1, 4000));
        CHECK(h.out.size() == 1);
    }
    {
        // The setting.
        auto args = [](std::vector<const char*> more, Config& c) {
            std::vector<const char*> a{"t", "--lan-ip", "192.168.10.1/24", "--wan-ip", "203.0.113.2/24", "--wan-gw", "203.0.113.1"};
            a.insert(a.end(), more.begin(), more.end());
            return parse_args(static_cast<int>(a.size()), const_cast<char**>(a.data()), c);
        };
        Config c, d, e, f;
        CHECK(args({}, c) && c.host_share == 50);
        CHECK(args({"--host-share", "30"}, d) && d.host_share == 30);
        CHECK(args({"--host-share", "100"}, e) && e.host_share == 100);
        CHECK(!args({"--host-share", "0"}, f) && !args({"--host-share", "101"}, f) && !args({"--host-share", "half"}, f));
    }
}

// The first slot and a displaced neighbour follow the same refresh and expiry rules.
static void test_neigh_lookup() {
    NeighTable table;
    rte_be32_t seen[NeighTable::SLOTS]{};
    rte_be32_t a = 0, b = 0;
    for (rte_be32_t ip = 1; ip <= NeighTable::SLOTS + 1; ++ip) {
        auto& slot = seen[neigh_hash(ip) % NeighTable::SLOTS];
        if (slot) { a = slot; b = ip; break; }
        slot = ip;
    }
    constexpr uint64_t start = 10000;
    table.learn(LAN, a, MAC(1), start, true);
    table.learn(LAN, b, MAC(2), start, true);
    for (auto ip : {a, b}) {
        rte_ether_addr mac{};
        bool want = true;
        const auto expected = MAC(ip == a ? 1 : 2);
        const auto refresh = start + NeighTable::REFRESH_MS;
        CHECK(table.lookup(LAN, ip, mac, refresh, want) && !want && same_mac(mac, expected));
        CHECK(table.lookup(LAN, ip, mac, refresh + 1, want) && want && same_mac(mac, expected));
        CHECK(table.lookup(LAN, ip, mac, refresh + 2, want) && !want);
        CHECK(!table.lookup(LAN, ip, mac, start + NeighTable::MAX_AGE_MS, want) && want);
    }
}

// The tables hash under a key nobody outside has: which keys fall together
// depends on it, and it is new at every start.
// An address that has a neighbour entry does not change hands on one frame.
static void test_neigh_claim() {
    Harness h(1);
    rte_ether_addr mac;
    bool want;
    auto at = [&](rte_be32_t ip, unsigned link = LAN) {
        return h.sh.neigh.lookup(link, ip, mac, h.now, want) ? mac.addr_bytes[5] : 0;
    };
    auto is_arp = [](const Out& o, uint16_t op, uint8_t to) {
        return etype(o.m) == RTE_ETHER_TYPE_ARP && arph(o.m)->arp_opcode == rte_cpu_to_be_16(op) && same_mac(edst(o.m), MAC(to));
    };
    {
        Harness retry(1);
        retry.sh.cfg.ra = false;
        retry.now++;
        retry.in(0, mk_arp(A, LAN_IP, 0x77));
        retry.clear();
        retry.now += 1000;
        retry.step();
        CHECK(retry.out.size() == 1 && is_arp(retry.out[0], RTE_ARP_OP_REQUEST, 0x77));
        retry.clear();
        retry.now += 1000;
        retry.step();
        CHECK(retry.out.empty());
    }
    // Someone says A is at another hardware address, in a request for the router. The router
    // answers the request, keeps A where it was, and asks the station it knows, alone.
    h.in(0, mk_arp(A, LAN_IP, 0x77));
    CHECK(h.out.size() == 2 && is_arp(h.out[0], RTE_ARP_OP_REQUEST, 0x25) && ld32(&arph(h.out[0].m)->arp_data.arp_tip) == A &&
          is_arp(h.out[1], RTE_ARP_OP_REPLY, 0x77));
    CHECK(at(A) == 0x25 && h.total().neigh_claim == 1);
    h.clear();
    // Said again at once, and again after A answered: no.
    h.in(0, mk_arp(A, LAN_IP, 0x77));
    CHECK(at(A) == 0x25);
    h.advance(1500);  // A confirms its address (the harness does)
    h.in(0, mk_arp(A, LAN_IP, 0x77));
    CHECK(at(A) == 0x25 && h.total().neigh_claim == 3);
    // A second claimant does not profit from the time of the first.
    h.now += 500;
    h.in(0, mk_arp(A, LAN_IP, 0x78));
    h.now += 700;
    h.in(0, mk_arp(A, LAN_IP, 0x78));
    CHECK(at(A) == 0x25);
    h.clear();
    // A is gone and a new station has its address: believed the second time, a second or more after the first.
    h.now += 1000;
    h.in(0, mk_arp(A, LAN_IP, 0x78));
    CHECK(at(A) == 0x78 && h.out.size() == 1 && is_arp(h.out[0], RTE_ARP_OP_REPLY, 0x78));
    h.clear();
    // The same hardware address again is a confirmation, as before.
    const uint64_t n = h.total().neigh_claim;
    h.in(0, mk_arp(A, LAN_IP, 0x78));
    CHECK(at(A) == 0x78 && h.total().neigh_claim == n && h.sh.neigh.confirmed(LAN, A) == h.now);
    h.clear();
    // The gateway, by an answer nobody asked for: kept, and not confirmed by it either.
    const uint64_t was = h.sh.neigh.confirmed(WAN, GW);
    h.now += 5;
    h.in(0, mk_arp_reply(h, GW, 0x77));
    CHECK(at(GW, WAN) == 0x99 && h.sh.neigh.confirmed(WAN, GW) == was);
    CHECK(h.out.size() == 1 && is_arp(h.out[0], RTE_ARP_OP_REQUEST, 0x99) && h.out[0].port == h.sh.cfg.ports[WAN].id);
    h.clear();
    // An address of everyone is the hardware address of nobody.
    const rte_be32_t C = IP4(192, 168, 10, 78);
    rte_mbuf* m = mk_arp(C, LAN_IP, 0x30);
    std::memset(&arph(m)->arp_data.arp_sha, 0xff, 6);
    h.in(0, m);
    CHECK(!h.sh.neigh.lookup(LAN, C, mac, h.now, want));
    h.clear();
    // IPv6: the same rule, for a solicitation and for an advertisement; the holder is asked alone.
    bool want6;
    auto at6 = [&](const In6& ip) { return h.sh.neigh6.lookup(LAN, ip, mac, h.now, want6) ? mac.addr_bytes[5] : 0; };
    const uint64_t c6 = h.total().neigh_claim;
    h.in(0, mk_na(h, LAN, 0x77, B6, LAN6, B6));
    CHECK(at6(B6) == 0x26 && h.total().neigh_claim == c6 + 1);
    CHECK(h.out.size() == 1 && etype(h.out[0].m) == RTE_ETHER_TYPE_IPV6 && same_mac(edst(h.out[0].m), MAC(0x26)) &&
          dst6(h.out[0].m) == B6 && l6h(h.out[0].m)[0] == I6_NS);
    h.clear();
    h.in(0, mk_ns(h, LAN, 0x77, B6, LAN6));
    CHECK(at6(B6) == 0x26 && h.total().neigh_claim == c6 + 2);
    h.clear();
    h.now += 1000;
    h.in(0, mk_na(h, LAN, 0x77, B6, LAN6, B6));
    CHECK(at6(B6) == 0x77);
    h.clear();
}

// The table of the packet path (tagtable.hpp) against a map, with tables so
// small and hashes so alike that second lines and refusals happen.
static void test_tag_table() {
    std::mt19937_64 rng(42);
    unsigned long refused = 0, second = 0, bad = 0;
    for (uint32_t entries : {16u, 64u, 4096u}) {
        TagTable t;
        t.init(entries, SOCKET_ID_ANY);
        std::vector<uint32_t> hash(entries);
        std::vector<uint64_t> key(entries);
        std::vector<bool> in(entries, false);
        for (int step = 0; step < 200000; step++) {
            const uint32_t v = static_cast<uint32_t>(rng() % entries);
            if (!in[v]) {
                key[v] = rng();
                hash[v] = static_cast<uint32_t>(key[v] * 0x9E3779B97F4A7C15ull >> 32);
                if (entries <= 64 && (rng() & 1)) hash[v] &= 0xffff0003;  // few lines, so that they fill
                if (t.add(hash[v], v)) in[v] = true;
                else refused++;
            } else if (rng() % 3 == 0) {
                t.del(hash[v], v);
                in[v] = false;
                uint32_t got;
                if (t.find(hash[v], got, [&](uint32_t x) { return x == v; })) bad++;
            }
            // What is in is found, itself; what is not is not; and a guess never fails for what is in.
            const uint32_t q = static_cast<uint32_t>(rng() % entries);
            uint32_t got = ~0u, g;
            const bool f = t.find(hash[q], got, [&](uint32_t x) { return in[x] && key[x] == key[q]; });
            if (in[q] ? !f || got != q : f && got != q) bad++;
            if (in[q] && !t.guess(hash[q], g)) bad++;
            if (in[q] && g != q) second++;
        }
        for (uint32_t v = 0; v < entries; v++)
            if (in[v]) t.del(hash[v], v);
        for (uint32_t v = 0; v < entries; v++) {
            uint32_t g;
            if (t.guess(hash[v], g)) bad++;  // empty again: no line holds anything
        }
    }
    CHECK(bad == 0);
    CHECK(refused > 0 && second > 0);  // the test did reach both
}

static void test_keyed_hash() {
    const HashKey of_tests = g_hash_key;
    const HashKey k1 = HashKey::fresh(), k2 = HashKey::fresh();
    CHECK(std::memcmp(&k1, &k2, sizeof k1) != 0 && std::memcmp(&k1, &of_tests, sizeof k1) != 0);
    // Keys that fall together under one key (the same 10 low bits, a group of a table) do not under another.
    auto low = [](uint32_t h) { return h & 1023; };
    for (unsigned form = 0; form < 5; form++) {
        auto hash = [form](uint64_t i) {
            if (form == 3) return neigh_hash(static_cast<rte_be32_t>(i));
            if (form == 4) {
                In6 addr{};
                std::memcpy(addr.b, &i, sizeof i);
                return neigh_hash(addr);
            }
            if (form == 0) return keyed_hash(i, 4);
            uint8_t b[40] = {};
            std::memcpy(b + (form == 1 ? 4 : 30), &i, 8);
            return form == 1 ? keyed_hash_12(b, 12, 0) : keyed_hash_40(b, 40, 0);
        };
        g_hash_key = k1;
        std::vector<uint64_t> together;
        const uint32_t want = low(hash(0));
        for (uint64_t i = 1; together.size() < 64 && i < 1000000; i++)
            if (low(hash(i)) == want) together.push_back(i);
        CHECK(together.size() == 64);
        g_hash_key = k2;
        std::set<uint32_t> groups;
        for (uint64_t i : together) groups.insert(low(hash(i)));
        CHECK(groups.size() > 56);  // 64 keys over 1024 groups: about 62
        // And under any one key the keys spread: 16384 of them over 1024 groups, none with three times its share.
        std::vector<unsigned> load(1024, 0);
        for (uint64_t i = 0; i < 16384; i++) load[low(hash(i * 0x10001))]++;
        CHECK(*std::max_element(load.begin(), load.end()) < 48 && *std::min_element(load.begin(), load.end()) > 0);
    }
    // Every byte of a key counts.
    g_hash_key = k1;
    uint8_t key[40];
    for (unsigned i = 0; i < 40; i++) key[i] = static_cast<uint8_t>(i * 29 + 3);
    const uint32_t h4 = keyed_hash_4(key, 4, 0), h8 = keyed_hash_8(key, 8, 0), h12 = keyed_hash_12(key, 12, 0),
                   h40 = keyed_hash_40(key, 40, 0);
    for (unsigned i = 0; i < 40; i++) {
        key[i] ^= 0x40;
        if (i < 4) CHECK(keyed_hash_4(key, 4, 0) != h4);
        if (i < 8) CHECK(keyed_hash_8(key, 8, 0) != h8);
        if (i < 12) CHECK(keyed_hash_12(key, 12, 0) != h12);
        CHECK(keyed_hash_40(key, 40, 0) != h40);
        key[i] ^= 0x40;
    }
    g_hash_key = of_tests;
    // A router works the same under any key: the same flows, there and back.
    for (int round = 0; round < 2; round++) {
        g_hash_key = round ? k2 : k1;
        {
            Harness h(4);
            unsigned back = 0;
            for (uint16_t p = 0; p < 500; p++) {
                nic_rx(h, LAN, mk_udp(h, LAN, 0x25, A, static_cast<uint16_t>(6000 + p), R1, 53));
                if (h.out.size() != 1) break;
                const uint16_t pub = sport(h.out[0].m);
                h.clear();
                nic_rx(h, WAN, mk_udp(h, WAN, 0x99, R1, 53, WAN_IP, pub));
                back += h.out.size() == 1 && dst(h.out[0].m) == A && dport(h.out[0].m) == 6000 + p;
                h.clear();
                nic_rx6(h, LAN, mk_udp6(h, LAN, 0x25, A6, static_cast<uint16_t>(6000 + p), R6a, 53));
                nic_rx6(h, WAN, mk_udp6(h, WAN, 0x99, R6a, 53, A6, static_cast<uint16_t>(6000 + p)));
                back += h.out.size() == 2;
                h.clear();
            }
            CHECK(back == 1000 && h.sessions() == 500 && h.sessions6() == 500 && mismatches(h) == 0 && h.total().handoff == 0);
        }
        g_hash_key = of_tests;
    }
}

// A DHCP option whose value is a credential (the authentication option: 90,
// and 11 in DHCPv6) can come from a file, and is not left where `ps` shows it.
static void test_secret_options() {
    const Bytes value{1, 2, 'f', 't', 'i', '/', 'a', 'b', 'c'};
    auto args = [](std::vector<std::string>& own, Config& c) {
        std::vector<char*> a;
        for (std::string& x : own) a.push_back(x.data());
        return parse_args(static_cast<int>(a.size()), a.data(), c);
    };
    auto file_with = [](const char* text) {
        char path[] = "/tmp/nr-opt-XXXXXX";
        const int fd = mkstemp(path);
        CHECK(fd >= 0 && write(fd, text, std::strlen(text)) == static_cast<ssize_t>(std::strlen(text)));
        close(fd);
        return std::string(path);
    };
    const std::string path = file_with("hex:01:02,str:fti/abc  \n# what follows the first line is not read\n");
    const std::vector<std::string> base{"t", "--lan-ip", "192.168.10.1/24", "--wan-ip", "dhcp", "--wan-dhcp6", "on", "--lan-ip6", "pd"};
    {
        // From a file, alone or among other pieces; in the keys of an uplink as well.
        std::vector<std::string> own = base;
        for (const char* x : {"--wan-dhcp-option", "", "--wan-dhcp6-option", "", "--wan-dhcp-option", "60=str:sagem"}) own.push_back(x);
        own[10] = "90=file:" + path;
        own[12] = "11=str:x,file:" + path + ",hex:ff";
        Config c;
        CHECK(args(own, c));
        CHECK(c.wan[0].dhcp_opts.size() == 2 && c.wan[0].dhcp_opts[0].code == 90 && c.wan[0].dhcp_opts[0].data == value);
        CHECK(c.wan[0].dhcp6_opts.size() == 1 && c.wan[0].dhcp6_opts[0].data == cat(cat({'x'}, value), {0xff}));
        hide_secret_args();
        CHECK(own[10] == "90=file:" + path && own[12] == "11=str:x,file:" + path + ",hex:xx" && own[14] == "60=str:sagem");
        std::vector<std::string> up{"t", "--lan-ip", "192.168.10.1/24", "--uplink", "fibre port=1 ip=dhcp opt=90=file:" + path};
        Config u;
        CHECK(args(up, u) && u.wan[0].dhcp_opts.size() == 1 && u.wan[0].dhcp_opts[0].data == value);
    }
    {
        // A text piece may hold blanks: the whole value is written over, not its first word.
        std::vector<std::string> own = base;
        for (const char* x : {"--wan-dhcp-option", "90=str:made up words,hex:aabbccdd"}) own.push_back(x);
        Config c;
        CHECK(args(own, c) && c.wan[0].dhcp_opts.size() == 1 && c.wan[0].dhcp_opts[0].data.size() == 13 + 4);
        hide_secret_args();
        CHECK(own[10] == "90=str:xxxxxxxxxxxxx,hex:xxxxxxxx");
    }
    {
        // Given as arguments all the same: written over once read, the other options left as they are.
        std::vector<std::string> own = base;
        for (const char* x : {"--wan-dhcp-option", "90=hex:01:02,str:fti/abc", "--wan-dhcp6-option", "11=hex:0102,str:fti/abc",
                              "--wan-dhcp-option", "60=str:sagem", "--wan-dhcp6-option", "16=hex:0000040e,str:sagem"})
            own.push_back(x);
        Config c;
        CHECK(args(own, c) && c.wan[0].dhcp_opts.size() == 2 && c.wan[0].dhcp_opts[0].data == value &&
              c.wan[0].dhcp6_opts[0].data == value);
        CHECK(own[10] == "90=hex:01:02,str:fti/abc");  // parse_args alone changes nothing: the tests give it constants
        hide_secret_args();
        CHECK(own[10] == "90=hex:xxxxx,str:xxxxxxx" && own[12] == "11=hex:xxxx,str:xxxxxxx" && own[14] == "60=str:sagem" &&
              own[16] == "16=hex:0000040e,str:sagem");
        CHECK(c.wan[0].dhcp_opts[0].data == value);
        hide_secret_args();  // once: nothing is kept of the arguments after it
        std::vector<std::string> up{"t", "--lan-ip", "192.168.10.1/24", "--lan-ip6", "pd", "--uplink",
                                    "fibre port=1 ip=dhcp dhcp6=on opt=90=str:fti/abc opt=60=str:sagem opt6=11=hex:0102 weight=2"};
        Config u;
        CHECK(args(up, u) && u.wan[0].dhcp_opts.size() == 2 && u.wan[0].dhcp6_opts.size() == 1);
        hide_secret_args();
        CHECK(up[6] == "fibre port=1 ip=dhcp dhcp6=on opt=90=str:xxxxxxx opt=60=str:sagem opt6=11=hex:xxxx weight=2");
    }
    {
        // Refused: no file, an empty one, one that is not a value, one that names a file. A value that
        // is wrong is not shown when it is a credential: what the router prints is kept in a journal.
        const std::string empty = file_with("\n"), bad = file_with("fti/abc\n"), nested = file_with(("file:" + path + "\n").c_str());
        for (const std::string& v : {std::string("90=file:/nonexistent/nr-opt"), "90=file:" + empty, "90=file:" + bad, "90=file:" + nested,
                                     std::string("90=hex:010,str:fti/abc")}) {
            std::vector<std::string> own = base;
            own.push_back("--wan-dhcp-option");
            own.push_back(v);
            Config c;
            std::fflush(stderr);
            const int keep = dup(2);
            const std::string log = file_with("");
            const int to = open(log.c_str(), O_WRONLY | O_TRUNC);
            dup2(to, 2);
            const bool ok = args(own, c);
            std::fflush(stderr);
            dup2(keep, 2);
            close(keep);
            close(to);
            std::ifstream in(log);
            const std::string said((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
            CHECK(!ok && said.find("invalid --wan-dhcp-option: 90=") == 0 && said.find("fti/abc") == std::string::npos);
            unlink(log.c_str());
        }
        std::vector<std::string> up{"t", "--lan-ip", "192.168.10.1/24", "--uplink", "fibre port=1 ip=dhcp opt=90=hex:010,str:fti/abc"};
        Config u;
        std::fflush(stderr);
        const int keep = dup(2);
        const std::string log = file_with("");
        const int to = open(log.c_str(), O_WRONLY | O_TRUNC);
        dup2(to, 2);
        const bool ok = args(up, u);
        std::fflush(stderr);
        dup2(keep, 2);
        close(keep);
        close(to);
        std::ifstream in(log);
        const std::string said((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
        CHECK(!ok && said.find("opt=90=hex:xxx,str:xxxxxxx") != std::string::npos && said.find("fti/abc") == std::string::npos);
        for (const std::string& f : {log, empty, bad, nested}) unlink(f.c_str());
    }
    unlink(path.c_str());
}

// Regression cases for interactions between features. Each uses the
// existing harness and manual clock. No live ports are involved.
static void test_failover_port_share() {
    Harness h(1, false, 1024, 65535, true, [](Config& c) {
        must(conf(c, dual_args({"--workers", "1", "--nat-ports", "2000-2009", "--host-share", "50"})), "small pools");
    });
    const auto host = host_on(h, 0);
    auto send = [&](uint16_t port) { h.in(0, mk_udp(h, LAN, last(host), host, port, R1, 443)); };
    for (uint16_t port = 5000; port < 5005; ++port) send(port);
    CHECK(h.out.size() == 5 && on_uplink(h, 0) == 5);
    h.clear();
    h.sh.up_mask.store(2);
    CHECK(h.w[0]->nat.free_ports(P_UDP, 1) == 10);
    send(6000);  // new endpoint
    send(5000);  // existing endpoint migrating from the failed uplink
    CHECK(h.out.size() == 2 && on_uplink(h, 1) == 2 && h.total().host_limit == 0);
}

static void test_on_link_probe() {
    Harness h(1, false, 1024, 65535, true, [](Config& c) {
        must(conf(c, dual_args({"--workers", "1", "--uplink", "fibre probe=203.0.113.8"})), "local probe");
    });
    const auto& up = h.sh.cfg.wan[0];
    h.step();
    bool asked = false;
    for (auto& o : h.out)
        if (o.port == up.dev && etype(o.m) == RTE_ETHER_TYPE_ARP &&
            ld32(&arph(o.m)->arp_data.arp_tip) == up.probe) asked = true;
    CHECK(asked);
    h.clear();
    auto* reply = mk_arp(up.probe, up.ip, 0x88);
    arph(reply)->arp_opcode = RTE_BE16(RTE_ARP_OP_REPLY);
    arph(reply)->arp_data.arp_tha = h.sh.mac[up.port];
    h.in(0, by(h, 0, reply));
    h.now += 1000;
    h.step();
    bool echo = false;
    for (auto& o : h.out)
        if (o.port == up.dev && etype(o.m) == RTE_ETHER_TYPE_IPV4 && dst(o.m) == up.probe &&
            same_mac(edst(o.m), MAC(0x88)) && csums_ok(o.m)) echo = true;
    CHECK(echo && h.total().probe_tx == 1);
}

static void test_mapping_before_dhcp() {
    Harness h(1, false, 1024, 65535, true, [](Config& c) {
        dhcp_wan(c);
        portmap_lan(c);
    });
    CHECK(!h.sh.cfg.wan[0].nat_ip);
    auto ask = [&](const Bytes& q) {
        h.in(0, mk_pm(h, 0x25, A, 4000, q));
        return pm_answer(h, A, 4000, 0x25);
    };
    const auto r = ask(pcp_map(A, 5, IPPROTO_UDP, 6881, 0, 3600));
    CHECK(r.size() >= 24 && r[3] == 8);
    const auto pmp = ask(pmp_map(1, 6881, 0, 3600));
    CHECK(pmp.size() == 16 && r16(pmp, 2) == 3 && !r16(pmp, 10) && !r32(pmp, 12));
    const auto address = ask({0, 0});
    CHECK(address.size() == 12 && r16(address, 2) == 3);
    CHECK(pins(h) == 0 && h.mappings() == 0);
    h.step();
    for (const auto& o : h.out) CHECK(o.port != h.sh.cfg.ports[LAN].id);
}

static void test_pmp_failback_address() {
    Harness h(1, false, 1024, 65535, true, [](Config& c) {
        must(conf(c, dual_args({"--portmap", "on", "--workers", "1", "--failback", "keep"})), "pmp failback");
    });
    const auto host = host_on(h, 0);
    auto ask = [&](const Bytes& q) {
        h.in(0, mk_pm(h, last(host), host, 4000, q));
        return pm_answer(h, host, 4000, last(host));
    };
    h.sh.up_mask.store(2);
    const auto initial = ask(pmp_map(1, 6881, 6881, 3600));
    CHECK(initial.size() == 16 && r16(initial, 2) == 0 && on_uplink(h, 1) == 1);
    h.sh.up_mask.store(3);
    const auto renewed = ask(pmp_map(1, 6881, 6881, 3600));
    const auto address = ask({0, 0});
    const auto ref = h.w[0]->nat.find_out(P_UDP, host, RTE_BE16(6881));
    CHECK(renewed.size() == 16 && r16(renewed, 2) == 0 && ref && ref_port(ref) == r16(renewed, 10));
    CHECK(address.size() == 12 && r16(address, 2) == 0 && ld32(address.data() + 8) == h.sh.cfg.wan[ref_up(ref)].nat_ip);

    // A move must check the old PCP nonce before retiring the pin.
    auto pcp = ask(pcp_map(host, 5, IPPROTO_TCP, 6882, 0, 3600));
    CHECK(pcp.size() == 60 && !pcp[3]);
    const auto before = h.w[0]->nat.find_out(P_TCP, host, RTE_BE16(6882));
    h.sh.up_mask.store(2);
    const auto refused = ask(pmp_map(2, 6882, 0, 3600));
    CHECK(refused.size() == 16 && r16(refused, 2) == 2);
    pcp = ask(pcp_map(host, 6, IPPROTO_TCP, 6882, 0, 3600));
    CHECK(pcp.size() >= 24 && pcp[3] == 2 && before && before == h.w[0]->nat.find_out(P_TCP, host, RTE_BE16(6882)));
    pcp = ask(pcp_map(host, 5, IPPROTO_TCP, 6882, 0, 3600));
    CHECK(pcp.size() == 60 && !pcp[3] && ld32(pcp.data() + 56) == h.sh.cfg.wan[1].nat_ip && pins(h) == 2);
}

static void test_forward_over_pin() {
    Harness h(1, false, 1024, 65535, true, portmap_lan);
    h.in(0, mk_pm(h, 0x25, A, 4000, pmp_map(1, 6881, 8000, 3600)));
    const auto r = pm_answer(h, A, 4000, 0x25);
    CHECK(r.size() == 16 && r16(r, 10) == 8000);
    h.in(0, mk_udp(h, WAN, 0x99, R1, 5010, WAN_IP, 8000));
    CHECK(h.out.size() == 1 && h.sessions() == 1);
    h.clear();
    CHECK(h.ctl("forward add udp:9000:192.168.10.25:6881") == "ok\n");
    h.review();
    CHECK(pins(h) == 0 && !h.mappings() && !h.sessions());
    h.in(0, mk_udp(h, WAN, 0x99, R1, 5010, WAN_IP, 8000));
    CHECK(h.out.empty());
    h.in(0, mk_udp(h, WAN, 0x99, R1, 5010, WAN_IP, 9000));
    CHECK(h.out.size() == 1 && dst(h.out[0].m) == A && dport(h.out[0].m) == 6881);
    h.clear();
    h.in(0, mk_udp(h, LAN, 0x25, A, 6881, R1, 5010));
    CHECK(h.out.size() == 1 && sport(h.out[0].m) == 9000);

    // A DMZ change takes every remaining dynamic endpoint of this host.
    h.clear();
    h.in(0, mk_udp(h, LAN, 0x25, A, 7000, R1, 5010));
    h.in(0, mk_udp(h, LAN, 0x26, B, 7000, R1, 5010));
    CHECK(h.sessions() == 2 && h.mappings() == 2);
    CHECK(h.ctl("dmz 192.168.10.25") == "ok\n");
    h.review();
    CHECK(h.sessions() == 1 && h.mappings() == 1 && h.w[0]->nat.find_out(P_UDP, B, RTE_BE16(7000)));
}

static void test_shaped_fragments() {
    Harness h(1);
    h.sh.cfg.wan[0].shape_bps[WAN] = 90000000;
    h.sh.cfg.lan_mtu = 9000;
    auto* ring = rte_ring_create("t_shaped_frags", 64, SOCKET_ID_ANY, RING_F_SP_ENQ | RING_F_SC_DEQ);
    CHECK(ring != nullptr);
    if (!ring) return;
    h.sh.shape[0][WAN] = ring;
    h.in(0, mk_big(h, 0x25, A, 5000, R1, 443, 9000, false));
    std::set<uint32_t> hashes;
    unsigned fragments = 0;
    void* ptr;
    while (rte_ring_sc_dequeue(ring, &ptr) == 0) {
        auto* m = static_cast<rte_mbuf*>(ptr);
        hashes.insert(m->hash.usr);
        ++fragments;
        rte_pktmbuf_free(m);
    }
    h.sh.shape[0][WAN] = nullptr;
    rte_ring_free(ring);
    CHECK(fragments == 7 && hashes.size() == 1);
}

static void test_short_pd_renewals() {
    Harness h(1, false, 1024, 65535, true, pd_static);
    const Bytes duid = cat({0, 2, 0, 0, 0x0d, 0xe9}, {'b', 'o', 'x'});
    const Bytes offer = ia_pd(30, 48, ia_prefix(P56, 56, 60, 120));
    jump(h, 100);
    auto sol = sent6(h, SOLICIT);
    CHECK(sol.size() == 1);
    if (sol.size() != 1) return;
    h.clear();
    h.in(0, mk_dhcp6(h, ADVERTISE, sol[0].xid, duid, offer));
    h.step();
    auto req = sent6(h, REQUEST6);
    CHECK(req.size() == 1);
    if (req.size() != 1) return;
    h.clear();
    h.in(0, mk_dhcp6(h, REPLY, req[0].xid, duid, offer));
    h.step();

    // Renew every 30 s. The last lifetime advertised to an idle LAN
    // host must not run out while the delegation is continuously valid.
    unsigned advertised_until = 0, preferred_until = 0;
    bool continuous = true;
    for (unsigned second = 0; second <= 180; ++second) {
        if (second) run_for(h, 1000);
        const auto rn = sent6(h, RENEW);
        if (!rn.empty()) {
            h.in(0, mk_dhcp6(h, REPLY, rn[0].xid, duid, offer));
            h.step();
            CHECK(h.w[0]->dhcp6().state == Dhcp6::BOUND);
        }
        for (const auto& ra : sent_ra(h))
            if (ra.tci < 0 && !ra.prefixes.empty()) {
                advertised_until = second + g32(ra.prefixes[0] + 4);
                preferred_until = second + g32(ra.prefixes[0] + 8);
            }
        if (advertised_until <= second || preferred_until <= second) continuous = false;
        h.clear();
    }
    CHECK(h.w[0]->dhcp6().valid_end > h.now && continuous);
}

static void test_published_stats() {
    Harness h(1);
    Worker& w = *h.w[0];
    Shaper shaper(50000000, 24);
    std::atomic<bool> done{false};
    constexpr unsigned count = 10000;
    std::thread owner([&] {
        for (unsigned i = 1; i <= count; i++) {
            w.st.rx = i;
            w.st.sleep_ns = 10ull * i;
            w.publish_stats(i == count);
            shaper.sent_pkts = i;
            shaper.q.drops_overflow = 2ull * i;
            shaper.publish_stats(i == count);
        }
        done.store(true);
    });
    bool consistent = true;
    do {
        const auto worker = w.stats.read();
        const auto shape = shaper.stats.read();
        consistent &= worker.st.sleep_ns == 10 * worker.st.rx && shape.drops_overflow == 2 * shape.sent_pkts;
    } while (!done.load());
    owner.join();
    CHECK(consistent && w.stats.read().st.rx == count && shaper.stats.read().sent_pkts == count);
}

static void test_incomplete_control_line() {
    Harness h(1);
    char dir[] = "/tmp/nr-ctl-line-XXXXXX";
    if (!mkdtemp(dir)) { CHECK(false); return; }
    const std::string path = std::string(dir) + "/control";
    ControlHooks hooks;
    hooks.apply = [&h](RuleSet& next) { return h.take(next); };
    Control control;
    std::string err;
    if (!control.open(path, err)) {
        CHECK(false);
        rmdir(dir);
        return;
    }
    sockaddr_un a{};
    a.sun_family = AF_UNIX;
    std::memcpy(a.sun_path, path.c_str(), path.size());
    auto incomplete = [&](const std::string& part, bool eof) {
        const int fd = socket(AF_UNIX, SOCK_STREAM, 0);
        CHECK(fd >= 0 && connect(fd, reinterpret_cast<sockaddr*>(&a), sizeof a) == 0);
        CHECK(send(fd, part.data(), part.size(), MSG_NOSIGNAL) == static_cast<ssize_t>(part.size()));
        if (eof) shutdown(fd, SHUT_WR);
        control.serve(h.sh, hooks, 20);
        CHECK(h.sh.cfg.fw.empty() && h.sh.rules_gen == 0);
        char response[128];
        CHECK(read(fd, response, sizeof response) >= 6 && !std::memcmp(response, "error:", 6));
        close(fd);
    };
    const std::string part = "fw add out deny tcp";
    incomplete(part, false);  // still waiting for " to any port 25" and the newline
    incomplete(part, true);
    incomplete(part + std::string(4096 - part.size(), ' ') + "\n", true);
    control.close();
    rmdir(dir);
}

// ---- the same LAN subnet on two ports ------------------------------------------

// One subnet on two ports of one link: 192.168.10.1 on port 0 (network 0) and
// 192.168.10.2 on port 2 (network 1). The uplink is on port 1.
static const rte_be32_t LAN_IP2 = IP4(192, 168, 10, 2);
static std::vector<const char*> twin_args(std::initializer_list<const char*> more = {}) {
    std::vector<const char*> a{"--lan-ip", "192.168.10.1/24", "--lan-net", "untagged=192.168.10.2/24 port=2",
                               "--wan-ip", "203.0.113.2/24", "--wan-gw", "203.0.113.1", "--max-sessions", "4096"};
    a.insert(a.end(), more);
    return a;
}
static void twin(Config& c) { must(conf(c, twin_args()), "twin"); }
// A frame that every port of the link hears (a broadcast), as LAN network i receives it.
static rte_mbuf* heard_on(Harness& h, unsigned i, rte_mbuf* m) {
    m->port = h.sh.cfg.lan[i].dev;
    return m;
}
// Did this sent frame leave by LAN network i: on its port, from the router's MAC address there?
static bool left_on(Harness& h, const Out& o, unsigned i) {
    const Net& n = h.sh.cfg.lan[i];
    return o.port == n.dev && same_mac(esrc(o.m), h.sh.mac[n.port]);
}
// The host asks for the router's address on network i, to everyone: both ports hear it.
static void asks_for(Harness& h, unsigned i, rte_be32_t host, uint8_t mac) {
    const rte_be32_t target = h.sh.cfg.lan[i].ip;
    for (unsigned n = 0; n < h.sh.cfg.nlan; n++) h.in(0, heard_on(h, n, mk_arp(host, target, mac)));
}

static void test_twin_lans() {
    {   // The settings: what makes two networks one subnet on two ports, and what does not.
        Config c;
        CHECK(conf(c, twin_args()) && c.twins && c.nlan == 2 && c.nports == 3 && c.lan[1].dev == 2 && c.lan[1].port == 2 &&
              c.lan_seg(0) == 0 && c.lan_seg(1) == 0 && c.lan_segs() == 1 && c.lan_of(A) == 0 && c.lan_ip(LAN_IP2));
        Config d;
        CHECK(conf(d, {"--lan-ip", "192.168.10.1/24", "--lan-net", "untagged=192.168.20.1/24 port=2", "--wan-ip", "203.0.113.2/24",
                       "--wan-gw", "203.0.113.1"}) && !d.twins && d.lan_seg(1) == 1 && d.lan_segs() == 2);
        auto with = [](const char* net, std::initializer_list<const char*> more = {}) {
            std::vector<const char*> a{"--lan-ip", "192.168.10.1/24", "--lan-net", net, "--wan-ip", "203.0.113.2/24",
                                       "--wan-gw", "203.0.113.1"};
            a.insert(a.end(), more);
            return a;
        };
        CHECK(!conf(d, with("untagged=192.168.10.1/24 port=2")));    // the same address on both ports
        CHECK(!conf(d, with("untagged=192.168.10.2/25 port=2")));    // a part of the subnet
        CHECK(!conf(d, with("untagged=192.168.10.130/25 port=2")));
        CHECK(!conf(d, with("untagged=192.168.10.2/23 port=2")));    // more than the subnet
        CHECK(!conf(d, with("20=192.168.10.2/24")));                 // on the same port, in a VLAN
        // No IPv6 prefix of its own: accepted on another subnet, refused on the same one.
        const std::initializer_list<const char*> v6 = {"--lan-ip6", "fd00:10::1/64", "--wan-ip6", "2001:db8:113::2/64", "--wan-gw6", "fe80::99"};
        CHECK(conf(d, with("untagged=192.168.20.1/24,fd00:11::1/64 port=2", v6)) && d.v6 && !d.twins);
        CHECK(!conf(d, with("untagged=192.168.10.2/24,fd00:11::1/64 port=2", v6)));
        CHECK(conf(d, with("untagged=192.168.10.2/24 port=2", v6)) && d.v6 && d.twins);
        // A forward names a host, never an address of the router, whichever port has it.
        CHECK(conf(d, twin_args({"--forward", "tcp:8080:192.168.10.25:80"})));
        CHECK(!conf(d, twin_args({"--forward", "tcp:8080:192.168.10.2:80"})));
        // Three ports, and another subnet beside them: two subnets in all.
        CHECK(conf(d, twin_args({"--lan-net", "untagged=192.168.10.3/24 port=3", "--lan-net", "20=192.168.20.1/24"})) && d.twins &&
              d.nlan == 4 && d.lan_seg(2) == 0 && d.lan_seg(3) == 3 && d.lan_segs() == 2);
    }
    {   // Each port answers for its own address, with its own MAC address, and for nothing else.
        Harness h(4, false, 1024, 65535, true, twin);
        const rte_be32_t C = IP4(192, 168, 10, 77);
        h.in(0, heard_on(h, 0, mk_arp(C, LAN_IP, 0x77)));
        CHECK(h.out.size() == 1 && h.out[0].port == 0 && same_mac(arph(h.out[0].m)->arp_data.arp_sha, MAC(1)) &&
              ld32(&arph(h.out[0].m)->arp_data.arp_sip) == LAN_IP);
        h.clear();
        h.in(0, heard_on(h, 1, mk_arp(C, LAN_IP, 0x77)));  // the same request, as the other port hears it
        CHECK(h.out.empty());
        h.in(0, heard_on(h, 0, mk_arp(C, LAN_IP2, 0x77)));
        CHECK(h.out.empty());
        h.in(0, heard_on(h, 1, mk_arp(C, LAN_IP2, 0x77)));
        CHECK(h.out.size() == 1 && h.out[0].port == 2 && same_mac(arph(h.out[0].m)->arp_data.arp_sha, MAC(3)) &&
              same_mac(esrc(h.out[0].m), MAC(3)) && ld32(&arph(h.out[0].m)->arp_data.arp_sip) == LAN_IP2);
        h.clear();
        // The host is known where it last asked for the router.
        CHECK(h.sh.neigh.net_of(LAN, C) == 1);
        asks_for(h, 0, C, 0x77);
        CHECK(h.sh.neigh.net_of(LAN, C) == 0 && h.sh.neigh.net_of(LAN, IP4(192, 168, 10, 78)) == NO_NET);
        h.clear();
        // What it asks about another host says nothing of the port it uses: every port hears that.
        h.in(0, heard_on(h, 1, mk_arp(C, B, 0x77)));
        CHECK(h.out.empty() && h.sh.neigh.net_of(LAN, C) == 0);
        // A port hears what the other port asks. The router's addresses are no neighbours.
        h.in(0, heard_on(h, 1, mk_arp(LAN_IP, C, 1)));
        h.in(0, heard_on(h, 0, mk_arp(LAN_IP2, C, 3)));
        h.in(0, heard_on(h, 0, mk_arp(LAN_IP2, LAN_IP, 3)));  // (never sent: answered like any request, and still not learnt)
        CHECK(h.out.size() == 1);
        h.clear();
        CHECK(h.out.empty() && h.sh.neigh.confirmed(LAN, LAN_IP) == 0 && h.sh.neigh.confirmed(LAN, LAN_IP2) == 0);
        // A ping to each address is answered from it, by its port.
        h.in(0, on_net(h, 1, mk_echo(h, LAN, 0x25, A, LAN_IP2, 8, 7)));
        CHECK(h.out.size() == 1 && left_on(h, h.out[0], 1) && src(h.out[0].m) == LAN_IP2 && dst(h.out[0].m) == A);
        h.clear();
        h.in(0, on_net(h, 0, mk_echo(h, LAN, 0x25, A, LAN_IP, 8, 7)));
        CHECK(h.out.size() == 1 && left_on(h, h.out[0], 0) && src(h.out[0].m) == LAN_IP);
    }
    {   // Out by a port, back by the same port: per flow, and the flow may change ports.
        Harness h(4, false, 1024, 65535, true, twin);
        uint16_t pub[2] = {0, 0};
        unsigned q[2];
        const rte_be32_t remote[2] = {R1, R2};
        for (unsigned n = 0; n < 2; n++) {  // one host, two flows: to R1 by the first gateway, to R2 by the second
            q[n] = nic_on_net(h, n, mk_udp(h, LAN, 0x25, A, 5000, remote[n], 53));
            CHECK(h.out.size() == 1);
            if (h.out.size() != 1) return;
            CHECK(h.out[0].port == 1 && src(h.out[0].m) == WAN_IP && dst(h.out[0].m) == remote[n] && csums_ok(h.out[0].m));
            pub[n] = sport(h.out[0].m);
            h.clear();
        }
        // One inside endpoint: one mapping, one public port, one worker, whichever port it comes in by.
        CHECK(pub[0] == pub[1] && q[0] == q[1] && h.mappings() == 1 && h.sessions() == 2);
        for (int round = 0; round < 2; round++)
            for (unsigned n = 0; n < 2; n++) {
                CHECK(nic_rx(h, WAN, mk_udp(h, WAN, 0x99, remote[n], 53, WAN_IP, pub[n])) == q[n]);
                CHECK(h.out.size() == 1);
                if (h.out.size() != 1) return;
                CHECK(left_on(h, h.out[0], n) && same_mac(edst(h.out[0].m), MAC(0x25)) && dst(h.out[0].m) == A &&
                      dport(h.out[0].m) == 5000 && csums_ok(h.out[0].m));
                h.clear();
            }
        CHECK(h.total().handoff == 0);
        // An ICMP error about a flow goes the way of the flow. (The card has no ports to hash: it may change workers.)
        for (unsigned n = 0; n < 2; n++) {
            rte_mbuf* sent = mk_udp(h, WAN, 0x99, WAN_IP, pub[n], remote[n], 53);  // as it left the router
            nic_rx(h, WAN, mk_err(h, WAN, 0x99, remote[n], WAN_IP, sent));
            CHECK(h.out.size() == 1 && h.total().icmp_err == n + 1);
            if (h.out.size() == 1) CHECK(left_on(h, h.out[0], n) && dst(h.out[0].m) == A);
            h.clear();
        }
        // The host now sends the first flow by the second gateway (the first one went silent, say): the answers follow.
        nic_on_net(h, 1, mk_udp(h, LAN, 0x25, A, 5000, R1, 53));
        h.clear();
        nic_rx(h, WAN, mk_udp(h, WAN, 0x99, R1, 53, WAN_IP, pub[0]));
        CHECK(h.out.size() == 1 && left_on(h, h.out[0], 1) && dst(h.out[0].m) == A);
        h.clear();
        // TCP the same.
        nic_on_net(h, 1, mk_tcp(h, LAN, 0x26, B, 40000, R1, 443, TCP_SYN));
        CHECK(h.out.size() == 1);
        if (h.out.size() != 1) return;
        const uint16_t tp = sport(h.out[0].m);
        h.clear();
        nic_rx(h, WAN, mk_tcp(h, WAN, 0x99, R1, 443, WAN_IP, tp, TCP_SYN | TCP_ACK));
        CHECK(h.out.size() == 1 && left_on(h, h.out[0], 1) && same_mac(edst(h.out[0].m), MAC(0x26)) && dst(h.out[0].m) == B);
        h.clear();
        CHECK(mismatches(h) == 0 && h.total().spoof == 0);
        // A whole datagram in fragments: the later ones leave by the port of the first.
        std::vector<uint8_t> d = datagram(R2, 53, WAN_IP, pub[1], 4000, 300);
        for (rte_mbuf* m : cut(h, WAN, 0x99, d)) nic_rx_frag(h, WAN, m);
        CHECK(h.out.size() == 3);
        for (const Out& o : h.out) CHECK(left_on(h, o, 1));
        std::vector<uint8_t> r = reassemble(h, 2, 300);
        CHECK(datagram_ok(r) && ddst(r) == A && ddport(r) == 5000 && same_data(r, d));
        h.clear();
    }
    {   // A neighbour nobody knows yet is asked for by the port the packet leaves by, from the address the router has there.
        Harness h(1, false, 1024, 65535, true, twin);
        const rte_be32_t C = IP4(192, 168, 10, 77);
        h.in(0, on_net(h, 1, mk_udp(h, LAN, 0x77, C, 5000, R1, 53)));
        CHECK(h.out.size() == 1);
        if (h.out.size() != 1) return;
        const uint16_t pp = sport(h.out[0].m);
        h.clear();
        h.in(0, mk_udp(h, WAN, 0x99, R1, 53, WAN_IP, pp));
        CHECK(h.out.size() == 1 && h.total().neigh_wait == 1);
        if (h.out.size() != 1) return;
        CHECK(left_on(h, h.out[0], 1) && etype(h.out[0].m) == RTE_ETHER_TYPE_ARP &&
              ld32(&arph(h.out[0].m)->arp_data.arp_sip) == LAN_IP2 && ld32(&arph(h.out[0].m)->arp_data.arp_tip) == C);
        h.clear();
        rte_mbuf* a = mk_arp(C, LAN_IP2, 0x77);  // the answer, to the port that asked
        arph(a)->arp_opcode = RTE_BE16(RTE_ARP_OP_REPLY);
        arph(a)->arp_data.arp_tha = MAC(3);
        h.in(0, on_net(h, 1, a));
        CHECK(h.out.size() == 1 && left_on(h, h.out[0], 1) && same_mac(edst(h.out[0].m), MAC(0x77)) && dst(h.out[0].m) == C);
        h.clear();
        // A host that sends under the address the router has on the other port is translated like one under
        // any free address, and never answered: the router asks for that address, its other port answers,
        // and the answer is not believed.
        h.in(0, on_net(h, 0, mk_udp(h, LAN, 0x66, LAN_IP2, 5000, R1, 53)));
        CHECK(h.out.size() == 1 && h.out[0].port == 1 && h.total().spoof == 0);
        if (h.out.size() != 1) return;
        const uint16_t lie = sport(h.out[0].m);
        h.clear();
        h.in(0, mk_udp(h, WAN, 0x99, R1, 53, WAN_IP, lie));
        CHECK(h.out.size() == 1 && left_on(h, h.out[0], 0) && etype(h.out[0].m) == RTE_ETHER_TYPE_ARP &&
              ld32(&arph(h.out[0].m)->arp_data.arp_tip) == LAN_IP2);
        h.clear();
        h.in(0, heard_on(h, 1, mk_arp(LAN_IP, LAN_IP2, 1)));  // the other port hears the request, and answers it
        CHECK(h.out.size() == 1 && left_on(h, h.out[0], 1) && arph(h.out[0].m)->arp_opcode == RTE_BE16(RTE_ARP_OP_REPLY));
        h.clear();
        rte_mbuf* own = mk_arp(LAN_IP2, LAN_IP, 3);
        arph(own)->arp_opcode = RTE_BE16(RTE_ARP_OP_REPLY);
        arph(own)->arp_data.arp_tha = MAC(1);
        h.in(0, on_net(h, 0, own));
        CHECK(h.out.empty() && h.sh.neigh.confirmed(LAN, LAN_IP2) == 0);
        h.advance(4000);
        h.pump();
        CHECK(h.total().neigh_miss == 1);
        for (const Out& o : h.out) CHECK(etype(o.m) == RTE_ETHER_TYPE_ARP);  // asked once more, and the packet given up
    }
    {   // Without a flow of the host to follow (a forward): the port on which the host last spoke to the router.
        Harness h(4, false, 1024, 65535, true, [](Config& c) {
            must(conf(c, twin_args({"--forward", "tcp:8080:192.168.10.25:80"})), "twin forward");
        });
        auto knock = [&h](uint16_t from) {
            h.clear();
            nic_rx(h, WAN, mk_tcp(h, WAN, 0x99, R1, from, WAN_IP, 8080, TCP_SYN));
            CHECK(h.out.size() == 1 && h.total().fwd == from - 2000u + 1);
            return h.out.size() == 1 && dst(h.out[0].m) == A && dport(h.out[0].m) == 80 ? static_cast<int>(h.out[0].port) : -1;
        };
        CHECK(knock(2000) == 0);  // nothing known: the first port
        asks_for(h, 1, A, 0x25);
        CHECK(knock(2001) == 2 && left_on(h, h.out[0], 1));
        asks_for(h, 0, A, 0x25);
        CHECK(knock(2002) == 0 && left_on(h, h.out[0], 0));
        // The answers of the host leave by the uplink whichever gateway it sends them to.
        h.clear();
        nic_on_net(h, 1, mk_tcp(h, LAN, 0x25, A, 80, R1, 2002, TCP_SYN | TCP_ACK));
        CHECK(h.out.size() == 1 && h.out[0].port == 1 && src(h.out[0].m) == WAN_IP && sport(h.out[0].m) == 8080);
        CHECK(h.total().handoff == 0 && mismatches(h) == 0);
    }
    {   // A session that the outside opened (endpoint-independent filtering) has no port of its own until the host answers.
        Harness h(4, true, 1024, 65535, true, [](Config& c) {
            twin(c);
            c.eif = true;  // (the settings above made the configuration anew)
        });
        nic_on_net(h, 0, mk_udp(h, LAN, 0x25, A, 5000, R1, 53));
        CHECK(h.out.size() == 1);
        if (h.out.size() != 1) return;
        const uint16_t pp = sport(h.out[0].m);
        asks_for(h, 1, A, 0x25);
        h.clear();
        nic_rx(h, WAN, mk_udp(h, WAN, 0x99, R2, 4000, WAN_IP, pp));  // a stranger, let in
        CHECK(h.out.size() == 1 && left_on(h, h.out[0], 1) && h.sessions() == 2);
        h.clear();
        nic_on_net(h, 0, mk_udp(h, LAN, 0x25, A, 5000, R2, 4000));  // the host answers it by the first gateway
        h.clear();
        nic_rx(h, WAN, mk_udp(h, WAN, 0x99, R2, 4000, WAN_IP, pp));
        CHECK(h.out.size() == 1 && left_on(h, h.out[0], 0));
        h.clear();
        nic_rx(h, WAN, mk_udp(h, WAN, 0x99, R1, 53, WAN_IP, pp));  // and the flow it opened itself stays on the first
        CHECK(h.out.size() == 1 && left_on(h, h.out[0], 0));
    }
    {   // The rules know the two networks as one, whichever name a rule uses, at start and when added later.
        Harness h(4, false, 1024, 65535, true, [](Config& c) {
            must(conf(c, twin_args({"--fw", "out deny udp from net lan2 to any port 99", "--control-socket", "/x"})), "twin rules");
        });
        nic_on_net(h, 0, mk_udp(h, LAN, 0x25, A, 5000, R1, 99));
        nic_on_net(h, 1, mk_udp(h, LAN, 0x25, A, 5001, R1, 99));
        CHECK(h.out.empty() && h.total().fw_out == 2);
        CHECK(h.ctl("fw add out deny udp from net lan to any port 98") == "ok\n");
        CHECK(h.ctl("fw add out deny udp from net lan2 to any port 97") == "ok\n");
        for (uint16_t port : {98, 97}) {
            nic_on_net(h, 0, mk_udp(h, LAN, 0x25, A, 5002, R1, port));
            nic_on_net(h, 1, mk_udp(h, LAN, 0x25, A, 5003, R1, port));
        }
        CHECK(h.out.empty() && h.total().fw_out == 6);
        nic_on_net(h, 1, mk_udp(h, LAN, 0x25, A, 5004, R1, 53));
        CHECK(h.out.size() == 1);
    }
    {   // With routing between LAN networks: the two ports are one network, and another network reaches its
        // hosts by the port on which they last spoke to the router.
        Harness h(4, false, 1024, 65535, true, [](Config& c) {
            must(conf(c, twin_args({"--lan-net", "20=192.168.20.1/24", "--lan-routing", "on"})), "twin routed");
        });
        const rte_be32_t C = IP4(192, 168, 20, 5);
        h.sh.neigh.learn(LAN, C, MAC(0x35), h.now, true);
        // A to B, sent to either gateway: they are on one link, it is not the router's business.
        h.in(0, on_net(h, 0, mk_udp(h, LAN, 0x25, A, 5000, B, 53)));
        h.in(0, on_net(h, 1, mk_udp(h, LAN, 0x25, A, 5000, B, 53)));
        CHECK(h.out.empty() && h.total().not_for_us == 2 && h.total().lan_fwd == 0 && h.lan_halves() == 0);
        // A to C by the second gateway: forwarded, in VLAN 20 of the first port.
        nic_on_net(h, 1, mk_udp(h, LAN, 0x25, A, 5000, C, 53));
        CHECK(h.out.size() == 1 && h.out[0].port == 0 && take_tag(h.out[0].m, 20) && dst(h.out[0].m) == C &&
              same_mac(edst(h.out[0].m), MAC(0x35)));
        h.clear();
        // C answers: to A by the first port while nothing says otherwise, then by the port A asks the router on.
        nic_on_net(h, 2, mk_udp(h, LAN, 0x35, C, 53, A, 5000));
        CHECK(h.out.size() == 1 && left_on(h, h.out[0], 0) && etype(h.out[0].m) == RTE_ETHER_TYPE_IPV4 && dst(h.out[0].m) == A);
        h.clear();
        asks_for(h, 1, A, 0x25);
        h.clear();
        nic_on_net(h, 2, mk_udp(h, LAN, 0x35, C, 53, A, 5000));
        CHECK(h.out.size() == 1 && left_on(h, h.out[0], 1) && etype(h.out[0].m) == RTE_ETHER_TYPE_IPV4 && dst(h.out[0].m) == A &&
              same_mac(edst(h.out[0].m), MAC(0x25)));
        CHECK(h.total().lan_fwd == 3 && mismatches(h) == 0);
    }
}

// ---- the DHCP server of the LAN networks ----------------------------------------

enum : uint8_t { DECLINE = 4, RELEASE = 7, INFORM = 8 };
static std::vector<const char*> srv_args(std::initializer_list<const char*> more = {"--lan-dhcp", "lan dns=9.9.9.9,1.1.1.1"}) {
    std::vector<const char*> a{"--lan-ip", "192.168.10.1/24", "--wan-ip", "203.0.113.2/24", "--wan-gw", "203.0.113.1",
                               "--max-sessions", "4096"};
    a.insert(a.end(), more);
    return a;
}
#define BLOB250 "abababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababab"
static void srv(Config& c) { must(conf(c, srv_args()), "srv"); }
static void srv_now(Config& c) { must(conf(c, srv_args({"--lan-dhcp", "lan dns=9.9.9.9 probe=0"})), "srv_now"); }

// What the router's DHCP server sent, taken apart. tci is the tag it left with (-1: none).
struct Served {
    uint8_t type = 0;
    uint16_t port = 0;
    int tci = -1;    // the VLAN tag (the inner one of two)
    int outer = -1;  // the outer tag of two
    uint32_t xid = 0;
    bool bcast = false;
    unsigned ip_len = 0;
    rte_be32_t sip = 0, dip = 0, yi = 0, ci = 0;
    rte_ether_addr smac{}, dmac{}, chaddr{};
    Opts opt;
};
// The answers of the server among what the router sent since the last clear(): whole, with right checksums.
static std::vector<Served> served(Harness& h) {
    std::vector<Served> v;
    for (Out& o : h.out) {
        const uint8_t* d0 = rte_pktmbuf_mtod(o.m, const uint8_t*);
        unsigned off = g16(d0 + 12) == 0x88a8 ? 4 : 0;
        if (g16(d0 + 12 + off) == RTE_ETHER_TYPE_VLAN) off += 4;
        if (g16(d0 + 12 + off) != RTE_ETHER_TYPE_IPV4 || d0[14 + off + IPH_PROTO] != IPPROTO_UDP || g16(d0 + 14 + off + 20) != 67)
            continue;
        Served s;
        s.port = o.port;
        if (etype(o.m) == 0x88a8) s.outer = pop(o.m, 0x88a8);
        if (etype(o.m) == RTE_ETHER_TYPE_VLAN) s.tci = pop(o.m);
        const uint8_t* ip = iph(o.m);
        const uint8_t* b = l4h(o.m) + 8;
        const unsigned blen = g16(l4h(o.m) + 4) - 8u;
        if (ip[0] != 0x45 || !csums_ok(o.m) || dport(o.m) != 68 || blen < 300 || 14 + 20 + 8 + blen != rte_pktmbuf_pkt_len(o.m) ||
            g16(ip + IPH_TOTLEN) != 20 + 8 + blen || b[0] != 2 || b[1] != 1 || b[2] != 6 || g32(b + 236) != 0x63825363)
            continue;
        s.ip_len = 20 + 8 + blen;
        s.sip = src(o.m);
        s.dip = dst(o.m);
        s.smac = esrc(o.m);
        s.dmac = edst(o.m);
        s.xid = g32(b + 4);
        s.bcast = b[10] & 0x80;
        s.ci = ld32(b + 12);
        s.yi = ld32(b + 16);
        std::memcpy(s.chaddr.addr_bytes, b + 28, 6);
        bool end = false;
        for (unsigned o2 = 240; o2 < blen && !end;) {
            if (b[o2] == 0) { o2++; continue; }
            if (b[o2] == 255) { end = true; break; }
            if (o2 + 2 > blen || o2 + 2 + b[o2 + 1] > blen) break;
            s.opt.push_back({b[o2], Bytes(b + o2 + 2, b + o2 + 2 + b[o2 + 1])});
            o2 += 2 + b[o2 + 1];
        }
        if (const Bytes* t = opt_of(s.opt, 53); end && t && t->size() == 1) s.type = (*t)[0];
        else continue;
        v.push_back(s);
    }
    return v;
}
// What a host of the LAN sends the server: from `sip` (0.0.0.0 when it has no
// address) to everyone, or to the router when `to` is given.
struct Ask {
    uint8_t type = DISCOVER;
    uint8_t mac = 0x40;       // the host: MAC(mac)
    uint32_t xid = 0x1234;
    Opts opt;
    rte_be32_t ciaddr = 0, sip = 0, to = 0, giaddr = 0;
    bool bcast = false;
    bool group = false;       // the hardware address in the message is one of a group
    bool everyone = false;    // the frame is sent to everyone whatever `to` says
    uint8_t op = 1;
    uint32_t cookie = 0x63825363;
};
static rte_mbuf* mk_ask(Harness& h, const Ask& a) {
    Bytes b(240, 0);
    b[0] = a.op; b[1] = 1; b[2] = 6;
    put<uint32_t>(&b[4], rte_cpu_to_be_32(a.xid));
    if (a.bcast) b[10] = 0x80;
    put(&b[12], a.ciaddr);
    put(&b[24], a.giaddr);
    std::memcpy(&b[28], MAC(a.mac).addr_bytes, 6);
    if (a.group) b[28] |= 1;
    put<uint32_t>(&b[236], rte_cpu_to_be_32(a.cookie));
    auto add = [&b](unsigned code, const Bytes& v) {
        b.push_back(static_cast<uint8_t>(code));
        b.push_back(static_cast<uint8_t>(v.size()));
        b.insert(b.end(), v.begin(), v.end());
    };
    add(53, {a.type});
    for (auto& o : a.opt) add(o.first, o.second);
    b.push_back(255);
    Bytes l4(8 + b.size());
    put<uint16_t>(&l4[0], RTE_BE16(68));
    put<uint16_t>(&l4[2], RTE_BE16(67));
    put<uint16_t>(&l4[4], rte_cpu_to_be_16(static_cast<uint16_t>(l4.size())));
    std::memcpy(&l4[8], b.data(), b.size());
    rte_mbuf* m = mk_ip(h, LAN, a.mac, a.sip, a.to ? a.to : 0xffffffff, IPPROTO_UDP, l4.data(), static_cast<unsigned>(l4.size()));
    put<uint16_t>(l4h(m) + UDP_CSUM, rte_ipv4_udptcp_cksum(reinterpret_cast<rte_ipv4_hdr*>(iph(m)), l4h(m)));
    if (!a.to || a.everyone) rte_pktmbuf_mtod(m, rte_ether_hdr*)->dst_addr = BROADCAST;
    return m;
}
// Through the simulated NIC, then worker 0's round: the answers are in h.out. Returns the worker that received it.
static unsigned ask(Harness& h, const Ask& a) {
    const unsigned q = nic_rx(h, LAN, mk_ask(h, a));
    h.step();
    return q;
}
// A host without an address gets one: DISCOVER, the wait for the probe, OFFER,
// REQUEST, ACK. Returns the address, or 0 when any step went wrong.
static rte_be32_t join(Harness& h, uint8_t mac, Opts more = {}) {
    h.clear();
    Ask a;
    a.mac = mac;
    a.xid = 0x5000u + mac;
    a.opt = more;
    ask(h, a);
    if (served(h).empty()) jump(h, 600);
    const auto off = served(h);
    if (off.size() != 1 || off[0].type != OFFER || !off[0].yi) { h.clear(); return 0; }
    h.clear();
    a.type = REQUEST;
    a.opt = more;
    a.opt.push_back({54, ip_bytes(off[0].sip)});
    a.opt.push_back({50, ip_bytes(off[0].yi)});
    ask(h, a);
    const auto ack = served(h);
    h.clear();
    return ack.size() == 1 && ack[0].type == ACK && ack[0].yi == off[0].yi ? ack[0].yi : rte_be32_t{0};
}
// A host's message as LAN network `net` receives it: with the tags of that
// network, on its port; then worker 0's round.
static void ask_on(Harness& h, unsigned net, const Ask& a) {
    rte_mbuf* m = mk_ask(h, a);
    const Net& n = h.sh.cfg.lan[net];
    if (a.to && !a.everyone) rte_pktmbuf_mtod(m, rte_ether_hdr*)->dst_addr = h.sh.mac[n.port];
    if (n.tag.vid) m = tagged(m, n.tag.vid);
    if (n.tag.outer) m = tagged(m, n.tag.outer, 0, 0x88a8);
    m->port = n.dev;
    h.in(0, m);
    h.step();
}
// The one frame the router sent is a question by ARP: for which address, and with which tag (-1: none)?
static rte_be32_t arp_asked(Harness& h, int& tci) {
    tci = -1;
    if (h.out.size() != 1) return 0;
    rte_mbuf* m = h.out[0].m;
    if (etype(m) == RTE_ETHER_TYPE_VLAN) tci = pop(m);
    if (etype(m) != RTE_ETHER_TYPE_ARP) return 0;
    return ld32(&rte_pktmbuf_mtod_offset(m, rte_arp_hdr*, 14)->arp_data.arp_tip);
}
static WorkerStats srv_stats(Harness& h) {
    WorkerStats t;
    for (auto& x : h.w) {
        t.dhcpd_rx += x->st.dhcpd_rx; t.dhcpd_tx += x->st.dhcpd_tx; t.dhcpd_nak += x->st.dhcpd_nak;
        t.dhcpd_drop += x->st.dhcpd_drop; t.dhcpd_full += x->st.dhcpd_full; t.dhcpd_conflict += x->st.dhcpd_conflict;
        t.handoff += x->st.handoff; t.arp_req_tx += x->st.arp_req_tx; t.not_for_us += x->st.not_for_us;
        t.spoof += x->st.spoof; t.wrong_vlan += x->st.wrong_vlan;
    }
    return t;
}
static unsigned host_byte(rte_be32_t a) { return rte_be_to_cpu_32(a) & 0xff; }

static void test_dhcp_server() {
    const rte_be32_t MASK24 = IP4(255, 255, 255, 0);
    {   // The settings.
        Config c;
        CHECK(conf(c, srv_args({"--lan-dhcp", "lan"})));
        const DhcpServer& d = c.dhcp_srv[0];
        CHECK(c.dhcpd && d.on && d.first == IP4(192, 168, 10, 128) && d.last == IP4(192, 168, 10, 254) && d.lease_s == 43200 &&
              d.dns_from == DhcpServer::DNS_NONE && d.routers.empty() && !d.no_router && d.authoritative && d.probe_ms == 500);
        CHECK(conf(c, srv_args({"--lan-dhcp", "lan range=192.168.10.100-192.168.10.199 lease=24h dns=9.9.9.9,1.1.1.1 "
                                              "router=192.168.10.254 domain=home.example opt=42=ip:192.168.10.5 opt=26=hex:05dc "
                                              "probe=0 authoritative=off",
                                "--lan-dhcp-host", "02:00:00:00:aa:77 192.168.10.5 printer", "--lan-dhcp-leases", "/tmp/x"})));
        const DhcpServer& e = c.dhcp_srv[0];
        CHECK(e.first == IP4(192, 168, 10, 100) && e.last == IP4(192, 168, 10, 199) && e.lease_s == 86400 && e.dns.size() == 2 &&
              e.dns[1] == IP4(1, 1, 1, 1) && e.dns_from == DhcpServer::DNS_GIVEN && e.routers.size() == 1 && e.domain == "home.example" &&
              e.opts.size() == 2 && e.opts[0].code == 42 && e.opts[0].data == ip_bytes(IP4(192, 168, 10, 5)) && e.probe_ms == 0 &&
              !e.authoritative && e.hosts.size() == 1 && e.hosts[0].ip == IP4(192, 168, 10, 5) && e.hosts[0].name == "printer" &&
              c.dhcpd_leases == "/tmp/x");
        // A second line for the network changes its keys; "off" turns the server off again.
        CHECK(conf(c, srv_args({"--lan-dhcp", "lan lease=30m", "--lan-dhcp", "lan dns=none lease=90"})) && c.dhcp_srv[0].lease_s == 90 &&
              c.dhcp_srv[0].dns_from == DhcpServer::DNS_NONE);
        CHECK(conf(c, srv_args({"--lan-dhcp", "lan lease=2d", "--lan-dhcp", "lan off"})) && !c.dhcpd && !c.dhcp_srv[0].on);
        // The servers the provider names, when there is a provider to name some.
        CHECK(conf(c, {"--lan-ip", "192.168.10.1/24", "--wan-ip", "dhcp", "--lan-dhcp", "lan"}) &&
              c.dhcp_srv[0].dns_from == DhcpServer::DNS_UPLINK);
        CHECK(!conf(c, srv_args({"--lan-dhcp", "lan dns=uplink"})));
        // On a network of its own VLAN, by its name; a /28.
        CHECK(conf(c, srv_args({"--lan-net", "20=192.168.20.1/28 name=iot", "--lan-dhcp", "iot"})) && !c.dhcp_srv[0].on &&
              c.dhcp_srv[1].on && c.dhcp_srv[1].first == IP4(192, 168, 20, 8) && c.dhcp_srv[1].last == IP4(192, 168, 20, 14));
        // A large subnet: its last 65535 addresses, which is the most a range may have; a small one: what there is.
        CHECK(conf(c, {"--lan-ip", "10.0.0.1/8", "--wan-ip", "203.0.113.2/24", "--wan-gw", "203.0.113.1", "--lan-dhcp", "lan"}) &&
              c.dhcp_srv[0].first == IP4(10, 255, 0, 0) && c.dhcp_srv[0].last == IP4(10, 255, 255, 254) && c.dhcp_capacity(0) == 65535);
        CHECK(!conf(c, {"--lan-ip", "10.0.0.1/8", "--wan-ip", "203.0.113.2/24", "--wan-gw", "203.0.113.1", "--lan-dhcp",
                        "lan range=10.1.0.0-10.2.0.0"}));
        CHECK(conf(c, {"--lan-ip", "192.168.10.1/30", "--wan-ip", "203.0.113.2/24", "--wan-gw", "203.0.113.1", "--lan-dhcp", "lan"}) &&
              c.dhcp_srv[0].first == IP4(192, 168, 10, 2) && c.dhcp_srv[0].last == IP4(192, 168, 10, 2) && c.dhcp_capacity(0) == 1);
        // A network on a VLAN without a name of its own is named after the VLAN.
        CHECK(conf(c, srv_args({"--lan-net", "20=192.168.20.1/24", "--lan-dhcp", "vlan20 lease=1h"})) && !c.dhcp_srv[0].on &&
              c.dhcp_srv[1].on && c.dhcp_srv[1].lease_s == 3600);
        CHECK(!conf(c, srv_args({"--lan-net", "20=192.168.20.1/24", "--lan-dhcp", "20"})));
        for (const char* bad : {"nowhere", "lan range=192.168.11.10-192.168.11.20", "lan range=192.168.10.50-192.168.10.40",
                                "lan range=192.168.10.0-192.168.10.20", "lan range=192.168.10.200-192.168.10.255", "lan range=192.168.10.5",
                                "lan lease=59", "lan lease=366d", "lan lease=1w", "lan dns=1.1.1.1,2.2.2.2,3.3.3.3,4.4.4.4,5.5.5.5",
                                "lan dns=", "lan router=192.168.11.1", "lan router=192.168.10.255", "lan domain=bad_name!",
                                "lan opt=53=hex:05", "lan opt=6=ip:1.1.1.1", "lan opt=300=hex:00", "lan opt=42=ip:nothing",
                                "lan opt=42", "lan probe=3001", "lan authoritative=maybe", "lan speed=fast", ""})
            CHECK(!conf(c, srv_args({"--lan-dhcp", bad})));
        for (const char* bad : {"02:00:00:00:aa:77", "02:00:00:00:aa:77 192.168.11.5", "02:00:00:00:aa:77 192.168.10.1",
                                "02:00:00:00:aa:77 192.168.10.255", "02:00:00:00:aa:77 192.168.10.0", "nobody 192.168.10.5",
                                "ff:ff:ff:ff:ff:ff 192.168.10.5", "02:00:00:00:aa:77 192.168.10.5 a/b"})
            CHECK(!conf(c, srv_args({"--lan-dhcp", "lan", "--lan-dhcp-host", bad})));
        CHECK(!conf(c, srv_args({"--lan-dhcp", "lan", "--lan-dhcp-host", "02:00:00:00:aa:77 192.168.10.5", "--lan-dhcp-host",
                                 "02:00:00:00:aa:78 192.168.10.5"})));
        CHECK(!conf(c, srv_args({"--lan-dhcp", "lan", "--lan-dhcp-host", "02:00:00:00:aa:77 192.168.10.5", "--lan-dhcp-host",
                                 "02:00:00:00:aa:77 192.168.10.6"})));
        CHECK(!conf(c, srv_args({"--lan-dhcp-host", "02:00:00:00:aa:77 192.168.10.5"})));   // no server on that network
        CHECK(!conf(c, srv_args({"--lan-dhcp-leases", "/tmp/x"})));                         // no server at all
        // A subnet on two ports is served once: by the first of its networks.
        CHECK(conf(c, twin_args({"--lan-dhcp", "lan"})) && c.dhcp_srv[0].on);
        CHECK(!conf(c, twin_args({"--lan-dhcp", "lan2"})));
    }
    {   // A host gets its address: the whole exchange on four workers, through the simulated NIC.
        Harness h(4, false, 1024, 65535, true, srv);
        const Config& c = h.sh.cfg;
        CHECK(h.w[0]->dhcpd() && h.w[0]->dhcpd()->pool.size() == 1 && h.w[0]->dhcpd()->pool[0].range.size() == 127);
        Ask a;
        a.opt = {{12, Bytes{'l', 'a', 'p', 't', 'o', 'p'}}, {55, Bytes{1, 3, 6}}};
        const unsigned q = ask(h, a);
        // Before the offer, the address is asked for by ARP: nobody may have it.
        CHECK(served(h).empty() && h.out.size() == 1 && etype(h.out[0].m) == RTE_ETHER_TYPE_ARP && srv_stats(h).arp_req_tx == 1);
        const rte_be32_t asked = h.out.size() == 1 ? ld32(&rte_pktmbuf_mtod_offset(h.out[0].m, rte_arp_hdr*, 14)->arp_data.arp_tip) : 0;
        CHECK(host_byte(asked) >= 128 && host_byte(asked) <= 254 && c.lan[0].has(asked));
        h.clear();
        jump(h, 400);
        CHECK(served(h).empty());
        jump(h, 100);
        auto off = served(h);
        CHECK(off.size() == 1 && h.out.size() == 1);
        if (off.size() != 1) return;
        const Served& o = off[0];
        // To the host at its MAC address and the address it is being given: it did not ask for a broadcast.
        CHECK(o.type == OFFER && o.port == 0 && o.yi == asked && o.xid == 0x1234 && o.sip == LAN_IP && o.dip == asked &&
              same_mac(o.dmac, MAC(0x40)) && same_mac(o.smac, h.sh.mac[0]) && same_mac(o.chaddr, MAC(0x40)) && !o.bcast && o.ci == 0);
        CHECK(opt_is(o.opt, 54, ip_bytes(LAN_IP)) && opt_is(o.opt, 51, u32_bytes(43200)) && opt_is(o.opt, 58, u32_bytes(21600)) &&
              opt_is(o.opt, 59, u32_bytes(37800)) && opt_is(o.opt, 1, ip_bytes(MASK24)) && opt_is(o.opt, 3, ip_bytes(LAN_IP)) &&
              opt_is(o.opt, 6, cat(ip_bytes(IP4(9, 9, 9, 9)), ip_bytes(IP4(1, 1, 1, 1)))) &&
              opt_is(o.opt, 28, ip_bytes(IP4(192, 168, 10, 255))) && !opt_of(o.opt, 15));
        h.clear();
        // It asks for what was offered, to everyone: the other servers of the network learn its choice.
        a.type = REQUEST;
        a.opt.push_back({54, ip_bytes(LAN_IP)});
        a.opt.push_back({50, ip_bytes(asked)});
        ask(h, a);
        auto ack = served(h);
        CHECK(ack.size() == 1 && ack[0].type == ACK && ack[0].yi == asked && ack[0].dip == asked && same_mac(ack[0].dmac, MAC(0x40)) &&
              opt_is(ack[0].opt, 51, u32_bytes(43200)) && opt_is(ack[0].opt, 3, ip_bytes(LAN_IP)));
        CHECK(has_event(h.events(), ("DHCP server, lan: 192.168.10." + std::to_string(host_byte(asked)) +
                                     " to 02:00:00:00:aa:40 (laptop), lease 43200 s").c_str()));
        const WorkerStats t = srv_stats(h);
        // A request the NIC gave to another worker than worker 0 was handed over, and counted as such.
        CHECK(t.dhcpd_rx == 2 && t.dhcpd_tx == 2 && t.dhcpd_nak == 0 && t.dhcpd_drop == 0 && t.handoff == (q ? 2u : 0u) &&
              h.total().rss_mismatch == 0);
        h.clear();
        // The leases as the main lcore gets them: a second later at most.
        CHECK(!h.sh.dhcpd_rows || h.sh.dhcpd_rows->empty());
        jump(h, 1000);
        jump(h, 1000);
        CHECK(h.sh.dhcpd_rows && h.sh.dhcpd_rows->size() == 1 && h.sh.dhcpd_gen.load() >= 1);
        if (h.sh.dhcpd_rows && h.sh.dhcpd_rows->size() == 1) {
            const DhcpdRow& r = (*h.sh.dhcpd_rows)[0];
            CHECK(r.net == 0 && r.ip == asked && same_mac(r.mac, MAC(0x40)) && r.name == "laptop" && !r.fixed &&
                  r.id == std::string("\x01\x02\x00\x00\x00\xaa\x40", 7) && r.end == h.now - 2000 + 43200000);
        }
        // Half the lease later it renews: to the server itself, from its address. The answer goes to that address.
        h.sh.neigh.learn(LAN, asked, MAC(0x40), h.now, true);
        jump(h, 21600000);
        h.clear();
        Ask r;
        r.type = REQUEST;
        r.xid = 77;
        r.ciaddr = r.sip = asked;
        r.to = LAN_IP;
        ask(h, r);
        ack = served(h);
        CHECK(ack.size() == 1 && ack[0].type == ACK && ack[0].yi == asked && ack[0].ci == asked && ack[0].dip == asked &&
              same_mac(ack[0].dmac, MAC(0x40)) && ack[0].xid == 77 && opt_is(ack[0].opt, 51, u32_bytes(43200)));
        CHECK(h.events().empty());  // a renewal is not news
        h.clear();
        jump(h, 2000);
        CHECK(h.sh.dhcpd_rows && h.sh.dhcpd_rows->size() == 1 && (*h.sh.dhcpd_rows)[0].end == h.now - 2000 + 43200000);
        // Its traffic is translated as any host's, and what it sends to port 67 of someone else is no business of the server.
        h.clear();
        nic_rx(h, LAN, mk_udp(h, LAN, 0x40, asked, 5000, R1, 53));
        CHECK(h.out.size() == 1 && src(h.out[0].m) == WAN_IP && h.out[0].port == 1);
        h.clear();
        nic_rx(h, LAN, mk_udp(h, LAN, 0x40, asked, 68, R1, 67));
        h.step();
        CHECK(h.out.size() == 1 && h.out[0].port == 1 && srv_stats(h).dhcpd_rx == 3);
        h.clear();
        // The same host asks from the start again (it forgot): the same address, at once, the lease as it was.
        a = Ask{};
        ask(h, a);
        off = served(h);
        CHECK(off.size() == 1 && off[0].type == OFFER && off[0].yi == asked && srv_stats(h).arp_req_tx == 1);
        h.clear();
        // A host that cannot take a frame to an address it does not have yet says so: answered to everyone.
        Ask b;
        b.mac = 0x41;
        b.bcast = true;
        ask(h, b);
        jump(h, 500);
        off = served(h);
        CHECK(off.size() == 1 && off[0].type == OFFER && off[0].yi != asked && off[0].bcast && off[0].dip == 0xffffffff &&
              same_mac(off[0].dmac, BROADCAST) && same_mac(off[0].chaddr, MAC(0x41)));
        h.clear();
        CHECK(ends_ok(h.ctl("leases")) && h.ctl("leases").find("02:00:00:00:aa:40  laptop  ") != std::string::npos);
        const std::string addr = "192.168.10." + std::to_string(host_byte(asked));
        CHECK(is_error(h.ctl("reservation add 02:00:00:00:aa:45 " + addr)));
        // A conflict detected on worker 0 rejects every part of a reload.
        ControlHooks hooks;
        hooks.apply = [&](RuleSet& r) { return h.take(r); };
        hooks.reload = [&](Config& next) {
            next = h.sh.cfg;
            next.udp_timeout_s = 9;
            std::string err;
            return next.fw.add("out deny udp", err) &&
                   parse_dhcp_host(("02:00:00:00:aa:45 " + addr).c_str(), next, err);
        };
        CHECK(control_exec(h.sh, "reload", hooks).find("reservation conflicts") != std::string::npos);
        CHECK(c.udp_timeout_s == 120 && c.fw.empty() && c.dhcp_srv[0].hosts.empty());
        CHECK(ends_ok(h.ctl("reservation add 02:00:00:00:aa:45 192.168.10.5 printer")));
        CHECK(h.ctl("reservation list").find("192.168.10.5 printer") != std::string::npos);
        CHECK(is_error(h.ctl("reservation add 02:00:00:00:aa:45 192.168.10.6")));
        CHECK(h.ctl("leases").find("laptop") != std::string::npos);
        CHECK(ends_ok(h.ctl("lease revoke " + addr)) && h.ctl("leases") == "ok\n");
        CHECK(is_error(h.ctl("lease revoke " + addr)));
        CHECK(ends_ok(h.ctl("reservation del 192.168.10.5")));
        CHECK(ends_ok(h.ctl("reservation add 02:00:00:00:aa:45 " + addr)));
        CHECK(h.w[0]->dhcpd()->pool[0].range[host_byte(asked) - 128].fixed);
        CHECK(ends_ok(h.ctl("reservation del " + addr)));
        CHECK(!h.w[0]->dhcpd()->pool[0].range[host_byte(asked) - 128].fixed);
    }
    {   // Without the question by ARP (probe=0) the offer comes at once; the address a host names is its own when free.
        Harness h(1, false, 1024, 65535, true, srv_now);
        Ask a;
        a.opt = {{50, ip_bytes(IP4(192, 168, 10, 200))}};
        ask(h, a);
        auto off = served(h);
        CHECK(off.size() == 1 && off[0].type == OFFER && off[0].yi == IP4(192, 168, 10, 200) && srv_stats(h).arp_req_tx == 0);
        h.clear();
        // Another host names the same one: it is offered, so not free.
        Ask b;
        b.mac = 0x41;
        b.opt = {{50, ip_bytes(IP4(192, 168, 10, 200))}};
        ask(h, b);
        off = served(h);
        CHECK(off.size() == 1 && off[0].yi != IP4(192, 168, 10, 200) && host_byte(off[0].yi) >= 128);
        const rte_be32_t second = off.size() == 1 ? off[0].yi : 0;
        h.clear();
        // One names an address outside the range, and the router's: neither is given.
        for (rte_be32_t want : {IP4(192, 168, 10, 50), LAN_IP, IP4(10, 0, 0, 1)}) {
            Ask x;
            x.mac = 0x42;
            x.opt = {{50, ip_bytes(want)}};
            ask(h, x);
            off = served(h);
            CHECK(off.size() == 1 && off[0].yi != want && host_byte(off[0].yi) >= 128 && h.sh.cfg.lan[0].has(off[0].yi));
            h.clear();
        }
        // A REQUEST for an address that was not offered to that host is refused, to everyone.
        b.type = REQUEST;
        b.opt = {{54, ip_bytes(LAN_IP)}, {50, ip_bytes(IP4(192, 168, 10, 200))}};
        ask(h, b);
        auto nak = served(h);
        CHECK(nak.size() == 1 && nak[0].type == NAK && nak[0].yi == 0 && nak[0].dip == 0xffffffff && same_mac(nak[0].dmac, BROADCAST) &&
              opt_is(nak[0].opt, 54, ip_bytes(LAN_IP)) && !opt_of(nak[0].opt, 51) && !opt_of(nak[0].opt, 3) && srv_stats(h).dhcpd_nak == 1);
        h.clear();
        // The host took the offer of another server: nothing is said, and ours is free again.
        b.opt = {{54, ip_bytes(IP4(192, 168, 10, 9))}, {50, ip_bytes(IP4(192, 168, 10, 77))}};
        ask(h, b);
        CHECK(served(h).empty());
        Ask x;
        x.mac = 0x43;
        x.opt = {{50, ip_bytes(second)}};
        ask(h, x);
        off = served(h);
        CHECK(off.size() == 1 && off[0].yi == second);
        h.clear();
        // A lease shorter than the network's, when the host asks for less; never longer.
        Ask s;
        s.mac = 0x44;
        s.opt = {{51, u32_bytes(600)}};
        ask(h, s);
        off = served(h);
        CHECK(off.size() == 1 && opt_is(off[0].opt, 51, u32_bytes(600)) && opt_is(off[0].opt, 58, u32_bytes(300)));
        h.clear();
        s.opt = {{51, u32_bytes(999999)}};
        ask(h, s);
        off = served(h);
        CHECK(off.size() == 1 && opt_is(off[0].opt, 51, u32_bytes(43200)));
        h.clear();
        // An offer nobody takes lapses after a minute: the address is anyone's again.
        Ask y;
        y.mac = 0x45;
        y.opt = {{50, ip_bytes(IP4(192, 168, 10, 200))}};
        jump(h, 61000);
        h.clear();
        ask(h, y);
        off = served(h);
        CHECK(off.size() == 1 && off[0].yi == IP4(192, 168, 10, 200));
    }
    {   // Someone uses the address without a lease and answers the question: it is left alone, the host gets another.
        Harness h(2, false, 1024, 65535, true, srv);
        Ask a;
        ask(h, a);
        CHECK(h.out.size() == 1 && etype(h.out[0].m) == RTE_ETHER_TYPE_ARP);
        const rte_be32_t first = h.out.size() == 1 ? ld32(&rte_pktmbuf_mtod_offset(h.out[0].m, rte_arp_hdr*, 14)->arp_data.arp_tip) : 0;
        h.clear();
        h.advance(100);
        h.in(1, mk_arp(first, LAN_IP, 0x77));  // the one that has it speaks to the router
        h.clear();
        jump(h, 400);
        // No offer of that address: the next one is asked about.
        CHECK(served(h).empty() && h.out.size() == 1 && etype(h.out[0].m) == RTE_ETHER_TYPE_ARP && srv_stats(h).dhcpd_conflict == 1);
        const rte_be32_t next = h.out.size() == 1 ? ld32(&rte_pktmbuf_mtod_offset(h.out[0].m, rte_arp_hdr*, 14)->arp_data.arp_tip) : 0;
        CHECK(next && next != first && has_event(h.events(), "is used by 02:00:00:00:aa:77, which has no lease for it"));
        h.clear();
        jump(h, 500);
        auto off = served(h);
        CHECK(off.size() == 1 && off[0].type == OFFER && off[0].yi == next && off[0].xid == 0x1234);
        h.clear();
        // The host itself answering for the address (it still had it configured) is no conflict.
        Ask b;
        b.mac = 0x50;
        b.opt = {{51, u32_bytes(900)}};
        ask(h, b);
        const rte_be32_t mine = h.out.size() == 1 ? ld32(&rte_pktmbuf_mtod_offset(h.out[0].m, rte_arp_hdr*, 14)->arp_data.arp_tip) : 0;
        h.clear();
        h.in(0, mk_arp(mine, LAN_IP, 0x50));
        h.clear();
        jump(h, 500);
        off = served(h);
        CHECK(off.size() == 1 && off[0].yi == mine && srv_stats(h).dhcpd_conflict == 1 && opt_is(off[0].opt, 51, u32_bytes(900)));
        h.clear();
        // Ten minutes later the first address may be given again.
        jump(h, 600000);
        h.clear();
        Ask z;
        z.mac = 0x51;
        z.opt = {{50, ip_bytes(first)}};
        ask(h, z);
        CHECK(h.out.size() == 1 && etype(h.out[0].m) == RTE_ETHER_TYPE_ARP &&
              ld32(&rte_pktmbuf_mtod_offset(h.out[0].m, rte_arp_hdr*, 14)->arp_data.arp_tip) == first);
    }
    {   // Client IDs cannot multiply leases or move them between stations.
        Harness h(1, false, 1024, 65535, true, srv_now);
        const auto ip = join(h, 0x40);
        Ask a;
        a.opt = {{61, {1, 7}}};
        ask(h, a);
        auto off = served(h);
        CHECK(off.size() == 1 && off[0].yi == ip);
        h.clear();
        a.mac = 0x41;
        ask(h, a);
        CHECK(h.out.empty());
        auto* wrong = mk_ask(h, Ask{});
        rte_pktmbuf_mtod(wrong, rte_ether_hdr*)->src_addr = MAC(0x41);
        nic_rx(h, LAN, wrong);
        h.step();
        CHECK(h.out.empty() && srv_stats(h).dhcpd_drop == 2);
    }
    {   // DECLINE, RELEASE, and a lease that runs out.
        Harness h(1, false, 1024, 65535, true, srv_now);
        const rte_be32_t one = join(h, 0x40);
        CHECK(one && has_event(h.events(), "to 02:00:00:00:aa:40, lease 43200 s"));
        // The host found someone else with it.
        Ask d;
        d.type = DECLINE;
        d.opt = {{54, ip_bytes(LAN_IP)}, {50, ip_bytes(one)}};
        ask(h, d);
        CHECK(served(h).empty() && srv_stats(h).dhcpd_conflict == 1 && has_event(h.events(), "declines"));
        const rte_be32_t two = join(h, 0x40);
        CHECK(two && two != one);
        d.opt = {{54, ip_bytes(LAN_IP)}, {50, ip_bytes(two)}};
        ask(h, d);
        CHECK(srv_stats(h).dhcpd_conflict == 1 && srv_stats(h).dhcpd_drop == 1);
        // Nobody else gets the declined one for ten minutes, even by name.
        Ask x;
        x.mac = 0x41;
        x.opt = {{50, ip_bytes(one)}};
        ask(h, x);
        auto off = served(h);
        CHECK(off.size() == 1 && off[0].yi != one && off[0].yi != two);
        h.clear();
        // A host cannot give back what is someone else's.
        const rte_be32_t three = join(h, 0x46);
        h.events();
        Ask thief;
        thief.type = RELEASE;
        thief.mac = 0x46;
        thief.ciaddr = two;
        thief.sip = three;
        thief.to = LAN_IP;
        thief.opt = {{54, ip_bytes(LAN_IP)}};
        ask(h, thief);
        CHECK(three && served(h).empty() && h.events().empty());
        // Given back: the lease has run out, and the address is still what that host gets.
        Ask r;
        r.type = RELEASE;
        r.ciaddr = r.sip = two;
        r.to = LAN_IP;
        r.opt = {{54, ip_bytes(LAN_IP)}};
        h.sh.neigh.learn(LAN, two, MAC(0x40), h.now, true);
        ask(h, r);
        CHECK(served(h).empty() && has_event(h.events(), "gives 192.168.10."));
        jump(h, 2000);
        unsigned run_out = 0, running = 0;
        if (h.sh.dhcpd_rows)
            for (const DhcpdRow& x2 : *h.sh.dhcpd_rows) {
                if (x2.ip == two && x2.end <= h.now) run_out++;
                if (x2.ip == three && x2.end > h.now) running++;
            }
        CHECK(h.sh.dhcpd_rows && h.sh.dhcpd_rows->size() == 2 && run_out == 1 && running == 1);
        CHECK(h.ctl("leases").find("ran out") != std::string::npos);
        CHECK(join(h, 0x40) == two && has_event(h.events(), "lease 43200 s"));
        // A lease that ran out: a renewal that comes late is still granted, nobody took the address.
        jump(h, 43200000 + 5000);
        h.clear();
        Ask late;
        late.type = REQUEST;
        late.ciaddr = late.sip = two;
        late.to = LAN_IP;
        ask(h, late);
        auto ack = served(h);
        CHECK(ack.size() == 1 && ack[0].type == ACK && ack[0].yi == two && has_event(h.events(), "lease 43200 s"));
    }
    {   // A range of three addresses: the fourth host gets none until a lease has run out, then the oldest one.
        Harness h(1, false, 1024, 65535, true, [](Config& c) {
            must(conf(c, srv_args({"--lan-dhcp", "lan range=192.168.10.10-192.168.10.12 probe=0 lease=1h"})), "three");
        });
        CHECK(h.w[0]->dhcpd()->pool[0].range.size() == 3);
        const rte_be32_t a1 = join(h, 0x40);
        jump(h, 60000);
        const rte_be32_t a2 = join(h, 0x41);
        jump(h, 60000);
        const rte_be32_t a3 = join(h, 0x42);
        CHECK(a1 && a2 && a3 && a1 != a2 && a2 != a3 && a1 != a3 && host_byte(a1) >= 10 && host_byte(a1) <= 12);
        h.events();
        Ask x;
        x.mac = 0x43;
        ask(h, x);
        CHECK(served(h).empty() && srv_stats(h).dhcpd_full == 1 && has_event(h.events(), "no address left to give to 02:00:00:00:aa:43"));
        // It keeps asking: counted, said once a minute, and the range is not searched more than once a second.
        ask(h, x);
        jump(h, 2000);
        ask(h, x);
        CHECK(served(h).empty() && srv_stats(h).dhcpd_full == 3 && h.events().empty());
        // The first lease runs out; the two others were renewed. The fourth host gets the first one's address.
        jump(h, 1800000);
        h.clear();
        for (uint8_t mac : {uint8_t{0x41}, uint8_t{0x42}}) {
            Ask r;
            r.type = REQUEST;
            r.mac = mac;
            r.ciaddr = r.sip = mac == 0x41 ? a2 : a3;
            r.to = LAN_IP;
            h.sh.neigh.learn(LAN, r.sip, MAC(mac), h.now, true);
            ask(h, r);
        }
        CHECK(served(h).size() == 2);
        jump(h, 1800000);
        h.clear();
        CHECK(join(h, 0x43) == a1);
        // The host that had it comes back and asks for it: refused, and it is left without until one runs out.
        Ask old;
        old.type = REQUEST;
        old.opt = {{50, ip_bytes(a1)}};
        ask(h, old);
        auto nak = served(h);
        CHECK(nak.size() == 1 && nak[0].type == NAK);
    }
    {   // A host that comes back with the address it remembers (no server named, option 50).
        Harness h(1, false, 1024, 65535, true, srv_now);
        const rte_be32_t one = join(h, 0x40);
        Ask r;
        r.type = REQUEST;
        r.opt = {{50, ip_bytes(one)}};
        ask(h, r);
        auto ack = served(h);
        CHECK(ack.size() == 1 && ack[0].type == ACK && ack[0].yi == one && ack[0].ci == 0 && ack[0].dip == one);
        h.clear();
        // A host the server never saw, with a free address of the range: the server lost its leases, the address is given.
        Ask n;
        n.type = REQUEST;
        n.mac = 0x41;
        n.opt = {{50, ip_bytes(IP4(192, 168, 10, 222))}};
        ask(h, n);
        ack = served(h);
        CHECK(ack.size() == 1 && ack[0].type == ACK && ack[0].yi == IP4(192, 168, 10, 222));
        h.clear();
        // Someone else's address, one outside the range, one of another network: refused.
        for (rte_be32_t want : {one, IP4(192, 168, 10, 50), IP4(10, 1, 2, 3)}) {
            Ask x;
            x.type = REQUEST;
            x.mac = 0x42;
            x.opt = {{50, ip_bytes(want)}};
            ask(h, x);
            auto nak = served(h);
            CHECK(nak.size() == 1 && nak[0].type == NAK && same_mac(nak[0].dmac, BROADCAST));
            h.clear();
        }
        // A host that has a lease and asks for another address than its own: refused, it starts anew.
        r.opt = {{50, ip_bytes(IP4(192, 168, 10, 230))}};
        ask(h, r);
        CHECK(served(h).size() == 1 && served(h)[0].type == NAK);
    }
    {   // Not the only server of its network (authoritative=off): what it does not know of, it does not answer.
        Harness h(1, false, 1024, 65535, true, [](Config& c) {
            must(conf(c, srv_args({"--lan-dhcp", "lan probe=0 authoritative=off"})), "quiet");
        });
        const rte_be32_t one = join(h, 0x40);
        CHECK(one);
        for (rte_be32_t want : {IP4(192, 168, 10, 222), IP4(10, 1, 2, 3)}) {
            Ask x;
            x.type = REQUEST;
            x.mac = 0x42;
            x.opt = {{50, ip_bytes(want)}};
            ask(h, x);
            CHECK(served(h).empty());
        }
        // What it does know is answered as before, and so is a REQUEST that names it.
        Ask r;
        r.type = REQUEST;
        r.opt = {{50, ip_bytes(one)}};
        ask(h, r);
        CHECK(served(h).size() == 1 && served(h)[0].type == ACK);
        h.clear();
        r.mac = 0x42;
        r.opt = {{54, ip_bytes(LAN_IP)}, {50, ip_bytes(IP4(192, 168, 10, 222))}};
        ask(h, r);
        CHECK(served(h).size() == 1 && served(h)[0].type == NAK);
    }
    {   // Hosts with an address of their own (lan-dhcp-host), inside the range and outside.
        Harness h(1, false, 1024, 65535, true, [](Config& c) {
            must(conf(c, srv_args({"--lan-dhcp", "lan range=192.168.10.10-192.168.10.12 dns=9.9.9.9", "--lan-dhcp-host",
                                   "02:00:00:00:aa:60 192.168.10.5 printer", "--lan-dhcp-host", "02:00:00:00:aa:61 192.168.10.11"})),
                 "fixed");
        });
        // No question by ARP for such an address: the configuration says whose it is.
        Ask a;
        a.mac = 0x60;
        a.opt = {{12, Bytes{'h', 'p'}}};
        ask(h, a);
        auto off = served(h);
        CHECK(off.size() == 1 && off[0].type == OFFER && off[0].yi == IP4(192, 168, 10, 5) && srv_stats(h).arp_req_tx == 0);
        CHECK(join(h, 0x60) == IP4(192, 168, 10, 5) && join(h, 0x61) == IP4(192, 168, 10, 11));
        CHECK(has_event(h.events(), "192.168.10.5 to 02:00:00:00:aa:60 (printer)"));  // the name of the configuration
        // The others share what is left of the range: two addresses, and never those two.
        const rte_be32_t x = join(h, 0x40), y = join(h, 0x41);
        CHECK(x && y && x != y && x != IP4(192, 168, 10, 11) && y != IP4(192, 168, 10, 11) && join(h, 0x42) == 0);
        // Which is what the statistics and the metrics give as the most it can lease: two of the range, two hosts of their own.
        CHECK(h.sh.cfg.dhcp_capacity(0) == 4);
        // Nobody else gets one by asking for it, at the start or as the address it remembers.
        Ask t;
        t.type = REQUEST;
        t.mac = 0x43;
        t.opt = {{50, ip_bytes(IP4(192, 168, 10, 5))}};
        ask(h, t);
        CHECK(served(h).size() == 1 && served(h)[0].type == NAK);
        h.clear();
        t.opt = {{50, ip_bytes(IP4(192, 168, 10, 11))}};
        ask(h, t);
        CHECK(served(h).size() == 1 && served(h)[0].type == NAK);
        h.clear();
        // The host itself, asking for another address than its own: refused, then given its own.
        t.mac = 0x60;
        t.opt = {{50, ip_bytes(IP4(192, 168, 10, 12))}};
        ask(h, t);
        CHECK(served(h).size() == 1 && served(h)[0].type == NAK);
        jump(h, 2000);
        const std::string list = h.ctl("leases");
        CHECK(list.find("lan  192.168.10.5  02:00:00:00:aa:60  printer  ") != std::string::npos &&
              list.find("(lan-dhcp-host)") != std::string::npos && ends_ok(list));
    }
    {   // A host with an address of its own asks for the rest (INFORM).
        Harness h(1, false, 1024, 65535, true, srv);
        Ask a;
        a.type = INFORM;
        a.mac = 0x25;
        a.ciaddr = a.sip = A;
        a.to = LAN_IP;
        ask(h, a);
        auto ack = served(h);
        CHECK(ack.size() == 1 && ack[0].type == ACK && ack[0].yi == 0 && ack[0].ci == A && ack[0].dip == A &&
              same_mac(ack[0].dmac, MAC(0x25)) && !opt_of(ack[0].opt, 51) && !opt_of(ack[0].opt, 58) &&
              opt_is(ack[0].opt, 1, ip_bytes(MASK24)) && opt_is(ack[0].opt, 3, ip_bytes(LAN_IP)) && opt_of(ack[0].opt, 6));
        // It made no lease.
        jump(h, 2000);
        CHECK(!h.sh.dhcpd_rows || h.sh.dhcpd_rows->empty());
    }
    {   // What the hosts are told: gateways, domain, further options, and what does not fit is left out.
        Harness h(1, false, 1024, 65535, true, [](Config& c) {
            must(conf(c, srv_args({"--lan-dhcp", "lan probe=0 dns=192.168.10.3 router=192.168.10.254,192.168.10.253 domain=home.example "
                                                 "opt=42=ip:192.168.10.5,ip:192.168.10.6 opt=26=hex:05dc lease=10m",
                                   "--lan-dhcp", "lan opt=43=hex:" BLOB250})), "told");
        });
        Ask a;
        ask(h, a);
        auto off = served(h);
        CHECK(off.size() == 1);
        if (off.size() != 1) return;
        const Opts& o = off[0].opt;
        CHECK(opt_is(o, 3, cat(ip_bytes(IP4(192, 168, 10, 254)), ip_bytes(IP4(192, 168, 10, 253)))) &&
              opt_is(o, 6, ip_bytes(IP4(192, 168, 10, 3))) && opt_is(o, 15, Bytes{'h', 'o', 'm', 'e', '.', 'e', 'x', 'a', 'm', 'p', 'l', 'e'}) &&
              opt_is(o, 42, cat(ip_bytes(IP4(192, 168, 10, 5)), ip_bytes(IP4(192, 168, 10, 6)))) && opt_is(o, 26, Bytes{0x05, 0xdc}) &&
              opt_is(o, 51, u32_bytes(600)));
        // A host that says nothing takes 576 bytes: the long option does not fit, the message does.
        CHECK(!opt_of(o, 43) && off[0].ip_len <= 576);
        // The gateways of the configuration are not given as addresses.
        const DhcpdPool& pool = h.w[0]->dhcpd()->pool[0];
        CHECK(pool.range.size() == 127 && pool.range[254 - 128].fixed && pool.range[253 - 128].fixed && !pool.range[252 - 128].fixed &&
              h.sh.cfg.dhcp_capacity(0) == 125);
        h.clear();
        a.opt = {{57, Bytes{0x05, 0xdc}}};
        ask(h, a);
        off = served(h);
        CHECK(off.size() == 1 && opt_of(off[0].opt, 43) && opt_of(off[0].opt, 43)->size() == 250 && off[0].ip_len <= 1500);
        h.clear();
        // router=none: no gateway at all.
        Harness g(1, false, 1024, 65535, true, [](Config& c) {
            must(conf(c, srv_args({"--lan-dhcp", "lan probe=0 router=none"})), "island");
        });
        ask(g, a);
        off = served(g);
        CHECK(off.size() == 1 && !opt_of(off[0].opt, 3) && !opt_of(off[0].opt, 6) && opt_of(off[0].opt, 1));
    }
    {   // dns=uplink: the servers the provider named in the lease of the uplink, once there is one.
        Harness h(2, false, 1024, 65535, true, [](Config& c) {
            must(conf(c, {"--lan-ip", "192.168.10.1/24", "--max-sessions", "4096", "--wan-ip", "dhcp", "--lan-dhcp", "lan probe=0"}), "dns");
        });
        CHECK(h.sh.cfg.dhcp_srv[0].dns_from == DhcpServer::DNS_UPLINK);
        Ask a;
        ask(h, a);
        auto off = served(h);
        // Nothing to tell yet, and a lease of a minute: the host asks again soon, and is told then.
        CHECK(off.size() == 1 && off[0].type == OFFER && !opt_of(off[0].opt, 6) && opt_is(off[0].opt, 3, ip_bytes(LAN_IP)) &&
              opt_is(off[0].opt, 51, u32_bytes(60)) && opt_is(off[0].opt, 58, u32_bytes(30)));
        const rte_be32_t mine = off.size() == 1 ? off[0].yi : 0;
        h.clear();
        a.type = REQUEST;
        a.opt = {{54, ip_bytes(LAN_IP)}, {50, ip_bytes(mine)}};
        ask(h, a);
        off = served(h);
        CHECK(off.size() == 1 && off[0].type == ACK && opt_is(off[0].opt, 51, u32_bytes(60)) && !opt_of(off[0].opt, 6));
        h.clear();
        CHECK(lease4(h, 0, LEASED, MASK22, SRV));
        h.clear();
        Ask r;
        r.type = REQUEST;
        r.ciaddr = r.sip = mine;
        r.to = LAN_IP;
        ask(h, r);
        off = served(h);
        CHECK(off.size() == 1 && off[0].type == ACK && opt_is(off[0].opt, 6, ip_bytes(IP4(9, 9, 9, 9))) &&
              opt_is(off[0].opt, 51, u32_bytes(43200)));
        // What the provider answers the router and what the hosts ask it do not get mixed up: one ring, two ways.
        CHECK(h.sh.cfg.wan[0].ip == LEASED && srv_stats(h).dhcpd_drop == 0);
    }
    {   // One subnet on two ports: every port hears the host, one answers; each host is told both gateways, in its own order.
        Harness h(2, false, 1024, 65535, true, [](Config& c) {
            must(conf(c, twin_args({"--lan-dhcp", "lan probe=0 dns=9.9.9.9"})), "twin server");
        });
        for (unsigned k = 0; k < 2; k++) {
            Ask a;
            a.mac = static_cast<uint8_t>(0x40 + k);
            const rte_be32_t want = IP4(192, 168, 10, 200 + k);
            a.opt = {{50, ip_bytes(want)}};
            for (unsigned n = 0; n < 2; n++) h.in(n, heard_on(h, n, mk_ask(h, a)));
            h.step();
            auto off = served(h);
            CHECK(off.size() == 1 && h.out.size() == 1 && left_on(h, h.out[0], 0) && off[0].sip == LAN_IP && off[0].yi == want &&
                  opt_is(off[0].opt, 54, ip_bytes(LAN_IP)));
            // An even address: 192.168.10.1 first; an odd one: 192.168.10.2 first.
            if (off.size() == 1)
                CHECK(opt_is(off[0].opt, 3, k ? cat(ip_bytes(LAN_IP2), ip_bytes(LAN_IP)) : cat(ip_bytes(LAN_IP), ip_bytes(LAN_IP2))));
            h.clear();
            // It takes the offer, heard by both ports again: one ACK.
            a.type = REQUEST;
            a.opt = {{54, ip_bytes(LAN_IP)}, {50, ip_bytes(want)}};
            for (unsigned n = 0; n < 2; n++) h.in(n, heard_on(h, n, mk_ask(h, a)));
            h.step();
            off = served(h);
            CHECK(off.size() == 1 && off[0].type == ACK && off[0].yi == want && left_on(h, h.out[0], 0));
            h.clear();
        }
        CHECK(srv_stats(h).dhcpd_rx == 4 && srv_stats(h).not_for_us == 4);  // the copies the second port heard
        // Neither address of the router is ever given.
        CHECK(h.w[0]->dhcpd()->pool[0].range.size() == 127 && !h.w[0]->dhcpd()->pool[0].range[0].fixed);
    }
    {   // A server on a network of its own VLAN, none on the untagged one.
        Harness h(1, false, 1024, 65535, true, [](Config& c) {
            must(conf(c, srv_args({"--lan-net", "20=192.168.20.1/24 name=iot", "--lan-dhcp", "iot probe=0 range=192.168.20.50-192.168.20.60"})),
                 "vlan");
        });
        Ask a;
        rte_mbuf* m = tagged(mk_ask(h, a), 20);
        m->port = 0;
        h.in(0, m);
        h.step();
        auto off = served(h);
        CHECK(off.size() == 1 && off[0].tci == 20 && off[0].type == OFFER && off[0].sip == IP4(192, 168, 20, 1) &&
              host_byte(off[0].yi) >= 50 && host_byte(off[0].yi) <= 60 && opt_is(off[0].opt, 3, ip_bytes(IP4(192, 168, 20, 1))) &&
              opt_is(off[0].opt, 28, ip_bytes(IP4(192, 168, 20, 255))));
        h.clear();
        // The same question on the network without a server: not the router's business, as before there was a server.
        const uint64_t before = h.total().not_for_us;
        ask(h, a);
        CHECK(h.out.empty() && h.total().not_for_us == before + 1 && srv_stats(h).dhcpd_rx == 1);
        // And a renewal sent to the router there is not taken either.
        Ask r;
        r.type = REQUEST;
        r.mac = 0x25;
        r.ciaddr = r.sip = A;
        r.to = LAN_IP;
        ask(h, r);
        CHECK(h.out.empty() && srv_stats(h).dhcpd_rx == 1);
    }
    {   // LAN networks on VLANs, each with a server of its own: untagged, VLAN 20 with priority 3, and the stacked pair 7.30.
        auto nets = [](Config& c) {
            must(conf(c, srv_args({"--lan-net", "20:3=192.168.20.1/24 name=iot", "--lan-net", "7.30=10.30.0.1/16 name=lab",
                                   "--lan-dhcp", "lan dns=9.9.9.9", "--lan-dhcp",
                                   "iot range=192.168.20.50-192.168.20.60 dns=192.168.20.1 lease=1h", "--lan-dhcp",
                                   "lab probe=0 router=none"})), "vlans");
        };
        Harness h(1, false, 1024, 65535, true, nets);
        const rte_be32_t IOT_IP = IP4(192, 168, 20, 1), LAB_IP = IP4(10, 30, 0, 1);
        const int IOT_TAG = 3 << 13 | 20;
        const Dhcpd* d = h.w[0]->dhcpd();
        CHECK(d && d->pool.size() == 3 && d->pool[2].range.size() == 32767 && h.sh.cfg.dhcp_srv[2].first == IP4(10, 30, 128, 0) &&
              h.sh.cfg.dhcp_srv[2].last == IP4(10, 30, 255, 254));
        // On VLAN 20: the question by ARP and every answer carry the tag of that network, and say what that network has.
        Ask a;
        ask_on(h, 1, a);
        int tci = 0;
        const rte_be32_t iot = arp_asked(h, tci);
        CHECK(tci == IOT_TAG && h.sh.cfg.lan[1].has(iot) && host_byte(iot) >= 50 && host_byte(iot) <= 60);
        h.clear();
        jump(h, 500);
        auto off = served(h);
        CHECK(off.size() == 1 && off[0].type == OFFER && off[0].tci == IOT_TAG && off[0].outer == -1 && off[0].yi == iot &&
              off[0].sip == IOT_IP && off[0].dip == iot && opt_is(off[0].opt, 54, ip_bytes(IOT_IP)) &&
              opt_is(off[0].opt, 3, ip_bytes(IOT_IP)) && opt_is(off[0].opt, 6, ip_bytes(IOT_IP)) && opt_is(off[0].opt, 1, ip_bytes(MASK24)) &&
              opt_is(off[0].opt, 28, ip_bytes(IP4(192, 168, 20, 255))) && opt_is(off[0].opt, 51, u32_bytes(3600)));
        h.clear();
        a.type = REQUEST;
        a.opt = {{54, ip_bytes(IOT_IP)}, {50, ip_bytes(iot)}};
        ask_on(h, 1, a);
        auto ack = served(h);
        CHECK(ack.size() == 1 && ack[0].type == ACK && ack[0].tci == IOT_TAG && ack[0].yi == iot);
        CHECK(has_event(h.events(), ("DHCP server, iot: 192.168.20." + std::to_string(host_byte(iot)) + " to 02:00:00:00:aa:40, lease 3600 s").c_str()));
        h.clear();
        // The same machine on the untagged network too: another lease, of that network, without a tag.
        Ask b;
        ask_on(h, 0, b);
        const rte_be32_t lan = arp_asked(h, tci);
        CHECK(tci == -1 && h.sh.cfg.lan[0].has(lan) && host_byte(lan) >= 128);
        h.clear();
        jump(h, 500);
        off = served(h);
        CHECK(off.size() == 1 && off[0].tci == -1 && off[0].yi == lan && off[0].sip == LAN_IP && opt_is(off[0].opt, 3, ip_bytes(LAN_IP)) &&
              opt_is(off[0].opt, 6, ip_bytes(IP4(9, 9, 9, 9))) && opt_is(off[0].opt, 51, u32_bytes(43200)));
        h.clear();
        b.type = REQUEST;
        b.opt = {{54, ip_bytes(LAN_IP)}, {50, ip_bytes(lan)}};
        ask_on(h, 0, b);
        CHECK(served(h).size() == 1 && served(h)[0].type == ACK && served(h)[0].yi == lan);
        h.clear();
        // The REQUEST that took the offer of VLAN 20, heard on the untagged network: it names another server, nothing is said.
        ask_on(h, 0, a);
        CHECK(served(h).empty());
        // A renewal on the VLAN, sent to the router's address there: answered there.
        Ask r;
        r.type = REQUEST;
        r.ciaddr = r.sip = iot;
        r.to = IOT_IP;
        ask_on(h, 1, r);
        ack = served(h);
        CHECK(ack.size() == 1 && ack[0].type == ACK && ack[0].tci == IOT_TAG && ack[0].yi == iot && ack[0].dip == iot &&
              same_mac(ack[0].dmac, MAC(0x40)) && ack[0].sip == IOT_IP);
        h.clear();
        // The same renewal without the tag: an address of another network has nothing to say here.
        const uint64_t spoof = srv_stats(h).spoof, rx = srv_stats(h).dhcpd_rx;
        ask_on(h, 0, r);
        CHECK(h.out.empty() && srv_stats(h).spoof == spoof + 1 && srv_stats(h).dhcpd_rx == rx);
        // A host that comes to a network with the address it had on another is told no, by the server of the network it is on.
        Ask moved;
        moved.type = REQUEST;
        moved.mac = 0x41;
        moved.opt = {{50, ip_bytes(IP4(192, 168, 20, 55))}};
        ask_on(h, 0, moved);
        auto nak = served(h);
        CHECK(nak.size() == 1 && nak[0].type == NAK && nak[0].tci == -1 && nak[0].sip == LAN_IP && opt_is(nak[0].opt, 54, ip_bytes(LAN_IP)));
        h.clear();
        moved.opt = {{50, ip_bytes(IP4(192, 168, 10, 200))}};
        ask_on(h, 1, moved);
        nak = served(h);
        CHECK(nak.size() == 1 && nak[0].type == NAK && nak[0].tci == IOT_TAG && nak[0].sip == IOT_IP && opt_is(nak[0].opt, 54, ip_bytes(IOT_IP)));
        h.clear();
        // Someone on the VLAN uses an address without a lease and says so on the VLAN: left alone, as on any network.
        Ask c2;
        c2.mac = 0x45;
        ask_on(h, 1, c2);
        const rte_be32_t taken = arp_asked(h, tci);
        CHECK(tci == IOT_TAG && taken && taken != iot);
        h.clear();
        h.in(0, tagged(mk_arp(taken, IOT_IP, 0x77), 20));
        h.clear();
        h.events();
        jump(h, 500);
        const rte_be32_t next = arp_asked(h, tci);
        CHECK(tci == IOT_TAG && next && next != taken && next != iot && has_event(h.events(), "DHCP server, iot: 192.168.20."));
        h.clear();
        // On the stacked pair: both tags on the answer; no gateway there (router=none).
        Ask l;
        l.mac = 0x44;
        ask_on(h, 2, l);
        off = served(h);
        CHECK(off.size() == 1 && off[0].type == OFFER && off[0].outer == 7 && off[0].tci == 30 && off[0].sip == LAB_IP &&
              h.sh.cfg.lan[2].has(off[0].yi) && (rte_be_to_cpu_32(off[0].yi) & 0xffff) >= 0x8000 && !opt_of(off[0].opt, 3) &&
              opt_is(off[0].opt, 1, ip_bytes(IP4(255, 255, 0, 0))) && opt_is(off[0].opt, 28, ip_bytes(IP4(10, 30, 255, 255))) &&
              opt_is(off[0].opt, 54, ip_bytes(LAB_IP)));
        const rte_be32_t lab = off.size() == 1 ? off[0].yi : 0;
        h.clear();
        l.type = REQUEST;
        l.opt = {{54, ip_bytes(LAB_IP)}, {50, ip_bytes(lab)}};
        ask_on(h, 2, l);
        ack = served(h);
        CHECK(ack.size() == 1 && ack[0].type == ACK && ack[0].outer == 7 && ack[0].tci == 30 && ack[0].yi == lab);
        h.clear();
        // A tag that is no network's: nobody's business.
        const uint64_t wrong = srv_stats(h).wrong_vlan;
        h.in(0, tagged(mk_ask(h, Ask{}), 99));
        h.step();
        CHECK(h.out.empty() && srv_stats(h).wrong_vlan == wrong + 1);
        // The list, the file and a restart keep the networks apart, by their names.
        jump(h, 2000);
        const std::string list = h.ctl("leases");
        const size_t at_lan = list.find("lan  192.168.10."), at_iot = list.find("iot  192.168.20."), at_lab = list.find("lab  10.30.");
        CHECK(ends_ok(list) && at_lan != std::string::npos && at_iot != std::string::npos && at_lab != std::string::npos &&
              at_lan < at_iot && at_iot < at_lab);
        CHECK(h.sh.dhcpd_rows && h.sh.dhcpd_rows->size() == 3);
        const std::string text = h.sh.dhcpd_rows ? dhcpd_text(h.sh.cfg, *h.sh.dhcpd_rows, h.now, 1765620000) : std::string();
        CHECK(text.find("host iot address 192.168.20.") != std::string::npos && text.find("host lab address 10.30.") != std::string::npos);
        Harness again(1, false, 1024, 65535, true, nets);
        std::vector<std::string> notes;
        CHECK(again.w[0]->dhcpd_restore(dhcpd_parse(text, again.sh.cfg, again.now, 1765620000 + 60, notes), again.now) == 3 && notes.empty());
        Ask back;
        back.type = REQUEST;
        back.opt = {{50, ip_bytes(iot)}};
        ask_on(again, 1, back);
        ack = served(again);
        CHECK(ack.size() == 1 && ack[0].type == ACK && ack[0].tci == IOT_TAG && ack[0].yi == iot);
        again.clear();
        // Its address of the VLAN is not one it can ask for on the untagged network, where it has another.
        ask_on(again, 0, back);
        CHECK(served(again).size() == 1 && served(again)[0].type == NAK && served(again)[0].tci == -1);
    }
    {   // The network of lan-ip itself on a VLAN (lan-vlan): served with its tag, and only with it.
        Harness h(1, false, 1024, 65535, true, [](Config& c) {
            must(conf(c, srv_args({"--lan-vlan", "10:5", "--lan-dhcp", "lan probe=0 dns=9.9.9.9"})), "lan-vlan");
        });
        Ask a;
        ask_on(h, 0, a);
        auto off = served(h);
        CHECK(off.size() == 1 && off[0].type == OFFER && off[0].tci == (5 << 13 | 10) && off[0].sip == LAN_IP &&
              opt_is(off[0].opt, 3, ip_bytes(LAN_IP)));
        h.clear();
        const uint64_t wrong = srv_stats(h).wrong_vlan;
        ask(h, a);  // without the tag
        CHECK(h.out.empty() && srv_stats(h).wrong_vlan == wrong + 1 && srv_stats(h).dhcpd_rx == 1);
    }
    {   // What is not a request the server answers, and a host that floods.
        Harness h(2, false, 1024, 65535, true, srv_now);
        Ask relay;
        relay.giaddr = IP4(192, 168, 10, 9);
        ask(h, relay);
        Ask reply;
        reply.op = 2;
        ask(h, reply);
        Ask cookie;
        cookie.cookie = 0x11223344;
        ask(h, cookie);
        Ask typeless;
        typeless.type = 0;
        ask(h, typeless);
        rte_mbuf* m = mk_ask(h, Ask{});
        l4h(m)[UDP_CSUM] ^= 0x55;
        nic_rx(h, LAN, m);
        h.step();
        CHECK(served(h).empty() && h.out.empty() && srv_stats(h).dhcpd_drop == 5 && srv_stats(h).dhcpd_tx == 0);
        // A frame to everyone that holds a packet for someone else; a hardware address that is no host's.
        Ask other;
        other.to = IP4(192, 168, 10, 77);
        other.everyone = true;
        ask(h, other);
        Ask group;
        group.group = true;
        ask(h, group);
        CHECK(served(h).empty() && h.out.empty() && srv_stats(h).dhcpd_drop == 7 && srv_stats(h).dhcpd_rx == 1);
        h.advance(1000);
        for (unsigned i = 0; i < 20; ++i) h.in(1, mk_ask(h, Ask{}));
        h.step();
        CHECK(srv_stats(h).dhcpd_drop == 7 + 4 && srv_stats(h).dhcpd_rx == 1 + 16);
        h.clear();
        // Two hundred requests of a worker in a second reach the server, the rest of that second do not.
        h.advance(5000);
        for (unsigned i = 0; i < 260; i++) {
            Ask a;
            a.mac = static_cast<uint8_t>(i);
            a.xid = i;
            h.in(1, mk_ask(h, a));
            if (i % 16 == 15) h.step();
        }
        h.step();
        WorkerStats t = srv_stats(h);
        CHECK(t.dhcpd_drop == 7 + 4 + 60 && t.dhcpd_rx == 1 + 16 + 200 && h.total().handoff_drop == 0);
        h.advance(1000);
        h.clear();
        ask(h, Ask{});
        CHECK(served(h).size() == 1);
    }
    {   // The file of leases: its text, and what a router that starts again takes from it.
        Config c;
        must(conf(c, srv_args({"--lan-net", "20=192.168.20.1/24 name=iot", "--lan-dhcp", "lan lease=1h", "--lan-dhcp", "iot",
                               "--lan-dhcp-host", "02:00:00:00:aa:60 192.168.10.5 printer"})), "file");
        const uint64_t now = 5000000;
        const int64_t wall = 1765620000;
        DhcpdRows rows;
        rows.push_back({0, false, IP4(192, 168, 10, 137), MAC(0x40), std::string("\x01\x02\x00\x00\x00\xaa\x40", 7), "laptop", now + 1800000});
        rows.push_back({1, false, IP4(192, 168, 20, 200), MAC(0x41), std::string("\xff\x00\x01\x02\x03", 5), "", now - 60000});
        rows.push_back({0, true, IP4(192, 168, 10, 5), MAC(0x60), std::string("\x01\x02\x00\x00\x00\xaa\x60", 7), "printer", now + 600000});
        const std::string text = dhcpd_text(c, rows, now, wall);
        CHECK(text.find("written 1765620000\n") != std::string::npos);
        CHECK(text.find("host lan address 192.168.10.137 mac 02:00:00:00:aa:40 id 0102000000aa40 until 1765621800 name laptop\n") != std::string::npos);
        CHECK(text.find("host iot address 192.168.20.200 mac 02:00:00:00:aa:41 id ff00010203 until 1765620000\n") != std::string::npos);
        CHECK(text.find("host lan address 192.168.10.5 ") < text.find("host lan address 192.168.10.137 "));  // by network, then address
        // Read ten minutes later, on a clock that started anew.
        std::vector<std::string> notes;
        DhcpdRows back = dhcpd_parse(text, c, 1000, wall + 600, notes);
        CHECK(notes.empty() && back.size() == 3);
        if (back.size() == 3) {
            CHECK(back[0].ip == IP4(192, 168, 10, 5) && back[0].end == 1000 + 0 && back[0].name == "printer");  // ran out meanwhile: kept, as run out
            CHECK(back[1].ip == IP4(192, 168, 10, 137) && back[1].end == 1000 + 1200000 && back[1].name == "laptop" &&
                  same_mac(back[1].mac, MAC(0x40)) && back[1].id == rows[0].id && back[1].net == 0);
            CHECK(back[2].net == 1 && back[2].ip == IP4(192, 168, 20, 200) && back[2].end <= 1000 && back[2].id == rows[1].id);
        }
        // A clock set back since: never more than a lease of the network lasts.
        back = dhcpd_parse(text, c, 1000, wall, notes);
        CHECK(back.size() == 3 && back[1].end == 1000 + 1800000);
        std::string far = text;
        far.replace(far.find("1765621800"), 10, "1795621800");
        back = dhcpd_parse(far, c, 1000, wall, notes);
        CHECK(back.size() == 3 && back[1].end == 1000 + 3600000 && notes.empty());
        // A clock before the moment the file was written; no such moment; lines that are no leases; a network without a server now.
        CHECK(dhcpd_parse(text, c, 1000, wall - 5, notes).empty() && notes.size() == 1 && notes[0].find("after what the clock") != std::string::npos);
        notes.clear();
        CHECK(dhcpd_parse("host lan address 192.168.10.137 mac 02:00:00:00:aa:40 id 01 until 5\n", c, 1000, wall, notes).empty() && notes.size() == 1);
        notes.clear();
        back = dhcpd_parse("written 1765620000\nhost lan address 192.168.99.1 mac 02:00:00:00:aa:40 id 01 until 1765621800\n"
                           "host lan address 192.168.10.140 mac nobody id 01 until 1765621800\nsomething else\n"
                           "host lan address 192.168.10.141 mac 02:00:00:00:aa:40 id zz until 1765621800\n"
                           "host guests address 192.168.30.7 mac 02:00:00:00:aa:40 id 01 until 1765621800\n"
                           "host lan address 192.168.10.142 mac 02:00:00:00:aa:42 id 0142 until 1765621800 name bad;name\n",
                           c, 1000, wall, notes);
        CHECK(back.size() == 1 && back[0].ip == IP4(192, 168, 10, 142) && back[0].name.empty() && notes.size() == 2 &&
              notes[0].find("4 line(s) cannot be read") == 0 && notes[1].find("1 lease(s) of a network that has no DHCP server") == 0);
        CHECK(dhcpd_parse("", c, 1000, wall, notes).empty() && dhcpd_parse(dhcpd_text(c, {}, now, wall), c, 1000, wall, notes).empty());
    }
    {   // A router that starts again with the leases of its last run.
        auto setup = [](Config& c) {
            must(conf(c, srv_args({"--lan-dhcp", "lan dns=9.9.9.9 range=192.168.10.100-192.168.10.110", "--lan-dhcp-host",
                                   "02:00:00:00:aa:60 192.168.10.5 printer"})), "again");
        };
        DhcpdRows rows;
        const std::string text = [&] {
            Harness h(1, false, 1024, 65535, true, setup);
            join(h, 0x40, {{12, Bytes{'p', 'c'}}});
            join(h, 0x41);
            join(h, 0x60);
            jump(h, 2000);
            rows = *h.sh.dhcpd_rows;
            return dhcpd_text(h.sh.cfg, rows, h.now, 1765620000);
        }();
        CHECK(rows.size() == 3);
        Harness h(1, false, 1024, 65535, true, setup);
        std::vector<std::string> notes;
        DhcpdRows last = dhcpd_parse(text, h.sh.cfg, h.now, 1765620000 + 3600, notes);
        last.push_back({0, false, IP4(192, 168, 10, 50), MAC(0x70), "\x01zzzzzz", "", h.now + 1000});   // not in the range any more
        rte_be32_t nobodys = 0;  // an address of the range that was nobody's
        for (unsigned b = 100; b <= 110 && !nobodys; b++) {
            bool used = false;
            for (const DhcpdRow& r : rows) used = used || r.ip == IP4(192, 168, 10, b);
            if (!used) nobodys = IP4(192, 168, 10, b);
        }
        last.push_back({0, false, nobodys, MAC(0x60), "\x01yyyyyy", "", h.now + 1000});  // a host that has its own address now
        last.push_back({0, false, last[1].ip, MAC(0x71), "\x01xxxxxx", "", h.now + 1000});              // an address twice
        CHECK(h.w[0]->dhcpd_restore(last, h.now) == 3);
        // The main lcore has them at once: the file it writes at the start is the one it read.
        CHECK(h.sh.dhcpd_rows && h.sh.dhcpd_rows->size() == 3);
        rte_be32_t pc = 0, other = 0;
        for (const DhcpdRow& r : rows) {
            if (r.name == "pc") pc = r.ip;
            else if (!r.fixed) other = r.ip;
        }
        // The host that comes back with its address is confirmed, without any question.
        Ask r;
        r.type = REQUEST;
        r.opt = {{50, ip_bytes(pc)}};
        ask(h, r);
        auto ack = served(h);
        CHECK(pc && ack.size() == 1 && ack[0].type == ACK && ack[0].yi == pc && srv_stats(h).arp_req_tx == 0);
        h.clear();
        CHECK(h.events().empty());  // the lease still ran: not news
        // Another host cannot have it, nor the second one's; a new host gets a third address.
        Ask x;
        x.type = REQUEST;
        x.mac = 0x45;
        x.opt = {{50, ip_bytes(other)}};
        ask(h, x);
        CHECK(served(h).size() == 1 && served(h)[0].type == NAK);
        const rte_be32_t fresh = join(h, 0x46);
        CHECK(fresh && fresh != pc && fresh != other);
        // The second host asks from the start: the address it had.
        Ask d;
        d.mac = 0x41;
        ask(h, d);
        auto off = served(h);
        CHECK(off.size() == 1 && off[0].yi == other && srv_stats(h).arp_req_tx == 1);  // one question: for the new host's address
    }
    {   // The metrics and the list.
        Harness h(1, false, 1024, 65535, true, srv_now);
        join(h, 0x40);
        MetricsInput in;
        in.cfg = &h.sh.cfg;
        h.w[0]->publish_stats();
        in.workers.push_back(h.w[0]->stats.read());
        in.dhcp_leases[0] = 1;
        const std::string j = otlp_metrics_json(in);
        CHECK(j.find("\"natrouter.dhcp.leases\"") != std::string::npos && j.find("\"natrouter.dhcp.leases.limit\"") != std::string::npos &&
              j.find("\"asInt\":\"127\"") != std::string::npos && j.find("dhcpd_rx") != std::string::npos &&
              j.find("dhcpd_full") != std::string::npos);
        Harness plain(1);
        CHECK(is_error(plain.ctl("leases")) && !plain.w[0]->dhcpd());
        MetricsInput none;
        none.cfg = &plain.sh.cfg;
        CHECK(otlp_metrics_json(none).find("natrouter.dhcp.leases") == std::string::npos);
    }
}

// ---- waiting for an interrupt (idle.hpp, Waiter) ---------------------------------

static void test_idle_wait() {
    auto ms_since = [](uint64_t t0) { return (clock_ns() - t0) / 1000000; };
    {   // One waiter: what ends its wait.
        Waiter w;
        CHECK(!w.usable() && !w.waiting());
        w.wake();  // not open: nobody to wake
        CHECK(w.open() && w.usable() && !w.waiting());
        uint64_t t0 = clock_ns();
        w.arm();
        CHECK(w.waiting());
        CHECK(!w.wait(30) && ms_since(t0) >= 29 && ms_since(t0) < 2000);  // nothing: its time runs out
        w.disarm();
        CHECK(!w.waiting());
        // A wake-up while it does not wait is not kept for later: the next wait is a whole one.
        w.wake();
        t0 = clock_ns();
        w.arm();
        CHECK(!w.wait(30) && ms_since(t0) >= 29);
        w.disarm();
        // One that comes after "about to wait" and before the wait is not lost: the wait is over at once.
        w.arm();
        w.wake();
        CHECK(!w.waiting());
        w.wake();  // a second one finds nobody waiting
        t0 = clock_ns();
        CHECK(w.wait(2000) && ms_since(t0) < 1000);
        w.disarm();
        // And it is used up by that wait.
        t0 = clock_ns();
        w.arm();
        CHECK(!w.wait(30) && ms_since(t0) >= 29);
        w.disarm();
        w.close();
        CHECK(!w.usable());
        w.wake();
        CHECK(w.open());  // and can be opened again
    }
    {   // From another thread, in the middle of a wait.
        Waiter w;
        CHECK(w.open());
        std::atomic<int> state{0};
        uint64_t took = 0;
        bool woken = false;
        std::thread t([&] {
            w.arm();
            state = 1;
            const uint64_t t0 = clock_ns();
            woken = w.wait(5000);
            took = ms_since(t0);
            w.disarm();
        });
        while (state != 1) usleep(100);
        usleep(20000);
        w.wake();
        t.join();
        CHECK(woken && took >= 10 && took < 3000);
    }
    {   // Nothing is lost between the last look and the wait (idle.hpp). One
        // thread leaves an item in a ring and wakes; the other says it is
        // about to wait, looks once more and waits. An item left lying for
        // the whole of a wait would be a wake-up lost. Each item comes as
        // the other thread has taken the one before and is about to wait, a
        // little sooner or later each time, and no further item comes to its
        // rescue.
        //
        // This shows the order holds as written; it does not show what the
        // barrier in wake() is for. Without it the two sides must meet
        // within some tens of nanoseconds for an item to be lost, and no
        // timing tried here made that happen in this test (2026-12-15). A
        // model of the two sides alone lost 5 items of 39540 in one run and
        // 1 of 60000 in another without the barrier, none in eleven more,
        // and none in four runs with it.
        rte_ring* ring = rte_ring_create("t_wait_ring", 1024, SOCKET_ID_ANY, RING_F_SP_ENQ | RING_F_SC_DEQ);
        Waiter w;
        CHECK(ring && w.open());
        const uintptr_t N = 60000;
        std::atomic<uintptr_t> taken{0};
        std::atomic<bool> stop{false};
        std::thread prod([&] {
            uint64_t x = 0x9e3779b97f4a7c15ull;
            volatile uintptr_t seen = 0;
            for (uintptr_t i = 1; i <= N; i++) {
                // The flag is kept at hand meanwhile, as a worker that passes
                // packets on at every round has it: read from its own cache,
                // it is read before the item can be seen by the other thread.
                while (taken.load(std::memory_order_relaxed) != i - 1 && !stop.load(std::memory_order_relaxed)) seen = seen + w.waiting();
                x ^= x << 13; x ^= x >> 7; x ^= x << 17;
                for (unsigned k = x & 31; k; k--) {
                    seen = seen + w.waiting();
                    rte_pause();
                }
                if (stop.load(std::memory_order_relaxed)) break;
                rte_ring_sp_enqueue(ring, reinterpret_cast<void*>(i));
                w.wake();
            }
        });
        uintptr_t got = 0, waits = 0, lost = 0;
        uint64_t y = 0x2545f4914f6cdd1dull;
        bool order = true;
        const uint64_t t0 = clock_ns();
        while (got < N && !lost && ms_since(t0) < 60000) {
            void* p;
            if (rte_ring_sc_dequeue(ring, &p) == 0) {
                order = order && reinterpret_cast<uintptr_t>(p) == got + 1;
                taken.store(++got, std::memory_order_relaxed);
                y ^= y << 13; y ^= y >> 7; y ^= y << 17;
                for (unsigned k = y & 31; k; k--) rte_pause();  // a little sooner or later, on this side too
                continue;
            }
            w.arm();
            if (!rte_ring_empty(ring)) {  // the last look found something
                w.disarm();
                continue;
            }
            waits++;
            if (!w.wait(300) && !rte_ring_empty(ring)) lost++;
            w.disarm();
        }
        stop.store(true);  // after a loss: the rest would only be more of them
        prod.join();
        CHECK(lost == 0);
        CHECK((got == N || lost) && order);
        CHECK(waits > 1000);  // the test did wait: it is not a test of a ring that is never empty
        rte_ring_free(ring);
    }
    {   // Workers: who leaves work for another lcore wakes it, and nobody else.
        Harness h(4);
        h.sh.intr = true;
        for (unsigned i = 0; i < 4; i++) CHECK(h.sh.wait[i].open());
        CHECK(h.sh.wait[WAIT_SHAPER].open());
        auto all_wait = [&h] {
            for (unsigned i = 0; i < 4; i++) h.sh.wait[i].arm();
            h.sh.wait[WAIT_SHAPER].arm();
        };
        auto waiting = [&h] {  // one bit per worker, bit 4 for the shaper
            unsigned m = 0;
            for (unsigned i = 0; i < 4; i++) m |= static_cast<unsigned>(h.sh.wait[i].waiting()) << i;
            return m | static_cast<unsigned>(h.sh.wait[WAIT_SHAPER].waiting()) << 4;
        };
        const unsigned owner = h.sh.steer.inside(A, RTE_BE16(5000));
        // A packet its own worker receives stays there: nobody is woken.
        all_wait();
        rte_mbuf* m = mk_udp(h, LAN, 0x25, A, 5000, R1, 53);
        h.w[owner]->burst(&m, 1, h.now);
        h.w[owner]->flush();
        CHECK(h.out.size() == 1 && waiting() == 0x1f);
        h.clear();
        // Received by another worker, it is passed to its owner, which is woken: that one and no other.
        const unsigned other = (owner + 1) % 4;
        m = mk_udp(h, LAN, 0x25, A, 5000, R1, 53);
        h.w[other]->burst(&m, 1, h.now);
        CHECK(waiting() == 0x1f);  // still in the worker's own buffer
        h.w[other]->flush();
        CHECK(waiting() == (0x1fu & ~(1u << owner)));
        uint64_t t0 = clock_ns();
        CHECK(h.sh.wait[owner].wait(2000) && ms_since(t0) < 1000);  // its wait is over at once
        CHECK(h.w[owner]->drain_handoff(h.now) == 1);
        h.w[owner]->flush();
        CHECK(h.out.size() == 1);
        h.clear();
        // Where no lcore waits for an interrupt, nobody is woken either.
        h.sh.intr = false;
        all_wait();
        m = mk_udp(h, LAN, 0x25, A, 5000, R1, 53);
        h.w[other]->burst(&m, 1, h.now);
        h.w[other]->flush();
        CHECK(waiting() == 0x1f);
        h.pump();
        h.clear();
        h.sh.intr = true;
        // A packet left for the shaper wakes the shaper.
        rte_ring* up = rte_ring_create("t_wait_shape", 64, SOCKET_ID_ANY, RING_F_SP_ENQ | RING_F_SC_DEQ);
        h.sh.cfg.wan[0].shape_bps[WAN] = 50000000;
        for (unsigned i = 0; i < 4; i++) h.sh.shape[i][WAN] = up;
        all_wait();
        m = mk_udp(h, LAN, 0x25, A, 5000, R1, 53);
        h.w[owner]->burst(&m, 1, h.now);
        CHECK(waiting() == 0x1f);
        h.w[owner]->flush();
        CHECK(h.out.empty() && rte_ring_count(up) == 1 && waiting() == 0x0f);
        void* held = nullptr;
        if (rte_ring_dequeue(up, &held) == 0) rte_pktmbuf_free(static_cast<rte_mbuf*>(held));
        h.sh.cfg.wan[0].shape_bps[WAN] = 0;
        for (unsigned i = 0; i < 4; i++) h.sh.shape[i][WAN] = nullptr;
        rte_ring_free(up);
        for (Waiter& x : h.sh.wait) x.disarm();
    }
    {   // What a host asks the router's DHCP server is worker 0's: the worker that received it wakes worker 0.
        Harness h(4, false, 1024, 65535, true, srv);
        h.sh.intr = true;
        for (unsigned i = 0; i < 4; i++) CHECK(h.sh.wait[i].open());
        for (unsigned rx : {0u, 2u, 3u}) {  // the worker the frame is received by (the NIC gives them all to one)
            for (unsigned i = 0; i < 4; i++) h.sh.wait[i].arm();
            Ask a;
            a.mac = static_cast<uint8_t>(0x40 + rx);
            rte_mbuf* m = mk_ask(h, a);
            h.w[rx]->burst(&m, 1, h.now);
            h.w[rx]->flush();
            CHECK(h.sh.wait[0].waiting() == (rx == 0));  // worker 0 has it already, or is woken for it
            for (unsigned i = 1; i < 4; i++) CHECK(h.sh.wait[i].waiting());
            h.step();
            CHECK(!h.out.empty());  // the server's question by ARP before it offers: the request reached it
            h.clear();
        }
        for (Waiter& x : h.sh.wait) x.disarm();
    }
    {   // A change of the settings (Shared::change) does not wait for a worker's wait to run out: it ends it.
        Harness h(2);
        h.sh.intr = true;
        CHECK(h.sh.wait[1].open());
        std::atomic<int> state{0};
        std::thread t([&] {  // worker 1, as Worker::run goes: about to wait, a last look at the pause, the wait, the pause again
            h.sh.in_run[1].store(true);
            h.sh.wait[1].arm();
            state = 1;
            if (!(h.sh.pause_seq.load() & 1)) h.sh.wait[1].wait(5000);
            h.sh.wait[1].disarm();
            const uint32_t seq = h.sh.pause_seq.load();
            if (seq & 1) {
                h.sh.pause_ack[1].store(seq);
                while (h.sh.pause_seq.load() == seq) rte_pause();
            }
            h.sh.in_run[1].store(false);
        });
        while (state != 1) usleep(100);
        usleep(20000);  // it waits
        const uint64_t t0 = clock_ns();
        bool written = false;
        h.sh.change(0, [&] { written = true; });
        const uint64_t took = ms_since(t0);
        t.join();
        CHECK(written && took < 2500);  // not the 5 s the wait had left
    }
    {   // A worker that holds a packet for a neighbour, or looks at its sessions again, needs rounds of its own: it does not wait.
        Harness h(1);
        CHECK(h.w[0]->settled());
        const rte_be32_t far = IP4(203, 0, 113, 50);  // on the WAN subnet, not known yet
        h.in(0, mk_udp(h, LAN, 0x25, A, 5000, far, 1));
        CHECK(h.total().neigh_wait == 1 && !h.w[0]->settled());
        h.clear();
        h.in(0, mk_arp_reply(h, far, 0x50));
        CHECK(h.out.size() == 1 && h.w[0]->settled());
        h.clear();
        CHECK(h.ctl("fw add out deny udp to any port 9") == "ok\n");
        CHECK(h.w[0]->reviewing() && !h.w[0]->settled());
        h.review();
        CHECK(!h.w[0]->reviewing() && h.w[0]->settled());
    }
    {   // The expiry goes one step per millisecond seen. A worker that looks
        // every 10 ms would take ten times its 8 s to go round a table; with
        // the steps of the milliseconds each wait jumped over, it does not.
        for (int caught_up = 0; caught_up < 2; caught_up++) {
            Harness h(1, false, 1024, 65535, true, [](Config& c) { c.max_sessions = 65536; });
            for (int i = 0; i < 100; i++) h.w[0]->nat.expire(++h.now);  // the scan is past the first sessions of the table
            h.in(0, mk_udp(h, LAN, 0x25, A, 5000, R1, 53));
            h.clear();
            CHECK(h.sessions() == 1);
            h.advance(31000);  // unanswered: forgotten after 30 s, at the scan's next pass
            for (int i = 0; i < 900 && h.sessions(); i++) {  // 9 s of a look every 10 ms
                const uint64_t before = h.now;
                h.now += 10;
                if (caught_up) h.w[0]->expire_missed(before, h.now);
                h.w[0]->nat.expire(h.now);
            }
            CHECK(h.sessions() == (caught_up ? 0u : 1u));
        }
        // A wait that came back late is made up for by its longest time, not more.
        Harness h(1, false, 1024, 65535, true, [](Config& c) { c.max_sessions = 65536; });
        for (int i = 0; i < 100; i++) h.w[0]->nat.expire(++h.now);
        h.in(0, mk_udp(h, LAN, 0x25, A, 5000, R1, 53));
        h.clear();
        h.advance(31000);
        h.w[0]->expire_missed(h.now, h.now + 3600000);
        CHECK(h.sessions() == 1);
    }
    // The interrupt of a queue, found in the kernel's list by the name
    // vfio-pci gives it, and moved to the processor of its lcore.
    {
        const std::string list =
            "            CPU0       CPU1       CPU2       CPU3\n"
            "   8:          0          0          0          0  IR-IO-APIC    8-edge      rtc0\n"
            " 163:          0          1          0          0  IR-PCI-MSIX-0000:04:00.0    0-edge      vfio-msix[0](0000:04:00.0)\n"
            " 164:          0          0          3          0  IR-PCI-MSIX-0000:04:00.0    1-edge      vfio-msix[1](0000:04:00.0)\n"
            " 175:          0          0          0          0  IR-PCI-MSIX-0000:04:00.0   11-edge      vfio-msix[11](0000:04:00.0)\n"
            " 201:          0          0          0          9  IR-PCI-MSIX-0000:04:00.1    1-edge      vfio-msix[1](0000:04:00.1)\n"
            " 202:          0          0          0          0  IR-PCI-MSI-0000:05:00.0     0-edge      vfio-msi[0](0000:05:00.0)\n"
            " 210:          7          0          0          0  IR-PCI-MSIX-0000:04:00.0    2-edge      i40e-eno3np0-TxRx-1\n"
            " NMI:          0          0          0          0   Non-maskable interrupts\n";
        CHECK(irq_of_vector(list, "0000:04:00.0", 0) == 163);
        CHECK(irq_of_vector(list, "0000:04:00.0", 1) == 164);   // not vector 11, whose name ends alike
        CHECK(irq_of_vector(list, "0000:04:00.0", 11) == 175);
        CHECK(irq_of_vector(list, "0000:04:00.1", 1) == 201);   // the other port of the card
        CHECK(irq_of_vector(list, "0000:05:00.0", 0) == 202);   // one interrupt for the whole device
        CHECK(irq_of_vector(list, "0000:04:00.0", 2) == -1);    // on the kernel's driver: not ours to move
        CHECK(irq_of_vector(list, "04:00.0", 1) == -1);         // the whole name, not its end
        CHECK(irq_of_vector(list, "net_tap0", 1) == -1);
        CHECK(irq_of_vector("", "0000:04:00.0", 1) == -1);

        char dir[] = "/tmp/nr-irq-XXXXXX";
        if (!mkdtemp(dir)) { CHECK(false); return; }
        const std::string proc = dir;
        auto put = [&proc](const std::string& name, const std::string& text) {
            std::ofstream(proc + "/" + name) << text;
        };
        auto get = [&proc](const std::string& name) {
            std::ifstream in(proc + "/" + name);
            return std::string((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
        };
        CHECK(irq_pin("0000:04:00.0", 1, 5, proc) != 0);       // no list at all
        put("interrupts", list);
        mkdir((proc + "/irq").c_str(), 0700);
        mkdir((proc + "/irq/164").c_str(), 0700);
        mkdir((proc + "/irq/201").c_str(), 0700);
        put("irq/164/smp_affinity_list", "0-51\n");
        put("irq/201/smp_affinity_list", "0-51\n");
        CHECK(irq_pin("0000:04:00.0", 1, 5, proc) == 0);
        CHECK(get("irq/164/smp_affinity_list") == "5\n");
        CHECK(get("irq/201/smp_affinity_list") == "0-51\n");   // the other port's is left alone
        CHECK(irq_pin("0000:04:00.0", 2, 6, proc) == ENOENT);   // no such interrupt
        CHECK(irq_pin("net_tap0", 1, 6, proc) == ENOENT);
        CHECK(irq_pin("0000:04:00.0", 11, 6, proc) == ENOENT);  // in the list, gone from /proc/irq
        if (geteuid() != 0) {
            chmod((proc + "/irq/201/smp_affinity_list").c_str(), 0400);
            CHECK(irq_pin("0000:04:00.1", 1, 6, proc) == EACCES);   // not root: said, not fatal
            chmod((proc + "/irq/201/smp_affinity_list").c_str(), 0600);
        }
        for (const char* f : {"/irq/164/smp_affinity_list", "/irq/201/smp_affinity_list", "/interrupts"}) unlink((proc + f).c_str());
        for (const char* d : {"/irq/164", "/irq/201", "/irq", ""}) rmdir((proc + d).c_str());
    }
}

// ---------------------------------------------------------------------------
// "unit-tests fuzz [PACKETS [SEED]]": damaged packets through the worker code.
// Not a test of what the router answers: it looks for what the sanitizers
// report (tests/fuzz-sanitizers.sh builds for them) and for a crash. Each
// frame is a copy of a good one (every kind the tests above know how to
// make) with bytes changed, cut short or made longer, given to a worker in a
// buffer of a pool of its own. The buffer is made to end where the frame
// ends (half of the time) or a little after it, and under the address
// sanitizer what is behind that end is poisoned: a read past the end of a
// packet is a report and not a guess, and so is a write the router makes
// without asking the buffer for the room. (It may ask: an answer written in
// the place of a request grows the frame. Hence the times with room left.)
#if defined(__SANITIZE_ADDRESS__)
#include <sanitizer/asan_interface.h>
#define FUZZ_POISON(p, n) ASAN_POISON_MEMORY_REGION(p, n)
#define FUZZ_UNPOISON(p, n) ASAN_UNPOISON_MEMORY_REGION(p, n)
static const char* const FUZZ_BUILD = "address sanitizer on: the end of every frame is poisoned";
#else
#define FUZZ_POISON(p, n) ((void)(p), (void)(n))
#define FUZZ_UNPOISON(p, n) ((void)(p), (void)(n))
static const char* const FUZZ_BUILD = "NO address sanitizer in this build: only a crash would show (tests/fuzz-sanitizers.sh)";
#endif

static rte_mempool* g_fuzz;
struct FuzzRng {
    uint64_t s;
    uint32_t operator()() { s ^= s << 13; s ^= s >> 7; s ^= s << 17; return static_cast<uint32_t>(s >> 16); }
    unsigned below(unsigned n) { return (*this)() % n; }
};

static void fuzz_plain(Config& c) {
    must(conf(c, {"--lan-ip", "192.168.10.1/24", "--lan-ip6", "fd00:10::1/64", "--wan-ip", "203.0.113.2/24", "--wan-gw", "203.0.113.1",
                  "--wan-ip6", "2001:db8:113::2/64", "--wan-gw6", "fe80::99", "--max-sessions", "4096", "--portmap", "on",
                  "--fw", "in allow icmp to fd00:10::/64", "--fw", "in allow esp", "--fw", "in allow udp to fd00:10::26 port 4500",
                  "--fw", "out deny udp to any port 9"}), "fuzz_plain");
    c.eif = true;
    add_fwd(c, "tcp:8080:192.168.10.25:80");
    add_fwd(c, "udp:5000-5003:192.168.10.26:6000");
}
static void fuzz_dyn(Config& c) {
    must(conf(c, {"--lan-ip", "192.168.10.1/24", "--lan-ip6", "pd", "--lan-net", "20=192.168.20.1/24,pd:a1", "--max-sessions", "4096",
                  "--wan-ip", "dhcp", "--wan-dhcp6", "on", "--wan-gw6", "auto", "--wan-ip6", "auto"}), "fuzz_dyn");
}
static void fuzz_routed(Config& c) {
    routed(c);
    add_rule(c, "lan allow tcp from net iot to 192.168.10.26 port 8883");
    add_rule(c, "lan deny from net guest");
    add_rule(c, "in allow icmp");
}

// The good frames of one configuration. Some are given to the router on the
// way, so that the answers among them are answers to something.
static std::vector<rte_mbuf*> fuzz_corpus(Harness& h, unsigned kind) {
    std::vector<rte_mbuf*> v;
    auto keep = [&](rte_mbuf* m) { v.push_back(m); return m; };
    auto many = [&](std::vector<rte_mbuf*> f) { for (rte_mbuf* m : f) v.push_back(m); };
    auto copy = [](rte_mbuf* m) {
        rte_mbuf* n = rte_pktmbuf_alloc(g_pool);
        std::memcpy(rte_pktmbuf_append(n, rte_pktmbuf_data_len(m)), rte_pktmbuf_mtod(m, void*), rte_pktmbuf_data_len(m));
        n->port = m->port;
        return n;
    };
    // The public port a flow from inside was given, read from what the router sent.
    auto out_port = [&](rte_mbuf* m) {
        h.clear();
        h.in(0, copy(m));
        uint16_t p = 40000;
        if (!h.out.empty()) { const uint8_t* l4 = l4h(h.out.back().m); p = static_cast<uint16_t>(l4[0] << 8 | l4[1]); }
        h.clear();
        return p;
    };
    // IPv4
    uint16_t pu = out_port(keep(mk_udp(h, LAN, 0x25, A, 5000, R1, 4500)));
    keep(mk_udp(h, WAN, 0x99, R1, 4500, WAN_IP, pu));
    keep(mk_udp(h, WAN, 0x99, R2, 53, WAN_IP, pu));
    uint16_t pt = out_port(keep(mk_tcp(h, LAN, 0x25, A, 40000, R1, 443, TCP_SYN, 1000)));
    keep(mk_tcp(h, WAN, 0x99, R1, 443, WAN_IP, pt, TCP_SYN | TCP_ACK, 5000, 1001));
    keep(mk_tcp(h, LAN, 0x25, A, 40000, R1, 443, TCP_ACK, 1001, 5001));
    keep(mk_tcp(h, WAN, 0x99, R1, 443, WAN_IP, pt, TCP_RST, 5001));
    keep(mk_tcp(h, WAN, 0x99, R1, 443, WAN_IP, pt, TCP_FIN | TCP_ACK, 5001, 1001));
    keep(mk_tcp(h, WAN, 0x99, R1, 40000, WAN_IP, 8080, TCP_SYN));
    keep(mk_udp(h, WAN, 0x99, R1, 7000, WAN_IP, 5001));
    keep(mk_udp(h, LAN, 0x26, B, 6000, WAN_IP, pu));  // hairpin
    keep(mk_udp(h, LAN, 0x25, A, 5000, R1, 4500, 1));  // TTL at its end
    keep(mk_echo(h, LAN, 0x25, A, R1, 8, 77));
    keep(mk_echo(h, WAN, 0x99, R1, WAN_IP, 0, 77));
    keep(mk_echo(h, WAN, 0x99, R1, WAN_IP, 8, 5));
    keep(mk_echo(h, LAN, 0x25, A, LAN_IP, 8, 6));
    keep(mk_err(h, WAN, 0x99, R2, WAN_IP, mk_udp(h, WAN, 0x99, WAN_IP, pu, R1, 4500)));
    keep(mk_err(h, LAN, 0x25, A, R1, mk_udp(h, LAN, 0x25, R1, 4500, A, 5000)));
    keep(mk_arp(A, LAN_IP, 0x25));
    keep(mk_arp_reply(h, A, 0x25));
    many(cut(h, LAN, 0x25, datagram(A, 5000, R1, 4500, 3000, 300)));
    many(cut(h, WAN, 0x99, datagram(R1, 4500, WAN_IP, pu, 3000, 301)));
    many(cut(h, WAN, 0x99, datagram(R1, 0, WAN_IP, 77, 2000, 302, 0)));
    keep(mk_pm(h, 0x25, A, 4000, pmp_map(1, 6881, 6881, 3600)));
    keep(mk_pm(h, 0x25, A, 4001, pcp_map(A, 7, 17, 6882, 6882, 3600)));
    keep(mk_pm(h, 0x25, A, 4008, {0, 0}));
    keep(tagged(mk_udp(h, LAN, 0x25, A, 5000, R1, 4500), 20));
    keep(tagged(mk_udp(h, LAN, 0x25, IP4(192, 168, 20, 7), 5000, A, 4500), 20));
    keep(tagged(tagged(mk_udp(h, LAN, 0x25, A, 5000, R1, 4500), 20), 30));
    // IPv6
    keep(mk_udp6(h, LAN, 0x25, A6, 5000, R6a, 4500));
    h.in(0, copy(v.back()));
    keep(mk_udp6(h, WAN, 0x99, R6a, 4500, A6, 5000));
    keep(mk_udp6(h, WAN, 0x99, R6b, 4500, B6, 4500));
    keep(mk_tcp6(h, LAN, 0x25, A6, 40000, R6a, 443, TCP_SYN, 1000));
    h.in(0, copy(v.back()));
    keep(mk_tcp6(h, WAN, 0x99, R6a, 443, A6, 40000, TCP_SYN | TCP_ACK, 5000, 1001));
    keep(mk_tcp6(h, WAN, 0x99, R6a, 443, A6, 40000, TCP_RST, 5001));
    keep(mk_udp6(h, LAN, 0x25, A6, 5000, R6a, 4500, 1));
    keep(mk_echo6(h, LAN, 0x25, A6, R6a, I6_ECHO_REQ, 9));
    keep(mk_echo6(h, WAN, 0x99, R6a, A6, I6_ECHO_REP, 9));
    keep(mk_echo6(h, WAN, 0x99, R6a, A6, I6_ECHO_REQ, 10));
    keep(mk_echo6(h, LAN, 0x25, A6, R6a, I6_ECHO_REP, 10));
    keep(mk_echo6(h, LAN, 0x25, A6, LAN6, I6_ECHO_REQ, 11));
    keep(mk_err6(h, WAN, 0x99, IP6("2001:db8:ffff::1"), A6, I6_TOO_BIG, mk_udp6(h, LAN, 0x25, A6, 5000, R6a, 4500)));
    keep(mk_err6(h, LAN, 0x25, A6, R6a, I6_UNREACH, mk_udp6(h, WAN, 0x99, R6a, 4500, A6, 5000)));
    keep(mk_ns(h, LAN, 0x25, A6, LAN6));
    keep(mk_ns(h, WAN, 0x99, GW6, h.sh.cfg.wan[0].ip6));
    keep(mk_na(h, LAN, 0x25, A6, LAN6, A6));
    keep(mk_rs(h, LAN, 0x25));
    keep(mk_wan_ra(h, 0x99, GW6, 1800));
    keep(mk_wan_ra_pfx(h, 0x99, GW6, 1800, IP6("2001:db8:77::"), 0xc0, 7200, 3600));
    keep(mk_wan_ra_pfx(h, 0x99, GW6, 1800, IP6("2001:db8:77::"), 0x40, 60, 30));
    for (uint8_t x : {X6_HOP, X6_DSTOPTS, X6_ROUTING, X6_FRAGMENT}) {
        keep(with_ext(mk_udp6(h, LAN, 0x25, A6, 5000, R6a, 4500), {x}));
        keep(with_ext(mk_udp6(h, WAN, 0x99, R6a, 4500, A6, 5000), {x}));
        keep(with_ext(mk_tcp6(h, LAN, 0x25, A6, 40000, R6a, 443, TCP_ACK), {X6_DSTOPTS, x}));
        keep(with_ext(mk_echo6(h, WAN, 0x99, R6a, A6, I6_ECHO_REQ, 12), {x, X6_DSTOPTS}));
    }
    keep(with_ext(mk_udp6(h, LAN, 0x25, A6, 5000, R6a, 4500), {X6_HOP, X6_DSTOPTS, X6_ROUTING, X6_DSTOPTS, X6_HOP, X6_DSTOPTS, X6_DSTOPTS}));
    keep(with_ext(mk_udp6(h, LAN, 0x25, A6, 5000, R6a, 4500), {X6_ROUTING}, 0));
    keep(with_ext(mk_err6(h, WAN, 0x99, R6b, A6, I6_TOO_BIG, with_ext(mk_udp6(h, LAN, 0x25, A6, 5000, R6a, 4500), {X6_DSTOPTS})), {X6_DSTOPTS}));
    const uint8_t esp[24] = {0, 0, 0x12, 0x34, 0, 0, 0, 1};
    keep(mk_ip6(h, LAN, 0x25, A6, R6a, 50, esp, sizeof esp));
    h.in(0, copy(v.back()));
    keep(mk_ip6(h, WAN, 0x99, R6a, A6, 50, esp, sizeof esp));
    keep(mk_ip6(h, WAN, 0x99, R6a, B6, 132, esp, sizeof esp));
    keep(mk_ip6(h, LAN, 0x25, A6, R6a, 59, esp, 0));
    many(cut6(h, LAN, 0x25, A6, 5000, R6a, 4500, 3000, 400));
    many(cut6(h, WAN, 0x99, R6a, 4500, A6, 5000, 3000, 401));
    many(cut6(h, WAN, 0x99, R6b, 4500, B6, 4500, 2000, 402, 512));
    // The provider's answers to the router's own clients, the hosts' requests to its server.
    if (kind == 1) {
        jump(h, 100);
        const rte_be32_t SRV = IP4(203, 0, 113, 1), LEASED = IP4(203, 0, 113, 77);
        uint32_t x4 = 1, x6 = 1;
        if (auto d = sent4(h, 1); !d.empty()) x4 = d[0].xid;
        if (auto d = sent6(h, 1); !d.empty()) x6 = d[0].xid;
        h.clear();
        const Opts lease = lease_opts(IP4(255, 255, 255, 0), SRV, 3600, 1800, 3150);
        const Bytes duid = cat({0, 3, 0, 1}, mac_bytes(h.sh.mac[h.sh.cfg.wan[0].port]));
        const Bytes offer = ia_pd(300, 480, ia_prefix(P56, 56, 600, 1200));
        keep(mk_dhcp(h, 0, 2, x4, LEASED, SRV, lease, true));
        keep(mk_dhcp(h, 0, 5, x4, LEASED, SRV, lease, true));
        keep(mk_dhcp(h, 0, 6, x4, 0, SRV, {}, true));
        keep(mk_dhcp(h, 0, 5, x4, LEASED, SRV, lease, false));
        keep(mk_dhcp6(h, 2, x6, duid, offer));
        keep(mk_dhcp6(h, 7, x6, duid, offer));
        keep(mk_dhcp6(h, 7, x6, duid, ia_pd(0, 0, ia_prefix(Q56, 56, 0, 0))));
    }
    if (kind == 3) {
        Ask a;
        keep(mk_ask(h, a));
        a.type = 3; a.opt = {{50, {192, 168, 10, 100}}, {54, {192, 168, 10, 1}}, {12, {'h', 'o', 's', 't'}}, {61, {1, 2, 3, 4, 5, 6, 7}}};
        keep(mk_ask(h, a));
        a.type = 3; a.opt.clear(); a.ciaddr = IP4(192, 168, 10, 100); a.sip = a.ciaddr; a.to = LAN_IP;
        keep(mk_ask(h, a));
        a.type = 7; keep(mk_ask(h, a));
        a.type = 4; a.opt = {{50, {192, 168, 10, 100}}}; a.ciaddr = 0; a.sip = 0; a.to = 0;
        keep(mk_ask(h, a));
        a.type = 8; a.ciaddr = A; a.sip = A; keep(mk_ask(h, a));
    }
    h.clear();
    return v;
}

static int fuzz_main(uint64_t packets, uint64_t seed) {
    std::printf("fuzz: %llu packets, seed %llu; %s\n", static_cast<unsigned long long>(packets), static_cast<unsigned long long>(seed),
                FUZZ_BUILD);
    g_fuzz = rte_pktmbuf_pool_create("fuzz_pool", 4095, 0, 0, RTE_MBUF_DEFAULT_BUF_SIZE, SOCKET_ID_ANY);
    if (!g_fuzz) return 2;
    FuzzRng rnd{seed * 0x9e3779b97f4a7c15ull + 1};
    static const uint8_t LIKELY[] = {0, 1, 0xff, 0x7f, 0x80, 6, 17, 1, 58, 43, 44, 50, 60, 59, 0x45, 0x60, 0x86, 0xdd, 0x81, 8, 4, 40};
    static void (*const SETUP[])(Config&) = {fuzz_plain, fuzz_dyn, fuzz_routed, srv_now};
    const uint64_t round = 25000;  // packets on one router; then a new one, of the next configuration
    uint64_t done = 0, held_max = 0;
    for (unsigned r = 0; done < packets; r++) {
        const unsigned kind = r % RTE_DIM(SETUP);
        const unsigned nw = 1 + rnd.below(4);
        Harness h(nw, false, 1024, 65535, true, SETUP[kind]);
        if (kind == 2) routed_learn(h);
        std::vector<rte_mbuf*> corpus = fuzz_corpus(h, kind);
        if (r < RTE_DIM(SETUP)) std::printf("fuzz: configuration %u: %zu good frames to start from\n", kind, corpus.size());
        for (uint64_t i = 0; i < round && done < packets; i++, done++) {
            rte_mbuf* good = corpus[rnd.below(static_cast<unsigned>(corpus.size()))];
            rte_mbuf* m = rte_pktmbuf_alloc(g_fuzz);
            if (!m) { std::printf("fuzz: the router holds every buffer of the pool\n"); return 1; }
            const uint16_t whole = static_cast<uint16_t>(rte_pktmbuf_data_room_size(g_fuzz));
            m->buf_len = whole;  // as the pool made it: the last use left it shorter
            FUZZ_UNPOISON(m->buf_addr, whole);
            unsigned len = rte_pktmbuf_data_len(good);
            uint8_t* d = rte_pktmbuf_mtod(m, uint8_t*);
            const unsigned room = whole - m->data_off;
            std::memcpy(d, rte_pktmbuf_mtod(good, void*), len);
            m->port = good->port;
            const unsigned what = rnd.below(16);  // 0: the good frame as it is, so that the damaged ones find state
            for (unsigned k = 0, n = what ? 1 + rnd.below(4) : 0; k < n; k++) {
                // Where: mostly in the headers.
                const unsigned at = rnd.below(4) ? rnd.below(RTE_MIN(len, 130u)) : rnd.below(len);
                switch (rnd.below(8)) {
                case 0: d[at] ^= static_cast<uint8_t>(1u << rnd.below(8)); break;
                case 1: d[at] = static_cast<uint8_t>(rnd()); break;
                case 2: d[at] = LIKELY[rnd.below(sizeof LIKELY)]; break;
                case 3: if (at + 1 < len) { d[at] = static_cast<uint8_t>(rnd()); d[at + 1] = static_cast<uint8_t>(rnd()); } break;
                case 4: len = 1 + rnd.below(len); break;                            // cut short, anywhere
                case 5: len = RTE_MAX(1u, len - RTE_MIN(len - 1, rnd.below(9))); break;  // a few bytes short
                case 6: {                                                           // longer, with anything
                    const unsigned add = RTE_MIN(1 + rnd.below(80), room - len);
                    for (unsigned j = 0; j < add; j++) d[len + j] = static_cast<uint8_t>(rnd());
                    len += add;
                    break;
                }
                default:                                                            // one frame's start, another's end
                    if (rte_mbuf* o = corpus[rnd.below(static_cast<unsigned>(corpus.size()))]; at < rte_pktmbuf_data_len(o)) {
                        len = rte_pktmbuf_data_len(o);
                        std::memcpy(d + at, rte_pktmbuf_mtod(o, uint8_t*) + at, len - at);
                    }
                }
            }
            m->data_len = static_cast<uint16_t>(len);
            m->pkt_len = len;
            static const unsigned SLACK[] = {0, 0, 0, 0, 8, 40, 200, 2000};
            const unsigned left = RTE_MIN(SLACK[rnd.below(RTE_DIM(SLACK))], room - len);
            m->buf_len = static_cast<uint16_t>(m->data_off + len + left);
            FUZZ_POISON(d + len + left, room - len - left);
            if (rnd.below(8) == 0) m->port = static_cast<uint16_t>(rnd.below(h.sh.cfg.nports));
            if (rnd.below(4)) { m->hash.rss = rnd(); m->ol_flags |= RTE_MBUF_F_RX_RSS_HASH; }
            h.in(rnd.below(nw), m);
            h.clear();
            if (rnd.below(64) == 0) {
                static const unsigned STEP[] = {1, 10, 100, 1000, 5000, 31000, 130000};
                h.advance(STEP[rnd.below(RTE_DIM(STEP))]);
                h.step();
                for (auto& x : h.w) { x->frag_expire(h.now); x->retry_waiting(h.now); }
                if (rnd.below(4) == 0) h.expire_all();
                h.clear();
            }
            held_max = RTE_MAX(held_max, static_cast<uint64_t>(rte_mempool_in_use_count(g_fuzz)));
        }
        for (rte_mbuf* m : corpus) rte_pktmbuf_free(m);
    }
    // What is left in the buffers of the pool stays poisoned: nothing reads them again.
    std::printf("fuzz: %llu packets through the workers, at most %llu held at once; setup checks %d, failed %d\n",
                static_cast<unsigned long long>(done), static_cast<unsigned long long>(held_max), g_checks, g_fail);
    return g_fail ? 1 : 0;
}


int main(int argc, char** cmd) {
    const char* argv[] = {"unit-tests", "--no-huge", "--no-pci", "--in-memory", "--no-telemetry",
                          "-l", "0", "-m", "512", "--log-level", "5"};
    if (rte_eal_init(RTE_DIM(argv), const_cast<char**>(argv)) < 0) {
        std::printf("EAL init failed\n");
        return 2;
    }
    hash_key_for_tests();  // the tables hash under a given key: a run is like the one before
    g_pool = rte_pktmbuf_pool_create("test_pool", 32767, 0, 0, RTE_MBUF_DEFAULT_BUF_SIZE, SOCKET_ID_ANY);
    g_big = rte_pktmbuf_pool_create("test_big", 255, 0, 0, RTE_PKTMBUF_HEADROOM + 9088, SOCKET_ID_ANY);
    if (!g_pool || !g_big || !shaper_register_meta()) {
        std::printf("pool or dynfield setup failed\n");
        return 2;
    }
    if (argc > 1 && !std::strcmp(cmd[1], "fuzz"))
        return fuzz_main(argc > 2 ? std::strtoull(cmd[2], nullptr, 0) : 200000, argc > 3 ? std::strtoull(cmd[3], nullptr, 0) : 1);
    unsigned before = rte_mempool_avail_count(g_pool);
    test_failover_port_share();
    test_on_link_probe();
    test_mapping_before_dhcp();
    test_pmp_failback_address();
    test_forward_over_pin();
    test_shaped_fragments();
    test_short_pd_renewals();
    test_incomplete_control_line();
    test_published_stats();
    test_csum();
    test_arp();
    test_unresolved_gateway();
    test_udp_eim(false);
    test_udp_eim(true);
    test_udp_zero_checksum();
    test_steering();
    test_nic_steering();
    test_multi_worker();
    test_tcp_and_expiry();
    test_port_exhaustion();
    test_icmp_echo();
    test_icmp_error();
    test_hairpin();
    test_drops_and_ttl();
    test_shaper();
    test_steering6();
    test_nd();
    test_fw6();
    test_udp_timeouts();
    test_nic_steering6();
    test_rule_parsing();
    test_forward();
    test_dmz(false);
    test_dmz(true);
    test_firewall();
    test_firewall6();
    test_portmap();
    test_vlan();
    test_vlan_more();
    test_config_file();
    test_bursts();
    test_ip_checksum();
    test_jumbo();
    test_fragments();
    test_clock();
    test_idle();
    test_telemetry();
    test_sd_notify();
    test_uplink_config();
    test_dual_wan();
    test_dhcp4();
    test_dhcp6_pd();
    test_provider_box();
    test_saved_leases();
    test_release();
    test_lease_file();
    test_dhcp_config();
    test_port_choice();
    test_wan_source();
    test_outside_sessions();
    test_tcp_end_checked();
    test_frag_flood();
    test_dhcp_answers();
    test_host_share();
    test_fw6_ext();
    test_wan_ip6_auto();
    test_lan_share();
    test_keyed_hash();
    test_neigh_lookup();
    test_neigh_claim();
    test_tag_table();
    test_secret_options();
    test_fw_conditions();
    test_lan_routing();
    test_lan_rules();
    test_control_rules();
    test_control_forwards();
    test_control_socket();
    test_dscp_priority();
    test_lan_config();
    test_twin_lans();
    test_dhcp_server();
    test_idle_wait();
    CHECK(rte_mempool_avail_count(g_pool) == before && rte_mempool_avail_count(g_big) == 255);  // no packet leaked anywhere
    std::printf("%d checks, %d failed\n", g_checks, g_fail);
    rte_eal_cleanup();
    return g_fail ? 1 : 0;
}
