// Packet-path benchmark. Runs the real worker code on one core, on synthetic
// traffic of established flows, with no NIC, no root and no hugepages:
//
//   build/bench [lcore] [nocsum] [instr] [huge] [tcp] [vlan] [lanvlan] [strip]   (default lcore 3)
//
// The frames carry what the X710 writes in a received buffer: "IPv4 header
// checksum good" and the packet type. With "nocsum" they carry no verdict, as
// on a device that does not verify, and the worker computes the checksum.
//
// With "instr" it counts the instructions the processor executed instead of
// the time (the kernel's counter of this thread; refused where
// perf_event_paranoid forbids it). That number does not move with the load of
// the machine or the place of the code in memory: it is the one to compare
// two versions with when the times differ by a few percent.
//
// What it measures: the time from Worker::burst() to the end of
// Worker::flush(), per packet, in bursts of 32. The TX function only counts.
// What it does not measure: the NIC driver (RX, TX, buffer recycling).
//
// Each round first writes 8192 packets (not timed), then processes them
// (timed). 8192 packets do not fit in the L1 cache, so the worker finds each
// packet in L2 or L3, about where a NIC leaves a received packet. Flows are
// picked at random, so with many flows the NAT tables are out of the caches
// as well.
//
// With "vlan" the uplink is on VLAN 832, with "lanvlan" the LAN network is on
// VLAN 10 as well. The router then removes the tag of a received frame
// itself, unless "strip" is given: the frames are then as a NIC leaves them
// that removes the tag (the VLAN in the buffer's fields, no tag in the
// frame; it implies "vlan"). The tag of a sent frame is always the router's
// work. SPEC section 3, "VLAN tags and the NIC", has what these show.
//
// With "huge" the EAL takes its memory (the buffers and the hash tables) from
// the machine's hugepages, as a router started without --no-huge does; they
// must be free (512 pages of 2 MB), root is not needed. Without it, from
// ordinary memory, which is what the reference numbers of the SPEC were
// measured with. The session and mapping arrays are ordinary memory either
// way, in the router as here.
#include <algorithm>
#include <cstdio>
#include <cstdlib>
#include <memory>
#include <string>
#include <vector>

#include <linux/perf_event.h>
#include <sys/syscall.h>
#include <unistd.h>

#include <rte_eal.h>
#include <rte_ip.h>
#include <rte_mempool.h>

#include "shaper.hpp"
#include "worker.hpp"

using namespace nr;

namespace {
constexpr unsigned ROUND = 8192, ROUNDS = 41, HOSTS = 250, FRAME = 60, FRAME6 = 74;
rte_mempool* g_pool;
bool g_nic_csum = true;
bool g_tcp = false;     // "tcp": the flows are TCP connections in the middle of their life, instead of UDP
uint16_t g_vlan = 0;    // "vlan": the VLAN of the uplink
uint16_t g_lan_vlan = 0;  // "lanvlan": the VLAN of the LAN network
bool g_strip = false;   // "strip": the tag of a received frame was removed by the NIC
int g_instr_fd = -1;  // "instr": the counter of instructions of this thread, user space only
uint64_t ticks() {
    if (g_instr_fd < 0) return rte_rdtsc();
    uint64_t v = 0;
    if (read(g_instr_fd, &v, sizeof v) != sizeof v) return 0;
    return v;
}
rte_be32_t IP4(unsigned a, unsigned b, unsigned c, unsigned d) { return rte_cpu_to_be_32(RTE_IPV4(a, b, c, d)); }
const rte_be32_t WAN_IP = IP4(203, 0, 113, 2), GW = IP4(203, 0, 113, 1);
In6 host6(unsigned h) { In6 a{{0xfd, 0, 0, 0x10}}; a.b[14] = static_cast<uint8_t>((h + 2) >> 8); a.b[15] = static_cast<uint8_t>(h + 2); return a; }
In6 remote6(unsigned r) { In6 a{{0x20, 0x01, 0x0d, 0xb8, 0, 0x0f}}; a.b[15] = static_cast<uint8_t>(r + 1); return a; }
const In6 GW6{{0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x99}};

[[noreturn]] void die(const char* what) { std::printf("bench: %s\n", what); std::exit(2); }

enum Kind { OUT4, IN4, OUT6, IN6 };

struct Bench {
    Shared sh;
    std::unique_ptr<Worker> w;
    unsigned maps, remotes;
    std::vector<uint16_t> pub;  // public port of each mapping, learnt from the first packets
    std::vector<rte_mbuf*> pk;
    uint64_t now = 1000000, sent = 0, rng = 88172645463325252ull;
    bool learning = false;

    Bench(unsigned maps_, unsigned remotes_) : maps(maps_), remotes(remotes_), pub(maps_), pk(ROUND) {
        Config& c = sh.cfg;
        c.lan[0].ip = IP4(10, 0, 0, 1); c.lan[0].mask = IP4(255, 255, 255, 0);
        c.wan[0].ip = WAN_IP; c.wan[0].mask = IP4(255, 255, 255, 0);
        c.wan[0].gw = GW; c.wan[0].nat_ip = WAN_IP;
        c.max_sessions = 1u << 20;
        c.v6 = true; c.fw6 = true;
        c.lan[0].ip6 = In6{{0xfd, 0, 0, 0x10, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1}}; c.lan[0].plen6 = 64;
        c.wan[0].ip6 = In6{{0x20, 0x01, 0x0d, 0xb8, 0x01, 0x13, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2}}; c.wan[0].plen6 = 64;
        c.wan[0].gw6 = GW6;
        c.wan[0].tag.vid = g_vlan;
        c.lan[0].tag.vid = g_lan_vlan;
        sh.pool = g_pool;
        sh.mac[LAN] = rte_ether_addr{{2, 0, 0, 0, 0, 1}}; sh.mac[WAN] = rte_ether_addr{{2, 0, 0, 0, 0, 2}};
        sh.ll6[LAN] = link_local_of(sh.mac[LAN]); sh.ll6[WAN] = link_local_of(sh.mac[WAN]);
        sh.nworkers = 1;
        sh.steer.init(1, 9, 9, WAN_IP);
        sh.tx_ctx = this;
        sh.tx = [](void* ctx, uint16_t, uint16_t, rte_mbuf** p, uint16_t n) {
            auto* b = static_cast<Bench*>(ctx);
            b->sent += n;
            if (b->learning)
                for (uint16_t i = 0; i < n; i++) {
                    const uint8_t* d = rte_pktmbuf_mtod(p[i], const uint8_t*);
                    if (ld16(d + 12) == RTE_BE16(RTE_ETHER_TYPE_VLAN)) d += 4;  // the tag the router wrote
                    if (ld16(d + 12) == RTE_BE16(RTE_ETHER_TYPE_IPV4))
                        b->pub[ld32(d + 42) / b->remotes] = rte_be_to_cpu_16(ld16(d + 34));
                }
            return n;  // the frames stay with the benchmark, which writes them again
        };
        w = std::make_unique<Worker>(0, sh, SOCKET_ID_ANY);
        if (rte_pktmbuf_alloc_bulk(g_pool, pk.data(), ROUND) != 0) die("no buffers");
        // In random order, as the buffers of a NIC are once they have been
        // through the pool a few times: in address order the hardware
        // prefetcher would fetch each packet before the worker asks for it.
        for (unsigned i = ROUND - 1; i > 0; i--) std::swap(pk[i], pk[rnd() % (i + 1)]);
        neighbours();
    }
    ~Bench() {
        w.reset();
        rte_pktmbuf_free_bulk(pk.data(), ROUND);
    }
    void neighbours() {
        rte_ether_addr gw{{2, 0, 0, 0, 0, 0x99}}, mac;
        bool want;
        sh.neigh.learn(WAN, GW, gw, now, true);
        sh.neigh6.learn(WAN, GW6, gw, now, true);
        for (unsigned h = 0; h < HOSTS; h++) {
            rte_ether_addr hm{{2, 0, 0, 1, static_cast<uint8_t>(h >> 8), static_cast<uint8_t>(h)}};
            sh.neigh.learn(LAN, IP4(10, 0, 0, 2 + h), hm, now, true);
            sh.neigh6.learn(LAN, host6(h), hm, now, true);
            if (!sh.neigh.lookup(LAN, IP4(10, 0, 0, 2 + h), mac, now, want) || !sh.neigh6.lookup(LAN, host6(h), mac, now, want))
                die("neighbour table too small for the hosts of the benchmark");
        }
    }
    uint64_t rnd() { rng ^= rng << 13; rng ^= rng >> 7; rng ^= rng << 17; return rng; }

    // Writes one frame of flow f: mapping f / remotes (an inside address and
    // port), remote f % remotes. The UDP payload starts with f.
    void write(rte_mbuf* m, Kind k, uint32_t f) {
        unsigned map = f / remotes, r = f % remotes, h = map % HOSTS;
        uint16_t iport = static_cast<uint16_t>(1024 + map / HOSTS), rport = 443;
        bool v6 = k == OUT6 || k == IN6, out = k == OUT4 || k == OUT6;
        Side side = out ? LAN : WAN;
        unsigned len = v6 ? FRAME6 : FRAME;
        m->data_off = RTE_PKTMBUF_HEADROOM;
        m->data_len = static_cast<uint16_t>(len);
        m->pkt_len = len;
        m->ol_flags = g_nic_csum && (k == OUT4 || k == IN4) ? RTE_MBUF_F_RX_IP_CKSUM_GOOD : 0;
        const uint8_t l4proto = g_tcp ? IPPROTO_TCP : IPPROTO_UDP;
        m->packet_type = k == OUT4 || k == IN4 ? RTE_PTYPE_L2_ETHER | RTE_PTYPE_L3_IPV4_EXT_UNKNOWN |
                                                     (g_tcp ? RTE_PTYPE_L4_TCP : RTE_PTYPE_L4_UDP) : 0;
        m->vlan_tci = 0;
        m->port = sh.cfg.ports[side].id;
        uint8_t* d = rte_pktmbuf_mtod(m, uint8_t*);
        std::memset(d, 0, len);
        std::memcpy(d, sh.mac[side].addr_bytes, 6);
        d[6] = 2; d[10] = static_cast<uint8_t>(h >> 8); d[11] = static_cast<uint8_t>(h);
        uint8_t* l4;
        if (const uint16_t vid = out ? g_lan_vlan : g_vlan) {  // its tag, in the frame or in the buffer's fields
            if (g_strip) {
                m->vlan_tci = vid;
                m->ol_flags |= RTE_MBUF_F_RX_VLAN | RTE_MBUF_F_RX_VLAN_STRIPPED;
            } else {
                len += 4;
                m->data_len = static_cast<uint16_t>(len);
                m->pkt_len = len;
                put<uint16_t>(d + 12, RTE_BE16(RTE_ETHER_TYPE_VLAN));
                put<uint16_t>(d + 14, rte_cpu_to_be_16(vid));
                d += 4;
                len -= 4;
            }
        }
        if (!v6) {
            put<uint16_t>(d + 12, RTE_BE16(RTE_ETHER_TYPE_IPV4));
            uint8_t* ip = d + 14;
            ip[0] = 0x45;
            put<uint16_t>(ip + IPH_TOTLEN, rte_cpu_to_be_16(static_cast<uint16_t>(len - 14)));
            ip[IPH_TTL] = 64;
            ip[IPH_PROTO] = l4proto;
            rte_be32_t inside = IP4(10, 0, 0, 2 + h), remote = IP4(198, 18, 0, 1 + r);
            put(ip + IPH_SRC, out ? inside : remote);
            put(ip + IPH_DST, out ? remote : WAN_IP);
            put<uint16_t>(ip + IPH_CSUM, static_cast<uint16_t>(~rte_raw_cksum(ip, 20)));
            l4 = ip + 20;
            if (!out) iport = pub[map];
        } else {
            put<uint16_t>(d + 12, RTE_BE16(RTE_ETHER_TYPE_IPV6));
            uint8_t* ip = d + 14;
            ip[0] = 0x60;
            put<uint16_t>(ip + V6_PLEN, rte_cpu_to_be_16(static_cast<uint16_t>(len - 14 - V6_HDR)));
            ip[V6_NH] = l4proto;
            ip[V6_HLIM] = 64;
            put(ip + V6_SRC, out ? host6(h) : remote6(r));
            put(ip + V6_DST, out ? remote6(r) : host6(h));
            l4 = ip + V6_HDR;
        }
        put<uint16_t>(l4, rte_cpu_to_be_16(out ? iport : rport));
        put<uint16_t>(l4 + 2, rte_cpu_to_be_16(out ? rport : iport));
        if (g_tcp) {
            // A segment in the middle of a connection: ACK alone. (The
            // acknowledgment number is where the UDP payload has f.)
            put<uint32_t>(l4 + TCP_SEQ, rte_cpu_to_be_32(7));
            put<uint32_t>(l4 + 8, f);
            l4[12] = 0x50;
            l4[TCP_FLAGS] = TCP_ACK;
            put<uint16_t>(l4 + TCP_CSUM, 0x1234);
            return;
        }
        put<uint16_t>(l4 + 4, rte_cpu_to_be_16(static_cast<uint16_t>(len - static_cast<unsigned>(l4 - d))));
        put<uint16_t>(l4 + UDP_CSUM, 0x1234);  // not the right value: nobody verifies it, the router only updates it
        put<uint32_t>(l4 + 8, f);
    }

    // Processes n written frames; returns the TSC cycles spent in the worker
    // (or the instructions it executed).
    uint64_t process(unsigned n) {
        uint64_t before = sent, t0 = ticks();
        for (unsigned i = 0; i < n; i += BURST) {
            w->burst(pk.data() + i, RTE_MIN(BURST, n - i), now);
            w->retry_waiting(now);
            w->flush();
            w->nat.expire(now);
            w->fw6.expire(now);
        }
        uint64_t t = ticks() - t0;
        if (sent - before != n) {
            const WorkerStats& s = w->st;
            std::printf("bench: %lu of %u packets forwarded (filtered %lu no_mapping %lu no_port %lu no_session %lu "
                        "neigh_wait %lu spoof %lu not_for_us %lu bad_ip %lu unsupported %lu)\n", sent - before, n,
                        s.filtered, s.no_mapping, s.no_port, s.no_session, s.neigh_wait, s.spoof, s.not_for_us, s.bad_ip,
                        s.unsupported);
            die("the worker did not forward every packet; the frames it dropped are gone");
        }
        return t;
    }
    // Opens every flow, in both protocols, with one outbound packet each.
    void open_flows() {
        learning = true;
        uint32_t flows = maps * remotes;
        for (Kind k : {OUT4, OUT6})
            for (uint32_t f = 0; f < flows;) {
                unsigned n = 0;
                for (; n < ROUND && f < flows; n++, f++) write(pk[n], k, f);
                process(n);
            }
        learning = false;
        if (w->nat.sessions_in_use() != flows || w->nat.mappings_in_use() != maps || w->fw6.sessions_in_use() != flows)
            die("the flows of the benchmark were not all created");
    }
    // Median cost of one packet of that kind, in TSC cycles.
    double measure(Kind k) {
        uint32_t flows = maps * remotes;
        std::vector<double> cost;
        for (unsigned round = 0; round < ROUNDS; round++) {
            now++;
            for (unsigned i = 0; i < ROUND; i++) write(pk[i], k, static_cast<uint32_t>(rnd() % flows));
            cost.push_back(static_cast<double>(process(ROUND)) / ROUND);
        }
        std::sort(cost.begin(), cost.end());
        return cost[ROUNDS / 2];
    }
};
}  // namespace

int main(int argc, char** argv) {
    std::string lcore = argc > 1 ? argv[1] : "3";
    bool instr = false, huge = false;
    for (int i = 2; i < argc; i++) {
        if (std::string(argv[i]) == "nocsum") g_nic_csum = false;
        else if (std::string(argv[i]) == "tcp") g_tcp = true;
        else if (std::string(argv[i]) == "instr") instr = true;
        else if (std::string(argv[i]) == "huge") huge = true;
        else if (std::string(argv[i]) == "vlan") g_vlan = 832;
        else if (std::string(argv[i]) == "lanvlan") { g_vlan = 832; g_lan_vlan = 10; }
        else if (std::string(argv[i]) == "strip") { g_vlan = 832; g_strip = true; }
        else die("usage: bench [lcore] [nocsum] [instr] [huge] [tcp] [vlan] [lanvlan] [strip]");
    }
    std::vector<const char*> eal{"bench", "--no-pci", "--in-memory", "--no-telemetry", "-l", lcore.c_str(),
                                 "-m", "1024", "--log-level", "5"};
    if (!huge) eal.push_back("--no-huge");
    if (rte_eal_init(static_cast<int>(eal.size()), const_cast<char**>(eal.data())) < 0)
        die(huge ? "EAL init failed (are 512 hugepages of 2 MB free?)" : "EAL init failed");
    hash_key_for_tests();  // a given key for the tables: the same instruction counts at every run
    g_pool = rte_pktmbuf_pool_create("bench_pool", 16383, 0, 0, RTE_MBUF_DEFAULT_BUF_SIZE, SOCKET_ID_ANY);
    if (!g_pool || !shaper_register_meta()) die("pool setup failed");
    const double ns_per_cycle = 1e9 / static_cast<double>(rte_get_tsc_hz());
    std::printf("lcore %s, %u packets per round, median of %u rounds, bursts of %u, IPv4 header checksum verified by %s, "
                "EAL memory in %s\n",
                lcore.c_str(), ROUND, ROUNDS, BURST, g_nic_csum ? "the NIC" : "the worker",
                huge ? "hugepages" : "ordinary pages (no hugepages)");
    if (g_tcp) std::printf("TCP segments (ACK alone) instead of UDP datagrams\n");
    if (g_vlan)
        std::printf("uplink on VLAN %u, LAN %s: tag of a received frame removed by %s\n", g_vlan,
                    g_lan_vlan ? "on VLAN 10" : "untagged", g_strip ? "the NIC" : "the router");
    {   // The clock a worker reads once per loop.
        uint64_t sum = 0, t0 = rte_rdtsc();
        for (unsigned i = 0; i < 10000000; i++) sum += clock_ms();
        std::printf("clock_ms(): %.1f ns per call%s\n", static_cast<double>(rte_rdtsc() - t0) * ns_per_cycle / 1e7,
                    sum ? "" : " ");
    }
    if (instr) {  // opened here: the worker runs on this thread, wherever the EAL has put it
        perf_event_attr pe{};
        pe.size = sizeof pe;
        pe.type = PERF_TYPE_HARDWARE;
        pe.config = PERF_COUNT_HW_INSTRUCTIONS;
        pe.exclude_kernel = 1;
        pe.exclude_hv = 1;
        g_instr_fd = static_cast<int>(syscall(SYS_perf_event_open, &pe, 0, -1, -1, 0));
        if (g_instr_fd < 0) die("the kernel refused to count instructions (perf_event_open)");
    }
    std::printf("%-28s %21s %21s %21s %21s\n", "", "IPv4 out (LAN to WAN)", "IPv4 in (WAN to LAN)", "IPv6 out", "IPv6 in");
    if (instr)
        std::printf("%-28s %21s %21s %21s %21s\n", "mappings x remotes = flows", "instructions/pkt", "instructions/pkt",
                    "instructions/pkt", "instructions/pkt");
    else
        std::printf("%-28s %21s %21s %21s %21s\n", "mappings x remotes = flows", "ns/pkt    Mpps", "ns/pkt    Mpps",
                    "ns/pkt    Mpps", "ns/pkt    Mpps");
    const unsigned sizes[][2] = {{1000, 1}, {60000, 1}, {60000, 16}};
    for (auto& sz : sizes) {
        Bench b(sz[0], sz[1]);
        b.open_flows();
        char label[64];
        std::snprintf(label, sizeof label, "%u x %u = %u", sz[0], sz[1], sz[0] * sz[1]);
        std::printf("%-28s", label);
        for (Kind k : {OUT4, IN4, OUT6, IN6}) {
            if (instr) {
                std::printf(" %21.1f", b.measure(k));
                continue;
            }
            double ns = b.measure(k) * ns_per_cycle;
            std::printf(" %13.1f %7.2f", ns, 1000.0 / ns);
        }
        std::printf("\n");
        std::fflush(stdout);
    }
    rte_eal_cleanup();
    return 0;
}
