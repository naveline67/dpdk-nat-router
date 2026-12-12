#include <arpa/inet.h>
#include <cstring>
#include <csignal>
#include <cstdio>
#include <cstdlib>
#include <memory>
#include <string>
#include <vector>

#include <rte_eal.h>
#include <rte_ethdev.h>
#include <rte_lcore.h>
#include <rte_mempool.h>
#include <rte_ring.h>
#include <rte_version.h>

#include "sdnotify.hpp"
#include "shaper.hpp"
#include "telemetry.hpp"
#include "worker.hpp"

#ifndef NR_VERSION
#define NR_VERSION "0"
#endif

using namespace nr;

static Shared g_sh;

static std::atomic<bool> g_print_stats{false};

static void on_signal(int) { g_sh.stop.store(true); }
static void on_usr1(int) { g_print_stats.store(true); }

static uint16_t eth_tx(void*, uint16_t port, uint16_t queue, rte_mbuf** pkts, uint16_t n) {
    return rte_eth_tx_burst(port, queue, pkts, n);
}

static void die(const char* what) {
    std::fprintf(stderr, "fatal: %s\n", what);
    rte_eal_cleanup();
    std::exit(1);
}

static unsigned log2u(unsigned v) { unsigned b = 0; while ((1u << (b + 1)) <= v) b++; return b; }

// A port can steer for us when it hashes TCP and UDP over IPv4 and has a
// redirection table. Returns log2 of the table size, or 0.
static unsigned rss_bits(uint16_t port) {
    rte_eth_dev_info info;
    if (rte_eth_dev_info_get(port, &info) != 0) die("rte_eth_dev_info_get");
    const uint64_t need = RTE_ETH_RSS_NONFRAG_IPV4_TCP | RTE_ETH_RSS_NONFRAG_IPV4_UDP;
    if ((info.flow_type_rss_offloads & need) != need || info.reta_size < 2) return 0;
    if (info.hash_key_size > Steering::KEY_LEN) die("RSS key longer than supported");
    return log2u(info.reta_size);
}

// The IPv6 packet kinds the steering model covers: TCP and UDP hashed with
// their ports, everything else by its addresses.
static const uint64_t V6_RSS = RTE_ETH_RSS_IPV6 | RTE_ETH_RSS_FRAG_IPV6 | RTE_ETH_RSS_NONFRAG_IPV6_OTHER |
                               RTE_ETH_RSS_NONFRAG_IPV6_TCP | RTE_ETH_RSS_NONFRAG_IPV6_UDP;

// Returns true when an extra RX queue had to be created (see Shared::rx_extra).
static bool port_init(Side side, uint16_t nrxq, uint16_t ntxq, bool rss) {
    uint16_t port = g_sh.cfg.port[side];
    rte_eth_dev_info info;
    if (rte_eth_dev_info_get(port, &info) != 0) die("rte_eth_dev_info_get");
    if (nrxq > info.max_rx_queues || ntxq > info.max_tx_queues) {
        std::fprintf(stderr, "port %u supports %u RX / %u TX queues, %u / %u needed\n", port,
                     info.max_rx_queues, info.max_tx_queues, nrxq, ntxq);
        die("not enough queues: use fewer lcores");
    }
    rte_eth_conf conf{};
    if (rss) {
        conf.rxmode.mq_mode = RTE_ETH_MQ_RX_RSS;
        conf.rx_adv_conf.rss_conf.rss_key = g_sh.steer.key[side];
        conf.rx_adv_conf.rss_conf.rss_key_len = info.hash_key_size;
        conf.rx_adv_conf.rss_conf.rss_hf =
            (RTE_ETH_RSS_IPV4 | RTE_ETH_RSS_FRAG_IPV4 | RTE_ETH_RSS_NONFRAG_IPV4_OTHER |
             RTE_ETH_RSS_NONFRAG_IPV4_TCP | RTE_ETH_RSS_NONFRAG_IPV4_UDP | V6_RSS) & info.flow_type_rss_offloads;
    }
    // Two stacked tags: the X710 in its normal mode finds no IP header behind
    // them and computes no RSS hash at all (every frame on queue 0). In
    // double-VLAN mode, with the type of the outer tag declared, it hashes
    // the packet as usual. Asked for only when a network of this side has
    // stacked tags.
    bool stacked = false;
    for (unsigned i = 0; i < (side == LAN ? g_sh.cfg.nlan : 1u); i++) stacked = stacked || g_sh.cfg.net(side, i).tag.outer;
    bool qinq = stacked && rss && (info.rx_offload_capa & RTE_ETH_RX_OFFLOAD_VLAN_EXTEND);
    if (qinq) conf.rxmode.offloads |= RTE_ETH_RX_OFFLOAD_VLAN_EXTEND;
    // The NIC verifies the IPv4 header checksum and says so in each buffer
    // (Worker::ip4_in). No checksum is left to the NIC on transmission: the
    // router patches checksums incrementally, which costs less than preparing
    // a packet for the offload, and on the X710 any TX offload but the one
    // below takes the driver off its vector transmit path.
    const bool rx_csum = info.rx_offload_capa & RTE_ETH_RX_OFFLOAD_IPV4_CKSUM;
    if (rx_csum) conf.rxmode.offloads |= RTE_ETH_RX_OFFLOAD_IPV4_CKSUM;
    // Sent buffers go back to their pool in bulk, without a look at each one.
    // This holds only while every buffer comes from the one pool, is never
    // shared (reference count 1) and has one segment.
    const bool fast_free = info.tx_offload_capa & RTE_ETH_TX_OFFLOAD_MBUF_FAST_FREE;
    if (fast_free) conf.txmode.offloads |= RTE_ETH_TX_OFFLOAD_MBUF_FAST_FREE;
    // Jumbo frames are a setting of the LAN port alone; the WAN port keeps
    // dropping what is longer than a plain Ethernet frame.
    const uint32_t mtu = side == LAN ? g_sh.cfg.lan_mtu : WAN_MTU;
    if (mtu > WAN_MTU) {
        if (mtu > info.max_mtu) {
            std::fprintf(stderr, "LAN port %u takes an MTU of %u at most\n", port, info.max_mtu);
            die("--lan-mtu is above what the LAN port supports");
        }
        conf.rxmode.mtu = mtu;
    }
    bool extra = false;
    if (rte_eth_dev_configure(port, nrxq, ntxq, &conf) != 0) {
        if (nrxq >= ntxq || rte_eth_dev_configure(port, ntxq, ntxq, &conf) != 0) die("rte_eth_dev_configure");
        nrxq = ntxq;
        extra = true;
    }
    if (qinq && rte_eth_dev_set_vlan_ether_type(port, RTE_ETH_VLAN_TYPE_OUTER, g_sh.cfg.outer_tpid) != 0)
        die("the NIC refused the type of the outer VLAN tag");
    uint16_t nrxd = 1024, ntxd = 1024;
    if (rte_eth_dev_adjust_nb_rx_tx_desc(port, &nrxd, &ntxd) != 0) die("adjust descriptors");
    int socket = rte_eth_dev_socket_id(port);
    for (uint16_t q = 0; q < nrxq; q++)
        if (rte_eth_rx_queue_setup(port, q, nrxd, socket, nullptr, g_sh.pool) != 0) die("rx queue setup");
    for (uint16_t q = 0; q < ntxq; q++)
        if (rte_eth_tx_queue_setup(port, q, ntxd, socket, nullptr) != 0) die("tx queue setup");
    if (rte_eth_dev_start(port) != 0) die("rte_eth_dev_start");
    // The buffers were sized for the longest frame (main). A driver that
    // still spreads a frame over several of them breaks the packet path and
    // the bulk freeing, which both count on one frame in one buffer.
    rte_eth_rxq_info qi{};
    if (rte_eth_rx_queue_info_get(port, 0, &qi) == 0 && qi.scattered_rx)
        die("the port would split received frames over several buffers");
    if (rte_eth_macaddr_get(port, &g_sh.mac[side]) != 0) die("rte_eth_macaddr_get");
    g_sh.ll6[side] = link_local_of(g_sh.mac[side]);

    const char* name = side == LAN ? "LAN" : "WAN";
    char dev[RTE_ETH_NAME_MAX_LEN] = "?";
    rte_eth_dev_get_name_by_port(port, dev);
    std::printf("%s port %u is %s (%s)\n", name, port, dev, info.driver_name);
    std::printf("%s port %u: IPv4 header checksum verified by %s, sent buffers freed %s\n", name, port,
                rx_csum ? "the NIC" : "the router", fast_free ? "in bulk" : "one by one");
    if (g_sh.cfg.lan_mtu > WAN_MTU) {
        // Which receive and transmit functions the driver chose: the larger
        // buffers must not have taken it off its fast ones.
        rte_eth_burst_mode rxm{}, txm{};
        bool known = rte_eth_rx_burst_mode_get(port, 0, &rxm) == 0 && rte_eth_tx_burst_mode_get(port, 0, &txm) == 0;
        std::printf("%s port %u: MTU %u, one frame per buffer of %u bytes", name, port, mtu,
                    rte_pktmbuf_data_room_size(g_sh.pool) - RTE_PKTMBUF_HEADROOM);
        if (known) std::printf(", receive path \"%s\", transmit path \"%s\"", rxm.info, txm.info);
        std::printf("\n");
    }
    // Neighbour discovery arrives on multicast addresses.
    if (g_sh.cfg.v6 && rte_eth_allmulticast_enable(port) != 0)
        std::printf("%s port %u: warning, multicast reception could not be enabled; IPv6 neighbours will not find the router\n",
                    name, port);
    if (!rss) {
        std::printf("%s port %u: no usable RSS, packets reach their worker through software hand-off\n", name, port);
        return extra;
    }
    if (qinq)
        std::printf("%s port %u: double-VLAN mode on, outer tag type 0x%04x (on an X710 this type is a setting of the whole card)\n",
                    name, port, g_sh.cfg.outer_tpid);
    else if (stacked)
        std::printf("%s port %u: warning, this NIC has no double-VLAN mode; if it computes no RSS hash behind two tags, "
                    "those frames reach their worker through software hand-off\n", name, port);
    // Redirection table: hash low bits -> worker, identical to the software model.
    const std::vector<uint16_t>& reta = g_sh.steer.reta[side];
    std::vector<rte_eth_rss_reta_entry64> rc(reta.size() / RTE_ETH_RETA_GROUP_SIZE + 1);
    for (size_t i = 0; i < reta.size(); i++) {
        rc[i / RTE_ETH_RETA_GROUP_SIZE].mask |= 1ull << (i % RTE_ETH_RETA_GROUP_SIZE);
        rc[i / RTE_ETH_RETA_GROUP_SIZE].reta[i % RTE_ETH_RETA_GROUP_SIZE] = reta[i];
    }
    if (rte_eth_dev_rss_reta_update(port, rc.data(), static_cast<uint16_t>(reta.size())) != 0)
        die("rte_eth_dev_rss_reta_update");
    // Some drivers only take the key through the update call.
    rte_eth_rss_conf set = conf.rx_adv_conf.rss_conf;
    if (rte_eth_dev_rss_hash_update(port, &set) != 0)
        std::printf("%s port %u: warning, RSS key update call refused\n", name, port);
    // Read the key back: a NIC that silently kept its own key would break ownership.
    uint8_t back[Steering::KEY_LEN] = {};
    rte_eth_rss_conf got{};
    got.rss_key = back;
    got.rss_key_len = info.hash_key_size;
    if (rte_eth_dev_rss_hash_conf_get(port, &got) != 0)
        std::printf("%s port %u: warning, the RSS key cannot be read back for verification\n", name, port);
    else if (std::memcmp(back, g_sh.steer.key[side], info.hash_key_size) != 0)
        die("the NIC did not accept the RSS key");
    std::printf("%s port %u: RSS key installed (%u bytes), redirection table %zu entries, steering on %s\n",
                name, port, info.hash_key_size, reta.size(),
                side == LAN ? "source address and port" : "destination address and port");
    g_sh.steer.nic[side] = true;
    const uint64_t need6 = RTE_ETH_RSS_NONFRAG_IPV6_TCP | RTE_ETH_RSS_NONFRAG_IPV6_UDP;
    g_sh.steer.v6_nic[side] = (info.flow_type_rss_offloads & need6) == need6 && (side == LAN || g_sh.steer.v6_sym);
    return extra;
}

static rte_ring* make_ring(const char* kind, unsigned a, unsigned b, unsigned size) {
    char name[RTE_RING_NAMESIZE];
    std::snprintf(name, sizeof name, "nr_%s_%u_%u", kind, a, b);
    rte_ring* r = rte_ring_create(name, size, rte_socket_id(), RING_F_SP_ENQ | RING_F_SC_DEQ);
    if (!r) die("rte_ring_create");
    return r;
}

static void print_stats(const std::vector<std::unique_ptr<Worker>>& ws, Shaper* shapers[2]) {
    WorkerStats t;
    uint64_t sessions = 0, mappings = 0, sessions6 = 0, pinned = 0;
    std::printf("workers rx:");
    for (auto& w : ws) {
        const WorkerStats& s = w->st;
        std::printf(" %lu", s.rx);
        t.rx += s.rx; t.tx += s.tx; t.tx_drop += s.tx_drop; t.handoff += s.handoff;
        t.rss_mismatch += s.rss_mismatch; t.handoff_wan += s.handoff_wan; t.handoff_drop += s.handoff_drop; t.shaped += s.shaped; t.shape_drop += s.shape_drop;
        t.hairpin += s.hairpin; t.arp_rx += s.arp_rx; t.arp_req_tx += s.arp_req_tx;
        t.neigh_miss += s.neigh_miss; t.neigh_wait += s.neigh_wait; t.not_ip += s.not_ip; t.bad_ip += s.bad_ip; t.frag += s.frag;
        t.bad_csum += s.bad_csum; t.csum_sw += s.csum_sw;
        t.wrong_vlan += s.wrong_vlan;
        t.not_for_us += s.not_for_us; t.spoof += s.spoof; t.unsupported += s.unsupported;
        t.no_mapping += s.no_mapping; t.filtered += s.filtered; t.no_port += s.no_port;
        t.no_session += s.no_session; t.ttl += s.ttl; t.local_echo += s.local_echo; t.icmp_err += s.icmp_err;
        t.too_big += s.too_big; t.frag_out += s.frag_out; t.frag_fwd += s.frag_fwd; t.frag_wait += s.frag_wait;
        sessions += w->nat.sessions_in_use(); mappings += w->nat.mappings_in_use();
        sessions6 += w->fw6.sessions_in_use();
        t.v6_fwd += s.v6_fwd; t.nd_rx += s.nd_rx; t.ns_tx += s.ns_tx; t.ra_tx += s.ra_tx;
        t.fwd += s.fwd; t.dmz += s.dmz; t.fw_out += s.fw_out; t.fw_in += s.fw_in;
        t.portmap += s.portmap; t.portmap_refused += s.portmap_refused; t.portmap_drop += s.portmap_drop;
        pinned += w->nat.pins_in_use();
    }
    std::printf("\n  rx %lu tx %lu tx_drop %lu | handoff %lu (of which from WAN port %lu, drop %lu) rss_mismatch %lu hairpin %lu | sessions %lu mappings %lu\n",
                t.rx, t.tx, t.tx_drop, t.handoff, t.handoff_wan, t.handoff_drop, t.rss_mismatch, t.hairpin, sessions, mappings);
    std::printf("  drops: not_ip %lu bad_ip %lu bad_csum %lu frag %lu not_for_us %lu spoof %lu unsupported %lu no_mapping %lu "
                "filtered %lu no_port %lu no_session %lu ttl %lu neigh_miss %lu wrong_vlan %lu too_big %lu\n",
                t.not_ip, t.bad_ip, t.bad_csum, t.frag, t.not_for_us, t.spoof, t.unsupported, t.no_mapping, t.filtered,
                t.no_port, t.no_session, t.ttl, t.neigh_miss, t.wrong_vlan, t.too_big);
    std::printf("  arp rx %lu req_tx %lu neigh_wait %lu | local_echo %lu icmp_err %lu | shaped %lu (ring drop %lu) | csum_sw %lu\n",
                t.arp_rx, t.arp_req_tx, t.neigh_wait, t.local_echo, t.icmp_err, t.shaped, t.shape_drop, t.csum_sw);
    std::printf("  fragments: frag_fwd %lu frag_wait %lu frag_out %lu\n", t.frag_fwd, t.frag_wait, t.frag_out);
    if (g_sh.cfg.snat.active() || !g_sh.cfg.fw.empty())
        std::printf("  rules: port forwards %lu dmz host %lu | firewall drops out %lu in %lu\n", t.fwd, t.dmz, t.fw_out,
                    t.fw_in);
    if (!g_sh.cfg.portmap.empty())
        std::printf("  port mappings on request: granted %lu refused %lu dropped %lu | pinned %lu\n", t.portmap,
                    t.portmap_refused, t.portmap_drop, pinned);
    if (g_sh.cfg.v6)
        std::printf("  ipv6: forwarded %lu sessions %lu | nd rx %lu ns_tx %lu ra_tx %lu\n", t.v6_fwd, sessions6, t.nd_rx,
                    t.ns_tx, t.ra_tx);
    for (Side sd : {LAN, WAN}) {
        rte_eth_stats es{};
        if (rte_eth_stats_get(g_sh.cfg.port[sd], &es) == 0)
            std::printf("  %s port: rx %lu tx %lu | rx missed %lu rx errors %lu rx no-buffer %lu tx errors %lu\n",
                        sd == LAN ? "LAN" : "WAN", es.ipackets, es.opackets, es.imissed, es.ierrors, es.rx_nombuf,
                        es.oerrors);
        // Name the driver counters behind a non-zero error total.
        if (es.ierrors || es.oerrors) {
            int n = rte_eth_xstats_get(g_sh.cfg.port[sd], nullptr, 0);
            if (n > 0) {
                std::vector<rte_eth_xstat> xs(n);
                std::vector<rte_eth_xstat_name> xn(n);
                if (rte_eth_xstats_get(g_sh.cfg.port[sd], xs.data(), n) == n &&
                    rte_eth_xstats_get_names(g_sh.cfg.port[sd], xn.data(), n) == n)
                    for (int i = 0; i < n; i++)
                        if (xs[i].value && std::strstr(xn[i].name, "error") && std::strchr(xn[i].name, '_') &&
                            std::strcmp(xn[i].name, "rx_errors") && std::strcmp(xn[i].name, "tx_errors"))
                            std::printf("    %s %lu\n", xn[i].name, xs[i].value);
            }
        }
    }
    static const char* dir[2] = {"down", "up"};
    for (int s = 0; s < 2; s++)
        if (shapers[s])
            std::printf("  shaper %s: sent %lu pkts %lu bytes, backlog %u pkts, drops codel %lu overflow %lu\n",
                        dir[s], shapers[s]->sent_pkts, shapers[s]->sent_bytes, shapers[s]->q.backlog_pkts,
                        shapers[s]->q.drops_codel, shapers[s]->q.drops_overflow);
    std::fflush(stdout);
}

// The periodic export of the metrics, and what is said about it: a line when
// it starts to work and a line when it stops working, not one per attempt.
struct Exporter {
    OtlpEndpoint to;
    std::vector<std::pair<std::string, std::string>> resource;
    uint64_t start_ns = unix_ns();
    uint64_t failed = 0;  // attempts since the last one that worked
    bool worked = false;

    void run(const std::vector<std::unique_ptr<Worker>>& ws, Shaper* shapers[2], const int link_up[2],
             const uint32_t link_mbps[2]) {
        MetricsInput in;
        in.cfg = &g_sh.cfg;
        for (auto& w : ws) in.workers.push_back(w.get());
        for (Side s : {LAN, WAN}) {
            in.shaper[s] = shapers[s];
            in.port[s].valid = rte_eth_stats_get(g_sh.cfg.port[s], &in.port[s].st) == 0;
            in.port[s].link_up = link_up[s] == 1;
            in.port[s].speed_mbps = link_mbps[s];
        }
        in.mbufs_in_use = rte_mempool_in_use_count(g_sh.pool);
        in.mbufs_total = g_sh.pool->size;
        in.resource = resource;
        in.start_ns = start_ns;
        in.now_ns = unix_ns();
        std::string body = otlp_metrics_json(in), err;
        int status = otlp_post(to, body, 1000, err);
        if (status >= 200 && status <= 299) {
            if (!worked) std::printf("telemetry: first export accepted (HTTP %d, %zu bytes)\n", status, body.size());
            else if (failed) std::printf("telemetry: export works again, after %lu failed attempt(s)\n", failed);
            worked = true;
            failed = 0;
        } else if (!failed++) {
            if (status < 0) std::printf("telemetry: export failed (%s); trying again every %u s\n", err.c_str(),
                                        g_sh.cfg.otlp_interval_s);
            else std::printf("telemetry: export refused (HTTP %d%s%s); trying again every %u s\n", status,
                             err.empty() ? "" : ": ", err.c_str(), g_sh.cfg.otlp_interval_s);
        }
    }
};

// What `systemctl status` shows under the service.
static void notify_status(unsigned nw, const int link_up[2], const uint32_t link_mbps[2]) {
    char b[160];
    int n = std::snprintf(b, sizeof b, "STATUS=%u worker(s)", nw);
    for (Side s : {LAN, WAN}) {
        if (link_up[s] == 1) n += std::snprintf(b + n, sizeof b - n, ", %s link up %u Mbit/s", s == LAN ? "LAN" : "WAN", link_mbps[s]);
        else n += std::snprintf(b + n, sizeof b - n, ", %s link down", s == LAN ? "LAN" : "WAN");
    }
    sd_notify(b);
}

int main(int argc, char** argv) {
    if (argc == 2 && !std::strcmp(argv[1], "--version")) {
        std::printf("natrouter " NR_VERSION " (%s)\n", rte_version());
        return 0;
    }
    // A line reaches the journal (or a pipe) when it is printed, not when a buffer fills.
    std::setvbuf(stdout, nullptr, _IOLBF, 0);
    // The EAL options of a configuration file go first, those of the command line after them.
    std::vector<std::string> file_eal;
    if (!eal_args_from_config(argc, argv, file_eal)) return 1;
    std::vector<char*> args{argv[0]};
    for (std::string& a : file_eal) args.push_back(a.data());
    args.insert(args.end(), argv + 1, argv + argc);
    argc = static_cast<int>(args.size());
    args.push_back(nullptr);
    argv = args.data();
    int n = rte_eal_init(argc, argv);
    if (n < 0) {
        std::fprintf(stderr, "rte_eal_init failed\n");
        return 1;
    }
    Config& cfg = g_sh.cfg;
    if (!parse_args(argc - n, argv + n, cfg)) {
        rte_eal_cleanup();
        return 1;
    }

    std::vector<unsigned> lcores;
    unsigned lc;
    RTE_LCORE_FOREACH_WORKER(lc) lcores.push_back(lc);
    bool shaping = cfg.shape_bps[LAN] || cfg.shape_bps[WAN];
    // The number of workers is what --workers says and never follows the
    // lcore list or the shaper: the redirection tables and the public port
    // pools are built from it. Lcores after the main one are taken in order:
    // the workers, then the shaper. Any further lcore stays idle.
    unsigned nw = cfg.workers;
    if (nw > MAX_WORKERS) die("--workers is above the supported maximum of 32");
    unsigned need = nw + (shaping ? 1 : 0);
    if (lcores.size() < need) {
        std::fprintf(stderr, "%u worker(s)%s need %u lcores (the main one, %u worker(s)%s); the lcore list has %zu\n",
                     nw, shaping ? " and the shaper" : "", need + 1, nw, shaping ? ", the shaper" : "",
                     lcores.size() + 1);
        die("not enough lcores: extend -l, or lower --workers");
    }
    unsigned shaper_lcore = shaping ? lcores[nw] : 0;
    if (lcores.size() > need)
        std::printf("%zu lcore(s) of the list are not needed and stay idle\n", lcores.size() - need);
    lcores.resize(nw);
    g_sh.nworkers = nw;
    g_sh.tx = eth_tx;

    if (!rte_eth_dev_is_valid_port(cfg.port[LAN]) || !rte_eth_dev_is_valid_port(cfg.port[WAN]))
        die("LAN or WAN port id does not exist");
    // One pool for everything, and one frame per buffer: with jumbo frames on
    // the LAN every buffer is as large as the longest frame, wherever it is
    // used. (Buffers of two sizes would need two pools, and a transmit queue
    // that frees in bulk takes buffers of one pool only.) The room is the
    // frame with two VLAN tags and the CRC, as the drivers count it, rounded
    // up to the 128 bytes some of them (i40e) round the buffer down to.
    const uint32_t room = cfg.lan_mtu > WAN_MTU ? RTE_ALIGN_CEIL(cfg.lan_mtu + RTE_ETHER_HDR_LEN + RTE_ETHER_CRC_LEN + 8, 128u)
                                                : RTE_MBUF_DEFAULT_DATAROOM;
    // What can sit in the rings of both ports at once (1024 descriptors per
    // queue), below which a queue could be left without buffers.
    const uint32_t in_rings = (nw + (nw + (shaping ? 1 : 0))) * 2 * 1024;
    const uint32_t nbuf = cfg.mbufs ? cfg.mbufs : 16384 + nw * 8192 + (shaping ? 24576 : 0);
    if (nbuf < in_rings + 2048) {
        std::fprintf(stderr, "--mbufs %u: the rings of the two ports alone can hold %u buffers\n", nbuf, in_rings);
        die("--mbufs is too low for this number of workers");
    }
    g_sh.pool = rte_pktmbuf_pool_create("nr_pool", nbuf, 256, 0, static_cast<uint16_t>(RTE_PKTMBUF_HEADROOM + room),
                                        rte_socket_id());
    if (!g_sh.pool) {
        std::fprintf(stderr, "%u packet buffers of %u bytes need about %u MB: give the EAL more memory (-m, hugepages) "
                             "or lower --mbufs (at least %u here)\n",
                     nbuf, room, static_cast<unsigned>((uint64_t(nbuf) * (room + RTE_PKTMBUF_HEADROOM + sizeof(rte_mbuf) + 64)) >> 20),
                     in_rings + 2048);
        die("mbuf pool");
    }
    if (!shaper_register_meta()) die("mbuf dynfield");

    // The steering model must use each port's real redirection table size.
    unsigned lan_bits = nw > 1 ? rss_bits(cfg.port[LAN]) : 0, wan_bits = nw > 1 ? rss_bits(cfg.port[WAN]) : 0;
    g_sh.steer.init(nw, lan_bits ? lan_bits : 9, wan_bits ? wan_bits : 9, cfg.nat_ip);
    uint16_t ntxq = static_cast<uint16_t>(nw + (shaping ? 1 : 0));
    g_sh.rx_extra[LAN] = port_init(LAN, static_cast<uint16_t>(nw), ntxq, lan_bits != 0);
    g_sh.rx_extra[WAN] = port_init(WAN, static_cast<uint16_t>(nw), ntxq, wan_bits != 0);

    // The networks of each port and how their frames are tagged.
    for (Side s : {LAN, WAN})
        for (unsigned i = 0; i < (s == LAN ? cfg.nlan : 1u); i++) {
            const Net& n = cfg.net(s, i);
            char a[INET_ADDRSTRLEN];
            inet_ntop(AF_INET, &n.ip, a, sizeof a);
            std::printf("%s network %s/%d: ", s == LAN ? "LAN" : "WAN", a, __builtin_popcount(n.mask));
            if (!n.tag.vid) std::printf("untagged frames\n");
            else if (!n.tag.outer) std::printf("VLAN %u, priority %u\n", n.tag.vid, n.tag.prio);
            else std::printf("VLAN %u inside VLAN %u (outer tag type 0x%04x), priority %u\n", n.tag.vid, n.tag.outer,
                             cfg.outer_tpid, n.tag.prio);
        }
    if (cfg.nlan > 1) std::printf("the %u LAN networks are not routed to each other\n", cfg.nlan);

    if (cfg.v6) {
        char a[INET6_ADDRSTRLEN], b[INET6_ADDRSTRLEN];
        for (Side s : {LAN, WAN}) {
            inet_ntop(AF_INET6, g_sh.ll6[s].b, a, sizeof a);
            std::printf("%s port IPv6: %s", s == LAN ? "LAN" : "WAN", a);
            for (unsigned i = 0; i < (s == LAN ? cfg.nlan : 1u); i++) {
                const Net& n = cfg.net(s, i);
                if (!n.plen6) continue;
                inet_ntop(AF_INET6, n.ip6.b, b, sizeof b);
                std::printf(" and %s/%u", b, n.plen6);
            }
            std::printf("\n");
        }
        bool nic = g_sh.steer.v6_nic[LAN] && g_sh.steer.v6_nic[WAN];
        std::printf("IPv6: firewall %s, router advertisements %s, flows %s\n", cfg.fw6 ? "on" : "off",
                    cfg.ra ? "on" : "off",
                    !cfg.fw6 ? "stateless (any worker forwards)"
                    : nic ? "steered by the NIC, both directions to one worker"
                          : "reach their worker through software hand-off");
    }

    for (const Forward& f : cfg.snat.fwd) {
        char a[INET_ADDRSTRLEN];
        inet_ntop(AF_INET, &f.host, a, sizeof a);
        unsigned span = f.pub_last - f.pub_first;
        if (span)
            std::printf("forward %s %u-%u -> %s:%u-%u\n", f.proto == P_TCP ? "tcp" : "udp", f.pub_first, f.pub_last, a,
                        f.in_first, f.in_first + span);
        else
            std::printf("forward %s %u -> %s:%u\n", f.proto == P_TCP ? "tcp" : "udp", f.pub_first, a, f.in_first);
    }
    if (cfg.snat.dmz) {
        char a[INET_ADDRSTRLEN];
        inet_ntop(AF_INET, &cfg.snat.dmz, a, sizeof a);
        std::printf("DMZ host %s\n", a);
    }
    if (!cfg.fw.empty()) std::printf("firewall: %zu rule(s)\n", cfg.fw.count());
    for (const Prefix4& r : cfg.portmap) {
        char a[INET_ADDRSTRLEN];
        inet_ntop(AF_INET, &r.ip, a, sizeof a);
        std::printf("port mappings on request (NAT-PMP, PCP) for %s/%d\n", a, __builtin_popcount(r.mask));
    }

    for (unsigned a = 0; a < nw; a++)
        for (unsigned b = 0; b < nw; b++)
            if (a != b) g_sh.handoff[a][b] = make_ring("ho", a, b, 2048);
    Shaper* shapers[2] = {nullptr, nullptr};
    for (int s = 0; s < 2; s++) {
        if (!cfg.shape_bps[s]) continue;
        shapers[s] = new Shaper(cfg.shape_bps[s], cfg.shape_overhead);
        for (unsigned w = 0; w < nw; w++) g_sh.shape[w][s] = make_ring(s == LAN ? "sd" : "su", w, 0, 1024);
    }

    g_sh.start_ms = clock_ms();
    std::vector<std::unique_ptr<Worker>> workers;
    try {
        for (unsigned w = 0; w < nw; w++)
            workers.push_back(std::make_unique<Worker>(w, g_sh, static_cast<int>(rte_lcore_to_socket_id(lcores[w]))));
    } catch (const std::exception& e) {
        die(e.what());
    }

    Exporter exporter;
    const bool exporting = !cfg.otlp_endpoint.empty();
    if (exporting) {
        std::string err;
        if (!otlp_parse_endpoint(cfg.otlp_endpoint, exporter.to, err)) die("otlp-endpoint");  // checked by parse_args
        exporter.resource = otlp_resource(cfg);
        std::printf("telemetry: OTLP metrics to %s every %u s\n", cfg.otlp_endpoint.c_str(), cfg.otlp_interval_s);
    }

    std::signal(SIGINT, on_signal);
    std::signal(SIGTERM, on_signal);
    std::signal(SIGUSR1, on_usr1);
    for (unsigned w = 0; w < nw; w++)
        rte_eal_remote_launch([](void* p) { return static_cast<Worker*>(p)->run(); }, workers[w].get(), lcores[w]);
    struct ShArg { Shaper** s; uint16_t q; } sharg{shapers, static_cast<uint16_t>(nw)};
    if (shaping)
        rte_eal_remote_launch([](void* p) {
            auto* a = static_cast<ShArg*>(p);
            shaper_loop(g_sh, a->s, a->q);
            return 0;
        }, &sharg, shaper_lcore);

    std::printf("dpdk-nat-router: %u worker(s)%s, filtering %s\n", nw, shaping ? " + shaper" : "",
                cfg.eif ? "endpoint-independent" : "address-and-port-dependent");
    std::fflush(stdout);
    // Under a service manager (Type=notify): the ports are set up and the
    // workers run. With WatchdogSec= it also expects a sign of life, which it
    // gets while every worker and the shaper keep going round their loops.
    const uint64_t watchdog_ms = sd_watchdog_ms();
    const uint64_t STALL_MS = 2000;
    if (watchdog_ms && watchdog_ms < 2 * STALL_MS)
        std::printf("warning: a watchdog period under %lu s is shorter than the time a stalled lcore takes to be noticed\n",
                    2 * STALL_MS / 1000);
    sd_notify("READY=1");
    uint64_t last = clock_ms(), last_export = last - cfg.otlp_interval_s * 1000ull, last_alive = last;
    int link_up[2] = {-1, -1};
    uint32_t link_mbps[2] = {0, 0};
    bool stalled = false;
    while (!g_sh.stop.load()) {
        rte_delay_us_sleep(100000);
        bool link_changed = false;
        for (Side s : {LAN, WAN}) {
            rte_eth_link link{};
            if (rte_eth_link_get_nowait(cfg.port[s], &link) != 0 || link.link_status == link_up[s]) continue;
            link_up[s] = link.link_status;
            link_mbps[s] = link.link_status ? link.link_speed : 0;
            link_changed = true;
            if (link.link_status) std::printf("%s port link up, %u Mbit/s\n", s == LAN ? "LAN" : "WAN", link.link_speed);
            else std::printf("%s port link down\n", s == LAN ? "LAN" : "WAN");
            std::fflush(stdout);
        }
        if (link_changed) notify_status(nw, link_up, link_mbps);
        bool asked = g_print_stats.exchange(false);  // SIGUSR1
        if (asked || (cfg.stats_interval_s && clock_ms() - last >= cfg.stats_interval_s * 1000ull)) {
            if (!asked) last = clock_ms();
            print_stats(workers, shapers);
        }
        if (exporting && clock_ms() - last_export >= cfg.otlp_interval_s * 1000ull) {
            last_export = clock_ms();
            exporter.run(workers, shapers, link_up, link_mbps);
            std::fflush(stdout);
        }
        uint64_t now = clock_ms();
        if (now - last_alive >= 1000) {
            last_alive = now;
            // An lcore that stopped going round its loop forwards nothing.
            // It is said once, and the watchdog gets no sign of life, so a
            // service manager that runs one restarts the router.
            int stuck = -1;
            uint64_t since = 0;
            for (unsigned w = 0; w < nw && stuck < 0; w++) {
                since = now - RTE_MIN(now, workers[w]->alive_ms.load(std::memory_order_relaxed));
                if (since > STALL_MS) stuck = static_cast<int>(w);
            }
            if (stuck < 0 && shaping) {
                since = now - RTE_MIN(now, g_sh.shaper_alive_ms.load(std::memory_order_relaxed));
                if (since > STALL_MS) stuck = static_cast<int>(nw);
            }
            if (stuck >= 0 && !stalled) {
                if (stuck < static_cast<int>(nw)) std::printf("worker %d has not gone round its loop for %lu ms\n", stuck, since);
                else std::printf("the shaper has not gone round its loop for %lu ms\n", since);
            } else if (stuck < 0 && stalled) {
                std::printf("every lcore is going round its loop again\n");
            }
            stalled = stuck >= 0;
            if (!stalled && watchdog_ms) sd_notify("WATCHDOG=1");
        }
    }
    sd_notify("STOPPING=1");
    rte_eal_mp_wait_lcore();
    print_stats(workers, shapers);
    if (exporting) exporter.run(workers, shapers, link_up, link_mbps);  // the final values
    for (Side s : {LAN, WAN}) rte_eth_dev_stop(cfg.port[s]);
    workers.clear();  // while the EAL is alive: a worker frees the packets it still holds for a neighbour
    rte_eal_cleanup();
    return 0;
}
