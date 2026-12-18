#include <arpa/inet.h>
#include <cctype>
#include <cstring>
#include <csignal>
#include <cstdio>
#include <cstdlib>
#include <ctime>
#include <memory>
#include <string>
#include <vector>

#include <rte_eal.h>
#include <rte_ethdev.h>
#include <rte_lcore.h>
#include <rte_mempool.h>
#include <rte_ring.h>
#include <rte_version.h>

#include "control.hpp"
#include "lease.hpp"
#include "sdnotify.hpp"
#include "shaper.hpp"
#include "telemetry.hpp"
#include "worker.hpp"

#ifndef NR_VERSION
#define NR_VERSION "0"
#endif

using namespace nr;

static Shared g_sh;
// What each port is called in the messages: LAN, LAN2, ... and, for a WAN
// port, WAN or the name of its (first) uplink.
static std::string g_port_name[MAX_PORTS];

static void name_ports() {
    const Config& c = g_sh.cfg;
    unsigned lans = 0;
    for (unsigned p = 0; p < c.nports; p++) {
        if (c.ports[p].side == LAN) {
            g_port_name[p] = lans++ ? "LAN" + std::to_string(lans) : "LAN";
            continue;
        }
        for (unsigned u = c.nwan; u-- > 0;)
            if (c.wan[u].port == p) g_port_name[p] = c.wan[u].name == "wan" ? "WAN" : c.wan[u].name;
    }
}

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

// Per port: it started with interrupts for received frames asked for (port_init).
static bool g_port_intr[MAX_PORTS];

// Sets up one port of Config::ports. Returns true when an extra RX queue had
// to be created (see Shared::rx_extra).
static bool port_init(unsigned pi, uint16_t nrxq, uint16_t ntxq, bool rss) {
    const Side side = g_sh.cfg.ports[pi].side;
    uint16_t port = g_sh.cfg.ports[pi].id;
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
    for (unsigned i = 0; i < g_sh.cfg.nets(side); i++)
        stacked = stacked || (g_sh.cfg.net(side, i).port == pi && g_sh.cfg.net(side, i).tag.outer);
    bool qinq = stacked && rss && (info.rx_offload_capa & RTE_ETH_RX_OFFLOAD_VLAN_EXTEND);
    if (qinq) conf.rxmode.offloads |= RTE_ETH_RX_OFFLOAD_VLAN_EXTEND;
    // One tag: the NIC removes it from the received frames, where the
    // configuration says that is a gain (Config::nic_strip), and leaves the
    // VLAN beside the frame, where Worker::untag reads it. On the X710 this
    // keeps the driver's vector receive function and changes nothing to the
    // hash. The tag of a sent frame stays the router's work: asking the NIC
    // for it (RTE_ETH_TX_OFFLOAD_VLAN_INSERT) takes the X710 driver off its
    // vector transmit function, which costs what the insertion would save
    // (SPEC section 3, "VLAN tags and the NIC").
    const bool strip_asked = g_sh.cfg.nic_strip(pi);
    const bool strip = strip_asked && (info.rx_offload_capa & RTE_ETH_RX_OFFLOAD_VLAN_STRIP);
    if (strip) conf.rxmode.offloads |= RTE_ETH_RX_OFFLOAD_VLAN_STRIP;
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
    // Jumbo frames are a setting of the LAN ports alone; a WAN port keeps
    // dropping what is longer than a plain Ethernet frame.
    const uint32_t mtu = side == LAN ? g_sh.cfg.lan_mtu : WAN_MTU;
    if (mtu > WAN_MTU) {
        if (mtu > info.max_mtu) {
            std::fprintf(stderr, "%s port %u takes an MTU of %u at most\n", g_port_name[pi].c_str(), port, info.max_mtu);
            die("--lan-mtu is above what the LAN port supports");
        }
        conf.rxmode.mtu = mtu;
    }
    // An interrupt for a frame received on a queue, for the lcore that waits
    // for one (idle.hpp): asked for here, turned on by that lcore when it is
    // about to wait and off when it polls, so a loaded port raises none. A
    // port that does not start with it (a driver that has one interrupt for
    // everything, no MSI-X) is set up again without, unless the setting
    // insists; a driver that knows nothing of it ignores the request, and
    // waiters_open finds out.
    bool intr = g_sh.cfg.want_intr();
    bool extra = false;
    for (bool again = false;; again = true) {
        conf.intr_conf.rxq = intr;
        if (rte_eth_dev_configure(port, nrxq, ntxq, &conf) != 0) {
            if (nrxq >= ntxq || rte_eth_dev_configure(port, ntxq, ntxq, &conf) != 0) die("rte_eth_dev_configure");
            nrxq = ntxq;
            extra = true;
        }
        if (qinq && rte_eth_dev_set_vlan_ether_type(port, RTE_ETH_VLAN_TYPE_OUTER, g_sh.cfg.outer_tpid) != 0)
            die("the NIC refused the type of the outer VLAN tag");
        // The MAC address an uplink asks its port to take (--wan-mac): before the
        // port starts, so that its first frame already carries it.
        for (unsigned u = 0; u < g_sh.cfg.nwan; u++) {
            const Uplink& up = g_sh.cfg.wan[u];
            if (side != WAN || up.port != pi || !up.mac_set) continue;
            rte_ether_addr own{}, want = up.mac;
            char a[RTE_ETHER_ADDR_FMT_SIZE], b[RTE_ETHER_ADDR_FMT_SIZE];
            rte_eth_macaddr_get(port, &own);
            rte_ether_format_addr(a, sizeof a, &want);
            rte_ether_format_addr(b, sizeof b, &own);
            if (rte_eth_dev_default_mac_addr_set(port, &want) != 0) {
                std::fprintf(stderr, "%s port %u: the NIC did not take the MAC address %s\n", g_port_name[pi].c_str(), port, a);
                die("the MAC address of the port could not be set");
            }
            if (!again) std::printf("%s port %u: MAC address %s (set; the card's own is %s)\n", g_port_name[pi].c_str(), port, a, b);
            break;
        }
        uint16_t nrxd = 1024, ntxd = 1024;
        if (rte_eth_dev_adjust_nb_rx_tx_desc(port, &nrxd, &ntxd) != 0) die("adjust descriptors");
        int socket = rte_eth_dev_socket_id(port);
        for (uint16_t q = 0; q < nrxq; q++)
            if (rte_eth_rx_queue_setup(port, q, nrxd, socket, nullptr, g_sh.pool) != 0) die("rx queue setup");
        for (uint16_t q = 0; q < ntxq; q++)
            if (rte_eth_tx_queue_setup(port, q, ntxd, socket, nullptr) != 0) die("tx queue setup");
        if (rte_eth_dev_start(port) == 0) break;
        if (!intr || g_sh.cfg.idle_intr == Config::INTR_ON) die("rte_eth_dev_start");
        std::printf("%s port %u: does not start with interrupts for received frames, set up again without\n",
                    g_port_name[pi].c_str(), port);
        intr = false;
    }
    g_port_intr[pi] = intr;
    // A port that was started with them has them on, and they stay on, also
    // where the lcores end up sleeping by the clock because another port has
    // none: turned off, the X710 holds received frames back (idle.hpp).
    // The buffers were sized for the longest frame (main). A driver that
    // still spreads a frame over several of them breaks the packet path and
    // the bulk freeing, which both count on one frame in one buffer.
    rte_eth_rxq_info qi{};
    if (rte_eth_rx_queue_info_get(port, 0, &qi) == 0 && qi.scattered_rx)
        die("the port would split received frames over several buffers");
    if (rte_eth_macaddr_get(port, &g_sh.mac[pi]) != 0) die("rte_eth_macaddr_get");
    g_sh.ll6[pi] = link_local_of(g_sh.mac[pi]);

    const char* name = g_port_name[pi].c_str();
    char dev[RTE_ETH_NAME_MAX_LEN] = "?";
    rte_eth_dev_get_name_by_port(port, dev);
    std::printf("%s port %u is %s (%s)\n", name, port, dev, info.driver_name);
    std::printf("%s port %u: IPv4 header checksum verified by %s, sent buffers freed %s\n", name, port,
                rx_csum ? "the NIC" : "the router", fast_free ? "in bulk" : "one by one");
    if (strip) {
        // With the receive function the driver chose: removing the tags must not have taken it off its fast one.
        rte_eth_burst_mode rxm{};
        const bool known = rte_eth_rx_burst_mode_get(port, 0, &rxm) == 0;
        std::printf("%s port %u: VLAN tag of received frames removed by the NIC%s%s%s\n", name, port,
                    known ? ", receive path \"" : "", known ? rxm.info : "", known ? "\"" : "");
    } else if (strip_asked) {
        std::printf("%s port %u: this NIC does not remove VLAN tags, the router does\n", name, port);
    }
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
    g_sh.steer.nic[pi] = true;
    const uint64_t need6 = RTE_ETH_RSS_NONFRAG_IPV6_TCP | RTE_ETH_RSS_NONFRAG_IPV6_UDP;
    g_sh.steer.v6_nic[pi] = (info.flow_type_rss_offloads & need6) == need6 && (side == LAN || g_sh.steer.v6_sym);
    return extra;
}

// What ends the wait of each lcore that may wait for an interrupt (idle.hpp):
// for a worker, a frame on its receive queue of any port, and on the queue
// worker 0 polls besides its own where there is one (Shared::rx_extra); for
// every one of them and for the shaper, which has no receive queue, another
// lcore that wakes it. All of them or none: a worker that waited with one of
// its queues unable to wake it would leave that queue's frames lying. False,
// and why, when a port has no such interrupt; nothing is left open then.
// Where the lcores wait for an interrupt: the interrupt of each receive queue
// goes to the processor of the lcore that waits for it (idle.hpp, irq_pin).
// Vector 0 of a port is the device's own (link changes) and queue q has
// vector q + 1: so the Intel drivers count. With a driver that counts
// otherwise the wrong interrupts are moved, and a frame wakes its lcore
// through another processor as it did before. Only devices that vfio-pci
// holds have such interrupts: a TAP device has none to move.
static void irqs_pin(unsigned nw, const std::vector<unsigned>& lcores) {
    const Config& c = g_sh.cfg;
    for (unsigned p = 0; p < c.nports; p++) {
        char dev[RTE_ETH_NAME_MAX_LEN] = "";
        if (rte_eth_dev_get_name_by_port(c.ports[p].id, dev) != 0) continue;
        int err = 0;
        unsigned moved = 0;
        for (unsigned w = 0; w < nw && !err; w++) {
            err = irq_pin(dev, w + 1, static_cast<unsigned>(rte_lcore_to_cpu_id(static_cast<int>(lcores[w]))));
            moved += !err;
        }
        if (err == ENOENT && !moved) continue;
        if (!err)
            std::printf("%s port %u: the interrupt of each receive queue is handled on the processor of its lcore\n",
                        g_port_name[p].c_str(), c.ports[p].id);
        else
            std::printf("%s port %u: the interrupts of its receive queues stay where the kernel put them (%s): a frame "
                        "wakes its lcore through another processor, which takes longer\n",
                        g_port_name[p].c_str(), c.ports[p].id, std::strerror(err));
    }
}

static bool waiters_open(unsigned nw, bool shaping, std::string& why) {
    const Config& c = g_sh.cfg;
    auto fail = [&why](const std::string& w) {
        for (Waiter& x : g_sh.wait) x.close();
        why = w;
        return false;
    };
    for (unsigned p = 0; p < c.nports; p++)
        if (!g_port_intr[p]) return fail("the " + g_port_name[p] + " port does not start with them");
    // A driver without them makes the library say so as an error, once per queue; here it is an answer.
    const int level = rte_log_get_level(rte_eth_dev_logtype);
    if (c.idle_intr == Config::INTR_AUTO) rte_log_set_level(rte_eth_dev_logtype, RTE_LOG_CRIT);
    std::string bad;
    for (unsigned w = 0; w < nw && bad.empty(); w++) {
        Waiter& wt = g_sh.wait[w];
        if (!wt.open()) {
            bad = std::string("no epoll instance or eventfd (") + std::strerror(errno) + ")";
            break;
        }
        for (unsigned p = 0; p < c.nports && bad.empty(); p++)
            if (!wt.add_rxq(c.ports[p].id, static_cast<uint16_t>(w)) ||
                (w == 0 && g_sh.rx_extra[p] && !wt.add_rxq(c.ports[p].id, static_cast<uint16_t>(nw))))
                bad = "the driver of the " + g_port_name[p] + " port has none for its receive queues";
    }
    if (bad.empty() && shaping && !g_sh.wait[WAIT_SHAPER].open())
        bad = std::string("no epoll instance or eventfd (") + std::strerror(errno) + ")";
    rte_log_set_level(rte_eth_dev_logtype, static_cast<uint32_t>(level));
    return bad.empty() ? true : fail(bad);
}

static rte_ring* make_ring(const char* kind, unsigned a, unsigned b, unsigned size) {
    char name[RTE_RING_NAMESIZE];
    std::snprintf(name, sizeof name, "nr_%s_%u_%u", kind, a, b);
    rte_ring* r = rte_ring_create(name, size, rte_socket_id(), RING_F_SP_ENQ | RING_F_SC_DEQ);
    if (!r) die("rte_ring_create");
    return r;
}

static const char* why_down(unsigned up) {
    switch (g_sh.up_why[up].load(std::memory_order_relaxed)) {
    case UP_NO_LINK: return "no link";
    case UP_NO_GATEWAY: return "the gateway does not answer";
    case UP_NO_PROBE: return "the probe address does not answer";
    case UP_NO_ADDR: return "it has no address (DHCP)";
    default: return "not answering";
    }
}

// out: where to; the share of the time the lcores slept is said to the standard output only, which it is counted for.
// How many leases of the DHCP server run now, per LAN network: counted in
// what worker 0 last copied for the main lcore (Shared::dhcpd_rows).
static void dhcpd_running(uint32_t run[MAX_LAN]) {
    std::fill(run, run + MAX_LAN, 0u);
    rte_spinlock_lock(&g_sh.status_lock);
    const std::shared_ptr<const DhcpdRows> rows = g_sh.dhcpd_rows;
    rte_spinlock_unlock(&g_sh.status_lock);
    const uint64_t now = clock_ms();
    if (rows) for (const DhcpdRow& r : *rows) if (r.net < MAX_LAN && r.end > now) run[r.net]++;
}

static void print_stats(const std::vector<std::unique_ptr<Worker>>& ws, Shaper* shapers[][2], FILE* out = stdout) {
    const Config& c = g_sh.cfg;
    std::vector<WorkerSample> samples;
    samples.reserve(ws.size());
    for (const auto& w : ws) samples.push_back(w->stats.read());
    WorkerStats t;
    uint64_t sessions = 0, mappings = 0, sessions6 = 0, pinned = 0, on_up[MAX_WAN] = {};
    uint64_t lan_flows = 0, cut = 0, doubted = 0;
    std::fprintf(out, "workers rx:");
    for (const auto& w : samples) {
        const WorkerStats& s = w.st;
        std::fprintf(out, " %lu", s.rx);
        t.rx += s.rx; t.tx += s.tx; t.tx_drop += s.tx_drop; t.handoff += s.handoff;
        t.rss_mismatch += s.rss_mismatch; t.handoff_wan += s.handoff_wan; t.handoff_drop += s.handoff_drop; t.shaped += s.shaped; t.shape_drop += s.shape_drop;
        t.hairpin += s.hairpin; t.arp_rx += s.arp_rx; t.arp_req_tx += s.arp_req_tx;
        t.neigh_miss += s.neigh_miss; t.neigh_wait += s.neigh_wait; t.neigh_claim += s.neigh_claim; t.not_ip += s.not_ip; t.bad_ip += s.bad_ip; t.frag += s.frag;
        t.bad_csum += s.bad_csum; t.csum_sw += s.csum_sw;
        t.wrong_vlan += s.wrong_vlan;
        t.not_for_us += s.not_for_us; t.spoof += s.spoof; t.unsupported += s.unsupported;
        t.no_mapping += s.no_mapping; t.filtered += s.filtered; t.no_port += s.no_port;
        t.no_session += s.no_session; t.in_limit += s.in_limit; t.host_limit += s.host_limit; t.frag_note += s.frag_note; t.ttl += s.ttl; t.local_echo += s.local_echo; t.icmp_err += s.icmp_err;
        t.too_big += s.too_big; t.frag_out += s.frag_out; t.frag_fwd += s.frag_fwd; t.frag_wait += s.frag_wait;
        sessions += w.sessions; mappings += w.mappings;
        sessions6 += w.sessions6;
        t.v6_fwd += s.v6_fwd; t.nd_rx += s.nd_rx; t.ns_tx += s.ns_tx; t.ra_tx += s.ra_tx;
        t.fwd += s.fwd; t.dmz += s.dmz; t.fw_out += s.fw_out; t.fw_in += s.fw_in;
        t.fw_lan += s.fw_lan; t.lan_fwd += s.lan_fwd; t.lan_note += s.lan_note; t.fw_log_lost += s.fw_log_lost;
        lan_flows += w.lan_sessions;
        cut += w.cut;
        doubted += w.doubted;
        t.portmap += s.portmap; t.portmap_refused += s.portmap_refused; t.portmap_drop += s.portmap_drop;
        t.no_uplink += s.no_uplink; t.failover += s.failover; t.probe_tx += s.probe_tx;
        t.no_addr += s.no_addr; t.dhcp_tx += s.dhcp_tx; t.dhcp_rx += s.dhcp_rx; t.dhcp_stray += s.dhcp_stray;
        t.dhcpd_rx += s.dhcpd_rx; t.dhcpd_tx += s.dhcpd_tx; t.dhcpd_nak += s.dhcpd_nak; t.dhcpd_drop += s.dhcpd_drop;
        t.dhcpd_full += s.dhcpd_full; t.dhcpd_conflict += s.dhcpd_conflict;
        pinned += w.pins;
        for (unsigned u = 0; u < c.nwan; u++) on_up[u] += w.mappings_on[u];
    }
    std::fprintf(out, "\n  rx %lu tx %lu tx_drop %lu | handoff %lu (of which from WAN port %lu, drop %lu) rss_mismatch %lu hairpin %lu | sessions %lu mappings %lu\n",
                t.rx, t.tx, t.tx_drop, t.handoff, t.handoff_wan, t.handoff_drop, t.rss_mismatch, t.hairpin, sessions, mappings);
    std::fprintf(out, "  drops: not_ip %lu bad_ip %lu bad_csum %lu frag %lu not_for_us %lu spoof %lu unsupported %lu no_mapping %lu "
                "filtered %lu no_port %lu no_session %lu in_limit %lu host_limit %lu ttl %lu neigh_miss %lu wrong_vlan %lu too_big %lu\n",
                t.not_ip, t.bad_ip, t.bad_csum, t.frag, t.not_for_us, t.spoof, t.unsupported, t.no_mapping, t.filtered,
                t.no_port, t.no_session, t.in_limit, t.host_limit, t.ttl, t.neigh_miss, t.wrong_vlan, t.too_big);
    std::fprintf(out, "  arp rx %lu req_tx %lu neigh_wait %lu neigh_claim %lu | local_echo %lu icmp_err %lu | shaped %lu (ring drop %lu) | csum_sw %lu\n",
                t.arp_rx, t.arp_req_tx, t.neigh_wait, t.neigh_claim, t.local_echo, t.icmp_err, t.shaped, t.shape_drop, t.csum_sw);
    // A worker's pool of public ports runs dry on its own, whatever the others
    // have left: for each protocol, the pool with the smallest share still free.
    std::fprintf(out, "  public ports free, in the fullest pool:");
    static const char* proto[P_COUNT] = {"tcp", "udp", "icmp"};
    for (int p = 0; p < P_COUNT; p++) {
        size_t low = 0, of = 0;
        unsigned at = 0, on = 0;
        bool any = false;
        for (unsigned u = 0; u < c.nwan; u++)
            for (const auto& w : samples) {
                const size_t f = w.free_ports[u][p], n = w.pool_ports[u][p];
                // Fuller: a smaller share free (f / n below low / of), and a pool without any port before all.
                if (any && !(n == 0 ? of != 0 : f * of < low * n)) continue;
                low = f; of = n; at = w.id; on = u; any = true;
            }
        std::fprintf(out, " %s %zu of %zu (worker %u%s%s)%s", proto[p], low, of, at, c.nwan > 1 ? ", " : "",
                    c.nwan > 1 ? c.wan[on].name.c_str() : "", p + 1 < P_COUNT ? "," : "\n");
    }
    std::fprintf(out, "  fragments: frag_fwd %lu frag_wait %lu frag_out %lu frag_note %lu\n", t.frag_fwd, t.frag_wait, t.frag_out, t.frag_note);
    // Rules may come and go while the router runs: the line stays once it has had something to say.
    if (g_sh.cfg.snat.active() || !g_sh.cfg.fw.empty() || t.fwd || t.dmz || t.fw_out || t.fw_in || t.fw_lan || cut)
        std::fprintf(out, "  rules: port forwards %lu dmz host %lu | firewall drops out %lu in %lu lan %lu | sessions ended by a "
                          "change of the rules %lu | log lines lost %lu\n",
                     t.fwd, t.dmz, t.fw_out, t.fw_in, t.fw_lan, cut, t.fw_log_lost);
    // A few of these come with ordinary traffic (a reset far ahead of what the host has acknowledged);
    // many of them, to connections that go on, are someone guessing.
    if (doubted)
        std::fprintf(out, "  tcp: %lu reset(s) or FIN from outside forwarded but not believed (sequence number out of place)\n", doubted);
    if (c.lan_routing)
        std::fprintf(out, "  between LAN networks: forwarded %lu, flows %lu (each counted on the two workers that see it), notes %lu\n",
                     t.lan_fwd, lan_flows, t.lan_note);
    if (!g_sh.cfg.portmap.empty())
        std::fprintf(out, "  port mappings on request: granted %lu refused %lu dropped %lu | pinned %lu\n", t.portmap,
                    t.portmap_refused, t.portmap_drop, pinned);
    if (g_sh.cfg.v6)
        std::fprintf(out, "  ipv6: forwarded %lu sessions %lu | nd rx %lu ns_tx %lu ra_tx %lu\n", t.v6_fwd, sessions6, t.nd_rx,
                    t.ns_tx, t.ra_tx);
    if (c.nwan > 1) {
        const uint32_t alive = g_sh.up_mask.load(std::memory_order_relaxed);
        std::fprintf(out, "  uplinks:");
        for (unsigned u = 0; u < c.nwan; u++)
            std::fprintf(out, " %s %s (%lu mappings)%s", c.wan[u].name.c_str(), alive >> u & 1 ? "up" : "DOWN", on_up[u],
                        u + 1 < c.nwan ? "," : "");
        std::fprintf(out, " | failover %lu no_uplink %lu probe_tx %lu\n", t.failover, t.no_uplink, t.probe_tx);
    }
    if (c.dyn) {
        // What worker 0 last wrote about the addresses the provider gives.
        rte_spinlock_lock(&g_sh.status_lock);
        std::string line;
        for (unsigned u = 0; u < c.nwan; u++)
            if (g_sh.status4[u][0]) line += std::string(line.empty() ? "" : ", ") + g_sh.status4[u];
        if (g_sh.status6[0]) line += std::string(line.empty() ? "" : ", ") + g_sh.status6;
        rte_spinlock_unlock(&g_sh.status_lock);
        std::fprintf(out, "  from the provider: %s | dhcp tx %lu rx %lu (not believed %lu), no_addr %lu\n",
                    line.empty() ? "nothing yet" : line.c_str(), t.dhcp_tx, t.dhcp_rx, t.dhcp_stray, t.no_addr);
    }
    if (c.dhcpd) {
        uint32_t run[MAX_LAN];
        dhcpd_running(run);
        std::string line;
        for (unsigned i = 0; i < c.nlan; i++)
            if (c.dhcp_srv[i].on)
                line += std::string(line.empty() ? "" : ", ") + c.lan[i].name + " " + std::to_string(run[i]) + " lease(s) of " +
                        std::to_string(c.dhcp_capacity(i));
        std::fprintf(out, "  dhcp server: %s | rx %lu tx %lu (refusals %lu), dhcpd_drop %lu dhcpd_full %lu, conflicts %lu\n",
                    line.c_str(), t.dhcpd_rx, t.dhcpd_tx, t.dhcpd_nak, t.dhcpd_drop, t.dhcpd_full, t.dhcpd_conflict);
    }
    for (unsigned p = 0; p < c.nports; p++) {
        const uint16_t dev = c.ports[p].id;
        rte_eth_stats es{};
        if (rte_eth_stats_get(dev, &es) == 0)
            std::fprintf(out, "  %s port: rx %lu tx %lu | rx missed %lu rx errors %lu rx no-buffer %lu tx errors %lu\n",
                        g_port_name[p].c_str(), es.ipackets, es.opackets, es.imissed, es.ierrors, es.rx_nombuf, es.oerrors);
        // Name the driver counters behind a non-zero error total.
        if (es.ierrors || es.oerrors) {
            int n = rte_eth_xstats_get(dev, nullptr, 0);
            if (n > 0) {
                std::vector<rte_eth_xstat> xs(n);
                std::vector<rte_eth_xstat_name> xn(n);
                if (rte_eth_xstats_get(dev, xs.data(), n) == n && rte_eth_xstats_get_names(dev, xn.data(), n) == n)
                    for (int i = 0; i < n; i++)
                        if (xs[i].value && std::strstr(xn[i].name, "error") && std::strchr(xn[i].name, '_') &&
                            std::strcmp(xn[i].name, "rx_errors") && std::strcmp(xn[i].name, "tx_errors"))
                            std::fprintf(out, "    %s %lu\n", xn[i].name, xs[i].value);
            }
        }
    }
    static const char* dir[2] = {"down", "up"};
    for (unsigned u = 0; u < c.nwan; u++)
        for (int sd = 0; sd < 2; sd++) {
            const Shaper* sp = shapers[u][sd];
            if (!sp) continue;
            const auto stats = sp->stats.read();
            // With one uplink the line reads as it always did.
            std::fprintf(out, "  shaper %s%s%s: sent %lu pkts %lu bytes, backlog %u pkts, drops codel %lu overflow %lu\n",
                        c.nwan > 1 ? c.wan[u].name.c_str() : "", c.nwan > 1 ? " " : "", dir[sd], stats.sent_pkts,
                        stats.sent_bytes, stats.backlog_pkts, stats.drops_codel, stats.drops_overflow);
        }
    // How idle each lcore was since the statistics before these: the share
    // of that time its loop slept. A worker near 0 is busy, or gets packets
    // too close together to sleep between them. Not said at the end: the
    // lcores have stopped by then, and the share would be of a time they were gone for.
    if (c.idle_sleep_us && out == stdout && !g_sh.stop.load(std::memory_order_relaxed)) {
        static uint64_t prev[MAX_WORKERS + 1], prev_at = g_sh.start_ms * 1000000;
        const uint64_t at = clock_ns(), span = at > prev_at ? at - prev_at : 1;
        auto share = [&](unsigned i, uint64_t slept) {
            const uint64_t d = slept - prev[i];
            prev[i] = slept;
            return static_cast<unsigned>(RTE_MIN(100ull, d * 100 / span));
        };
        std::fprintf(out, "  asleep, of the time since the last statistics: workers");
        for (const auto& w : samples) std::fprintf(out, " %u", share(w.id, w.st.sleep_ns));
        std::fprintf(out, " %%");
        const bool shaper = g_sh.shape[0][LAN] || g_sh.shape[0][WAN];
        if (shaper) std::fprintf(out, ", shaper %u %%", share(MAX_WORKERS, g_sh.shaper_sleep_ns.load(std::memory_order_relaxed)));
        std::fprintf(out, "\n");
        // Where the lcores wait for an interrupt: how often each has waited,
        // and how many of the waits a frame or another lcore ended. The
        // others ran out of time: the round an idle lcore makes for its timers.
        if (g_sh.intr) {
            std::fprintf(out, "  waits for an interrupt, ended by a frame or another lcore / all: workers");
            for (const auto& w : samples) std::fprintf(out, " %lu/%lu", w.st.wait_woken, w.st.waits);
            if (shaper) {
                const uint64_t woken = g_sh.shaper_woken.load(std::memory_order_relaxed);
                std::fprintf(out, ", shaper %lu/%lu", woken, RTE_MAX(woken, g_sh.shaper_waits.load(std::memory_order_relaxed)));
            }
            std::fprintf(out, "\n");
        }
        prev_at = at;
    }
    std::fflush(out);
}

// The minute of the week in local time, Monday 00:00 = 0: what the rules with hours go by.
static uint32_t minute_of_week() {
    const time_t t = time(nullptr);
    struct tm lt;
    localtime_r(&t, &lt);
    return static_cast<uint32_t>(((lt.tm_wday + 6) % 7) * 1440 + lt.tm_hour * 60 + lt.tm_min);
}

// What the rules with `log` decided, as the workers left it (Worker::fw_log).
static bool print_fw_log(const std::vector<std::unique_ptr<Worker>>& ws) {
    static const char* dir[FW_DIRS] = {"out", "in", "lan"};
    static const char* proto[] = {"tcp", "udp", "icmp", "?", "esp", "another protocol"};
    bool any = false;
    FwLogRec r;
    for (auto& w : ws)
        for (unsigned n = 0; n < FwLog::N && w->fwlog.take(r); n++) {
            char a[INET6_ADDRSTRLEN], b[INET6_ADDRSTRLEN];
            inet_ntop(r.v6 ? AF_INET6 : AF_INET, r.src.b, a, sizeof a);
            inet_ntop(r.v6 ? AF_INET6 : AF_INET, r.dst.b, b, sizeof b);
            const char* l = r.v6 ? "[" : "";
            const char* e = r.v6 ? "]" : "";
            if (r.proto > P_UDP)
                std::printf("fw: %s %s %s %s -> %s (rule %u)\n", dir[r.dir % FW_DIRS], r.allow ? "allow" : "deny",
                            proto[r.proto <= P_OTHER ? r.proto : P_COUNT], a, b, r.rule);
            else
                std::printf("fw: %s %s %s %s%s%s:%u -> %s%s%s:%u (rule %u)\n", dir[r.dir % FW_DIRS], r.allow ? "allow" : "deny",
                            proto[r.proto], l, a, e, r.sport, l, b, e, r.dport, r.rule);
            any = true;
        }
    return any;
}

// The periodic export of the metrics, and what is said about it: a line when
// it starts to work and a line when it stops working, not one per attempt.
struct Exporter {
    OtlpEndpoint to;
    std::vector<std::pair<std::string, std::string>> resource;
    uint64_t start_ns = unix_ns();
    uint64_t failed = 0;  // attempts since the last one that worked
    bool worked = false;

    void run(const std::vector<std::unique_ptr<Worker>>& ws, Shaper* shapers[][2], const int* link_up,
             const uint32_t* link_mbps) {
        const Config& c = g_sh.cfg;
        MetricsInput in;
        in.cfg = &c;
        in.workers.reserve(ws.size());
        for (const auto& w : ws) in.workers.push_back(w->stats.read());
        for (unsigned u = 0; u < c.nwan; u++)
            for (int s = 0; s < 2; s++)
                if (shapers[u][s]) in.shaper[u][s] = shapers[u][s]->stats.read();
        in.nports = c.nports;
        for (unsigned p = 0; p < c.nports; p++) {
            in.port[p].valid = rte_eth_stats_get(c.ports[p].id, &in.port[p].st) == 0;
            in.port[p].link_up = link_up[p] == 1;
            in.port[p].speed_mbps = link_mbps[p];
            for (char ch : g_port_name[p]) in.port[p].name += static_cast<char>(std::tolower(static_cast<unsigned char>(ch)));
        }
        in.up_mask = g_sh.up_mask.load(std::memory_order_relaxed);
        in.mbufs_in_use = rte_mempool_in_use_count(g_sh.pool);
        in.mbufs_total = g_sh.pool->size;
        in.shaper_sleep_ns = g_sh.shaper_sleep_ns.load(std::memory_order_relaxed);
        in.intr = g_sh.intr;
        in.shaper_woken = g_sh.shaper_woken.load(std::memory_order_relaxed);
        in.shaper_waits = RTE_MAX(in.shaper_woken, g_sh.shaper_waits.load(std::memory_order_relaxed));
        if (c.dhcpd) dhcpd_running(in.dhcp_leases);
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
static void notify_status(unsigned nw, const int* link_up, const uint32_t* link_mbps) {
    const Config& c = g_sh.cfg;
    std::string b = "STATUS=" + std::to_string(nw) + " worker(s)";
    for (unsigned p = 0; p < c.nports; p++) {
        if (link_up[p] == 1) b += ", " + g_port_name[p] + " link up " + std::to_string(link_mbps[p]) + " Mbit/s";
        else b += ", " + g_port_name[p] + " link down";
    }
    if (c.nwan > 1) {
        const uint32_t alive = g_sh.up_mask.load(std::memory_order_relaxed);
        for (unsigned u = 0; u < c.nwan; u++)
            if (!(alive >> u & 1)) b += ", uplink " + c.wan[u].name + " down";
    }
    if (c.dyn) {
        rte_spinlock_lock(&g_sh.status_lock);
        for (unsigned u = 0; u < c.nwan; u++)
            if (g_sh.status4[u][0]) b += std::string(", ") + g_sh.status4[u];
        if (g_sh.status6[0]) b += std::string(", ") + g_sh.status6;
        rte_spinlock_unlock(&g_sh.status_lock);
    }
    sd_notify(b.c_str());
}

// Writes the lease file when worker 0 says a lease changed (Shared::leases),
// or in any case with `now`. A file that cannot be written is said once.
static void save_leases(const Config& cfg, bool now) {
    static uint32_t seen = 0;
    static bool failed = false;
    const uint32_t gen = g_sh.lease_gen.load(std::memory_order_acquire);
    if (gen == seen && !now) return;
    seen = gen;
    rte_spinlock_lock(&g_sh.status_lock);
    const Leases l = g_sh.leases;
    rte_spinlock_unlock(&g_sh.status_lock);
    std::string err;
    const bool ok = leases_write(cfg.lease_file, leases_text(cfg, g_sh.mac, l, clock_ms(), time(nullptr)), err);
    if (!ok && !failed) std::printf("lease file: cannot be written (%s): the leases are not kept for the next start\n", err.c_str());
    if (ok && failed) std::printf("lease file %s: written again\n", cfg.lease_file.c_str());
    failed = !ok;
    std::fflush(stdout);
}

// The same for the leases the router's own DHCP server gave the LAN hosts
// (Shared::dhcpd_rows), in their file.
static void save_dhcpd(const Config& cfg, bool now) {
    static uint32_t seen = 0;
    static bool failed = false;
    const uint32_t gen = g_sh.dhcpd_gen.load(std::memory_order_acquire);
    static uint64_t next_write = 0;
    if (!now && (gen == seen || clock_ms() < next_write)) return;
    if (!now) next_write = clock_ms() + 10000;
    rte_spinlock_lock(&g_sh.status_lock);
    const std::shared_ptr<const DhcpdRows> rows = g_sh.dhcpd_rows;
    rte_spinlock_unlock(&g_sh.status_lock);
    std::string err;
    const bool ok = leases_write(cfg.dhcpd_leases, dhcpd_text(cfg, rows ? *rows : DhcpdRows{}, clock_ms(), time(nullptr)), err);
    if (ok) seen = gen;
    if (!ok && !failed)
        std::printf("DHCP server: the file of its leases cannot be written (%s): they are not kept for the next start\n", err.c_str());
    if (ok && failed) std::printf("DHCP server: %s is written again\n", cfg.dhcpd_leases.c_str());
    failed = !ok;
    std::fflush(stdout);
}

int main(int argc, char** argv) {
    // `natrouter ctl ...` talks to a router that runs (control.hpp): no EAL, no ports.
    if (argc >= 2 && !std::strcmp(argv[1], "ctl")) return control_client(argc - 2, argv + 2);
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
    std::vector<std::string> startup(argv + n, argv + argc);
    if (!parse_args(argc - n, argv + n, cfg)) {
        rte_eal_cleanup();
        return 1;
    }
    hide_secret_args();  // a credential given as an argument is no longer in what `ps` shows

    if (!cfg.control_state.empty()) {
        std::string text, err;
        bool missing;
        if (leases_read(cfg.control_state, text, missing, POLICY_MAX + 1)) {
            if (text.size() > POLICY_MAX || !restore_policy(cfg, text, err)) die("invalid control-state file");
        } else if (!missing) die("cannot read control-state file");
    }
    std::vector<unsigned> lcores;
    unsigned lc;
    RTE_LCORE_FOREACH_WORKER(lc) lcores.push_back(lc);
    bool shaping = cfg.shaped(LAN) || cfg.shaped(WAN);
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

    name_ports();
    for (unsigned p = 0; p < cfg.nports; p++)
        if (!rte_eth_dev_is_valid_port(cfg.ports[p].id)) {
            std::fprintf(stderr, "%s port: there is no DPDK port %u\n", g_port_name[p].c_str(), cfg.ports[p].id);
            die("LAN or WAN port id does not exist");
        }
    // One pool for everything, and one frame per buffer: with jumbo frames on
    // the LAN every buffer is as large as the longest frame, wherever it is
    // used. (Buffers of two sizes would need two pools, and a transmit queue
    // that frees in bulk takes buffers of one pool only.) The room is the
    // frame with two VLAN tags and the CRC, as the drivers count it, rounded
    // up to the 128 bytes some of them (i40e) round the buffer down to.
    const uint32_t room = cfg.lan_mtu > WAN_MTU ? RTE_ALIGN_CEIL(cfg.lan_mtu + RTE_ETHER_HDR_LEN + RTE_ETHER_CRC_LEN + 8, 128u)
                                                : RTE_MBUF_DEFAULT_DATAROOM;
    // What can sit in the rings of all the ports at once (1024 descriptors
    // per queue), below which a queue could be left without buffers.
    const uint32_t in_rings = (nw + (nw + (shaping ? 1 : 0))) * cfg.nports * 1024;
    const uint32_t nbuf = cfg.mbufs ? cfg.mbufs : 16384 + nw * 4096 * cfg.nports + (shaping ? 24576 : 0);
    if (nbuf < in_rings + 2048) {
        std::fprintf(stderr, "--mbufs %u: the rings of the %u ports alone can hold %u buffers\n", nbuf, cfg.nports, in_rings);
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

    // The steering model must use the real redirection table size of the
    // ports. There is one key and one model per side, so the ports of one
    // side that steer must agree on that size (those of one card do).
    unsigned bits[2] = {0, 0}, port_bits[MAX_PORTS] = {};
    for (unsigned p = 0; p < cfg.nports; p++) {
        const Side sd = cfg.ports[p].side;
        port_bits[p] = nw > 1 ? rss_bits(cfg.ports[p].id) : 0;
        if (!port_bits[p]) continue;
        if (bits[sd] && bits[sd] != port_bits[p]) {
            std::fprintf(stderr, "%s port: a redirection table of %u entries, another %s port has %u\n",
                         g_port_name[p].c_str(), 1u << port_bits[p], sd == LAN ? "LAN" : "WAN", 1u << bits[sd]);
            die("the ports of one side must have RSS redirection tables of the same size");
        }
        bits[sd] = port_bits[p];
    }
    rte_be32_t nat_ips[MAX_WAN];
    for (unsigned u = 0; u < cfg.nwan; u++) nat_ips[u] = cfg.wan[u].nat_ip;
    g_sh.steer.init(nw, bits[LAN] ? bits[LAN] : 9, bits[WAN] ? bits[WAN] : 9, nat_ips, cfg.nwan);
    uint16_t ntxq = static_cast<uint16_t>(nw + (shaping ? 1 : 0));
    for (unsigned p = 0; p < cfg.nports; p++)
        g_sh.rx_extra[p] = port_init(p, static_cast<uint16_t>(nw), ntxq, port_bits[p] != 0);
    // An lcore without packets waits for an interrupt where every port has
    // one to give, and sleeps between two rounds where not (idle.hpp).
    std::string no_intr;
    if (cfg.want_intr() && !(g_sh.intr = waiters_open(nw, shaping, no_intr)) && cfg.idle_intr == Config::INTR_ON) {
        std::fprintf(stderr, "--idle-interrupt on: no interrupts for received frames, %s\n", no_intr.c_str());
        die("the ports cannot wake an lcore that waits");
    }
    if (g_sh.intr) irqs_pin(nw, lcores);

    // The networks of each port and how their frames are tagged.
    for (Side sd : {LAN, WAN})
        for (unsigned i = 0; i < cfg.nets(sd); i++) {
            const Net& n = cfg.net(sd, i);
            char a[INET_ADDRSTRLEN];
            inet_ntop(AF_INET, &n.ip, a, sizeof a);
            if (sd == WAN && cfg.wan[i].dhcp) std::printf("WAN network, address by DHCP");
            else std::printf("%s network %s/%d", sd == LAN ? "LAN" : "WAN", a, __builtin_popcount(n.mask));
            if (cfg.nports > 2) std::printf(" on the %s port", g_port_name[n.port].c_str());
            std::printf(": ");
            char prio[40];
            if (n.tag.dscp) std::snprintf(prio, sizeof prio, "priority from DSCP");
            else std::snprintf(prio, sizeof prio, "priority %u", n.tag.prio);
            if (!n.tag.vid) std::printf("untagged frames");
            else if (!n.tag.outer) std::printf("VLAN %u, %s", n.tag.vid, prio);
            else std::printf("VLAN %u inside VLAN %u (outer tag type 0x%04x), %s", n.tag.vid, n.tag.outer, cfg.outer_tpid, prio);
            // The name a firewall rule calls a LAN network by (net NAME), when there is a choice.
            if (sd == LAN && cfg.nlan > 1) std::printf("; in the rules: net %s", n.name.c_str());
            // The subnet of an earlier network, on another port of the same link.
            if (sd == LAN && cfg.lan_seg(i) != i) {
                const Net& first = cfg.lan[cfg.lan_seg(i)];
                std::printf("\n  the subnet of %s, on another port: a second address of the router for its hosts, who "
                            "are answered by the port they send by; the rules know both as one network",
                            first.name.c_str());
            }
            std::printf("\n");
            if (sd != WAN) continue;
            const Uplink& up = cfg.wan[i];
            if (up.tag.vid && (up.dhcp_prio >= 0 || up.nd_prio >= 0)) {
                std::printf("uplink %s: the router's own frames carry", up.name.c_str());
                if (up.dhcp_prio >= 0) std::printf(" priority %d (DHCP, DHCPv6)", up.dhcp_prio);
                if (up.nd_prio >= 0) std::printf("%s priority %d (ARP, neighbour discovery)", up.dhcp_prio >= 0 ? "," : "", up.nd_prio);
                std::printf("\n");
            } else if (up.dhcp_prio >= 0 || up.nd_prio >= 0) {
                std::printf("uplink %s: warning, a priority is asked for its DHCP or neighbour discovery frames, but its "
                            "frames are untagged and carry none\n", up.name.c_str());
            }
            if (up.dhcp)
                std::printf("uplink %s: DHCP client, %zu option(s) of the configuration sent\n", up.name.c_str(), up.dhcp_opts.size());
            if (up.dhcp6)
                std::printf("uplink %s: DHCPv6 client for a delegated prefix%s, %zu option(s) of the configuration sent\n",
                            up.name.c_str(), up.pd_hint ? (", a /" + std::to_string(up.pd_hint) + " wished for").c_str() : "",
                            up.dhcp6_opts.size());
            if (up.gw6_auto) std::printf("uplink %s: IPv6 gateway learnt from the router advertisements\n", up.name.c_str());
            if (up.ip6_auto)
                std::printf("uplink %s: IPv6 address made from the prefix its router advertises (no check that it is free)\n",
                            up.name.c_str());
            if (up.dhcp_release)
                std::printf("uplink %s: what the provider gave is given back when the router stops\n", up.name.c_str());
        }
    if (cfg.nwan > 1) {
        for (unsigned u = 0; u < cfg.nwan; u++) {
            const Uplink& up = cfg.wan[u];
            char g[INET_ADDRSTRLEN], pa[INET_ADDRSTRLEN], pr[INET_ADDRSTRLEN];
            inet_ntop(AF_INET, &up.gw, g, sizeof g);
            inet_ntop(AF_INET, &up.nat_ip, pa, sizeof pa);
            if (up.dhcp)
                std::printf("uplink %s: address and gateway by DHCP, priority %u, weight %u, alive while the link is up, "
                            "it has its address, the gateway answers", up.name.c_str(), up.priority, up.weight);
            else
                std::printf("uplink %s: public address %s, gateway %s, priority %u, weight %u, alive while the link is up, "
                            "the gateway answers", up.name.c_str(), pa, g, up.priority, up.weight);
            if (up.probe) std::printf(" and %s answers a ping", inet_ntop(AF_INET, &up.probe, pr, sizeof pr));
            std::printf("\n");
        }
        for (const UplinkRule& r : cfg.up_rules) {
            char a[INET_ADDRSTRLEN];
            inet_ntop(AF_INET, &r.src.ip, a, sizeof a);
            std::printf("hosts %s/%d use uplink %s%s\n", a, __builtin_popcount(r.src.mask), cfg.wan[r.up].name.c_str(),
                        r.only ? " and no other" : " while it is alive");
        }
        std::printf("when a better uplink is alive again, existing mappings %s\n",
                    cfg.failback_move ? "move back to it at once" : "stay where they are");
    }
    if (const unsigned segs = cfg.lan_segs(); segs > 1) {
        if (!cfg.lan_routing) std::printf("the %u LAN %s are not routed to each other\n", segs, cfg.twins ? "subnets" : "networks");
        else
            std::printf("the %u LAN %s are routed to each other (%s); each worker follows the direction of a flow it "
                        "receives, nothing of it is shaped\n", segs, cfg.twins ? "subnets" : "networks",
                        cfg.fw.has(FW_LAN) ? "the lan rules say who may open a flow to whom" : "no lan rule: any host to any host");
    }

    if (cfg.v6) {
        char a[INET6_ADDRSTRLEN], b[INET6_ADDRSTRLEN];
        bool nic = true;
        for (unsigned p = 0; p < cfg.nports; p++) {
            const Side sd = cfg.ports[p].side;
            // IPv6 uses the LAN ports and the port of one uplink.
            if (sd == WAN && cfg.wan[cfg.up6].port != p) continue;
            nic = nic && g_sh.steer.v6_nic[p];
            inet_ntop(AF_INET6, g_sh.ll6[p].b, a, sizeof a);
            std::printf("%s port IPv6: %s", g_port_name[p].c_str(), a);
            for (unsigned i = 0; i < cfg.nets(sd); i++) {
                const Net& n = cfg.net(sd, i);
                if (n.port != p) continue;
                if (n.pd) std::printf(" and the /64 number %x of the delegated prefix", n.pd_id);
                if (!n.plen6) continue;
                inet_ntop(AF_INET6, n.ip6.b, b, sizeof b);
                std::printf(" and %s/%u", b, n.plen6);
            }
            std::printf("\n");
        }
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
        const std::string on = cfg.nwan > 1 ? " on uplink " + cfg.wan[f.up].name : "";
        if (span)
            std::printf("forward %s %u-%u -> %s:%u-%u%s\n", f.proto == P_TCP ? "tcp" : "udp", f.pub_first, f.pub_last, a,
                        f.in_first, f.in_first + span, on.c_str());
        else
            std::printf("forward %s %u -> %s:%u%s\n", f.proto == P_TCP ? "tcp" : "udp", f.pub_first, a, f.in_first, on.c_str());
    }
    if (cfg.snat.dmz) {
        char a[INET_ADDRSTRLEN];
        inet_ntop(AF_INET, &cfg.snat.dmz, a, sizeof a);
        std::printf("DMZ host %s%s\n", a, cfg.nwan > 1 ? (" on uplink " + cfg.wan[cfg.snat.dmz_up].name).c_str() : "");
    }
    for (unsigned i = 0; i < cfg.nlan; i++) {
        const DhcpServer& d = cfg.dhcp_srv[i];
        if (!d.on) continue;
        auto ip = [](rte_be32_t a) {
            char b[INET_ADDRSTRLEN];
            inet_ntop(AF_INET, &a, b, sizeof b);
            return std::string(b);
        };
        auto list = [&ip](const std::vector<rte_be32_t>& v) {
            std::string s;
            for (rte_be32_t a : v) s += (s.empty() ? "" : ", ") + ip(a);
            return s;
        };
        std::vector<rte_be32_t> own;
        for (unsigned j = 0; j < cfg.nlan; j++) if (cfg.lan[i].has(cfg.lan[j].ip)) own.push_back(cfg.lan[j].ip);
        std::printf("DHCP server on LAN network %s: addresses %s to %s, lease %u s", cfg.lan[i].name.c_str(), ip(d.first).c_str(),
                    ip(d.last).c_str(), d.lease_s);
        if (!d.hosts.empty()) std::printf(", %zu host(s) with an address of their own", d.hosts.size());
        if (d.no_router) std::printf("; no gateway told");
        else if (!d.routers.empty()) std::printf("; gateway %s", list(d.routers).c_str());
        else if (own.size() == 1) std::printf("; gateway %s", ip(own[0]).c_str());
        else std::printf("; gateways %s, the first of them by turns from one host to the next", list(own).c_str());
        if (d.dns_from == DhcpServer::DNS_GIVEN) std::printf("; DNS %s", list(d.dns).c_str());
        else if (d.dns_from == DhcpServer::DNS_UPLINK) std::printf("; DNS: the servers the provider names in the lease of the uplink");
        if (!d.domain.empty()) std::printf("; domain %s", d.domain.c_str());
        if (!d.opts.empty()) std::printf("; %zu more option(s)", d.opts.size());
        std::printf("\n");
        if (d.dns_from == DhcpServer::DNS_NONE)
            std::printf("DHCP server on LAN network %s: warning, the hosts are told no DNS server (dns=A,B in lan-dhcp)\n",
                        cfg.lan[i].name.c_str());
        if (!d.authoritative)
            std::printf("DHCP server on LAN network %s: not the only one of its network, a host that asks for an address it "
                        "does not know of gets no answer\n", cfg.lan[i].name.c_str());
        if (!d.probe_ms)
            std::printf("DHCP server on LAN network %s: an address is offered without asking first whether someone uses it\n",
                        cfg.lan[i].name.c_str());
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
    // What the provider answers the router itself, from any worker to worker 0 (dhcp.cpp).
    // And what the LAN hosts ask the router's DHCP server (dhcpd.cpp).
    if ((cfg.dyn || cfg.dhcpd) && !(g_sh.ctl = rte_ring_create("nr_ctl", cfg.dhcpd ? 1024 : 256, rte_socket_id(), RING_F_SC_DEQ)))
        die("rte_ring_create");
    Shaper* shapers[MAX_WAN][2] = {};
    for (int s = 0; s < 2; s++) {
        if (!cfg.shaped(static_cast<Side>(s))) continue;
        for (unsigned u = 0; u < cfg.nwan; u++)
            if (cfg.wan[u].shape_bps[s]) shapers[u][s] = new Shaper(cfg.wan[u].shape_bps[s], cfg.shape_overhead);
        for (unsigned w = 0; w < nw; w++) g_sh.shape[w][s] = make_ring(s == LAN ? "sd" : "su", w, 0, 1024);
    }

    g_sh.portmap_epoch_ms = g_sh.start_ms = clock_ms();
    std::vector<std::unique_ptr<Worker>> workers;
    try {
        for (unsigned w = 0; w < nw; w++)
            workers.push_back(std::make_unique<Worker>(w, g_sh, static_cast<int>(rte_lcore_to_socket_id(lcores[w]))));
    } catch (const std::exception& e) {
        die(e.what());
    }

    // The leases of the last run, for worker 0 to ask for again (lease.hpp).
    // The file is written once here, so that a path the router cannot write
    // to is known now and not at the first lease.
    if (!cfg.lease_file.empty()) {
        std::string text;
        bool missing = false;
        std::vector<std::string> notes;
        Leases last;
        if (leases_read(cfg.lease_file, text, missing)) last = leases_parse(text, cfg, g_sh.mac, clock_ms(), time(nullptr), notes);
        else if (!missing) notes.push_back("cannot be read");
        std::printf("lease file %s%s\n", cfg.lease_file.c_str(), missing ? ": none yet" : "");
        for (const std::string& n : notes) std::printf("lease file: %s\n", n.c_str());
        workers[0]->restore(last, clock_ms());
        save_leases(cfg, true);
    }

    // The leases the DHCP server gave during the last run, for worker 0 to
    // go on from; the file is written once here for the same reason.
    if (!cfg.dhcpd_leases.empty()) {
        std::string text;
        bool missing = false;
        std::vector<std::string> notes;
        DhcpdRows last;
        if (leases_read(cfg.dhcpd_leases, text, missing, DHCPD_FILE_MAX)) last = dhcpd_parse(text, cfg, clock_ms(), time(nullptr), notes);
        else if (!missing) notes.push_back("cannot be read");
        const unsigned taken = workers[0]->dhcpd_restore(last, clock_ms());
        if (missing) std::printf("DHCP server: leases kept in %s: none yet\n", cfg.dhcpd_leases.c_str());
        else std::printf("DHCP server: leases kept in %s: %u of the last run\n", cfg.dhcpd_leases.c_str(), taken);
        for (const std::string& n : notes) std::printf("DHCP server: %s: %s\n", cfg.dhcpd_leases.c_str(), n.c_str());
        if (taken < last.size())
            std::printf("DHCP server: %s: %zu lease(s) of addresses that are not given any more, or not to that host: not used\n",
                        cfg.dhcpd_leases.c_str(), last.size() - taken);
        save_dhcpd(cfg, true);
    } else if (cfg.dhcpd) {
        std::printf("DHCP server: its leases are not kept from one run to the next (lan-dhcp-leases)\n");
    }

    Exporter exporter;
    const bool exporting = !cfg.otlp_endpoint.empty();
    if (exporting) {
        std::string err;
        if (!otlp_parse_endpoint(cfg.otlp_endpoint, exporter.to, err)) die("otlp-endpoint");  // checked by parse_args
        exporter.resource = otlp_resource(cfg);
        std::printf("telemetry: OTLP metrics to %s every %u s\n", cfg.otlp_endpoint.c_str(), cfg.otlp_interval_s);
    }

    // The control socket (control.hpp). A path that cannot be listened on is a
    // start error: whoever set it counts on it.
    Control control;
    if (!cfg.control_socket.empty()) {
        std::string err;
        if (!control.open(cfg.control_socket, err, cfg.control_group)) {
            std::fprintf(stderr, "control-socket %s: %s\n", cfg.control_socket.c_str(), err.c_str());
            die("the control socket cannot be opened");
        }
        std::printf("control socket %s (natrouter ctl -s %s help)\n", cfg.control_socket.c_str(), cfg.control_socket.c_str());
    }
    ControlHooks hooks;
    hooks.reload = [&](Config& next) {
        auto words = startup;
        std::vector<char*> args;
        for (auto& s : words) args.push_back(s.data());
        args.push_back(nullptr);
        const bool ok = parse_args(static_cast<int>(words.size()), args.data(), next, &cfg);
        hide_secret_args();
        return ok;
    };
    hooks.apply = [](RuleSet& next) {
        // Worker 0 takes the set at its next round and says when every
        // worker runs with it. A router whose workers do not go round (it is
        // stopping) is not waited for; a set that worker 0 has taken is.
        const uint32_t before = g_sh.rules_done.load();
        g_sh.rules_new.store(&next);
        g_sh.ctl_ask.store(true);
        g_sh.wake(0);
        for (const uint64_t t0 = clock_ms(); g_sh.rules_done.load() == before; rte_delay_us_sleep(100))
            if ((clock_ms() - t0 > 2000 || g_sh.stop.load()) && g_sh.rules_new.exchange(nullptr)) return false;
        return true;
    };
    hooks.stats = [&workers, &shapers] {
        char* text = nullptr;
        size_t len = 0;
        FILE* f = open_memstream(&text, &len);
        if (!f) return std::string();
        print_stats(workers, shapers, f);
        std::fclose(f);
        std::string s(text, len);
        std::free(text);
        return s;
    };
    g_sh.tow.store(minute_of_week());
    uint64_t time_state = cfg.fw.time_state(g_sh.tow.load());

    std::signal(SIGINT, on_signal);
    std::signal(SIGTERM, on_signal);
    std::signal(SIGUSR1, on_usr1);
    for (unsigned w = 0; w < nw; w++)
        rte_eal_remote_launch([](void* p) { return static_cast<Worker*>(p)->run(); }, workers[w].get(), lcores[w]);
    struct ShArg { Shaper* (*s)[2]; uint16_t q; } sharg{shapers, static_cast<uint16_t>(nw)};
    if (shaping)
        rte_eal_remote_launch([](void* p) {
            auto* a = static_cast<ShArg*>(p);
            shaper_loop(g_sh, a->s, a->q);
            return 0;
        }, &sharg, shaper_lcore);

    std::printf("dpdk-nat-router: %u worker(s)%s, %u port(s), %u uplink(s), filtering %s\n", nw, shaping ? " + shaper" : "",
                cfg.nports, cfg.nwan, cfg.eif ? "endpoint-independent" : "address-and-port-dependent");
    if (g_sh.intr)
        std::printf("idle: an lcore without packets for %u us waits until one comes, woken by an interrupt of its port "
                    "(and every %u ms for its timers)\n", cfg.idle_sleep_us, IDLE_WAIT_MAX_MS);
    else if (cfg.idle_sleep_us)
        std::printf("idle sleep: an lcore without packets sleeps up to %u us between two rounds%s%s%s\n", cfg.idle_sleep_us,
                    no_intr.empty() ? "" : " (no interrupts for received frames: ", no_intr.c_str(), no_intr.empty() ? "" : ")");
    else std::printf("idle sleep off: every lcore polls all the time\n");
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
    int link_up[MAX_PORTS];
    bool link_changed_once[MAX_PORTS] = {};
    uint32_t link_mbps[MAX_PORTS] = {};
    for (int& l : link_up) l = -1;
    uint32_t alive = cfg.all_up();
    bool stalled = false;
    while (!g_sh.stop.load()) {
        // A tenth of a second, or less when someone talks to the control socket.
        if (cfg.control_socket.empty()) rte_delay_us_sleep(100000);
        else control.serve(g_sh, hooks, 100);
        // The time the rules with hours go by. When one of them begins or
        // ends to apply, the workers look at their sessions again: a flow
        // does not outlive the hours it was allowed in. (The rules are read
        // here and changed by worker 0 only while hooks.apply waits for it.)
        if (const uint32_t tow = minute_of_week(); tow != g_sh.tow.load(std::memory_order_relaxed)) {
            g_sh.tow.store(tow, std::memory_order_relaxed);
            if (const uint64_t ts = cfg.fw.time_state(tow); ts != time_state) {
                time_state = ts;
                g_sh.review_ask.store(true);
                g_sh.ctl_ask.store(true);
                g_sh.wake(0);
            }
        } else if (cfg.fw.timed()) {
            time_state = cfg.fw.time_state(tow);  // rules that came through the control socket: no review of their own
        }
        if (print_fw_log(workers)) std::fflush(stdout);
        bool link_changed = false;
        for (unsigned p = 0; p < cfg.nports; p++) {
            rte_eth_link link{};
            if (rte_eth_link_get_nowait(cfg.ports[p].id, &link) != 0 || link.link_status == link_up[p]) continue;
            link_up[p] = link.link_status;
            link_mbps[p] = link.link_status ? link.link_speed : 0;
            // What the watch on the uplinks reads (uplink.cpp). A port is not
            // taken for down before it has been seen up once: some devices
            // report no link for a while after the start.
            g_sh.link_down[p].store(!link.link_status && link_changed_once[p], std::memory_order_relaxed);
            g_sh.link_state[p].store(link.link_status ? 1 : link_changed_once[p] ? 2 : 0, std::memory_order_relaxed);
            link_changed_once[p] = link_changed_once[p] || link.link_status;
            link_changed = true;
            if (link.link_status) std::printf("%s port link up, %u Mbit/s\n", g_port_name[p].c_str(), link.link_speed);
            else std::printf("%s port link down\n", g_port_name[p].c_str());
            std::fflush(stdout);
        }
        // The verdict of the watch on the uplinks, said when it changes.
        if (const uint32_t now_alive = g_sh.up_mask.load(std::memory_order_relaxed) & cfg.all_up(); now_alive != alive) {
            for (unsigned u = 0; u < cfg.nwan; u++) {
                if (!((alive ^ now_alive) >> u & 1)) continue;
                if (now_alive >> u & 1) std::printf("uplink %s is alive again\n", cfg.wan[u].name.c_str());
                else std::printf("uplink %s is down: %s\n", cfg.wan[u].name.c_str(), why_down(u));
            }
            if (!now_alive) std::printf("no uplink is alive: traffic goes on as if all were\n");
            std::fflush(stdout);
            alive = now_alive;
            link_changed = true;
        }
        // What worker 0 has to say about the addresses the provider gives.
        for (char line[EventLog::LEN]; g_sh.events.take(line);) {
            std::printf("%s\n", line);
            link_changed = true;
        }
        if (!cfg.lease_file.empty()) save_leases(cfg, false);
        if (!cfg.dhcpd_leases.empty()) save_dhcpd(cfg, false);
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
    for (Waiter& w : g_sh.wait) w.wake();  // an lcore that waits reads Shared::stop when it comes back
    rte_eal_mp_wait_lcore();
    for (Waiter& w : g_sh.wait) w.close();  // while the ports are there: their interrupts off
    // What worker 0 said and did on its way out: a lease given back is no longer in the file.
    for (char line[EventLog::LEN]; g_sh.events.take(line);) std::printf("%s\n", line);
    print_fw_log(workers);
    control.close();
    if (!cfg.lease_file.empty()) save_leases(cfg, false);
    if (!cfg.dhcpd_leases.empty()) save_dhcpd(cfg, true);
    print_stats(workers, shapers);
    if (exporting) exporter.run(workers, shapers, link_up, link_mbps);  // the final values
    for (unsigned p = 0; p < cfg.nports; p++) rte_eth_dev_stop(cfg.ports[p].id);
    workers.clear();  // while the EAL is alive: a worker frees the packets it still holds for a neighbour
    rte_eal_cleanup();
    return 0;
}
