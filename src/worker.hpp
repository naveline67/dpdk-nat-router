// A worker owns one RX queue and one TX queue on every port, one NAT table
// and one IPv6 firewall table. Packets whose state belongs to another worker
// are passed to it over a single-producer/single-consumer ring.
#pragma once
#include <atomic>
#include <memory>

#include <rte_pause.h>
#include <rte_spinlock.h>

#include "config.hpp"
#include "dhcp.hpp"
#include "frag.hpp"
#include "fw6.hpp"
#include "nat.hpp"
#include "neigh.hpp"
#include "steer.hpp"

struct rte_ring;
struct rte_mempool;

namespace nr {

constexpr unsigned MAX_WORKERS = 32, BURST = 32;
// Packets a worker holds while their next hop is being resolved: in all, and
// for one neighbour. How long one is held, and how often the worker looks
// again when no answer has come.
constexpr unsigned WAIT_SLOTS = 64, WAIT_PER_HOP = 8;
constexpr uint64_t WAIT_MS = 3000, WAIT_CHECK_MS = 100;
// UDP port of the router's LAN addresses on which hosts ask for port mappings (portmap.cpp).
constexpr uint16_t PORTMAP_PORT = 5351;

using TxFn = uint16_t (*)(void* ctx, uint16_t port, uint16_t queue, rte_mbuf** pkts, uint16_t n);

// Why an uplink was found dead (Shared::up_why).
enum UpWhy : uint8_t { UP_OK = 0, UP_NO_LINK, UP_NO_GATEWAY, UP_NO_PROBE, UP_NO_ADDR };

// A frame the router sends for itself may carry another priority in its tags
// than the one of its network (Uplink::dhcp_prio, nd_prio): the priority plus
// one, in these bits of m->vlan_tci, above the index of the network. Only on
// frames that go straight to Worker::tx.
constexpr unsigned OWN_PRIO_SHIFT = 12;

// What worker 0 has to say when an address comes, changes or goes: lines for
// the main lcore to print, since a worker never writes to a file itself.
struct EventLog {
    static constexpr unsigned N = 64, LEN = 224;
    void say(const char* fmt, ...) __attribute__((format(printf, 2, 3)));
    bool take(char* out);  // LEN bytes; false when there is nothing
private:
    char text_[N][LEN];
    std::atomic<uint32_t> head_{0}, tail_{0};
};

struct Shared {
    Config cfg;
    rte_mempool* pool = nullptr;
    rte_ether_addr mac[MAX_PORTS]{};                // of each port (index in Config::ports)
    NeighTable neigh;
    NeighTable6 neigh6;
    uint32_t neigh_version() const { return neigh.version() + neigh6.version(); }  // moves when either table learns
    In6 ll6[MAX_PORTS]{};                           // link-local address of each port, from its MAC
    std::atomic<uint64_t> last_ra_ms[MAX_LAN]{};    // per LAN network: limits the advertisements sent in answer to solicitations
    Steering steer;
    unsigned nworkers = 1;
    rte_ring* handoff[MAX_WORKERS][MAX_WORKERS]{};  // [from][to]
    rte_ring* shape[MAX_WORKERS][2]{};              // [worker][egress side], null = not shaped on any uplink
    // Set on devices that insist on as many RX as TX queues (TAP): the RX queue
    // matching the shaper's TX queue exists too, and worker 0 polls it.
    bool rx_extra[MAX_PORTS] = {};

    // The uplinks, when there are several (uplink.cpp). Worker 0 watches them
    // and writes here which ones are alive; every worker reads it when it
    // chooses the uplink of a mapping. Read-mostly: it changes when an uplink
    // dies or comes back.
    std::atomic<uint32_t> up_mask{(1u << MAX_WAN) - 1};  // bit i: uplink i is alive
    std::atomic<uint8_t> up_why[MAX_WAN]{};              // why an uplink is not (UpWhy)
    std::atomic<bool> link_down[MAX_PORTS]{};            // per port, written by the main lcore
    std::atomic<uint32_t> probe_rx[MAX_WAN]{};           // sequence number of the last answer to a probe, plus one
    // Per port, written by the main lcore: 0 = not known yet, 1 = up, 2 = down.
    // The DHCP clients ask again when a link comes back (dhcp.cpp).
    std::atomic<uint8_t> link_state[MAX_PORTS]{};

    // ---- settings that change while the router runs ----------------------
    //
    // The address, subnet and gateway of an uplink that takes them by DHCP,
    // the IPv6 gateway learnt from a router advertisement and the LAN
    // prefixes cut from a delegated prefix are fields of `cfg`, and the
    // table of who owns which public port (Steering::pub) follows the public
    // address. Worker 0 runs the clients and is the only one to write these.
    // It does so through change(): every other worker is first made to wait
    // at the top of its loop, between two rounds, so no packet is ever
    // processed with half of a change, and the packet path reads plain
    // fields as before. Each worker then brings what it keeps for itself in
    // line (Worker::sync): its pools of public ports and its mappings on an
    // uplink whose address changed.
    std::atomic<uint32_t> gen{0};                 // moves with every change
    std::atomic<uint32_t> pause_seq{0};           // odd while a change is being written
    std::atomic<uint32_t> pause_ack[MAX_WORKERS]{};  // the pause_seq each worker is waiting out
    std::atomic<bool> in_run[MAX_WORKERS]{};      // the worker is in run(): it has to be waited for
    uint32_t addr_gen[MAX_WAN] = {};              // moves when the public address of an uplink changes (written inside change)
    template <class F> void change(unsigned self, F&& write) {
        const uint32_t seq = pause_seq.fetch_add(1) + 1;
        for (unsigned w = 0; w < nworkers; w++)
            while (w != self && in_run[w].load() && pause_ack[w].load() != seq) rte_pause();
        write();
        gen.fetch_add(1);
        pause_seq.fetch_add(1);
    }
    // Packets for the router itself that worker 0 deals with, whichever
    // worker the NIC gave them to: the answers of the DHCP and DHCPv6 servers
    // and the router advertisements of the provider. Null = none are expected.
    rte_ring* ctl = nullptr;
    EventLog events;
    // One line per uplink for the statistics: its addresses as they are now.
    rte_spinlock_t status_lock = RTE_SPINLOCK_INITIALIZER;
    char status4[MAX_WAN][96] = {};
    char status6[160] = {};
    // What the provider gave, for the lease file (lease.hpp): written by
    // worker 0 under status_lock, and lease_gen moves each time. The main
    // lcore writes the file, since a worker never does.
    Leases leases;
    std::atomic<uint32_t> lease_gen{0};
    TxFn tx = nullptr;
    void* tx_ctx = nullptr;
    std::atomic<bool> stop{false};
    uint64_t start_ms = 0;  // clock_ms() when the router started: the epoch the port mapping protocols count from
    // When the shaper lcore last went round its loop (clock_ms), for the
    // watchdog of the main lcore.
    std::atomic<uint64_t> shaper_alive_ms{0};
    // The time the shaper lcore slept because it had nothing to send (idle.hpp), in nanoseconds.
    std::atomic<uint64_t> shaper_sleep_ns{0};

    // Writes the tag (or the two tags) of its network on each finished frame:
    // the network of that side that m->vlan_tci names (see Worker::untag). A frame that cannot take its tag is freed. Returns how
    // many frames are left, packed at the front of pkts.
    uint16_t tag(Side side, rte_mbuf** pkts, uint16_t n) const;
};

struct WorkerStats {
    uint64_t rx = 0, tx = 0, tx_drop = 0;
    uint64_t rss_mismatch = 0;  // NIC hash put a TCP/UDP packet on another queue than computed here
    uint64_t handoff = 0, handoff_wan = 0, handoff_drop = 0;  // handoff_wan: the part received on the WAN port
    uint64_t shaped = 0, shape_drop = 0, hairpin = 0;
    uint64_t arp_rx = 0, arp_req_tx = 0;
    // neigh_wait: held until the next hop was resolved. neigh_miss: dropped for
    // want of a neighbour, at once (no room to hold it) or after WAIT_MS.
    uint64_t neigh_wait = 0, neigh_miss = 0;
    uint64_t not_ip = 0, bad_ip = 0, not_for_us = 0, spoof = 0, unsupported = 0;
    // IPv4 fragments (frag.hpp). frag: dropped, because the first fragment of
    // their datagram was refused or never came, or there was no room to hold
    // them; IPv6 fragments at the firewall are counted here too. frag_fwd:
    // translated and forwarded, first fragments and later ones. frag_wait:
    // held because they came before the first fragment.
    uint64_t frag = 0, frag_fwd = 0, frag_wait = 0;
    uint64_t bad_csum = 0;      // IPv4 header checksum wrong
    uint64_t csum_sw = 0;       // IPv4 headers whose checksum was computed here, for want of a "good" from the NIC
    uint64_t wrong_vlan = 0;    // received with tags that are not those of a network of the port
    uint64_t no_mapping = 0, filtered = 0, no_port = 0, no_session = 0, ttl = 0;
    // New flows from outside refused because the sessions created from
    // outside already fill their share of the worker's table (Nat::session).
    uint64_t in_limit = 0;
    // Several uplinks. no_uplink: from a host a rule ties to one uplink only,
    // while that uplink is dead. failover: mappings moved to another uplink.
    // probe_tx: echo requests sent to watch the uplinks.
    uint64_t no_uplink = 0, failover = 0, probe_tx = 0;
    uint64_t local_echo = 0, icmp_err = 0;
    // Addresses from the provider (dhcp.cpp). no_addr: packets dropped
    // because their uplink has no address yet, or IPv6 no gateway. dhcp_tx,
    // dhcp_rx: DHCP and DHCPv6 messages sent, and received for the clients.
    uint64_t no_addr = 0, dhcp_tx = 0, dhcp_rx = 0;
    // Jumbo frames on the LAN (--lan-mtu): packets from the LAN that the WAN
    // link cannot take. too_big: not forwarded, and answered with an ICMP
    // error when their kind allows one. frag_out: sent as fragments.
    uint64_t too_big = 0, frag_out = 0;
    uint64_t fwd = 0, dmz = 0;         // packets translated by a port forward or for the DMZ host, both directions
    uint64_t fw_out = 0, fw_in = 0;    // dropped by a firewall rule, IPv4 and IPv6
    // Port mapping requests of LAN hosts (NAT-PMP, PCP): granted, answered
    // with a refusal, and not answered (malformed, or more than the limit).
    uint64_t portmap = 0, portmap_refused = 0, portmap_drop = 0;
    uint64_t v6_fwd = 0, nd_rx = 0, ns_tx = 0, ra_tx = 0;  // IPv6: forwarded, neighbour discovery received, solicitations and advertisements sent
    // Not a packet count: the time run() slept because no packet came (idle.hpp), in nanoseconds.
    uint64_t sleep_ns = 0;
};

class Worker {
public:
    Worker(unsigned id, Shared& sh, int socket);
    ~Worker();
    Worker(const Worker&) = delete;
    Worker& operator=(const Worker&) = delete;

    void ingress(rte_mbuf* m, uint64_t now_ms);  // a frame received from a port (m->port set)
    void burst(rte_mbuf** pk, unsigned n, uint64_t now_ms);  // the frames of one RX burst
    unsigned drain_handoff(uint64_t now_ms);     // packets other workers passed to us; returns how many
    void flush();                                // push out everything buffered
    void tick(uint64_t now_ms);                  // periodic work of worker 0: router advertisements, port mapping announcements, the watch on the uplinks
    void retry_waiting(uint64_t now_ms);         // packets held for an unresolved neighbour: send, keep or give up
    void frag_expire(uint64_t now_ms);           // fragments held for a first fragment that did not come: give up
    unsigned poll(uint64_t now_ms);              // one iteration of the main loop; returns how many packets it took in
    // Brings this worker in line with a change of the settings (Shared::change). One comparison when there was none.
    void sync() { if (unlikely(gen_ != sh_.gen.load(std::memory_order_acquire))) resync(); }
    const Dhcp4& dhcp4(unsigned up) const { return dyn_->v4[up]; }  // worker 0 of a router with Config::dyn
    const Dhcp6& dhcp6() const { return dyn_->v6; }
    // Worker 0, from one run to the next (dhcp.cpp): the leases of the last
    // run, given before the first round; and at stop, what the provider gave
    // is given back on the uplinks that ask for it.
    void restore(const Leases& l, uint64_t now_ms);
    void release(uint64_t now_ms);
    int run();                                   // lcore entry: loops until Shared::stop

    Nat nat;
    Fw6 fw6;
    WorkerStats st;
    const unsigned id;
    // When run() last went round its loop (clock_ms). Read by the main lcore,
    // which tells the service manager's watchdog that every worker is alive.
    std::atomic<uint64_t> alive_ms{0};

private:
    struct Pkt {
        uint8_t* ip;
        uint8_t* l4;
        unsigned l4_len;  // bytes of IP payload present in the first segment
    };
    struct Flow {
        Proto proto;
        bool err;             // ICMP error carrying a quoted packet
        rte_be32_t key_ip;    // LAN: inside address
        rte_be16_t key_port;  // LAN: inside port/id, WAN: public port/id
    };
    struct Pkt6 {
        uint8_t* ip;
        uint8_t* l4;      // first byte after the fixed header
        unsigned l4_len;  // bytes of payload present in the first segment
        uint8_t nh;       // next header of the fixed header
    };
    struct Flow6 {
        Flow6Key k;
        bool err;         // ICMPv6 error carrying a quoted packet
    };
    struct Buf {
        rte_mbuf* p[64];
        unsigned n = 0;
    };
    // What look_ahead() found for one frame of a burst: guesses for the table
    // lookups its processing will make (Nat::guess_out).
    struct Hint {
        PubRef pp = 0;                  // IPv4 from the LAN: public endpoint of its mapping
        const Session* s = nullptr;     // IPv4: its session
        const Session6* s6 = nullptr;   // IPv6: its firewall session
    };
    // A fragment that came before the first fragment of its datagram.
    struct HeldFrag {
        rte_mbuf* m;
        FragKey k;
        uint64_t since;
    };
    // A forwarded packet, complete but for its Ethernet addresses, whose next
    // hop has no usable neighbour entry yet.
    struct Wait {
        rte_mbuf* m;
        uint64_t since;
        In6 hop;      // the next hop; an IPv4 address is in the first four bytes
        Side side;    // the network it leaves on is in m->vlan_tci
        bool v6, shape;
        uint8_t up;   // the uplink whose shaper it goes through
    };
    // Worker 0's view of one uplink (uplink.cpp).
    struct Watch {
        bool up = true;
        uint8_t fails = 0, oks = 0;
        uint16_t seq = 0;      // of the last echo request sent
        bool probed = false;   // one was sent in the last round
        uint64_t sent = 0;     // when the last round of questions went out; 0 = none yet
    };

    void drop(rte_mbuf* m, uint64_t& counter) { counter++; rte_pktmbuf_free(m); }
    bool untag(rte_mbuf* m, Side side) const;
    bool parse(rte_mbuf* m, Pkt& p) const;
    bool flow_of(const Pkt& p, Side side, unsigned net, Flow& f) const;
    void arp_in(rte_mbuf* m, Side side);
    void send_arp_req(Side side, unsigned net, rte_be32_t target);
    void resync();
    void wait_out(uint32_t seq);  // a change is being written: wait at the top of the loop
    // Gives a frame the router sends for itself on an uplink the priority asked for (-1 = none of its own).
    static void own_prio(rte_mbuf* m, int8_t prio) {
        if (prio >= 0) m->vlan_tci = static_cast<uint16_t>(m->vlan_tci | (prio + 1) << OWN_PRIO_SHIFT);
    }
    void nd_prio(rte_mbuf* m, Side side) { if (side == WAN) own_prio(m, sh_.cfg.wan[m->vlan_tci].nd_prio); }

    // Addresses from the provider (dhcp.cpp)
    void ctl_pass(rte_mbuf* m);          // a packet for the clients: to worker 0
    bool dhcp4_for_us(rte_mbuf* m, Side side);  // an IPv4 frame not addressed to the router: a DHCP answer all the same?
    void dyn_tick(uint64_t now_ms);      // worker 0: the packets passed to it, then the timers
    void ctl_in(rte_mbuf* m);
    void dhcp4_in(rte_mbuf* m);
    void dhcp4_run(unsigned up);
    bool dhcp4_send(unsigned up, uint8_t type);
    void dhcp4_start(unsigned up, uint64_t delay_ms);
    void dhcp4_saved(unsigned up);
    void wan4_set(unsigned up, rte_be32_t ip, rte_be32_t mask, rte_be32_t gw);
    void dhcp6_in(rte_mbuf* m);
    void dhcp6_run();
    void dhcp6_send(uint8_t type);
    void dhcp6_start(uint64_t delay_ms);
    void dhcp6_saved();
    void pd_set(const In6& prefix, uint8_t plen, uint32_t pref_s, uint32_t valid_s);
    void pd_old(const In6& prefix, uint8_t plen);
    Leases leases_now() const;
    void ra_in(rte_mbuf* m);
    void send_rs(unsigned up);
    void gw6_set(const In6& gw);
    void status_update();
    uint32_t rnd();
    void ip4_in(rte_mbuf* m, Side side, bool from_nic = false);
    void route4(rte_mbuf* m, const Pkt& p, Side side, bool from_nic);
    void frag_in(rte_mbuf* m, const Pkt& p, Side side, bool from_nic);
    void frag_later(rte_mbuf* m, const Pkt& p, const FragKey& k, Side side, bool from_nic);
    void frag_translated(rte_be32_t addr, unsigned up);  // the first fragment being processed was translated: remember how
    void frag_release(const FragKey& k);
    // The network a received frame came in on (valid once untag() accepted
    // it), or the one a frame is about to leave on: m->vlan_tci names it.
    const Net& net_of(const rte_mbuf* m, Side side) const { return sh_.cfg.net(side, m->vlan_tci); }
    // The router's MAC address on the port of that network, and that port
    // (index in Config::ports): read for every frame, so from a small table
    // of this worker rather than through the configuration.
    const rte_ether_addr& mac_of(const rte_mbuf* m, Side side) const { return on_[side][m->vlan_tci % MAX_LAN].mac; }
    unsigned port_of(const rte_mbuf* m, Side side) const { return on_[side][m->vlan_tci % MAX_LAN].port; }
    // False for an address that is certainly not one of the router's own
    // IPv4 addresses (on a LAN network, on an uplink, or a public address):
    // nearly every destination, which then skips the comparisons with each.
    static uint64_t own_bit(rte_be32_t a) { return 1ull << ((a * 0x9E3779B1u) >> 26); }
    bool maybe_own(rte_be32_t a) const { return own_ & own_bit(a); }
    // May a packet that a WAN port received have this source address? Not an
    // address of a LAN network, not one of the router's own, and not one
    // that no host can have: 0.0.0.0/8, 127.0.0.0/8, 224.0.0.0 and above
    // (RFC 3704). Private ranges pass: the network outside may well use them.
    //
    // Nearly every packet is settled by its first byte: src_top_ has a bit
    // for each first byte that such an address can have (resync makes it),
    // and only an address with one of those is compared with the networks.
    bool outside_src(rte_be32_t a) const {
        const unsigned top = rte_be_to_cpu_32(a) >> 24;
        if (likely(!(src_top_[top >> 6] >> (top & 63) & 1))) return true;
        if (top == 0 || top == 127 || top >= 224 || sh_.cfg.on_lan(a)) return false;
        return !(sh_.cfg.wan_ip(a) || sh_.cfg.nat_up(a) >= 0);
    }
    // Where the neighbours of a network are kept (neigh.hpp).
    static unsigned link_of(Side side, unsigned net) { return side == LAN ? 0 : 1 + net; }
    // The uplink the mapping of an inside endpoint belongs on now (uplink.cpp).
    int uplink_of(Proto pr, rte_be32_t host, PubRef& pub);
    // Firewall verdict on an IPv4 packet that would start a flow; ports in network order.
    bool fw_pass(FwDir d, Proto pr, rte_be32_t src, rte_be16_t sport, rte_be32_t dst, rte_be16_t dport) {
        const Firewall& fw = sh_.cfg.fw;
        if (fw.empty() || fw.judge(d, pr, src, rte_be_to_cpu_16(sport), dst, rte_be_to_cpu_16(dport)) != V_DENY)
            return true;
        (d == FW_OUT ? st.fw_out : st.fw_in)++;
        return false;
    }
    void count_static(StaticNat::Kind k) { (k == StaticNat::FORWARD ? st.fwd : st.dmz)++; }
    void nat_out(rte_mbuf* m, const Pkt& p, const Flow& f);
    void nat_in(rte_mbuf* m, const Pkt& p, const Flow& f);
    void icmp_err(rte_mbuf* m, const Pkt& p, const Flow& f, Side side);
    void local_echo(rte_mbuf* m, const Pkt& p, Side side);
    bool icmp_allowed();  // the limit on the ICMP errors this worker sends of its own
    void icmp_reply(rte_mbuf* orig, const Pkt& p, Side side, uint8_t type, uint8_t code, uint16_t mtu);
    bool fits_wan(rte_mbuf* m, unsigned ip_len);
    // `up` is the uplink of the packet: the one it leaves by, or came in by
    // when it goes to the LAN (which decides the shaper it goes through).
    void fragment_out(rte_mbuf* m, const Pkt& p, unsigned up, rte_be32_t next_hop, rte_be32_t inside_ip);
    void wan_out(rte_mbuf* m, const Pkt& p, unsigned up, rte_be32_t next_hop, rte_be32_t inside_ip);
    void emit(rte_mbuf* m, Side side, unsigned up, rte_be32_t next_hop, rte_be32_t inside_ip);
    void pass(unsigned owner, rte_mbuf* m, Side side, bool from_nic);  // hand over to the owning worker
    void finish(rte_mbuf* m, Side side, const rte_ether_addr& mac, bool v6, bool shape, unsigned up);
    void hold(rte_mbuf* m, Side side, const In6& hop, bool v6, bool shape, unsigned up);
    void release_waiting();
    void look_ahead(rte_mbuf** pk, unsigned n, Hint* hint);

    // Several uplinks (uplink.cpp)
    void watch_uplinks(uint64_t now_ms);
    void send_probe(unsigned up, uint16_t seq);

    // Port mappings asked by LAN hosts (portmap.cpp)
    void portmap_in(rte_mbuf* m, const Pkt& p, bool from_nic);
    bool portmap_allowed();
    void portmap_notify(unsigned net, const uint8_t* payload, unsigned len);
    void portmap_announce(uint64_t now_ms);

    // IPv6 (worker6.cpp)
    // Is it an address of the router on that network?
    bool mine6(const Net& n, const In6& a) const { return a == sh_.ll6[n.port] || (n.plen6 && a == n.ip6); }
    bool parse6(rte_mbuf* m, Pkt6& p) const;
    bool flow6_of(const Pkt6& p, Side side, Flow6& f) const;
    void ip6_in(rte_mbuf* m, Side side, bool from_nic = false);
    [[gnu::cold, gnu::noinline]] void own6_other(rte_mbuf* m, const Pkt6& p, Side side);
    void forward6(rte_mbuf* m, const Pkt6& p, Side from);
    void nd_in(rte_mbuf* m, const Pkt6& p, Side side);
    void echo6(rte_mbuf* m, const Pkt6& p, Side side);
    void icmp6_error(rte_mbuf* orig, const Pkt6& p, Side side, uint8_t type, uint32_t param);
    uint8_t* icmp6_new(rte_mbuf*& m, Side side, unsigned net, const In6& src, const In6& dst, const rte_ether_addr& dmac,
                       unsigned icmp_len);
    void send_ns(Side side, unsigned net, const In6& target);
    void send_na(Side side, unsigned net, const In6& target, const In6& dst, const rte_ether_addr& dmac, bool solicited);
    void send_ra(unsigned net, uint16_t router_lifetime_s);
    void emit6(rte_mbuf* m, Side side, const In6& next_hop);
    void tx(Side side, rte_mbuf* m);  // on the port of the network m->vlan_tci names
    void flush_tx(unsigned port);
    void flush_shape(Side side);
    void flush_handoff(unsigned to);

    Shared& sh_;
    uint64_t now_ = 0;
    Buf txb_[MAX_PORTS], shb_[2], hob_[MAX_WORKERS];
    const Hint no_hint_;
    const Hint* hint_ = &no_hint_;  // of the frame being processed; empty outside a burst
    Wait wait_[WAIT_SLOTS];
    unsigned nwait_ = 0;
    uint32_t wait_seen_ = 0;  // Shared::neigh_version() when the held packets were last looked at
    uint64_t wait_next_ = 0;  // when to look at them again without an answer
    FragTable frags_;
    const FragKey* first_frag_ = nullptr;  // set while the first fragment of a datagram is being processed
    HeldFrag fheld_[FRAG_HOLD];
    unsigned nfheld_ = 0;
    uint64_t fheld_next_ = 0;  // when to look for held fragments that waited too long
    uint64_t te_window_ = 0;  // rate limit of the ICMP errors sent (icmp_allowed), shared by IPv4 and IPv6
    unsigned te_count_ = 0;
    uint64_t next_ra_ = 0;
    unsigned ra_sent_ = 0;
    uint64_t pm_window_ = 0;    // rate limit of the port mapping requests answered (portmap_allowed)
    unsigned pm_count_ = 0;
    unsigned pm_ann_left_ = 0;  // announcements still to send after the start (worker 0)
    uint64_t pm_ann_next_ = 0;
    Watch watch_[MAX_WAN];
    uint32_t gen_ = 0;                   // Shared::gen this worker is in line with
    uint32_t addr_seen_[MAX_WAN] = {};   // Shared::addr_gen its port pools were built for
    std::unique_ptr<Dyn> dyn_;           // worker 0 of a router with Config::dyn: the clients
    struct OnPort { rte_ether_addr mac; uint8_t port; uint8_t pad; };
    OnPort on_[2][MAX_LAN] = {};  // [side][network]: built once, by the constructor
    uint64_t src_top_[4] = {};    // outside_src(): one bit per first byte of an address
    uint64_t own_ = 0;            // maybe_own(): one bit per address of the router      // worker 0
    uint64_t watch_next_ = 0;
};

}  // namespace nr
