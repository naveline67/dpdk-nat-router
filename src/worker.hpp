// A worker owns one RX queue and one TX queue on every port, one NAT table
// and one IPv6 firewall table. Packets whose state belongs to another worker
// are passed to it over a single-producer/single-consumer ring.
#pragma once
#include <atomic>

#include "config.hpp"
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
enum UpWhy : uint8_t { UP_OK = 0, UP_NO_LINK, UP_NO_GATEWAY, UP_NO_PROBE };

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
    TxFn tx = nullptr;
    void* tx_ctx = nullptr;
    std::atomic<bool> stop{false};
    uint64_t start_ms = 0;  // clock_ms() when the router started: the epoch the port mapping protocols count from
    // When the shaper lcore last went round its loop (clock_ms), for the
    // watchdog of the main lcore.
    std::atomic<uint64_t> shaper_alive_ms{0};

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
    // Several uplinks. no_uplink: from a host a rule ties to one uplink only,
    // while that uplink is dead. failover: mappings moved to another uplink.
    // probe_tx: echo requests sent to watch the uplinks.
    uint64_t no_uplink = 0, failover = 0, probe_tx = 0;
    uint64_t local_echo = 0, icmp_err = 0;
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
};

class Worker {
public:
    Worker(unsigned id, Shared& sh, int socket);
    ~Worker();
    Worker(const Worker&) = delete;
    Worker& operator=(const Worker&) = delete;

    void ingress(rte_mbuf* m, uint64_t now_ms);  // a frame received from a port (m->port set)
    void burst(rte_mbuf** pk, unsigned n, uint64_t now_ms);  // the frames of one RX burst
    void drain_handoff(uint64_t now_ms);         // packets other workers passed to us
    void flush();                                // push out everything buffered
    void tick(uint64_t now_ms);                  // periodic work of worker 0: router advertisements, port mapping announcements, the watch on the uplinks
    void retry_waiting(uint64_t now_ms);         // packets held for an unresolved neighbour: send, keep or give up
    void frag_expire(uint64_t now_ms);           // fragments held for a first fragment that did not come: give up
    void poll(uint64_t now_ms);                  // one iteration of the main loop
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
    struct OnPort { rte_ether_addr mac; uint8_t port; uint8_t pad; };
    OnPort on_[2][MAX_LAN] = {};  // [side][network]: built once, by the constructor
    uint64_t own_ = 0;            // maybe_own(): one bit per address of the router      // worker 0
    uint64_t watch_next_ = 0;
};

}  // namespace nr
