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
#include "dhcpd.hpp"
#include "frag.hpp"
#include "fw6.hpp"
#include "idle.hpp"
#include "nat.hpp"
#include "neigh.hpp"
#include "steer.hpp"
#include "stats.hpp"

struct rte_ring;
struct rte_mempool;

namespace nr {
constexpr uint16_t RA_LIFETIME_S = 1800;

constexpr unsigned MAX_WORKERS = 32, BURST = 32;
// The shaper's place among the lcores that wait for an interrupt (Shared::wait), after the workers'.
constexpr unsigned WAIT_SHAPER = MAX_WORKERS;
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

// Packets between two LAN networks that came before anything was known of
// their flow, kept until the hand-off rings have been read (Worker::lan_retry).
constexpr unsigned LAN_HOLD = 64;
// How often, at least, a worker tells the other half of a flow between two
// LAN networks that the flow is alive (Worker::lan_note). Shorter than the
// shortest idle timeout a session has by default.
constexpr uint32_t LAN_NOTE_MS = 5000;
// What marks such a note among the packets of a hand-off ring: an EtherType
// for local experiments (IEEE 802), which nothing the router forwards has.
constexpr uint16_t LAN_NOTE_TYPE = 0x88B5;
// The same for the note of a worker that accepted the first fragment of a
// datagram another worker handed to it (Worker::frag_note): the other of the
// two EtherTypes for local experiments.
constexpr uint16_t FRAG_NOTE_TYPE = 0x88B6;

// The rules and forwards the control socket asks for (control.hpp), made by
// the main lcore and put in place by worker 0, which leaves the old ones here.
struct RuleSet {
    Firewall fw;
    StaticNat snat;
    // The main lcore owns the candidate until rules_done. Worker 0
    // returns a refusal here if an address has become busy.
    Config* settings = nullptr;
    rte_be32_t revoke = 0;
    std::string error{};
    bool policy = true;
};

// A packet that a rule with `log` decided, for the main lcore to print: a
// worker writes nowhere itself. One writer (the worker), one reader.
struct FwLogRec {
    In6 src, dst;                  // an IPv4 address is in the first four bytes
    uint16_t sport, dport, rule;   // host order; the number of the rule
    uint8_t proto, dir, v6, allow;
};
class FwLog {
public:
    static constexpr unsigned N = 256;
    bool put(const FwLogRec& r) {
        const uint32_t h = head_.load(std::memory_order_relaxed);
        if (h - tail_.load(std::memory_order_acquire) == N) return false;
        rec_[h % N] = r;
        head_.store(h + 1, std::memory_order_release);
        return true;
    }
    bool take(FwLogRec& r) {
        const uint32_t t = tail_.load(std::memory_order_relaxed);
        if (t == head_.load(std::memory_order_acquire)) return false;
        r = rec_[t % N];
        tail_.store(t + 1, std::memory_order_release);
        return true;
    }

private:
    FwLogRec rec_[N];
    std::atomic<uint32_t> head_{0}, tail_{0};
};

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
    // Worker 0 arms these before transmission. Any receive queue can see a conflict.
    std::atomic<rte_be32_t> checking4[MAX_WAN]{};
    In6 checking6{};  // published through change()
    std::atomic<bool> duplicate6{};
    // What the echo request of the round carries and its answer must bring
    // back: a number nobody outside can guess, new for each request (worker
    // 0 writes it before it sends). 0 = nothing is awaited. Without it one
    // forged answer a second, under the probe address, ended an uplink.
    std::atomic<uint64_t> probe_want[MAX_WAN]{};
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
        // A worker that waits for an interrupt reads pause_seq when it comes back: now.
        for (unsigned w = 0; w < nworkers; w++)
            if (w != self) wake(w);
        for (unsigned w = 0; w < nworkers; w++)
            while (w != self && in_run[w].load() && pause_ack[w].load() != seq) rte_pause();
        write();
        gen.fetch_add(1);
        pause_seq.fetch_add(1);
    }
    // ---- rules that change while the router runs ---------------------------
    //
    // The firewall rules, the forwards and the DMZ host are fields of `cfg`
    // too. The control socket (main lcore) makes a whole new set and leaves
    // it in rules_new; worker 0 exchanges it with the one in use, inside
    // change() like any other setting, and says so in rules_done. Each worker
    // then brings its own state in line (Worker::resync): its pools of public
    // ports follow the forwards, and its sessions are looked at again under
    // the new rules. The same look is asked for, without new rules, when a
    // rule with hours begins or ends to apply (review_ask).
    std::atomic<RuleSet*> rules_new{nullptr};
    std::atomic<bool> review_ask{false};
    std::atomic<bool> ctl_ask{false};             // one of the two above is set: all worker 0 reads per round
    std::atomic<uint32_t> rules_done{0};          // moves when worker 0 has put a set in place
    uint32_t portmap_gen = 0;
    uint32_t rules_gen = 0, snat_gen = 0, review_gen = 0;       // written inside change(): new rules; sessions to look at again
    // The minute of the week in local time, 0 = Monday 00:00, for the rules
    // with hours. Written by the main lcore, read when such a rule is judged.
    std::atomic<uint32_t> tow{0};
    // Packets for the router itself that worker 0 deals with, whichever
    // worker the NIC gave them to: the answers of the DHCP and DHCPv6 servers
    // and the router advertisements of the provider, and what the LAN hosts
    // ask the router's own DHCP server (dhcpd.cpp). Null = none are expected.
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
    // The leases the DHCP server gave the LAN hosts, as worker 0 last copied
    // them (dhcpd.cpp): for the file that keeps them and for the list the
    // control socket prints. The pointer is exchanged under status_lock, and
    // dhcpd_gen moves each time; what it points to is never written again.
    std::shared_ptr<const DhcpdRows> dhcpd_rows;
    std::atomic<uint32_t> dhcpd_gen{0};
    TxFn tx = nullptr;
    void* tx_ctx = nullptr;
    std::atomic<bool> stop{false};
    uint64_t start_ms = 0;          // immutable once the workers start
    uint64_t portmap_epoch_ms = 0;  // reset inside change() when a public address changes
    // The shaper reads rates under this lock only after a live update.
    rte_spinlock_t rate_lock = RTE_SPINLOCK_INITIALIZER;
    std::atomic<bool> rates_changed{false};
    // Last shaper round (clock_ms), for the watchdog of the main lcore.
    std::atomic<uint64_t> shaper_alive_ms{0};
    // The time the shaper lcore slept because it had nothing to send (idle.hpp), in nanoseconds.
    std::atomic<uint64_t> shaper_sleep_ns{0};
    // How often it waited for an interrupt, and how many of those waits something ended before their time.
    std::atomic<uint64_t> shaper_waits{0}, shaper_woken{0};

    // ---- lcores that wait for an interrupt (idle.hpp) ----------------------
    //
    // One Waiter per worker and one for the shaper (WAIT_SHAPER). intr is
    // set at start, when every port can raise an interrupt for a received
    // frame, and never changes; without it no Waiter is open, nobody waits
    // and nobody is woken. With it, whoever leaves work for another lcore
    // wakes that lcore afterwards: wake() comes after the ring is written, or
    // after the word that lcore reads at the top of its round. This is the
    // one thing lcores do to each other besides the rings; it is not on the
    // path of a packet that stays on its worker.
    bool intr = false;
    Waiter wait[MAX_WORKERS + 1];
    void wake(unsigned who) { if (intr) wait[who].wake(); }

    // Writes the tag (or the two tags) of its network on each finished frame:
    // the network of that side that m->vlan_tci names (see Worker::untag). A frame that cannot take its tag is freed. Returns how
    // many frames are left, packed at the front of pkts.
    uint16_t tag(Side side, rte_mbuf** pkts, uint16_t n) const;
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
    // Packets between LAN networks held for a note that may be on its way:
    // reads the hand-off rings dry, then judges them. Nothing to do when none is held.
    void lan_retry(uint64_t now_ms);
    // After a change of the rules, or of what a rule with hours says: the
    // sessions are looked at again, a share of them at each call (policy.cpp).
    bool reviewing() const { return nat.reviewing() || fw6.reviewing() || lan.reviewing(); }
    void review(uint64_t now_ms);
    unsigned poll(uint64_t now_ms);              // one iteration of the main loop; returns how many packets it took in
    // Nothing this worker holds needs rounds of its own: no packet kept for a
    // neighbour another worker may learn (that one wakes nobody), no look at
    // the sessions in progress. Only then may its loop wait for an interrupt
    // (idle.hpp); otherwise it sleeps between two rounds as it always did.
    bool settled() const { return !nwait_ && !reviewing(); }
    // The steps of the tables' expiry for the milliseconds after from_ms and
    // before to_ms, which a wait jumped over (run).
    void expire_missed(uint64_t from_ms, uint64_t to_ms);
    // Brings this worker in line with a change of the settings (Shared::change). One comparison when there was none.
    void sync() { if (unlikely(gen_ != sh_.gen.load(std::memory_order_acquire))) resync(); }
    const Dhcp4& dhcp4(unsigned up) const { return dyn_->v4[up]; }  // worker 0 of a router with Config::dyn
    const Dhcp6& dhcp6() const { return dyn_->v6; }
    // A transaction identifier for the clients: from a key the kernel gave (Dyn::ids).
    uint32_t new_xid();
    // Worker 0, from one run to the next (dhcp.cpp): the leases of the last
    // run, given before the first round; and at stop, what the provider gave
    // is given back on the uplinks that ask for it.
    void restore(const Leases& l, uint64_t now_ms);
    void release(uint64_t now_ms);
    // Worker 0 of a router with a DHCP server (dhcpd.cpp): the leases of the
    // last run, given before the first round; returns how many it has a place for.
    unsigned dhcpd_restore(const DhcpdRows& rows, uint64_t now_ms);
    const Dhcpd* dhcpd() const { return dhcpd_.get(); }
    int run();                                   // lcore entry: loops until Shared::stop

    Nat nat;
    Fw6 fw6;
    Fw6 lan;       // the flows between two LAN networks, the half of each that this worker sees (fw6.hpp)
    FwLog fwlog;   // what the rules with `log` decided, for the main lcore
    WorkerStats st;
    Snapshot<WorkerSample> stats;
    void publish_stats(bool final = false);  // owner only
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
        uint64_t since;
        bool v6;
        FragKey k;     // of its datagram: this one, or
        Frag6Key k6;   // that one (v6)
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
    Rng probe_rng_;  // the numbers of Shared::probe_want

    [[gnu::cold]] void drop(rte_mbuf* m, uint64_t& counter) { counter++; rte_pktmbuf_free(m); }
    bool untag(rte_mbuf* m, Side side) const;
    // Defined below, in this header, and always inlined: it is the first
    // thing done with every IPv4 packet, and the compiler stopped inlining it
    // there when the code off the packet path came to call it from more
    // places (8 instructions per packet, seen with `bench 3 instr`).
    [[gnu::always_inline]] inline bool parse(rte_mbuf* m, Pkt& p) const;
    bool flow_of(const Pkt& p, Side side, unsigned net, Flow& f) const;
    void arp_in(rte_mbuf* m, Side side);
    bool send_arp_req(Side side, unsigned net, rte_be32_t target, const rte_ether_addr* to = nullptr, bool probe = false);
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
    void dhcp4_bind(unsigned up);
    void dhcp4_check(unsigned up, const Lease4& lease, uint64_t t1, uint64_t t2);
    void dhcp4_start(unsigned up, uint64_t delay_ms);
    void dhcp4_saved(unsigned up);
    void wan4_set(unsigned up, rte_be32_t ip, rte_be32_t mask, rte_be32_t gw);
    void dhcp6_in(rte_mbuf* m);
    void dhcp6_run();
    void dhcp6_send(uint8_t type);
    void dhcp6_start(uint64_t delay_ms);
    void dhcp6_saved();
    void pd_set(const In6& prefix, uint8_t plen, uint32_t pref_s, uint32_t valid_s, Dns6 dns = {});
    void pd_old(const In6& prefix, uint8_t plen);
    Leases leases_now() const;
    void ra_in(rte_mbuf* m);
    void send_rs(unsigned up);
    void gw6_set(const In6& gw);
    void status_update();
    uint32_t rnd();

    // The DHCP server of the LAN networks (dhcpd.cpp)
    struct DhcpdReq;
    void dhcpd_make();
    bool dhcpd_update(Config& next);
    bool dhcpd_revoke(rte_be32_t ip);
    bool dhcpd_wants(rte_mbuf* m);       // a frame sent to everyone on a LAN network: a request to the server?
    // The same for a packet sent to an address of the router. Out of line:
    // ip4_in is the path of every packet, and must not grow by what only this needs.
    [[gnu::cold, gnu::noinline]] bool dhcpd_unicast(rte_mbuf* m, const Pkt& p);
    void dhcpd_pass(rte_mbuf* m);        // a request: to worker 0, at a limited rate
    void dhcpd_in(rte_mbuf* m);          // worker 0
    void dhcpd_tick(uint64_t now_ms);
    void dhcpd_discover(DhcpdPool& pool, const DhcpdReq& r);
    void dhcpd_bind(DhcpdPool& pool, uint32_t ref, const DhcpdReq& r);
    void dhcpd_conflict(DhcpdPool& pool, uint32_t ref);
    void dhcpd_free(DhcpdPool& pool, uint32_t ref);
    uint32_t dhcpd_find(DhcpdPool& pool, const DhcpdReq& r);
    uint32_t dhcpd_choose(DhcpdPool& pool, const DhcpdReq& r);
    bool dhcpd_usable(DhcpdPool& pool, uint32_t i);
    uint32_t dhcpd_lease_s(const DhcpServer& s, const DhcpdReq& r);
    unsigned dhcpd_dns(const DhcpServer& s, rte_be32_t host, rte_be32_t* out);
    void dhcpd_send(DhcpdPool& pool, uint8_t type, const DhcpdReq& r, rte_be32_t yi, uint32_t lease);
    void dhcpd_publish();
    void ip4_in(rte_mbuf* m, Side side, bool from_nic = false);
    void route4(rte_mbuf* m, const Pkt& p, Side side, bool from_nic);
    // to: the LAN network of the destination when the packet goes from one LAN network to another, else -1.
    void frag_in(rte_mbuf* m, const Pkt& p, Side side, bool from_nic, int to = -1);
    void frag_later(rte_mbuf* m, const Pkt& p, const FragKey& k, Side side, bool from_nic);
    void frag_translated(rte_be32_t addr, unsigned up, unsigned via = NO_NET);  // the first fragment being processed was translated: remember how
    FragEntry& frag_accepted();                          // the first fragment being processed was accepted
    void frag_note(const void* key, unsigned len, unsigned to);  // tells the worker that handed it over
    // One more fragment that came before the first of its datagram; the
    // oldest of those held makes room when there is none. The caller writes the key.
    HeldFrag& frag_hold(rte_mbuf* m);
    HeldFrag& fheld_at(unsigned i) { return fheld_[(fheld_head_ + i) % FRAG_HOLD]; }  // the i-th oldest
    void frag_note_in(rte_mbuf* m, unsigned from);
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
    int uplink_of(rte_be32_t host, PubRef pub) const;
    // Firewall verdict on an IPv4 packet that would start a flow; ports in
    // network order. up: the uplink it leaves or came in by. net: the LAN
    // network of its inside end, when the caller has it at hand; otherwise it
    // is found from the address, if a rule asks.
    bool fw_pass(FwDir d, Proto pr, rte_be32_t src, rte_be16_t sport, rte_be32_t dst, rte_be16_t dport, unsigned up,
                 int net = -1) {
        if (likely(!sh_.cfg.fw.has4(d))) return true;
        return fw_judge(d, pr, src, sport, dst, dport, up, net);
    }
    // What a worker does with the rules (policy.cpp)
    FwCtx fw_ctx() {
        FwCtx x;
        x.tow = static_cast<uint16_t>(sh_.tow.load(std::memory_order_relaxed));
        x.now_ms = now_;
        x.count = true;
        return x;
    }
    bool fw_judge(FwDir d, Proto pr, rte_be32_t src, rte_be16_t sport, rte_be32_t dst, rte_be16_t dport, unsigned up, int net);
    Verdict fw6_judge(FwDir d, Proto pr, const In6& src, uint16_t sport, const In6& dst, uint16_t dport, int net = -1);
    void fw_log(FwDir d, Proto pr, const In6& src, uint16_t sport, const In6& dst, uint16_t dport, bool v6, const FwRule& r);
    void rules_apply();           // worker 0: what the control socket or the clock asks for

    // Between LAN networks (lan.cpp)
    void lan4(rte_mbuf* m, const Pkt& p, unsigned to, bool from_nic);
    void lan6(rte_mbuf* m, const Pkt6& p, unsigned to, bool from_nic);
    Session6* lan_flow(rte_mbuf* m, const Flow6Key& k, const uint8_t* l4);
    bool lan_later(rte_mbuf* m, bool fragment6 = false);                 // kept until this round has read the rings; false: judge it now
    Verdict lan_verdict(const In6& from, uint16_t from_port, const In6& to, uint16_t to_port, Proto pr, FwCtx x, bool report);
    Verdict lan_quiet(const In6& from, uint16_t from_port, const In6& to, uint16_t to_port, Proto pr);
    void lan_touch(Session6& s, const uint8_t* l4);
    void lan_note(const Flow6Key& k, uint8_t tcp_flags);
    void lan_noted(const Flow6Key& k, uint8_t tcp_flags);
    void lan_note_in(rte_mbuf* m);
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
    void emit_in(rte_mbuf* m, unsigned up, rte_be32_t host, unsigned via);
    [[gnu::always_inline]] void emit_any(rte_mbuf* m, Side side, unsigned up, rte_be32_t next_hop, rte_be32_t inside_ip, unsigned via);
    [[gnu::noinline, gnu::cold]] unsigned lan_via(unsigned seg, unsigned via, rte_be32_t host);
    // The same for a packet that stays between LAN networks: no shaper is in its way.
    void emit_lan(rte_mbuf* m, rte_be32_t next_hop);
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
    // between_lans: the packet goes from one LAN host to another, which may answer an echo as well as send one.
    bool lan6_key(const Pkt6& p, Flow6& f) const;
    [[gnu::always_inline]] inline bool flow6_of(const Pkt6& p, Side side, Flow6& f, bool between_lans = false) const;
    void ip6_in(rte_mbuf* m, Side side, bool from_nic = false);
    [[gnu::always_inline]] inline void fw6_flow(rte_mbuf* m, const Pkt6& p, Side side, bool from_nic, const bool plain);
    // Extension headers and fragments at the firewall: rare, and out of ip6_in.
    [[gnu::cold, gnu::noinline]] void ext6_in(rte_mbuf* m, Pkt6& p, Side side, bool from_nic, int to = -1);
    void frag6_accepted();
    void frag6_later(rte_mbuf* m, const Pkt6& p, const Frag6Key& k, Side side, bool from_nic);
    void frag6_release(const Frag6Key& k);
    void frag6_note_in(const Frag6Key& k, unsigned from);
    [[gnu::cold, gnu::noinline]] void own6_other(rte_mbuf* m, const Pkt6& p, Side side);
    void forward6(rte_mbuf* m, const Pkt6& p, Side from);
    void ra_prefix(const Pkt6& p);                                 // dhcp.cpp: the uplink's address from an advertised prefix
    void wan6_set(const In6& ip, uint8_t plen, uint64_t until);
    void nd_in(rte_mbuf* m, const Pkt6& p, Side side);
    void echo6(rte_mbuf* m, const Pkt6& p, Side side);
    void icmp6_error(rte_mbuf* orig, const Pkt6& p, Side side, uint8_t type, uint32_t param);
    uint8_t* icmp6_new(rte_mbuf*& m, Side side, unsigned net, const In6& src, const In6& dst, const rte_ether_addr& dmac,
                       unsigned icmp_len);
    bool send_ns(Side side, unsigned net, const In6& target, const rte_ether_addr* to = nullptr, bool dad = false);
    void send_na(Side side, unsigned net, const In6& target, const In6& dst, const rte_ether_addr& dmac, bool solicited);
    void send_ra(unsigned net, uint16_t router_lifetime_s);
    void emit6(rte_mbuf* m, Side side, const In6& next_hop, bool local = false);
    // On the port of the network m->vlan_tci names. In this header and always
    // inlined, as parse() and for the same reason: every forwarded packet ends here.
    [[gnu::always_inline]] inline void tx(Side side, rte_mbuf* m);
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
    Frag6Table frags6_;  // IPv6 fragments at the firewall (ext6_in)
    const FragKey* first_frag_ = nullptr;  // set while the first fragment of a datagram is being processed
    const Frag6Key* first6_ = nullptr;     // the same for IPv6
    // The worker whose hand-off ring the packet being processed came from
    // (this worker: none), and the same for the first fragment in first_frag_.
    unsigned ring_from_, frag_from_;
    HeldFrag fheld_[FRAG_HOLD];
    unsigned nfheld_ = 0, fheld_head_ = 0;  // how many, and where the oldest is: the array is used in a circle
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
    rte_mbuf* lheld_[LAN_HOLD];
    unsigned lheld_from_[LAN_HOLD];  // who needs the note for a first IPv6 fragment
    unsigned nlheld_ = 0;
    bool lan_final_ = false;             // lan_retry is judging the held packets: none is held a second time
    uint64_t log_window_ = 0;            // rate limit of the packets reported for the rules with `log`
    uint32_t log_count_ = 0;
    uint32_t portmap_seen_ = 0;
    uint32_t snat_seen_ = 0, review_seen_ = 0;  // Shared::snat_gen and review_gen this worker is in line with
    uint64_t review_tick_ = 0;
    uint32_t gen_ = 0;                   // Shared::gen this worker is in line with
    uint32_t addr_seen_[MAX_WAN] = {};   // Shared::addr_gen its port pools were built for
    std::unique_ptr<Dyn> dyn_;           // worker 0 of a router with Config::dyn: the clients
    struct OnPort { rte_ether_addr mac; uint8_t port; uint8_t pad; };
    OnPort on_[2][MAX_LAN] = {};  // [side][network]: built once, by the constructor
    uint64_t src_top_[4] = {};    // outside_src(): one bit per first byte of an address
    uint64_t own_ = 0;            // maybe_own(): one bit per address of the router      // worker 0
    uint64_t watch_next_ = 0;
    std::unique_ptr<Dhcpd> dhcpd_;       // worker 0 of a router with Config::dhcpd: the DHCP server of the LAN
    uint64_t ds_window_ = 0;             // rate limit of the requests passed to the server (dhcpd_pass)
    unsigned ds_count_ = 0;
    uint8_t ds_station_[256]{};
    uint64_t claim_check_ = 0;
    uint64_t wan_ctl_window_ = 0;
    unsigned wan_ctl_count_[MAX_WAN]{};
};

inline void Worker::tx(Side side, rte_mbuf* m) {
    const unsigned port = port_of(m, side);
    Buf& b = txb_[port];
    b.p[b.n++] = m;
    if (b.n == RTE_DIM(b.p)) flush_tx(port);
}

inline bool Worker::parse(rte_mbuf* m, Pkt& p) const {
    constexpr unsigned ETH = sizeof(rte_ether_hdr);
    unsigned dl = rte_pktmbuf_data_len(m);
    if (dl < ETH + 20) return false;
    p.ip = rte_pktmbuf_mtod_offset(m, uint8_t*, ETH);
    if ((p.ip[0] >> 4) != 4) return false;
    unsigned ihl = (p.ip[0] & 0xf) * 4;
    unsigned tot = rte_be_to_cpu_16(ld16(p.ip + IPH_TOTLEN));
    if (ihl < 20 || tot < ihl || ETH + tot > rte_pktmbuf_pkt_len(m)) return false;
    unsigned have = RTE_MIN(tot, dl - ETH);
    if (have < ihl) return false;
    p.l4 = p.ip + ihl;
    p.l4_len = have - ihl;
    return true;
}

}  // namespace nr
