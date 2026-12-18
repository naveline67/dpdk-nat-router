// Per-worker NAT state. Nothing here is shared between cores.
//
//   mapping : (proto, inside ip, inside port) <-> (uplink, public port)     endpoint independent
//   session : (proto, uplink, public port, remote ip, remote port)        filtering, TCP state, timers
//
// A mapping lives as long as it has at least one session, or for as long as
// its inside host asked for when it is pinned (NAT-PMP, PCP: portmap.cpp).
//
// An inside endpoint has one mapping, on one uplink: the public port is one
// of that uplink's public address, taken from the ports the uplink's port
// delivers to this worker. When the mapping has to move to another uplink
// (its own died), the old one is orphaned: it loses its inside endpoint at
// once, keeps its public port until its sessions are gone, which the next
// expiry rounds see to, and a new one is made.
#pragma once
#include <vector>

#include <rte_prefetch.h>

#include "config.hpp"
#include "hash.hpp"
#include "rand.hpp"
#include "steer.hpp"
#include "tagtable.hpp"

struct rte_hash;

namespace nr {

struct Mapping {
    rte_be32_t inside_ip;
    rte_be16_t inside_port;
    uint8_t used;    // M_LIVE, or M_ORPHAN: left behind on an uplink its endpoint no longer uses
    uint8_t pinned;  // kept without sessions, and open to new flows from outside (Nat::pin)
    uint32_t sessions;
};
static_assert(sizeof(Mapping) == 12);
enum : uint8_t { M_FREE = 0, M_LIVE = 1, M_ORPHAN = 2 };

// The public endpoint of a mapping: the uplink in the bits above the port
// (host order). 0 = none. On the first uplink it is the port number itself.
using PubRef = uint32_t;
static inline PubRef pub_ref(unsigned up, uint16_t port) { return up << 16 | port; }
static inline unsigned ref_up(PubRef r) { return r >> 16; }
static inline uint16_t ref_port(PubRef r) { return static_cast<uint16_t>(r); }

// What a worker remembers of a pinned mapping besides the flag in the mapping.
struct Pin {
    rte_be32_t host;
    uint16_t pub;        // host order
    uint8_t proto;
    uint8_t up;          // the uplink of the mapping
    bool has_nonce;      // asked by PCP: only a request with the same nonce changes it
    uint8_t nonce[12];
    uint64_t until_ms;
};
// Pinned mappings a worker keeps, in all and for one inside host.
constexpr unsigned PIN_SLOTS = 256, PIN_PER_HOST = 16;
enum class PinResult : uint8_t { OK, NO_PORT, FULL, QUOTA, NONCE };

// S_NEW_IN: a TCP connection that a packet from outside opened, until the
// outside has acknowledged something the inside host sent it (the third
// packet of the handshake, which acknowledges the sequence number of the
// second). Anyone can send a SYN, and an ACK after it, under any source
// address; only who receives the answers knows the number to acknowledge.
// S_ACK_OUT: the last packet of the inside host had the ACK flag, so the
// acknowledgment number kept of it (TcpSeen) is one.
enum : uint8_t { S_OUT = 1, S_IN = 2, S_FIN_OUT = 4, S_FIN_IN = 8, S_RST = 16, S_NEW_IN = 32, S_ACK_OUT = 64 };
static_assert(S_ACK_OUT == TCP_ACK << 2);  // track moves the flag of the packet there
// Session::used and Session6::used: free, or who created the session. A
// session is created from outside on a mapping that is open to the outside
// (endpoint-independent filtering, a mapping its host asked for) or, for
// IPv6, by an `in allow` rule.
enum : uint8_t { U_FREE = 0, U_INSIDE = 1, U_OUTSIDE = 2 };
// The idle timeout of a TCP connection while it has S_NEW_IN (never more
// than tcp_trans_timeout_s).
constexpr uint32_t TCP_NEW_IN_TIMEOUT_S = 30;
// How far beyond the sequence number of the inside host's last packet the
// outside may acknowledge: the bytes that packet can carry. One guess in
// 65536 falls in there.
constexpr uint32_t TCP_ACK_SLACK = 65535;
// How far beyond the last acknowledgment of the inside host the sequence
// number of a RST or a FIN from outside may be, for the session to be ended
// by it: what the outside may have sent that the inside host had not yet
// acknowledged when its last packet went by. A megabyte is 8 ms of a
// gigabit per second. One guess in 4096 falls in there (track_end).
constexpr uint32_t TCP_END_WINDOW = 1u << 20;

// What a session keeps of the last TCP packet the inside host sent on it: its
// sequence number, plus one when it was a SYN, and its acknowledgment number
// (meaningful with S_ACK_OUT), both as they are on the wire. The outside
// cannot see these numbers unless it is the other end of the connection, or
// on the path: they are what a packet from outside is compared with before
// it is believed to open the connection (S_NEW_IN) or to end it.
struct TcpSeen {
    rte_be32_t seq, ack;
};
static_assert(sizeof(TcpSeen) == 8 && TCP_ACKNO == TCP_SEQ + 4);

// Connection tracking shared by the IPv4 sessions and the IPv6 firewall:
// track folds one packet into a session's flags, and idle_timeout_ms gives
// the idle time after which a session in that state expires.
//
// tcp: the TCP header of the packet (20 bytes at least), unused for the
// other protocols. seen belongs to the session.
//
// track is on the path of every packet that has a session, and stays in
// the code of its callers; what it does for a SYN, a FIN, a RST and a
// connection with S_NEW_IN is rare and stays out of it (track_rare, nat.cpp).
void track_rare(uint8_t& flags, TcpSeen& seen, bool outbound, const uint8_t* tcp, uint64_t& doubted);
inline bool tcp_closed(uint8_t flags) { return (flags & S_RST) || ((flags & S_FIN_OUT) && (flags & S_FIN_IN)); }
[[gnu::always_inline]] inline void track(uint8_t proto, uint8_t& flags, TcpSeen& seen, bool outbound, const uint8_t* tcp,
                                         uint64_t& doubted) {
    if (proto == P_TCP) {
        const uint8_t tf = tcp[TCP_FLAGS];
        // A fresh SYN on a finished connection starts a new one on the same tuple.
        if ((tf & TCP_SYN) && !(tf & TCP_ACK) && tcp_closed(flags)) flags = outbound ? 0 : S_NEW_IN;
        if (outbound) {
            std::memcpy(&seen, tcp + TCP_SEQ, sizeof seen);
            flags = static_cast<uint8_t>((flags & ~S_ACK_OUT) | (tf & TCP_ACK) << 2);
        }
        if (unlikely((flags & S_NEW_IN) | (tf & (TCP_SYN | TCP_FIN | TCP_RST)))) track_rare(flags, seen, outbound, tcp, doubted);
    }
    flags |= outbound ? S_OUT : S_IN;
}
// UDP has no state to read, so two things stand in for it. A flow seen in
// one direction only is a question nobody answered, or a packet from outside
// nobody replied to: it is forgotten after udp_unanswered_timeout_s. A flow
// to port 53 is a DNS query, done once it is answered, and its sender takes
// a new port for the next one: udp_dns_timeout_s. The shorter of those that
// apply counts, and never more than udp_timeout_s. Packets in either
// direction still refresh the flow, so a one-way stream lives on as long as
// it keeps sending. Only the expiry rounds call this, never the packet path.
uint64_t idle_timeout_ms(const Config& cfg, uint8_t proto, uint8_t flags, rte_be16_t remote_port);
constexpr rte_be16_t DNS_PORT = RTE_BE16(53);

struct alignas(32) Session {
    rte_be32_t remote_ip;
    rte_be16_t remote_port;
    uint16_t public_port;  // host order
    uint8_t proto, flags, used, up;
    // A free session: the next free one. A session in use: the LAN network
    // the last packet of its inside host came in on, NO_NET when that host
    // has sent none yet. When the subnet of the host is on several ports,
    // the answers leave by that one (Worker::lan_via).
    union {
        uint32_t next_free;
        uint8_t lan_net;
    };
    uint64_t last_ms;
    TcpSeen seen;  // see track
};
static_assert(sizeof(Session) == 32);

// Keys of the two hash tables. Every byte is part of the key: the padding is
// named and set to zero.
struct MapKey { rte_be32_t ip; rte_be16_t port; uint8_t proto; uint8_t z; };
struct SesKey { rte_be32_t rip; rte_be16_t rport; uint16_t pport; uint8_t proto; uint8_t up; uint8_t z[2]; };
static_assert(sizeof(MapKey) == 8 && sizeof(SesKey) == 12);

// What one inside host holds on a worker: the sessions it opened itself, and
// its mappings in each uplink and protocol. No host may hold more than its share
// (Config::host_share) of the worker's session table, nor of a pool of public
// ports: a host that opens flows without end, by mistake or not, then stops
// at its share and the other hosts still find room. Counted where a session
// or a mapping is made or ends, never on the path of a packet that has one.
struct HostUse {
    uint32_t sessions = 0;
    uint16_t maps[MAX_WAN][P_COUNT] = {};  // at most 65535 ports per pool
    bool none() const {
        if (sessions) return false;
        for (const auto& pool : maps)
            if (pool[P_TCP] || pool[P_UDP] || pool[P_ICMP]) return false;
        return true;
    }
};

struct NatStats {
    uint64_t map_created = 0, map_freed = 0, sess_created = 0, sess_expired = 0;
    uint64_t port_exhausted = 0, sess_full = 0;
    uint64_t host_full = 0;  // mappings and sessions refused to a host that had its share
    uint64_t in_full = 0;    // sessions refused to packets from outside: their share of the table was full
    uint64_t map_moved = 0;  // mappings orphaned: their endpoint went to another uplink
    uint64_t sess_cut = 0;   // sessions ended by a review of the rules (Nat::review)
    uint64_t end_doubted = 0;  // RST and FIN from outside not believed: their sequence number was out of place (track_rare)
};

class Nat {
public:
    Nat(unsigned id, const Config& cfg, const Steering& steer, int socket);
    ~Nat();
    Nat(const Nat&) = delete;
    Nat& operator=(const Nat&) = delete;

    // Outbound: the public endpoint of an inside endpoint, allocating a port
    // of uplink `up` from this worker's pool when it has none. 0 = pool exhausted.
    PubRef map_out(Proto p, rte_be32_t inside_ip, rte_be16_t inside_port, unsigned up = 0);
    // Same lookup without allocation. 0 = no mapping. guess: see guess_out.
    PubRef find_out(Proto p, rte_be32_t inside_ip, rte_be16_t inside_port, PubRef guess = 0) const;
    // The mapping that owns a public endpoint, when it has a live one.
    const Mapping* mapping(Proto p, PubRef pub) const {
        const Mapping& m = maps_[ref_up(pub)][p][ref_port(pub)];
        return m.used == M_LIVE ? &m : nullptr;
    }
    // guess: see guess_sessions. from_outside: the packet that would create
    // the session came in from the WAN. Such sessions take at most half of
    // the table (outside_full), so that whoever sends packets to a mapping
    // that is open to the outside, under as many source addresses as it
    // likes, cannot take the room of the flows the LAN hosts open.
    // The check of the guess is here, in the code of the caller, on purpose:
    // it is what nearly every packet of a burst ends with, and whether the
    // compiler would cut it out of a function in nat.cpp by itself changed
    // with the size of the rest of the program (30 instructions per packet).
    Session* session(Proto p, PubRef pub, rte_be32_t remote_ip, rte_be16_t remote_port,
                     bool create, uint64_t now, const Session* guess = nullptr, bool from_outside = false) {
        if (guess && guess->used && guess->remote_ip == remote_ip && guess->remote_port == remote_port &&
            guess->public_port == ref_port(pub) && guess->proto == p && guess->up == ref_up(pub))
            return &ses_[guess - ses_.data()];
        return session_lookup(p, pub, remote_ip, remote_port, create, now, from_outside);
    }
    bool outside_full() const { return in_used_ >= in_max_; }
    uint32_t sessions_from_outside() const { return in_used_; }
    // Why the last map_out, pin or session that made nothing made nothing:
    // true when the inside host had its share (HostUse), false when the
    // worker itself had no room.
    bool host_refused() const { return host_refused_; }
    // What an inside host holds on this worker now (all zero when nothing).
    HostUse host_use(rte_be32_t inside_ip) const;
    uint32_t hosts_in_use() const { return hosts_used_; }
    // Takes a mapping away from its inside endpoint, which is about to get
    // one on another uplink (see the top of this file).
    void orphan(Proto p, PubRef pub);

    // The lookups of a whole burst at once (n <= 64): the hash table fetches
    // the memory of all keys before it compares any, so the cache misses of a
    // burst overlap instead of following each other. The results are guesses
    // for find_out() and session(), which check a guess against the entry it
    // names and fall back to the plain lookup: a guess that is wrong, or that
    // went stale because the table changed since, costs time and nothing else.
    // pp[i]: public endpoint of keys[i], 0 = none. s[i]: session of keys[i], or null.
    void guess_out(const MapKey* keys, unsigned n, PubRef* pp) const;
    void guess_sessions(const SesKey* keys, unsigned n, const Session** s) const;
    // Fetches the mapping of a public port: an inbound packet reads it.
    void prefetch_mapping(Proto p, PubRef pub) const { rte_prefetch0(&maps_[ref_up(pub)][p][ref_port(pub)]); }
    void touch(Session& s, bool outbound, const uint8_t* tcp, uint64_t now) {  // tcp: see track
        track(s.proto, s.flags, s.seen, outbound, tcp, st.end_doubted);
        s.last_ms = now;
    }
    // Frees a mapping that ended up with no session (session table full).
    void drop_if_idle(Proto p, PubRef pub);
    // The public address of an uplink changed (a new lease: dhcp.cpp), and
    // with it the ports its port delivers to this worker. Everything on that
    // uplink ends here, sessions, mappings and pins, and its pools are made
    // again from the table of owners. Not on the packet path.
    void rehome(unsigned up);
    // Expires idle sessions. Scans a slice of the table per millisecond tick;
    // full == true scans everything (tests, shutdown).
    void expire(uint64_t now, bool full = false);
    // The forwards changed while the router runs (control socket). A public
    // port that a forward publishes now leaves this worker's pool, and the
    // mappings whose public or inside endpoint is claimed end with their
    // sessions. A port no longer published comes back to the pool.
    void sync_reserved();
    void sync_portmap() {
        for (unsigned i = npins_; i-- > 0;)
            if (!cfg_.portmap_ok(pins_[i].host)) drop_pin(i);
    }
    // The rules changed, or a rule with hours began or ended to apply: every
    // session is looked at again, a share of the table at each call, and the
    // ones `denied` says so of are ended (Worker::review). denied gets the
    // session and its mapping, which names the inside endpoint.
    // (A session on an orphan is left alone: it is on its way out already.)
    void review_start() { review_left_ = static_cast<uint32_t>(ses_.size()); }
    bool reviewing() const { return review_left_ != 0; }
    template <class F> void review(uint32_t budget, F&& denied) {
        const uint32_t n = static_cast<uint32_t>(ses_.size());
        for (; budget && review_left_; budget--, review_left_--) {
            const uint32_t idx = review_cur_;
            review_cur_ = review_cur_ + 1 >= n ? 0 : review_cur_ + 1;
            const Session& s = ses_[idx];
            if (!s.used) continue;
            const Mapping& m = maps_[s.up][s.proto][s.public_port];
            if (m.used == M_LIVE && denied(s, m)) {  // an orphan is on its way out already
                remove(idx);
                st.sess_cut++;
            }
        }
    }

    // Pins the mapping of an inside endpoint until until_ms, creating it when
    // there is none: it then stays without sessions, and nat_in accepts new
    // flows from outside on it. A new mapping takes `suggested` when that port
    // is free in this worker's pool, else the port the same endpoint has in
    // the other protocol, else the next free one. nonce: 12 bytes or null.
    // A new mapping is made on uplink `up`; an existing one stays where it is
    // (find_out says where). A request without a nonce (NAT-PMP) changes
    // nothing of a pin that has one (asked by PCP): NONCE.
    PinResult pin(Proto p, rte_be32_t inside_ip, rte_be16_t inside_port, uint16_t suggested, const uint8_t* nonce,
                  uint64_t until_ms, uint16_t& public_port, unsigned up = 0);
    // Ends a pin: the mapping goes on for as long as it has sessions, like any
    // other. OK when there was none as well. A pin that has a nonce ends
    // only for a request with the same one.
    PinResult unpin(Proto p, rte_be32_t inside_ip, rte_be16_t inside_port, const uint8_t* nonce);
    // Every pin of a host in one protocol (TCP or UDP) that has no nonce:
    // the request for this has none either (NAT-PMP).
    void unpin_host(Proto p, rte_be32_t inside_ip);

    uint32_t sessions_in_use() const { return sess_used_; }
    uint32_t pins_in_use() const { return npins_; }
    uint32_t mappings_in_use() const { return maps_used_; }
    uint32_t mappings_on(unsigned up) const { return maps_on_[up]; }  // orphans included, until they are gone
    // Public ports of this worker's pool on an uplink that no mapping holds,
    // and the size of that pool: when the first reaches 0, a new inside
    // endpoint gets no mapping (no_port). Read by the main lcore as well.
    size_t free_ports(Proto p, unsigned up = 0) const { return free_[up][p].count; }
    size_t pool_ports(Proto p, unsigned up = 0) const { return pool_[up][p]; }
    // A given key for the choice of ports, in place of the one the kernel
    // gave: for the tests, which want the same ports at every run.
    void reseed(uint64_t k0, uint64_t k1) { rng_ = Rng(k0, k1); }
    NatStats st;

private:
    struct PortFifo {
        std::vector<uint16_t> v;
        size_t head = 0, count = 0;
        void push(uint16_t p) { v[(head + count++) % v.size()] = p; }
        uint16_t pop() { uint16_t p = v[head]; head = (head + 1) % v.size(); count--; return p; }
        // The port of a new mapping: one of the free ports, which nobody
        // outside can tell (RFC 6056). It is taken among the older half of
        // the queue, so a port that has just been freed still waits for
        // about half of the free ports to be given out before its turn can
        // come. The port at the head takes the place of the one chosen.
        uint16_t pop_random(Rng& r) {
            const size_t at = (head + r.below(static_cast<uint32_t>((count + 1) / 2))) % v.size();
            std::swap(v[head], v[at]);
            return pop();
        }
    };
    void remove(uint32_t idx);
    Session* session_lookup(Proto p, PubRef pub, rte_be32_t remote_ip, rte_be16_t remote_port, bool create, uint64_t now,
                            bool from_outside);
    size_t fill_pool(unsigned up);  // the free ports of an uplink from the table of owners; returns how many are this worker's
    void free_mapping(Proto p, PubRef pub);
    bool take(Proto p, PubRef pub);  // takes one given port out of the pool, if it is there
    static bool pull(PortFifo& f, uint16_t port);  // takes a port out of a queue of free ports, wherever it is in it
    Mapping& map(Proto p, PubRef pub) { return maps_[ref_up(pub)][p][ref_port(pub)]; }
    bool add_mapping(Proto p, PubRef pub, rte_be32_t ip, rte_be16_t port);
    void drop_pin(unsigned i);
    // The counts of an inside host: the entry it has, or null; the same,
    // made when it has none (null: no room); and an entry given back when it
    // counts nothing any more.
    HostUse* host(rte_be32_t ip) const;
    HostUse* host_make(rte_be32_t ip);
    void host_done(rte_be32_t ip, HostUse* h);
    bool host_room(const HostUse* h, Proto p, unsigned up);  // may it have one more mapping in that pool?
    void expire_pins(uint64_t now);

    const Config& cfg_;
    const Steering& steer_;
    const unsigned id_;
    Pin pins_[PIN_SLOTS];
    uint32_t npins_ = 0;
    uint64_t pins_next_ = 0;  // when to look for pins whose time is over
    // The two tables of the packet path (tagtable.hpp). A mapping is named
    // by its public endpoint and, above it, its protocol; a session by its index.
    TagTable map_t_, ses_t_;
    static uint32_t hash_of(const MapKey& k) { return keyed_hash_8(&k, 0, 0); }
    static uint32_t hash_of(const SesKey& k) { return keyed_hash_12(&k, 0, 0); }
    static uint32_t map_val(Proto p, PubRef pub) { return static_cast<uint32_t>(p) << 24 | pub; }
    bool ses_is(uint32_t idx, const SesKey& k) const {
        const Session& s = ses_[idx];
        return s.used && s.remote_ip == k.rip && s.remote_port == k.rport && s.public_port == k.pport && s.proto == k.proto &&
               s.up == k.up;
    }
    rte_hash* host_h_ = nullptr;
    mutable std::vector<HostUse> hosts_;  // indexed by the place of the host in host_h_
    uint32_t hosts_used_ = 0;
    uint32_t host_sess_max_ = UINT32_MAX;  // sessions one host may open; all ones = no limit
    bool host_refused_ = false;
    std::vector<Mapping> maps_[MAX_WAN][P_COUNT];  // per uplink, indexed by public port
    PortFifo free_[MAX_WAN][P_COUNT];
    size_t pool_[MAX_WAN][P_COUNT] = {};  // ports the queue started with: free ones and those of mappings
    uint32_t maps_on_[MAX_WAN] = {};
    uint32_t orphans_ = 0;
    std::vector<Session> ses_;
    uint32_t free_head_ = UINT32_MAX;
    uint32_t sess_used_ = 0, maps_used_ = 0;
    uint32_t in_used_ = 0, in_max_ = 0;  // sessions created from outside: how many, and at most
    // Per uplink, TCP and UDP: one bit per port of this worker's pool that a
    // forward keeps out of it (sync_reserved compares with the forwards of the moment).
    std::vector<uint64_t> resv_[MAX_WAN][2];
    uint32_t review_left_ = 0, review_cur_ = 0;
    Rng rng_;
    uint32_t cursor_ = 0;
    uint64_t last_tick_ = 0;
};

}  // namespace nr
