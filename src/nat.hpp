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
#include "steer.hpp"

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

enum : uint8_t { S_OUT = 1, S_IN = 2, S_FIN_OUT = 4, S_FIN_IN = 8, S_RST = 16 };

// Connection tracking shared by the IPv4 sessions and the IPv6 firewall:
// folds one packet into a session's flags, and gives the idle time after
// which a session in that state expires.
//
// UDP has no state to read, so two things stand in for it. A flow seen in
// one direction only is a question nobody answered, or a packet from outside
// nobody replied to: it is forgotten after udp_unanswered_timeout_s. A flow
// to port 53 is a DNS query, done once it is answered, and its sender takes
// a new port for the next one: udp_dns_timeout_s. The shorter of those that
// apply counts, and never more than udp_timeout_s. Packets in either
// direction still refresh the flow, so a one-way stream lives on as long as
// it keeps sending. Only the expiry rounds call this, never the packet path.
void track(uint8_t proto, uint8_t& flags, bool outbound, uint8_t tcp_flags);
uint64_t idle_timeout_ms(const Config& cfg, uint8_t proto, uint8_t flags, rte_be16_t remote_port);
constexpr rte_be16_t DNS_PORT = RTE_BE16(53);

struct alignas(32) Session {
    rte_be32_t remote_ip;
    rte_be16_t remote_port;
    uint16_t public_port;  // host order
    uint8_t proto, flags, used, up;
    uint32_t next_free;
    uint64_t last_ms;
};

// Keys of the two hash tables. Every byte is part of the key: the padding is
// named and set to zero.
struct MapKey { rte_be32_t ip; rte_be16_t port; uint8_t proto; uint8_t z; };
struct SesKey { rte_be32_t rip; rte_be16_t rport; uint16_t pport; uint8_t proto; uint8_t up; uint8_t z[2]; };
static_assert(sizeof(MapKey) == 8 && sizeof(SesKey) == 12);

struct NatStats {
    uint64_t map_created = 0, map_freed = 0, sess_created = 0, sess_expired = 0;
    uint64_t port_exhausted = 0, sess_full = 0;
    uint64_t map_moved = 0;  // mappings orphaned: their endpoint went to another uplink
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
    // guess: see guess_sessions.
    Session* session(Proto p, PubRef pub, rte_be32_t remote_ip, rte_be16_t remote_port,
                     bool create, uint64_t now, const Session* guess = nullptr);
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
    void touch(Session& s, bool outbound, uint8_t tcp_flags, uint64_t now);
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

    // Pins the mapping of an inside endpoint until until_ms, creating it when
    // there is none: it then stays without sessions, and nat_in accepts new
    // flows from outside on it. A new mapping takes `suggested` when that port
    // is free in this worker's pool, else the port the same endpoint has in
    // the other protocol, else the next free one. nonce: 12 bytes or null.
    // A new mapping is made on uplink `up`; an existing one stays where it is
    // (find_out says where).
    PinResult pin(Proto p, rte_be32_t inside_ip, rte_be16_t inside_port, uint16_t suggested, const uint8_t* nonce,
                  uint64_t until_ms, uint16_t& public_port, unsigned up = 0);
    // Ends a pin: the mapping goes on for as long as it has sessions, like any
    // other. OK when there was none as well.
    PinResult unpin(Proto p, rte_be32_t inside_ip, rte_be16_t inside_port, const uint8_t* nonce);
    void unpin_host(Proto p, rte_be32_t inside_ip);  // every pin of a host in one protocol (TCP or UDP), whatever its nonce

    uint32_t sessions_in_use() const { return sess_used_; }
    uint32_t pins_in_use() const { return npins_; }
    uint32_t mappings_in_use() const { return maps_used_; }
    uint32_t mappings_on(unsigned up) const { return maps_on_[up]; }  // orphans included, until they are gone
    // Public ports of this worker's pool on an uplink that no mapping holds,
    // and the size of that pool: when the first reaches 0, a new inside
    // endpoint gets no mapping (no_port). Read by the main lcore as well.
    size_t free_ports(Proto p, unsigned up = 0) const { return free_[up][p].count; }
    size_t pool_ports(Proto p, unsigned up = 0) const { return pool_[up][p]; }
    NatStats st;

private:
    struct PortFifo {
        std::vector<uint16_t> v;
        size_t head = 0, count = 0;
        void push(uint16_t p) { v[(head + count++) % v.size()] = p; }
        uint16_t pop() { uint16_t p = v[head]; head = (head + 1) % v.size(); count--; return p; }
    };
    void remove(uint32_t idx);
    size_t fill_pool(unsigned up);  // the free ports of an uplink from the table of owners; returns how many are this worker's
    void free_mapping(Proto p, PubRef pub);
    bool take(Proto p, PubRef pub);  // takes one given port out of the pool, if it is there
    Mapping& map(Proto p, PubRef pub) { return maps_[ref_up(pub)][p][ref_port(pub)]; }
    void add_mapping(Proto p, PubRef pub, rte_be32_t ip, rte_be16_t port);
    void drop_pin(unsigned i);
    void expire_pins(uint64_t now);

    const Config& cfg_;
    const Steering& steer_;
    const unsigned id_;
    Pin pins_[PIN_SLOTS];
    uint32_t npins_ = 0;
    uint64_t pins_next_ = 0;  // when to look for pins whose time is over
    rte_hash* map_h_ = nullptr;
    rte_hash* ses_h_ = nullptr;
    std::vector<Mapping> maps_[MAX_WAN][P_COUNT];  // per uplink, indexed by public port
    PortFifo free_[MAX_WAN][P_COUNT];
    size_t pool_[MAX_WAN][P_COUNT] = {};  // ports the queue started with: free ones and those of mappings
    uint32_t maps_on_[MAX_WAN] = {};
    uint32_t orphans_ = 0;
    std::vector<Session> ses_;
    uint32_t free_head_ = UINT32_MAX;
    uint32_t sess_used_ = 0, maps_used_ = 0;
    uint32_t cursor_ = 0;
    uint64_t last_tick_ = 0;
};

}  // namespace nr
