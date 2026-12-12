// Per-worker IPv6 firewall state. IPv6 packets are forwarded unchanged; with
// the firewall on, a packet from the WAN is accepted only when it belongs to
// a flow that a LAN host opened. Nothing here is shared between cores: both
// directions of a flow reach the same worker (Steering::owner6).
#pragma once
#include <vector>

#include "config.hpp"

struct rte_hash;

namespace nr {

struct Flow6Key {
    In6 inside, remote;
    rte_be16_t inside_port, remote_port;  // ICMPv6 echo: identifier, 0
    uint8_t proto;                        // a Proto value
    uint8_t zero[3];
};
static_assert(sizeof(Flow6Key) == 40);

struct alignas(64) Session6 {
    Flow6Key key;
    uint8_t flags, used;
    uint32_t next_free;
    uint64_t last_ms;
};

class Fw6 {
public:
    // Allocates nothing unless IPv6 and its firewall are enabled.
    Fw6(unsigned id, const Config& cfg, int socket);
    ~Fw6();
    Fw6(const Fw6&) = delete;
    Fw6& operator=(const Fw6&) = delete;

    Session6* find(const Flow6Key& k, const Session6* guess = nullptr);
    // The lookups of a whole burst at once, as Nat::guess_sessions: s[i] is a
    // guess for find(keys[i]), or null.
    void guess(const Flow6Key* keys, unsigned n, const Session6** s) const;
    Session6* open(const Flow6Key& k, uint64_t now);  // find or create; nullptr = table full
    void touch(Session6& s, bool outbound, uint8_t tcp_flags, uint64_t now);
    void expire(uint64_t now, bool full = false);     // same pacing as Nat::expire

    uint32_t sessions_in_use() const { return used_; }
    uint64_t created = 0, expired = 0, table_full = 0;

private:
    const Config& cfg_;
    rte_hash* h_ = nullptr;
    std::vector<Session6> ses_;
    uint32_t free_head_ = UINT32_MAX, used_ = 0, cursor_ = 0;
    uint64_t last_tick_ = 0;
};

}  // namespace nr
