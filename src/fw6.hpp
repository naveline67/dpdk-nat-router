// Per-worker IPv6 firewall state. IPv6 packets are forwarded unchanged; with
// the firewall on, a packet from the WAN is accepted only when it belongs to
// a flow that a LAN host opened. Nothing here is shared between cores: both
// directions of a flow reach the same worker (Steering::owner6).
//
// The same table, in a second copy, holds the flows between two LAN networks
// (lan-routing; Worker::lan4, lan6), IPv4 ones under IPv4-mapped addresses.
// There a worker sees one direction of a flow only: the LAN port delivers a
// packet by its source, so the answers go to another worker. Each of the two
// workers keeps its own half of the flow, keyed by the direction it sees
// ("inside" is then the sender, "remote" the receiver), and tells the other
// what its half must know with a note over the hand-off ring (Worker::lan_note).
#pragma once
#include <vector>

#include "config.hpp"
#include "nat.hpp"
#include "tagtable.hpp"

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
    // A session in use has no place in the list of free ones: the same four
    // bytes are, between LAN networks, when the other half was last told
    // (the low bits of the clock).
    union {
        uint32_t next_free;
        uint32_t note_ms;
    };
    uint64_t last_ms;
    TcpSeen seen;  // see track (nat.hpp)
};
static_assert(sizeof(Session6) == 64);

class Fw6 {
public:
    // Allocates nothing unless IPv6 and its firewall are enabled; the table
    // of the flows between LAN networks (lan == true), unless those are routed.
    Fw6(unsigned id, const Config& cfg, int socket, bool lan = false);
    ~Fw6();
    Fw6(const Fw6&) = delete;
    Fw6& operator=(const Fw6&) = delete;

    Session6* find(const Flow6Key& k, const Session6* guess = nullptr);
    // The session a guess of guess() names, when it is the one of that flow;
    // null otherwise, without a lookup. In the code of the caller, as Nat::session.
    Session6* known(const Flow6Key& k, const Session6* guess) {
        return guess && guess->used && std::memcmp(&guess->key, &k, sizeof k) == 0 ? &ses_[guess - ses_.data()] : nullptr;
    }
    // The lookups of a whole burst at once, as Nat::guess_sessions: s[i] is a
    // guess for find(keys[i]), or null.
    void guess(const Flow6Key* keys, unsigned n, const Session6** s) const;
    // Find or create; nullptr = table full. from_outside: the packet came in
    // from the WAN (an `in allow` rule let it open the flow). Such sessions
    // take at most half of the table, as in Nat::session. Between LAN
    // networks it means: opened by a note of the other half, and has no limit
    // of its own.
    Session6* open(const Flow6Key& k, uint64_t now, bool from_outside = false);
    // The rules changed, or a rule with hours began or ended to apply: every
    // session is looked at again, a share of the table at each call, and the
    // ones `denied` says so of are ended (Worker::review).
    void review_start() { review_left_ = static_cast<uint32_t>(ses_.size()); }
    bool reviewing() const { return review_left_ != 0; }
    template <class F> void review(uint32_t budget, F&& denied) {
        const uint32_t n = static_cast<uint32_t>(ses_.size());
        for (; budget && review_left_; budget--, review_left_--) {
            const uint32_t idx = review_cur_;
            review_cur_ = review_cur_ + 1 >= n ? 0 : review_cur_ + 1;
            if (ses_[idx].used && denied(static_cast<const Session6&>(ses_[idx]))) {
                remove(idx);
                cut++;
            }
        }
    }
    bool outside_full() const { return in_used_ >= in_max_; }
    uint32_t sessions_from_outside() const { return in_used_; }
    void touch(Session6& s, bool outbound, const uint8_t* tcp, uint64_t now) {  // tcp: see track (nat.hpp)
        track(s.key.proto, s.flags, s.seen, outbound, tcp, end_doubted);
        s.last_ms = now;
    }
    void expire(uint64_t now, bool full = false);     // same pacing as Nat::expire

    uint32_t sessions_in_use() const { return used_; }
    uint64_t created = 0, expired = 0, table_full = 0, in_full = 0;
    uint64_t cut = 0;  // sessions ended by a review
    uint64_t end_doubted = 0;  // RST and FIN from outside not believed (track_rare, nat.hpp)

private:
    void remove(uint32_t idx);
    const Config& cfg_;
    const bool lan_;
    uint32_t review_left_ = 0, review_cur_ = 0;
    TagTable t_;  // from the hash of a flow to the index of its session (tagtable.hpp)
    bool is(uint32_t idx, const Flow6Key& k) const { return ses_[idx].used && std::memcmp(&ses_[idx].key, &k, sizeof k) == 0; }
    std::vector<Session6> ses_;
    uint32_t free_head_ = UINT32_MAX, used_ = 0, cursor_ = 0;
    uint32_t in_used_ = 0, in_max_ = 0;  // sessions created from outside: how many, and at most
    uint64_t last_tick_ = 0;
};

}  // namespace nr
