// Neighbour cache shared by all workers: one instance for IPv4 (ARP) and one
// for IPv6 (neighbour discovery). Readers are lock-free
// (seqlock); writes happen only on ARP traffic and request rate limiting.
//
// Addresses are kept per link: link 0 is the LAN (its networks have
// different subnets, or the same one on ports of the same link, so one table
// serves them all), link 1 + u is uplink u. An entry of the LAN also says on
// which LAN network its host last spoke to the router: what tells the port
// to reach it by when its subnet is on several (Worker::lan_via).
// Two uplinks may have the same subnet and the same gateway address behind
// different boxes, so each has a table of its own. Link 1 is what the Side
// value WAN converts to: the one uplink of a router that has one.
#pragma once
#include <atomic>

#include <rte_seqlock.h>

#include "net.hpp"

namespace nr {

static inline unsigned neigh_hash(rte_be32_t ip) { return (ip * 0x9E3779B1u) >> 22; }
static inline unsigned neigh_hash(const In6& a) {
    uint32_t h = ld32(a.b) ^ ld32(a.b + 4) * 0x85EBCA6Bu ^ ld32(a.b + 8) * 0xC2B2AE35u ^ ld32(a.b + 12);
    return (h * 0x9E3779B1u) >> 22;
}

template <class Addr> class NeighTableT {
public:
    static constexpr unsigned SLOTS = 1024, PROBE = 8;
    static constexpr int64_t REFRESH_MS = 30000;    // re-ask while still using the entry
    static constexpr int64_t MAX_AGE_MS = 1200000;  // unusable after 20 min without confirmation
    static constexpr int64_t REQ_GAP_MS = 1000;     // at most one request per second per target

    NeighTableT() { rte_seqlock_init(&lock_); }

    // Returns true and fills mac when a usable entry exists. want_req is set
    // when the caller should send an ARP request for ip (miss or refresh).
    // Always inline: every forwarded packet asks, and the compiler has left
    // the IPv4 one out of line when code was added elsewhere in the program
    // (37 instructions per packet, seen with "bench 3 instr").
    [[gnu::always_inline]] bool lookup(unsigned s, const Addr& ip, rte_ether_addr& mac, uint64_t now, bool& want_req) {
        Entry e{};
        bool found = false;
        uint32_t sn;
        do {
            sn = rte_seqlock_read_begin(&lock_);
            found = false;
            for (unsigned i = 0; i < PROBE; i++) {
                const Entry& c = tab_[s][(hash(ip) + i) % SLOTS];
                if (c.state != EMPTY && c.ip == ip) { e = c; found = true; break; }
            }
        } while (rte_seqlock_read_retry(&lock_, sn));

        int64_t age = static_cast<int64_t>(now - e.confirmed);
        bool valid = found && e.state == VALID && age < MAX_AGE_MS;
        want_req = false;
        if ((!valid || age > REFRESH_MS) &&
            (!found || static_cast<int64_t>(now - e.last_req) >= REQ_GAP_MS)) {
            rte_seqlock_write_lock(&lock_);
            bool fresh = false;
            Entry& w = slot(s, ip, fresh);
            if (fresh || static_cast<int64_t>(now - w.last_req) >= REQ_GAP_MS) {
                w.last_req = now;
                want_req = true;
            }
            rte_seqlock_write_unlock(&lock_);
        }
        if (valid) mac = e.mac;
        return valid;
    }

    // Records ip -> mac. With create == false only an existing entry is updated.
    // net: the LAN network the frame came in on. It is kept only of a frame
    // that was addressed to the router (create): a broadcast is heard on
    // every port of its link and says nothing of the one its sender uses.
    void learn(unsigned s, const Addr& ip, const rte_ether_addr& mac, uint64_t now, bool create, uint8_t net = NO_NET) {
        rte_seqlock_write_lock(&lock_);
        Entry* w = find(s, ip);
        if (!w && create) { bool fresh; w = &slot(s, ip, fresh); }
        if (w) {
            w->mac = mac; w->state = VALID; w->confirmed = now;
            if (create && net != NO_NET) w->net = net;
            version_.fetch_add(1, std::memory_order_release);  // before the unlock: whoever reads the entry reads this too
        }
        rte_seqlock_write_unlock(&lock_);
    }

    // When the neighbour last confirmed its address (the `now` of that
    // learn()), or 0 when it never did. What tells a gateway that answers
    // from one that has gone silent.
    uint64_t confirmed(unsigned s, const Addr& ip) {
        uint64_t at = 0;
        uint32_t sn;
        do {
            sn = rte_seqlock_read_begin(&lock_);
            at = 0;
            for (unsigned i = 0; i < PROBE; i++) {
                const Entry& c = tab_[s][(hash(ip) + i) % SLOTS];
                if (c.state == VALID && c.ip == ip) { at = c.confirmed; break; }
            }
        } while (rte_seqlock_read_retry(&lock_, sn));
        return at;
    }

    // The LAN network on which the neighbour last spoke to the router (see
    // learn), or NO_NET: no entry, or none that says.
    uint8_t net_of(unsigned s, const Addr& ip) {
        uint8_t net = NO_NET;
        uint32_t sn;
        do {
            sn = rte_seqlock_read_begin(&lock_);
            net = NO_NET;
            for (unsigned i = 0; i < PROBE; i++) {
                const Entry& c = tab_[s][(hash(ip) + i) % SLOTS];
                if (c.state != EMPTY && c.ip == ip) { net = c.net; break; }
            }
        } while (rte_seqlock_read_retry(&lock_, sn));
        return net;
    }

    // Moves each time an address is learnt or confirmed. A worker that holds
    // packets for a neighbour without a usable entry looks again when it has
    // moved, instead of polling the table.
    uint32_t version() const { return version_.load(std::memory_order_acquire); }

private:
    enum : uint8_t { EMPTY = 0, INCOMPLETE = 1, VALID = 2 };
    struct Entry {
        Addr ip;
        uint8_t state;
        rte_ether_addr mac;
        uint8_t net;  // see learn; NO_NET in a new entry
        uint64_t confirmed, last_req;
    };
    static unsigned hash(const Addr& ip) { return neigh_hash(ip); }

    Entry* find(unsigned s, const Addr& ip) {
        for (unsigned i = 0; i < PROBE; i++) {
            Entry& c = tab_[s][(hash(ip) + i) % SLOTS];
            if (c.state != EMPTY && c.ip == ip) return &c;
        }
        return nullptr;
    }
    // Finds or creates the entry for ip (write lock held). A new entry takes
    // an empty slot, or replaces the least recently confirmed one in the window.
    Entry& slot(unsigned s, const Addr& ip, bool& fresh) {
        fresh = false;
        if (Entry* e = find(s, ip)) return *e;
        Entry* victim = nullptr;
        for (unsigned i = 0; i < PROBE; i++) {
            Entry& c = tab_[s][(hash(ip) + i) % SLOTS];
            if (c.state == EMPTY) { victim = &c; break; }
            if (!victim || c.confirmed < victim->confirmed) victim = &c;
        }
        *victim = Entry{};
        victim->ip = ip;
        victim->state = INCOMPLETE;
        victim->net = NO_NET;
        fresh = true;
        return *victim;
    }

    Entry tab_[1 + MAX_WAN][SLOTS]{};
    rte_seqlock_t lock_;
    std::atomic<uint32_t> version_{0};
};
using NeighTable = NeighTableT<rte_be32_t>;
using NeighTable6 = NeighTableT<In6>;

}  // namespace nr
