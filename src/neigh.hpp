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

#include "hash.hpp"
#include "net.hpp"

namespace nr {

static inline unsigned neigh_hash(rte_be32_t ip) { return keyed_hash(ip, 4); }
static inline unsigned neigh_hash(const In6& a) {
    return keyed_hash(hash_detail::w64(a.b), hash_detail::w64(a.b + 8));
}

template <class Addr> class NeighTableT {
public:
    static constexpr unsigned SLOTS = 1024, PROBE = 8;
    static constexpr int64_t REFRESH_MS = 30000;    // re-ask while still using the entry
    static constexpr int64_t MAX_AGE_MS = 1200000;  // unusable after 20 min without confirmation
    static constexpr int64_t REQ_GAP_MS = 1000;     // at most one request per second per target
    static constexpr int64_t CLAIM_MS = 1000;       // how long the holder of an address has to answer for it (learn)
    static constexpr int64_t CLAIM_KEPT_MS = 60000; // a claim nobody made again is forgotten
    static constexpr unsigned CLAIMS = 16;

    NeighTableT() { rte_seqlock_init(&lock_); }

    // Returns true and fills mac when a usable entry exists. want_req is set
    // when the caller should send an ARP request for ip (miss or refresh).
    // Always inline: every forwarded packet asks, and the compiler has left
    // the IPv4 one out of line when code was added elsewhere in the program
    // (37 instructions per packet, seen with "bench 3 instr").
    [[gnu::always_inline]] bool lookup(unsigned s, const Addr& ip, rte_ether_addr& mac, uint64_t now, bool& want_req) {
        // A fresh hit in the first slot needs only the MAC. On a
        // collision, refresh or concurrent write, take a full snapshot.
        const Entry& first = tab_[s][hash(ip) % SLOTS];
        const uint32_t seq = rte_seqlock_read_begin(&lock_);
        if (first.state == VALID && first.ip == ip && static_cast<int64_t>(now - first.confirmed) <= REFRESH_MS) {
            const rte_ether_addr addr = first.mac;
            if (!rte_seqlock_read_retry(&lock_, seq)) {
                mac = addr;
                want_req = false;
                return true;
            }
        }
        return lookup_slow(s, ip, mac, now, want_req);
    }

    // Records ip -> mac. With create == false only an existing entry is updated.
    // net: the LAN network the frame came in on. It is kept only of a frame
    // that was addressed to the router (create): a broadcast is heard on
    // every port of its link and says nothing of the one its sender uses.
    //
    // An address that has a usable entry does not change hands on the word
    // of one frame: anyone on the link can send it, and the gateway's entry
    // is the one worth taking. The other hardware address is kept aside as
    // a claim, and the answer is false with the address of the entry in
    // `ask`: the caller asks that one, alone, whether it is still there. It
    // answers, the entry is confirmed, and the claim is worth nothing. It
    // stays silent, and the claim is taken when it is made again CLAIM_MS
    // or more after the first time (a host that changed its card asks for
    // the router again, or answers the router's next request).
    // An address that is not one of a single station is never learnt.
    bool learn(unsigned s, const Addr& ip, const rte_ether_addr& mac, uint64_t now, bool create, uint8_t net = NO_NET,
               rte_ether_addr* ask = nullptr) {
        if (!rte_is_valid_assigned_ether_addr(&mac)) return true;
        bool taken = true;
        rte_seqlock_write_lock(&lock_);
        Entry* w = find(s, ip);
        if (!w && create) { bool fresh; w = &slot(s, ip, fresh); }
        if (w && w->state == VALID && !rte_is_same_ether_addr(&w->mac, &mac) &&
            static_cast<int64_t>(now - w->confirmed) < MAX_AGE_MS && !claim(s, ip, mac, now, w->confirmed, net)) {
            if (ask) *ask = w->mac;
            taken = false;
        } else if (w) {
            w->mac = mac; w->state = VALID; w->confirmed = now;
            if (create && net != NO_NET) w->net = net;
            version_.fetch_add(1, std::memory_order_release);  // before the unlock: whoever reads the entry reads this too
        }
        rte_seqlock_write_unlock(&lock_);
        return taken;
    }

    // Worker 0 asks each claimant once after the holder had time to answer.
    // Copy under the lock, then transmit without holding the table lock.
    template<class Send> void retry_claims(uint64_t now, Send send) {
        Claim due[CLAIMS];
        unsigned n = 0;
        rte_seqlock_write_lock(&lock_);
        for (auto& c : claims_) {
            if (!c.used || c.asked || now < c.at + CLAIM_MS) continue;
            c.asked = true;
            const Entry* holder = find(c.link, c.ip);
            if (holder && holder->confirmed < c.at && now < c.at + CLAIM_KEPT_MS)
                due[n++] = c;
        }
        rte_seqlock_write_unlock(&lock_);
        for (unsigned i = 0; i < n; ++i) {
            const Claim& c = due[i];
            if (c.link) send(WAN, c.link - 1, c.ip, &c.mac);
            else if (c.net != NO_NET) send(LAN, c.net, c.ip, &c.mac);
        }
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
    [[gnu::noinline]] bool lookup_slow(unsigned s, const Addr& ip, rte_ether_addr& mac, uint64_t now, bool& want_req) {
        Entry e{};
        bool found;
        uint32_t sn;
        do {
            sn = rte_seqlock_read_begin(&lock_);
            const Entry* hit = find(s, ip);
            found = hit != nullptr;
            if (found) e = *hit;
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

    // Another hardware address said for an address that has one (learn).
    struct Claim {
        Addr ip;
        rte_ether_addr mac;
        uint8_t link, net;
        bool used, asked;
        uint64_t at;  // when it was first made, or made again after the holder answered
    };
    // True when the claim is to be taken: made before, CLAIM_MS ago or more,
    // and the holder has not confirmed its address since (`held`: when it
    // last did). Otherwise it is noted, from now. Write lock held.
    bool claim(unsigned s, const Addr& ip, const rte_ether_addr& mac, uint64_t now, uint64_t held, uint8_t net) {
        Claim* c = nullptr;
        for (Claim& k : claims_)
            if (k.used && k.link == s && k.ip == ip && rte_is_same_ether_addr(&k.mac, &mac)) { c = &k; break; }
        if (c && static_cast<int64_t>(now - c->at) < CLAIM_KEPT_MS) {
            if (static_cast<int64_t>(now - c->at) < CLAIM_MS) return false;  // the holder still has its time
            if (held < c->at) { c->used = false; return true; }
        }
        if (!c) c = &claims_[claim_next_++ % CLAIMS];
        c->net = net; c->asked = false;
        c->ip = ip; c->mac = mac; c->link = static_cast<uint8_t>(s); c->used = true; c->at = now;
        return false;
    }
    Claim claims_[CLAIMS]{};
    unsigned claim_next_ = 0;

    Entry tab_[1 + MAX_WAN][SLOTS]{};
    rte_seqlock_t lock_;
    std::atomic<uint32_t> version_{0};
};
using NeighTable = NeighTableT<rte_be32_t>;
using NeighTable6 = NeighTableT<In6>;

}  // namespace nr
