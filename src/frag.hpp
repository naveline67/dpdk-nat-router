// IPv4 fragments. Only the first fragment of a datagram carries the ports:
// it is translated like any packet, by the worker that owns its flow, and
// what was decided for it is remembered here under what all the fragments of
// the datagram share: source, destination, protocol and identification. The
// later fragments are then given the same address and sent the same way.
//
// One table per worker, private to it like the NAT tables. A worker uses it
// in two roles, and an entry may serve both:
//   - the worker the NIC gives the fragments to (it hashes fragments by their
//     addresses only, the first one included) remembers which worker owns the
//     datagram, and passes the later fragments to it;
//   - the owner remembers the translation.
// Nothing is reassembled and no fragment is copied.
//
// Anyone can send first fragments, under any source address and to any
// port, and each of them is remembered before anything is known of its
// fate. So the table has two parts of the same shape. A datagram is `seen`
// from its first fragment on, and `kept` once that fragment was accepted:
// translated by this worker, or by the owner, who then says so (a note over
// the hand-off ring, Worker::frag_note). First fragments that belong to
// nothing only ever push each other out of `seen`; what is `kept` makes room
// for what is kept after it, and for nothing else.
#pragma once
#include <memory>

#include "hash.hpp"
#include "net.hpp"

namespace nr {

// How long the fate of a datagram is remembered after its first fragment,
// how long a fragment that came before the first one is held, and how many
// such fragments a worker holds.
constexpr uint64_t FRAG_STATE_MS = 3000, FRAG_HOLD_MS = 1000;
constexpr unsigned FRAG_HOLD = 128;

struct FragKey {
    rte_be32_t src, dst;  // as received, before any translation
    rte_be16_t id;
    uint8_t proto;
    uint8_t side;         // the link the datagram came in by: 0 the LAN, 1 + u uplink u (a hairpinned one: the LAN, then the uplink)
    bool operator==(const FragKey& o) const { return std::memcmp(this, &o, sizeof *this) == 0; }
};
static_assert(sizeof(FragKey) == 12);

struct FragEntry {
    FragKey k;
    rte_be32_t addr;      // translated: the new source (from the LAN) or destination (from the WAN)
    uint8_t owner;        // the worker that owns the flow of the datagram
    uint8_t up;           // from the LAN: the uplink the datagram leaves by
    uint8_t via;          // from the WAN: the LAN network the flow of the datagram uses, or NO_NET (Worker::lan_via)
    bool used, translated;  // translated: by this worker, which then sends the later fragments itself
    bool lan;             // between two LAN networks: nothing is translated, the fragments are forwarded as they are
    uint64_t until;
};

class FragTable {
public:
    FragTable() : seen_(new FragEntry[BUCKETS * WAYS]()), kept_(new FragEntry[BUCKETS * WAYS]()) {}

    // What is remembered of the datagram of a fragment, or null.
    FragEntry* find(const FragKey& k, uint64_t now) {
        const unsigned b = bucket(k);
        FragEntry* e = same(&kept_[b], k);
        if (!e) e = same(&seen_[b], k);
        return e && now < e->until ? e : nullptr;
    }
    // The entry of a datagram whose first fragment has just arrived, emptied.
    // It is a new datagram: what was kept under the same key was about an
    // older one, and is forgotten. When the four places of its group are
    // taken by datagrams still remembered, the one closest to its end makes
    // room.
    FragEntry& first(const FragKey& k, uint64_t now) {
        const unsigned b = bucket(k);
        if (FragEntry* old = same(&kept_[b], k)) old->used = false;
        FragEntry& e = place(&seen_[b], k, now);
        e = FragEntry{k, 0, 0, 0, NO_NET, true, false, false, now + FRAG_STATE_MS};
        return e;
    }
    // The first fragment of a datagram was accepted: its entry moves to the
    // part that first fragments alone cannot push it out of. When it is not
    // (or no longer) among those seen, it is made.
    FragEntry& keep(const FragKey& k, uint64_t now) {
        const unsigned b = bucket(k);
        FragEntry made{k, 0, 0, 0, NO_NET, true, false, false, now + FRAG_STATE_MS};
        if (FragEntry* s = same(&seen_[b], k)) {
            if (now < s->until) made = *s;
            s->used = false;
        }
        FragEntry& e = place(&kept_[b], k, now);
        e = made;
        return e;
    }
    // The entry of a datagram that was seen and is not kept yet, or null.
    const FragEntry* seen(const FragKey& k, uint64_t now) const {
        const FragEntry* e = same(&seen_[bucket(k)], k);
        return e && now < e->until ? e : nullptr;
    }

private:
    static constexpr unsigned BUCKETS = 1024, WAYS = 4;
    // A hash nobody outside can compute (hash.hpp): which datagrams share a
    // group is not for their sender to choose.
    static unsigned bucket(const FragKey& k) {
        return (keyed_hash(hash_detail::w64(&k), hash_detail::w32(&k.id)) & (BUCKETS - 1)) * WAYS;
    }
    template <class E> static E* same(E* b, const FragKey& k) {
        for (unsigned i = 0; i < WAYS; i++)
            if (b[i].used && b[i].k == k) return &b[i];
        return nullptr;
    }
    // Where an entry for k goes in a group: the place it has, else a free
    // one, else the place of the datagram closest to its end.
    static FragEntry& place(FragEntry* b, const FragKey& k, uint64_t now) {
        FragEntry* e = &b[0];
        auto ends = [now](const FragEntry& x) { return x.used && now < x.until ? x.until : 0; };  // 0: free
        for (unsigned i = 0; i < WAYS; i++) {
            if (b[i].used && b[i].k == k) return b[i];
            if (ends(b[i]) < ends(*e)) e = &b[i];
        }
        return *e;
    }
    std::unique_ptr<FragEntry[]> seen_, kept_;
};

}  // namespace nr
