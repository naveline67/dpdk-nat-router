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
#pragma once
#include <memory>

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
    bool used, translated;
    bool lan;             // between two LAN networks: nothing is translated, the fragments are forwarded as they are
    uint64_t until;
};

class FragTable {
public:
    FragTable() : e_(new FragEntry[BUCKETS * WAYS]()) {}

    FragEntry* find(const FragKey& k, uint64_t now) {
        FragEntry* b = bucket(k);
        for (unsigned i = 0; i < WAYS; i++)
            if (b[i].used && b[i].k == k) return now < b[i].until ? &b[i] : nullptr;
        return nullptr;
    }
    // The entry of a datagram whose first fragment has just arrived, emptied.
    // When its four places are taken by datagrams still remembered, the one
    // closest to its end makes room.
    FragEntry& first(const FragKey& k, uint64_t now) {
        FragEntry* b = bucket(k);
        FragEntry* e = &b[0];
        auto ends = [now](const FragEntry& x) { return x.used && now < x.until ? x.until : 0; };  // 0: free
        for (unsigned i = 0; i < WAYS; i++) {
            if (b[i].used && b[i].k == k) { e = &b[i]; break; }
            if (ends(b[i]) < ends(*e)) e = &b[i];
        }
        *e = FragEntry{k, 0, 0, 0, true, false, false, now + FRAG_STATE_MS};
        return *e;
    }

private:
    static constexpr unsigned BUCKETS = 1024, WAYS = 4;
    FragEntry* bucket(const FragKey& k) {
        uint32_t h = (k.src * 0x9E3779B1u) ^ (k.dst * 0x85EBCA6Bu) ^ ((static_cast<uint32_t>(k.id) << 8 | k.proto) * 0xC2B2AE35u) ^ k.side;
        return &e_[((h ^ (h >> 15)) & (BUCKETS - 1)) * WAYS];
    }
    std::unique_ptr<FragEntry[]> e_;
};

}  // namespace nr
