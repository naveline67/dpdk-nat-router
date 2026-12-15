// The index of a worker's own tables (mappings, sessions, IPv6 flows): from
// the keyed hash of a key (hash.hpp) to the 32-bit value that names its entry.
//
// The keys are not kept here. The entries themselves hold them (a session
// has its addresses and ports), and whoever asks compares there: the packet
// path does that anyway, since everything the look-ahead finds is a guess.
// So a lookup reads one line of 64 bytes here, eight places of a 16-bit tag
// and a value, and then the entry; a general hash table that keeps the keys
// reads a line of its buckets, a line of its keys, and then the entry.
//
// A key has two possible lines: the one its hash names, and a second one
// that takes it when the first is full ("over" counts the keys of a line
// that went to their second one, so the second is read only then). The
// table has room for four times its entries, so that is rare, and a key
// that finds both lines full is refused like a key in a full table.
#pragma once
#include <emmintrin.h>

#include <cstdint>
#include <stdexcept>

#include <rte_common.h>
#include <rte_malloc.h>
#include <rte_prefetch.h>

namespace nr {

class TagTable {
public:
    TagTable() = default;
    ~TagTable() { rte_free(b_); }
    TagTable(const TagTable&) = delete;
    TagTable& operator=(const TagTable&) = delete;

    void init(uint32_t entries, int socket) {
        const uint32_t nb = rte_align32pow2(RTE_MAX(entries, 16u)) / 2;
        b_ = static_cast<Bucket*>(rte_zmalloc_socket("nr_tags", sizeof(Bucket) * static_cast<size_t>(nb), 64, socket));
        if (!b_) throw std::runtime_error("no memory for a table");
        mask_ = nb - 1;
    }
    explicit operator bool() const { return b_ != nullptr; }

    void prefetch(uint32_t h) const { rte_prefetch0(&b_[h & mask_]); }

    // A value that may be the one of the key with hash h: the first whose
    // tag fits. False when there is none. The caller checks it.
    [[gnu::always_inline]] bool guess(uint32_t h, uint32_t& val) const {
        const uint16_t t = tag_of(h);
        const Bucket& b = b_[h & mask_];
        if (const unsigned m = match(b, t); likely(m)) {
            val = b.val[static_cast<unsigned>(__builtin_ctz(m)) >> 1];
            return true;
        }
        if (likely(!b.over)) return false;
        const Bucket& a = b_[alt(h, t)];
        if (const unsigned m = match(a, t)) {
            val = a.val[static_cast<unsigned>(__builtin_ctz(m)) >> 1];
            return true;
        }
        return false;
    }
    // The value of the key with hash h: the one, among those whose tag fits, of which eq says so.
    template <class Eq> bool find(uint32_t h, uint32_t& val, Eq&& eq) const {
        const uint16_t t = tag_of(h);
        const Bucket* b = &b_[h & mask_];
        for (int line = 0; line < 2; line++) {
            for (unsigned m = match(*b, t); m; m &= m - 1, m &= m - 1) {
                const uint32_t v = b->val[static_cast<unsigned>(__builtin_ctz(m)) >> 1];
                if (eq(v)) { val = v; return true; }
            }
            if (line || !b_[h & mask_].over) break;
            b = &b_[alt(h, t)];
        }
        return false;
    }
    bool add(uint32_t h, uint32_t val) {
        const uint16_t t = tag_of(h);
        Bucket& b = b_[h & mask_];
        if (put(b, t, val)) return true;
        if (!put(b_[alt(h, t)], t, val)) return false;
        b.over++;
        return true;
    }
    void del(uint32_t h, uint32_t val) {
        const uint16_t t = tag_of(h);
        Bucket& b = b_[h & mask_];
        if (take(b, t, val)) return;
        if (b.over && take(b_[alt(h, t)], t, val)) b.over--;
    }

private:
    struct alignas(64) Bucket {
        uint16_t tag[8];  // 0 = free
        uint32_t val[8];
        uint32_t over;    // keys of this line that are in their second line
    };
    static_assert(sizeof(Bucket) == 64);
    static uint16_t tag_of(uint32_t h) {
        const uint16_t t = static_cast<uint16_t>(h >> 16);
        return static_cast<uint16_t>(t + !t);
    }
    uint32_t alt(uint32_t h, uint16_t t) const { return ((h & mask_) ^ ((t * 0x5bd1e995u) | 1u)) & mask_; }
    // Two bits per place whose tag is t.
    static unsigned match(const Bucket& b, uint16_t t) {
        const __m128i tags = _mm_load_si128(reinterpret_cast<const __m128i*>(b.tag));
        return static_cast<unsigned>(_mm_movemask_epi8(_mm_cmpeq_epi16(tags, _mm_set1_epi16(static_cast<short>(t)))));
    }
    static bool put(Bucket& b, uint16_t t, uint32_t val) {
        for (unsigned i = 0; i < 8; i++)
            if (!b.tag[i]) { b.tag[i] = t; b.val[i] = val; return true; }
        return false;
    }
    static bool take(Bucket& b, uint16_t t, uint32_t val) {
        for (unsigned i = 0; i < 8; i++)
            if (b.tag[i] == t && b.val[i] == val) { b.tag[i] = 0; return true; }
        return false;
    }
    Bucket* b_ = nullptr;
    uint32_t mask_ = 0;
};

}  // namespace nr
