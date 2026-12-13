// The hash of every table whose keys someone else chooses: the mappings and
// sessions of NAT, the IPv6 firewall, the flows between LAN networks, the
// hosts, the fragments, the queues of the shaper.
//
// A table that hashes with a function anyone can compute (CRC32, a few
// multiplications by known constants) can be filled where its owner wants
// it empty: whoever chooses the keys makes many of them fall in one place,
// and the table then refuses a key, or drops an entry, while it is far from
// full. The functions here mix the key with 256 bits that the kernel gives
// when the program starts and that nothing ever shows: without them, nobody
// can tell which keys fall together.
//
// It is not a cryptographic function. Each step is a 64 by 64 bit
// multiplication of two words that both hold secret bits, folded to 64 bits.
// That costs two multiplications where SipHash-2-4 costs eight rounds of
// fourteen operations for a key of 12 bytes, on a path every packet takes
// twice; what it would not stand
// is someone who sees the hash values, and those never leave the router.
#pragma once
#include <sys/random.h>

#include <cstdint>
#include <cstring>
#include <stdexcept>

namespace nr {

struct HashKey {
    uint64_t k[4];
    static HashKey fresh() {
        HashKey s;
        if (getrandom(s.k, sizeof s.k, 0) != static_cast<ssize_t>(sizeof s.k)) throw std::runtime_error("getrandom failed");
        return s;
    }
};
// One for the whole program, written before main() and never again. The
// tests and the benchmark give it a value of their own first, so that a run
// is like the one before (hash_key_for_tests).
inline HashKey g_hash_key = HashKey::fresh();
inline void hash_key_for_tests() { g_hash_key = HashKey{{0x6861736820746573ull, 0x74206b6579203031ull, 0x9e3779b97f4a7c15ull, 0xc2b2ae3d27d4eb4full}}; }

namespace hash_detail {
inline uint64_t w64(const void* p) { uint64_t v; std::memcpy(&v, p, 8); return v; }
inline uint64_t w32(const void* p) { uint32_t v; std::memcpy(&v, p, 4); return v; }
// The two halves of the 128-bit product, folded.
inline uint64_t mum(uint64_t a, uint64_t b) {
    const unsigned __int128 r = static_cast<unsigned __int128>(a) * b;
    return static_cast<uint64_t>(r) ^ static_cast<uint64_t>(r >> 64);
}
inline uint32_t fold32(uint64_t h) { return static_cast<uint32_t>(h ^ h >> 32); }
}  // namespace hash_detail

// Up to 16 bytes, as two words.
inline uint32_t keyed_hash(uint64_t a, uint64_t b) {
    using namespace hash_detail;
    const HashKey& s = g_hash_key;
    return fold32(mum(mum(a ^ s.k[0], b ^ s.k[1]) ^ s.k[2], s.k[3] | 1));
}
// 40 bytes (the key of an IPv6 flow).
inline uint32_t keyed_hash40(const void* key) {
    using namespace hash_detail;
    const HashKey& s = g_hash_key;
    const auto* p = static_cast<const uint8_t*>(key);
    const uint64_t x = mum(w64(p) ^ s.k[0], w64(p + 8) ^ s.k[1]);
    const uint64_t y = mum(w64(p + 16) ^ s.k[2], w64(p + 24) ^ s.k[3]);
    return fold32(mum(x ^ w64(p + 32) ^ s.k[1], y ^ s.k[0]));
}

// In the form rte_hash calls them, one per length of key.
inline uint32_t keyed_hash_4(const void* key, uint32_t, uint32_t) { return keyed_hash(hash_detail::w32(key), 4); }
inline uint32_t keyed_hash_8(const void* key, uint32_t, uint32_t) { return keyed_hash(hash_detail::w64(key), 8); }
inline uint32_t keyed_hash_12(const void* key, uint32_t, uint32_t) {
    return keyed_hash(hash_detail::w64(key), hash_detail::w32(static_cast<const uint8_t*>(key) + 8));
}
inline uint32_t keyed_hash_40(const void* key, uint32_t, uint32_t) { return keyed_hash40(key); }

}  // namespace nr
