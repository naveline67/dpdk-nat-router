// Numbers that nobody outside the router can predict, for the choices an
// outsider must not be able to guess: which public port a new mapping gets.
//
// SipHash-2-4 of a counter, under a key the kernel gives at start. One call
// costs some tens of nanoseconds and no system call, so a worker may make it
// when it creates a mapping. Each worker has its own: nothing is shared.
#pragma once
#include <sys/random.h>

#include <cstdint>
#include <stdexcept>

namespace nr {

class Rng {
public:
    Rng() {
        uint64_t k[2];
        if (getrandom(k, sizeof k, 0) != static_cast<ssize_t>(sizeof k)) throw std::runtime_error("getrandom failed");
        k0_ = k[0];
        k1_ = k[1];
    }
    Rng(uint64_t k0, uint64_t k1) : k0_(k0), k1_(k1) {}  // a given key: for the tests

    uint64_t next() { return sip(k0_, k1_, ctr_++); }
    // A number in [0, n), n >= 1.
    uint32_t below(uint32_t n) { return static_cast<uint32_t>((next() >> 32) * n >> 32); }

    // SipHash-2-4 of the eight bytes of m (as a little-endian word) under the key (k0, k1).
    static uint64_t sip(uint64_t k0, uint64_t k1, uint64_t m) {
        uint64_t v0 = k0 ^ 0x736f6d6570736575ull, v1 = k1 ^ 0x646f72616e646f6dull;
        uint64_t v2 = k0 ^ 0x6c7967656e657261ull, v3 = k1 ^ 0x7465646279746573ull;
        auto rotl = [](uint64_t x, int b) { return x << b | x >> (64 - b); };
        auto round = [&] {
            v0 += v1; v1 = rotl(v1, 13); v1 ^= v0; v0 = rotl(v0, 32);
            v2 += v3; v3 = rotl(v3, 16); v3 ^= v2;
            v0 += v3; v3 = rotl(v3, 21); v3 ^= v0;
            v2 += v1; v1 = rotl(v1, 17); v1 ^= v2; v2 = rotl(v2, 32);
        };
        const uint64_t last = 8ull << 56;  // the closing block: the length of the message
        v3 ^= m; round(); round(); v0 ^= m;
        v3 ^= last; round(); round(); v0 ^= last;
        v2 ^= 0xff;
        round(); round(); round(); round();
        return v0 ^ v1 ^ v2 ^ v3;
    }

private:
    uint64_t k0_, k1_, ctr_ = 0;
};

}  // namespace nr
