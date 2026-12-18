// Packet-level helpers: byte access, incremental checksums, shared enums.
#pragma once
#include <cstdint>
#include <cstring>
#include <emmintrin.h>

#include <rte_byteorder.h>
#include <rte_cksum.h>
#include <rte_cycles.h>
#include <rte_ether.h>
#include <rte_mbuf.h>

namespace nr {

enum Side : uint8_t { LAN = 0, WAN = 1 };
enum Proto : uint8_t { P_TCP = 0, P_UDP = 1, P_ICMP = 2, P_COUNT = 3 };
// Two more that only the IPv6 firewall follows (worker6.cpp), and that no
// table of NAT is ever indexed with: ESP, and any other protocol, which a
// flow then names by its number (Flow6Key::zero[0]). Neither has ports.
constexpr Proto P_ESP = static_cast<Proto>(4), P_OTHER = static_cast<Proto>(5);
// How many uplinks (WAN networks) the router can have.
constexpr unsigned MAX_WAN = 4;
// How many ports it can use, LAN and WAN together.
constexpr unsigned MAX_PORTS = 8;
// In the place of the index of a LAN network: none, or not known.
constexpr uint8_t NO_NET = 0xff;

// Offsets inside the headers we touch (all headers are read through memcpy,
// so alignment and packed-struct rules never matter).
enum : unsigned {
    IPH_TOTLEN = 2, IPH_FRAG = 6, IPH_TTL = 8, IPH_PROTO = 9, IPH_CSUM = 10, IPH_SRC = 12, IPH_DST = 16,
    TCP_SEQ = 4, TCP_ACKNO = 8, TCP_FLAGS = 13, TCP_CSUM = 16, UDP_CSUM = 6,
    ICMP_TYPE = 0, ICMP_CSUM = 2, ICMP_ID = 4,  // the same three offsets hold for ICMPv6
    V6_PLEN = 4, V6_NH = 6, V6_HLIM = 7, V6_SRC = 8, V6_DST = 24, V6_HDR = 40,
};
// IPv6 extension headers the router reads past (worker6.cpp, ext6_in). The
// system headers have names for them; these are here for is_ext6.
enum : uint8_t { X6_HOP = 0, X6_ROUTING = 43, X6_FRAGMENT = 44, X6_ESP = 50, X6_DSTOPTS = 60 };
// Is it one of the four the router walks through to find what a packet carries?
static inline bool is_ext6(uint8_t nh) {
    return nh <= X6_DSTOPTS && ((1ull << X6_HOP | 1ull << X6_ROUTING | 1ull << X6_FRAGMENT | 1ull << X6_DSTOPTS) >> nh & 1);
}
// ICMPv6 message types (named I6_* because the system headers own ICMP6_* and ND_*).
enum : uint8_t {
    I6_UNREACH = 1, I6_TOO_BIG = 2, I6_TIME_EXCEEDED = 3, I6_PARAM = 4,
    I6_ECHO_REQ = 128, I6_ECHO_REP = 129, I6_RS = 133, I6_RA = 134, I6_NS = 135, I6_NA = 136,
};
enum : uint8_t { TCP_FIN = 0x01, TCP_SYN = 0x02, TCP_RST = 0x04, TCP_ACK = 0x10 };

template <class T> static inline T ld(const void* p) { T v; std::memcpy(&v, p, sizeof v); return v; }
template <class T> static inline void put(void* p, T v) { std::memcpy(p, &v, sizeof v); }
static inline uint16_t ld16(const void* p) { return ld<uint16_t>(p); }
static inline uint32_t ld32(const void* p) { return ld<uint32_t>(p); }

struct In6 {
    uint8_t b[16];
    // Compare all 16 bytes at once, including for unaligned addresses.
    bool operator==(const In6& other) const {
        const auto a = _mm_loadu_si128(reinterpret_cast<const __m128i*>(b));
        const auto c = _mm_loadu_si128(reinterpret_cast<const __m128i*>(other.b));
        return _mm_movemask_epi8(_mm_cmpeq_epi8(a, c)) == 0xffff;
    }
    bool zero() const { return *this == In6{}; }
    bool multicast() const { return b[0] == 0xff; }
    bool link_local() const { return b[0] == 0xfe && (b[1] & 0xc0) == 0x80; }
};
static inline In6 ld6(const void* p) { return ld<In6>(p); }
// True when the first len bits of a and b are equal.
static inline bool in6_match(const In6& a, const In6& b, unsigned len) {
    // Two 64-bit words and a mask, not memcmp: with a length the compiler
    // does not know that is a call into the C library for every prefix a
    // packet is compared with.
    uint64_t a0, a1, b0, b1;
    std::memcpy(&a0, a.b, 8); std::memcpy(&a1, a.b + 8, 8);
    std::memcpy(&b0, b.b, 8); std::memcpy(&b1, b.b + 8, 8);
    if (len >= 64) {
        if (a0 != b0) return false;
        if (len == 64) return true;
        return len >= 128 ? a1 == b1 : ((a1 ^ b1) & rte_cpu_to_be_64(~0ull << (128 - len))) == 0;
    }
    return len == 0 || ((a0 ^ b0) & rte_cpu_to_be_64(~0ull << (64 - len))) == 0;
}
// The link-local address an interface forms from its MAC (modified EUI-64).
static inline In6 link_local_of(const rte_ether_addr& mac) {
    const uint8_t* m = mac.addr_bytes;
    return In6{{0xfe, 0x80, 0, 0, 0, 0, 0, 0, static_cast<uint8_t>(m[0] ^ 2), m[1], m[2], 0xff, 0xfe, m[3], m[4], m[5]}};
}

// RFC 1624 incremental update: HC' = ~(~HC + ~m + m'). Works directly on
// network-order values because the one's complement sum is byte-order neutral.
static inline void csum_replace16(void* csum, uint16_t o, uint16_t n) {
    uint32_t s = static_cast<uint16_t>(~ld16(csum));
    s += static_cast<uint16_t>(~o);
    s += n;
    s = (s & 0xffff) + (s >> 16);
    s = (s & 0xffff) + (s >> 16);
    put<uint16_t>(csum, static_cast<uint16_t>(~s));
}
static inline void csum_replace32(void* csum, uint32_t o, uint32_t n) {
    csum_replace16(csum, o & 0xffff, n & 0xffff);
    csum_replace16(csum, o >> 16, n >> 16);
}

// The same for several fields at once: the changes are added up first
// (csum_delta16, csum_delta32) and folded into the checksum in one step.
// The result is the one the steps one after the other give: the sum is the
// same, and so is its 16-bit form (0 only when every term is 0).
static inline uint32_t csum_delta16(uint16_t o, uint16_t n) { return static_cast<uint32_t>(static_cast<uint16_t>(~o)) + n; }
static inline uint32_t csum_delta32(uint32_t o, uint32_t n) {
    return static_cast<uint32_t>(static_cast<uint16_t>(~o)) + static_cast<uint16_t>(~(o >> 16)) + (n & 0xffff) + (n >> 16);
}
static inline void csum_apply(void* csum, uint32_t delta) {  // delta: at most a few of the above (no overflow)
    uint32_t s = static_cast<uint16_t>(~ld16(csum)) + delta;
    s = (s & 0xffff) + (s >> 16);
    s = (s & 0xffff) + (s >> 16);
    put<uint16_t>(csum, static_cast<uint16_t>(~s));
}

// Checksum of an IPv6 upper-layer message (ICMPv6, TCP, UDP) of len bytes,
// pseudo-header included. Computed over a message whose checksum field is
// zero it gives the value to store; over a received message it gives 0 when
// the checksum is right.
static inline uint16_t csum6(const uint8_t* ip6, uint8_t next_header, const uint8_t* l4, unsigned len) {
    const uint8_t ph[8] = {0, 0, static_cast<uint8_t>(len >> 8), static_cast<uint8_t>(len), 0, 0, 0, next_header};
    uint32_t s = rte_raw_cksum(ip6 + V6_SRC, 32);
    s += rte_raw_cksum(ph, 8);
    s += rte_raw_cksum(l4, len);
    s = (s & 0xffff) + (s >> 16);
    s = (s & 0xffff) + (s >> 16);
    return static_cast<uint16_t>(~s);
}

// True when the checksum of an IPv4 header is right. The usual header, 20
// bytes, is summed as five 32-bit words.
static inline bool ip_hdr_csum_ok(const uint8_t* ip) {
    unsigned ihl = (ip[0] & 0xf) * 4u;
    if (ihl != 20) return rte_raw_cksum(ip, ihl) == 0xffff;
    uint64_t s = static_cast<uint64_t>(ld32(ip)) + ld32(ip + 4) + ld32(ip + 8) + ld32(ip + 12) + ld32(ip + 16);
    s = (s & 0xffffffff) + (s >> 32);
    s = (s & 0xffff) + (s >> 16);
    s = (s & 0xffff) + (s >> 16);
    s = (s & 0xffff) + (s >> 16);
    return s == 0xffff;
}

static inline void ip_dec_ttl(uint8_t* ip) {
    uint16_t o = ld16(ip + IPH_TTL);
    ip[IPH_TTL]--;
    csum_replace16(ip + IPH_CSUM, o, ld16(ip + IPH_TTL));
}

// TSC ticks to nanoseconds with one multiplication and one shift (as the
// Linux kernel converts them) instead of a 128-bit division: every loop of a
// worker and of the shaper reads the clock. The factor is rounded down, so
// the result runs slow by less than one part in 10^9 (0.1 ms per day), which
// no timer here can see.
static inline uint64_t tsc_to_ns(uint64_t tsc) {
    static const uint64_t mult =
        static_cast<uint64_t>((static_cast<unsigned __int128>(1000000000ull) << 32) / rte_get_tsc_hz());
    return static_cast<uint64_t>(static_cast<unsigned __int128>(tsc) * mult >> 32);
}
static inline uint64_t clock_ns() { return tsc_to_ns(rte_get_tsc_cycles()); }
static inline uint64_t clock_ms() { return clock_ns() / 1000000; }

}  // namespace nr
