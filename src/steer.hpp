// Which worker owns a packet, arranged so that the NIC's own RSS delivers
// every TCP and UDP packet straight to its owner.
//
// A NIC picks the RX queue from the low bits of a Toeplitz hash over
// (src ip, dst ip, src port, dst port). The hash is linear: each input bit
// XORs a 32-bit window of the key into the result. With a key that is zero
// wherever a window of an unwanted field overlaps those low bits, the queue
// depends only on the wanted fields, although the NIC still hashes all four:
//
//   LAN port key: queue = f(src ip, src port)   one worker per inside endpoint
//   WAN port key: queue = f(dst ip, dst port)   one worker per public endpoint
//
// Only the RSS key and the redirection table are programmed, both of which
// are per port. Nothing card-wide (hash input set, hash function) is touched,
// so this works with LAN and WAN on two ports of the same card.
//
// There is one key per side, whatever the number of ports: every LAN port
// gets the LAN key and every WAN port the WAN key. An inside endpoint is then
// owned by the same worker whichever LAN port its network is on, and each
// uplink has its own public address, so its own table of who owns which
// public port. The ports of one side must have redirection tables of one
// size (those of one card always do).
//
// IPv6 is forwarded without translation, so its state (the firewall session)
// belongs to a flow, not to an endpoint, and the two directions of a flow must
// reach the same worker. The two keys cannot be made equal: their first 127
// bits are fixed by the IPv4 rules above, and on an IPv6 packet those same
// bits pick up parts of the source address. The remaining key bits are
// therefore solved for the property that is needed: for every IPv6 packet,
// the low hash bits under the LAN key equal the low hash bits under the WAN
// key of the same packet with source and destination exchanged.
//
// The same arithmetic runs here in software. It builds each worker's pool of
// public ports (a port belongs to the worker the NIC will deliver its replies
// to) and lets a worker recognise the few packets the NIC cannot place: ICMP,
// hairpinned packets, and everything on devices without RSS.
#pragma once
#include <vector>

#include "net.hpp"

namespace nr {

static inline uint32_t toeplitz(const uint8_t* key, unsigned key_len, const uint8_t* data, unsigned len) {
    uint32_t h = 0;
    uint32_t v = static_cast<uint32_t>(key[0]) << 24 | key[1] << 16 | key[2] << 8 | key[3];
    for (unsigned i = 0; i < len; i++)
        for (int b = 7; b >= 0; b--) {
            if (data[i] & (1u << b)) h ^= v;
            v <<= 1;
            if (i + 4 < key_len && (key[i + 4] & (1u << b))) v |= 1;
        }
    return h;
}

struct Steering {
    static constexpr unsigned KEY_LEN = 64;  // i40e uses 52 bytes, most others 40
    unsigned n = 1;
    unsigned bits[2] = {9, 9};               // log2(redirection table size), per side
    uint8_t key[2][KEY_LEN];                 // RSS key to program on each port
    std::vector<uint16_t> reta[2];           // hash low bits -> RX queue (= worker)
    // Per uplink: public port (host order) -> the worker the WAN port
    // delivers it to, for the public address of that uplink. All ports are
    // listed, not only those of the NAT pool: a forward or the DMZ host may
    // use any of them.
    uint8_t pub[MAX_WAN][65536];
    // IPv6: true when both ports have the same table size, so that the keys
    // could be made to agree on every flow (see extend_v6).
    bool v6_sym = false;
    // Per port (index in Config::ports): whether its NIC is expected to
    // deliver IPv6 TCP and UDP to owner6(). Set by whoever programs the
    // ports; without it IPv6 still works, through the hand-off rings.
    bool v6_nic[MAX_PORTS] = {};
    // Per port: whether it steers at all (it has RSS and took the key): the
    // queue a packet arrives on then means something even when the NIC
    // attached no hash to it.
    bool nic[MAX_PORTS] = {};

    // lan_bits / wan_bits: log2 of the redirection table size of the ports of
    // each side. nat_ip: the public address of each of the nwan uplinks.
    void init(unsigned workers, unsigned lan_bits, unsigned wan_bits, const rte_be32_t* nat_ip, unsigned nwan) {
        n = workers;
        bits[LAN] = lan_bits;
        bits[WAN] = wan_bits;
        for (int s = 0; s < 2; s++) make_key(static_cast<Side>(s));
        extend_v6();
        for (int s = 0; s < 2; s++) {
            reta[s].resize(1u << bits[s]);
            // Contiguous blocks, so the worker is chosen by the high bits of
            // the index: that is where the low-order bits of the address and
            // port (the ones that differ between hosts and flows) end up.
            for (unsigned i = 0; i < reta[s].size(); i++)
                reta[s][i] = static_cast<uint16_t>((static_cast<uint64_t>(i) * n) >> bits[s]);
        }
        uint8_t t[12];
        for (unsigned off = 0; off < 6; off++)        // LAN: src ip = bytes 0..3, src port = bytes 8..9
            for (unsigned v = 0; v < 256; v++) {
                std::memset(t, 0, sizeof t);
                t[off < 4 ? off : off + 4] = static_cast<uint8_t>(v);
                lan_tab_[off][v] = static_cast<uint16_t>(toeplitz(key[LAN], KEY_LEN, t, 12) & mask(LAN));
            }
        uint8_t t6[36];
        for (unsigned off = 0; off < 36; off++)       // IPv6 as seen on the LAN: inside, remote, ports
            for (unsigned v = 0; v < 256; v++) {
                std::memset(t6, 0, sizeof t6);
                t6[off] = static_cast<uint8_t>(v);
                v6_tab_[off][v] = static_cast<uint16_t>(toeplitz(key[LAN], KEY_LEN, t6, 36) & mask(LAN));
            }
        for (unsigned u = 0; u < nwan && u < MAX_WAN; u++) calc_pub(nat_ip[u], pub[u]);
    }
    // Fills out[65536] with the owner of each public port of one public
    // address (see pub). The hash is linear, so it is put together from the
    // part of the address and the parts of the two bytes of the port: an
    // uplink whose address changes while the router runs (dhcp.cpp) gets its
    // table in microseconds.
    void calc_pub(rte_be32_t nat_ip, uint8_t* out) const {
        uint8_t t[12] = {};
        std::memcpy(t + 4, &nat_ip, 4);               // WAN: dst ip = bytes 4..7, dst port = bytes 10..11
        const uint32_t base = toeplitz(key[WAN], KEY_LEN, t, 12);
        uint32_t part[2][256];
        for (unsigned b = 0; b < 2; b++)
            for (unsigned v = 0; v < 256; v++) {
                std::memset(t, 0, sizeof t);
                t[10 + b] = static_cast<uint8_t>(v);
                part[b][v] = toeplitz(key[WAN], KEY_LEN, t, 12);
            }
        for (unsigned p = 0; p < 65536; p++)
            out[p] = static_cast<uint8_t>(reta[WAN][(base ^ part[0][p >> 8] ^ part[1][p & 0xff]) & mask(WAN)]);
    }
    void init(unsigned workers, unsigned lan_bits, unsigned wan_bits, rte_be32_t nat_ip) {
        init(workers, lan_bits, wan_bits, &nat_ip, 1);
    }
    uint32_t mask(Side s) const { return (1u << bits[s]) - 1; }
    // Queue the NIC of that side selects for a packet whose RSS hash is h.
    unsigned queue_of(Side s, uint32_t h) const { return reta[s][h & mask(s)]; }
    // Owner of an inside endpoint. Port 0 gives what the NIC does for packets
    // without ports (ICMP), where it hashes the addresses only.
    unsigned inside(rte_be32_t ip, rte_be16_t port) const {
        auto* a = reinterpret_cast<const uint8_t*>(&ip);
        auto* p = reinterpret_cast<const uint8_t*>(&port);
        return reta[LAN][lan_tab_[0][a[0]] ^ lan_tab_[1][a[1]] ^ lan_tab_[2][a[2]] ^ lan_tab_[3][a[3]] ^
                         lan_tab_[4][p[0]] ^ lan_tab_[5][p[1]]];
    }
    // Owner of an IPv6 flow: the queue the LAN port selects for the packets
    // the inside host sends and, when v6_sym, also the queue the WAN port
    // selects for the answers. Ports 0 give what the NIC does for packets
    // without ports (ICMPv6), where it hashes the addresses only.
    unsigned owner6(const In6& inside, const In6& remote, rte_be16_t inside_port, rte_be16_t remote_port) const {
        unsigned x = 0;
        for (unsigned i = 0; i < 16; i++) x ^= v6_tab_[i][inside.b[i]] ^ v6_tab_[16 + i][remote.b[i]];
        auto* ip = reinterpret_cast<const uint8_t*>(&inside_port);
        auto* rp = reinterpret_cast<const uint8_t*>(&remote_port);
        x ^= v6_tab_[32][ip[0]] ^ v6_tab_[33][ip[1]] ^ v6_tab_[34][rp[0]] ^ v6_tab_[35][rp[1]];
        return reta[LAN][x];
    }

private:
    // Input bit i (0 = first bit of src ip) puts key bits [i, i+31] into the
    // hash, key bit k landing at hash bit i+31-k. So key bit k reaches the low
    // `bits` bits for the input bits k-31 .. k-32+bits. It may be non-zero only
    // if all of those belong to the fields this side steers on.
    void make_key(Side s) {
        std::memset(key[s], 0, KEY_LEN);
        auto wanted = [s](int i) {
            return s == LAN ? (i < 32 || (i >= 64 && i < 80)) : ((i >= 32 && i < 64) || i >= 80);
        };
        const int nbits = static_cast<int>(KEY_LEN * 8);
        std::vector<bool> ok(nbits + 1, false);
        for (int k = 0; k < nbits; k++) {
            int lo = RTE_MAX(k - 31, 0), hi = RTE_MIN(k - 32 + static_cast<int>(bits[s]), 95);
            bool usable = lo <= hi;
            for (int i = lo; usable && i <= hi; i++) usable = wanted(i);
            ok[k] = usable;
        }
        // Both ends of every usable run are set: they are what carries the
        // first and the last bit of a field into the index. The bits in
        // between are pseudo-random.
        uint32_t rng = s == LAN ? 0x9E3779B9u : 0x85EBCA6Bu;
        for (int k = 0; k < nbits; k++) {
            rng ^= rng << 13; rng ^= rng >> 17; rng ^= rng << 5;
            bool edge = k == 0 || !ok[k - 1] || !ok[k + 1];
            if (ok[k] && (edge || (rng & 1))) key[s][k / 8] |= static_cast<uint8_t>(0x80 >> (k % 8));
        }
    }
    // Fills the key bits from 127 on, which no IPv4 packet can bring into the
    // low hash bits. An IPv6 tuple is 288 bits: source address, destination
    // address, source port, destination port. Input bit i contributes key bit
    // i+31-h to hash bit h, so "LAN queue of a packet == WAN queue of the
    // mirrored packet" means: LAN key bit i+31-h equals WAN key bit
    // mirror(i)+31-h, for every input bit i and every low hash bit h. These
    // equalities tie key bits into groups; a group that reaches into the
    // first 127 bits takes the value IPv4 fixed there, every other group gets
    // a pseudo-random value, so all address and port bits take part.
    void extend_v6() {
        const int NB = 320;  // bit 318 is the last one a 36-byte tuple can bring into the low bits
        auto bit = [this](int s, int k) { return (key[s][k / 8] >> (7 - k % 8)) & 1; };
        auto set = [this](int s, int k) { key[s][k / 8] |= static_cast<uint8_t>(0x80 >> (k % 8)); };
        uint32_t rng = 0xC2B2AE35u;
        auto coin = [&rng] { rng ^= rng << 13; rng ^= rng >> 17; rng ^= rng << 5; return static_cast<int>(rng >> 16 & 1); };
        v6_sym = bits[LAN] == bits[WAN];
        if (!v6_sym) {
            // No common index width: only the LAN port can follow owner6().
            for (int k = 127; k < NB; k++) if (coin()) set(LAN, k);
            return;
        }
        std::vector<int> group(2 * NB);
        for (int i = 0; i < 2 * NB; i++) group[i] = i;
        auto find = [&group](int x) { while (group[x] != x) x = group[x] = group[group[x]]; return x; };
        auto mirror = [](int i) { return i < 128 ? i + 128 : i < 256 ? i - 128 : i < 272 ? i + 16 : i - 16; };
        for (int i = 0; i < 288; i++)
            for (int h = 0; h < static_cast<int>(bits[LAN]); h++)
                group[find(i + 31 - h)] = find(NB + mirror(i) + 31 - h);
        std::vector<int8_t> value(2 * NB, -1);
        for (int s = 0; s < 2 && v6_sym; s++)
            for (int k = 0; k < 127; k++) {
                int g = find(s * NB + k);
                if (value[g] >= 0 && value[g] != bit(s, k)) v6_sym = false;  // cannot happen: the IPv4 parts never meet
                value[g] = static_cast<int8_t>(bit(s, k));
            }
        if (!v6_sym) return;
        for (int s = 0; s < 2; s++)
            for (int k = 127; k < NB; k++) {
                int g = find(s * NB + k);
                if (value[g] < 0) value[g] = static_cast<int8_t>(coin());
                if (value[g]) set(s, k);
            }
    }
    uint16_t lan_tab_[6][256];
    uint16_t v6_tab_[36][256];
};

}  // namespace nr
