// The DHCP server of the LAN networks (RFC 2131): what worker 0 keeps for it.
// The server itself is dhcpd.cpp.
//
// A network that has a server (--lan-dhcp) has a pool: one lease for each
// address of its range, and one for each host the configuration names
// (--lan-dhcp-host), which has an address of its own, inside the range or
// not. A lease remembers its host after it ran out: the host gets the same
// address again as long as nobody else needed it.
//
// All times are clock_ms values.
#pragma once
#include <string>
#include <unordered_map>
#include <vector>

#include "config.hpp"
#include "hash.hpp"

namespace nr {

// A lease as the main lcore gets it from worker 0 (Shared::dhcpd_rows), for
// the file of leases and for the list the control socket prints.
struct DhcpdRow {
    uint8_t net = 0;        // index of the LAN network
    bool fixed = false;     // a host of the configuration
    rte_be32_t ip = 0;
    rte_ether_addr mac{};
    std::string id;         // what the server knows the host by (Dhcpd::key_of), as bytes
    std::string name;       // the host name it gave, or the one of the configuration; may be empty
    uint64_t end = 0;       // the lease has run out when this is past
};
using DhcpdRows = std::vector<DhcpdRow>;
// In the place of a lease: none.
constexpr uint32_t DHCPD_NONE = UINT32_MAX;

struct DhcpdLease {
    enum State : uint8_t {
        FREE,      // nobody's
        PROBING,   // about to be offered to `id`: the router asked by ARP whether someone uses the address (until `end`)
        OFFERED,   // offered to `id`, who has until `end` to ask for it
        BOUND,     // the lease of `id`, until `end`; after that still remembered as the address `id` had
        CONFLICT,  // someone uses the address without a lease, or a host declined it: not given until `end`
    };
    State state = FREE;
    // Not given from the range: the address of a host of the configuration
    // (whose lease is the one in DhcpdPool::fixed), or one of the router's.
    bool fixed = false;
    bool bcast = false;       // PROBING: the host wants the offer sent to everyone
    rte_ether_addr mac{};
    std::string id;
    std::string name;
    uint64_t end = 0;
    uint64_t since = 0;       // PROBING: when the question was sent
    uint32_t xid = 0;         // PROBING: of the DISCOVER the offer will answer
    uint16_t max_msg = 0;     // PROBING: the longest message that host takes
    uint32_t want = 0;        // PROBING: the lease it asked for, in seconds (0 = none named)
    bool active(uint64_t now) const { return state == BOUND && now < end; }
};

// The hash of a table whose keys the LAN hosts choose (hash.hpp).
struct DhcpdIdHash {
    size_t operator()(const std::string& s) const {
        uint64_t h = s.size();
        for (size_t i = 0; i < s.size(); i += 16) {
            uint64_t w[2] = {0, 0};
            std::memcpy(w, s.data() + i, RTE_MIN(s.size() - i, size_t{16}));
            h = keyed_hash(w[0] ^ h, w[1] + i) | static_cast<uint64_t>(keyed_hash(w[1] ^ h, w[0])) << 32;
        }
        return h;
    }
};

struct DhcpdPool {
    unsigned net = 0;                  // the LAN network served
    uint32_t first = 0, last = 0;      // the range, in host order
    std::vector<DhcpdLease> range;     // one per address of the range
    std::vector<DhcpdLease> fixed;     // one per host of the configuration (DhcpServer::hosts, same order)
    // Where the lease of a host is: an index in `range`, or FIXED plus an index in `fixed`.
    static constexpr uint32_t FIXED = 1u << 31;
    std::unordered_map<std::string, uint32_t, DhcpdIdHash> by_id;
    std::unordered_map<std::string, uint32_t, DhcpdIdHash> by_mac;
    // One outstanding decline per station. The entry expires with the quarantined address.
    std::unordered_map<std::string, uint32_t, DhcpdIdHash> declined;
    uint64_t full_until = 0;           // nothing was free: not searched again before
    uint64_t full_said = 0;            // "no address left" is not said again before
    DhcpdLease& at(uint32_t ref) { return ref & FIXED ? fixed[ref & ~FIXED] : range[ref]; }
};

struct Dhcpd {
    std::vector<DhcpdPool> pool;       // one per network that has a server
    int8_t of_net[MAX_LAN];            // LAN network -> index in `pool`, or -1
    std::vector<std::pair<uint32_t, uint32_t>> probes;  // the leases in the state PROBING: (pool, lease)
    uint64_t next = 0;                 // when the timers are looked at again
    bool dirty = false;                // a lease changed since the main lcore was last told
    uint64_t told = 0;                 // when it was last told

    // What the server knows a host by: the client identifier it sends
    // (option 61), else its hardware type and MAC address, which is also
    // what most hosts send as their identifier.
    static std::string key_of(const uint8_t* client_id, unsigned len, const rte_ether_addr& mac) {
        if (client_id && len >= 2) return std::string(reinterpret_cast<const char*>(client_id), len);
        std::string k(1, '\x01');
        k.append(reinterpret_cast<const char*>(mac.addr_bytes), RTE_ETHER_ADDR_LEN);
        return k;
    }
};

}  // namespace nr
