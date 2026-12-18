// Addresses the provider gives while the router runs: what worker 0 keeps for
// the clients of dhcp.cpp.
//
//   DHCP (RFC 2131)            the IPv4 address, subnet and gateway of an uplink
//   DHCPv6 (RFC 8415), IA_PD   a delegated prefix, cut into /64s for the LAN networks
//   router advertisements      the IPv6 gateway on the uplink
//
// All times are clock_ms values.
#pragma once
#include "config.hpp"
#include "net.hpp"
#include "rand.hpp"

namespace nr {

constexpr uint16_t DHCP_CLIENT_PORT = 68, DHCP_SERVER_PORT = 67;
constexpr uint16_t DHCP6_CLIENT_PORT = 546, DHCP6_SERVER_PORT = 547;

// What the provider gave, as it is kept from one run of the router to the
// next (lease.hpp): the lease of an uplink, and the delegated prefix. A time
// of all ones never comes.
struct Lease4 {
    rte_be32_t addr = 0, mask = 0, gw = 0, server = 0;  // addr 0 = none
    uint32_t lease_s = 0;
    uint64_t end = 0;
    rte_be32_t dns[3] = {};       // the DNS servers it named, for the DHCP server of the LAN (dhcpd.cpp)
    bool operator==(const Lease4&) const = default;
};
struct Lease6 {
    In6 prefix{};
    uint8_t plen = 0;             // 0 = none
    uint16_t server_len = 0;
    uint8_t server_id[130] = {};  // DUID of the server that delegated
    uint64_t pref_end = 0, valid_end = 0;
    bool operator==(const Lease6&) const = default;
};
struct Leases {
    Lease4 v4[MAX_WAN];
    Lease6 v6;
    bool operator==(const Leases&) const = default;
};

// The DHCPv6 client identifier of an uplink: the one given in its options,
// else the DUID of the MAC address of its port. Returns its length; `out`
// has room for 130 bytes.
unsigned dhcp6_duid(const Uplink& u, const rte_ether_addr& mac, uint8_t* out);

struct Dhcp4 {
    enum State : uint8_t {
        OFF,         // the uplink has a static address
        INIT,        // about to ask (at `next`)
        REBOOT,      // REQUEST sent for the address of the last run (`saved`)
        SELECTING,   // DISCOVER sent, waiting for an offer
        REQUESTING,  // REQUEST sent for the address offered
        PROBING,     // ARP check of pending before publishing the lease
        BOUND,
        RENEWING,    // from T1: REQUEST to the server that gave the lease
        REBINDING,   // from T2: REQUEST to anyone
    };
    State state = OFF;
    uint8_t tries = 0;            // messages sent in this state
    uint32_t xid = 0;
    uint64_t next = 0;            // when to send (again)
    uint64_t since = 0;           // when this exchange began
    rte_be32_t offer = 0;         // the address being asked for
    rte_be32_t server = 0;        // who offered it, then who gave the lease
    // The lease in use: these are also in the configuration of the uplink.
    // An address is kept until `end` while a new exchange runs (link back up).
    rte_be32_t addr = 0, mask = 0, gw = 0;
    uint32_t lease_s = 0;
    uint64_t t1 = 0, t2 = 0, end = 0;
    // The DNS servers the lease named. The router asks them nothing itself:
    // they are what the DHCP server of a LAN network tells its hosts (dns=uplink).
    rte_be32_t dns[3] = {};
    uint8_t link = 0;             // Shared::link_state as last seen
    // The lease of the last run, read from the lease file, until the server
    // has confirmed or refused it, or nobody answered and it is taken into
    // use as it is (addr 0 = none, or dealt with).
    Lease4 pending;
    uint64_t pending_t1 = 0, pending_t2 = 0;
    Lease4 saved;
};

struct Dhcp6 {
    enum State : uint8_t {
        OFF,
        WAIT4,       // the IPv4 address of the uplink comes first (when it comes by DHCP)
        INIT,
        REBOOT,      // REBIND sent for the prefix of the last run (`saved`)
        SOLICIT,
        REQUEST,
        BOUND,
        RENEW,       // from T1: to the server that delegated
        REBIND,      // from T2: to anyone
    };
    State state = OFF;
    uint8_t tries = 0;
    uint32_t xid = 0;             // 24 bits
    uint64_t next = 0;
    uint64_t since = 0;
    uint32_t rt_ms = 0;           // the wait before the next retransmission
    uint8_t server_id[130];       // DUID of the server chosen
    uint16_t server_len = 0;
    // The prefix in use; plen 0 = none. It is kept until valid_end while a
    // new exchange runs.
    In6 prefix{};
    uint8_t plen = 0;
    uint32_t pref_s = 0, valid_s = 0;
    uint64_t t1 = 0, t2 = 0, pref_end = 0, valid_end = 0;
    // What the ADVERTISE chosen offered, asked for in the REQUEST.
    In6 want{};
    uint8_t want_len = 0;
    uint8_t link = 0;
    Lease6 saved;                 // the prefix of the last run, as Dhcp4::saved
};

struct Dyn {
    Dhcp4 v4[MAX_WAN];
    Dhcp6 v6;
    // Router solicitations, while the IPv6 gateway is to be learnt and is not known.
    uint64_t rs_next = 0;
    unsigned rs_sent = 0;
    rte_ether_addr gateway_mac{};
    uint64_t gw6_until = 0;       // the gateway learnt is good until then: the lifetime its advertisement gave
    uint64_t dad_end = 0, dad_valid = 0;
    uint8_t dad_plen = 0;
    uint64_t ip6_until = 0;       // the address made from the advertised prefix (Uplink::ip6_auto) is valid until then; 0 = none
    uint64_t next = 0;            // when the timers are looked at again
    uint32_t rng = 0;             // for the waits (Worker::rnd), which nobody needs to be unable to guess
    // For the transaction identifiers. An answer is believed for its
    // identifier, and whoever is not on the uplink never sees one: it must
    // not be a number that the MAC address and the time of day give away.
    Rng ids;
};

}  // namespace nr
