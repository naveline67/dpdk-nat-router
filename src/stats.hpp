#pragma once
#include <mutex>

#include "net.hpp"

namespace nr {

// Only the owning lcore touches its live counters. Between rounds it
// publishes a copy for the main lcore. If the reader is busy, the owner
// skips that update. At shutdown the final totals are always published.
constexpr uint64_t STATS_INTERVAL_MS = 5;

template<class T>
class Snapshot {
public:
    void publish(const T& value, bool final = false) {
        std::unique_lock lock(mutex_, std::defer_lock);
        if (final) lock.lock();
        else if (!lock.try_lock()) return;
        value_ = value;
    }
    T read() const {
        std::lock_guard lock(mutex_);
        return value_;
    }

private:
    mutable std::mutex mutex_;
    T value_{};
};

struct WorkerStats {
    uint64_t rx = 0, tx = 0, tx_drop = 0;
    uint64_t rss_mismatch = 0;  // NIC hash put a TCP/UDP packet on another queue than computed here
    uint64_t handoff = 0, handoff_wan = 0, handoff_drop = 0;  // handoff_wan: the part received on the WAN port
    uint64_t shaped = 0, shape_drop = 0, hairpin = 0;
    uint64_t arp_rx = 0, arp_req_tx = 0;
    // neigh_wait: held until the next hop was resolved. neigh_miss: dropped for
    // want of a neighbour, at once (no room to hold it) or after WAIT_MS.
    uint64_t neigh_wait = 0, neigh_miss = 0;
    // ARP or neighbour discovery frames that named another hardware address
    // for an address that has one, and were not believed at once (neigh.hpp).
    uint64_t neigh_claim = 0;
    uint64_t not_ip = 0, bad_ip = 0, not_for_us = 0, spoof = 0, unsupported = 0;
    // IPv4 fragments (frag.hpp). frag: dropped, because the first fragment of
    // their datagram was refused or never came, or there was no room to hold
    // them; IPv6 fragments at the firewall are counted here too. frag_fwd:
    // translated and forwarded, first fragments and later ones. frag_wait:
    // held because they came before the first fragment.
    uint64_t frag = 0, frag_fwd = 0, frag_wait = 0;
    // Notes sent to the worker that handed over a first fragment, to say it
    // was accepted (not packets of the traffic).
    uint64_t frag_note = 0;
    uint64_t bad_csum = 0;      // IPv4 header checksum wrong
    uint64_t csum_sw = 0;       // IPv4 headers whose checksum was computed here, for want of a "good" from the NIC
    uint64_t wrong_vlan = 0;    // received with tags that are not those of a network of the port
    uint64_t no_mapping = 0, filtered = 0, no_port = 0, no_session = 0, ttl = 0;
    // New flows from outside refused because the sessions created from
    // outside already fill their share of the worker's table (Nat::session).
    uint64_t in_limit = 0;
    // New flows refused to a LAN host that already holds its share of the
    // worker's sessions, or of a pool of public ports (Config::host_share).
    uint64_t host_limit = 0;
    // Several uplinks. no_uplink: from a host a rule ties to one uplink only,
    // while that uplink is dead. failover: mappings moved to another uplink.
    // probe_tx: echo requests sent to watch the uplinks.
    uint64_t no_uplink = 0, failover = 0, probe_tx = 0;
    uint64_t local_echo = 0, icmp_err = 0;
    // Addresses from the provider (dhcp.cpp). no_addr: packets dropped
    // because their uplink has no address yet, or IPv6 no gateway. dhcp_tx,
    // dhcp_rx: DHCP and DHCPv6 messages sent, and received for the clients.
    uint64_t no_addr = 0, dhcp_tx = 0, dhcp_rx = 0;
    // Answers to the clients that were not believed, although they carried
    // the identifier of the exchange: from another server than the one
    // asked, for another address than the one asked for, or (DHCPv6) not
    // sent to the link-local address the client speaks from.
    uint64_t dhcp_stray = 0;
    // The DHCP server of the LAN networks (dhcpd.cpp). dhcpd_rx: requests it
    // looked at; dhcpd_tx: answers sent; dhcpd_nak: the refusals among them.
    // dhcpd_drop: not looked at (malformed, through a relay, or more than
    // the limit in a second). dhcpd_full: a host asked and no address was
    // left. dhcpd_conflict: addresses found in use by someone without a
    // lease, or declined by the host they were given to.
    uint64_t dhcpd_rx = 0, dhcpd_tx = 0, dhcpd_nak = 0, dhcpd_drop = 0, dhcpd_full = 0, dhcpd_conflict = 0;
    // Jumbo frames on the LAN (--lan-mtu): packets from the LAN that the WAN
    // link cannot take. too_big: not forwarded, and answered with an ICMP
    // error when their kind allows one. frag_out: sent as fragments.
    uint64_t too_big = 0, frag_out = 0;
    uint64_t fwd = 0, dmz = 0;         // packets translated by a port forward or for the DMZ host, both directions
    uint64_t fw_out = 0, fw_in = 0;    // dropped by a firewall rule, IPv4 and IPv6
    // Between two LAN networks (lan-routing). fw_lan: dropped by a lan rule.
    // lan_fwd: forwarded. lan_note: notes sent to the worker that sees the
    // other direction of a flow (not packets of the traffic).
    uint64_t fw_lan = 0, lan_fwd = 0, lan_note = 0;
    // Packets a rule with `log` decided that were not reported: more than fw-log-rate in a second.
    uint64_t fw_log_lost = 0;
    // Port mapping requests of LAN hosts (NAT-PMP, PCP): granted, answered
    // with a refusal, and not answered (malformed, or more than the limit).
    uint64_t portmap = 0, portmap_refused = 0, portmap_drop = 0;
    uint64_t v6_fwd = 0, nd_rx = 0, ns_tx = 0, ra_tx = 0;  // IPv6: forwarded, neighbour discovery received, solicitations and advertisements sent
    // Not a packet count: the time run() slept because no packet came (idle.hpp), in nanoseconds.
    uint64_t sleep_ns = 0;
    // Nor these: how often run() waited for an interrupt in place of that
    // sleep (the time is in sleep_ns too), and how many of those waits
    // something ended before their time: a frame, or work from another lcore.
    uint64_t waits = 0, wait_woken = 0;
};

struct WorkerSample {
    WorkerStats st;
    unsigned id = 0;
    uint32_t sessions = 0, mappings = 0, pins = 0, sessions6 = 0, lan_sessions = 0;
    uint64_t cut = 0, doubted = 0;
    uint32_t mappings_on[MAX_WAN] = {};
    size_t free_ports[MAX_WAN][P_COUNT] = {}, pool_ports[MAX_WAN][P_COUNT] = {};
};

struct ShaperSample {
    uint64_t sent_pkts = 0, sent_bytes = 0;
    unsigned backlog_pkts = 0;
    uint64_t drops_codel = 0, drops_overflow = 0;
};

}  // namespace nr
