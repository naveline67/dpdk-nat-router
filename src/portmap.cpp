// Port mappings a LAN host asks for itself: NAT-PMP (RFC 6886) and PCP
// (RFC 6887), both on UDP port 5351 of the router's address on the host's
// network. A torrent client, for one, asks this way for a public port on
// which anyone may reach it.
//
// What the host gets is a pinned mapping (Nat::pin): the ordinary mapping of
// its endpoint, kept for the time asked even without sessions, on which
// nat_in accepts new flows from outside. It lives on the worker that owns the
// inside endpoint and its public port comes from that worker's pool, so the
// NIC delivers both directions of its traffic to that one worker, exactly as
// for a mapping made by an outgoing packet. This is why the router chooses
// the public port and takes the port the host suggests only when that worker
// owns it (one time in `workers`); both protocols leave the choice to the
// router.
//
// The request itself is an exception packet: the NIC puts it on the queue of
// the endpoint it was sent from, not of the endpoint it is about. The worker
// that receives it hands it to the owner over the hand-off ring, as an ICMP
// reply is, and the owner pins the mapping and answers. A request to drop
// every mapping of a host is about all workers: the receiver sends each of
// the others a copy and answers.
#include "worker.hpp"

#include <rte_ip.h>

namespace nr {

namespace {
constexpr unsigned ETH = sizeof(rte_ether_hdr);
constexpr uint16_t ANNOUNCE_PORT = 5350;
constexpr rte_be32_t ALL_HOSTS = RTE_BE32(RTE_IPV4(224, 0, 0, 1));
constexpr rte_ether_addr ALL_HOSTS_MAC{{0x01, 0x00, 0x5e, 0x00, 0x00, 0x01}};
// The shortest and the longest time a mapping is pinned for, whatever is asked.
constexpr uint32_t LIFE_MIN_S = 120, LIFE_MAX_S = 86400;
// An inside port below this one is not opened on request.
constexpr uint16_t LOW_PORT = 1024;
constexpr unsigned PCP_HDR = 24, PCP_MAP = 60, PCP_MAX = 1100;

// Result codes of the two protocols.
constexpr uint8_t PMP_REFUSED = 2, PMP_NETWORK_FAILURE = 3, PMP_RESOURCES = 4, PMP_OPCODE = 5;
constexpr uint8_t PCP_UNSUPP_VERSION = 1, PCP_NOT_AUTHORIZED = 2, PCP_MALFORMED_REQUEST = 3, PCP_UNSUPP_OPCODE = 4,
                  PCP_UNSUPP_OPTION = 5, PCP_MALFORMED_OPTION = 6, PCP_NO_RESOURCES = 8, PCP_UNSUPP_PROTOCOL = 9,
                  PCP_USER_EX_QUOTA = 10, PCP_ADDRESS_MISMATCH = 12;

uint16_t be16(const uint8_t* p) { return rte_be_to_cpu_16(ld16(p)); }
uint32_t be32(const uint8_t* p) { return rte_be_to_cpu_32(ld32(p)); }
void put16(uint8_t* p, uint16_t v) { put<uint16_t>(p, rte_cpu_to_be_16(v)); }
void put32(uint8_t* p, uint32_t v) { put<uint32_t>(p, rte_cpu_to_be_32(v)); }

// An IPv4 address as PCP writes it: ::ffff:a.b.c.d
void put_mapped(uint8_t* p, rte_be32_t a) {
    std::memset(p, 0, 10);
    p[10] = p[11] = 0xff;
    put(p + 12, a);
}

// The options behind a PCP request. The router implements none: one that the
// sender requires to be understood (code below 128) refuses the request, the
// others are ignored.
uint8_t pcp_options(const uint8_t* o, unsigned n) {
    while (n) {
        if (n < 4) return PCP_MALFORMED_OPTION;
        unsigned len = 4 + ((be16(o + 2) + 3u) & ~3u);
        if (len > n) return PCP_MALFORMED_OPTION;
        if (o[0] < 128) return PCP_UNSUPP_OPTION;
        o += len;
        n -= len;
    }
    return 0;
}

// How long the sender of a refused PCP request should wait before it asks
// again: half a minute for what may pass, half an hour for what will not.
uint32_t pcp_error_lifetime(uint8_t err) { return err == PCP_NO_RESOURCES || err == PCP_USER_EX_QUOTA ? 30 : 1800; }

// Gives a frame of one segment the length `len`, at least a smallest Ethernet
// frame, with zeros behind `len`.
bool resize(rte_mbuf* m, unsigned len) {
    const unsigned want = RTE_MAX(len, 60u), cur = rte_pktmbuf_pkt_len(m);
    if (want > cur && !rte_pktmbuf_append(m, static_cast<uint16_t>(want - cur))) return false;
    if (want < cur) rte_pktmbuf_trim(m, static_cast<uint16_t>(cur - want));
    std::memset(rte_pktmbuf_mtod_offset(m, uint8_t*, len), 0, want - len);
    return true;
}

// Writes the IPv4 and UDP headers around a payload already in place.
void seal(uint8_t* ip, rte_be32_t src, rte_be32_t dst, uint8_t ttl, rte_be16_t sport, rte_be16_t dport, unsigned len) {
    std::memset(ip, 0, 20);
    ip[0] = 0x45;
    put16(ip + IPH_TOTLEN, static_cast<uint16_t>(20 + 8 + len));
    put16(ip + IPH_FRAG, 0x4000);  // do not fragment
    ip[IPH_TTL] = ttl;
    ip[IPH_PROTO] = IPPROTO_UDP;
    put(ip + IPH_SRC, src);
    put(ip + IPH_DST, dst);
    put<uint16_t>(ip + IPH_CSUM, static_cast<uint16_t>(~rte_raw_cksum(ip, 20)));
    uint8_t* u = ip + 20;
    put(u, sport);
    put(u + 2, dport);
    put16(u + 4, static_cast<uint16_t>(8 + len));
    put<uint16_t>(u + UDP_CSUM, 0);
    put<uint16_t>(u + UDP_CSUM, rte_ipv4_udptcp_cksum(reinterpret_cast<const rte_ipv4_hdr*>(ip), u));
}
}  // namespace

// The requests a worker answers are limited to 100 per second: one that asks
// for a given port makes the worker search its pool.
bool Worker::portmap_allowed() {
    if (now_ - pm_window_ >= 1000) { pm_window_ = now_; pm_count_ = 0; }
    return pm_count_++ < 100;
}

// A UDP datagram for port 5351 of the router's address on the LAN network it
// came in on, not a fragment (ip4_in).
void Worker::portmap_in(rte_mbuf* m, const Pkt& p, bool from_nic) {
    const Config& c = sh_.cfg;
    const unsigned ulen = be16(p.l4 + 4);
    // In one buffer, behind a header without options: the answer is written in place.
    if (m->nb_segs != 1 || p.l4 - p.ip != 20 || ulen < 8 + 2 || ulen > p.l4_len) return drop(m, st.portmap_drop);
    if (ld16(p.l4 + UDP_CSUM) && rte_ipv4_udptcp_cksum_verify(reinterpret_cast<const rte_ipv4_hdr*>(p.ip), p.l4) != 0)
        return drop(m, st.portmap_drop);
    uint8_t* d = p.l4 + 8;
    const unsigned n = ulen - 8;
    const rte_be32_t host = ld32(p.ip + IPH_SRC);
    const uint8_t ver = d[0], op = d[1];
    if (op & 0x80) return drop(m, st.portmap_drop);  // an answer, not a request

    // What is asked. Version 0 is NAT-PMP, version 2 is PCP.
    const bool pcp = ver != 0;
    bool map = false;
    uint8_t err = 0;
    Proto proto = P_UDP;
    rte_be16_t iport = 0;
    uint16_t suggested = 0;
    uint32_t life = 0;
    const uint8_t* nonce = nullptr;
    if (!pcp) {
        if (op == 1 || op == 2) {
            if (n < 12) return drop(m, st.portmap_drop);
            map = true;
            proto = op == 1 ? P_UDP : P_TCP;
            iport = ld16(d + 4);
            suggested = be16(d + 6);
            life = be32(d + 8);
        } else if (op != 0) {
            err = PMP_OPCODE;
        }
    } else if (ver != 2) {
        err = PCP_UNSUPP_VERSION;
    } else if (n < PCP_HDR || n > PCP_MAX || n % 4) {
        err = PCP_MALFORMED_REQUEST;
    } else {
        uint8_t client[16];
        put_mapped(client, host);
        if (std::memcmp(d + 8, client, 16) != 0) err = PCP_ADDRESS_MISMATCH;
        else if (op == 1) {
            if (n < PCP_MAP) err = PCP_MALFORMED_REQUEST;
            else if ((err = pcp_options(d + PCP_MAP, n - PCP_MAP)) != 0) {}
            else if (d[36] != IPPROTO_TCP && d[36] != IPPROTO_UDP) err = PCP_UNSUPP_PROTOCOL;  // "all protocols" too
            else if (!ld16(d + 40)) err = PCP_MALFORMED_REQUEST;
            else {
                map = true;
                proto = d[36] == IPPROTO_UDP ? P_UDP : P_TCP;
                iport = ld16(d + 40);
                suggested = be16(d + 42);
                life = be32(d + 4);
                nonce = d + 24;
            }
        } else if (op != 0) {  // 0 is ANNOUNCE, answered with the epoch; PEER is not implemented
            err = PCP_UNSUPP_OPCODE;
        }
    }
    if (!err && !c.portmap_ok(host)) {
        err = pcp ? PCP_NOT_AUTHORIZED : PMP_REFUSED;
        map = false;
    }

    // Only the station with a confirmed ARP entry may change its mappings.
    // Transfers between workers carry the request already checked at ingress.
    if (map && from_nic) {
        rte_ether_addr owner;
        bool request;
        if (!sh_.neigh.lookup(LAN, host, owner, now_, request)) {
            if (request && portmap_allowed()) send_arp_req(LAN, m->vlan_tci, host);
            return drop(m, st.portmap_drop);
        }
        if (!rte_is_same_ether_addr(&owner, &rte_pktmbuf_mtod(m, const rte_ether_hdr*)->src_addr))
            return drop(m, st.portmap_drop);
        if (request && portmap_allowed()) send_arp_req(LAN, m->vlan_tci, host, &owner);
    }

    // NAT-PMP: no port and no time means every mapping of the host in that protocol.
    const bool all = map && !pcp && !life && !iport;
    if (all && !from_nic) {  // the copy another worker made for this one: it answers
        nat.unpin_host(proto, host);
        return rte_pktmbuf_free(m);
    }
    if (map && !all) {
        const unsigned owner = sh_.steer.inside(host, iport);
        if (owner != id) {
            if (!from_nic) return drop(m, st.portmap_drop);  // handed over once, and to the owner
            return pass(owner, m, LAN, true);
        }
    }
    if (!portmap_allowed()) return drop(m, st.portmap_drop);

    uint16_t pub = 0;
    unsigned up = 0;  // the uplink of the mapping: its public address is the one in the answer
    uint32_t granted = 0;
    // NAT-PMP returns the port and address in separate answers. A renewal
    // must use the same choice as an address query, even with failback keep.
    const int selected = pcp ? NO_UPLINK : c.pick(host, sh_.up_mask.load(std::memory_order_relaxed));
    if (!pcp && !err && op == 0 && (selected < 0 || !c.wan[selected].nat_ip)) err = PMP_NETWORK_FAILURE;
    if (map && !life) {
        if (!all) {
            // (Not OK: the mapping was asked with a nonce, and this request has another, or none.)
            if (nat.unpin(proto, host, iport, nonce) != PinResult::OK) err = pcp ? PCP_NOT_AUTHORIZED : PMP_REFUSED;
        } else {
            nat.unpin_host(proto, host);
            for (unsigned w = 0; w < sh_.nworkers; w++) {
                if (w == id) continue;
                rte_mbuf* cp = rte_pktmbuf_alloc(sh_.pool);
                auto* to = cp ? rte_pktmbuf_append(cp, rte_pktmbuf_data_len(m)) : nullptr;
                if (!to) {
                    rte_pktmbuf_free(cp);
                    st.handoff_drop++;
                    continue;
                }
                std::memcpy(to, rte_pktmbuf_mtod(m, const void*), rte_pktmbuf_data_len(m));
                cp->port = m->port;
                cp->vlan_tci = m->vlan_tci;
                pass(w, cp, LAN, false);
            }
        }
    } else if (map) {
        const uint8_t refused = pcp ? PCP_NOT_AUTHORIZED : PMP_REFUSED;
        const uint8_t no_room = pcp ? PCP_NO_RESOURCES : PMP_RESOURCES;
        granted = RTE_MIN(RTE_MAX(life, LIFE_MIN_S), LIFE_MAX_S);
        StaticNat::Kind fixed = c.snat.active() ? c.snat.out(proto, host, rte_be_to_cpu_16(iport), pub, up) : StaticNat::NONE;
        if (fixed == StaticNat::CLASH) {
            err = refused;
        } else if (fixed != StaticNat::NONE) {
            if (!c.wan[up].nat_ip || (!pcp && selected != static_cast<int>(up)))
                err = pcp ? no_room : PMP_NETWORK_FAILURE;
        } else {
            const PubRef has = nat.find_out(proto, host, iport);
            const int to = pcp ? uplink_of(host, has) : selected;
            if (rte_be_to_cpu_16(iport) < LOW_PORT) err = refused;
            else if (to < 0 || !c.wan[to].nat_ip) err = pcp ? no_room : PMP_NETWORK_FAILURE;
            else {
                up = static_cast<unsigned>(to);
                switch (nat.pin(proto, host, iport, suggested, nonce, now_ + granted * 1000ull, pub, up)) {
                    case PinResult::OK:
                        if (has && ref_up(has) != up) st.failover++;
                        break;
                    case PinResult::NONCE: err = refused; break;
                    case PinResult::QUOTA: err = pcp ? PCP_USER_EX_QUOTA : PMP_RESOURCES; break;
                    default: err = no_room;
                }
            }
        }
        if (err) pub = 0, granted = 0;
    }
    (err ? st.portmap_refused : st.portmap)++;

    // The answer, written over the request.
    const uint32_t epoch = static_cast<uint32_t>((now_ - sh_.portmap_epoch_ms) / 1000);
    unsigned rlen;
    if (pcp) {
        rlen = err ? RTE_MIN(RTE_MAX((n + 3) & ~3u, PCP_HDR), PCP_MAX) : map ? PCP_MAP : PCP_HDR;
        if (!resize(m, ETH + 20 + 8 + rlen)) return drop(m, st.portmap_drop);
        if (rlen > n) std::memset(d + n, 0, rlen - n);
        d[0] = 2;
        d[1] = op | 0x80;
        d[2] = 0;
        d[3] = err;
        put32(d + 4, err ? pcp_error_lifetime(err) : granted);
        put32(d + 8, epoch);
        std::memset(d + 12, 0, 12);
        if (map && !err && life) {  // an answer to a removal keeps what the request said there
            put16(d + 42, pub);
            put_mapped(d + 44, c.wan[up].nat_ip);
        }
    } else {
        rlen = op == 0 ? 12 : map || op == 1 || op == 2 ? 16 : 8;
        if (!resize(m, ETH + 20 + 8 + rlen)) return drop(m, st.portmap_drop);
        const rte_be16_t asked = iport;  // read before the answer is written over it
        std::memset(d, 0, rlen);
        d[1] = op | 0x80;
        d[3] = err;
        put32(d + 4, epoch);
        if (op == 0) {  // the public address: the one of the uplink the host uses now
            if (!err) put(d + 8, c.wan[selected].nat_ip);
        } else if (rlen == 16) {
            put(d + 8, asked);
            put16(d + 10, pub);
            put32(d + 12, granted);
        }
    }
    auto* eth = rte_pktmbuf_mtod(m, rte_ether_hdr*);
    eth->dst_addr = eth->src_addr;
    eth->src_addr = mac_of(m, LAN);
    seal(p.ip, ld32(p.ip + IPH_DST), host, 64, RTE_BE16(PORTMAP_PORT), ld16(p.l4), rlen);
    tx(LAN, m);
}

// Sends one datagram to every host of a LAN network (224.0.0.1, port 5350).
void Worker::portmap_notify(unsigned net, const uint8_t* payload, unsigned len) {
    rte_mbuf* m = rte_pktmbuf_alloc(sh_.pool);
    const unsigned frame = RTE_MAX(ETH + 20 + 8 + len, 60u);
    auto* d = m ? reinterpret_cast<uint8_t*>(rte_pktmbuf_append(m, static_cast<uint16_t>(frame))) : nullptr;
    if (!d) return rte_pktmbuf_free(m);
    std::memset(d, 0, frame);
    m->vlan_tci = static_cast<uint16_t>(net);
    auto* eth = reinterpret_cast<rte_ether_hdr*>(d);
    eth->dst_addr = ALL_HOSTS_MAC;
    eth->src_addr = mac_of(m, LAN);
    eth->ether_type = RTE_BE16(RTE_ETHER_TYPE_IPV4);
    std::memcpy(d + ETH + 20 + 8, payload, len);
    seal(d + ETH, sh_.cfg.lan[net].ip, ALL_HOSTS, 1, RTE_BE16(PORTMAP_PORT), RTE_BE16(ANNOUNCE_PORT), len);
    tx(LAN, m);
}

// A router that starts has forgotten every mapping it had pinned. It says so
// to the hosts that may ask, which then ask again at once instead of when
// their mapping is due for renewal: the public address with a new epoch
// (NAT-PMP) and ANNOUNCE (PCP), ten times, 250 ms apart at first and twice as
// long each time (RFC 6886, 3.2.1).
void Worker::portmap_announce(uint64_t now) {
    const Config& c = sh_.cfg;
    now_ = now;
    pm_ann_next_ = now + (250ull << (10 - pm_ann_left_));
    pm_ann_left_--;
    const uint32_t epoch = static_cast<uint32_t>((now - sh_.portmap_epoch_ms) / 1000);
    uint8_t pmp[12] = {0, 128}, pcp[PCP_HDR] = {2, 0x80};
    put32(pmp + 4, epoch);
    put32(pcp + 8, epoch);
    for (unsigned i = 0; i < c.nlan; i++) {
        if (!c.portmap_net(i)) continue;
        // The public address its hosts have now; with several uplinks they
        // may not all have the same, and each learns its own when it asks.
        const int to = c.pick(c.lan[i].ip, sh_.up_mask.load(std::memory_order_relaxed));
        if (to < 0 || !c.wan[to].nat_ip) continue;
        put(pmp + 8, c.wan[to].nat_ip);
        portmap_notify(i, pmp, sizeof pmp);
        portmap_notify(i, pcp, sizeof pcp);
    }
}

}  // namespace nr
