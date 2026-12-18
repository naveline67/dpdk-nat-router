#include "worker.hpp"

#include <rte_arp.h>
#include <rte_ethdev.h>
#include <rte_ip.h>
#include <rte_prefetch.h>
#include <rte_ring.h>

#include "idle.hpp"

namespace nr {

namespace {
constexpr unsigned ETH = sizeof(rte_ether_hdr);
constexpr rte_be16_t BE_IPV4 = RTE_BE16(RTE_ETHER_TYPE_IPV4);
constexpr rte_be16_t BE_ARP = RTE_BE16(RTE_ETHER_TYPE_ARP);
constexpr rte_be16_t BE_IPV6 = RTE_BE16(RTE_ETHER_TYPE_IPV6);
constexpr rte_be16_t BE_VLAN = RTE_BE16(RTE_ETHER_TYPE_VLAN);
constexpr rte_be16_t BE_LAN_NOTE = RTE_BE16(LAN_NOTE_TYPE);
constexpr rte_be16_t BE_FRAG_NOTE = RTE_BE16(FRAG_NOTE_TYPE);

// Rewrites the source (dst == false) or destination address and port of a
// packet and patches the checksums. avail is how many L4 bytes are present:
// a packet quoted inside an ICMP error may stop before its checksum field.
// ttl: the packet is forwarded, and its TTL goes down by one in the same step.
[[gnu::always_inline]] inline void rewrite(uint8_t* ip, uint8_t* l4, unsigned avail, Proto pr, bool dst, rte_be32_t nip, rte_be16_t nport, bool ttl = false) {
    uint8_t* addr = ip + (dst ? IPH_DST : IPH_SRC);
    rte_be32_t oip = ld32(addr);
    const uint32_t dip = csum_delta32(oip, nip);
    uint32_t dhdr = dip;
    if (ttl) {
        const uint16_t o = ld16(ip + IPH_TTL);
        ip[IPH_TTL]--;
        dhdr += csum_delta16(o, ld16(ip + IPH_TTL));
    }
    csum_apply(ip + IPH_CSUM, dhdr);
    put(addr, nip);
    if (pr == P_ICMP) {  // echo: the identifier plays the role of the port
        csum_replace16(l4 + ICMP_CSUM, ld16(l4 + ICMP_ID), nport);
        put(l4 + ICMP_ID, nport);
        return;
    }
    uint8_t* pp = l4 + (dst ? 2 : 0);
    rte_be16_t oport = ld16(pp);
    put(pp, nport);
    unsigned co = pr == P_TCP ? TCP_CSUM : UDP_CSUM;
    if (avail < co + 2) return;
    if (pr == P_UDP && ld16(l4 + co) == 0) return;  // sender did not use a checksum
    csum_apply(l4 + co, dip + csum_delta16(oport, nport));
    if (pr == P_UDP && ld16(l4 + co) == 0) put<uint16_t>(l4 + co, 0xffff);
}

// The IPv4 header checksum (RFC 1812, 5.2.2). A NIC that verifies it says so
// in the buffer, and then nothing is computed here. Its word is taken only
// when it is "good" and the NIC saw the same thing as the router: a plain
// IPv4 packet, not a tunnel, where the flag would be about the inner header.
// Everything else is computed: no verdict (TAP without the offload, a packet
// the NIC could not parse), and "bad" as well, so that a NIC that is wrong
// about a packet cannot make the router drop it.
bool nic_says_good(const rte_mbuf* m) {
    return (m->ol_flags & RTE_MBUF_F_RX_IP_CKSUM_MASK) == RTE_MBUF_F_RX_IP_CKSUM_GOOD &&
           RTE_ETH_IS_IPV4_HDR(m->packet_type) && !(m->packet_type & RTE_PTYPE_TUNNEL_MASK);
}

// Which queue of the shaper a packet goes to (shaper.cpp): a hash of its
// flow that the sender cannot compute (hash.hpp), so that nobody can put
// packets of its own into the queue of someone else's flow on purpose.
uint32_t flow_hash(const uint8_t* ip) {
    // Only the first fragment contains ports. Use the same key for the whole datagram.
    const bool ports = !(ld16(ip + IPH_FRAG) & RTE_BE16(0x3fff)) &&
                       (ip[IPH_PROTO] == IPPROTO_TCP || ip[IPH_PROTO] == IPPROTO_UDP);
    return keyed_hash(ld<uint64_t>(ip + IPH_SRC), static_cast<uint64_t>(ports ? ld32(ip + (ip[0] & 0xf) * 4) : 0) << 8 | ip[IPH_PROTO]);
}

uint32_t flow_hash6(const uint8_t* ip) {
    uint8_t k[40];
    std::memcpy(k, ip + V6_SRC, 32);
    const bool ports = ip[V6_NH] == IPPROTO_TCP || ip[V6_NH] == IPPROTO_UDP;
    put<uint64_t>(k + 32, static_cast<uint64_t>(ports ? ld32(ip + V6_HDR) : 0) << 8 | ip[V6_NH]);
    return keyed_hash40(k);
}
}  // namespace

Worker::Worker(unsigned id_, Shared& sh, int socket)
    : nat(id_, sh.cfg, sh.steer, socket), fw6(id_, sh.cfg, socket), lan(id_, sh.cfg, socket, true), id(id_), sh_(sh),
      frags6_(sh.cfg.v6 && (sh.cfg.fw6 || sh.cfg.lan_routing)), ring_from_(id_), frag_from_(id_) {
    if (id == 0 && !sh.cfg.portmap.empty()) pm_ann_left_ = 10;
    for (Side s : {LAN, WAN})
        for (unsigned i = 0; i < sh.cfg.nets(s); i++)
            on_[s][i] = OnPort{sh.mac[sh.cfg.net(s, i).port], sh.cfg.net(s, i).port, 0};
    if (id == 0 && sh.cfg.dyn) {
        dyn_ = std::make_unique<Dyn>();
        for (unsigned u = 0; u < sh.cfg.nwan; u++)
            if (sh.cfg.wan[u].dhcp) dyn_->v4[u].state = Dhcp4::INIT;
        if (sh.cfg.wan[sh.cfg.up6].dhcp6) dyn_->v6.state = sh.cfg.wan[sh.cfg.up6].dhcp ? Dhcp6::WAIT4 : Dhcp6::INIT;
    }
    if (id == 0 && sh.cfg.dhcpd) dhcpd_make();
    // An uplink that waits for its address starts dead: with several uplinks
    // its hosts use the others meanwhile (Worker::watch_uplinks).
    if (id == 0 && sh.cfg.nwan > 1)
        for (unsigned u = 0; u < sh.cfg.nwan; u++)
            if (!sh.cfg.wan[u].ip) {
                watch_[u].up = false;
                sh.up_why[u].store(UP_NO_ADDR, std::memory_order_relaxed);
                sh.up_mask.fetch_and(~(1u << u), std::memory_order_relaxed);
            }
    for (unsigned u = 0; u < MAX_WAN; u++) addr_seen_[u] = sh.addr_gen[u];
    rules_seen_ = sh.rules_gen;
    snat_seen_ = sh.snat_gen;
    review_seen_ = sh.review_gen;
    gen_ = sh.gen.load() - 1;
    resync();
    publish_stats(true);
}

// What this worker keeps of the settings that change while the router runs
// (Shared::change), made again: the bits of its own addresses, and, for an
// uplink whose public address changed, its pools of public ports. Everything
// it had on that uplink ends: the mappings were of the address that is gone.
void Worker::resync() {
    const Config& c = sh_.cfg;
    gen_ = sh_.gen.load(std::memory_order_acquire);
    own_ = 0;
    // First bytes of the sources a WAN port must not hear (outside_src):
    // 0, 127, 224 and above, those of the LAN networks (one that is wider
    // than a /8 has several) and those of the router's own addresses.
    auto no_src = [this](rte_be32_t from, rte_be32_t to) {
        for (unsigned t = rte_be_to_cpu_32(from) >> 24; t <= rte_be_to_cpu_32(to) >> 24; t++) src_top_[t >> 6] |= 1ull << (t & 63);
    };
    std::memset(src_top_, 0, sizeof src_top_);
    no_src(0, 0);
    no_src(RTE_BE32(0x7f000000), RTE_BE32(0x7f000000));
    no_src(RTE_BE32(0xe0000000), RTE_BE32(0xffffffff));
    for (Side s : {LAN, WAN})
        for (unsigned i = 0; i < c.nets(s); i++) {
            const Net& n = c.net(s, i);
            if (n.ip) own_ |= own_bit(n.ip);
            if (s == LAN) no_src(n.ip & n.mask, n.ip | ~n.mask);
            else no_src(n.ip, n.ip);
            if (s == WAN && c.wan[i].nat_ip) {
                own_ |= own_bit(c.wan[i].nat_ip);
                no_src(c.wan[i].nat_ip, c.wan[i].nat_ip);
            }
        }
    for (unsigned u = 0; u < c.nwan; u++)
        if (addr_seen_[u] != sh_.addr_gen[u]) {
            addr_seen_[u] = sh_.addr_gen[u];
            nat.rehome(u);
        }
    // Other rules and forwards (Worker::rules_apply): the public ports of the
    // forwards leave this worker's pools and those of the forwards that are
    // gone come back, and the limits count from nothing.
    if (snat_seen_ != sh_.snat_gen) {
        snat_seen_ = sh_.snat_gen;
        nat.sync_reserved();
    }
    if (rules_seen_ != sh_.rules_gen) {
        rules_seen_ = sh_.rules_gen;
        for (FwBucket& b : lim_) b = FwBucket{};
    }
    // The rules decide otherwise than they did: every session is looked at again (Worker::review).
    if (review_seen_ != sh_.review_gen) {
        review_seen_ = sh_.review_gen;
        nat.review_start();
        fw6.review_start();
        lan.review_start();
    }
}

// Worker 0 is writing a change: this worker says it is between two rounds and
// waits there until the change is written.
void Worker::wait_out(uint32_t seq) {
    sh_.pause_ack[id].store(seq);
    while (sh_.pause_seq.load() == seq) rte_pause();
}

Worker::~Worker() {
    for (unsigned i = 0; i < nwait_; i++) rte_pktmbuf_free(wait_[i].m);
    for (unsigned i = 0; i < nfheld_; i++) rte_pktmbuf_free(fheld_at(i).m);
    for (unsigned i = 0; i < nlheld_; i++) rte_pktmbuf_free(lheld_[i]);
}

// VLANs are handled at the two edges only: the tags are taken off a frame as
// it comes in (Worker::untag) and written as it goes out (Shared::tag), so
// everything between sees plain Ethernet frames. What travels with the frame
// in between is the index of its network within its side (a LAN network, or
// an uplink), kept in m->vlan_tci: untag() puts the network of arrival there,
// and whoever sends a frame puts there the network it leaves on. The port
// follows from the network.
namespace {
// Takes the first tag off; the caller checked that the frame is long enough.
uint16_t pop_tag(rte_mbuf* m) {
    auto* d = rte_pktmbuf_mtod(m, uint8_t*);
    uint16_t tci = rte_be_to_cpu_16(ld16(d + 2 * RTE_ETHER_ADDR_LEN + 2));
    std::memmove(d + sizeof(rte_vlan_hdr), d, 2 * RTE_ETHER_ADDR_LEN);
    rte_pktmbuf_adj(m, sizeof(rte_vlan_hdr));
    return tci;
}
// The priority a frame gets from the packet in it (Tag::dscp): the class
// selector, the three high bits of the DSCP field. The frame has no tag yet.
unsigned dscp_prio(const rte_mbuf* m) {
    const auto* d = rte_pktmbuf_mtod(m, const uint8_t*);
    if (rte_pktmbuf_data_len(m) < ETH + 2) return 0;
    const rte_be16_t type = ld16(d + 2 * RTE_ETHER_ADDR_LEN);
    if (type == BE_IPV4) return d[ETH + 1] >> 5;
    if (type == BE_IPV6) return (d[ETH] & 0x0f) >> 1;  // the traffic class begins in the low half of the first byte
    return 0;
}
bool push_tag(rte_mbuf* m, rte_be16_t type, uint16_t tci) {
    auto* old = rte_pktmbuf_mtod(m, uint8_t*);
    auto* d = reinterpret_cast<uint8_t*>(rte_pktmbuf_prepend(m, sizeof(rte_vlan_hdr)));
    if (!d) return false;
    std::memmove(d, old, 2 * RTE_ETHER_ADDR_LEN);
    put(d + 2 * RTE_ETHER_ADDR_LEN, type);
    put(d + 2 * RTE_ETHER_ADDR_LEN + 2, rte_cpu_to_be_16(tci));
    return true;
}
}  // namespace

uint16_t Shared::tag(Side side, rte_mbuf** pkts, uint16_t n) const {
    if (!cfg.tagged(side)) return n;
    const rte_be16_t outer_type = rte_cpu_to_be_16(cfg.outer_tpid);
    uint16_t k = 0;
    const unsigned nets = cfg.nets(side);
    for (uint16_t i = 0; i < n; i++) {
        rte_mbuf* m = pkts[i];
        // A frame the router sends for itself may have a priority of its own (OWN_PRIO_SHIFT).
        const unsigned ni = m->vlan_tci & ((1u << OWN_PRIO_SHIFT) - 1), own = m->vlan_tci >> OWN_PRIO_SHIFT;
        bool ok = ni < nets;
        if (ok) {
            const Tag& t = cfg.net(side, ni).tag;
            const uint16_t prio = static_cast<uint16_t>((own ? own - 1 : unlikely(t.dscp) ? dscp_prio(m) : t.prio) << 13);
            if (t.vid) ok = push_tag(m, BE_VLAN, prio | t.vid);
            if (ok && t.outer) ok = push_tag(m, outer_type, prio | t.outer);
        }
        if (ok) pkts[k++] = m;
        else rte_pktmbuf_free(m);
    }
    return k;
}

// Takes the tags off a received frame (one, or two stacked; the first may
// already have been removed by the NIC) and finds the network of its port
// that uses exactly these tags. Leaves the index of that network in
// m->vlan_tci. False when there is none: the frame is not for this router.
//   - a network without a VLAN takes untagged frames and priority-tagged
//     ones (VLAN 0);
//   - a single tag has EtherType 0x8100; of two tags the outer one has the
//     configured outer type and the inner one 0x8100;
//   - the priority bits of received tags are ignored.
bool Worker::untag(rte_mbuf* m, Side side) const {
    const Config& c = sh_.cfg;
    const rte_be16_t outer_type = rte_cpu_to_be_16(c.outer_tpid);
    uint16_t vid = 0, outer = 0;
    unsigned n = 0;
    rte_be16_t first = BE_VLAN;  // EtherType of the first tag
    bool first_known = true;
    if (m->ol_flags & RTE_MBUF_F_RX_VLAN_STRIPPED) {  // the NIC does not say which type it removed
        vid = m->vlan_tci & 0xfff;
        first_known = false;
        n = 1;
    }
    for (; n < 2; n++) {
        rte_be16_t type = rte_pktmbuf_mtod(m, rte_ether_hdr*)->ether_type;
        if (type != BE_VLAN && (n || type != outer_type)) break;
        if (rte_pktmbuf_data_len(m) < ETH + sizeof(rte_vlan_hdr)) return false;
        uint16_t v = pop_tag(m) & 0xfff;
        if (n == 0) { vid = v; first = type; }
        else { outer = vid; vid = v; }
    }
    if (n == 2 ? (!outer || (first_known && first != outer_type)) : (n == 1 && first != BE_VLAN)) return false;
    const uint16_t dev = m->port;
    if (side == WAN) {
        for (unsigned i = 0; i < c.nwan; i++)
            if (c.wan[i].dev == dev && c.wan[i].tag.carries(vid, outer)) {
                m->vlan_tci = static_cast<uint16_t>(i);
                return true;
            }
        return false;
    }
    for (unsigned i = 0; i < c.nlan; i++)
        if (c.lan[i].dev == dev && c.lan[i].tag.carries(vid, outer)) {
            m->vlan_tci = static_cast<uint16_t>(i);
            return true;
        }
    return false;
}

// Extracts the protocol and the steering key. For a packet quoted in an ICMP
// error the key comes from the quoted headers, which describe the flow the
// error is about.
bool Worker::flow_of(const Pkt& p, Side side, unsigned net, Flow& f) const {
    const uint8_t* l4 = p.l4;
    f.err = false;
    f.key_ip = ld32(p.ip + IPH_SRC);
    switch (p.ip[IPH_PROTO]) {
    case IPPROTO_TCP:
        if (p.l4_len < 20) return false;
        f.proto = P_TCP;
        f.key_port = ld16(l4 + (side == LAN ? 0 : 2));
        return true;
    case IPPROTO_UDP:
        if (p.l4_len < 8) return false;
        f.proto = P_UDP;
        f.key_port = ld16(l4 + (side == LAN ? 0 : 2));
        return true;
    case IPPROTO_ICMP: {
        if (p.l4_len < 8) return false;
        uint8_t type = l4[ICMP_TYPE];
        if (type == (side == LAN ? 8 : 0)) {  // echo request out, echo reply in
            f.proto = P_ICMP;
            f.key_port = ld16(l4 + ICMP_ID);
            return true;
        }
        if (type != 3 && type != 11 && type != 12) return false;
        if (p.l4_len < 8 + 20) return false;
        const uint8_t* in = l4 + 8;
        unsigned iihl = (in[0] & 0xf) * 4;
        if ((in[0] >> 4) != 4 || iihl < 20 || p.l4_len < 8 + iihl + 8) return false;
        const uint8_t* il4 = in + iihl;
        if (in[IPH_PROTO] == IPPROTO_TCP) f.proto = P_TCP;
        else if (in[IPH_PROTO] == IPPROTO_UDP) f.proto = P_UDP;
        else if (in[IPH_PROTO] == IPPROTO_ICMP && (il4[ICMP_TYPE] == 0 || il4[ICMP_TYPE] == 8)) f.proto = P_ICMP;
        else return false;
        f.err = true;
        if (side == LAN) {  // quoted packet is one we delivered: its destination is the inside endpoint
            if (ld32(in + IPH_DST) != f.key_ip || ld32(in + IPH_SRC) != ld32(p.ip + IPH_DST) ||
                (ld16(in + IPH_FRAG) & RTE_BE16(0x1fff))) return false;
            f.key_port = f.proto == P_ICMP ? ld16(il4 + ICMP_ID) : ld16(il4 + 2);
        } else {            // quoted packet is one we sent: its source is the public endpoint
            if (ld32(in + IPH_SRC) != sh_.cfg.wan[net].nat_ip) return false;
            f.key_port = f.proto == P_ICMP ? ld16(il4 + ICMP_ID) : ld16(il4);
        }
        return true;
    }
    default:
        return false;
    }
}

void Worker::ingress(rte_mbuf* m, uint64_t now) {
    now_ = now;
    st.rx++;
    Side side = sh_.cfg.side_of(m->port);
    if (rte_pktmbuf_data_len(m) < ETH) return drop(m, st.bad_ip);
    if (!untag(m, side)) return drop(m, st.wrong_vlan);
    auto* eth = rte_pktmbuf_mtod(m, rte_ether_hdr*);
    if (eth->ether_type == BE_ARP) return arp_in(m, side);
    if (eth->ether_type == BE_IPV6 && sh_.cfg.v6) return ip6_in(m, side, true);
    if (eth->ether_type != BE_IPV4) return drop(m, st.not_ip);
    if (!rte_is_same_ether_addr(&eth->dst_addr, &mac_of(m, side))) {
        // A DHCP server may answer to everyone (dhcp.cpp), and a host
        // without an address asks everyone for one (dhcpd.cpp).
        if (rte_is_broadcast_ether_addr(&eth->dst_addr) && dhcp4_for_us(m, side)) return;
        return drop(m, st.not_for_us);
    }
    ip4_in(m, side, true);
}

// A burst is processed in two passes, so that the memory a packet needs is on
// its way while other packets are looked at. The first pass (look_ahead)
// reads the headers and asks the tables for the flows of all the packets at
// once. The second is the packet path proper, one packet after the other,
// which finds its lookups already answered.
void Worker::burst(rte_mbuf** pk, unsigned n, uint64_t now) {
    for (; n > BURST; pk += BURST, n -= BURST) burst(pk, BURST, now);
    if (!n) return;
    for (unsigned i = 0; i < n; i++) rte_prefetch0(rte_pktmbuf_mtod(pk[i], void*));
    Hint hint[BURST];
    look_ahead(pk, n, hint);
    for (unsigned i = 0; i < n; i++) {
        hint_ = &hint[i];
        ingress(pk[i], now);
    }
    hint_ = &no_hint_;
}

// Finds, for the TCP and UDP packets of a burst, the table entries they will
// need: IPv4 from the LAN, the mapping of the source and then the session;
// IPv4 from the WAN, the session (the mapping is an array entry, fetched);
// IPv6, the firewall session. Nothing is decided here and no packet is
// changed: a frame this pass misreads only gets a guess that does not fit,
// and the packet path makes its own lookup.
void Worker::look_ahead(rte_mbuf** pk, unsigned n, Hint* hint) {
    const Config& c = sh_.cfg;
    const rte_be16_t outer_type = rte_cpu_to_be_16(c.outer_tpid);
    const bool fw6_on = c.v6 && c.fw6;
    MapKey mk[BURST];
    SesKey sk[BURST];
    Flow6Key k6[BURST];
    const uint8_t* lan_ip[BURST];  // per mapping key: the IPv4 header, for the session key that follows
    uint8_t mi[BURST], si[BURST], i6[BURST];  // per key: the frame it belongs to
    unsigned nm = 0, ns = 0, n6 = 0;
    for (unsigned i = 0; i < n; i++) {
        const rte_mbuf* m = pk[i];
        const uint8_t* d = rte_pktmbuf_mtod(m, const uint8_t*);
        unsigned dl = rte_pktmbuf_data_len(m), off = ETH;
        if (dl < ETH) continue;
        rte_be16_t type = ld16(d + 2 * RTE_ETHER_ADDR_LEN);
        uint16_t vid = 0;  // of the last tag
        for (unsigned t = 0; t < 2 && (type == BE_VLAN || type == outer_type) && dl >= off + sizeof(rte_vlan_hdr); t++) {
            vid = rte_be_to_cpu_16(ld16(d + off)) & 0xfff;
            type = ld16(d + off + 2);  // behind a tag the NIC left in the frame
            off += sizeof(rte_vlan_hdr);
        }
        const Side side = c.side_of(m->port);
        const uint8_t* ip = d + off;
        if (type == BE_IPV4) {
            if (dl < off + 20 + 4) continue;
            unsigned ihl = (ip[0] & 0xf) * 4;
            if ((ip[0] >> 4) != 4 || ihl < 20 || dl < off + ihl + 4 || (ld16(ip + IPH_FRAG) & RTE_BE16(0x3fff))) continue;
            Proto pr;
            if (ip[IPH_PROTO] == IPPROTO_TCP) pr = P_TCP;
            else if (ip[IPH_PROTO] == IPPROTO_UDP) pr = P_UDP;
            else continue;
            const uint8_t* l4 = ip + ihl;
            if (side == LAN) {
                mk[nm] = MapKey{ld32(ip + IPH_SRC), ld16(l4), pr, 0};
                lan_ip[nm] = ip;
                mi[nm++] = static_cast<uint8_t>(i);
            } else {
                // The uplink is a guess like the rest: the one on that port with that VLAN.
                unsigned up = 0;
                if (unlikely(c.nwan > 1))
                    for (unsigned u = 0; u < c.nwan; u++)
                        if (c.wan[u].dev == m->port && c.wan[u].tag.vid == vid) { up = u; break; }
                uint16_t pp = rte_be_to_cpu_16(ld16(l4 + 2));
                nat.prefetch_mapping(pr, pub_ref(up, pp));
                sk[ns] = SesKey{ld32(ip + IPH_SRC), ld16(l4), pp, pr, static_cast<uint8_t>(up), {0, 0}};
                si[ns++] = static_cast<uint8_t>(i);
            }
        } else if (type == BE_IPV6 && fw6_on) {
            if (dl < off + V6_HDR + 4 || (ip[V6_NH] != IPPROTO_TCP && ip[V6_NH] != IPPROTO_UDP)) continue;
            const uint8_t* l4 = ip + V6_HDR;
            Flow6Key& k = k6[n6];
            std::memset(&k, 0, sizeof k);
            k.inside = ld6(ip + (side == LAN ? V6_SRC : V6_DST));
            k.remote = ld6(ip + (side == LAN ? V6_DST : V6_SRC));
            k.inside_port = ld16(l4 + (side == LAN ? 0 : 2));
            k.remote_port = ld16(l4 + (side == LAN ? 2 : 0));
            k.proto = ip[V6_NH] == IPPROTO_TCP ? P_TCP : P_UDP;
            i6[n6++] = static_cast<uint8_t>(i);
        }
    }
    if (nm) {
        PubRef pp[BURST];
        nat.guess_out(mk, nm, pp);
        for (unsigned j = 0; j < nm; j++) {
            if (!pp[j]) continue;
            hint[mi[j]].pp = pp[j];
            const uint8_t* ip = lan_ip[j];
            sk[ns] = SesKey{ld32(ip + IPH_DST), ld16(ip + (ip[0] & 0xf) * 4 + 2), ref_port(pp[j]), mk[j].proto,
                            static_cast<uint8_t>(ref_up(pp[j])), {0, 0}};
            si[ns++] = mi[j];
        }
    }
    if (ns) {
        const Session* s[BURST];
        nat.guess_sessions(sk, ns, s);
        for (unsigned j = 0; j < ns; j++) hint[si[j]].s = s[j];
    }
    if (n6) {
        const Session6* s[BURST];
        fw6.guess(k6, n6, s);
        for (unsigned j = 0; j < n6; j++) hint[i6[j]].s6 = s[j];
    }
}

void Worker::arp_in(rte_mbuf* m, Side side) {
    st.arp_rx++;
    const Config& c = sh_.cfg;
    if (rte_pktmbuf_data_len(m) < ETH + sizeof(rte_arp_hdr)) return drop(m, st.bad_ip);
    auto* eth = rte_pktmbuf_mtod(m, rte_ether_hdr*);
    auto* arp = reinterpret_cast<rte_arp_hdr*>(eth + 1);
    if (arp->arp_hardware != RTE_BE16(RTE_ARP_HRD_ETHER) || arp->arp_protocol != BE_IPV4 ||
        arp->arp_hlen != RTE_ETHER_ADDR_LEN || arp->arp_plen != 4)
        return drop(m, st.bad_ip);
    rte_be32_t sip = ld32(&arp->arp_data.arp_sip), tip = ld32(&arp->arp_data.arp_tip);
    const Net& net = net_of(m, side);
    if (side == WAN && c.wan[m->vlan_tci].dhcp &&
        (arp->arp_opcode == RTE_BE16(RTE_ARP_OP_REQUEST) || arp->arp_opcode == RTE_BE16(RTE_ARP_OP_REPLY)) &&
        rte_is_valid_assigned_ether_addr(&eth->src_addr) &&
        rte_is_same_ether_addr(&eth->src_addr, &arp->arp_data.arp_sha) &&
        !rte_is_same_ether_addr(&eth->src_addr, &mac_of(m, side))) {
        // A claim of the address, or another station probing it at the same time.
        rte_be32_t claim = sip ? sip : (arp->arp_opcode == RTE_BE16(RTE_ARP_OP_REQUEST) ? tip : 0);
        if (claim && sh_.checking4[m->vlan_tci].load() == claim)
            sh_.checking4[m->vlan_tci].compare_exchange_strong(claim, 0);
    }
    // (An uplink without an address yet, tip 0: nothing is ours.)
    bool ours = tip && (tip == net.ip || (side == WAN && tip == c.wan[m->vlan_tci].nat_ip));
    // Learn only from senders inside the subnet of the network the frame came
    // in on, and create a new entry only when the frame was addressed to us
    // (RFC 826). The gateway of an uplink is learnt wherever it is: a lease
    // may name one outside the subnet it gives. Never an address of the
    // router: with a subnet on two ports of one link, each port hears what
    // the other asks.
    // An address that has an entry under another hardware address keeps it:
    // its holder is asked, and the frame is a claim (neigh.hpp).
    if (sip && sip != net.ip && (net.has(sip) || (side == WAN && sip == c.wan[m->vlan_tci].gw)) &&
        !(side == LAN && c.lan_ip(sip))) {
        rte_ether_addr holder;
        if (!sh_.neigh.learn(link_of(side, m->vlan_tci), sip, arp->arp_data.arp_sha, now_, ours,
                             side == LAN ? static_cast<uint8_t>(m->vlan_tci) : NO_NET, &holder)) {
            st.neigh_claim++;
            send_arp_req(side, m->vlan_tci, sip, &holder);
        }
    }
    if (arp->arp_opcode != RTE_BE16(RTE_ARP_OP_REQUEST) || !ours) return rte_pktmbuf_free(m);

    arp->arp_opcode = RTE_BE16(RTE_ARP_OP_REPLY);
    arp->arp_data.arp_tha = arp->arp_data.arp_sha;
    put(&arp->arp_data.arp_tip, sip);
    arp->arp_data.arp_sha = mac_of(m, side);
    put(&arp->arp_data.arp_sip, tip);
    eth->dst_addr = arp->arp_data.arp_tha;
    eth->src_addr = mac_of(m, side);
    nd_prio(m, side);
    tx(side, m);
}

// Asks for `target` on one network of that side: everyone, or the one
// station `to` (the holder of an address someone else claims, neigh.hpp).
bool Worker::send_arp_req(Side side, unsigned net, rte_be32_t target, const rte_ether_addr* to, bool probe) {
    rte_mbuf* m = rte_pktmbuf_alloc(sh_.pool);
    if (!m) return false;
    m->vlan_tci = static_cast<uint16_t>(net);
    auto* data = reinterpret_cast<uint8_t*>(rte_pktmbuf_append(m, 60));  // minimum Ethernet frame
    if (!data) { rte_pktmbuf_free(m); return false; }
    std::memset(data, 0, 60);
    auto* eth = reinterpret_cast<rte_ether_hdr*>(data);
    auto* arp = reinterpret_cast<rte_arp_hdr*>(eth + 1);
    if (to) eth->dst_addr = *to;
    else std::memset(&eth->dst_addr, 0xff, RTE_ETHER_ADDR_LEN);
    eth->src_addr = mac_of(m, side);
    eth->ether_type = BE_ARP;
    arp->arp_hardware = RTE_BE16(RTE_ARP_HRD_ETHER);
    arp->arp_protocol = BE_IPV4;
    arp->arp_hlen = RTE_ETHER_ADDR_LEN;
    arp->arp_plen = 4;
    arp->arp_opcode = RTE_BE16(RTE_ARP_OP_REQUEST);
    arp->arp_data.arp_sha = mac_of(m, side);
    put(&arp->arp_data.arp_sip, probe ? 0u : sh_.cfg.net(side, net).ip);
    put(&arp->arp_data.arp_tip, target);
    st.arp_req_tx++;
    nd_prio(m, side);
    tx(side, m);
    return true;
}

void Worker::ip4_in(rte_mbuf* m, Side side, bool from_nic) {
    const Config& c = sh_.cfg;
    Pkt p;
    if (!parse(m, p)) return drop(m, st.bad_ip);
    // A packet handed over or hairpinned has been through this already.
    if (from_nic && unlikely(!nic_says_good(m))) {
        st.csum_sw++;
        if (!ip_hdr_csum_ok(p.ip)) return drop(m, st.bad_csum);
    }
    // More fragments to come, or not the first one: a fragment (frag_in).
    const bool frag = ld16(p.ip + IPH_FRAG) & RTE_BE16(0x3fff);
    rte_be32_t src = ld32(p.ip + IPH_SRC), dst = ld32(p.ip + IPH_DST);
    bool icmp = p.ip[IPH_PROTO] == IPPROTO_ICMP;
    // The router reassembles nothing: a ping to itself that comes in fragments gets no answer.
    bool echo_req = icmp && !frag && p.l4_len >= 8 && p.l4[ICMP_TYPE] == 8;

    if (side == LAN) {
        // The source must belong to the network (the VLAN) the frame came in on.
        const Net& net = net_of(m, LAN);
        if (!net.has(src) || src == net.ip) return drop(m, st.spoof);
        const bool own = unlikely(maybe_own(dst));
        const int hair = own ? c.nat_up(dst) : NO_UPLINK;  // the public address of an uplink
        if (own && (hair >= 0 || c.lan_ip(dst) || c.wan_ip(dst))) {
            if (echo_req) return local_echo(m, p, side);
            // A host asks for a port mapping (portmap.cpp).
            if (dst == net.ip && !c.portmap.empty() && p.ip[IPH_PROTO] == IPPROTO_UDP && !frag && p.l4_len >= 8 &&
                ld16(p.l4 + 2) == RTE_BE16(PORTMAP_PORT))
                return portmap_in(m, p, from_nic);
            // A host renews its lease with the DHCP server of its network (dhcpd.cpp).
            if (unlikely(c.dhcpd) && dhcpd_unicast(m, p)) return;

            // TCP/UDP to a public address is hairpinned; nothing else is served.
            if (hair < 0 || icmp) return drop(m, st.not_for_us);
        } else if (const int to = c.lan_of(dst); to >= 0) {
            // To a host of a LAN network. Of another one than the sender's:
            // forwarded when the networks are routed to each other (lan.cpp).
            // Of the same one, or to the address of a whole network: not the
            // router's business. (The same one: the subnet of the sender,
            // which may be on several ports, each a network.)
            const Net& tn = c.lan[to];
            if (!c.lan_routing || tn.has(src) ||
                (rte_be_to_cpu_32(~tn.mask) > 1 && (dst == (tn.ip | ~tn.mask) || dst == (tn.ip & tn.mask))))
                return drop(m, st.not_for_us);
            if (unlikely(frag)) return frag_in(m, p, side, from_nic, to);
            return lan4(m, p, static_cast<unsigned>(to), from_nic);
        } else if ((rte_be_to_cpu_32(dst) >> 28) >= 14) {
            return drop(m, st.not_for_us);
        }
    } else {
        // A source address nobody outside can have is a lie, told to be let
        // in by a host or a rule that trusts the LAN. (A hairpinned packet
        // does come with the public address as its source, from within.)
        if (from_nic && unlikely(!outside_src(src))) return drop(m, st.spoof);
        const Uplink& up = c.wan[m->vlan_tci];  // the uplink it came in by: its addresses are the only ones served
        if (dst == up.ip && icmp && !frag && p.l4_len >= 8) {
            if (p.l4[ICMP_TYPE] == 8) {  // a ping to the router: the rules may refuse it
                if (!fw_pass(FW_IN, P_ICMP, src, 0, dst, 0, m->vlan_tci)) return rte_pktmbuf_free(m);
                return local_echo(m, p, side);
            }
            // The answer to an echo request that watches this uplink (uplink.cpp).
            // Believed only with the number the request of this round carried:
            // an answer to an older one, or one made up, changes nothing.
            if (unlikely(c.nwan > 1) && p.l4[ICMP_TYPE] == 0 && ld16(p.l4 + ICMP_ID) == RTE_BE16(PROBE_ID) &&
                src == up.probe) {
                const uint64_t want = sh_.probe_want[m->vlan_tci].load(std::memory_order_relaxed);
                if (want && p.l4_len >= 24 && ld<uint64_t>(p.l4 + 16) == want)
                    sh_.probe_rx[m->vlan_tci].store(rte_be_to_cpu_16(ld16(p.l4 + 6)) + 1u, std::memory_order_relaxed);
                return rte_pktmbuf_free(m);
            }
        }
        if (dst != up.nat_ip) {
            // The answer of a DHCP server, to an address that is not the uplink's yet (dhcp.cpp).
            if (unlikely(up.dhcp) && dhcp4_for_us(m, WAN)) return;
            return drop(m, st.not_for_us);
        }
    }
    if (unlikely(frag)) return frag_in(m, p, side, from_nic);
    route4(m, p, side, from_nic);
}

// A packet that is to be translated and forwarded: finds its flow and the
// worker that owns it, and translates it there.
void Worker::route4(rte_mbuf* m, const Pkt& p, Side side, bool from_nic) {
    Flow f;
    if (!flow_of(p, side, m->vlan_tci, f)) return drop(m, st.unsupported);
    // ICMP has no ports for the NIC to hash: on the LAN side the owner is the
    // queue the NIC picks from the addresses alone, so no hand-off is needed.
    unsigned owner = side == LAN ? sh_.steer.inside(f.key_ip, f.proto == P_ICMP ? 0 : f.key_port)
                                 : sh_.steer.pub[m->vlan_tci][rte_be_to_cpu_16(f.key_port)];
    if (unlikely(first_frag_)) {
        // The first fragment of a datagram. An ICMP error in fragments is not
        // followed. The NIC hashed it as a fragment (frag_in), not by its
        // ports, so the check below does not apply; and this worker now
        // knows where the fragments that follow have to go.
        if (f.err) return drop(m, st.unsupported);
        frags_.first(*first_frag_, now_).owner = static_cast<uint8_t>(owner);
    } else if (from_nic && !f.err && f.proto != P_ICMP && (m->ol_flags & RTE_MBUF_F_RX_RSS_HASH) &&
               sh_.steer.queue_of(side, m->hash.rss) != owner) {
        st.rss_mismatch++;
    }
    if (owner != id) return pass(owner, m, side, from_nic);
    if (p.ip[IPH_TTL] <= 1) {
        if (side == LAN) icmp_reply(m, p, side, 11, 0, 0);  // Time Exceeded: what makes the router show up in a traceroute
        return drop(m, st.ttl);
    }
    if (f.err) icmp_err(m, p, f, side);
    else if (side == LAN) nat_out(m, p, f);
    else nat_in(m, p, f);
}

void Worker::nat_out(rte_mbuf* m, const Pkt& p, const Flow& f) {
    const Config& c = sh_.cfg;
    rte_be32_t inside_ip = f.key_ip, dst = ld32(p.ip + IPH_DST);
    const int hair = unlikely(maybe_own(dst)) ? c.nat_up(dst) : NO_UPLINK;  // to the public address of an uplink: a hairpin
    // With jumbo frames on the LAN, a packet may be longer than the WAN link
    // takes. One whose sender forbids fragmenting is refused here, before it
    // creates any state and while it can still be quoted as it was sent
    // (RFC 1191); so is one that cannot be cut by copying its 20-byte header.
    // Any other is translated first and then sent as fragments. A hairpinned
    // packet stays on the LAN and is left alone.
    const bool big = unlikely(rte_pktmbuf_pkt_len(m) > ETH + WAN_MTU) && hair < 0 &&
                     !fits_wan(m, rte_be_to_cpu_16(ld16(p.ip + IPH_TOTLEN)));
    if (big && ((ld16(p.ip + IPH_FRAG) & RTE_BE16(0x4000)) || p.l4 - p.ip != 20 || m->nb_segs != 1)) {
        if (ld16(p.ip + IPH_FRAG) & RTE_BE16(0x4000)) icmp_reply(m, p, LAN, 3, 4, WAN_MTU);  // fragmentation needed
        return drop(m, st.too_big);
    }
    rte_be16_t rport = f.proto == P_ICMP ? 0 : ld16(p.l4 + 2);
    uint16_t pp = 0;
    unsigned up = 0;  // the uplink the packet leaves by
    StaticNat::Kind fixed = c.snat.active() ? c.snat.out(f.proto, inside_ip, rte_be_to_cpu_16(f.key_port), pp, up)
                                            : StaticNat::NONE;
    if (fixed == StaticNat::CLASH) return drop(m, st.filtered);
    if (fixed != StaticNat::NONE) {
        // The endpoint of a forward, or the DMZ host: its public port and its
        // uplink are fixed, so there is no session and the rules judge every packet.
        if (unlikely(!c.wan[up].nat_ip)) return drop(m, st.no_addr);
        if (!fw_pass(FW_OUT, f.proto, inside_ip, f.key_port, dst, rport, up, m->vlan_tci)) return rte_pktmbuf_free(m);
        count_static(fixed);
    } else {
        PubRef pub = nat.find_out(f.proto, inside_ip, f.key_port, hint_->pp);
        if (unlikely(c.nwan > 1)) {  // the mapping stays on its uplink, moves to another, or the host has none
            const int to = uplink_of(inside_ip, pub);
            if (to < 0) return drop(m, st.no_uplink);
            up = static_cast<unsigned>(to);
        }
        // An uplink that waits for its address (dhcp.cpp) carries nothing yet.
        if (unlikely(!c.wan[up].nat_ip)) return drop(m, st.no_addr);
        if (unlikely(pub && ref_up(pub) != up)) {
            nat.orphan(f.proto, pub);
            pub = 0;
            st.failover++;
        }
        Session* s = pub ? nat.session(f.proto, pub, dst, rport, false, now_, hint_->s) : nullptr;
        if (!s) {  // a new flow: the rules decide, then it gets its state
            if (!fw_pass(FW_OUT, f.proto, inside_ip, f.key_port, dst, rport, up, m->vlan_tci)) return rte_pktmbuf_free(m);
            if (!pub && !(pub = nat.map_out(f.proto, inside_ip, f.key_port, up)))
                return drop(m, nat.host_refused() ? st.host_limit : st.no_port);
            s = nat.session(f.proto, pub, dst, rport, true, now_);
            if (!s) {
                const bool host = nat.host_refused();  // the host has its share, or the table is full
                nat.drop_if_idle(f.proto, pub);
                return drop(m, host ? st.host_limit : st.no_session);
            }
        }
        nat.touch(*s, true, p.l4, now_);
        s->lan_net = static_cast<uint8_t>(m->vlan_tci);  // the answers go back by the port the host sends by (lan_via)
        pp = ref_port(pub);
    }
    const Uplink& ul = c.wan[up];
    if (unlikely(first_frag_)) frag_translated(ul.nat_ip, up);
    rewrite(p.ip, p.l4, p.l4_len, f.proto, false, ul.nat_ip, rte_cpu_to_be_16(pp), true);
    if (hair >= 0) {  // hairpin: continue as if it had arrived from outside, by the uplink of that address
        st.hairpin++;
        m->port = c.wan[hair].dev;
        m->vlan_tci = static_cast<uint16_t>(hair);
        return ip4_in(m, WAN);
    }
    rte_be32_t hop = ul.next_hop(dst);
    if (unlikely(big)) return fragment_out(m, p, up, hop, inside_ip);
    emit(m, WAN, up, hop, inside_ip);
}

// True when the IP packet in a frame that is longer than the WAN link takes
// does fit: the frame is long only by bytes after the packet, which are cut
// off here.
bool Worker::fits_wan(rte_mbuf* m, unsigned ip_len) {
    return ip_len <= WAN_MTU && rte_pktmbuf_trim(m, static_cast<uint16_t>(rte_pktmbuf_pkt_len(m) - ETH - ip_len)) == 0;
}

// Sends a translated packet to the WAN, as fragments when it is longer than
// the link takes and may be cut.
void Worker::wan_out(rte_mbuf* m, const Pkt& p, unsigned up, rte_be32_t next_hop, rte_be32_t inside_ip) {
    if (unlikely(rte_pktmbuf_pkt_len(m) > ETH + WAN_MTU) && !fits_wan(m, rte_be_to_cpu_16(ld16(p.ip + IPH_TOTLEN)))) {
        if ((ld16(p.ip + IPH_FRAG) & RTE_BE16(0x4000)) || p.l4 - p.ip != 20 || m->nb_segs != 1) return drop(m, st.too_big);
        return fragment_out(m, p, up, next_hop, inside_ip);
    }
    emit(m, WAN, up, next_hop, inside_ip);
}

// Sends a translated packet that is longer than the WAN link takes as
// fragments (RFC 791): as many 1500-byte packets as needed and a last, shorter
// one. Each is a buffer of its own, filled by copy, so the rule of one frame
// in one unshared buffer holds for them too. The identification is the
// sender's. A packet that is itself a fragment (of a datagram a jumbo LAN
// host cut at its own MTU) is cut further: its pieces continue at its offset,
// and the last one says "more fragments" when it did. The caller checked:
// one segment, a header without options.
void Worker::fragment_out(rte_mbuf* m, const Pkt& p, unsigned up, rte_be32_t next_hop, rte_be32_t inside_ip) {
    const unsigned payload = rte_be_to_cpu_16(ld16(p.ip + IPH_TOTLEN)) - 20, step = (WAN_MTU - 20) & ~7u;
    const unsigned was = rte_be_to_cpu_16(ld16(p.ip + IPH_FRAG)), base = was & 0x1fff, more = was & 0x2000;
    st.frag_out++;
    for (unsigned off = 0; off < payload; off += step) {
        const unsigned len = RTE_MIN(step, payload - off), frame = RTE_MAX(ETH + 20 + len, 60u);
        rte_mbuf* f = rte_pktmbuf_alloc(sh_.pool);
        auto* d = f ? reinterpret_cast<uint8_t*>(rte_pktmbuf_append(f, static_cast<uint16_t>(frame))) : nullptr;
        if (!d) {  // the fragments already sent are of no use to the receiver without this one
            rte_pktmbuf_free(f);
            st.tx_drop++;
            break;
        }
        std::memcpy(d, rte_pktmbuf_mtod(m, const uint8_t*), ETH + 20);
        uint8_t* ip = d + ETH;
        put<uint16_t>(ip + IPH_TOTLEN, rte_cpu_to_be_16(static_cast<uint16_t>(20 + len)));
        put<uint16_t>(ip + IPH_FRAG,
                      rte_cpu_to_be_16(static_cast<uint16_t>((base + (off >> 3)) | (off + len < payload ? 0x2000 : more))));
        put<uint16_t>(ip + IPH_CSUM, 0);
        put<uint16_t>(ip + IPH_CSUM, static_cast<uint16_t>(~rte_raw_cksum(ip, 20)));
        std::memcpy(ip + 20, p.ip + 20 + off, len);
        std::memset(ip + 20 + len, 0, frame - (ETH + 20 + len));  // a last fragment may be shorter than the smallest frame
        f->port = m->port;
        emit(f, WAN, up, next_hop, inside_ip);
    }
    rte_pktmbuf_free(m);
}

// A fragment that passed the address checks of ip4_in (frag.hpp).
//
// The NIC cannot steer fragments to the owner of their flow: only the first
// one has the ports, and the X710 hashes every fragment, the first included,
// by its addresses alone. So all the fragments of a datagram arrive on one
// worker, the one the NIC picks for a packet without ports: the same as for
// ICMP on the LAN port, and the queue of the public address on the WAN port.
// `rss_mismatch` counts a fragment the NIC put anywhere else.
//
// The first fragment is an ordinary packet from there on (route4): handed
// to its owner when that is another worker, translated, forwarded. The later
// ones follow it (frag_later). Fragments of TCP, UDP and echo are followed;
// the first fragment of anything else is refused by route4.
//
// Between two LAN networks (to >= 0) it is the same without a translation:
// the first fragment goes to the worker that keeps the flow (lan4), the later
// ones after it.
void Worker::frag_in(rte_mbuf* m, const Pkt& p, Side side, bool from_nic, int to) {
    // A reassembled IPv4 packet must fit the 16-bit total length, including its header.
    const unsigned offset = (rte_be_to_cpu_16(ld16(p.ip + IPH_FRAG)) & 0x1fff) * 8u;
    if (offset + rte_be_to_cpu_16(ld16(p.ip + IPH_TOTLEN)) > 65535) return drop(m, st.unsupported);
    const FragKey k{ld32(p.ip + IPH_SRC), ld32(p.ip + IPH_DST), ld16(p.ip + 4), p.ip[IPH_PROTO],
                    static_cast<uint8_t>(link_of(side, m->vlan_tci))};
    if (from_nic) {
        // With the hash, the queue the model derives from it; without one, on
        // a port that steers, the queue the fragment was in fact found on.
        const unsigned want = side == LAN ? sh_.steer.inside(k.src, 0) : sh_.steer.pub[m->vlan_tci][0];
        if ((m->ol_flags & RTE_MBUF_F_RX_RSS_HASH) ? sh_.steer.queue_of(side, m->hash.rss) != want
                                                   : sh_.steer.nic[port_of(m, side)] && id != want)
            st.rss_mismatch++;
    }
    if (ld16(p.ip + IPH_FRAG) & RTE_BE16(0x1fff)) return frag_later(m, p, k, side, from_nic);
    first_frag_ = &k;
    // Who handed it over, when another worker did: the one to tell when it
    // is accepted. (Not for a hairpinned one, which comes through here a
    // second time under another key, from this worker itself.)
    frag_from_ = ring_from_;
    ring_from_ = id;
    if (to >= 0) lan4(m, p, static_cast<unsigned>(to), from_nic);
    else route4(m, p, side, from_nic);  // a hairpinned one comes through here a second time, from within
    first_frag_ = nullptr;
    if (unlikely(nfheld_)) frag_release(k);  // the fragments that came before it go right behind it
}

void Worker::frag_translated(rte_be32_t addr, unsigned up, unsigned via) {
    FragEntry& e = frag_accepted();
    e.addr = addr;
    e.up = static_cast<uint8_t>(up);
    e.via = static_cast<uint8_t>(via);
}

// The first fragment being processed was accepted, and this worker sends it:
// the datagram is kept (frag.hpp), with this worker as the one that sends its
// later fragments, and the worker that handed the fragment over is told.
FragEntry& Worker::frag_accepted() {
    const FragKey& k = *first_frag_;
    FragEntry& e = frags_.keep(k, now_);
    e.owner = static_cast<uint8_t>(id);
    e.translated = true;
    st.frag_fwd++;
    if (frag_from_ != id) frag_note(&k, sizeof k, frag_from_);
    return e;
}

// Tells the worker that handed over the first fragment of a datagram that it
// was accepted here. That worker receives every fragment of the datagram
// from the NIC and remembered where the first one went before anyone knew
// what would become of it; with this it keeps that memory where first
// fragments that belong to nothing cannot push it out (frag.hpp). A few bytes
// in a buffer, counted in `frag_note`, never a packet of the traffic.
void Worker::frag_note(const void* key, unsigned len, unsigned to) {
    rte_mbuf* m = rte_pktmbuf_alloc(sh_.pool);
    auto* d = m ? reinterpret_cast<uint8_t*>(rte_pktmbuf_append(m, static_cast<uint16_t>(ETH + len))) : nullptr;
    if (!d) return rte_pktmbuf_free(m);
    std::memset(d, 0, ETH);
    reinterpret_cast<rte_ether_hdr*>(d)->ether_type = BE_FRAG_NOTE;
    std::memcpy(d + ETH, key, len);  // the length says which: a FragKey or a Frag6Key
    m->port = sh_.cfg.lan[0].dev;
    st.frag_note++;
    Buf& b = hob_[to];
    b.p[b.n++] = m;
    if (b.n == RTE_DIM(b.p)) flush_handoff(to);
}

// The owner of a datagram says it accepted the first fragment this worker
// handed to it. Not when a newer datagram came under the same key meanwhile
// and went to another worker: the note is about the older one.
void Worker::frag_note_in(rte_mbuf* m, unsigned from) {
    FragKey k;
    Frag6Key k6;
    const unsigned len = rte_pktmbuf_data_len(m);
    const bool ok = len == ETH + sizeof k, ok6 = len == ETH + sizeof k6;
    if (ok) std::memcpy(&k, rte_pktmbuf_mtod_offset(m, const uint8_t*, ETH), sizeof k);
    if (ok6) std::memcpy(&k6, rte_pktmbuf_mtod_offset(m, const uint8_t*, ETH), sizeof k6);
    rte_pktmbuf_free(m);
    if (ok6) return frag6_note_in(k6, from);
    if (!ok) return;
    const FragEntry* seen = frags_.seen(k, now_);
    if (seen && seen->owner != from) return;
    frags_.keep(k, now_).owner = static_cast<uint8_t>(from);
    // Fragments held because nothing was known of the datagram any more follow now.
    if (unlikely(nfheld_)) frag_release(k);
}

// A fragment other than the first. It has no ports and no checksum of its
// own beyond the IP header's: the checksum of the datagram is in the first
// fragment and was corrected there for the whole translation. So all it
// needs is the new address.
//   - This worker translated the first fragment: same address, same way out.
//   - Another worker owns the datagram: handed to it.
//   - The first fragment has not come yet (possible only where the NIC
//     delivers, not for a fragment handed over): held for it.
//   - The first fragment was refused here, or came too long ago: dropped.
void Worker::frag_later(rte_mbuf* m, const Pkt& p, const FragKey& k, Side side, bool from_nic) {
    const Config& c = sh_.cfg;
    FragEntry* e = frags_.find(k, now_);
    if (e && e->translated) {
        if (p.ip[IPH_TTL] <= 1) return drop(m, st.ttl);
        st.frag_fwd++;
        if (e->lan) {  // between two LAN networks: as it is
            ip_dec_ttl(p.ip);
            st.lan_fwd++;
            return emit_lan(m, k.dst);
        }
        const rte_be32_t to = e->addr;  // e is not used past this point: the calls below may reuse its place
        const unsigned up = e->up, via = e->via;
        csum_replace32(p.ip + IPH_CSUM, side == LAN ? k.src : k.dst, to);
        put(p.ip + (side == LAN ? IPH_SRC : IPH_DST), to);
        ip_dec_ttl(p.ip);
        if (side == WAN) return emit_in(m, m->vlan_tci, to, via);
        if (const int hair = c.nat_up(k.dst); hair >= 0) {  // hairpin, as nat_out does
            st.hairpin++;
            m->port = c.wan[hair].dev;
            m->vlan_tci = static_cast<uint16_t>(hair);
            return ip4_in(m, WAN);
        }
        return wan_out(m, p, up, c.wan[up].next_hop(k.dst), k.src);
    }
    if (e && e->owner != id) return pass(e->owner, m, side, from_nic);
    if (e || !from_nic) return drop(m, st.frag);
    HeldFrag& h = frag_hold(m);
    h.v6 = false;
    h.k = k;
}

// Anyone can send later fragments of datagrams that do not exist, and each
// is held for a second. When all the places are taken the oldest goes, not
// the newcomer: a fragment that came before its first one waits for a packet
// that is a few packets behind it, so the youngest are the ones worth
// keeping, and what does not exist only pushes out what waited longest.
Worker::HeldFrag& Worker::frag_hold(rte_mbuf* m) {
    if (!nfheld_) fheld_next_ = now_ + 100;
    if (nfheld_ == FRAG_HOLD) {
        drop(fheld_at(0).m, st.frag);
        fheld_head_ = (fheld_head_ + 1) % FRAG_HOLD;
        nfheld_--;
    }
    HeldFrag& h = fheld_at(nfheld_++);
    h.m = m;
    h.since = now_;
    st.frag_wait++;
    return h;
}

// The first fragment of a datagram has been dealt with: the fragments of it
// that were held go the same way now, in the order they came.
void Worker::frag_release(const FragKey& k) {
    rte_mbuf* go[FRAG_HOLD];
    unsigned n = 0, keep = 0;
    for (unsigned i = 0; i < nfheld_; i++) {
        HeldFrag& h = fheld_at(i);
        if (!h.v6 && h.k == k) go[n++] = h.m;
        else fheld_at(keep++) = h;
    }
    nfheld_ = keep;
    for (unsigned i = 0; i < n; i++) {
        Pkt p;
        if (!parse(go[i], p)) drop(go[i], st.bad_ip);
        else frag_later(go[i], p, k, k.side ? WAN : LAN, false);
    }
}

void Worker::frag_expire(uint64_t now) {
    if (!nfheld_ || now < fheld_next_) return;
    fheld_next_ = now + 100;
    unsigned keep = 0;
    for (unsigned i = 0; i < nfheld_; i++) {
        HeldFrag& h = fheld_at(i);
        if (now - h.since >= FRAG_HOLD_MS) drop(h.m, st.frag);
        else fheld_at(keep++) = h;
    }
    nfheld_ = keep;
}

// Inbound, in this order: a session of a dynamic mapping; a new session on a
// mapping when filtering is endpoint-independent or the mapping is pinned
// (its host asked for it: portmap.cpp); a port forward; the DMZ host. Forwarded ports are never in a pool, so the first two and the third
// cannot both apply.
void Worker::nat_in(rte_mbuf* m, const Pkt& p, const Flow& f) {
    const Config& c = sh_.cfg;
    const unsigned up = m->vlan_tci;  // the uplink it came in by
    uint16_t pp = rte_be_to_cpu_16(f.key_port);
    const PubRef pub = pub_ref(up, pp);
    rte_be32_t rip = ld32(p.ip + IPH_SRC);
    rte_be16_t rport = f.proto == P_ICMP ? 0 : ld16(p.l4);
    const Mapping* map = nat.mapping(f.proto, pub);
    if (map) {
        Session* s = nat.session(f.proto, pub, rip, rport, false, now_, hint_->s);
        if (!s && (c.eif || map->pinned)) {  // a new flow from outside: the rules decide
            if (!fw_pass(FW_IN, f.proto, rip, rport, map->inside_ip, map->inside_port, up)) return rte_pktmbuf_free(m);
            if (!(s = nat.session(f.proto, pub, rip, rport, true, now_, nullptr, true)))
                return drop(m, nat.outside_full() ? st.in_limit : st.filtered);
        }
        if (s) {
            nat.touch(*s, false, p.l4, now_);
            rte_be32_t inside_ip = map->inside_ip;
            if (unlikely(first_frag_)) frag_translated(inside_ip, up, s->lan_net);
            rewrite(p.ip, p.l4, p.l4_len, f.proto, true, inside_ip, map->inside_port, true);
            return emit_in(m, up, inside_ip, s->lan_net);
        }
    }
    // The answer of the DHCP server to a renewal comes to the address of the
    // uplink: the client's, before the DMZ host or anything else (dhcp.cpp).
    if (unlikely(pp == DHCP_CLIENT_PORT) && f.proto == P_UDP && c.wan[up].dhcp) return ctl_pass(m);
    rte_be32_t host;
    uint16_t port;
    StaticNat::Kind fixed = c.snat.active() ? c.snat.in(up, f.proto, pp, host, port) : StaticNat::NONE;
    if (fixed == StaticNat::NONE || fixed == StaticNat::CLASH) return drop(m, map || fixed ? st.filtered : st.no_mapping);
    if (!fw_pass(FW_IN, f.proto, rip, rport, host, rte_cpu_to_be_16(port), up)) return rte_pktmbuf_free(m);
    count_static(fixed);
    if (unlikely(first_frag_)) frag_translated(host, up);
    rewrite(p.ip, p.l4, p.l4_len, f.proto, true, host, rte_cpu_to_be_16(port), true);
    emit(m, LAN, up, host, host);
}

// Translates an ICMP error: the outer header and the quoted packet inside it.
// Errors never create state and never refresh timers. One about a dynamic
// mapping is accepted only when it refers to an existing session. A forward
// and the DMZ host have no sessions: an error about one of their flows is
// accepted when the rules would accept a packet of that flow coming the same
// way as the error.
void Worker::icmp_err(rte_mbuf* m, const Pkt& p, const Flow& f, Side side) {
    const Config& c = sh_.cfg;
    unsigned tot = rte_be_to_cpu_16(ld16(p.ip + IPH_TOTLEN));
    unsigned icmp_len = tot - static_cast<unsigned>(p.l4 - p.ip);
    if (icmp_len > p.l4_len) return drop(m, st.unsupported);  // not in one segment
    uint8_t* in = p.l4 + 8;
    uint8_t* il4 = in + (in[0] & 0xf) * 4;
    unsigned avail = p.l4_len - static_cast<unsigned>(il4 - p.l4);
    // The quoted packet travelled the other way: on the WAN side we sent it
    // (public source, remote destination), on the LAN side we delivered it.
    rte_be32_t rip = ld32(in + (side == WAN ? IPH_DST : IPH_SRC));
    rte_be16_t rport = f.proto == P_ICMP ? 0 : ld16(il4 + (side == WAN ? 2 : 0));
    StaticNat::Kind fixed = StaticNat::NONE;

    if (side == WAN) {
        const unsigned up = m->vlan_tci;
        uint16_t pp = rte_be_to_cpu_16(f.key_port);
        const PubRef pub = pub_ref(up, pp);
        const Mapping* map = nat.mapping(f.proto, pub);
        rte_be32_t inside_ip;
        rte_be16_t inside_port;
        unsigned via = NO_NET;  // the LAN network the flow of the error uses
        if (const Session* s = map ? nat.session(f.proto, pub, rip, rport, false, now_) : nullptr) {
            inside_ip = map->inside_ip;
            inside_port = map->inside_port;
            via = s->lan_net;
        } else {
            uint16_t port;
            if (c.snat.active()) fixed = c.snat.in(up, f.proto, pp, inside_ip, port);
            if (fixed == StaticNat::NONE || fixed == StaticNat::CLASH)
                return drop(m, map || fixed ? st.filtered : st.no_mapping);
            inside_port = rte_cpu_to_be_16(port);
            if (!fw_pass(FW_IN, f.proto, rip, rport, inside_ip, inside_port, up)) return rte_pktmbuf_free(m);
            count_static(fixed);
        }
        rewrite(in, il4, avail, f.proto, false, inside_ip, inside_port);
        csum_replace32(p.ip + IPH_CSUM, ld32(p.ip + IPH_DST), inside_ip);
        put(p.ip + IPH_DST, inside_ip);
        ip_dec_ttl(p.ip);
        put<uint16_t>(p.l4 + ICMP_CSUM, 0);
        put<uint16_t>(p.l4 + ICMP_CSUM, static_cast<uint16_t>(~rte_raw_cksum(p.l4, icmp_len)));
        st.icmp_err++;
        return emit_in(m, up, inside_ip, via);
    }
    uint16_t pp = 0;
    unsigned up = 0;
    if (c.snat.active()) fixed = c.snat.out(f.proto, f.key_ip, rte_be_to_cpu_16(f.key_port), pp, up);
    if (fixed == StaticNat::CLASH) return drop(m, st.filtered);
    if (fixed != StaticNat::NONE) {
        if (!fw_pass(FW_OUT, f.proto, f.key_ip, f.key_port, rip, rport, up)) return rte_pktmbuf_free(m);
        count_static(fixed);
    } else {
        const PubRef pub = nat.find_out(f.proto, f.key_ip, f.key_port);
        if (!pub) return drop(m, st.no_mapping);
        if (!nat.session(f.proto, pub, rip, rport, false, now_)) return drop(m, st.filtered);
        pp = ref_port(pub);
        up = ref_up(pub);
    }
    const Uplink& ul = c.wan[up];
    rewrite(in, il4, avail, f.proto, true, ul.nat_ip, rte_cpu_to_be_16(pp));
    csum_replace32(p.ip + IPH_CSUM, ld32(p.ip + IPH_SRC), ul.nat_ip);
    put(p.ip + IPH_SRC, ul.nat_ip);
    ip_dec_ttl(p.ip);
    put<uint16_t>(p.l4 + ICMP_CSUM, 0);
    put<uint16_t>(p.l4 + ICMP_CSUM, static_cast<uint16_t>(~rte_raw_cksum(p.l4, icmp_len)));
    st.icmp_err++;
    emit(m, WAN, up, ul.next_hop(ld32(p.ip + IPH_DST)), f.key_ip);
}

// Answers a ping addressed to the router itself, in place.
void Worker::local_echo(rte_mbuf* m, const Pkt& p, Side side) {
    uint16_t o = ld16(p.l4);
    p.l4[ICMP_TYPE] = 0;
    csum_replace16(p.l4 + ICMP_CSUM, o, ld16(p.l4));
    rte_be32_t src = ld32(p.ip + IPH_SRC), dst = ld32(p.ip + IPH_DST);
    put(p.ip + IPH_SRC, dst);
    put(p.ip + IPH_DST, src);
    o = ld16(p.ip + IPH_TTL);
    p.ip[IPH_TTL] = 64;
    csum_replace16(p.ip + IPH_CSUM, o, ld16(p.ip + IPH_TTL));
    auto* eth = rte_pktmbuf_mtod(m, rte_ether_hdr*);
    eth->dst_addr = eth->src_addr;
    eth->src_addr = mac_of(m, side);
    st.local_echo++;
    tx(side, m);
}

// The ICMP errors the router sends of its own are limited to 100 per second
// per worker, IPv4 and IPv6 together.
bool Worker::icmp_allowed() {
    if (now_ - te_window_ >= 1000) { te_window_ = now_; te_count_ = 0; }
    return te_count_++ < 100;
}

// An ICMP error about a packet, back to its sender, with the header of the
// packet and the first 8 bytes behind it: Time Exceeded (type 11), or
// "fragmentation needed" (type 3 code 4) with the MTU of the link the packet
// did not fit.
void Worker::icmp_reply(rte_mbuf* orig, const Pkt& p, Side side, uint8_t type, uint8_t code, uint16_t mtu) {
    if (!icmp_allowed()) return;
    unsigned quote = static_cast<unsigned>(p.l4 - p.ip) + RTE_MIN(p.l4_len, 8u);
    unsigned len = ETH + 20 + 8 + quote;
    rte_mbuf* m = rte_pktmbuf_alloc(sh_.pool);
    if (!m) return;
    m->vlan_tci = orig->vlan_tci;  // back on the network it came from
    auto* d = reinterpret_cast<uint8_t*>(rte_pktmbuf_append(m, static_cast<uint16_t>(RTE_MAX(len, 60u))));
    if (!d) return rte_pktmbuf_free(m);
    std::memset(d, 0, RTE_MAX(len, 60u));
    auto* eth = reinterpret_cast<rte_ether_hdr*>(d);
    eth->dst_addr = rte_pktmbuf_mtod(orig, rte_ether_hdr*)->src_addr;
    eth->src_addr = mac_of(orig, side);
    eth->ether_type = BE_IPV4;
    uint8_t* ip = d + ETH;
    ip[0] = 0x45;
    put<uint16_t>(ip + IPH_TOTLEN, rte_cpu_to_be_16(static_cast<uint16_t>(20 + 8 + quote)));
    ip[IPH_TTL] = 64;
    ip[IPH_PROTO] = IPPROTO_ICMP;
    put(ip + IPH_SRC, net_of(orig, side).ip);
    put(ip + IPH_DST, ld32(p.ip + IPH_SRC));
    put<uint16_t>(ip + IPH_CSUM, static_cast<uint16_t>(~rte_raw_cksum(ip, 20)));
    uint8_t* ic = ip + 20;
    ic[ICMP_TYPE] = type;
    ic[1] = code;
    put<uint16_t>(ic + 6, rte_cpu_to_be_16(mtu));
    std::memcpy(ic + 8, p.ip, quote);
    put<uint16_t>(ic + ICMP_CSUM, static_cast<uint16_t>(~rte_raw_cksum(ic, 8 + quote)));
    tx(side, m);
}

// Last step for a forwarded packet: resolve the next hop, write the Ethernet
// header, then either transmit or pass to the shaper. A packet whose next hop
// is not resolved yet is held (hold) and sent when the answer comes.
void Worker::emit(rte_mbuf* m, Side side, unsigned up, rte_be32_t next_hop, rte_be32_t inside_ip) {
    emit_any(m, side, up, next_hop, inside_ip, NO_NET);
}

// The same for a translated packet to a LAN host. via: the LAN network the
// flow of the packet uses, when it is known (lan_via).
void Worker::emit_in(rte_mbuf* m, unsigned up, rte_be32_t host, unsigned via) { emit_any(m, LAN, up, host, host, via); }

inline void Worker::emit_any(rte_mbuf* m, Side side, unsigned up, rte_be32_t next_hop, rte_be32_t inside_ip, unsigned via) {
    const Config& c = sh_.cfg;
    if (side == LAN) {  // the LAN network of the next hop decides the port and the tag
        int net = c.lan_of(next_hop);
        if (net < 0) return drop(m, st.not_for_us);
        if (unlikely(c.twins)) net = static_cast<int>(lan_via(static_cast<unsigned>(net), via, next_hop));
        m->vlan_tci = static_cast<uint16_t>(net);
    } else if (unlikely(rte_pktmbuf_pkt_len(m) > ETH + WAN_MTU)) {
        // Nothing longer than the WAN link takes is ever given to a WAN
        // port. What nat_out did not see: a long ICMP error from a LAN host.
        return drop(m, st.too_big);
    } else {
        m->vlan_tci = static_cast<uint16_t>(up);
    }
    bool shape = sh_.shape[id][side] && c.wan[up].shape_bps[side] && (!c.shape_host || c.shape_host == inside_ip);
    rte_ether_addr mac;
    bool want_req;
    bool ok = sh_.neigh.lookup(link_of(side, m->vlan_tci), next_hop, mac, now_, want_req);
    if (want_req) send_arp_req(side, m->vlan_tci, next_hop);
    if (!ok) {
        In6 hop{};
        put(hop.b, next_hop);
        return hold(m, side, hop, false, shape, up);
    }
    // The packets that waited for this neighbour leave before this one.
    if (nwait_ && sh_.neigh_version() != wait_seen_) release_waiting();
    finish(m, side, mac, false, shape, up);
}

// The LAN network to send to a host by, when the subnet of the host may be
// on several ports of one link (Config::twins). `seg` is the first network
// with that subnet. A host of such a link has a gateway on each port, and
// chooses for each thing it sends:
//   - via, the network its last packet of the flow at hand came in on (a
//     session keeps it: Session::lan_net), when there is one;
//   - else the network on which it last spoke to the router itself (an ARP
//     request for one of the router's addresses, or its answer to one of
//     the router's): a forward, the DMZ host, a flow opened from outside, a
//     packet from another LAN network;
//   - else the first one. Any of them reaches the host: they are one link.
// Not on the path of a router whose LAN subnets have a port each.
unsigned Worker::lan_via(unsigned seg, unsigned via, rte_be32_t host) {
    const Config& c = sh_.cfg;
    if (via < c.nlan && c.lan[via].has(host)) return via;
    const unsigned heard = sh_.neigh.net_of(link_of(LAN, seg), host);
    return heard < c.nlan && c.lan[heard].has(host) ? heard : seg;
}

// A function of its own, so that emit stays what it was for the translated
// packets: part of the code of each of its callers.
void Worker::emit_lan(rte_mbuf* m, rte_be32_t next_hop) {
    int net = sh_.cfg.lan_of(next_hop);
    if (net < 0) return drop(m, st.not_for_us);
    if (unlikely(sh_.cfg.twins)) net = static_cast<int>(lan_via(static_cast<unsigned>(net), NO_NET, next_hop));
    m->vlan_tci = static_cast<uint16_t>(net);
    rte_ether_addr mac;
    bool want_req;
    const bool ok = sh_.neigh.lookup(link_of(LAN, m->vlan_tci), next_hop, mac, now_, want_req);
    if (want_req) send_arp_req(LAN, m->vlan_tci, next_hop);
    if (!ok) {
        In6 hop{};
        put(hop.b, next_hop);
        return hold(m, LAN, hop, false, false, 0);
    }
    if (nwait_ && sh_.neigh_version() != wait_seen_) release_waiting();
    finish(m, LAN, mac, false, false, 0);
}

// Writes the Ethernet addresses of a forwarded packet and sends it, through
// the shaper of its uplink when its direction is shaped there. The shaper
// core finds the uplink and the port to send on in the buffer.
void Worker::finish(rte_mbuf* m, Side side, const rte_ether_addr& mac, bool v6, bool shape, unsigned up) {
    auto* eth = rte_pktmbuf_mtod(m, rte_ether_hdr*);
    eth->dst_addr = mac;
    eth->src_addr = mac_of(m, side);
    if (!shape) return tx(side, m);
    const auto* ip = reinterpret_cast<const uint8_t*>(eth + 1);
    m->hash.usr = v6 ? flow_hash6(ip) : flow_hash(ip);
    m->port = net_of(m, side).dev;
    m->vlan_tci_outer = static_cast<uint16_t>(up);
    Buf& b = shb_[side];
    b.p[b.n++] = m;
    if (b.n == RTE_DIM(b.p)) flush_shape(side);
}

// Keeps a packet whose next hop has no usable neighbour entry; the request
// for it has just been sent. The packets stay with the worker that owns their
// flow, which sends them itself: nothing crosses to another core. When there
// is no room for that neighbour, keep its first packets. At the global
// limit retire the oldest packet so new neighbours can still be resolved.
void Worker::hold(rte_mbuf* m, Side side, const In6& hop, bool v6, bool shape, unsigned up) {
    unsigned same = 0;
    for (unsigned i = 0; i < nwait_ && same < WAIT_PER_HOP; i++)
        same += wait_[i].v6 == v6 && wait_[i].side == side && wait_[i].m->vlan_tci == m->vlan_tci && wait_[i].hop == hop;
    if (same == WAIT_PER_HOP) return drop(m, st.neigh_miss);
    if (nwait_ == WAIT_SLOTS) {
        drop(wait_[0].m, st.neigh_miss);
        std::move(wait_ + 1, wait_ + nwait_, wait_);
        --nwait_;
    }
    // wait_seen_ is left as it is: it is older than the lookup that just
    // failed, so an answer that arrives from now on cannot be missed.
    if (!nwait_) wait_next_ = now_ + WAIT_CHECK_MS;
    wait_[nwait_++] = Wait{m, now_, hop, side, v6, shape, static_cast<uint8_t>(up)};
    st.neigh_wait++;
}

// Looks up the neighbour of every held packet again: those whose neighbour
// has answered are sent, in the order they came; those held for WAIT_MS are
// dropped. The lookup is also what repeats the request, once per second.
void Worker::release_waiting() {
    wait_seen_ = sh_.neigh_version();  // read before the lookups: an answer that comes during them is seen next time
    wait_next_ = now_ + WAIT_CHECK_MS;
    unsigned keep = 0;
    for (unsigned i = 0; i < nwait_; i++) {
        const Wait w = wait_[i];
        const unsigned net = w.m->vlan_tci, link = link_of(w.side, net);
        rte_ether_addr mac;
        bool want_req, ok;
        if (w.v6) {
            ok = sh_.neigh6.lookup(link, w.hop, mac, now_, want_req);
            if (want_req) send_ns(w.side, net, w.hop);
        } else {
            ok = sh_.neigh.lookup(link, ld32(w.hop.b), mac, now_, want_req);
            if (want_req) send_arp_req(w.side, net, ld32(w.hop.b));
        }
        if (ok) finish(w.m, w.side, mac, w.v6, w.shape, w.up);
        else if (now_ - w.since >= WAIT_MS) drop(w.m, st.neigh_miss);
        else wait_[keep++] = w;
    }
    nwait_ = keep;
}

// Called once per loop. Costs one comparison while nothing is held; while
// something is, the tables are read again only when one of them has learnt
// an address or WAIT_CHECK_MS have passed.
void Worker::retry_waiting(uint64_t now) {
    if (!nwait_ || (now < wait_next_ && sh_.neigh_version() == wait_seen_)) return;
    now_ = now;
    release_waiting();
}

void Worker::pass(unsigned owner, rte_mbuf* m, Side side, bool from_nic) {
    st.handoff++;
    if (side == WAN && from_nic) st.handoff_wan++;
    Buf& b = hob_[owner];
    b.p[b.n++] = m;
    if (b.n == RTE_DIM(b.p)) flush_handoff(owner);
}

void Worker::flush_tx(unsigned port) {
    Buf& b = txb_[port];
    if (!b.n) return;
    const Port& pt = sh_.cfg.ports[port];
    uint16_t n = sh_.tag(pt.side, b.p, static_cast<uint16_t>(b.n));
    uint16_t sent = sh_.tx(sh_.tx_ctx, pt.id, static_cast<uint16_t>(id), b.p, n);
    st.tx += sent;
    st.tx_drop += b.n - sent;
    if (sent < n) rte_pktmbuf_free_bulk(b.p + sent, n - sent);
    b.n = 0;
}

// The worker never waits for the shaper or for another worker: what does not
// fit in the ring is dropped, so one slow consumer cannot stall RX.
void Worker::flush_shape(Side side) {
    Buf& b = shb_[side];
    if (!b.n) return;
    // Tagged here, not after the shaper: the shaper then measures the frame as it is sent.
    unsigned n = sh_.tag(side, b.p, static_cast<uint16_t>(b.n));
    unsigned q = rte_ring_sp_enqueue_burst(sh_.shape[id][side], reinterpret_cast<void**>(b.p), n, nullptr);
    st.shaped += q;
    st.shape_drop += b.n - q;
    if (q < n) rte_pktmbuf_free_bulk(b.p + q, n - q);
    b.n = 0;
    sh_.wake(WAIT_SHAPER);
}

void Worker::flush_handoff(unsigned to) {
    Buf& b = hob_[to];
    if (!b.n) return;
    unsigned q = rte_ring_sp_enqueue_burst(sh_.handoff[id][to], reinterpret_cast<void**>(b.p), b.n, nullptr);
    if (q < b.n) {
        st.handoff_drop += b.n - q;
        rte_pktmbuf_free_bulk(b.p + q, b.n - q);
    }
    b.n = 0;
    sh_.wake(to);
}

unsigned Worker::drain_handoff(uint64_t now) {
    now_ = now;
    rte_mbuf* pk[BURST];
    unsigned took = 0;
    for (unsigned from = 0; from < sh_.nworkers; from++) {
        if (from == id) continue;
        unsigned n = rte_ring_sc_dequeue_burst(sh_.handoff[from][id], reinterpret_cast<void**>(pk), BURST, nullptr);
        took += n;
        for (unsigned i = 0; i < n; i++) {
            Side side = sh_.cfg.side_of(pk[i]->port);
            const rte_be16_t type = rte_pktmbuf_mtod(pk[i], rte_ether_hdr*)->ether_type;
            ring_from_ = from;
            if (type == BE_IPV6) ip6_in(pk[i], side);
            else if (likely(type != BE_LAN_NOTE && type != BE_FRAG_NOTE)) ip4_in(pk[i], side);
            else if (type == BE_LAN_NOTE) lan_note_in(pk[i]);  // not a packet: word from the other half of a flow between LAN networks
            else frag_note_in(pk[i], from);                    // nor this: the owner of a datagram accepted its first fragment
        }
    }
    ring_from_ = id;
    return took;
}

// The two tests are here, not left to the functions: with the wake-up in
// them the compiler no longer puts them inline, and a round of a worker that
// passes nothing on would pay six calls for nothing (1 instruction a packet).
void Worker::flush() {
    for (unsigned w = 0; w < sh_.nworkers; w++)
        if (hob_[w].n) flush_handoff(w);
    for (Side s : {LAN, WAN})
        if (shb_[s].n) flush_shape(s);
    for (unsigned p = 0; p < sh_.cfg.nports; p++) flush_tx(p);
}

unsigned Worker::poll(uint64_t now) {
    rte_mbuf* pk[BURST];
    const Config& c = sh_.cfg;
    unsigned took = 0;
    sync();
    for (unsigned p = 0; p < c.nports; p++) {
        unsigned n = rte_eth_rx_burst(c.ports[p].id, static_cast<uint16_t>(id), pk, BURST);
        took += n;
        burst(pk, n, now);
        if (id == 0 && sh_.rx_extra[p]) {
            n = rte_eth_rx_burst(c.ports[p].id, static_cast<uint16_t>(sh_.nworkers), pk, BURST);
            took += n;
            burst(pk, n, now);
        }
    }
    took += drain_handoff(now);
    lan_retry(now);
    retry_waiting(now);
    frag_expire(now);
    tick(now);
    flush();
    nat.expire(now);
    fw6.expire(now);
    lan.expire(now);
    if (unlikely(reviewing())) review(now);
    return took;
}

// The expiry of a table goes one step forward per millisecond a round sees
// (Nat::expire). A wait for an interrupt jumps over milliseconds: their steps
// are made here, so that a whole look at a table takes its 8 s on a worker
// that waits as on one that polls. A wait that came back late is not made up
// for beyond its longest time.
void Worker::expire_missed(uint64_t from, uint64_t to) {
    to = RTE_MIN(to, from + IDLE_WAIT_MAX_MS + 1);
    for (uint64_t t = from + 1; t < to; t++) {
        nat.expire(t);
        fw6.expire(t);
        lan.expire(t);
    }
}

void Worker::publish_stats(bool final) {
    WorkerSample s;
    s.st = st;
    s.id = id;
    s.sessions = nat.sessions_in_use();
    s.mappings = nat.mappings_in_use();
    s.pins = nat.pins_in_use();
    s.sessions6 = fw6.sessions_in_use();
    s.lan_sessions = lan.sessions_in_use();
    s.cut = nat.st.sess_cut + fw6.cut + lan.cut;
    s.doubted = nat.st.end_doubted + fw6.end_doubted;
    for (unsigned u = 0; u < sh_.cfg.nwan; u++) {
        s.mappings_on[u] = nat.mappings_on(u);
        for (int p = 0; p < P_COUNT; p++) {
            s.free_ports[u][p] = nat.free_ports(static_cast<Proto>(p), u);
            s.pool_ports[u][p] = nat.pool_ports(static_cast<Proto>(p), u);
        }
    }
    stats.publish(s, final);
}

int Worker::run() {
    const Config& c = sh_.cfg;
    now_ = clock_ms();
    if (id == 0) {  // resolve the gateways before the first packet needs them
        rte_ether_addr mac;
        bool want;
        for (unsigned u = 0; u < c.nwan; u++) {
            if (!c.wan[u].gw) continue;  // it comes with the lease
            sh_.neigh.lookup(link_of(WAN, u), c.wan[u].gw, mac, now_, want);
            if (want) send_arp_req(WAN, u, c.wan[u].gw);
        }
        if (c.v6 && !c.wan[c.up6].gw6.zero()) {
            sh_.neigh6.lookup(link_of(WAN, c.up6), c.wan[c.up6].gw6, mac, now_, want);
            if (want) send_ns(WAN, c.up6, c.wan[c.up6].gw6);
        }
    }
    sh_.in_run[id].store(true);
    // A round that took no packet in, neither from a port nor from another
    // worker, had nothing to do: after enough of them the loop sleeps between
    // two rounds (idle.hpp). Everything a round buffers it has sent by its
    // end, and the timers are looked at once a round, asleep or not.
    Idle idle(c.idle_sleep_us, clock_ns());
    if (idle.on()) idle_thread_setup();
    // Where the ports raise an interrupt for a received frame (Shared::intr),
    // the loop waits for one in place of the sleep: it says so and turns the
    // interrupts on (arm), goes round once more, and waits if that round
    // found nothing either. What comes in ends the wait; so does another
    // lcore that left it work (Shared::wake), and the time it is given, for
    // the timers. A worker that holds something (settled) sleeps as before.
    Waiter* const wt = sh_.intr && idle.on() ? &sh_.wait[id] : nullptr;
    bool armed = false;
    uint64_t next_stats = 0;
    while (!sh_.stop.load(std::memory_order_relaxed)) {
        // Worker 0 is about to write a change of the settings (Shared::change).
        if (const uint32_t seq = sh_.pause_seq.load(); unlikely(seq & 1)) wait_out(seq);
        const uint64_t ns = clock_ns(), now = ns / 1000000;
        alive_ms.store(now, std::memory_order_relaxed);
        const unsigned took = poll(now);
        if (unlikely(now >= next_stats)) {
            publish_stats();
            next_stats = now + STATS_INTERVAL_MS;
        }
        const uint64_t nap = idle.after_round(ns, took != 0);
        if (likely(!nap)) {
            if (unlikely(armed)) {  // the last look found work: back to polling
                wt->disarm();
                armed = false;
            }
            continue;
        }
        if (wt && settled()) {
            if (!armed) {
                wt->arm();
                armed = true;
                continue;  // the last look
            }
            const uint64_t t0 = clock_ns();
            const bool woken = wt->wait(IDLE_WAIT_MAX_MS);
            wt->disarm();
            armed = false;
            const uint64_t t1 = clock_ns();
            st.sleep_ns += t1 - t0;
            st.waits++;
            st.wait_woken += woken;
            expire_missed(now, t1 / 1000000);
            continue;
        }
        if (unlikely(armed)) {
            wt->disarm();
            armed = false;
        }
        const uint64_t t0 = clock_ns();
        idle_sleep(nap);
        st.sleep_ns += clock_ns() - t0;
    }
    if (armed) wt->disarm();
    sh_.in_run[id].store(false);
    if (id == 0 && c.dyn) {  // give back what the provider gave, where that is asked for
        release(clock_ms());
        flush();
    }
    if (dhcpd_ && dhcpd_->dirty) dhcpd_publish();  // the leases as they are at the end, for the file
    if (id == 0 && c.v6 && c.ra) {  // tell the LAN hosts this router is going away
        for (unsigned n = 0; n < c.nlan; n++) send_ra(n, 0);
        flush();
    }
    publish_stats(true);
    return 0;
}

}  // namespace nr
