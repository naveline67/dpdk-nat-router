// IPv6 part of the worker: neighbour discovery, router advertisements, and
// forwarding between the LAN prefix and the rest, behind a stateful firewall.
// Nothing is translated, so no checksum is touched on a forwarded packet.
//
// With several uplinks IPv6 uses one of them, Config::up6: the LAN prefixes
// are addresses of one provider, which another would not route back.
#include <netinet/in.h>

#include <rte_ethdev.h>

#include "worker.hpp"

namespace nr {

namespace {
constexpr unsigned ETH = sizeof(rte_ether_hdr);
constexpr rte_be16_t BE_IPV6 = RTE_BE16(RTE_ETHER_TYPE_IPV6);
constexpr unsigned IPV6_MIN_MTU = 1280;
constexpr uint16_t RA_LIFETIME_S = 1800;
const In6 ALL_NODES{{0xff, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1}};
const rte_ether_addr ALL_NODES_MAC{{0x33, 0x33, 0, 0, 0, 1}};

rte_ether_addr mac_at(const uint8_t* p) {
    rte_ether_addr a;
    std::memcpy(a.addr_bytes, p, RTE_ETHER_ADDR_LEN);
    return a;
}
}  // namespace

bool Worker::parse6(rte_mbuf* m, Pkt6& p) const {
    unsigned dl = rte_pktmbuf_data_len(m);
    if (dl < ETH + V6_HDR) return false;
    p.ip = rte_pktmbuf_mtod_offset(m, uint8_t*, ETH);
    if ((p.ip[0] >> 4) != 6) return false;
    unsigned plen = rte_be_to_cpu_16(ld16(p.ip + V6_PLEN));
    if (ETH + V6_HDR + plen > rte_pktmbuf_pkt_len(m)) return false;
    p.nh = p.ip[V6_NH];
    p.l4 = p.ip + V6_HDR;
    p.l4_len = RTE_MIN(plen, dl - ETH - V6_HDR);
    return true;
}

// Extracts the flow a packet belongs to, always written from the inside
// host's point of view. For an ICMPv6 error the flow is the one of the quoted
// packet, which travelled in the opposite direction.
bool Worker::flow6_of(const Pkt6& p, Side side, Flow6& f, bool between_lans) const {
    std::memset(&f, 0, sizeof f);
    const uint8_t* ip = p.ip;
    const uint8_t* l4 = p.l4;
    bool from_inside = side == LAN;  // is the source of the packet at hand the inside host?
    uint8_t nh = p.nh;
    if (nh == IPPROTO_ICMPV6) {
        if (p.l4_len < 8) return false;
        uint8_t type = l4[ICMP_TYPE];
        if (type >= I6_UNREACH && type <= I6_PARAM) {
            if (p.l4_len < 8 + V6_HDR + 8) return false;
            ip = l4 + 8;
            if ((ip[0] >> 4) != 6) return false;
            l4 = ip + V6_HDR;
            nh = ip[V6_NH];
            from_inside = !from_inside;
            f.err = true;
            if (nh == IPPROTO_ICMPV6 && l4[ICMP_TYPE] != (from_inside ? I6_ECHO_REQ : I6_ECHO_REP) &&
                !(between_lans && (l4[ICMP_TYPE] == I6_ECHO_REQ || l4[ICMP_TYPE] == I6_ECHO_REP)))
                return false;
        } else if (type != (from_inside ? I6_ECHO_REQ : I6_ECHO_REP) && !(between_lans && type == I6_ECHO_REP)) {
            return false;
        }
    }
    f.k.inside = ld6(ip + (from_inside ? V6_SRC : V6_DST));
    f.k.remote = ld6(ip + (from_inside ? V6_DST : V6_SRC));
    switch (nh) {
    case IPPROTO_TCP:
    case IPPROTO_UDP:
        // A quoted packet may be cut short, but its ports are always there.
        if (!f.err && p.l4_len < (nh == IPPROTO_TCP ? 20u : 8u)) return false;
        f.k.proto = nh == IPPROTO_TCP ? P_TCP : P_UDP;
        f.k.inside_port = ld16(l4 + (from_inside ? 0 : 2));
        f.k.remote_port = ld16(l4 + (from_inside ? 2 : 0));
        return true;
    case IPPROTO_ICMPV6:  // echo: the identifier plays the role of the inside port
        f.k.proto = P_ICMP;
        f.k.inside_port = ld16(l4 + ICMP_ID);
        return true;
    default:
        return false;
    }
}

// A packet to an address of the router that is not ICMPv6: the answer of a
// DHCPv6 server to the client (dhcp.cpp), or nothing the router listens to.
// Kept out of ip6_in, which every forwarded packet goes through.
void Worker::own6_other(rte_mbuf* m, const Pkt6& p, Side side) {
    if (side == WAN && sh_.cfg.wan[sh_.cfg.up6].dhcp6 && p.nh == IPPROTO_UDP && p.l4_len >= 8 &&
        ld16(p.l4 + 2) == RTE_BE16(DHCP6_CLIENT_PORT))
        return ctl_pass(m);
    drop(m, st.not_for_us);
}

void Worker::ip6_in(rte_mbuf* m, Side side, bool from_nic) {
    const Config& c = sh_.cfg;
    Pkt6 p;
    if (!parse6(m, p)) return drop(m, st.bad_ip);
    In6 src = ld6(p.ip + V6_SRC), dst = ld6(p.ip + V6_DST);
    if (src.multicast()) return drop(m, st.bad_ip);
    if (side == WAN && unlikely(m->vlan_tci != c.up6)) return drop(m, st.not_for_us);  // an uplink without IPv6
    const Uplink& u6 = c.wan[c.up6];

    if (from_nic) {  // a packet handed over by another worker has passed this already
        const rte_ether_addr& dmac = rte_pktmbuf_mtod(m, rte_ether_hdr*)->dst_addr;
        bool unicast = rte_is_same_ether_addr(&dmac, &mac_of(m, side));
        if (dst.multicast()) {
            // Of all multicast traffic only neighbour discovery concerns a router without multicast routing.
            if (p.nh == IPPROTO_ICMPV6 && (unicast || rte_is_multicast_ether_addr(&dmac))) return nd_in(m, p, side);
            return drop(m, st.not_for_us);
        }
        if (!unicast) return drop(m, st.not_for_us);
        // An address of the router: on the LAN any of them, whichever network the frame came from.
        if (dst == sh_.ll6[net_of(m, side).port] || (side == LAN && c.lan_ip6(dst)) || (u6.plen6 && dst == u6.ip6)) {
            if (p.nh != IPPROTO_ICMPV6 || p.l4_len < 8) return own6_other(m, p, side);
            if (p.l4[ICMP_TYPE] == I6_ECHO_REQ) {  // a ping to the router: from outside, the rules may refuse it
                if (side == WAN && fw6_judge(FW_IN, P_ICMP, src, 0, dst, 0) == V_DENY) return drop(m, st.fw_in);
                return echo6(m, p, side);
            }
            return nd_in(m, p, side);
        }
    }

    // Only two routes exist: the LAN prefixes on their LAN ports, everything else by the uplink.
    if (side == LAN) {
        // The source must belong to the network (the VLAN) the frame came in
        // on. A destination on another LAN network is reached only when the
        // networks are routed to each other (lan.cpp).
        const Net& net = net_of(m, LAN);
        if (!net.has6(src) || src == net.ip6) return drop(m, st.spoof);
        if (dst.link_local()) return drop(m, st.not_for_us);
        if (const int to = c.lan_of6(dst); to >= 0) {
            if (!c.lan_routing || static_cast<unsigned>(to) == m->vlan_tci || c.lan_ip6(dst)) return drop(m, st.not_for_us);
            return lan6(m, p, static_cast<unsigned>(to), from_nic);
        }
        // With jumbo frames on the LAN: a packet longer than the WAN link
        // takes is answered with Packet Too Big, by whichever worker has it
        // and before it creates any state. IPv6 routers do not fragment.
        if (unlikely(rte_pktmbuf_pkt_len(m) > ETH + WAN_MTU) &&
            !fits_wan(m, V6_HDR + rte_be_to_cpu_16(ld16(p.ip + V6_PLEN)))) {
            icmp6_error(m, p, LAN, I6_TOO_BIG, WAN_MTU);
            return drop(m, st.too_big);
        }
    } else {
        if (c.on_lan6(src)) return drop(m, st.spoof);
        if (src.zero() || src.link_local() || !c.on_lan6(dst) || c.lan_ip6(dst))
            return drop(m, st.not_for_us);
    }

    if (c.fw6) {
        if (p.nh == IPPROTO_FRAGMENT) return drop(m, st.frag);
        Flow6 f;
        if (!flow6_of(p, side, f)) return drop(m, st.unsupported);
        // ICMPv6 has no ports for the NIC to hash, so its owner comes from the
        // addresses alone, on both ports: echo needs no hand-off either way.
        bool ports = f.k.proto != P_ICMP;
        // A flow that has a session in this worker's table is this worker's:
        // only the owner of a flow opens one (below, after this very check).
        // The 36 table reads of owner6() are then for the packets without one.
        Session6* s = f.err ? nullptr : fw6.known(f.k, hint_->s6);
        unsigned owner = s ? id : sh_.steer.owner6(f.k.inside, f.k.remote, ports ? f.k.inside_port : 0, ports ? f.k.remote_port : 0);
        if (from_nic && !f.err && ports && sh_.steer.v6_nic[port_of(m, side)] && (m->ol_flags & RTE_MBUF_F_RX_RSS_HASH) &&
            sh_.steer.queue_of(side, m->hash.rss) != owner)
            st.rss_mismatch++;
        if (owner != id) return pass(owner, m, side, from_nic);
        if (p.ip[V6_HLIM] <= 1) return forward6(m, p, side);  // answered with Time Exceeded; creates no state
        if (f.err) {  // errors never create or refresh state
            // An error goes to the sender of what it quotes, and to nobody
            // else: without this, whoever knows a flow could write to any
            // address of the LAN under the cover of an error about it.
            if (!(ld6(p.ip + V6_DST) == (side == WAN ? f.k.inside : f.k.remote))) return drop(m, st.filtered);
            if (!fw6.find(f.k)) return drop(m, st.filtered);
            st.icmp_err++;
        } else {
            if (!s) s = fw6.find(f.k);
            if (!s) {
                // A new flow: the rules decide. Without a matching rule a LAN
                // host may open it and the outside may not. An allow rule lets
                // the outside open TCP and UDP flows; both directions of a
                // flow reach this worker whoever started it.
                uint16_t ip = rte_be_to_cpu_16(f.k.inside_port), rp = rte_be_to_cpu_16(f.k.remote_port);
                Proto pr = static_cast<Proto>(f.k.proto);
                if (side == LAN) {
                    if (fw6_judge(FW_OUT, pr, src, ip, dst, rp, m->vlan_tci) == V_DENY) return drop(m, st.fw_out);
                } else {
                    Verdict v = pr == P_ICMP ? V_NONE : fw6_judge(FW_IN, pr, src, rp, dst, ip);
                    if (v != V_ALLOW) return drop(m, v == V_DENY ? st.fw_in : st.filtered);
                }
                if (!(s = fw6.open(f.k, now_, side == WAN)))
                    return drop(m, side == WAN && fw6.outside_full() ? st.in_limit : st.no_session);
            }
            fw6.touch(*s, side == LAN, p.l4, now_);
        }
    }
    forward6(m, p, side);
}

void Worker::forward6(rte_mbuf* m, const Pkt6& p, Side from) {
    const Config& c = sh_.cfg;
    if (p.ip[V6_HLIM] <= 1) {
        if (from == LAN) icmp6_error(m, p, from, I6_TIME_EXCEEDED, 0);
        return drop(m, st.ttl);
    }
    p.ip[V6_HLIM]--;
    st.v6_fwd++;
    In6 dst = ld6(p.ip + V6_DST);
    if (from == WAN) return emit6(m, LAN, dst);
    const Uplink& u6 = c.wan[c.up6];
    emit6(m, WAN, u6.has6(dst) ? dst : u6.gw6);
}

// Neighbour discovery (RFC 4861) as far as this router needs it: answer
// solicitations for our addresses, learn from solicitations and
// advertisements, answer router solicitations on the LAN, and hand the
// provider's router advertisements to worker 0 when the gateway is to be
// learnt from them.
void Worker::nd_in(rte_mbuf* m, const Pkt6& p, Side side) {
    const Config& c = sh_.cfg;
    if (p.l4_len < 8) return drop(m, st.bad_ip);
    uint8_t type = p.l4[ICMP_TYPE];
    if (type < I6_RS || type > I6_NA) return drop(m, st.not_for_us);
    st.nd_rx++;
    // A hop limit of 255 proves the sender is on the link.
    if (p.l4_len != rte_be_to_cpu_16(ld16(p.ip + V6_PLEN)) || p.ip[V6_HLIM] != 255 || p.l4[1] != 0 ||
        csum6(p.ip, IPPROTO_ICMPV6, p.l4, p.l4_len) != 0)
        return drop(m, st.bad_ip);
    In6 src = ld6(p.ip + V6_SRC);
    const unsigned ni = m->vlan_tci;  // the network the message came in on
    const Net& net = net_of(m, side);
    // The link-layer address option of the given type, when present.
    auto lladdr = [&p](unsigned from, uint8_t want) -> const uint8_t* {
        for (unsigned o = from; o + 8 <= p.l4_len;) {
            unsigned len = p.l4[o + 1] * 8u;
            if (!len || o + len > p.l4_len) break;
            if (p.l4[o] == want && len == 8) return p.l4 + o + 2;
            o += len;
        }
        return nullptr;
    };
    // Learn only addresses that can be neighbours on this port, never our own.
    const unsigned link = link_of(side, ni);
    auto neighbour = [&](const In6& a) {
        return !a.multicast() && !a.zero() && !mine6(net, a) &&
               (a.link_local() || net.has6(a) || (side == WAN && a == c.wan[ni].gw6));
    };
    // As with ARP: an address that has an entry under another hardware
    // address keeps it, its holder is asked, and the message is a claim.
    auto learn6 = [&](const In6& a, const rte_ether_addr& mac, bool create) {
        rte_ether_addr holder;
        if (sh_.neigh6.learn(link, a, mac, now_, create, NO_NET, &holder)) return;
        st.neigh_claim++;
        send_ns(side, ni, a, &holder);
    };
    if (type == I6_NS && p.l4_len >= 24) {
        In6 target = ld6(p.l4 + 8);
        bool ours = mine6(net, target);
        // As with ARP, a new entry is created only for someone who is asking for us.
        const uint8_t* ll = lladdr(24, 1);
        if (ll && !src.zero() && neighbour(src)) learn6(src, mac_at(ll), ours);
        if (ours) {
            // An unspecified source is a host checking that the address is free: defend it, to everyone.
            if (src.zero()) send_na(side, ni, target, ALL_NODES, ALL_NODES_MAC, false);
            else send_na(side, ni, target, src, rte_pktmbuf_mtod(m, rte_ether_hdr*)->src_addr, true);
        }
    } else if (type == I6_NA && p.l4_len >= 24) {
        In6 target = ld6(p.l4 + 8);
        const uint8_t* ll = lladdr(24, 2);
        rte_ether_addr mac = ll ? mac_at(ll) : rte_pktmbuf_mtod(m, rte_ether_hdr*)->src_addr;
        if (neighbour(target)) learn6(target, mac, false);  // only what we asked about
    } else if (type == I6_RS && side == LAN && c.ra && net.plen6) {
        // At most one solicited advertisement per second and per network, whichever worker receives the solicitations.
        uint64_t last = sh_.last_ra_ms[ni].load(std::memory_order_relaxed);
        if (now_ - last >= 1000 && sh_.last_ra_ms[ni].compare_exchange_strong(last, now_)) send_ra(ni, RA_LIFETIME_S);
    } else if (type == I6_RA && side == WAN && c.wan[ni].gw6_auto && p.l4_len >= 16) {
        // The provider's router says it is there: the gateway, when it is to be learnt (dhcp.cpp).
        return ctl_pass(m);
    }
    // Any other advertisement of another router is ignored: the routes are static.
    rte_pktmbuf_free(m);
}

// Answers a ping addressed to the router itself, in place.
void Worker::echo6(rte_mbuf* m, const Pkt6& p, Side side) {
    uint16_t o = ld16(p.l4);
    p.l4[ICMP_TYPE] = I6_ECHO_REP;
    csum_replace16(p.l4 + ICMP_CSUM, o, ld16(p.l4));  // swapping the addresses leaves the pseudo-header sum unchanged
    In6 src = ld6(p.ip + V6_SRC), dst = ld6(p.ip + V6_DST);
    put(p.ip + V6_SRC, dst);
    put(p.ip + V6_DST, src);
    p.ip[V6_HLIM] = 64;
    auto* eth = rte_pktmbuf_mtod(m, rte_ether_hdr*);
    eth->dst_addr = eth->src_addr;
    eth->src_addr = mac_of(m, side);
    st.local_echo++;
    tx(side, m);
}

// Allocates a frame with the Ethernet and IPv6 headers filled in and icmp_len
// zeroed bytes of ICMPv6 after them. Returns the ICMPv6 part, or null.
uint8_t* Worker::icmp6_new(rte_mbuf*& m, Side side, unsigned net, const In6& src, const In6& dst,
                           const rte_ether_addr& dmac, unsigned icmp_len) {
    m = rte_pktmbuf_alloc(sh_.pool);
    if (!m) return nullptr;
    m->vlan_tci = static_cast<uint16_t>(net);  // the network of that side it is sent on (Worker::tx, Shared::tag)
    auto* d = reinterpret_cast<uint8_t*>(rte_pktmbuf_append(m, static_cast<uint16_t>(ETH + V6_HDR + icmp_len)));
    if (!d) {
        rte_pktmbuf_free(m);
        m = nullptr;
        return nullptr;
    }
    std::memset(d, 0, ETH + V6_HDR + icmp_len);
    auto* eth = reinterpret_cast<rte_ether_hdr*>(d);
    eth->dst_addr = dmac;
    eth->src_addr = mac_of(m, side);
    eth->ether_type = BE_IPV6;
    uint8_t* ip = d + ETH;
    ip[0] = 0x60;
    put<uint16_t>(ip + V6_PLEN, rte_cpu_to_be_16(static_cast<uint16_t>(icmp_len)));
    ip[V6_NH] = IPPROTO_ICMPV6;
    ip[V6_HLIM] = 255;
    put(ip + V6_SRC, src);
    put(ip + V6_DST, dst);
    return ip + V6_HDR;
}

static void icmp6_seal(uint8_t* icmp, unsigned len) {
    put<uint16_t>(icmp + ICMP_CSUM, csum6(icmp - V6_HDR, IPPROTO_ICMPV6, icmp, len));
}

// An ICMPv6 error about a packet, back to its sender, with as much of the
// packet as fits in the minimum MTU: Time Exceeded, or Packet Too Big, whose
// parameter is the MTU of the link the packet did not fit. Shares the IPv4
// limit of 100 per second.
void Worker::icmp6_error(rte_mbuf* orig, const Pkt6& p, Side side, uint8_t type, uint32_t param) {
    if (!icmp_allowed()) return;
    unsigned quote = RTE_MIN(V6_HDR + p.l4_len, IPV6_MIN_MTU - V6_HDR - 8);
    rte_mbuf* m;
    uint8_t* ic = icmp6_new(m, side, orig->vlan_tci, net_of(orig, side).ip6, ld6(p.ip + V6_SRC),
                            rte_pktmbuf_mtod(orig, rte_ether_hdr*)->src_addr, 8 + quote);
    if (!ic) return;
    (ic - V6_HDR)[V6_HLIM] = 64;
    ic[ICMP_TYPE] = type;
    put<uint32_t>(ic + 4, rte_cpu_to_be_32(param));
    std::memcpy(ic + 8, p.ip, quote);
    icmp6_seal(ic, 8 + quote);
    tx(side, m);
}

// Neighbour solicitation to the solicited-node multicast address of target,
// on one network of that side; or to the target itself at the one station
// `to` (the holder of an address someone else claims, neigh.hpp).
void Worker::send_ns(Side side, unsigned net, const In6& target, const rte_ether_addr* to) {
    In6 dst{{0xff, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0xff, target.b[13], target.b[14], target.b[15]}};
    rte_ether_addr dmac{{0x33, 0x33, 0xff, target.b[13], target.b[14], target.b[15]}};
    if (to) { dst = target; dmac = *to; }
    const unsigned port = sh_.cfg.net(side, net).port;
    rte_mbuf* m;
    uint8_t* ic = icmp6_new(m, side, net, sh_.ll6[port], dst, dmac, 32);
    if (!ic) return;
    ic[ICMP_TYPE] = I6_NS;
    put(ic + 8, target);
    ic[24] = 1;  // option: our link-layer address
    ic[25] = 1;
    std::memcpy(ic + 26, sh_.mac[port].addr_bytes, RTE_ETHER_ADDR_LEN);
    icmp6_seal(ic, 32);
    st.ns_tx++;
    nd_prio(m, side);
    tx(side, m);
}

void Worker::send_na(Side side, unsigned net, const In6& target, const In6& dst, const rte_ether_addr& dmac,
                     bool solicited) {
    rte_mbuf* m;
    uint8_t* ic = icmp6_new(m, side, net, target, dst, dmac, 32);
    if (!ic) return;
    ic[ICMP_TYPE] = I6_NA;
    ic[4] = static_cast<uint8_t>(0x80 | (solicited ? 0x40 : 0) | 0x20);  // router, solicited, override
    put(ic + 8, target);
    ic[24] = 2;  // option: target link-layer address
    ic[25] = 1;
    std::memcpy(ic + 26, mac_of(m, side).addr_bytes, RTE_ETHER_ADDR_LEN);
    icmp6_seal(ic, 32);
    nd_prio(m, side);
    tx(side, m);
}

// Router advertisement on one LAN network: this router is the default route,
// the prefix of that network is on-link and (when it is a /64) usable for
// address autoconfiguration. A network without a prefix gets none.
//
// A prefix cut from a delegated one (dhcp.cpp) is advertised for no longer
// than its lease says. When it changes or is lost, the one the hosts had is
// advertised as not to be used any more, for two hours: the time a host keeps
// an address whatever a router says (RFC 4862, 5.5.3). A network left with
// such a prefix only is told at the same time that this router is no default
// route.
void Worker::send_ra(unsigned ni, uint16_t lifetime) {
    const Config& c = sh_.cfg;
    const Net& net = c.lan[ni];
    const bool old = net.old6_until_ms > now_;
    if (!net.plen6 && !old) return;
    const uint16_t dns_life = lifetime;
    // Not a default router for the hosts while it has no prefix for them, or
    // no router of its own to send their packets to (a gateway still to be learnt).
    if (!net.plen6 || c.wan[c.up6].gw6.zero()) lifetime = 0;
    bool dns = !c.ra_dns.zero() && net.plen6;
    unsigned len = 16 + 8 + 8 + (net.plen6 ? 32 : 0) + (old ? 32 : 0) + (dns ? 24 : 0);
    rte_mbuf* m;
    uint8_t* ic = icmp6_new(m, LAN, ni, sh_.ll6[net.port], ALL_NODES, ALL_NODES_MAC, len);
    if (!ic) return;
    ic[ICMP_TYPE] = I6_RA;
    ic[4] = 64;  // hop limit the hosts should use
    put<uint16_t>(ic + 6, rte_cpu_to_be_16(lifetime));
    uint8_t* o = ic + 16;
    o[0] = 1;  // source link-layer address
    o[1] = 1;
    std::memcpy(o + 2, sh_.mac[net.port].addr_bytes, RTE_ETHER_ADDR_LEN);
    o += 8;
    o[0] = 5;  // MTU of the LAN link; a host whose interface takes less ignores it (RFC 4861, 6.3.4)
    o[1] = 1;
    put<uint32_t>(o + 4, rte_cpu_to_be_32(c.lan_mtu));
    o += 8;
    auto prefix = [&o](const In6& addr, unsigned plen, uint32_t valid, uint32_t preferred) {
        o[0] = 3;  // prefix information
        o[1] = 4;
        o[2] = static_cast<uint8_t>(plen);
        o[3] = static_cast<uint8_t>(0x80 | (plen == 64 ? 0x40 : 0));  // on-link, autonomous
        put<uint32_t>(o + 4, rte_cpu_to_be_32(valid));
        put<uint32_t>(o + 8, rte_cpu_to_be_32(preferred));
        for (unsigned i = 0; i < 16; i++) {
            unsigned keep = plen >= 8 * (i + 1) ? 8 : plen > 8 * i ? plen - 8 * i : 0;
            o[16 + i] = static_cast<uint8_t>(addr.b[i] & (0xff00 >> keep));
        }
        o += 32;
    };
    // What is left of a time that ends at `until`, in seconds, and no more than `most`.
    auto left = [this](uint64_t until, uint32_t most) {
        return until <= now_ ? 0u : static_cast<uint32_t>(RTE_MIN(static_cast<uint64_t>(most), (until - now_) / 1000));
    };
    if (net.plen6) {
        // Valid 30 days, preferred 7 days (RFC 4861 defaults), or what the lease leaves.
        if (!net.valid6_ms) prefix(net.ip6, net.plen6, 2592000, 604800);
        else prefix(net.ip6, net.plen6, left(net.valid6_ms, 2592000), left(net.pref6_ms, 604800));
    }
    if (old) prefix(net.old6, net.old_plen6, left(net.old6_until_ms, 7200), 0);
    if (dns) {
        o[0] = 25;  // recursive DNS server (RFC 8106)
        o[1] = 3;
        put<uint32_t>(o + 4, rte_cpu_to_be_32(dns_life));
        put(o + 8, c.ra_dns);
    }
    icmp6_seal(ic, len);
    st.ra_tx++;
    tx(LAN, m);
}

// Last step for a forwarded packet, as Worker::emit for IPv4. --shape-host
// names an IPv4 host: when it is set, IPv6 is not shaped.
void Worker::emit6(rte_mbuf* m, Side side, const In6& next_hop, bool local) {
    const Config& c = sh_.cfg;
    if (side == LAN) {  // the LAN network of the next hop decides the port and the tag
        int net = c.lan_of6(next_hop);
        if (net < 0) return drop(m, st.not_for_us);
        m->vlan_tci = static_cast<uint16_t>(net);
    } else if (unlikely(rte_pktmbuf_pkt_len(m) > ETH + WAN_MTU)) {
        return drop(m, st.too_big);  // as in Worker::emit
    } else {
        m->vlan_tci = static_cast<uint16_t>(c.up6);
    }
    bool shape = sh_.shape[id][side] && !local && c.wan[c.up6].shape_bps[side] && !c.shape_host;
    rte_ether_addr mac;
    bool want_req;
    bool ok = sh_.neigh6.lookup(link_of(side, m->vlan_tci), next_hop, mac, now_, want_req);
    if (unlikely(!ok)) {
        // No next hop at all: the gateway is to be learnt and no router has advertised itself yet (dhcp.cpp).
        if (next_hop.zero()) return drop(m, st.no_addr);
        if (want_req) send_ns(side, m->vlan_tci, next_hop);
        return hold(m, side, next_hop, true, shape, c.up6);
    }
    if (unlikely(want_req)) send_ns(side, m->vlan_tci, next_hop);
    if (nwait_ && sh_.neigh_version() != wait_seen_) release_waiting();  // those that waited for it go first
    finish(m, side, mac, true, shape, c.up6);
}

// Unsolicited advertisements: three in the first half minute, so that hosts
// already on the link pick the router up quickly, then one per interval.
void Worker::tick(uint64_t now) {
    const Config& c = sh_.cfg;
    if (id != 0) return;
    if (unlikely(sh_.ctl_ask.load(std::memory_order_relaxed))) rules_apply();
    if (unlikely(pm_ann_left_) && now >= pm_ann_next_) portmap_announce(now);
    if (unlikely(c.nwan > 1) && now >= watch_next_) watch_uplinks(now);
    if (unlikely(c.dyn || c.dhcpd)) dyn_tick(now);
    if (!c.v6 || !c.ra || now < next_ra_) return;
    now_ = now;
    next_ra_ = now + (++ra_sent_ < 3 ? 16000ull : c.ra_interval_s * 1000ull);
    for (unsigned n = 0; n < c.nlan; n++) {
        sh_.last_ra_ms[n].store(now, std::memory_order_relaxed);
        send_ra(n, RA_LIFETIME_S);
    }
}

}  // namespace nr
