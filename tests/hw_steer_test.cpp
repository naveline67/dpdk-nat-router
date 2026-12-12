// Hardware check of the NIC steering, without cables or a traffic source.
//
// Each port is programmed exactly as the router programs it (crafted RSS key,
// redirection table, N RX queues) and switched to internal loopback. Crafted
// frames are transmitted and come back through the port's own receive path,
// where the NIC hashes them and picks a queue. For every frame the test
// compares the queue and the hash reported by the NIC with the software model
// in src/steer.hpp.
//
//   sudo build/hw-steer-test -l 0 -a 0000:04:00.0 -a 0000:04:00.1 -- [workers] [flows] [vlan] [8100] [qinq] [swap]
//
// With a VLAN ([OUTER.]ID, as the router's --wan-vlan) every frame is sent
// with that 802.1Q tag, or with two stacked tags: the NIC must hash the
// packet behind the tags exactly as it hashes an untagged one. The outer tag
// of a stacked pair has type 0x88a8 unless "8100" is given. "qinq" puts the
// port in double-VLAN mode first, as the router does for a side with stacked
// tags. That run ends with a
// reception check without promiscuous mode, which is how the router runs:
// tagged frames to the port's own address must come back as untagged ones
// do, at the minimum size and at full size (1518 bytes with the tag).
//
// Port 0 is tested with the LAN key, port 1 with the WAN key. IPv4 frames
// must follow their endpoint (source on the LAN port, destination on the WAN
// port); IPv6 frames must land on Steering::owner6 of their flow, which is
// the same worker on both ports.
#include <arpa/inet.h>
#include <cstdio>
#include <cstdlib>
#include <string_view>
#include <vector>

#include <rte_eal.h>
#include <rte_errno.h>
#include <rte_ethdev.h>
#include <rte_mempool.h>

#include "steer.hpp"

using namespace nr;

static rte_mempool* g_pool;
static uint16_t g_vlan;   // 0: untagged frames
static uint16_t g_outer;  // 0: one tag; else the VLAN of a second tag in front
static uint16_t g_outer_type = 0x88a8;
static bool g_qinq;  // configure the port for two tags (RTE_ETH_RX_OFFLOAD_VLAN_EXTEND)
static uint32_t g_rng = 0x2545F491;
static uint32_t rnd() { g_rng ^= g_rng << 13; g_rng ^= g_rng >> 17; g_rng ^= g_rng << 5; return g_rng; }
static rte_be32_t IP4(unsigned a, unsigned b, unsigned c, unsigned d) { return rte_cpu_to_be_32(RTE_IPV4(a, b, c, d)); }

static void fail(const char* what) {
    std::fprintf(stderr, "fatal: %s\n", what);
    rte_eal_cleanup();
    std::exit(2);
}

static rte_mbuf* with_tag(rte_mbuf* m) {
    if (!g_vlan) return m;
    m->vlan_tci = g_vlan;
    if (rte_vlan_insert(&m) != 0) fail("vlan insert");
    if (!g_outer) return m;
    m->vlan_tci = g_outer;
    if (rte_vlan_insert(&m) != 0) fail("vlan insert");
    rte_pktmbuf_mtod(m, rte_ether_hdr*)->ether_type = rte_cpu_to_be_16(g_outer_type);
    return m;
}

static rte_mbuf* frame(const rte_ether_addr& mac, rte_be32_t sip, rte_be32_t dip, uint8_t proto, uint16_t sp, uint16_t dp) {
    rte_mbuf* m = rte_pktmbuf_alloc(g_pool);
    if (!m) fail("mbuf alloc");
    if (!rte_pktmbuf_append(m, 64)) fail("mbuf append");
    auto* d = rte_pktmbuf_mtod(m, uint8_t*);
    std::memset(d, 0, 64);
    auto* eth = reinterpret_cast<rte_ether_hdr*>(d);
    eth->dst_addr = mac;
    eth->src_addr = rte_ether_addr{{0x02, 0, 0, 0, 0, 0x01}};
    eth->ether_type = RTE_BE16(RTE_ETHER_TYPE_IPV4);
    uint8_t* ip = d + 14;
    ip[0] = 0x45;
    put<uint16_t>(ip + IPH_TOTLEN, RTE_BE16(50));
    ip[IPH_TTL] = 64;
    ip[IPH_PROTO] = proto;
    put(ip + IPH_SRC, sip);
    put(ip + IPH_DST, dip);
    put<uint16_t>(ip + IPH_CSUM, static_cast<uint16_t>(~rte_raw_cksum(ip, 20)));
    uint8_t* l4 = ip + 20;
    if (proto == IPPROTO_ICMP) {
        l4[0] = 8;
        put<uint16_t>(l4 + 4, rte_cpu_to_be_16(sp));
    } else {
        put<uint16_t>(l4, rte_cpu_to_be_16(sp));
        put<uint16_t>(l4 + 2, rte_cpu_to_be_16(dp));
        if (proto == IPPROTO_TCP) { l4[12] = 0x50; l4[13] = 0x10; }
        else put<uint16_t>(l4 + 4, RTE_BE16(30));
    }
    return with_tag(m);
}

static rte_mbuf* frame6(const rte_ether_addr& mac, const In6& sip, const In6& dip, uint8_t proto, uint16_t sp, uint16_t dp) {
    rte_mbuf* m = rte_pktmbuf_alloc(g_pool);
    if (!m) fail("mbuf alloc");
    if (!rte_pktmbuf_append(m, 86)) fail("mbuf append");
    auto* d = rte_pktmbuf_mtod(m, uint8_t*);
    std::memset(d, 0, 86);
    auto* eth = reinterpret_cast<rte_ether_hdr*>(d);
    eth->dst_addr = mac;
    eth->src_addr = rte_ether_addr{{0x02, 0, 0, 0, 0, 0x01}};
    eth->ether_type = RTE_BE16(RTE_ETHER_TYPE_IPV6);
    uint8_t* ip = d + 14;
    ip[0] = 0x60;
    put<uint16_t>(ip + V6_PLEN, RTE_BE16(32));
    ip[V6_NH] = proto;
    ip[V6_HLIM] = 64;
    put(ip + V6_SRC, sip);
    put(ip + V6_DST, dip);
    uint8_t* l4 = ip + V6_HDR;
    if (proto == IPPROTO_ICMPV6) {
        l4[0] = I6_ECHO_REQ;
        put<uint16_t>(l4 + 4, rte_cpu_to_be_16(sp));
    } else {
        put<uint16_t>(l4, rte_cpu_to_be_16(sp));
        put<uint16_t>(l4 + 2, rte_cpu_to_be_16(dp));
        if (proto == IPPROTO_TCP) { l4[12] = 0x50; l4[13] = 0x10; }
        else put<uint16_t>(l4 + 4, RTE_BE16(32));
    }
    put<uint16_t>(l4 + (proto == IPPROTO_TCP ? TCP_CSUM : proto == IPPROTO_UDP ? UDP_CSUM : ICMP_CSUM),
                  csum6(ip, proto, l4, 32));
    return with_tag(m);
}

// Sends n UDP frames to the port's own address and counts those that come
// back whole. size is the frame length before the tag.
static unsigned echoed(uint16_t port, unsigned nw, const rte_ether_addr& mac, bool tag, unsigned size, unsigned n) {
    const uint16_t vlan = g_vlan;
    const unsigned tag_bytes = g_outer ? 8 : 4;
    unsigned back = 0;
    for (unsigned f = 0; f < n; f++) {
        g_vlan = 0;
        rte_mbuf* m = frame(mac, IP4(192, 168, 10, 2 + f % 250), IP4(8, 8, 8, 8), IPPROTO_UDP,
                            static_cast<uint16_t>(2000 + f), 53);
        g_vlan = vlan;
        if (size > 64) {
            char* more = rte_pktmbuf_append(m, static_cast<uint16_t>(size - 64));
            if (!more) fail("mbuf append");
            std::memset(more, 0, size - 64);
            uint8_t* ip = rte_pktmbuf_mtod_offset(m, uint8_t*, 14);
            put<uint16_t>(ip + IPH_TOTLEN, rte_cpu_to_be_16(static_cast<uint16_t>(size - 14)));
            put<uint16_t>(ip + IPH_CSUM, 0);
            put<uint16_t>(ip + IPH_CSUM, static_cast<uint16_t>(~rte_raw_cksum(ip, 20)));
            put<uint16_t>(ip + 20 + 4, rte_cpu_to_be_16(static_cast<uint16_t>(size - 34)));
        }
        if (tag) m = with_tag(m);
        if (rte_eth_tx_burst(port, 0, &m, 1) != 1) {
            rte_pktmbuf_free(m);
            std::printf("    frame %u not accepted for transmission\n", f);
            continue;
        }
        unsigned before = back;
        for (int spin = 0; spin < 2000 && back == before; spin++) {
            for (uint16_t q = 0; q < nw; q++) {
                rte_mbuf* rx[32];
                uint16_t nr = rte_eth_rx_burst(port, q, rx, 32);
                for (uint16_t i = 0; i < nr; i++) {
                    bool stripped = rx[i]->ol_flags & RTE_MBUF_F_RX_VLAN_STRIPPED;
                    rte_be16_t type = rte_pktmbuf_mtod(rx[i], rte_ether_hdr*)->ether_type;
                    bool in_frame = type == RTE_BE16(RTE_ETHER_TYPE_VLAN) || type == rte_cpu_to_be_16(g_outer_type);
                    unsigned want = size + (tag ? tag_bytes - (stripped ? 4 : 0) : 0);
                    back += rte_pktmbuf_pkt_len(rx[i]) == want && (stripped || in_frame) == tag;
                    rte_pktmbuf_free(rx[i]);
                }
            }
            rte_delay_us(50);
        }
        if (back != before + 1) std::printf("    frame %u (%s, %u bytes): came back %u\n", f, tag ? "tagged" : "untagged", size, back - before);
    }
    return back;
}

struct Result {
    unsigned sent = 0, rx = 0, queue_ok = 0, hash_ok = 0, hash_present = 0;
    unsigned tag_stripped = 0;  // frames whose tag the NIC had taken off
    std::vector<unsigned> per_queue;
};

static bool test_port(uint16_t port, Side side, unsigned nw, unsigned flows) {
    const rte_be32_t nat_ip = IP4(203, 0, 113, 2);
    rte_eth_dev_info info;
    if (rte_eth_dev_info_get(port, &info) != 0) fail("dev_info");
    unsigned bits = 0;
    while ((2u << bits) <= info.reta_size) bits++;
    std::printf("\nport %u (%s) as %s side: %u queues, redirection table %u entries, key %u bytes\n", port,
                info.driver_name, side == LAN ? "LAN" : "WAN", nw, info.reta_size, info.hash_key_size);
    if (!info.reta_size || info.hash_key_size > Steering::KEY_LEN) fail("port has no usable RSS");
    Steering st;
    st.init(nw, bits, bits, nat_ip);

    rte_eth_conf conf{};
    conf.lpbk_mode = 1;
    conf.rxmode.mq_mode = RTE_ETH_MQ_RX_RSS;
    conf.rx_adv_conf.rss_conf.rss_key = st.key[side];
    conf.rx_adv_conf.rss_conf.rss_key_len = info.hash_key_size;
    conf.rx_adv_conf.rss_conf.rss_hf =
        (RTE_ETH_RSS_IPV4 | RTE_ETH_RSS_FRAG_IPV4 | RTE_ETH_RSS_NONFRAG_IPV4_OTHER | RTE_ETH_RSS_NONFRAG_IPV4_TCP |
         RTE_ETH_RSS_NONFRAG_IPV4_UDP | RTE_ETH_RSS_IPV6 | RTE_ETH_RSS_FRAG_IPV6 | RTE_ETH_RSS_NONFRAG_IPV6_OTHER |
         RTE_ETH_RSS_NONFRAG_IPV6_TCP | RTE_ETH_RSS_NONFRAG_IPV6_UDP) & info.flow_type_rss_offloads;
    if (g_qinq) {
        if (!(info.rx_offload_capa & RTE_ETH_RX_OFFLOAD_VLAN_EXTEND)) fail("the port has no double-VLAN mode");
        conf.rxmode.offloads |= RTE_ETH_RX_OFFLOAD_VLAN_EXTEND;
    }
    if (rte_eth_dev_configure(port, static_cast<uint16_t>(nw), 1, &conf) != 0) fail("configure");
    if (g_qinq) {
        int rc = rte_eth_dev_set_vlan_ether_type(port, RTE_ETH_VLAN_TYPE_OUTER, g_outer_type);
        std::printf("  double-VLAN mode on, outer tag type 0x%04x: %s\n", g_outer_type, rc == 0 ? "set" : rte_strerror(-rc));
    }
    for (uint16_t q = 0; q < nw; q++)
        if (rte_eth_rx_queue_setup(port, q, 1024, rte_eth_dev_socket_id(port), nullptr, g_pool) != 0) fail("rxq");
    if (rte_eth_tx_queue_setup(port, 0, 1024, rte_eth_dev_socket_id(port), nullptr) != 0) fail("txq");
    if (rte_eth_dev_start(port) != 0) fail("start");
    rte_eth_promiscuous_enable(port);
    std::vector<rte_eth_rss_reta_entry64> rc(st.reta[side].size() / RTE_ETH_RETA_GROUP_SIZE + 1);
    for (size_t i = 0; i < st.reta[side].size(); i++) {
        rc[i / 64].mask |= 1ull << (i % 64);
        rc[i / 64].reta[i % 64] = st.reta[side][i];
    }
    if (rte_eth_dev_rss_reta_update(port, rc.data(), static_cast<uint16_t>(st.reta[side].size())) != 0) fail("reta");
    rte_eth_rss_conf set = conf.rx_adv_conf.rss_conf;
    rte_eth_dev_rss_hash_update(port, &set);
    uint8_t back[Steering::KEY_LEN] = {};
    rte_eth_rss_conf got{};
    got.rss_key = back;
    got.rss_key_len = info.hash_key_size;
    bool key_ok = rte_eth_dev_rss_hash_conf_get(port, &got) == 0 &&
                  std::memcmp(back, st.key[side], info.hash_key_size) == 0;
    std::printf("  key read back from the NIC: %s\n", key_ok ? "identical" : "DIFFERENT");
    rte_ether_addr mac;
    rte_eth_macaddr_get(port, &mac);
    rte_delay_ms(500);

    // The kinds of packets the NIC sees on this side.
    struct Kind { const char* name; bool v6; uint8_t proto; };
    const Kind kinds[6] = {{"UDP", false, IPPROTO_UDP},       {"TCP", false, IPPROTO_TCP},
                           {"ICMP echo", false, IPPROTO_ICMP}, {"UDP/IPv6", true, IPPROTO_UDP},
                           {"TCP/IPv6", true, IPPROTO_TCP},    {"ICMPv6 echo", true, IPPROTO_ICMPV6}};
    bool all_ok = key_ok && st.v6_sym;
    if (!st.v6_sym) std::printf("  the IPv6 part of the keys could not be built\n");
    for (const Kind& kind : kinds) {
        const bool ports = kind.proto == IPPROTO_UDP || kind.proto == IPPROTO_TCP;
        Result r;
        r.per_queue.assign(nw, 0);
        unsigned one_endpoint_queues = 0;  // endpoints whose packets to different peers used different queues
        unsigned odd_flows = 0;            // flows whose frames did not all come back before the next one was sent
        for (unsigned f = 0; f < flows; f++) {
            // Each flow: one inside (or public) endpoint, 8 different peers on the other side.
            rte_be32_t inside = IP4(192, 168, 10, 2 + rnd() % 250);
            In6 inside6{{0xfd, 0x00, 0, 0x10}};  // one /64, privacy-style interface identifiers
            for (int i = 8; i < 16; i++) inside6.b[i] = static_cast<uint8_t>(rnd());
            uint16_t ep_port = static_cast<uint16_t>(1024 + rnd() % 64000);
            rte_mbuf* tx[8];
            for (int i = 0; i < 8; i++) {
                rte_be32_t peer = rte_cpu_to_be_32(rnd() | 0x01000000);
                In6 peer6{{0x20, 0x01}};
                for (int j = 2; j < 16; j++) peer6.b[j] = static_cast<uint8_t>(rnd());
                uint16_t peer_port = static_cast<uint16_t>(1 + rnd() % 65000);
                if (kind.v6)
                    tx[i] = side == LAN ? frame6(mac, inside6, peer6, kind.proto, ep_port, peer_port)
                                        : frame6(mac, peer6, inside6, kind.proto, peer_port, ep_port);
                else
                    tx[i] = side == LAN ? frame(mac, inside, peer, kind.proto, ep_port, peer_port)
                                        : frame(mac, peer, nat_ip, kind.proto, peer_port, ep_port);
            }
            uint16_t n = rte_eth_tx_burst(port, 0, tx, 8);
            r.sent += n;
            if (n < 8) rte_pktmbuf_free_bulk(tx + n, 8 - n);
            unsigned flow_queues = 0, flow_rx = 0;
            // Wait for the frames of this flow (up to 100 ms): how long a frame
            // takes to come back differs between ports, and a frame counted
            // with the next flow would hide an endpoint split over two queues.
            for (int spin = 0; spin < 2000 && flow_rx < n; spin++) {
                for (uint16_t q = 0; q < nw; q++) {
                    rte_mbuf* rx[32];
                    uint16_t nr = rte_eth_rx_burst(port, q, rx, 32);
                    for (uint16_t i = 0; i < nr; i++) {
                        rte_mbuf* m = rx[i];
                        // The tag is in the frame, or beside it when the NIC took it off.
                        unsigned l2 = 14, vid = 0, outer = 0, ntags = 0;
                        bool stripped = m->ol_flags & RTE_MBUF_F_RX_VLAN_STRIPPED;
                        if (stripped) {
                            vid = m->vlan_tci & 0xfff;
                            ntags = 1;
                        }
                        while (ntags < 2 && rte_pktmbuf_data_len(m) >= l2 + 4) {
                            unsigned type = rte_be_to_cpu_16(ld16(rte_pktmbuf_mtod_offset(m, uint8_t*, l2 - 2)));
                            if (type != RTE_ETHER_TYPE_VLAN && type != g_outer_type) break;
                            unsigned v = rte_be_to_cpu_16(ld16(rte_pktmbuf_mtod_offset(m, uint8_t*, l2))) & 0xfff;
                            if (ntags++ == 0) vid = v;
                            else { outer = vid; vid = v; }
                            l2 += 4;
                        }
                        uint8_t* ip = rte_pktmbuf_mtod_offset(m, uint8_t*, l2);
                        bool ours = vid == g_vlan && outer == g_outer &&
                                    (kind.v6 ? rte_pktmbuf_data_len(m) >= l2 + 72 && ip[0] == 0x60 && ip[V6_NH] == kind.proto
                                             : rte_pktmbuf_data_len(m) >= l2 + 50 && ip[0] == 0x45 && ip[IPH_PROTO] == kind.proto);
                        if (!ours) {
                            rte_pktmbuf_free(m);
                            continue;
                        }
                        r.rx++;
                        flow_rx++;
                        r.tag_stripped += stripped;
                        r.per_queue[q]++;
                        flow_queues |= 1u << q;
                        unsigned want;
                        uint8_t t[36];
                        unsigned tlen;
                        if (kind.v6) {
                            // The flow as the inside host sees it, whichever port this is.
                            const uint8_t* l4 = ip + V6_HDR;
                            In6 in6 = ld6(ip + (side == LAN ? V6_SRC : V6_DST)), rem6 = ld6(ip + (side == LAN ? V6_DST : V6_SRC));
                            want = st.owner6(in6, rem6, ports ? ld16(l4 + (side == LAN ? 0 : 2)) : 0,
                                             ports ? ld16(l4 + (side == LAN ? 2 : 0)) : 0);
                            std::memcpy(t, ip + V6_SRC, 32);
                            std::memcpy(t + 32, l4, 4);
                            tlen = ports ? 36 : 32;
                        } else {
                            if (side == LAN) want = st.inside(ld32(ip + IPH_SRC), ports ? ld16(ip + 20) : 0);
                            else want = ports ? st.pub[0][rte_be_to_cpu_16(ld16(ip + 22))]
                                              : st.queue_of(WAN, toeplitz(st.key[WAN], info.hash_key_size, ip + IPH_SRC, 8));
                            std::memcpy(t, ip + IPH_SRC, 8);
                            std::memcpy(t + 8, ip + 20, 4);
                            tlen = ports ? 12 : 8;
                        }
                        r.queue_ok += want == q;
                        if (m->ol_flags & RTE_MBUF_F_RX_RSS_HASH) {
                            r.hash_present++;
                            r.hash_ok += m->hash.rss == toeplitz(st.key[side], info.hash_key_size, t, tlen);
                        }
                        rte_pktmbuf_free(m);
                    }
                }
                rte_delay_us(50);
            }
            if (flow_queues & (flow_queues - 1)) one_endpoint_queues++;
            if (flow_rx != n && odd_flows++ < 6) {
                char a[INET6_ADDRSTRLEN];
                if (kind.v6) inet_ntop(AF_INET6, inside6.b, a, sizeof a); else inet_ntop(AF_INET, &inside, a, sizeof a);
                std::printf("    flow %u (%s endpoint %s port %u): sent %u, came back %u\n", f, kind.name, a, ep_port, n, flow_rx);
            }
        }
        bool ok = r.rx == r.sent && r.rx > 0 && r.queue_ok == r.rx && r.hash_ok == r.hash_present;
        // IPv4 with ports: one endpoint must stay on one queue whatever its
        // peers are. IPv6 flows are spread by both ends, so there it says nothing.
        bool endpoint_rule = !kind.v6 && (ports || side == LAN);
        if (endpoint_rule) ok = ok && one_endpoint_queues == 0;
        all_ok = all_ok && ok;
        std::printf("  %-11s sent %u, received %u, on predicted queue %u, NIC hash equals model %u/%u", kind.name, r.sent,
                    r.rx, r.queue_ok, r.hash_ok, r.hash_present);
        if (endpoint_rule) std::printf(", endpoints split over queues %u", one_endpoint_queues);
        if (g_vlan) std::printf(", tag removed by the NIC on %u", r.tag_stripped);
        std::printf("  %s\n     per queue:", ok ? "OK" : "FAIL");
        for (unsigned q = 0; q < nw; q++) std::printf(" %u", r.per_queue[q]);
        std::printf("\n");
    }
    if (g_vlan) {
        // The router does not run promiscuous. The untagged frames are the
        // control: if they do not come back either, loopback itself needs
        // promiscuous mode and the tagged result says nothing.
        rte_eth_promiscuous_disable(port);
        rte_delay_ms(200);
        const unsigned n = 200;
        unsigned plain = echoed(port, nw, mac, false, 64, n), tag = echoed(port, nw, mac, true, 64, n);
        unsigned plain_big = echoed(port, nw, mac, false, 1514, n), tag_big = echoed(port, nw, mac, true, 1514, n);
        bool control = plain == n && plain_big == n, ok = tag == n && tag_big == n;
        std::printf("  without promiscuous mode, of %u frames to the port's own address: untagged %u, tagged %u; "
                    "full size: untagged %u, tagged %u  %s\n", n, plain, tag, plain_big, tag_big,
                    !control ? "INCONCLUSIVE (the untagged control did not come back)" : ok ? "OK" : "FAIL");
        if (control) all_ok = all_ok && ok;
    }
    {   // Every driver counter that is not zero: where a missing frame went.
        int nx = rte_eth_xstats_get(port, nullptr, 0);
        std::vector<rte_eth_xstat> xs(nx > 0 ? nx : 0);
        std::vector<rte_eth_xstat_name> xn(xs.size());
        if (nx > 0 && rte_eth_xstats_get(port, xs.data(), nx) == nx && rte_eth_xstats_get_names(port, xn.data(), nx) == nx) {
            std::printf("  driver counters:");
            for (int i = 0; i < nx; i++)
                if (xs[i].value && !std::strstr(xn[i].name, "_q") && !std::strstr(xn[i].name, "size_"))
                    std::printf(" %s=%lu", xn[i].name, xs[i].value);
            std::printf("\n");
        }
    }
    rte_eth_dev_stop(port);
    // Loopback is a setting of the card that survives this program and makes
    // the port report a link it does not have. Start once more without it.
    conf.lpbk_mode = 0;
    if (rte_eth_dev_configure(port, static_cast<uint16_t>(nw), 1, &conf) != 0 || rte_eth_dev_start(port) != 0)
        std::printf("  WARNING: could not switch loopback off on port %u\n", port);
    else
        rte_eth_dev_stop(port);
    rte_eth_dev_close(port);
    return all_ok;
}

int main(int argc, char** argv) {
    int n = rte_eal_init(argc, argv);
    if (n < 0) return 2;
    unsigned nw = argc - n > 1 ? std::atoi(argv[n + 1]) : 4;
    unsigned flows = argc - n > 2 ? std::atoi(argv[n + 2]) : 500;
    unsigned vlan = 0, outer = 0;
    bool swap = false;
    if (argc - n > 3 && std::sscanf(argv[n + 3], "%u.%u", &outer, &vlan) != 2) {
        outer = 0;
        vlan = std::atoi(argv[n + 3]);
    }
    for (int i = n + 4; i < argc; i++) {
        if (std::string_view(argv[i]) == "swap") swap = true;
        else if (std::string_view(argv[i]) == "8100") g_outer_type = 0x8100;
        else if (std::string_view(argv[i]) == "qinq") g_qinq = true;
        else fail("unknown argument");
    }
    if (nw < 2 || nw > 32) fail("workers must be 2..32");
    if (vlan > 4094 || outer > 4094) fail("vlan must be 1..4094");
    g_vlan = static_cast<uint16_t>(vlan);
    g_outer = static_cast<uint16_t>(outer);
    if (g_outer) std::printf("every frame is sent with two tags: VLAN %u (type 0x%04x) outside, VLAN %u inside\n", g_outer, g_outer_type, g_vlan);
    else if (g_vlan) std::printf("every frame is sent with the 802.1Q tag of VLAN %u\n", g_vlan);
    g_pool = rte_pktmbuf_pool_create("hw_pool", 16383, 256, 0, RTE_MBUF_DEFAULT_BUF_SIZE, rte_socket_id());
    if (!g_pool) fail(rte_strerror(rte_errno));
    if (rte_eth_dev_count_avail() < 2) fail("two ports are needed");
    // "swap" gives port 0 the WAN key and port 1 the LAN key: it tells a
    // property of a port from a property of a key.
    bool ok = test_port(0, swap ? WAN : LAN, nw, flows);
    ok = test_port(1, swap ? LAN : WAN, nw, flows) && ok;
    std::printf("\n%s\n", ok ? "NIC steering matches the model on both ports (IPv4 by endpoint, IPv6 by flow, same worker both ways)"
                              : "NIC steering does NOT match the model");
    rte_eal_cleanup();
    return ok ? 0 : 1;
}
