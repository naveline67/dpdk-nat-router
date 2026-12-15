// Several uplinks: which one a LAN host uses, and the watch that tells the
// alive ones from the dead.
//
// The choice is per LAN host and not per connection. A host has to keep one
// public address for as long as it can: its mappings are endpoint-independent
// on one address, and an application that opens several connections expects
// them to come from the same one. Config::pick() makes the choice from the
// rules, the priorities and the weights, given the uplinks that are alive.
// Nothing here is on the path of a router with one uplink.
#include <netinet/in.h>

#include <rte_arp.h>

#include "worker.hpp"

namespace nr {

namespace {
constexpr unsigned ETH = sizeof(rte_ether_hdr);
// Every WATCH_MS each uplink is asked whether it works; it is taken for dead
// after DOWN_AFTER rounds without an answer in a row, and for alive again
// after UP_AFTER rounds with one. A link that is down is dead at once.
constexpr uint64_t WATCH_MS = 1000;
constexpr unsigned DOWN_AFTER = 3, UP_AFTER = 3;
}  // namespace

// The uplink the mapping of an inside endpoint belongs on now. `pub` is the
// mapping it has, 0 when it has none. A mapping stays on its uplink while
// that uplink is alive (or, with --failback move, while it is the one the
// host would be given today). The caller moves the mapping only once
// the request is authorized and the target has an address.
int Worker::uplink_of(rte_be32_t host, PubRef pub) const {
    const Config& c = sh_.cfg;
    const uint32_t alive = sh_.up_mask.load(std::memory_order_relaxed);
    if (!pub) return c.pick(host, alive);
    const int cur = static_cast<int>(ref_up(pub));
    const bool cur_alive = alive >> cur & 1;
    if (likely(cur_alive) && !c.failback_move) return cur;
    const int want = c.pick(host, alive);
    if (want == NO_UPLINK) return cur_alive ? cur : NO_UPLINK;
    // With every uplink dead pick() answers as if all were alive: nothing is gained by moving then.
    return alive >> want & 1 ? want : cur;
}

// An echo request from the router's address on an uplink to the address
// that stands for "the Internet behind it". The watch already asks for the
// gateway every round. A target on the link needs its own ARP request.
void Worker::send_probe(unsigned up, uint16_t seq) {
    const Uplink& u = sh_.cfg.wan[up];
    rte_ether_addr mac;
    bool want;
    const auto hop = u.next_hop(u.probe);
    const bool resolved = sh_.neigh.lookup(link_of(WAN, up), hop, mac, now_, want);
    if (want && hop != u.gw) send_arp_req(WAN, up, hop);
    sh_.probe_want[up].store(0, std::memory_order_relaxed);  // the answers to the last request are late from now on
    if (!resolved) return;
    rte_mbuf* m = rte_pktmbuf_alloc(sh_.pool);
    constexpr unsigned LEN = ETH + 20 + 8 + 24;
    auto* d = m ? reinterpret_cast<uint8_t*>(rte_pktmbuf_append(m, LEN)) : nullptr;
    if (!d) return rte_pktmbuf_free(m);
    std::memset(d, 0, LEN);
    m->vlan_tci = static_cast<uint16_t>(up);
    auto* eth = reinterpret_cast<rte_ether_hdr*>(d);
    eth->dst_addr = mac;
    eth->src_addr = mac_of(m, WAN);
    eth->ether_type = RTE_BE16(RTE_ETHER_TYPE_IPV4);
    uint8_t* ip = d + ETH;
    ip[0] = 0x45;
    put<uint16_t>(ip + IPH_TOTLEN, rte_cpu_to_be_16(20 + 8 + 24));
    ip[IPH_TTL] = 64;
    ip[IPH_PROTO] = IPPROTO_ICMP;
    put(ip + IPH_SRC, u.ip);
    put(ip + IPH_DST, u.probe);
    put<uint16_t>(ip + IPH_CSUM, static_cast<uint16_t>(~rte_raw_cksum(ip, 20)));
    uint8_t* ic = ip + 20;
    ic[ICMP_TYPE] = 8;
    put<uint16_t>(ic + ICMP_ID, RTE_BE16(PROBE_ID));
    put<uint16_t>(ic + 6, rte_cpu_to_be_16(seq));
    put<uint64_t>(ic + 8, now_);
    const uint64_t token = probe_rng_.next() | 1;
    sh_.probe_want[up].store(token, std::memory_order_relaxed);
    put<uint64_t>(ic + 16, token);
    put<uint16_t>(ic + ICMP_CSUM, static_cast<uint16_t>(~rte_raw_cksum(ic, 8 + 24)));
    st.probe_tx++;
    tx(WAN, m);
}

// Worker 0, once per WATCH_MS: reads the answers to the questions of the
// last round, decides, and asks again. An uplink is alive while
//   - the link of its port is up (the main lcore reports it),
//   - it has its address, when that comes by DHCP (dhcp.cpp),
//   - its gateway answers ARP, and
//   - when it has a probe address, that address answers the echo request.
// The answers arrive on whichever worker the NIC gives them to: ARP updates
// the neighbour table, as always, and the echo reply leaves its sequence
// number in Shared::probe_rx (Worker::ip4_in), when it brings back the
// number of that request (Shared::probe_want). The verdict is one shared
// word, Shared::up_mask, which the workers read when they choose an uplink.
void Worker::watch_uplinks(uint64_t now) {
    const Config& c = sh_.cfg;
    now_ = now;
    watch_next_ = now + WATCH_MS;
    uint32_t mask = 0;
    for (unsigned i = 0; i < c.nwan; i++) {
        const Uplink& u = c.wan[i];
        Watch& w = watch_[i];
        const bool link = !sh_.link_down[u.port].load(std::memory_order_relaxed);
        if (!u.ip && w.up) {  // without an address there is nothing to wait for: dead at once
            w.up = false;
            w.oks = 0;
            sh_.up_why[i].store(UP_NO_ADDR, std::memory_order_relaxed);
        }
        if (w.sent) {  // the first round only asks
            // The clocks of two workers are read at different moments: 2 ms of slack.
            const bool gw = sh_.neigh.confirmed(link_of(WAN, i), u.gw) + 2 >= w.sent;
            const bool probe = !w.probed || sh_.probe_rx[i].load(std::memory_order_relaxed) == w.seq + 1u;
            const UpWhy why = !link ? UP_NO_LINK : !u.ip ? UP_NO_ADDR : !gw ? UP_NO_GATEWAY : !probe ? UP_NO_PROBE : UP_OK;
            if (why == UP_OK) {
                w.fails = 0;
                if (!w.up && ++w.oks >= UP_AFTER) w.up = true;
            } else {
                w.oks = 0;
                if (w.up && (!link || !u.ip || ++w.fails >= DOWN_AFTER)) w.up = false;
            }
            if (!w.up && why != UP_OK) sh_.up_why[i].store(why, std::memory_order_relaxed);
        }
        if (w.up) mask |= 1u << i;
        w.sent = now;
        if (!u.ip) {  // an address by DHCP that has not come yet, or is gone: nothing to ask, and nobody to ask as
            w.probed = false;
            continue;
        }
        send_arp_req(WAN, i, u.gw);
        w.probed = u.probe != 0;
        if (w.probed) send_probe(i, ++w.seq);
    }
    sh_.up_mask.store(mask, std::memory_order_relaxed);
}

}  // namespace nr
