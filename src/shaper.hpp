// Egress shaper: a token bucket in front of FQ-CoDel (RFC 8289 / RFC 8290).
// The token bucket fixes the rate; FQ-CoDel keeps the queue that the rate
// limit creates short and shares it fairly between flows.
#pragma once
#include <vector>

#include "net.hpp"
#include "stats.hpp"

namespace nr {

struct PktMeta {
    uint64_t enq_ns;
    rte_mbuf* next;
};
extern int g_meta_off;
// Registers the per-packet metadata field. Call once after rte_eal_init().
bool shaper_register_meta();
static inline PktMeta* meta(rte_mbuf* m) { return RTE_MBUF_DYNFIELD(m, g_meta_off, PktMeta*); }

class FqCodel {
public:
    explicit FqCodel(unsigned flows = 1024, unsigned limit = 10240, uint32_t quantum = 1514);
    ~FqCodel();
    void enqueue(rte_mbuf* m, uint64_t now_ns);  // flow chosen by m->hash.usr
    rte_mbuf* dequeue(uint64_t now_ns);

    unsigned backlog_pkts = 0;
    uint64_t backlog_bytes = 0;
    uint64_t drops_overflow = 0, drops_codel = 0;
    uint64_t target_ns = 5000000, interval_ns = 100000000;

private:
    struct Flow {
        rte_mbuf *head = nullptr, *tail = nullptr;
        int32_t deficit = 0;
        uint32_t bytes = 0;
        uint64_t first_above = 0, drop_next = 0;
        uint32_t count = 0, lastcount = 0;
        bool dropping = false;
        uint8_t where = 0;  // 0 = idle, 1 = new list, 2 = old list
        int32_t next = -1;
    };
    struct List {
        int32_t head = -1, tail = -1;
    };
    void push(List& l, int32_t i);
    int32_t pop(List& l);
    rte_mbuf* pop_pkt(Flow& f);
    rte_mbuf* codel_dequeue(Flow& f, uint64_t now);
    rte_mbuf* do_dequeue(Flow& f, uint64_t now, bool& ok_to_drop);
    void drop_fat();

    std::vector<Flow> flows_;
    List new_, old_;
    unsigned limit_;
    uint32_t quantum_;
};

class Shaper {
public:
    Shaper(uint64_t rate_bps, uint32_t overhead);
    void set_rate(uint64_t rate_bps);
    void enqueue(rte_mbuf* m, uint64_t now_ns) { q.enqueue(m, now_ns); }
    unsigned dequeue_burst(rte_mbuf** out, unsigned max, uint64_t now_ns);

    FqCodel q;
    uint64_t sent_pkts = 0, sent_bytes = 0;
    Snapshot<ShaperSample> stats;
    void publish_stats(bool final = false) {
        stats.publish({sent_pkts, sent_bytes, q.backlog_pkts, q.drops_codel, q.drops_overflow}, final);
    }

private:
    uint64_t rate_Bps_;
    uint32_t overhead_;
    int64_t tokens_, burst_;
    uint64_t last_ns_ = 0;
};

struct Shared;
// Body of the shaper lcore: drains the workers' rings into the shapers and
// transmits what the token buckets release. txq is the shaper's own TX queue.
// There is one shaper per uplink and direction, [uplink][egress Side]: the
// upload of an uplink is what leaves by it, its download what came in by it
// and leaves to the LAN. A worker writes in each buffer the uplink
// (m->vlan_tci_outer) and the port to send on (m->port).
void shaper_loop(Shared& sh, Shaper* shapers[][2], uint16_t txq);

}  // namespace nr
