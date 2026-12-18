#include "shaper.hpp"

#include <cmath>

#include <rte_mbuf_dyn.h>
#include <rte_ring.h>

#include "idle.hpp"
#include "worker.hpp"

namespace nr {

int g_meta_off = -1;

bool shaper_register_meta() {
    if (g_meta_off >= 0) return true;
    static const rte_mbuf_dynfield desc = {"nr_shaper_meta", sizeof(PktMeta), alignof(PktMeta), 0};
    g_meta_off = rte_mbuf_dynfield_register(&desc);
    return g_meta_off >= 0;
}

FqCodel::FqCodel(unsigned flows, unsigned limit, uint32_t quantum)
    : flows_(flows), limit_(limit), quantum_(quantum) {}

FqCodel::~FqCodel() {
    for (Flow& f : flows_)
        while (f.head) rte_pktmbuf_free(pop_pkt(f));
}

void FqCodel::push(List& l, int32_t i) {
    flows_[i].next = -1;
    if (l.tail >= 0) flows_[l.tail].next = i; else l.head = i;
    l.tail = i;
}

int32_t FqCodel::pop(List& l) {
    int32_t i = l.head;
    l.head = flows_[i].next;
    if (l.head < 0) l.tail = -1;
    return i;
}

rte_mbuf* FqCodel::pop_pkt(Flow& f) {
    rte_mbuf* m = f.head;
    f.head = meta(m)->next;
    if (!f.head) f.tail = nullptr;
    uint32_t len = rte_pktmbuf_pkt_len(m);
    f.bytes -= len;
    backlog_bytes -= len;
    backlog_pkts--;
    return m;
}

void FqCodel::enqueue(rte_mbuf* m, uint64_t now) {
    int32_t i = static_cast<int32_t>(m->hash.usr % flows_.size());
    Flow& f = flows_[i];
    meta(m)->enq_ns = now;
    meta(m)->next = nullptr;
    if (f.tail) meta(f.tail)->next = m; else f.head = m;
    f.tail = m;
    uint32_t len = rte_pktmbuf_pkt_len(m);
    f.bytes += len;
    backlog_bytes += len;
    backlog_pkts++;
    if (f.where == 0) {
        f.where = 1;
        f.deficit = static_cast<int32_t>(quantum_);
        push(new_, i);
    }
    if (backlog_pkts > limit_) drop_fat();
}

// Queue full: take a packet from the flow holding the most bytes.
void FqCodel::drop_fat() {
    Flow* fat = nullptr;
    for (Flow& f : flows_)
        if (f.head && (!fat || f.bytes > fat->bytes)) fat = &f;
    if (!fat) return;
    rte_pktmbuf_free(pop_pkt(*fat));
    drops_overflow++;
}

rte_mbuf* FqCodel::do_dequeue(Flow& f, uint64_t now, bool& ok) {
    ok = false;
    if (!f.head) { f.first_above = 0; return nullptr; }
    rte_mbuf* m = pop_pkt(f);
    uint64_t sojourn = now - meta(m)->enq_ns;
    if (sojourn < target_ns || backlog_bytes <= quantum_) {
        f.first_above = 0;
    } else if (f.first_above == 0) {
        f.first_above = now + interval_ns;
    } else if (now >= f.first_above) {
        ok = true;
    }
    return m;
}

rte_mbuf* FqCodel::codel_dequeue(Flow& f, uint64_t now) {
    auto law = [this](uint64_t t, uint32_t count) {
        return t + static_cast<uint64_t>(static_cast<double>(interval_ns) / std::sqrt(static_cast<double>(count)));
    };
    bool ok;
    rte_mbuf* m = do_dequeue(f, now, ok);
    if (f.dropping) {
        if (!ok) {
            f.dropping = false;
        } else {
            while (m && f.dropping && now >= f.drop_next) {
                rte_pktmbuf_free(m);
                drops_codel++;
                f.count++;
                m = do_dequeue(f, now, ok);
                if (!ok) f.dropping = false;
                else f.drop_next = law(f.drop_next, f.count);
            }
        }
    } else if (ok) {
        rte_pktmbuf_free(m);
        drops_codel++;
        m = do_dequeue(f, now, ok);
        f.dropping = true;
        uint32_t delta = f.count - f.lastcount;
        f.count = (delta > 1 && now - f.drop_next < 16 * interval_ns) ? delta : 1;
        f.lastcount = f.count;
        f.drop_next = law(now, f.count);
    }
    return m;
}

rte_mbuf* FqCodel::dequeue(uint64_t now) {
    for (;;) {
        List* l = new_.head >= 0 ? &new_ : old_.head >= 0 ? &old_ : nullptr;
        if (!l) return nullptr;
        int32_t i = l->head;
        Flow& f = flows_[i];
        if (f.deficit <= 0) {
            f.deficit += static_cast<int32_t>(quantum_);
            pop(*l);
            f.where = 2;
            push(old_, i);
            continue;
        }
        rte_mbuf* m = codel_dequeue(f, now);
        if (!m) {
            pop(*l);
            // An emptied new flow gets one pass through the old list so it
            // cannot starve the old flows by reappearing as new each time.
            if (l == &new_ && old_.head >= 0) { f.where = 2; push(old_, i); }
            else f.where = 0;
            continue;
        }
        f.deficit -= static_cast<int32_t>(rte_pktmbuf_pkt_len(m));
        return m;
    }
}

Shaper::Shaper(uint64_t rate_bps, uint32_t overhead)
    : rate_Bps_(0), overhead_(overhead), tokens_(0) {
    set_rate(rate_bps);
    tokens_ = burst_;
}

void Shaper::set_rate(uint64_t rate_bps) {
    const uint64_t bytes = std::max<uint64_t>(1, rate_bps / 8);
    if (bytes == rate_Bps_) return;
    rate_Bps_ = bytes;
    last_ns_ = 0;
    burst_ = static_cast<int64_t>(rate_Bps_ / 250);  // 4 ms of traffic
    if (burst_ < 3200) burst_ = 3200;
    tokens_ = std::min(tokens_, burst_);
}

unsigned Shaper::dequeue_burst(rte_mbuf** out, unsigned max, uint64_t now) {
    if (last_ns_ == 0 || now < last_ns_) last_ns_ = now;
    uint64_t elapsed = now - last_ns_;
    if (elapsed > 1000000000ull) { elapsed = 1000000000ull; last_ns_ = now - elapsed; }
    uint64_t add = elapsed * rate_Bps_ / 1000000000ull;
    if (add) {
        // Advance the clock only by the time that was turned into tokens, so
        // the fraction of a byte earned in a short loop is never lost.
        last_ns_ += add * 1000000000ull / rate_Bps_;
        tokens_ += static_cast<int64_t>(add);
        if (tokens_ >= burst_) { tokens_ = burst_; last_ns_ = now; }
    }
    unsigned n = 0;
    while (n < max && tokens_ > 0) {
        rte_mbuf* m = q.dequeue(now);
        if (!m) break;
        uint32_t len = rte_pktmbuf_pkt_len(m);
        tokens_ -= static_cast<int64_t>(len) + overhead_;
        sent_pkts++;
        sent_bytes += len;
        out[n++] = m;
    }
    return n;
}

void shaper_loop(Shared& sh, Shaper* shapers[][2], uint16_t txq) {
    rte_mbuf* in[BURST];
    rte_mbuf* out[BURST];
    const unsigned nwan = sh.cfg.nwan;
    // The shaper sleeps (idle.hpp) only with nothing in its queues: a packet
    // that waits for tokens is work, and is sent the moment they are there.
    // It has no receive queue: where the lcores wait for an interrupt
    // (Shared::intr), the workers wake it when they leave it a packet.
    Idle idle(sh.cfg.idle_sleep_us, clock_ns());
    if (idle.on()) idle_thread_setup();
    Waiter* const wt = sh.intr && idle.on() ? &sh.wait[WAIT_SHAPER] : nullptr;
    bool armed = false;
    uint64_t waits = 0, woken = 0;
    auto publish = [&](bool final) {
        for (unsigned u = 0; u < nwan; u++)
            for (auto* s : shapers[u])
                if (s) s->publish_stats(final);
    };
    uint64_t slept = 0, next_stats = 0;
    while (!sh.stop.load(std::memory_order_relaxed)) {
        uint64_t now = clock_ns();
        if (unlikely(sh.rates_changed.load(std::memory_order_acquire))) {
            rte_spinlock_lock(&sh.rate_lock);
            for (unsigned u = 0; u < nwan; u++)
                for (unsigned s = 0; s < 2; s++)
                    if (shapers[u][s]) shapers[u][s]->set_rate(sh.cfg.wan[u].shape_bps[s]);
            sh.rates_changed.store(false);
            rte_spinlock_unlock(&sh.rate_lock);
        }
        sh.shaper_alive_ms.store(now / 1000000, std::memory_order_relaxed);
        unsigned work = 0;
        for (int side = 0; side < 2; side++) {
            if (!sh.shape[0][side]) continue;
            for (unsigned w = 0; w < sh.nworkers; w++) {
                unsigned n = rte_ring_sc_dequeue_burst(sh.shape[w][side], reinterpret_cast<void**>(in), BURST, nullptr);
                work += n;
                for (unsigned i = 0; i < n; i++) {
                    Shaper* s = in[i]->vlan_tci_outer < nwan ? shapers[in[i]->vlan_tci_outer][side] : nullptr;
                    if (s) s->enqueue(in[i], now);
                    else rte_pktmbuf_free(in[i]);
                }
            }
            for (unsigned u = 0; u < nwan; u++) {
                Shaper* s = shapers[u][side];
                unsigned n = s ? s->dequeue_burst(out, BURST, now) : 0;
                if (s) work += n + s->q.backlog_pkts;
                // What an uplink brought in may leave by several LAN ports: one call per run of a port.
                for (unsigned a = 0, b; a < n; a = b) {
                    for (b = a + 1; b < n && out[b]->port == out[a]->port; b++) {}
                    uint16_t sent = sh.tx(sh.tx_ctx, out[a]->port, txq, out + a, static_cast<uint16_t>(b - a));
                    if (sent < b - a) rte_pktmbuf_free_bulk(out + a + sent, b - a - sent);
                }
            }
        }
        if (unlikely(now >= next_stats)) {
            publish(false);
            next_stats = now + STATS_INTERVAL_MS * 1000000;
        }
        const uint64_t nap = idle.after_round(now, work != 0);
        if (!nap) {
            if (unlikely(armed)) {  // the last look found packets
                wt->disarm();
                armed = false;
            }
            continue;
        }
        if (wt && !armed) {  // as Worker::run: say so, look once more, then wait
            wt->arm();
            armed = true;
            continue;
        }
        const uint64_t t0 = clock_ns();
        if (wt) {
            woken += wt->wait(IDLE_WAIT_MAX_MS);
            wt->disarm();
            armed = false;
            sh.shaper_waits.store(++waits, std::memory_order_relaxed);
            sh.shaper_woken.store(woken, std::memory_order_relaxed);
        } else {
            idle_sleep(nap);
        }
        slept += clock_ns() - t0;
        sh.shaper_sleep_ns.store(slept, std::memory_order_relaxed);
    }
    if (armed) wt->disarm();
    publish(true);
}

}  // namespace nr
