// What a worker does with the firewall rules besides reading them for a new
// flow (Firewall::judge): the conditions that are not in the packet (the
// network, the uplink, the time, the limits), the packets reported for the
// rules with `log`, the rules and forwards that change while the router runs,
// and the sessions looked at again when the rules decide otherwise than they
// did.
#include "worker.hpp"

namespace nr {

namespace {
In6 as_in6(rte_be32_t a) {
    In6 x{};
    put(x.b, a);
    return x;
}
}  // namespace

// The verdict on an IPv4 packet between the LAN and an uplink. False = refused, and counted.
bool Worker::fw_judge(FwDir d, Proto pr, rte_be32_t src, rte_be16_t sport, rte_be32_t dst, rte_be16_t dport, unsigned up,
                      int net) {
    const Config& c = sh_.cfg;
    FwCtx x = fw_ctx();
    x.up = static_cast<int8_t>(up);
    if (c.fw.nets()) {  // the inside end: the source of what goes out, the destination of what comes in
        // (A subnet on several ports is one network to the rules: the first that has it.)
        if (net < 0) net = c.lan_of(d == FW_OUT ? src : dst);
        else if (unlikely(c.twins)) net = static_cast<int>(c.lan_seg(static_cast<unsigned>(net)));
        x.net[d == FW_OUT ? 0 : 1] = static_cast<int8_t>(net);
    }
    const uint16_t sp = rte_be_to_cpu_16(sport), dp = rte_be_to_cpu_16(dport);
    const Verdict v = c.fw.judge(d, pr, src, sp, dst, dp, x);
    if (unlikely(x.hit && x.hit->log)) fw_log(d, pr, as_in6(src), sp, as_in6(dst), dp, false, *x.hit);
    if (v != V_DENY) return true;
    (d == FW_OUT ? st.fw_out : st.fw_in)++;
    return false;
}

// The same for IPv6, ports in host order; the caller counts.
Verdict Worker::fw6_judge(FwDir d, Proto pr, const In6& src, uint16_t sport, const In6& dst, uint16_t dport, int net) {
    const Config& c = sh_.cfg;
    if (likely(!c.fw.has6(d))) return V_NONE;
    FwCtx x = fw_ctx();
    x.up = static_cast<int8_t>(c.up6);
    if (c.fw.nets()) {
        if (net < 0) net = c.lan_of6(d == FW_OUT ? src : dst);
        x.net[d == FW_OUT ? 0 : 1] = static_cast<int8_t>(net);
    }
    const Verdict v = c.fw.judge6(d, pr, src, sport, dst, dport, x);
    if (unlikely(x.hit && x.hit->log)) fw_log(d, pr, src, sport, dst, dport, true, *x.hit);
    return v;
}

// A packet that a rule with `log` decided: left for the main lcore, which
// prints it. No more than fw-log-rate of them in a second; the rest is counted.
void Worker::fw_log(FwDir d, Proto pr, const In6& src, uint16_t sport, const In6& dst, uint16_t dport, bool v6,
                    const FwRule& r) {
    if (now_ - log_window_ >= 1000) {
        log_window_ = now_;
        log_count_ = 0;
    }
    if (log_count_ >= sh_.cfg.fw_log_rate) {
        st.fw_log_lost++;
        return;
    }
    log_count_++;
    const FwLogRec rec{src, dst, sport, dport, r.no, static_cast<uint8_t>(pr), static_cast<uint8_t>(d), v6, r.allow};
    if (!fwlog.put(rec)) st.fw_log_lost++;
}

// Worker 0, when the main lcore asks (Shared::ctl_ask): puts the rules and
// forwards of the control socket in place of the ones in use, which it leaves
// to the main lcore in exchange, and has every worker look at its sessions
// again. Prepare DHCP lease changes before pausing other workers and
// publish the lease list after releasing them.
void Worker::rules_apply() {
    sh_.ctl_ask.store(false);
    RuleSet* r = sh_.rules_new.exchange(nullptr);
    const bool again = sh_.review_ask.exchange(false);
    if (!r && !again) return;
    // Only worker 0 touches the server. Check its current leases, never
    // the (possibly older) list published to the control socket.
    if (r && r->revoke && !dhcpd_revoke(r->revoke)) r->error = "no lease for that address";
    if (r && r->settings && !dhcpd_update(*r->settings))
        r->error = "reservation conflicts with an active lease, offer or quarantine";
    const bool accepted = r && r->error.empty();
    sh_.change(id, [&] {
        if (accepted && r->settings) {
            Config& c = sh_.cfg;
            Config& next = *r->settings;
            static_cast<Timeouts&>(c) = next;
            for (unsigned i = 0; i < c.nlan; i++)
                c.dhcp_srv[i].hosts.swap(next.dhcp_srv[i].hosts);
            if (c.portmap != next.portmap) {
                c.portmap.swap(next.portmap);
                sh_.portmap_gen++;
                pm_ann_left_ = c.portmap.empty() ? 0 : 10;
                pm_ann_next_ = now_;
            }
            c.portmap_all = next.portmap_all;
            rte_spinlock_lock(&sh_.rate_lock);
            for (unsigned u = 0; u < c.nwan; u++)
                for (unsigned s = 0; s < 2; s++) c.wan[u].shape_bps[s] = next.wan[u].shape_bps[s];
            sh_.rates_changed.store(true);
            rte_spinlock_unlock(&sh_.rate_lock);
        }
        if (accepted && r->policy) {
            const auto& old = sh_.cfg.snat;
            if (old.dmz != r->snat.dmz || old.dmz_up != r->snat.dmz_up || old.fwd != r->snat.fwd) sh_.snat_gen++;
            std::swap(sh_.cfg.fw, r->fw);
            std::swap(sh_.cfg.snat, r->snat);
            sh_.rules_gen++;
        }
        if (again || (accepted && r->policy)) sh_.review_gen++;
    });
    sync();
    if (accepted && r->settings && dhcpd_ && dhcpd_->dirty) dhcpd_publish();
    if (r) sh_.rules_done.fetch_add(1);
}

// The rules changed, or a rule with hours began or ended to apply: a session
// that the rules of the moment would refuse to open is ended, so that a flow
// does not outlive the permission it was opened under. The whole of each
// table within about a second, a share of it at each millisecond. The look
// changes nothing else: no limit counts it and nothing is reported.
//
// A session is judged as the flow was opened: from the LAN or from outside
// (Session::used). For IPv6 from outside that needs a rule that allows it, as
// it did when it was opened.
void Worker::review(uint64_t now) {
    if (now == review_tick_) return;
    review_tick_ = now;
    const Config& c = sh_.cfg;
    const uint32_t budget = c.max_sessions / 1024 + 16;
    FwCtx base;
    base.tow = static_cast<uint16_t>(sh_.tow.load(std::memory_order_relaxed));
    base.now_ms = now;
    const bool nets = c.fw.nets();
    if (nat.reviewing())
        nat.review(budget, [&](const Session& s, const Mapping& mp) {
            const bool in = s.used == U_OUTSIDE;
            if (!c.fw.has4(in ? FW_IN : FW_OUT)) return false;
            FwCtx x = base;
            x.up = static_cast<int8_t>(s.up);
            if (nets) x.net[in ? 1 : 0] = static_cast<int8_t>(c.lan_of(mp.inside_ip));
            const Proto pr = static_cast<Proto>(s.proto);
            const uint16_t ip = rte_be_to_cpu_16(mp.inside_port), rp = rte_be_to_cpu_16(s.remote_port);
            return (in ? c.fw.judge(FW_IN, pr, s.remote_ip, rp, mp.inside_ip, ip, x)
                       : c.fw.judge(FW_OUT, pr, mp.inside_ip, ip, s.remote_ip, rp, x)) == V_DENY;
        });
    if (fw6.reviewing())
        fw6.review(budget, [&](const Session6& s) {
            const bool in = s.used == U_OUTSIDE;
            FwCtx x = base;
            x.up = static_cast<int8_t>(c.up6);
            if (nets) x.net[in ? 1 : 0] = static_cast<int8_t>(c.lan_of6(s.key.inside));
            const Proto pr = static_cast<Proto>(s.key.proto);
            const uint16_t ip = rte_be_to_cpu_16(s.key.inside_port), rp = rte_be_to_cpu_16(s.key.remote_port);
            if (in) return c.fw.judge6(FW_IN, pr, s.key.remote, rp, s.key.inside, ip, x) != V_ALLOW;
            return c.fw.judge6(FW_OUT, pr, s.key.inside, ip, s.key.remote, rp, x) == V_DENY;
        });
    // Between LAN networks a worker has the half of a flow it sees: opened by
    // a packet of its sender ("inside"), or by a note that the other end
    // ("remote") opened the flow.
    if (lan.reviewing())
        lan.review(budget, [&](const Session6& s) {
            const bool noted = s.used == U_OUTSIDE;
            const In6& from = noted ? s.key.remote : s.key.inside;
            const In6& to = noted ? s.key.inside : s.key.remote;
            const bool ports = s.key.proto != P_ICMP;
            const uint16_t fp = ports ? rte_be_to_cpu_16(noted ? s.key.remote_port : s.key.inside_port) : 0;
            const uint16_t tp = ports ? rte_be_to_cpu_16(noted ? s.key.inside_port : s.key.remote_port) : 0;
            return lan_verdict(from, fp, to, tp, static_cast<Proto>(s.key.proto), base, false) == V_DENY;
        });
}

}  // namespace nr
