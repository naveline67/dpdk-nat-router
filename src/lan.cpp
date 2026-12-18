// Packets from one LAN network to another (lan-routing): forwarded as they
// are, nothing is translated. The flows are followed all the same, so that
// the `lan` rules can say who may open a flow to whom and the answers still
// pass.
//
// The LAN ports deliver a packet to the worker its source address and port
// name (steer.hpp), so the two directions of a flow between two LAN hosts
// arrive on two workers as a rule. No packet is passed between them for that.
// Each worker keeps the half of the flow it sees, in a table of its own
// (Worker::lan, fw6.hpp), under the direction it sees: "inside" is the host
// whose packets come to this worker, "remote" the one they go to. An IPv4
// flow is kept under IPv4-mapped addresses. What a half must know of the
// other direction (that the flow exists, that the other end answers, that it
// closed the connection) the other worker tells it with a note over the
// hand-off ring: when it opens its half, when the state of its half changes,
// and every LAN_NOTE_MS while packets go by. A note is a few bytes in a
// buffer, counted in `lan_note`, never a packet of the traffic.
//
// A note may be on its way when the first answer comes: the answer is in a
// burst of the port, the note in a ring that is read after the ports. So a
// packet that finds no half is not judged at once. It is kept until the
// rings have been read, at the end of the same round (lan_retry), and only
// then, when there is still nothing, is it the first packet of a new flow
// for the rules to judge. The note of a flow is put in the ring before the
// packet that opened it is sent, so the answer cannot come first.
//
// The same for an ICMP error, which is forwarded only when it is about a
// half that exists: the "port unreachable" a host answers the first datagram
// of a flow with is about the half that the note makes. It is kept as an
// answer is, and dropped when the rings have been read and there is still
// nothing. (Until 2026-12-15 it was dropped at once. With workers that poll
// that was never seen; with the timed sleep one such error in eight was
// lost, and two in three with workers that wait for an interrupt, which a
// note and an error wake at the same moment.)
#include <netinet/in.h>

#include <rte_ring.h>

#include "worker.hpp"

namespace nr {

namespace {
constexpr unsigned ETH = sizeof(rte_ether_hdr);
constexpr rte_be16_t BE_IPV6 = RTE_BE16(RTE_ETHER_TYPE_IPV6);
constexpr unsigned NOTE_LEN = ETH + sizeof(Flow6Key) + 1;  // the key of the half it is for, and the TCP flags of a packet

In6 mapped(rte_be32_t a) {
    In6 x{};
    x.b[10] = x.b[11] = 0xff;
    put(x.b + 12, a);
    return x;
}
bool is_mapped(const In6& a) {
    static const uint8_t pre[12] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff};
    return std::memcmp(a.b, pre, sizeof pre) == 0;
}
rte_be32_t v4_of(const In6& a) { return ld32(a.b + 12); }
In6 as_in6(rte_be32_t a) {
    In6 x{};
    put(x.b, a);
    return x;
}
}  // namespace

// An IPv4 packet to a host of another LAN network than its sender's; ip4_in
// checked the source and the destination.
//
// TCP, UDP and echo are followed. An ICMP error is forwarded when it is about
// a flow that exists: its quoted packet names the half of the worker the
// answers of that flow come to, and the error is handed to that worker when
// another one received it. Anything else is not carried.
void Worker::lan4(rte_mbuf* m, const Pkt& p, unsigned to, bool from_nic) {
    const rte_be32_t src = ld32(p.ip + IPH_SRC), dst = ld32(p.ip + IPH_DST);
    Flow6Key k;
    std::memset(&k, 0, sizeof k);
    rte_be32_t own_ip = src;  // what the LAN port steers the packets of this half by
    rte_be16_t own_port = 0;
    bool err = false;
    k.inside = mapped(src);
    k.remote = mapped(dst);
    switch (p.ip[IPH_PROTO]) {
    case IPPROTO_TCP:
    case IPPROTO_UDP:
        if (p.l4_len < (p.ip[IPH_PROTO] == IPPROTO_TCP ? 20u : 8u)) return drop(m, st.unsupported);
        k.proto = p.ip[IPH_PROTO] == IPPROTO_TCP ? P_TCP : P_UDP;
        own_port = k.inside_port = ld16(p.l4);
        k.remote_port = ld16(p.l4 + 2);
        break;
    case IPPROTO_ICMP: {
        if (p.l4_len < 8) return drop(m, st.unsupported);
        const uint8_t type = p.l4[ICMP_TYPE];
        k.proto = P_ICMP;
        if (type == 8 || type == 0) {  // echo: a host of either network may ask, the other answers
            k.inside_port = ld16(p.l4 + ICMP_ID);
            break;
        }
        if (type != 3 && type != 11 && type != 12) return drop(m, st.unsupported);
        // The quoted packet went the other way: from the host this error is for, to a host of the sender's side.
        const uint8_t* in = p.l4 + 8;
        const unsigned iihl = p.l4_len >= 8 + 20 ? (in[0] & 0xf) * 4u : 0;
        if (iihl < 20 || (in[0] >> 4) != 4 || p.l4_len < 8 + iihl + 8 || ld32(in + IPH_SRC) != dst)
            return drop(m, st.unsupported);
        const uint8_t* il4 = in + iihl;
        own_ip = ld32(in + IPH_DST);
        if (own_ip != src || (ld16(in + IPH_FRAG) & RTE_BE16(0x1fff))) return drop(m, st.unsupported);
        k.inside = mapped(own_ip);
        if (in[IPH_PROTO] == IPPROTO_TCP || in[IPH_PROTO] == IPPROTO_UDP) {
            k.proto = in[IPH_PROTO] == IPPROTO_TCP ? P_TCP : P_UDP;
            own_port = k.inside_port = ld16(il4 + 2);
            k.remote_port = ld16(il4);
        } else if (in[IPH_PROTO] == IPPROTO_ICMP && (il4[ICMP_TYPE] == 0 || il4[ICMP_TYPE] == 8)) {
            k.inside_port = ld16(il4 + ICMP_ID);
        } else {
            return drop(m, st.unsupported);
        }
        err = true;
        break;
    }
    default:
        return drop(m, st.unsupported);
    }
    const unsigned owner = sh_.steer.inside(own_ip, own_port);
    if (unlikely(first_frag_)) {
        // The first fragment of a datagram, as in route4: the NIC hashed it
        // by its addresses, and this worker now knows where the fragments
        // that follow have to go.
        if (err) return drop(m, st.unsupported);
        frags_.first(*first_frag_, now_).owner = static_cast<uint8_t>(owner);
    } else if (from_nic && !err && k.proto != P_ICMP && (m->ol_flags & RTE_MBUF_F_RX_RSS_HASH) &&
               sh_.steer.queue_of(LAN, m->hash.rss) != owner) {
        st.rss_mismatch++;
    }
    if (owner != id) return pass(owner, m, LAN, from_nic);
    if (p.ip[IPH_TTL] <= 1) {
        icmp_reply(m, p, LAN, 11, 0, 0);
        return drop(m, st.ttl);
    }
    if (err) {  // errors never create or refresh state
        if (!lan.find(k)) return lan_later(m) ? void() : drop(m, st.filtered);
        st.icmp_err++;
    } else {
        Session6* s = lan_flow(m, k, p.l4);
        if (!s) return;  // kept for later, or refused
        lan_touch(*s, p.l4);
    }
    if (unlikely(first_frag_)) frag_accepted().lan = true;
    ip_dec_ttl(p.ip);
    st.lan_fwd++;
    (void)to;  // the network of the destination: emit_lan finds it again, as it must for a packet that waited
    emit_lan(m, dst);
}

// The same for IPv6; ip6_in checked the source and the destination.
void Worker::lan6(rte_mbuf* m, const Pkt6& p, unsigned to, bool from_nic) {
    Flow6 f;
    if (!lan6_key(p, f)) return drop(m, st.unsupported);
    const In6 dst = ld6(p.ip + V6_DST);
    if (f.err && !(f.k.remote == dst)) return drop(m, st.unsupported);  // an error goes to the sender of what it quotes
    const bool ports = f.k.proto <= P_UDP;
    const unsigned owner = sh_.steer.owner6(f.k.inside, f.k.remote, ports ? f.k.inside_port : 0, ports ? f.k.remote_port : 0);
    if (from_nic && !is_ext6(p.ip[V6_NH]) && !f.err && ports && sh_.steer.v6_nic[port_of(m, LAN)] && (m->ol_flags & RTE_MBUF_F_RX_RSS_HASH) &&
        sh_.steer.queue_of(LAN, m->hash.rss) != owner)
        st.rss_mismatch++;
    if (first6_) frags6_.first(*first6_, now_).owner = static_cast<uint8_t>(owner);
    if (owner != id) return pass(owner, m, LAN, from_nic);
    if (p.ip[V6_HLIM] <= 1) {
        icmp6_error(m, p, LAN, I6_TIME_EXCEEDED, 0);
        return drop(m, st.ttl);
    }
    if (f.err) {
        if (!lan.find(f.k)) return lan_later(m) ? void() : drop(m, st.filtered);
        st.icmp_err++;
    } else {
        Session6* s = lan_flow(m, f.k, p.l4);
        if (!s) return;
        lan_touch(*s, p.l4);
    }
    if (first6_) frag6_accepted();
    p.ip[V6_HLIM]--;
    st.lan_fwd++;
    m->vlan_tci = static_cast<uint16_t>(to);
    emit6(m, LAN, dst, true);
}

// A TCP packet that opens a connection: SYN without ACK.
static bool tcp_opens(uint8_t flags) { return (flags & (TCP_SYN | TCP_ACK)) == TCP_SYN; }

// Keeps a packet whose half this worker does not have until the rings have
// been read, at the end of this round (lan_retry). False when it has to be
// judged now: the rings have been read, or there is no room. (Nor a first
// fragment: what is remembered of its datagram is being written.)
bool Worker::lan_later(rte_mbuf* m, bool fragment6) {
    if (lan_final_ || first_frag_ || first6_ || nlheld_ >= LAN_HOLD) return false;
    lheld_from_[nlheld_] = fragment6 ? ring_from_ : UINT_MAX;
    lheld_[nlheld_++] = m;
    return true;
}

// This worker's half of the flow of a packet. Null when the packet is not to
// be forwarded now: it is kept until the notes of this round have been read,
// or the rules refuse the flow it would open, or the table is full; the
// packet is then no longer the caller's.
Session6* Worker::lan_flow(rte_mbuf* m, const Flow6Key& k, const uint8_t* l4) {
    if (Session6* s = lan.find(k)) return s;
    if (lan_later(m)) return nullptr;
    const bool ports = k.proto != P_ICMP;
    const uint16_t ip = ports ? rte_be_to_cpu_16(k.inside_port) : 0, rp = ports ? rte_be_to_cpu_16(k.remote_port) : 0;
    if (lan_verdict(k.inside, ip, k.remote, rp, static_cast<Proto>(k.proto), fw_ctx(), true) == V_DENY) {
        drop(m, st.fw_lan);
        return nullptr;
    }
    // A TCP packet from the middle of a connection nothing is known of (the
    // router restarted, or the rules ended its halves) does not say who
    // opened it. It goes on only where the rules let either end open towards
    // the other; otherwise a connection the rules ended would be back with
    // the next packet of the end that may open.
    if (k.proto == P_TCP && !tcp_opens(l4[TCP_FLAGS]) && lan_quiet(k.remote, rp, k.inside, ip, P_TCP) == V_DENY) {
        drop(m, st.fw_lan);
        return nullptr;
    }
    // It counts in the share of the station that sent the packet (Fw6::hosts_).
    Session6* s = lan.open(k, now_, false, &rte_pktmbuf_mtod(m, rte_ether_hdr*)->src_addr);
    if (!s) drop(m, lan.host_refused() ? st.host_limit : st.no_session);
    return s;
}

// The same question without a packet at hand: nothing is reported, and no
// limit is used up.
Verdict Worker::lan_quiet(const In6& from, uint16_t fp, const In6& to, uint16_t tp, Proto pr) {
    FwCtx quiet;
    quiet.tow = static_cast<uint16_t>(sh_.tow.load(std::memory_order_relaxed));
    quiet.now_ms = now_;
    return lan_verdict(from, fp, to, tp, pr, quiet, false);
}

// What the `lan` rules say of a flow that one LAN host opens to another.
// report: the packet is reported when the rule that decides has `log`.
Verdict Worker::lan_verdict(const In6& from, uint16_t fp, const In6& to, uint16_t tp, Proto pr, FwCtx x, bool report) {
    const Config& c = sh_.cfg;
    if (is_mapped(from)) {
        if (!c.fw.has4(FW_LAN)) return V_NONE;
        const rte_be32_t a = v4_of(from), b = v4_of(to);
        if (c.fw.nets()) {
            x.net[0] = static_cast<int8_t>(c.lan_of(a));
            x.net[1] = static_cast<int8_t>(c.lan_of(b));
        }
        const Verdict v = c.fw.judge(FW_LAN, pr, a, fp, b, tp, x);
        if (report && x.hit && x.hit->log) fw_log(FW_LAN, pr, as_in6(a), fp, as_in6(b), tp, false, *x.hit);
        return v;
    }
    if (!c.fw.has6(FW_LAN)) return V_NONE;
    if (c.fw.nets()) {
        x.net[0] = static_cast<int8_t>(c.lan_of6(from));
        x.net[1] = static_cast<int8_t>(c.lan_of6(to));
    }
    const Verdict v = c.fw.judge6(FW_LAN, pr, from, fp, to, tp, x);
    if (report && x.hit && x.hit->log) fw_log(FW_LAN, pr, from, fp, to, tp, true, *x.hit);
    return v;
}

// A packet of this half goes by. The other half is told when that changes
// something it must know, and now and then so that it does not expire while
// only this direction has traffic.
void Worker::lan_touch(Session6& s, const uint8_t* l4) {
    const uint8_t before = s.flags;
    lan.touch(s, true, l4, now_);
    const uint32_t now32 = static_cast<uint32_t>(now_);
    if (likely(s.flags == before && now32 - s.note_ms < LAN_NOTE_MS)) return;
    s.note_ms = now32;
    lan_note(s.key, s.key.proto == P_TCP ? l4[TCP_FLAGS] : 0);
}

// Tells the worker that keeps the other half of a flow: the key of that
// half, and the TCP flags of the packet at hand. It goes into the ring at
// once, ahead of the packet, which is sent at the end of the round.
void Worker::lan_note(const Flow6Key& k, uint8_t tcp_flags) {
    const bool ports = k.proto != P_ICMP;
    Flow6Key r;
    std::memset(&r, 0, sizeof r);
    r.inside = k.remote;
    r.remote = k.inside;
    r.inside_port = ports ? k.remote_port : k.inside_port;  // echo: both halves under the identifier
    r.remote_port = ports ? k.inside_port : 0;
    r.proto = k.proto;
    r.zero[0] = k.zero[0];  // protocol number for P_OTHER
    const unsigned peer = is_mapped(r.inside) ? sh_.steer.inside(v4_of(r.inside), ports ? r.inside_port : 0)
                                              : sh_.steer.owner6(r.inside, r.remote, ports ? r.inside_port : 0, ports ? r.remote_port : 0);
    if (peer == id) return lan_noted(r, tcp_flags);
    rte_mbuf* m = rte_pktmbuf_alloc(sh_.pool);
    auto* d = m ? reinterpret_cast<uint8_t*>(rte_pktmbuf_append(m, NOTE_LEN)) : nullptr;
    if (!d) return rte_pktmbuf_free(m);
    std::memset(d, 0, ETH);
    reinterpret_cast<rte_ether_hdr*>(d)->ether_type = RTE_BE16(LAN_NOTE_TYPE);
    std::memcpy(d + ETH, &r, sizeof r);
    d[ETH + sizeof r] = tcp_flags;
    m->port = sh_.cfg.lan[0].dev;
    st.lan_note++;
    Buf& b = hob_[peer];
    b.p[b.n++] = m;
    flush_handoff(peer);
}

void Worker::lan_note_in(rte_mbuf* m) {
    Flow6Key k;
    uint8_t tcp_flags = 0;
    const bool ok = rte_pktmbuf_data_len(m) >= NOTE_LEN;
    if (ok) {
        const auto* d = rte_pktmbuf_mtod_offset(m, const uint8_t*, ETH);
        std::memcpy(&k, d, sizeof k);
        tcp_flags = d[sizeof k];
    }
    rte_pktmbuf_free(m);
    if (ok) lan_noted(k, tcp_flags);
}

// The other half says that a packet went by on its side. When this worker
// has no half yet, the other end ("remote") has opened the flow, and its half
// is made for the answers. The rules are asked once more here, without
// counting or reporting anything: a note may have been written under rules
// that have changed since, and must not bring back what they ended. For the
// same reason the note of a TCP packet that opens nothing makes a half only
// where either end may open towards the other, as in lan_flow.
void Worker::lan_noted(const Flow6Key& k, uint8_t tcp_flags) {
    Session6* s = lan.find(k);
    if (!s) {
        const bool ports = k.proto != P_ICMP;
        const uint16_t ip = ports ? rte_be_to_cpu_16(k.inside_port) : 0, rp = ports ? rte_be_to_cpu_16(k.remote_port) : 0;
        const Proto pr = static_cast<Proto>(k.proto);
        if (lan_quiet(k.remote, rp, k.inside, ip, pr) == V_DENY) return;
        if (pr == P_TCP && !tcp_opens(tcp_flags) && lan_quiet(k.inside, ip, k.remote, rp, pr) == V_DENY) return;
        if (!(s = lan.open(k, now_, true))) return;
    }
    if (k.proto == P_TCP) {  // as track (nat.hpp) does for a packet that comes in
        if ((tcp_flags & TCP_SYN) && !(tcp_flags & TCP_ACK) && tcp_closed(s->flags)) s->flags = 0;
        if (tcp_flags & TCP_FIN) s->flags |= S_FIN_IN;
        if (tcp_flags & TCP_RST) s->flags |= S_RST;
    }
    s->flags |= S_IN;
    s->last_ms = now_;
}

// The packets kept because nothing was known of their flow. The rings are
// read until they are empty, so every note written before this moment has
// been taken in; then each packet goes through the checks again, and what
// still has no half is judged as the first packet of a flow.
void Worker::lan_retry(uint64_t now) {
    if (likely(!nlheld_)) return;
    for (unsigned i = 0; i < 64 && drain_handoff(now); i++) {}
    now_ = now;
    rte_mbuf* go[LAN_HOLD];
    const unsigned n = nlheld_;
    std::memcpy(go, lheld_, n * sizeof go[0]);
    nlheld_ = 0;
    lan_final_ = true;
    for (unsigned i = 0; i < n; i++) {
        if (rte_pktmbuf_mtod(go[i], rte_ether_hdr*)->ether_type == BE_IPV6) {
            const bool fragment = lheld_from_[i] != UINT_MAX;
            if (fragment) ring_from_ = lheld_from_[i];
            ip6_in(go[i], LAN, fragment && ring_from_ == id);
            ring_from_ = id;
        } else ip4_in(go[i], LAN);
    }
    lan_final_ = false;
}

}  // namespace nr
