#include "nat.hpp"

#include <atomic>
#include <cstdio>
#include <cstring>
#include <stdexcept>

#include <rte_hash.h>

namespace nr {

namespace {
std::atomic<unsigned> g_instance{0};

rte_hash* make_hash(const char* kind, unsigned id, uint32_t entries, uint32_t key_len, int socket) {
    // A hash nobody outside can compute (hash.hpp).
    const rte_hash_function fn = key_len == 4 ? keyed_hash_4 : key_len == 8 ? keyed_hash_8 : keyed_hash_12;
    char name[RTE_HASH_NAMESIZE];
    std::snprintf(name, sizeof name, "nr_%s_%u_%u", kind, id, g_instance.fetch_add(1));
    rte_hash_parameters p{};
    p.name = name;
    p.entries = entries < 8 ? 8 : entries;
    p.key_len = key_len;
    p.hash_func = fn;
    p.socket_id = socket;
    rte_hash* h = rte_hash_create(&p);
    if (!h) throw std::runtime_error(std::string("rte_hash_create failed for ") + name);
    return h;
}
}  // namespace

Nat::Nat(unsigned id, const Config& cfg, const Steering& steer, int socket) : cfg_(cfg), steer_(steer), id_(id) {
    size_t ports = 0;
    for (unsigned up = 0; up < cfg.nwan; up++) {
        for (int pr = 0; pr < P_COUNT; pr++) maps_[up][pr].assign(65536, Mapping{});
        ports += fill_pool(up);
        // With an address by DHCP the share of this worker is not known yet,
        // and moves a little with the address: room for the largest.
        if (cfg.wan[up].dhcp) ports += 2048;
    }
    ses_.assign(cfg.max_sessions, Session{});
    for (uint32_t i = 0; i < cfg.max_sessions; i++) {
        ses_[i].next_free = free_head_;
        free_head_ = i;
    }
    in_max_ = cfg.max_sessions / 2;
    if (cfg.host_share < 100) host_sess_max_ = RTE_MAX(static_cast<uint32_t>(uint64_t{cfg.max_sessions} * cfg.host_share / 100), 1u);
    map_h_ = make_hash("map", id, static_cast<uint32_t>(ports) * P_COUNT, sizeof(MapKey), socket);
    ses_h_ = make_hash("ses", id, cfg.max_sessions, sizeof(SesKey), socket);
    // A host is counted while it has a mapping: never more hosts than mappings.
    host_h_ = make_hash("host", id, static_cast<uint32_t>(ports) * P_COUNT, sizeof(rte_be32_t), socket);
    hosts_.assign(static_cast<size_t>(rte_hash_max_key_id(host_h_)) + 1, HostUse{});
}

// ---- what a host holds ---------------------------------------------------------

HostUse* Nat::host(rte_be32_t ip) const {
    const int32_t at = rte_hash_lookup(host_h_, &ip);
    return at >= 0 ? &hosts_[at] : nullptr;
}

HostUse* Nat::host_make(rte_be32_t ip) {
    const int32_t at = rte_hash_add_key(host_h_, &ip);  // the place it has already, when it has one
    if (at < 0) return nullptr;
    HostUse& h = hosts_[at];
    hosts_used_ += h.none();
    return &h;
}

void Nat::host_done(rte_be32_t ip, HostUse* h) {
    if (!h || !h->none()) return;
    rte_hash_del_key(host_h_, &ip);
    hosts_used_--;
}

HostUse Nat::host_use(rte_be32_t ip) const {
    const HostUse* h = host(ip);
    return h ? *h : HostUse{};
}

// One mapping more for a host, in the pool of public ports of one uplink and
// protocol. Mappings left on the previous uplink after a move still count
// against that pool only.
bool Nat::host_room(const HostUse* h, Proto p, unsigned up) {
    if (cfg_.host_share >= 100 || !h) return true;
    const size_t most = RTE_MAX(pool_[up][p] * cfg_.host_share / 100, size_t{1});
    if (h->maps[up][p] < most) return true;
    st.host_full++;
    host_refused_ = true;
    return false;
}

// This worker's ports on the public address of an uplink: those its port delivers here.
size_t Nat::fill_pool(unsigned up) {
    std::vector<uint16_t> mine;
    for (unsigned p = cfg_.nat_port_first; p <= cfg_.nat_port_last; p++)
        if (steer_.pub[up][p] == id_) mine.push_back(static_cast<uint16_t>(p));
    for (int pr = 0; pr < P_COUNT; pr++) {
        PortFifo& f = free_[up][pr];
        f.v.assign(mine.size() ? mine.size() : 1, 0);
        f.head = f.count = 0;
        if (pr < 2) resv_[up][pr].assign(1024, 0);
        for (uint16_t p : mine) {
            // A port published by a forward is never handed out, nor the
            // identifier of the echo requests that watch the uplinks.
            if (cfg_.snat.reserved(up, static_cast<Proto>(pr), p)) {
                resv_[up][pr][p >> 6] |= 1ull << (p & 63);
                continue;
            }
            if (pr == P_ICMP && p == PROBE_ID && cfg_.nwan > 1) continue;
            f.push(p);
        }
        pool_[up][pr] = f.count;
    }
    return mine.size();
}

void Nat::rehome(unsigned up) {
    for (uint32_t i = 0; i < ses_.size(); i++)
        if (ses_[i].used && ses_[i].up == up) remove(i);
    for (unsigned i = npins_; i-- > 0;)
        if (pins_[i].up == up) drop_pin(i);
    fill_pool(up);
}

Nat::~Nat() {
    rte_hash_free(map_h_);
    rte_hash_free(ses_h_);
    rte_hash_free(host_h_);
}

PubRef Nat::find_out(Proto p, rte_be32_t ip, rte_be16_t port, PubRef guess) const {
    if (guess) {
        const Mapping& m = maps_[ref_up(guess)][p][ref_port(guess)];
        if (m.used == M_LIVE && m.inside_ip == ip && m.inside_port == port) return guess;
    }
    MapKey k{ip, port, p, 0};
    void* d;
    return rte_hash_lookup_data(map_h_, &k, &d) >= 0 ? static_cast<PubRef>(reinterpret_cast<uintptr_t>(d)) : 0;
}

// The mapping of an inside endpoint on a public port taken out of the pool,
// under its key and in the count of its host. False when one of the two
// tables has no room: nothing is left of it then but the port, the caller's.
bool Nat::add_mapping(Proto p, PubRef pub, rte_be32_t ip, rte_be16_t port) {
    HostUse* h = host_make(ip);
    MapKey k{ip, port, p, 0};
    if (!h || rte_hash_add_key_data(map_h_, &k, reinterpret_cast<void*>(static_cast<uintptr_t>(pub))) < 0) {
        host_done(ip, h);
        st.port_exhausted++;
        return false;
    }
    h->maps[ref_up(pub)][p]++;
    map(p, pub) = Mapping{ip, port, M_LIVE, 0, 0};
    maps_used_++;
    maps_on_[ref_up(pub)]++;
    st.map_created++;
    return true;
}

PubRef Nat::map_out(Proto p, rte_be32_t ip, rte_be16_t port, unsigned up) {
    if (PubRef pub = find_out(p, ip, port)) return pub;
    host_refused_ = false;
    PortFifo& f = free_[up][p];
    if (!host_room(host(ip), p, up)) return 0;  // first: a host with its share is refused for that, pool empty or not
    if (!f.count) { st.port_exhausted++; return 0; }
    const uint16_t pp = f.pop_random(rng_);
    const PubRef pub = pub_ref(up, pp);
    if (!add_mapping(p, pub, ip, port)) {
        f.push(pp);
        return 0;
    }
    return pub;
}

void Nat::free_mapping(Proto p, PubRef pub) {
    Mapping& m = map(p, pub);
    if (m.used == M_LIVE) {
        MapKey k{m.inside_ip, m.inside_port, p, 0};
        rte_hash_del_key(map_h_, &k);
    } else {
        orphans_--;  // its inside endpoint has another mapping by now, or none
    }
    if (HostUse* h = host(m.inside_ip)) {
        h->maps[ref_up(pub)][p]--;
        host_done(m.inside_ip, h);
    }
    m = Mapping{};
    free_[ref_up(pub)][p].push(ref_port(pub));  // FIFO: the port is reused as late as possible
    maps_used_--;
    maps_on_[ref_up(pub)]--;
    st.map_freed++;
}

void Nat::drop_if_idle(Proto p, PubRef pub) {
    const Mapping& m = map(p, pub);
    if (m.used && m.sessions == 0 && !m.pinned) free_mapping(p, pub);
}

void Nat::orphan(Proto p, PubRef pub) {
    Mapping& m = map(p, pub);
    if (m.used != M_LIVE) return;
    st.map_moved++;
    if (m.pinned) {  // the host asks again when its time is over, and is told the new public address
        for (unsigned i = 0; i < npins_; i++)
            if (pins_[i].pub == ref_port(pub) && pins_[i].up == ref_up(pub) && pins_[i].proto == p) {
                pins_[i] = pins_[--npins_];
                break;
            }
        m.pinned = 0;
    }
    if (m.sessions == 0) return free_mapping(p, pub);
    MapKey k{m.inside_ip, m.inside_port, p, 0};
    rte_hash_del_key(map_h_, &k);
    m.used = M_ORPHAN;
    orphans_++;
}

void Nat::guess_out(const MapKey* keys, unsigned n, PubRef* pp) const {
    const void* kp[RTE_HASH_LOOKUP_BULK_MAX];
    void* d[RTE_HASH_LOOKUP_BULK_MAX];
    uint64_t hits = 0;
    for (unsigned i = 0; i < n; i++) kp[i] = &keys[i];
    if (rte_hash_lookup_bulk_data(map_h_, kp, n, &hits, d) < 0) hits = 0;
    for (unsigned i = 0; i < n; i++) {
        pp[i] = hits >> i & 1 ? static_cast<PubRef>(reinterpret_cast<uintptr_t>(d[i])) : 0;
        if (pp[i]) rte_prefetch0(&maps_[ref_up(pp[i])][keys[i].proto][ref_port(pp[i])]);  // find_out() checks the guess there
    }
}

void Nat::guess_sessions(const SesKey* keys, unsigned n, const Session** s) const {
    const void* kp[RTE_HASH_LOOKUP_BULK_MAX];
    void* d[RTE_HASH_LOOKUP_BULK_MAX];
    uint64_t hits = 0;
    for (unsigned i = 0; i < n; i++) kp[i] = &keys[i];
    if (rte_hash_lookup_bulk_data(ses_h_, kp, n, &hits, d) < 0) hits = 0;
    for (unsigned i = 0; i < n; i++) {
        s[i] = hits >> i & 1 ? &ses_[reinterpret_cast<uintptr_t>(d[i])] : nullptr;
        if (s[i]) rte_prefetch0(s[i]);
    }
}

Session* Nat::session_lookup(Proto p, PubRef pub, rte_be32_t rip, rte_be16_t rport, bool create, uint64_t now,
                             bool from_outside) {
    const uint16_t pp = ref_port(pub);
    const uint8_t up = static_cast<uint8_t>(ref_up(pub));
    SesKey k{rip, rport, pp, p, up, {0, 0}};
    void* d;
    if (rte_hash_lookup_data(ses_h_, &k, &d) >= 0) return &ses_[reinterpret_cast<uintptr_t>(d)];
    if (!create) return nullptr;
    host_refused_ = false;
    if (from_outside && outside_full()) { st.in_full++; return nullptr; }
    if (free_head_ == UINT32_MAX) { st.sess_full++; return nullptr; }
    // A session its inside host opens counts for that host, up to its share
    // of the table. One made from outside does not: those have their own
    // limit, and must not be what keeps a host from opening flows itself.
    HostUse* const h = from_outside ? nullptr : host(map(p, pub).inside_ip);
    if (h && h->sessions >= host_sess_max_) {
        st.host_full++;
        host_refused_ = true;
        return nullptr;
    }
    uint32_t idx = free_head_;
    if (rte_hash_add_key_data(ses_h_, &k, reinterpret_cast<void*>(static_cast<uintptr_t>(idx))) < 0) {
        st.sess_full++;
        return nullptr;
    }
    Session& s = ses_[idx];
    free_head_ = s.next_free;
    s = Session{rip, rport, pp, p, static_cast<uint8_t>(from_outside && p == P_TCP ? S_NEW_IN : 0),
                static_cast<uint8_t>(from_outside ? U_OUTSIDE : U_INSIDE), up, {UINT32_MAX}, now, {}};
    s.lan_net = NO_NET;
    in_used_ += from_outside;
    if (h) h->sessions++;
    map(p, pub).sessions++;
    sess_used_++;
    st.sess_created++;
    return &s;
}

// The packets of a TCP connection that are rare: a SYN, a FIN, a RST, and any
// packet of a connection opened from outside that is not believed yet
// (S_NEW_IN).
//
// What the inside host sends is believed as it is. What comes from outside
// and would change how long the session lives is compared with the last
// packet of the inside host (TcpSeen), which only the true other end has
// seen:
//   - S_NEW_IN ends when the outside acknowledges what the inside host
//     sent. Flags alone would not show that it receives the answers: an ACK
//     is as easy to make up as a SYN.
//   - A RST or a FIN ends the connection for the router only when its
//     sequence number is where the inside host expects the next byte, or
//     within TCP_END_WINDOW beyond it (data on its way that the host had
//     not acknowledged yet). While the inside host has only sent its SYN,
//     there is no such number, and the RST must acknowledge that SYN
//     instead (RFC 9293, 3.10.7.3). A FIN may also begin up to
//     TCP_ACK_SLACK before that point: one sent again with data the host
//     has by now.
//   - A session on which the inside host has sent nothing yet is the
//     outside's own attempt, and ends when the outside says so.
// A RST or a FIN that does not pass is forwarded like any packet of the
// session, and refreshes it: the host it is for knows the exact numbers and
// decides for itself (RFC 5961). Only the router's own view of the session
// stays what it was, so that a made-up packet cannot shorten its timeout.
void track_rare(uint8_t& flags, TcpSeen& seen, bool outbound, const uint8_t* tcp, uint64_t& doubted) {
    const uint8_t tf = tcp[TCP_FLAGS];
    if (outbound) {
        if (tf & TCP_SYN) seen.seq = rte_cpu_to_be_32(rte_be_to_cpu_32(seen.seq) + 1);
        if (tf & TCP_FIN) flags |= S_FIN_OUT;
        if (tf & TCP_RST) flags |= S_RST;
        return;
    }
    const uint32_t seq = rte_be_to_cpu_32(ld32(tcp + TCP_SEQ)), ack = rte_be_to_cpu_32(ld32(tcp + TCP_ACKNO));
    // Does it acknowledge the last packet of the inside host?
    const bool acks = (flags & S_OUT) && (tf & TCP_ACK) && ack - rte_be_to_cpu_32(seen.seq) <= TCP_ACK_SLACK;
    if (acks) flags &= static_cast<uint8_t>(~S_NEW_IN);
    if (!(tf & (TCP_FIN | TCP_RST))) return;
    bool believed = true;
    if (flags & S_ACK_OUT) {
        const uint32_t before = tf & TCP_RST ? 0 : TCP_ACK_SLACK;
        believed = seq - rte_be_to_cpu_32(seen.ack) + before <= TCP_END_WINDOW + before;
    } else if (flags & S_OUT) {
        believed = acks;
    }
    if (!believed) {
        // Not counted on a connection that is closed already: the answers of
        // the other end to the last packets of a host that reset its own
        // connection look like this, and there is nothing left for them to end.
        doubted += !tcp_closed(flags);
        return;
    }
    if (tf & TCP_FIN) flags |= S_FIN_IN;
    if (tf & TCP_RST) flags |= S_RST;
}

uint64_t idle_timeout_ms(const Config& cfg, uint8_t proto, uint8_t flags, rte_be16_t remote_port) {
    uint32_t sec;
    if (proto == P_UDP) {
        sec = cfg.udp_timeout_s;
        if ((flags & (S_OUT | S_IN)) != (S_OUT | S_IN)) sec = RTE_MIN(sec, cfg.udp_unanswered_timeout_s);
        if (remote_port == DNS_PORT) sec = RTE_MIN(sec, cfg.udp_dns_timeout_s);
    } else if (proto == P_ICMP) sec = cfg.icmp_timeout_s;
    else if (tcp_closed(flags)) sec = cfg.tcp_closed_timeout_s;
    else if (flags & S_NEW_IN) sec = RTE_MIN(cfg.tcp_trans_timeout_s, TCP_NEW_IN_TIMEOUT_S);
    else if ((flags & (S_OUT | S_IN)) == (S_OUT | S_IN) && !(flags & (S_FIN_OUT | S_FIN_IN)))
        sec = cfg.tcp_est_timeout_s;
    else sec = cfg.tcp_trans_timeout_s;
    return static_cast<uint64_t>(sec) * 1000;
}

void Nat::remove(uint32_t idx) {
    Session& s = ses_[idx];
    SesKey k{s.remote_ip, s.remote_port, s.public_port, s.proto, s.up, {0, 0}};
    rte_hash_del_key(ses_h_, &k);
    Proto p = static_cast<Proto>(s.proto);
    const PubRef pub = pub_ref(s.up, s.public_port);
    in_used_ -= s.used == U_OUTSIDE;
    if (s.used == U_INSIDE)  // (its mapping is still there: it goes after its last session)
        if (HostUse* h = host(map(p, pub).inside_ip)) h->sessions--;
    s = Session{};
    s.next_free = free_head_;
    free_head_ = idx;
    sess_used_--;
    st.sess_expired++;
    Mapping& m = map(p, pub);
    if (--m.sessions == 0 && !m.pinned) free_mapping(p, pub);
}

void Nat::expire(uint64_t now, bool full) {
    if (!full && now == last_tick_) return;
    last_tick_ = now;
    uint32_t n = static_cast<uint32_t>(ses_.size());
    uint32_t budget = full ? n : n / 8192 + 16;  // whole table about every 8 s
    for (uint32_t i = 0; i < budget; i++) {
        uint32_t idx = cursor_;
        cursor_ = cursor_ + 1 == n ? 0 : cursor_ + 1;
        const Session& s = ses_[idx];
        if (!s.used) continue;
        // Idle for too long, or left on a mapping whose endpoint moved to another uplink.
        if (static_cast<int64_t>(now - s.last_ms) > static_cast<int64_t>(idle_timeout_ms(cfg_, s.proto, s.flags, s.remote_port)) ||
            (unlikely(orphans_) && maps_[s.up][s.proto][s.public_port].used == M_ORPHAN))
            remove(idx);
    }
    if (npins_ && (full || now >= pins_next_)) expire_pins(now);
}

// ---- pinned mappings ---------------------------------------------------------
//
// None of this is on the packet path: it runs for a request of a LAN host
// (portmap.cpp) and once per second. The packet path reads Mapping::pinned.

// A port of this worker's pool is either in the queue of free ports or used by
// a mapping, so one that is not used is somewhere in the queue. It changes
// places with the port at the head, which is then given out a little later
// than its turn.
bool Nat::take(Proto p, PubRef pub) {
    const unsigned up = ref_up(pub);
    const uint16_t pp = ref_port(pub);
    if (pp < cfg_.nat_port_first || pp > cfg_.nat_port_last || steer_.pub[up][pp] != id_ || maps_[up][p][pp].used ||
        cfg_.snat.reserved(up, p, pp) || (p == P_ICMP && pp == PROBE_ID && cfg_.nwan > 1))
        return false;
    return pull(free_[up][p], pp);
}

bool Nat::pull(PortFifo& f, uint16_t pp) {
    for (size_t i = 0, at = f.head; i < f.count; i++, at = at + 1 == f.v.size() ? 0 : at + 1)
        if (f.v[at] == pp) {
            f.v[at] = f.v[f.head];
            f.pop();
            return true;
        }
    return false;
}

void Nat::sync_reserved() {
    // What a port of this worker's pool is now, and what it was.
    auto now_resv = [this](unsigned up, unsigned pr, unsigned p) { return cfg_.snat.reserved(up, static_cast<Proto>(pr), static_cast<uint16_t>(p)); };
    auto was_resv = [this](unsigned up, unsigned pr, unsigned p) { return (resv_[up][pr][p >> 6] >> (p & 63) & 1) != 0; };
    auto mine = [this](unsigned up, unsigned p) { return steer_.pub[up][p] == id_; };
    // A forward can take either end of a mapping. The old public port
    // may still be free for other hosts, even on another uplink, but
    // replies from the inside endpoint now use the fixed translation.
    if (maps_used_ && cfg_.snat.active()) {
        auto leaves = [&](unsigned up, unsigned pr, uint16_t p) {
            if (now_resv(up, pr, p)) return true;
            const Mapping& m = maps_[up][pr][p];
            uint16_t pub;
            unsigned out;
            return m.used == M_LIVE && cfg_.snat.out(static_cast<Proto>(pr), m.inside_ip,
                       rte_be_to_cpu_16(m.inside_port), pub, out) != StaticNat::NONE;
        };
        for (unsigned i = npins_; i-- > 0;)
            if (leaves(pins_[i].up, pins_[i].proto, pins_[i].pub)) drop_pin(i);
        for (uint32_t i = 0; i < ses_.size(); i++)
            if (ses_[i].used && leaves(ses_[i].up, ses_[i].proto, ses_[i].public_port)) remove(i);
    }
    for (unsigned up = 0; up < cfg_.nwan; up++)
        for (unsigned pr = 0; pr < 2; pr++)
            for (unsigned p = cfg_.nat_port_first; p <= cfg_.nat_port_last; p++) {
                if (!mine(up, p) || now_resv(up, pr, p) == was_resv(up, pr, p)) continue;
                PortFifo& f = free_[up][pr];
                if (now_resv(up, pr, p)) {
                    if (pull(f, static_cast<uint16_t>(p))) pool_[up][pr]--;
                } else {
                    f.push(static_cast<uint16_t>(p));
                    pool_[up][pr]++;
                }
                resv_[up][pr][p >> 6] ^= 1ull << (p & 63);
            }
}

PinResult Nat::pin(Proto p, rte_be32_t ip, rte_be16_t port, uint16_t suggested, const uint8_t* nonce, uint64_t until_ms,
                   uint16_t& public_port, unsigned up) {
    PubRef pub = find_out(p, ip, port);
    const bool moving = pub && ref_up(pub) != up;
    unsigned of_host = 0;
    for (unsigned i = 0; i < npins_; i++) {
        Pin& q = pins_[i];
        if (pub && pub_ref(q.up, q.pub) == pub && q.proto == p) {  // asked again: the same port, for a new time
            // Who asked with a nonce is the only one to change it: a request
            // with another nonce, or with none (NAT-PMP has none), is anyone
            // who writes the address of that host on a packet.
            if (q.has_nonce && (!nonce || std::memcmp(q.nonce, nonce, sizeof q.nonce) != 0)) return PinResult::NONCE;
            if (moving) continue;  // replaces this pin, after checking the nonce and the new pool
            if (nonce && !q.has_nonce) {
                q.has_nonce = true;
                std::memcpy(q.nonce, nonce, sizeof q.nonce);
            }
            q.until_ms = until_ms;
            public_port = ref_port(pub);
            return PinResult::OK;
        }
        of_host += q.host == ip;
    }
    if (npins_ == PIN_SLOTS && !(moving && map(p, pub).pinned)) return PinResult::FULL;
    if (of_host >= PIN_PER_HOST) return PinResult::QUOTA;
    if (!pub || moving) {
        const Proto other = p == P_TCP ? P_UDP : P_TCP;
        PortFifo& f = free_[up][p];
        uint16_t pp;
        host_refused_ = false;
        if (!host_room(host(ip), p, up)) return PinResult::QUOTA;
        if (suggested && take(p, pub_ref(up, suggested))) pp = suggested;
        else if (PubRef twin = find_out(other, ip, port); twin && ref_up(twin) == up && take(p, twin)) pp = ref_port(twin);
        else if (f.count) pp = f.pop_random(rng_);
        else { st.port_exhausted++; return PinResult::NO_PORT; }
        if (moving) orphan(p, pub);
        pub = pub_ref(up, pp);
        if (!add_mapping(p, pub, ip, port)) {
            f.push(pp);
            return PinResult::NO_PORT;
        }
    }
    map(p, pub).pinned = 1;
    Pin& q = pins_[npins_++];
    q = Pin{ip, ref_port(pub), p, static_cast<uint8_t>(ref_up(pub)), nonce != nullptr, {}, until_ms};
    if (nonce) std::memcpy(q.nonce, nonce, sizeof q.nonce);
    if (npins_ == 1) pins_next_ = 0;
    public_port = ref_port(pub);
    return PinResult::OK;
}

void Nat::drop_pin(unsigned i) {
    const Proto p = static_cast<Proto>(pins_[i].proto);
    const PubRef pub = pub_ref(pins_[i].up, pins_[i].pub);
    pins_[i] = pins_[--npins_];
    map(p, pub).pinned = 0;
    if (map(p, pub).sessions == 0) free_mapping(p, pub);
}

PinResult Nat::unpin(Proto p, rte_be32_t ip, rte_be16_t port, const uint8_t* nonce) {
    const PubRef pub = find_out(p, ip, port);
    for (unsigned i = 0; pub && i < npins_; i++) {
        const Pin& q = pins_[i];
        if (pub_ref(q.up, q.pub) != pub || q.proto != p) continue;
        if (q.has_nonce && (!nonce || std::memcmp(q.nonce, nonce, sizeof q.nonce) != 0)) return PinResult::NONCE;
        drop_pin(i);
        break;
    }
    return PinResult::OK;
}

void Nat::unpin_host(Proto p, rte_be32_t ip) {
    for (unsigned i = npins_; i-- > 0;)
        if (pins_[i].host == ip && pins_[i].proto == p && !pins_[i].has_nonce) drop_pin(i);
}

void Nat::expire_pins(uint64_t now) {
    pins_next_ = now + 1000;
    for (unsigned i = npins_; i-- > 0;)
        if (now >= pins_[i].until_ms) drop_pin(i);
}

}  // namespace nr
