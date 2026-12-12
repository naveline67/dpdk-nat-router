#include "nat.hpp"

#include <atomic>
#include <cstdio>
#include <stdexcept>

#include <rte_hash.h>
#include <rte_hash_crc.h>

namespace nr {

namespace {
std::atomic<unsigned> g_instance{0};

rte_hash* make_hash(const char* kind, unsigned id, uint32_t entries, uint32_t key_len, int socket) {
    char name[RTE_HASH_NAMESIZE];
    std::snprintf(name, sizeof name, "nr_%s_%u_%u", kind, id, g_instance.fetch_add(1));
    rte_hash_parameters p{};
    p.name = name;
    p.entries = entries < 8 ? 8 : entries;
    p.key_len = key_len;
    p.hash_func = rte_hash_crc;
    p.socket_id = socket;
    rte_hash* h = rte_hash_create(&p);
    if (!h) throw std::runtime_error(std::string("rte_hash_create failed for ") + name);
    return h;
}
}  // namespace

Nat::Nat(unsigned id, const Config& cfg, const Steering& steer, int socket) : cfg_(cfg) {
    std::vector<uint16_t> mine;
    for (unsigned p = cfg.nat_port_first; p <= cfg.nat_port_last; p++)
        if (steer.pub[p] == id) mine.push_back(static_cast<uint16_t>(p));
    for (int pr = 0; pr < P_COUNT; pr++) {
        maps_[pr].assign(65536, Mapping{});
        free_[pr].v.assign(mine.size() ? mine.size() : 1, 0);
        // A port published by a forward is never handed out.
        for (uint16_t p : mine)
            if (!cfg.snat.reserved(static_cast<Proto>(pr), p)) free_[pr].push(p);
    }
    ses_.assign(cfg.max_sessions, Session{});
    for (uint32_t i = 0; i < cfg.max_sessions; i++) {
        ses_[i].next_free = free_head_;
        free_head_ = i;
    }
    map_h_ = make_hash("map", id, static_cast<uint32_t>(mine.size()) * P_COUNT, sizeof(MapKey), socket);
    ses_h_ = make_hash("ses", id, cfg.max_sessions, sizeof(SesKey), socket);
}

Nat::~Nat() {
    rte_hash_free(map_h_);
    rte_hash_free(ses_h_);
}

uint16_t Nat::find_out(Proto p, rte_be32_t ip, rte_be16_t port, uint16_t guess) const {
    if (guess) {
        const Mapping& m = maps_[p][guess];
        if (m.used && m.inside_ip == ip && m.inside_port == port) return guess;
    }
    MapKey k{ip, port, p, 0};
    void* d;
    return rte_hash_lookup_data(map_h_, &k, &d) >= 0 ? static_cast<uint16_t>(reinterpret_cast<uintptr_t>(d)) : 0;
}

uint16_t Nat::map_out(Proto p, rte_be32_t ip, rte_be16_t port) {
    if (uint16_t pp = find_out(p, ip, port)) return pp;
    if (!free_[p].count) { st.port_exhausted++; return 0; }
    uint16_t pp = free_[p].pop();
    MapKey k{ip, port, p, 0};
    if (rte_hash_add_key_data(map_h_, &k, reinterpret_cast<void*>(static_cast<uintptr_t>(pp))) < 0) {
        free_[p].push(pp);
        st.port_exhausted++;
        return 0;
    }
    maps_[p][pp] = Mapping{ip, port, 1, 0};
    maps_used_++;
    st.map_created++;
    return pp;
}

void Nat::free_mapping(Proto p, uint16_t pp) {
    Mapping& m = maps_[p][pp];
    MapKey k{m.inside_ip, m.inside_port, p, 0};
    rte_hash_del_key(map_h_, &k);
    m = Mapping{};
    free_[p].push(pp);  // FIFO: the port is reused as late as possible
    maps_used_--;
    st.map_freed++;
}

void Nat::drop_if_idle(Proto p, uint16_t pp) {
    if (maps_[p][pp].used && maps_[p][pp].sessions == 0) free_mapping(p, pp);
}

void Nat::guess_out(const MapKey* keys, unsigned n, uint16_t* pp) const {
    const void* kp[RTE_HASH_LOOKUP_BULK_MAX];
    void* d[RTE_HASH_LOOKUP_BULK_MAX];
    uint64_t hits = 0;
    for (unsigned i = 0; i < n; i++) kp[i] = &keys[i];
    if (rte_hash_lookup_bulk_data(map_h_, kp, n, &hits, d) < 0) hits = 0;
    for (unsigned i = 0; i < n; i++) {
        pp[i] = hits >> i & 1 ? static_cast<uint16_t>(reinterpret_cast<uintptr_t>(d[i])) : 0;
        if (pp[i]) rte_prefetch0(&maps_[keys[i].proto][pp[i]]);  // find_out() checks the guess there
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

Session* Nat::session(Proto p, uint16_t pp, rte_be32_t rip, rte_be16_t rport, bool create, uint64_t now,
                      const Session* guess) {
    if (guess && guess->used && guess->remote_ip == rip && guess->remote_port == rport && guess->public_port == pp &&
        guess->proto == p)
        return &ses_[guess - ses_.data()];
    SesKey k{rip, rport, pp, p, {0, 0, 0}};
    void* d;
    if (rte_hash_lookup_data(ses_h_, &k, &d) >= 0) return &ses_[reinterpret_cast<uintptr_t>(d)];
    if (!create) return nullptr;
    if (free_head_ == UINT32_MAX) { st.sess_full++; return nullptr; }
    uint32_t idx = free_head_;
    if (rte_hash_add_key_data(ses_h_, &k, reinterpret_cast<void*>(static_cast<uintptr_t>(idx))) < 0) {
        st.sess_full++;
        return nullptr;
    }
    Session& s = ses_[idx];
    free_head_ = s.next_free;
    s = Session{rip, rport, pp, p, 0, 1, UINT32_MAX, now};
    maps_[p][pp].sessions++;
    sess_used_++;
    st.sess_created++;
    return &s;
}

static bool tcp_closed(uint8_t flags) {
    return (flags & S_RST) || ((flags & S_FIN_OUT) && (flags & S_FIN_IN));
}

void track(uint8_t proto, uint8_t& flags, bool outbound, uint8_t tf) {
    if (proto == P_TCP) {
        // A fresh SYN on a finished connection starts a new one on the same tuple.
        if ((tf & TCP_SYN) && !(tf & TCP_ACK) && tcp_closed(flags)) flags = 0;
        if (tf & TCP_FIN) flags |= outbound ? S_FIN_OUT : S_FIN_IN;
        if (tf & TCP_RST) flags |= S_RST;
    }
    flags |= outbound ? S_OUT : S_IN;
}

uint64_t idle_timeout_ms(const Config& cfg, uint8_t proto, uint8_t flags) {
    uint32_t sec;
    if (proto == P_UDP) sec = cfg.udp_timeout_s;
    else if (proto == P_ICMP) sec = cfg.icmp_timeout_s;
    else if (tcp_closed(flags)) sec = cfg.tcp_closed_timeout_s;
    else if ((flags & (S_OUT | S_IN)) == (S_OUT | S_IN) && !(flags & (S_FIN_OUT | S_FIN_IN)))
        sec = cfg.tcp_est_timeout_s;
    else sec = cfg.tcp_trans_timeout_s;
    return static_cast<uint64_t>(sec) * 1000;
}

void Nat::touch(Session& s, bool outbound, uint8_t tf, uint64_t now) {
    track(s.proto, s.flags, outbound, tf);
    s.last_ms = now;
}

void Nat::remove(uint32_t idx) {
    Session& s = ses_[idx];
    SesKey k{s.remote_ip, s.remote_port, s.public_port, s.proto, {0, 0, 0}};
    rte_hash_del_key(ses_h_, &k);
    Proto p = static_cast<Proto>(s.proto);
    uint16_t pp = s.public_port;
    s = Session{};
    s.next_free = free_head_;
    free_head_ = idx;
    sess_used_--;
    st.sess_expired++;
    if (--maps_[p][pp].sessions == 0) free_mapping(p, pp);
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
        if (s.used && static_cast<int64_t>(now - s.last_ms) > static_cast<int64_t>(idle_timeout_ms(cfg_, s.proto, s.flags))) remove(idx);
    }
}

}  // namespace nr
