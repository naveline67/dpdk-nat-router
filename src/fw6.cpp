#include "fw6.hpp"

#include <atomic>
#include <cstdio>
#include <stdexcept>
#include <string>

#include <rte_hash.h>
#include <rte_prefetch.h>

#include "nat.hpp"

namespace nr {

namespace {
std::atomic<unsigned> g_instance{0};
}

Fw6::Fw6(unsigned id, const Config& cfg, int socket, bool lan) : cfg_(cfg), lan_(lan) {
    if (lan ? !cfg.lan_routing : (!cfg.v6 || !cfg.fw6)) return;
    (void)id;
    t_.init(cfg.max_sessions, socket);
    ses_.assign(cfg.max_sessions, Session6{});
    for (uint32_t i = 0; i < cfg.max_sessions; i++) {
        ses_[i].next_free = free_head_;
        free_head_ = i;
    }
    in_max_ = lan ? cfg.max_sessions : cfg.max_sessions / 2;
    if (cfg.host_share < 100) {
        host_max_ = RTE_MAX(static_cast<uint32_t>(uint64_t{cfg.max_sessions} * cfg.host_share / 100), 1u);
        hosts_.assign(HOST_CROWD + 1, Host6{});
    }
}

namespace {
uint64_t mac48(const rte_ether_addr& a) {
    uint64_t v = 0;
    std::memcpy(&v, a.addr_bytes, RTE_ETHER_ADDR_LEN);
    return v;
}
}  // namespace

// The place of a station: the one it has, else a free one of its group, else the crowd's.
unsigned Fw6::host_place(uint64_t mac) const {
    const unsigned g = 1 + (keyed_hash(mac, 6) & (HOST_GROUPS - 1)) * HOST_WAYS;
    unsigned free = HOST_CROWD;
    for (unsigned i = g; i < g + HOST_WAYS; i++) {
        if (hosts_[i].sessions && hosts_[i].mac == mac) return i;
        if (!hosts_[i].sessions && free == HOST_CROWD) free = i;
    }
    return free;
}

uint32_t Fw6::host_sessions(const rte_ether_addr& mac) const {
    if (hosts_.empty()) return 0;
    const unsigned at = host_place(mac48(mac));
    return at != HOST_CROWD && hosts_[at].sessions && hosts_[at].mac == mac48(mac) ? hosts_[at].sessions : 0;
}

Fw6::~Fw6() = default;

void Fw6::guess(const Flow6Key* keys, unsigned n, const Session6** s) const {
    if (!t_) {
        for (unsigned i = 0; i < n; i++) s[i] = nullptr;
        return;
    }
    uint32_t h[RTE_HASH_LOOKUP_BULK_MAX];
    for (unsigned i = 0; i < n; i++) {
        h[i] = keyed_hash40(&keys[i]);
        t_.prefetch(h[i]);
    }
    for (unsigned i = 0; i < n; i++) {
        uint32_t v;
        s[i] = t_.guess(h[i], v) ? &ses_[v] : nullptr;
        if (s[i]) rte_prefetch0(s[i]);
    }
}

Session6* Fw6::find(const Flow6Key& k, const Session6* guess) {
    if (guess && guess->used && std::memcmp(&guess->key, &k, sizeof k) == 0) return &ses_[guess - ses_.data()];
    if (!t_) return nullptr;
    uint32_t v;
    return t_.find(keyed_hash40(&k), v, [&](uint32_t idx) { return is(idx, k); }) ? &ses_[v] : nullptr;
}

Session6* Fw6::open(const Flow6Key& k, uint64_t now, bool from_outside, const rte_ether_addr* host) {
    host_refused_ = false;
    if (Session6* s = find(k)) return s;
    if (from_outside && outside_full()) { in_full++; return nullptr; }
    unsigned place = 0;
    if (host && !hosts_.empty()) {
        place = host_place(mac48(*host));
        if (hosts_[place].sessions >= host_max_) {
            host_full++;
            host_refused_ = true;
            return nullptr;
        }
    }
    if (free_head_ == UINT32_MAX) { table_full++; return nullptr; }
    uint32_t idx = free_head_;
    if (!t_.add(keyed_hash40(&k), idx)) {
        table_full++;
        return nullptr;
    }
    Session6& s = ses_[idx];
    free_head_ = s.next_free;
    s = Session6{k, static_cast<uint8_t>(from_outside && k.proto == P_TCP && !lan_ ? S_NEW_IN : 0),
                 static_cast<uint8_t>(from_outside ? U_OUTSIDE : U_INSIDE), static_cast<uint16_t>(place), {0}, now,
                 {}};  // note_ms 0
    if (place) {
        if (place != HOST_CROWD) hosts_[place].mac = mac48(*host);
        hosts_[place].sessions++;
    }
    in_used_ += from_outside;
    used_++;
    created++;
    return &s;
}

void Fw6::expire(uint64_t now, bool full) {
    if (ses_.empty() || (!full && now == last_tick_)) return;
    last_tick_ = now;
    uint32_t n = static_cast<uint32_t>(ses_.size());
    uint32_t budget = full ? n : n / 8192 + 16;  // whole table about every 8 s
    for (uint32_t i = 0; i < budget; i++) {
        uint32_t idx = cursor_;
        cursor_ = cursor_ + 1 == n ? 0 : cursor_ + 1;
        Session6& s = ses_[idx];
        if (!s.used || static_cast<int64_t>(now - s.last_ms) <=
                           static_cast<int64_t>(idle_timeout_ms(cfg_, s.key.proto, s.flags, s.key.remote_port)))
            continue;
        remove(idx);
        expired++;
    }
}

void Fw6::remove(uint32_t idx) {
    Session6& s = ses_[idx];
    t_.del(keyed_hash40(&s.key), idx);
    in_used_ -= s.used == U_OUTSIDE;
    if (s.host) hosts_[s.host].sessions--;
    s = Session6{};
    s.next_free = free_head_;
    free_head_ = idx;
    used_--;
}

}  // namespace nr
