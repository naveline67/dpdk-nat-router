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

Session6* Fw6::open(const Flow6Key& k, uint64_t now, bool from_outside) {
    if (Session6* s = find(k)) return s;
    if (from_outside && outside_full()) { in_full++; return nullptr; }
    if (free_head_ == UINT32_MAX) { table_full++; return nullptr; }
    uint32_t idx = free_head_;
    if (!t_.add(keyed_hash40(&k), idx)) {
        table_full++;
        return nullptr;
    }
    Session6& s = ses_[idx];
    free_head_ = s.next_free;
    s = Session6{k, static_cast<uint8_t>(from_outside && k.proto == P_TCP && !lan_ ? S_NEW_IN : 0),
                 static_cast<uint8_t>(from_outside ? U_OUTSIDE : U_INSIDE), {0}, now, {}};  // note_ms 0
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
    s = Session6{};
    s.next_free = free_head_;
    free_head_ = idx;
    used_--;
}

}  // namespace nr
