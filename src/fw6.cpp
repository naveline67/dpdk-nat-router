#include "fw6.hpp"

#include <atomic>
#include <cstdio>
#include <stdexcept>
#include <string>

#include <rte_hash.h>
#include <rte_hash_crc.h>
#include <rte_prefetch.h>

#include "nat.hpp"

namespace nr {

namespace {
std::atomic<unsigned> g_instance{0};
}

Fw6::Fw6(unsigned id, const Config& cfg, int socket, bool lan) : cfg_(cfg), lan_(lan) {
    if (lan ? !cfg.lan_routing : (!cfg.v6 || !cfg.fw6)) return;
    char name[RTE_HASH_NAMESIZE];
    std::snprintf(name, sizeof name, "nr_%s_%u_%u", lan ? "lan" : "fw6", id, g_instance.fetch_add(1));
    rte_hash_parameters p{};
    p.name = name;
    p.entries = cfg.max_sessions;
    p.key_len = sizeof(Flow6Key);
    p.hash_func = rte_hash_crc;
    p.socket_id = socket;
    h_ = rte_hash_create(&p);
    if (!h_) throw std::runtime_error(std::string("rte_hash_create failed for ") + name);
    ses_.assign(cfg.max_sessions, Session6{});
    for (uint32_t i = 0; i < cfg.max_sessions; i++) {
        ses_[i].next_free = free_head_;
        free_head_ = i;
    }
    in_max_ = lan ? cfg.max_sessions : cfg.max_sessions / 2;
}

Fw6::~Fw6() { rte_hash_free(h_); }

void Fw6::guess(const Flow6Key* keys, unsigned n, const Session6** s) const {
    const void* kp[RTE_HASH_LOOKUP_BULK_MAX];
    void* d[RTE_HASH_LOOKUP_BULK_MAX];
    uint64_t hits = 0;
    for (unsigned i = 0; i < n; i++) kp[i] = &keys[i];
    if (!h_ || rte_hash_lookup_bulk_data(h_, kp, n, &hits, d) < 0) hits = 0;
    for (unsigned i = 0; i < n; i++) {
        s[i] = hits >> i & 1 ? &ses_[reinterpret_cast<uintptr_t>(d[i])] : nullptr;
        if (s[i]) rte_prefetch0(s[i]);
    }
}

Session6* Fw6::find(const Flow6Key& k, const Session6* guess) {
    if (guess && guess->used && std::memcmp(&guess->key, &k, sizeof k) == 0) return &ses_[guess - ses_.data()];
    void* d;
    return rte_hash_lookup_data(h_, &k, &d) >= 0 ? &ses_[reinterpret_cast<uintptr_t>(d)] : nullptr;
}

Session6* Fw6::open(const Flow6Key& k, uint64_t now, bool from_outside) {
    if (Session6* s = find(k)) return s;
    if (from_outside && outside_full()) { in_full++; return nullptr; }
    if (free_head_ == UINT32_MAX) { table_full++; return nullptr; }
    uint32_t idx = free_head_;
    if (rte_hash_add_key_data(h_, &k, reinterpret_cast<void*>(static_cast<uintptr_t>(idx))) < 0) {
        table_full++;
        return nullptr;
    }
    Session6& s = ses_[idx];
    free_head_ = s.next_free;
    s = Session6{k, static_cast<uint8_t>(from_outside && k.proto == P_TCP && !lan_ ? S_NEW_IN : 0),
                 static_cast<uint8_t>(from_outside ? U_OUTSIDE : U_INSIDE), UINT32_MAX, now, 0, 0};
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
    rte_hash_del_key(h_, &s.key);
    in_used_ -= s.used == U_OUTSIDE;
    s = Session6{};
    s.next_free = free_head_;
    free_head_ = idx;
    used_--;
}

}  // namespace nr
