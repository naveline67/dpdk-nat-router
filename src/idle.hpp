// Idle sleep: what a polling loop does when it has had nothing to do for a
// while. A DPDK loop never blocks, so without this a worker or the shaper
// keeps its core busy whether packets come or not.
//
// A loop that had work goes on polling as before. One that has been without
// work for as long as the longest sleep (the setting, idle-sleep) starts to
// sleep between two rounds: first a quarter of that time, then longer, up to
// the setting once it has been idle for four times as long. Any packet puts
// it back to polling. So under traffic nothing changes, and the first packet
// after a quiet moment waits for the end of one sleep at most.
#pragma once
#include <sys/prctl.h>

#include <cstdint>
#include <ctime>

namespace nr {

// The longest sleep that can be asked for, in microseconds. A worker's timers
// count in milliseconds, and the expiry of the tables goes one step forward
// per millisecond seen: a loop must come round about that often.
constexpr uint32_t IDLE_SLEEP_MAX_US = 1000;

// How long a loop may sleep now, when it last had work idle_ns ago. 0: go on
// polling.
static inline uint64_t idle_sleep_ns(uint64_t idle_ns, uint64_t max_ns) {
    if (idle_ns < max_ns) return 0;
    return idle_ns / 4 < max_ns ? idle_ns / 4 : max_ns;
}

class Idle {
public:
    explicit Idle(uint32_t max_us, uint64_t now_ns = 0) : max_ns_(max_us * 1000ull), last_work_ns_(now_ns) {}
    // A round of the loop that began at now_ns is over. Returns how long to
    // sleep before the next one, 0 for none.
    uint64_t after_round(uint64_t now_ns, bool worked) {
        if (worked) {
            last_work_ns_ = now_ns;
            return 0;
        }
        return idle_sleep_ns(now_ns - last_work_ns_, max_ns_);
    }
    bool on() const { return max_ns_ != 0; }

private:
    uint64_t max_ns_, last_work_ns_;
};

// Call once on a thread that will sleep. The kernel may wake a thread up to
// 50 us late to group timers (measured here: 75 us for a sleep of 20), which
// is as much as the sleeps themselves: ask for none of that.
static inline void idle_thread_setup() { prctl(PR_SET_TIMERSLACK, 1ul); }

// A signal ends the sleep early, which only means one more round.
static inline void idle_sleep(uint64_t ns) {
    timespec ts{static_cast<time_t>(ns / 1000000000ull), static_cast<long>(ns % 1000000000ull)};
    clock_nanosleep(CLOCK_MONOTONIC, 0, &ts, nullptr);
}

}  // namespace nr
