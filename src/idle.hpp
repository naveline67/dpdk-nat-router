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
//
// Where the ports can raise an interrupt for a received frame, the loop does
// better than sleep for a set time: it waits until something comes (Waiter,
// below), and the setting is then only how long it goes on polling first.
#pragma once
#include <sys/prctl.h>

#include <atomic>
#include <cstdint>
#include <ctime>
#include <string>

#include <rte_epoll.h>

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

// ---- Waiting for an interrupt ------------------------------------------------
//
// A loop that waits is woken by what it would otherwise have found at its
// next round:
//
// - a frame on one of its receive queues: the port raises an interrupt, which
//   the kernel turns into a readable file descriptor (an eventfd of vfio-pci
//   for a card, the queue's own descriptor for a TAP device);
// - work another lcore left for it (a hand-off ring, the shaper's rings, a
//   word it reads at the top of a round): that lcore calls wake(), which
//   writes to an eventfd of the waiting one;
// - the end of the time it was given, IDLE_WAIT_MAX_MS at most, for its timers.
//
// Nothing may be lost between the last look and the wait, so the order is
// fixed on both sides. The one that waits: arm(), then one whole round, then
// wait() if that round still found nothing. arm() says "I am about to wait"
// before the round looks, and arms the interrupts before it looks too: arming
// one makes the card forget the frames that came before. The one that leaves
// work: the work first (the ring, the word), then wake(), which reads "about
// to wait" only after the work can be seen by everyone. One of the two then
// always sees the other.
//
// The interrupt of a queue is armed before a wait and never turned off after
// it. The X710 raises one interrupt per arming and then no more, so a loop
// that polls is not interrupted; and with the interrupt of a queue off, that
// card keeps a received frame to itself until the next one comes (measured:
// one answer in forty held for 0.4 s, and 18 ms on average for a ping of a
// router whose lcores sleep by the clock). rte_eth_dev_rx_intr_disable is
// therefore called nowhere. A card that goes on raising interrupts while it
// is armed costs their handling under a loop that polls, no more: the live
// test counts them (tests/live-wan-test.sh).

// The longest a loop waits, in milliseconds: its timers are looked at once a
// round, and nothing in a round may count on rounds coming more often than
// this when the loop has nothing held (Worker::settled). The steps of the
// tables' expiry that a wait jumped over are made after it (Worker::run).
constexpr unsigned IDLE_WAIT_MAX_MS = 10;

class Waiter {
public:
    Waiter() = default;
    ~Waiter() { nrxq_ = 0; close(); }  // the descriptors only: the ports may be gone by then
    Waiter(const Waiter&) = delete;
    Waiter& operator=(const Waiter&) = delete;

    // Before the loops start, by the main lcore. open() is false when the
    // kernel gives no epoll instance or eventfd; add_rxq() when the port has
    // no interrupt for that queue. A Waiter that was not opened never waits
    // and is never woken.
    bool open();
    bool add_rxq(uint16_t port, uint16_t queue);
    void close();
    bool usable() const { return epfd_ >= 0; }

    // The lcore that waits, in this order (see above). disarm() takes back
    // "about to wait" and leaves the interrupts as they are.
    void arm();
    bool wait(unsigned timeout_ms);  // true: something woke it; false: the time ran out, or a signal came
    void disarm() { waiting_.store(0, std::memory_order_relaxed); }

    // Any thread, after it left work for the one that waits. Costs a write to
    // the eventfd only when that one is waiting or about to. The barrier is
    // what the order rests on, on this side: without it the flag can be read
    // while the work is still in this processor's store buffer, where the
    // other thread's last look does not see it. No test fails without it (the
    // two must meet within some tens of nanoseconds: tests/test_main.cpp,
    // test_idle_wait); do not take it out for that.
    void wake() {
        std::atomic_thread_fence(std::memory_order_seq_cst);  // the work is seen by all before the flag is read
        if (waiting_.load(std::memory_order_relaxed) && waiting_.exchange(0)) kick();
    }
    bool waiting() const { return waiting_.load(std::memory_order_relaxed) != 0; }

private:
    void kick();
    static void drained(int fd, void* arg);

    struct RxQ { uint16_t port, queue; };
    static constexpr unsigned MAX_RXQ = 32;  // MAX_PORTS queues, and worker 0 has a second one on ports like TAP
    // Read by every lcore that leaves work here, written when this one goes
    // to wait and comes back: on a line of its own.
    alignas(64) std::atomic<uint32_t> waiting_{0};
    alignas(64) int epfd_ = -1;
    int efd_ = -1;
    rte_epoll_event ev_{};  // of the eventfd; the epoll instance keeps its address
    RxQ rxq_[MAX_RXQ];
    unsigned nrxq_ = 0;
    int nudge_ = 0;  // a signal to raise after a wait that something ended (add_rxq); 0 = none
};

// The interrupt of a receive queue is handled by whichever processor the
// kernel chose for it, and that one then wakes the processor of the lcore
// that waits: two processors come out of their sleep, one after the other,
// in front of the frame. Handled on the lcore's own processor it is one
// (on the X710, 0.1 ms less for a ping through an idle router).
//
// irq_of_vector: the number of the interrupt the kernel gave vector `vector`
// of the PCI device `dev` that vfio-pci holds, read in the text of
// /proc/interrupts; -1 when it is not there. irq_pin makes `cpu` the only
// processor of that interrupt; 0, or what went wrong as an errno (ENOENT:
// there is no such interrupt, as for a device vfio-pci does not hold).
// `proc` is /proc, or a made-up one in the tests.
int irq_of_vector(const std::string& interrupts, const std::string& dev, unsigned vector);
int irq_pin(const std::string& dev, unsigned vector, unsigned cpu, const std::string& proc = "/proc");

}  // namespace nr
