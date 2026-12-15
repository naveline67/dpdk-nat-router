// Waiting for an interrupt (idle.hpp): the epoll instance of an lcore, with
// the interrupts of its receive queues and the eventfd other lcores wake it by.
#include "idle.hpp"

#include <fcntl.h>
#include <sys/epoll.h>
#include <sys/eventfd.h>
#include <unistd.h>

#include <cerrno>
#include <csignal>
#include <fstream>
#include <iterator>
#include <string_view>

#include <rte_ethdev.h>
#include <rte_interrupts.h>

namespace nr {

bool Waiter::open() {
    close();
    epfd_ = epoll_create1(EPOLL_CLOEXEC);
    efd_ = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
    if (epfd_ >= 0 && efd_ >= 0) {
        // Level-triggered, and emptied when the wait reads it (drained): a
        // wake() that came for nothing costs one round and no more.
        ev_ = rte_epoll_event{};
        ev_.epdata.event = EPOLLIN;
        ev_.epdata.cb_fun = drained;
        ev_.epdata.cb_arg = this;
        if (rte_epoll_ctl(epfd_, EPOLL_CTL_ADD, efd_, &ev_) == 0) return true;
    }
    const int e = errno;
    close();
    errno = e;
    return false;
}

// The interrupt of a receive queue ends the wait. The EAL adds the queue's
// descriptor to the epoll instance, edge-triggered, and reads it empty itself
// where that is needed (an eventfd of vfio-pci).
bool Waiter::add_rxq(uint16_t port, uint16_t queue) {
    if (!usable() || nrxq_ == MAX_RXQ) return false;
    if (rte_eth_dev_rx_intr_ctl_q(port, queue, epfd_, RTE_INTR_EVENT_ADD, nullptr) != 0) return false;
    rxq_[nrxq_++] = RxQ{port, queue};
    // A descriptor that also raises a signal when a frame comes: the TAP
    // driver's, whose receive function reads the queue only once the handler
    // of that signal has run, on whichever thread the kernel gave it to. A
    // wait ended by the frame can be over before that, and the round after
    // it would then read nothing and wait again, for all of its time (seen:
    // 10 ms per packet). wait() raises the signal itself.
    const int fd = rte_eth_dev_rx_intr_ctl_q_get_fd(port, queue);
    const int flags = fd >= 0 ? fcntl(fd, F_GETFL) : -1;
    if (flags != -1 && (flags & O_ASYNC)) {
        const int sig = fcntl(fd, F_GETSIG);
        if (sig > 0) nudge_ = sig;
    }
    return true;
}

void Waiter::close() {
    for (unsigned i = 0; i < nrxq_; i++)
        rte_eth_dev_rx_intr_ctl_q(rxq_[i].port, rxq_[i].queue, epfd_, RTE_INTR_EVENT_DEL, nullptr);
    nrxq_ = 0;
    nudge_ = 0;
    waiting_.store(0);
    if (efd_ >= 0) ::close(efd_);
    if (epfd_ >= 0) ::close(epfd_);
    efd_ = epfd_ = -1;
}

// "About to wait" first, for those who leave work; then the interrupts, armed
// anew (they are on already: idle.hpp). A device that has nothing to arm
// (TAP: its descriptor is readable when a frame is there) says it does not
// support the call, which is fine.
void Waiter::arm() {
    waiting_.store(1);
    std::atomic_thread_fence(std::memory_order_seq_cst);
    for (unsigned i = 0; i < nrxq_; i++) rte_eth_dev_rx_intr_enable(rxq_[i].port, rxq_[i].queue);
}

// A signal ends the wait early as well, which only means one more round.
bool Waiter::wait(unsigned timeout_ms) {
    rte_epoll_event got[MAX_RXQ + 1];
    const int n = rte_epoll_wait_interruptible(epfd_, got, MAX_RXQ + 1, static_cast<int>(timeout_ms));
    if (n != 0 && nudge_) raise(nudge_);  // on this thread, and handled before raise() returns (add_rxq)
    return n != 0;
}

void Waiter::kick() {
    const uint64_t one = 1;
    // Cannot fail in a way that matters: a full counter means it is readable already.
    [[maybe_unused]] ssize_t n = ::write(efd_, &one, sizeof one);
}

void Waiter::drained(int fd, void*) {
    uint64_t count;
    [[maybe_unused]] ssize_t n = ::read(fd, &count, sizeof count);
}

// A line of /proc/interrupts: the number and a colon, a count per processor,
// the controller, and last the name the driver gave: vfio-pci calls vector 3
// of device 0000:04:00.0 "vfio-msix[3](0000:04:00.0)" (or vfio-msi).
int irq_of_vector(const std::string& interrupts, const std::string& dev, unsigned vector) {
    const std::string names[2] = {"vfio-msix[" + std::to_string(vector) + "](" + dev + ")",
                                  "vfio-msi[" + std::to_string(vector) + "](" + dev + ")"};
    for (size_t at = 0; at < interrupts.size();) {
        size_t end = interrupts.find('\n', at);
        if (end == std::string::npos) end = interrupts.size();
        const std::string_view line(interrupts.data() + at, end - at);
        at = end + 1;
        for (const std::string& name : names) {
            if (line.size() <= name.size() || line.substr(line.size() - name.size()) != name) continue;
            size_t i = line.find_first_not_of(' ');
            int irq = 0;
            unsigned digits = 0;
            for (; i < line.size() && line[i] >= '0' && line[i] <= '9' && digits < 9; i++, digits++) irq = irq * 10 + (line[i] - '0');
            if (digits && i < line.size() && line[i] == ':') return irq;
        }
    }
    return -1;
}

int irq_pin(const std::string& dev, unsigned vector, unsigned cpu, const std::string& proc) {
    std::ifstream in(proc + "/interrupts");
    if (!in) return errno ? errno : EIO;
    const std::string text((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
    const int irq = irq_of_vector(text, dev, vector);
    if (irq < 0) return ENOENT;
    const std::string path = proc + "/irq/" + std::to_string(irq) + "/smp_affinity_list";
    const int fd = ::open(path.c_str(), O_WRONLY | O_TRUNC | O_CLOEXEC);  // as a shell's "echo 5 >" opens it
    if (fd < 0) return errno;
    const std::string value = std::to_string(cpu) + "\n";
    const ssize_t n = ::write(fd, value.data(), value.size());
    const int err = n == static_cast<ssize_t>(value.size()) ? 0 : (n < 0 ? errno : EIO);
    ::close(fd);
    return err;
}

}  // namespace nr
