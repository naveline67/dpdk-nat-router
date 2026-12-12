// The service manager's notification protocol (sd_notify), without
// libsystemd: one datagram to the Unix socket named in NOTIFY_SOCKET. Outside
// a service that asks for it (Type=notify) the variable is not set and
// nothing is sent.
#pragma once
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <cstring>

namespace nr {

// Sends `state` ("READY=1", "STATUS=...", "WATCHDOG=1", several lines at
// once). Returns false when there is no socket or the datagram was not sent.
inline bool sd_notify(const char* state) {
    const char* path = std::getenv("NOTIFY_SOCKET");
    if (!path || (path[0] != '/' && path[0] != '@') || !path[1]) return false;
    sockaddr_un sa{};
    sa.sun_family = AF_UNIX;
    size_t len = std::strlen(path);
    if (len >= sizeof sa.sun_path) return false;
    std::memcpy(sa.sun_path, path, len);
    if (path[0] == '@') sa.sun_path[0] = 0;  // abstract socket
    int fd = socket(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (fd < 0) return false;
    ssize_t n = sendto(fd, state, std::strlen(state), MSG_NOSIGNAL, reinterpret_cast<const sockaddr*>(&sa),
                       static_cast<socklen_t>(offsetof(sockaddr_un, sun_path) + len));
    close(fd);
    return n >= 0;
}

// The watchdog period the service manager expects (WatchdogSec=), in
// milliseconds, or 0 when it runs no watchdog on this process.
inline uint64_t sd_watchdog_ms() {
    const char* usec = std::getenv("WATCHDOG_USEC");
    const char* pid = std::getenv("WATCHDOG_PID");
    if (!usec) return 0;
    if (pid && std::strtoull(pid, nullptr, 10) != static_cast<unsigned long long>(getpid())) return 0;
    return std::strtoull(usec, nullptr, 10) / 1000;
}

}  // namespace nr
