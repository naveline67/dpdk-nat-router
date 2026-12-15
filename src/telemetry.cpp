#include "telemetry.hpp"

#include <arpa/inet.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <unistd.h>

#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>

#include "config.hpp"

#ifndef NR_VERSION
#define NR_VERSION "0"
#endif

namespace nr {

uint64_t unix_ns() {
    timespec ts{};
    clock_gettime(CLOCK_REALTIME, &ts);
    return static_cast<uint64_t>(ts.tv_sec) * 1000000000ull + static_cast<uint64_t>(ts.tv_nsec);
}

static uint64_t mono_ms() {
    timespec ts{};
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return static_cast<uint64_t>(ts.tv_sec) * 1000ull + static_cast<uint64_t>(ts.tv_nsec) / 1000000;
}

// ---- the endpoint ---------------------------------------------------------

bool otlp_parse_endpoint(const std::string& url, OtlpEndpoint& out, std::string& err) {
    static const char scheme[] = "http://";
    if (url.compare(0, 8, "https://") == 0) {
        err = "https is not supported: export to a collector on this machine";
        return false;
    }
    if (url.compare(0, sizeof scheme - 1, scheme) != 0) {
        err = "expected http://HOST[:PORT][/PATH]";
        return false;
    }
    size_t at = sizeof scheme - 1, slash = url.find('/', at);
    std::string hostport = url.substr(at, slash == std::string::npos ? slash : slash - at);
    std::string host = hostport, port = "4318";  // the OTLP/HTTP port
    size_t colon;
    if (!hostport.empty() && hostport[0] == '[') {  // [IPv6]:PORT
        size_t close = hostport.find(']');
        if (close == std::string::npos) { err = "missing ] after the IPv6 address"; return false; }
        host = hostport.substr(1, close - 1);
        if (close + 1 < hostport.size()) {
            if (hostport[close + 1] != ':') { err = "expected :PORT after ]"; return false; }
            port = hostport.substr(close + 2);
        }
    } else if ((colon = hostport.rfind(':')) != std::string::npos) {
        host = hostport.substr(0, colon);
        port = hostport.substr(colon + 1);
    }
    char* end;
    unsigned long p = std::strtoul(port.c_str(), &end, 10);
    if (port.empty() || *end || p < 1 || p > 65535) { err = "invalid port"; return false; }
    OtlpEndpoint e;
    auto* a4 = reinterpret_cast<sockaddr_in*>(&e.addr);
    auto* a6 = reinterpret_cast<sockaddr_in6*>(&e.addr);
    if (inet_pton(AF_INET, host == "localhost" ? "127.0.0.1" : host.c_str(), &a4->sin_addr) == 1) {
        a4->sin_family = AF_INET;
        a4->sin_port = htons(static_cast<uint16_t>(p));
        e.addr_len = sizeof(sockaddr_in);
    } else if (inet_pton(AF_INET6, host.c_str(), &a6->sin6_addr) == 1) {
        a6->sin6_family = AF_INET6;
        a6->sin6_port = htons(static_cast<uint16_t>(p));
        e.addr_len = sizeof(sockaddr_in6);
    } else {
        err = "the host must be an IPv4 address, an IPv6 address in brackets, or localhost";
        return false;
    }
    e.host = hostport;
    e.path = slash == std::string::npos ? "/v1/metrics" : url.substr(slash);
    for (char c : e.path)
        if (static_cast<unsigned char>(c) <= ' ' || c == 0x7f) { err = "invalid character in the path"; return false; }
    out = e;
    return true;
}

// ---- the request ----------------------------------------------------------

namespace {
struct Fd {
    int fd;
    ~Fd() { if (fd >= 0) close(fd); }
};

// Waits until the socket is ready for `events` or the deadline passes.
bool wait_fd(int fd, short events, uint64_t deadline_ms) {
    for (;;) {
        uint64_t now = mono_ms();
        if (now >= deadline_ms) return false;
        pollfd p{fd, events, 0};
        int r = poll(&p, 1, static_cast<int>(deadline_ms - now));
        if (r > 0) return true;
        if (r == 0) return false;
        if (errno != EINTR) return false;
    }
}
}  // namespace

int otlp_post(const OtlpEndpoint& to, const std::string& body, int timeout_ms, std::string& err) {
    const uint64_t deadline = mono_ms() + static_cast<uint64_t>(timeout_ms);
    Fd s{socket(to.addr.ss_family, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0)};
    auto fail = [&err](const char* what, int e) {
        err = std::string(what) + ": " + (e ? std::strerror(e) : "timed out");
        return -1;
    };
    if (s.fd < 0) return fail("socket", errno);
    if (connect(s.fd, reinterpret_cast<const sockaddr*>(&to.addr), to.addr_len) != 0) {
        if (errno != EINPROGRESS) return fail("connect", errno);
        if (!wait_fd(s.fd, POLLOUT, deadline)) return fail("connect", 0);
        int e = 0;
        socklen_t len = sizeof e;
        if (getsockopt(s.fd, SOL_SOCKET, SO_ERROR, &e, &len) != 0 || e) return fail("connect", e ? e : errno);
    }
    char head[512];
    int hn = std::snprintf(head, sizeof head,
                           "POST %s HTTP/1.1\r\nHost: %s\r\nUser-Agent: natrouter/" NR_VERSION "\r\n"
                           "Content-Type: application/json\r\nContent-Length: %zu\r\nConnection: close\r\n\r\n",
                           to.path.c_str(), to.host.c_str(), body.size());
    if (hn < 0 || hn >= static_cast<int>(sizeof head)) { err = "the endpoint path is too long"; return -1; }
    std::string req(head, static_cast<size_t>(hn));
    req += body;
    for (size_t off = 0; off < req.size();) {
        ssize_t n = send(s.fd, req.data() + off, req.size() - off, MSG_NOSIGNAL);
        if (n > 0) { off += static_cast<size_t>(n); continue; }
        if (n < 0 && errno == EINTR) continue;
        if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            if (!wait_fd(s.fd, POLLOUT, deadline)) return fail("send", 0);
            continue;
        }
        return fail("send", errno);
    }
    // The status line, and the start of the body for the error message. The
    // connection closes after the answer, so there is nothing to parse past it.
    std::string resp;
    char buf[1024];
    while (resp.size() < 2048) {
        if (!wait_fd(s.fd, POLLIN, deadline)) {
            if (resp.empty()) return fail("no answer", 0);
            break;
        }
        ssize_t n = recv(s.fd, buf, sizeof buf, 0);
        if (n > 0) { resp.append(buf, static_cast<size_t>(n)); continue; }
        if (n < 0 && (errno == EINTR || errno == EAGAIN)) continue;
        if (n < 0 && resp.empty()) return fail("recv", errno);
        break;
    }
    int status = 0;
    if (std::sscanf(resp.c_str(), "HTTP/%*d.%*d %d", &status) != 1 || status < 100) {
        err = "the answer is not HTTP";
        return -1;
    }
    if (status < 200 || status > 299) {
        size_t b = resp.find("\r\n\r\n");
        err = b == std::string::npos ? "" : resp.substr(b + 4, 200);
        for (char& c : err) if (c == '\n' || c == '\r') c = ' ';
    }
    return status;
}

// ---- the document ---------------------------------------------------------

static void json_string(std::string& out, std::string_view s) {
    out += '"';
    for (char ch : s) {
        auto c = static_cast<unsigned char>(ch);
        if (c == '"' || c == '\\') { out += '\\'; out += ch; }
        else if (c < 0x20) { char b[8]; std::snprintf(b, sizeof b, "\\u%04x", c); out += b; }
        else out += ch;
    }
    out += '"';
}

static void json_attr(std::string& out, std::string_view key, std::string_view value) {
    out += "{\"key\":";
    json_string(out, key);
    out += ",\"value\":{\"stringValue\":";
    json_string(out, value);
    out += "}}";
}

OtlpMetrics::OtlpMetrics(const std::vector<std::pair<std::string, std::string>>& resource, const char* scope_version,
                         uint64_t start_ns, uint64_t now_ns)
    : start_ns_(start_ns), now_ns_(now_ns) {
    out_.reserve(64 * 1024);
    out_ += "{\"resourceMetrics\":[{\"resource\":{\"attributes\":[";
    bool first = true;
    for (const auto& [k, v] : resource) {
        if (!first) out_ += ',';
        first = false;
        json_attr(out_, k, v);
    }
    out_ += "]},\"scopeMetrics\":[{\"scope\":{\"name\":\"natrouter\",\"version\":";
    json_string(out_, scope_version);
    out_ += "},\"metrics\":[";
}

void OtlpMetrics::close_metric() {
    if (!open_) return;
    out_ += open_sum_ ? "],\"aggregationTemporality\":2,\"isMonotonic\":true}}" : "]}}";  // 2 = cumulative
    open_ = false;
}

void OtlpMetrics::metric(const char* name, const char* unit, const char* description, bool is_sum) {
    close_metric();
    if (!first_metric_) out_ += ',';
    first_metric_ = false;
    out_ += "{\"name\":";
    json_string(out_, name);
    out_ += ",\"unit\":";
    json_string(out_, unit);
    out_ += ",\"description\":";
    json_string(out_, description);
    out_ += is_sum ? ",\"sum\":{\"dataPoints\":[" : ",\"gauge\":{\"dataPoints\":[";
    open_ = true;
    open_sum_ = is_sum;
    first_point_ = true;
}

void OtlpMetrics::sum(const char* name, const char* unit, const char* description) { metric(name, unit, description, true); }
void OtlpMetrics::gauge(const char* name, const char* unit, const char* description) { metric(name, unit, description, false); }

void OtlpMetrics::point(uint64_t value, Attrs attrs) {
    if (!open_) return;
    if (!first_point_) out_ += ',';
    first_point_ = false;
    out_ += "{\"attributes\":[";
    bool first = true;
    for (const auto& [k, v] : attrs) {
        if (!first) out_ += ',';
        first = false;
        json_attr(out_, k, v);
    }
    // 64-bit integers travel as strings in the JSON form of the protocol.
    char b[128];
    if (open_sum_)
        std::snprintf(b, sizeof b, "],\"startTimeUnixNano\":\"%lu\",\"timeUnixNano\":\"%lu\",\"asInt\":\"%lu\"}", start_ns_, now_ns_, value);
    else
        std::snprintf(b, sizeof b, "],\"timeUnixNano\":\"%lu\",\"asInt\":\"%lu\"}", now_ns_, value);
    out_ += b;
}

std::string OtlpMetrics::finish() {
    close_metric();
    out_ += "]}]}]}";
    return std::move(out_);
}

// ---- the router's metrics -------------------------------------------------

std::vector<std::pair<std::string, std::string>> otlp_resource(const Config& cfg) {
    char host[256] = "unknown";
    gethostname(host, sizeof host - 1);
    std::vector<std::pair<std::string, std::string>> r = {
        {"service.name", "natrouter"},
        {"service.version", NR_VERSION},
        {"service.instance.id", host},
        {"host.name", host},
    };
    for (const auto& [k, v] : cfg.otlp_attrs) {
        bool known = false;
        for (auto& e : r)
            if (e.first == k) { e.second = v; known = true; }
        if (!known) r.emplace_back(k, v);
    }
    return r;
}

namespace {
struct Named {
    uint64_t WorkerStats::* field;
    const char* name;
};
// The value of "reason" or "kind" is the name the counter has in the printed
// statistics, so that one description (docs/MANUAL.md, "Run") serves both.
const Named DROPS[] = {
    {&WorkerStats::tx_drop, "tx_drop"}, {&WorkerStats::handoff_drop, "handoff_drop"},
    {&WorkerStats::shape_drop, "shape_drop"}, {&WorkerStats::not_ip, "not_ip"}, {&WorkerStats::bad_ip, "bad_ip"},
    {&WorkerStats::bad_csum, "bad_csum"}, {&WorkerStats::frag, "frag"}, {&WorkerStats::not_for_us, "not_for_us"},
    {&WorkerStats::spoof, "spoof"}, {&WorkerStats::unsupported, "unsupported"},
    {&WorkerStats::no_mapping, "no_mapping"}, {&WorkerStats::filtered, "filtered"},
    {&WorkerStats::no_port, "no_port"}, {&WorkerStats::no_session, "no_session"}, {&WorkerStats::in_limit, "in_limit"},
    {&WorkerStats::ttl, "ttl"},
    {&WorkerStats::neigh_miss, "neigh_miss"}, {&WorkerStats::wrong_vlan, "wrong_vlan"},
    {&WorkerStats::too_big, "too_big"}, {&WorkerStats::fw_out, "fw_out"}, {&WorkerStats::fw_in, "fw_in"},
    {&WorkerStats::fw_lan, "fw_lan"},
    {&WorkerStats::portmap_drop, "portmap_drop"}, {&WorkerStats::no_uplink, "no_uplink"},
    {&WorkerStats::no_addr, "no_addr"}, {&WorkerStats::host_limit, "host_limit"},
    {&WorkerStats::dhcp_stray, "dhcp_stray"}, {&WorkerStats::dhcpd_drop, "dhcpd_drop"},
    {&WorkerStats::dhcpd_full, "dhcpd_full"},
};
const Named HANDLED[] = {
    {&WorkerStats::hairpin, "hairpin"}, {&WorkerStats::arp_rx, "arp_rx"}, {&WorkerStats::arp_req_tx, "arp_req_tx"},
    {&WorkerStats::neigh_wait, "neigh_wait"}, {&WorkerStats::neigh_claim, "neigh_claim"}, {&WorkerStats::local_echo, "local_echo"},
    {&WorkerStats::icmp_err, "icmp_err"}, {&WorkerStats::shaped, "shaped"}, {&WorkerStats::csum_sw, "csum_sw"},
    {&WorkerStats::frag_fwd, "frag_fwd"}, {&WorkerStats::frag_wait, "frag_wait"},
    {&WorkerStats::frag_out, "frag_out"}, {&WorkerStats::frag_note, "frag_note"}, {&WorkerStats::fwd, "forward"}, {&WorkerStats::dmz, "dmz"},
    {&WorkerStats::v6_fwd, "v6_fwd"}, {&WorkerStats::nd_rx, "nd_rx"}, {&WorkerStats::ns_tx, "ns_tx"},
    {&WorkerStats::ra_tx, "ra_tx"}, {&WorkerStats::portmap, "portmap"},
    {&WorkerStats::portmap_refused, "portmap_refused"}, {&WorkerStats::failover, "failover"},
    {&WorkerStats::probe_tx, "probe_tx"}, {&WorkerStats::dhcp_tx, "dhcp_tx"}, {&WorkerStats::dhcp_rx, "dhcp_rx"},
    {&WorkerStats::lan_fwd, "lan_fwd"}, {&WorkerStats::lan_note, "lan_note"}, {&WorkerStats::fw_log_lost, "fw_log_lost"},
    {&WorkerStats::dhcpd_rx, "dhcpd_rx"}, {&WorkerStats::dhcpd_tx, "dhcpd_tx"}, {&WorkerStats::dhcpd_nak, "dhcpd_nak"},
    {&WorkerStats::dhcpd_conflict, "dhcpd_conflict"},
};
}  // namespace

std::string otlp_metrics_json(const MetricsInput& in) {
    OtlpMetrics m(in.resource, NR_VERSION, in.start_ns, in.now_ns);
    const size_t nw = in.workers.size();
    std::vector<std::string> wid(nw);
    for (size_t w = 0; w < nw; w++) wid[w] = std::to_string(in.workers[w].id);
    auto per_worker = [&](uint64_t WorkerStats::* f) {
        for (size_t w = 0; w < nw; w++) m.point(in.workers[w].st.*f, {{"worker", wid[w]}});
    };

    m.sum("natrouter.packets.received", "{packet}", "Frames a worker took from a port");
    per_worker(&WorkerStats::rx);
    m.sum("natrouter.packets.sent", "{packet}", "Frames a worker or the shaper's ring accepted for sending");
    per_worker(&WorkerStats::tx);
    m.sum("natrouter.packets.dropped", "{packet}", "Packets not forwarded, by reason");
    for (const Named& d : DROPS)
        for (size_t w = 0; w < nw; w++) m.point(in.workers[w].st.*d.field, {{"worker", wid[w]}, {"reason", d.name}});
    m.sum("natrouter.packets.handled", "{packet}", "Packets that took a particular path, by kind");
    for (const Named& h : HANDLED)
        for (size_t w = 0; w < nw; w++) m.point(in.workers[w].st.*h.field, {{"worker", wid[w]}, {"kind", h.name}});
    m.sum("natrouter.rss.mismatches", "{packet}",
          "TCP and UDP packets the NIC put on another queue than the steering model computes; must stay 0");
    per_worker(&WorkerStats::rss_mismatch);
    m.sum("natrouter.handoff.packets", "{packet}", "Packets passed to the worker that owns their state, by receiving port");
    for (size_t w = 0; w < nw; w++) {
        const WorkerStats& s = in.workers[w].st;
        // Two counters written by another core and read at different moments.
        uint64_t wan = s.handoff_wan, all = s.handoff;
        m.point(all > wan ? all - wan : 0, {{"worker", wid[w]}, {"port", "lan"}});
        m.point(wan, {{"worker", wid[w]}, {"port", "wan"}});
    }

    if (in.cfg->idle_sleep_us) {
        m.sum("natrouter.worker.sleep.time", "us",
              "Time the worker's loop slept because no packet came (idle-sleep); its rate is the share of time the lcore is idle");
        for (size_t w = 0; w < nw; w++) m.point(in.workers[w].st.sleep_ns / 1000, {{"worker", wid[w]}});
    }
    if (in.intr) {
        m.sum("natrouter.worker.waits", "{wait}",
              "Times the worker's loop waited for an interrupt, by what ended the wait: a frame or another lcore (woken), or its time (timeout)");
        for (size_t w = 0; w < nw; w++) {
            const WorkerStats& s = in.workers[w].st;
            m.point(s.wait_woken, {{"worker", wid[w]}, {"end", "woken"}});
            m.point(s.waits > s.wait_woken ? s.waits - s.wait_woken : 0, {{"worker", wid[w]}, {"end", "timeout"}});
        }
    }

    m.gauge("natrouter.nat.sessions", "{session}", "IPv4 NAT sessions in the worker's table");
    for (size_t w = 0; w < nw; w++) m.point(in.workers[w].sessions, {{"worker", wid[w]}});
    m.gauge("natrouter.nat.mappings", "{mapping}", "IPv4 NAT mappings (inside endpoints with a public port)");
    for (size_t w = 0; w < nw; w++) m.point(in.workers[w].mappings, {{"worker", wid[w]}});
    m.gauge("natrouter.nat.mappings.pinned", "{mapping}", "IPv4 NAT mappings kept because their host asked (NAT-PMP, PCP)");
    for (size_t w = 0; w < nw; w++) m.point(in.workers[w].pins, {{"worker", wid[w]}});
    m.gauge("natrouter.nat.sessions.limit", "{session}", "Size of each worker's session table (max-sessions)");
    m.point(in.cfg->max_sessions);
    // A worker gives out the ports the NIC delivers to it and no others, so
    // each pool runs dry on its own: per worker, protocol and uplink.
    static const char* proto[P_COUNT] = {"tcp", "udp", "icmp"};
    auto per_pool = [&](auto&& f) {
        for (unsigned u = 0; u < in.cfg->nwan; u++)
            for (size_t w = 0; w < nw; w++)
                for (int p = 0; p < P_COUNT; p++)
                    m.point((in.workers[w].*f)[u][p],
                            {{"worker", wid[w]}, {"protocol", proto[p]}, {"uplink", in.cfg->wan[u].name}});
    };
    m.gauge("natrouter.nat.ports.free", "{port}",
            "Public ports of the worker's pool that no mapping holds; at 0 a new inside endpoint is refused (no_port)");
    per_pool(&WorkerSample::free_ports);
    m.gauge("natrouter.nat.ports.limit", "{port}", "Public ports in the worker's pool");
    per_pool(&WorkerSample::pool_ports);
    if (in.cfg->v6) {
        m.gauge("natrouter.ipv6.sessions", "{session}", "IPv6 firewall sessions in the worker's table");
        for (size_t w = 0; w < nw; w++) m.point(in.workers[w].sessions6, {{"worker", wid[w]}});
    }
    if (in.cfg->lan_routing) {
        m.gauge("natrouter.lan.sessions", "{session}",
                "Flows between LAN networks in the worker's table: the direction of each that the worker receives");
        for (size_t w = 0; w < nw; w++) m.point(in.workers[w].lan_sessions, {{"worker", wid[w]}});
    }
    m.sum("natrouter.sessions.cut", "{session}", "Sessions ended because the firewall rules changed or a rule with hours began to apply");
    for (size_t w = 0; w < nw; w++)
        m.point(in.workers[w].cut, {{"worker", wid[w]}});
    m.sum("natrouter.tcp.ends.doubted", "{packet}",
          "TCP resets and FINs from outside that were forwarded but not believed: their sequence number was not one the inside host waits for");
    for (size_t w = 0; w < nw; w++) m.point(in.workers[w].doubted, {{"worker", wid[w]}});

    const unsigned nwan = in.cfg->nwan;
    if (nwan > 1) {
        m.gauge("natrouter.uplink.up", "", "1 while the uplink is found alive (link, gateway, probe), 0 when not");
        for (unsigned u = 0; u < nwan; u++) m.point(in.up_mask >> u & 1, {{"uplink", in.cfg->wan[u].name}});
        m.gauge("natrouter.uplink.mappings", "{mapping}", "IPv4 NAT mappings on each uplink");
        for (unsigned u = 0; u < nwan; u++)
            for (size_t w = 0; w < nw; w++)
                m.point(in.workers[w].mappings_on[u], {{"worker", wid[w]}, {"uplink", in.cfg->wan[u].name}});
    }

    if (in.cfg->dhcpd) {
        m.gauge("natrouter.dhcp.leases", "{lease}", "Leases the DHCP server of a LAN network has given that still run");
        for (unsigned i = 0; i < in.cfg->nlan; i++)
            if (in.cfg->dhcp_srv[i].on) m.point(in.dhcp_leases[i], {{"network", in.cfg->lan[i].name}});
        m.gauge("natrouter.dhcp.leases.limit", "{lease}",
                "Hosts the DHCP server of a LAN network can give an address at once: its range and the hosts of the configuration");
        for (unsigned i = 0; i < in.cfg->nlan; i++)
            if (in.cfg->dhcp_srv[i].on) m.point(in.cfg->dhcp_capacity(i), {{"network", in.cfg->lan[i].name}});
    }

    std::vector<std::string> pname(in.nports);
    for (unsigned i = 0; i < in.nports; i++) pname[i] = !in.port[i].name.empty() ? in.port[i].name : i == 0 ? "lan" : "wan";
    m.sum("natrouter.port.packets", "{packet}", "Frames the NIC counted on a port");
    for (unsigned s = 0; s < in.nports; s++) {
        if (!in.port[s].valid) continue;
        m.point(in.port[s].st.ipackets, {{"port", pname[s]}, {"direction", "receive"}});
        m.point(in.port[s].st.opackets, {{"port", pname[s]}, {"direction", "transmit"}});
    }
    m.sum("natrouter.port.io", "By", "Bytes the NIC counted on a port");
    for (unsigned s = 0; s < in.nports; s++) {
        if (!in.port[s].valid) continue;
        m.point(in.port[s].st.ibytes, {{"port", pname[s]}, {"direction", "receive"}});
        m.point(in.port[s].st.obytes, {{"port", pname[s]}, {"direction", "transmit"}});
    }
    m.sum("natrouter.port.errors", "{packet}", "Frames a port lost or refused, by the NIC's counter");
    for (unsigned s = 0; s < in.nports; s++) {
        if (!in.port[s].valid) continue;
        m.point(in.port[s].st.imissed, {{"port", pname[s]}, {"kind", "rx_missed"}});
        m.point(in.port[s].st.ierrors, {{"port", pname[s]}, {"kind", "rx_errors"}});
        m.point(in.port[s].st.rx_nombuf, {{"port", pname[s]}, {"kind", "rx_nombuf"}});
        m.point(in.port[s].st.oerrors, {{"port", pname[s]}, {"kind", "tx_errors"}});
    }
    m.gauge("natrouter.port.link.up", "", "1 when the port has link, 0 without");
    for (unsigned s = 0; s < in.nports; s++)
        if (in.port[s].valid) m.point(in.port[s].link_up ? 1 : 0, {{"port", pname[s]}});
    m.gauge("natrouter.port.link.speed", "bit/s", "Speed of the link, 0 without link");
    for (unsigned s = 0; s < in.nports; s++)
        if (in.port[s].valid) m.point(in.port[s].link_up ? uint64_t(in.port[s].speed_mbps) * 1000000 : 0, {{"port", pname[s]}});

    // One shaper per uplink and direction: what leaves by the uplink is its
    // upload, what came in by it and leaves to the LAN its download.
    static const char* dir[2] = {"down", "up"};
    bool shaping = false;
    for (unsigned u = 0; u < nwan; u++) shaping = shaping || in.shaper[u][0] || in.shaper[u][1];
    if (shaping) {
        auto each = [&](auto&& f) {
            for (unsigned u = 0; u < nwan; u++)
                for (int s = 0; s < 2; s++)
                    if (in.shaper[u][s]) f(*in.shaper[u][s], in.cfg->wan[u], dir[s], s);
        };
        m.sum("natrouter.shaper.packets", "{packet}", "Packets the shaper released");
        each([&](const ShaperSample& sh, const Uplink& up, const char* d, int) {
            m.point(sh.sent_pkts, {{"direction", d}, {"uplink", up.name}});
        });
        m.sum("natrouter.shaper.io", "By", "Bytes the shaper released");
        each([&](const ShaperSample& sh, const Uplink& up, const char* d, int) {
            m.point(sh.sent_bytes, {{"direction", d}, {"uplink", up.name}});
        });
        m.sum("natrouter.shaper.dropped", "{packet}", "Packets the shaper's queue dropped, by reason");
        each([&](const ShaperSample& sh, const Uplink& up, const char* d, int) {
            m.point(sh.drops_codel, {{"direction", d}, {"uplink", up.name}, {"reason", "codel"}});
            m.point(sh.drops_overflow, {{"direction", d}, {"uplink", up.name}, {"reason", "overflow"}});
        });
        m.gauge("natrouter.shaper.backlog", "{packet}", "Packets waiting in the shaper's queue");
        each([&](const ShaperSample& sh, const Uplink& up, const char* d, int) {
            m.point(sh.backlog_pkts, {{"direction", d}, {"uplink", up.name}});
        });
        m.gauge("natrouter.shaper.rate", "bit/s", "Rate the shaper is set to");
        each([&](const ShaperSample&, const Uplink& up, const char* d, int s) {
            m.point(up.shape_bps[s], {{"direction", d}, {"uplink", up.name}});
        });
        if (in.cfg->idle_sleep_us) {
            m.sum("natrouter.shaper.sleep.time", "us", "Time the shaper's loop slept because it had nothing to send (idle-sleep)");
            m.point(in.shaper_sleep_ns / 1000);
        }
        if (in.intr) {
            m.sum("natrouter.shaper.waits", "{wait}",
                  "Times the shaper's loop waited to be woken, by what ended the wait: a worker that left it a packet (woken), or its time (timeout)");
            m.point(in.shaper_woken, {{"end", "woken"}});
            m.point(in.shaper_waits - in.shaper_woken, {{"end", "timeout"}});
        }
    }

    m.gauge("natrouter.mbufs.in_use", "{buffer}", "Packet buffers out of the pool");
    m.point(in.mbufs_in_use);
    m.gauge("natrouter.mbufs.limit", "{buffer}", "Packet buffers in the pool");
    m.point(in.mbufs_total);
    return m.finish();
}

}  // namespace nr
