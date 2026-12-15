// Metrics for an OpenTelemetry backend: the router's counters, pushed as an
// OTLP/HTTP request with a JSON body (the "http/json" flavour of the
// protocol) to a collector, or straight to a Prometheus server with its OTLP
// receiver on.
//
// No OpenTelemetry SDK is linked: the request is one JSON document built from
// counters that already exist, and one HTTP POST. Everything here runs on the
// main lcore, using the same snapshots as the printed statistics.
#pragma once
#include <sys/socket.h>

#include <cstdint>
#include <initializer_list>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include <rte_ethdev.h>

#include "config.hpp"
#include "stats.hpp"

namespace nr {

struct Config;

// Where the metrics go: http://HOST[:PORT][/PATH], HOST an IPv4 address, an
// IPv6 address in brackets, or "localhost". No name resolution (the packaged
// binary is linked statically, where the resolver does not work) and no TLS:
// for either, export to a collector on the machine.
struct OtlpEndpoint {
    sockaddr_storage addr{};
    socklen_t addr_len = 0;
    std::string host;  // as written, for the Host header
    std::string path;  // default /v1/metrics
};
bool otlp_parse_endpoint(const std::string& url, OtlpEndpoint& out, std::string& err);

// POSTs the body as application/json. Returns the HTTP status, or -1 with
// `err` set when no answer came. Never takes longer than timeout_ms in all.
// On a status other than 2xx, `err` holds the start of the answer's body.
int otlp_post(const OtlpEndpoint& to, const std::string& body, int timeout_ms, std::string& err);

// Builds the JSON body of an OTLP ExportMetricsServiceRequest: one resource,
// one scope, then metrics, each with its data points.
class OtlpMetrics {
public:
    using Attrs = std::initializer_list<std::pair<const char*, std::string_view>>;
    // start_ns: when the counters were at zero (the start of the process).
    OtlpMetrics(const std::vector<std::pair<std::string, std::string>>& resource, const char* scope_version,
                uint64_t start_ns, uint64_t now_ns);
    // Starts a metric; the points that follow belong to it. A sum is
    // cumulative and only grows; a gauge is a value of the moment.
    void sum(const char* name, const char* unit, const char* description);
    void gauge(const char* name, const char* unit, const char* description);
    void point(uint64_t value, Attrs attrs = {});
    std::string finish();  // the document; the builder is used up

private:
    void metric(const char* name, const char* unit, const char* description, bool is_sum);
    void close_metric();
    std::string out_;
    uint64_t start_ns_, now_ns_;
    bool open_ = false, open_sum_ = false, first_metric_ = true, first_point_ = true;
};

// What the main lcore reads from a port for one export.
struct PortSample {
    bool valid = false;  // false: the statistics could not be read, the port is left out
    rte_eth_stats st{};
    bool link_up = false;
    uint32_t speed_mbps = 0;
    std::string name;    // value of the "port" attribute; empty: "lan" for the first port, "wan" for the second
};

struct MetricsInput {
    const Config* cfg = nullptr;
    std::vector<WorkerSample> workers;
    std::optional<ShaperSample> shaper[MAX_WAN][2];         // [uplink][egress Side], as Uplink::shape_bps
    PortSample port[MAX_PORTS];                    // as Config::ports: the LAN port, the first uplink's, then the others
    unsigned nports = 2;
    uint32_t up_mask = ~0u;                        // with several uplinks: the ones found alive (Shared::up_mask)
    uint32_t mbufs_in_use = 0, mbufs_total = 0;
    uint64_t shaper_sleep_ns = 0;                  // Shared::shaper_sleep_ns
    bool intr = false;                             // Shared::intr: the lcores wait for an interrupt
    uint64_t shaper_waits = 0, shaper_woken = 0;   // Shared::shaper_waits, shaper_woken
    uint32_t dhcp_leases[MAX_LAN] = {};            // per LAN network with a DHCP server: the leases that run
    std::vector<std::pair<std::string, std::string>> resource;
    uint64_t start_ns = 0, now_ns = 0;             // Unix time
};
// The resource attributes of this process: service.name, service.version,
// service.instance.id and host.name (both the host name), then the
// otlp-attr settings, which replace a default of the same name.
std::vector<std::pair<std::string, std::string>> otlp_resource(const Config& cfg);
// Every metric of the router (docs/MANUAL.md, "Telemetry", has the list).
std::string otlp_metrics_json(const MetricsInput& in);

uint64_t unix_ns();

}  // namespace nr
