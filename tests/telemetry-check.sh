#!/bin/bash
# Checks the telemetry where it ends up: in the Prometheus server the router
# exports to. Read-only, no root: it only queries the server's HTTP API.
#
#   tests/telemetry-check.sh [PROMETHEUS_URL]      default http://127.0.0.1:9090
#
# Run it while a router exports there (otlp-endpoint
# PROMETHEUS_URL/api/v1/otlp/v1/metrics). It checks that the server takes
# OTLP at all, that the router's series are there and fresh, that
# rss_mismatch is 0, and that every query of the Grafana dashboard
# (dist/grafana/natrouter-dashboard.json) is accepted and returns data.
set -u
export LC_ALL=C
PROM=${1:-http://127.0.0.1:9090}
DASH=$(dirname "$0")/../dist/grafana/natrouter-dashboard.json
FAILS=0
ok()   { echo "  ok    $*"; }
fail() { echo "  FAIL  $*"; FAILS=$((FAILS + 1)); }
query() { curl -s -m 10 -G "$PROM/api/v1/query" --data-urlencode "query=$1"; }
# First value of a query as an integer, or nothing when it returns no series.
value() { query "$1" | python3 -c "import json,sys; r=json.load(sys.stdin)['data']['result']; print(int(float(r[0]['value'][1])) if r else '')" 2>/dev/null; }

curl -s -m 5 -o /dev/null "$PROM/-/ready" || { echo "no Prometheus server answers at $PROM"; exit 1; }
if curl -s -m 5 "$PROM/api/v1/status/flags" | grep -q '"web.enable-otlp-receiver":"true"'; then ok "the server's OTLP receiver is on"
else
    fail "the server's OTLP receiver is off: start Prometheus with --web.enable-otlp-receiver"
    echo; echo "1 telemetry check(s) failed"; exit 1
fi

AGE=$(value 'time() - max(timestamp(natrouter_packets_received_total{job="natrouter"}))')
if [ -z "$AGE" ]; then
    fail "no natrouter series in the server: is a router running with otlp-endpoint $PROM/api/v1/otlp/v1/metrics ?"
    echo; echo "1 telemetry check(s) failed"; exit 1
fi
[ "$AGE" -le 60 ] && ok "the router's series are fresh (last sample $AGE s ago)" || fail "the last sample is $AGE s old: no router is exporting now"
echo "        routers: $(query 'count by (instance) (natrouter_packets_received_total{job="natrouter"})' |
    python3 -c "import json,sys; print(', '.join('%s (%s workers)' % (r['metric']['instance'], r['value'][1]) for r in json.load(sys.stdin)['data']['result']))")"
RX=$(value 'sum(natrouter_packets_received_total{job="natrouter"})')
MISM=$(value 'sum(natrouter_rss_mismatches_total{job="natrouter"})')
LINKS=$(value 'sum(natrouter_port_link_up{job="natrouter"})')
INFO=$(query 'target_info{job="natrouter"}' | python3 -c "import json,sys; r=json.load(sys.stdin)['data']['result']; print(r[0]['metric'].get('service_version','') if r else '')")
ok "packets received so far: ${RX:-0}; links up: ${LINKS:-0}; version in target_info: ${INFO:-none}"
[ "${MISM:-1}" = 0 ] && ok "rss mismatches: 0" || fail "rss mismatches: ${MISM:-none} (must be 0: the NIC does not hash as the steering model says)"

# Every query of the dashboard, as Grafana sends it. One that only shows
# what is above zero may come back empty.
OUT=$(python3 - "$DASH" "$PROM" <<'PY'
import json, sys, urllib.parse, urllib.request
dash = json.load(open(sys.argv[1]))
bad = n = 0
for p in dash["panels"]:
    for t in p["targets"]:
        q = t["expr"].replace("$instance", ".*").replace("$__rate_interval", "1m")
        try:
            r = json.load(urllib.request.urlopen(sys.argv[2] + "/api/v1/query?" + urllib.parse.urlencode({"query": q}), timeout=10))
        except Exception as e:
            r = {"status": str(e), "data": {"result": []}}
        n += 1
        optional = "> 0" in q or "shaper" in q or "ipv6" in q or "uplink" in q or "sleep" in q   # empty without traffic of that kind, a shaper, IPv6, several uplinks or the idle sleep
        if r["status"] != "success" or (not r["data"]["result"] and not optional):
            bad += 1
            print("        %s | %s | %s" % (p["title"], q, r["status"] if r["status"] != "success" else "no data"))
print("%d %d" % (n, bad))
PY
)
echo "$OUT" | sed '$d'
set -- $(echo "$OUT" | tail -1)
[ "${2:-1}" = 0 ] && ok "dashboard: all $1 queries accepted, with data where it is expected" || fail "dashboard: $2 of $1 queries fail (listed above)"

echo
[ "$FAILS" -eq 0 ] && echo "all telemetry checks passed" || echo "$FAILS telemetry check(s) failed"
exit "$FAILS"
