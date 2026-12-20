#!/bin/bash
# SPDX-License-Identifier: MIT
# The Grafana dashboard against a live stack: local-api, bouncer-xdp and
# the engine on a veth pair (as netns_e2e.sh), Prometheus scraping
# local-api's /metrics, and Grafana loading deploy/grafana/ the way the
# docs say to. Some traffic and an SSH brute force give the counters
# something to count, then tools/check_dashboard.py runs every panel's
# query through Grafana.
#
# Run as root from the repository root after `make`, with Docker:
#   sudo tests/integration/grafana_check.sh
set -euo pipefail
cd "$(dirname "$0")/../.."

NS=xe-graf
HOST_IF=xe-graf-h
PEER_IF=xe-graf-p
HOST_IP=10.201.0.1
ATTACKER_IP=10.201.0.2
CLIENT_IP=10.201.0.3
PORT=8097
API_PORT=18087
PROM_PORT=19090
GRAFANA_PORT=13000
TOKEN=grafana-check-token
PIN=/sys/fs/bpf/xdp_engine/link_xdp_firewall
PROBE=(python3 tests/integration/net_probe.py)
PROMETHEUS_IMAGE=${PROMETHEUS_IMAGE:-prom/prometheus:v3.17.0}
GRAFANA_IMAGE=${GRAFANA_IMAGE:-grafana/grafana-oss:13.0.2}

WORK=""
BG_PIDS=()
die() { echo "error: $*" >&2; exit 2; }
wait_for() {
    local tries=$(($1 * 4))
    shift
    for _ in $(seq "$tries"); do
        if "$@"; then return 0; fi
        sleep 0.25
    done
    return 1
}

cleanup() {
    local status=$?
    docker rm -f xe-prom xe-grafana >/dev/null 2>&1 || true
    for p in "${BG_PIDS[@]}"; do kill "$p" 2>/dev/null || true; done
    wait 2>/dev/null || true
    ./build/bouncer-xdp cleanup "$HOST_IF" >/dev/null 2>&1 || true
    ip link del "$HOST_IF" 2>/dev/null || true
    ip netns del "$NS" 2>/dev/null || true
    if [[ -n $WORK ]]; then
        if ((status != 0)); then
            for f in "$WORK"/*.log; do
                echo "----- $f (last 30 lines)"
                tail -n 30 "$f"
            done
        fi
        rm -rf "$WORK"
    fi
}

[[ $EUID -eq 0 ]] || die "run as root"
command -v docker >/dev/null || die "needs docker"
for f in engine local-api bouncer-xdp; do [[ -x build/$f ]] || die "build/$f is missing: run make first"; done
mountpoint -q /sys/fs/bpf || mount -t bpf bpf /sys/fs/bpf
[[ ! -e $PIN ]] || die "bouncer-xdp is already attached somewhere"

WORK=$(mktemp -d /tmp/xe-grafana.XXXXXX)
chmod 755 "$WORK"
trap cleanup EXIT
mkdir "$WORK/state"
cp -r config "$WORK/config"
: >"$WORK/auth.log"

echo "== the stack on $HOST_IF"
ip netns add "$NS"
ip link add "$HOST_IF" type veth peer name "$PEER_IF"
ip link set "$PEER_IF" netns "$NS"
ip addr add "$HOST_IP/24" dev "$HOST_IF"
ip link set "$HOST_IF" up
ip netns exec "$NS" ip link set lo up
ip netns exec "$NS" ip addr add "$ATTACKER_IP/24" dev "$PEER_IF"
ip netns exec "$NS" ip addr add "$CLIENT_IP/24" dev "$PEER_IF"
ip netns exec "$NS" ip link set "$PEER_IF" up
"${PROBE[@]}" listen "$HOST_IP" "$PORT" >"$WORK/listener.log" 2>&1 &
BG_PIDS+=($!)

LOCAL_API_TOKEN=$TOKEN ./build/local-api "$WORK/engine.db" "$API_PORT" >"$WORK/local-api.log" 2>&1 &
BG_PIDS+=($!)
LOCAL_API_TOKEN=$TOKEN ./build/bouncer-xdp "$HOST_IF" --lapi-url "http://127.0.0.1:$API_PORT" --poll-interval 1 \
    >"$WORK/bouncer-xdp.log" 2>&1 &
BG_PIDS+=($!)
wait_for 10 test -e "$PIN" || die "bouncer-xdp did not attach"
./build/engine "$HOST_IF" --enforce --auth-log "$WORK/auth.log" --db "$WORK/engine.db" \
    --state-dir "$WORK/state" --config-dir "$WORK/config" >"$WORK/engine.log" 2>&1 &
BG_PIDS+=($!)
metrics_up() { curl -sf -H "Authorization: Bearer $TOKEN" "http://127.0.0.1:$API_PORT/metrics" | grep -q '^xdp_engine_input_ok'; }
wait_for 30 metrics_up || die "no engine metrics on /metrics"

echo "== Prometheus ($PROMETHEUS_IMAGE) and Grafana ($GRAFANA_IMAGE)"
printf '%s' "$TOKEN" >"$WORK/token"
sed -e "s|scrape_interval: 15s|scrape_interval: 2s|" \
    -e "s|/etc/prometheus/xdp-engine.token|/etc/prometheus/token|" \
    -e "s|127.0.0.1:8088|127.0.0.1:$API_PORT|" deploy/grafana/prometheus.yml >"$WORK/prometheus.yml"
chmod 644 "$WORK/prometheus.yml" "$WORK/token"
docker run -d --name xe-prom --network host \
    -v "$WORK/prometheus.yml:/etc/prometheus/prometheus.yml:ro" -v "$WORK/token:/etc/prometheus/token:ro" \
    "$PROMETHEUS_IMAGE" --config.file=/etc/prometheus/prometheus.yml \
    --web.listen-address="127.0.0.1:$PROM_PORT" >/dev/null
mkdir -p "$WORK/prov/datasources" "$WORK/prov/dashboards" "$WORK/dashboards"
sed "s|http://127.0.0.1:9090|http://127.0.0.1:$PROM_PORT|" deploy/grafana/provisioning/datasources/xdp-engine.yaml \
    >"$WORK/prov/datasources/xdp-engine.yaml"
cp deploy/grafana/provisioning/dashboards/xdp-engine.yaml "$WORK/prov/dashboards/"
cp deploy/grafana/xdp-engine.json "$WORK/dashboards/"
chmod -R a+rX "$WORK/prov" "$WORK/dashboards"
docker run -d --name xe-grafana --network host -e GF_SERVER_HTTP_PORT="$GRAFANA_PORT" \
    -e GF_SECURITY_ADMIN_PASSWORD=admin -e GF_ANALYTICS_REPORTING_ENABLED=false \
    -v "$WORK/prov:/etc/grafana/provisioning:ro" -v "$WORK/dashboards:/var/lib/grafana/dashboards/xdp-engine:ro" \
    "$GRAFANA_IMAGE" >/dev/null

echo "== something to count"
for _ in $(seq 20); do
    ip netns exec "$NS" "${PROBE[@]}" connect "$CLIENT_IP" "$HOST_IP" "$PORT" || true
done
ip netns exec "$NS" ping -c 5 -i 0.2 "$HOST_IP" >/dev/null || true
for i in 1 2 3 4 5 6 7 8; do
    echo "$(date '+%b %d %H:%M:%S') graf sshd[4242]: Failed password for invalid user admin from $ATTACKER_IP port 5100$i ssh2" >>"$WORK/auth.log"
done
blocked() { ! ip netns exec "$NS" "${PROBE[@]}" connect "$ATTACKER_IP" "$HOST_IP" "$PORT"; }
wait_for 15 blocked || die "the attacker was not blocked"
for _ in $(seq 10); do ip netns exec "$NS" "${PROBE[@]}" connect "$ATTACKER_IP" "$HOST_IP" "$PORT" || true; done

grafana_up() { curl -sf -u admin:admin "http://127.0.0.1:$GRAFANA_PORT/api/health" >/dev/null; }
wait_for 90 grafana_up || { docker logs xe-grafana 2>&1 | tail -n 30; die "Grafana did not start"; }
scraped() {
    curl -sf "http://127.0.0.1:$PROM_PORT/api/v1/query?query=xdp_engine_decisions_active" | grep -q '"value":\[[^]]*,"1"\]'
}
wait_for 60 scraped || { docker logs xe-prom 2>&1 | tail -n 20; die "Prometheus has no xdp-engine data"; }
sleep 20  # rate() wants a few samples
echo "Prometheus $(docker exec xe-prom prometheus --version 2>/dev/null | head -n 1 | awk '{print $3}'), Grafana $(curl -s -u admin:admin "http://127.0.0.1:$GRAFANA_PORT/api/health" | python3 -c 'import json,sys; print(json.load(sys.stdin).get("version"))')"

echo "== every panel's query, through Grafana"
python3 tools/check_dashboard.py "http://127.0.0.1:$GRAFANA_PORT" xdp-engine-prometheus deploy/grafana/xdp-engine.json
