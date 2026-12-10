#!/usr/bin/env bash
# Starts, stops and checks the block-propagation A/B test node in this directory.
#
#   ./node.sh start              arms 1, 2 and 1'
#   ./node.sh start rcvbuf0      arm 3: adds -Dtron.p2p.rcvbuf=0
#   ./node.sh stop               waits until the head block is not this node's own, then stops it
#   ./node.sh restart [rcvbuf0]  stop, then start
#   ./node.sh height             head block number of this node
#   ./node.sh check              congestion control, SO_RCVBUF log line, and cc/rb of each p2p connection
#   ./node.sh load TPS MIN       sets txgen.json to send TPS transactions per second for MIN minutes
#
# The node runs build/libs/FullNode.jar with node.conf (config-<site>.conf plus this machine's
# SR key) and the database in output-directory.
set -u
cd "$(dirname "$0")" || exit 1
match='build/libs/FullNode.jar -c node.conf'

head_number() {
  curl -s http://127.0.0.1:8090/wallet/getnowblock \
    | python3 -c 'import json,sys; print(json.load(sys.stdin)["block_header"]["raw_data"]["number"])'
}

start_node() {
  if pgrep -f "$match" > /dev/null; then
    echo "already running, pid $(pgrep -f "$match")"
    return 1
  fi
  extra=
  if [ "${1:-}" = rcvbuf0 ]; then
    extra=-Dtron.p2p.rcvbuf=0
  fi
  # Heap: half of the memory, at most 24 GB.
  heap=$(awk '/MemTotal/ {h = int($2 / 1048576 / 2); if (h > 24) h = 24; print h}' /proc/meminfo)
  nohup java -Xms"${heap}g" -Xmx"${heap}g" -XX:+UseConcMarkSweepGC -XX:+CMSParallelRemarkEnabled \
    -XX:ReservedCodeCacheSize=256m -XX:MetaspaceSize=256m -XX:MaxMetaspaceSize=512m \
    -XX:MaxDirectMemorySize=1g -XX:+HeapDumpOnOutOfMemoryError $extra \
    -jar build/libs/FullNode.jar -c node.conf -d output-directory --witness >> start.log 2>&1 &
  echo "started, pid $!, heap ${heap}g, ${extra:-no -Dtron.p2p.rcvbuf}"
}

# After a restart the node syncs from its head block, and a peer disconnects it with BAD_PROTOCOL
# when that block is not on the peer's chain. A block this node has just produced may not have
# reached the peers yet, so stopping waits, at most 30 s, until a newer block is the head.
stop_node() {
  pids=$(pgrep -f "$match") || { echo "not running"; return 0; }
  waited=0
  while [ "$waited" -lt 30 ]; do
    head=$(head_number 2> /dev/null)
    case "$head" in ''|*[!0-9]*) break ;; esac
    own=$(tac logs/tron.log 2> /dev/null | grep -m1 -o 'Produce block successfully, num: [0-9]*' \
      | grep -o '[0-9]*$')
    if [ -z "$own" ] || [ "$head" -gt "$own" ]; then
      break
    fi
    if [ "$waited" -eq 0 ]; then
      echo "head block $head was produced by this node, waiting for the next block"
    fi
    waited=$((waited + 1))
    sleep 1
  done
  if [ "$waited" -eq 30 ]; then
    echo "head block is still this node's own after 30 s, stopping anyway"
  fi
  kill $pids
  while pgrep -f "$match" > /dev/null; do
    sleep 1
  done
  echo "stopped"
}

case "${1:-}" in
  start)
    start_node "${2:-}"
    ;;
  stop)
    stop_node
    ;;
  restart)
    stop_node && start_node "${2:-}"
    ;;
  height)
    head_number
    ;;
  check)
    echo "net.ipv4.tcp_congestion_control = $(sysctl -n net.ipv4.tcp_congestion_control)"
    grep "P2P SO_RCVBUF" logs/tron.log | tail -1
    ss -tinm '( sport = :18888 or dport = :18888 )' | awk '
      /^ESTAB/ { peer = $5; next }
      peer != "" && / (cubic|bbr) / {
        match($0, / (cubic|bbr) /); cc = substr($0, RSTART + 1, RLENGTH - 2)
        rb = ""; if (match($0, /rb[0-9]+/)) rb = substr($0, RSTART, RLENGTH)
        print "peer " peer "  " cc "  " rb; peer = ""
      }'
    ;;
  load)
    tps=${2:-}
    min=${3:-}
    case "$tps" in ''|*[!0-9]*) tps=0 ;; esac
    case "$min" in ''|*[!0-9]*) min=0 ;; esac
    # MIN > 5: sampling starts 5 minutes after sending begins.
    # MIN <= 1320: transactions expire MIN + 60 minutes after creation, and txgen accepts less than 24 hours.
    if [ "$tps" -lt 1 ] || [ "$min" -le 5 ] || [ "$min" -gt 1320 ]; then
      echo "usage: ./node.sh load TPS MIN   (TPS >= 1, 5 < MIN <= 1320)" >&2
      exit 1
    fi
    if [ ! -f txgen.json ]; then
      echo "txgen.json not found: create it from txgen.example.json first" >&2
      exit 1
    fi
    python3 -I - "$tps" "$min" <<'PY'
import json
import sys

tps, minutes = int(sys.argv[1]), int(sys.argv[2])
with open('txgen.json') as f:
    cfg = json.load(f)
gen = cfg['generate']
gen['totalTxCount'] = tps * minutes * 60
# Covers up to 60 minutes of generation plus the sending time.
gen['expirationMillis'] = (minutes + 60) * 60000
cfg['broadcast']['tpsLimit'] = tps
with open('txgen.json', 'w') as f:
    json.dump(cfg, f, indent=2)
    f.write('\n')
print('txgen.json: %d transactions at %d TPS for %d minutes, expiring %d minutes after creation'
      % (gen['totalTxCount'], tps, minutes, gen['expirationMillis'] // 60000))
PY
    ;;
  *)
    sed -n '2,10p' "$0"
    exit 1
    ;;
esac
