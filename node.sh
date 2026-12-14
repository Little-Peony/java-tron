#!/usr/bin/env bash
# Runs the block-propagation A/B test node in this directory and records the window of each arm.
#
#   ./node.sh start              arms 1, 2 and 1'
#   ./node.sh start rcvbuf0      arm 3: adds -Dtron.p2p.rcvbuf=0
#   ./node.sh start rcvbuf0 5mb  arm 4: also adds -Dtron.block.size=5000000 (5 MB blocks)
#   ./node.sh start rcvbuf0 10mb also adds -Dtron.block.size=10000000 (10 MB blocks)
#   ./node.sh start rcvbuf0 10mb nocompress
#                                also adds -Dtron.p2p.compress=false: p2p messages go out uncompressed
#   ./node.sh stop               waits until the head block is not this node's own, then stops it
#   ./node.sh restart [OPTION]   stop, then start with the same options (rcvbuf0, 5mb, 10mb, nocompress)
#   ./node.sh height             head block number of this node
#   ./node.sh check              congestion control, SO_RCVBUF, cc/rb of each p2p connection,
#                                block size limit, p2p compression, and the TCP buffer limits
#   ./node.sh load TPS MIN       sets txgen.json to send TPS transactions per second for MIN minutes
#   ./node.sh begin NAME PEER    starts window NAME (e.g. arm1-sg): start block, metrics, RTT, ss sampling
#   ./node.sh end NAME           ends window NAME: end block, metrics, stats, TCP memory; stops sampling
#   ./node.sh collect NAME       moves the files of NAME, and copies the logs written since begin, to ab/NAME
#
# The node runs build/libs/FullNode.jar with node.conf (config-<site>.conf plus this machine's
# SR key) and the database in output-directory.
set -u
cd "$(dirname "$0")" || exit 1
match='build/libs/FullNode.jar -c node.conf'

# /wallet/getblock without parameters returns the head block without its transactions, which
# stays small when blocks are 5 or 10 MB.
head_number() {
  curl -s http://127.0.0.1:8090/wallet/getblock \
    | python3 -c 'import json,sys; print(json.load(sys.stdin)["block_header"]["raw_data"]["number"])'
}

# Writes "<head block number> <its timestamp in ms>" to a file; exits when the node does not answer.
record_head() {
  block=$(curl -s http://127.0.0.1:8090/wallet/getblock | python3 -c \
    'import json,sys; h=json.load(sys.stdin)["block_header"]["raw_data"]; print(h["number"], h["timestamp"])' \
    2> /dev/null)
  re='^[0-9]+ [0-9]+$'
  if ! [[ $block =~ $re ]]; then
    echo "no head block from 127.0.0.1:8090: is the node running?" >&2
    exit 1
  fi
  echo "$block" > "$1"
}

# A window is named <arm>-<site>, such as arm1-sg; every file of the window carries the name.
check_name() {
  re='^[a-z0-9]+-[a-z0-9]+$'
  if ! [[ ${1:-} =~ $re ]]; then
    echo "NAME is <arm>-<site>, for example arm1-sg" >&2
    exit 1
  fi
}

# Congestion control and receive buffer of each p2p connection, or only of those to one peer IP.
conn_state() {
  filter='( sport = :18888 or dport = :18888 )'
  if [ -n "${1:-}" ]; then
    filter="dst $1 and $filter"
  fi
  ss -tinm "$filter" | awk '
    /^ESTAB/ { peer = $5; next }
    peer != "" && / (cubic|bbr) / {
      match($0, / (cubic|bbr) /); cc = substr($0, RSTART + 1, RLENGTH - 2)
      rb = ""; if (match($0, /rb[0-9]+/)) rb = substr($0, RSTART, RLENGTH)
      print "peer " peer "  " cc "  " rb; peer = ""
    }'
}

# Prints the JVM properties of the start options; fails on an unknown option.
jvm_options() {
  opts=
  for opt in "$@"; do
    case "$opt" in
      rcvbuf0) opts="$opts -Dtron.p2p.rcvbuf=0" ;;
      5mb) opts="$opts -Dtron.block.size=5000000" ;;
      10mb) opts="$opts -Dtron.block.size=10000000" ;;
      nocompress) opts="$opts -Dtron.p2p.compress=false" ;;
      *) echo "unknown option $opt: the options are rcvbuf0, 5mb, 10mb and nocompress" >&2; return 1 ;;
    esac
  done
  echo "$opts"
}

start_node() {
  if pgrep -f "$match" > /dev/null; then
    echo "already running, pid $(pgrep -f "$match")"
    return 1
  fi
  extra=$(jvm_options "$@") || return 1
  # Heap: half of the memory, at most 24 GB.
  heap=$(awk '/MemTotal/ {h = int($2 / 1048576 / 2); if (h > 24) h = 24; print h}' /proc/meminfo)
  nohup java -Xms"${heap}g" -Xmx"${heap}g" -XX:+UseConcMarkSweepGC -XX:+CMSParallelRemarkEnabled \
    -XX:ReservedCodeCacheSize=256m -XX:MetaspaceSize=256m -XX:MaxMetaspaceSize=512m \
    -XX:MaxDirectMemorySize=1g -XX:+HeapDumpOnOutOfMemoryError $extra \
    -jar build/libs/FullNode.jar -c node.conf -d output-directory --witness >> start.log 2>&1 &
  echo "started, pid $!, heap ${heap}g, JVM properties:${extra:- none}"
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
    shift
    start_node "$@"
    ;;
  stop)
    stop_node
    ;;
  restart)
    shift
    # An unknown option fails before the node is stopped.
    jvm_options "$@" > /dev/null && stop_node && start_node "$@"
    ;;
  height)
    head_number
    ;;
  check)
    echo "net.ipv4.tcp_congestion_control = $(sysctl -n net.ipv4.tcp_congestion_control)"
    grep "P2P SO_RCVBUF" logs/tron.log | tail -1
    conn_state
    grep "Block size limit" logs/tron.log | tail -1
    grep "P2P message compression" logs/tron.log | tail -1
    echo "net.ipv4.tcp_rmem = $(sysctl -n net.ipv4.tcp_rmem)"
    echo "net.ipv4.tcp_wmem = $(sysctl -n net.ipv4.tcp_wmem)"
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
  begin)
    name=${2:-}
    peer=${3:-}
    check_name "$name"
    re='^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$'
    if ! [[ $peer =~ $re ]]; then
      echo "usage: ./node.sh begin NAME PEER-IP" >&2
      exit 1
    fi
    if [ -e "start-$name.txt" ]; then
      echo "start-$name.txt exists: window $name has already begun" >&2
      exit 1
    fi
    record_head "start-$name.txt"
    curl -s http://127.0.0.1:9527/metrics > "metrics-start-$name.txt"
    # Samples until ./node.sh end stops it, for at most one hour.
    nohup ./ss_sample.sh "$peer" 18888 3600 > "ss-$name.log" 2>&1 &
    echo $! > "ss-$name.pid"
    echo "start block and time: $(cat "start-$name.txt")"
    echo "sampling the p2p connection to $peer once a second into ss-$name.log"
    state=$(conn_state "$peer")
    echo "${state:-no p2p connection to $peer}"
    ping -c 20 -q "$peer" | tail -1 | tee "rtt-$name.txt"
    echo "last 3 blocks produced by this node:"
    grep 'Generate block .* success' logs/tron.log | tail -3 | sed -E 's/.*Generate block ([0-9]+) success, trxs:([0-9]+),.*postponedCount: ([0-9]+), blockSize: ([0-9]+) B.*/  block \1  trxs \2  postponed \3  size \4/'
    grep 'exceeds the producing time' logs/tron.log | tail -1
    ;;
  end)
    name=${2:-}
    check_name "$name"
    if [ ! -f "start-$name.txt" ]; then
      echo "start-$name.txt not found: run ./node.sh begin $name PEER-IP first" >&2
      exit 1
    fi
    if [ -e "end-$name.txt" ]; then
      echo "end-$name.txt exists: window $name has already ended" >&2
      exit 1
    fi
    record_head "end-$name.txt"
    curl -s http://127.0.0.1:9527/metrics > "metrics-end-$name.txt"
    curl -s http://127.0.0.1:8090/monitor/getstatsinfo > "statsinfo-$name.json"
    grep TCP: /proc/net/sockstat > "sockstat-$name.txt"
    if [ -f "ss-$name.pid" ]; then
      pid=$(cat "ss-$name.pid")
      if ps -p "$pid" -o args= 2> /dev/null | grep -q ss_sample; then
        kill "$pid"
      fi
      rm -f "ss-$name.pid"
    fi
    read -r first first_ts < "start-$name.txt"
    read -r last last_ts < "end-$name.txt"
    echo "end block and time: $last $last_ts"
    echo "window $name: blocks $first to $last, $((last - first)) blocks in $(( (last_ts - first_ts) / 1000 )) s; sampling stopped"
    cat "sockstat-$name.txt"
    ;;
  collect)
    name=${2:-}
    check_name "$name"
    if [ ! -f "end-$name.txt" ]; then
      echo "end-$name.txt not found: run ./node.sh end $name first" >&2
      exit 1
    fi
    if pgrep -f 'txgen broadcast' > /dev/null; then
      echo "waiting for txgen broadcast to finish"
      while pgrep -f 'txgen broadcast' > /dev/null; do
        sleep 5
      done
    fi
    arm=${name%-*}
    dir=ab/$name
    mkdir -p "$dir"
    # tron.log, and the files rotated out of it, written since the window began
    find logs -maxdepth 1 -name 'tron*' -newer "start-$name.txt" -exec cp {} "$dir"/ \;
    mv "start-$name.txt" "end-$name.txt" "rtt-$name.txt" "ss-$name.log" "metrics-start-$name.txt" \
      "metrics-end-$name.txt" "statsinfo-$name.json" "sockstat-$name.txt" "$dir"/
    if [ -f "broadcast-$arm.log" ]; then
      mv "broadcast-$arm.log" "$dir"/
    fi
    if [ -f broadcast-report.txt ]; then
      mv broadcast-report.txt "$dir/broadcast-report-$arm.txt"
    fi
    ls "$dir"
    ;;
  *)
    sed -n '2,15p' "$0"
    exit 1
    ;;
esac
