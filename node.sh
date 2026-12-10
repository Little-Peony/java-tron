#!/usr/bin/env bash
# Starts, stops and checks the block-propagation A/B test node in this directory.
#
#   ./node.sh start            arms 1, 2 and 1'
#   ./node.sh start rcvbuf0    arm 3: adds -Dtron.p2p.rcvbuf=0
#   ./node.sh stop             returns after the process has exited
#   ./node.sh height           head block number of this node
#   ./node.sh check            congestion control, SO_RCVBUF log line, and cc/rb of each p2p connection
#
# The node runs build/libs/FullNode.jar with node.conf (config-<site>.conf plus this machine's
# SR key) and the database in output-directory.
set -u
cd "$(dirname "$0")" || exit 1
match='build/libs/FullNode.jar -c node.conf'

case "${1:-}" in
  start)
    if pgrep -f "$match" > /dev/null; then
      echo "already running, pid $(pgrep -f "$match")"
      exit 1
    fi
    extra=
    if [ "${2:-}" = rcvbuf0 ]; then
      extra=-Dtron.p2p.rcvbuf=0
    fi
    # Heap: half of the memory, at most 24 GB.
    heap=$(awk '/MemTotal/ {h = int($2 / 1048576 / 2); if (h > 24) h = 24; print h}' /proc/meminfo)
    nohup java -Xms"${heap}g" -Xmx"${heap}g" -XX:+UseConcMarkSweepGC -XX:+CMSParallelRemarkEnabled \
      -XX:ReservedCodeCacheSize=256m -XX:MetaspaceSize=256m -XX:MaxMetaspaceSize=512m \
      -XX:MaxDirectMemorySize=1g -XX:+HeapDumpOnOutOfMemoryError $extra \
      -jar build/libs/FullNode.jar -c node.conf -d output-directory --witness >> start.log 2>&1 &
    echo "started, pid $!, heap ${heap}g, ${extra:-no -Dtron.p2p.rcvbuf}"
    ;;
  stop)
    pids=$(pgrep -f "$match") || { echo "not running"; exit 0; }
    kill $pids
    while pgrep -f "$match" > /dev/null; do
      sleep 1
    done
    echo "stopped"
    ;;
  height)
    curl -s http://127.0.0.1:8090/wallet/getnowblock \
      | python3 -c 'import json,sys; print(json.load(sys.stdin)["block_header"]["raw_data"]["number"])'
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
  *)
    sed -n '2,8p' "$0"
    exit 1
    ;;
esac
