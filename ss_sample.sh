#!/usr/bin/env bash
# Samples the TCP state of the p2p connections to one peer once a second, for one A/B arm.
#
# Usage: ss_sample.sh <peer-ip> [p2p-port, default 18888] [seconds, default 1800] > ss-<arm>.log
#
# The file starts with the host's TCP settings (lines beginning with #). Each sample then
# starts with a "=== <time>" line followed by `ss -tinm` output for the connections whose
# local or remote port is the p2p port. Fields to look at:
#   cubic / bbr     congestion control of the connection
#   rtt:<a>/<b>     smoothed RTT / RTT variance, in ms
#   cwnd:<n>        congestion window, in packets
#   skmem:(...rb<n>...)   receive buffer of this socket, in bytes; fixed when SO_RCVBUF is
#                   set, grows over time when the kernel auto-tunes it
set -u

peer=${1:?usage: ss_sample.sh <peer-ip> [port] [seconds]}
port=${2:-18888}
secs=${3:-1800}

printf '# host %s, kernel %s, peer %s, port %s\n' "$(hostname)" "$(uname -r)" "$peer" "$port"
for key in net.ipv4.tcp_congestion_control net.core.default_qdisc \
    net.ipv4.tcp_slow_start_after_idle net.ipv4.tcp_moderate_rcvbuf \
    net.ipv4.tcp_rmem net.ipv4.tcp_wmem net.core.rmem_max; do
  printf '# %s = %s\n' "$key" "$(sysctl -n "$key" 2>/dev/null)"
done

end=$((SECONDS + secs))
while ((SECONDS < end)); do
  printf '=== %s\n' "$(date '+%F %T.%3N')"
  ss -tinm "dst $peer and ( sport = :$port or dport = :$port )"
  sleep 1
done
