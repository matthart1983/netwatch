#!/usr/bin/env bash
# The connection in the tour demo: a real one, behind a router whose upload is
# held to 1 Mbit/s with a deep first-in-first-out queue, as cheap routers do.
# Two network namespaces and no root: "laptop" runs the command, and a router
# namespace that pasta connects to the internet forwards its traffic. Nothing
# else on this machine is slowed or shown.
#
#   scripts/demo-tour-uplink.sh COMMAND [ARGS...]
#
# Keep pasta's -4: without it the namespace gets this machine's own public IPv6
# address, and the recording can show it.
set -euo pipefail
exec pasta -4 --config-net -q -a 100.64.0.2 -n 24 -g 100.64.0.1 -I wan0 -- bash -c '
  set -e
  tc qdisc add dev wan0 root tbf rate 1mbit burst 32k latency 400ms
  sysctl -qw net.ipv4.ip_forward=1
  unshare --net --mount --uts --pid --fork --mount-proc bash -c "
    until ip link show eth0 >/dev/null 2>&1; do sleep .05; done
    hostname laptop
    mount -t sysfs none /sys
    echo nameserver 1.1.1.1 > /tmp/resolv.\$\$; mount --bind /tmp/resolv.\$\$ \$(readlink -f /etc/resolv.conf); rm -f /tmp/resolv.\$\$
    ip addr add 192.168.1.23/24 dev eth0; ip link set lo up; ip link set eth0 up
    ip route add default via 192.168.1.1
    # Small receive windows, so the downloads queue at the router without
    # overflowing it. Drops there show as thousands of resends.
    sysctl -qw net.ipv4.tcp_rmem=\"4096 16384 16384\"
    # Linux may buffer 4 MB per upload, which takes longer to drain at this
    # speed than the load test waits. 192 KB still overfills the router.
    sysctl -qw net.ipv4.tcp_wmem=\"4096 16384 196608\"
    exec \"\$@\"" laptop "$@" <&0 &
  pid=$!
  until [ "$(readlink /proc/$pid/ns/net)" != "$(readlink /proc/self/ns/net)" ]; do sleep .05; done
  ip link add lan0 type veth peer name eth0 netns $pid
  ip addr add 192.168.1.1/24 dev lan0; ip link set lan0 up
  # The download side is about 7 Mbit/s and shared fairly. With the small receive
  # windows above nothing overflows, so nothing is lost or resent.
  tc qdisc add dev lan0 root handle 1: tbf rate 8mbit burst 16k limit 400k
  tc qdisc add dev lan0 parent 1: sfq
  # A download speed that wanders, as a shared line does.
  while :; do for r in 5 6 7 8 8 9 8 7 6 5 4 5 7 8 7 5 4; do
    tc qdisc change dev lan0 root handle 1: tbf rate ${r}mbit burst 16k limit 400k; sleep 1.3; done; done 2>/dev/null &
  swell=$!
  nft "add table ip nat; add chain ip nat post { type nat hook postrouting priority 100; }; add rule ip nat post oifname wan0 masquerade"
  wait $pid; kill $swell' router "$@"
