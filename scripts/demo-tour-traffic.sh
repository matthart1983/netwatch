#!/usr/bin/env bash
# Downloads by three programs, held to the line's speed by uplink.sh, and one
# slow upload.
set -uo pipefail
trap 'kill $(jobs -p) 2>/dev/null' EXIT INT TERM
while :; do curl -s -o /dev/null https://cdn.kernel.org/pub/linux/kernel/v6.x/linux-6.6.tar.xz; sleep 1; done &
while :; do curl -s -o /dev/null https://ftp.gnu.org/gnu/gcc/gcc-12.3.0/gcc-12.3.0.tar.gz; sleep 1; done &
while :; do wget -qO /dev/null https://download.thinkbroadband.com/1GB.zip; sleep 1; done &
while :; do python3 -Ic '
import urllib.request
r = urllib.request.urlopen("https://archive.apache.org/dist/spark/spark-3.5.0/spark-3.5.0-bin-hadoop3.tgz")
while r.read(65536): pass'; sleep 1; done &
while :; do
  python3 -Ic '
import sys, time
due = time.monotonic()
while True:
    due += .1
    sys.stdout.buffer.write(bytes(1200)); sys.stdout.buffer.flush()
    time.sleep(max(0, due - time.monotonic()))' 2>/dev/null |
    curl -s --max-time 25 -o /dev/null -T - -X POST https://httpbin.org/post
done &
wait
