#!/usr/bin/env bash
# Background traffic generator for the NetWatch Dense demo recording.
#
# Dense puts a mirrored throughput graph at the top — download growing up from
# the time axis, upload growing down from it — over a connection table sorted
# by rate. That needs a different shape of traffic from the Lite demo:
#
#   - SEVERAL DISTINCT HOSTS, so the connection table has rows worth reading
#     and the sort order means something. One host hammered repeatedly is one
#     row.
#   - STAGGERED RATES, so the table sorts into a visibly different order
#     instead of four rows reading the same number.
#   - AN UPLOAD STREAM. This is the one the Lite generator doesn't need. A
#     download-only workload leaves the mirrored graph's lower half flat, which
#     records the headline feature as half a graph. Browsing really is
#     asymmetric — that asymmetry is the thing the mirror exists to show — but
#     a flat line shows it less well than a small one.
#   - LONG-LIVED FLOWS. Short bursts finish between connection snapshots and
#     the rows flicker in and out, so every stream is rate-limited to outlast
#     the recording, and restarts give netwatch fresh ClientHellos to read the
#     SNI from partway through.
#
# The REMOTE column shows that SNI when the handshake was captured, so start
# this AFTER netwatch is already capturing or the column reads back raw IPs.
#
# Usage:
#   ./scripts/demo-dense-traffic.sh     # runs until killed
#   pkill -f demo-dense-traffic.sh
set -uo pipefail

# url|rate — distinct hosts, each large enough to outlast the recording.
# Rates are high enough that the aggregate dominates whatever else the machine
# is doing. The plot's ceiling is the window's peak, so a background burst from
# an unrelated process sets the scale and squashes the demo's own traffic into
# the bottom of the box — more streams, running harder, make the aggregate both
# larger and steadier than any one interloper.
STREAMS=(
  "https://cdn.kernel.org/pub/linux/kernel/v6.x/linux-6.6.tar.xz|2500k"
  "https://ftp.gnu.org/gnu/gcc/gcc-12.3.0/gcc-12.3.0.tar.gz|1200k"
  "https://download.thinkbroadband.com/100MB.zip|800k"
  "https://archive.apache.org/dist/httpd/httpd-2.4.58.tar.gz|400k"
  "https://ftp.gnu.org/gnu/emacs/emacs-29.1.tar.xz|600k"
  "https://cdn.kernel.org/pub/linux/kernel/v5.x/linux-5.15.tar.xz|300k"
)

# Upload payload for the graph's lower half. Random rather than zeroes so no
# transport can quietly compress it into nothing.
PAYLOAD="$(mktemp "${TMPDIR:-/tmp}/netwatch-dense-upload.XXXXXX")"
head -c 8000000 /dev/urandom > "$PAYLOAD"

# pace RATE: copy stdin to stdout at RATE (as in 2500k), rising and falling by a third
# over about 20 seconds. curl's own --limit-rate lets data through in bursts
# half a second apart, which a 250 ms refresh draws as a comb. curl still owns
# the socket, so netwatch still names it.
pace() {
  python3 -Ic '
import math, sys, time
rate = float(sys.argv[1].rstrip("k")) * 1000
due = start = time.monotonic()
while data := sys.stdin.buffer.raw.read(16384):
    now = time.monotonic()
    swell = 1 + math.sin((now - start) * 2 * math.pi / 20 + rate) / 3
    due = max(due, now - 0.1) + len(data) / (rate * swell)
    time.sleep(max(0, due - now))
    sys.stdout.buffer.write(data)
    sys.stdout.buffer.flush()
' "$1"
}

pids=()
cleanup() {
  for p in "${pids[@]:-}"; do kill "$p" 2>/dev/null || true; done
  pkill -P $$ curl 2>/dev/null || true
  rm -f "$PAYLOAD"
  exit 0
}
trap cleanup INT TERM EXIT

for spec in "${STREAMS[@]}"; do
  url="${spec%%|*}"
  rate="${spec##*|}"
  # A different length each, so they never all restart, and drop out of the
  # graph, together.
  secs=$((41 + 7 * ${#pids[@]}))
  (
    while :; do
      curl -s --max-time "$secs" "$url" | pace "$rate" >/dev/null || true
      sleep 1
    done
  ) &
  pids+=($!)
done

# Upload leg. Slower than the downloads on purpose: a real workload is
# asymmetric and the graph should look like one, just not like a flat line.
(
  while :; do
    pace 500k <"$PAYLOAD" | curl -s --max-time 40 -o /dev/null \
      -X POST -T - https://httpbin.org/post || true
    sleep 1
  done
) &
pids+=($!)

wait
