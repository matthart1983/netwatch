#!/usr/bin/env bash
# Start netwatch for the tour demo: scripts/demo-tour.sh THEME
#
# Runs the `netwatch` on PATH with an empty HOME, so no settings or paths of
# yours are recorded, on the connection demo-tour-uplink.sh makes, with
# demo-tour-traffic.sh starting once capture is up.
set -uo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
bin="$(command -v netwatch)" || { echo "netwatch is not on PATH" >&2; exit 1; }
export here bin
HOME="$(mktemp -d "${TMPDIR:-/tmp}/netwatch-tour-home.XXXXXX")"
export HOME COLORTERM=truecolor
trap 'rm -rf "$HOME"' EXIT
unset XDG_CONFIG_HOME XDG_CACHE_HOME XDG_DATA_HOME XDG_STATE_HOME NO_COLOR
mkdir -p "$HOME/.config/netwatch"
cat > "$HOME/.config/netwatch/config.toml" <<TOML
theme = "$1"
graph_style = "dots"
view = "full"
refresh_rate_ms = 250
TOML
"$here/demo-tour-uplink.sh" bash -c '
  { sleep 5; exec "$here/demo-tour-traffic.sh"; } >/dev/null 2>&1 &
  "$bin"
  kill $! 2>/dev/null'
