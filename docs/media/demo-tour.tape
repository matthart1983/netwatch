# netwatch, the tour: one real fault, from the Dashboard to the issue Diagnose
# opens for it. The README's dark demo.
#
# Record with: vhs docs/media/demo-tour.tape
# Needs Linux, vhs, pasta (from passt), tc, nft, curl, wget and python3, and the
# release being shown as `netwatch` on PATH. No root. It runs a real upload test
# to speed.cloudflare.com and downloads about 300 MB.
#
# Left out on purpose:
#   - Topology. Its path is the recording machine's real one, with the address
#     of its internet provider's gateway.
#   - Connections. In this user namespace it says eBPF is unavailable.
#
# `Set Theme` is the `ice` palette, as in demo-dense.tape. Width clears 130
# columns and Height 44 rows, or Dense draws its compact layout.
#
# Then re-encode it, as demo-dense.tape explains: vhs writes 25 fps whatever the
# tape says. Look at every screen for addresses before publishing a take.

Output docs/media/demo-tour.gif

Set Shell "bash"
Set FontSize 14
Set Width 1250
Set Height 930
Set Padding 10
Set Theme {"name": "cyberdeck ice", "black": "#020406", "red": "#ff5c72", "green": "#7fd6b5", "yellow": "#e0d48a", "blue": "#2f5f8f", "magenta": "#5ec8ff", "cyan": "#c9dcea", "white": "#f2f7fb", "brightBlack": "#6b8199", "brightRed": "#ff93a2", "brightGreen": "#aae5ce", "brightYellow": "#ebe3b1", "brightBlue": "#5f95cc", "brightMagenta": "#95dbff", "brightCyan": "#dbe8f1", "brightWhite": "#ffffff", "background": "#05080d", "foreground": "#c9dcea", "selection": "#22405e", "cursor": "#5ec8ff"}
Set Framerate 10
Hide
Type "clear; ./scripts/demo-tour.sh terminal"
Enter
# Five minutes off camera, so the graphs have a history.
Sleep 305s
Show
Sleep 5s

# Processes, then the next one down.
Type "8"
Sleep 2500ms
Down
Sleep 2500ms

# Packets. Enter opens one; it leaves the ring about four seconds later.
Type "4"
Sleep 2s
Enter
Sleep 3s

# Egress, with one program unfolded.
Type "0"
Sleep 2s
Type " "
Sleep 3s

# Stats.
Type "5"
Sleep 5s

# Diagnose: start the load test from its row in the coverage list, cut the wait,
# and come back to the issue it opened. Run one only: a second can come in
# under the limit and contradict the first.
Hide
Type "9"
Sleep 1s
Type "c"
Sleep 1s
Down@60ms 13
Type "t"
Sleep 1s
Show
Sleep 3s
Hide
Sleep 12s
Type "c"
Sleep 1s
Show
Sleep 8s

# Timeline, with the issue marked.
Type "7"
Sleep 5s

# Dense, past Lite, which is drawn for 80x24.
Hide
Type "V"
Sleep 500ms
Type "V"
Sleep 2s
Type "z"
Sleep 1s
Show
Sleep 3s
Down
Sleep 4s
Hide
Type "q"
Sleep 1s
