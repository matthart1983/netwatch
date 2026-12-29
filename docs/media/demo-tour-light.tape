# demo-tour.tape in netwatch's `paper` theme, for a light README. Only the theme
# differs; everything there applies here.
#
# brightBlack is white, like black: the active tab is bold text_inverse, and
# xterm.js draws bold ANSI black as brightBlack. Paper uses it for nothing else.

Output docs/media/demo-tour-light.gif

Set Shell "bash"
Set FontSize 14
Set Width 1250
Set Height 930
Set Padding 10
Set Theme {"name": "netwatch paper", "black": "#ffffff", "red": "#cf222e", "green": "#1f883d", "yellow": "#9a6700", "blue": "#0969da", "magenta": "#8250df", "cyan": "#1b7c83", "white": "#59636e", "brightBlack": "#ffffff", "brightRed": "#a40e26", "brightGreen": "#0f5323", "brightYellow": "#7d4e00", "brightBlue": "#0a3069", "brightMagenta": "#6639ba", "brightCyan": "#0e5a60", "brightWhite": "#1f2328", "background": "#f5f5f2", "foreground": "#1f2328", "selection": "#b6e3ff", "cursor": "#1f2328"}
Set Framerate 10
Hide
Type "clear; ./scripts/demo-tour.sh paper"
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
