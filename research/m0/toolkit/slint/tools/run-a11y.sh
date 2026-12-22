#!/usr/bin/env bash
# Test 3, automated part: runs tools/a11y_check.py inside the shared private accessibility
# session (../tools/a11y-session.sh) and writes the dumps to results/raw/a11y-<stamp>/.
#
# The private session bus D-Bus-activates desktop services when the app asks for them (Slint's
# winit backend reads the colour scheme from the XDG settings portal, which starts
# xdg-desktop-portal-kde, which starts ksecretd). Those services outlive the session, keep its
# stdout open and are left running. This script stops exactly the processes of its own private
# session afterwards: those whose environment carries the bus address the session had.
set -euo pipefail
here="$(cd "$(dirname "$0")/.." && pwd)"
out="$here/results/raw/a11y-$(date +%Y%m%d-%H%M%S)"
mkdir -p "$out"
addr_file="$out/session-bus-address.txt"

# Output to files, not a pipe: leftover services would hold a pipe open.
"$here/../tools/a11y-session.sh" bash -c '
    printf "%s" "$DBUS_SESSION_BUS_ADDRESS" >"$1"
    python3 -I "$2/tools/a11y_check.py" --app "$2/target/release/my-cm-spike-slint" --out "$3"
' _ "$addr_file" "$here" "$out" >"$out/run.log" 2>&1 || echo "a11y_check exited with $?" >>"$out/run.log"

addr="$(cat "$addr_file" 2>/dev/null || true)"
if [[ -n "$addr" ]]; then
    for p in /proc/[0-9]*; do
        if { tr '\0' '\n' <"$p/environ"; } 2>/dev/null | grep -qxF "DBUS_SESSION_BUS_ADDRESS=$addr"; then
            pid="${p#/proc/}"
            echo "stopping leftover $(tr '\0' ' ' <"$p/cmdline" | cut -c1-80) ($pid)" >>"$out/run.log"
            kill "$pid" 2>/dev/null || true
        fi
    done
fi
cat "$out/run.log"
echo "dumps and summary.json in $out"
