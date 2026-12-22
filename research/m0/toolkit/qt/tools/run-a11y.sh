#!/usr/bin/env bash
# SPEC test 3, automatic part: start the spike in a private AT-SPI session, let
# tools/a11y_check.py walk and drive it, keep both outputs under results/raw/.
#
#   tools/run-a11y.sh [N]      N = run number in the file names (default 1)
set -euo pipefail

here="$(cd "$(dirname "$0")/.." && pwd)"
raw="$here/results/raw"
mkdir -p "$raw"
n="${1:-1}"
bin="$here/target/release/my-cm-spike-qt"
[[ -x "$bin" ]] || { echo "build first: cargo build --release" >&2; exit 2; }

status=0
"$here/../tools/a11y-session.sh" bash -c '
    "$1" --test a11y --duration 30 >"$2/a11y-app-$4.jsonl" 2>"$2/a11y-app-$4.err" &
    app=$!
    python3 -I "$3/tools/a11y_check.py" --pid "$app" >"$2/a11y-check-$4.json" 2>"$2/a11y-check-$4.err"
    rc=$?
    kill "$app" 2>/dev/null || true
    wait "$app" 2>/dev/null || true
    exit "$rc"
' _ "$bin" "$raw" "$here" "$n" >"$raw/a11y-session-$n.log" 2>&1 || status=$?

# Services the private bus activated (xdg-desktop-portal and its backends, ksecretd, …) outlive
# it, re-parented to the user's systemd, and keep this script's output open. Stop the ones that
# carry the session's marker, and only those.
for pid in $(pgrep -u "$(id -u)" || true); do
    [[ "$pid" == "$$" ]] && continue
    if { tr '\0' '\n' <"/proc/$pid/environ"; } 2>/dev/null | grep -qx 'MY_CM_A11Y_INNER=1'; then
        kill "$pid" 2>/dev/null || true
    fi
done

python3 -I - "$raw/a11y-check-$n.json" <<'EOF'
import json, sys
d = json.load(open(sys.argv[1]))
for r in d.get("results", []):
    print("PASS" if r["pass"] else "FAIL", r["check"], "|", json.dumps(r["evidence"], ensure_ascii=False)[:200])
EOF
exit "$status"
