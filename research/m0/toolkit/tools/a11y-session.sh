#!/usr/bin/env bash
# Run a command inside a private D-Bus session with its own AT-SPI bus and registry, so the
# accessibility tests (SPEC.md, test 3) do not depend on the desktop's accessibility bus being
# enabled or healthy, and leave it untouched. The Wayland or X11 display is still the user's.
#
#   tools/a11y-session.sh bash -c 'APP & sleep 3; python3 -I tools/atspi_dump.py --pid $!'
#
# Toolkits only talk AT-SPI when they believe accessibility is on: Qt needs
# QT_LINUX_ACCESSIBILITY_ALWAYS_ON=1 (set below); Slint/AccessKit follow the bus's IsEnabled.
set -euo pipefail

if [[ $# -eq 0 ]]; then
    echo "usage: $0 COMMAND [ARGS...]" >&2
    exit 2
fi

if [[ -z "${MY_CM_A11Y_INNER:-}" ]]; then
    exec env MY_CM_A11Y_INNER=1 dbus-run-session -- "$0" "$@"
fi

/usr/libexec/at-spi-bus-launcher --launch-immediately &
launcher=$!
cleanup() {
    kill "$registry" "$launcher" 2>/dev/null || true
    wait 2>/dev/null || true
}
trap cleanup EXIT

# Wait for the accessibility bus to answer before starting the registry on it.
for _ in $(seq 50); do
    if gdbus call --session --dest org.a11y.Bus --object-path /org/a11y/bus \
        --method org.a11y.Bus.GetAddress >/dev/null 2>&1; then
        break
    fi
    sleep 0.1
done
gdbus call --session --dest org.a11y.Bus --object-path /org/a11y/bus \
    --method org.freedesktop.DBus.Properties.Set org.a11y.Status IsEnabled '<true>' >/dev/null

/usr/libexec/at-spi2-registryd &
registry=$!
sleep 0.5

export QT_LINUX_ACCESSIBILITY_ALWAYS_ON=1
"$@"
