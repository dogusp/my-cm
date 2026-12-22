#!/usr/bin/env bash
# Runs a command inside a private D-Bus session with its own AT-SPI bus and registry, so
# accessibility checks neither depend on nor touch the desktop's accessibility bus. The
# Wayland or X11 display is still the user's.
#
#   tools/a11y-session.sh bash -c 'target/debug/my-cm & sleep 3; python3 -I tools/atspi_dump.py --pid $!'
#
# Everything the session starts, including the services D-Bus activates on the private bus
# (xdg-desktop-portal and its backends, the document portal, a secret service…), runs in one
# transient systemd user scope; when the command ends the scope is stopped, which ends every
# process left in it. Nothing outlives the run.
#
# Qt only talks AT-SPI when accessibility is on: QT_LINUX_ACCESSIBILITY_ALWAYS_ON=1 is set.
set -euo pipefail

if [[ $# -eq 0 ]]; then
    echo "usage: $0 COMMAND [ARGS...]" >&2
    exit 2
fi

if [[ "${MY_CM_A11Y_STAGE:-}" == "inner" ]]; then
    # Without DISPLAY: on X11 the launcher would otherwise publish this private bus's address
    # on the user's display (the AT_SPI_BUS root window property), where the desktop's own
    # accessibility clients would find it.
    env -u DISPLAY /usr/libexec/at-spi-bus-launcher --launch-immediately &
    # Wait for the accessibility bus to answer before starting the registry on it.
    for _ in $(seq 50); do
        if gdbus call --session --dest org.a11y.Bus --object-path /org/a11y/bus \
            --method org.a11y.Bus.GetAddress >/dev/null 2>&1; then
            break
        fi
        sleep 0.1
    done
    # Named outright: on X11, Qt and libatspi would otherwise look for the accessibility bus on
    # the display (the desktop's own) before asking the session bus. gdbus prints ('ADDRESS',).
    reply="$(gdbus call --session --dest org.a11y.Bus --object-path /org/a11y/bus \
        --method org.a11y.Bus.GetAddress)"
    AT_SPI_BUS_ADDRESS="$(sed -e "s/^('//" -e "s/',)\$//" <<<"$reply")"
    if [[ "$AT_SPI_BUS_ADDRESS" != unix:* ]]; then
        echo "$0: the accessibility bus did not start ($reply)" >&2
        exit 1
    fi
    export AT_SPI_BUS_ADDRESS
    gdbus call --session --dest org.a11y.Bus --object-path /org/a11y/bus \
        --method org.freedesktop.DBus.Properties.Set org.a11y.Status IsEnabled '<true>' >/dev/null
    /usr/libexec/at-spi2-registryd &
    sleep 0.5
    export QT_LINUX_ACCESSIBILITY_ALWAYS_ON=1
    status=0
    "$@" || status=$?
    exit "$status"
fi

unit="my-cm-a11y-$$-$RANDOM"
stop_scope() {
    systemctl --user stop "$unit.scope" >/dev/null 2>&1 || true
}
trap stop_scope EXIT
# A signal ends the run the same way: the scope, and everything in it, is stopped.
trap 'exit 130' INT
trap 'exit 143' TERM
trap 'exit 129' HUP

status=0
systemd-run --user --scope --quiet --collect --unit="$unit" \
    env MY_CM_A11Y_STAGE=inner dbus-run-session -- "$0" "$@" || status=$?
stop_scope
if systemctl --user is-active --quiet "$unit.scope" 2>/dev/null; then
    echo "$0: the session scope $unit.scope did not stop" >&2
    exit 1
fi
exit "$status"
