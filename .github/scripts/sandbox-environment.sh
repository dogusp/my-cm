#!/usr/bin/env bash
# Says what the kernel of a CI job offers the worker sandbox (crates/sandbox) and fails when that
# is not what the job claims to test, so a sandbox test can never pass in an environment other
# than the one the job is named after.
#
# Usage: sandbox-environment.sh user-namespaces|no-user-namespaces
#
#   user-namespaces     an unprivileged user can create user, mount, PID, IPC, network and UTS
#                       namespaces and mount inside them (Fedora, Arch, Debian 11 and later):
#                       the sandbox's full path, namespaces plus Landlock plus seccomp.
#   no-user-namespaces  it cannot (Ubuntu 23.10 and later with its AppArmor restriction, many
#                       containers): the sandbox's Landlock plus seccomp path.
#
# Both need Landlock ABI 4 or newer (my_cm_sandbox::MIN_LANDLOCK_ABI). Runs as the unprivileged
# user the tests run as; as root every namespace check would pass and prove nothing.
set -euo pipefail

readonly MIN_LANDLOCK_ABI=4

expect="${1:-}"
case "$expect" in
    user-namespaces | no-user-namespaces) ;;
    *)
        echo "usage: $0 user-namespaces|no-user-namespaces" >&2
        exit 2
        ;;
esac

if [[ "$(id -u)" -eq 0 ]]; then
    echo "error: run this as the unprivileged user the tests run as, not as root" >&2
    exit 2
fi

sysctl_value() {
    if [[ -r "$1" ]]; then cat "$1"; else echo "absent"; fi
}

# landlock_create_ruleset(NULL, 0, LANDLOCK_CREATE_RULESET_VERSION) returns the ABI version.
# The syscall number is 444 on every architecture (the unified table, Linux 5.13 and later).
landlock_abi="$(python3 -I -c '
import ctypes, os
libc = ctypes.CDLL(None, use_errno=True)
abi = libc.syscall(ctypes.c_long(444), None, ctypes.c_size_t(0), ctypes.c_uint32(1))
print(abi if abi >= 0 else "none (" + os.strerror(ctypes.get_errno()) + ")")
')"

# What the worker does at its start, with util-linux instead of clone3: new namespaces, its root
# mapped to this user, then a mount and a host name inside them.
errors="$(mktemp)"
trap 'rm -f "$errors"' EXIT
if unshare --user --map-root-user --mount --pid --ipc --net --uts --fork \
    sh -c 'mount -t tmpfs -o size=4k none /tmp && python3 -I -c "import socket; socket.sethostname(\"my-cm\")"' 2>"$errors"; then
    namespaces="usable"
else
    namespaces="not usable: $(tr '\n' ' ' <"$errors")"
fi

echo "Kernel:                                  $(uname -sr) ($(uname -m))"
echo "User:                                    $(id -un) (uid $(id -u))"
echo "Landlock ABI:                            $landlock_abi"
echo "user.max_user_namespaces:                $(sysctl_value /proc/sys/user/max_user_namespaces)"
echo "kernel.unprivileged_userns_clone:        $(sysctl_value /proc/sys/kernel/unprivileged_userns_clone)"
echo "kernel.apparmor_restrict_unprivileged_userns: $(sysctl_value /proc/sys/kernel/apparmor_restrict_unprivileged_userns)"
echo "Seccomp mode of this shell:              $(awk '/^Seccomp:/ { print $2 }' /proc/self/status)"
echo "Unprivileged namespaces with a mount:    $namespaces"

failed=0
if ! [[ "$landlock_abi" =~ ^[0-9]+$ ]] || ((landlock_abi < MIN_LANDLOCK_ABI)); then
    echo "::error::Landlock ABI $MIN_LANDLOCK_ABI or newer is required, this kernel offers: $landlock_abi"
    failed=1
fi
if [[ "$expect" == "user-namespaces" && "$namespaces" != "usable" ]]; then
    echo "::error::This job tests the sandbox with user namespaces, but they are $namespaces"
    failed=1
elif [[ "$expect" == "no-user-namespaces" && "$namespaces" == "usable" ]]; then
    echo "::error::This job tests the sandbox without user namespaces, but they are usable;" \
        "the runner changed, so the job's description and this check must change with it"
    failed=1
fi
exit "$failed"
