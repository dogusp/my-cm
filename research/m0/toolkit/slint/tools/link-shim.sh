#!/usr/bin/env bash
# Skia (skia-bindings) links libfreetype and libfontconfig by their development names
# (libfreetype.so, libfontconfig.so), which only freetype-devel and fontconfig-devel provide.
# When those packages are not installed, this creates the two development symlinks inside this
# project (link-shim/, ignored by git), pointing at the run-time libraries; build.rs adds the
# folder to the linker's search path when it exists. The binary is the same as with the -devel
# packages: it records the libraries' sonames (libfreetype.so.6, libfontconfig.so.1).
# The proper fix is `sudo dnf install freetype-devel fontconfig-devel`; then delete link-shim/.
set -euo pipefail
here="$(cd "$(dirname "$0")/.." && pwd)"
mkdir -p "$here/link-shim"
cache="$(ldconfig -p)"
for pair in "libfreetype.so:libfreetype.so.6" "libfontconfig.so:libfontconfig.so.1"; do
    dev="${pair%%:*}"
    runtime="${pair##*:}"
    target="$(awk -v lib="$runtime" '$1 == lib && /x86-64/ { print $NF; exit }' <<<"$cache")"
    if [[ -z "$target" ]]; then
        echo "run-time library $runtime not found" >&2
        exit 1
    fi
    ln -sfn "$target" "$here/link-shim/$dev"
    echo "link-shim/$dev -> $target"
done
