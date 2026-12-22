#!/usr/bin/env bash
# Fetch the bundled fonts (Ubuntu Sans and Ubuntu Sans Mono, Ubuntu Font Licence 1.0) from
# Canonical's official GitHub releases into ../fonts/, checking each archive's SHA-256.
# The fonts are not committed; run this once before building either spike.
set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
dest="$here/../fonts"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

fetch() {
    local url="$1" sum="$2" out="$work/$(basename "$1")"
    curl --fail --location --silent --show-error --proto '=https' --tlsv1.2 -o "$out" "$url"
    echo "$sum  $out" | sha256sum --check --quiet
}

fetch https://github.com/canonical/Ubuntu-Sans-fonts/releases/download/v1.006/UbuntuSans-fonts-1.006.zip \
    20aa7af47beaa6d64327782f7bf60df375edeedbdee2fe407e0bf9721890fb83
fetch https://github.com/canonical/Ubuntu-Sans-Mono-fonts/releases/download/v1.100/Ubuntu-Sans-Mono-fonts-v1.100.zip \
    0e459ed18b552190971561b3e474d0c4583db40483debf9e951321c2a1c2dec8

mkdir -p "$dest"
unzip -q -j -o "$work/UbuntuSans-fonts-1.006.zip" \
    'UbuntuSans-fonts-1.006/variable/UbuntuSans?wdth,wght?.ttf' \
    'UbuntuSans-fonts-1.006/variable/UbuntuSans-Italic?wdth,wght?.ttf' \
    'UbuntuSans-fonts-1.006/LICENCE.txt' -d "$dest"
unzip -q -j -o "$work/Ubuntu-Sans-Mono-fonts-v1.100.zip" \
    'Ubuntu-Sans-Mono-fonts-v1.100/fonts/variable/UbuntuSansMono?wght?.ttf' \
    'Ubuntu-Sans-Mono-fonts-v1.100/fonts/variable/UbuntuSansMono-Italic?wght?.ttf' -d "$dest"
ls -1 "$dest"
