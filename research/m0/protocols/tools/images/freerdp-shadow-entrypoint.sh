#!/usr/bin/env bash
# FreeRDP shadow server sharing a virtual X display, NLA (CredSSP + NTLM) only.
# Throwaway material comes read-only from /run/m0 (tools/servers.sh).
set -euo pipefail

useradd -m tester 2>/dev/null || true
install -d -m 0700 /etc/m0
/usr/local/bin/m0-ntlm-sam tester /run/m0/password > /etc/m0/SAM
chmod 0600 /etc/m0/SAM

# The shadow server takes its TLS certificate from <config dir>/shadow/shadow.{crt,key};
# installing ours there means the probe can pin a known certificate.
CONF="$HOME/.config/freerdp/shadow"
install -d -m 0700 "$CONF"
install -m 0644 /run/m0/tls/cert.pem "$CONF/shadow.crt"
install -m 0600 /run/m0/tls/key.pem "$CONF/shadow.key"

Xvfb :1 -screen 0 1024x768x24 -nolisten tcp &
for _ in $(seq 50); do [ -e /tmp/.X11-unix/X1 ] && break; sleep 0.1; done
DISPLAY=:1 xsetroot -solid '#2e6f9e'

exec env DISPLAY=:1 freerdp-shadow-cli /port:3389 /sec:nla /sam-file:/etc/m0/SAM /subsystem:X11 \
    -may-interact /log-level:INFO
