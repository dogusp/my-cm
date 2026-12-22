#!/bin/sh
# Entry point of the Dropbear test container: converts the mounted OpenSSH host keys to
# Dropbear's format, sets the throwaway password from a file and runs dropbear in the foreground.
set -eu
M0=/run/m0
install -d -m 0700 /etc/dropbear
for t in ed25519 ecdsa rsa; do
    dropbearconvert openssh dropbear "$M0/host/ssh_host_${t}_key" "/etc/dropbear/dropbear_${t}_host_key" >/dev/null 2>&1
done
printf 'tester:%s\n' "$(cat "$M0/password")" | chpasswd
install -d -o tester -g tester -m 0700 /home/tester/.ssh
install -o tester -g tester -m 0600 "$M0/authorized_keys" /home/tester/.ssh/authorized_keys
socat TCP-LISTEN:7777,bind=127.0.0.1,fork,reuseaddr EXEC:cat >/dev/null 2>&1 &
# -F foreground, -E log to stderr, -r host keys; no -w/-s: root login stays off by the account
# itself (no password), password and public key logins stay on.
exec dropbear -F -E -p 22 \
    -r /etc/dropbear/dropbear_ed25519_host_key \
    -r /etc/dropbear/dropbear_ecdsa_host_key \
    -r /etc/dropbear/dropbear_rsa_host_key
