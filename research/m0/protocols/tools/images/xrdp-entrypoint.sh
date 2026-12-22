#!/bin/sh
# Entry point of the xrdp test container. Installs the mounted throwaway TLS key and
# certificate, sets the throwaway password from a file and runs xrdp-sesman and xrdp.
set -eu
M0=/run/m0
install -m 0640 -g xrdp "$M0/tls/key.pem" /etc/xrdp/key.pem 2>/dev/null || install -m 0600 "$M0/tls/key.pem" /etc/xrdp/key.pem
install -m 0644 "$M0/tls/cert.pem" /etc/xrdp/cert.pem
printf 'tester:%s\n' "$(cat "$M0/password")" | chpasswd

# The session the test user gets.
install -m 0755 /etc/xrdp/m0-startwm.sh /home/tester/.xsession
chown tester:tester /home/tester/.xsession
sed -i 's|^DefaultWindowManager=.*|DefaultWindowManager=/etc/xrdp/m0-startwm.sh|; s|^UserWindowManager=.*|UserWindowManager=.xsession|' /etc/xrdp/sesman.ini
# Xorg started by sesman as the user, inside a container without a console.
printf 'allowed_users=anybody\nneeds_root_rights=no\n' > /etc/X11/Xwrapper.config

# TLS with our mounted certificate; RDP standard security stays available for negotiation.
sed -i 's|^certificate=.*|certificate=/etc/xrdp/cert.pem|; s|^key_file=.*|key_file=/etc/xrdp/key.pem|' /etc/xrdp/xrdp.ini
if [ -n "${M0_XRDP_SECURITY:-}" ]; then
    sed -i "s|^security_layer=.*|security_layer=${M0_XRDP_SECURITY}|" /etc/xrdp/xrdp.ini
fi

mkdir -p /var/run/xrdp /tmp/.X11-unix
chmod 1777 /tmp/.X11-unix
/usr/sbin/xrdp-sesman --nodaemon &
exec /usr/sbin/xrdp --nodaemon
