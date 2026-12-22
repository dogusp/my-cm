#!/bin/sh
# Entry point of the OpenSSH test containers. Reads the throwaway material that servers.sh
# generated and mounted at /run/m0 (read-only), installs it and starts sshd in the foreground.
set -eu
M0=/run/m0
install -d -m 0755 /etc/ssh/m0
for t in ed25519 ecdsa rsa; do
    install -m 0600 "$M0/host/ssh_host_${t}_key" "/etc/ssh/m0/ssh_host_${t}_key"
    install -m 0644 "$M0/host/ssh_host_${t}_key.pub" "/etc/ssh/m0/ssh_host_${t}_key.pub"
done
MLDSA=""
if [ -f "$M0/host/ssh_host_mldsa44_key" ] && ssh -Q key | grep -qx ssh-mldsa44-ed25519; then
    install -m 0600 "$M0/host/ssh_host_mldsa44_key" /etc/ssh/m0/ssh_host_mldsa44_key
    MLDSA="HostKey /etc/ssh/m0/ssh_host_mldsa44_key"
fi
install -m 0644 "$M0/host/ssh_host_ed25519_key-cert.pub" /etc/ssh/m0/ssh_host_ed25519_key-cert.pub
install -m 0644 "$M0/ca/user_ca.pub" /etc/ssh/m0/user_ca.pub

# The throwaway password goes through a file, never the environment or a command line.
printf 'tester:%s\n' "$(cat "$M0/password")" | chpasswd
install -d -o tester -g tester -m 0700 /home/tester/.ssh
install -o tester -g tester -m 0600 "$M0/authorized_keys" /home/tester/.ssh/authorized_keys

# The banner exercises SSH_MSG_USERAUTH_BANNER (RFC 4252 section 5.4).
printf 'm0 test server: throwaway container\n' > /etc/ssh/m0/banner

# OpenSSH 8.7 renamed ChallengeResponseAuthentication to KbdInteractiveAuthentication; older
# releases need the old name for keyboard-interactive through PAM.
VER=$(ssh -V 2>&1 | sed -n 's/^OpenSSH_\([0-9]*\)\.\([0-9]*\).*/\1\2/p')
if [ "${VER:-0}" -ge 87 ]; then KBD="KbdInteractiveAuthentication yes"; else KBD="ChallengeResponseAuthentication yes"; fi

# No algorithm lines: the compiled-in OpenSSH defaults are what is measured.
cat > /etc/ssh/sshd_config <<CONF
Port 22
HostKey /etc/ssh/m0/ssh_host_ed25519_key
HostKey /etc/ssh/m0/ssh_host_ecdsa_key
HostKey /etc/ssh/m0/ssh_host_rsa_key
$MLDSA
HostCertificate /etc/ssh/m0/ssh_host_ed25519_key-cert.pub
TrustedUserCAKeys /etc/ssh/m0/user_ca.pub
PasswordAuthentication yes
$KBD
PubkeyAuthentication yes
UsePAM yes
PermitRootLogin no
AllowTcpForwarding yes
AllowStreamLocalForwarding yes
AllowAgentForwarding yes
GatewayPorts no
X11Forwarding yes
X11UseLocalhost yes
Banner /etc/ssh/m0/banner
Subsystem sftp internal-sftp
LogLevel VERBOSE
CONF
if [ -n "${M0_REKEY_LIMIT:-}" ]; then echo "RekeyLimit ${M0_REKEY_LIMIT}" >> /etc/ssh/sshd_config; fi
# The legacy profile turns on what current OpenSSH still implements but no longer offers by
# default, so the client's implementations of those algorithms can be exercised too.
# (mlkem1024nistp384-sha384 is left out: Alpine's build does not have it.)
if [ "${M0_PROFILE:-}" = legacy ]; then
    cat >> /etc/ssh/sshd_config <<LEGACY
KexAlgorithms +mlkem768nistp256-sha256,diffie-hellman-group-exchange-sha256,diffie-hellman-group-exchange-sha1,diffie-hellman-group18-sha512,diffie-hellman-group16-sha512,diffie-hellman-group14-sha256,diffie-hellman-group14-sha1,diffie-hellman-group1-sha1
Ciphers +aes128-cbc,aes192-cbc,aes256-cbc,3des-cbc
HostKeyAlgorithms +ssh-rsa
PubkeyAcceptedAlgorithms +ssh-rsa
LEGACY
fi

# Echo services for the direct-tcpip and direct-streamlocal checks.
socat TCP-LISTEN:7777,bind=127.0.0.1,fork,reuseaddr EXEC:cat >/dev/null 2>&1 &
su -s /bin/sh tester -c 'socat UNIX-LISTEN:/tmp/m0-echo.sock,fork,unlink-early EXEC:cat' >/dev/null 2>&1 &

mkdir -p /run/sshd /var/empty
# Alpine ships the PAM build as sshd.pam from 3.13 on, as sshd before.
SSHD=/usr/sbin/sshd.pam
[ -x "$SSHD" ] || SSHD=/usr/sbin/sshd
exec "$SSHD" -D -e
