#!/usr/bin/env bash
# Start, stop and inspect the throwaway test servers of the M0 protocol measurements.
#
#   tools/servers.sh build    build the container images (rootless podman)
#   tools/servers.sh start    generate fresh throwaway keys, certificates and passwords, start all servers
#   tools/servers.sh stop     stop and remove the containers, the network and the throwaway material
#   tools/servers.sh status   list the running test containers
#   tools/servers.sh state    print the folder holding the throwaway material (for the probes)
#
# Everything secret is generated at start into $XDG_RUNTIME_DIR (a tmpfs only this user can
# read), mounted read-only into the containers and deleted at stop. Nothing secret goes into
# an image, an environment variable or a command line. Ports are published on 127.0.0.1 only.
set -euo pipefail

HERE=$(cd "$(dirname "$0")" && pwd)
IMAGES="$HERE/images"
STATE="${XDG_RUNTIME_DIR:?XDG_RUNTIME_DIR must be set}/my-cm-m0-protocols"
NET=mycm-m0
PODMAN=${PODMAN:-podman}

# name|image|host port|container port|extra podman args
SERVERS=(
    "m0-ssh-current|localhost/mycm-m0-openssh:alpine-latest|22201|22|"
    "m0-ssh-88|localhost/mycm-m0-openssh:alpine-3.15|22202|22|"
    "m0-ssh-83|localhost/mycm-m0-openssh:alpine-3.12|22203|22|"
    "m0-ssh-79|localhost/mycm-m0-openssh:alpine-3.9|22204|22|"
    "m0-dropbear|localhost/mycm-m0-dropbear:latest|22205|22|"
    "m0-ssh-rekey|localhost/mycm-m0-openssh:alpine-latest|22206|22|--env=M0_REKEY_LIMIT=1M"
    "m0-ssh-legacy|localhost/mycm-m0-openssh:alpine-latest|22207|22|--env=M0_PROFILE=legacy"
    "m0-xrdp|localhost/mycm-m0-xrdp:fedora|33891|3389|"
    "m0-freerdp-nla|localhost/mycm-m0-freerdp-shadow:fedora|33892|3389|--init"
)

log() { printf '[servers] %s\n' "$*" >&2; }

build() {
    local tag base
    for pair in "alpine-latest docker.io/library/alpine:latest" "alpine-3.15 docker.io/library/alpine:3.15" \
                "alpine-3.12 docker.io/library/alpine:3.12" "alpine-3.9 docker.io/library/alpine:3.9"; do
        tag=${pair%% *}; base=${pair#* }
        log "building mycm-m0-openssh:$tag from $base"
        "$PODMAN" build -q --build-arg "BASE=$base" -t "localhost/mycm-m0-openssh:$tag" \
            -f "$IMAGES/openssh-alpine.Containerfile" "$IMAGES"
    done
    log "building mycm-m0-dropbear"
    "$PODMAN" build -q -t localhost/mycm-m0-dropbear:latest -f "$IMAGES/dropbear.Containerfile" "$IMAGES"
    log "building mycm-m0-xrdp"
    "$PODMAN" build -q -t localhost/mycm-m0-xrdp:fedora -f "$IMAGES/xrdp-fedora.Containerfile" "$IMAGES"
    log "building mycm-m0-freerdp-shadow"
    "$PODMAN" build -q -t localhost/mycm-m0-freerdp-shadow:fedora -f "$IMAGES/freerdp-shadow.Containerfile" "$IMAGES"
}

random_secret() {
    # 24 random bytes, URL-safe base64: no characters that need quoting anywhere.
    head -c 24 /dev/urandom | base64 | tr '+/' '-_' | tr -d '='
}

generate() {
    rm -rf "$STATE"
    install -d -m 0700 "$STATE" "$STATE/host" "$STATE/ca" "$STATE/user" "$STATE/tls"
    random_secret > "$STATE/password"
    random_secret > "$STATE/user/passphrase"
    chmod 0600 "$STATE/password" "$STATE/user/passphrase"

    # Host keys and a host certificate signed by a throwaway host CA (PROTOCOL.certkeys).
    ssh-keygen -q -t ed25519 -N '' -C m0-host -f "$STATE/host/ssh_host_ed25519_key"
    ssh-keygen -q -t ecdsa -b 256 -N '' -C m0-host -f "$STATE/host/ssh_host_ecdsa_key"
    ssh-keygen -q -t rsa -b 3072 -N '' -C m0-host -f "$STATE/host/ssh_host_rsa_key"
    # The ML-DSA-44 + Ed25519 composite key of current OpenSSH, when this machine's ssh-keygen
    # knows it; only servers that know it load it.
    if ssh -Q key | grep -qx ssh-mldsa44-ed25519; then
        ssh-keygen -q -t mldsa44-ed25519 -N '' -C m0-host -f "$STATE/host/ssh_host_mldsa44_key"
    fi
    ssh-keygen -q -t ed25519 -N '' -C m0-host-ca -f "$STATE/ca/host_ca"
    ssh-keygen -q -s "$STATE/ca/host_ca" -h -I m0-host -n "localhost,127.0.0.1,m0-ssh-current" \
        -V -5m:+1d "$STATE/host/ssh_host_ed25519_key.pub"

    # User keys: plain ed25519; ecdsa and rsa encrypted with bcrypt-pbkdf (the OpenSSH default
    # format); a separate ed25519 key that is NOT in authorized_keys, usable only through its
    # certificate signed by the user CA.
    local pp; pp=$(cat "$STATE/user/passphrase")
    ssh-keygen -q -t ed25519 -N '' -C m0-user -f "$STATE/user/id_ed25519"
    ssh-keygen -q -t ecdsa -b 256 -N "$pp" -C m0-user -f "$STATE/user/id_ecdsa_enc"
    ssh-keygen -q -t rsa -b 3072 -N "$pp" -C m0-user -f "$STATE/user/id_rsa_enc"
    ssh-keygen -q -t ed25519 -N '' -C m0-user-cert -f "$STATE/user/id_ed25519_certonly"
    ssh-keygen -q -t ed25519 -N '' -C m0-user-ca -f "$STATE/ca/user_ca"
    ssh-keygen -q -s "$STATE/ca/user_ca" -I m0-user -n tester -V -5m:+1d \
        "$STATE/user/id_ed25519_certonly.pub"
    # A user certificate for a principal the server does not accept, for the negative check.
    ssh-keygen -q -t ed25519 -N '' -C m0-user-wrong -f "$STATE/user/id_ed25519_wrongprincipal"
    ssh-keygen -q -s "$STATE/ca/user_ca" -I m0-user-wrong -n someoneelse -V -5m:+1d \
        "$STATE/user/id_ed25519_wrongprincipal.pub"
    cat "$STATE/user/id_ed25519.pub" "$STATE/user/id_ecdsa_enc.pub" "$STATE/user/id_rsa_enc.pub" \
        > "$STATE/authorized_keys"
    if ssh -Q key | grep -qx ssh-mldsa44-ed25519; then
        ssh-keygen -q -t mldsa44-ed25519 -N '' -C m0-user -f "$STATE/user/id_mldsa44"
        cat "$STATE/user/id_mldsa44.pub" >> "$STATE/authorized_keys"
    fi

    # Self-signed TLS certificate for xrdp, so the probe can check the pinned fingerprint.
    openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj "/CN=m0-xrdp" \
        -addext "subjectAltName=DNS:m0-xrdp,DNS:localhost,IP:127.0.0.1" \
        -keyout "$STATE/tls/key.pem" -out "$STATE/tls/cert.pem" 2>/dev/null
    openssl x509 -in "$STATE/tls/cert.pem" -outform DER -out "$STATE/tls/cert.der"

    # The container user (root inside the user namespace) must read the files.
    chmod -R go-rwx "$STATE"
}

start() {
    stop_containers
    generate
    "$PODMAN" network exists "$NET" || "$PODMAN" network create "$NET" >/dev/null
    local entry name image hport cport extra
    for entry in "${SERVERS[@]}"; do
        IFS='|' read -r name image hport cport extra <<<"$entry"
        log "starting $name ($image) on 127.0.0.1:$hport"
        # shellcheck disable=SC2086 # $extra is a deliberate word list
        "$PODMAN" run -d --name "$name" --hostname "$name" --network "$NET" \
            --label mycm-m0=1 \
            -p "127.0.0.1:$hport:$cport" \
            -v "$STATE:/run/m0:ro,z" \
            $extra "$image" >/dev/null
    done
    write_state
    wait_ready
}

write_state() {
    # A plain description of the servers for the probes; no secrets, only paths to them.
    {
        printf '{\n  "state_dir": "%s",\n  "servers": {\n' "$STATE"
        local entry name image hport cport extra first=1
        for entry in "${SERVERS[@]}"; do
            IFS='|' read -r name image hport cport extra <<<"$entry"
            [ $first -eq 1 ] || printf ',\n'
            first=0
            printf '    "%s": {"host": "127.0.0.1", "port": %s, "image": "%s"}' "$name" "$hport" "$image"
        done
        printf '\n  }\n}\n'
    } > "$STATE/servers.json"
}

wait_ready() {
    local entry name image hport cport extra i
    for entry in "${SERVERS[@]}"; do
        IFS='|' read -r name image hport cport extra <<<"$entry"
        for i in $(seq 1 60); do
            if (exec 3<>"/dev/tcp/127.0.0.1/$hport") 2>/dev/null; then break; fi
            sleep 0.5
        done
        if [ "$i" -eq 60 ]; then
            log "$name did not open port $hport; its log:"
            "$PODMAN" logs "$name" 2>&1 | tail -20 >&2
            return 1
        fi
    done
    log "all servers listen"
}

stop_containers() {
    local ids
    ids=$("$PODMAN" ps -aq --filter label=mycm-m0=1)
    if [ -n "$ids" ]; then
        # shellcheck disable=SC2086
        "$PODMAN" rm -f -t 2 $ids >/dev/null
    fi
}

stop() {
    stop_containers
    "$PODMAN" network exists "$NET" && "$PODMAN" network rm "$NET" >/dev/null || true
    rm -rf "$STATE"
    log "stopped and cleaned up"
}

case "${1:-}" in
    build) build ;;
    start) start ;;
    stop) stop ;;
    status) "$PODMAN" ps -a --filter label=mycm-m0=1 --format '{{.Names}}\t{{.Status}}\t{{.Ports}}' ;;
    state) echo "$STATE" ;;
    *) echo "usage: $0 build|start|stop|status|state" >&2; exit 2 ;;
esac
