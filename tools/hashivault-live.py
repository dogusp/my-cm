#!/usr/bin/python3 -I
"""Test servers for the live tests of crates/hashivault: HashiCorp Vault and OpenBao in dev
mode, one Vault with TLS, Dex as the OIDC provider and glauth as the LDAP directory, all in
one rootless podman pod whose ports are published on 127.0.0.1 only.

    python3 -I tools/hashivault-live.py start   # start, configure, write the state file
    MY_CM_LIVE=1 cargo test -p my-cm-hashivault --test live -- --ignored --test-threads=1
    python3 -I tools/hashivault-live.py stop    # remove the containers and the state

Every password, client secret and test secret is generated for this run; the root tokens are
the ones the dev servers generate. None of them goes on a command line or into an environment:
they reach the servers through files in a private folder (mode 0700) and HTTP request bodies,
and reach the tests through `state.json` (mode 0600) in that folder, under
`$XDG_RUNTIME_DIR/my-cm-hashivault-live` (the script refuses to run without
`XDG_RUNTIME_DIR`, a per-user tmpfs). The containers' output, where the dev servers print their
root tokens, goes to log files in that folder (`--log-driver k8s-file`), never to the system
journal. The images are pinned by digest. Nothing about any real server is used. `start`
removes leftovers of an earlier run first; `stop` removes only what `start` created.
"""

import hashlib
import json
import os
import re
import secrets
import shutil
import socket
import ssl
import subprocess
import sys
import time
import urllib.error
import urllib.request

# The multi-architecture index digests of these tags (read with `skopeo inspect --raw`,
# 2026-12-22): the tag says which release, the digest makes sure it is that release's image.
VAULT_IMAGE = (
    "docker.io/hashicorp/vault:2.2.3"
    "@sha256:df86384e9c87a4b5fdabfd7440a2f00ca5689cbc78742278d53900dec781bf0f"
)
OPENBAO_IMAGE = (
    "quay.io/openbao/openbao:2.7.4"
    "@sha256:6e7c059d654591ae0bc342e9d86d7f8e8c63ecc3353d1b7ea9087da302969908"
)
DEX_IMAGE = (
    "ghcr.io/dexidp/dex:v2.46.0"
    "@sha256:933fcd3f523338c847b88ef84a7145fb2fcb7b9917f08418612afeaaa2001777"
)
GLAUTH_IMAGE = (
    "docker.io/glauth/glauth:v2.5.5"
    "@sha256:075172abb6bbb675994c426c9f0eddd010cabb3a93dd44c45956e1bb206c5590"
)

PREFIX = "my-cm-hv-"
POD = "my-cm-hv"
CONTAINERS = ["vault", "openbao", "vault-tls", "dex", "ldap"]


def run_dir():
    base = os.environ.get("XDG_RUNTIME_DIR")
    if not base or not os.path.isdir(base):
        raise SystemExit(
            "XDG_RUNTIME_DIR is not set: the root tokens and test secrets need a private "
            "per-user folder"
        )
    return os.path.join(base, "my-cm-hashivault-live")


def podman(*args, check=True, capture=True):
    return subprocess.run(
        ["podman", *args],
        check=check,
        stdout=subprocess.PIPE if capture else None,
        stderr=subprocess.STDOUT if capture else None,
        text=True,
    )


def stop():
    podman("pod", "rm", "--force", "--ignore", "--time", "2", POD, check=False)
    # Containers of a run from before the pod, if any are left.
    for name in CONTAINERS:
        podman("rm", "--force", "--ignore", "--time", "2", PREFIX + name, check=False)
    shutil.rmtree(run_dir(), ignore_errors=True)


def free_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]


def write_private(path, text, mode=0o600):
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode)
    with os.fdopen(descriptor, "w") as file:
        file.write(text)
    os.chmod(path, mode)


def wait_for(what, check, seconds=60):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        try:
            if check():
                return
        except (OSError, urllib.error.URLError, ValueError):
            pass
        time.sleep(0.25)
    raise SystemExit(f"{what} did not come up within {seconds} s")


def root_token(container):
    """The root token a dev server printed in its log."""
    def found():
        logs = podman("logs", container, check=False).stdout
        match = re.search(r"Root Token: (\S+)", logs)
        return match.group(1) if match else None

    deadline = time.monotonic() + 60
    while time.monotonic() < deadline:
        token = found()
        if token:
            return token
        time.sleep(0.25)
    raise SystemExit(f"{container} printed no root token")


class Api:
    """Requests to one Vault or OpenBao server, as its root."""

    def __init__(self, address, token, context=None):
        self.address = address
        self.token = token
        self.context = context

    def call(self, method, path, body=None, namespace=None, ok=(200, 204)):
        status, text = self.request(method, path, body, namespace)
        if status not in ok:
            raise SystemExit(f"{method} {path}: HTTP {status}: {text[:300]!r}")
        return json.loads(text) if text else None

    def request(self, method, path, body=None, namespace=None, token=None):
        """One request; its status and body, whatever the status."""
        data = None if body is None else json.dumps(body).encode()
        request = urllib.request.Request(
            f"{self.address}/v1/{path}", data=data, method=method
        )
        request.add_header("X-Vault-Token", token or self.token)
        request.add_header("X-Vault-Request", "true")
        if namespace:
            request.add_header("X-Vault-Namespace", namespace)
        if data is not None:
            request.add_header("Content-Type", "application/json")
        try:
            with urllib.request.urlopen(request, context=self.context, timeout=30) as answer:
                status, text = answer.status, answer.read()
        except urllib.error.HTTPError as error:
            status, text = error.code, error.read()
        return status, text


def healthy(address, context=None):
    try:
        with urllib.request.urlopen(
            f"{address}/v1/sys/health", context=context, timeout=2
        ) as answer:
            return answer.status == 200
    except urllib.error.HTTPError:
        return False


POLICY = """
path "secret/data/my-cm-test/*" { capabilities = ["read"] }
path "secret/metadata/my-cm-test/*" { capabilities = ["read", "list"] }
path "secret/metadata/my-cm-test" { capabilities = ["list"] }
path "team/kv/data/*" { capabilities = ["read"] }
path "ssh-client-signer/sign/my-cm" { capabilities = ["update"] }
"""


def configure(api, secrets_out, ssh_key_type, dex, ldap, oidc_callback, namespaces):
    """Mounts, policies, users and secrets for the tests, all generated for this run."""
    kv = secrets_out.setdefault("kv", {})
    # KV version 2: three versions of one secret; the first deleted, the second destroyed.
    for version in (1, 2, 3):
        value = secrets.token_urlsafe(24)
        kv[f"password_v{version}"] = value
        fields = {"password": value, "port": 22}
        if version == 3:
            fields["user"] = "alice"
        api.call("POST", "secret/data/my-cm-test/db", {"data": fields}, ok=(200,))
    api.call("POST", "secret/delete/my-cm-test/db", {"versions": [1]})
    api.call("PUT", "secret/destroy/my-cm-test/db", {"versions": [2]})
    api.call("POST", "secret/data/my-cm-test/folder/inner", {"data": {"k": "v"}}, ok=(200,))
    api.call("POST", "secret/data/outside", {"data": {"k": "v"}}, ok=(200,))
    # A custom mount path with a slash in it.
    api.call("POST", "sys/mounts/team/kv", {"type": "kv", "options": {"version": "2"}})
    kv["team_token"] = secrets.token_urlsafe(24)
    api.call("POST", "team/kv/data/app", {"data": {"token": kv["team_token"]}}, ok=(200,))
    api.call("PUT", "sys/policies/acl/my-cm-read", {"policy": POLICY})

    # The SSH engine as a CA.
    api.call("POST", "sys/mounts/ssh-client-signer", {"type": "ssh"})
    api.call(
        "POST",
        "ssh-client-signer/config/ca",
        {"generate_signing_key": True, "key_type": ssh_key_type},
        ok=(200, 204),
    )
    api.call(
        "POST",
        "ssh-client-signer/roles/my-cm",
        {
            "key_type": "ca",
            "allow_user_certificates": True,
            "allowed_users": "alice,ops",
            "default_user": "alice",
            "allowed_extensions": "permit-pty,permit-port-forwarding",
            "default_extensions": {"permit-pty": ""},
            "ttl": "30m",
            "max_ttl": "1h",
        },
    )

    # userpass.
    api.call("POST", "sys/auth/userpass", {"type": "userpass"})
    password = secrets_out.setdefault("userpass_password", secrets.token_urlsafe(24))
    api.call(
        "POST",
        "auth/userpass/users/alice",
        {
            "password": password,
            "token_policies": "my-cm-read",
            "token_ttl": "1h",
            "token_max_ttl": "2h",
        },
    )

    # LDAP, against glauth. OpenBao 2.7 ships no LDAP auth method of its own (its catalog
    # holds approle, cert, jwt, kubernetes, oidc and userpass), so only Vault gets one.
    if ldap is not None:
        configure_ldap(api, ldap)
    secrets_out["ldap"] = ldap is not None

    # OIDC, against Dex.
    api.call("POST", "sys/auth/oidc", {"type": "oidc"})
    api.call(
        "POST",
        "auth/oidc/config",
        {
            "oidc_discovery_url": dex["issuer"],
            "oidc_client_id": "vault",
            "oidc_client_secret": dex["client_secret"],
            "default_role": "dev",
        },
    )
    api.call(
        "POST",
        "auth/oidc/role/dev",
        {
            "user_claim": "sub",
            "bound_audiences": "vault",
            "allowed_redirect_uris": [f"http://127.0.0.1:{oidc_callback}/oidc/callback"],
            "token_policies": "my-cm-read",
            "oidc_scopes": "openid,email,profile",
        },
    )

    # A namespace (OpenBao; Vault's are an Enterprise feature).
    if namespaces:
        api.call("POST", "sys/namespaces/ns1", {})
        api.call(
            "POST", "sys/mounts/kv", {"type": "kv", "options": {"version": "2"}}, namespace="ns1"
        )
        kv["namespace_value"] = secrets.token_urlsafe(24)
        api.call(
            "POST",
            "kv/data/ns-secret",
            {"data": {"value": kv["namespace_value"]}},
            namespace="ns1",
            ok=(200,),
        )


def configure_ldap(api, ldap):
    api.call("POST", "sys/auth/ldap", {"type": "ldap"})
    api.call(
        "POST",
        "auth/ldap/config",
        {
            "url": f"ldap://127.0.0.1:{ldap['port']}",
            "userdn": "ou=people,dc=my-cm,dc=test",
            "userattr": "cn",
            "binddn": "cn=search,ou=svc,dc=my-cm,dc=test",
            "bindpass": ldap["search_password"],
            "discoverdn": True,
            "groupdn": "ou=people,dc=my-cm,dc=test",
            "token_policies": "my-cm-read",
        },
    )
    # glauth listens only inside the pod, so its readiness is checked where it is used: a real
    # sign-in through Vault (a bind as the search account, a search and a bind as the user)
    # succeeds only once glauth answers LDAP. This proves more than an open port or a line in
    # its log, and does not depend on the wording of either.
    def signed_in():
        status, text = api.request(
            "POST", f"auth/ldap/login/{ldap['user']}", {"password": ldap["user_password"]})
        if status != 200:
            return False
        token = json.loads(text)["auth"]["client_token"]
        api.request("POST", "auth/token/revoke-self", {}, token=token)
        return True

    wait_for("glauth (an LDAP sign-in through Vault)", signed_in)


def start():
    stop()
    directory = run_dir()
    os.makedirs(directory, mode=0o700)
    os.chmod(directory, 0o700)
    ports = {name: free_port() for name in ("vault", "openbao", "vault_tls", "dex", "ldap", "callback")}

    # glauth: a user to sign in as and a bind account for Vault's search.
    ldap_user_password = secrets.token_urlsafe(24)
    search_password = secrets.token_urlsafe(24)
    sha = lambda text: hashlib.sha256(text.encode()).hexdigest()
    glauth = f"""
[ldap]
  enabled = true
  listen = "127.0.0.1:{ports['ldap']}"
[ldaps]
  enabled = false
[backend]
  datastore = "config"
  baseDN = "dc=my-cm,dc=test"
[[users]]
  name = "carol"
  uidnumber = 5001
  primarygroup = 5501
  passsha256 = "{sha(ldap_user_password)}"
[[users]]
  name = "search"
  uidnumber = 5002
  primarygroup = 5502
  passsha256 = "{sha(search_password)}"
  [[users.capabilities]]
    action = "search"
    object = "*"
[[groups]]
  name = "people"
  gidnumber = 5501
[[groups]]
  name = "svc"
  gidnumber = 5502
"""
    # The containers read their configuration as another user; the folder (0700) keeps other
    # users of this computer out.
    write_private(os.path.join(directory, "glauth.cfg"), glauth, mode=0o644)
    # glauth listens on the pod's own loopback: only Vault, in the same pod, reaches it.

    dex_secret = secrets.token_urlsafe(32)
    issuer = f"http://127.0.0.1:{ports['dex']}/dex"
    dex = f"""issuer: {issuer}
storage:
  type: memory
web:
  http: 0.0.0.0:{ports['dex']}
oauth2:
  skipApprovalScreen: true
connectors:
- type: mockCallback
  id: mock
  name: Test
staticClients:
- id: vault
  name: Vault
  secret: {dex_secret}
  redirectURIs:
  - http://127.0.0.1:{ports['callback']}/oidc/callback
"""
    write_private(os.path.join(directory, "dex.yaml"), dex, mode=0o644)

    # One pod: its containers share a network namespace of their own (Vault reaches Dex and
    # glauth on the pod's loopback, at the same address the tests use for Dex), and only the
    # servers the tests talk to are published, on this computer's 127.0.0.1. Inside the pod
    # they listen on every address of the pod's namespace, which only the pod and the published
    # ports reach.
    published = []
    for name in ("vault", "openbao", "vault_tls", "dex"):
        published += ["--publish", f"127.0.0.1:{ports[name]}:{ports[name]}"]
    podman("pod", "create", "--name", POD, *published)

    def run(name, *arguments):
        podman("run", "--detach", "--pod", POD, "--pull", "missing", "--name", PREFIX + name,
               "--log-driver", "k8s-file",
               "--log-opt", f"path={directory}/{name}.log", *arguments)

    run("ldap", "--volume", f"{directory}/glauth.cfg:/app/config/config.cfg:ro,Z", GLAUTH_IMAGE)
    run("dex", "--volume", f"{directory}/dex.yaml:/etc/dex/my-cm.yaml:ro,Z",
        DEX_IMAGE, "dex", "serve", "/etc/dex/my-cm.yaml")
    run("vault", "--env", "SKIP_SETCAP=true", VAULT_IMAGE,
        "server", "-dev", f"-dev-listen-address=0.0.0.0:{ports['vault']}")
    run("openbao", "--env", "SKIP_SETCAP=true", OPENBAO_IMAGE,
        "server", "-dev", f"-dev-listen-address=0.0.0.0:{ports['openbao']}")
    run("vault-tls", "--env", "SKIP_SETCAP=true", VAULT_IMAGE,
        "server", "-dev", "-dev-tls", "-dev-tls-cert-dir=/vault/file",
        f"-dev-listen-address=0.0.0.0:{ports['vault_tls']}")

    vault = f"http://127.0.0.1:{ports['vault']}"
    openbao = f"http://127.0.0.1:{ports['openbao']}"
    wait_for("Vault", lambda: healthy(vault))
    wait_for("OpenBao", lambda: healthy(openbao))
    wait_for("Dex", lambda: urllib.request.urlopen(
        f"{issuer}/.well-known/openid-configuration", timeout=2).status == 200)

    # The TLS server's CA, copied out of its container.
    ca_path = os.path.join(directory, "vault-ca.pem")
    wait_for("Vault TLS certificates", lambda: podman(
        "cp", PREFIX + "vault-tls:/vault/file/vault-ca.pem", ca_path, check=False).returncode == 0)
    context = ssl.create_default_context(cafile=ca_path)
    tls_address = f"https://localhost:{ports['vault_tls']}"
    wait_for("Vault with TLS", lambda: healthy(tls_address, context))

    state = {
        "userpass_user": "alice",
        "ldap_user": "carol",
        "ldap_password": ldap_user_password,
        "oidc_callback_port": ports["callback"],
        "dex_issuer": issuer,
        "servers": [],
    }
    shared = {}
    for name, address, key_type, namespaces, has_ldap in (
        ("vault", vault, "ssh-ed25519", False, True),
        ("openbao", openbao, "ssh-rsa", True, False),
    ):
        token = root_token(PREFIX + name)
        server_secrets = {"userpass_password": shared.setdefault("userpass", secrets.token_urlsafe(24))}
        configure(
            Api(address, token),
            server_secrets,
            key_type,
            {"issuer": issuer, "client_secret": dex_secret},
            {
                "port": ports["ldap"],
                "search_password": search_password,
                "user": "carol",
                "user_password": ldap_user_password,
            } if has_ldap else None,
            ports["callback"],
            namespaces,
        )
        state["servers"].append({
            "name": name,
            "address": address,
            "root_token": token,
            "namespaces": namespaces,
            **server_secrets,
        })
    tls_token = root_token(PREFIX + "vault-tls")
    tls_secret = secrets.token_urlsafe(24)
    Api(tls_address, tls_token, context).call(
        "POST", "secret/data/my-cm-test/tls", {"data": {"password": tls_secret}}, ok=(200,))
    state["tls"] = {
        "address": tls_address,
        "address_by_ip": f"https://127.0.0.1:{ports['vault_tls']}",
        "ca_file": ca_path,
        "root_token": tls_token,
        "password": tls_secret,
    }
    write_private(os.path.join(directory, "state.json"), json.dumps(state, indent=1))
    print(os.path.join(directory, "state.json"))


def main():
    if len(sys.argv) != 2 or sys.argv[1] not in ("start", "stop"):
        raise SystemExit(__doc__)
    if sys.argv[1] == "start":
        try:
            start()
        except BaseException:
            for name in CONTAINERS:
                logs = podman("logs", "--tail", "20", PREFIX + name, check=False).stdout
                # The dev servers print their (throwaway) root and unseal keys: leave them out.
                shown = "\n".join(
                    line for line in logs.splitlines()
                    if "Root Token" not in line and "Unseal Key" not in line
                )
                print(f"--- {name}\n{shown}", file=sys.stderr)
            stop()
            raise
    else:
        stop()


if __name__ == "__main__":
    main()
