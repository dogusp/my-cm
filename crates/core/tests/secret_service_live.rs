//! The token store against a real Secret Service: GNOME Keyring on a private bus, with its
//! keyrings and control socket in a private folder, so the desktop's own keyring is never
//! touched. The test runs only when `MY_CM_KEYRING_BUS` names that private bus:
//!
//! ```text
//! tmp=$(mktemp -d); mkdir -m 700 "$tmp/run" "$tmp/data"
//! XDG_RUNTIME_DIR="$tmp/run" XDG_DATA_HOME="$tmp/data" dbus-run-session -- sh -c \
//!   'printf test | gnome-keyring-daemon --unlock --components=secrets >/dev/null &&
//!    MY_CM_KEYRING_BUS="$DBUS_SESSION_BUS_ADDRESS" \
//!    cargo test -p my-cm-core --test secret_service_live -- --ignored'
//! ```

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "test helpers stop at the line that failed, as tests do"
)]
#![allow(clippy::print_stderr, reason = "a skipped live test says why")]

use my_cm_core::{SecretServiceStore, ServerTrust, TokenStore, VaultServer};
use my_cm_hashivault::{Namespace, SecretText, VaultAddress, VaultToken};
use my_cm_platform::{BusAddress, SessionBus};

fn server(address: &str, namespace: Option<&str>) -> VaultServer {
    VaultServer {
        address: VaultAddress::parse(address).unwrap(),
        namespace: namespace.map(|n| Namespace::parse(n).unwrap()),
        trust: ServerTrust::System,
    }
}

fn token(text: &str) -> VaultToken {
    VaultToken::new(SecretText::copy_from(text)).unwrap()
}

async fn kept(store: &SecretServiceStore, server: &VaultServer) -> Option<String> {
    store
        .load(server)
        .await
        .unwrap()
        .map(|token| token.expose_secret().to_owned())
}

#[tokio::test]
#[ignore = "live: needs GNOME Keyring on a private bus named by MY_CM_KEYRING_BUS"]
async fn tokens_are_kept_replaced_kept_apart_and_forgotten() {
    let Ok(address) = std::env::var("MY_CM_KEYRING_BUS") else {
        eprintln!("skipped: run inside dbus-run-session with MY_CM_KEYRING_BUS set");
        return;
    };
    // As the main process: not dumpable, so a service that looks the caller up in /proc (its
    // executable, its command line) is tested the way my-cm calls it.
    rustix::process::set_dumpable_behavior(rustix::process::DumpableBehavior::NotDumpable)
        .unwrap();
    let bus = SessionBus::connect(&BusAddress::Address(address))
        .await
        .unwrap();
    let store = SecretServiceStore::new(bus);
    let (vault, team) = (
        server("https://vault.example:8200", None),
        server("https://vault.example:8200", Some("team/prod")),
    );

    assert_eq!(kept(&store, &vault).await, None);
    store.store(&vault, &token("hvs.first")).await.unwrap();
    assert_eq!(kept(&store, &vault).await.as_deref(), Some("hvs.first"));
    // The same server and namespace: replaced, not added.
    store.store(&vault, &token("hvs.second")).await.unwrap();
    assert_eq!(kept(&store, &vault).await.as_deref(), Some("hvs.second"));
    // Another namespace of the same server is another item.
    assert_eq!(kept(&store, &team).await, None);
    store.store(&team, &token("hvs.team")).await.unwrap();
    assert_eq!(kept(&store, &team).await.as_deref(), Some("hvs.team"));
    assert_eq!(kept(&store, &vault).await.as_deref(), Some("hvs.second"));

    store.delete(&vault).await.unwrap();
    assert_eq!(kept(&store, &vault).await, None);
    assert_eq!(kept(&store, &team).await.as_deref(), Some("hvs.team"));
    // Forgetting what is not there is no error.
    store.delete(&vault).await.unwrap();
    store.delete(&team).await.unwrap();
    assert_eq!(kept(&store, &team).await, None);
}
