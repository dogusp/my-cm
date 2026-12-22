//! The resolver role: the broker looks a name up through the real `my-cm-worker` executable,
//! started as the session manager describes it, and connects to the address it answered.

// Failing loudly at the line that failed is the point.
#![allow(clippy::expect_used, clippy::panic)]

mod common;

use common::{fast_timeouts, manager};
use my_cm_broker::{Broker, BrokerConfig, SessionId, Target};

#[tokio::test]
async fn the_broker_resolves_through_the_worker_executable() {
    let manager = manager(fast_timeouts());
    let broker = Broker::new(BrokerConfig::default(), manager.resolver_helper())
        .expect("a valid broker configuration");
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("a listener");
    let port = listener.local_addr().expect("its address").port();
    // `localhost` is a name, not a literal: it goes through the resolver helper (and
    // `/etc/hosts`). Its IPv6 answer, if any, is refused here, and Happy Eyeballs falls back.
    let target = Target::parse("localhost", port).expect("a valid target");
    let connection = broker
        .open(SessionId(1), &target)
        .await
        .expect("localhost resolves and connects");
    assert_eq!(
        connection.peer(),
        listener.local_addr().expect("its address")
    );
}
