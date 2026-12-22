//! Happy Eyeballs version 2 (RFC 8305): resolve both address families at once, interleave their
//! addresses, and race connection attempts started a Connection Attempt Delay apart, so a broken
//! IPv6 path (or a dead address of several) costs a quarter of a second, not a timeout.
//!
//! The whole race is one future: the lookups, the attempts (a `FuturesUnordered`) and the timers
//! live inside it, so dropping it cancels everything at once and closes every socket still
//! connecting. Only the lookups themselves run elsewhere, in resolver helper processes
//! (`helper.rs`), which a dropped lookup kills.
//!
//! Generic over the resolver and the connector, so the unit tests below drive it with fakes on
//! Tokio's paused clock: every timing is exact and every run the same.

use std::collections::{HashSet, VecDeque};
use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::time::Duration;

use futures_util::StreamExt;
use futures_util::stream::FuturesUnordered;
use tokio::time::{Instant, sleep_until};

use crate::config::Timeouts;
use crate::error::{
    AttemptFailure, ConnectError, FailedAttempt, Family, GaveUp, ResolveFailure, Unreachable,
};
use crate::resolve::{LookupError, Resolve};
use crate::socket::Connect;
use crate::target::{HostName, Target, is_host_address, is_ipv4_compatible, is_link_scoped};

type BoxFuture<T> = Pin<Box<dyn Future<Output = T> + Send>>;
type Lookup = BoxFuture<Result<Vec<SocketAddr>, LookupError>>;

/// A successful race.
#[derive(Debug)]
pub(crate) struct Established<S> {
    pub(crate) stream: S,
    pub(crate) peer: SocketAddr,
    pub(crate) failed: Vec<FailedAttempt>,
    pub(crate) elapsed: Duration,
    pub(crate) resolved_after: Option<Duration>,
}

/// The addresses not yet tried, by family, and which family went last (RFC 8305 section 4).
#[derive(Default)]
struct Queue {
    v6: VecDeque<SocketAddr>,
    v4: VecDeque<SocketAddr>,
    last: Option<Family>,
    /// Address and scope: `fe80::1%2` and `fe80::1%3` are different hosts.
    seen: HashSet<(IpAddr, u32)>,
}

fn key(addr: &SocketAddr) -> (IpAddr, u32) {
    match addr {
        SocketAddr::V4(v4) => (IpAddr::V4(*v4.ip()), 0),
        SocketAddr::V6(v6) => (IpAddr::V6(*v6.ip()), v6.scope_id()),
    }
}

impl Queue {
    fn is_empty(&self) -> bool {
        self.v6.is_empty() && self.v4.is_empty()
    }

    fn has(&self, family: Family) -> bool {
        match family {
            Family::Ipv6 => !self.v6.is_empty(),
            Family::Ipv4 => !self.v4.is_empty(),
        }
    }

    /// Adds an address unless it is already known; false if it was.
    fn push(&mut self, addr: SocketAddr) -> bool {
        if !self.seen.insert(key(&addr)) {
            return false;
        }
        match Family::of(&addr) {
            Family::Ipv6 => self.v6.push_back(addr),
            Family::Ipv4 => self.v4.push_back(addr),
        }
        true
    }

    /// The next address: IPv6 first, then alternating families while both have addresses (a
    /// First Address Family Count of 1), then whatever is left.
    fn pop(&mut self) -> Option<SocketAddr> {
        let prefer = match self.last {
            None | Some(Family::Ipv4) => Family::Ipv6,
            Some(Family::Ipv6) => Family::Ipv4,
        };
        let (first, second) = match prefer {
            Family::Ipv6 => (&mut self.v6, &mut self.v4),
            Family::Ipv4 => (&mut self.v4, &mut self.v6),
        };
        let addr = first.pop_front().or_else(|| second.pop_front())?;
        self.last = Some(Family::of(&addr));
        Some(addr)
    }

    /// Takes an address to try (a literal or a resolved one) after [`checked`]: queues it, or
    /// lists it in `failed` as not tried, once.
    fn offer(
        &mut self,
        addr: SocketAddr,
        port: u16,
        at: Duration,
        failed: &mut Vec<FailedAttempt>,
    ) {
        match checked(addr, port) {
            Ok(addr) => {
                self.push(addr);
            }
            Err((addr, failure)) => {
                if self.seen.insert(key(&addr)) {
                    failed.push(FailedAttempt {
                        address: addr,
                        failure,
                        started_after: at,
                        lasted: Duration::ZERO,
                    });
                }
            }
        }
    }

    fn drain(&mut self) -> Vec<SocketAddr> {
        let mut rest = Vec::new();
        while let Some(addr) = self.pop() {
            rest.push(addr);
        }
        rest
    }
}

/// One attempt's result, with what identifies it.
struct Outcome<S> {
    id: u64,
    addr: SocketAddr,
    started: Instant,
    result: Result<S, AttemptFailure>,
}

/// What woke the race up.
enum Event<S> {
    Lookup(Family, Result<Vec<SocketAddr>, LookupError>),
    ResolutionDelayOver,
    AttemptDelayOver,
    Attempt(Outcome<S>),
    Deadline,
}

/// Polls an optional future; never ready when there is none.
async fn maybe<F: Future + Unpin>(future: &mut Option<F>) -> F::Output {
    match future {
        Some(f) => f.await,
        None => std::future::pending().await,
    }
}

/// Sleeps until `at`; forever when there is no time.
async fn maybe_until(at: Option<Instant>) {
    match at {
        Some(at) => sleep_until(at).await,
        None => std::future::pending().await,
    }
}

/// Connects to `target`: through the resolver for a name, straight to `literals` for addresses
/// known without a lookup (an address literal, or the loopback addresses of `localhost`),
/// interleaved as resolved addresses are.
pub(crate) async fn race<R: Resolve, C: Connect>(
    resolver: &R,
    connector: &C,
    timeouts: &Timeouts,
    target: &Target,
    name: Option<&HostName>,
    literals: &[SocketAddr],
) -> Result<Established<C::Stream>, ConnectError> {
    let start = Instant::now();
    let port = target.port().get();
    let mut queue = Queue::default();
    let mut v6: Option<Lookup> = None;
    let mut v4: Option<Lookup> = None;
    if let Some(name) = name {
        // RFC 8305 section 3: AAAA first, then A, without waiting for either.
        v6 = Some(Box::pin(resolver.lookup(name, Family::Ipv6)));
        v4 = Some(Box::pin(resolver.lookup(name, Family::Ipv4)));
    }
    let mut lookup_errors: Vec<(Family, ResolveFailure)> = Vec::new();
    let mut failed: Vec<FailedAttempt> = Vec::new();
    for addr in literals {
        // A `Host` is checked when it is built; this is the same rule as for resolved
        // addresses, so nothing reaches `connect` unchecked.
        queue.offer(*addr, port, Duration::ZERO, &mut failed);
    }
    let mut resolution_delay_until: Option<Instant> = None;
    let mut resolved_after: Option<Duration> = None;
    let mut connecting_since: Option<Instant> = None;
    let mut in_flight: FuturesUnordered<BoxFuture<Outcome<C::Stream>>> = FuturesUnordered::new();
    let mut running: Vec<(u64, SocketAddr, Instant)> = Vec::new();
    // When the next attempt may start; `None` means at once (RFC 8305 section 5: when the
    // Connection Attempt Delay has passed, or the attempt started last has failed).
    let mut next_start: Option<Instant> = None;
    let mut last_id: u64 = 0;
    let mut next_id: u64 = 0;

    loop {
        let now = Instant::now();

        // RFC 8305 section 3: connect as soon as AAAA answered; after an A answer, wait the
        // Resolution Delay for AAAA unless its lookup is over.
        if connecting_since.is_none() {
            let ready = queue.has(Family::Ipv6)
                || (queue.has(Family::Ipv4)
                    && (v6.is_none() || resolution_delay_until.is_some_and(|t| t <= now)));
            if ready {
                connecting_since = Some(now);
                if name.is_some() {
                    resolved_after = Some(now - start);
                }
            }
        }

        if let Some(since) = connecting_since
            && now < since + timeouts.connect
            && next_start.is_none_or(|t| t <= now)
            && let Some(addr) = queue.pop()
        {
            next_id += 1;
            let id = next_id;
            last_id = id;
            next_start = Some(now + timeouts.attempt_delay);
            running.push((id, addr, now));
            let attempt = connector.connect(addr);
            let limit = timeouts.attempt;
            in_flight.push(Box::pin(async move {
                let result = match tokio::time::timeout(limit, attempt).await {
                    Ok(result) => result,
                    Err(_) => Err(AttemptFailure::TimedOut),
                };
                Outcome {
                    id,
                    addr,
                    started: now,
                    result,
                }
            }));
            // Go round again: the next attempt waits for its delay, the loop picks that up.
            continue;
        }

        let lookups_pending = v6.is_some() || v4.is_some();
        if in_flight.is_empty() && queue.is_empty() && !lookups_pending {
            return Err(give_up(
                target,
                name,
                failed,
                lookup_errors,
                GaveUp::AllFailed,
                vec![],
                now - start,
            ));
        }

        // Before connecting, the resolve timeout; while connecting, the connect timeout; when
        // every attempt is over and only a lookup is left, whichever ends first.
        let deadline = match connecting_since {
            None => start + timeouts.resolve,
            Some(since) if in_flight.is_empty() && queue.is_empty() => {
                (since + timeouts.connect).min(start + timeouts.resolve)
            }
            Some(since) => since + timeouts.connect,
        };
        let delay_timer = if connecting_since.is_some() && !queue.is_empty() {
            next_start
        } else {
            None
        };
        let resolution_timer = if connecting_since.is_none() {
            resolution_delay_until
        } else {
            None
        };

        // Biased, in this order: an attempt's result first (a connection made at the very
        // instant a deadline ends still counts), the deadline last; and runs are repeatable.
        let event = tokio::select! {
            biased;
            Some(outcome) = in_flight.next(), if !in_flight.is_empty() => Event::Attempt(outcome),
            result = maybe(&mut v6) => Event::Lookup(Family::Ipv6, result),
            result = maybe(&mut v4) => Event::Lookup(Family::Ipv4, result),
            () = maybe_until(resolution_timer) => Event::ResolutionDelayOver,
            () = maybe_until(delay_timer) => Event::AttemptDelayOver,
            () = sleep_until(deadline) => Event::Deadline,
        };
        let now = Instant::now();

        match event {
            Event::Lookup(family, result) => {
                match family {
                    Family::Ipv6 => v6 = None,
                    Family::Ipv4 => v4 = None,
                }
                match result {
                    Ok(addresses) => {
                        for addr in addresses {
                            queue.offer(addr, port, now - start, &mut failed);
                        }
                        if family == Family::Ipv4
                            && v6.is_some()
                            && queue.has(Family::Ipv4)
                            && resolution_delay_until.is_none()
                        {
                            resolution_delay_until = Some(now + timeouts.resolution_delay);
                        }
                    }
                    Err(LookupError::NotFound) => {}
                    Err(LookupError::Failed(failure)) => lookup_errors.push((family, failure)),
                }
            }
            // The release check at the top of the loop sees the delay is over.
            Event::ResolutionDelayOver => {}
            Event::AttemptDelayOver => next_start = None,
            Event::Attempt(outcome) => {
                running.retain(|(id, _, _)| *id != outcome.id);
                match outcome.result {
                    Ok(stream) => {
                        failed.sort_by_key(|a| a.started_after);
                        return Ok(Established {
                            stream,
                            peer: outcome.addr,
                            failed,
                            elapsed: now - start,
                            resolved_after,
                        });
                    }
                    Err(failure) => {
                        failed.push(FailedAttempt {
                            address: outcome.addr,
                            failure,
                            started_after: outcome.started - start,
                            lasted: now - outcome.started,
                        });
                        if outcome.id == last_id {
                            next_start = None;
                        }
                    }
                }
            }
            Event::Deadline => {
                if connecting_since.is_none() {
                    if !queue.is_empty() {
                        // IPv4 addresses are waiting out the Resolution Delay for an AAAA answer
                        // when the resolve timeout ends (the A answer came within the last
                        // 50 ms of it): the timeout bounds the wait for addresses, and there are
                        // some, so connect with them.
                        resolution_delay_until = Some(now);
                        continue;
                    }
                    return Err(match name {
                        Some(host) if failed.is_empty() => ConnectError::ResolveTimedOut {
                            host: host.clone(),
                            waited: now - start,
                            lookup_failures: lookup_errors,
                        },
                        _ => give_up(
                            target,
                            name,
                            failed,
                            lookup_errors,
                            GaveUp::AllFailed,
                            vec![],
                            now - start,
                        ),
                    });
                }
                let gave_up = if running.is_empty() && queue.is_empty() {
                    // Every attempt had failed; only a lookup was still out.
                    GaveUp::AllFailed
                } else {
                    GaveUp::TimedOut
                };
                for (_, addr, started) in running.drain(..) {
                    failed.push(FailedAttempt {
                        address: addr,
                        failure: AttemptFailure::TimedOut,
                        started_after: started - start,
                        lasted: now - started,
                    });
                }
                let not_tried = queue.drain();
                return Err(give_up(
                    target,
                    name,
                    failed,
                    lookup_errors,
                    gave_up,
                    not_tried,
                    now - start,
                ));
            }
        }
    }
}

/// The error when no connection was made.
fn give_up(
    target: &Target,
    name: Option<&HostName>,
    mut failed: Vec<FailedAttempt>,
    lookup_errors: Vec<(Family, ResolveFailure)>,
    gave_up: GaveUp,
    not_tried: Vec<SocketAddr>,
    elapsed: Duration,
) -> ConnectError {
    if failed.is_empty()
        && not_tried.is_empty()
        && let Some(host) = name
    {
        // No address at all: a resolver failure says more than "not found".
        return match lookup_errors.first() {
            Some(&(_, failure)) => ConnectError::ResolverFailed {
                host: host.clone(),
                failure,
                elapsed,
            },
            None => ConnectError::NameNotFound {
                host: host.clone(),
                elapsed,
            },
        };
    }
    failed.sort_by_key(|a| a.started_after);
    ConnectError::Unreachable(Box::new(Unreachable {
        target: target.clone(),
        attempts: failed,
        not_tried,
        lookup_failures: lookup_errors,
        gave_up,
        elapsed,
    }))
}

/// An address as it is tried and shown ([`canonical`]), or why it is not tried: not a single
/// host (judged as the IPv4 address an IPv4-mapped address maps), the deprecated IPv4-compatible
/// form `::a.b.c.d` (which `Host::parse` refuses too), or a scope id on an address without
/// link-local scope.
fn checked(addr: SocketAddr, port: u16) -> Result<SocketAddr, (SocketAddr, AttemptFailure)> {
    let addr = canonical(addr, port);
    let refused = match addr {
        SocketAddr::V4(v4) => !is_host_address(IpAddr::V4(*v4.ip())),
        SocketAddr::V6(v6) => {
            let ip = *v6.ip();
            !is_host_address(IpAddr::V6(ip))
                || is_ipv4_compatible(ip)
                || (v6.scope_id() != 0 && !is_link_scoped(ip))
        }
    };
    if refused {
        Err((addr, AttemptFailure::NotAHostAddress))
    } else {
        Ok(addr)
    }
}

/// A resolved address as it is tried and shown: with the target's port, and an IPv4-mapped IPv6
/// address (`::ffff:a.b.c.d`) as the IPv4 address it maps, so that it is judged, deduplicated,
/// interleaved and shown as what it is.
fn canonical(addr: SocketAddr, port: u16) -> SocketAddr {
    match addr {
        SocketAddr::V6(v6) => match v6.ip().to_ipv4_mapped() {
            Some(v4) => SocketAddr::new(IpAddr::V4(v4), port),
            None => SocketAddr::V6(std::net::SocketAddrV6::new(
                *v6.ip(),
                port,
                0,
                v6.scope_id(),
            )),
        },
        SocketAddr::V4(v4) => SocketAddr::new(IpAddr::V4(*v4.ip()), port),
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::net::{Ipv4Addr, Ipv6Addr};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};

    use super::*;

    fn ms(n: u64) -> Duration {
        Duration::from_millis(n)
    }

    fn v6(last: u16) -> IpAddr {
        IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, last))
    }

    fn v4(last: u8) -> IpAddr {
        IpAddr::V4(Ipv4Addr::new(192, 0, 2, last))
    }

    fn sa(ip: IpAddr) -> SocketAddr {
        SocketAddr::new(ip, PORT)
    }

    const PORT: u16 = 2222;

    /// One family's scripted answer: after `delay`, the result.
    #[derive(Clone)]
    struct Answer {
        delay: Duration,
        result: Result<Vec<IpAddr>, LookupError>,
    }

    fn answer(delay: u64, ips: &[IpAddr]) -> Answer {
        Answer {
            delay: ms(delay),
            result: Ok(ips.to_vec()),
        }
    }

    fn no_answer(delay: u64, error: LookupError) -> Answer {
        Answer {
            delay: ms(delay),
            result: Err(error),
        }
    }

    struct FakeResolver {
        v6: Answer,
        v4: Answer,
        calls: Arc<AtomicUsize>,
    }

    impl FakeResolver {
        fn new(v6: Answer, v4: Answer) -> Self {
            Self {
                v6,
                v4,
                calls: Arc::default(),
            }
        }
    }

    impl Resolve for FakeResolver {
        fn lookup(
            &self,
            _name: &HostName,
            family: Family,
        ) -> impl Future<Output = Result<Vec<SocketAddr>, LookupError>> + Send + 'static {
            self.calls.fetch_add(1, Ordering::SeqCst);
            let answer = match family {
                Family::Ipv6 => self.v6.clone(),
                Family::Ipv4 => self.v4.clone(),
            };
            async move {
                tokio::time::sleep(answer.delay).await;
                answer
                    .result
                    .map(|ips| ips.into_iter().map(|ip| SocketAddr::new(ip, 0)).collect())
            }
        }
    }

    /// What connecting to an address does: after `delay`, connect or fail.
    #[derive(Clone, Copy)]
    enum Behaviour {
        Connect(u64),
        Fail(u64, AttemptFailure),
        Hang,
    }

    #[derive(Default)]
    struct FakeConnector {
        script: HashMap<IpAddr, Behaviour>,
        /// (address, start time from the test's start) in the order attempts started.
        started: Arc<Mutex<Vec<(IpAddr, Duration)>>>,
        /// Attempts whose future was dropped before it finished.
        dropped: Arc<AtomicUsize>,
        origin: Option<Instant>,
    }

    impl FakeConnector {
        fn new(script: &[(IpAddr, Behaviour)]) -> Self {
            Self {
                script: script.iter().copied().collect(),
                origin: Some(Instant::now()),
                ..Self::default()
            }
        }

        fn started(&self) -> Vec<(IpAddr, Duration)> {
            self.started.lock().unwrap().clone()
        }
    }

    /// Counts a drop unless disarmed.
    struct DropGuard(Option<Arc<AtomicUsize>>);

    impl DropGuard {
        fn disarm(&mut self) {
            self.0 = None;
        }
    }

    impl Drop for DropGuard {
        fn drop(&mut self) {
            if let Some(count) = self.0.take() {
                count.fetch_add(1, Ordering::SeqCst);
            }
        }
    }

    impl Connect for FakeConnector {
        type Stream = SocketAddr;

        fn connect(
            &self,
            addr: SocketAddr,
        ) -> impl Future<Output = Result<SocketAddr, AttemptFailure>> + Send + 'static {
            assert_eq!(addr.port(), PORT);
            let origin = self.origin.unwrap();
            self.started
                .lock()
                .unwrap()
                .push((addr.ip(), Instant::now() - origin));
            let behaviour = self
                .script
                .get(&addr.ip())
                .copied()
                .unwrap_or(Behaviour::Hang);
            let mut guard = DropGuard(Some(self.dropped.clone()));
            async move {
                let result = match behaviour {
                    Behaviour::Connect(d) => {
                        tokio::time::sleep(ms(d)).await;
                        Ok(addr)
                    }
                    Behaviour::Fail(d, failure) => {
                        tokio::time::sleep(ms(d)).await;
                        Err(failure)
                    }
                    Behaviour::Hang => std::future::pending().await,
                };
                guard.disarm();
                result
            }
        }
    }

    fn timeouts() -> Timeouts {
        Timeouts::default()
    }

    fn named() -> (Target, HostName) {
        let target = Target::parse("server.example", PORT).unwrap();
        let name = HostName::new("server.example").unwrap();
        (target, name)
    }

    async fn run(
        resolver: &FakeResolver,
        connector: &FakeConnector,
        timeouts: Timeouts,
    ) -> Result<Established<SocketAddr>, ConnectError> {
        let (target, name) = named();
        race(resolver, connector, &timeouts, &target, Some(&name), &[]).await
    }

    fn unreachable(result: Result<Established<SocketAddr>, ConnectError>) -> Unreachable {
        match result {
            Err(ConnectError::Unreachable(u)) => *u,
            other => panic!("expected Unreachable, got {other:?}"),
        }
    }

    #[tokio::test(start_paused = true)]
    async fn ipv6_answers_first_and_connects() {
        let resolver = FakeResolver::new(answer(10, &[v6(1)]), answer(10, &[v4(1)]));
        let connector = FakeConnector::new(&[(v6(1), Behaviour::Connect(20))]);
        let done = run(&resolver, &connector, timeouts()).await.unwrap();
        assert_eq!(done.peer, sa(v6(1)));
        assert_eq!(done.elapsed, ms(30));
        assert_eq!(done.resolved_after, Some(ms(10)));
        assert!(done.failed.is_empty());
        assert_eq!(connector.started(), vec![(v6(1), ms(10))]);
        assert_eq!(connector.dropped.load(Ordering::SeqCst), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn a_silent_ipv6_falls_back_to_ipv4_after_the_attempt_delay() {
        let resolver = FakeResolver::new(answer(5, &[v6(1)]), answer(5, &[v4(1)]));
        let connector = FakeConnector::new(&[(v4(1), Behaviour::Connect(30))]);
        let done = run(&resolver, &connector, timeouts()).await.unwrap();
        assert_eq!(done.peer, sa(v4(1)));
        assert_eq!(connector.started(), vec![(v6(1), ms(5)), (v4(1), ms(255))]);
        assert_eq!(done.elapsed, ms(285));
        // The hanging IPv6 attempt was dropped (its socket closed) when IPv4 won.
        assert_eq!(connector.dropped.load(Ordering::SeqCst), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn a_refused_attempt_starts_the_next_at_once() {
        let resolver = FakeResolver::new(answer(0, &[v6(1)]), answer(0, &[v4(1)]));
        let connector = FakeConnector::new(&[
            (
                v6(1),
                Behaviour::Fail(3, AttemptFailure::NetworkUnreachable),
            ),
            (v4(1), Behaviour::Connect(4)),
        ]);
        let done = run(&resolver, &connector, timeouts()).await.unwrap();
        assert_eq!(connector.started(), vec![(v6(1), ms(0)), (v4(1), ms(3))]);
        assert_eq!(done.elapsed, ms(7));
        assert_eq!(
            done.failed,
            vec![FailedAttempt {
                address: sa(v6(1)),
                failure: AttemptFailure::NetworkUnreachable,
                started_after: Duration::ZERO,
                lasted: ms(3),
            }]
        );
    }

    #[tokio::test(start_paused = true)]
    async fn only_the_failure_of_the_latest_attempt_skips_the_delay() {
        // RFC 8305 section 5: the next attempt starts when the delay passes or the *previous*
        // attempt fails. The first attempt failing after the second started changes nothing.
        let resolver = FakeResolver::new(answer(0, &[v6(1), v6(2)]), answer(0, &[v4(1)]));
        let connector = FakeConnector::new(&[
            (v6(1), Behaviour::Fail(300, AttemptFailure::Refused)),
            (v4(1), Behaviour::Hang),
            (v6(2), Behaviour::Connect(1)),
        ]);
        let done = run(&resolver, &connector, timeouts()).await.unwrap();
        assert_eq!(
            connector.started(),
            vec![(v6(1), ms(0)), (v4(1), ms(250)), (v6(2), ms(500))]
        );
        assert_eq!(done.peer, sa(v6(2)));
    }

    #[tokio::test(start_paused = true)]
    async fn families_are_interleaved_ipv6_first() {
        let resolver = FakeResolver::new(
            answer(0, &[v6(1), v6(2), v6(3)]),
            answer(0, &[v4(1), v4(2)]),
        );
        let connector = FakeConnector::new(&[]);
        let mut t = timeouts();
        t.connect = Duration::from_secs(2);
        t.attempt = Duration::from_secs(2);
        let failure = unreachable(run(&resolver, &connector, t).await);
        let order: Vec<IpAddr> = connector.started().into_iter().map(|(ip, _)| ip).collect();
        assert_eq!(order, vec![v6(1), v4(1), v6(2), v4(2), v6(3)]);
        let times: Vec<Duration> = connector.started().into_iter().map(|(_, t)| t).collect();
        assert_eq!(times, vec![ms(0), ms(250), ms(500), ms(750), ms(1000)]);
        assert_eq!(failure.gave_up, GaveUp::TimedOut);
        assert_eq!(failure.elapsed, Duration::from_secs(2));
        assert_eq!(failure.attempts.len(), 5);
        assert!(
            failure
                .attempts
                .iter()
                .all(|a| a.failure == AttemptFailure::TimedOut)
        );
        // Every attempt was cancelled when the connect timed out.
        assert_eq!(connector.dropped.load(Ordering::SeqCst), 5);
    }

    #[tokio::test(start_paused = true)]
    async fn an_early_ipv4_answer_waits_the_resolution_delay_for_ipv6() {
        let resolver = FakeResolver::new(answer(30, &[v6(1)]), answer(10, &[v4(1)]));
        let connector = FakeConnector::new(&[(v6(1), Behaviour::Connect(1))]);
        let done = run(&resolver, &connector, timeouts()).await.unwrap();
        // AAAA came 20 ms after A, within the 50 ms Resolution Delay: IPv6 goes first.
        assert_eq!(connector.started(), vec![(v6(1), ms(30))]);
        assert_eq!(done.peer, sa(v6(1)));
        assert_eq!(done.resolved_after, Some(ms(30)));
    }

    #[tokio::test(start_paused = true)]
    async fn a_late_ipv6_answer_joins_the_race_already_running() {
        let resolver = FakeResolver::new(answer(100, &[v6(1)]), answer(10, &[v4(1)]));
        let connector = FakeConnector::new(&[(v6(1), Behaviour::Connect(1))]);
        let done = run(&resolver, &connector, timeouts()).await.unwrap();
        // A at 10 ms, no AAAA by 60 ms: IPv4 starts; AAAA at 100 ms is tried after the
        // Connection Attempt Delay of the IPv4 attempt (60 + 250 ms).
        assert_eq!(connector.started(), vec![(v4(1), ms(60)), (v6(1), ms(310))]);
        assert_eq!(done.peer, sa(v6(1)));
        assert_eq!(done.resolved_after, Some(ms(60)));
    }

    #[tokio::test(start_paused = true)]
    async fn a_late_answer_after_every_attempt_failed_is_still_tried() {
        let resolver = FakeResolver::new(answer(400, &[v6(1)]), answer(0, &[v4(1)]));
        let connector = FakeConnector::new(&[
            (v4(1), Behaviour::Fail(1, AttemptFailure::Refused)),
            (v6(1), Behaviour::Connect(1)),
        ]);
        let done = run(&resolver, &connector, timeouts()).await.unwrap();
        assert_eq!(connector.started(), vec![(v4(1), ms(50)), (v6(1), ms(400))]);
        assert_eq!(done.peer, sa(v6(1)));
    }

    #[tokio::test(start_paused = true)]
    async fn the_per_attempt_timeout_ends_one_attempt_and_starts_the_next() {
        let resolver = FakeResolver::new(answer(0, &[v6(1)]), answer(0, &[v4(1)]));
        let connector = FakeConnector::new(&[(v4(1), Behaviour::Connect(5))]);
        let mut t = timeouts();
        t.attempt = ms(100);
        let done = run(&resolver, &connector, t).await.unwrap();
        // The IPv6 attempt times out at 100 ms, before the 250 ms delay: IPv4 starts then.
        assert_eq!(connector.started(), vec![(v6(1), ms(0)), (v4(1), ms(100))]);
        assert_eq!(done.failed[0].failure, AttemptFailure::TimedOut);
        assert_eq!(done.failed[0].lasted, ms(100));
        assert_eq!(done.peer, sa(v4(1)));
    }

    #[tokio::test(start_paused = true)]
    async fn every_address_refused_is_reported_at_once() {
        let resolver = FakeResolver::new(answer(1, &[v6(1)]), answer(1, &[v4(1), v4(2)]));
        let connector = FakeConnector::new(&[
            (v6(1), Behaviour::Fail(1, AttemptFailure::Refused)),
            (v4(1), Behaviour::Fail(1, AttemptFailure::Refused)),
            (v4(2), Behaviour::Fail(1, AttemptFailure::Refused)),
        ]);
        let failure = unreachable(run(&resolver, &connector, timeouts()).await);
        assert_eq!(failure.gave_up, GaveUp::AllFailed);
        assert_eq!(failure.common_failure(), Some(AttemptFailure::Refused));
        assert_eq!(failure.elapsed, ms(4));
        let tried: Vec<SocketAddr> = failure.attempts.iter().map(|a| a.address).collect();
        assert_eq!(tried, vec![sa(v6(1)), sa(v4(1)), sa(v4(2))]);
        assert!(failure.not_tried.is_empty());
    }

    #[tokio::test(start_paused = true)]
    async fn addresses_left_when_time_runs_out_are_listed_as_not_tried() {
        let many: Vec<IpAddr> = (1..=12).map(v4).collect();
        let resolver = FakeResolver::new(no_answer(0, LookupError::NotFound), answer(0, &many));
        let connector = FakeConnector::new(&[]);
        let mut t = timeouts();
        t.connect = Duration::from_secs(1);
        t.attempt = Duration::from_secs(1);
        let failure = unreachable(run(&resolver, &connector, t).await);
        assert_eq!(failure.gave_up, GaveUp::TimedOut);
        // Started at 0, 250, 500, 750 ms; at 1 s time is up.
        assert_eq!(failure.attempts.len(), 4);
        assert_eq!(failure.not_tried.len(), 8);
        assert_eq!(failure.not_tried[0], sa(v4(5)));
        assert_eq!(failure.attempts[3].lasted, ms(250));
    }

    #[tokio::test(start_paused = true)]
    async fn a_name_that_does_not_exist() {
        let resolver = FakeResolver::new(
            no_answer(3, LookupError::NotFound),
            no_answer(4, LookupError::NotFound),
        );
        let connector = FakeConnector::new(&[]);
        match run(&resolver, &connector, timeouts()).await {
            Err(ConnectError::NameNotFound { host, elapsed }) => {
                assert_eq!(host.as_str(), "server.example");
                assert_eq!(elapsed, ms(4));
            }
            other => panic!("{other:?}"),
        }
        assert!(connector.started().is_empty());
    }

    #[tokio::test(start_paused = true)]
    async fn a_resolver_failure_says_more_than_not_found() {
        let resolver = FakeResolver::new(
            no_answer(3, LookupError::NotFound),
            no_answer(4, LookupError::Failed(ResolveFailure::Temporary)),
        );
        let connector = FakeConnector::new(&[]);
        assert!(matches!(
            run(&resolver, &connector, timeouts()).await,
            Err(ConnectError::ResolverFailed {
                failure: ResolveFailure::Temporary,
                ..
            })
        ));
    }

    #[tokio::test(start_paused = true)]
    async fn one_family_failing_does_not_stop_the_other() {
        let resolver = FakeResolver::new(
            no_answer(1, LookupError::Failed(ResolveFailure::ServerFailed)),
            answer(2, &[v4(1)]),
        );
        let connector = FakeConnector::new(&[(v4(1), Behaviour::Connect(1))]);
        let done = run(&resolver, &connector, timeouts()).await.unwrap();
        // The AAAA lookup was already over, so no Resolution Delay.
        assert_eq!(connector.started(), vec![(v4(1), ms(2))]);
        assert_eq!(done.peer, sa(v4(1)));
    }

    #[tokio::test(start_paused = true)]
    async fn a_resolver_that_never_answers_times_out() {
        let resolver = FakeResolver::new(
            no_answer(60_000, LookupError::NotFound),
            no_answer(60_000, LookupError::NotFound),
        );
        let connector = FakeConnector::new(&[]);
        match run(&resolver, &connector, timeouts()).await {
            Err(ConnectError::ResolveTimedOut { waited, .. }) => {
                assert_eq!(waited, Duration::from_secs(10));
            }
            other => panic!("{other:?}"),
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_hanging_aaaa_lookup_does_not_hold_back_a_refused_ipv4() {
        // Every attempt failed, only the AAAA lookup is left: it is waited for until the
        // resolve timeout (counted from the start), then the failure is reported.
        let resolver = FakeResolver::new(
            no_answer(60_000, LookupError::NotFound),
            answer(0, &[v4(1)]),
        );
        let connector = FakeConnector::new(&[(v4(1), Behaviour::Fail(1, AttemptFailure::Refused))]);
        let failure = unreachable(run(&resolver, &connector, timeouts()).await);
        assert_eq!(failure.gave_up, GaveUp::AllFailed);
        assert_eq!(failure.elapsed, Duration::from_secs(10));
        assert_eq!(failure.common_failure(), Some(AttemptFailure::Refused));
    }

    #[tokio::test(start_paused = true)]
    async fn addresses_that_are_not_hosts_are_listed_not_tried() {
        let mapped_unspecified = IpAddr::V6(Ipv4Addr::UNSPECIFIED.to_ipv6_mapped());
        let resolver = FakeResolver::new(
            answer(0, &[IpAddr::V6(Ipv6Addr::UNSPECIFIED), mapped_unspecified]),
            answer(0, &[IpAddr::V4(Ipv4Addr::UNSPECIFIED), v4(1)]),
        );
        let connector = FakeConnector::new(&[(v4(1), Behaviour::Connect(1))]);
        let done = run(&resolver, &connector, timeouts()).await.unwrap();
        assert_eq!(connector.started(), vec![(v4(1), ms(0))]);
        // `::`, then `::ffff:0.0.0.0` judged (and listed) as 0.0.0.0, which the A answer repeats.
        let skipped: Vec<(IpAddr, AttemptFailure)> = done
            .failed
            .iter()
            .map(|a| (a.address.ip(), a.failure))
            .collect();
        assert_eq!(
            skipped,
            vec![
                (
                    IpAddr::V6(Ipv6Addr::UNSPECIFIED),
                    AttemptFailure::NotAHostAddress
                ),
                (
                    IpAddr::V4(Ipv4Addr::UNSPECIFIED),
                    AttemptFailure::NotAHostAddress
                ),
            ]
        );

        // A name that only resolves to the unspecified address (a DNS blocker's answer).
        let resolver = FakeResolver::new(
            no_answer(0, LookupError::NotFound),
            answer(0, &[IpAddr::V4(Ipv4Addr::UNSPECIFIED)]),
        );
        let connector = FakeConnector::new(&[]);
        let failure = unreachable(run(&resolver, &connector, timeouts()).await);
        assert_eq!(
            failure.common_failure(),
            Some(AttemptFailure::NotAHostAddress)
        );
        assert!(connector.started().is_empty());
    }

    #[tokio::test(start_paused = true)]
    async fn an_ipv4_mapped_aaaa_answer_is_tried_as_ipv4() {
        let resolver = FakeResolver::new(
            answer(
                0,
                &[IpAddr::V6(Ipv4Addr::new(192, 0, 2, 1).to_ipv6_mapped())],
            ),
            answer(0, &[v4(1)]),
        );
        let connector = FakeConnector::new(&[(v4(1), Behaviour::Fail(1, AttemptFailure::Refused))]);
        let failure = unreachable(run(&resolver, &connector, timeouts()).await);
        // One attempt, to 192.0.2.1 as IPv4: the mapped form and the A answer are the same host.
        let tried: Vec<SocketAddr> = failure.tried().map(|a| a.address).collect();
        assert_eq!(tried, vec![sa(v4(1))]);
        assert_eq!(connector.started(), vec![(v4(1), ms(0))]);
    }

    #[tokio::test(start_paused = true)]
    async fn a_failed_lookup_is_reported_beside_the_attempts() {
        let resolver = FakeResolver::new(
            no_answer(0, LookupError::Failed(ResolveFailure::Temporary)),
            answer(0, &[v4(1)]),
        );
        let connector = FakeConnector::new(&[(v4(1), Behaviour::Fail(1, AttemptFailure::Refused))]);
        let failure = unreachable(run(&resolver, &connector, timeouts()).await);
        assert_eq!(
            failure.lookup_failures,
            vec![(Family::Ipv6, ResolveFailure::Temporary)]
        );
    }

    #[tokio::test(start_paused = true)]
    async fn an_a_answer_at_the_end_of_the_resolve_timeout_is_still_tried() {
        // A arrives 20 ms before the resolve timeout, its Resolution Delay would end 30 ms after
        // it: the addresses are there, so connecting starts at the timeout.
        let resolver = FakeResolver::new(
            no_answer(60_000, LookupError::NotFound),
            answer(9_980, &[v4(1)]),
        );
        let connector = FakeConnector::new(&[(v4(1), Behaviour::Connect(1))]);
        let done = run(&resolver, &connector, timeouts()).await.unwrap();
        assert_eq!(connector.started(), vec![(v4(1), ms(10_000))]);
        assert_eq!(done.peer, sa(v4(1)));
    }

    #[tokio::test(start_paused = true)]
    async fn duplicate_addresses_are_tried_once() {
        let resolver = FakeResolver::new(answer(0, &[v6(1), v6(1)]), answer(0, &[v4(1), v4(1)]));
        let connector = FakeConnector::new(&[
            (v6(1), Behaviour::Fail(1, AttemptFailure::Refused)),
            (v4(1), Behaviour::Fail(1, AttemptFailure::Refused)),
        ]);
        let failure = unreachable(run(&resolver, &connector, timeouts()).await);
        assert_eq!(failure.attempts.len(), 2);
    }

    #[tokio::test(start_paused = true)]
    async fn an_address_literal_skips_the_resolver() {
        let resolver = FakeResolver::new(answer(0, &[v6(9)]), answer(0, &[v4(9)]));
        let connector = FakeConnector::new(&[(v4(1), Behaviour::Connect(2))]);
        let target = Target::parse("192.0.2.1", PORT).unwrap();
        let done = race(
            &resolver,
            &connector,
            &timeouts(),
            &target,
            None,
            &[sa(v4(1))],
        )
        .await
        .unwrap();
        assert_eq!(done.peer, sa(v4(1)));
        assert_eq!(done.resolved_after, None);
        assert_eq!(resolver.calls.load(Ordering::SeqCst), 0);

        let connector = FakeConnector::new(&[]);
        let failure = unreachable(
            race(
                &resolver,
                &connector,
                &timeouts(),
                &target,
                None,
                &[sa(v4(1))],
            )
            .await,
        );
        // One address: its attempt has the whole connect timeout (the defaults are equal).
        assert_eq!(failure.gave_up, GaveUp::AllFailed);
        assert_eq!(failure.elapsed, Duration::from_secs(15));
        assert_eq!(failure.attempts[0].lasted, Duration::from_secs(15));
        assert_eq!(failure.attempts[0].failure, AttemptFailure::TimedOut);
    }

    #[tokio::test(start_paused = true)]
    async fn several_literals_are_raced_without_the_resolver() {
        // `localhost` of a Vault address: both loopback addresses, no lookup. IPv6 first (RFC
        // 8305 section 4); when it is refused, IPv4 at once.
        let resolver = FakeResolver::new(answer(0, &[v6(9)]), answer(0, &[v4(9)]));
        let connector = FakeConnector::new(&[
            (v6(1), Behaviour::Fail(1, AttemptFailure::Refused)),
            (v4(1), Behaviour::Connect(1)),
        ]);
        let target = Target::parse("localhost", PORT).unwrap();
        let done = race(
            &resolver,
            &connector,
            &timeouts(),
            &target,
            None,
            &[sa(v4(1)), sa(v6(1))],
        )
        .await
        .unwrap();
        assert_eq!(done.peer, sa(v4(1)));
        assert_eq!(done.failed.len(), 1);
        assert_eq!(done.failed[0].address, sa(v6(1)));
        assert_eq!(resolver.calls.load(Ordering::SeqCst), 0);
        let started: Vec<IpAddr> = connector.started().into_iter().map(|(ip, _)| ip).collect();
        assert_eq!(started, [v6(1), v4(1)]);

        // An empty list and no name: nothing to try.
        let connector = FakeConnector::new(&[]);
        let failure =
            unreachable(race(&resolver, &connector, &timeouts(), &target, None, &[]).await);
        assert!(failure.attempts.is_empty());
        assert!(connector.started().is_empty());
    }

    #[tokio::test(start_paused = true)]
    async fn a_literal_that_is_not_a_host_is_never_tried() {
        // `Host` cannot hold these; the race checks a literal anyway, by the same rule as a
        // resolved address.
        let resolver = FakeResolver::new(answer(0, &[v6(9)]), answer(0, &[v4(9)]));
        let target = Target::parse("192.0.2.1", PORT).unwrap();
        for literal in [
            IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            IpAddr::V4(Ipv4Addr::BROADCAST),
            IpAddr::V6(Ipv6Addr::UNSPECIFIED),
            IpAddr::V6(Ipv4Addr::UNSPECIFIED.to_ipv6_mapped()),
            "::192.0.2.1".parse().unwrap(),
            "ff02::1".parse().unwrap(),
        ] {
            let connector = FakeConnector::new(&[]);
            let failure = unreachable(
                race(
                    &resolver,
                    &connector,
                    &timeouts(),
                    &target,
                    None,
                    &[sa(literal)],
                )
                .await,
            );
            assert_eq!(
                failure.common_failure(),
                Some(AttemptFailure::NotAHostAddress),
                "{literal}"
            );
            assert!(connector.started().is_empty(), "{literal}");
            assert_eq!(failure.elapsed, Duration::ZERO);
        }
        // A scope id on a global address.
        let scoped = SocketAddr::V6(std::net::SocketAddrV6::new(
            Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1),
            PORT,
            0,
            2,
        ));
        let connector = FakeConnector::new(&[]);
        let failure =
            unreachable(race(&resolver, &connector, &timeouts(), &target, None, &[scoped]).await);
        assert_eq!(
            failure.common_failure(),
            Some(AttemptFailure::NotAHostAddress)
        );
        assert!(connector.started().is_empty());
    }

    #[tokio::test(start_paused = true)]
    async fn ipv4_compatible_answers_are_listed_not_tried() {
        let compatible: IpAddr = "::192.0.2.1".parse().unwrap();
        let resolver = FakeResolver::new(answer(0, &[compatible]), answer(0, &[v4(1)]));
        let connector = FakeConnector::new(&[(v4(1), Behaviour::Connect(1))]);
        let done = run(&resolver, &connector, timeouts()).await.unwrap();
        assert_eq!(connector.started(), vec![(v4(1), ms(0))]);
        assert_eq!(done.failed.len(), 1);
        assert_eq!(done.failed[0].address.ip(), compatible);
        assert_eq!(done.failed[0].failure, AttemptFailure::NotAHostAddress);
    }

    #[test]
    fn link_local_addresses_are_told_apart_by_scope() {
        let ll = Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1);
        let on = |scope| SocketAddr::V6(std::net::SocketAddrV6::new(ll, PORT, 0, scope));
        let mut q = Queue::default();
        assert!(q.push(on(2)));
        assert!(q.push(on(3)));
        assert!(!q.push(on(2)));
        assert_eq!(q.drain(), vec![on(2), on(3)]);
    }

    #[tokio::test(start_paused = true)]
    async fn a_failed_lookup_is_kept_when_the_other_family_times_out() {
        let resolver = FakeResolver::new(
            no_answer(5, LookupError::Failed(ResolveFailure::ServerFailed)),
            no_answer(60_000, LookupError::NotFound),
        );
        let connector = FakeConnector::new(&[]);
        let error = run(&resolver, &connector, timeouts()).await.unwrap_err();
        match &error {
            ConnectError::ResolveTimedOut {
                waited,
                lookup_failures,
                ..
            } => {
                assert_eq!(*waited, Duration::from_secs(10));
                assert_eq!(
                    lookup_failures,
                    &vec![(Family::Ipv6, ResolveFailure::ServerFailed)]
                );
            }
            other => panic!("{other:?}"),
        }
        assert!(
            error.to_string().contains("; the IPv6 lookup failed: "),
            "{error}"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn dropping_the_race_cancels_every_attempt() {
        let resolver = FakeResolver::new(answer(0, &[v6(1)]), answer(0, &[v4(1)]));
        let connector = FakeConnector::new(&[]);
        let (target, name) = named();
        let t = timeouts();
        let race = race(&resolver, &connector, &t, &target, Some(&name), &[]);
        assert!(tokio::time::timeout(ms(400), race).await.is_err());
        assert_eq!(connector.started().len(), 2);
        assert_eq!(connector.dropped.load(Ordering::SeqCst), 2);
    }

    #[test]
    fn the_queue_interleaves_and_deduplicates() {
        let mut q = Queue::default();
        for ip in [v4(1), v4(2), v4(3), v6(1), v4(1)] {
            q.push(sa(ip));
        }
        assert_eq!(q.drain(), vec![sa(v6(1)), sa(v4(1)), sa(v4(2)), sa(v4(3))]);
    }
}
