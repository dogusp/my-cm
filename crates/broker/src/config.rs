//! The broker's timeouts and the keep-alive settings of the sockets it hands out.

use std::time::Duration;

use thiserror::Error;

/// The smallest Connection Attempt Delay allowed: RFC 8305 section 5 says it "MUST NOT be less
/// than 10 milliseconds".
pub const MIN_ATTEMPT_DELAY: Duration = Duration::from_millis(10);

/// The largest Connection Attempt Delay allowed: RFC 8305 section 5 recommends at most 2 seconds.
pub const MAX_ATTEMPT_DELAY: Duration = Duration::from_secs(2);

/// The longest resolve, connect or attempt timeout accepted. Five minutes is far beyond anything
/// a person waits for; the bound also keeps every `Instant + timeout` the race computes from
/// overflowing.
pub const MAX_TIMEOUT: Duration = Duration::from_secs(300);

/// Linux's limits for `TCP_KEEPIDLE` and `TCP_KEEPINTVL` (`MAX_TCP_KEEPIDLE`, `MAX_TCP_KEEPINTVL`,
/// seconds) and `TCP_KEEPCNT` (`MAX_TCP_KEEPCNT`).
const MAX_KEEPALIVE_SECONDS: u64 = 32_767;
const MAX_KEEPALIVE_COUNT: u32 = 127;

/// How long each step of a connect may take, and the pacing of Happy Eyeballs (RFC 8305).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Timeouts {
    /// How long name resolution may take before the first connection attempt (the DESIGN's
    /// "Found host" step). Default 10 s: glibc's default is 5 s per try and 2 tries per server.
    pub resolve: Duration,
    /// How long connecting may take, from the first attempt until one succeeds (the DESIGN's
    /// "Reach port" step, "timed out after 15 s"). Default 15 s.
    pub connect: Duration,
    /// How long one attempt to one address may take; the kernel alone would retry a SYN for
    /// about two minutes. At most [`Timeouts::connect`]. Default 15 s, the same, so a host with
    /// one address gets the whole connect time; lower, it gives up on each address sooner and
    /// moves on to the next without waiting for the Connection Attempt Delay.
    pub attempt: Duration,
    /// RFC 8305 section 5's Connection Attempt Delay: how long an attempt runs alone before the
    /// next address is tried beside it. Default 250 ms, the RFC's recommendation.
    pub attempt_delay: Duration,
    /// RFC 8305 section 3's Resolution Delay: how long to wait for the IPv6 answer when the IPv4
    /// one came first. Default 50 ms, the RFC's recommendation.
    pub resolution_delay: Duration,
}

impl Default for Timeouts {
    fn default() -> Self {
        Self {
            resolve: Duration::from_secs(10),
            connect: Duration::from_secs(15),
            attempt: Duration::from_secs(15),
            attempt_delay: Duration::from_millis(250),
            resolution_delay: Duration::from_millis(50),
        }
    }
}

/// TCP keep-alive on a handed-out socket: how a session notices a peer that went away without a
/// word (a server switched off, a NAT that forgot the connection, a cable pulled).
///
/// Each protocol has its own keep-alive too (SSH's, RDP's heartbeat), which is the first to
/// notice; this is the floor every protocol gets, including VNC, which has none. Linux's defaults
/// (2 hours idle, then 9 probes 75 s apart) are far longer than NAT and firewall idle timeouts,
/// which can be a few minutes, so an idle interactive session would be cut without either side
/// knowing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KeepAlive {
    /// Idle time before the first probe (`TCP_KEEPIDLE`), whole seconds. Default 60 s.
    pub idle: Duration,
    /// Time between probes (`TCP_KEEPINTVL`), whole seconds. Default 15 s.
    pub interval: Duration,
    /// Unanswered probes before the connection is dropped (`TCP_KEEPCNT`). Default 4.
    pub count: u32,
}

impl Default for KeepAlive {
    fn default() -> Self {
        Self {
            idle: Duration::from_secs(60),
            interval: Duration::from_secs(15),
            count: 4,
        }
    }
}

impl KeepAlive {
    /// `TCP_USER_TIMEOUT` (RFC 5482): how long sent data may stay unacknowledged before the
    /// connection is dropped. Set to `idle + interval × count`, so a peer that vanished is
    /// noticed in the same time whether the session was idle (keep-alive probes) or busy
    /// (retransmissions, which otherwise go on for about 15 minutes); with the defaults, 2
    /// minutes.
    pub fn user_timeout(&self) -> Duration {
        self.idle
            .saturating_add(self.interval.saturating_mul(self.count))
    }
}

/// The broker's settings.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BrokerConfig {
    /// Timeouts and Happy Eyeballs pacing.
    pub timeouts: Timeouts,
    /// Keep-alive of the sockets handed out.
    pub keepalive: KeepAlive,
}

/// A setting out of its range.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum ConfigError {
    /// A timeout of zero.
    #[error("the {0} timeout must be longer than zero")]
    ZeroTimeout(&'static str),
    /// A timeout above [`MAX_TIMEOUT`].
    #[error("the {0} timeout must be at most 5 minutes")]
    TimeoutTooLong(&'static str),
    /// The per-attempt timeout is longer than the whole connect may take.
    #[error("one attempt may not take longer than the whole connect")]
    AttemptLongerThanConnect,
    /// The Resolution Delay is not shorter than the resolve timeout.
    #[error("the resolution delay must be shorter than the resolve timeout")]
    ResolutionDelayTooLong,
    /// The Connection Attempt Delay is outside RFC 8305's range.
    #[error("the connection attempt delay must be from 10 ms to 2 s (RFC 8305 section 5)")]
    AttemptDelayOutOfRange,
    /// A keep-alive time is not a whole number of seconds from 1 to 32,767.
    #[error("keep-alive times must be whole seconds from 1 to 32767")]
    KeepAliveTime,
    /// The keep-alive probe count is not from 1 to 127.
    #[error("the keep-alive probe count must be from 1 to 127")]
    KeepAliveCount,
}

impl BrokerConfig {
    /// Checks every setting against its range.
    pub fn validate(&self) -> Result<(), ConfigError> {
        let t = &self.timeouts;
        for (value, name) in [
            (t.resolve, "resolve"),
            (t.connect, "connect"),
            (t.attempt, "attempt"),
            (t.resolution_delay, "resolution delay"),
        ] {
            if value.is_zero() {
                return Err(ConfigError::ZeroTimeout(name));
            }
            if value > MAX_TIMEOUT {
                return Err(ConfigError::TimeoutTooLong(name));
            }
        }
        if t.attempt > t.connect {
            return Err(ConfigError::AttemptLongerThanConnect);
        }
        if t.resolution_delay >= t.resolve {
            return Err(ConfigError::ResolutionDelayTooLong);
        }
        if !(MIN_ATTEMPT_DELAY..=MAX_ATTEMPT_DELAY).contains(&t.attempt_delay) {
            return Err(ConfigError::AttemptDelayOutOfRange);
        }
        let k = &self.keepalive;
        for time in [k.idle, k.interval] {
            if time.subsec_nanos() != 0 || !(1..=MAX_KEEPALIVE_SECONDS).contains(&time.as_secs()) {
                return Err(ConfigError::KeepAliveTime);
            }
        }
        if !(1..=MAX_KEEPALIVE_COUNT).contains(&k.count) {
            return Err(ConfigError::KeepAliveCount);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_are_valid_and_follow_rfc_8305() {
        let config = BrokerConfig::default();
        assert_eq!(config.validate(), Ok(()));
        assert_eq!(config.timeouts.attempt_delay, Duration::from_millis(250));
        assert_eq!(config.timeouts.resolution_delay, Duration::from_millis(50));
        assert_eq!(config.keepalive.user_timeout(), Duration::from_secs(120));
    }

    #[test]
    fn out_of_range_settings_are_refused() {
        let base = BrokerConfig::default();
        let with = |f: fn(&mut BrokerConfig)| {
            let mut c = base;
            f(&mut c);
            c.validate()
        };
        assert_eq!(
            with(|c| c.timeouts.connect = Duration::ZERO),
            Err(ConfigError::ZeroTimeout("connect"))
        );
        assert_eq!(
            with(|c| c.timeouts.resolve = Duration::MAX),
            Err(ConfigError::TimeoutTooLong("resolve"))
        );
        assert_eq!(
            with(|c| {
                c.timeouts.connect = Duration::from_secs(301);
                c.timeouts.attempt = Duration::from_secs(301);
            }),
            Err(ConfigError::TimeoutTooLong("connect"))
        );
        let mut longest = base;
        longest.timeouts.resolve = MAX_TIMEOUT;
        longest.timeouts.connect = MAX_TIMEOUT;
        longest.timeouts.attempt = MAX_TIMEOUT;
        assert_eq!(longest.validate(), Ok(()));
        assert_eq!(
            with(|c| c.timeouts.attempt = Duration::from_secs(16)),
            Err(ConfigError::AttemptLongerThanConnect)
        );
        assert_eq!(
            with(|c| c.timeouts.attempt_delay = Duration::from_millis(9)),
            Err(ConfigError::AttemptDelayOutOfRange)
        );
        assert_eq!(
            with(|c| c.timeouts.attempt_delay = Duration::from_millis(2001)),
            Err(ConfigError::AttemptDelayOutOfRange)
        );
        assert_eq!(
            with(|c| c.timeouts.resolution_delay = Duration::from_secs(10)),
            Err(ConfigError::ResolutionDelayTooLong)
        );
        assert_eq!(
            with(|c| c.keepalive.idle = Duration::from_millis(1500)),
            Err(ConfigError::KeepAliveTime)
        );
        assert_eq!(
            with(|c| c.keepalive.interval = Duration::from_secs(32_768)),
            Err(ConfigError::KeepAliveTime)
        );
        assert_eq!(
            with(|c| c.keepalive.count = 0),
            Err(ConfigError::KeepAliveCount)
        );
        assert_eq!(
            with(|c| c.keepalive.count = 128),
            Err(ConfigError::KeepAliveCount)
        );
    }

    #[test]
    fn the_largest_user_timeout_fits_in_milliseconds_as_u32() {
        let k = KeepAlive {
            idle: Duration::from_secs(MAX_KEEPALIVE_SECONDS),
            interval: Duration::from_secs(MAX_KEEPALIVE_SECONDS),
            count: MAX_KEEPALIVE_COUNT,
        };
        assert!(u32::try_from(k.user_timeout().as_millis()).is_ok());
    }
}
