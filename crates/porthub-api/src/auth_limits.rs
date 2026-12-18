//! Process-local token buckets. Each arrival reserves one refill interval.
//! Rejected requests never debit any of the other buckets in the same check.
use axum::http::{HeaderMap, StatusCode};
use std::{
    collections::{hash_map::RandomState, HashMap},
    hash::BuildHasher,
    net::IpAddr,
    sync::Mutex,
    time::{Duration, Instant},
};

use crate::error::{ApiError, ApiResult};

#[derive(Clone, Copy, Eq, Hash, PartialEq)]
enum Key {
    Login(IpAddr, u64),
    Account(u64),
    Ip(IpAddr),
    Creation(IpAddr),
    SecondFactor(IpAddr),
}

#[derive(Default)]
struct Buckets {
    until: HashMap<Key, Instant>,
    sweep: Option<Instant>,
}

#[derive(Default)]
pub(crate) struct Limits {
    keys: RandomState,
    buckets: Mutex<Buckets>,
}

pub(crate) fn client(headers: &HeaderMap) -> IpAddr {
    headers
        .get("x-forwarded-for")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.parse::<IpAddr>().ok())
        .map(|ip| ip.to_canonical())
        .unwrap_or(IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED))
}

pub(crate) fn retry(wait: Duration) -> ApiError {
    let secs = wait.as_secs() + u64::from(wait.subsec_nanos() != 0);
    let secs = secs.max(1);
    let mut err = ApiError::new(
        StatusCode::TOO_MANY_REQUESTS,
        &format!("Too many attempts. Try again in {secs} seconds."),
    );
    err.headers
        .get_or_insert_with(Default::default)
        .insert("retry-after", secs.into());
    err
}

impl Limits {
    pub(crate) fn signin(&self, headers: &HeaderMap, username: &str) -> ApiResult<()> {
        let ip = client(headers);
        let account = self.keys.hash_one(username.trim().to_lowercase());
        self.check(
            &[
                (Key::Ip(ip), 1, 60),
                (Key::Account(account), 2, 30),
                (Key::Login(ip, account), 6, 5),
            ],
            Instant::now(),
        )
    }

    pub(crate) fn second_factor(&self, headers: &HeaderMap) -> ApiResult<()> {
        self.check(&[(Key::SecondFactor(client(headers)), 1, 60)], Instant::now())
    }

    pub(crate) fn creation(&self, headers: &HeaderMap) -> ApiResult<()> {
        self.check(&[(Key::Creation(client(headers)), 12, 5)], Instant::now())
    }

    fn check(&self, limits: &[(Key, u64, u32)], now: Instant) -> ApiResult<()> {
        let mut state = self.buckets.lock().unwrap_or_else(|e| e.into_inner());
        if state.sweep.is_none_or(|t| t <= now) {
            state.until.retain(|_, t| *t > now);
            state.sweep = Some(now + Duration::from_secs(10));
        }
        let mut delay = Duration::ZERO;
        let mut missing = 0;
        for &(key, seconds, burst) in limits {
            let Some(&until) = state.until.get(&key) else {
                missing += 1;
                continue;
            };
            let allowance = Duration::from_secs(seconds) * (burst - 1);
            delay = delay.max(
                until
                    .saturating_duration_since(now)
                    .saturating_sub(allowance),
            );
        }
        if !delay.is_zero() {
            return Err(retry(delay));
        }
        if state.until.len() + missing > 65_536 {
            return Err(retry(Duration::from_secs(10)));
        }
        for &(key, seconds, _) in limits {
            let until = state.until.entry(key).or_insert(now);
            *until = now.max(*until) + Duration::from_secs(seconds);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn burst_refills_and_rejected_requests_do_not_consume_other_buckets() {
        let limits = Limits::default();
        let ip = Key::Ip("127.0.0.1".parse().unwrap());
        let now = Instant::now();
        let rules = [(ip, 1, 6), (Key::Account(1), 6, 5)];
        for _ in 0..5 {
            assert!(limits.check(&rules, now).is_ok());
        }
        let limited = limits.check(&rules, now).unwrap_err();
        assert_eq!(limited.headers.unwrap()["retry-after"], "6");
        assert!(limits.check(&[(ip, 1, 6)], now).is_ok());
        assert!(limits.check(&rules, now + Duration::from_secs(6)).is_ok());
    }
}
