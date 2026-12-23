use std::{
    collections::{HashMap, VecDeque},
    time::{Duration, Instant},
};

use sha2::{Digest, Sha256};

use crate::config::{Balance, Performance, Provider, Route};

const SAMPLE_WINDOW: Duration = Duration::from_secs(300);
const PREFIX_WINDOW: Duration = Duration::from_secs(120);

#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct Target(pub String, pub String);

pub struct Candidate<'a> {
    pub route: &'a Route,
    pub provider: &'a Provider,
}

#[derive(Default)]
pub struct Routing<'a> {
    pub gateway: &'a str,
    pub alias: &'a str,
    pub balance: Balance,
    pub strict_capacity: bool,
}

#[derive(Default)]
pub struct Scheduler {
    active: HashMap<Target, Vec<Job>>,
    cooldown: HashMap<Target, Instant>,
    cache: HashMap<(Target, [u8; 32]), Instant>,
    rates: HashMap<Target, VecDeque<(Instant, f64)>>,
    last_primary: HashMap<(String, String), Target>,
    sequence: u64,
}

struct Job {
    id: u64,
    started: Instant,
    seconds: f64,
    learn: bool,
}

pub struct Reservation {
    target: Target,
    id: u64,
    pub index: usize,
    pub reason: &'static str,
}

struct Estimate {
    index: usize,
    target: Target,
    idle: bool,
    profiled: bool,
    warm: bool,
    solo: f64,
    finish: f64,
    seconds: f64,
}

impl Scheduler {
    fn rate(&self, target: &Target, profile: &Performance, now: Instant) -> f64 {
        let mut rates: Vec<_> = self
            .rates
            .get(target)
            .into_iter()
            .flatten()
            .filter(|(stamp, _)| now.duration_since(*stamp) < SAMPLE_WINDOW)
            .map(|(_, rate)| *rate)
            .collect();
        if rates.is_empty() {
            return profile.decode_tps;
        }
        rates.sort_unstable_by(f64::total_cmp);
        (rates[(rates.len() - 1) / 2] + rates[rates.len() / 2]) / 2.0
    }

    pub fn reserve(
        &mut self,
        routing: &Routing<'_>,
        candidates: &[Candidate<'_>],
        prompt: usize,
        output: u64,
        prefixes: &[([u8; 32], usize)],
    ) -> Option<Reservation> {
        let now = Instant::now();
        let mut estimates = Vec::with_capacity(candidates.len());
        for (index, candidate) in candidates.iter().enumerate() {
            let route = candidate.route;
            let target = Target(candidate.provider.url.clone(), route.model.clone());
            if self.cooldown.get(&target).is_some_and(|until| *until > now) {
                continue;
            }
            let jobs = self.active.get(&target).map_or(&[][..], Vec::as_slice);
            let profiled = route.performance.is_some();
            if (routing.strict_capacity || !profiled) && jobs.len() >= route.slots {
                continue;
            }
            let mut lanes = vec![0.0f64; route.slots.min(jobs.len() + 1)];
            for (position, job) in jobs.iter().enumerate() {
                let remaining = if position < route.slots {
                    (job.seconds - now.duration_since(job.started).as_secs_f64()).max(0.15)
                } else {
                    job.seconds
                };
                let lane = lanes.iter_mut().min_by(|a, b| a.total_cmp(b)).unwrap();
                *lane += remaining;
            }
            let profile = route.performance.unwrap_or_default();
            let cached = prefixes
                .iter()
                .rev()
                .find_map(|(key, tokens)| {
                    self.cache
                        .get(&(target.clone(), *key))
                        .filter(|until| **until > now)
                        .map(|_| *tokens)
                })
                .unwrap_or_default();
            let prefill =
                (prompt as f64 - prompt.min(cached) as f64 * 0.75).max(1.0) / profile.prefill_tps;
            let solo = self.rate(&target, &profile, now);
            let shared = profile.batched_decode_tps.unwrap_or(solo);
            let first_lane = lanes.iter().copied().fold(f64::INFINITY, f64::min);
            let last_lane = lanes.iter().copied().fold(0.0, f64::max);
            let overlap = (output as f64).min((last_lane - first_lane) * shared);
            let seconds = profile.startup_seconds
                + prefill
                + overlap / shared
                + (output as f64 - overlap) / solo;
            estimates.push(Estimate {
                index,
                target,
                idle: jobs.is_empty(),
                profiled,
                warm: cached > 0,
                solo,
                finish: first_lane + seconds,
                seconds,
            });
        }
        let provider = |estimate: &Estimate| candidates[estimate.index].provider;
        let primary = estimates.iter().filter(|item| !provider(item).fallback);
        let priority = |item: &&Estimate| (provider(item).priority, item.index);
        let (selected, reason) = if primary.clone().next().is_none() {
            (estimates.iter().min_by_key(priority)?, "Fallback provider")
        } else {
            match routing.balance {
                Balance::Performance => select_by_performance(primary)?,
                Balance::Priority => (primary.min_by_key(priority)?, "Provider priority"),
                Balance::RoundRobin => {
                    let scope = (routing.gateway.to_owned(), routing.alias.to_owned());
                    let last = self.last_primary.get(&scope);
                    let next = primary.min_by_key(|item| {
                        (last.is_some_and(|last| &item.target <= last), &item.target)
                    })?;
                    self.last_primary.insert(scope, next.target.clone());
                    (next, "Round robin")
                }
            }
        };
        let jobs = self.active.entry(selected.target.clone()).or_default();
        let learn = jobs.is_empty() && prompt <= 32768;
        for job in jobs.iter_mut() {
            job.learn = false;
        }
        self.sequence = self.sequence.wrapping_add(1);
        jobs.push(Job {
            id: self.sequence,
            started: now,
            seconds: selected.seconds,
            learn,
        });
        Some(Reservation {
            target: selected.target.clone(),
            id: self.sequence,
            index: selected.index,
            reason,
        })
    }

    pub fn finish(
        &mut self,
        reservation: Reservation,
        prefixes: &[([u8; 32], usize)],
        success: bool,
        unavailable: bool,
        rate: Option<f64>,
    ) {
        let target = reservation.target;
        let Some(jobs) = self.active.get_mut(&target) else {
            return;
        };
        let Some(index) = jobs.iter().position(|job| job.id == reservation.id) else {
            return;
        };
        let job = jobs.remove(index);
        if jobs.is_empty() {
            self.active.remove(&target);
        }
        let now = Instant::now();
        if unavailable {
            self.cooldown.retain(|_, until| *until > now);
            self.cooldown
                .insert(target.clone(), now + Duration::from_secs(15));
        }
        if !success {
            return;
        }
        if let Some(rate) = rate.filter(|rate| job.learn && (10.0..=350.0).contains(rate)) {
            self.rates.retain(|_, samples| {
                samples
                    .back()
                    .is_some_and(|(stamp, _)| now.duration_since(*stamp) < SAMPLE_WINDOW)
            });
            let samples = self.rates.entry(target.clone()).or_default();
            if samples.len() == 5 {
                samples.pop_front();
            }
            samples.push_back((now, rate));
        }
        if !prefixes.is_empty() {
            self.cache.retain(|_, until| *until > now);
        }
        for (key, _) in prefixes.iter().rev().take(8) {
            self.cache
                .insert((target.clone(), *key), now + PREFIX_WINDOW);
        }
    }
}

fn select_by_performance<'a>(
    primary: impl Iterator<Item = &'a Estimate> + Clone,
) -> Option<(&'a Estimate, &'static str)> {
    let earliest = primary
        .clone()
        .min_by(|a, b| a.finish.total_cmp(&b.finish))?;
    let faster_idle = primary
        .filter(|candidate| {
            earliest.profiled
                && candidate.profiled
                && candidate.idle
                && candidate.solo > earliest.solo
        })
        .min_by(|a, b| {
            b.solo
                .total_cmp(&a.solo)
                .then_with(|| a.finish.total_cmp(&b.finish))
        });
    Some(if let Some(faster) = faster_idle {
        (faster, "Faster idle worker")
    } else if earliest.warm {
        (earliest, "Warm prefix")
    } else {
        (earliest, "Earliest estimated finish")
    })
}

pub fn prefixes(
    body: &serde_json::Value,
    gateway: &str,
    key: &str,
    revision: i64,
) -> Vec<([u8; 32], usize)> {
    use serde_json::json;

    let mut rolling = Sha256::new();
    rolling.update(
        json!([
            gateway,
            key,
            revision,
            body["model"],
            body["tools"],
            body["reasoning_effort"],
            body["chat_template_kwargs"]
        ])
        .to_string(),
    );
    let mut size = 0;
    let mut result = Vec::new();
    if let Some(messages) = body["messages"].as_array() {
        for message in messages {
            let encoded = message.to_string();
            size += encoded.len();
            rolling.update(encoded);
            if size >= 4096 {
                result.push((rolling.clone().finalize().into(), size / 4));
            }
        }
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn provider(name: &str, fallback: bool, priority: u16) -> Provider {
        serde_json::from_value(json!({
            "id":name,"name":name,"url":name,"fallback":fallback,"priority":priority
        }))
        .unwrap()
    }

    #[test]
    fn recent_solo_median_prefers_the_faster_idle_worker() {
        let route = |name, decode| {
            serde_json::from_value::<Route>(json!({
                "alias":"model","model":"physical","provider":name,"slots":1,
                "performance":{"decode_tps":decode}
            }))
            .unwrap()
        };
        let deep = route("deep", 100);
        let clear = route("clear", 90);
        let deep_provider = provider("deep", false, 100);
        let clear_provider = provider("clear", false, 100);
        let candidates = [
            Candidate {
                route: &deep,
                provider: &deep_provider,
            },
            Candidate {
                route: &clear,
                provider: &clear_provider,
            },
        ];
        let target = Target("clear".into(), "physical".into());
        let now = Instant::now();
        let mut scheduler = Scheduler::default();
        scheduler.rates.insert(
            target.clone(),
            [
                (now - Duration::from_secs(301), 15.0),
                (now, 115.0),
                (now, 118.0),
                (now, 223.0),
            ]
            .into(),
        );
        assert_eq!(scheduler.rate(&target, &Performance::default(), now), 118.0);
        let deep_warm = [(Sha256::digest("warm").into(), 16000)];
        let initial = scheduler
            .reserve(
                &Routing::default(),
                &candidates[..1],
                16000,
                512,
                &deep_warm,
            )
            .unwrap();
        scheduler.finish(initial, &deep_warm, true, false, None);

        let first = scheduler
            .reserve(&Routing::default(), &candidates, 16000, 512, &deep_warm)
            .unwrap();
        assert_eq!(first.index, 1);
        assert_eq!(first.reason, "Faster idle worker");
        let second = scheduler
            .reserve(&Routing::default(), &candidates, 16000, 512, &deep_warm)
            .unwrap();
        assert_eq!(second.index, 0);
        assert_eq!(second.reason, "Warm prefix");
        scheduler.finish(first, &[], true, false, Some(117.0));
        scheduler.finish(second, &[], true, false, None);
        assert_eq!(
            scheduler.rate(
                &target,
                &clear.performance.unwrap(),
                now + SAMPLE_WINDOW + Duration::from_secs(1)
            ),
            90.0
        );
    }

    #[test]
    fn round_robin_distributes_requests_and_uses_fallbacks_in_order() {
        let providers = [
            provider("deep-0", false, 100),
            provider("deep-1", false, 100),
            provider("clear", false, 100),
            provider("second", true, 20),
            provider("spark", true, 10),
        ];
        let routes = providers.each_ref().map(|provider| {
            serde_json::from_value::<Route>(json!({
                "alias":"model","model":"physical","provider":provider.id,"slots":1,
                "performance":{"decode_tps":200}
            }))
            .unwrap()
        });
        let candidates = std::array::from_fn::<_, 5, _>(|index| Candidate {
            route: &routes[index],
            provider: &providers[index],
        });
        let routing = Routing {
            gateway: "gateway",
            alias: "model",
            balance: Balance::RoundRobin,
            strict_capacity: true,
        };
        let mut scheduler = Scheduler::default();
        for expected in [2, 0, 1, 2, 0, 1] {
            let job = scheduler
                .reserve(&routing, &candidates, 64, 512, &[])
                .unwrap();
            assert_eq!(job.index, expected);
            scheduler.finish(job, &[], true, false, None);
        }

        let mut jobs = Vec::new();
        for expected in [2, 0, 1, 4, 3] {
            let job = scheduler
                .reserve(&routing, &candidates, 64, 512, &[])
                .unwrap();
            assert_eq!(job.index, expected);
            jobs.push(job);
        }
        assert!(scheduler
            .reserve(&routing, &candidates, 64, 512, &[])
            .is_none());

        scheduler.finish(jobs.swap_remove(0), &[], false, true, None);
        assert!(scheduler
            .reserve(&routing, &candidates, 64, 512, &[])
            .is_none());
        scheduler.finish(jobs.swap_remove(1), &[], true, false, None);
        assert_eq!(
            scheduler
                .reserve(&routing, &candidates, 64, 512, &[])
                .unwrap()
                .index,
            0
        );
    }

    #[test]
    fn priority_prefers_highest_ranked_available_primary() {
        let primary = provider("primary", false, 2);
        let earlier = provider("earlier", false, 1);
        let fallback = provider("fallback", true, 1);
        let route: Route = serde_json::from_value(json!({
            "alias":"model","model":"physical","provider":"primary","slots":1
        }))
        .unwrap();
        let candidates = [&primary, &fallback, &earlier].map(|provider| Candidate {
            route: &route,
            provider,
        });
        let routing = Routing {
            balance: Balance::Priority,
            strict_capacity: true,
            ..Routing::default()
        };
        let mut scheduler = Scheduler::default();
        for expected in [2, 0, 1] {
            assert_eq!(
                scheduler
                    .reserve(&routing, &candidates, 64, 512, &[])
                    .unwrap()
                    .index,
                expected
            );
        }
    }
}
