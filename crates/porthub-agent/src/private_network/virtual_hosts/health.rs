//! A reachability observation, not a promise that any particular service is up.
use super::{Lan, Parent};
use anyhow::Result;
use std::{
    io::ErrorKind,
    sync::LazyLock,
    time::{Duration, Instant},
};
use tokio::{
    sync::{Semaphore, watch},
    task::JoinSet,
};
use tokio_util::sync::CancellationToken;

static CHECKS: LazyLock<Semaphore> = LazyLock::new(|| Semaphore::new(8));

fn observation(missed: &mut u8, reachable: bool) -> Option<(bool, Instant)> {
    if reachable {
        *missed = 0;
    } else {
        *missed = missed.saturating_add(1);
    }
    (reachable || *missed >= 2).then(|| (reachable, Instant::now()))
}

pub(super) async fn monitor(
    lan: Lan,
    parent: Parent,
    tx: watch::Sender<Option<(bool, Instant)>>,
    stop: CancellationToken,
) -> Result<()> {
    let mut missed = 0_u8;
    let mut interval = tokio::time::interval(Duration::from_secs(15));
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        tokio::select! {
            _ = stop.cancelled() => return Ok(()),
            _ = interval.tick() => {}
        }
        let round = async {
            let _permit = CHECKS.acquire().await?;
            anyhow::ensure!(
                parent.authority().is_some(),
                "virtual host assignment expired"
            );
            Ok::<_, anyhow::Error>(probe(&lan).await)
        };
        let reachable = tokio::select! {
            _ = stop.cancelled() => return Ok(()),
            result = round => result?,
        };
        anyhow::ensure!(
            parent.authority().is_some(),
            "virtual host assignment expired"
        );
        // A single miss neither replaces nor renews the last successful check.
        if let Some(sample) = observation(&mut missed, reachable) {
            tx.send_replace(Some(sample));
        }
    }
}

async fn probe(lan: &Lan) -> bool {
    if let Some(port) = lan.routed_port() {
        return lan.tcp(port).await.is_ok();
    }
    let mut probes = JoinSet::new();
    let ping = lan.clone();
    probes.spawn(async move { ping.echo().await.is_ok() });
    for port in [22, 80, 443] {
        let lan = lan.clone();
        probes.spawn(async move {
            match lan.tcp(port).await {
                Ok(_) => true,
                // A TCP reset is also an answer from the target. A service does
                // not need to be installed or listening for the host to be up.
                Err(error) => error
                    .downcast_ref::<std::io::Error>()
                    .is_some_and(|error| error.kind() == ErrorKind::ConnectionRefused),
            }
        });
    }
    tokio::time::timeout(Duration::from_secs(2), async {
        while let Some(result) = probes.join_next().await {
            if matches!(result, Ok(true)) {
                return true;
            }
        }
        false
    })
    .await
    .unwrap_or(false)
    // Dropping JoinSet cancels all remaining probes, including sockets.
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;
    #[test]
    fn one_miss_does_not_renew_or_replace_a_positive_observation() {
        let mut missed = 0;
        assert_eq!(observation(&mut missed, true).unwrap().0, true);
        assert!(observation(&mut missed, false).is_none());
        assert_eq!(observation(&mut missed, false).unwrap().0, false);
        assert_eq!(observation(&mut missed, true).unwrap().0, true);
        assert!(observation(&mut missed, false).is_none());
    }
    #[tokio::test]
    async fn reachable_without_a_listening_service() {
        assert!(probe(&Lan::loopback_fixture()).await);
    }
}
