//! Share only the private worker's live, bounded assignments with the SSH worker.
use super::*;
use crate::profile::Profile as PublicProfile;
use std::sync::{LazyLock, Mutex, Weak};

pub(super) struct Directory {
    assignments: Assignments,
    interfaces: watch::Receiver<Vec<SocketAddr>>,
    stop: CancellationToken,
}

type Directories = HashMap<(String, String), Weak<Directory>>;
static DIRECTORIES: LazyLock<Mutex<Directories>> = LazyLock::new(Default::default);

pub(super) fn publish(
    profile: &Profile,
    interfaces: watch::Receiver<Vec<SocketAddr>>,
    assignments: Assignments,
    stop: CancellationToken,
) -> Arc<Directory> {
    let dir = Arc::new(Directory {
        assignments,
        interfaces,
        stop,
    });
    let mut active = DIRECTORIES.lock().unwrap();
    active.retain(|_, entry| entry.strong_count() > 0);
    active.insert(
        (profile.server.clone(), profile.peer_id.clone()),
        Arc::downgrade(&dir),
    );
    dir
}

pub(crate) async fn ssh_target(
    profile: &PublicProfile,
    peer: &str,
    revision: &str,
    port: u16,
) -> Result<(tokio::net::TcpStream, SendPermit)> {
    let (owner, _) = peer.split_once(':').context("Invalid virtual SSH peer")?;
    let key = (
        profile.server.clone(),
        format!("{owner}:{}", profile.machine_id),
    );
    let dir = DIRECTORIES
        .lock()
        .unwrap()
        .get(&key)
        .and_then(Weak::upgrade)
        .context("Virtual host provider is inactive")?;
    let spec = dir
        .assignments
        .borrow()
        .as_ref()
        .and_then(|a| a.accepted().ok())
        .and_then(|hosts| {
            hosts
                .iter()
                .find(|h| h.peer_id == peer && h.ssh_revision == revision)
        })
        .cloned()
        .context("No current SSH assignment")?;
    let target = spec.target_ip;
    let parent = Parent {
        spec: Arc::new(spec),
        assignments: dir.assignments.clone(),
        stop: dir.stop.clone(),
    };
    ensure!(
        parent.authority().is_some(),
        "Virtual host assignment expired"
    );
    let mut interfaces = dir.interfaces.clone();
    let sources = interfaces.borrow_and_update().clone();
    let (stream, route_guard): (_, Option<SendPermit>) = match Lan::direct(target, &sources)? {
        Some(lan) => (lan.tcp(port).await?, None),
        #[cfg(target_os = "linux")]
        None if !sources.is_empty() => {
            let (stream, guard) = Lan::routed_ssh(target, &sources, port).await?;
            (stream, Some(guard))
        }
        None => anyhow::bail!("virtual host LAN is unavailable"),
    };
    // A change of interface generation invalidates this source-pinned connection.
    let guard = SendPermit::new(move || {
        parent.authority().is_some()
            && matches!(interfaces.has_changed(), Ok(false))
            && route_guard.as_ref().is_none_or(SendPermit::valid)
    });
    ensure!(
        guard.valid(),
        "Virtual SSH authority expired during connection"
    );
    Ok((stream, guard))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn only_current_bound_assignment_can_open_a_provider_socket() -> Result<()> {
        let workspace = "01".repeat(12);
        let provider = "02".repeat(12);
        let child = format!("{workspace}:{}", "03".repeat(12));
        let revision = "04".repeat(32);
        let private = Profile {
            server: "https://ssh-fixture.invalid".into(),
            peer_id: format!("{workspace}:{provider}"),
            workspace,
            token: "fixture".into(),
            account_email: None,
            fallback_servers: Vec::new(),
            allow_insecure_http_for_tests: false,
        };
        let spec = Spec {
            peer_id: child.clone(),
            ssh_revision: revision.clone(),
            token: "fixture".repeat(8),
            target_ip: "192.168.150.12".parse()?,
        };
        let (set, assignments) = watch::channel(None);
        let (_interfaces, sources) = watch::channel(Vec::new());
        let stop = CancellationToken::new();
        let _live = publish(&private, sources, assignments, stop.clone());
        let public = private.control_profile();
        assert_eq!(
            ssh_target(&public, &child, &revision, 22)
                .await
                .err()
                .unwrap()
                .to_string(),
            "No current SSH assignment"
        );
        let expires = chrono::Utc::now() + chrono::Duration::seconds(20);
        set.send_replace(Some(Authority::new(
            vec![spec],
            authority_event::request_start(None)?,
            expires,
        )));
        assert_eq!(
            ssh_target(&public, &child, "obsolete", 22)
                .await
                .err()
                .unwrap()
                .to_string(),
            "No current SSH assignment"
        );
        assert_eq!(
            ssh_target(&public, &child, &revision, 22)
                .await
                .err()
                .unwrap()
                .to_string(),
            "virtual host LAN is unavailable"
        );
        stop.cancel();
        assert_eq!(
            ssh_target(&public, &child, &revision, 22)
                .await
                .err()
                .unwrap()
                .to_string(),
            "Virtual host assignment expired"
        );
        Ok(())
    }
}
