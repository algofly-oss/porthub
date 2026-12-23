use anyhow::Result;
use porthub_api::{config::Config, App};
use std::sync::Arc;

// Use the container's available parallelism unless TOKIO_WORKER_THREADS is set.
#[tokio::main]
async fn main() -> Result<()> {
    if porthub_runtime::report_worker_count() {
        return Ok(());
    }
    let mut arguments = std::env::args_os().skip(1);
    let check = match arguments.next() {
        None => false,
        Some(argument) if argument == "--check-config" => true,
        Some(argument) if argument == "--private-continuity" => {
            let action=arguments.next().and_then(|v|v.into_string().ok()).unwrap_or_default();
            anyhow::ensure!(matches!(action.as_str(),"status"|"enable"|"disable") && arguments.next().is_none(),
                "Usage: porthub-api --private-continuity status|enable|disable");
            let config=Config::load()?;
            let client=mongodb::Client::with_uri_str(&config.mongo_uri).await?;
            let database=client.database(&config.mongo_database);
            let status=porthub_api::fleet_command(&App::new(config,database),&action).await?;
            println!("{}",serde_json::to_string(&status)?);
            return Ok(());
        }
        #[cfg(unix)]
        Some(argument) if argument == "--migrate-terminal-shares" => {
            let socket = arguments.next().map(std::path::PathBuf::from).ok_or_else(|| anyhow::anyhow!("Missing source API socket"))?;
            anyhow::ensure!(arguments.next().is_none(), "Usage: porthub-api --migrate-terminal-shares UNIX_SOCKET");
            let config = Config::load()?;
            let client = mongodb::Client::with_uri_str(&config.mongo_uri).await?;
            let database = client.database(&config.mongo_database);
            let count = porthub_api::registered_ssh::migrate_shares(&App::new(config, database), &socket).await?;
            println!("Verified {count} terminal share recovery records. Existing guest browsers may need to enter the password once after this upgrade.");
            return Ok(());
        }
        Some(argument) if argument == "--check-artifacts" => {
            let root = arguments
                .next()
                .map(std::path::PathBuf::from)
                .ok_or_else(|| {
                    anyhow::anyhow!("Usage: porthub-api --check-artifacts DIRECTORY VERSION")
                })?;
            let version = arguments
                .next()
                .and_then(|value| value.into_string().ok())
                .ok_or_else(|| {
                    anyhow::anyhow!("Usage: porthub-api --check-artifacts DIRECTORY VERSION")
                })?;
            anyhow::ensure!(
                arguments.next().is_none(),
                "Usage: porthub-api --check-artifacts DIRECTORY VERSION"
            );
            let releases = porthub_api::artifacts::verify_complete(&root, &version).await?;
            println!(
                "{}",
                serde_json::to_string(&serde_json::json!({"version":version,"releases":releases}))?
            );
            return Ok(());
        }
        Some(argument) if argument == "--help" || argument == "-h" => {
            println!("Usage: porthub-api [--check-config | --check-artifacts DIRECTORY VERSION | --private-continuity status|enable|disable]\n\n--check-config  Validate current database configuration without starting or modifying services\n--check-artifacts  Validate the complete image release without database or network access\n--private-continuity  Read or rotate the private TCP continuity fleet epoch");
            return Ok(());
        }
        _ => anyhow::bail!("Usage: porthub-api [--check-config]"),
    };
    anyhow::ensure!(
        arguments.next().is_none(),
        "Usage: porthub-api [--check-config]"
    );
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .init();
    let config = Config::load()?;
    if check {
        let client = mongodb::Client::with_uri_str(&config.mongo_uri).await?;
        let database = client.database(&config.mongo_database);
        let app = App::new(config, database);
        porthub_api::private_migration_mode::startup_check(&app).await.map_err(|e|anyhow::anyhow!("private migration preflight failed: {}",e.detail))?;
        let report = porthub_api::generated::preflight(&app)
            .await
            .map_err(|error| anyhow::anyhow!("configuration preflight failed: {}", error.detail))?;
        println!("{}", serde_json::to_string(&report)?);
        return Ok(());
    }
    let tcp_address = config.listen.clone();
    let app = Arc::new(App::connect(config).await?);
    porthub_api::registered_ssh::maintain_shares(&app);
    porthub_api::private_migration_mode::startup_check(&app).await.map_err(|e|anyhow::anyhow!("private migration preflight failed: {}",e.detail))?;
    porthub_api::inventory_query::ensure_indexes(&app)
        .await
        .map_err(|e| anyhow::anyhow!("inventory index initialization failed: {}", e.detail))?;
    if !matches!(
        tokio::time::timeout(
            std::time::Duration::from_secs(5),
            porthub_api::routes::dns_rules::remove_address_overrides(&app)
        )
        .await,
        Ok(Ok(()))
    ) {
        tracing::warn!(
            "Retired DNS address settings could not be cleaned; only blocking rules will be served"
        );
    }

    porthub_api::enrollment_ticket::initialize(&app)
        .await
        .map_err(|error| anyhow::anyhow!("bootstrap initialization failed: {}", error.detail))?;
    porthub_api::status_monitor::initialize(&app, mongodb::bson::DateTime::now())
        .await
        .map_err(|error| {
            anyhow::anyhow!("status monitor initialization failed: {}", error.detail)
        })?;
    porthub_api::machine_delete::initialize(&app)
        .await
        .map_err(|error| {
            anyhow::anyhow!("deletion queue initialization failed: {}", error.detail)
        })?;
    porthub_api::generated::initialize(&app)
        .await
        .map_err(|error| {
            anyhow::anyhow!("native startup reconciliation failed: {}", error.detail)
        })?;
    let discovery = app.clone();
    let refresh = tokio::spawn(async move {
        if discovery.config.gateway_advertised_url.is_some() {
            std::future::pending::<()>().await;
        }
        loop {
            let origin = discovery
                .gateway_origin
                .get(
                    &discovery.http,
                    &discovery.config.gateway_ip_sources,
                    discovery.config.gateway_public_ip.as_deref(),
                )
                .await;
            let delay = origin
                .map(|value| value.refresh_after_seconds)
                .unwrap_or(30)
                .max(1);
            tokio::time::sleep(std::time::Duration::from_secs(delay)).await;
        }
    });
    let (activity_stop, activity_stopping) = tokio::sync::watch::channel(false);
    #[cfg(feature="private-sparse")]
    let private_recovery=tokio::spawn(porthub_api::private_renumber::worker::run(app.clone(),activity_stop.subscribe()));

    let activity = app.config.web_activity_log_path.clone().map(|path| {
        let app = app.clone();
        tokio::spawn(async move {
            if let Err(error) = porthub_api::web_activity::run(app, path, activity_stopping).await {
                tracing::error!(%error,"web activity worker stopped");
            }
        })
    });
    let firewall = app.firewall.as_ref().map(|_| {
        tokio::spawn(porthub_api::firewall::run(
            app.clone(),
            activity_stop.subscribe(),
        ))
    });
    let firewall_history = app.firewall.as_ref().map(|_| tokio::spawn(porthub_api::firewall_history::run(app.clone(), activity_stop.subscribe())));
    let connection_refresh = tokio::spawn(porthub_api::connection_refresh::run(
        app.clone(),
        activity_stop.subscribe(),
    ));
    let machine_delete = tokio::spawn(porthub_api::machine_delete::run(
        app.clone(),
        activity_stop.subscribe(),
    ));
    let status_monitor = tokio::spawn(porthub_api::status_monitor::run(
        app.clone(),
        activity_stop.subscribe(),
    ));
    let offline_digest = tokio::spawn(porthub_api::status_monitor::run_digest(
        app.clone(),
        activity_stop.subscribe(),
    ));
    let instant_alerts = tokio::spawn(porthub_api::status_monitor::run_alerts(
        app.clone(),
        activity_stop.subscribe(),
    ));
    let image_maintenance = tokio::spawn(porthub_api::image_storage::maintenance(app.clone(), activity_stop.subscribe()));
    let realtime = app.clone();
    let router = porthub_api::router(app);
    let shutdown = realtime.clone();
    let shutdown = async move { porthub_runtime::shutdown_signal().await; shutdown.file_relay.close(); };
    let api_socket = std::env::var_os("PORTHUB_API_SOCKET").map(std::path::PathBuf::from);
    let ssh_socket = porthub_runtime::socket::forward_ssh_path(api_socket.as_deref());
    let _forward_recovery=tokio::spawn(porthub_api::port_forward_bridge::run(realtime.clone(),activity_stop.subscribe()));
    let ssh_app = realtime.clone();
    let ssh_stop = activity_stop.subscribe();
    let broker = async move {
        if let Some(socket) = ssh_socket {
            porthub_api::port_forward_auth::listen(ssh_app, &socket, ssh_stop).await
        } else {
            std::future::pending::<anyhow::Result<()>>().await
        }
    };
    let http = async { if let Some(path) = std::env::var_os("PORTHUB_API_SOCKET") {
        let (listener, _lease) = porthub_runtime::socket::bind(std::path::Path::new(&path)).await?;
        tracing::info!("native API listening on internal Unix socket");
        axum::serve(listener, router)
            .with_graceful_shutdown(shutdown)
            .await?
    } else {
        let listener = tokio::net::TcpListener::bind(&tcp_address).await?;
        tracing::info!(listen = %tcp_address, "native API listening");
        let router = router.layer(axum::middleware::from_fn(|mut req: axum::extract::Request, next: axum::middleware::Next| async move {
            porthub_runtime::web_activity::ClientIp::normalize(&mut req);
            next.run(req).await
        }));
        axum::serve(listener, router.into_make_service_with_connect_info::<std::net::SocketAddr>())
            .with_graceful_shutdown(shutdown)
            .await?
    }
    Ok::<(), anyhow::Error>(())
    };
    tokio::pin!(broker);
    let result = tokio::select! {
        result = porthub_api::peer_forward::inference::listen(realtime.clone()) => result,
        result = http => result,
        result = &mut broker => {
            result?;
            anyhow::bail!("forwarding broker exited unexpectedly");
        }
    };
    realtime.file_relay.close();
    realtime.realtime.close().await;
    refresh.abort();
    let _ = activity_stop.send(true);
    if porthub_runtime::socket::forward_ssh_path(api_socket.as_deref()).is_some() {
        broker.await?;
    }
    #[cfg(feature="private-sparse")]
    private_recovery.await?;

    if let Some(activity) = activity {
        activity.await?;
    }
    if let Some(firewall) = firewall {
        firewall.await?;
    }
    if let Some(history) = firewall_history { history.await?; }
    image_maintenance.await?;
    connection_refresh.await?;
    machine_delete.await?;
    status_monitor.await?;
    offline_digest.await?;
    instant_alerts.await?;
    result?;
    Ok(())
}
