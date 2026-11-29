//! SSH routing is explicit. Only the first hop is dialled by this gateway;
//! subsequent addresses are reached inside the preceding authenticated SSH hop.
use super::{client, test_connection::Trust, unavailable, vault};
use crate::{
    error::{ApiError, ApiResult},
    App,
};
use axum::http::StatusCode;
use mongodb::bson::oid::ObjectId;
use porthub_egress::BoxStream;
use russh::client::Handle;
use std::{sync::Arc, time::Duration};
use tokio::net::{lookup_host, TcpStream};

type Connection = Handle<client::Verify>;

pub(super) async fn connect(
    app: &Arc<App>,
    owner: ObjectId,
    hops: Vec<vault::Hop>,
    trust: Trust<'_>,
) -> ApiResult<(Connection, Vec<Connection>)> {
    if hops.is_empty() || hops.len() > 9 {
        return Err(ApiError::bad_request("Choose up to eight jump hosts."));
    }
    let mut jumps: Vec<Connection> = Vec::new();
    let mut current: Option<Connection> = None;
    for (position, hop) in hops.into_iter().enumerate() {
        let mut fallback = None;
        let socket: BoxStream = if let Some(binding) = hop.virtual_binding.as_ref() {
            if current.is_some() {
                return Err(ApiError::bad_request("A virtual host connects through its assigned provider. Use it as the first SSH endpoint."));
            }
            Box::new(crate::registered_ssh_transport::dial_virtual(app, owner, binding, hop.port).await?)
        } else if let Some(previous) = current.as_ref() {
            // Resolve on the jump host. Gateway DNS may not know a private name.
            let channel = tokio::time::timeout(
                Duration::from_secs(15),
                previous.channel_open_direct_tcpip(
                    hop.host.clone(),
                    u32::from(hop.port),
                    "127.0.0.1",
                    0,
                ),
            )
            .await
            .map_err(|_| jump_unavailable())?
            .map_err(|_| jump_unavailable())?;
            Box::new(channel.into_stream())
        } else if let Some(machine) = hop.machine_id {
            match crate::registered_ssh_transport::dial(app, owner, machine, hop.port).await {
                Ok(socket) => Box::new(socket),
                Err(error) if error.status == StatusCode::CONFLICT => {
                    let Some(routes) =
                        super::legacy::candidates(app, owner, machine, &hop.host, hop.port).await?
                    else {
                        return Err(error);
                    };
                    let mut selected = None;
                    for route in routes {
                        if let Ok(Ok(stream)) = tokio::time::timeout(
                            Duration::from_secs(4),
                            TcpStream::connect(route.address),
                        )
                        .await
                        {
                            stream.set_nodelay(true).map_err(|_| unavailable())?;
                            selected = Some(stream);
                            fallback = Some(route);
                            break;
                        }
                    }
                    Box::new(selected.ok_or_else(||ApiError::new(StatusCode::BAD_GATEWAY,"This agent has no SSH bridge or reachable SSH endpoint. Choose its reachable address, expose its SSH port, or update the agent."))?)
                }
                Err(error) => return Err(error),
            }
        } else {
            dial_network(&hop.host, hop.port).await?
        };
        let connection =
            client::authenticate(app, owner, &hop, trust, position, fallback, socket).await?;
        if let Some(previous) = current.replace(connection) {
            jumps.push(previous);
        }
    }
    Ok((current.ok_or_else(unavailable)?, jumps))
}

fn jump_unavailable() -> ApiError {
    ApiError::new(StatusCode::BAD_GATEWAY,
        "The jump host could not reach the next SSH address. Check its address, port and TCP forwarding permissions.")
}

async fn dial_network(host: &str, port: u16) -> ApiResult<BoxStream> {
    let resolved = tokio::time::timeout(Duration::from_secs(5), lookup_host((host, port)))
        .await
        .map_err(|_| unavailable())?
        .map_err(|_| {
            ApiError::bad_request("The SSH address could not be resolved from the gateway.")
        })?;
    // Connect by the checked address, so a second DNS answer cannot change the target.
    let addresses = resolved.take(16).collect::<Vec<_>>();
    let mut allowed = false;
    for address in addresses {
        if !porthub_egress::destination::permitted(address.ip(), true, &[]) {
            continue;
        }
        allowed = true;
        if let Ok(Ok(stream)) =
            tokio::time::timeout(Duration::from_secs(4), TcpStream::connect(address)).await
        {
            stream.set_nodelay(true).map_err(|_| unavailable())?;
            return Ok(Box::new(stream));
        }
    }
    if !allowed {
        return Err(ApiError::bad_request(
            "This address is reserved for local infrastructure. Select its registered machine, or reach the address through a jump host.",
        ));
    }
    Err(ApiError::new(
        StatusCode::BAD_GATEWAY,
        "Could not connect to the SSH address. Check the address, port and gateway reachability.",
    ))
}
