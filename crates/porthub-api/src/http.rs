use axum::{
    extract::Request,
    http::{header, HeaderValue, Method, StatusCode},
    middleware::Next,
    response::{IntoResponse, Response},
};

pub async fn private_api_cache(request: Request, next: Next) -> Response {
    let api = request.uri().path() == "/api" || request.uri().path().starts_with("/api/");
    let mut response = next.run(request).await;
    if api {
        response
            .headers_mut()
            .entry(header::CACHE_CONTROL)
            .or_insert(HeaderValue::from_static("private, no-store"));
    }
    response
}

fn origin(value: &str) -> Option<url::Origin> {
    let url = url::Url::parse(value).ok()?;
    (matches!(url.scheme(),"https"|"http") && url.host().is_some() && url.username().is_empty()
        && url.password().is_none() && url.query().is_none() && url.fragment().is_none()
        && url.path()=="/").then(||url.origin())
}

pub async fn cors(axum::extract::State(app): axum::extract::State<std::sync::Arc<crate::App>>,
    request: Request, next: Next) -> Response {
    let unsafe_method = !matches!(*request.method(), Method::GET | Method::HEAD | Method::OPTIONS);
    let Some(raw_origin) = request.headers().get(header::ORIGIN).cloned() else {
        // Native clients do not send browser metadata. A browser announcing
        // a cross-site mutation must supply a matching Origin.
        if unsafe_method && request.headers().get("sec-fetch-site").is_some_and(|h| h=="cross-site") {
            return StatusCode::FORBIDDEN.into_response();
        }
        return next.run(request).await;
    };
    let incoming = raw_origin.to_str().ok().and_then(origin);
    let configured = incoming.as_ref().is_some_and(|source| {
        std::iter::once(&app.config.public_base_url).chain(app.config.tunnel_fallback_base_urls.iter())
            .any(|base| url::Url::parse(base).is_ok_and(|u| u.origin()==*source))
    });
    let same = request.headers().get(header::HOST).and_then(|v|v.to_str().ok()).is_some_and(|host| {
        let scheme = request.headers().get("x-forwarded-proto").and_then(|v|v.to_str().ok()).unwrap_or("http");
        incoming.is_some() && origin(&format!("{scheme}://{host}")) == incoming
    });
    let preflight = request.method()==Method::OPTIONS && request.headers().contains_key(header::ACCESS_CONTROL_REQUEST_METHOD);
    if !configured && !same {
        let socket = request.headers().contains_key(header::UPGRADE) || request.uri().path().starts_with("/socket.io/");
        if preflight || unsafe_method || socket {return StatusCode::FORBIDDEN.into_response()}
        let mut response = next.run(request).await;
        response.headers_mut().remove(header::ACCESS_CONTROL_ALLOW_ORIGIN);
        response.headers_mut().remove(header::ACCESS_CONTROL_ALLOW_CREDENTIALS);
        response.headers_mut().append(header::VARY,HeaderValue::from_static("Origin"));
        return response;
    }
    if request.uri().path().starts_with("/socket.io/") { return next.run(request).await; }
    let requested_headers = request
        .headers()
        .get(header::ACCESS_CONTROL_REQUEST_HEADERS)
        .cloned();
    let mut response = if preflight {
        StatusCode::OK.into_response()
    } else {
        next.run(request).await
    };
    let headers = response.headers_mut();
    headers.insert(header::ACCESS_CONTROL_ALLOW_ORIGIN, raw_origin);
    headers.insert(
        header::ACCESS_CONTROL_ALLOW_CREDENTIALS,
        HeaderValue::from_static("true"),
    );
    headers.append(header::VARY, HeaderValue::from_static("Origin"));
    if preflight {
        headers.insert(
            header::ACCESS_CONTROL_ALLOW_METHODS,
            HeaderValue::from_static("DELETE, GET, HEAD, OPTIONS, PATCH, POST, PUT"),
        );
        headers.insert(
            header::ACCESS_CONTROL_MAX_AGE,
            HeaderValue::from_static("600"),
        );
        if let Some(value) = requested_headers {
            headers.insert(header::ACCESS_CONTROL_ALLOW_HEADERS, value);
        }
    }
    response
}

#[cfg(test)]
mod cache_tests {
    use super::*;
    use axum::{body::Body, routing::get, Router};
    use tower::ServiceExt;

    #[tokio::test]
    async fn api_responses_are_not_cached_and_explicit_stream_policies_are_preserved() {
        let app = Router::new()
            .route("/api/inventory", get(|| async { "live inventory" }))
            .route(
                "/api/stream",
                get(|| async {
                    (
                        [(header::CACHE_CONTROL, "private, no-store, no-transform")],
                        "stream",
                    )
                }),
            )
            .route("/asset.js", get(|| async { "asset" }))
            .layer(axum::middleware::from_fn(private_api_cache));
        for (path, expected) in [
            ("/api/inventory", Some("private, no-store")),
            ("/api/stream", Some("private, no-store, no-transform")),
            ("/asset.js", None),
        ] {
            let response = app
                .clone()
                .oneshot(Request::builder().uri(path).body(Body::empty()).unwrap())
                .await
                .unwrap();
            assert_eq!(
                response
                    .headers()
                    .get(header::CACHE_CONTROL)
                    .map(|value| value.to_str().unwrap()),
                expected
            );
        }
    }
}
