//! The body ceiling and the request timeout (`request_limits.rs`).
//!
//! The router tests use a stand-alone router with the same middleware so a handler can count its
//! calls and sleep; the full-app tests send real requests to real routes.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::{
    body::{Body, Bytes},
    extract::State,
    http::{header, Method, Request, StatusCode},
    middleware,
    response::Response,
    routing::{get, post},
    Router,
};
use futures_util::StreamExt;
use lullaby_common::config::ServerConfig;
use serde_json::json;
use tower::ServiceExt;

use crate::request_limits::{request_limits, RequestLimits};
use crate::test_support::{app_for, request, send, test_app, test_state_with};

fn server(timeout_secs: u64, body: usize) -> ServerConfig {
    ServerConfig {
        host: "127.0.0.1".into(),
        port: 0,
        request_timeout_secs: timeout_secs,
        max_body_bytes: body,
    }
}

/// A router with the middleware and three handlers: `/echo` counts calls and returns the body
/// length, `/slow` sleeps past the timeout, `/stream` sends its head at once and its body over
/// several times the timeout.
fn router(timeout_secs: u64, body: usize, calls: Arc<AtomicUsize>) -> Router {
    let limits = Arc::new(RequestLimits::from_config(&server(timeout_secs, body)));
    Router::new()
        .route(
            "/echo",
            post(
                |State(calls): State<Arc<AtomicUsize>>, bytes: Bytes| async move {
                    calls.fetch_add(1, Ordering::SeqCst);
                    bytes.len().to_string()
                },
            ),
        )
        .route(
            "/slow",
            get(|| async {
                tokio::time::sleep(Duration::from_secs(5)).await;
                "late"
            }),
        )
        .route(
            "/stream",
            get(|| async {
                let stream = futures_util::stream::unfold(0u8, |n| async move {
                    if n == 4 {
                        return None;
                    }
                    tokio::time::sleep(Duration::from_millis(600)).await;
                    Some((
                        Ok::<_, std::io::Error>(Bytes::from(format!("row{n}\n"))),
                        n + 1,
                    ))
                });
                Response::builder()
                    .header(header::CONTENT_TYPE, "text/csv")
                    .body(Body::from_stream(stream))
                    .expect("response")
            }),
        )
        .with_state(calls)
        .layer(middleware::from_fn_with_state(limits, request_limits))
}

fn post_bytes(uri: &str, len: usize) -> Request<Body> {
    Request::builder()
        .method(Method::POST)
        .uri(uri)
        .body(Body::from(vec![b'a'; len]))
        .expect("request")
}

async fn read(res: Response) -> (StatusCode, serde_json::Value) {
    let status = res.status();
    let bytes = axum::body::to_bytes(res.into_body(), 1 << 20)
        .await
        .expect("body");
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null),
    )
}

#[tokio::test]
async fn a_body_over_the_limit_is_413_with_the_error_body_and_the_handler_never_runs() {
    let calls = Arc::new(AtomicUsize::new(0));
    let app = router(30, 2048, calls.clone());
    let res = app
        .clone()
        .oneshot(post_bytes("/echo", 2049))
        .await
        .expect("response");
    assert_eq!(res.headers()[header::CONTENT_TYPE], "application/json");
    let (status, body) = read(res).await;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(body["error"], "payload_too_large");
    assert!(body["message"].as_str().is_some_and(|m| !m.is_empty()));
    assert_eq!(calls.load(Ordering::SeqCst), 0, "the handler never ran");
}

#[tokio::test]
async fn a_chunked_body_over_the_limit_is_413_without_a_content_length() {
    let calls = Arc::new(AtomicUsize::new(0));
    let app = router(30, 2048, calls.clone());
    let chunks = futures_util::stream::iter(
        (0..8).map(|_| Ok::<_, std::io::Error>(Bytes::from(vec![b'a'; 512]))),
    );
    let req = Request::builder()
        .method(Method::POST)
        .uri("/echo")
        .body(Body::from_stream(chunks))
        .expect("request");
    let (status, body) = read(app.oneshot(req).await.expect("response")).await;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(body["error"], "payload_too_large");
    assert_eq!(calls.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn a_body_at_the_limit_still_works() {
    let calls = Arc::new(AtomicUsize::new(0));
    let app = router(30, 2048, calls.clone());
    let res = app
        .oneshot(post_bytes("/echo", 2048))
        .await
        .expect("response");
    assert_eq!(res.status(), StatusCode::OK);
    assert_eq!(calls.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn a_handler_slower_than_the_timeout_is_408_with_the_error_body() {
    let app = router(1, 2048, Arc::new(AtomicUsize::new(0)));
    let started = Instant::now();
    let res = app
        .oneshot(
            Request::builder()
                .uri("/slow")
                .body(Body::empty())
                .expect("request"),
        )
        .await
        .expect("response");
    let (status, body) = read(res).await;
    assert_eq!(status, StatusCode::REQUEST_TIMEOUT);
    assert_eq!(body["error"], "request_timeout");
    assert!(
        started.elapsed() < Duration::from_secs(3),
        "cut at the timeout, not at the handler"
    );
}

#[tokio::test]
async fn a_slow_upload_is_cut_at_the_timeout_and_the_handler_never_runs() {
    let calls = Arc::new(AtomicUsize::new(0));
    let app = router(1, 2048, calls.clone());
    let trickle = futures_util::stream::unfold(0u8, |n| async move {
        tokio::time::sleep(Duration::from_millis(700)).await;
        (n < 10).then(|| (Ok::<_, std::io::Error>(Bytes::from_static(b"a")), n + 1))
    });
    let req = Request::builder()
        .method(Method::POST)
        .uri("/echo")
        .body(Body::from_stream(trickle))
        .expect("request");
    let (status, body) = read(app.oneshot(req).await.expect("response")).await;
    assert_eq!(status, StatusCode::REQUEST_TIMEOUT);
    assert_eq!(body["error"], "request_timeout");
    assert_eq!(calls.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn a_streamed_response_is_not_cut_by_the_timeout() {
    // The timeout is 1 s; the body takes about 2.4 s after a head that comes at once.
    let app = router(1, 2048, Arc::new(AtomicUsize::new(0)));
    let started = Instant::now();
    let res = app
        .oneshot(
            Request::builder()
                .uri("/stream")
                .body(Body::empty())
                .expect("request"),
        )
        .await
        .expect("response");
    assert_eq!(res.status(), StatusCode::OK);
    assert!(
        started.elapsed() < Duration::from_millis(500),
        "the head does not wait for the body"
    );
    let mut body = res.into_body().into_data_stream();
    let mut text = String::new();
    while let Some(chunk) = body.next().await {
        text.push_str(std::str::from_utf8(&chunk.expect("chunk")).expect("utf8"));
    }
    assert_eq!(text, "row0\nrow1\nrow2\nrow3\n");
    assert!(
        started.elapsed() > Duration::from_millis(2000),
        "the body outlived the timeout"
    );
}

#[tokio::test]
async fn an_ordinary_route_refuses_a_body_over_the_default_limit() {
    let app = test_app().await;
    let big = json!({ "email": "a@example.invalid", "password": "x".repeat(70 * 1024) });
    let res = crate::test_support::request_json(&app, Method::POST, "/login", &big).await;
    assert_eq!(res.status, StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(res.json()["error"], "payload_too_large");
    // A small body reaches the handler, which answers for itself.
    let small = json!({ "email": "a@example.invalid", "password": "wrong-password" });
    let res = crate::test_support::request_json(&app, Method::POST, "/login", &small).await;
    assert_ne!(res.status, StatusCode::PAYLOAD_TOO_LARGE);
}

#[tokio::test]
async fn the_saml_response_route_takes_more_than_the_default() {
    let app = test_app().await;
    // 100 KiB of form body: over the 64 KiB default, under a SAML response's own ceiling.
    let form = format!("SAMLResponse={}&RelayState=x", "A".repeat(100 * 1024));
    let req = Request::builder()
        .method(Method::POST)
        .uri("/sso/saml/no-such-org/acs")
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(Body::from(form.clone()))
        .expect("request");
    let res = send(&app, req).await;
    assert_ne!(res.status, StatusCode::PAYLOAD_TOO_LARGE, "{}", res.text());
    // Over its own ceiling it is refused.
    let huge = format!("SAMLResponse={}", "A".repeat(1024 * 1024));
    let req = Request::builder()
        .method(Method::POST)
        .uri("/sso/saml/no-such-org/acs")
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(Body::from(huge))
        .expect("request");
    assert_eq!(send(&app, req).await.status, StatusCode::PAYLOAD_TOO_LARGE);
}

#[tokio::test]
async fn the_configured_default_applies_and_a_bigger_route_keeps_its_own() {
    let state = test_state_with(|c| c.server.max_body_bytes = 1024).await;
    let app = app_for(state).await;
    let big = json!({ "email": "a@example.invalid", "password": "x".repeat(2048) });
    let res = crate::test_support::request_json(&app, Method::POST, "/login", &big).await;
    assert_eq!(res.status, StatusCode::PAYLOAD_TOO_LARGE);
    let form = format!("SAMLResponse={}", "A".repeat(100 * 1024));
    let req = Request::builder()
        .method(Method::POST)
        .uri("/sso/saml/no-such-org/acs")
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(Body::from(form))
        .expect("request");
    assert_ne!(send(&app, req).await.status, StatusCode::PAYLOAD_TOO_LARGE);
    // GET with no body is untouched.
    assert_eq!(
        request(&app, Method::GET, "/health").await.status,
        StatusCode::OK
    );
}
