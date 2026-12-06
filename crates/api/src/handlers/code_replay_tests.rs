//! An authorization code used twice means it leaked (RFC 6749 section 4.1.2): the second exchange
//! is `invalid_grant` and what the first exchange issued is revoked.
//!
//! DB-backed: returns at once without `LULLABY_TEST_DATABASE_URL`.

use axum::{
    body::Body,
    http::{header, Method, Request, StatusCode},
    Router,
};
use chrono::{Duration, Utc};
use lullaby_common::{AuthorizationCode, User, UserRole, UserStatus};
use serde_json::{json, Value};
use uuid::Uuid;

use crate::middleware::suspension_tests::make_user;
use crate::test_http::{
    with_clients, TEST_NATIVE_CLIENT, TEST_NATIVE_REDIRECT, TEST_WEB_CLIENT, TEST_WEB_SECRET,
};
use crate::test_support::{app_for, send, test_database_url, test_state, TestResponse};
use crate::AppState;

async fn post_form(app: &Router, uri: &str, body: &[(&str, &str)]) -> TestResponse {
    let encoded = body
        .iter()
        .map(|(k, v)| format!("{k}={}", urlencoding::encode(v)))
        .collect::<Vec<_>>()
        .join("&");
    let req = Request::builder()
        .method(Method::POST)
        .uri(uri)
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(Body::from(encoded))
        .unwrap();
    send(app, req).await
}

/// Store a fresh code for `user` and return it with its PKCE verifier.
async fn mint_code(state: &AppState, user: &User, scopes: &[&str]) -> (String, String) {
    let (verifier, challenge) = crate::handlers::sso_binding_tests::pkce();
    let now = Utc::now();
    let code = format!("code-{}", Uuid::new_v4().simple());
    state
        .storage
        .codes()
        .create(&AuthorizationCode {
            code: code.clone(),
            client_id: TEST_NATIVE_CLIENT.into(),
            user_id: user.id,
            redirect_uri: TEST_NATIVE_REDIRECT.into(),
            scopes: scopes.iter().map(|s| s.to_string()).collect(),
            code_challenge: Some(challenge),
            code_challenge_method: Some("S256".into()),
            nonce: None,
            created_at: now,
            expires_at: now + Duration::seconds(120),
            used: false,
            amr: vec!["pwd".into()],
            acr: None,
            auth_time: Some(now),
            sso_org_id: None,
        })
        .await
        .unwrap();
    (code, verifier)
}

async fn exchange(app: &Router, code: &str, verifier: &str) -> TestResponse {
    post_form(
        app,
        "/token",
        &[
            ("grant_type", "authorization_code"),
            ("code", code),
            ("redirect_uri", TEST_NATIVE_REDIRECT),
            ("client_id", TEST_NATIVE_CLIENT),
            ("code_verifier", verifier),
        ],
    )
    .await
}

async fn refresh(app: &Router, refresh_token: &str) -> TestResponse {
    post_form(
        app,
        "/token",
        &[
            ("grant_type", "refresh_token"),
            ("refresh_token", refresh_token),
            ("client_id", TEST_NATIVE_CLIENT),
        ],
    )
    .await
}

async fn introspect_active(app: &Router, token: &str) -> bool {
    let res = post_form(
        app,
        "/token/introspect",
        &[
            ("token", token),
            ("client_id", TEST_WEB_CLIENT),
            ("client_secret", TEST_WEB_SECRET),
        ],
    )
    .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    res.json()["active"] == json!(true)
}

const SCOPES: &[&str] = &["openid", "profile", "email", "offline_access"];

#[tokio::test(flavor = "multi_thread")]
async fn a_replayed_code_revokes_what_its_first_exchange_issued() {
    if test_database_url().is_none() {
        return;
    }
    let state = test_state().await;
    with_clients(&state).await;
    let app = app_for(state.clone()).await;
    let user = make_user(&state, UserStatus::Active, UserRole::User).await;

    let (code, verifier) = mint_code(&state, &user, SCOPES).await;
    let first = exchange(&app, &code, &verifier).await;
    assert_eq!(first.status, StatusCode::OK, "{}", first.text());
    let body: Value = first.json();
    let access = body["access_token"].as_str().unwrap().to_string();
    let refresh_token = body["refresh_token"].as_str().unwrap().to_string();
    assert!(introspect_active(&app, &access).await);

    let replay = exchange(&app, &code, &verifier).await;
    assert_eq!(replay.status, StatusCode::BAD_REQUEST);
    let replay_body: Value = replay.json();
    assert_eq!(replay_body["error"], "invalid_grant");

    // The replay is audited as a revocation of the grant.
    let rows = state
        .storage
        .audit()
        .get_user_audit_logs(user.id, 20)
        .await
        .unwrap();
    assert!(
        rows.iter()
            .any(|r| r.action == lullaby_common::AuditAction::TokenRevoked),
        "no audit row for the replay"
    );

    // Everything the first exchange issued is dead.
    assert!(!introspect_active(&app, &access).await);
    let res = refresh(&app, &refresh_token).await;
    assert_eq!(res.status, StatusCode::BAD_REQUEST, "{}", res.text());
}

#[tokio::test(flavor = "multi_thread")]
async fn a_replayed_code_without_offline_access_revokes_its_session() {
    if test_database_url().is_none() {
        return;
    }
    let state = test_state().await;
    with_clients(&state).await;
    let app = app_for(state.clone()).await;
    let user = make_user(&state, UserStatus::Active, UserRole::User).await;

    let (code, verifier) = mint_code(&state, &user, &["openid", "profile", "email"]).await;
    let first = exchange(&app, &code, &verifier).await;
    assert_eq!(first.status, StatusCode::OK, "{}", first.text());
    let body: Value = first.json();
    let access = body["access_token"].as_str().unwrap().to_string();
    assert!(introspect_active(&app, &access).await);

    assert_eq!(
        exchange(&app, &code, &verifier).await.status,
        StatusCode::BAD_REQUEST
    );
    assert!(!introspect_active(&app, &access).await);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_single_exchange_issues_tokens_that_keep_working() {
    if test_database_url().is_none() {
        return;
    }
    let state = test_state().await;
    with_clients(&state).await;
    let app = app_for(state.clone()).await;
    let user = make_user(&state, UserStatus::Active, UserRole::User).await;

    let (code, verifier) = mint_code(&state, &user, SCOPES).await;
    let first = exchange(&app, &code, &verifier).await;
    assert_eq!(first.status, StatusCode::OK, "{}", first.text());
    let body: Value = first.json();
    let access = body["access_token"].as_str().unwrap().to_string();
    let refresh_token = body["refresh_token"].as_str().unwrap().to_string();
    assert!(introspect_active(&app, &access).await);
    let res = refresh(&app, &refresh_token).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
}

#[tokio::test(flavor = "multi_thread")]
async fn two_concurrent_exchanges_of_one_code_give_exactly_one_success() {
    if test_database_url().is_none() {
        return;
    }
    let state = test_state().await;
    with_clients(&state).await;
    let app = app_for(state.clone()).await;
    let user = make_user(&state, UserStatus::Active, UserRole::User).await;

    let (code, verifier) = mint_code(&state, &user, SCOPES).await;
    let barrier = std::sync::Arc::new(tokio::sync::Barrier::new(2));
    let mut tasks = Vec::new();
    for _ in 0..2 {
        let (app, code, verifier, barrier) =
            (app.clone(), code.clone(), verifier.clone(), barrier.clone());
        tasks.push(tokio::spawn(async move {
            barrier.wait().await;
            exchange(&app, &code, &verifier).await.status
        }));
    }
    let mut statuses = Vec::new();
    for t in tasks {
        statuses.push(t.await.unwrap());
    }
    let ok = statuses.iter().filter(|s| **s == StatusCode::OK).count();
    let bad = statuses
        .iter()
        .filter(|s| **s == StatusCode::BAD_REQUEST)
        .count();
    assert_eq!((ok, bad), (1, 1), "{statuses:?}");
}
