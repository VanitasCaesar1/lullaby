//! A suspended account must not get a new access token from the refresh grant
//! at `/token`, the path every app uses (nobody calls `/refresh`).
//!
//! Needs `LULLABY_TEST_DATABASE_URL`; skipped otherwise.

use axum::{
    body::Body,
    http::{header, Method, Request, StatusCode},
};
use chrono::{Duration, Utc};
use lullaby_common::{OAuthClient, Session, User, UserStatus};
use lullaby_core::JwtService;

use crate::test_support::{app_for, send, test_database_url, test_state};

#[tokio::test(flavor = "multi_thread")]
async fn suspended_user_cannot_refresh_at_the_token_endpoint() {
    if test_database_url().is_none() {
        return;
    }
    let state = test_state().await;
    let app = app_for(state.clone()).await;

    let mut user = User::new(
        format!("susp-{}@example.invalid", uuid::Uuid::new_v4()),
        String::new(),
    );
    user.status = UserStatus::Active;
    state.storage.users().create(&user).await.unwrap();

    let client_id = format!("susp-client-{}", uuid::Uuid::new_v4().simple());
    state
        .storage
        .clients()
        .upsert(&OAuthClient::new(
            client_id.clone(),
            "Suspension test client".into(),
            vec![],
            vec!["openid".into()],
        ))
        .await
        .unwrap();

    let refresh = state.jwt_service.create_refresh_token();
    let mut session = Session::new(
        user.id,
        JwtService::hash_refresh_token(&refresh),
        Utc::now() + Duration::days(1),
    );
    session.client_id = Some(client_id.clone());
    state.storage.sessions().create(&session).await.unwrap();

    let body_for = |token: &str| {
        format!(
            "grant_type=refresh_token&refresh_token={}&client_id={client_id}",
            urlencoding::encode(token)
        )
    };
    let post = |body: String| {
        Request::builder()
            .method(Method::POST)
            .uri("/token")
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(Body::from(body))
            .expect("valid request")
    };

    // Active: the grant works and rotates the token.
    let ok = send(&app, post(body_for(&refresh))).await;
    assert_eq!(ok.status, StatusCode::OK, "{}", ok.text());
    let rotated = ok.json()["refresh_token"]
        .as_str()
        .expect("rotated refresh token")
        .to_string();

    // Suspend, then the fresh refresh token is refused with the middleware's fixed reason.
    let mut suspended = state.storage.users().get(user.id).await.unwrap().unwrap();
    suspended.status = UserStatus::Suspended;
    state
        .storage
        .users()
        .set_status(suspended.id, suspended.status)
        .await
        .unwrap();

    let refused = send(&app, post(body_for(&rotated))).await;
    assert_eq!(refused.status, StatusCode::FORBIDDEN, "{}", refused.text());
    assert_eq!(refused.json()["error"], "account_suspended");

    let _ = state.storage.sessions().delete_all_for_user(user.id).await;
    let _ = state.storage.users().delete(user.id).await;
    let _ = state.storage.clients().delete(&client_id).await;
}

/// The authorization-code grant: a code issued while the account was active is spent for
/// nothing once the account is suspended or retired (`invalid_grant`, RFC 6749 section 5.2), and
/// no session row is created.
#[tokio::test(flavor = "multi_thread")]
async fn suspended_user_cannot_redeem_an_authorization_code() {
    if test_database_url().is_none() {
        return;
    }
    let state = test_state().await;
    let app = app_for(state.clone()).await;

    let client_id = format!("susp-code-client-{}", uuid::Uuid::new_v4().simple());
    let redirect = "https://app.example.invalid/cb";
    let client = OAuthClient::new(
        client_id.clone(),
        "Suspension code test client".into(),
        vec![redirect.into()],
        vec!["openid".into(), "offline_access".into()],
    )
    .as_first_party();
    state.storage.clients().upsert(&client).await.unwrap();
    state.jwt_service.add_expected_audience(&client_id);

    for status in [UserStatus::Suspended, UserStatus::Deleted] {
        let user = User::new(
            format!("susp-{}@example.invalid", uuid::Uuid::new_v4()),
            String::new(),
        );
        state.storage.users().create(&user).await.unwrap();

        let (verifier, challenge) = crate::handlers::sso_binding_tests::pkce();
        let code = format!("code-{}", uuid::Uuid::new_v4().simple());
        let now = Utc::now();
        state
            .storage
            .codes()
            .create(&lullaby_common::AuthorizationCode {
                code: code.clone(),
                client_id: client_id.clone(),
                user_id: user.id,
                redirect_uri: redirect.into(),
                scopes: vec!["openid".into(), "offline_access".into()],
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

        state
            .storage
            .users()
            .set_status(user.id, status)
            .await
            .unwrap();

        let req = Request::builder()
            .method(Method::POST)
            .uri("/token")
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(Body::from(format!(
                "grant_type=authorization_code&code={code}&client_id={client_id}&redirect_uri={}&code_verifier={verifier}",
                urlencoding::encode(redirect)
            )))
            .expect("valid request");
        let res = send(&app, req).await;
        assert_eq!(
            res.status,
            StatusCode::BAD_REQUEST,
            "{status:?}: {}",
            res.text()
        );
        assert_eq!(res.json()["error"], "invalid_grant", "{status:?}");
        assert!(res.json().get("access_token").is_none());
        assert!(res.json().get("refresh_token").is_none());
        let sessions = state.storage.sessions().get_by_user(user.id).await.unwrap();
        assert!(sessions.is_empty(), "{status:?}: no session row");
    }
    let _ = state.storage.clients().delete(&client_id).await;
}
