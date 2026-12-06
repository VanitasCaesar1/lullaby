//! Refresh tokens at `/token` and `/refresh`: one atomic claim per token, reuse revokes the
//! session family, a token belongs to the client it was issued to, and a refresh never widens the
//! original grant's scopes.
//!
//! Needs `LULLABY_TEST_DATABASE_URL`; skipped otherwise.

use axum::{
    body::Body,
    http::{header, Method, Request, StatusCode},
    Router,
};
use chrono::{Duration, Utc};
use lullaby_common::{OAuthClient, Session, TokenInfo, TokenType, User, UserStatus};
use lullaby_core::JwtService;

use crate::test_support::{
    app_for, request_json, send, test_database_url, test_state, TestResponse,
};
use crate::AppState;

const SECRET: &str = "s3cret-for-refresh-binding-tests";

struct Fixture {
    state: AppState,
    app: Router,
    user: User,
    client_id: String,
    refresh: String,
    session: Session,
}

impl Fixture {
    /// A user, a client (confidential when `confidential`) and a session holding a refresh token
    /// issued to that client with the scopes `openid profile`.
    async fn new(confidential: bool, record_token: bool) -> Fixture {
        let state = test_state().await;
        let app = app_for(state.clone()).await;
        let mut user = User::new(
            format!("refresh-binding-{}@example.invalid", uuid::Uuid::new_v4()),
            String::new(),
        );
        user.status = UserStatus::Active;
        state.storage.users().create(&user).await.unwrap();

        let client_id = new_client(&state, confidential).await;
        let refresh = state.jwt_service.create_refresh_token();
        let hash = JwtService::hash_refresh_token(&refresh);
        let mut session = Session::new(user.id, hash.clone(), Utc::now() + Duration::days(1));
        session.client_id = Some(client_id.clone());
        state.storage.sessions().create(&session).await.unwrap();
        if record_token {
            state
                .storage
                .tokens()
                .create(&TokenInfo {
                    token_hash: hash,
                    token_type: TokenType::Refresh,
                    client_id: client_id.clone(),
                    user_id: user.id,
                    scopes: vec!["openid".into(), "profile".into()],
                    created_at: Utc::now(),
                    expires_at: Utc::now() + Duration::days(1),
                    revoked: false,
                })
                .await
                .unwrap();
        }
        Fixture {
            state,
            app,
            user,
            client_id,
            refresh,
            session,
        }
    }

    async fn token(
        &self,
        client_id: &str,
        secret: Option<&str>,
        refresh: &str,
        scope: Option<&str>,
    ) -> TokenResponse {
        post_token(&self.app, client_id, secret, refresh, scope).await
    }

    async fn session_revoked(&self) -> bool {
        self.state
            .storage
            .sessions()
            .get(self.session.id)
            .await
            .unwrap()
            .map(|s| s.is_revoked)
            .unwrap_or(true)
    }

    async fn cleanup(self) {
        let _ = self
            .state
            .storage
            .sessions()
            .delete_all_for_user(self.user.id)
            .await;
        let _ = self.state.storage.users().delete(self.user.id).await;
        let _ = self.state.storage.clients().delete(&self.client_id).await;
    }
}

type TokenResponse = TestResponse;

async fn new_client(state: &AppState, confidential: bool) -> String {
    let client_id = format!("refresh-binding-{}", uuid::Uuid::new_v4().simple());
    let mut client = OAuthClient::new(
        client_id.clone(),
        "Refresh binding test client".into(),
        vec![],
        vec!["openid".into(), "profile".into(), "email".into()],
    );
    if confidential {
        client = client.with_secret(JwtService::hash_refresh_token(SECRET));
    }
    state.storage.clients().upsert(&client).await.unwrap();
    client_id
}

async fn post_token(
    app: &Router,
    client_id: &str,
    secret: Option<&str>,
    refresh: &str,
    scope: Option<&str>,
) -> TestResponse {
    let mut body = format!(
        "grant_type=refresh_token&refresh_token={}&client_id={client_id}",
        urlencoding::encode(refresh)
    );
    if let Some(secret) = secret {
        body.push_str(&format!("&client_secret={secret}"));
    }
    if let Some(scope) = scope {
        body.push_str(&format!("&scope={}", urlencoding::encode(scope)));
    }
    send(
        app,
        Request::builder()
            .method(Method::POST)
            .uri("/token")
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(Body::from(body))
            .expect("valid request"),
    )
    .await
}

#[tokio::test(flavor = "multi_thread")]
async fn concurrent_refreshes_of_one_token_let_exactly_one_through() {
    if test_database_url().is_none() {
        return;
    }
    let fx = Fixture::new(false, true).await;
    let mut tasks = Vec::new();
    for _ in 0..4 {
        let app = fx.app.clone();
        let client_id = fx.client_id.clone();
        let refresh = fx.refresh.clone();
        tasks.push(tokio::spawn(async move {
            post_token(&app, &client_id, None, &refresh, None).await
        }));
    }
    let mut ok = 0;
    for task in tasks {
        let res = task.await.unwrap();
        if res.status == StatusCode::OK {
            ok += 1;
        } else {
            assert_eq!(res.status, StatusCode::BAD_REQUEST, "{}", res.text());
            assert_eq!(res.json()["error"], "invalid_grant");
        }
    }
    assert_eq!(ok, 1, "exactly one concurrent refresh may succeed");
    fx.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn replaying_a_rotated_token_revokes_the_session() {
    if test_database_url().is_none() {
        return;
    }
    let fx = Fixture::new(false, true).await;
    let first = fx.token(&fx.client_id, None, &fx.refresh, None).await;
    assert_eq!(first.status, StatusCode::OK, "{}", first.text());
    let rotated = first.json()["refresh_token"].as_str().unwrap().to_string();
    assert!(!fx.session_revoked().await);

    let replay = fx.token(&fx.client_id, None, &fx.refresh, None).await;
    assert_eq!(replay.status, StatusCode::BAD_REQUEST, "{}", replay.text());
    assert_eq!(replay.json()["error"], "invalid_grant");
    assert!(fx.session_revoked().await, "reuse must revoke the session");

    // The token the thief and the owner share is dead too.
    let after = fx.token(&fx.client_id, None, &rotated, None).await;
    assert_eq!(after.status, StatusCode::BAD_REQUEST, "{}", after.text());
    assert_eq!(after.json()["error"], "invalid_grant");
    fx.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_rotated_token_refreshes_again() {
    if test_database_url().is_none() {
        return;
    }
    let fx = Fixture::new(false, true).await;
    let first = fx
        .token(&fx.client_id, None, &fx.refresh, Some("openid"))
        .await;
    assert_eq!(first.status, StatusCode::OK, "{}", first.text());
    let rotated = first.json()["refresh_token"].as_str().unwrap().to_string();
    // The new refresh token keeps the original grant, not the narrowed request.
    let second = fx
        .token(&fx.client_id, None, &rotated, Some("openid profile"))
        .await;
    assert_eq!(second.status, StatusCode::OK, "{}", second.text());
    assert_eq!(second.json()["scope"], "openid profile");
    fx.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_confidential_clients_token_is_refused_at_refresh_without_client_auth() {
    if test_database_url().is_none() {
        return;
    }
    let fx = Fixture::new(true, true).await;
    let res = request_json(
        &fx.app,
        Method::POST,
        "/refresh",
        &serde_json::json!({ "refresh_token": fx.refresh }),
    )
    .await;
    assert_eq!(res.status, StatusCode::BAD_REQUEST, "{}", res.text());
    assert_eq!(res.json()["error"], "invalid_client");
    // Refused before the claim: the token still works for the client that holds the secret.
    let ok = fx
        .token(&fx.client_id, Some(SECRET), &fx.refresh, None)
        .await;
    assert_eq!(ok.status, StatusCode::OK, "{}", ok.text());
    fx.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_public_clients_token_still_refreshes_at_refresh() {
    if test_database_url().is_none() {
        return;
    }
    let fx = Fixture::new(false, true).await;
    let res = request_json(
        &fx.app,
        Method::POST,
        "/refresh",
        &serde_json::json!({ "refresh_token": fx.refresh }),
    )
    .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    // And the rotated token still refreshes at `/token`: `/refresh` carries the grant forward.
    let rotated = res.json()["refresh_token"].as_str().unwrap().to_string();
    let next = fx.token(&fx.client_id, None, &rotated, None).await;
    assert_eq!(next.status, StatusCode::OK, "{}", next.text());
    assert_eq!(next.json()["scope"], "openid profile");
    fx.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn another_clients_refresh_token_is_invalid_grant() {
    if test_database_url().is_none() {
        return;
    }
    let fx = Fixture::new(false, true).await;
    let other = new_client(&fx.state, false).await;
    let res = fx.token(&other, None, &fx.refresh, None).await;
    assert_eq!(res.status, StatusCode::BAD_REQUEST, "{}", res.text());
    assert_eq!(res.json()["error"], "invalid_grant");
    // The refusal does not spend the token for its owner.
    let ok = fx.token(&fx.client_id, None, &fx.refresh, None).await;
    assert_eq!(ok.status, StatusCode::OK, "{}", ok.text());
    let _ = fx.state.storage.clients().delete(&other).await;
    fx.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_token_of_a_session_with_no_client_is_invalid_grant() {
    if test_database_url().is_none() {
        return;
    }
    // The hosted sign-in names no client and records no grant: no client can redeem it here.
    let mut fx = Fixture::new(false, false).await;
    fx.session.client_id = None;
    fx.state
        .storage
        .sessions()
        .update(&fx.session)
        .await
        .unwrap();
    let res = fx.token(&fx.client_id, None, &fx.refresh, None).await;
    assert_eq!(res.status, StatusCode::BAD_REQUEST, "{}", res.text());
    assert_eq!(res.json()["error"], "invalid_grant");
    fx.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_direct_sign_in_token_is_bounded_by_the_clients_registered_scopes() {
    if test_database_url().is_none() {
        return;
    }
    // A native app's own sign-in: the session names the client, no grant is recorded. The
    // client is registered for `openid profile email`; `offline_access` is not among them.
    let fx = Fixture::new(false, false).await;
    let wider = fx
        .token(&fx.client_id, None, &fx.refresh, Some("openid admin"))
        .await;
    assert_eq!(wider.status, StatusCode::BAD_REQUEST, "{}", wider.text());
    assert_eq!(wider.json()["error"], "invalid_scope");
    let res = fx.token(&fx.client_id, None, &fx.refresh, None).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    assert_eq!(res.json()["scope"], "openid profile email");
    fx.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_refresh_cannot_widen_the_original_scopes() {
    if test_database_url().is_none() {
        return;
    }
    let fx = Fixture::new(false, true).await;
    let wider = fx
        .token(
            &fx.client_id,
            None,
            &fx.refresh,
            Some("openid profile email"),
        )
        .await;
    assert_eq!(wider.status, StatusCode::BAD_REQUEST, "{}", wider.text());
    assert_eq!(wider.json()["error"], "invalid_scope");
    // Refused before the claim, so the token is still good; a narrower request is honoured.
    let narrower = fx
        .token(&fx.client_id, None, &fx.refresh, Some("openid"))
        .await;
    assert_eq!(narrower.status, StatusCode::OK, "{}", narrower.text());
    assert_eq!(narrower.json()["scope"], "openid");
    fx.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn an_omitted_scope_keeps_the_original_grant_not_the_defaults() {
    if test_database_url().is_none() {
        return;
    }
    let fx = Fixture::new(false, true).await;
    let res = fx.token(&fx.client_id, None, &fx.refresh, None).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    assert_eq!(res.json()["scope"], "openid profile");
    fx.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn another_clients_token_with_no_recorded_grant_is_invalid_grant() {
    if test_database_url().is_none() {
        return;
    }
    // A session created for client A that has no token record (a direct sign-in): client B
    // cannot use it either, and A's session is not revoked by the attempt.
    let fx = Fixture::new(false, false).await;
    let other = new_client(&fx.state, false).await;
    let res = fx.token(&other, None, &fx.refresh, None).await;
    assert_eq!(res.status, StatusCode::BAD_REQUEST, "{}", res.text());
    assert_eq!(res.json()["error"], "invalid_grant");
    assert!(!fx.session_revoked().await);
    let _ = fx.state.storage.clients().delete(&other).await;
    fx.cleanup().await;
}
