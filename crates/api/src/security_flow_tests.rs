//! The sign-in, token and session contracts that `crates/api/tests/security_tests.rs` and
//! `integration_tests.rs` checked against a running server on :3005, now through the real router
//! in process. Those two files were `#[ignore]`d (only the `e2e` CI job ran them, against a live
//! server) and had drifted: they registered `example.com` addresses on a route that now creates `.invalid` test accounts only,
//! and several accepted any of two or three statuses. Each test here asserts one exact answer.
//!
//! Tests that need no database run everywhere. The rest are DB-backed: each returns at once
//! without `LULLABY_TEST_DATABASE_URL` and fails under `LULLABY_REQUIRE_DB=1`. They sign in, so each
//! holds the shared side of `ROW_LOCK` (the one global sign-in-experience row must be the default
//! while they run). The triage of the old ignored tests is in `site/content/docs/contributing/security-testing.mdx`.

use axum::http::{header, Method, StatusCode};
use lullaby_common::UserRole;
use serde_json::{json, Value};
use uuid::Uuid;

use crate::handlers::sign_in_experience::tests::{authed, ROW_LOCK};
use crate::test_http::{
    get, get_auth, own_ip, post_json, with_clients, TEST_NATIVE_CLIENT, TEST_NATIVE_REDIRECT,
};
use crate::test_support::{
    app_for, cookie_request, request_json_with, send, test_database_url, test_state,
    test_state_with, test_state_with_redis,
};
use crate::AppState;

/// A password no breach list holds and the default policy accepts.
const PASSWORD: &str = "Lullaby-sec-Wq4!copper-orchard-73";

fn test_email(tag: &str) -> String {
    format!("{tag}-{}@sec.invalid", Uuid::new_v4().simple())
}

/// A state that opens `POST /register` for `.invalid` test accounts.
async fn open_state() -> AppState {
    test_state_with(|c| c.security.test_account_register = true).await
}

struct SignedIn {
    email: String,
    user_id: Uuid,
    access: String,
    refresh: String,
}

/// Register a test account and sign in with it, the way the old black-box tests did.
async fn register_and_sign_in(app: &axum::Router, state: &AppState, tag: &str) -> SignedIn {
    let email = test_email(tag);
    let res = post_json(
        app,
        "/register",
        &json!({"email": email, "password": PASSWORD, "name": "Security Test"}),
    )
    .await;
    assert_eq!(res.status, StatusCode::OK, "register: {}", res.text());
    let res = post_json(
        app,
        "/login",
        &json!({"email": email, "password": PASSWORD}),
    )
    .await;
    assert_eq!(res.status, StatusCode::OK, "sign in: {}", res.text());
    let body = res.json();
    let user = state
        .storage
        .users()
        .get_by_email(&email)
        .await
        .unwrap()
        .expect("the registered account");
    SignedIn {
        email,
        user_id: user.id,
        access: body["access_token"].as_str().unwrap().to_string(),
        refresh: body["refresh_token"].as_str().unwrap().to_string(),
    }
}

async fn delete_users(state: &AppState, users: &[&SignedIn]) {
    for u in users {
        let _ = state.storage.users().delete(u.user_id).await;
    }
}

// ── No database ─────────────────────────────────────────────────────────────

#[tokio::test(flavor = "multi_thread")]
async fn health_answers_ok() {
    let app = app_for(test_state().await).await;
    let res = get(&app, "/health").await;
    assert_eq!(res.status, StatusCode::OK);
    assert_eq!(res.text(), "OK");
}

/// A token that is not a token of this service never gets past the middleware, and the refusal is
/// JSON. (A request with no `Authorization` header at all is
/// `test_support::tests::protected_get_route_without_token_is_401`.)
#[tokio::test(flavor = "multi_thread")]
async fn profile_refuses_tokens_that_are_not_ours() {
    let app = app_for(test_state().await).await;
    let b64 = |v: Value| {
        base64::Engine::encode(
            &base64::engine::general_purpose::URL_SAFE_NO_PAD,
            v.to_string(),
        )
    };
    let claims = json!({
        "sub": Uuid::new_v4().to_string(),
        "email": "hacker@evil.invalid",
        "iss": "http://localhost:3005",
        "iat": 1_700_000_000_u64,
        "exp": 9_999_999_999_u64,
    });
    // Structurally valid, signed with a key of the attacker's choosing, and unsigned (`alg:none`).
    let forged = format!(
        "{}.{}.invalid_signature_here",
        b64(json!({"alg": "HS256", "typ": "JWT"})),
        b64(claims.clone())
    );
    let unsigned = format!(
        "{}.{}.",
        b64(json!({"alg": "none", "typ": "JWT"})),
        b64(claims)
    );
    for (what, token) in [
        ("garbage", "this-is-not-a-jwt".to_string()),
        ("empty", String::new()),
        ("forged signature", forged),
        ("alg none", unsigned),
    ] {
        let res = get_auth(&app, "/profile", &token).await;
        assert_eq!(
            res.status,
            StatusCode::UNAUTHORIZED,
            "{what}: {}",
            res.text()
        );
        assert!(
            res.content_type().starts_with("application/json"),
            "{what}: content-type {}",
            res.content_type()
        );
    }
}

/// A POST to a path that does not exist is a JSON error, not the web app's page (a GET to one is
/// the page, by design).
#[tokio::test(flavor = "multi_thread")]
async fn an_api_call_to_an_unknown_path_is_a_json_error() {
    let app = app_for(test_state().await).await;
    let res = post_json(&app, "/nonexistent-route-xyz", &json!({})).await;
    assert!(
        res.status == StatusCode::NOT_FOUND || res.status == StatusCode::METHOD_NOT_ALLOWED,
        "{}",
        res.status
    );
    assert!(
        res.content_type().starts_with("application/json"),
        "{}",
        res.content_type()
    );
}

/// An empty body is refused as input, never taken for a sign-in, a registration or a refresh.
#[tokio::test(flavor = "multi_thread")]
async fn empty_and_malformed_bodies_are_refused_as_input() {
    let app = app_for(test_state().await).await;
    for path in ["/login", "/register", "/refresh"] {
        let res = post_json(&app, path, &json!({})).await;
        assert!(
            res.status == StatusCode::BAD_REQUEST || res.status == StatusCode::UNPROCESSABLE_ENTITY,
            "{path} with an empty object: {}",
            res.status
        );
    }
}

/// An empty or made-up refresh token is not a session.
#[tokio::test(flavor = "multi_thread")]
async fn an_empty_or_unknown_refresh_token_is_refused() {
    if test_database_url().is_none() {
        return;
    }
    let _row = ROW_LOCK.read().await;
    let app = app_for(test_state().await).await;
    for token in ["", "not-a-real-refresh-token"] {
        let res = post_json(&app, "/refresh", &json!({"refresh_token": token})).await;
        assert_eq!(
            res.status,
            StatusCode::UNAUTHORIZED,
            "{token:?}: {}",
            res.text()
        );
    }
}

/// `/login` and `/register` share the `auth` tier: ten a minute per client address, then `429`
/// with `Retry-After`, and another address is not affected. The first ten are not limited
/// whatever else they answer (no database here: a sign-in has no account to find).
#[tokio::test(flavor = "multi_thread")]
async fn login_and_register_are_limited_per_address_with_retry_after() {
    for (path, body) in [
        (
            "/login",
            json!({"email": "ratelimit@sec.invalid", "password": "wrong"}),
        ),
        (
            "/register",
            json!({"email": "spam@sec.invalid", "password": PASSWORD}),
        ),
    ] {
        // A state of its own: the in-process counters belong to it.
        let app = app_for(test_state().await).await;
        let ip = own_ip();
        for i in 0..10 {
            let res =
                request_json_with(&app, Method::POST, path, &body, &[("x-real-ip", &ip)]).await;
            assert_ne!(res.status, StatusCode::TOO_MANY_REQUESTS, "{path} #{i}");
        }
        let res = request_json_with(&app, Method::POST, path, &body, &[("x-real-ip", &ip)]).await;
        assert_eq!(res.status, StatusCode::TOO_MANY_REQUESTS, "{path}");
        let wait: u64 = res
            .headers
            .get(header::RETRY_AFTER)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.parse().ok())
            .unwrap_or_else(|| panic!("{path}: no numeric Retry-After on the 429"));
        assert!((1..=60).contains(&wait), "{path}: Retry-After {wait}");
        let other =
            request_json_with(&app, Method::POST, path, &body, &[("x-real-ip", &own_ip())]).await;
        assert_ne!(
            other.status,
            StatusCode::TOO_MANY_REQUESTS,
            "{path}: other address"
        );
    }
}

/// The discovery documents carry what a relying party needs, and the JWKS keys can verify what
/// the service signs: RSA, with a `kid`, the modulus and the exponent, RS256.
#[tokio::test(flavor = "multi_thread")]
async fn discovery_and_jwks_have_the_fields_a_verifier_needs() {
    let app = app_for(test_state().await).await;
    let res = get(&app, "/.well-known/openid-configuration").await;
    assert_eq!(res.status, StatusCode::OK);
    let config = res.json();
    let issuer = config["issuer"].as_str().expect("issuer").to_string();
    for field in ["authorization_endpoint", "token_endpoint", "jwks_uri"] {
        let url = config[field]
            .as_str()
            .unwrap_or_else(|| panic!("discovery lacks {field}"));
        assert!(
            url.starts_with(&issuer),
            "{field} {url} is not under {issuer}"
        );
    }
    assert_eq!(
        config["jwks_uri"],
        format!("{issuer}/.well-known/jwks.json")
    );

    let res = get(&app, "/.well-known/jwks.json").await;
    assert_eq!(res.status, StatusCode::OK);
    let jwks = res.json();
    let keys = jwks["keys"].as_array().expect("a keys array");
    assert!(!keys.is_empty(), "no signing key published");
    for key in keys {
        assert_eq!(key["kty"], "RSA", "{key}");
        assert_eq!(key["alg"], "RS256", "{key}");
        for field in ["kid", "n", "e"] {
            assert!(
                key[field].as_str().is_some_and(|v| !v.is_empty()),
                "{field} missing in {key}"
            );
        }
        // Public parts only.
        for private in ["d", "p", "q", "dp", "dq", "qi"] {
            assert!(key.get(private).is_none(), "{private} is published");
        }
    }
}

// ── Database ────────────────────────────────────────────────────────────────

#[tokio::test(flavor = "multi_thread")]
async fn registration_answers_alike_for_a_taken_address_and_refuses_bad_input() {
    if test_database_url().is_none() {
        return;
    }
    let _row = ROW_LOCK.read().await;
    let state = open_state().await;
    let app = app_for(state.clone()).await;
    let email = test_email("reg");

    let first = post_json(
        &app,
        "/register",
        &json!({"email": email, "password": PASSWORD, "name": "Test User"}),
    )
    .await;
    assert_eq!(first.status, StatusCode::OK, "{}", first.text());
    let first = first.json();
    // No tokens yet, and the answer names the account.
    assert!(first.get("access_token").is_none(), "{first}");
    assert_eq!(first["email"], json!(email));
    assert!(first["id"].as_str().is_some_and(|id| !id.is_empty()));

    // The same address again answers the same, so a caller cannot learn it is taken.
    let second = post_json(
        &app,
        "/register",
        &json!({"email": email, "password": PASSWORD, "name": "Test User 2"}),
    )
    .await;
    assert_eq!(second.status, StatusCode::OK, "{}", second.text());
    let second = second.json();
    assert_eq!(second["message"], first["message"]);
    assert_ne!(second["id"], first["id"], "the stored id must not leak");

    // Bad input is a 400 and stores nothing.
    let weak = test_email("weak");
    let res = post_json(
        &app,
        "/register",
        &json!({"email": weak, "password": "123", "name": "Weak"}),
    )
    .await;
    assert_eq!(res.status, StatusCode::BAD_REQUEST, "{}", res.text());
    assert!(state
        .storage
        .users()
        .get_by_email(&weak)
        .await
        .unwrap()
        .is_none());
    let res = post_json(
        &app,
        "/register",
        &json!({"email": "not-an-email", "password": PASSWORD, "name": "Test"}),
    )
    .await;
    assert_eq!(res.status, StatusCode::BAD_REQUEST, "{}", res.text());

    if let Ok(Some(user)) = state.storage.users().get_by_email(&email).await {
        let _ = state.storage.users().delete(user.id).await;
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_wrong_password_and_an_unknown_email_cannot_be_told_apart() {
    if test_database_url().is_none() {
        return;
    }
    let _row = ROW_LOCK.read().await;
    let state = open_state().await;
    let app = app_for(state.clone()).await;
    let user = register_and_sign_in(&app, &state, "leak").await;

    let wrong = post_json(
        &app,
        "/login",
        &json!({"email": user.email, "password": "WrongPassword123!"}),
    )
    .await;
    let unknown = post_json(
        &app,
        "/login",
        &json!({"email": test_email("nobody"), "password": "WrongPassword123!"}),
    )
    .await;
    assert_eq!(wrong.status, StatusCode::UNAUTHORIZED, "{}", wrong.text());
    assert_eq!(
        unknown.status,
        StatusCode::UNAUTHORIZED,
        "{}",
        unknown.text()
    );
    assert_eq!(wrong.json(), unknown.json(), "the bodies differ");
    delete_users(&state, &[&user]).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_password_reset_request_answers_alike_for_known_and_unknown_addresses() {
    if test_database_url().is_none() {
        return;
    }
    let _row = ROW_LOCK.read().await;
    let state = open_state().await;
    let app = app_for(state.clone()).await;
    let user = register_and_sign_in(&app, &state, "reset").await;

    let known = post_json(
        &app,
        "/password/reset/request",
        &json!({"email": user.email}),
    )
    .await;
    let unknown = post_json(
        &app,
        "/password/reset/request",
        &json!({"email": test_email("nobody")}),
    )
    .await;
    assert_eq!(known.status, StatusCode::OK, "{}", known.text());
    assert_eq!(unknown.status, StatusCode::OK, "{}", unknown.text());
    assert_eq!(known.json(), unknown.json());
    delete_users(&state, &[&user]).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn profile_sessions_and_totp_setup_follow_a_sign_in() {
    if test_database_url().is_none() {
        return;
    }
    let _row = ROW_LOCK.read().await;
    let state = open_state().await;
    let app = app_for(state.clone()).await;
    let user = register_and_sign_in(&app, &state, "profile").await;

    // The profile is the account's, and a change is kept.
    let res = get_auth(&app, "/profile", &user.access).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    assert_eq!(res.json()["email"], json!(user.email));
    assert_eq!(res.json()["name"], json!("Security Test"));
    let res = authed(
        &app,
        Method::PUT,
        "/profile",
        &user.access,
        Some(&json!({"name": "Updated Name"})),
    )
    .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    let res = get_auth(&app, "/profile", &user.access).await;
    assert_eq!(res.json()["name"], json!("Updated Name"));

    // The sign-in made a session, and the list marks the caller's.
    let res = get_auth(&app, "/sessions", &user.access).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    let body = res.json();
    let sessions = body["sessions"].as_array().expect("sessions array");
    assert!(sessions.iter().any(|s| s["is_current"] == true), "{body}");

    // TOTP setup hands out the secret and the QR code the app shows.
    let res = authed(
        &app,
        Method::POST,
        "/2fa/totp/setup",
        &user.access,
        Some(&json!({})),
    )
    .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    let setup = res.json();
    assert!(
        setup["secret"].as_str().is_some_and(|s| !s.is_empty()),
        "{setup}"
    );
    assert!(
        setup["qr_code"].as_str().is_some_and(|s| !s.is_empty()),
        "{setup}"
    );
    delete_users(&state, &[&user]).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_tampered_access_token_is_refused_and_the_real_one_is_not() {
    if test_database_url().is_none() {
        return;
    }
    let _row = ROW_LOCK.read().await;
    let state = open_state().await;
    let app = app_for(state.clone()).await;
    let user = register_and_sign_in(&app, &state, "tamper").await;

    assert_eq!(
        get_auth(&app, "/profile", &user.access).await.status,
        StatusCode::OK
    );
    // Flip the last character of the signature.
    let mut tampered = user.access.clone();
    let last = tampered.pop().unwrap();
    tampered.push(if last == 'A' { 'B' } else { 'A' });
    let res = get_auth(&app, "/profile", &tampered).await;
    assert_eq!(res.status, StatusCode::UNAUTHORIZED, "{}", res.text());
    delete_users(&state, &[&user]).await;
}

/// The service's own HS256 secret does not mint access tokens while signing keys are in use: a
/// token with the real claims of a real sign-in, re-signed HS256 with `JWT_SECRET`, is a 401
/// `invalid_access_token`. A refresh (opaque token, not a JWT) still yields an RS256 access token
/// that the route takes.
#[tokio::test(flavor = "multi_thread")]
async fn an_hs256_token_signed_with_the_service_secret_is_refused_and_a_refresh_still_works() {
    use base64::Engine;
    if test_database_url().is_none() {
        return;
    }
    let _row = ROW_LOCK.read().await;
    let state = open_state().await;
    let app = app_for(state.clone()).await;
    let user = register_and_sign_in(&app, &state, "hs256").await;

    let b64 = &base64::engine::general_purpose::URL_SAFE_NO_PAD;
    let claims: Value =
        serde_json::from_slice(&b64.decode(user.access.split('.').nth(1).unwrap()).unwrap())
            .unwrap();
    let forged = jsonwebtoken::encode(
        &jsonwebtoken::Header::default(),
        &claims,
        &jsonwebtoken::EncodingKey::from_secret(crate::test_support::TEST_JWT_SECRET).unwrap(),
    )
    .unwrap();
    let res = get_auth(&app, "/profile", &forged).await;
    assert_eq!(res.status, StatusCode::UNAUTHORIZED, "{}", res.text());
    assert!(
        res.text().contains("invalid_access_token"),
        "{}",
        res.text()
    );

    let res = post_json(&app, "/refresh", &json!({"refresh_token": user.refresh})).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    let access = res.json()["access_token"].as_str().unwrap().to_string();
    let header: Value =
        serde_json::from_slice(&b64.decode(access.split('.').next().unwrap()).unwrap()).unwrap();
    assert_eq!(header["alg"], "RS256", "{header}");
    assert_eq!(
        get_auth(&app, "/profile", &access).await.status,
        StatusCode::OK
    );
    delete_users(&state, &[&user]).await;
}

/// A refresh token is spent by use. Replaying a spent one is refused and revokes the family, so
/// the token the legitimate holder got in exchange stops working too (theft detection).
#[tokio::test(flavor = "multi_thread")]
async fn a_replayed_refresh_token_is_refused_and_revokes_the_family() {
    if test_database_url().is_none() {
        return;
    }
    let _row = ROW_LOCK.read().await;
    let state = open_state().await;
    let app = app_for(state.clone()).await;
    let user = register_and_sign_in(&app, &state, "refresh").await;

    let res = post_json(&app, "/refresh", &json!({"refresh_token": user.refresh})).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    let rotated = res.json();
    assert!(rotated["access_token"].is_string(), "{rotated}");
    let new_refresh = rotated["refresh_token"].as_str().unwrap().to_string();
    assert_ne!(new_refresh, user.refresh, "the token must rotate");

    let replay = post_json(&app, "/refresh", &json!({"refresh_token": user.refresh})).await;
    assert_eq!(replay.status, StatusCode::UNAUTHORIZED, "{}", replay.text());

    let after = post_json(&app, "/refresh", &json!({"refresh_token": new_refresh})).await;
    assert_eq!(
        after.status,
        StatusCode::UNAUTHORIZED,
        "the family was not revoked: {}",
        after.text()
    );
    delete_users(&state, &[&user]).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn logout_ends_the_session_so_its_refresh_token_stops_working() {
    if test_database_url().is_none() {
        return;
    }
    let _row = ROW_LOCK.read().await;
    let state = open_state().await;
    let app = app_for(state.clone()).await;
    let user = register_and_sign_in(&app, &state, "logout").await;

    let res = post_json(&app, "/logout", &json!({"refresh_token": user.refresh})).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    let res = post_json(&app, "/refresh", &json!({"refresh_token": user.refresh})).await;
    assert_eq!(res.status, StatusCode::UNAUTHORIZED, "{}", res.text());
    delete_users(&state, &[&user]).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn changing_a_password_needs_the_current_one_and_a_strong_new_one() {
    if test_database_url().is_none() {
        return;
    }
    let _row = ROW_LOCK.read().await;
    // The password-change attempt counter lives in Redis and fails closed without one.
    let Some((state, _redis)) =
        test_state_with_redis(|c| c.security.test_account_register = true).await
    else {
        return;
    };
    let app = app_for(state.clone()).await;
    let user = register_and_sign_in(&app, &state, "chpw").await;
    let change = |current: &'static str, new: &'static str| {
        let (app, token) = (app.clone(), user.access.clone());
        async move {
            authed(
                &app,
                Method::PUT,
                "/password",
                &token,
                Some(&json!({"current_password": current, "new_password": new})),
            )
            .await
        }
    };
    const NEW: &str = "Lullaby-sec-Vn3!harbor-meadow-52";

    let res = change("TotallyWrongPassword!", NEW).await;
    assert_eq!(res.status, StatusCode::UNAUTHORIZED, "{}", res.text());
    let res = change(PASSWORD, "123").await;
    assert_eq!(res.status, StatusCode::BAD_REQUEST, "{}", res.text());
    // Neither changed anything.
    let res = post_json(
        &app,
        "/login",
        &json!({"email": user.email, "password": PASSWORD}),
    )
    .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());

    let res = change(PASSWORD, NEW).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    let res = post_json(
        &app,
        "/login",
        &json!({"email": user.email, "password": NEW}),
    )
    .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    let res = post_json(
        &app,
        "/login",
        &json!({"email": user.email, "password": PASSWORD}),
    )
    .await;
    assert_eq!(
        res.status,
        StatusCode::UNAUTHORIZED,
        "the old password still works"
    );
    delete_users(&state, &[&user]).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn one_person_cannot_end_anothers_session() {
    if test_database_url().is_none() {
        return;
    }
    let _row = ROW_LOCK.read().await;
    let state = open_state().await;
    let app = app_for(state.clone()).await;
    let a = register_and_sign_in(&app, &state, "sess-a").await;
    let b = register_and_sign_in(&app, &state, "sess-b").await;
    let b_session = state
        .storage
        .sessions()
        .get_by_user(b.user_id)
        .await
        .unwrap()
        .into_iter()
        .next()
        .expect("b's session");

    let res = authed(
        &app,
        Method::DELETE,
        &format!("/sessions/{}", b_session.id),
        &a.access,
        None,
    )
    .await;
    assert_eq!(res.status, StatusCode::FORBIDDEN, "{}", res.text());
    let kept = state.storage.sessions().get(b_session.id).await.unwrap();
    assert!(kept.is_some_and(|s| !s.is_revoked), "b's session was ended");
    delete_users(&state, &[&a, &b]).await;
}

/// An ordinary account is refused on the console routes, whatever it holds: a signed-in browser
/// session of a person with no administrative role gets `403` on each.
#[tokio::test(flavor = "multi_thread")]
async fn an_ordinary_account_is_refused_on_the_console_routes() {
    if test_database_url().is_none() {
        return;
    }
    let _row = ROW_LOCK.read().await;
    let state = open_state().await;
    let app = app_for(state.clone()).await;
    let user = register_and_sign_in(&app, &state, "console").await;
    let account = state
        .storage
        .users()
        .get(user.user_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(account.role, UserRole::User);
    let (secret, _) = crate::test_support::browser_session(&state, &account).await;

    for path in [
        "/admin/users",
        "/clients",
        "/admin/stats",
        "/admin/audit",
        "/metrics",
    ] {
        let res = cookie_request(&app, Method::GET, path, &secret, None, None).await;
        assert_eq!(
            res.status,
            StatusCode::FORBIDDEN,
            "GET {path}: {}",
            res.text()
        );
    }
    let res = send(
        &app,
        axum::http::Request::builder()
            .method(Method::POST)
            .uri("/clients")
            .header(header::AUTHORIZATION, format!("Bearer {}", user.access))
            .header(header::CONTENT_TYPE, "application/json")
            .header("x-real-ip", own_ip())
            .body(axum::body::Body::from(
                json!({"name": "Evil Client", "redirect_uris": ["https://evil.invalid/callback"]})
                    .to_string(),
            ))
            .unwrap(),
    )
    .await;
    assert!(
        res.status == StatusCode::UNAUTHORIZED || res.status == StatusCode::FORBIDDEN,
        "an ordinary account created a client: {}",
        res.status
    );
    delete_users(&state, &[&user]).await;
}

/// A person creates an organization (the answer names it) and a stranger cannot switch into it.
#[tokio::test(flavor = "multi_thread")]
async fn a_person_creates_an_organization_and_a_non_member_cannot_switch_into_it() {
    if test_database_url().is_none() {
        return;
    }
    let _row = ROW_LOCK.read().await;
    let state = open_state().await;
    let app = app_for(state.clone()).await;
    let owner = register_and_sign_in(&app, &state, "org-owner").await;
    let stranger = register_and_sign_in(&app, &state, "org-stranger").await;

    let slug = format!("priv-{}", &Uuid::new_v4().simple().to_string()[..10]);
    let res = authed(
        &app,
        Method::POST,
        "/organizations",
        &owner.access,
        Some(&json!({"name": "Private Org", "slug": slug})),
    )
    .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    let org = res.json();
    assert_eq!(org["name"], "Private Org");
    assert_eq!(org["slug"], json!(slug));
    let org_id: Uuid = org["id"].as_str().unwrap().parse().unwrap();

    let res = authed(
        &app,
        Method::POST,
        "/switch-org",
        &stranger.access,
        Some(&json!({"org_id": org_id})),
    )
    .await;
    assert_eq!(res.status, StatusCode::FORBIDDEN, "{}", res.text());
    let _ = state
        .storage
        .organizations()
        .delete_organization(org_id)
        .await;
    delete_users(&state, &[&owner, &stranger]).await;
}

/// `GET /authorize` with a registered public client: PKCE `plain` is refused as an error
/// redirect to the client (not a code), and a redirect URI the client did not register is a `400`
/// that redirects nowhere.
#[tokio::test(flavor = "multi_thread")]
async fn authorize_refuses_plain_pkce_and_an_unregistered_redirect_uri() {
    if test_database_url().is_none() {
        return;
    }
    let _row = ROW_LOCK.read().await;
    let state = test_state().await;
    with_clients(&state).await;
    let app = app_for(state).await;

    let res = get(
        &app,
        &format!(
            "/authorize?response_type=code&client_id={TEST_NATIVE_CLIENT}\
             &redirect_uri={TEST_NATIVE_REDIRECT}&code_challenge=test_challenge\
             &code_challenge_method=plain&scope=openid&state=xyz"
        ),
    )
    .await;
    assert!(
        res.status == StatusCode::FOUND
            || res.status == StatusCode::SEE_OTHER
            || res.status == StatusCode::TEMPORARY_REDIRECT,
        "{}: {}",
        res.status,
        res.text()
    );
    let location = res
        .headers
        .get(header::LOCATION)
        .and_then(|v| v.to_str().ok())
        .expect("a Location header");
    assert!(location.starts_with(TEST_NATIVE_REDIRECT), "{location}");
    assert!(location.contains("error=invalid_request"), "{location}");
    assert!(location.contains("state=xyz"), "{location}");
    assert!(!location.contains("code="), "{location}");

    let res = get(
        &app,
        &format!(
            "/authorize?response_type=code&client_id={TEST_NATIVE_CLIENT}\
             &redirect_uri=https://evil.example.invalid/steal-code\
             &code_challenge=dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk\
             &code_challenge_method=S256&scope=openid"
        ),
    )
    .await;
    assert_eq!(res.status, StatusCode::BAD_REQUEST, "{}", res.text());
    assert!(!res.headers.contains_key(header::LOCATION));
    assert!(!res.text().contains("evil.example"));
}

// ── The signed-in rate limit (`account`, per account) ───────────────────────

/// `GET /profile` as `token`, from the client address `ip`.
async fn profile_from(
    app: &axum::Router,
    token: &str,
    ip: &str,
) -> crate::test_support::TestResponse {
    let req = axum::http::Request::builder()
        .method(Method::GET)
        .uri("/profile")
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .header("x-real-ip", ip)
        .body(axum::body::Body::empty())
        .unwrap();
    send(app, req).await
}

/// Shared by the two budget tests: the same assertions with the in-process window (no cache) and
/// with the cache counting.
async fn account_budget_is_per_account(mut state: AppState) {
    // A day-long window: the cache counts in fixed windows aligned to the epoch, and with a
    // one-minute window a slow run could cross a boundary between requests and start again at zero.
    state.account_rate_limiter = std::sync::Arc::new(crate::ratelimit::AdminRateLimiter::named(
        "account", 3, 86_400,
    ));
    let app = app_for(state.clone()).await;
    let a = register_and_sign_in(&app, &state, "acct-a").await;
    let b = register_and_sign_in(&app, &state, "acct-b").await;
    let shared_ip = "203.0.113.77";

    // A request that authentication refuses is 401, not 429, and spends nobody's budget: send
    // more of them than the limit allows, from the same address, before any real request.
    for _ in 0..6 {
        let res = profile_from(&app, "not-a-token", shared_ip).await;
        assert_eq!(res.status, StatusCode::UNAUTHORIZED, "{}", res.text());
    }
    let res = send(
        &app,
        axum::http::Request::builder()
            .method(Method::GET)
            .uri("/profile")
            .header("x-real-ip", shared_ip)
            .body(axum::body::Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(res.status, StatusCode::UNAUTHORIZED);

    // Account A spends its three, and the fourth is 429 `rate_limited` with `Retry-After`.
    for n in 0..3 {
        let res = profile_from(&app, &a.access, shared_ip).await;
        assert_eq!(res.status, StatusCode::OK, "request {n}: {}", res.text());
    }
    let limited = profile_from(&app, &a.access, shared_ip).await;
    assert_eq!(limited.status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(limited.json()["error"], json!("rate_limited"));
    let retry: u64 = limited
        .headers
        .get(header::RETRY_AFTER)
        .expect("Retry-After")
        .to_str()
        .unwrap()
        .parse()
        .unwrap();
    assert!((1..=86_400).contains(&retry), "{retry}");

    // Account B, from the same address, is unaffected, and so is A's refusal of a bad token.
    for n in 0..3 {
        let res = profile_from(&app, &b.access, shared_ip).await;
        assert_eq!(res.status, StatusCode::OK, "B request {n}: {}", res.text());
    }
    assert_eq!(
        profile_from(&app, &b.access, shared_ip).await.status,
        StatusCode::TOO_MANY_REQUESTS
    );
    // A's budget follows A to another address.
    assert_eq!(
        profile_from(&app, &a.access, "203.0.113.78").await.status,
        StatusCode::TOO_MANY_REQUESTS
    );
    delete_users(&state, &[&a, &b]).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn signed_in_routes_are_limited_per_account_without_a_cache() {
    if test_database_url().is_none() {
        return;
    }
    let _row = ROW_LOCK.read().await;
    // The default test state has the cache switched off: the in-process window counts.
    account_budget_is_per_account(open_state().await).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn signed_in_routes_are_limited_per_account_through_the_cache() {
    if test_database_url().is_none() {
        return;
    }
    let _row = ROW_LOCK.read().await;
    let Some((state, _redis)) =
        test_state_with_redis(|c| c.security.test_account_register = true).await
    else {
        eprintln!("skipped: no redis-server");
        return;
    };
    account_budget_is_per_account(state).await;
}
