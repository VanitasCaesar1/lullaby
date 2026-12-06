//! Passwordless sign-up per client, test mode, and a native app's tokens from an email code:
//!
//! - a client with `passwordless_sign_up` gets a code sent to an unknown address with the answer a
//!   known one gets, and the code creates the account (`is_new_user: true`, the name set, the
//!   address verified); without the setting an unknown address is still a 404;
//! - `[test_mode]`: a matching address gets the fixed code and no mail, each use is audited, a
//!   non-matching address is untouched;
//! - the refresh token `/email/otp/verify` gives a public native client refreshes at `POST /token`
//!   with only its `client_id`, and revokes at `/token/revoke`.
//!
//! DB-backed with a local Redis and a stand-in mail provider: each test returns at once without
//! `LULLABY_TEST_DATABASE_URL` or a `redis-server`.

use axum::http::{Method, StatusCode};
use lullaby_common::{OAuthClient, UserRole, UserStatus};
use serde_json::{json, Value};
use uuid::Uuid;

use super::reauth::test_helpers::MailStub;
use crate::middleware::suspension_tests::make_user;
use crate::test_support::{
    app_for, request_json_with, test_database_url, test_redis, test_state_with_cache, TestRedis,
    TestResponse,
};
use crate::AppState;

const TEST_CODE: &str = "424242";

struct Harness {
    state: AppState,
    app: axum::Router,
    stub: MailStub,
    _redis: TestRedis,
}

async fn harness() -> Option<Harness> {
    test_database_url()?;
    let redis = test_redis().await?;
    let stub = MailStub::start().await;
    let base = stub.base.clone();
    let state = test_state_with_cache(redis.cache.clone(), move |c| {
        c.email.api_key = "test-key".to_string();
        c.email.api_base = base;
        c.test_mode.identifiers = vec!["*+qa@example.invalid".to_string()];
        c.test_mode.code = Some(TEST_CODE.to_string());
    })
    .await;
    let app = app_for(state.clone()).await;
    Some(Harness {
        state,
        app,
        stub,
        _redis: redis,
    })
}

impl Harness {
    async fn post(&self, uri: &str, body: Value) -> TestResponse {
        request_json_with(
            &self.app,
            Method::POST,
            uri,
            &body,
            &[("x-real-ip", crate::test_http::own_ip().as_str())],
        )
        .await
    }

    /// A public native client, with or without passwordless sign-up.
    async fn client(&self, passwordless: bool) -> String {
        let id = format!("pw-app-{}", Uuid::new_v4().simple());
        let mut client = OAuthClient::new(
            id.clone(),
            "Native app".into(),
            vec!["com.example.app:/callback".into()],
            vec![
                "openid".into(),
                "profile".into(),
                "email".into(),
                "offline_access".into(),
            ],
        );
        client.native = true;
        client.first_party = true;
        client.passwordless_sign_up = passwordless;
        self.state.storage.clients().upsert(&client).await.unwrap();
        self.state.jwt_service.add_expected_audience(&id);
        id
    }
}

fn address() -> String {
    format!("new-{}@example.invalid", Uuid::new_v4().simple())
}

#[tokio::test(flavor = "multi_thread")]
async fn a_passwordless_client_signs_up_an_unknown_address_with_a_code() {
    let Some(h) = harness().await else { return };
    let off = h.client(false).await;
    let on = h.client(true).await;

    // /identify tells the page an unknown address may sign up by code with this client only.
    let probe = address();
    let res = h
        .post("/identify", json!({ "identifier": probe, "client_id": on }))
        .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    assert_eq!(res.json()["status"], "new_user");
    assert_eq!(res.json()["passwordless_sign_up"], true);
    let res = h
        .post(
            "/identify",
            json!({ "identifier": probe, "client_id": off }),
        )
        .await;
    assert!(res.json().get("passwordless_sign_up").is_none());

    // Without the setting: an unknown address is a 404, as before; nothing is sent.
    let email = address();
    let refused = address();
    let sent_before = h.stub.sent().len();
    let res = h
        .post(
            "/email/otp/send",
            json!({ "email": refused, "client_id": off }),
        )
        .await;
    assert_eq!(res.status, StatusCode::NOT_FOUND, "{}", res.text());
    let res = h.post("/email/otp/send", json!({ "email": refused })).await;
    assert_eq!(res.status, StatusCode::NOT_FOUND);
    assert_eq!(h.stub.sent().len(), sent_before);

    // With it: the same answer as for a known address.
    let known = make_user(&h.state, UserStatus::Active, UserRole::User).await;
    let mut known = known;
    known.email = address();
    known.email_verified = true;
    h.state.storage.users().update(&known).await.unwrap();
    let a = h
        .post(
            "/email/otp/send",
            json!({ "email": known.email, "client_id": on }),
        )
        .await;
    let b = h
        .post(
            "/email/otp/send",
            json!({ "email": email, "client_id": on }),
        )
        .await;
    assert_eq!(a.status, StatusCode::OK, "{}", a.text());
    assert_eq!(b.status, StatusCode::OK, "{}", b.text());
    let keys = |v: &Value| {
        let mut k: Vec<String> = v.as_object().unwrap().keys().cloned().collect();
        k.sort();
        k
    };
    assert_eq!(keys(&a.json()), keys(&b.json()));
    assert_eq!(a.json()["message"], b.json()["message"]);
    let code = h.stub.last_code().expect("a code was mailed");

    // A bad name is refused before the code is spent.
    let res = h
        .post(
            "/email/otp/verify",
            json!({ "email": email, "code": code, "client_id": on, "name": "<b>x</b>" }),
        )
        .await;
    assert_eq!(res.status, StatusCode::BAD_REQUEST, "{}", res.text());

    // The code without the setting's client: still no account.
    let res = h
        .post(
            "/email/otp/verify",
            json!({ "email": email, "code": code, "client_id": off }),
        )
        .await;
    assert_eq!(res.status, StatusCode::NOT_FOUND, "{}", res.text());

    // The refused verify spent that code: send again and create the account.
    let res = h
        .post(
            "/email/otp/send",
            json!({ "email": email, "client_id": on }),
        )
        .await;
    assert_eq!(res.status, StatusCode::OK);
    let code = h.stub.last_code().unwrap();
    let res = h
        .post(
            "/email/otp/verify",
            json!({ "email": email, "code": code, "client_id": on, "name": "  Asha Verma " }),
        )
        .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    let body = res.json();
    assert_eq!(body["is_new_user"], true, "{body}");
    assert!(body["access_token"].as_str().is_some());
    assert!(body["refresh_token"].as_str().is_some());
    let user_id = Uuid::parse_str(body["user_id"].as_str().unwrap()).unwrap();
    let user = h.state.storage.users().get(user_id).await.unwrap().unwrap();
    assert_eq!(user.email, email);
    assert!(user.email_verified);
    assert_eq!(user.name.as_deref(), Some("Asha Verma"));

    // The next sign-in is an existing account.
    let res = h
        .post(
            "/email/otp/send",
            json!({ "email": email, "client_id": on }),
        )
        .await;
    assert_eq!(res.status, StatusCode::OK);
    let code = h.stub.last_code().unwrap();
    let res = h
        .post(
            "/email/otp/verify",
            json!({ "email": email, "code": code, "client_id": on, "name": "Ignored" }),
        )
        .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    assert_eq!(res.json()["is_new_user"], false);
    assert_eq!(res.json()["user_id"], user_id.to_string());
    let user = h.state.storage.users().get(user_id).await.unwrap().unwrap();
    assert_eq!(
        user.name.as_deref(),
        Some("Asha Verma"),
        "the name is not changed"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn test_mode_gives_a_matching_address_the_fixed_code_and_audits_it() {
    let Some(h) = harness().await else { return };
    let on = h.client(true).await;
    let email = format!("rohan-{}+qa@example.invalid", Uuid::new_v4().simple());
    let sent_before = h.stub.sent().len();
    let res = h
        .post(
            "/email/otp/send",
            json!({ "email": email, "client_id": on }),
        )
        .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    assert_eq!(h.stub.sent().len(), sent_before, "no mail in test mode");
    let res = h
        .post(
            "/email/otp/verify",
            json!({ "email": email, "code": "000000", "client_id": on }),
        )
        .await;
    assert_eq!(res.status, StatusCode::BAD_REQUEST, "only the fixed code");
    let res = h
        .post(
            "/email/otp/send",
            json!({ "email": email, "client_id": on }),
        )
        .await;
    assert_eq!(res.status, StatusCode::OK);
    let res = h
        .post(
            "/email/otp/verify",
            json!({ "email": email, "code": TEST_CODE, "client_id": on, "name": "QA" }),
        )
        .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    assert_eq!(res.json()["is_new_user"], true);

    let pool = sqlx::PgPool::connect(&test_database_url().unwrap())
        .await
        .unwrap();
    let hash = lullaby_common::sha256_hex(&email);
    let steps: Vec<(String,)> = sqlx::query_as(
        "SELECT metadata->>'step' FROM audit_logs WHERE key = 'TestMode.CodeUsed' \
         AND metadata->>'identifier_sha256' = $1 ORDER BY timestamp",
    )
    .bind(&hash)
    .fetch_all(&pool)
    .await
    .unwrap();
    let steps: Vec<&str> = steps.iter().map(|s| s.0.as_str()).collect();
    assert_eq!(steps, ["send", "send", "verify"]);

    // A non-matching address gets a real, mailed code.
    let other = address();
    let res = h
        .post(
            "/email/otp/send",
            json!({ "email": other, "client_id": on }),
        )
        .await;
    assert_eq!(res.status, StatusCode::OK);
    let code = h.stub.last_code().unwrap();
    assert_ne!(code, TEST_CODE);
    let res = h
        .post(
            "/email/otp/verify",
            json!({ "email": other, "code": TEST_CODE, "client_id": on }),
        )
        .await;
    assert_eq!(res.status, StatusCode::BAD_REQUEST);

    // Sign-up by email code (`/register/email/*`) gets it too.
    let signup = format!("s-{}+qa@example.invalid", Uuid::new_v4().simple());
    let res = h
        .post("/register/email/start", json!({ "email": signup }))
        .await;
    if res.status == StatusCode::OK {
        let token = res.json()["signup_token"].as_str().unwrap().to_string();
        let res = h
            .post(
                "/register/email/verify",
                json!({ "signup_token": token, "code": TEST_CODE }),
            )
            .await;
        assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    }
}

/// A native app's refresh token from an email code works at `POST /token` with only its
/// `client_id`, and `/token/revoke` ends it.
#[tokio::test(flavor = "multi_thread")]
async fn a_native_clients_refresh_token_from_an_email_code_refreshes_and_revokes() {
    let Some(h) = harness().await else { return };
    let app_id = h.client(true).await;
    let email = format!("n-{}+qa@example.invalid", Uuid::new_v4().simple());
    h.post(
        "/email/otp/send",
        json!({ "email": email, "client_id": app_id }),
    )
    .await;
    let res = h
        .post(
            "/email/otp/verify",
            json!({ "email": email, "code": TEST_CODE, "client_id": app_id }),
        )
        .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    let refresh = res.json()["refresh_token"].as_str().unwrap().to_string();

    let form = |body: &str| {
        let app = h.app.clone();
        let body = body.to_string();
        async move {
            let req = axum::http::Request::builder()
                .method(Method::POST)
                .uri("/token")
                .header("content-type", "application/x-www-form-urlencoded")
                .header("x-real-ip", crate::test_http::own_ip())
                .body(axum::body::Body::from(body))
                .unwrap();
            crate::test_support::send(&app, req).await
        }
    };
    let res = form(&format!(
        "grant_type=refresh_token&client_id={app_id}&refresh_token={refresh}"
    ))
    .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    let body = res.json();
    let rotated = body["refresh_token"].as_str().unwrap().to_string();
    assert_ne!(rotated, refresh, "a native client rotates");
    assert!(body["access_token"].as_str().is_some());

    // Another client's id cannot use it.
    let other = h.client(false).await;
    let res = form(&format!(
        "grant_type=refresh_token&client_id={other}&refresh_token={rotated}"
    ))
    .await;
    assert_ne!(res.status, StatusCode::OK, "{}", res.text());

    // Revoked at /token/revoke, it refreshes no more.
    let req = axum::http::Request::builder()
        .method(Method::POST)
        .uri("/token/revoke")
        .header("content-type", "application/x-www-form-urlencoded")
        .header("x-real-ip", crate::test_http::own_ip())
        .body(axum::body::Body::from(format!(
            "token={rotated}&token_type_hint=refresh_token&client_id={app_id}"
        )))
        .unwrap();
    let res = crate::test_support::send(&h.app, req).await;
    assert!(res.status.is_success(), "{} {}", res.status, res.text());
    let res = form(&format!(
        "grant_type=refresh_token&client_id={app_id}&refresh_token={rotated}"
    ))
    .await;
    assert_ne!(res.status, StatusCode::OK, "{}", res.text());
}

/// A code asked for from a Hindi page is mailed in Hindi; any other language gets English.
#[tokio::test(flavor = "multi_thread")]
async fn the_code_email_is_in_the_language_of_the_asking_page() {
    let Some(h) = harness().await else { return };
    let on = h.client(true).await;
    for (accept, word) in [
        ("es-MX,es;q=0.9", "Your sign-in code is"),
        ("hi", "कोड"),
        ("fr", "Your sign-in code is"),
    ] {
        let email = address();
        let res = request_json_with(
            &h.app,
            Method::POST,
            "/email/otp/send",
            &json!({ "email": email, "client_id": on }),
            &[
                ("x-real-ip", crate::test_http::own_ip().as_str()),
                ("accept-language", accept),
            ],
        )
        .await;
        assert_eq!(res.status, StatusCode::OK, "{}", res.text());
        let body = h.stub.sent().last().cloned().unwrap();
        assert!(body.contains(word), "{accept}: {body}");
    }
}

/// The login page offers "Sign in with SSO" only where an organization has it (or the console
/// says always), and no separate sign-up link to a client that signs people up by email code.
#[tokio::test(flavor = "multi_thread")]
async fn the_public_sign_in_experience_says_when_to_offer_sso_and_sign_up() {
    let Some(h) = harness().await else { return };
    let _row = crate::handlers::sign_in_experience::tests::ROW_LOCK
        .lock()
        .await;
    let on = h.client(true).await;
    let off = h.client(false).await;
    let get = |uri: String| {
        let app = h.app.clone();
        async move {
            crate::test_support::request(&app, Method::GET, &uri)
                .await
                .json()
        }
    };
    assert_eq!(
        get(format!("/sign-in-experience?client_id={on}")).await["passwordless_sign_up"],
        true
    );
    assert_eq!(
        get(format!("/sign-in-experience?client_id={off}")).await["passwordless_sign_up"],
        false
    );
    assert_eq!(
        get("/sign-in-experience".into()).await["passwordless_sign_up"],
        false
    );

    // Automatic: follows whether an active organization has SSO configured.
    let any = h
        .state
        .storage
        .organizations()
        .any_sso_configured()
        .await
        .unwrap();
    let auto = get("/sign-in-experience".into()).await["sso_button"].clone();
    assert_eq!(
        auto,
        json!(any && h.state.config.security.enterprise_sso_enabled)
    );

    // The console's explicit choice wins.
    let store = h.state.storage.sign_in_experience();
    let original = store.get().await.unwrap();
    for (choice, want) in [(Some(true), true), (Some(false), false)] {
        let mut exp = original.clone();
        exp.show_sso_button = choice;
        store.update(&exp, None).await.unwrap();
        assert_eq!(
            get("/sign-in-experience".into()).await["sso_button"],
            want,
            "{choice:?}"
        );
    }
    store.update(&original, None).await.unwrap();
}

/// A code mailed while the account was active opens nothing once it is suspended or retired: no
/// tokens and no session row (the shared `complete_email_login`, so the magic link too).
#[tokio::test(flavor = "multi_thread")]
async fn an_email_code_gives_a_suspended_or_retired_account_no_tokens() {
    let Some(h) = harness().await else { return };
    let client = h.client(false).await;

    for (status, http, code) in [
        (
            UserStatus::Suspended,
            StatusCode::FORBIDDEN,
            "account_suspended",
        ),
        (
            UserStatus::Deleted,
            StatusCode::UNAUTHORIZED,
            "account_inactive",
        ),
    ] {
        let mut user = make_user(&h.state, UserStatus::Active, UserRole::User).await;
        user.email = address();
        user.email_verified = true;
        h.state.storage.users().update(&user).await.unwrap();

        let res = h
            .post(
                "/email/otp/send",
                json!({ "email": user.email, "client_id": client }),
            )
            .await;
        assert_eq!(res.status, StatusCode::OK, "{}", res.text());
        let mail = h.stub.last_code().expect("a code was mailed");

        h.state
            .storage
            .users()
            .set_status(user.id, status)
            .await
            .unwrap();
        let sessions = h
            .state
            .storage
            .sessions()
            .get_by_user(user.id)
            .await
            .unwrap();
        assert!(sessions.is_empty());

        let res = h
            .post(
                "/email/otp/verify",
                json!({ "email": user.email, "code": mail, "client_id": client }),
            )
            .await;
        assert_eq!(res.status, http, "{status:?}: {}", res.text());
        assert_eq!(res.json()["error"], code, "{status:?}");
        assert!(res.json().get("access_token").is_none());
        let sessions = h
            .state
            .storage
            .sessions()
            .get_by_user(user.id)
            .await
            .unwrap();
        assert!(sessions.is_empty(), "{status:?}: no session row");
    }
}
