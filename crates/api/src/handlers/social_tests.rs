//! Google and Apple sign-in through the real router, verified by `UpstreamOidc` against a fake
//! provider (`test_support::Stub`, an OpenID provider on 127.0.0.1 with discovery, a JWKS and a
//! token endpoint).
//!
//! The provider's issuer is the fake's address: `SocialProviderConfig::issuer_override` points
//! discovery at it (the issuer strings of Google and Apple are the defaults and cannot be set
//! from `config.toml` or the environment). Every test has its own fake, hence its own issuer,
//! so the crate's per-issuer discovery cache never leaks between tests.
//!
//! Skipped (each test returns at once) without `LULLABY_TEST_DATABASE_URL`: the sign-in
//! experience gate in front of every route reads the database. Accounts are created with
//! `*@example.invalid` addresses and removed at the end of the test. The new-account rate limit
//! is keyed by IP, so every request carries its own random `X-Real-IP`.
//!
//! Errors reach a client as `{"error": "<code>", "message": "<English>"}`; the assertions compare both.

use std::sync::atomic::Ordering;
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use axum::{
    body::Body,
    http::{header, Method, Request, StatusCode},
    Router,
};
use chrono::Utc;
use lullaby_common::{OAuthClient, SocialLoginState, SocialProvider, User};
use lullaby_core::{backdate_cached_discovery, RsaKeyPair, UpstreamConfig};
use serde_json::{json, Value};
use uuid::Uuid;

use crate::handlers::sign_in_experience::tests::authed;
use crate::handlers::sign_in_experience::tests::ROW_LOCK;
use crate::test_support::{
    app_for, handoff_request, post_handoff_auto, send, spawn_stub, test_database_url,
    test_state_with, Stub, TestResponse,
};
use crate::AppState;

const MSG_INVALID: &str = "Invalid social login token";
const MSG_NOT_CONFIGURED: &str = "This sign-in provider is not configured";
const MSG_TARGET: &str = "Invalid client or redirect_uri";
const MSG_LINKED: &str = "google is already linked. Unlink it before linking a different account.";

/// The one error body: `{"error": code, "message": message}`.
fn err(code: &str, message: &str) -> Value {
    json!({ "error": code, "message": message })
}

/// The redirect URI the test client registers.
const REDIRECT: &str = "https://app.example.invalid/cb";
/// The PKCE challenge the test apps send (a public client must).
const CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
const GOOGLE_SECRET: &str = "google-secret-for-tests";
const APPLE_TEAM: &str = "TEAM123456";
const APPLE_KEY_ID: &str = "KEY1234567";

/// What `POST /social/token` answered before verification moved onto `UpstreamOidc`, taken from
/// the response the old handler built (`SocialTokenResponse`): these keys, in this order, with
/// these values. The fields that differ per call are replaced by a marker before comparing.
/// (The old verifier fetched Google's and Apple's real JWKS addresses, which cannot be pointed
/// at a fake, so the old code cannot be driven here; the recording is of the struct it built.)
const RECORDED_RESPONSE: &str = r#"{"user_id":"<uuid>","access_token":"<jwt>","refresh_token":"<opaque>","token_type":"Bearer","expires_in":900,"is_new_user":true,"session_id":"<uuid>"}"#;
const RECORDED_KEYS: [&str; 7] = [
    "user_id",
    "access_token",
    "refresh_token",
    "token_type",
    "expires_in",
    "is_new_user",
    "session_id",
];

// ── Fixture ─────────────────────────────────────────────────────────────────────

struct Env {
    state: AppState,
    app: Router,
    stub: Stub,
    provider: SocialProvider,
    /// Audience of a token from the browser flow (Google web client, Apple Services ID).
    web_id: String,
    /// Audience of a token from a native app (Google iOS client, Apple bundle id).
    native_id: String,
    /// A registered first-party client whose only redirect URI is `REDIRECT`, for the browser flow.
    client_id: String,
    emails: Vec<String>,
    /// The sign-in experience is one global row that other tests change; the routes read it, so
    /// every test holds the lock for as long as it runs.
    _row: crate::handlers::sign_in_experience::tests::RowGuard,
}

/// `None` (skip) without a database. `configure` can change the provider's settings before the
/// state is built.
async fn env_with(
    provider: SocialProvider,
    configure: impl FnOnce(&mut lullaby_common::config::SocialProviderConfig),
) -> Option<Env> {
    test_database_url()?;
    let key = Arc::new(RsaKeyPair::generate().expect("generate RSA key"));
    let stub = spawn_stub(key).await;
    let web_id = format!("{provider}-web-{}", Uuid::new_v4().simple());
    let native_id = format!("{provider}-native-{}", Uuid::new_v4().simple());
    let (base, web, native) = (stub.base.clone(), web_id.clone(), native_id.clone());
    let state = test_state_with(move |c| {
        let social = match provider {
            SocialProvider::Google => &mut c.social.google,
            SocialProvider::Apple => &mut c.social.apple,
        };
        social.issuer_override = Some(base);
        social.web_client_id = Some(web);
        social.native_client_ids = vec![native];
        configure(social);
    })
    .await;
    let client_id = unique("social-client");
    state
        .storage
        .clients()
        .upsert(
            &OAuthClient::new(
                client_id.clone(),
                "Social test client".to_string(),
                vec![REDIRECT.to_string()],
                vec!["openid".to_string()],
            )
            .as_first_party(),
        )
        .await
        .expect("register client");
    let app = app_for(state.clone()).await;
    let row = ROW_LOCK.lock().await;
    Some(Env {
        state,
        app,
        stub,
        provider,
        web_id,
        native_id,
        client_id,
        emails: Vec::new(),
        _row: row,
    })
}

async fn env(provider: SocialProvider) -> Option<Env> {
    env_with(provider, |_| {}).await
}

fn unique(what: &str) -> String {
    format!("{what}-{}", Uuid::new_v4().simple())
}

fn email() -> String {
    format!("{}@example.invalid", unique("social"))
}

fn random_ip() -> String {
    let n = Uuid::new_v4().as_u128();
    format!("198.18.{}.{}", (n >> 8) as u8, n as u8)
}

impl Env {
    /// Claims of a Google ID token (`email_verified` is a bool).
    fn google_claims(&self, sub: &str, email: &str, verified: bool) -> Value {
        json!({
            "sub": sub, "email": email, "email_verified": verified,
            "name": "Asha Rao", "picture": "https://example.invalid/asha.png",
            "hd": "example.invalid", "azp": self.native_id,
        })
    }

    /// Claims of an Apple ID token (`email_verified` and `is_private_email` are strings).
    fn apple_claims(&self, sub: &str, email: &str, private: bool) -> Value {
        json!({
            "sub": sub, "email": email, "email_verified": "true",
            "is_private_email": if private { "true" } else { "false" },
            "real_user_status": 2,
        })
    }

    /// A token for `aud`, signed with the fake's key; `iat` is now.
    fn token(&self, claims: Value, aud: &str) -> String {
        self.stub.sign(claims, aud, 300)
    }

    /// A token signed by hand: `iat` and `exp` as given (seconds from now), the fake's key, its
    /// own address as issuer unless `iss` is given.
    fn token_at(
        &self,
        mut claims: Value,
        aud: &str,
        iat_in: i64,
        exp_in: i64,
        iss: Option<&str>,
    ) -> String {
        let now = Utc::now().timestamp();
        claims["iss"] = json!(iss.unwrap_or(&self.stub.base));
        claims["aud"] = json!(aud);
        claims["iat"] = json!(now + iat_in);
        claims["exp"] = json!(now + exp_in);
        lullaby_core::keys::sign_claims(&self.stub.key, &claims).expect("sign test token")
    }

    /// `POST /social/token` from a native app.
    async fn sign_in(&self, id_token: &str, extra: Value) -> TestResponse {
        let mut body = json!({"provider": self.provider.as_str(), "id_token": id_token});
        if let (Some(body), Some(extra)) = (body.as_object_mut(), extra.as_object()) {
            body.extend(extra.clone());
        }
        let req = Request::builder()
            .method(Method::POST)
            .uri("/social/token")
            .header(header::CONTENT_TYPE, "application/json")
            .header("x-real-ip", random_ip())
            .body(Body::from(body.to_string()))
            .expect("valid request");
        send(&self.app, req).await
    }

    /// `POST /social/link` as `user`.
    async fn link(&self, user: &User, id_token: &str) -> TestResponse {
        let bearer = self
            .state
            .jwt_service
            .create_access_token(user.id, &user.email, None)
            .expect("access token");
        let body = json!({"provider": self.provider.as_str(), "id_token": id_token});
        let req = Request::builder()
            .method(Method::POST)
            .uri("/social/link")
            .header(header::CONTENT_TYPE, "application/json")
            .header(header::AUTHORIZATION, format!("Bearer {bearer}"))
            .body(Body::from(body.to_string()))
            .expect("valid request");
        send(&self.app, req).await
    }

    /// An existing account with a verified (or not) e-mail and no social identity.
    async fn existing_user(&mut self, email: &str, verified: bool) -> User {
        let mut user = User::new(email.to_string(), String::new());
        user.email_verified = verified;
        self.state
            .storage
            .users()
            .create(&user)
            .await
            .expect("create user");
        self.emails.push(email.to_string());
        user
    }

    async fn user_by_email(&self, email: &str) -> Option<User> {
        self.state
            .storage
            .users()
            .get_by_email(&email.to_lowercase())
            .await
            .expect("lookup user")
    }

    async fn identity_owner(&self, sub: &str) -> Option<Uuid> {
        self.state
            .storage
            .social()
            .get_by_provider_sub(self.provider, sub)
            .await
            .expect("lookup identity")
            .map(|a| a.user_id)
    }

    async fn identities_of(&self, user: Uuid) -> usize {
        self.state
            .storage
            .social()
            .list_by_user(user)
            .await
            .expect("list identities")
            .len()
    }

    /// The account a sign-in created, and remember it for cleanup.
    async fn created(&mut self, email: &str) -> User {
        self.emails.push(email.to_string());
        self.user_by_email(email).await.expect("account exists")
    }

    async fn cleanup(&self) {
        let _ = self.state.storage.clients().delete(&self.client_id).await;
        for email in &self.emails {
            if let Some(user) = self.user_by_email(email).await {
                let _ = self.state.storage.users().delete(user.id).await;
            }
        }
    }

    fn discovery_calls(&self) -> usize {
        self.stub.discovery_calls.load(Ordering::SeqCst)
    }

    fn jwks_calls(&self) -> usize {
        self.stub.jwks_calls.load(Ordering::SeqCst)
    }
}

fn assert_refused(what: &str, res: &TestResponse) {
    assert_eq!(
        res.status,
        StatusCode::UNAUTHORIZED,
        "{what}: {}",
        res.text()
    );
    assert_eq!(
        res.json(),
        err("social_token_invalid", MSG_INVALID),
        "{what}"
    );
}

/// The recorded shape: the keys in order, every value as recorded, dynamic ones by marker.
fn assert_recorded_shape(res: &TestResponse, is_new_user: bool) {
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    let text = res.text();
    let positions: Vec<usize> = RECORDED_KEYS
        .iter()
        .map(|k| text.find(&format!("\"{k}\":")).expect(k))
        .collect();
    assert!(
        positions.windows(2).all(|w| w[0] < w[1]),
        "keys out of order: {text}"
    );
    let mut body = res.json();
    let obj = body.as_object_mut().expect("object");
    assert_eq!(obj.len(), RECORDED_KEYS.len(), "{text}");
    let mark = |obj: &mut serde_json::Map<String, Value>, key: &str, ok: bool, marker: &str| {
        assert!(ok, "{key} has an unexpected format: {text}");
        obj.insert(key.to_string(), json!(marker));
    };
    for key in ["user_id", "session_id"] {
        let ok = obj[key]
            .as_str()
            .is_some_and(|v| Uuid::parse_str(v).is_ok());
        mark(obj, key, ok, "<uuid>");
    }
    let jwt = obj["access_token"]
        .as_str()
        .is_some_and(|v| v.split('.').count() == 3);
    mark(obj, "access_token", jwt, "<jwt>");
    let opaque = obj["refresh_token"].as_str().is_some_and(|v| !v.is_empty());
    mark(obj, "refresh_token", opaque, "<opaque>");
    let mut recorded: Value = serde_json::from_str(RECORDED_RESPONSE).expect("recorded json");
    recorded["is_new_user"] = json!(is_new_user);
    assert_eq!(body, recorded);
}

// ── Happy paths and the recorded shape ──────────────────────────────────────────

#[tokio::test(flavor = "multi_thread")]
async fn google_sign_in_creates_an_account_and_answers_in_the_recorded_shape() {
    let Some(mut env) = env(SocialProvider::Google).await else {
        return;
    };
    let (sub, mail) = (unique("g-sub"), email());

    // A native token, issued to the iOS/Android client id.
    let token = env.token(env.google_claims(&sub, &mail, true), &env.native_id);
    let res = env.sign_in(&token, json!({})).await;
    assert_recorded_shape(&res, true);

    let user = env.created(&mail).await;
    assert_eq!(res.json()["user_id"], json!(user.id.to_string()));
    assert!(user.email_verified);
    assert_eq!(user.name.as_deref(), Some("Asha Rao"));
    assert_eq!(
        user.avatar_url.as_deref(),
        Some("https://example.invalid/asha.png")
    );
    assert_eq!(env.identity_owner(&sub).await, Some(user.id));
    // The stored claims keep the provider's custom claims too (`hd`, `azp`).
    let stored = env
        .state
        .storage
        .social()
        .get_by_provider_sub(SocialProvider::Google, &sub)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(stored.raw_claims["hd"], json!("example.invalid"));
    assert_eq!(stored.raw_claims["azp"], json!(env.native_id));
    assert_eq!(stored.raw_claims["email_verified"], json!(true));

    // A token from the web client is accepted as well (every configured id is an audience).
    let (sub2, mail2) = (unique("g-sub"), email());
    let token = env.token(env.google_claims(&sub2, &mail2, true), &env.web_id);
    assert_recorded_shape(&env.sign_in(&token, json!({})).await, true);
    env.created(&mail2).await;

    // Discovery and the JWKS were fetched once for both sign-ins.
    assert_eq!(env.discovery_calls(), 1);
    assert_eq!(env.jwks_calls(), 1);
    env.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn apple_sign_in_reads_string_booleans_and_the_first_login_name() {
    let Some(mut env) = env(SocialProvider::Apple).await else {
        return;
    };
    let (sub, mail) = (unique("a-sub"), email());

    // Apple's ID token has no name; the app forwards it once beside the token.
    let token = env.token(env.apple_claims(&sub, &mail, false), &env.native_id);
    let res = env
        .sign_in(
            &token,
            json!({"user": {"name": {"firstName": "Asha", "lastName": "Rao"}}}),
        )
        .await;
    assert_recorded_shape(&res, true);
    let user = env.created(&mail).await;
    // `"email_verified": "true"` (a string) counts as verified.
    assert!(user.email_verified);
    assert_eq!(user.name.as_deref(), Some("Asha Rao"));
    assert_eq!(env.identity_owner(&sub).await, Some(user.id));

    // The Services ID (web) is an audience too.
    let (sub2, mail2) = (unique("a-sub"), email());
    let token = env.token(env.apple_claims(&sub2, &mail2, false), &env.web_id);
    assert_recorded_shape(&env.sign_in(&token, json!({})).await, true);
    env.created(&mail2).await;
    env.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn apple_private_relay_address_is_an_ordinary_verified_email() {
    // As before the move: the relay address is not treated specially. It is the e-mail of the
    // account that is created, it is verified (Apple only relays verified addresses), and the
    // `is_private_email` claim is kept with the stored claims.
    let Some(mut env) = env(SocialProvider::Apple).await else {
        return;
    };
    let (sub, relay) = (
        unique("a-sub"),
        format!("{}@privaterelay.appleid.com", unique("relay")),
    );
    let token = env.token(env.apple_claims(&sub, &relay, true), &env.native_id);
    let res = env.sign_in(&token, json!({})).await;
    assert_recorded_shape(&res, true);
    let user = env.created(&relay).await;
    assert!(user.email_verified);
    let stored = env
        .state
        .storage
        .social()
        .get_by_provider_sub(SocialProvider::Apple, &sub)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(stored.email.as_deref(), Some(relay.as_str()));
    assert_eq!(stored.raw_claims["is_private_email"], json!("true"));

    // The same relay address signs in again as the same user.
    let token = env.token(env.apple_claims(&sub, &relay, true), &env.native_id);
    let again = env.sign_in(&token, json!({})).await;
    assert_recorded_shape(&again, false);
    assert_eq!(again.json()["user_id"], json!(user.id.to_string()));
    env.cleanup().await;
}

// ── Refusals ────────────────────────────────────────────────────────────────────

#[tokio::test(flavor = "multi_thread")]
async fn a_token_for_another_audience_is_refused() {
    for provider in [SocialProvider::Google, SocialProvider::Apple] {
        let Some(env) = env(provider).await else {
            return;
        };
        let claims = |env: &Env, sub: &str| match env.provider {
            SocialProvider::Google => env.google_claims(sub, &email(), true),
            SocialProvider::Apple => env.apple_claims(sub, &email(), false),
        };
        for aud in ["someone-elses-app", ""] {
            let token = env.token(claims(&env, &unique("sub")), aud);
            assert_refused(
                &format!("{provider} aud {aud:?}"),
                &env.sign_in(&token, json!({})).await,
            );
        }
        // A client id of the other provider is no more welcome.
        let token = env.token(claims(&env, &unique("sub")), "google-web-other");
        assert_refused("other provider's id", &env.sign_in(&token, json!({})).await);
        // A token whose signature no longer matches is refused whatever its audience.
        let mut tampered = env.token(claims(&env, &unique("sub")), &env.native_id);
        tampered.push('x');
        assert_refused("tampered", &env.sign_in(&tampered, json!({})).await);
        // Discovery ran once for all of them.
        assert_eq!(env.discovery_calls(), 1, "{provider}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn an_expired_or_mis_timed_token_is_refused() {
    let Some(mut env) = env(SocialProvider::Google).await else {
        return;
    };
    let claims = |env: &Env, sub: &str, mail: &str| env.google_claims(sub, mail, true);

    // Expired (exp ten minutes ago).
    let token = env
        .stub
        .sign(claims(&env, &unique("s"), &email()), &env.native_id, -600);
    assert_refused("expired", &env.sign_in(&token, json!({})).await);

    // Issued more than five minutes ago, though not expired.
    let token = env.token_at(
        claims(&env, &unique("s"), &email()),
        &env.native_id,
        -400,
        300,
        None,
    );
    assert_refused("issued too long ago", &env.sign_in(&token, json!({})).await);

    // Issued in the future, beyond the skew.
    let token = env.token_at(
        claims(&env, &unique("s"), &email()),
        &env.native_id,
        600,
        900,
        None,
    );
    assert_refused(
        "issued in the future",
        &env.sign_in(&token, json!({})).await,
    );

    // A few seconds of clock difference is tolerated.
    let mail = email();
    let token = env.token_at(
        claims(&env, &unique("s"), &mail),
        &env.native_id,
        30,
        300,
        None,
    );
    let res = env.sign_in(&token, json!({})).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    env.created(&mail).await;
    env.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_token_signed_with_another_key_is_refused() {
    let Some(env) = env(SocialProvider::Google).await else {
        return;
    };
    let mail = email();
    let claims = env.google_claims(&unique("s"), &mail, true);
    let attacker = RsaKeyPair::generate().expect("attacker key");

    // Another key, another `kid`: no such key at the provider.
    let forged = env
        .stub
        .sign_with(&attacker, claims.clone(), &env.native_id, 300);
    assert_refused("unknown kid", &env.sign_in(&forged, json!({})).await);

    // Another key under the provider's own `kid`: the signature does not verify.
    let mut impostor = RsaKeyPair::generate().expect("impostor key");
    impostor.kid = env.stub.key.kid.clone();
    let forged = env
        .stub
        .sign_with(&impostor, claims.clone(), &env.native_id, 300);
    assert_refused(
        "same kid, wrong key",
        &env.sign_in(&forged, json!({})).await,
    );

    // The provider's own key still works, and nothing was created by the forgeries.
    assert!(env.user_by_email(&mail).await.is_none());
    let good = env.token(claims, &env.native_id);
    assert_eq!(env.sign_in(&good, json!({})).await.status, StatusCode::OK);
    let mut env = env;
    env.created(&mail).await;
    env.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn an_unknown_kid_refreshes_the_provider_keys_once() {
    let Some(mut env) = env(SocialProvider::Google).await else {
        return;
    };

    // First sign-in under the provider's first key: discovery and the JWKS, once each.
    let mail = email();
    let token = env.token(env.google_claims(&unique("s"), &mail, true), &env.native_id);
    assert_eq!(env.sign_in(&token, json!({})).await.status, StatusCode::OK);
    env.created(&mail).await;
    assert_eq!((env.discovery_calls(), env.jwks_calls()), (1, 1));

    // The provider rotates: it now publishes a new key only, and signs with it.
    let new_key = Arc::new(RsaKeyPair::generate().expect("rotated key"));
    *env.stub.jwks_key.lock().expect("lock") = Some(Arc::clone(&new_key));
    let mail2 = email();
    let rotated = env.stub.sign_with(
        &new_key,
        env.google_claims(&unique("s"), &mail2, true),
        &env.native_id,
        300,
    );

    // Right after the keys were fetched the cached copy is too young to refresh (at most once a
    // minute): refused, and the provider is not asked again.
    assert_refused(
        "too soon to refresh",
        &env.sign_in(&rotated, json!({})).await,
    );
    assert_eq!(env.jwks_calls(), 1);

    // Once the copy is over a minute old the unknown `kid` fetches the keys again and the same
    // token is accepted: the JWKS endpoint has been hit exactly twice in all.
    backdate_cached_discovery(
        &UpstreamConfig {
            issuer: env.stub.base.clone(),
            ..UpstreamConfig::default()
        },
        Duration::from_secs(120),
    )
    .await;
    let res = env.sign_in(&rotated, json!({})).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    env.created(&mail2).await;
    assert_eq!(env.jwks_calls(), 2);

    // The refreshed keys are cached: the next sign-in does not fetch again, and the old key
    // no longer verifies anything.
    let mail3 = email();
    let token = env.stub.sign_with(
        &new_key,
        env.google_claims(&unique("s"), &mail3, true),
        &env.native_id,
        300,
    );
    assert_eq!(env.sign_in(&token, json!({})).await.status, StatusCode::OK);
    env.created(&mail3).await;
    let old = env.token(
        env.google_claims(&unique("s"), &email(), true),
        &env.native_id,
    );
    assert_refused("retired key", &env.sign_in(&old, json!({})).await);
    assert_eq!(env.jwks_calls(), 2);
    env.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn the_nonce_is_checked_when_the_client_sent_one() {
    let Some(mut env) = env(SocialProvider::Apple).await else {
        return;
    };
    let with_nonce = |env: &Env, nonce: &str, mail: &str| {
        let mut c = env.apple_claims(&unique("s"), mail, false);
        c["nonce"] = json!(nonce);
        env.token(c, &env.native_id)
    };

    // Wrong nonce: refused. Case matters.
    let token = with_nonce(&env, "n-right", &email());
    assert_refused(
        "wrong nonce",
        &env.sign_in(&token, json!({"nonce": "n-wrong"})).await,
    );
    assert_refused(
        "case",
        &env.sign_in(&token, json!({"nonce": "N-RIGHT"})).await,
    );

    // The client sent a nonce and the token has none: refused.
    let bare = env.token(
        env.apple_claims(&unique("s"), &email(), false),
        &env.native_id,
    );
    assert_refused(
        "no nonce in token",
        &env.sign_in(&bare, json!({"nonce": "n-right"})).await,
    );

    // The right nonce: accepted.
    let mail = email();
    let token = with_nonce(&env, "n-right", &mail);
    let res = env.sign_in(&token, json!({"nonce": "n-right"})).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    env.created(&mail).await;

    // The client sent none: the token's nonce is not checked (what the apps do today).
    let mail = email();
    let token = with_nonce(&env, "anything", &mail);
    assert_eq!(env.sign_in(&token, json!({})).await.status, StatusCode::OK);
    env.created(&mail).await;
    env.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn another_issuer_is_refused() {
    let Some(mut env) = env(SocialProvider::Google).await else {
        return;
    };
    let base = env.stub.base.clone();
    // The provider's own issuer is accepted; anything else is not, whatever it looks like.
    let mail = email();
    let own = env.google_claims(&unique("s"), &mail, true);
    let ok = env.token_at(own, &env.native_id, 0, 300, Some(&base));
    assert_eq!(env.sign_in(&ok, json!({})).await.status, StatusCode::OK);
    env.created(&mail).await;
    let claims = || env.google_claims(&unique("s"), &email(), true);
    for iss in [
        "https://evil.example.invalid".to_string(),
        format!("{base}/"),
        base.replacen("http://", "https://", 1),
        format!("{base}.evil.example"),
        // Google also signs the bare host in old tokens. The OpenID library cannot read an
        // issuer that is not a URL, so such a token is refused as malformed (see the report).
        "accounts.google.com".to_string(),
        String::new(),
    ] {
        let token = env.token_at(claims(), &env.native_id, 0, 300, Some(&iss));
        assert_refused(
            &format!("iss {iss:?}"),
            &env.sign_in(&token, json!({})).await,
        );
    }
    // Garbage that is not a JWT at all.
    for junk in ["", "a.b.c", "not-a-token"] {
        assert_refused(junk, &env.sign_in(junk, json!({})).await);
    }
    env.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn only_rs256_tokens_are_accepted() {
    let Some(env) = env(SocialProvider::Google).await else {
        return;
    };
    // An HS256 token "signed" with the public JWKS modulus or any string must never verify.
    let now = Utc::now().timestamp();
    let mut claims = env.google_claims(&unique("s"), &email(), true);
    claims["iss"] = json!(env.stub.base);
    claims["aud"] = json!(env.native_id);
    claims["iat"] = json!(now);
    claims["exp"] = json!(now + 300);
    let mut header = jsonwebtoken::Header::new(jsonwebtoken::Algorithm::HS256);
    header.kid = Some(env.stub.key.kid.clone());
    let forged = jsonwebtoken::encode(
        &header,
        &claims,
        &jsonwebtoken::EncodingKey::from_secret(b"anything").unwrap(),
    )
    .expect("encode");
    assert_refused("HS256", &env.sign_in(&forged, json!({})).await);
    // `alg: none`.
    let none = {
        use base64::Engine;
        let enc = |v: &Value| {
            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(v.to_string().as_bytes())
        };
        format!(
            "{}.{}.",
            enc(&json!({"alg": "none", "typ": "JWT"})),
            enc(&claims)
        )
    };
    assert_refused("alg none", &env.sign_in(&none, json!({})).await);
}

// ── Linking ─────────────────────────────────────────────────────────────────────

#[tokio::test(flavor = "multi_thread")]
async fn a_verified_email_links_to_an_account_with_no_identity_for_the_provider() {
    let Some(mut env) = env(SocialProvider::Google).await else {
        return;
    };
    let mail = email();
    let existing = env.existing_user(&mail, false).await;
    let sub = unique("g-sub");
    let token = env.token(env.google_claims(&sub, &mail, true), &env.native_id);
    let res = env.sign_in(&token, json!({})).await;
    assert_recorded_shape(&res, false);
    assert_eq!(res.json()["user_id"], json!(existing.id.to_string()));
    assert_eq!(env.identity_owner(&sub).await, Some(existing.id));
    assert_eq!(env.identities_of(existing.id).await, 1);
    env.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn an_unverified_email_never_links_to_an_existing_account() {
    // Before the move this fell through to "create an account" and failed on the e-mail's
    // unique index: a 500 with the fixed `internal_error` body. Either way, never a link.
    let Some(mut env) = env(SocialProvider::Google).await else {
        return;
    };
    let mail = email();
    let victim = env.existing_user(&mail, true).await;
    let sub = unique("g-sub");
    let token = env.token(env.google_claims(&sub, &mail, false), &env.native_id);
    let res = env.sign_in(&token, json!({})).await;
    assert_ne!(res.status, StatusCode::OK, "{}", res.text());
    assert_eq!(res.status, StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(res.json(), err("internal_error", "Internal error"));
    assert!(res.json().get("access_token").is_none());
    assert_eq!(env.identity_owner(&sub).await, None);
    assert_eq!(env.identities_of(victim.id).await, 0);
    let after = env.user_by_email(&mail).await.expect("still there");
    assert_eq!(after.id, victim.id);

    // The claim missing altogether counts as unverified.
    let mut claims = env.google_claims(&sub, &mail, true);
    claims
        .as_object_mut()
        .expect("object")
        .remove("email_verified");
    let token = env.token(claims, &env.native_id);
    let res = env.sign_in(&token, json!({})).await;
    assert_eq!(res.status, StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(env.identity_owner(&sub).await, None);

    // And so does a verified claim of the wrong type.
    let mut claims = env.google_claims(&sub, &mail, true);
    claims["email_verified"] = json!("yes");
    let token = env.token(claims, &env.native_id);
    assert_ne!(env.sign_in(&token, json!({})).await.status, StatusCode::OK);
    assert_eq!(env.identity_owner(&sub).await, None);

    // The unverified address on a fresh account is allowed, and the account is unverified.
    let fresh = email();
    let token = env.token(
        env.google_claims(&unique("g-sub"), &fresh, false),
        &env.native_id,
    );
    assert_recorded_shape(&env.sign_in(&token, json!({})).await, true);
    assert!(!env.created(&fresh).await.email_verified);
    env.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_second_identity_is_not_linked_by_email_to_an_account_that_has_one() {
    let Some(mut env) = env(SocialProvider::Google).await else {
        return;
    };
    let mail = email();
    let (first, second) = (unique("g-sub"), unique("g-sub"));
    let token = env.token(env.google_claims(&first, &mail, true), &env.native_id);
    let created = env.sign_in(&token, json!({})).await;
    assert_recorded_shape(&created, true);
    let owner = env.created(&mail).await;

    // The same address now arrives under another `sub` (a recycled mailbox): refused, with the
    // message `/social/link` already uses for this case, and nothing is linked.
    let token = env.token(env.google_claims(&second, &mail, true), &env.native_id);
    let res = env.sign_in(&token, json!({})).await;
    assert_eq!(res.status, StatusCode::CONFLICT, "{}", res.text());
    assert_eq!(res.json(), err("provider_already_linked", MSG_LINKED));
    assert_eq!(env.identity_owner(&second).await, None);
    assert_eq!(env.identities_of(owner.id).await, 1);

    // The first identity still signs in.
    let token = env.token(env.google_claims(&first, &mail, true), &env.native_id);
    assert_eq!(env.sign_in(&token, json!({})).await.status, StatusCode::OK);
    env.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_linked_user_signs_in_again_without_a_duplicate_account() {
    let Some(mut env) = env(SocialProvider::Google).await else {
        return;
    };
    let (sub, mail) = (unique("g-sub"), email());
    let token = env.token(env.google_claims(&sub, &mail, true), &env.native_id);
    let first = env.sign_in(&token, json!({})).await;
    assert_recorded_shape(&first, true);
    let user = env.created(&mail).await;

    // Same identity, a new token, even with another e-mail claim: the same user, no new account.
    let renamed = email();
    let token = env.token(env.google_claims(&sub, &renamed, true), &env.native_id);
    let again = env.sign_in(&token, json!({})).await;
    assert_recorded_shape(&again, false);
    assert_eq!(again.json()["user_id"], first.json()["user_id"]);
    assert_eq!(again.json()["user_id"], json!(user.id.to_string()));
    assert_ne!(again.json()["session_id"], first.json()["session_id"]);
    assert!(
        env.user_by_email(&renamed).await.is_none(),
        "no second account"
    );
    assert_eq!(env.identities_of(user.id).await, 1);
    assert_eq!(env.identity_owner(&sub).await, Some(user.id));
    env.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn linking_through_the_authenticated_route_keeps_its_rules() {
    let Some(mut env) = env(SocialProvider::Google).await else {
        return;
    };
    let mail = email();
    let user = env.existing_user(&mail, true).await;
    let other = env.existing_user(&email(), true).await;
    let sub = unique("g-sub");
    let token = env.token(env.google_claims(&sub, &email(), true), &env.native_id);

    let res = env.link(&user, &token).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    assert_eq!(
        res.json(),
        json!({"linked": true, "provider": "google", "email_updated": false})
    );
    assert_eq!(env.identity_owner(&sub).await, Some(user.id));

    // The same identity cannot be taken by another user; a second one cannot be added.
    let res = env.link(&other, &token).await;
    assert_eq!(res.status, StatusCode::CONFLICT);
    assert_eq!(
        res.json(),
        err(
            "social_account_in_use",
            "This social account is already linked to another user"
        )
    );
    let second = env.token(
        env.google_claims(&unique("g-sub"), &email(), true),
        &env.native_id,
    );
    let res = env.link(&user, &second).await;
    assert_eq!(res.status, StatusCode::CONFLICT);
    assert_eq!(env.identities_of(user.id).await, 1);

    // A forged token is refused here too.
    let forged = env.token(
        env.google_claims(&unique("g-sub"), &email(), true),
        "someone-else",
    );
    assert_refused("link", &env.link(&other, &forged).await);
    env.cleanup().await;
}

// ── Provider switched off or not configured ─────────────────────────────────────

#[tokio::test(flavor = "multi_thread")]
async fn a_provider_the_sign_in_experience_turns_off_is_refused() {
    let Some(env) = env(SocialProvider::Google).await else {
        return;
    };
    let experience = env.state.storage.sign_in_experience();
    let original = experience.get().await.expect("row");
    let mut off = original.clone();
    off.social.retain(|p| p != "google");
    experience.update(&off, None).await.expect("update row");
    let token = env.token(
        env.google_claims(&unique("s"), &email(), true),
        &env.native_id,
    );
    let res = env.sign_in(&token, json!({})).await;
    experience
        .update(&original, None)
        .await
        .expect("restore row");

    assert_eq!(res.status, StatusCode::FORBIDDEN, "{}", res.text());
    assert_eq!(
        res.json(),
        err("method_disabled", "This sign-in method is turned off")
    );
    assert_eq!(env.discovery_calls(), 0, "the provider was never asked");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_provider_switched_off_in_the_config_answers_400_and_is_never_asked() {
    let Some(env) = env_with(SocialProvider::Google, |p| p.enabled = Some(false)).await else {
        return;
    };
    let token = env.token(
        env.google_claims(&unique("s"), &email(), true),
        &env.native_id,
    );
    let res = env.sign_in(&token, json!({})).await;
    assert_eq!(res.status, StatusCode::BAD_REQUEST, "{}", res.text());
    assert_eq!(
        res.json(),
        err("social_provider_not_configured", MSG_NOT_CONFIGURED)
    );
    assert_eq!(env.discovery_calls(), 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn an_enabled_provider_without_client_ids_fails_closed_everywhere() {
    for provider in [SocialProvider::Google, SocialProvider::Apple] {
        let Some(mut env) = env_with(provider, |p| {
            p.enabled = Some(true);
            p.web_client_id = None;
            p.native_client_ids = Vec::new();
        })
        .await
        else {
            return;
        };
        let fixed = err("social_provider_not_configured", MSG_NOT_CONFIGURED);
        let claims = match provider {
            SocialProvider::Google => env.google_claims(&unique("s"), &email(), true),
            SocialProvider::Apple => env.apple_claims(&unique("s"), &email(), false),
        };
        // Even a token that would verify is not looked at.
        let token = env.token(claims, "any-audience");
        let res = env.sign_in(&token, json!({})).await;
        assert_eq!(
            res.status,
            StatusCode::BAD_REQUEST,
            "{provider}: {}",
            res.text()
        );
        assert_eq!(res.json(), fixed, "{provider}");

        // The link route and the browser flow answer the same.
        let user = env.existing_user(&email(), true).await;
        let res = env.link(&user, &token).await;
        assert_eq!(res.status, StatusCode::BAD_REQUEST, "{provider}");
        assert_eq!(res.json(), fixed, "{provider}");
        let uri = format!(
            "/social/{provider}/authorize?client_id={}&redirect_uri=https%3A%2F%2Fapp.example.invalid%2Fcb",
            env.client_id
        );
        let res = send(
            &env.app,
            Request::builder()
                .method(Method::GET)
                .uri(uri)
                .body(Body::empty())
                .expect("valid request"),
        )
        .await;
        assert_eq!(res.status, StatusCode::BAD_REQUEST, "{provider}");
        assert_eq!(res.json(), fixed, "{provider}");
        assert_eq!(env.discovery_calls(), 0, "{provider}: never asked");
        env.cleanup().await;
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_native_id_alone_is_enough_to_verify_but_not_to_start_the_browser_flow() {
    let Some(mut env) = env_with(SocialProvider::Apple, |p| p.web_client_id = None).await else {
        return;
    };
    let (sub, mail) = (unique("a-sub"), email());
    let token = env.token(env.apple_claims(&sub, &mail, false), &env.native_id);
    assert_recorded_shape(&env.sign_in(&token, json!({})).await, true);
    env.created(&mail).await;

    let res = send(
        &env.app,
        Request::builder()
            .method(Method::GET)
            .uri(format!("/social/apple/authorize?client_id={}&redirect_uri=https%3A%2F%2Fapp.example.invalid%2Fcb", env.client_id))
            .body(Body::empty())
            .expect("valid request"),
    )
    .await;
    assert_eq!(res.status, StatusCode::BAD_REQUEST);
    assert_eq!(
        res.json(),
        err("social_provider_not_configured", MSG_NOT_CONFIGURED)
    );
    env.cleanup().await;
}

// ── Browser flow: the code exchange goes through the crate ──────────────────────

/// A P-256 key for the Apple client secret, generated once, with `APPLE_*` and
/// `GOOGLE_CLIENT_SECRET` set to match. (Process-wide and idempotent: every test that reads
/// them wants the same values.)
fn apple_public_pem() -> &'static str {
    static KEY: OnceLock<String> = OnceLock::new();
    KEY.get_or_init(|| {
        let group = openssl::ec::EcGroup::from_curve_name(openssl::nid::Nid::X9_62_PRIME256V1)
            .expect("curve");
        let key = openssl::pkey::PKey::from_ec_key(
            openssl::ec::EcKey::generate(&group).expect("generate EC key"),
        )
        .expect("pkey");
        let private =
            String::from_utf8(key.private_key_to_pem_pkcs8().expect("pem")).expect("utf8");
        std::env::set_var("APPLE_TEAM_ID", APPLE_TEAM);
        std::env::set_var("APPLE_KEY_ID", APPLE_KEY_ID);
        std::env::set_var("APPLE_PRIVATE_KEY", private.replace('\n', "\\n"));
        std::env::set_var("GOOGLE_CLIENT_SECRET", GOOGLE_SECRET);
        String::from_utf8(key.public_key_to_pem().expect("public pem")).expect("utf8")
    })
}

/// Save the state the authorize step would, and return its id.
async fn saved_state(env: &Env, nonce: Option<&str>) -> String {
    saved_state_for(env, nonce, REDIRECT).await
}

/// Like `saved_state`, for a state row that carries `redirect_uri` (one that may predate the
/// check at the authorize step).
async fn saved_state_for(env: &Env, nonce: Option<&str>, redirect_uri: &str) -> String {
    let id = unique("state");
    env.state
        .storage
        .social()
        .save_state(&SocialLoginState {
            id: id.clone(),
            provider: env.provider,
            oauth_params: json!({
                "redirect_uri": redirect_uri,
                "client_id": env.client_id,
                "code_challenge": CHALLENGE,
                "code_challenge_method": "S256",
            }),
            nonce: nonce.map(str::to_string),
            created_at: Utc::now(),
            expires_at: Utc::now() + chrono::Duration::minutes(10),
        })
        .await
        .expect("save state");
    id
}

async fn callback(env: &Env, code: &str, state: &str) -> TestResponse {
    let req = match env.provider {
        SocialProvider::Google => Request::builder()
            .method(Method::GET)
            .uri(format!("/social/google/callback?code={code}&state={state}"))
            .header("x-real-ip", random_ip())
            .body(Body::empty()),
        SocialProvider::Apple => Request::builder()
            .method(Method::POST)
            .uri("/social/apple/callback")
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .header("x-real-ip", random_ip())
            .body(Body::from(format!("code={code}&state={state}"))),
    }
    .expect("valid request");
    send(&env.app, req).await
}

fn location(res: &TestResponse) -> String {
    res.headers
        .get(header::LOCATION)
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default()
        .to_string()
}

#[tokio::test(flavor = "multi_thread")]
async fn google_code_exchange_runs_through_the_crate_with_basic_auth() {
    apple_public_pem();
    let Some(mut env) = env(SocialProvider::Google).await else {
        return;
    };
    let (sub, mail) = (unique("g-sub"), email());
    let nonce = unique("nonce");
    let mut claims = env.google_claims(&sub, &mail, true);
    claims["nonce"] = json!(nonce);
    *env.stub.claims.lock().expect("lock") = claims;

    let state = saved_state(&env, Some(&nonce)).await;
    let res = callback(&env, "good-code", &state).await;
    assert_eq!(res.status, StatusCode::SEE_OTHER, "{}", res.text());
    assert!(
        location(&res).starts_with(&format!("{REDIRECT}?code=")),
        "{}",
        location(&res)
    );
    let user = env.created(&mail).await;
    assert_eq!(env.identity_owner(&sub).await, Some(user.id));

    // The token request: the code and redirect, the web client id and secret as HTTP Basic.
    let form = env.stub.last_form.lock().expect("lock").clone();
    assert_eq!(
        form.get("grant_type").map(String::as_str),
        Some("authorization_code")
    );
    assert_eq!(form.get("code").map(String::as_str), Some("good-code"));
    assert!(form["redirect_uri"].ends_with("/social/google/callback"));
    assert_eq!(
        *env.stub.last_basic.lock().expect("lock"),
        Some((env.web_id.clone(), GOOGLE_SECRET.to_string()))
    );
    assert_eq!(env.stub.token_calls.load(Ordering::SeqCst), 1);

    // The state is single use.
    let again = callback(&env, "good-code", &state).await;
    assert_eq!(again.status, StatusCode::BAD_REQUEST);
    assert_eq!(
        again.json(),
        err("invalid_or_expired_state", "Invalid or expired state")
    );

    // A rejected code is a bad gateway; an ID token with another nonce is a bad request.
    let state = saved_state(&env, Some(&nonce)).await;
    let res = callback(&env, "bad-code", &state).await;
    assert_eq!(res.status, StatusCode::BAD_GATEWAY, "{}", res.text());
    assert_eq!(
        res.json(),
        err("token_exchange_failed", "Token exchange failed")
    );
    let state = saved_state(&env, Some("a-different-nonce")).await;
    let res = callback(&env, "good-code", &state).await;
    assert_eq!(res.status, StatusCode::BAD_REQUEST, "{}", res.text());
    assert_eq!(
        res.json(),
        err("id_token_validation_failed", "ID token validation failed")
    );
    // A state without a nonce is not one the authorize step made.
    let state = saved_state(&env, None).await;
    let res = callback(&env, "good-code", &state).await;
    assert_eq!(res.status, StatusCode::BAD_REQUEST);
    assert_eq!(
        res.json(),
        err("invalid_or_expired_state", "Invalid or expired state")
    );
    env.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn apple_code_exchange_sends_an_es256_client_secret_in_the_body() {
    let public = apple_public_pem();
    let Some(mut env) = env(SocialProvider::Apple).await else {
        return;
    };
    let (sub, relay) = (
        unique("a-sub"),
        format!("{}@privaterelay.appleid.com", unique("relay")),
    );
    let nonce = unique("nonce");
    let mut claims = env.apple_claims(&sub, &relay, true);
    claims["nonce"] = json!(nonce);
    *env.stub.claims.lock().expect("lock") = claims;

    let state = saved_state(&env, Some(&nonce)).await;
    let res = callback(&env, "good-code", &state).await;
    assert_eq!(res.status, StatusCode::SEE_OTHER, "{}", res.text());
    assert!(location(&res).starts_with(&format!("{REDIRECT}?code=")));
    let user = env.created(&relay).await;
    assert_eq!(env.identity_owner(&sub).await, Some(user.id));

    // Apple takes the client id and the secret in the body, not as HTTP Basic.
    let form = env.stub.last_form.lock().expect("lock").clone();
    assert!(env.stub.last_basic.lock().expect("lock").is_none());
    assert_eq!(form.get("client_id"), Some(&env.web_id));
    let secret = form
        .get("client_secret")
        .expect("client_secret in the body");

    // The secret is an ES256 JWT by the team, for the Services ID, signed with the `.p8` key.
    let header = jsonwebtoken::decode_header(secret).expect("header");
    assert_eq!(header.alg, jsonwebtoken::Algorithm::ES256);
    assert_eq!(header.kid.as_deref(), Some(APPLE_KEY_ID));
    let mut validation = jsonwebtoken::Validation::new(jsonwebtoken::Algorithm::ES256);
    validation.set_audience(&["https://appleid.apple.com"]);
    validation.set_issuer(&[APPLE_TEAM]);
    validation.set_required_spec_claims(&["exp", "iss", "aud", "sub"]);
    let decoded = jsonwebtoken::decode::<Value>(
        secret,
        &jsonwebtoken::DecodingKey::from_ec_pem(public.as_bytes()).expect("public key"),
        &validation,
    )
    .expect("the client secret verifies with the public key");
    assert_eq!(decoded.claims["sub"], json!(env.web_id));
    let (iat, exp) = (
        decoded.claims["iat"].as_i64().expect("iat"),
        decoded.claims["exp"].as_i64().expect("exp"),
    );
    assert!(exp - iat <= 300, "short-lived: {}s", exp - iat);
    env.cleanup().await;
}

// ── Browser flow: where the browser may be sent back to ─────────────────────────

fn authorize_uri(env: &Env, client_id: &str, redirect_uri: &str) -> String {
    format!(
        "/social/{}/authorize?code_challenge={CHALLENGE}&code_challenge_method=S256&client_id={}&redirect_uri={}",
        env.provider,
        urlencoding::encode(client_id),
        urlencoding::encode(redirect_uri)
    )
}

async fn get(env: &Env, uri: &str) -> TestResponse {
    send(
        &env.app,
        Request::builder()
            .method(Method::GET)
            .uri(uri)
            .body(Body::empty())
            .expect("valid request"),
    )
    .await
}

#[tokio::test(flavor = "multi_thread")]
async fn the_browser_flow_only_starts_for_a_registered_client_and_redirect() {
    for provider in [SocialProvider::Google, SocialProvider::Apple] {
        let Some(env) = env(provider).await else {
            return;
        };
        // Registered client, registered redirect: on to the provider, unchanged.
        let res = get(&env, &authorize_uri(&env, &env.client_id, REDIRECT)).await;
        assert_eq!(res.status, StatusCode::TEMPORARY_REDIRECT, "{}", res.text());
        let to = location(&res);
        let host = match provider {
            SocialProvider::Google => "https://accounts.google.com/o/oauth2/v2/auth?",
            SocialProvider::Apple => "https://appleid.apple.com/auth/authorize?",
        };
        assert!(to.starts_with(host), "{to}");
        assert!(to.contains(&format!("client_id={}", env.web_id)), "{to}");

        // A redirect that is not the client's (another host, a prefix, a trailing slash, another
        // scheme, an extra query) is refused, and so is an unknown or empty client.
        for (client, redirect) in [
            (env.client_id.as_str(), "https://evil.example.invalid/cb"),
            (env.client_id.as_str(), "https://app.example.invalid/cb/"),
            (env.client_id.as_str(), "https://app.example.invalid/cb?x=1"),
            (env.client_id.as_str(), "http://app.example.invalid/cb"),
            (env.client_id.as_str(), "https://app.example.invalid"),
            (env.client_id.as_str(), ""),
            ("no-such-client", REDIRECT),
            ("", REDIRECT),
        ] {
            let res = get(&env, &authorize_uri(&env, client, redirect)).await;
            assert_eq!(
                res.status,
                StatusCode::BAD_REQUEST,
                "{provider} {client:?} {redirect:?}: {}",
                res.text()
            );
            assert_eq!(res.json(), err("invalid_redirect_uri", MSG_TARGET));
            assert!(res.headers.get(header::LOCATION).is_none());
        }
        env.cleanup().await;
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_state_with_an_unregistered_redirect_gets_no_code_at_the_callback() {
    // A state row can predate the check at the authorize step: the callback looks again,
    // before the provider is asked for anything and before any code is issued.
    apple_public_pem(); // sets GOOGLE_CLIENT_SECRET for the last step
    let Some(mut env) = env(SocialProvider::Google).await else {
        return;
    };
    let (sub, mail) = (unique("g-sub"), email());
    let nonce = unique("nonce");
    let mut claims = env.google_claims(&sub, &mail, true);
    claims["nonce"] = json!(nonce);
    *env.stub.claims.lock().expect("lock") = claims;

    for redirect in [
        "https://evil.example.invalid/cb",
        "https://app.example.invalid/cb/",
    ] {
        let state = saved_state_for(&env, Some(&nonce), redirect).await;
        let res = callback(&env, "good-code", &state).await;
        assert_eq!(
            res.status,
            StatusCode::BAD_REQUEST,
            "{redirect}: {}",
            res.text()
        );
        assert_eq!(res.json(), err("invalid_redirect_uri", MSG_TARGET));
        assert!(res.headers.get(header::LOCATION).is_none(), "{redirect}");
    }
    // A client that has since been removed is refused the same way.
    let state = saved_state(&env, Some(&nonce)).await;
    env.state
        .storage
        .clients()
        .delete(&env.client_id)
        .await
        .expect("remove client");
    let res = callback(&env, "good-code", &state).await;
    assert_eq!(res.status, StatusCode::BAD_REQUEST, "{}", res.text());
    assert_eq!(res.json(), err("invalid_redirect_uri", MSG_TARGET));

    // The provider was never asked and nobody was signed in or created.
    assert_eq!(env.stub.token_calls.load(Ordering::SeqCst), 0);
    assert_eq!(env.discovery_calls(), 0);
    assert!(env.user_by_email(&mail).await.is_none());
    assert_eq!(env.identity_owner(&sub).await, None);

    // Registered again, the same flow ends in the 303 with a code.
    env.state
        .storage
        .clients()
        .upsert(
            &OAuthClient::new(
                env.client_id.clone(),
                "Social test client".to_string(),
                vec![REDIRECT.to_string()],
                vec!["openid".to_string()],
            )
            .as_first_party(),
        )
        .await
        .expect("register client");
    let state = saved_state(&env, Some(&nonce)).await;
    let res = callback(&env, "good-code", &state).await;
    assert_eq!(res.status, StatusCode::SEE_OTHER, "{}", res.text());
    assert!(location(&res).starts_with(&format!("{REDIRECT}?code=")));
    env.created(&mail).await;
    env.cleanup().await;
}

// ── Browser flow: the checks `/authorize` applies ───────────────────────────────

/// A registered third-party client (public unless `confidential`) for the browser flow.
async fn third_party(env: &Env, scopes: &[&str], confidential: bool) -> String {
    let id = unique("social-third");
    let mut client = OAuthClient::new(
        id.clone(),
        "Third-party test client".to_string(),
        vec![REDIRECT.to_string()],
        scopes.iter().map(|s| s.to_string()).collect(),
    );
    if confidential {
        client.client_type = lullaby_common::ClientType::Confidential;
    }
    env.state
        .storage
        .clients()
        .upsert(&client)
        .await
        .expect("register client");
    id
}

/// The provider's callback for a state that carries `extra` (the app's request) next to
/// `client_id` and `REDIRECT`, for the person with `mail`.
async fn callback_with(
    env: &Env,
    client_id: &str,
    extra: Value,
    mail: &str,
    sub: &str,
) -> TestResponse {
    apple_public_pem();
    let nonce = unique("nonce");
    let mut claims = env.google_claims(sub, mail, true);
    claims["nonce"] = json!(nonce);
    *env.stub.claims.lock().expect("lock") = claims;
    let mut params = json!({"redirect_uri": REDIRECT, "client_id": client_id});
    if let (Some(p), Some(e)) = (params.as_object_mut(), extra.as_object()) {
        p.extend(e.clone());
    }
    let id = unique("state");
    env.state
        .storage
        .social()
        .save_state(&SocialLoginState {
            id: id.clone(),
            provider: env.provider,
            oauth_params: params,
            nonce: Some(nonce),
            created_at: Utc::now(),
            expires_at: Utc::now() + chrono::Duration::minutes(10),
        })
        .await
        .expect("save state");
    callback(env, "good-code", &id).await
}

// ── Browser flow: the handoff to the hosted consent and terms steps ──────────────

/// The handoff page the callback sends a signed-in person to when the app's request needs a step
/// only the hosted page has (consent, terms): the request in the query, the secret in the fragment.
fn assert_handoff_redirect(loc: &str, client: &str) {
    assert!(loc.starts_with("/sign-in/sso?"), "{loc}");
    assert!(loc.contains(&format!("client_id={client}")), "{loc}");
    assert!(loc.contains("#h="), "{loc}");
    let (before, secret) = loc.split_once("#h=").expect("a fragment");
    assert!(
        !before.contains("code=") && !before.contains(secret),
        "{loc}"
    );
    assert_eq!(secret.len(), 43, "{loc}");
}

/// `(secret, cookie pair)` of a callback answer that handed the person off: the secret from the
/// fragment, the browser token from the `HttpOnly` cookie.
fn handoff_of(res: &TestResponse) -> (String, String) {
    let loc = location(res);
    let secret = loc
        .split_once("#h=")
        .expect("a handoff fragment")
        .1
        .to_string();
    let cookie = res
        .headers
        .get_all(header::SET_COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .find(|v| v.starts_with("lullaby_sso_handoff="))
        .expect("the handoff cookie")
        .to_string();
    for flag in ["HttpOnly", "SameSite=Lax", "Path=/sso/", "Max-Age=60"] {
        assert!(cookie.contains(flag), "{flag} in {cookie}");
    }
    let pair = cookie.split(';').next().expect("a pair").to_string();
    (secret, pair)
}

/// `POST /oauth/authorize` the way the hosted page sends it, with the handoff's access token.
async fn page_authorize(env: &Env, token: &str, client: &str, scope: &str) -> TestResponse {
    let body = [
        ("client_id", client),
        ("redirect_uri", REDIRECT),
        ("scope", scope),
        ("response_type", "code"),
        ("state", "app-state"),
        ("nonce", "app-nonce"),
        ("code_challenge", CHALLENGE),
        ("code_challenge_method", "S256"),
    ]
    .iter()
    .map(|(k, v)| format!("{k}={}", urlencoding::encode(v)))
    .collect::<Vec<_>>()
    .join("&");
    send(
        &env.app,
        Request::builder()
            .method(Method::POST)
            .uri("/oauth/authorize")
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .header(header::AUTHORIZATION, format!("Bearer {token}"))
            .header("x-real-ip", random_ip())
            .body(Body::from(body))
            .expect("valid request"),
    )
    .await
}

/// Make `client` ask for the terms; the caller restores the returned row.
async fn require_terms(env: &Env, client: &str) -> lullaby_common::SignInExperience {
    let store = env.state.storage.sign_in_experience();
    let original = store.get().await.expect("row");
    let mut changed = original.clone();
    changed.sign_up.require_terms = vec![client.to_string()];
    store.update(&changed, None).await.expect("update row");
    original
}

fn app_request() -> Value {
    json!({
        "scope": "openid", "state": "app-state", "nonce": "app-nonce",
        "code_challenge": CHALLENGE, "code_challenge_method": "S256",
    })
}

#[tokio::test(flavor = "multi_thread")]
async fn a_social_sign_in_that_needs_consent_continues_on_the_hosted_consent_step() {
    use base64::Engine as _;
    let Some(mut env) = env(SocialProvider::Google).await else {
        return;
    };
    let client = third_party(&env, &["openid", "profile"], false).await;
    let (sub, mail) = (unique("g-sub"), email());
    let (verifier, challenge) = crate::handlers::sso_binding_tests::pkce();
    let mut request = app_request();
    request["code_challenge"] = json!(challenge);

    // The callback sends no code to the app: a handoff for the hosted page and its cookie.
    let res = callback_with(&env, &client, request, &mail, &sub).await;
    assert_eq!(res.status, StatusCode::SEE_OTHER, "{}", res.text());
    assert_handoff_redirect(&location(&res), &client);
    assert!(!location(&res).contains("code="), "{}", location(&res));
    let (secret, cookie) = handoff_of(&res);
    let user = env.created(&mail).await;

    // The page takes it: an access token and no refresh token, for an `sp` handoff.
    let taken = send(
        &env.app,
        handoff_request(&secret, "authorize", Some(&cookie)),
    )
    .await;
    assert_eq!(taken.status, StatusCode::OK, "{}", taken.text());
    let body = taken.json();
    assert_eq!(body["initiated"], "sp", "{body}");
    assert!(body.get("refresh_token").is_none(), "{body}");
    assert_eq!(body["account"]["org_name"], "", "{body}");
    let token = body["access_token"].as_str().expect("a token").to_string();

    // Spent on `POST /oauth/authorize`: consent is still owed, and nothing was issued.
    let res = page_authorize(&env, &token, &client, "openid").await;
    assert_eq!(res.json()["error"], "consent_required", "{}", res.text());

    // The person allows it; the app gets a code that carries its request.
    let res = authed(
        &env.app,
        Method::POST,
        "/authorize/consent",
        &token,
        Some(&json!({
            "client_id": client, "scope": "openid", "redirect_uri": REDIRECT,
            "state": "app-state", "nonce": "app-nonce", "response_type": "code",
            "code_challenge": challenge, "code_challenge_method": "S256",
            "consent": "allow",
        })),
    )
    .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    let to = res.json()["redirect_uri"]
        .as_str()
        .expect("a redirect")
        .to_string();
    assert!(to.starts_with(&format!("{REDIRECT}?code=")), "{to}");
    assert!(to.ends_with("&state=app-state"), "{to}");
    let code = to
        .trim_start_matches(&format!("{REDIRECT}?code="))
        .split('&')
        .next()
        .expect("code")
        .to_string();
    let stored = env
        .state
        .storage
        .codes()
        .get(&code)
        .await
        .unwrap()
        .expect("code");
    assert_eq!(stored.user_id, user.id);
    assert_eq!(stored.nonce.as_deref(), Some("app-nonce"));
    assert_eq!(stored.code_challenge.as_deref(), Some(challenge.as_str()));

    let body = format!(
        "grant_type=authorization_code&code={code}&redirect_uri={}&client_id={client}&code_verifier={verifier}",
        urlencoding::encode(REDIRECT),
    );
    let res = send(
        &env.app,
        Request::builder()
            .method(Method::POST)
            .uri("/token")
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(Body::from(body))
            .expect("valid request"),
    )
    .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    let id_token = res.json()["id_token"]
        .as_str()
        .expect("an ID token")
        .to_string();
    let claims: Value = serde_json::from_slice(
        &base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(id_token.split('.').nth(1).expect("a JWT"))
            .expect("base64"),
    )
    .expect("claims");
    assert_eq!(claims["nonce"], "app-nonce", "{claims}");
    assert!(
        claims["aud"] == json!(client) || claims["aud"] == json!([client]),
        "{claims}"
    );
    let _ = env.state.storage.clients().delete(&client).await;
    env.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_social_handoff_is_taken_once_with_its_cookie_and_only_to_authorize() {
    let Some(env) = env(SocialProvider::Google).await else {
        return;
    };
    let client = third_party(&env, &["openid"], false).await;
    let (sub, mail) = (unique("g-sub"), email());
    let handoff = || async {
        let res = callback_with(&env, &client, app_request(), &mail, &sub).await;
        assert_handoff_redirect(&location(&res), &client);
        handoff_of(&res)
    };

    // Twice: the second take finds nothing.
    let (secret, cookie) = handoff().await;
    let first = send(
        &env.app,
        handoff_request(&secret, "authorize", Some(&cookie)),
    )
    .await;
    assert_eq!(first.status, StatusCode::OK, "{}", first.text());
    let second = send(
        &env.app,
        handoff_request(&secret, "authorize", Some(&cookie)),
    )
    .await;
    assert_eq!(
        second.json()["error"],
        "invalid_handoff",
        "{}",
        second.text()
    );

    // Without the cookie, or with another browser's: refused, and the handoff is spent.
    let (secret, cookie) = handoff().await;
    let bare = send(&env.app, handoff_request(&secret, "authorize", None)).await;
    assert_eq!(bare.json()["error"], "invalid_handoff", "{}", bare.text());
    let retry = send(
        &env.app,
        handoff_request(&secret, "authorize", Some(&cookie)),
    )
    .await;
    assert_eq!(retry.json()["error"], "invalid_handoff", "{}", retry.text());
    let (secret, _) = handoff().await;
    let other = send(
        &env.app,
        handoff_request(
            &secret,
            "authorize",
            Some("lullaby_sso_handoff=not-the-token"),
        ),
    )
    .await;
    assert_eq!(other.json()["error"], "invalid_handoff", "{}", other.text());

    // Expired: not taken.
    let (secret, cookie) = handoff().await;
    let pool = sqlx::PgPool::connect(&test_database_url().expect("database url"))
        .await
        .expect("connect");
    sqlx::query(
        "UPDATE sso_handoffs SET expires_at = NOW() - INTERVAL '1 second' WHERE handoff_hash = $1",
    )
    .bind(crate::handlers::sso_flow::handoff_hash(&secret))
    .execute(&pool)
    .await
    .expect("expire");
    let late = send(
        &env.app,
        handoff_request(&secret, "authorize", Some(&cookie)),
    )
    .await;
    assert_eq!(late.json()["error"], "invalid_handoff", "{}", late.text());

    // This handoff has no organization: it never becomes a hosted web session (no refresh token
    // is ever handed out), and the ask spends it.
    let (secret, cookie) = handoff().await;
    let res = send(
        &env.app,
        handoff_request(&secret, "web_session", Some(&cookie)),
    )
    .await;
    assert_eq!(res.json()["error"], "invalid_handoff", "{}", res.text());
    assert!(!res.text().contains("refresh_token"), "{}", res.text());
    let again = send(
        &env.app,
        handoff_request(&secret, "authorize", Some(&cookie)),
    )
    .await;
    assert_eq!(again.json()["error"], "invalid_handoff", "{}", again.text());

    // `auto` would choose a web session for a handoff with no request id; here it is refused.
    let (secret, cookie) = handoff().await;
    let res = post_handoff_auto(&env.app, &secret, None, Some(&cookie)).await;
    assert_eq!(res.status, StatusCode::BAD_REQUEST, "{}", res.text());
    assert_eq!(res.json()["error"], "invalid_handoff", "{}", res.text());
    let _ = env.state.storage.clients().delete(&client).await;
    env.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_person_who_owes_the_apps_terms_is_handed_off_to_the_terms_step() {
    let Some(mut env) = env(SocialProvider::Google).await else {
        return;
    };
    let client = third_party(&env, &["openid"], false).await;
    let (sub, mail) = (unique("g-sub"), email());

    // Consent already given, terms owed: the same handoff, and `/oauth/authorize` answers
    // `terms_required` until they are accepted.
    let res = callback_with(&env, &client, app_request(), &mail, &sub).await;
    assert_handoff_redirect(&location(&res), &client);
    let user = env.created(&mail).await;
    env.state
        .storage
        .consent()
        .grant(&lullaby_common::UserConsent {
            user_id: user.id,
            client_id: client.clone(),
            scopes: vec!["openid".to_string()],
            granted_at: Utc::now(),
        })
        .await
        .expect("grant");
    let original = require_terms(&env, &client).await;

    let res = callback_with(&env, &client, app_request(), &mail, &sub).await;
    assert_eq!(res.status, StatusCode::SEE_OTHER, "{}", res.text());
    assert_handoff_redirect(&location(&res), &client);
    assert!(!location(&res).contains("code="), "{}", location(&res));
    let (secret, cookie) = handoff_of(&res);
    let taken = send(
        &env.app,
        handoff_request(&secret, "authorize", Some(&cookie)),
    )
    .await;
    assert_eq!(taken.status, StatusCode::OK, "{}", taken.text());
    let token = taken.json()["access_token"]
        .as_str()
        .expect("a token")
        .to_string();
    let res = page_authorize(&env, &token, &client, "openid").await;
    assert_eq!(res.status, StatusCode::FORBIDDEN, "{}", res.text());
    assert_eq!(res.json()["error"], "terms_required", "{}", res.text());

    // Accepted: the app gets its code.
    let res = authed(
        &env.app,
        Method::POST,
        "/account/consents",
        &token,
        Some(&json!({"purpose": "account", "channel": "web"})),
    )
    .await;
    assert!(res.status.is_success(), "{}: {}", res.status, res.text());
    let res = page_authorize(&env, &token, &client, "openid").await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    assert!(res.json()["redirect_uri"]
        .as_str()
        .unwrap()
        .contains("code="));

    let _ = env
        .state
        .storage
        .sign_in_experience()
        .update(&original, None)
        .await;
    let _ = env.state.storage.clients().delete(&client).await;
    env.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_social_handoff_is_not_honoured_for_an_account_suspended_after_the_callback() {
    let Some(mut env) = env(SocialProvider::Google).await else {
        return;
    };
    let client = third_party(&env, &["openid"], false).await;
    let (sub, mail) = (unique("g-sub"), email());
    let res = callback_with(&env, &client, app_request(), &mail, &sub).await;
    let (secret, cookie) = handoff_of(&res);
    let user = env.created(&mail).await;

    set_status(&env, user.id, lullaby_common::UserStatus::Suspended).await;
    let taken = send(
        &env.app,
        handoff_request(&secret, "authorize", Some(&cookie)),
    )
    .await;
    assert_eq!(taken.status, StatusCode::BAD_REQUEST, "{}", taken.text());
    assert_eq!(taken.json()["error"], "invalid_handoff", "{}", taken.text());
    assert!(!taken.text().contains("access_token"), "{}", taken.text());

    // A suspended account gets no handoff at the callback either.
    let res = callback_with(&env, &client, app_request(), &mail, &sub).await;
    assert!(
        location(&res).starts_with(&format!("{REDIRECT}?error=access_denied")),
        "{}",
        location(&res)
    );
    assert!(res.headers.get(header::SET_COOKIE).is_none());
    let _ = env.state.storage.clients().delete(&client).await;
    env.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn an_already_consented_third_party_app_still_gets_its_code_straight_from_the_callback() {
    let Some(mut env) = env(SocialProvider::Google).await else {
        return;
    };
    let client = third_party(&env, &["openid"], false).await;
    let (sub, mail) = (unique("g-sub"), email());
    let res = callback_with(&env, &client, app_request(), &mail, &sub).await;
    assert_handoff_redirect(&location(&res), &client);
    let user = env.created(&mail).await;
    env.state
        .storage
        .consent()
        .grant(&lullaby_common::UserConsent {
            user_id: user.id,
            client_id: client.clone(),
            scopes: vec!["openid".to_string()],
            granted_at: Utc::now(),
        })
        .await
        .expect("grant");
    let res = callback_with(&env, &client, app_request(), &mail, &sub).await;
    assert!(
        location(&res).starts_with(&format!("{REDIRECT}?code=")),
        "{}",
        location(&res)
    );
    assert!(res.headers.get(header::SET_COOKIE).is_none());
    let _ = env.state.storage.clients().delete(&client).await;
    env.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_third_party_app_gets_no_code_without_consent_and_the_code_carries_its_request() {
    let Some(mut env) = env(SocialProvider::Google).await else {
        return;
    };
    let client = third_party(&env, &["openid", "profile"], false).await;
    let (sub, mail) = (unique("g-sub"), email());
    let request = json!({
        "scope": "openid", "state": "app-state", "nonce": "app-nonce",
        "code_challenge": CHALLENGE, "code_challenge_method": "S256",
    });

    // Not consented yet: the sign-in is verified, but no code goes to the app. The browser is
    // handed to the hosted page with the sign-in (a one-time handoff), which runs the consent
    // step with the app's request.
    let res = callback_with(&env, &client, request.clone(), &mail, &sub).await;
    assert_eq!(res.status, StatusCode::SEE_OTHER, "{}", res.text());
    let loc = location(&res);
    assert_handoff_redirect(&loc, &client);
    for part in [
        "scope=openid".to_string(),
        format!("code_challenge={CHALLENGE}"),
        "nonce=app-nonce".to_string(),
        "state=app-state".to_string(),
    ] {
        assert!(loc.contains(&part), "{part} in {loc}");
    }
    let user = env.created(&mail).await;

    // Consent for a different scope does not cover this request either.
    let consent = |scopes: &[&str]| lullaby_common::UserConsent {
        user_id: user.id,
        client_id: client.clone(),
        scopes: scopes.iter().map(|s| s.to_string()).collect(),
        granted_at: Utc::now(),
    };
    env.state
        .storage
        .consent()
        .grant(&consent(&["profile"]))
        .await
        .expect("grant");
    let res = callback_with(&env, &client, request.clone(), &mail, &sub).await;
    assert_handoff_redirect(&location(&res), &client);

    // Consent granted: the code goes to the app with its state, PKCE challenge and nonce, and the
    // exchange puts the nonce in the ID token.
    env.state
        .storage
        .consent()
        .grant(&consent(&["openid"]))
        .await
        .expect("grant");
    let res = callback_with(&env, &client, request.clone(), &mail, &sub).await;
    let loc = location(&res);
    assert!(loc.starts_with(&format!("{REDIRECT}?code=")), "{loc}");
    assert!(loc.ends_with("&state=app-state"), "{loc}");
    let code = loc
        .trim_start_matches(&format!("{REDIRECT}?code="))
        .split('&')
        .next()
        .expect("code")
        .to_string();
    let stored = env
        .state
        .storage
        .codes()
        .get(&code)
        .await
        .expect("read")
        .expect("code stored");
    assert_eq!(stored.scopes, vec!["openid".to_string()]);
    assert_eq!(stored.code_challenge.as_deref(), Some(CHALLENGE));
    assert_eq!(stored.nonce.as_deref(), Some("app-nonce"));

    // `prompt=consent` asks again.
    let mut again = request.clone();
    again["prompt"] = json!("consent");
    let res = callback_with(&env, &client, again, &mail, &sub).await;
    assert_handoff_redirect(&location(&res), &client);
    // The hosted page carries `prompt=consent` on to `POST /authorize`.
    assert!(
        location(&res).contains("&prompt=consent"),
        "{}",
        location(&res)
    );
    let _ = env.state.storage.clients().delete(&client).await;
    env.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn the_nonce_the_app_sent_ends_up_in_the_id_token_from_the_code_exchange() {
    use base64::Engine as _;
    let Some(mut env) = env(SocialProvider::Google).await else {
        return;
    };
    // A first-party public client with `openid`: no consent screen, PKCE still required.
    let (sub, mail) = (unique("g-sub"), email());
    let (verifier, challenge) = crate::handlers::sso_binding_tests::pkce();
    let res = callback_with(
        &env,
        &env.client_id.clone(),
        json!({
            "scope": "openid", "nonce": "app-nonce-xyz",
            "code_challenge": challenge, "code_challenge_method": "S256",
        }),
        &mail,
        &sub,
    )
    .await;
    let loc = location(&res);
    assert!(loc.starts_with(&format!("{REDIRECT}?code=")), "{loc}");
    let code = loc
        .trim_start_matches(&format!("{REDIRECT}?code="))
        .to_string();
    env.created(&mail).await;
    let body = format!(
        "grant_type=authorization_code&code={code}&redirect_uri={}&client_id={}&code_verifier={verifier}",
        urlencoding::encode(REDIRECT),
        env.client_id
    );
    let res = send(
        &env.app,
        Request::builder()
            .method(Method::POST)
            .uri("/token")
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(Body::from(body))
            .expect("valid request"),
    )
    .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    let id_token = res.json()["id_token"]
        .as_str()
        .expect("an ID token")
        .to_string();
    let payload = id_token.split('.').nth(1).expect("a JWT");
    let claims: Value = serde_json::from_slice(
        &base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(payload)
            .expect("base64"),
    )
    .expect("claims");
    assert_eq!(claims["nonce"], "app-nonce-xyz", "{claims}");
    env.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_first_party_app_still_completes_without_a_consent_screen() {
    let Some(mut env) = env(SocialProvider::Google).await else {
        return;
    };
    let (sub, mail) = (unique("g-sub"), email());
    let res = callback_with(
        &env,
        &env.client_id.clone(),
        json!({"scope": "openid", "code_challenge": CHALLENGE, "code_challenge_method": "S256"}),
        &mail,
        &sub,
    )
    .await;
    assert!(
        location(&res).starts_with(&format!("{REDIRECT}?code=")),
        "{}",
        location(&res)
    );
    env.created(&mail).await;
    env.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_scope_the_client_is_not_registered_for_is_refused_at_the_start_and_the_callback() {
    for provider in [SocialProvider::Google, SocialProvider::Apple] {
        let Some(mut env) = env(provider).await else {
            return;
        };
        let client = third_party(&env, &["openid"], false).await;
        let start = format!(
            "{}&scope={}",
            authorize_uri(&env, &client, REDIRECT),
            urlencoding::encode("openid admin")
        );
        let res = get(&env, &start).await;
        let loc = location(&res);
        assert!(
            loc.starts_with(&format!("{REDIRECT}?error=invalid_scope")),
            "{provider}: {loc}"
        );

        // A state row that carries one anyway (parked before the check) gets no code.
        if provider == SocialProvider::Google {
            let (sub, mail) = (unique("g-sub"), email());
            let res = callback_with(
                &env,
                &client,
                json!({
                    "scope": "openid admin",
                    "code_challenge": CHALLENGE, "code_challenge_method": "S256",
                }),
                &mail,
                &sub,
            )
            .await;
            let loc = location(&res);
            assert!(
                loc.starts_with(&format!("{REDIRECT}?error=invalid_scope")),
                "{loc}"
            );
            assert!(!loc.contains("code="), "{loc}");
            env.emails.push(mail);
        }
        let _ = env.state.storage.clients().delete(&client).await;
        env.cleanup().await;
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_public_client_without_pkce_is_refused_at_the_start_and_gets_no_code() {
    for provider in [SocialProvider::Google, SocialProvider::Apple] {
        let Some(mut env) = env(provider).await else {
            return;
        };
        // First party or not, a public client must use PKCE.
        for client in [
            env.client_id.clone(),
            third_party(&env, &["openid"], false).await,
        ] {
            let uri = format!(
                "/social/{provider}/authorize?client_id={client}&redirect_uri={}",
                urlencoding::encode(REDIRECT)
            );
            let res = get(&env, &uri).await;
            let loc = location(&res);
            assert!(
                loc.starts_with(&format!("{REDIRECT}?error=invalid_request")),
                "{provider}: {loc}"
            );
            assert!(!loc.contains("accounts.google.com") && !loc.contains("appleid.apple.com"));

            if provider == SocialProvider::Google {
                // A state row parked without a challenge gets no code either.
                let (sub, mail) = (unique("g-sub"), email());
                let res = callback_with(&env, &client, json!({}), &mail, &sub).await;
                let loc = location(&res);
                assert!(
                    loc.starts_with(&format!("{REDIRECT}?error=invalid_request")),
                    "{loc}"
                );
                env.emails.push(mail);
            }
        }
        // A confidential client does not need one.
        let confidential = third_party(&env, &["openid"], true).await;
        let uri = format!(
            "/social/{provider}/authorize?client_id={confidential}&redirect_uri={}",
            urlencoding::encode(REDIRECT)
        );
        let res = get(&env, &uri).await;
        assert!(!location(&res).starts_with(REDIRECT), "{}", location(&res));
        let _ = env.state.storage.clients().delete(&confidential).await;
        env.cleanup().await;
    }
}

// ── Two links at once ───────────────────────────────────────────────────────────

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn links_racing_for_one_account_leave_exactly_one_identity() {
    let Some(mut env) = env(SocialProvider::Google).await else {
        return;
    };
    let user = env.existing_user(&email(), true).await;
    let bearer = env
        .state
        .jwt_service
        .create_access_token(user.id, &user.email, None)
        .expect("access token");
    let racers = 6;
    let barrier = Arc::new(tokio::sync::Barrier::new(racers));
    let mut tasks = Vec::new();
    for _ in 0..racers {
        let token = env.token(
            env.google_claims(&unique("g-sub"), &email(), true),
            &env.native_id,
        );
        let body = json!({"provider": "google", "id_token": token});
        let (app, barrier, bearer) = (env.app.clone(), Arc::clone(&barrier), bearer.clone());
        tasks.push(tokio::spawn(async move {
            let req = Request::builder()
                .method(Method::POST)
                .uri("/social/link")
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::AUTHORIZATION, format!("Bearer {bearer}"))
                .body(Body::from(body.to_string()))
                .expect("valid request");
            barrier.wait().await;
            send(&app, req).await
        }));
    }
    let mut statuses = Vec::new();
    for t in tasks {
        let res = t.await.expect("task");
        if res.status == StatusCode::CONFLICT {
            assert_eq!(res.json(), err("provider_already_linked", MSG_LINKED));
        }
        statuses.push(res.status);
    }
    let ok = statuses.iter().filter(|s| **s == StatusCode::OK).count();
    let conflict = statuses
        .iter()
        .filter(|s| **s == StatusCode::CONFLICT)
        .count();
    assert_eq!((ok, conflict), (1, racers - 1), "{statuses:?}");
    assert_eq!(env.identities_of(user.id).await, 1);
    env.cleanup().await;
}

// ── The bare Google issuer is refused, and recorded ─────────────────────────────

/// A `tracing` writer that keeps everything written to it.
#[derive(Clone, Default)]
struct Captured(Arc<std::sync::Mutex<Vec<u8>>>);

impl std::io::Write for Captured {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().expect("lock").extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl Captured {
    fn text(&self) -> String {
        String::from_utf8_lossy(&self.0.lock().expect("lock")).into_owned()
    }
}

// A current-thread runtime, so the thread-local log capture sees the whole request.
#[tokio::test(flavor = "current_thread")]
async fn a_bare_google_issuer_is_refused_as_before_and_recorded_with_its_reason() {
    let Some(env) = env(SocialProvider::Google).await else {
        return;
    };
    let captured = Captured::default();
    let writer = captured.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::WARN)
        .with_ansi(false)
        .with_writer(move || writer.clone())
        .finish();
    let _logs = tracing::subscriber::set_default(subscriber);

    let (sub, mail) = (unique("g-sub"), email());
    let bare = env.token_at(
        env.google_claims(&sub, &mail, true),
        &env.native_id,
        0,
        300,
        Some("accounts.google.com"),
    );
    // The answer is the one every refused token gets.
    let res = env.sign_in(&bare, json!({})).await;
    assert_refused("bare issuer", &res);
    let logged = captured.text();
    assert!(
        logged.contains("bare_google_issuer") && logged.contains("google"),
        "{logged}"
    );
    // Neither the token nor any claim value is logged.
    for secret in [
        bare.as_str(),
        sub.as_str(),
        mail.as_str(),
        env.native_id.as_str(),
    ] {
        assert!(!logged.contains(secret), "{secret} was logged: {logged}");
    }
    assert!(env.user_by_email(&mail).await.is_none());

    // Other refusals keep their own record: no reason of that name. A token with some other
    // issuer that is not a URL, one for another audience, and a link attempt.
    let before = captured.text().len();
    for token in [
        env.token_at(
            env.google_claims(&unique("s"), &email(), true),
            &env.native_id,
            0,
            300,
            Some("accounts.example.com"),
        ),
        env.token(
            env.google_claims(&unique("s"), &email(), true),
            "someone-elses-app",
        ),
    ] {
        assert_refused("other", &env.sign_in(&token, json!({})).await);
    }
    let rest = captured.text()[before..].to_string();
    assert!(rest.contains("verification failed"), "{rest}");
    assert!(!rest.contains("bare_google_issuer"), "{rest}");

    // The link route records it too, with the same answer.
    let mut env = env;
    let user = env.existing_user(&email(), true).await;
    let res = env.link(&user, &bare).await;
    assert_refused("link", &res);
    assert!(captured.text().matches("bare_google_issuer").count() == 2);
    env.cleanup().await;
}

/// A native app's refresh token from `/social/token` (with its `client_id`, a public native
/// client) refreshes at `POST /token` with only that `client_id` and revokes at `/token/revoke`.
#[tokio::test(flavor = "multi_thread")]
async fn a_native_clients_social_refresh_token_refreshes_and_revokes() {
    let Some(mut env) = env(SocialProvider::Google).await else {
        return;
    };
    let app_id = unique("social-native");
    let mut client = OAuthClient::new(
        app_id.clone(),
        "Native".to_string(),
        vec!["com.example.app:/callback".to_string()],
        vec!["openid".to_string(), "offline_access".to_string()],
    );
    client.native = true;
    env.state.storage.clients().upsert(&client).await.unwrap();
    env.state.jwt_service.add_expected_audience(&app_id);

    let (sub, mail) = (unique("g-sub"), email());
    let token = env.token(env.google_claims(&sub, &mail, true), &env.native_id);
    let res = env.sign_in(&token, json!({ "client_id": app_id })).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    let refresh = res.json()["refresh_token"].as_str().unwrap().to_string();
    let _ = env.created(&mail).await;

    let form = |uri: &'static str, body: String| {
        let app = env.app.clone();
        async move {
            let req = Request::builder()
                .method(Method::POST)
                .uri(uri)
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .header("x-real-ip", random_ip())
                .body(Body::from(body))
                .expect("valid request");
            send(&app, req).await
        }
    };
    let res = form(
        "/token",
        format!("grant_type=refresh_token&client_id={app_id}&refresh_token={refresh}"),
    )
    .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    let rotated = res.json()["refresh_token"].as_str().unwrap().to_string();
    let res = form(
        "/token/revoke",
        format!("token={rotated}&token_type_hint=refresh_token&client_id={app_id}"),
    )
    .await;
    assert!(res.status.is_success(), "{} {}", res.status, res.text());
    let res = form(
        "/token",
        format!("grant_type=refresh_token&client_id={app_id}&refresh_token={rotated}"),
    )
    .await;
    assert_ne!(res.status, StatusCode::OK, "{}", res.text());
    let _ = env.state.storage.clients().delete(&app_id).await;
    env.cleanup().await;
}

/// Suspend or retire `user_id` in the store.
async fn set_status(env: &Env, user_id: Uuid, status: lullaby_common::UserStatus) {
    env.state
        .storage
        .users()
        .set_status(user_id, status)
        .await
        .unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn native_social_sign_in_gives_a_suspended_or_retired_account_no_tokens() {
    let Some(mut env) = env(SocialProvider::Google).await else {
        return;
    };
    let (sub, mail) = (unique("g-sub"), email());
    let token = env.token(env.google_claims(&sub, &mail, true), &env.native_id);
    assert_recorded_shape(&env.sign_in(&token, json!({})).await, true);
    let user = env.created(&mail).await;
    let sessions = env
        .state
        .storage
        .sessions()
        .get_by_user(user.id)
        .await
        .unwrap()
        .len();

    for (status, http, code) in [
        (
            lullaby_common::UserStatus::Suspended,
            StatusCode::FORBIDDEN,
            "account_suspended",
        ),
        (
            lullaby_common::UserStatus::Deleted,
            StatusCode::UNAUTHORIZED,
            "account_inactive",
        ),
    ] {
        set_status(&env, user.id, status).await;
        let token = env.token(env.google_claims(&sub, &mail, true), &env.native_id);
        let res = env.sign_in(&token, json!({})).await;
        assert_eq!(res.status, http, "{status:?}: {}", res.text());
        assert_eq!(res.json()["error"], code, "{status:?}");
        assert!(res.json().get("access_token").is_none());
        assert!(res.json().get("refresh_token").is_none());
        let after = env
            .state
            .storage
            .sessions()
            .get_by_user(user.id)
            .await
            .unwrap()
            .len();
        assert_eq!(after, sessions, "{status:?}: no session row was created");
    }
    env.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn web_social_callback_gives_a_suspended_account_no_authorization_code() {
    apple_public_pem();
    let Some(mut env) = env(SocialProvider::Google).await else {
        return;
    };
    let (sub, mail) = (unique("g-sub"), email());
    let nonce = unique("nonce");
    let mut claims = env.google_claims(&sub, &mail, true);
    claims["nonce"] = json!(nonce);
    *env.stub.claims.lock().expect("lock") = claims;

    // Active: the callback sends the browser back with a code.
    let state = saved_state(&env, Some(&nonce)).await;
    let res = callback(&env, "good-code", &state).await;
    assert_eq!(res.status, StatusCode::SEE_OTHER, "{}", res.text());
    assert!(location(&res).starts_with(&format!("{REDIRECT}?code=")));
    let user = env.created(&mail).await;

    set_status(&env, user.id, lullaby_common::UserStatus::Suspended).await;
    let state = saved_state(&env, Some(&nonce)).await;
    let res = callback(&env, "good-code", &state).await;
    assert_eq!(res.status, StatusCode::SEE_OTHER, "{}", res.text());
    let to = location(&res);
    assert!(
        to.starts_with(&format!("{REDIRECT}?error=access_denied")),
        "{to}"
    );
    assert!(!to.contains("code="), "{to}");
    env.cleanup().await;
}
