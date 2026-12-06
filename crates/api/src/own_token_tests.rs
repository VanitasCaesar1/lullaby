//! Lullaby's own routes accept only own tokens. An access token minted for an app through the
//! OAuth endpoints (an app token) opens `/userinfo` and nothing else of Lullaby's; a token from a
//! direct sign-in is addressed to the issuer unless the client is first-party.
//!
//! DB-backed: each test returns at once without `LULLABY_TEST_DATABASE_URL` and fails under
//! `LULLABY_REQUIRE_DB=1`.

use axum::http::{header, Method, StatusCode};
use axum::Router;
use lullaby_common::{OAuthClient, UserConsent};
use serde_json::{json, Value};
use uuid::Uuid;

use crate::handlers::sign_in_experience::tests::{authed, ROW_LOCK};
use crate::test_http::{get_auth, post_form, post_json};
use crate::test_support::{app_for, test_database_url, test_state_with};
use crate::AppState;

const PASSWORD: &str = "Lullaby-own-Wq4!copper-orchard-73";
const REDIRECT: &str = "https://own-token.example.invalid/callback";
/// RFC 7636 appendix B: the S256 challenge of [`VERIFIER`].
const CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";

struct World {
    state: AppState,
    app: Router,
    /// A third-party client and a first-party one.
    app_client: String,
    first_party_client: String,
    user_id: Uuid,
    email: String,
    /// The account's own token, from `/login` with no client.
    own: String,
}

impl World {
    async fn new() -> Option<(World, crate::handlers::sign_in_experience::tests::RowGuard)> {
        test_database_url()?;
        let row = ROW_LOCK.read().await;
        let state = test_state_with(|c| c.security.test_account_register = true).await;
        let app = app_for(state.clone()).await;
        let mut ids = Vec::new();
        for first_party in [false, true] {
            let id = format!("own-token-{}", Uuid::new_v4().simple());
            let mut client = OAuthClient::new(
                id.clone(),
                "Own token test".to_string(),
                vec![REDIRECT.to_string()],
                ["openid", "profile", "email"].map(String::from).to_vec(),
            );
            client.first_party = first_party;
            state.storage.clients().upsert(&client).await.unwrap();
            state.jwt_service.add_expected_audience(&id);
            ids.push(id);
        }
        let email = format!("own-token-{}@sec.invalid", Uuid::new_v4().simple());
        let res = post_json(
            &app,
            "/register",
            &json!({"email": email, "password": PASSWORD, "name": "Own Token"}),
        )
        .await;
        assert_eq!(res.status, StatusCode::OK, "register: {}", res.text());
        let own = login(&app, &email, None).await;
        let user = state
            .storage
            .users()
            .get_by_email(&email)
            .await
            .unwrap()
            .expect("the account");
        let world = World {
            state,
            app,
            app_client: ids.remove(0),
            first_party_client: ids.remove(0),
            user_id: user.id,
            email,
            own,
        };
        Some((world, row))
    }

    /// An access token for the third-party client from the real code flow: consent, code, `/token`.
    async fn app_token(&self) -> String {
        self.app_tokens().await["access_token"]
            .as_str()
            .unwrap()
            .to_string()
    }

    /// The `/token` answer of the third-party client's code flow.
    async fn app_tokens(&self) -> Value {
        self.app_tokens_for("openid profile").await
    }

    /// The `/token` answer of the third-party client's code flow for `scope`.
    async fn app_tokens_for(&self, scope: &str) -> Value {
        let mut body = authorize_body(&self.app_client, "allow");
        body["scope"] = json!(scope);
        let res = authed(
            &self.app,
            Method::POST,
            "/authorize/consent",
            &self.own,
            Some(&body),
        )
        .await;
        assert_eq!(res.status, StatusCode::OK, "consent: {}", res.text());
        let redirect = res.json()["redirect_uri"].as_str().unwrap().to_string();
        let code = redirect
            .split(['?', '&'])
            .find_map(|p| p.strip_prefix("code="))
            .expect("a code")
            .to_string();
        let res = post_form(
            &self.app,
            "/token",
            &format!(
                "grant_type=authorization_code&code={code}&client_id={}&redirect_uri={REDIRECT}&code_verifier={VERIFIER}",
                self.app_client
            ),
        )
        .await;
        assert_eq!(res.status, StatusCode::OK, "token: {}", res.text());
        res.json()
    }

    async fn cleanup(&self) {
        let _ = self.state.storage.users().delete(self.user_id).await;
        for id in [&self.app_client, &self.first_party_client] {
            let _ = self.state.storage.consent().revoke(self.user_id, id).await;
            let _ = self.state.storage.clients().delete(id).await;
        }
    }

    fn aud(&self, token: &str) -> Vec<String> {
        self.state
            .jwt_service
            .verify_access_token(token)
            .expect("a token of this service")
            .aud
            .expect("an audience")
    }

    fn issuer(&self) -> String {
        self.state.config.jwt.issuer.clone()
    }
}

fn authorize_body(client_id: &str, consent: &str) -> Value {
    json!({
        "client_id": client_id,
        "scope": "openid profile",
        "redirect_uri": REDIRECT,
        "state": "xyz",
        "response_type": "code",
        "code_challenge": CHALLENGE,
        "code_challenge_method": "S256",
        "consent": consent,
    })
}

fn authorize_form(client_id: &str) -> String {
    format!(
        "client_id={client_id}&scope=openid%20profile&redirect_uri={REDIRECT}&state=xyz&response_type=code&code_challenge={CHALLENGE}&code_challenge_method=S256"
    )
}

async fn login(app: &Router, email: &str, client_id: Option<&str>) -> String {
    let mut body = json!({"email": email, "password": PASSWORD});
    if let Some(id) = client_id {
        body["client_id"] = json!(id);
    }
    let res = post_json(app, "/login", &body).await;
    assert_eq!(res.status, StatusCode::OK, "login: {}", res.text());
    res.json()["access_token"].as_str().unwrap().to_string()
}

async fn post_form_auth(
    app: &Router,
    uri: &str,
    token: &str,
    body: String,
) -> crate::test_support::TestResponse {
    let req = axum::http::Request::builder()
        .method(Method::POST)
        .uri(uri)
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .header("x-real-ip", crate::test_http::own_ip())
        .body(axum::body::Body::from(body))
        .unwrap();
    crate::test_support::send(app, req).await
}

/// A pending device code of the third-party client: its user code, for the approval route.
async fn device_user_code(w: &World) -> String {
    let res = post_form(
        &w.app,
        "/device/code",
        &format!("client_id={}&scope=openid", w.app_client),
    )
    .await;
    assert_eq!(res.status, StatusCode::OK, "device code: {}", res.text());
    res.json()["user_code"].as_str().unwrap().to_string()
}

#[tokio::test(flavor = "multi_thread")]
async fn an_app_token_is_refused_on_lullabys_own_routes_and_accepted_at_userinfo() {
    let Some((w, _row)) = World::new().await else {
        return;
    };
    let app_token = w.app_token().await;
    assert_eq!(w.aud(&app_token), vec![w.app_client.clone()]);

    // The account's own token passes each of these: the refusals below are about the audience.
    let res = get_auth(&w.app, "/profile", &w.own).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());

    // /profile
    let res = get_auth(&w.app, "/profile", &app_token).await;
    assert_eq!(res.status, StatusCode::UNAUTHORIZED, "{}", res.text());
    assert!(
        res.text().contains("invalid_access_token"),
        "{}",
        res.text()
    );

    // POST /credentials: no sign-in address is added.
    let added = format!("added-{}@sec.invalid", Uuid::new_v4().simple());
    let body = json!({"credential_type": "email", "identifier": added});
    let res = authed(
        &w.app,
        Method::POST,
        "/credentials",
        &app_token,
        Some(&body),
    )
    .await;
    assert_eq!(res.status, StatusCode::UNAUTHORIZED, "{}", res.text());
    assert!(w
        .state
        .storage
        .users()
        .get_by_email(&added)
        .await
        .unwrap()
        .is_none());

    // POST /authorize with the app's bearer, asking a code for the first-party client.
    let res = post_form_auth(
        &w.app,
        "/authorize",
        &app_token,
        authorize_form(&w.first_party_client),
    )
    .await;
    assert_eq!(res.status, StatusCode::UNAUTHORIZED, "{}", res.text());
    // The same request with the own token issues a code.
    let res = post_form_auth(
        &w.app,
        "/authorize",
        &w.own,
        authorize_form(&w.first_party_client),
    )
    .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());

    // POST /authorize/consent.
    let res = authed(
        &w.app,
        Method::POST,
        "/authorize/consent",
        &app_token,
        Some(&authorize_body(&w.app_client, "allow")),
    )
    .await;
    assert_eq!(res.status, StatusCode::UNAUTHORIZED, "{}", res.text());

    // Device approval.
    let user_code = device_user_code(&w).await;
    let approve = json!({"user_code": user_code, "action": "allow"});
    let res = authed(
        &w.app,
        Method::POST,
        "/device/authorize",
        &app_token,
        Some(&approve),
    )
    .await;
    assert_eq!(res.status, StatusCode::UNAUTHORIZED, "{}", res.text());
    let res = authed(
        &w.app,
        Method::POST,
        "/device/authorize",
        &w.own,
        Some(&approve),
    )
    .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());

    // /userinfo is the app token's route.
    let res = get_auth(&w.app, "/userinfo", &app_token).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    assert_eq!(res.json()["sub"], w.user_id.to_string());

    w.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_first_party_clients_token_is_accepted_on_profile() {
    let Some((w, _row)) = World::new().await else {
        return;
    };
    let token = login(&w.app, &w.email, Some(&w.first_party_client)).await;
    assert_eq!(w.aud(&token), vec![w.first_party_client.clone()]);
    let res = get_auth(&w.app, "/profile", &token).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    w.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn direct_sign_in_for_a_third_party_client_is_addressed_to_the_issuer() {
    let Some((w, _row)) = World::new().await else {
        return;
    };
    let token = login(&w.app, &w.email, Some(&w.app_client)).await;
    assert_eq!(w.aud(&token), vec![w.issuer()]);

    // The hosted page uses it to ask a code for the same client (consent already given).
    w.state
        .storage
        .consent()
        .grant(&UserConsent {
            user_id: w.user_id,
            client_id: w.app_client.clone(),
            scopes: vec!["openid".into(), "profile".into()],
            granted_at: chrono::Utc::now(),
        })
        .await
        .unwrap();
    let res = post_form_auth(&w.app, "/authorize", &token, authorize_form(&w.app_client)).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    assert!(res.json()["redirect_uri"]
        .as_str()
        .unwrap()
        .contains("code="));
    w.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn flipping_a_client_to_third_party_turns_its_tokens_into_app_tokens() {
    let Some((w, _row)) = World::new().await else {
        return;
    };
    let token = login(&w.app, &w.email, Some(&w.first_party_client)).await;
    let res = get_auth(&w.app, "/profile", &token).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());

    let mut client = w
        .state
        .storage
        .clients()
        .get(&w.first_party_client)
        .await
        .unwrap()
        .unwrap();
    client.first_party = false;
    w.state.storage.clients().upsert(&client).await.unwrap();

    let res = get_auth(&w.app, "/profile", &token).await;
    assert_eq!(res.status, StatusCode::UNAUTHORIZED, "{}", res.text());
    // It stays an app token for /userinfo.
    let res = get_auth(&w.app, "/userinfo", &token).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    w.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn an_apps_refresh_token_at_refresh_still_gives_an_app_token() {
    // `/refresh` re-mints for the session's own client: an app that sends its refresh token there
    // instead of `/token` gets another app token, never one Lullaby's own routes accept.
    let Some((w, _row)) = World::new().await else {
        return;
    };
    let mut client = w
        .state
        .storage
        .clients()
        .get(&w.app_client)
        .await
        .unwrap()
        .unwrap();
    client.scopes.push("offline_access".to_string());
    w.state.storage.clients().upsert(&client).await.unwrap();
    let tokens = w.app_tokens_for("openid profile offline_access").await;
    let refresh = tokens["refresh_token"]
        .as_str()
        .expect("the code flow returns a refresh token");
    let res = post_json(&w.app, "/refresh", &json!({ "refresh_token": refresh })).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    let access = res.json()["access_token"].as_str().unwrap().to_string();
    assert_eq!(w.aud(&access), vec![w.app_client.clone()]);
    let res = get_auth(&w.app, "/profile", &access).await;
    assert_eq!(res.status, StatusCode::UNAUTHORIZED, "{}", res.text());
    w.cleanup().await;
}
