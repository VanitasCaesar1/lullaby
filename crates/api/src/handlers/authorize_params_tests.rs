//! `/authorize`'s parameters end to end (`docs/designs/flows-and-contracts.md` §2 and item 13):
//!
//! - one check per row of the parameter table, reached from `AUTHORIZE_PARAMS` so a parameter
//!   listed there without a check fails (`check_param` panics on a name it does not know);
//! - one test per `prompt` answer, and PAR carrying the same parameters;
//! - `terms_required` at each place that mints an authorization code, and a source scan that
//!   keeps it so.
//!
//! DB-backed: each test returns at once without `LULLABY_TEST_DATABASE_URL`.

use std::path::{Path, PathBuf};

use axum::body::Body;
use axum::extract::{Query, State};
use axum::http::{header, Method, Request, StatusCode};
use axum::response::IntoResponse;
use axum::{Extension, Router};
use lullaby_common::{OAuthClient, User, UserConsent, UserRole, UserStatus};
use serde_json::json;
use uuid::Uuid;

use super::authorize::{
    authorize, AuthorizeRequest, ParamStatus, AUTHORIZE_PARAMS, IGNORED_PARAMS, MAX_LOGIN_HINT_LEN,
};
use crate::handlers::sign_in_experience::tests::{authed, RowGuard, ROW_LOCK};
use crate::middleware::suspension_tests::{make_user, session_token};
use crate::test_http::own_ip;
use crate::test_support::{app_for, send, test_database_url, test_state, TestResponse};
use crate::AppState;

const REDIRECT: &str = "https://params-test.example.invalid/callback";
const CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
const STATE: &str = "st-1";

struct Env {
    state: AppState,
    app: Router,
    client_id: String,
    _row: RowGuard,
}

/// A registered public client (first party or not) and the router. Holds the row lock: the
/// sign-in experience is one global row that the terms tests change.
async fn env(first_party: bool) -> Option<Env> {
    test_database_url()?;
    let row = ROW_LOCK.lock().await;
    let state = test_state().await;
    let client_id = format!("params-{}", Uuid::new_v4().simple());
    let mut client = OAuthClient::new(
        client_id.clone(),
        "Params test".to_string(),
        vec![REDIRECT.to_string()],
        ["openid", "profile", "email", "offline_access"]
            .map(String::from)
            .to_vec(),
    );
    client.first_party = first_party;
    state
        .storage
        .clients()
        .upsert(&client)
        .await
        .expect("register client");
    let app = app_for(state.clone()).await;
    Some(Env {
        state,
        app,
        client_id,
        _row: row,
    })
}

impl Env {
    /// `GET /authorize` for this client with `extra` query pairs added, signed out.
    async fn get(&self, extra: &[(&str, &str)]) -> TestResponse {
        let mut pairs = vec![
            ("response_type", "code"),
            ("client_id", self.client_id.as_str()),
            ("redirect_uri", REDIRECT),
            ("scope", "openid"),
            ("state", STATE),
            ("code_challenge", CHALLENGE),
            ("code_challenge_method", "S256"),
        ];
        pairs.extend_from_slice(extra);
        let query: Vec<String> = pairs
            .iter()
            .map(|(k, v)| format!("{k}={}", urlencoding::encode(v)))
            .collect();
        let req = Request::builder()
            .method(Method::GET)
            .uri(format!("/authorize?{}", query.join("&")))
            .header("x-real-ip", own_ip())
            .body(Body::empty())
            .expect("valid request");
        send(&self.app, req).await
    }

    /// The `/authorize` handler for a signed-in person. The route has no middleware that
    /// supplies the user, so a signed-in `GET` is reached by calling the handler.
    async fn get_signed_in(
        &self,
        user: &User,
        extra: impl FnOnce(&mut AuthorizeRequest),
    ) -> String {
        let mut params = AuthorizeRequest {
            response_type: "code".to_string(),
            client_id: self.client_id.clone(),
            redirect_uri: REDIRECT.to_string(),
            scope: "openid".to_string(),
            state: Some(STATE.to_string()),
            code_challenge: Some(CHALLENGE.to_string()),
            code_challenge_method: Some("S256".to_string()),
            ..Default::default()
        };
        extra(&mut params);
        let res = authorize(
            State(self.state.clone()),
            Query(params),
            Some(Extension(user.id)),
            None,
        )
        .await
        .map(IntoResponse::into_response)
        .unwrap_or_else(IntoResponse::into_response);
        res.headers()
            .get(header::LOCATION)
            .and_then(|v| v.to_str().ok())
            .unwrap_or_else(|| panic!("a redirect, got {}", res.status()))
            .to_string()
    }

    /// `POST /authorize` as the hosted page sends it, with the person's access token.
    async fn post(&self, token: &str, scope: &str) -> TestResponse {
        self.post_prompt(token, scope, None).await
    }

    /// `post` with the app's `prompt`, as the hosted page forwards it.
    async fn post_prompt(&self, token: &str, scope: &str, prompt: Option<&str>) -> TestResponse {
        let mut pairs = vec![
            ("client_id", self.client_id.as_str()),
            ("redirect_uri", REDIRECT),
            ("scope", scope),
            ("response_type", "code"),
            ("state", STATE),
            ("code_challenge", CHALLENGE),
            ("code_challenge_method", "S256"),
        ];
        if let Some(p) = prompt {
            pairs.push(("prompt", p));
        }
        let body = pairs
            .iter()
            .map(|(k, v)| format!("{k}={}", urlencoding::encode(v)))
            .collect::<Vec<_>>()
            .join("&");
        let req = Request::builder()
            .method(Method::POST)
            .uri("/authorize")
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .header(header::AUTHORIZATION, format!("Bearer {token}"))
            .header("x-real-ip", own_ip())
            .body(Body::from(body))
            .expect("valid request");
        send(&self.app, req).await
    }

    /// `POST /authorize/consent` with `consent` ("allow" or "deny").
    async fn post_consent(&self, token: &str, consent: &str) -> TestResponse {
        authed(
            &self.app,
            Method::POST,
            "/authorize/consent",
            token,
            Some(&json!({
                "client_id": self.client_id,
                "scope": "openid",
                "redirect_uri": REDIRECT,
                "state": STATE,
                "response_type": "code",
                "code_challenge": CHALLENGE,
                "code_challenge_method": "S256",
                "consent": consent,
            })),
        )
        .await
    }

    async fn user(&self) -> (User, String) {
        let user = make_user(&self.state, UserStatus::Active, UserRole::User).await;
        let (token, _) = session_token(&self.state, &user).await;
        (user, token)
    }

    /// The person accepts the current terms (`POST /account/consents`).
    async fn accept_terms(&self, token: &str) {
        let res = authed(
            &self.app,
            Method::POST,
            "/account/consents",
            token,
            Some(&json!({"purpose": "account", "channel": "web"})),
        )
        .await;
        assert!(res.status.is_success(), "{}: {}", res.status, res.text());
    }

    /// Make this client ask for the terms (`sign_up.require_terms`); the caller restores the row.
    async fn require_terms(&self) -> lullaby_common::SignInExperience {
        let store = self.state.storage.sign_in_experience();
        let original = store.get().await.expect("row");
        let mut changed = original.clone();
        changed.sign_up.require_terms = vec![self.client_id.clone()];
        store.update(&changed, None).await.expect("update row");
        original
    }

    async fn restore(&self, original: &lullaby_common::SignInExperience) {
        let _ = self
            .state
            .storage
            .sign_in_experience()
            .update(original, None)
            .await;
    }

    /// Consent already granted for `openid`, so the existing-consent branch applies.
    async fn grant_consent(&self, user: &User) {
        self.state
            .storage
            .consent()
            .grant(&UserConsent {
                user_id: user.id,
                client_id: self.client_id.clone(),
                scopes: vec!["openid".to_string()],
                granted_at: chrono::Utc::now(),
            })
            .await
            .expect("grant consent");
    }

    async fn cleanup(&self, users: &[&User]) {
        for u in users {
            let _ = self
                .state
                .storage
                .consent()
                .revoke(u.id, &self.client_id)
                .await;
            let _ = self.state.storage.users().delete(u.id).await;
        }
        let _ = self.state.storage.clients().delete(&self.client_id).await;
    }
}

fn location(res: &TestResponse) -> String {
    assert!(
        res.status.is_redirection(),
        "expected a redirect, got {}: {}",
        res.status,
        res.text()
    );
    res.headers
        .get(header::LOCATION)
        .and_then(|v| v.to_str().ok())
        .expect("a Location header")
        .to_string()
}

/// The decoded query pairs of a redirect's `Location`.
fn query_of(location: &str) -> Vec<(String, String)> {
    let query = location.split_once('?').map_or("", |(_, q)| q);
    query
        .split('&')
        .filter(|p| !p.is_empty())
        .map(|pair| {
            let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
            (
                urlencoding::decode(k).unwrap().into_owned(),
                urlencoding::decode(v).unwrap().into_owned(),
            )
        })
        .collect()
}

fn param(location: &str, name: &str) -> Option<String> {
    query_of(location)
        .into_iter()
        .find(|(k, _)| k == name)
        .map(|(_, v)| v)
}

/// A refusal sent to the app: the redirect URI, the error code and the echoed `state`.
fn assert_error_redirect(location: &str, code: &str) {
    assert!(location.starts_with(&format!("{REDIRECT}?")), "{location}");
    assert_eq!(
        param(location, "error").as_deref(),
        Some(code),
        "{location}"
    );
    assert_eq!(
        param(location, "state").as_deref(),
        Some(STATE),
        "{location}"
    );
    assert!(param(location, "code").is_none(), "{location}");
}

// ── The §2 table, one check per row ─────────────────────────────────────────────

/// What `/authorize` does with `name`, checked in the redirect's `Location`. A parameter in
/// `AUTHORIZE_PARAMS` that is not here fails: add its check with the parameter.
async fn check_param(env: &Env, name: &str) {
    match name {
        "login_hint" => {
            let loc = location(&env.get(&[("login_hint", "asha@example.org")]).await);
            assert!(loc.starts_with("/universal-login?"), "{loc}");
            assert_eq!(
                param(&loc, "login_hint").as_deref(),
                Some("asha@example.org")
            );
            // The longest hint is forwarded; one character more is ignored; empty is ignored.
            let longest = "a".repeat(MAX_LOGIN_HINT_LEN);
            let loc = location(&env.get(&[("login_hint", &longest)]).await);
            assert_eq!(param(&loc, "login_hint"), Some(longest));
            for dropped in ["a".repeat(MAX_LOGIN_HINT_LEN + 1), String::new()] {
                let loc = location(&env.get(&[("login_hint", &dropped)]).await);
                assert!(param(&loc, "login_hint").is_none(), "{loc}");
                assert!(loc.starts_with("/universal-login?"), "{loc}");
            }
        }
        "screen_hint" => {
            for hint in ["sign-up", "sign-in"] {
                let loc = location(&env.get(&[("screen_hint", hint)]).await);
                assert_eq!(param(&loc, "screen_hint").as_deref(), Some(hint), "{loc}");
            }
            for other in ["signup", "SIGN-UP", "register", ""] {
                let loc = location(&env.get(&[("screen_hint", other)]).await);
                assert!(param(&loc, "screen_hint").is_none(), "{other}: {loc}");
            }
        }
        "prompt" => {
            // `login` is carried to the sign-in page; `consent` forces the consent page even
            // when consent was already given; `none` and `select_account` are refused.
            let loc = location(&env.get(&[("prompt", "login")]).await);
            assert_eq!(param(&loc, "prompt").as_deref(), Some("login"), "{loc}");
            // `consent` is carried through the hosted sign-in too, alone or with `login`.
            let loc = location(&env.get(&[("prompt", "consent")]).await);
            assert!(loc.starts_with("/universal-login?"), "{loc}");
            assert_eq!(param(&loc, "prompt").as_deref(), Some("consent"), "{loc}");
            let loc = location(&env.get(&[("prompt", "consent login")]).await);
            assert_eq!(
                param(&loc, "prompt").as_deref(),
                Some("login consent"),
                "{loc}"
            );
            let (user, _) = env.user().await;
            env.grant_consent(&user).await;
            let loc = env.get_signed_in(&user, |_| {}).await;
            assert!(loc.starts_with(&format!("{REDIRECT}?code=")), "{loc}");
            let loc = env
                .get_signed_in(&user, |p| p.prompt = Some("consent".to_string()))
                .await;
            assert!(loc.starts_with("/authorize/consent?"), "{loc}");
            let _ = env
                .state
                .storage
                .consent()
                .revoke(user.id, &env.client_id)
                .await;
            let _ = env.state.storage.users().delete(user.id).await;
            let loc = location(&env.get(&[("prompt", "none")]).await);
            assert_error_redirect(&loc, "interaction_required");
            let loc = location(&env.get(&[("prompt", "select_account")]).await);
            assert_error_redirect(&loc, "account_selection_required");
        }
        "organization" => {
            let loc = location(&env.get(&[("organization", "acme-corp")]).await);
            assert_eq!(
                param(&loc, "organization").as_deref(),
                Some("acme-corp"),
                "{loc}"
            );
        }
        "ui_locales" => {
            let loc = location(&env.get(&[("ui_locales", "hi en")]).await);
            assert_eq!(param(&loc, "ui_locales").as_deref(), Some("hi en"), "{loc}");
        }
        "request" => {
            let loc = location(&env.get(&[("request", "eyJhbGciOiJub25lIn0.e30.")]).await);
            assert_error_redirect(&loc, "request_not_supported");
            assert!(!loc.contains("eyJ"), "the object is not echoed: {loc}");
        }
        ignored if IGNORED_PARAMS.contains(&ignored) => {
            // Accepted, and the answer is the one the request gets without it.
            let without = location(&env.get(&[]).await);
            let with = location(&env.get(&[(ignored, "anything")]).await);
            assert_eq!(with, without, "{ignored} changed the answer");
            assert!(param(&with, "error").is_none(), "{with}");
            assert!(param(&with, ignored).is_none(), "{with}");
        }
        unknown => panic!("`{unknown}` is in AUTHORIZE_PARAMS and has no check in check_param"),
    }
}

macro_rules! param_test {
    ($($test:ident => $name:literal),* $(,)?) => {$(
        #[tokio::test(flavor = "multi_thread")]
        async fn $test() {
            let Some(env) = env(false).await else { return };
            check_param(&env, $name).await;
            env.cleanup(&[]).await;
        }
    )*};
}

param_test! {
    login_hint_is_forwarded_up_to_320_characters => "login_hint",
    screen_hint_is_forwarded_when_it_is_sign_in_or_sign_up => "screen_hint",
    prompt_login_and_consent_are_supported => "prompt",
    organization_is_forwarded => "organization",
    ui_locales_is_forwarded => "ui_locales",
    request_is_refused => "request",
    domain_hint_is_ignored => "domain_hint",
    max_age_is_ignored => "max_age",
    id_token_hint_is_ignored => "id_token_hint",
    acr_values_is_ignored => "acr_values",
    claims_is_ignored => "claims",
}

#[tokio::test(flavor = "multi_thread")]
async fn every_listed_parameter_has_a_check() {
    let Some(env) = env(false).await else { return };
    for (name, _) in AUTHORIZE_PARAMS {
        check_param(&env, name).await;
    }
    env.cleanup(&[]).await;
}

#[test]
fn the_ignored_list_and_the_table_agree() {
    for name in IGNORED_PARAMS {
        assert!(
            AUTHORIZE_PARAMS.contains(&(*name, ParamStatus::Ignored)),
            "{name}"
        );
    }
    for (name, status) in AUTHORIZE_PARAMS {
        assert_eq!(
            *status == ParamStatus::Ignored,
            IGNORED_PARAMS.contains(name),
            "{name}"
        );
    }
    let mut names: Vec<_> = AUTHORIZE_PARAMS.iter().map(|(n, _)| *n).collect();
    names.sort_unstable();
    names.dedup();
    assert_eq!(
        names.len(),
        AUTHORIZE_PARAMS.len(),
        "a name is listed twice"
    );
}

/// `contracts/authorize-params.txt` (the exported list, `contracts_tests.rs`) and `AUTHORIZE_PARAMS`
/// name the same parameters with the same statuses: a parameter added to the table needs its
/// check in `check_param` and its line in the file. No database.
#[test]
fn the_contract_file_and_the_table_agree() {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../contracts/authorize-params.txt");
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    let mut file: Vec<(String, String)> = text
        .lines()
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .map(|l| {
            let (name, status) = l.split_once('\t').unwrap_or((l, ""));
            (name.to_string(), status.to_string())
        })
        .collect();
    file.sort();
    let mut code: Vec<(String, String)> = AUTHORIZE_PARAMS
        .iter()
        .map(|(name, status)| (name.to_string(), status.as_str().to_string()))
        .collect();
    code.sort();
    assert_eq!(
        file, code,
        "contracts/authorize-params.txt and AUTHORIZE_PARAMS differ (`UPDATE_CONTRACTS=1 cargo test -p lullaby-api contracts_tests`)"
    );
}

// ── One test per `prompt` answer ────────────────────────────────────────────────

#[tokio::test(flavor = "multi_thread")]
async fn prompt_none_is_interaction_required() {
    let Some(env) = env(false).await else { return };
    let loc = location(&env.get(&[("prompt", "none")]).await);
    assert_error_redirect(&loc, "interaction_required");
    // A signed-in person is not signed in silently either.
    let (user, _) = env.user().await;
    env.grant_consent(&user).await;
    let loc = env
        .get_signed_in(&user, |p| p.prompt = Some("none".to_string()))
        .await;
    assert_error_redirect(&loc, "interaction_required");
    env.cleanup(&[&user]).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn prompt_select_account_is_account_selection_required() {
    let Some(env) = env(false).await else { return };
    let loc = location(&env.get(&[("prompt", "select_account")]).await);
    assert_error_redirect(&loc, "account_selection_required");
    let loc = location(&env.get(&[("prompt", "login select_account")]).await);
    assert_error_redirect(&loc, "account_selection_required");
    env.cleanup(&[]).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn prompt_login_goes_to_the_sign_in_page_and_prompt_consent_to_the_consent_page() {
    let Some(env) = env(false).await else { return };
    let loc = location(&env.get(&[("prompt", "login")]).await);
    assert!(loc.starts_with("/universal-login?"), "{loc}");
    assert_eq!(param(&loc, "prompt").as_deref(), Some("login"));
    let (user, _) = env.user().await;
    env.grant_consent(&user).await;
    let loc = env
        .get_signed_in(&user, |p| p.prompt = Some("consent".to_string()))
        .await;
    assert!(loc.starts_with("/authorize/consent?"), "{loc}");
    env.cleanup(&[&user]).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_refused_parameter_never_redirects_to_an_unregistered_uri() {
    let Some(env) = env(false).await else { return };
    let req = Request::builder()
        .method(Method::GET)
        .uri(format!(
            "/authorize?response_type=code&client_id={}&redirect_uri=https%3A%2F%2Fevil.example.invalid%2Fcb&scope=openid&prompt=none&request=x",
            env.client_id
        ))
        .header("x-real-ip", own_ip())
        .body(Body::empty())
        .unwrap();
    let res = send(&env.app, req).await;
    assert_eq!(res.status, StatusCode::BAD_REQUEST, "{}", res.text());
    assert!(!res.headers.contains_key(header::LOCATION));
    env.cleanup(&[]).await;
}

// ── PAR carries every parameter ─────────────────────────────────────────────────

async fn push(env: &Env, pairs: &[(&str, &str)]) -> TestResponse {
    let mut all = vec![
        ("client_id", env.client_id.as_str()),
        ("response_type", "code"),
        ("redirect_uri", REDIRECT),
        ("scope", "openid"),
        ("state", STATE),
        ("code_challenge", CHALLENGE),
        ("code_challenge_method", "S256"),
    ];
    all.extend_from_slice(pairs);
    let body = all
        .iter()
        .map(|(k, v)| format!("{k}={}", urlencoding::encode(v)))
        .collect::<Vec<_>>()
        .join("&");
    let req = Request::builder()
        .method(Method::POST)
        .uri("/par")
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .header("x-real-ip", own_ip())
        .body(Body::from(body))
        .unwrap();
    send(&env.app, req).await
}

/// `GET /authorize` that names only the pushed request (and the fields the endpoint requires,
/// which the pushed values replace).
async fn authorize_pushed(env: &Env, request_uri: &str) -> TestResponse {
    let req = Request::builder()
        .method(Method::GET)
        .uri(format!(
            "/authorize?response_type=code&client_id=x&redirect_uri=x&request_uri={}",
            urlencoding::encode(request_uri)
        ))
        .header("x-real-ip", own_ip())
        .body(Body::empty())
        .unwrap();
    send(&env.app, req).await
}

#[tokio::test(flavor = "multi_thread")]
async fn par_carries_every_supported_parameter_to_the_redirect() {
    let Some(env) = env(false).await else { return };
    let res = push(
        &env,
        &[
            ("prompt", "login"),
            ("organization", "acme-corp"),
            ("ui_locales", "hi en"),
            ("login_hint", "asha@example.org"),
            ("screen_hint", "sign-up"),
        ],
    )
    .await;
    assert_eq!(res.status, StatusCode::CREATED, "{}", res.text());
    let request_uri = res.json()["request_uri"].as_str().unwrap().to_string();
    let loc = location(&authorize_pushed(&env, &request_uri).await);
    assert!(loc.starts_with("/universal-login?"), "{loc}");
    for (name, want) in [
        ("prompt", "login"),
        ("organization", "acme-corp"),
        ("ui_locales", "hi en"),
        ("login_hint", "asha@example.org"),
        ("screen_hint", "sign-up"),
        ("client_id", env.client_id.as_str()),
        ("state", STATE),
    ] {
        assert_eq!(param(&loc, name).as_deref(), Some(want), "{name}: {loc}");
    }
    env.cleanup(&[]).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn par_answers_a_pushed_prompt_as_a_direct_one_is() {
    let Some(env) = env(false).await else { return };
    for (prompt, code) in [
        ("none", "interaction_required"),
        ("select_account", "account_selection_required"),
    ] {
        let res = push(&env, &[("prompt", prompt)]).await;
        assert_eq!(res.status, StatusCode::CREATED, "{}", res.text());
        let request_uri = res.json()["request_uri"].as_str().unwrap().to_string();
        let loc = location(&authorize_pushed(&env, &request_uri).await);
        assert_error_redirect(&loc, code);
    }
    env.cleanup(&[]).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn par_refuses_a_pushed_request_object() {
    let Some(env) = env(false).await else { return };
    let res = push(&env, &[("request", "eyJhbGciOiJub25lIn0.e30.")]).await;
    assert_eq!(res.status, StatusCode::BAD_REQUEST, "{}", res.text());
    assert_eq!(res.json()["error"], "request_not_supported");

    // A pushed record that carries one anyway is refused at `/authorize`, to the app.
    let id = Uuid::new_v4().simple().to_string();
    env.state
        .storage
        .sessions()
        .store_temp(
            &format!("par:{id}"),
            &json!({
                "client_id": env.client_id,
                "response_type": "code",
                "redirect_uri": REDIRECT,
                "scope": "openid",
                "state": STATE,
                "code_challenge": CHALLENGE,
                "code_challenge_method": "S256",
                "request": "eyJhbGciOiJub25lIn0.e30.",
            })
            .to_string(),
            60,
        )
        .await
        .unwrap();
    let uri = format!("urn:ietf:params:oauth:request_uri:{id}");
    let loc = location(&authorize_pushed(&env, &uri).await);
    assert_error_redirect(&loc, "request_not_supported");
    env.cleanup(&[]).await;
}

// ── terms_required at each place a code is minted ───────────────────────────────

fn assert_terms_refusal(res: &TestResponse) {
    assert_eq!(res.status, StatusCode::FORBIDDEN, "{}", res.text());
    assert_eq!(res.json()["error"], "terms_required", "{}", res.text());
    assert!(res.json().get("redirect_uri").is_none(), "{}", res.text());
}

fn assert_hosted_page(loc: &str, env: &Env) {
    assert!(loc.starts_with("/universal-login?"), "{loc}");
    assert_eq!(
        param(loc, "client_id").as_deref(),
        Some(env.client_id.as_str())
    );
    assert_eq!(param(loc, "redirect_uri").as_deref(), Some(REDIRECT));
    assert_eq!(param(loc, "state").as_deref(), Some(STATE));
    assert!(param(loc, "code").is_none(), "{loc}");
}

/// The browser social callback hands the signed-in person to the handoff page, with the app's
/// request in the query and the secret in the fragment.
fn assert_handoff_page(loc: &str, env: &Env) {
    assert!(loc.starts_with("/sign-in/sso?"), "{loc}");
    assert!(loc.contains("#h="), "{loc}");
    let query = loc.split('#').next().unwrap();
    assert_eq!(
        param(query, "client_id").as_deref(),
        Some(env.client_id.as_str())
    );
    assert_eq!(param(query, "redirect_uri").as_deref(), Some(REDIRECT));
    assert_eq!(param(query, "state").as_deref(), Some(STATE));
    assert!(param(query, "code").is_none(), "{loc}");
}

#[tokio::test(flavor = "multi_thread")]
async fn get_authorize_for_a_first_party_client_sends_the_terms_to_the_hosted_page() {
    let Some(env) = env(true).await else { return };
    let (user, token) = env.user().await;
    let original = env.require_terms().await;

    let loc = env.get_signed_in(&user, |_| {}).await;
    assert_hosted_page(&loc, &env);
    assert_eq!(param(&loc, "code_challenge").as_deref(), Some(CHALLENGE));

    env.accept_terms(&token).await;
    let loc = env.get_signed_in(&user, |_| {}).await;
    assert!(loc.starts_with(&format!("{REDIRECT}?code=")), "{loc}");

    env.restore(&original).await;
    env.cleanup(&[&user]).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn get_authorize_with_existing_consent_sends_the_terms_to_the_hosted_page() {
    let Some(env) = env(false).await else { return };
    let (user, token) = env.user().await;
    env.grant_consent(&user).await;
    let original = env.require_terms().await;

    let loc = env.get_signed_in(&user, |_| {}).await;
    assert_hosted_page(&loc, &env);

    env.accept_terms(&token).await;
    let loc = env.get_signed_in(&user, |_| {}).await;
    assert!(loc.starts_with(&format!("{REDIRECT}?code=")), "{loc}");

    env.restore(&original).await;
    env.cleanup(&[&user]).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn post_authorize_for_a_first_party_client_answers_terms_required() {
    let Some(env) = env(true).await else { return };
    let (user, token) = env.user().await;
    let original = env.require_terms().await;

    assert_terms_refusal(&env.post(&token, "openid").await);

    env.accept_terms(&token).await;
    let res = env.post(&token, "openid").await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    assert!(res.json()["redirect_uri"]
        .as_str()
        .unwrap()
        .contains("code="));

    // A client the experience does not list is never asked.
    env.restore(&original).await;
    let (other, other_token) = env.user().await;
    let res = env.post(&other_token, "openid").await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    env.cleanup(&[&user, &other]).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn post_authorize_with_existing_consent_answers_terms_required() {
    let Some(env) = env(false).await else { return };
    let (user, token) = env.user().await;
    env.grant_consent(&user).await;
    let original = env.require_terms().await;

    assert_terms_refusal(&env.post(&token, "openid").await);

    env.accept_terms(&token).await;
    let res = env.post(&token, "openid").await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    assert!(res.json()["redirect_uri"]
        .as_str()
        .unwrap()
        .contains("code="));

    env.restore(&original).await;
    env.cleanup(&[&user]).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn post_authorize_consent_answers_terms_required_and_grants_nothing() {
    let Some(env) = env(false).await else { return };
    let (user, token) = env.user().await;
    let original = env.require_terms().await;

    let res = env.post_consent(&token, "allow").await;
    assert_terms_refusal(&res);
    assert!(
        env.state
            .storage
            .consent()
            .get(user.id, &env.client_id)
            .await
            .unwrap()
            .is_none(),
        "no consent is recorded for a person who owes the terms"
    );
    // Saying no needs no terms and mints no code.
    let res = env.post_consent(&token, "deny").await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    assert!(res.json()["redirect_uri"]
        .as_str()
        .unwrap()
        .contains("error=access_denied"));

    env.accept_terms(&token).await;
    let res = env.post_consent(&token, "allow").await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    assert!(res.json()["redirect_uri"]
        .as_str()
        .unwrap()
        .contains("code="));

    env.restore(&original).await;
    env.cleanup(&[&user]).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn the_browser_social_callback_hands_the_terms_to_the_hosted_page() {
    let Some(env) = env(true).await else { return };
    let (user, token) = env.user().await;
    let original = env.require_terms().await;

    let finish = || async {
        super::social::complete_social_web_login(
            &env.state,
            &user,
            &AuthorizeRequest {
                response_type: "code".to_string(),
                client_id: env.client_id.clone(),
                redirect_uri: REDIRECT.to_string(),
                scope: "openid".to_string(),
                state: Some(STATE.to_string()),
                code_challenge: Some(CHALLENGE.to_string()),
                code_challenge_method: Some("S256".to_string()),
                ..Default::default()
            },
            &axum::http::HeaderMap::new(),
        )
        .await
        .expect("a redirect")
    };
    let res = finish().await;
    let loc = res
        .headers()
        .get(header::LOCATION)
        .and_then(|v| v.to_str().ok())
        .expect("a Location header")
        .to_string();
    assert_handoff_page(&loc, &env);

    env.accept_terms(&token).await;
    let res = finish().await;
    let loc = res
        .headers()
        .get(header::LOCATION)
        .and_then(|v| v.to_str().ok())
        .expect("a Location header")
        .to_string();
    assert!(loc.starts_with(&format!("{REDIRECT}?code=")), "{loc}");

    env.restore(&original).await;
    env.cleanup(&[&user]).await;
}

// ── The source scan ─────────────────────────────────────────────────────────────

fn rust_files(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(dir).expect("read dir") {
        let path = entry.expect("entry").path();
        if path.is_dir() {
            rust_files(&path, out);
        } else if path.extension().is_some_and(|e| e == "rs") {
            out.push(path);
        }
    }
}

/// The text of the function that contains line `at`: from its `fn` line to the line that
/// closes it at the same indentation.
fn enclosing_fn(lines: &[&str], at: usize) -> (String, String) {
    let is_fn = |l: &str| {
        let t = l.trim_start();
        let t = t.strip_prefix("pub").map_or(t, |r| {
            let r = r.trim_start();
            if r.starts_with('(') {
                r.split_once(')').map_or(r, |(_, rest)| rest.trim_start())
            } else {
                r
            }
        });
        let t = t.strip_prefix("async").map_or(t, str::trim_start);
        t.starts_with("fn ")
    };
    let start = (0..=at)
        .rev()
        .find(|&i| is_fn(lines[i]))
        .expect("a literal outside any function");
    let indent = lines[start].len() - lines[start].trim_start().len();
    let closing = format!("{}}}", " ".repeat(indent));
    let end = (start + 1..lines.len())
        .find(|&i| lines[i] == closing)
        .expect("the function's end");
    let name = lines[start].trim().to_string();
    (name, lines[start..=end].join("\n"))
}

/// Every place that builds an `AuthorizationCode` asks first whether the person owes the
/// terms (`consents::require_terms_accepted`): a new place that mints a code without the call
/// fails here. Test code and the routes that issue tokens straight to native apps are outside.
#[test]
fn every_authorization_code_is_minted_after_the_terms_check() {
    let mut files = Vec::new();
    rust_files(
        &Path::new(env!("CARGO_MANIFEST_DIR")).join("src"),
        &mut files,
    );
    let mut literals = 0;
    let mut bare = Vec::new();
    for path in files {
        let name = path.file_name().unwrap().to_string_lossy().to_string();
        if name.ends_with("_tests.rs") || name == "test_support.rs" || name == "test_http.rs" {
            continue;
        }
        let source = std::fs::read_to_string(&path).expect("read source");
        // Test modules sit after the code they test.
        let production = source.split("#[cfg(test)]").next().unwrap();
        let lines: Vec<&str> = production.lines().collect();
        // Per function: the literals it builds against the calls it makes.
        let mut seen: Vec<(String, usize, usize)> = Vec::new();
        for (i, line) in lines.iter().enumerate() {
            let t = line.trim_start();
            if !(t.contains("AuthorizationCode {") && !t.starts_with("//") && !t.starts_with("///"))
                || t.starts_with("use ")
                || t.starts_with("pub struct")
                || t.starts_with("struct")
                || t.starts_with("impl")
            {
                continue;
            }
            literals += 1;
            let (fn_line, body) = enclosing_fn(&lines, i);
            if seen.iter().any(|(f, _, _)| *f == fn_line) {
                continue;
            }
            let built = body.matches("AuthorizationCode {").count();
            let calls = body.matches("require_terms_accepted(").count();
            seen.push((fn_line, built, calls));
        }
        for (fn_line, built, calls) in seen {
            if calls < built {
                bare.push(format!(
                    "{name}: `{fn_line}` builds {built}, checks {calls}"
                ));
            }
        }
    }
    assert!(
        literals >= 4,
        "the scan found {literals} literals; it should find the four that exist (the browser social sign-in mints through `authorize::generate_auth_code`)"
    );
    assert!(
        bare.is_empty(),
        "a code is minted without `require_terms_accepted`: {bare:#?}"
    );
}

#[test]
fn the_scan_notices_a_function_that_skips_the_check() {
    let source =
        "async fn mint() {\n    let c = AuthorizationCode {\n        code: x,\n    };\n}\n";
    let lines: Vec<&str> = source.lines().collect();
    let (_, body) = enclosing_fn(&lines, 1);
    assert_eq!(body.matches("AuthorizationCode {").count(), 1);
    assert_eq!(body.matches("require_terms_accepted(").count(), 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn post_authorize_with_prompt_consent_asks_again_after_consent_was_granted() {
    for first_party in [false, true] {
        let Some(env) = env(first_party).await else {
            return;
        };
        let (user, token) = env.user().await;
        env.grant_consent(&user).await;

        // Without the prompt a person who consented before gets the code straight away.
        let res = env.post(&token, "openid").await;
        assert_eq!(res.status, StatusCode::OK, "{}", res.text());
        assert!(res.json()["redirect_uri"]
            .as_str()
            .unwrap()
            .contains("code="));

        // `prompt=consent` asks a third-party app's consent again. A first-party app has no
        // consent screen (`POST /authorize/consent` refuses it), so it gets the code.
        // `login` alone (met by the sign-in) never asks.
        for prompt in ["consent", "login consent"] {
            let res = env.post_prompt(&token, "openid", Some(prompt)).await;
            if first_party {
                assert_eq!(res.status, StatusCode::OK, "{}", res.text());
                assert!(res.json()["redirect_uri"]
                    .as_str()
                    .unwrap()
                    .contains("code="));
            } else {
                assert_eq!(res.status, StatusCode::FORBIDDEN, "{}", res.text());
                assert_eq!(res.json()["error"], "consent_required", "{}", res.text());
                assert!(!res.text().contains("code="), "{}", res.text());
            }
        }
        let res = env.post_prompt(&token, "openid", Some("login")).await;
        assert_eq!(res.status, StatusCode::OK, "{}", res.text());

        env.cleanup(&[&user]).await;
    }
}

/// A first-party app has no consent screen (`POST /authorize/consent` refuses it), so
/// `prompt=consent` from a signed-in browser must not send the person there: it would be a dead
/// end. The code is issued as without the prompt.
#[tokio::test(flavor = "multi_thread")]
async fn a_first_party_app_with_prompt_consent_is_not_sent_to_the_consent_page() {
    let Some(env) = env(true).await else {
        return;
    };
    let (user, _) = env.user().await;
    let loc = env
        .get_signed_in(&user, |p| p.prompt = Some("consent".to_string()))
        .await;
    assert!(loc.starts_with(&format!("{REDIRECT}?code=")), "{loc}");
    env.cleanup(&[&user]).await;
}
