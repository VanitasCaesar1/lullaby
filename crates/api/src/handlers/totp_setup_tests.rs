//! `POST /2fa/totp/setup` on an account whose TOTP is already enabled, and authenticator codes
//! working once.
//!
//! A bearer token alone must not weaken the factor: the call needs a current TOTP code or an
//! unused backup code, and never switches `totp_enabled` off. A code accepted once is refused
//! after (RFC 6238 section 5.2). DB-backed: every test returns at once when
//! `LULLABY_TEST_DATABASE_URL` is unset.

use axum::{http::Method, http::StatusCode, Router};
use lullaby_common::{User, UserRole};
use lullaby_core::{legacy_hash_backup_code, TotpService};
use serde_json::json;

use crate::handlers::sign_in_experience::tests::{authed, user_with_token};
use crate::test_support::{app_for, test_database_url, test_state};
use crate::AppState;

const REFUSED: &str =
    "Two-factor authentication is already enabled. Provide a current code to set it up again.";
const BACKUP: &str = "ABCD-EFGH";

struct Env {
    state: AppState,
    app: Router,
    user: User,
    token: String,
    secret: String,
}

async fn env(enabled: bool) -> Option<Env> {
    test_database_url()?;
    let state = test_state().await;
    let app = app_for(state.clone()).await;
    let (mut user, token) = user_with_token(&state, UserRole::User).await;
    let secret = TotpService::generate_secret().expect("secret");
    user.totp_secret = Some(secret.clone());
    user.totp_enabled = enabled;
    user.backup_codes = vec![legacy_hash_backup_code(BACKUP)];
    state.storage.users().update(&user).await.expect("update");
    state
        .storage
        .users()
        .set_mfa(
            user.id,
            user.totp_secret.as_deref(),
            user.totp_enabled,
            &user.backup_codes,
        )
        .await
        .unwrap();
    Some(Env {
        state,
        app,
        user,
        token,
        secret,
    })
}

async fn reload(env: &Env) -> User {
    env.state
        .storage
        .users()
        .get(env.user.id)
        .await
        .expect("get")
        .expect("user exists")
}

async fn setup(env: &Env, body: Option<serde_json::Value>) -> crate::test_support::TestResponse {
    authed(
        &env.app,
        Method::POST,
        "/2fa/totp/setup",
        &env.token,
        body.as_ref(),
    )
    .await
}

async fn cleanup(env: &Env) {
    let _ = env.state.storage.users().delete(env.user.id).await;
}

fn current_code(env: &Env) -> String {
    TotpService::generate_current(&env.secret, &env.user.email, "Lullaby").expect("code")
}

fn assert_untouched(after: &User, env: &Env) {
    assert!(after.totp_enabled, "setup must never switch TOTP off");
    assert_eq!(after.totp_secret.as_deref(), Some(env.secret.as_str()));
    assert_eq!(after.backup_codes.len(), 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn enabled_account_without_a_code_is_refused_and_unchanged() {
    let Some(env) = env(true).await else { return };

    for body in [
        None,
        Some(json!({})),
        Some(json!({"code": ""})),
        Some(json!({"code": "000000"})),
        Some(json!({"code": "ZZZZ-ZZZZ"})),
    ] {
        let res = setup(&env, body.clone()).await;
        assert_eq!(res.status, StatusCode::CONFLICT, "body {body:?}");
        assert_eq!(res.json()["error"], "totp_code_required");
        assert_eq!(res.json()["message"], REFUSED);
        assert_untouched(&reload(&env).await, &env);
    }

    cleanup(&env).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn enabled_account_with_a_current_code_rotates_and_stays_enabled() {
    let Some(env) = env(true).await else { return };

    let res = setup(&env, Some(json!({"code": current_code(&env)}))).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    let new_secret = res.json()["secret"].as_str().expect("secret").to_string();
    assert_ne!(new_secret, env.secret);

    let after = reload(&env).await;
    assert!(after.totp_enabled, "setup must never switch TOTP off");
    assert_eq!(after.totp_secret.as_deref(), Some(new_secret.as_str()));
    // The TOTP code proved possession; the backup code was not spent.
    assert_eq!(after.backup_codes.len(), 1);

    cleanup(&env).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_backup_code_authorizes_setup_once() {
    let Some(env) = env(true).await else { return };

    let res = setup(&env, Some(json!({"code": BACKUP}))).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    let after = reload(&env).await;
    assert!(after.totp_enabled);
    assert!(after.backup_codes.is_empty(), "the backup code is spent");

    // The same backup code no longer works (the secret was rotated, so TOTP of the old one
    // does not either).
    let again = setup(&env, Some(json!({"code": BACKUP}))).await;
    assert_eq!(again.status, StatusCode::CONFLICT);
    assert_eq!(again.json()["error"], "totp_code_required");
    assert_eq!(again.json()["message"], REFUSED);

    cleanup(&env).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn account_without_totp_enabled_gets_a_pending_secret_with_no_code() {
    let Some(env) = env(false).await else { return };

    let res = setup(&env, None).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    let new_secret = res.json()["secret"].as_str().expect("secret").to_string();
    assert_ne!(new_secret, env.secret);

    let after = reload(&env).await;
    assert!(!after.totp_enabled);
    assert_eq!(after.totp_secret.as_deref(), Some(new_secret.as_str()));

    cleanup(&env).await;
}

async fn verify(env: &Env, code: &str) -> crate::test_support::TestResponse {
    authed(
        &env.app,
        Method::POST,
        "/2fa/totp/verify",
        &env.token,
        Some(&json!({ "code": code })),
    )
    .await
}

#[tokio::test(flavor = "multi_thread")]
async fn an_authenticator_code_is_accepted_once() {
    let Some(env) = env(true).await else { return };
    let code = current_code(&env);

    assert_eq!(verify(&env, &code).await.status, StatusCode::OK);
    let again = verify(&env, &code).await;
    assert_eq!(again.status, StatusCode::BAD_REQUEST, "{}", again.text());

    // Nor does the used code authorize anything else, such as replacing the factor.
    let res = setup(&env, Some(json!({ "code": code }))).await;
    assert_eq!(res.status, StatusCode::CONFLICT, "{}", res.text());
    assert_untouched(&reload(&env).await, &env);

    cleanup(&env).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_new_secret_can_be_enabled_in_the_step_the_old_one_last_used() {
    let Some(env) = env(true).await else { return };

    let res = setup(&env, Some(json!({ "code": current_code(&env) }))).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    let new_secret = res.json()["secret"].as_str().expect("secret").to_string();

    // Likely the same time step as the code just used; the new secret starts fresh.
    let code =
        TotpService::generate_current(&new_secret, &env.user.email, "Lullaby").expect("code");
    let res = authed(
        &env.app,
        Method::POST,
        "/2fa/totp/enable",
        &env.token,
        Some(&json!({ "code": code })),
    )
    .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    // Enabling checks the code without using it: the sign-in page finishes `/login/mfa` with it.
    assert_eq!(verify(&env, &code).await.status, StatusCode::OK);

    cleanup(&env).await;
}
