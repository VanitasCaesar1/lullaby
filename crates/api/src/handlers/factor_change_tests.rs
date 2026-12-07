//! Changing or reading back an authentication factor needs recent re-authentication ("sudo
//! mode"): a stolen access token alone must not replace the backup codes, switch the
//! authenticator app off or remove a passkey.
//!
//! - `POST /2fa/backup/regenerate` and `DELETE /2fa/totp`: a spendable `mfa_change` proof
//!   (`X-Lullaby-Step-Up`) or a current authenticator code / unused backup code in the body.
//! - `DELETE /2fa/passkeys/:id`: a spendable `passkey_change` proof.
//!
//! The rule is always on: it does not follow `console_step_up_required` (the test harness runs
//! with that off). DB-backed: each test returns at once without `LULLABY_TEST_DATABASE_URL`.

use axum::{
    body::Body,
    http::{header, Method, Request, StatusCode},
    Router,
};
use chrono::{Duration, Utc};
use lullaby_common::{User, UserRole, UserStatus};
use lullaby_core::{legacy_hash_backup_code, JwtService, TotpService};
use serde_json::{json, Value};
use uuid::Uuid;

use super::console_guard::{STEP_UP_HEADER, STEP_UP_REQUIRED};
use super::factor_enrol_tests::with_passkey;
use crate::middleware::suspension_tests::{make_user, session_token};
use crate::test_support::{app_for, send, test_database_url, test_state, TestResponse};
use crate::AppState;

const BACKUP: &str = "ABCD-EFGH";

/// A proof as `POST /account/step-up` records it, by `method` (`passkey`, `totp`, `otp`; `None`
/// is a row no mint route writes).
pub(super) async fn mint_by(
    state: &AppState,
    user: &User,
    session: Uuid,
    purpose: &str,
    method: Option<&str>,
    expires_in: Duration,
) -> String {
    let proof = format!("spt_{}", Uuid::new_v4());
    state
        .storage
        .step_up_proofs()
        .insert_step_up_proof_with(&lullaby_storage::NewStepUpProof {
            token_hash: &JwtService::hash_refresh_token(&proof),
            user_id: user.id,
            session_id: session,
            purpose,
            expires_at: Utc::now() + expires_in,
            method,
            sso_org_id: None,
            anchor_org_id: None,
        })
        .await
        .unwrap();
    proof
}

/// A proof made with a passkey, the way a first-party client mints one for these purposes.
async fn mint_for(
    state: &AppState,
    user: &User,
    session: Uuid,
    purpose: &str,
    expires_in: Duration,
) -> String {
    mint_by(state, user, session, purpose, Some("passkey"), expires_in).await
}

async fn mint(state: &AppState, user: &User, session: Uuid, purpose: &str) -> String {
    mint_for(state, user, session, purpose, Duration::seconds(300)).await
}

async fn call(
    app: &Router,
    method: Method,
    uri: &str,
    bearer: &str,
    proof: Option<&str>,
    body: Option<Value>,
) -> TestResponse {
    let mut builder = Request::builder()
        .method(method)
        .uri(uri)
        .header(header::AUTHORIZATION, format!("Bearer {bearer}"));
    if let Some(proof) = proof {
        builder = builder.header(STEP_UP_HEADER, proof);
    }
    let request = match body {
        Some(body) => builder
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(body.to_string())),
        None => builder.body(Body::empty()),
    };
    send(app, request.unwrap()).await
}

/// `403 step_up_required`, naming the purpose the client must step up for.
fn refused(res: &TestResponse, purpose: &str) -> bool {
    res.status == StatusCode::FORBIDDEN
        && res.json()["error"] == STEP_UP_REQUIRED
        && res.json()["purpose"] == purpose
}

struct Env {
    state: AppState,
    app: Router,
    user: User,
    token: String,
    session: Uuid,
    secret: String,
}

/// A signed-in account with an authenticator app and one unused backup code.
async fn env_with_totp() -> Option<Env> {
    test_database_url()?;
    let state = test_state().await;
    let app = app_for(state.clone()).await;
    let mut user = make_user(&state, UserStatus::Active, UserRole::User).await;
    let secret = TotpService::generate_secret().unwrap();
    user.totp_secret = Some(secret.clone());
    user.totp_enabled = true;
    user.backup_codes = vec![legacy_hash_backup_code(BACKUP)];
    state.storage.users().update(&user).await.unwrap();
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
    let (token, session) = session_token(&state, &user).await;
    Some(Env {
        state,
        app,
        user,
        token,
        session,
        secret,
    })
}

impl Env {
    async fn reload(&self) -> User {
        self.state
            .storage
            .users()
            .get(self.user.id)
            .await
            .unwrap()
            .unwrap()
    }

    fn code(&self) -> String {
        TotpService::generate_current(&self.secret, &self.user.email, "Lullaby").unwrap()
    }

    async fn regenerate(&self, proof: Option<&str>, body: Option<Value>) -> TestResponse {
        call(
            &self.app,
            Method::POST,
            "/2fa/backup/regenerate",
            &self.token,
            proof,
            body,
        )
        .await
    }

    async fn disable(&self, proof: Option<&str>, body: Value) -> TestResponse {
        call(
            &self.app,
            Method::DELETE,
            "/2fa/totp",
            &self.token,
            proof,
            Some(body),
        )
        .await
    }

    async fn cleanup(&self) {
        let _ = self.state.storage.users().delete(self.user.id).await;
    }
}

/// The codes the account holds are the one it started with: nothing was replaced.
fn backup_untouched(user: &User) -> bool {
    user.backup_codes == vec![legacy_hash_backup_code(BACKUP)]
}

#[tokio::test(flavor = "multi_thread")]
async fn regenerating_backup_codes_with_a_bearer_alone_is_refused() {
    let Some(env) = env_with_totp().await else {
        return;
    };
    for body in [None, Some(json!({})), Some(json!({ "code": "" }))] {
        let res = env.regenerate(None, body.clone()).await;
        assert!(
            refused(&res, "mfa_change"),
            "{body:?}: {} {}",
            res.status,
            res.text()
        );
        assert!(backup_untouched(&env.reload().await), "{body:?}");
    }
    env.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_proof_regenerates_backup_codes_once() {
    let Some(env) = env_with_totp().await else {
        return;
    };
    let proof = mint(&env.state, &env.user, env.session, "mfa_change").await;
    let res = env.regenerate(Some(&proof), None).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    assert_eq!(res.json()["count"], 10);
    assert_eq!(res.json()["codes"].as_array().unwrap().len(), 10);
    assert_eq!(env.reload().await.backup_codes.len(), 10);

    // Spent: the same proof does not serve twice, and the codes it made stay.
    let before = env.reload().await.backup_codes;
    let res = env.regenerate(Some(&proof), None).await;
    assert!(refused(&res, "mfa_change"), "{}", res.text());
    assert_eq!(env.reload().await.backup_codes, before);
    env.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_proof_for_another_purpose_does_not_regenerate_backup_codes() {
    let Some(env) = env_with_totp().await else {
        return;
    };
    for purpose in [
        "passkey_change",
        "password_change",
        "factor_enrol",
        "account_delete",
    ] {
        let proof = mint(&env.state, &env.user, env.session, purpose).await;
        let res = env.regenerate(Some(&proof), None).await;
        assert!(refused(&res, "mfa_change"), "{purpose}: {}", res.text());
    }
    assert!(backup_untouched(&env.reload().await));
    env.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_proof_of_another_user_session_or_a_late_one_is_refused() {
    let Some(env) = env_with_totp().await else {
        return;
    };
    // Another person's proof, minted for their own session.
    let other = make_user(&env.state, UserStatus::Active, UserRole::User).await;
    let (_, other_session) = session_token(&env.state, &other).await;
    let foreign = mint(&env.state, &other, other_session, "mfa_change").await;
    let res = env.regenerate(Some(&foreign), None).await;
    assert!(refused(&res, "mfa_change"), "{}", res.text());

    // The same person's proof from another of their sessions: a proof is bound to the session.
    let (_, elsewhere) = session_token(&env.state, &env.user).await;
    let other_session_proof = mint(&env.state, &env.user, elsewhere, "mfa_change").await;
    let res = env.regenerate(Some(&other_session_proof), None).await;
    assert!(refused(&res, "mfa_change"), "{}", res.text());

    // Expired.
    let late = mint_for(
        &env.state,
        &env.user,
        env.session,
        "mfa_change",
        Duration::seconds(-5),
    )
    .await;
    let res = env.regenerate(Some(&late), None).await;
    assert!(refused(&res, "mfa_change"), "{}", res.text());

    // A made-up proof.
    let res = env.regenerate(Some("spt_not-a-proof"), None).await;
    assert!(refused(&res, "mfa_change"), "{}", res.text());

    assert!(backup_untouched(&env.reload().await));
    let _ = env.state.storage.users().delete(other.id).await;
    env.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn two_requests_with_one_proof_regenerate_once() {
    let Some(env) = env_with_totp().await else {
        return;
    };
    let proof = mint(&env.state, &env.user, env.session, "mfa_change").await;
    let (a, b) = tokio::join!(
        env.regenerate(Some(&proof), None),
        env.regenerate(Some(&proof), None)
    );
    let ok = [a.status, b.status]
        .into_iter()
        .filter(|s| *s == StatusCode::OK)
        .count();
    assert_eq!(ok, 1, "{} / {}", a.status, b.status);
    let loser = if a.status == StatusCode::OK { &b } else { &a };
    assert!(refused(loser, "mfa_change"), "{}", loser.text());
    env.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_current_code_regenerates_backup_codes_once() {
    let Some(env) = env_with_totp().await else {
        return;
    };
    let code = env.code();
    let res = env.regenerate(None, Some(json!({ "code": code }))).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    assert_eq!(env.reload().await.backup_codes.len(), 10);

    // An authenticator code works once: it does not regenerate a second time.
    let again = env.regenerate(None, Some(json!({ "code": code }))).await;
    assert_ne!(again.status, StatusCode::OK, "{}", again.text());
    env.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn an_unused_backup_code_regenerates_backup_codes() {
    let Some(env) = env_with_totp().await else {
        return;
    };
    let res = env.regenerate(None, Some(json!({ "code": BACKUP }))).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    let after = env.reload().await;
    assert_eq!(after.backup_codes.len(), 10);
    assert!(!after
        .backup_codes
        .contains(&legacy_hash_backup_code(BACKUP)));
    env.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_wrong_code_does_not_regenerate_backup_codes() {
    let Some(env) = env_with_totp().await else {
        return;
    };
    for code in ["000000", "ZZZZ-ZZZZ"] {
        let res = env.regenerate(None, Some(json!({ "code": code }))).await;
        assert_eq!(
            res.status,
            StatusCode::UNAUTHORIZED,
            "{code}: {}",
            res.text()
        );
    }
    assert!(backup_untouched(&env.reload().await));
    env.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_bad_proof_is_not_rescued_by_a_good_code() {
    let Some(env) = env_with_totp().await else {
        return;
    };
    // A proof in the header is the answer: a stale one is refused even with a valid code, so a
    // client that holds a proof learns it must mint a fresh one.
    let res = env
        .regenerate(Some("spt_stale"), Some(json!({ "code": env.code() })))
        .await;
    assert!(refused(&res, "mfa_change"), "{}", res.text());
    assert!(backup_untouched(&env.reload().await));
    env.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_passkey_only_account_regenerates_with_a_proof_not_a_code() {
    if test_database_url().is_none() {
        return;
    }
    let state = test_state().await;
    let app = app_for(state.clone()).await;
    let user = make_user(&state, UserStatus::Active, UserRole::User).await;
    with_passkey(&state, &user).await;
    let (token, session) = session_token(&state, &user).await;

    // No authenticator app: a code has nothing to match.
    let res = call(
        &app,
        Method::POST,
        "/2fa/backup/regenerate",
        &token,
        None,
        Some(json!({ "code": "123456" })),
    )
    .await;
    assert_ne!(res.status, StatusCode::OK, "{}", res.text());

    let proof = mint(&state, &user, session, "mfa_change").await;
    let res = call(
        &app,
        Method::POST,
        "/2fa/backup/regenerate",
        &token,
        Some(&proof),
        None,
    )
    .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    let _ = state.storage.users().delete(user.id).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn switching_the_app_off_with_a_bearer_alone_is_refused() {
    let Some(env) = env_with_totp().await else {
        return;
    };
    let res = env.disable(None, json!({})).await;
    assert!(refused(&res, "mfa_change"), "{} {}", res.status, res.text());
    let after = env.reload().await;
    assert!(after.totp_enabled);
    assert_eq!(after.totp_secret.as_deref(), Some(env.secret.as_str()));
    env.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_proof_switches_the_app_off_once() {
    let Some(env) = env_with_totp().await else {
        return;
    };
    // The wrong purpose, another user's proof and a late one do nothing.
    let wrong = mint(&env.state, &env.user, env.session, "passkey_change").await;
    let res = env.disable(Some(&wrong), json!({})).await;
    assert!(refused(&res, "mfa_change"), "{}", res.text());
    let other = make_user(&env.state, UserStatus::Active, UserRole::User).await;
    let (_, other_session) = session_token(&env.state, &other).await;
    let foreign = mint(&env.state, &other, other_session, "mfa_change").await;
    let res = env.disable(Some(&foreign), json!({})).await;
    assert!(refused(&res, "mfa_change"), "{}", res.text());
    assert!(env.reload().await.totp_enabled);

    let proof = mint(&env.state, &env.user, env.session, "mfa_change").await;
    let res = env.disable(Some(&proof), json!({})).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    assert!(!env.reload().await.totp_enabled);

    // Spent: with the app off, the same proof is refused rather than served again.
    let res = env.disable(Some(&proof), json!({})).await;
    assert_ne!(res.status, StatusCode::OK, "{}", res.text());
    let _ = env.state.storage.users().delete(other.id).await;
    env.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_current_code_switches_the_app_off() {
    let Some(env) = env_with_totp().await else {
        return;
    };
    let res = env.disable(None, json!({ "code": "000000" })).await;
    assert_eq!(res.status, StatusCode::UNAUTHORIZED, "{}", res.text());
    assert!(env.reload().await.totp_enabled);

    let res = env.disable(None, json!({ "code": env.code() })).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    assert!(!env.reload().await.totp_enabled);
    env.cleanup().await;
}

async fn first_passkey_id(state: &AppState, user: &User) -> Uuid {
    let rows = state
        .storage
        .passkeys()
        .list_for_user(user.id)
        .await
        .unwrap();
    Uuid::parse_str(&rows[0].id.to_string()).unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn removing_a_passkey_needs_a_passkey_change_proof() {
    if test_database_url().is_none() {
        return;
    }
    let state = test_state().await;
    let app = app_for(state.clone()).await;
    let user = make_user(&state, UserStatus::Active, UserRole::User).await;
    with_passkey(&state, &user).await;
    let (token, session) = session_token(&state, &user).await;
    let id = first_passkey_id(&state, &user).await;
    let uri = format!("/2fa/passkeys/{id}");

    // Bearer alone.
    let res = call(&app, Method::DELETE, &uri, &token, None, None).await;
    assert!(
        refused(&res, "passkey_change"),
        "{} {}",
        res.status,
        res.text()
    );

    // Wrong purpose, another user's proof, a late one.
    let wrong = mint(&state, &user, session, "mfa_change").await;
    let res = call(&app, Method::DELETE, &uri, &token, Some(&wrong), None).await;
    assert!(refused(&res, "passkey_change"), "{}", res.text());
    let other = make_user(&state, UserStatus::Active, UserRole::User).await;
    let (_, other_session) = session_token(&state, &other).await;
    let foreign = mint(&state, &other, other_session, "passkey_change").await;
    let res = call(&app, Method::DELETE, &uri, &token, Some(&foreign), None).await;
    assert!(refused(&res, "passkey_change"), "{}", res.text());
    let late = mint_for(
        &state,
        &user,
        session,
        "passkey_change",
        Duration::seconds(-5),
    )
    .await;
    let res = call(&app, Method::DELETE, &uri, &token, Some(&late), None).await;
    assert!(refused(&res, "passkey_change"), "{}", res.text());
    assert_eq!(
        state
            .storage
            .passkeys()
            .list_for_user(user.id)
            .await
            .unwrap()
            .len(),
        1,
        "nothing was removed"
    );

    // The right proof removes it, once.
    let proof = mint(&state, &user, session, "passkey_change").await;
    let res = call(&app, Method::DELETE, &uri, &token, Some(&proof), None).await;
    assert_eq!(res.status, StatusCode::NO_CONTENT, "{}", res.text());
    assert!(state
        .storage
        .passkeys()
        .list_for_user(user.id)
        .await
        .unwrap()
        .is_empty());
    // Gone: the same call is now a plain not-found, and no proof removes it twice.
    let res = call(&app, Method::DELETE, &uri, &token, Some(&proof), None).await;
    assert_eq!(res.status, StatusCode::NOT_FOUND, "{}", res.text());

    let _ = state.storage.users().delete(other.id).await;
    let _ = state.storage.users().delete(user.id).await;
}

/// A refused removal must not spend the proof: a proof for a passkey that is not the caller's
/// leaves it for the next attempt.
#[tokio::test(flavor = "multi_thread")]
async fn a_proof_is_not_spent_on_a_passkey_that_is_not_the_callers() {
    if test_database_url().is_none() {
        return;
    }
    let state = test_state().await;
    let app = app_for(state.clone()).await;
    let user = make_user(&state, UserStatus::Active, UserRole::User).await;
    with_passkey(&state, &user).await;
    let (token, session) = session_token(&state, &user).await;
    let id = first_passkey_id(&state, &user).await;

    let proof = mint(&state, &user, session, "passkey_change").await;
    let missing = format!("/2fa/passkeys/{}", Uuid::new_v4());
    let res = call(&app, Method::DELETE, &missing, &token, Some(&proof), None).await;
    assert_eq!(res.status, StatusCode::NOT_FOUND, "{}", res.text());
    let res = call(
        &app,
        Method::DELETE,
        &format!("/2fa/passkeys/{id}"),
        &token,
        Some(&proof),
        None,
    )
    .await;
    assert_eq!(res.status, StatusCode::NO_CONTENT, "{}", res.text());
    let _ = state.storage.users().delete(user.id).await;
}

/// The first password of an account with no password: a `password_change` proof serves in place
/// of the re-auth code. The bearer alone, and a proof for another purpose, do not.
#[tokio::test(flavor = "multi_thread")]
async fn a_password_change_proof_sets_a_first_password() {
    if test_database_url().is_none() {
        return;
    }
    let state = test_state().await;
    let app = app_for(state.clone()).await;
    // No password, no phone and no verified inbox: nothing to send a code to.
    let user = make_user_without_password(&state).await;
    let (token, session) = session_token(&state, &user).await;
    let body = json!({ "password": "Correct-Horse-Battery-4711!" });

    let res = call(
        &app,
        Method::POST,
        "/phone/password",
        &token,
        None,
        Some(body.clone()),
    )
    .await;
    assert_ne!(res.status, StatusCode::OK, "{}", res.text());
    let wrong = mint(&state, &user, session, "mfa_change").await;
    let res = call(
        &app,
        Method::POST,
        "/phone/password",
        &token,
        Some(&wrong),
        Some(body.clone()),
    )
    .await;
    assert!(
        refused(&res, "password_change"),
        "{} {}",
        res.status,
        res.text()
    );
    assert!(!state
        .storage
        .users()
        .get(user.id)
        .await
        .unwrap()
        .unwrap()
        .has_password());

    let proof = mint(&state, &user, session, "password_change").await;
    let res = call(
        &app,
        Method::POST,
        "/phone/password",
        &token,
        Some(&proof),
        Some(body),
    )
    .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    assert!(state
        .storage
        .users()
        .get(user.id)
        .await
        .unwrap()
        .unwrap()
        .has_password());
    let _ = state.storage.users().delete(user.id).await;
}

async fn make_user_without_password(state: &AppState) -> User {
    let mut user = User::new(
        format!("nopw-{}@example.invalid", Uuid::new_v4()),
        String::new(),
    );
    user.status = UserStatus::Active;
    state.storage.users().create(&user).await.unwrap();
    user
}

// ---------------------------------------------------------------------------------------------
// Sudo mode: who may mint the proof. `mfa_change` and `passkey_change` come from a passkey
// assertion or a current authenticator code, never from a code sent to the phone or inbox (the
// rule `factor_enrol` already follows), because whoever holds the phone or inbox (SIM swap, mailbox
// takeover) must not be able to replace the factors. `password_change` still takes a code: an
// account with only a phone or inbox has nothing else.
// ---------------------------------------------------------------------------------------------

async fn step_up(app: &Router, token: &str, body: Value) -> TestResponse {
    call(
        app,
        Method::POST,
        "/account/step-up",
        token,
        None,
        Some(body),
    )
    .await
}

#[tokio::test(flavor = "multi_thread")]
async fn a_code_to_the_phone_or_inbox_never_mints_a_factor_change_proof() {
    let Some(env) = env_with_totp().await else {
        return;
    };
    for purpose in ["mfa_change", "passkey_change"] {
        let res = step_up(
            &env.app,
            &env.token,
            json!({ "purpose": purpose, "method": "otp", "request_id": "x", "otp": "123456" }),
        )
        .await;
        // `400 {"error": "factor_proof_required", "message": ...}`: coded, so a client can match it.
        assert_eq!(
            res.status,
            StatusCode::BAD_REQUEST,
            "{purpose}: {}",
            res.text()
        );
        assert_eq!(res.json()["error"], "factor_proof_required", "{purpose}");
        assert!(
            res.json()["message"]
                .as_str()
                .is_some_and(|m| m.contains("passkey or authenticator app")),
            "{purpose}: {}",
            res.text()
        );
    }
    // A first password has nothing but the code to go on: the code route stays open for it (it
    // fails here only because the code was never sent).
    let res = step_up(
        &env.app,
        &env.token,
        json!({ "purpose": "password_change", "method": "otp", "request_id": "x", "otp": "123456" }),
    )
    .await;
    assert_ne!(
        res.json()["error"],
        "factor_proof_required",
        "{}",
        res.text()
    );
    env.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn the_authenticator_app_mints_factor_change_proofs() {
    let Some(env) = env_with_totp().await else {
        return;
    };
    for purpose in ["passkey_change", "mfa_change"] {
        // A code works once; the next one is a later time step.
        env.state
            .storage
            .users()
            .reset_totp_step(env.user.id)
            .await
            .unwrap();
        let res = step_up(
            &env.app,
            &env.token,
            json!({ "purpose": purpose, "method": "totp", "code": env.code() }),
        )
        .await;
        assert_eq!(res.status, StatusCode::CREATED, "{purpose}: {}", res.text());
        assert_eq!(res.json()["purpose"], purpose);
        if purpose == "mfa_change" {
            // And the proof it made is the one regenerate spends.
            let proof = res.json()["proof_token"].as_str().unwrap().to_string();
            let res = env.regenerate(Some(&proof), None).await;
            assert_eq!(res.status, StatusCode::OK, "{}", res.text());
        }
    }
    env.cleanup().await;
}

/// A passkey the test can answer with: registered through the real handlers.
struct Key {
    authenticator: webauthn_authenticator_rs::WebauthnAuthenticator<
        webauthn_authenticator_rs::softpasskey::SoftPasskey,
    >,
}

async fn register_key(state: &AppState, user: &User) -> Key {
    use axum::{extract::State, Extension, Json};
    use webauthn_authenticator_rs::{softpasskey::SoftPasskey, WebauthnAuthenticator};
    let origin = webauthn_rs::prelude::Url::parse(crate::test_support::TEST_ORIGIN).unwrap();
    let Json(reg) = super::passkey::passkey_register_start(
        State(state.clone()),
        Extension(user.id),
        axum::http::HeaderMap::new(),
        None,
        None,
    )
    .await
    .unwrap();
    let mut authenticator = WebauthnAuthenticator::new(SoftPasskey::new(true));
    let created = authenticator
        .do_registration(origin, serde_json::from_value(reg.challenge).unwrap())
        .unwrap();
    let _added = super::passkey::passkey_register_finish(
        State(state.clone()),
        Extension(user.id),
        None,
        None,
        Json(super::passkey::PasskeyFinishRequest {
            session_id: reg.session_id,
            name: "Soft key".into(),
            credential: serde_json::to_value(&created).unwrap(),
        }),
    )
    .await
    .unwrap();
    Key { authenticator }
}

/// Mint a proof for `purpose` with a passkey assertion: start, answer, finish.
async fn mint_with_passkey(
    app: &Router,
    token: &str,
    key: &mut Key,
    purpose: &str,
) -> TestResponse {
    let start = call(
        app,
        Method::POST,
        "/account/step-up/passkey/start",
        token,
        None,
        None,
    )
    .await;
    assert_eq!(start.status, StatusCode::OK, "{}", start.text());
    let body = start.json();
    let assertion = key
        .authenticator
        .do_authentication(
            webauthn_rs::prelude::Url::parse(crate::test_support::TEST_ORIGIN).unwrap(),
            serde_json::from_value(body["challenge"].clone()).unwrap(),
        )
        .unwrap();
    step_up(
        app,
        token,
        json!({
            "purpose": purpose,
            "method": "passkey",
            "challenge_id": body["challenge_id"],
            "credential": serde_json::to_value(&assertion).unwrap(),
        }),
    )
    .await
}

#[tokio::test(flavor = "multi_thread")]
async fn a_passkey_mints_factor_change_proofs_and_removes_itself() {
    if test_database_url().is_none() {
        return;
    }
    // A passkey answer is claimed once in the cache: this needs a real one.
    let Some((state, _redis)) = crate::test_support::test_state_with_redis(|_| {}).await else {
        return;
    };
    let app = app_for(state.clone()).await;
    let user = make_user(&state, UserStatus::Active, UserRole::User).await;
    let mut key = register_key(&state, &user).await;
    let (token, _) = session_token(&state, &user).await;

    let res = mint_with_passkey(&app, &token, &mut key, "mfa_change").await;
    assert_eq!(res.status, StatusCode::CREATED, "{}", res.text());
    assert_eq!(res.json()["purpose"], "mfa_change");

    let res = mint_with_passkey(&app, &token, &mut key, "passkey_change").await;
    assert_eq!(res.status, StatusCode::CREATED, "{}", res.text());
    assert_eq!(res.json()["purpose"], "passkey_change");
    let proof = res.json()["proof_token"].as_str().unwrap().to_string();
    let id = first_passkey_id(&state, &user).await;
    let res = call(
        &app,
        Method::DELETE,
        &format!("/2fa/passkeys/{id}"),
        &token,
        Some(&proof),
        None,
    )
    .await;
    assert_eq!(res.status, StatusCode::NO_CONTENT, "{}", res.text());
    let _ = state.storage.users().delete(user.id).await;
}

/// A proof row that no mint route could have written for these purposes (made by a code, or with
/// no method at all) is not accepted when it is spent: the rule holds at the spending end too.
#[tokio::test(flavor = "multi_thread")]
async fn a_factor_change_proof_not_made_by_a_passkey_or_the_app_is_not_spent() {
    let Some(env) = env_with_totp().await else {
        return;
    };
    for method in [Some("otp"), None] {
        let proof = mint_by(
            &env.state,
            &env.user,
            env.session,
            "mfa_change",
            method,
            Duration::seconds(300),
        )
        .await;
        let res = env.regenerate(Some(&proof), None).await;
        assert!(refused(&res, "mfa_change"), "{method:?}: {}", res.text());
        let res = env.disable(Some(&proof), json!({})).await;
        assert!(refused(&res, "mfa_change"), "{method:?}: {}", res.text());
    }
    let after = env.reload().await;
    assert!(after.totp_enabled);
    assert!(backup_untouched(&after));

    // Same for a passkey removal (an account with a passkey only: a first factor needs no proof).
    let holder = make_user(&env.state, UserStatus::Active, UserRole::User).await;
    with_passkey(&env.state, &holder).await;
    let (holder_token, holder_session) = session_token(&env.state, &holder).await;
    let id = first_passkey_id(&env.state, &holder).await;
    for method in [Some("otp"), None] {
        let proof = mint_by(
            &env.state,
            &holder,
            holder_session,
            "passkey_change",
            method,
            Duration::seconds(300),
        )
        .await;
        let res = call(
            &env.app,
            Method::DELETE,
            &format!("/2fa/passkeys/{id}"),
            &holder_token,
            Some(&proof),
            None,
        )
        .await;
        assert!(
            refused(&res, "passkey_change"),
            "{method:?}: {}",
            res.text()
        );
    }
    assert_eq!(
        env.state
            .storage
            .passkeys()
            .list_for_user(holder.id)
            .await
            .unwrap()
            .len(),
        1,
        "nothing was removed"
    );
    let _ = env.state.storage.users().delete(holder.id).await;
    env.cleanup().await;
}

/// A first password may still be set by a `password_change` proof that a code made.
#[tokio::test(flavor = "multi_thread")]
async fn a_password_change_proof_made_by_a_code_still_sets_a_first_password() {
    if test_database_url().is_none() {
        return;
    }
    let state = test_state().await;
    let app = app_for(state.clone()).await;
    let user = make_user_without_password(&state).await;
    let (token, session) = session_token(&state, &user).await;
    let proof = mint_by(
        &state,
        &user,
        session,
        "password_change",
        Some("otp"),
        Duration::seconds(300),
    )
    .await;
    let res = call(
        &app,
        Method::POST,
        "/phone/password",
        &token,
        Some(&proof),
        Some(json!({ "password": "Correct-Horse-Battery-4711!" })),
    )
    .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    let _ = state.storage.users().delete(user.id).await;
}

// `POST /2fa/totp/setup` with the app already on takes a code; guessing it is capped like the
// other code routes (the shared proof-attempt window, `429`).
#[tokio::test(flavor = "multi_thread")]
async fn guessing_the_code_on_totp_setup_is_capped() {
    let Some(env) = env_with_totp().await else {
        return;
    };
    let mut first_cap = None;
    for attempt in 1..=14 {
        let res = call(
            &env.app,
            Method::POST,
            "/2fa/totp/setup",
            &env.token,
            None,
            Some(json!({ "code": "000000" })),
        )
        .await;
        if res.status == StatusCode::TOO_MANY_REQUESTS {
            first_cap = Some(attempt);
            break;
        }
        assert_eq!(
            res.status,
            StatusCode::CONFLICT,
            "{attempt}: {}",
            res.text()
        );
    }
    assert_eq!(first_cap, Some(11), "ten tries, then 429");
    // Over the cap even the right code is refused, and the secret was not rotated.
    let res = call(
        &env.app,
        Method::POST,
        "/2fa/totp/setup",
        &env.token,
        None,
        Some(json!({ "code": env.code() })),
    )
    .await;
    assert_eq!(res.status, StatusCode::TOO_MANY_REQUESTS, "{}", res.text());
    assert_eq!(
        env.reload().await.totp_secret.as_deref(),
        Some(env.secret.as_str())
    );
    env.cleanup().await;
}

/// The cap does not stand in the way of a person with the right code.
#[tokio::test(flavor = "multi_thread")]
async fn the_current_code_still_rotates_the_app_on_setup() {
    let Some(env) = env_with_totp().await else {
        return;
    };
    let res = call(
        &env.app,
        Method::POST,
        "/2fa/totp/setup",
        &env.token,
        None,
        Some(json!({ "code": env.code() })),
    )
    .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    assert_ne!(
        env.reload().await.totp_secret.as_deref(),
        Some(env.secret.as_str())
    );
    env.cleanup().await;
}
