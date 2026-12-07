//! The 72-hour hold on removing second factors after a recovery that proved no backup code
//! (review N2, 3 Nov 2026). DB-backed and Redis-backed: each test returns at once without
//! `LULLABY_TEST_DATABASE_URL` and a Redis (`LULLABY_TEST_REDIS_URL` or a `redis-server`).
//!
//! The phone rung calls the SMS provider, so the tests that need "a code to the phone and a code
//! to the inbox" record both rungs as proven on the attempt (the storage call the verify route
//! makes) and issue the reset token the same way, then drive the real `/recovery/complete`.

use axum::{http::Method, http::StatusCode, Router};
use chrono::{Duration, Utc};
use lullaby_common::{AuditAction, Credential, CredentialType, Session, User};
use lullaby_core::{generate_backup_codes, legacy_hash_backup_code, PasswordService, TotpService};
use lullaby_storage::audit::AuditEventFilter;
use serde_json::{json, Value};
use uuid::Uuid;
use webauthn_authenticator_rs::{softpasskey::SoftPasskey, WebauthnAuthenticator};

use super::factor_change_tests::mint_by;
use super::recovery_hold;
use super::recovery_ladder::{BACKUP_CODE, EMAIL_CODE, PHONE_CODE};
use super::security_alert_tests::{mail_config, mail_stub, Mail};
use crate::middleware::suspension_tests::session_token;
use crate::test_support::{
    app_for, request_json, send, test_database_url, test_redis, test_state_with_redis, TestRedis,
    TestResponse,
};
use crate::AppState;

const NEW_PASSWORD: &str = "A-long-new-Password-for-recovery-73!";

struct H {
    state: AppState,
    app: Router,
    mail: Mail,
    redis: TestRedis,
}

async fn harness() -> Option<H> {
    test_database_url()?;
    test_redis().await?;
    let (base, mail) = mail_stub().await;
    let (state, redis) = test_state_with_redis(mail_config(base)).await?;
    let app = app_for(state.clone()).await;
    Some(H {
        state,
        app,
        mail,
        redis,
    })
}

/// An account whose email was verified 30 days ago, with the authenticator app on (a real
/// secret, so a code can be made), backup codes and a passkey.
async fn account(h: &H) -> (User, String, Vec<String>) {
    let (user, secret, codes, _) = account_with_key(h).await;
    (user, secret, codes)
}

/// [`account`], with the soft passkey that was registered, so a test can sign in with it.
async fn account_with_key(
    h: &H,
) -> (
    User,
    String,
    Vec<String>,
    WebauthnAuthenticator<SoftPasskey>,
) {
    let email = format!("hold-{}@example.invalid", Uuid::new_v4());
    let mut user = User::new(
        email.clone(),
        PasswordService::hash("Old-password-41!").unwrap(),
    );
    user.email_verified = true;
    h.state.storage.users().create(&user).await.unwrap();
    let verified = Utc::now() - Duration::days(30);
    h.state
        .storage
        .credentials()
        .create(&Credential {
            id: Uuid::new_v4(),
            user_id: user.id,
            credential_type: CredentialType::Email,
            identifier: email.clone(),
            identifier_normalized: email,
            is_verified: true,
            verified_at: Some(verified),
            is_primary: true,
            metadata: json!({}),
            created_at: verified,
            updated_at: verified,
            detached_at: None,
        })
        .await
        .unwrap();
    let authenticator = register_passkey(&h.state, &user).await;
    let secret = TotpService::generate_secret().unwrap();
    let codes = generate_backup_codes(3);
    let hashed: Vec<String> = codes.iter().map(|c| legacy_hash_backup_code(c)).collect();
    h.state
        .storage
        .users()
        .set_mfa(user.id, Some(&secret), true, &hashed)
        .await
        .unwrap();
    (user, secret, codes, authenticator)
}

/// A first passkey through the handlers (no factor yet, so no proof); the soft token is kept.
async fn register_passkey(state: &AppState, user: &User) -> WebauthnAuthenticator<SoftPasskey> {
    use axum::{extract::State, Extension, Json};
    let origin = webauthn_rs::prelude::Url::parse("http://localhost:3005").unwrap();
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
            name: "First key".into(),
            credential: serde_json::to_value(&created).unwrap(),
        }),
    )
    .await
    .unwrap();
    authenticator
}

/// A reset token for an attempt that proved `proofs`, issued the way `/recovery/verify` issues it.
async fn reset_token(h: &H, user: &User, proofs: &[&str]) -> String {
    let recovery = h.state.storage.recovery();
    let id = recovery
        .start_ladder(user.id, None, None, Duration::minutes(60))
        .await
        .unwrap();
    for proof in proofs {
        recovery.add_ladder_proof(id, proof).await.unwrap();
    }
    let token = h.state.jwt_service.create_refresh_token();
    assert!(recovery.issue_ladder_reset(id, &token).await.unwrap());
    token
}

async fn complete(h: &H, token: &str) -> (StatusCode, Value) {
    let res = request_json(
        &h.app,
        Method::POST,
        "/recovery/complete",
        &json!({ "reset_token": token, "new_password": NEW_PASSWORD }),
    )
    .await;
    (res.status, res.json())
}

async fn stored(h: &H, user: &User) -> User {
    h.state.storage.users().get(user.id).await.unwrap().unwrap()
}

fn has_factors(user: &User) -> bool {
    user.has_passkeys() && user.totp_enabled && !user.backup_codes.is_empty()
}

fn no_factors(user: &User) -> bool {
    !user.has_passkeys()
        && !user.totp_enabled
        && user.totp_secret.is_none()
        && user.backup_codes.is_empty()
}

async fn audit(h: &H, user: &User) -> Vec<AuditAction> {
    h.state
        .storage
        .audit()
        .get_user_audit_logs(user.id, 100)
        .await
        .unwrap()
        .into_iter()
        .map(|l| l.action)
        .collect()
}

/// Mails to the account that carry a cancel link.
fn cancel_mails(h: &H, user: &User) -> usize {
    h.mail
        .to(&user.email)
        .iter()
        .filter(|m| m.to_string().contains("/recover/cancel?token="))
        .count()
}

async fn wait_cancel_mails(h: &H, user: &User, n: usize) -> usize {
    for _ in 0..60 {
        if cancel_mails(h, user) >= n {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    cancel_mails(h, user)
}

/// How many `Security.Recovery.*` events (hook events, so pushes) the account has under `key`.
async fn events(h: &H, user: &User, key: &str) -> usize {
    h.state
        .storage
        .audit()
        .list_events(&AuditEventFilter {
            key_prefix: Some(key.to_string()),
            target_id: Some(user.id.to_string()),
            limit: 20,
            ..Default::default()
        })
        .await
        .unwrap()
        .events
        .len()
}

async fn wait_events(h: &H, user: &User, key: &str, n: usize) -> usize {
    for _ in 0..60 {
        if events(h, user, key).await >= n {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    events(h, user, key).await
}

async fn token_rows(user: &User) -> i64 {
    let pool = sqlx::PgPool::connect(&test_database_url().unwrap())
        .await
        .unwrap();
    sqlx::query_scalar("SELECT COUNT(*) FROM recovery_cancel_tokens WHERE user_id = $1")
        .bind(user.id)
        .fetch_one(&pool)
        .await
        .unwrap()
}

async fn active_hold(h: &H, user: &User) -> bool {
    h.state
        .storage
        .recovery()
        .active_factor_hold(user.id)
        .await
        .unwrap()
        .is_some()
}

/// A phone code and an email code (a SIM swap and a mailbox takeover) reset the password, and
/// leave the passkey, the app and the backup codes alone until the hold is up.
#[tokio::test(flavor = "multi_thread")]
async fn phone_and_email_reset_the_password_and_hold_the_factors() {
    let Some(h) = harness().await else { return };
    let (user, _, _) = account(&h).await;
    let session = Session::new(
        user.id,
        format!("h-{}", Uuid::new_v4()),
        Utc::now() + Duration::hours(1),
    );
    h.state.storage.sessions().create(&session).await.unwrap();

    let token = reset_token(&h, &user, &[PHONE_CODE, EMAIL_CODE]).await;
    let (status, body) = complete(&h, &token).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["authenticator_removed"], false);
    assert!(body.get("passkeys_removed").is_none_or(|v| v == false));
    assert_eq!(body["factor_removal_held"], true, "{body}");
    assert!(body["factor_removal_at"].is_string(), "{body}");

    let after = stored(&h, &user).await;
    assert!(PasswordService::verify(NEW_PASSWORD, &after.password_hash).unwrap());
    assert!(has_factors(&after), "the factors stay during the hold");
    assert!(active_hold(&h, &user).await);
    assert!(
        h.state
            .storage
            .sessions()
            .get(session.id)
            .await
            .unwrap()
            .is_none(),
        "the password reset signs every session out"
    );
    // Not early: a pass an hour before the time removes nothing.
    assert_eq!(
        recovery_hold::run_due(&h.state, Utc::now() + Duration::hours(71), Some(user.id)).await,
        0
    );
    assert!(has_factors(&stored(&h, &user).await));
    let _ = h.state.storage.users().delete(user.id).await;
}

/// 72 hours later (a fixed clock past the time), one pass removes everything together, writes the
/// audit rows, signs every session out and emails the owner; a second pass finds nothing.
#[tokio::test(flavor = "multi_thread")]
async fn the_hold_removes_the_factors_after_72_hours() {
    let Some(h) = harness().await else { return };
    let (user, _, _) = account(&h).await;
    let token = reset_token(&h, &user, &[PHONE_CODE, EMAIL_CODE]).await;
    assert_eq!(complete(&h, &token).await.0, StatusCode::OK);
    let session = Session::new(
        user.id,
        format!("h-{}", Uuid::new_v4()),
        Utc::now() + Duration::hours(100),
    );
    h.state.storage.sessions().create(&session).await.unwrap();
    let before = h.mail.to(&user.email).len();

    let later = Utc::now() + Duration::hours(73);
    assert_eq!(
        recovery_hold::run_due(&h.state, later, Some(user.id)).await,
        1
    );
    let after = stored(&h, &user).await;
    assert!(no_factors(&after), "all factors removed together");
    assert_eq!(
        h.state
            .storage
            .passkeys()
            .count_for_user(user.id)
            .await
            .unwrap(),
        0
    );
    let actions = audit(&h, &user).await;
    assert!(
        actions.contains(&AuditAction::PasskeyRemoved),
        "{actions:?}"
    );
    assert!(actions.contains(&AuditAction::TotpDisabled), "{actions:?}");
    assert!(h
        .state
        .storage
        .sessions()
        .get(session.id)
        .await
        .unwrap()
        .is_none());
    assert!(!active_hold(&h, &user).await);
    assert!(
        h.mail.wait_for(&user.email, before + 1).await > before,
        "the owner is emailed when the factors go"
    );
    assert_eq!(
        recovery_hold::run_due(&h.state, later, Some(user.id)).await,
        0,
        "executed once"
    );
    // The password the recovery set still works.
    assert!(PasswordService::verify(NEW_PASSWORD, &after.password_hash).unwrap());
    let _ = h.state.storage.users().delete(user.id).await;
}

/// A backup code among the proofs is something only the owner saved: removal is immediate, as
/// before, and no hold is placed.
#[tokio::test(flavor = "multi_thread")]
async fn a_backup_code_among_the_proofs_removes_the_factors_at_once() {
    let Some(h) = harness().await else { return };
    let (user, _, _) = account(&h).await;
    let token = reset_token(&h, &user, &[EMAIL_CODE, BACKUP_CODE]).await;
    let (status, body) = complete(&h, &token).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["authenticator_removed"], true);
    assert_eq!(body["passkeys_removed"], true);
    assert!(
        body.get("factor_removal_held").is_none_or(|v| v == false),
        "{body}"
    );
    assert!(no_factors(&stored(&h, &user).await));
    assert!(!active_hold(&h, &user).await);
    let _ = h.state.storage.users().delete(user.id).await;
}

/// An account with no second factor has nothing to hold: one rung, the password, done.
#[tokio::test(flavor = "multi_thread")]
async fn an_account_with_no_factor_places_no_hold() {
    let Some(h) = harness().await else { return };
    let (user, _, _) = account(&h).await;
    h.state
        .storage
        .recovery()
        .cancel_recovery(user.id, "test")
        .await
        .unwrap();
    // Take the factors away first, as a person without any would be.
    let token = reset_token(&h, &user, &[EMAIL_CODE, BACKUP_CODE]).await;
    assert_eq!(complete(&h, &token).await.0, StatusCode::OK);
    let token = reset_token(&h, &user, &[EMAIL_CODE]).await;
    let (status, body) = complete(&h, &token).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(
        body.get("factor_removal_held").is_none_or(|v| v == false),
        "{body}"
    );
    assert!(!active_hold(&h, &user).await);
    let _ = h.state.storage.users().delete(user.id).await;
}

/// N6c: the proofs are counted again at `/recovery/complete`. One rung was enough when the
/// attempt was verified (no factor then); a passkey added since needs two, so the token is
/// refused and the password is not changed.
#[tokio::test(flavor = "multi_thread")]
async fn complete_counts_the_rungs_again_against_the_account_as_it_is_now() {
    let Some(h) = harness().await else { return };
    let (user, _, _) = account(&h).await;
    let token = reset_token(&h, &user, &[EMAIL_CODE]).await;
    let (status, body) = complete(&h, &token).await;
    assert_eq!(
        (status, body),
        (
            StatusCode::BAD_REQUEST,
            json!({ "error": "invalid_token", "message": "This link is invalid or has expired" })
        )
    );
    let after = stored(&h, &user).await;
    assert!(PasswordService::verify("Old-password-41!", &after.password_hash).unwrap());
    assert!(has_factors(&after));
    let _ = h.state.storage.users().delete(user.id).await;
}

/// Signing in with a passkey, through `/login/passkey/start` and `/login/passkey/finish` (the
/// route a person takes), cancels the hold: after the time, nothing is removed.
#[tokio::test(flavor = "multi_thread")]
async fn a_passkey_sign_in_cancels_the_hold() {
    let Some(h) = harness().await else { return };
    let (user, _, _, mut authenticator) = account_with_key(&h).await;
    let token = reset_token(&h, &user, &[PHONE_CODE, EMAIL_CODE]).await;
    assert_eq!(complete(&h, &token).await.0, StatusCode::OK);
    assert!(active_hold(&h, &user).await);

    let origin = webauthn_rs::prelude::Url::parse("http://localhost:3005").unwrap();
    let start = request_json(
        &h.app,
        Method::POST,
        "/login/passkey/start",
        &json!({ "identifier": user.email }),
    )
    .await;
    assert_eq!(start.status, StatusCode::OK, "{}", start.text());
    let start = start.json();
    let assertion = authenticator
        .do_authentication(
            origin,
            serde_json::from_value(start["challenge"].clone()).unwrap(),
        )
        .unwrap();
    let finish = request_json(
        &h.app,
        Method::POST,
        "/login/passkey/finish",
        &json!({
            "session_id": start["session_id"],
            "credential": serde_json::to_value(&assertion).unwrap(),
            "client_id": "test-native",
        }),
    )
    .await;
    assert_eq!(finish.status, StatusCode::OK, "{}", finish.text());
    assert!(!active_hold(&h, &user).await, "the sign-in cancelled it");
    assert_eq!(
        recovery_hold::run_due(&h.state, Utc::now() + Duration::hours(100), Some(user.id)).await,
        0
    );
    assert!(has_factors(&stored(&h, &user).await));
    assert_eq!(
        wait_events(&h, &user, "Security.Recovery.Cancelled", 1).await,
        1,
        "the owner is told it was cancelled"
    );
    let _ = h.state.storage.users().delete(user.id).await;
}

/// An accepted authenticator code cancels it too.
#[tokio::test(flavor = "multi_thread")]
async fn an_authenticator_code_cancels_the_hold() {
    let Some(h) = harness().await else { return };
    let (user, secret, _) = account(&h).await;
    let token = reset_token(&h, &user, &[PHONE_CODE, EMAIL_CODE]).await;
    assert_eq!(complete(&h, &token).await.0, StatusCode::OK);
    assert!(active_hold(&h, &user).await);

    let current = stored(&h, &user).await;
    let code = TotpService::generate_current(&secret, &current.email, "Lullaby").unwrap();
    assert!(
        super::totp::accept_totp_code(&h.state, &current, &secret, &code)
            .await
            .unwrap()
    );
    assert!(!active_hold(&h, &user).await);
    assert_eq!(
        recovery_hold::run_due(&h.state, Utc::now() + Duration::hours(100), Some(user.id)).await,
        0
    );
    assert!(has_factors(&stored(&h, &user).await));
    let _ = h.state.storage.users().delete(user.id).await;
}

/// The cancel link and the signed-in action both cancel; the link is for the owner who is not
/// signed in anywhere, and a made-up token does nothing.
#[tokio::test(flavor = "multi_thread")]
async fn the_cancel_link_and_the_cancel_action_cancel_the_hold() {
    let Some(h) = harness().await else { return };
    for by_link in [true, false] {
        let (user, _, _) = account(&h).await;
        let token = reset_token(&h, &user, &[PHONE_CODE, EMAIL_CODE]).await;
        assert_eq!(complete(&h, &token).await.0, StatusCode::OK);
        assert!(active_hold(&h, &user).await);

        if by_link {
            let res = request_json(
                &h.app,
                Method::POST,
                "/recovery/hold/cancel",
                &json!({ "token": "not-a-token" }),
            )
            .await;
            assert_eq!(res.status, StatusCode::BAD_REQUEST, "{}", res.text());
            assert!(
                active_hold(&h, &user).await,
                "a made-up token cancels nothing"
            );
            let link = h.state.jwt_service.create_refresh_token();
            h.state
                .storage
                .recovery()
                .issue_cancel_token(user.id, &link, Duration::days(1))
                .await
                .unwrap();
            let res = request_json(
                &h.app,
                Method::POST,
                "/recovery/hold/cancel",
                &json!({ "token": link }),
            )
            .await;
            assert_eq!(res.status, StatusCode::OK, "{}", res.text());
            // Spent with the rest of the user's tokens.
            let res = request_json(
                &h.app,
                Method::POST,
                "/recovery/hold/cancel",
                &json!({ "token": link }),
            )
            .await;
            assert_eq!(res.status, StatusCode::BAD_REQUEST);
        } else {
            let (bearer, _) = session_token(&h.state, &user).await;
            let status = account_hold(&h, &bearer).await;
            assert_eq!(status["pending"], true, "{status}");
            assert!(status["execute_after"].is_string());
            let res = send(
                &h.app,
                axum::http::Request::builder()
                    .method(Method::POST)
                    .uri("/account/recovery-hold/cancel")
                    .header(
                        axum::http::header::AUTHORIZATION,
                        format!("Bearer {bearer}"),
                    )
                    .header(axum::http::header::CONTENT_TYPE, "application/json")
                    .body(axum::body::Body::from("{}"))
                    .unwrap(),
            )
            .await;
            assert_eq!(res.status, StatusCode::OK, "{}", res.text());
            assert_eq!(account_hold(&h, &bearer).await["pending"], false);
        }
        assert!(!active_hold(&h, &user).await);
        assert_eq!(
            recovery_hold::run_due(&h.state, Utc::now() + Duration::hours(100), Some(user.id))
                .await,
            0
        );
        assert!(has_factors(&stored(&h, &user).await));
        let _ = h.state.storage.users().delete(user.id).await;
    }
}

/// An email code `code` sent for this attempt, stored the way `EmailOtpService::send_otp`
/// stores it.
async fn email_code_sent(h: &H, attempt_id: &str, email: &str, code: &str) {
    let request_id = Uuid::new_v4();
    let pending = lullaby_core::PendingEmailOtp {
        request_id,
        email: email.to_string(),
        code: lullaby_core::email_otp_stored_code(request_id, code),
        attempts: 0,
        created_at: Utc::now(),
        expires_at: Utc::now() + Duration::minutes(10),
        purpose: "recovery".to_string(),
        test_mode: false,
    };
    h.redis
        .cache
        .set(
            &format!("email_otp:{}", pending.request_id),
            &serde_json::to_string(&pending).unwrap(),
            600,
        )
        .await
        .unwrap();
    h.state
        .storage
        .recovery()
        .set_ladder_code(
            Uuid::parse_str(attempt_id).unwrap(),
            EMAIL_CODE,
            &pending.request_id.to_string(),
        )
        .await
        .unwrap();
}

async fn account_hold(h: &H, bearer: &str) -> Value {
    let res: TestResponse = send(
        &h.app,
        axum::http::Request::builder()
            .method(Method::GET)
            .uri("/account/recovery-hold")
            .header(
                axum::http::header::AUTHORIZATION,
                format!("Bearer {bearer}"),
            )
            .body(axum::body::Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    res.json()
}

/// Notices: starting a recovery, proving its first rung and placing the hold each email every
/// address of the account with a cancel link and raise a `Security.Recovery.*` event (the push),
/// and each issued a cancel token. A repeat start within the hour is not announced again.
#[tokio::test(flavor = "multi_thread")]
async fn each_stage_notifies_on_every_channel_with_a_cancel_link() {
    let Some(h) = harness().await else { return };
    let (user, _, _) = account(&h).await;

    let res = request_json(
        &h.app,
        Method::POST,
        "/recovery/initiate",
        &json!({ "identifier": user.email }),
    )
    .await;
    assert_eq!(res.status, StatusCode::ACCEPTED, "{}", res.text());
    assert_eq!(wait_cancel_mails(&h, &user, 1).await, 1, "started: e-mail");
    assert_eq!(
        wait_events(&h, &user, "Security.Recovery.Started", 1).await,
        1,
        "started: push"
    );
    assert_eq!(token_rows(&user).await, 1);
    // A second start in the hour is quiet.
    let _ = request_json(
        &h.app,
        Method::POST,
        "/recovery/initiate",
        &json!({ "identifier": user.email }),
    )
    .await;
    tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    assert_eq!(cancel_mails(&h, &user), 1);

    // The first rung: an email code, proven through the real route.
    let attempt = res.json()["attempt_id"].as_str().unwrap().to_string();
    email_code_sent(&h, &attempt, &user.email, "424242").await;
    let res = request_json(
        &h.app,
        Method::POST,
        "/recovery/verify",
        &json!({ "attempt_id": attempt, "rung": EMAIL_CODE, "code": "424242" }),
    )
    .await;
    assert_eq!(
        res.json(),
        json!({ "next": "another_rung" }),
        "{}",
        res.text()
    );
    assert_eq!(
        h.mail.wait_for(&user.email, 2).await,
        2,
        "first rung: e-mail"
    );
    assert_eq!(
        wait_events(&h, &user, "Security.Recovery.Started", 2).await,
        2,
        "first rung: push"
    );

    // The hold.
    let token = reset_token(&h, &user, &[PHONE_CODE, EMAIL_CODE]).await;
    assert_eq!(complete(&h, &token).await.0, StatusCode::OK);
    assert_eq!(wait_cancel_mails(&h, &user, 3).await, 3, "hold: e-mail");
    assert_eq!(
        wait_events(&h, &user, "Security.Recovery.FactorHold", 1).await,
        1,
        "hold: push"
    );
    assert!(token_rows(&user).await >= 3);
    let _ = h.state.storage.users().delete(user.id).await;
}

// ── Follow-ups of the second review (3 Nov 2026) ───────────────────────────────────────────────

/// The purpose of the proof that signs sessions out while a hold is active.
const REVOKE_HELD: &str = "session_revoke_held";

async fn call(h: &H, method: Method, uri: &str, bearer: &str, proof: Option<&str>) -> TestResponse {
    let mut builder = axum::http::Request::builder()
        .method(method)
        .uri(uri)
        .header(
            axum::http::header::AUTHORIZATION,
            format!("Bearer {bearer}"),
        );
    if let Some(proof) = proof {
        builder = builder.header(super::console_guard::STEP_UP_HEADER, proof);
    }
    send(&h.app, builder.body(axum::body::Body::empty()).unwrap()).await
}

fn needs_a_factor_proof(res: &TestResponse) -> bool {
    res.status == StatusCode::FORBIDDEN
        && res.json()["error"] == super::console_guard::STEP_UP_REQUIRED
        && res.json()["purpose"] == REVOKE_HELD
}

async fn session_exists(h: &H, id: Uuid) -> bool {
    h.state
        .storage
        .sessions()
        .get(id)
        .await
        .unwrap()
        .is_some_and(|s| !s.is_revoked)
}

/// Major 1: while a hold is active, whoever holds a session cannot sign the owner out of theirs
/// to silence the notices: `POST /sessions/revoke-all` and `DELETE /sessions/:id` of another
/// session need a proof made with a passkey or the app (a code to the phone or inbox, which is
/// what the thief has, mints none). Signing out the caller's own session stays open. Once the
/// hold is cancelled the routes are as before.
#[tokio::test(flavor = "multi_thread")]
async fn while_a_hold_is_active_signing_other_sessions_out_needs_a_factor_proof() {
    let Some(h) = harness().await else { return };
    let (user, _, _) = account(&h).await;
    let token = reset_token(&h, &user, &[PHONE_CODE, EMAIL_CODE]).await;
    assert_eq!(complete(&h, &token).await.0, StatusCode::OK);
    assert!(active_hold(&h, &user).await);
    let (bearer, mine) = session_token(&h.state, &user).await;
    let (_, other) = session_token(&h.state, &user).await;

    // Bearer alone: refused, naming the purpose; nothing was signed out.
    let res = call(&h, Method::POST, "/sessions/revoke-all", &bearer, None).await;
    assert!(needs_a_factor_proof(&res), "{} {}", res.status, res.text());
    assert!(session_exists(&h, other).await);
    // A proof made by a code to the phone or inbox is no proof of a factor.
    let by_code = mint_by(
        &h.state,
        &user,
        mine,
        REVOKE_HELD,
        Some("otp"),
        Duration::seconds(300),
    )
    .await;
    let res = call(
        &h,
        Method::POST,
        "/sessions/revoke-all",
        &bearer,
        Some(&by_code),
    )
    .await;
    assert!(needs_a_factor_proof(&res), "{} {}", res.status, res.text());
    assert!(session_exists(&h, other).await);
    // A proof for another purpose, however it was made, is not it either.
    let wrong = mint_by(
        &h.state,
        &user,
        mine,
        "mfa_change",
        Some("passkey"),
        Duration::seconds(300),
    )
    .await;
    let res = call(
        &h,
        Method::POST,
        "/sessions/revoke-all",
        &bearer,
        Some(&wrong),
    )
    .await;
    assert!(needs_a_factor_proof(&res), "{} {}", res.status, res.text());

    // One made with a passkey: the other session goes, the caller's stays; spent once.
    let by_passkey = mint_by(
        &h.state,
        &user,
        mine,
        REVOKE_HELD,
        Some("passkey"),
        Duration::seconds(300),
    )
    .await;
    let res = call(
        &h,
        Method::POST,
        "/sessions/revoke-all",
        &bearer,
        Some(&by_passkey),
    )
    .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    assert_eq!(res.json()["revoked_count"], 1);
    assert!(!session_exists(&h, other).await);
    assert!(session_exists(&h, mine).await);
    let (_, again) = session_token(&h.state, &user).await;
    let res = call(
        &h,
        Method::POST,
        "/sessions/revoke-all",
        &bearer,
        Some(&by_passkey),
    )
    .await;
    assert!(needs_a_factor_proof(&res), "spent: {}", res.text());
    assert!(session_exists(&h, again).await);

    // The same for one other session, with a proof made by the app.
    let uri = format!("/sessions/{again}");
    let res = call(&h, Method::DELETE, &uri, &bearer, None).await;
    assert!(needs_a_factor_proof(&res), "{} {}", res.status, res.text());
    assert!(session_exists(&h, again).await);
    let by_app = mint_by(
        &h.state,
        &user,
        mine,
        REVOKE_HELD,
        Some("totp"),
        Duration::seconds(300),
    )
    .await;
    let res = call(&h, Method::DELETE, &uri, &bearer, Some(&by_app)).await;
    assert_eq!(res.status, StatusCode::NO_CONTENT, "{}", res.text());
    assert!(!session_exists(&h, again).await);

    // The caller's own session may always be signed out.
    let res = call(
        &h,
        Method::DELETE,
        &format!("/sessions/{mine}"),
        &bearer,
        None,
    )
    .await;
    assert_eq!(res.status, StatusCode::NO_CONTENT, "{}", res.text());

    // The hold cancelled: no proof needed again.
    let (bearer, _) = session_token(&h.state, &user).await;
    let (_, victim) = session_token(&h.state, &user).await;
    h.state
        .storage
        .recovery()
        .cancel_recovery(user.id, "test")
        .await
        .unwrap();
    let res = call(&h, Method::POST, "/sessions/revoke-all", &bearer, None).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    assert!(!session_exists(&h, victim).await);
    let _ = h.state.storage.users().delete(user.id).await;
}

/// The push for the hold goes by the account, not by a session: the `Security.Alert` event is
/// recorded for the owner's id after the password reset signed every session out, so a receiver
/// that pushes to the person's devices still reaches them.
#[tokio::test(flavor = "multi_thread")]
async fn the_hold_alert_is_recorded_for_the_account_after_every_session_was_signed_out() {
    let Some(h) = harness().await else { return };
    let (user, _, _) = account(&h).await;
    let (_, live) = session_token(&h.state, &user).await;
    let token = reset_token(&h, &user, &[PHONE_CODE, EMAIL_CODE]).await;
    assert_eq!(complete(&h, &token).await.0, StatusCode::OK);
    assert!(!session_exists(&h, live).await, "no session is left");
    assert_eq!(
        wait_events(&h, &user, "Security.Recovery.FactorHold", 1).await,
        1
    );
    let event = h
        .state
        .storage
        .audit()
        .list_events(&AuditEventFilter {
            key_prefix: Some("Security.Recovery.FactorHold".to_string()),
            target_id: Some(user.id.to_string()),
            limit: 5,
            ..Default::default()
        })
        .await
        .unwrap()
        .events
        .remove(0);
    let metadata = event.metadata.expect("the event has metadata");
    assert_eq!(metadata["alert"], "recovery_factor_hold");
    assert_eq!(metadata["user_id"], user.id.to_string());
    let _ = h.state.storage.users().delete(user.id).await;
}

/// Minor 3: a recovery ends the trusted devices (a trusted device skips the second factor at
/// `/login`), on the hold path and on the immediate path.
#[tokio::test(flavor = "multi_thread")]
async fn a_recovery_clears_the_trusted_devices_on_both_paths() {
    let Some(h) = harness().await else { return };
    for proofs in [[PHONE_CODE, EMAIL_CODE], [EMAIL_CODE, BACKUP_CODE]] {
        let (user, _, _) = account(&h).await;
        super::devices::trust_device(&h.state, user.id, "fp-thief", "Mozilla/5.0", "203.0.113.9")
            .await;
        assert!(super::devices::is_device_trusted(&h.state, user.id, "fp-thief").await);
        let token = reset_token(&h, &user, &proofs).await;
        assert_eq!(complete(&h, &token).await.0, StatusCode::OK);
        assert!(
            !super::devices::is_device_trusted(&h.state, user.id, "fp-thief").await,
            "{proofs:?}: the trusted device is gone"
        );
        let _ = h.state.storage.users().delete(user.id).await;
    }
}

/// Minor 4: with the cache down, a start or first-rung notice (whose once-an-hour limit lives in
/// the cache) is skipped rather than sent unlimited on a public route; the notice of the hold
/// itself, which needs no limit, still goes out with its cancel link.
#[tokio::test(flavor = "multi_thread")]
async fn without_a_cache_the_start_notices_are_skipped_and_the_hold_notice_is_not() {
    let Some(h) = harness().await else { return };
    let (user, _, _) = account(&h).await;
    let (base, mail) = mail_stub().await;
    let none = lullaby_storage::CacheStore::connect(&lullaby_common::CacheConfig {
        enabled: false,
        ..lullaby_common::CacheConfig::default()
    })
    .await;
    let state = crate::test_support::test_state_with_cache(none, mail_config(base)).await;

    for stage in [
        recovery_hold::Stage::Started,
        recovery_hold::Stage::FirstRung,
    ] {
        recovery_hold::notify(&state, &user, stage).await;
    }
    tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    assert!(
        mail.to(&user.email).is_empty(),
        "no unlimited start e-mail without a cache"
    );
    assert_eq!(token_rows(&user).await, 0, "no token was issued for them");

    recovery_hold::notify(
        &state,
        &user,
        recovery_hold::Stage::HoldPlaced(Utc::now() + Duration::hours(72)),
    )
    .await;
    assert_eq!(
        mail.wait_for(&user.email, 1).await,
        1,
        "the hold notice is sent"
    );
    assert!(mail.to(&user.email)[0]
        .to_string()
        .contains("/recover/cancel?token="));
    let _ = h.state.storage.users().delete(user.id).await;
}

/// Minor 5: the notices name what works (sign in with the passkey or the app, or the link) and
/// no settings screen, which does not exist.
#[test]
fn the_notices_say_how_to_stop_it_and_point_to_no_settings_screen() {
    use super::security_alert::AlertKind;
    for kind in [
        AlertKind::RecoveryStarted,
        AlertKind::RecoveryFactorHold,
        AlertKind::RecoveryCancelled,
    ] {
        let (headline, detail) = kind.notice();
        let text = format!("{headline} {detail}").to_lowercase();
        assert!(!text.contains("settings"), "{kind:?}: {text}");
    }
    for kind in [AlertKind::RecoveryStarted, AlertKind::RecoveryFactorHold] {
        let (_, detail) = kind.notice();
        assert!(
            detail.contains("Sign in with your passkey or authenticator app to stop it")
                && detail.contains("link in this email"),
            "{kind:?}: {detail}"
        );
    }
    let at = Utc::now();
    for stage in [
        recovery_hold::Stage::Started,
        recovery_hold::Stage::FirstRung,
        recovery_hold::Stage::HoldPlaced(at),
    ] {
        let (_, detail) = stage.text("https://id.example.test/recover/cancel?token=x");
        assert!(
            detail.contains("Sign in with your passkey or authenticator app to stop it")
                && detail.contains("https://id.example.test/recover/cancel?token=x"),
            "{detail}"
        );
        assert!(!detail.to_lowercase().contains("settings"), "{detail}");
    }
}

/// Minor 6: a cancel and the worker's execution race: exactly one wins. Either the removal ran
/// (and the cancel found no hold) or the hold was cancelled (and every factor is still there).
#[tokio::test(flavor = "multi_thread")]
async fn a_cancel_and_the_execution_race_and_exactly_one_wins() {
    let Some(h) = harness().await else { return };
    for _ in 0..4 {
        let (user, _, _) = account(&h).await;
        let token = reset_token(&h, &user, &[PHONE_CODE, EMAIL_CODE]).await;
        assert_eq!(complete(&h, &token).await.0, StatusCode::OK);
        let later = Utc::now() + Duration::hours(100);
        let (state_a, state_b) = (h.state.clone(), h.state.clone());
        let uid = user.id;
        let run =
            tokio::spawn(async move { recovery_hold::run_due(&state_a, later, Some(uid)).await });
        let cancel = tokio::spawn(async move {
            state_b
                .storage
                .recovery()
                .cancel_recovery(uid, "race")
                .await
                .unwrap()
        });
        let (executed, cancelled) = (run.await.unwrap(), cancel.await.unwrap());
        let after = stored(&h, &user).await;
        if executed == 1 {
            assert_eq!(
                cancelled.holds, 0,
                "the removal won, so there was nothing to cancel"
            );
            assert!(no_factors(&after));
        } else {
            assert_eq!(executed, 0);
            assert_eq!(cancelled.holds, 1, "the cancel won");
            assert!(has_factors(&after), "a cancelled hold removes nothing");
        }
        assert!(!active_hold(&h, &user).await);
        let _ = h.state.storage.users().delete(user.id).await;
    }
}
