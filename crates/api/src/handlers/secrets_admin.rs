//! Secrets at rest administration (Phase 4 item 8). Both routes are under
//! `/admin` and need an admin bearer.
//!
//! - `GET  /admin/secrets/status`: whether encryption is on, the active key id, the listed key
//!   ids, and per column (`users.totp_secret`, `users.backup_codes`, `webhooks.secret`,
//!   `organizations.sso_config`, `sso_config_drafts.config`, `signing_keys.private_sealed`) how
//!   many rows hold a secret and how many are still plaintext or on a key id other than the
//!   active one; a signing-key value that is not a sealed blob is `untrusted`, never sealed by a
//!   rotation, and keeps `safe_to_drop_old_keys` false. Counts only; never a value.
//! - `POST /admin/secrets/rotate`: re-encrypts every such row under the active key, 500 rows at a
//!   time, and answers with what it did plus the status afterwards. When `stragglers` is zero
//!   and `safe_to_drop_old_keys` is true, the old key ids can be removed from
//!   `SECRETS_MASTER_KEYS`. Answers 409 when no keys are configured. Safe to repeat.
//!
//! Rotation is audited as `Admin.Secrets.Rotated` with the counts (no values).

use axum::{extract::State, http::HeaderMap, Extension, Json};
use lullaby_common::audit::{AuditActor, AuditEvent, AuditTarget};
use lullaby_storage::secrets::{RotationReport, SecretsStatus};
use serde::Serialize;
use uuid::Uuid;

use crate::error::{ApiError, ErrorCode};
use crate::AppState;

/// Audit key of a rotation run (a settings write: `key::CONFIGURATION`).
const AUDIT_ROTATED: &str = lullaby_common::audit::key::ADMIN_SECRETS_ROTATED;

#[derive(Debug, Serialize)]
pub struct RotateResponse {
    #[serde(flatten)]
    pub report: RotationReport,
    /// Rows rewritten, all columns.
    pub rotated: i64,
    /// Rows no listed key could open (left untouched).
    pub failed: i64,
    /// Status after the run.
    pub status: SecretsStatus,
}

/// GET /admin/secrets/status
pub async fn secrets_status(
    State(state): State<AppState>,
    Extension(_admin): Extension<Uuid>,
) -> Result<Json<SecretsStatus>, ApiError> {
    Ok(Json(state.storage.secrets().status().await?))
}

/// POST /admin/secrets/rotate
pub async fn rotate_secrets(
    State(state): State<AppState>,
    Extension(admin): Extension<Uuid>,
    headers: HeaderMap,
) -> Result<Json<RotateResponse>, ApiError> {
    if !state.storage.secret_box().is_enabled() {
        return Err(ApiError::from_code(
            ErrorCode::SecretsNotConfigured,
            "SECRETS_MASTER_KEYS is not set; there is no key to rotate to",
        ));
    }
    let store = state.storage.secrets();
    let report = store.rotate_all().await?;
    let status = store.status().await?;
    let (rotated, failed) = (report.rotated(), report.failed());

    let event = AuditEvent::new(AUDIT_ROTATED)
        .actor(AuditActor::admin(admin))
        .target(AuditTarget::new("secret_key", &report.active_kid))
        .metadata(serde_json::json!({
            "rotated": rotated,
            "failed": failed,
            "stragglers": status.stragglers,
            "stores": report.stores,
        }));
    let event = super::console_audit::with_request(event, &headers);
    if let Err(e) = state.storage.audit().record_event(&event).await {
        tracing::error!(error = %e, key = AUDIT_ROTATED, "Failed to audit secrets rotation");
    }
    Ok(Json(RotateResponse {
        report,
        rotated,
        failed,
        status,
    }))
}

#[cfg(test)]
mod tests {
    //! In-process tests. The 401 test runs without a database; the others return at once when
    //! `LULLABY_TEST_DATABASE_URL` is unset. Every test `Storage` holds the fixed test master key
    //! `t1` (`test_support::TEST_SECRET_KEYS`), so the stores encrypt as in production.

    use axum::http::{Method, StatusCode};
    use lullaby_common::{SecretBox, User, UserRole};
    use lullaby_core::TotpService;
    use lullaby_storage::audit::AuditEventFilter;
    use lullaby_storage::Storage;
    use serde_json::json;
    use uuid::Uuid;

    use crate::handlers::sign_in_experience::tests::{authed, user_with_token};
    use crate::test_support::{app_for, request, test_database_url, test_state};

    /// A rotation is table-wide: the tests that run one must not interleave, or one rotates
    /// the other's legacy row before it looked at it.
    static ROTATION: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

    #[tokio::test(flavor = "multi_thread")]
    async fn secrets_routes_need_an_admin_bearer() {
        let app = app_for(test_state().await).await;
        for (method, uri) in [
            (Method::GET, "/admin/secrets/status"),
            (Method::POST, "/admin/secrets/rotate"),
        ] {
            let res = request(&app, method.clone(), uri).await;
            assert_eq!(res.status, StatusCode::UNAUTHORIZED, "{method} {uri}");
            let res = authed(&app, method.clone(), uri, "not-a-jwt", None).await;
            assert_eq!(
                res.status,
                StatusCode::UNAUTHORIZED,
                "{method} {uri} bad token"
            );
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn plain_accounts_get_403_and_admins_get_counts_only() {
        // DB-backed.
        if test_database_url().is_none() {
            return;
        }
        let _rotation = ROTATION.lock().await;
        let state = test_state().await;
        let app = app_for(state.clone()).await;
        let (_plain, plain_token) = user_with_token(&state, UserRole::User).await;
        let (admin, token) = user_with_token(&state, UserRole::Admin).await;

        for (method, uri) in [
            (Method::GET, "/admin/secrets/status"),
            (Method::POST, "/admin/secrets/rotate"),
        ] {
            let res = authed(&app, method.clone(), uri, &plain_token, None).await;
            assert_eq!(res.status, StatusCode::FORBIDDEN, "{method} {uri}");
        }

        let res = authed(&app, Method::GET, "/admin/secrets/status", &token, None).await;
        assert_eq!(res.status, StatusCode::OK);
        let body = res.json();
        assert_eq!(body["enabled"], true);
        assert_eq!(body["active_kid"], "t1");
        assert_eq!(body["kids"], json!(["t1"]));
        let stores: Vec<&str> = body["stores"]
            .as_array()
            .unwrap()
            .iter()
            .map(|s| s["store"].as_str().unwrap())
            .collect();
        assert_eq!(
            stores,
            [
                "users.totp_secret",
                "users.backup_codes",
                "webhooks.secret",
                "organizations.sso_config",
                "sso_config_drafts.config",
                "signing_keys.private_sealed",
                "log_streams.secret",
                "saml_sp_keys.private_sealed",
                "messaging_providers.secrets",
            ]
        );
        // Counts, never values.
        let text = res.text();
        assert!(!text.contains("v1.t1."), "{text}");

        let res = authed(&app, Method::POST, "/admin/secrets/rotate", &token, None).await;
        assert_eq!(res.status, StatusCode::OK, "{}", res.text());
        let body = res.json();
        assert_eq!(body["active_kid"], "t1");
        assert_eq!(body["stores"].as_array().unwrap().len(), 9);
        // Whatever is left cannot be opened with the listed keys (rows from another run).
        assert_eq!(body["status"]["stragglers"], body["failed"]);

        let events = state
            .storage
            .audit()
            .list_events(&AuditEventFilter {
                key_prefix: Some("Admin.Secrets.".into()),
                actor_id: Some(admin.id.to_string()),
                ..Default::default()
            })
            .await
            .unwrap()
            .events;
        assert!(
            events.iter().any(|e| e.key == "Admin.Secrets.Rotated"),
            "rotation not audited"
        );
    }

    /// Enable TOTP through the handlers: the column holds a `v1.` blob, the code still
    /// verifies, a backup code still consumes, and the stored backup codes stay encrypted.
    #[tokio::test(flavor = "multi_thread")]
    async fn totp_enable_stores_encrypted_blobs_and_verify_still_works() {
        // DB-backed.
        if test_database_url().is_none() {
            return;
        }
        let state = test_state().await;
        let app = app_for(state.clone()).await;
        let (user, token) = user_with_token(&state, UserRole::User).await;
        let secrets = state.storage.secrets();

        let res = authed(&app, Method::POST, "/2fa/totp/setup", &token, None).await;
        assert_eq!(res.status, StatusCode::OK, "{}", res.text());
        let secret = res.json()["secret"].as_str().unwrap().to_string();
        let raw = secrets.raw_totp_secret(user.id).await.unwrap().unwrap();
        assert!(raw.starts_with("v1.t1."), "column holds {raw}");
        assert!(!raw.contains(&secret));

        let code = TotpService::generate_current(&secret, &user.email, "Lullaby").unwrap();
        let res = authed(
            &app,
            Method::POST,
            "/2fa/totp/enable",
            &token,
            Some(&json!({ "code": code })),
        )
        .await;
        assert_eq!(res.status, StatusCode::OK, "{}", res.text());
        let backup: Vec<String> = res.json()["backup_codes"]
            .as_array()
            .unwrap()
            .iter()
            .map(|c| c.as_str().unwrap().to_string())
            .collect();
        assert_eq!(backup.len(), 10);

        let raw_backup = secrets.raw_backup_codes(user.id).await.unwrap().unwrap();
        let blob = raw_backup
            .as_str()
            .expect("encrypted backup codes are a JSON string");
        assert!(blob.starts_with("v1.t1."), "{blob}");

        let code = TotpService::generate_current(&secret, &user.email, "Lullaby").unwrap();
        let res = authed(
            &app,
            Method::POST,
            "/2fa/totp/verify",
            &token,
            Some(&json!({ "code": code })),
        )
        .await;
        assert_eq!(res.status, StatusCode::OK, "{}", res.text());
        assert_eq!(res.json()["valid"], true);

        let res = authed(
            &app,
            Method::POST,
            "/2fa/backup/verify",
            &token,
            Some(&json!({ "code": backup[0] })),
        )
        .await;
        assert_eq!(res.status, StatusCode::OK, "{}", res.text());
        assert_eq!(res.json()["remaining"], 9);
        let raw_backup = secrets.raw_backup_codes(user.id).await.unwrap().unwrap();
        assert!(raw_backup.as_str().is_some_and(|b| b.starts_with("v1.t1.")));
        // The consumed code is gone: a second try fails.
        let res = authed(
            &app,
            Method::POST,
            "/2fa/backup/verify",
            &token,
            Some(&json!({ "code": backup[0] })),
        )
        .await;
        assert_eq!(res.status, StatusCode::BAD_REQUEST);
    }

    /// A row written before secrets at rest (plaintext) verifies, and the admin rotation then
    /// encrypts it without changing what verifies.
    #[tokio::test(flavor = "multi_thread")]
    async fn legacy_plaintext_row_verifies_and_rotation_encrypts_it() {
        // DB-backed.
        let Some(url) = test_database_url() else {
            return;
        };
        let _rotation = ROTATION.lock().await;
        let state = test_state().await;
        let app = app_for(state.clone()).await;
        let (_admin, admin_token) = user_with_token(&state, UserRole::Admin).await;

        // A storage handle without keys writes plaintext, as the old code did.
        let legacy = Storage::connect(&url, &lullaby_common::config::DatabaseConfig::default())
            .await
            .unwrap()
            .with_secret_box(std::sync::Arc::new(SecretBox::disabled()));
        let secret = TotpService::generate_secret().unwrap();
        let backup_code = "ABCD-1234";
        let mut user = User::new(
            format!("legacy-{}@example.invalid", Uuid::new_v4()),
            String::new(),
        );
        user.totp_secret = Some(secret.clone());
        user.totp_enabled = true;
        user.backup_codes = vec![lullaby_core::legacy_hash_backup_code(backup_code)];
        legacy.users().create(&user).await.unwrap();
        let token = state
            .jwt_service
            .create_access_token(user.id, &user.email, None)
            .unwrap();

        let secrets = state.storage.secrets();
        assert_eq!(
            secrets.raw_totp_secret(user.id).await.unwrap().unwrap(),
            secret
        );
        let verify = || async {
            let code = TotpService::generate_current(&secret, &user.email, "Lullaby").unwrap();
            authed(
                &app,
                Method::POST,
                "/2fa/totp/verify",
                &token,
                Some(&json!({ "code": code })),
            )
            .await
        };
        assert_eq!(verify().await.status, StatusCode::OK);

        let res = authed(
            &app,
            Method::POST,
            "/admin/secrets/rotate",
            &admin_token,
            None,
        )
        .await;
        assert_eq!(res.status, StatusCode::OK, "{}", res.text());

        let raw = secrets.raw_totp_secret(user.id).await.unwrap().unwrap();
        assert!(raw.starts_with("v1.t1."), "{raw}");
        let raw_backup = secrets.raw_backup_codes(user.id).await.unwrap().unwrap();
        assert!(raw_backup.as_str().is_some_and(|b| b.starts_with("v1.t1.")));

        // A code is accepted once per time step; let this one count again, so the check is only
        // that the re-encrypted secret still verifies.
        state
            .storage
            .users()
            .reset_totp_step(user.id)
            .await
            .unwrap();
        assert_eq!(verify().await.status, StatusCode::OK);
        let res = authed(
            &app,
            Method::POST,
            "/2fa/backup/verify",
            &token,
            Some(&json!({ "code": backup_code })),
        )
        .await;
        assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    }
}
