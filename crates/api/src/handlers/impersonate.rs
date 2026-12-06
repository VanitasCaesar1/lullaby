//! Admin impersonation — Section 16 of RBAC_AND_LOGIN_PLAN.md
//!
//! Simplified Token Exchange (inspired by WorkOS + RFC 8693 `act` claim).
//! All impersonation actions are audit-logged with both admin and target user IDs.
//! Impersonated tokens include `act` claim (RFC 8693 §4.1) for traceability.
//!
//! Endpoints:
//!   POST   /admin/impersonate/:user_id                  — Start impersonation
//!   DELETE /admin/impersonate/sessions/:session_id       — End impersonation
//!   GET    /admin/impersonate/active                     — List active sessions
//!   POST   /admin/impersonate/sessions/:session_id/revoke — Emergency revoke
//!   GET    /admin/impersonation-logs            — Audit history

use axum::{
    extract::{Path, State},
    http::HeaderMap,
    Extension, Json,
};
use chrono::Utc;
use lullaby_common::audit::AuditTarget;
use lullaby_common::{AuditAction, ImpersonationLog};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use super::login::{extract_ip, extract_ua};
use crate::error::{ApiError, ErrorCode};
use crate::AppState;

// ── Request / Response types ────────────────────────────────────

#[derive(Debug, Deserialize)]
pub struct ImpersonateRequest {
    /// Reason for impersonation (required, min 10 chars for HIPAA audit)
    pub reason: Option<String>,
    /// Duration in minutes (1-60, default 30)
    pub duration_minutes: Option<u64>,
}

#[derive(Debug, Serialize)]
pub struct ImpersonateResponse {
    pub session_id: String,
    pub access_token: String,
    pub token_type: String,
    pub expires_in: u64,
    pub expires_at: String,
    pub target_user: TargetUserInfo,
    pub is_impersonation: bool,
}

#[derive(Debug, Serialize)]
pub struct TargetUserInfo {
    pub id: String,
    pub name: Option<String>,
    pub phone: Option<String>,
    pub email: String,
}

#[derive(Debug, Serialize)]
pub struct EndImpersonationResponse {
    pub message: String,
    pub session_id: String,
    pub duration_seconds: i64,
}

#[derive(Debug, Serialize)]
pub struct ActiveSession {
    pub id: String,
    pub impersonator: ActorInfo,
    pub target_user: TargetUserInfo,
    pub reason: String,
    pub created_at: String,
    pub expires_at: String,
    pub ip_address: String,
}

#[derive(Debug, Serialize)]
pub struct ActorInfo {
    pub id: String,
    pub name: Option<String>,
    pub email: String,
}

#[derive(Debug, Serialize)]
pub struct ActiveSessionsResponse {
    pub sessions: Vec<ActiveSession>,
    pub total: usize,
}

#[derive(Debug, Deserialize)]
pub struct RevokeRequest {
    pub reason: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct RevokeResponse {
    pub message: String,
    pub session_id: String,
    pub revoked_by: String,
}

// ── Guards ──────────────────────────────────────────────────────

/// Global roles that make a user admin-class (never impersonated).
const ADMIN_ROLES: [&str; 2] = ["admin", "super_admin"];

fn role_lookup_unavailable() -> ApiError {
    ApiError::from_code(ErrorCode::TemporarilyUnavailable, "Service unavailable")
}

/// Refuse to impersonate an admin-class user: `users.role` admin or super_admin, or any global
/// admin role. `roles` is the target's global-role lookup; a failed lookup refuses with 503
/// (fail closed: an unreadable role store must not read as "no roles"). On success returns the
/// target's global roles, for the token's claims.
pub(crate) fn refuse_admin_class_target(
    target: &lullaby_common::User,
    roles: lullaby_common::Result<Vec<String>>,
) -> Result<Vec<String>, ApiError> {
    if target.console_role().is_some() {
        return Err(ApiError::from_code(
            ErrorCode::ImpersonationTargetIsAdmin,
            "Cannot impersonate admin users",
        ));
    }
    let roles = roles.map_err(|e| {
        tracing::error!(target_user_id = %target.id, error = %e, "Impersonation target role lookup failed");
        role_lookup_unavailable()
    })?;
    if roles.iter().any(|r| ADMIN_ROLES.contains(&r.as_str())) {
        return Err(ApiError::from_code(
            ErrorCode::ImpersonationTargetIsAdmin,
            "Cannot impersonate users with admin roles",
        ));
    }
    Ok(roles)
}

/// Whether the token carries impersonation claims (`act` or the legacy `impersonator_id`).
pub(crate) fn is_impersonation(claims: &lullaby_core::Claims) -> bool {
    claims.act.is_some() || claims.impersonator_id.is_some()
}

/// Whether an impersonation token's session is still open: its `impersonation_sessions` row
/// exists, names the same administrator, target and token id (`jti`), has not been ended or
/// revoked (`ended_at`) and has not expired. Ending or revoking a session sets `ended_at`, so
/// this is what makes `DELETE /admin/impersonate/sessions/:id` and the emergency revoke take
/// effect at once in lullaby; the cache blocklist key is kept for other consumers.
///
/// A token without `act`, or whose `act.session_id` or `jti` does not parse, is not live. The
/// lookup error is returned so callers fail closed.
pub(crate) async fn impersonation_is_live(
    state: &AppState,
    claims: &lullaby_core::Claims,
) -> lullaby_common::Result<bool> {
    let Some(act) = claims.act.as_ref() else {
        return Ok(false);
    };
    let parsed = (
        act.session_id.as_deref().map(Uuid::parse_str),
        claims.jti.as_deref().map(Uuid::parse_str),
    );
    let (Some(Ok(session_id)), Some(Ok(jti))) = parsed else {
        return Ok(false);
    };
    let Some(session) = state
        .storage
        .lockout()
        .get_impersonation_session(session_id)
        .await?
    else {
        return Ok(false);
    };
    Ok(session.ended_at.is_none()
        && session.expires_at > Utc::now()
        && session.access_token_jti == Some(jti)
        && session.admin_id.to_string() == act.sub
        && session.target_user_id.to_string() == claims.sub)
}

// ── POST /admin/impersonate/:user_id ────────────────────────────

/// Start an impersonation session. Issues a scoped JWT with `act` claim.
///
/// Requires `admin:impersonate` permission. Target must not be an admin.
/// Max 60 minutes, no refresh token, mandatory reason (≥10 chars).
pub async fn impersonate_user(
    State(state): State<AppState>,
    Extension(admin_id): Extension<Uuid>,
    headers: HeaderMap,
    Path(user_id): Path<String>,
    Json(req): Json<ImpersonateRequest>,
) -> Result<Json<ImpersonateResponse>, ApiError> {
    // Check if impersonation is enabled
    if !state.config.security.allow_admin_impersonation {
        return Err(ApiError::from_code(
            ErrorCode::ImpersonationDisabled,
            "Admin impersonation is disabled",
        ));
    }

    let target_id = Uuid::parse_str(&user_id)
        .map_err(|_| ApiError::from_code(ErrorCode::InvalidId, "Invalid user ID"))?;

    // Validate reason (HIPAA requirement: ≥10 chars)
    let reason = req.reason.as_deref().unwrap_or("");
    if reason.len() < 10 {
        return Err(ApiError::from_code(
            ErrorCode::InvalidReason,
            "Reason must be at least 10 characters (HIPAA requirement)",
        ));
    }

    // Validate duration (1-60 minutes, default 30)
    let duration_minutes = req.duration_minutes.unwrap_or(30).clamp(1, 60);
    let ttl_secs = duration_minutes * 60;

    // Can't impersonate yourself
    if target_id == admin_id {
        return Err(ApiError::from_code(
            ErrorCode::CannotImpersonateSelf,
            "Cannot impersonate yourself",
        ));
    }

    // Only an Owner (`users.role = super_admin`) may impersonate. The console role is the only
    // source: a `user_global_roles` row of `admin` or `super_admin` is platform (global) power
    // and never grants a console right (product decision).
    let admin_user = state
        .storage
        .users()
        .get(admin_id)
        .await
        .map_err(|_| ApiError::internal())?
        .ok_or_else(|| ApiError::from_code(ErrorCode::SessionUserNotFound, "Admin not found"))?;
    if admin_user.console_role() < Some(lullaby_common::ConsoleRole::Owner) {
        return Err(ApiError::from_code(
            ErrorCode::ConsoleRoleRequired,
            "Requires admin role for impersonation",
        ));
    }

    // Rate limit: max 10 impersonation sessions per admin per hour
    let recent_count = state
        .storage
        .lockout()
        .count_recent_impersonations(admin_id, 1)
        .await
        .unwrap_or(0);
    if recent_count >= 10 {
        return Err(ApiError::from_code(
            ErrorCode::RateLimited,
            "Rate limit exceeded: max 10 impersonation sessions per hour",
        )
        .with_retry_after(3600));
    }

    // Get target user
    let target = state
        .storage
        .users()
        .get(target_id)
        .await
        .map_err(|_| ApiError::internal())?
        .ok_or_else(|| ApiError::from_code(ErrorCode::UserNotFound, "User not found"))?;
    // A suspended, deleted or merged account gets no token, not even a read-only one.
    let target = super::ensure_user_active(target)?;

    // Can't impersonate admins (privilege escalation prevention).
    //
    // SECURITY: this is a privilege-escalation GUARD, not a UI hint, so it
    // intentionally reads the authoritative SQL role store and FAILS CLOSED —
    // do NOT switch this to AppState::resolve_global_roles (the token-claim
    // reader fails OPEN to an empty list, which would weaken this guard).
    let target_roles = state.storage.rbac().get_global_roles(target_id).await;
    let target_global_roles = refuse_admin_class_target(&target, target_roles)?;

    let ip = extract_ip(&headers);
    let ua = extract_ua(&headers);
    let session_id = Uuid::new_v4();
    let expires_at = Utc::now() + chrono::Duration::seconds(ttl_secs as i64);

    // Build target user's RBAC claims from the guard's lookup (privilege ceiling: the guard
    // already refused any admin role, so none can be in here).

    let lullaby_claims = Some(lullaby_core::LullabyClaims {
        mfa_enabled: false,
        global_roles: target_global_roles,
        active_org: None, // No org context during impersonation
        ..Default::default()
    });

    // Create impersonation token with act claim
    let (access_token, jti) = state
        .jwt_service
        .create_impersonation_token(
            target.id,
            target.token_email(),
            target.name.as_deref(),
            target.phone.as_deref(),
            admin_id,
            admin_user.token_email(),
            admin_user.name.as_deref(),
            session_id,
            ttl_secs,
            lullaby_claims,
        )
        .map_err(|e| {
            tracing::error!("Failed to create impersonation token: {}", e);
            ApiError::internal()
        })?;

    // Log impersonation session (with JTI for blocklist)
    let log = ImpersonationLog {
        id: session_id,
        admin_id,
        target_user_id: target.id,
        reason: Some(reason.to_string()),
        started_at: Utc::now(),
        expires_at,
        ip_address: Some(ip.clone()),
        user_agent: Some(ua.clone()),
        ended_at: None,
        end_reason: None,
        access_token_jti: Some(jti),
    };
    // The row is what makes the token valid (`impersonation_is_live`): without it the token
    // would be refused everywhere, so a failed write refuses the start instead.
    if let Err(e) = state
        .storage
        .lockout()
        .create_impersonation_session(&log)
        .await
    {
        tracing::error!(admin_id = %admin_id, error = %e, "Failed to store impersonation session");
        return Err(ApiError::from_code(
            ErrorCode::TemporarilyUnavailable,
            "Service unavailable",
        ));
    }

    // Audit log
    super::console_audit::record(
        &state,
        super::console_audit::admin_event(admin_id, &headers, AuditAction::AdminImpersonation)
            .target(AuditTarget::new("user", target.id))
            .target(AuditTarget::new("impersonation_session", session_id))
            .details(&format!(
                "Impersonated user {}. Reason: {}. Session: {}. Duration: {}min. JTI: {}",
                target.id, reason, session_id, duration_minutes, jti
            )),
    )
    .await;

    tracing::warn!(
        admin_id = %admin_id,
        target_user_id = %target.id,
        session_id = %session_id,
        ttl_secs = ttl_secs,
        jti = %jti,
        "Admin impersonation started"
    );

    Ok(Json(ImpersonateResponse {
        session_id: session_id.to_string(),
        access_token,
        token_type: "Bearer".to_string(),
        expires_in: ttl_secs,
        expires_at: expires_at.to_rfc3339(),
        target_user: TargetUserInfo {
            id: target.id.to_string(),
            name: target.name.clone(),
            phone: target.phone.clone(),
            email: target.email,
        },
        is_impersonation: true,
    }))
}

// ── GET /admin/impersonation-logs ───────────────────────────────

/// One impersonation session as the console shows it: both parties' ids and current emails
/// (`null` once an account is gone). The token's `jti` stays server-side.
#[derive(Debug, Serialize)]
pub struct ImpersonationLogView {
    pub id: Uuid,
    pub admin_id: Uuid,
    pub admin_email: Option<String>,
    pub target_user_id: Uuid,
    pub target_user_email: Option<String>,
    pub reason: Option<String>,
    pub started_at: chrono::DateTime<chrono::Utc>,
    pub expires_at: chrono::DateTime<chrono::Utc>,
    pub ended_at: Option<chrono::DateTime<chrono::Utc>>,
    pub end_reason: Option<String>,
    pub ip_address: Option<String>,
}

/// View impersonation audit history (the latest 100 sessions, newest first).
pub async fn get_impersonation_logs(
    State(state): State<AppState>,
    Extension(_admin_id): Extension<Uuid>,
) -> Result<Json<Vec<ImpersonationLogView>>, ApiError> {
    let logs = state
        .storage
        .lockout()
        .get_impersonation_logs_with_emails(100)
        .await
        .map_err(|_| ApiError::internal())?;
    Ok(Json(
        logs.into_iter()
            .map(|l| ImpersonationLogView {
                id: l.log.id,
                admin_id: l.log.admin_id,
                admin_email: l.admin_email,
                target_user_id: l.log.target_user_id,
                target_user_email: l.target_email,
                reason: l.log.reason,
                started_at: l.log.started_at,
                expires_at: l.log.expires_at,
                ended_at: l.log.ended_at,
                end_reason: l.log.end_reason,
                ip_address: l.log.ip_address,
            })
            .collect(),
    ))
}

// ── DELETE /admin/impersonate/:session_id ───────────────────────

/// End an impersonation session. Adds the token JTI to Redis blocklist.
pub async fn end_impersonation(
    State(state): State<AppState>,
    Extension(admin_id): Extension<Uuid>,
    headers: HeaderMap,
    Path(session_id): Path<String>,
) -> Result<Json<EndImpersonationResponse>, ApiError> {
    let session_uuid = Uuid::parse_str(&session_id)
        .map_err(|_| ApiError::from_code(ErrorCode::InvalidSessionId, "Invalid session ID"))?;

    // End the session in DB
    let session = state
        .storage
        .lockout()
        .end_impersonation_session(session_uuid, "manual")
        .await
        .map_err(|e| {
            tracing::error!("Failed to end impersonation session: {}", e);
            ApiError::internal()
        })?
        .ok_or_else(|| {
            ApiError::from_code(
                ErrorCode::ImpersonationSessionNotFound,
                "Session not found or already ended",
            )
        })?;

    // Add JTI to Redis blocklist so the token is immediately rejected
    if let Some(jti) = session.access_token_jti {
        let remaining_secs = (session.expires_at - Utc::now()).num_seconds().max(0) as u64;
        if remaining_secs > 0 {
            let blocklist_key = format!("impersonation:blocked:{}", jti);
            let _ = state.cache.set(&blocklist_key, "1", remaining_secs).await;
        }
    }

    let duration_seconds = (Utc::now() - session.started_at).num_seconds();

    // Audit log
    super::console_audit::record(
        &state,
        super::console_audit::admin_event(
            admin_id,
            &headers,
            lullaby_common::AuditAction::AdminImpersonation,
        )
        .target(AuditTarget::new("impersonation_session", session_uuid))
        .target(AuditTarget::new("user", session.target_user_id))
        .details(&format!(
            "Ended impersonation session {}. Duration: {}s",
            session_uuid, duration_seconds
        )),
    )
    .await;

    tracing::info!(
        admin_id = %admin_id,
        session_id = %session_uuid,
        duration_seconds = duration_seconds,
        "Impersonation session ended"
    );

    Ok(Json(EndImpersonationResponse {
        message: "Impersonation session ended".to_string(),
        session_id: session_uuid.to_string(),
        duration_seconds,
    }))
}

// ── GET /admin/impersonate/active ───────────────────────────────

/// List all currently active impersonation sessions.
pub async fn list_active_sessions(
    State(state): State<AppState>,
    Extension(_admin_id): Extension<Uuid>,
) -> Result<Json<ActiveSessionsResponse>, ApiError> {
    let sessions = state
        .storage
        .lockout()
        .get_active_impersonation_sessions()
        .await
        .map_err(|e| {
            tracing::error!("Failed to list active sessions: {}", e);
            ApiError::internal()
        })?;

    // Enrich with user info
    let mut active: Vec<ActiveSession> = Vec::with_capacity(sessions.len());
    for s in &sessions {
        let admin_user = state.storage.users().get(s.admin_id).await.ok().flatten();
        let target_user = state
            .storage
            .users()
            .get(s.target_user_id)
            .await
            .ok()
            .flatten();

        active.push(ActiveSession {
            id: s.id.to_string(),
            impersonator: ActorInfo {
                id: s.admin_id.to_string(),
                name: admin_user.as_ref().and_then(|u| u.name.clone()),
                email: admin_user.map(|u| u.email.clone()).unwrap_or_default(),
            },
            target_user: TargetUserInfo {
                id: s.target_user_id.to_string(),
                name: target_user.as_ref().and_then(|u| u.name.clone()),
                phone: target_user.as_ref().and_then(|u| u.phone.clone()),
                email: target_user.map(|u| u.email.clone()).unwrap_or_default(),
            },
            reason: s.reason.clone().unwrap_or_default(),
            created_at: s.started_at.to_rfc3339(),
            expires_at: s.expires_at.to_rfc3339(),
            ip_address: s.ip_address.clone().unwrap_or_default(),
        });
    }

    let total = active.len();
    Ok(Json(ActiveSessionsResponse {
        sessions: active,
        total,
    }))
}

// ── POST /admin/impersonate/:session_id/revoke ──────────────────

/// Emergency revoke an impersonation session (any admin with permission).
pub async fn revoke_impersonation(
    State(state): State<AppState>,
    Extension(admin_id): Extension<Uuid>,
    headers: HeaderMap,
    Path(session_id): Path<String>,
    Json(req): Json<RevokeRequest>,
) -> Result<Json<RevokeResponse>, ApiError> {
    let session_uuid = Uuid::parse_str(&session_id)
        .map_err(|_| ApiError::from_code(ErrorCode::InvalidSessionId, "Invalid session ID"))?;

    // End the session with revoke reason
    let session = state
        .storage
        .lockout()
        .end_impersonation_session(session_uuid, "revoked_by_admin")
        .await
        .map_err(|e| {
            tracing::error!("Failed to revoke impersonation session: {}", e);
            ApiError::internal()
        })?
        .ok_or_else(|| {
            ApiError::from_code(
                ErrorCode::ImpersonationSessionNotFound,
                "Session not found or already ended",
            )
        })?;

    // Add JTI to Redis blocklist
    if let Some(jti) = session.access_token_jti {
        let remaining_secs = (session.expires_at - Utc::now()).num_seconds().max(0) as u64;
        if remaining_secs > 0 {
            let blocklist_key = format!("impersonation:blocked:{}", jti);
            let _ = state.cache.set(&blocklist_key, "1", remaining_secs).await;
        }
    }

    // Audit log
    super::console_audit::record(
        &state,
        super::console_audit::admin_event(
            admin_id,
            &headers,
            lullaby_common::AuditAction::AdminImpersonation,
        )
        .target(AuditTarget::new("impersonation_session", session_uuid))
        .target(AuditTarget::new("user", session.target_user_id))
        .details(&format!(
            "Emergency revoked impersonation session {}. Reason: {}",
            session_uuid,
            req.reason.as_deref().unwrap_or("none")
        )),
    )
    .await;

    tracing::warn!(
        revoking_admin_id = %admin_id,
        session_id = %session_uuid,
        original_admin_id = %session.admin_id,
        target_user_id = %session.target_user_id,
        "Impersonation session emergency revoked"
    );

    Ok(Json(RevokeResponse {
        message: "Impersonation session revoked".to_string(),
        session_id: session_uuid.to_string(),
        revoked_by: admin_id.to_string(),
    }))
}

#[cfg(test)]
pub(crate) mod tests {
    //! The impersonation guards: who may be impersonated, fail-closed role lookups, and that an
    //! ended or revoked session's token stops working at once. Tests marked DB-backed return at
    //! once when `LULLABY_TEST_DATABASE_URL` is unset; the others run everywhere.

    use axum::http::{Method, StatusCode};
    use axum::Router;
    use lullaby_common::{User, UserRole, UserStatus};
    use serde_json::json;
    use uuid::Uuid;

    use super::*;
    use crate::middleware::suspension_tests::{call, make_user, session_token};
    use crate::test_support::{app_for, test_database_url, test_state};

    fn user_with_role(role: UserRole) -> User {
        let mut user = User::new("guard@example.invalid".to_string(), String::new());
        user.role = role;
        user
    }

    /// Start an impersonation of `target` by `admin` through the route; returns the token and
    /// the session id.
    pub(crate) async fn start_impersonation(
        state: &AppState,
        app: &Router,
        admin: &User,
        target: &User,
    ) -> (String, String) {
        let (admin_token, _) = session_token(state, admin).await;
        let res = call(
            app,
            Method::POST,
            &format!("/admin/impersonate/{}", target.id),
            &admin_token,
            Some(json!({ "reason": "support ticket 12345", "duration_minutes": 5 })),
        )
        .await;
        assert_eq!(res.status, StatusCode::OK, "{}", res.text());
        let body = res.json();
        (
            body["access_token"].as_str().unwrap().to_string(),
            body["session_id"].as_str().unwrap().to_string(),
        )
    }

    async fn try_impersonate(app: &Router, admin_token: &str, target: Uuid) -> StatusCode {
        call(
            app,
            Method::POST,
            &format!("/admin/impersonate/{target}"),
            admin_token,
            Some(json!({ "reason": "support ticket 12345" })),
        )
        .await
        .status
    }

    #[test]
    fn admin_class_targets_are_refused_and_a_failed_lookup_fails_closed() {
        for role in [UserRole::Admin, UserRole::SuperAdmin] {
            let err = refuse_admin_class_target(&user_with_role(role), Ok(Vec::new())).unwrap_err();
            assert_eq!(err.status(), StatusCode::FORBIDDEN, "{role:?}");
        }
        for role in ADMIN_ROLES {
            let err = refuse_admin_class_target(
                &user_with_role(UserRole::User),
                Ok(vec!["editor".to_string(), role.to_string()]),
            )
            .unwrap_err();
            assert_eq!(err.status(), StatusCode::FORBIDDEN, "{role}");
        }
        // The lookup failing is not "no roles".
        let err = refuse_admin_class_target(
            &user_with_role(UserRole::User),
            Err(lullaby_common::Error::Storage("down".to_string())),
        )
        .unwrap_err();
        assert_eq!(err.status(), StatusCode::SERVICE_UNAVAILABLE);

        let roles = refuse_admin_class_target(
            &user_with_role(UserRole::User),
            Ok(vec!["editor".to_string()]),
        )
        .unwrap();
        assert_eq!(roles, vec!["editor".to_string()]);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn impersonation_claims_are_recognised() {
        let state = test_state().await;
        let claims = |act: bool, legacy: bool| {
            let token = state
                .jwt_service
                .create_access_token(Uuid::new_v4(), "c@example.invalid", None)
                .unwrap();
            let mut claims = state.jwt_service.verify_access_token(&token).unwrap();
            if act {
                claims.act = Some(lullaby_core::jwt::ActorClaim {
                    sub: Uuid::new_v4().to_string(),
                    email: None,
                    name: None,
                    session_id: None,
                });
            }
            if legacy {
                claims.impersonator_id = Some(Uuid::new_v4().to_string());
            }
            claims
        };
        assert!(!is_impersonation(&claims(false, false)));
        assert!(is_impersonation(&claims(true, false)));
        assert!(is_impersonation(&claims(false, true)));
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn an_impersonation_token_cannot_mint_codes_or_approvals() {
        // Runs everywhere: the refusal comes before any lookup.
        let state = test_state().await;
        let (token, _) = state
            .jwt_service
            .create_impersonation_token(
                Uuid::new_v4(),
                "t@example.invalid",
                None,
                None,
                Uuid::new_v4(),
                "a@example.invalid",
                None,
                Uuid::new_v4(),
                300,
                None,
            )
            .unwrap();
        let claims = state.jwt_service.verify_access_token(&token).unwrap();
        let err = crate::handlers::require_user_subject_without_session(&state, &claims)
            .await
            .unwrap_err();
        assert_eq!(err.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn admin_class_users_cannot_be_impersonated() {
        // DB-backed.
        if test_database_url().is_none() {
            return;
        }
        let state = test_state().await;
        let app = app_for(state.clone()).await;
        let admin = make_user(&state, UserStatus::Active, UserRole::SuperAdmin).await;
        let (admin_token, _) = session_token(&state, &admin).await;

        // users.role = admin with no global role row: refused (it was allowed before).
        let role_admin = make_user(&state, UserStatus::Active, UserRole::Admin).await;
        assert_eq!(
            try_impersonate(&app, &admin_token, role_admin.id).await,
            StatusCode::FORBIDDEN
        );
        let super_admin = make_user(&state, UserStatus::Active, UserRole::SuperAdmin).await;
        assert_eq!(
            try_impersonate(&app, &admin_token, super_admin.id).await,
            StatusCode::FORBIDDEN
        );
        // users.role = user holding the global admin role: refused.
        let rbac_admin = make_user(&state, UserStatus::Active, UserRole::User).await;
        state
            .storage
            .rbac()
            .assign_global_role(rbac_admin.id, "admin", Some(admin.id))
            .await
            .unwrap();
        assert_eq!(
            state
                .storage
                .rbac()
                .get_global_roles(rbac_admin.id)
                .await
                .unwrap(),
            vec!["admin".to_string()],
            "the roles table must hold the admin role for this test"
        );
        assert_eq!(
            try_impersonate(&app, &admin_token, rbac_admin.id).await,
            StatusCode::FORBIDDEN
        );

        // Control: an ordinary user can be impersonated.
        let plain = make_user(&state, UserStatus::Active, UserRole::User).await;
        assert_eq!(
            try_impersonate(&app, &admin_token, plain.id).await,
            StatusCode::OK
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_suspended_or_retired_account_gets_no_impersonation_token() {
        // DB-backed.
        if test_database_url().is_none() {
            return;
        }
        let state = test_state().await;
        let app = app_for(state.clone()).await;
        let admin = make_user(&state, UserStatus::Active, UserRole::SuperAdmin).await;
        let (admin_token, _) = session_token(&state, &admin).await;
        for (status, want) in [
            (UserStatus::Suspended, StatusCode::FORBIDDEN),
            (UserStatus::Deleted, StatusCode::UNAUTHORIZED),
            (UserStatus::Merged, StatusCode::UNAUTHORIZED),
        ] {
            let target = make_user(&state, status, UserRole::User).await;
            assert_eq!(
                try_impersonate(&app, &admin_token, target.id).await,
                want,
                "{status:?}"
            );
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_global_admin_role_does_not_let_a_console_admin_impersonate() {
        // DB-backed. A platform (global) role in `user_global_roles` is not a console right:
        // only `users.role = super_admin` (Owner) impersonates (product decision).
        if test_database_url().is_none() {
            return;
        }
        let state = test_state().await;
        let app = app_for(state.clone()).await;
        let admin = make_user(&state, UserStatus::Active, UserRole::Admin).await;
        for role in ["admin", "super_admin"] {
            state
                .storage
                .rbac()
                .assign_global_role(admin.id, role, Some(admin.id))
                .await
                .unwrap();
        }
        let (admin_token, _) = session_token(&state, &admin).await;
        let target = make_user(&state, UserStatus::Active, UserRole::User).await;
        assert_eq!(
            try_impersonate(&app, &admin_token, target.id).await,
            StatusCode::FORBIDDEN
        );
        // Control: an Owner with no global role still can.
        let owner = make_user(&state, UserStatus::Active, UserRole::SuperAdmin).await;
        let (owner_token, _) = session_token(&state, &owner).await;
        assert_eq!(
            try_impersonate(&app, &owner_token, target.id).await,
            StatusCode::OK
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn ending_or_revoking_a_session_stops_its_token_at_once() {
        // DB-backed.
        if test_database_url().is_none() {
            return;
        }
        let state = test_state().await;
        let app = app_for(state.clone()).await;
        let admin = make_user(&state, UserStatus::Active, UserRole::SuperAdmin).await;
        let (admin_token, _) = session_token(&state, &admin).await;

        for end in ["end", "revoke"] {
            let target = make_user(&state, UserStatus::Active, UserRole::User).await;
            let (token, session_id) = start_impersonation(&state, &app, &admin, &target).await;
            for uri in ["/profile", "/userinfo"] {
                let res = call(&app, Method::GET, uri, &token, None).await;
                assert_eq!(res.status, StatusCode::OK, "{end} {uri}: {}", res.text());
            }
            // Read-only: a write is refused while the session is open.
            let res = call(&app, Method::PUT, "/profile", &token, Some(json!({}))).await;
            assert_eq!(res.status, StatusCode::FORBIDDEN, "{}", res.text());

            let res = if end == "end" {
                call(
                    &app,
                    Method::DELETE,
                    &format!("/admin/impersonate/sessions/{session_id}"),
                    &admin_token,
                    None,
                )
                .await
            } else {
                call(
                    &app,
                    Method::POST,
                    &format!("/admin/impersonate/sessions/{session_id}/revoke"),
                    &admin_token,
                    Some(json!({ "reason": "test" })),
                )
                .await
            };
            assert_eq!(res.status, StatusCode::OK, "{end}: {}", res.text());

            for uri in ["/profile", "/userinfo"] {
                let res = call(&app, Method::GET, uri, &token, None).await;
                assert_eq!(res.status, StatusCode::UNAUTHORIZED, "{end} {uri}");
            }
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn an_impersonation_token_without_a_session_row_is_refused() {
        // DB-backed.
        if test_database_url().is_none() {
            return;
        }
        let state = test_state().await;
        let app = app_for(state.clone()).await;
        let admin = make_user(&state, UserStatus::Active, UserRole::SuperAdmin).await;
        let target = make_user(&state, UserStatus::Active, UserRole::User).await;
        // Signed by the service, but never recorded (or recorded and since purged).
        let (token, _) = state
            .jwt_service
            .create_impersonation_token(
                target.id,
                &target.email,
                None,
                None,
                admin.id,
                &admin.email,
                None,
                Uuid::new_v4(),
                300,
                None,
            )
            .unwrap();
        for uri in ["/profile", "/userinfo"] {
            let res = call(&app, Method::GET, uri, &token, None).await;
            assert_eq!(res.status, StatusCode::UNAUTHORIZED, "{uri}");
        }
    }
}
