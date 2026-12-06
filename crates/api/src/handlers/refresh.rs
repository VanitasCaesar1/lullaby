use axum::{extract::State, Json};
use lullaby_common::{TokenInfo, TokenType};
use lullaby_core::JwtService;
use lullaby_storage::{RefreshRotation, RefreshRotationOutcome};
use serde::{Deserialize, Serialize};

use crate::AppState;

use crate::error::{ApiError, ErrorCode};

#[derive(Debug, Deserialize, utoipa::ToSchema)]
pub struct RefreshRequest {
    pub refresh_token: String,
}

#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct RefreshResponse {
    pub access_token: String,
    pub refresh_token: String,
    pub token_type: String,
    pub expires_in: u64,
    pub session_id: String,
}

/// POST /refresh — Rotate refresh token and issue new access token.
///
/// The refresh token is claimed first, atomically, by
/// `SessionStore::rotate_refresh` (one transaction, row lock, spent-token
/// record):
/// - A session rotates unless its OAuth client's `rotate_refresh_tokens` is off;
///   each rotating refresh token can only be used once
/// - Reuse of a spent token revokes the whole token family
///   (all sessions sharing the `family_id`)
/// - This detects token theft: if attacker and user both try to refresh,
///   the second attempt triggers family revocation
///
/// A refresh token issued to a confidential client is refused here with `invalid_client`
/// (before the claim, so the token is not spent): such a token is redeemed only at `/token`,
/// with that client's authentication. Public clients, and sessions with no client (the hosted
/// sign-in), refresh here as before.
///
/// Because the claim happens before the user lookup and access-token mint, a
/// failure after the claim (DB error, signing error) leaves the old token
/// spent; the client must re-authenticate. Sessions of non-rotating clients are
/// unaffected: their token is unchanged.
#[utoipa::path(
    post,
    path = "/refresh",
    tag = "Tokens",
    operation_id = "refresh",
    request_body = RefreshRequest,
    responses(
        (status = 200, description = "Success", body = RefreshResponse),
        (status = 400, description = "Bad request", body = crate::openapi::ErrorBody),
        (status = 403, description = "Forbidden", body = crate::openapi::ErrorBody),
        (status = 500, description = "Server error", body = crate::openapi::ErrorBody),
        (status = 429, description = "Too many requests", body = crate::openapi::ErrorBody),
        (status = 401, description = "Unauthorized", body = crate::openapi::ErrorBody)
    )
)]
pub async fn refresh(
    State(state): State<AppState>,
    Json(req): Json<RefreshRequest>,
) -> Result<Json<RefreshResponse>, ApiError> {
    let refresh_token_hash = JwtService::hash_refresh_token(&req.refresh_token);

    // A confidential client proves who it is at `/token`; this endpoint takes no client
    // authentication, so a token issued to one cannot be redeemed here. Checked before the claim
    // so the refusal does not spend the token. A spent or unknown token has no session to
    // inspect and falls through to the claim (reuse detection). An unknown client fails closed.
    let live = state
        .storage
        .sessions()
        .get_by_refresh_hash(&refresh_token_hash)
        .await
        .map_err(|e| {
            tracing::error!("Failed to look up refresh token: {}", e);
            ApiError::internal()
        })?;
    if let Some(client_id) = live.as_ref().and_then(|s| s.client_id.as_deref()) {
        let client = state.storage.clients().get(client_id).await.map_err(|e| {
            tracing::error!("Failed to load client: {}", e);
            ApiError::internal()
        })?;
        if client.is_none_or(|c| c.secret_hash.is_some()) {
            return Err(ApiError::from_code(
                ErrorCode::InvalidClient,
                "This refresh token belongs to a confidential client; refresh it at /token with client authentication",
            ));
        }
    }
    // The grant recorded for the token (client and scopes), carried to the rotated token so a
    // later refresh at `/token` still knows what it covers.
    let grant = match live.as_ref().and_then(|s| s.client_id.as_ref()) {
        Some(_) => state
            .storage
            .tokens()
            .get(&refresh_token_hash)
            .await
            .map_err(|e| {
                tracing::error!("Failed to load refresh grant: {}", e);
                ApiError::internal()
            })?,
        None => None,
    };

    let new_refresh_token = state.jwt_service.create_refresh_token();
    let rotation = RefreshRotation {
        new_refresh_hash: JwtService::hash_refresh_token(&new_refresh_token),
    };

    let outcome = state
        .storage
        .sessions()
        .rotate_refresh(&refresh_token_hash, rotation)
        .await
        .map_err(|e| {
            tracing::error!("Failed to rotate refresh token: {}", e);
            ApiError::internal()
        })?;

    let (session, rotated) = match outcome {
        RefreshRotationOutcome::Rotated(session) => (session, true),
        RefreshRotationOutcome::Extended(session) => (session, false),
        RefreshRotationOutcome::Invalid => {
            return Err(ApiError::from_code(
                ErrorCode::InvalidRefreshToken,
                "Invalid refresh token",
            ))
        }
        RefreshRotationOutcome::ReuseDetected {
            session_id,
            family_id,
        } => {
            // A spent token was replayed — the whole family has been revoked.
            tracing::warn!(
                session_id = %session_id,
                family_id = ?family_id,
                "Spent refresh token replayed — token family revoked"
            );
            return Err(ApiError::from_code(
                ErrorCode::InvalidRefreshToken,
                "Invalid refresh token",
            ));
        }
        RefreshRotationOutcome::Revoked { session_id } => {
            tracing::warn!(
                session_id = %session_id,
                "Revoked session used for refresh — possible token replay"
            );
            return Err(ApiError::from_code(
                ErrorCode::SessionRevoked,
                "Session has been revoked",
            ));
        }
        RefreshRotationOutcome::Expired => {
            return Err(ApiError::from_code(
                ErrorCode::RefreshSessionExpired,
                "Session expired",
            ))
        }
    };

    if let (true, Some(grant)) = (rotated, grant) {
        let carried = TokenInfo {
            token_hash: JwtService::hash_refresh_token(&new_refresh_token),
            token_type: TokenType::Refresh,
            created_at: chrono::Utc::now(),
            expires_at: session.expires_at,
            revoked: false,
            ..grant
        };
        state.storage.tokens().create(&carried).await.map_err(|e| {
            tracing::error!("Failed to record the rotated refresh grant: {}", e);
            ApiError::internal()
        })?;
        if let Err(e) = state.storage.tokens().revoke(&refresh_token_hash).await {
            tracing::warn!(
                "Failed to revoke the record of a rotated refresh token: {}",
                e
            );
        }
    }

    // Get user
    let user = state
        .storage
        .users()
        .get(session.user_id)
        .await
        .map_err(|e| {
            tracing::error!("Failed to get user: {}", e);
            ApiError::internal()
        })?
        .ok_or_else(|| ApiError::from_code(ErrorCode::SessionUserNotFound, "User not found"))?;

    // The canonical deletion worker retains a tombstone so a stale session
    // cannot turn into a newly minted JWT even if revocation was delayed or
    // a token row was restored from backup.
    if user.status.is_retired() {
        let mut revoked = session.clone();
        revoked.is_revoked = true;
        if let Err(e) = state.storage.sessions().update(&revoked).await {
            tracing::error!(session_id = %session.id, "Failed to revoke session of deleted user: {}", e);
        }
        return Err(ApiError::from_code(
            ErrorCode::AccountUnavailable,
            "Account is unavailable",
        ));
    }

    // A suspended account gets no new access token. Same refusal as the auth middleware
    // (`403 account_suspended`); the suspension itself revokes the sessions.
    if user.status == lullaby_common::UserStatus::Suspended {
        return Err(ApiError::from_code(
            ErrorCode::AccountSuspended,
            "This account is suspended",
        ));
    }

    // Issue new tokens with full claims
    let phone_ref = user.phone.as_deref();

    // Resolve RBAC claims — preserve org context from session (Gap 7)
    let lullaby_claims = super::claims::build_lullaby_claims_for_session(
        &state,
        &crate::handlers::claims::ClaimsRequest::new(
            user.id,
            &crate::sso_binding::SessionBinding::of_session(&session),
        )
        .org(session.org_id, session.org_type.as_deref())
        .client(session.client_id.as_deref()),
    )
    .await;

    // The new access token keeps how the session was signed in (`amr`, `acr`, `auth_time`).
    let new_access_token = state
        .jwt_service
        .create_access_token_with_rbac_for_session_and_assurance(
            user.id,
            user.token_email(),
            user.name.as_deref(),
            phone_ref,
            if user.phone.is_some() {
                Some(user.phone_verified)
            } else {
                None
            },
            lullaby_claims,
            session.client_id.as_deref(),
            session.id,
            session.assurance.acr.as_deref(),
            &session.assurance.amr,
            session.assurance.auth_time_secs(),
        )
        .map_err(|e| {
            tracing::error!("Failed to create access token: {}", e);
            ApiError::internal()
        })?;

    let refresh_token = if rotated {
        tracing::debug!(
            user_id = %user.id,
            session_id = %session.id,
            "Token refreshed (rotated)"
        );
        new_refresh_token
    } else {
        tracing::info!(
            user_id = %user.id,
            session_id = %session.id,
            "Token refreshed (no rotation, session extended)"
        );
        // Non-rotating client keeps the refresh token it already has
        req.refresh_token.clone()
    };

    Ok(Json(RefreshResponse {
        access_token: new_access_token,
        refresh_token,
        token_type: "Bearer".to_string(),
        expires_in: state.config.jwt.access_token_ttl_secs,
        session_id: session.id.to_string(),
    }))
}
