use axum::{
    extract::{Query, State},
    http::{header, HeaderMap, StatusCode},
    Json,
};
use chrono::{Duration, Utc};
use lullaby_common::oauth::DeviceCodeStatus;
use serde::{Deserialize, Serialize};

use crate::error::{ApiError, ErrorCode};
use crate::AppState;

// --- POST /device/code ---

#[derive(Debug, Deserialize)]
pub struct DeviceCodeRequest {
    pub client_id: String,
    pub scope: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct DeviceCodeResponse {
    pub device_code: String,
    pub user_code: String,
    pub verification_uri: String,
    pub verification_uri_complete: String,
    pub expires_in: u64,
    pub interval: u64,
}

#[derive(Debug, Serialize)]
pub struct DeviceErrorResponse {
    pub error: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error_description: Option<String>,
}

/// POST /device/code — Device requests a code pair
pub async fn device_code(
    State(state): State<AppState>,
    axum::Form(req): axum::Form<DeviceCodeRequest>,
) -> Result<Json<DeviceCodeResponse>, (StatusCode, Json<DeviceErrorResponse>)> {
    // Validate client exists
    let client = state
        .storage
        .clients()
        .get(&req.client_id)
        .await
        .map_err(|_| device_error(StatusCode::INTERNAL_SERVER_ERROR, "server_error", None))?
        .ok_or_else(|| {
            device_error(
                StatusCode::BAD_REQUEST,
                "invalid_client",
                Some("Unknown client_id"),
            )
        })?;

    // Parse and validate scopes
    let scopes: Vec<String> = if let Some(ref scope_str) = req.scope {
        let requested: Vec<String> = scope_str.split_whitespace().map(String::from).collect();
        if !client.are_scopes_valid(&requested) {
            return Err(device_error(
                StatusCode::BAD_REQUEST,
                "invalid_scope",
                Some("Requested scope exceeds client's allowed scopes"),
            ));
        }
        requested
    } else {
        client.scopes.clone()
    };

    // Generate codes
    let device_code = generate_device_code();
    let user_code = generate_user_code();
    let now = Utc::now();
    let expires_in: u64 = 600; // 10 minutes
    let interval: u64 = 5; // poll every 5 seconds

    let issuer = &state.config.jwt.issuer;
    let verification_uri = format!("{}/device", issuer);
    let verification_uri_complete = format!("{}/device?code={}", issuer, user_code);

    let code = lullaby_common::DeviceCode {
        device_code: device_code.clone(),
        user_code: user_code.clone(),
        client_id: req.client_id.clone(),
        scopes,
        created_at: now,
        expires_at: now + Duration::seconds(expires_in as i64),
        interval,
        status: DeviceCodeStatus::Pending,
        user_id: None,
    };

    state
        .storage
        .device_codes()
        .create(&code)
        .await
        .map_err(|_| device_error(StatusCode::INTERNAL_SERVER_ERROR, "server_error", None))?;

    tracing::info!(
        client_id = %req.client_id,
        user_code = %user_code,
        "Device authorization started"
    );

    Ok(Json(DeviceCodeResponse {
        device_code,
        user_code,
        verification_uri,
        verification_uri_complete,
        expires_in,
        interval,
    }))
}

// --- POST /device/token — Device polls for token ---

#[derive(Debug, Deserialize)]
pub struct DeviceTokenRequest {
    pub grant_type: String,
    pub device_code: String,
    pub client_id: String,
}

/// POST /device/token — Device polls this to check if user authorized
pub async fn device_token(
    State(state): State<AppState>,
    axum::Form(req): axum::Form<DeviceTokenRequest>,
) -> Result<Json<super::token::TokenResponse>, (StatusCode, Json<DeviceErrorResponse>)> {
    if req.grant_type != DEVICE_CODE_GRANT {
        return Err(device_error(
            StatusCode::BAD_REQUEST,
            "unsupported_grant_type",
            None,
        ));
    }
    redeem_device_code(&state, &req.device_code, &req.client_id).await
}

/// RFC 8628 §3.4 grant type, accepted at `/device/token` and at the standard
/// token endpoint so clients that follow the discovery document work.
pub const DEVICE_CODE_GRANT: &str = "urn:ietf:params:oauth:grant-type:device_code";

/// Redeem a device code for tokens. Shared by `/device/token` and `/token`.
pub(crate) async fn redeem_device_code(
    state: &AppState,
    device_code: &str,
    client_id: &str,
) -> Result<Json<super::token::TokenResponse>, (StatusCode, Json<DeviceErrorResponse>)> {
    let code = state
        .storage
        .device_codes()
        .get_by_device_code(device_code)
        .await
        .map_err(|_| device_error(StatusCode::INTERNAL_SERVER_ERROR, "server_error", None))?
        .ok_or_else(|| {
            device_error(
                StatusCode::BAD_REQUEST,
                "invalid_grant",
                Some("Unknown device code"),
            )
        })?;

    // Validate client
    if code.client_id != client_id {
        return Err(device_error(
            StatusCode::BAD_REQUEST,
            "invalid_grant",
            Some("client_id mismatch"),
        ));
    }

    // Check expiry
    if code.is_expired() {
        let _ = state
            .storage
            .device_codes()
            .delete_by_hash(&code.device_code)
            .await;
        return Err(device_error(
            StatusCode::BAD_REQUEST,
            "expired_token",
            Some("The device code has expired"),
        ));
    }

    match code.status {
        DeviceCodeStatus::Pending => {
            // Still waiting for user — tell device to slow down or keep polling
            Err(device_error(
                StatusCode::BAD_REQUEST,
                "authorization_pending",
                Some("The user has not yet authorized this device"),
            ))
        }
        DeviceCodeStatus::Denied => {
            let _ = state
                .storage
                .device_codes()
                .delete_by_hash(&code.device_code)
                .await;
            Err(device_error(
                StatusCode::BAD_REQUEST,
                "access_denied",
                Some("The user denied the request"),
            ))
        }
        DeviceCodeStatus::Expired => {
            let _ = state
                .storage
                .device_codes()
                .delete_by_hash(&code.device_code)
                .await;
            Err(device_error(
                StatusCode::BAD_REQUEST,
                "expired_token",
                Some("The device code has expired"),
            ))
        }
        DeviceCodeStatus::Authorized => {
            let user_id = code.user_id.ok_or_else(|| {
                device_error(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "server_error",
                    Some("Authorized but no user_id"),
                )
            })?;

            // Get user
            let user = state
                .storage
                .users()
                .get(user_id)
                .await
                .map_err(|_| device_error(StatusCode::INTERNAL_SERVER_ERROR, "server_error", None))?
                .ok_or_else(|| {
                    device_error(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "server_error",
                        Some("User not found"),
                    )
                })?;

            // The account may have been suspended or deleted since the user approved the code.
            let user = super::ensure_user_active(user).map_err(|e| match e.status() {
                StatusCode::FORBIDDEN => {
                    device_error(StatusCode::FORBIDDEN, super::ACCOUNT_SUSPENDED, None)
                }
                _ => device_error(
                    StatusCode::BAD_REQUEST,
                    "invalid_grant",
                    Some("Account is not active"),
                ),
            })?;

            // Generate access token with full claims
            let phone_ref = user.phone.as_deref();

            // Resolve RBAC claims
            let lullaby_claims = super::claims::build_lullaby_claims_for_session(
                state,
                &crate::handlers::claims::ClaimsRequest::new(
                    user.id,
                    &crate::sso_binding::SessionBinding::fresh_sign_in(),
                )
                .client(Some(&code.client_id)),
            )
            .await;

            let session_id = uuid::Uuid::new_v4();
            let access_token = state
                .jwt_service
                .create_access_token_with_rbac_for_session(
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
                    Some(&code.client_id),
                    None,
                    session_id,
                )
                .map_err(|_| {
                    device_error(StatusCode::INTERNAL_SERVER_ERROR, "server_error", None)
                })?;

            // Store token info
            let now = Utc::now();
            let access_token_hash = lullaby_core::JwtService::hash_refresh_token(&access_token);
            let token_info = lullaby_common::TokenInfo {
                token_hash: access_token_hash,
                token_type: lullaby_common::TokenType::Access,
                client_id: code.client_id.clone(),
                user_id: user.id,
                scopes: code.scopes.clone(),
                created_at: now,
                expires_at: now + Duration::seconds(state.config.jwt.access_token_ttl_secs as i64),
                revoked: false,
            };
            let _ = state.storage.tokens().create(&token_info).await;

            // Generate refresh token if offline_access
            let refresh_token = if code
                .scopes
                .contains(&lullaby_common::oauth::scopes::OFFLINE_ACCESS.to_string())
            {
                let token = state.jwt_service.create_refresh_token();
                let token_hash = lullaby_core::JwtService::hash_refresh_token(&token);
                let mut session = lullaby_common::Session::new(
                    user.id,
                    token_hash.clone(),
                    state.jwt_service.refresh_token_expiry(),
                );
                session.id = session_id;
                state
                    .storage
                    .sessions()
                    .create(&session)
                    .await
                    .map_err(|_| {
                        device_error(StatusCode::INTERNAL_SERVER_ERROR, "server_error", None)
                    })?;

                let refresh_info = lullaby_common::TokenInfo {
                    token_hash,
                    token_type: lullaby_common::TokenType::Refresh,
                    client_id: code.client_id.clone(),
                    user_id: user.id,
                    scopes: code.scopes.clone(),
                    created_at: now,
                    expires_at: state.jwt_service.refresh_token_expiry(),
                    revoked: false,
                };
                let _ = state.storage.tokens().create(&refresh_info).await;
                Some(token)
            } else {
                let hidden_refresh = state.jwt_service.create_refresh_token();
                let mut session = lullaby_common::Session::new(
                    user.id,
                    lullaby_core::JwtService::hash_refresh_token(&hidden_refresh),
                    Utc::now() + Duration::seconds(state.config.jwt.access_token_ttl_secs as i64),
                );
                session.id = session_id;
                state
                    .storage
                    .sessions()
                    .create(&session)
                    .await
                    .map_err(|_| {
                        device_error(StatusCode::INTERNAL_SERVER_ERROR, "server_error", None)
                    })?;
                None
            };

            // Generate ID token if openid scope
            let id_token = if code
                .scopes
                .contains(&lullaby_common::oauth::scopes::OPENID.to_string())
            {
                let at_hash = lullaby_core::keys::compute_at_hash(&access_token);
                let claims = lullaby_common::IdTokenClaims {
                    iss: state.config.jwt.issuer.clone(),
                    sub: user.id.to_string(),
                    aud: code.client_id.clone(),
                    exp: (now + Duration::seconds(state.config.jwt.access_token_ttl_secs as i64))
                        .timestamp(),
                    iat: now.timestamp(),
                    auth_time: None,
                    amr: Vec::new(),
                    acr: None,
                    nonce: None,
                    at_hash: Some(at_hash),
                    sid: None,
                    name: if code
                        .scopes
                        .contains(&lullaby_common::oauth::scopes::PROFILE.to_string())
                    {
                        user.name.clone()
                    } else {
                        None
                    },
                    picture: if code
                        .scopes
                        .contains(&lullaby_common::oauth::scopes::PROFILE.to_string())
                    {
                        user.avatar_url.clone()
                    } else {
                        None
                    },
                    email: if code
                        .scopes
                        .contains(&lullaby_common::oauth::scopes::EMAIL.to_string())
                    {
                        Some(user.email.clone())
                    } else {
                        None
                    },
                    email_verified: if code
                        .scopes
                        .contains(&lullaby_common::oauth::scopes::EMAIL.to_string())
                    {
                        Some(user.email_verified)
                    } else {
                        None
                    },
                };
                state.key_ring.sign_claims(&claims).ok()
            } else {
                None
            };

            // Clean up device code
            let _ = state
                .storage
                .device_codes()
                .delete_by_hash(&code.device_code)
                .await;

            tracing::info!(
                user_id = %user.id,
                client_id = %code.client_id,
                "Tokens issued via device_code grant"
            );

            // Audit: token issued via device code
            let audit =
                lullaby_common::AuditLog::new(user.id, lullaby_common::AuditAction::TokenIssued)
                    .with_details(&format!("grant=device_code, client_id={}", code.client_id));
            let _ = state.storage.audit().record_audit(&audit).await;

            Ok(Json(super::token::TokenResponse {
                access_token,
                token_type: "Bearer".to_string(),
                expires_in: state.config.jwt.access_token_ttl_secs,
                refresh_token,
                id_token,
                scope: Some(code.scopes.join(" ")),
                refresh_inactivity_expires_in: None,
                refresh_absolute_expires_at: None,
                session_id: Some(session_id.to_string()),
            }))
        }
    }
}

// --- GET /device — Verification page ---

// GET /device is now handled by the web app (DevicePage component)

// --- POST /device/authorize — User authorizes or denies ---

#[derive(Debug, Deserialize)]
pub struct DeviceAuthorizeRequest {
    pub user_code: String,
    pub action: String, // "allow" or "deny"
}

#[derive(Debug, Serialize)]
pub struct DeviceAuthorizeResponse {
    pub success: bool,
    pub message: String,
}

/// POST /device/authorize — Authenticated user approves/denies the device
pub async fn device_authorize(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<DeviceAuthorizeRequest>,
) -> Result<Json<DeviceAuthorizeResponse>, ApiError> {
    // Extract user from auth token
    let user_id = extract_user_from_headers(&state, &headers).await?;

    let user_code = req.user_code.trim().to_uppercase().replace('-', "");

    let mut code = state
        .storage
        .device_codes()
        .get_by_user_code(&user_code)
        .await
        .map_err(|_| ApiError::internal())?
        .ok_or_else(|| ApiError::from_code(ErrorCode::InvalidGrant, "Invalid or expired code"))?;

    if code.is_expired() {
        let _ = state
            .storage
            .device_codes()
            .delete_by_hash(&code.device_code)
            .await;
        return Err(ApiError::from_code(
            ErrorCode::DeviceCodeExpired,
            "This code has expired",
        ));
    }

    if code.status != DeviceCodeStatus::Pending {
        return Err(ApiError::from_code(
            ErrorCode::DeviceCodeUsed,
            "This code has already been used",
        ));
    }

    if req.action == "allow" {
        code.status = DeviceCodeStatus::Authorized;
        code.user_id = Some(user_id);
        state
            .storage
            .device_codes()
            .update_by_hash(&code.device_code, code.status, code.user_id)
            .await
            .map_err(|_| ApiError::internal())?;

        tracing::info!(
            user_id = %user_id,
            client_id = %code.client_id,
            "Device authorized"
        );

        // Audit: device authorized
        let audit =
            lullaby_common::AuditLog::new(user_id, lullaby_common::AuditAction::DeviceAuthorized)
                .with_details(&format!(
                    "client_id={}, user_code={}",
                    code.client_id, req.user_code
                ));
        let _ = state.storage.audit().record_audit(&audit).await;

        Ok(Json(DeviceAuthorizeResponse {
            success: true,
            message: "Device authorized successfully. You can close this page.".to_string(),
        }))
    } else {
        code.status = DeviceCodeStatus::Denied;
        state
            .storage
            .device_codes()
            .update_by_hash(&code.device_code, code.status, code.user_id)
            .await
            .map_err(|_| ApiError::internal())?;

        tracing::info!(
            user_id = %user_id,
            client_id = %code.client_id,
            "Device denied"
        );

        Ok(Json(DeviceAuthorizeResponse {
            success: true,
            message: "Device request denied.".to_string(),
        }))
    }
}

// --- GET /device/status — Check code status (for verification page) ---

#[derive(Debug, Deserialize)]
pub struct DeviceStatusQuery {
    pub user_code: String,
}

#[derive(Debug, Serialize)]
pub struct DeviceStatusResponse {
    pub client_name: String,
    pub scopes: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_logo: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_description: Option<String>,
}

/// GET /device/status — Returns info about the device code (for the verification page)
pub async fn device_status(
    State(state): State<AppState>,
    Query(query): Query<DeviceStatusQuery>,
) -> Result<Json<DeviceStatusResponse>, ApiError> {
    let user_code = query.user_code.trim().to_uppercase().replace('-', "");

    let code = state
        .storage
        .device_codes()
        .get_by_user_code(&user_code)
        .await
        .map_err(|_| ApiError::internal())?
        .ok_or_else(|| ApiError::from_code(ErrorCode::InvalidGrant, "Invalid or expired code"))?;

    if code.is_expired() || code.status != DeviceCodeStatus::Pending {
        return Err(ApiError::from_code(
            ErrorCode::DeviceCodeExpired,
            "This code has expired or already been used",
        ));
    }

    let client = state
        .storage
        .clients()
        .get(&code.client_id)
        .await
        .map_err(|_| ApiError::internal())?
        .ok_or_else(ApiError::internal)?;

    Ok(Json(DeviceStatusResponse {
        client_name: client.name,
        scopes: code.scopes,
        client_logo: crate::branding_runtime::served_url(
            &state,
            &client.id,
            "logo_url",
            client.logo_url,
        ),
        client_description: client.description,
    }))
}

// --- Helpers ---

/// The active user behind the bearer token or the `session` cookie of a request.
///
/// Both carry an access token, verified and then resolved through [`super::require_user_subject`]
/// (a nil or unparseable subject is refused, the user is loaded, suspended and deleted accounts
/// are refused, and its `sid` must name a session of the user that is neither revoked nor
/// expired; a token with no `sid` is refused). The console's browser-session cookie is resolved
/// by `resolve_browser_session`. A session bound to an organization's IdP cannot approve a
/// device code: `403 sso_session_org_bound`.
///
/// A missing or invalid credential is `401 unauthorized`; a suspended account is
/// `403 account_suspended`; a failed lookup is `500 server_error`.
async fn extract_user_from_headers(
    state: &AppState,
    headers: &HeaderMap,
) -> std::result::Result<uuid::Uuid, ApiError> {
    let unauthorized = || {
        ApiError::from_code(
            ErrorCode::DeviceSignInRequired,
            "You must be logged in to authorize a device",
        )
    };

    // Bearer first, then the `session=` cookie (an access token), then the console's browser
    // session cookie (opaque; it passes the same-origin check).
    let bearer = headers
        .get(header::AUTHORIZATION)
        .and_then(|h| h.to_str().ok())
        .and_then(|h| h.strip_prefix("Bearer "));
    let token = match bearer {
        Some(token) => token,
        None => {
            let cookie = headers
                .get(header::COOKIE)
                .and_then(|h| h.to_str().ok())
                .and_then(|h| {
                    h.split(';')
                        .find_map(|part| part.trim().strip_prefix("session="))
                });
            match cookie {
                Some(cookie) => cookie,
                None => {
                    return match crate::web_session::resolve_browser_session(
                        state,
                        &axum::http::Method::POST,
                        headers,
                    )
                    .await
                    {
                        // A session signed in through an organization's IdP cannot approve a
                        // device.
                        Ok(auth) if auth.sso_org_id.is_some() => Err(bound_refusal()),
                        Ok(auth) => Ok(auth.user.id),
                        Err(crate::web_session::BrowserAuthError::Suspended) => {
                            Err(ApiError::from_code(
                                ErrorCode::AccountSuspended,
                                "This account is suspended",
                            ))
                        }
                        Err(crate::web_session::BrowserAuthError::OriginRefused) => {
                            Err(ApiError::from_code(
                                ErrorCode::OriginRefused,
                                "The request came from an origin that is not allowed",
                            ))
                        }
                        Err(crate::web_session::BrowserAuthError::Internal) => {
                            Err(ApiError::internal())
                        }
                        Err(_) => Err(unauthorized()),
                    };
                }
            }
        }
    };

    let claims = state
        .verify_own_bearer(token)
        .await
        .map_err(|_| unauthorized())?;
    // The token must name a live session of the user (a `sid`), and that session must not be
    // bound to an organization's IdP.
    let (user, binding) = super::require_user_subject(state, &claims)
        .await
        .map_err(|e| match e.status() {
            StatusCode::FORBIDDEN => {
                ApiError::from_code(ErrorCode::AccountSuspended, "This account is suspended")
            }
            StatusCode::UNAUTHORIZED => unauthorized(),
            _ => ApiError::internal(),
        })?;
    if binding.is_bound() {
        return Err(bound_refusal());
    }
    Ok(user.id)
}

/// `403 sso_session_org_bound`: a bound session cannot approve a device code.
fn bound_refusal() -> ApiError {
    ApiError::from_code(
        ErrorCode::SsoSessionOrgBound,
        "This session is signed in through your organization's identity provider and cannot do this",
    )
}

fn generate_device_code() -> String {
    use rand::rngs::OsRng;
    use rand::Rng;
    let bytes: [u8; 32] = OsRng.gen();
    bytes.iter().map(|b| format!("{:02x}", b)).collect()
}

fn generate_user_code() -> String {
    use rand::rngs::OsRng;
    use rand::Rng;
    let chars = b"ABCDEFGHJKMNPQRSTVWXYZ23456789";

    let mut code = String::with_capacity(8);
    for _ in 0..8 {
        let idx = OsRng.gen_range(0..chars.len());
        code.push(chars[idx] as char);
    }

    // Format as XXXX-XXXX for display
    format!("{}-{}", &code[..4], &code[4..])
}

fn device_error(
    status: StatusCode,
    error: &str,
    description: Option<&str>,
) -> (StatusCode, Json<DeviceErrorResponse>) {
    (
        status,
        Json(DeviceErrorResponse {
            error: error.to_string(),
            error_description: description.map(String::from),
        }),
    )
}

#[cfg(test)]
mod tests {
    //! `POST /device/authorize` and the device-code poll refuse a machine token, a suspended
    //! user, and a session cookie whose session is not live. Every test needs a user, so each
    //! returns at once when `LULLABY_TEST_DATABASE_URL` is unset.

    use axum::{
        body::Body,
        http::{header, Method, Request, StatusCode},
        Router,
    };
    use chrono::{Duration, Utc};
    use lullaby_common::oauth::{DeviceCode, DeviceCodeStatus};
    use lullaby_common::{Session, UserRole, UserStatus};
    use serde_json::json;
    use uuid::Uuid;

    use crate::handlers::subject_tests::machine_token;
    use crate::middleware::suspension_tests::{call, make_user, session_token, unbound_token};
    use crate::test_support::{app_for, send, test_database_url, test_state, TestResponse};
    use crate::AppState;

    async fn pending_code(state: &AppState) -> DeviceCode {
        let suffix = Uuid::new_v4().simple().to_string().to_uppercase();
        let now = Utc::now();
        let code = DeviceCode {
            device_code: format!("dev-{}", Uuid::new_v4()),
            user_code: suffix[..8].to_string(),
            client_id: "example-web".to_string(),
            scopes: vec!["openid".to_string()],
            created_at: now,
            expires_at: now + Duration::minutes(10),
            interval: 5,
            status: DeviceCodeStatus::Pending,
            user_id: None,
        };
        state.storage.device_codes().create(&code).await.unwrap();
        code
    }

    fn body_for(code: &DeviceCode) -> serde_json::Value {
        json!({ "user_code": code.user_code, "action": "allow" })
    }

    async fn status_of(state: &AppState, code: &DeviceCode) -> DeviceCodeStatus {
        state
            .storage
            .device_codes()
            .get_by_device_code(&code.device_code)
            .await
            .unwrap()
            .unwrap()
            .status
    }

    async fn authorize_with_cookie(app: &Router, code: &DeviceCode, token: &str) -> TestResponse {
        let req = Request::builder()
            .method(Method::POST)
            .uri("/device/authorize")
            .header(header::CONTENT_TYPE, "application/json")
            .header(header::COOKIE, format!("theme=dark; session={token}"))
            .body(Body::from(body_for(code).to_string()))
            .expect("valid request");
        send(app, req).await
    }

    async fn token_for_session(state: &AppState, user: &lullaby_common::User, sid: Uuid) -> String {
        state
            .jwt_service
            .create_access_token_with_session(
                user.id,
                &user.email,
                None,
                None,
                None,
                None,
                None,
                sid,
            )
            .unwrap()
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn authorize_refuses_a_machine_token_and_a_suspended_user() {
        if test_database_url().is_none() {
            return;
        }
        let state = test_state().await;
        let app = app_for(state.clone()).await;

        let machine = machine_token(&state, &app).await;
        let code = pending_code(&state).await;
        let res = call(
            &app,
            Method::POST,
            "/device/authorize",
            &machine,
            Some(body_for(&code)),
        )
        .await;
        assert_eq!(res.status, StatusCode::UNAUTHORIZED, "{}", res.text());
        assert_eq!(status_of(&state, &code).await, DeviceCodeStatus::Pending);

        let suspended = make_user(&state, UserStatus::Suspended, UserRole::User).await;
        let (token, _) = session_token(&state, &suspended).await;
        let res = call(
            &app,
            Method::POST,
            "/device/authorize",
            &token,
            Some(body_for(&code)),
        )
        .await;
        assert_eq!(res.status, StatusCode::FORBIDDEN, "{}", res.text());
        assert_eq!(res.json()["error"], "account_suspended");
        assert_eq!(status_of(&state, &code).await, DeviceCodeStatus::Pending);

        // An active user still authorizes with a bearer.
        let active = make_user(&state, UserStatus::Active, UserRole::User).await;
        let (token, _) = session_token(&state, &active).await;
        let res = call(
            &app,
            Method::POST,
            "/device/authorize",
            &token,
            Some(body_for(&code)),
        )
        .await;
        assert_eq!(res.status, StatusCode::OK, "{}", res.text());
        assert_eq!(status_of(&state, &code).await, DeviceCodeStatus::Authorized);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn the_session_cookie_must_name_a_live_session_of_the_user() {
        if test_database_url().is_none() {
            return;
        }
        let state = test_state().await;
        let app = app_for(state.clone()).await;
        let user = make_user(&state, UserStatus::Active, UserRole::User).await;
        let other = make_user(&state, UserStatus::Active, UserRole::User).await;
        let code = pending_code(&state).await;

        // A token with no session is not a session cookie.
        let res = authorize_with_cookie(&app, &code, &unbound_token(&state, &user)).await;
        assert_eq!(res.status, StatusCode::UNAUTHORIZED, "{}", res.text());

        // A session that belongs to someone else.
        let foreign = Session::new(
            other.id,
            format!("hash-{}", Uuid::new_v4()),
            Utc::now() + Duration::hours(1),
        );
        state.storage.sessions().create(&foreign).await.unwrap();
        let token = token_for_session(&state, &user, foreign.id).await;
        let res = authorize_with_cookie(&app, &code, &token).await;
        assert_eq!(res.status, StatusCode::UNAUTHORIZED, "{}", res.text());

        // A session that was deleted.
        let (token, session_id) = session_token(&state, &user).await;
        state.storage.sessions().delete(session_id).await.unwrap();
        let res = authorize_with_cookie(&app, &code, &token).await;
        assert_eq!(res.status, StatusCode::UNAUTHORIZED, "{}", res.text());

        // A session that expired.
        let expired = Session::new(
            user.id,
            format!("hash-{}", Uuid::new_v4()),
            Utc::now() - Duration::hours(1),
        );
        state.storage.sessions().create(&expired).await.unwrap();
        let token = token_for_session(&state, &user, expired.id).await;
        let res = authorize_with_cookie(&app, &code, &token).await;
        assert_eq!(res.status, StatusCode::UNAUTHORIZED, "{}", res.text());
        assert_eq!(status_of(&state, &code).await, DeviceCodeStatus::Pending);

        // A live session of the user passes.
        let (token, _) = session_token(&state, &user).await;
        let res = authorize_with_cookie(&app, &code, &token).await;
        assert_eq!(res.status, StatusCode::OK, "{}", res.text());
        assert_eq!(status_of(&state, &code).await, DeviceCodeStatus::Authorized);

        // A suspended user's cookie is 403.
        let suspended = make_user(&state, UserStatus::Suspended, UserRole::User).await;
        let (token, _) = session_token(&state, &suspended).await;
        let code = pending_code(&state).await;
        let res = authorize_with_cookie(&app, &code, &token).await;
        assert_eq!(res.status, StatusCode::FORBIDDEN, "{}", res.text());
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn the_poll_refuses_a_user_suspended_after_approving() {
        if test_database_url().is_none() {
            return;
        }
        let state = test_state().await;
        let app = app_for(state.clone()).await;
        let user = make_user(&state, UserStatus::Suspended, UserRole::User).await;
        let mut code = pending_code(&state).await;
        code.status = DeviceCodeStatus::Authorized;
        code.user_id = Some(user.id);
        state
            .storage
            .device_codes()
            .update_by_hash(
                &lullaby_common::sha256_hex(&code.device_code),
                code.status,
                code.user_id,
            )
            .await
            .unwrap();

        let form = format!(
            "grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Adevice_code&device_code={}&client_id=example-web",
            code.device_code
        );
        let req = Request::builder()
            .method(Method::POST)
            .uri("/device/token")
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(Body::from(form))
            .expect("valid request");
        let res = send(&app, req).await;
        assert_eq!(res.status, StatusCode::FORBIDDEN, "{}", res.text());
        assert_eq!(res.json()["error"], "account_suspended");
    }

    /// A session bound to an organization's IdP cannot approve a device code, by bearer or by
    /// browser cookie; an ordinary session still can (design §A.5, minters and outside-the-
    /// middleware sites).
    #[tokio::test(flavor = "multi_thread")]
    async fn a_bound_session_cannot_approve_a_device_code() {
        if test_database_url().is_none() {
            return;
        }
        use crate::test_support::Via;
        let e = crate::handlers::sso_binding_tests::env(&[]).await;
        for via in Via::BOTH {
            let code = pending_code(&e.state).await;
            let res = e
                .bound
                .call(
                    &e.app,
                    via,
                    Method::POST,
                    "/device/authorize",
                    Some(body_for(&code)),
                )
                .await;
            assert_eq!(res.status, StatusCode::FORBIDDEN, "{via:?}: {}", res.text());
            assert_eq!(res.json()["error"], "sso_session_org_bound", "{via:?}");
            assert!(
                matches!(status_of(&e.state, &code).await, DeviceCodeStatus::Pending),
                "{via:?}: the code stays pending (session {})",
                e.bound.session(via)
            );
        }

        // Control: an ordinary session approves.
        let (token, _) = session_token(&e.state, &e.user).await;
        let code = pending_code(&e.state).await;
        let res = call(
            &e.app,
            Method::POST,
            "/device/authorize",
            &token,
            Some(body_for(&code)),
        )
        .await;
        assert_eq!(res.status, StatusCode::OK, "{}", res.text());
        e.cleanup().await;
    }
}
