use axum::{
    extract::State,
    http::{header::AUTHORIZATION, HeaderMap, StatusCode},
    Json,
};
use chrono::{Duration, Utc};
use lullaby_common::{oauth::scopes, IdTokenClaims, Session, TokenInfo, TokenType};
use lullaby_core::{verify_pkce, JwtService, LullabyClaims};
use lullaby_storage::{RefreshRotation, RefreshRotationOutcome};
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;

use crate::sso_binding::SessionBinding;
use crate::AppState;

#[derive(Debug, Deserialize, utoipa::ToSchema)]
pub struct TokenRequest {
    pub grant_type: String,
    pub code: Option<String>,
    pub redirect_uri: Option<String>,
    pub client_id: Option<String>,
    pub client_secret: Option<String>,
    pub code_verifier: Option<String>,
    pub refresh_token: Option<String>,
    pub scope: Option<String>,
    // Device authorization grant (RFC 8628)
    pub device_code: Option<String>,
    // Token Exchange (RFC 8693) fields
    pub subject_token: Option<String>,
    pub subject_token_type: Option<String>,
    pub actor_token: Option<String>,
    pub actor_token_type: Option<String>,
    pub resource: Option<String>,
    pub audience: Option<String>,
    pub requested_token_type: Option<String>,
}

#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct TokenResponse {
    pub access_token: String,
    pub token_type: String,
    pub expires_in: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub refresh_token: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id_token: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scope: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub refresh_inactivity_expires_in: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub refresh_absolute_expires_at: Option<chrono::DateTime<Utc>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub session_id: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct TokenErrorResponse {
    pub error: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error_description: Option<String>,
}

/// POST /token - Token endpoint
#[utoipa::path(
    post,
    path = "/token",
    tag = "OAuth",
    operation_id = "token",
    request_body(content = TokenRequest, content_type = "application/x-www-form-urlencoded"),
    responses(
        (status = 200, description = "Success", body = TokenResponse),
        (status = 400, description = "Bad request", body = crate::openapi::OAuthError),
        (status = 429, description = "Refused", body = crate::openapi::ErrorBody)
    )
)]
pub async fn token(
    State(state): State<AppState>,
    headers: HeaderMap,
    axum::Form(req): axum::Form<TokenRequest>,
) -> Result<Json<TokenResponse>, (StatusCode, Json<TokenErrorResponse>)> {
    crate::sign_in_counters::note_client(req.client_id.as_deref());
    // Only the authorization-code grant is a sign-in; a refresh or a machine grant is not.
    if req.grant_type != "authorization_code" {
        crate::sign_in_counters::note_not_a_sign_in();
    }
    match req.grant_type.as_str() {
        "authorization_code" => handle_authorization_code(&state, &headers, &req).await,
        "refresh_token" => handle_refresh_token(&state, &headers, &req).await,
        "client_credentials" => handle_client_credentials(&state, &headers, &req).await,
        super::device::DEVICE_CODE_GRANT => {
            // RFC 8628: the device grant is redeemed at the token endpoint.
            let (Some(device_code), Some(client_id)) =
                (req.device_code.as_deref(), req.client_id.as_deref())
            else {
                return Err(token_error(
                    StatusCode::BAD_REQUEST,
                    "invalid_request",
                    Some("device_code and client_id are required"),
                ));
            };
            super::device::redeem_device_code(&state, device_code, client_id)
                .await
                .map_err(|(status, err)| {
                    token_error(status, &err.0.error, err.0.error_description.as_deref())
                })
        }
        "urn:ietf:params:oauth:grant-type:token-exchange" => {
            // RFC 8693 Token Exchange
            let exchange_req = super::token_exchange::TokenExchangeRequest {
                grant_type: req.grant_type.clone(),
                subject_token: req.subject_token.clone().unwrap_or_default(),
                subject_token_type: req.subject_token_type.clone().unwrap_or_default(),
                actor_token: req.actor_token.clone(),
                actor_token_type: req.actor_token_type.clone(),
                resource: req.resource.clone(),
                audience: req.audience.clone(),
                scope: req.scope.clone(),
                requested_token_type: req.requested_token_type.clone(),
                client_id: req.client_id.clone(),
                client_secret: req.client_secret.clone(),
            };
            match super::token_exchange::handle_token_exchange(&state, &headers, &exchange_req)
                .await
            {
                Ok(resp) => Ok(Json(TokenResponse {
                    access_token: resp.0.access_token.clone(),
                    token_type: resp.0.token_type.clone(),
                    expires_in: resp.0.expires_in,
                    refresh_token: resp.0.refresh_token.clone(),
                    id_token: None,
                    scope: resp.0.scope.clone(),
                    refresh_inactivity_expires_in: None,
                    refresh_absolute_expires_at: None,
                    session_id: None,
                })),
                Err((status, err_json)) => Err(token_error(
                    status,
                    &err_json.0.error,
                    err_json.0.error_description.as_deref(),
                )),
            }
        }
        _ => Err(token_error(
            StatusCode::BAD_REQUEST,
            "unsupported_grant_type",
            Some("Grant type not supported"),
        )),
    }
}

/// Revoke the session (and its family) that the first exchange of a replayed `code` created, so its
/// refresh token stops working and its access tokens introspect as inactive. Does nothing for a
/// code that is unknown, expired, or whose first exchange failed before it made a session.
async fn revoke_for_replayed_code(state: &AppState, code: &str) {
    let (user_id, session_id) = match state.storage.codes().replayed_session(code).await {
        Ok(Some(found)) => found,
        Ok(None) => return,
        Err(e) => {
            tracing::error!("Failed to look up a replayed code: {}", e);
            return;
        }
    };
    let sessions = state.storage.sessions();
    let family_id = match sessions.get(session_id).await {
        Ok(Some(session)) => session.family_id,
        _ => None,
    };
    let revoked = match sessions.revoke_session(session_id).await {
        Ok(revoked) => revoked,
        Err(e) => {
            tracing::error!(session_id = %session_id, "Failed to revoke the session of a replayed code: {}", e);
            return;
        }
    };
    if let Some(family_id) = family_id {
        if let Err(e) = sessions.revoke_family(family_id).await {
            tracing::error!(family_id = %family_id, "Failed to revoke the family of a replayed code: {}", e);
        }
    }
    if !revoked {
        return;
    }
    tracing::warn!(
        session_id = %session_id,
        "Authorization code replayed at the token endpoint, session revoked"
    );
    let audit = lullaby_common::AuditLog::new(user_id, lullaby_common::AuditAction::TokenRevoked)
        .with_details(&format!(
            "grant: authorization_code replayed, session_id: {session_id}"
        ));
    let _ = state.storage.audit().record_audit(&audit).await;
}

async fn handle_authorization_code(
    state: &AppState,
    headers: &HeaderMap,
    req: &TokenRequest,
) -> Result<Json<TokenResponse>, (StatusCode, Json<TokenErrorResponse>)> {
    // Get code
    let code = req.code.as_ref().ok_or_else(|| {
        token_error(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            Some("code is required"),
        )
    })?;

    // The session this exchange creates. The claim records it on the code, so a replay of the code
    // can revoke it.
    let session_id = uuid::Uuid::new_v4();

    // Consume authorization code (one-time use)
    let consumed = state
        .storage
        .codes()
        .consume(code, session_id)
        .await
        .map_err(|e| {
            tracing::error!("Failed to consume code: {}", e);
            token_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "server_error",
                Some("Internal error"),
            )
        })?;
    let Some(auth_code) = consumed else {
        // A code that was already used leaked (RFC 6749 section 4.1.2): end what its first exchange
        // issued. The answer is the same as for any other bad code.
        revoke_for_replayed_code(state, code).await;
        return Err(token_error(
            StatusCode::BAD_REQUEST,
            "invalid_grant",
            Some("Invalid or expired authorization code"),
        ));
    };

    // Validate client
    let (client_id, client_secret) = extract_client_credentials(headers, req)?;
    // A client that sent its id in the Basic header is the one that signed in.
    crate::sign_in_counters::note_client(Some(&client_id));

    if client_id != auth_code.client_id {
        return Err(token_error(
            StatusCode::BAD_REQUEST,
            "invalid_grant",
            Some("client_id mismatch"),
        ));
    }

    let client = state
        .storage
        .clients()
        .get(&client_id)
        .await
        .map_err(|_| {
            token_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "server_error",
                Some("Internal error"),
            )
        })?
        .ok_or_else(|| {
            token_error(
                StatusCode::UNAUTHORIZED,
                "invalid_client",
                Some("Unknown client"),
            )
        })?;

    // Validate client secret for confidential clients
    if let Some(ref secret_hash) = client.secret_hash {
        let provided_secret = client_secret.ok_or_else(|| {
            token_error(
                StatusCode::UNAUTHORIZED,
                "invalid_client",
                Some("client_secret required"),
            )
        })?;

        let provided_hash = JwtService::hash_refresh_token(&provided_secret);
        if provided_hash
            .as_bytes()
            .ct_eq(secret_hash.as_bytes())
            .unwrap_u8()
            != 1
        {
            return Err(token_error(
                StatusCode::UNAUTHORIZED,
                "invalid_client",
                Some("Invalid client credentials"),
            ));
        }
    }

    // The code's redirect_uri must still be registered for the client. Codes
    // are only minted for registered URIs, so this is defence in depth against
    // any code that carries one that is not (or no longer is).
    if !client.is_redirect_uri_valid(&auth_code.redirect_uri) {
        return Err(token_error(
            StatusCode::BAD_REQUEST,
            "invalid_grant",
            Some("redirect_uri is not registered for this client"),
        ));
    }

    // Validate redirect_uri
    let redirect_uri = req.redirect_uri.as_ref().ok_or_else(|| {
        token_error(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            Some("redirect_uri is required"),
        )
    })?;

    if *redirect_uri != auth_code.redirect_uri {
        return Err(token_error(
            StatusCode::BAD_REQUEST,
            "invalid_grant",
            Some("redirect_uri mismatch"),
        ));
    }

    // Validate PKCE
    // Public clients (no secret_hash) MUST use PKCE — enforce it
    let is_public_client = client.secret_hash.is_none();
    if let (Some(ref challenge), Some(ref method)) =
        (&auth_code.code_challenge, &auth_code.code_challenge_method)
    {
        let verifier = req.code_verifier.as_ref().ok_or_else(|| {
            token_error(
                StatusCode::BAD_REQUEST,
                "invalid_request",
                Some("code_verifier is required"),
            )
        })?;

        let valid = verify_pkce(verifier, challenge, method).map_err(|_| {
            token_error(
                StatusCode::BAD_REQUEST,
                "invalid_grant",
                Some("PKCE verification failed"),
            )
        })?;

        if !valid {
            return Err(token_error(
                StatusCode::BAD_REQUEST,
                "invalid_grant",
                Some("PKCE verification failed"),
            ));
        }
    } else if is_public_client {
        // Public client without PKCE challenge — reject
        return Err(token_error(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            Some("Public clients must use PKCE (code_challenge required)"),
        ));
    } else if req.code_verifier.is_some() && auth_code.code_challenge.is_none() {
        // NC6 FIX: PKCE downgrade attack mitigation (RFC 9700 §4.8.2).
        // A code_verifier was sent at the token endpoint, but no code_challenge was
        // stored with the authorization code. This means an attacker stripped the
        // code_challenge from the authorization request on their device, got a code
        // without PKCE binding, and the victim's client is now trying to use its
        // code_verifier against that unbound code. Reject this.
        return Err(token_error(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            Some("code_verifier present but no code_challenge was in the authorization request"),
        ));
    }

    // Get user
    let user = state
        .storage
        .users()
        .get(auth_code.user_id)
        .await
        .map_err(|_| {
            token_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "server_error",
                Some("Internal error"),
            )
        })?
        .ok_or_else(|| {
            token_error(
                StatusCode::BAD_REQUEST,
                "invalid_grant",
                Some("User not found"),
            )
        })?;
    // A suspended, deleted or merged account gets no tokens, even with a valid code
    // (RFC 6749 section 5.2: `invalid_grant`).
    let user = super::ensure_user_active(user)
        .map_err(|e| token_error(StatusCode::BAD_REQUEST, "invalid_grant", Some(e.message())))?;

    // Generate tokens with full claims
    let phone_ref = user.phone.as_deref();

    // Resolve RBAC claims (global roles + org permissions if applicable)
    // A code from an SSO sign-in carries its binding: the session it starts is bound to the
    // same org, and its claims are the bound claims.
    let binding = SessionBinding::for_new_session(session_id, auth_code.sso_org_id);
    let lullaby_claims =
        resolve_rbac_claims(state, user.id, &binding, None, None, &client_id).await;
    // The new session records how the code's session was signed in (and its binding); every
    // token minted from it, now and at refresh, carries that assurance.
    let assurance = auth_code.session_assurance();

    let access_token = state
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
            Some(&client_id),
            session_id,
            assurance.acr.as_deref(),
            &assurance.amr,
            assurance.auth_time_secs(),
        )
        .map_err(|_| {
            token_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "server_error",
                Some("Failed to create token"),
            )
        })?;

    // Store access token info for introspection
    let access_token_hash = JwtService::hash_refresh_token(&access_token);
    let now = Utc::now();
    let access_token_info = TokenInfo {
        token_hash: access_token_hash.clone(),
        token_type: TokenType::Access,
        client_id: client_id.clone(),
        user_id: user.id,
        scopes: auth_code.scopes.clone(),
        created_at: now,
        expires_at: now + Duration::seconds(state.config.jwt.access_token_ttl_secs as i64),
        revoked: false,
    };
    let _ = state.storage.tokens().create(&access_token_info).await;

    // Generate refresh token if offline_access scope requested
    let refresh_token = if auth_code
        .scopes
        .contains(&scopes::OFFLINE_ACCESS.to_string())
    {
        let token = state.jwt_service.create_refresh_token();
        let token_hash = JwtService::hash_refresh_token(&token);

        // The client's own session cap (FIFO eviction) before creating the new session: its
        // sessions are counted under its client id.
        super::login::enforce_session_limit_for_app(state, user.id, &client_id).await;

        // Create session with app_source and client_id
        let ua_str = headers
            .get("user-agent")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        let ip_str = super::login::extract_ip(headers);
        let dn = headers.get("x-device-name").and_then(|v| v.to_str().ok());
        let dos = headers.get("x-device-os").and_then(|v| v.to_str().ok());
        let device = lullaby_storage::device_info_from_headers(ua_str, dn, dos);
        let geo = state.geoip.lookup(&ip_str);

        let mut session = Session::new(
            user.id,
            token_hash.clone(),
            Utc::now() + lullaby_common::SessionLifetime::of(client.native).idle,
        )
        .with_native(client.native)
        .with_metadata(
            if ua_str.is_empty() {
                None
            } else {
                Some(ua_str.to_string())
            },
            if ip_str == "unknown" {
                None
            } else {
                Some(ip_str.to_string())
            },
        )
        .with_app_source(Some(client_id.clone()), Some(client_id.clone()))
        .with_device_info(
            device.device_name,
            device.device_type,
            device.os,
            device.browser,
        )
        .with_geo_info(
            geo.as_ref().and_then(|g| g.country.clone()),
            geo.as_ref().and_then(|g| g.country_code.clone()),
            geo.as_ref().and_then(|g| g.city.clone()),
        )
        .with_assurance(assurance.clone());
        session.id = session_id;
        session.sso_org_id = auth_code.sso_org_id;
        state
            .storage
            .sessions()
            .create(&session)
            .await
            .map_err(|_| {
                token_error(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "server_error",
                    Some("Failed to create session"),
                )
            })?;

        // Store refresh token info
        let refresh_token_info = TokenInfo {
            token_hash,
            token_type: TokenType::Refresh,
            client_id: client_id.clone(),
            user_id: user.id,
            scopes: auth_code.scopes.clone(),
            created_at: now,
            expires_at: state.jwt_service.refresh_token_expiry(),
            revoked: false,
        };
        let _ = state.storage.tokens().create(&refresh_token_info).await;

        Some(token)
    } else {
        // Persist a short-lived session for the access token so fresh
        // verification can bind to a live subject session even without
        // offline_access. Its random refresh secret is never returned/stored.
        let internal_refresh = state.jwt_service.create_refresh_token();
        super::login::enforce_session_limit_for_app(state, user.id, &client_id).await;
        let ua = headers
            .get("user-agent")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        let ip = super::login::extract_ip(headers);
        let mut session = Session::new(
            user.id,
            JwtService::hash_refresh_token(&internal_refresh),
            Utc::now() + Duration::seconds(state.config.jwt.access_token_ttl_secs as i64),
        )
        .with_native(client.native)
        .with_app_source(Some(client_id.clone()), Some(client_id.clone()))
        .with_assurance(assurance.clone());
        session.id = session_id;
        session.sso_org_id = auth_code.sso_org_id;
        session.user_agent = (!ua.is_empty()).then(|| ua.to_string());
        session.ip_address = (ip != "unknown").then_some(ip);
        state
            .storage
            .sessions()
            .create(&session)
            .await
            .map_err(|_| {
                token_error(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "server_error",
                    Some("Failed to create session"),
                )
            })?;
        None
    };

    // Generate ID token if openid scope requested
    let id_token = if auth_code.scopes.contains(&scopes::OPENID.to_string()) {
        let at_hash = lullaby_core::keys::compute_at_hash(&access_token);

        let claims = IdTokenClaims {
            iss: state.config.jwt.issuer.clone(),
            sub: user.id.to_string(),
            aud: client_id.clone(),
            exp: (now + Duration::seconds(state.config.jwt.access_token_ttl_secs as i64))
                .timestamp(),
            iat: now.timestamp(),
            // When the session was signed in, not now; a code that recorded no sign-in time
            // (minted with no session) was minted right after it.
            auth_time: assurance
                .auth_time_secs()
                .or(Some(auth_code.created_at.timestamp())),
            amr: assurance.amr.clone(),
            acr: assurance.acr.clone(),
            nonce: auth_code.nonce.clone(),
            at_hash: Some(at_hash),
            sid: Some(session_id.to_string()),
            name: if auth_code.scopes.contains(&scopes::PROFILE.to_string()) {
                user.name.clone()
            } else {
                None
            },
            picture: if auth_code.scopes.contains(&scopes::PROFILE.to_string()) {
                user.avatar_url.clone()
            } else {
                None
            },
            email: if auth_code.scopes.contains(&scopes::EMAIL.to_string()) {
                Some(user.email.clone())
            } else {
                None
            },
            email_verified: if auth_code.scopes.contains(&scopes::EMAIL.to_string()) {
                Some(user.email_verified)
            } else {
                None
            },
        };

        let token = state.key_ring.sign_claims(&claims).map_err(|_| {
            token_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "server_error",
                Some("Failed to create ID token"),
            )
        })?;

        Some(token)
    } else {
        None
    };

    tracing::info!(
        user_id = %user.id,
        client_id = %client_id,
        "Tokens issued via authorization_code"
    );

    // Audit: record token issuance
    let audit = lullaby_common::AuditLog::new(user.id, lullaby_common::AuditAction::TokenIssued)
        .with_details(&format!(
            "grant: authorization_code, client_id: {}",
            client_id
        ));
    let _ = state.storage.audit().record_audit(&audit).await;

    Ok(Json(TokenResponse {
        access_token,
        token_type: "Bearer".to_string(),
        expires_in: state.config.jwt.access_token_ttl_secs,
        refresh_token,
        id_token,
        scope: Some(auth_code.scopes.join(" ")),
        refresh_inactivity_expires_in: None,
        refresh_absolute_expires_at: None,
        session_id: Some(session_id.to_string()),
    }))
}

async fn handle_client_credentials(
    state: &AppState,
    headers: &HeaderMap,
    req: &TokenRequest,
) -> Result<Json<TokenResponse>, (StatusCode, Json<TokenErrorResponse>)> {
    let (client_id, client_secret) = extract_client_credentials(headers, req)?;

    // An organization's machine app (`m2m_<hex>`, a reserved prefix: never a row of
    // `oauth_clients`) has its own credentials, counter and token.
    if client_id
        .to_ascii_lowercase()
        .starts_with(lullaby_common::oauth::MACHINE_APP_CLIENT_PREFIX)
    {
        return super::org_m2m::grant(state, headers, req, &client_id, client_secret.as_deref())
            .await;
    }

    let client = state
        .storage
        .clients()
        .get(&client_id)
        .await
        .map_err(|_| {
            token_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "server_error",
                Some("Internal error"),
            )
        })?
        .ok_or_else(|| {
            token_error(
                StatusCode::UNAUTHORIZED,
                "invalid_client",
                Some("Unknown client"),
            )
        })?;

    // Client credentials grant requires a confidential client
    let secret_hash = client.secret_hash.as_ref().ok_or_else(|| {
        token_error(
            StatusCode::UNAUTHORIZED,
            "invalid_client",
            Some("client_credentials grant requires a confidential client"),
        )
    })?;

    let provided_secret = client_secret.ok_or_else(|| {
        token_error(
            StatusCode::UNAUTHORIZED,
            "invalid_client",
            Some("client_secret required"),
        )
    })?;

    let provided_hash = JwtService::hash_refresh_token(&provided_secret);
    if provided_hash
        .as_bytes()
        .ct_eq(secret_hash.as_bytes())
        .unwrap_u8()
        != 1
    {
        return Err(token_error(
            StatusCode::UNAUTHORIZED,
            "invalid_client",
            Some("Invalid client credentials"),
        ));
    }

    // Determine scopes — use requested scopes or fall back to client's allowed scopes
    let scopes_list: Vec<String> = if let Some(ref scope_str) = req.scope {
        let requested: Vec<String> = scope_str.split_whitespace().map(String::from).collect();
        if !client.are_scopes_valid(&requested) {
            return Err(token_error(
                StatusCode::BAD_REQUEST,
                "invalid_scope",
                Some("Requested scope exceeds client's allowed scopes"),
            ));
        }
        requested
    } else {
        client.scopes.clone()
    };

    // Generate access token — no user, so we use a nil UUID and client_id as subject.
    // A machine client (see `middleware::is_machine_client`) gets a token whose `aud` is its own
    // client id, and its scopes are recorded with the token: `service_middleware` reads them
    // from there. Other clients keep the issuer audience they always had.
    let machine = crate::middleware::is_machine_client(&client);
    let now = Utc::now();
    let access_token = state
        .jwt_service
        .create_access_token_with_rbac(
            uuid::Uuid::nil(),
            &client_id,
            Some(&client.name),
            None,
            None,
            None,
            machine.then_some(client_id.as_str()),
        )
        .map_err(|_| {
            token_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "server_error",
                Some("Failed to create token"),
            )
        })?;

    // Store token info for introspection
    let access_token_hash = JwtService::hash_refresh_token(&access_token);
    let access_token_info = TokenInfo {
        token_hash: access_token_hash,
        token_type: TokenType::Access,
        client_id: client_id.clone(),
        user_id: uuid::Uuid::nil(),
        scopes: scopes_list.clone(),
        created_at: now,
        expires_at: now + Duration::seconds(state.config.jwt.access_token_ttl_secs as i64),
        revoked: false,
    };
    let stored = state.storage.tokens().create(&access_token_info).await;
    if machine {
        // The record is what carries the scopes; a token without it would be useless, and
        // handing it out would hide the failure from the caller.
        if let Err(e) = stored {
            tracing::error!(client_id = %client_id, error = %e, "Failed to record machine token");
            return Err(token_error(
                StatusCode::SERVICE_UNAVAILABLE,
                "server_error",
                Some("Temporarily unavailable"),
            ));
        }
    }

    tracing::info!(client_id = %client_id, "Token issued via client_credentials");

    Ok(Json(TokenResponse {
        access_token,
        token_type: "Bearer".to_string(),
        expires_in: state.config.jwt.access_token_ttl_secs,
        refresh_token: None, // No refresh tokens for client_credentials
        id_token: None,      // No ID token — no user
        scope: Some(scopes_list.join(" ")),
        refresh_inactivity_expires_in: None,
        refresh_absolute_expires_at: None,
        session_id: None,
    }))
}

async fn handle_refresh_token(
    state: &AppState,
    headers: &HeaderMap,
    req: &TokenRequest,
) -> Result<Json<TokenResponse>, (StatusCode, Json<TokenErrorResponse>)> {
    let refresh_token = req.refresh_token.as_ref().ok_or_else(|| {
        token_error(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            Some("refresh_token is required"),
        )
    })?;

    let (client_id, client_secret) = extract_client_credentials(headers, req)?;

    // Validate client secret for confidential clients
    let client = state
        .storage
        .clients()
        .get(&client_id)
        .await
        .map_err(|_| {
            token_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "server_error",
                Some("Internal error"),
            )
        })?
        .ok_or_else(|| {
            token_error(
                StatusCode::UNAUTHORIZED,
                "invalid_client",
                Some("Unknown client"),
            )
        })?;

    if let Some(ref secret_hash) = client.secret_hash {
        let provided_secret = client_secret.ok_or_else(|| {
            token_error(
                StatusCode::UNAUTHORIZED,
                "invalid_client",
                Some("client_secret required"),
            )
        })?;

        let provided_hash = JwtService::hash_refresh_token(&provided_secret);
        if provided_hash
            .as_bytes()
            .ct_eq(secret_hash.as_bytes())
            .unwrap_u8()
            != 1
        {
            return Err(token_error(
                StatusCode::UNAUTHORIZED,
                "invalid_client",
                Some("Invalid client credentials"),
            ));
        }
    }

    let refresh_token_hash = JwtService::hash_refresh_token(refresh_token);
    let server_error = || {
        token_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "server_error",
            Some("Internal error"),
        )
    };
    let invalid_grant =
        |why: &'static str| token_error(StatusCode::BAD_REQUEST, "invalid_grant", Some(why));

    // The grant recorded when the token was issued: the client it belongs to and the scopes it
    // covers. Nothing is claimed until the token is known to be this client's, so a wrong client
    // cannot spend someone else's token.
    let grant = state
        .storage
        .tokens()
        .get(&refresh_token_hash)
        .await
        .map_err(|_| server_error())?;
    if let Some(info) = &grant {
        if info.client_id != client_id || info.token_type != TokenType::Refresh {
            return Err(invalid_grant("Refresh token was not issued to this client"));
        }
    }
    let current = state
        .storage
        .sessions()
        .get_by_refresh_hash(&refresh_token_hash)
        .await
        .map_err(|_| server_error())?;

    // `scopes` is only known for a live token: a spent or unknown one is decided by the claim
    // below (reuse revokes the family). A live token with no recorded grant is refused (RFC 6749
    // §6): there is nothing to bound its scopes by, and no default is assumed.
    let mut scopes: Option<(Vec<String>, Vec<String>)> = None;
    let mut pre_lifetime_expiry = None;
    if let Some(live) = &current {
        if live
            .client_id
            .as_deref()
            .is_some_and(|owner| owner != client_id)
        {
            return Err(invalid_grant("Refresh token was not issued to this client"));
        }
        // No recorded grant: a direct sign-in made by this client (native apps sign in with a
        // code or passkey and hold the refresh token, with no authorization request). Its
        // session names the client, which binds it; with no scopes recorded, the grant is the
        // standard OpenID scopes the client is registered for, never more. A session of no client
        // (the hosted sign-in) is nobody's to redeem here.
        let granted = match grant {
            Some(info) => info.scopes,
            None if live.client_id.as_deref() == Some(client_id.as_str()) => {
                direct_sign_in_scopes(&client)
            }
            None => return Err(invalid_grant("Refresh token is not bound to a client")),
        };
        let effective = match req.scope.as_deref() {
            Some(requested) => {
                let mut asked: Vec<String> = Vec::new();
                for scope in requested.split_whitespace() {
                    if !granted.iter().any(|s| s == scope) {
                        return Err(token_error(
                            StatusCode::BAD_REQUEST,
                            "invalid_scope",
                            Some("Requested scope exceeds the original grant"),
                        ));
                    }
                    if !asked.iter().any(|s| s == scope) {
                        asked.push(scope.to_string());
                    }
                }
                if asked.is_empty() {
                    granted.clone()
                } else {
                    asked
                }
            }
            None => granted.clone(),
        };
        pre_lifetime_expiry = live.refreshed_expiry(Utc::now(), live.lifetime());
        scopes = Some((granted, effective));
    }

    // Claim the token: one transaction, so of concurrent requests with the same token exactly
    // one rotates; a spent token being presented again revokes the whole family, as `/refresh`.
    // The new token's grant is recorded first, so a client never holds a token with no grant.
    let new_refresh_token = state.jwt_service.create_refresh_token();
    let new_refresh_hash = JwtService::hash_refresh_token(&new_refresh_token);
    let mut new_grant_recorded = false;
    if let (true, Some((granted, _)), Some(user_id)) = (
        client.rotate_refresh_tokens,
        &scopes,
        current.as_ref().map(|s| s.user_id),
    ) {
        let now = Utc::now();
        let info = TokenInfo {
            token_hash: new_refresh_hash.clone(),
            token_type: TokenType::Refresh,
            client_id: client_id.clone(),
            user_id,
            scopes: granted.clone(),
            created_at: now,
            expires_at: pre_lifetime_expiry
                .unwrap_or_else(|| state.jwt_service.refresh_token_expiry()),
            revoked: false,
        };
        state
            .storage
            .tokens()
            .create(&info)
            .await
            .map_err(|_| server_error())?;
        new_grant_recorded = true;
    }
    // Taken before the claim, which stamps the new expiry from its own clock.
    let refreshed_at = Utc::now();
    let outcome = state
        .storage
        .sessions()
        .rotate_refresh(
            &refresh_token_hash,
            RefreshRotation {
                new_refresh_hash: new_refresh_hash.clone(),
            },
        )
        .await
        .map_err(|e| {
            tracing::error!("Failed to rotate refresh token: {}", e);
            server_error()
        })?;
    let (session, rotated) = match outcome {
        RefreshRotationOutcome::Rotated(session) => (session, true),
        RefreshRotationOutcome::Extended(session) => (session, false),
        RefreshRotationOutcome::Invalid => return Err(invalid_grant("Invalid refresh token")),
        RefreshRotationOutcome::ReuseDetected {
            session_id,
            family_id,
        } => {
            tracing::warn!(
                session_id = %session_id,
                family_id = ?family_id,
                "Spent refresh token replayed at the token endpoint, token family revoked"
            );
            return Err(invalid_grant("Invalid refresh token"));
        }
        RefreshRotationOutcome::Revoked { session_id } => {
            tracing::warn!(
                session_id = %session_id,
                "Revoked session used at the token endpoint, possible replay"
            );
            return Err(invalid_grant("Refresh token has been revoked"));
        }
        RefreshRotationOutcome::Expired => return Err(invalid_grant("Refresh token expired")),
    };
    let Some((granted_scopes, token_scopes)) = scopes else {
        return Err(invalid_grant("Invalid refresh token"));
    };
    let new_expires_at = session.expires_at;
    let absolute_deadline = session.absolute_deadline(session.lifetime());

    // Get user
    let user = state
        .storage
        .users()
        .get(session.user_id)
        .await
        .map_err(|_| {
            token_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "server_error",
                Some("Internal error"),
            )
        })?
        .ok_or_else(|| {
            token_error(
                StatusCode::BAD_REQUEST,
                "invalid_grant",
                Some("User not found"),
            )
        })?;
    // A suspended or deleted account gets no new access token (same refusal as the
    // auth middleware); the suspension itself revokes the sessions.
    let user = super::ensure_user_active(user)
        .map_err(|e| token_error(e.status(), super::ACCOUNT_SUSPENDED, None))?;

    // Generate new access token with full claims
    let phone_ref = user.phone.as_deref();

    // Resolve RBAC claims — preserve org context from session (Gap 7)
    let session_org_id = session.org_id;
    let session_org_type = session.org_type.as_deref();
    let binding = SessionBinding::of_session(&session);
    let lullaby_claims = resolve_rbac_claims(
        state,
        user.id,
        &binding,
        session_org_id,
        session_org_type,
        &client_id,
    )
    .await;

    // The refreshed token keeps how the session was signed in.
    let access_token = state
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
            Some(&client_id),
            session.id,
            session.assurance.acr.as_deref(),
            &session.assurance.amr,
            session.assurance.auth_time_secs(),
        )
        .map_err(|_| {
            token_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "server_error",
                Some("Failed to create token"),
            )
        })?;

    // Store new access token info; its scopes are the original grant, or what was asked of it.
    let now = Utc::now();
    let access_token_hash = JwtService::hash_refresh_token(&access_token);
    let access_token_info = TokenInfo {
        token_hash: access_token_hash,
        token_type: TokenType::Access,
        client_id: client_id.clone(),
        user_id: user.id,
        scopes: token_scopes.clone(),
        created_at: now,
        expires_at: now + Duration::seconds(state.config.jwt.access_token_ttl_secs as i64),
        revoked: false,
    };
    let _ = state.storage.tokens().create(&access_token_info).await;

    // Generate new ID token if openid scope
    let id_token = if token_scopes.contains(&scopes::OPENID.to_string()) {
        let at_hash = lullaby_core::keys::compute_at_hash(&access_token);

        let claims = IdTokenClaims {
            iss: state.config.jwt.issuer.clone(),
            sub: user.id.to_string(),
            aud: client_id.clone(),
            exp: (now + Duration::seconds(state.config.jwt.access_token_ttl_secs as i64))
                .timestamp(),
            iat: now.timestamp(),
            auth_time: session.assurance.auth_time_secs(),
            amr: session.assurance.amr.clone(),
            acr: session.assurance.acr.clone(),
            nonce: None,
            at_hash: Some(at_hash),
            sid: Some(session.id.to_string()),
            name: if token_scopes.contains(&scopes::PROFILE.to_string()) {
                user.name.clone()
            } else {
                None
            },
            picture: if token_scopes.contains(&scopes::PROFILE.to_string()) {
                user.avatar_url.clone()
            } else {
                None
            },
            email: if token_scopes.contains(&scopes::EMAIL.to_string()) {
                Some(user.email.clone())
            } else {
                None
            },
            email_verified: if token_scopes.contains(&scopes::EMAIL.to_string()) {
                Some(user.email_verified)
            } else {
                None
            },
        };

        state.key_ring.sign_claims(&claims).ok()
    } else {
        None
    };

    // ── Refresh token handling: the client's `rotate_refresh_tokens` setting ──
    // Rotating (the default): a new refresh token on every refresh. Non-rotating: one refresh
    // token for the session's life, for a client that keeps its tokens server-side (a BFF in an
    // encrypted httpOnly cookie), where rotation adds little and races between concurrent
    // requests sign people out. The claim above already did the session's side of either.
    let rotates = rotated;
    let response_refresh_token = if rotated {
        if !new_grant_recorded {
            // The client's setting changed while the request ran: record the grant now.
            let info = TokenInfo {
                token_hash: new_refresh_hash,
                token_type: TokenType::Refresh,
                client_id: client_id.clone(),
                user_id: user.id,
                scopes: granted_scopes,
                created_at: now,
                expires_at: new_expires_at,
                revoked: false,
            };
            state
                .storage
                .tokens()
                .create(&info)
                .await
                .map_err(|_| server_error())?;
        }
        // The spent token's record stops answering as active; replaying it hits the reuse check.
        if let Err(e) = state.storage.tokens().revoke(&refresh_token_hash).await {
            tracing::warn!(
                "Failed to revoke the record of a rotated refresh token: {}",
                e
            );
        }
        tracing::info!(
            user_id = %user.id,
            client_id = %client_id,
            "Tokens refreshed (refresh token rotated)"
        );
        Some(new_refresh_token)
    } else {
        tracing::info!(
            user_id = %user.id,
            client_id = %client_id,
            "Tokens refreshed (no rotation, session extended)"
        );
        // Don't send a new refresh_token: the client keeps the existing one.
        None
    };
    let response_scope = Some(token_scopes.join(" "));

    // Audit: record token refresh
    let audit = lullaby_common::AuditLog::new(user.id, lullaby_common::AuditAction::TokenIssued)
        .with_details(&format!(
            "grant: refresh_token, client_id: {}, rotated: {}",
            client_id, rotates
        ));
    let _ = state.storage.audit().record_audit(&audit).await;

    Ok(Json(TokenResponse {
        access_token,
        token_type: "Bearer".to_string(),
        expires_in: state.config.jwt.access_token_ttl_secs,
        refresh_token: response_refresh_token,
        id_token,
        scope: response_scope,
        refresh_inactivity_expires_in: Some(
            (new_expires_at - refreshed_at).num_seconds().max(0) as u64
        ),
        refresh_absolute_expires_at: Some(absolute_deadline),
        session_id: Some(session.id.to_string()),
    }))
}

/// The scopes of a refresh token that came from a direct sign-in by `client`, which records
/// none: the standard OpenID scopes (and `offline_access`) that the client is registered for.
fn direct_sign_in_scopes(client: &lullaby_common::OAuthClient) -> Vec<String> {
    [
        scopes::OPENID,
        scopes::PROFILE,
        scopes::EMAIL,
        scopes::OFFLINE_ACCESS,
    ]
    .into_iter()
    .filter(|s| client.scopes.iter().any(|c| c == s))
    .map(String::from)
    .collect()
}

fn extract_client_credentials(
    headers: &HeaderMap,
    req: &TokenRequest,
) -> Result<(String, Option<String>), (StatusCode, Json<TokenErrorResponse>)> {
    // Try Basic auth header first
    if let Some(auth) = headers.get(AUTHORIZATION) {
        if let Ok(auth_str) = auth.to_str() {
            if let Some(encoded) = auth_str.strip_prefix("Basic ") {
                if let Ok(decoded) = base64_decode(encoded) {
                    if let Ok(decoded_str) = String::from_utf8(decoded) {
                        if let Some((id, secret)) = decoded_str.split_once(':') {
                            return Ok((id.to_string(), Some(secret.to_string())));
                        }
                    }
                }
            }
        }
    }

    // Fall back to request body
    let client_id = req.client_id.clone().ok_or_else(|| {
        token_error(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            Some("client_id is required"),
        )
    })?;

    Ok((client_id, req.client_secret.clone()))
}

pub(super) fn token_error(
    status: StatusCode,
    error: &str,
    description: Option<&str>,
) -> (StatusCode, Json<TokenErrorResponse>) {
    (
        status,
        Json(TokenErrorResponse {
            error: error.to_string(),
            error_description: description.map(String::from),
        }),
    )
}

/// Resolve RBAC claims for a user: global roles, tenants and, with an org context, its
/// permissions, plus the client's JWT template claims. One implementation for every login path:
/// `super::claims`.
async fn resolve_rbac_claims(
    state: &AppState,
    user_id: uuid::Uuid,
    binding: &SessionBinding,
    org_id: Option<uuid::Uuid>,
    org_type_hint: Option<&str>,
    client_id: &str,
) -> Option<LullabyClaims> {
    super::claims::build_lullaby_claims_for_session(
        state,
        &super::claims::ClaimsRequest::new(user_id, binding)
            .org(org_id, org_type_hint)
            .client(Some(client_id)),
    )
    .await
}

/// Standard base64, padded or not (the shared lenient decoder).
fn base64_decode(input: &str) -> Result<Vec<u8>, ()> {
    lullaby_common::b64::decode_standard_lenient(input).map_err(|_| ())
}

#[cfg(test)]
mod tests {
    use super::{extract_client_credentials, TokenRequest};
    use axum::http::{header::AUTHORIZATION, HeaderMap, HeaderValue};

    fn empty_request() -> TokenRequest {
        serde_json::from_value(serde_json::json!({"grant_type": "client_credentials"}))
            .expect("a request with only a grant type")
    }

    /// Characterization (‡): the Basic-auth decoder accepts padded and unpadded
    /// base64, as the hand-written one did. Ids of every length mod 3 cover all three padding
    /// shapes.
    #[test]
    fn basic_auth_unpadded_still_accepted() {
        use base64::Engine;
        for id in [
            "a",
            "ab",
            "abc",
            "abcd",
            "machine-client",
            "m2m_0123456789abcdef",
        ] {
            let raw = format!("{id}:s3cret/with+chars=");
            for engine in [
                base64::engine::general_purpose::STANDARD,
                base64::engine::general_purpose::STANDARD_NO_PAD,
            ] {
                let mut headers = HeaderMap::new();
                headers.insert(
                    AUTHORIZATION,
                    HeaderValue::from_str(&format!("Basic {}", engine.encode(&raw))).unwrap(),
                );
                let (got_id, got_secret) =
                    extract_client_credentials(&headers, &empty_request()).expect("credentials");
                assert_eq!(got_id, id);
                assert_eq!(got_secret.as_deref(), Some("s3cret/with+chars="));
            }
        }
        // Not base64 at all: ignored, so the (missing) body client id is what fails.
        let mut headers = HeaderMap::new();
        headers.insert(
            AUTHORIZATION,
            HeaderValue::from_static("Basic !!!not-base64!!!"),
        );
        assert!(extract_client_credentials(&headers, &empty_request()).is_err());
    }
}
