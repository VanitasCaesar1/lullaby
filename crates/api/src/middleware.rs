use axum::{
    extract::{Request, State},
    http::StatusCode,
    middleware::Next,
    response::Response,
};
use lullaby_core::JwtService;
use uuid::Uuid;

use crate::sso_binding::SessionBinding;
use crate::AppState;

/// The `403` every token-authenticated route sends for a suspended account.
fn account_suspended() -> Response {
    use axum::response::IntoResponse;
    crate::error::ApiError::from_code(
        crate::error::ErrorCode::AccountSuspended,
        "This account is suspended",
    )
    .into_response()
}

/// `401 invalid_access_token`: the one answer to a bearer token that is missing, invalid, or no
/// longer backed by a live account and session.
fn invalid_access_token() -> crate::error::ApiError {
    crate::error::ApiError::from_code(
        crate::error::ErrorCode::InvalidAccessToken,
        "The access token is missing, invalid or no longer valid",
    )
}

/// `401 session_binding_mismatch`: the request's device fingerprint is not one of the session's.
fn session_binding_mismatch() -> crate::error::ApiError {
    crate::error::ApiError::from_code(
        crate::error::ErrorCode::SessionBindingMismatch,
        "This session is not bound to this device",
    )
}

/// What [`bearer_checks`] needs from the request, taken before any `await` (a `&Request` is not
/// `Send`, so it cannot be held across one).
struct RequestFacts {
    method: axum::http::Method,
    loggable_path: String,
    /// Allowlist: the only actions an impersonation token may perform.
    impersonation_safe: bool,
}

impl RequestFacts {
    fn of(request: &Request) -> Self {
        let method = request.method().clone();
        let path = request.uri().path();
        let impersonation_safe = method == axum::http::Method::GET
            || method == axum::http::Method::HEAD
            || method == axum::http::Method::OPTIONS
            || path == "/userinfo"
            || path == "/account/sessions";
        Self {
            method,
            loggable_path: crate::security_headers::loggable_path(request),
            impersonation_safe,
        }
    }
}

/// For an impersonation token (`act` or the legacy `impersonator_id`), `401` unless its
/// impersonation session is open ([`crate::handlers::impersonate::impersonation_is_live`]);
/// `500` when the lookup fails. Any other token passes.
async fn require_live_impersonation(
    state: &AppState,
    claims: &lullaby_core::Claims,
) -> Result<(), crate::error::ApiError> {
    use crate::handlers::impersonate::{impersonation_is_live, is_impersonation};
    if !is_impersonation(claims) {
        return Ok(());
    }
    match impersonation_is_live(state, claims).await {
        Ok(true) => Ok(()),
        Ok(false) => Err(crate::error::ApiError::from_code(
            crate::error::ErrorCode::InvalidAccessToken,
            "The impersonation session has ended",
        )),
        Err(e) => {
            tracing::error!(error = %e, "Impersonation session lookup failed");
            Err(crate::error::ApiError::internal())
        }
    }
}

/// Where a verified user access token stands: the token's account and session are live, or the
/// account is suspended. A dead token (unknown or deleted account; missing, foreign, revoked or
/// expired session; ended impersonation) is `Err(401)`.
pub(crate) enum TokenStanding {
    /// The user, and the binding of the session the token is bound to (none for a token with no
    /// session, such as an impersonation token).
    Live(Box<lullaby_common::User>, SessionBinding),
    /// The token is otherwise live but its account is suspended.
    Suspended,
}

/// The revocation and account checks every consumer of a user's access token shares, after the
/// signature and claims verified: the account still exists and is not deleted or merged, the
/// session the token is bound to (`sid`) is the user's and is neither revoked nor expired, an
/// impersonation token's impersonation session is still open, and then whether the account is
/// suspended. The bearer routes (`auth_middleware`, `admin_middleware`, `/userinfo`) and token
/// introspection all run it, so a revoked session stops its access tokens everywhere at once.
///
/// - `Err(401)`: the user is unknown or deleted, the session is missing, foreign, revoked or
///   expired, or the impersonation session has ended.
/// - `Err(500)`: a lookup failed (nothing is let through).
pub(crate) async fn token_standing(
    state: &AppState,
    claims: &lullaby_core::Claims,
    user_id: Uuid,
) -> Result<TokenStanding, crate::error::ApiError> {
    // JWTs remain cryptographically valid until expiry. Consult the identity
    // tombstone on every authenticated request so a final deletion cannot
    // continue through account APIs with an already-issued access token.
    let user = state
        .storage
        .users()
        .get(user_id)
        .await
        .map_err(|_| crate::error::ApiError::internal())?
        .ok_or_else(invalid_access_token)?;
    if user.status.is_retired() {
        return Err(invalid_access_token());
    }

    let mut binding = SessionBinding::none();
    if let Some(session_id) = claims.sid.as_deref() {
        let session_id = Uuid::parse_str(session_id).map_err(|_| invalid_access_token())?;
        let session = state
            .storage
            .sessions()
            .get(session_id)
            .await
            .map_err(|_| crate::error::ApiError::internal())?
            .ok_or_else(invalid_access_token)?;
        if session.user_id != user_id || session.is_revoked || session.is_expired() {
            return Err(invalid_access_token());
        }
        binding = SessionBinding::of_session(&session);
    }

    // An impersonation token has no `sid`; its session is the `impersonation_sessions` row.
    // Ending or revoking it must stop the token at once, not at expiry.
    require_live_impersonation(state, claims).await?;

    // A suspended account is reported after the session check, so a session the suspension
    // revoked answers 401 and a token with no session answers 403.
    if user.status == lullaby_common::UserStatus::Suspended {
        return Ok(TokenStanding::Suspended);
    }
    Ok(TokenStanding::Live(Box::new(user), binding))
}

/// The outcome of [`bearer_checks`]: the user behind the token, or the response to send instead.
enum BearerGate {
    /// The user, and the binding of the session the token is bound to (none for a token with no
    /// session, such as an impersonation token).
    Pass(Box<lullaby_common::User>, SessionBinding),
    Respond(Response),
}

/// The checks every route that takes a user's access token shares: [`token_standing`], then an
/// impersonation token only performs read-only actions. `auth_middleware`, `admin_middleware`
/// and `userinfo_middleware` all run it, so a revoked session or an impersonation token is
/// treated the same on every bearer route.
///
/// - `401`: as [`token_standing`].
/// - `403 {"error":"account_suspended","message":...}` (as `Respond`): the account is suspended.
/// - `403`: an impersonation token on a write.
/// - `500`: a lookup failed (nothing is let through).
async fn bearer_checks(
    state: &AppState,
    request: RequestFacts,
    claims: &lullaby_core::Claims,
    user_id: Uuid,
) -> Result<BearerGate, crate::error::ApiError> {
    let (user, binding) = match token_standing(state, claims, user_id).await? {
        TokenStanding::Live(user, binding) => (user, binding),
        TokenStanding::Suspended => return Ok(BearerGate::Respond(account_suspended())),
    };

    // Impersonation guard: only allow safe read-only actions when impersonating
    if let Some(ref impersonator) = claims.impersonator_id {
        if !request.impersonation_safe {
            tracing::warn!(
                impersonator_id = %impersonator,
                user_id = %user_id,
                path = %request.loggable_path,
                method = %request.method,
                "Impersonation token blocked from non-read action"
            );
            return Err(crate::error::ApiError::from_code(
                crate::error::ErrorCode::ImpersonationReadOnly,
                "An impersonation session can only read",
            ));
        }
    }

    Ok(BearerGate::Pass(user, binding))
}

/// How a request was authenticated, put in the request extensions by `auth_middleware` and
/// `admin_middleware`. Only a browser session carries console power.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Credential {
    /// An access token in the `Authorization` header.
    Bearer,
    /// The `__Host-lullaby_session` cookie (`web_session.rs`).
    BrowserSession,
    /// A management key (`lsa_...`) on a console route (`management_keys.rs`).
    ManagementKey,
}

/// `401 {"error":"console_session_required"}`: a console route does not take a bearer token.
fn console_session_required() -> Response {
    use axum::response::IntoResponse;
    crate::error::ApiError::from_code(
        crate::error::ErrorCode::ConsoleSessionRequired,
        "A console session is required",
    )
    .into_response()
}

/// `403 {"error":"console_role_required"}`.
fn console_role_required() -> Response {
    use axum::response::IntoResponse;
    crate::error::ApiError::from_code(
        crate::error::ErrorCode::ConsoleRoleRequired,
        "Your console role is not enough for this",
    )
    .into_response()
}

/// The answer to a cookie that did not authenticate a request.
fn browser_refusal(
    error: crate::web_session::BrowserAuthError,
) -> Result<Response, crate::error::ApiError> {
    use crate::web_session::BrowserAuthError as E;
    use axum::response::IntoResponse;
    match error {
        E::NoCookie | E::Unauthorized => Err(crate::error::ApiError::from_code(
            crate::error::ErrorCode::InvalidSession,
            "The session cookie is missing or no longer valid",
        )),
        E::OriginRefused => Ok(crate::error::ApiError::from_code(
            crate::error::ErrorCode::OriginRefused,
            "The request came from an origin that is not allowed",
        )
        .into_response()),
        E::Suspended => Ok(account_suspended()),
        E::Internal => Err(crate::error::ApiError::internal()),
    }
}

/// Authenticate an account route: an access token when the request has an `Authorization`
/// header, otherwise the browser-session cookie (the Lullaby web app).
///
/// The cookie path runs the same checks as the bearer path (account exists and is not deleted,
/// session live, not suspended, inactivity erasure cancelled, email verification, session
/// binding) after the same-origin check; the enrolment-token branch is bearer only. Handlers see
/// the same `Uuid` and `Claims` extensions either way, plus [`Credential`].
pub async fn auth_middleware(
    State(state): State<AppState>,
    mut request: Request,
    next: Next,
) -> Result<Response, crate::error::ApiError> {
    if !request
        .headers()
        .contains_key(axum::http::header::AUTHORIZATION)
    {
        let method = request.method().clone();
        let headers = request.headers().clone();
        let auth =
            match crate::web_session::resolve_browser_session(&state, &method, &headers).await {
                Ok(auth) => auth,
                Err(e) => return browser_refusal(e),
            };
        let binding = SessionBinding::of_browser(&auth);
        return finish_authenticated(
            &state,
            request,
            next,
            Box::new(auth.user),
            auth.claims,
            Credential::BrowserSession,
            binding,
        )
        .await;
    }

    let auth_header = request
        .headers()
        .get("Authorization")
        .and_then(|h| h.to_str().ok());

    let token = match auth_header {
        Some(h) if h.starts_with("Bearer ") => &h[7..],
        _ => return Err(invalid_access_token()),
    };

    let claims = match state.verify_own_bearer(token).await {
        Ok(claims) => claims,
        Err(lullaby_common::Error::Storage(e)) => {
            tracing::error!(error = %e, "Access token revocation lookup failed");
            return Err(crate::error::ApiError::internal());
        }
        Err(_) => {
            // Not an access token. On the four enrollment routes it may be the enrollment token
            // a `mandatory` MFA login handed out; on any other route it is just invalid.
            let Some(factor) = crate::handlers::mfa_policy::is_enrollment_route(
                request.method(),
                request.uri().path(),
            ) else {
                return Err(invalid_access_token());
            };
            // The enrolment-only token of a refused SSO phone-code sign-in has its
            // own shape and its own store; it adds a scope the finishing handler spends.
            let sso_scope = if crate::handlers::sso_enrol::is_token(token) {
                Some(
                    crate::handlers::sso_enrol::resolve(&state, token, factor)
                        .await
                        .map_err(|_| crate::error::ApiError::internal())?
                        .ok_or_else(invalid_access_token)?,
                )
            } else {
                None
            };
            let user_id = match &sso_scope {
                Some(scope) => scope.user_id,
                None => {
                    crate::handlers::mfa_policy::resolve_enrollment_token(&state, token, factor)
                        .await
                        .map_err(|_| crate::error::ApiError::internal())?
                        .ok_or_else(invalid_access_token)?
                }
            };
            // The enrollment scope names a user without a JWT: load them and refuse an account
            // that was suspended or deleted after the login that issued it.
            let user = state
                .storage
                .users()
                .get(user_id)
                .await
                .map_err(|_| crate::error::ApiError::internal())?
                .ok_or_else(invalid_access_token)?;
            match user.status {
                lullaby_common::UserStatus::Active => {}
                lullaby_common::UserStatus::Suspended => return Ok(account_suspended()),
                lullaby_common::UserStatus::Deleted | lullaby_common::UserStatus::Merged => {
                    return Err(invalid_access_token())
                }
            }
            request.extensions_mut().insert(user_id);
            if let Some(scope) = sso_scope {
                request.extensions_mut().insert(scope);
            }
            return Ok(next.run(request).await);
        }
    };

    // An organization machine app's token has `sub = m2m:<client id>` and its own issuer, so
    // `verify_access_token` refused it above; this is the second line.
    if is_m2m_subject(&claims.sub) {
        return Err(crate::error::ApiError::from_code(
            crate::error::ErrorCode::InvalidAccessToken,
            "A machine token cannot call this route",
        ));
    }
    let user_id = Uuid::parse_str(&claims.sub).map_err(|_| invalid_access_token())?;
    let (user, binding) =
        match bearer_checks(&state, RequestFacts::of(&request), &claims, user_id).await? {
            BearerGate::Pass(user, binding) => (user, binding),
            BearerGate::Respond(response) => return Ok(response),
        };
    finish_authenticated(
        &state,
        request,
        next,
        user,
        claims,
        Credential::Bearer,
        binding,
    )
    .await
}

/// What every authenticated account request goes through once its credential is verified and
/// the account and session are known to be live: the inactivity-erasure cancel, email
/// verification, session binding, and then the handler.
async fn finish_authenticated(
    state: &AppState,
    mut request: Request,
    next: Next,
    user: Box<lullaby_common::User>,
    claims: lullaby_core::Claims,
    credential: Credential,
    binding: SessionBinding,
) -> Result<Response, crate::error::ApiError> {
    let user_id = user.id;

    // A session bound to an organization's IdP: deny by default. The declared
    // route-policy table decides, by the matched route template and the method; a route with no
    // declaration, or with no matched path, is refused. First, before anything is read or
    // changed for this request.
    if binding.is_bound() {
        use axum::response::IntoResponse;
        let matched = request
            .extensions()
            .get::<axum::extract::MatchedPath>()
            .map(|m| m.as_str().to_string());
        if let Err(refusal) = crate::sso_binding::check(
            &binding,
            request.method(),
            matched.as_deref(),
            request.uri().path(),
        ) {
            tracing::warn!(user_id = %user_id, "SSO-bound session refused by the route policy");
            return Ok(refusal.into_response());
        }
    }

    // An account with an open inactivity erasure job (users.erasure_pending) is in use again:
    // cancel the job. One UPDATE, and only for flagged accounts. An administrator acting as the
    // user is not the user. Failing closed: if the cancel cannot be written, refuse the request
    // rather than let the erasure proceed against an active account.
    if user.erasure_pending && claims.impersonator_id.is_none() {
        match state
            .storage
            .erasure()
            .cancel_pending_erasure(user_id)
            .await
        {
            Ok(cancelled) if !cancelled.is_empty() => {
                crate::handlers::retention_admin::record_activity_cancel(
                    &state.storage,
                    user_id,
                    &cancelled,
                )
                .await;
            }
            Ok(_) => {}
            Err(e) => {
                tracing::error!(user_id = %user_id, error = %e, "Failed to cancel pending erasure");
                return Err(crate::error::ApiError::from_code(
                    crate::error::ErrorCode::TemporarilyUnavailable,
                    "Temporarily unavailable",
                ));
            }
        }
    }

    // Enforce email verification if configured
    if state.config.security.require_email_verification
        && !user.email_verified
        && !user.is_phone_only()
    {
        return Err(crate::error::ApiError::from_code(
            crate::error::ErrorCode::EmailNotVerified,
            "Verify your email address to continue",
        ));
    }

    // Session binding: verify device fingerprint if enabled
    if state.config.security.enforce_session_binding {
        let fingerprint = request
            .headers()
            .get("X-Device-Fingerprint")
            .and_then(|h| h.to_str().ok());
        match fingerprint {
            Some(fp) => {
                // Single indexed query instead of fetching all sessions
                let has_match = state
                    .storage
                    .sessions()
                    .has_session_with_fingerprint(user_id, fp)
                    .await
                    .unwrap_or(false);
                if !has_match {
                    tracing::warn!(user_id = %user_id, "Session binding mismatch — rejecting request");
                    return Err(session_binding_mismatch());
                }
            }
            None => {
                // Fingerprint header missing but session binding is enforced — reject
                tracing::warn!(user_id = %user_id, "Session binding enforced but X-Device-Fingerprint header missing");
                return Err(session_binding_mismatch());
            }
        }
    }

    let second_factor_used =
        crate::handlers::console_guard::signed_in_with_second_factor(&claims.amr);
    // Add user_id, the claims and how they were proven to request extensions
    request.extensions_mut().insert(user_id);
    request.extensions_mut().insert(claims);
    request.extensions_mut().insert(credential);
    request.extensions_mut().insert(binding);

    let browser = credential == Credential::BrowserSession;
    let headers = request.headers().clone();
    Ok(crate::sso_binding::SSO_BINDING
        .scope(
            binding,
            crate::handlers::console_guard::BROWSER_SESSION.scope(
                browser,
                crate::handlers::console_guard::SECOND_FACTOR_USED.scope(
                    browser && second_factor_used,
                    crate::handlers::console_audit::REQUEST_HEADERS
                        .scope(headers, next.run(request)),
                ),
            ),
        )
        .await)
}

/// Console middleware: the browser session of an account that holds a console role.
///
/// A `Bearer lsa_...` management key takes its own path (`management_keys::serve`, documented
/// there). Otherwise the order, each step answering and stopping at the first failure
/// (site/content/docs/operations/admin-console.mdx): any other `Authorization` header (`401
/// console_session_required`, the cookie is not consulted); the cookie, the same-origin check, the
/// live session and the account (`401`, `403 origin_refused`, `403 account_suspended`); the console
/// role the matched route needs (`403 console_role_required`); the admin MFA rule (`403
/// admin_mfa_required` without a factor, `403 admin_mfa_sign_in_required` when the session's
/// sign-in did not use one). A route layer then asks for the step-up proof (`403
/// step_up_required`), so a refused caller never spends one. An impersonation token is a bearer, so
/// it never gets here.
pub async fn admin_middleware(
    State(state): State<AppState>,
    mut request: Request,
    next: Next,
) -> Result<Response, crate::error::ApiError> {
    // A management key is the one bearer a console route takes (`management_keys.rs`).
    let key = request
        .headers()
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|h| h.to_str().ok())
        .and_then(|h| h.strip_prefix("Bearer "))
        .map(str::trim)
        .filter(|t| crate::management_keys::is_management_key(t))
        .map(str::to_string);
    if let Some(token) = key {
        return Ok(crate::management_keys::serve(state, token, request, next).await);
    }
    if request
        .headers()
        .contains_key(axum::http::header::AUTHORIZATION)
    {
        tracing::warn!(
            path = %crate::security_headers::loggable_path(&request),
            "Bearer token refused on a console route"
        );
        return Ok(console_session_required());
    }
    let method = request.method().clone();
    let headers = request.headers().clone();
    let matched = request
        .extensions()
        .get::<axum::extract::MatchedPath>()
        .map(|m| m.as_str().to_string());
    let auth = match crate::web_session::resolve_browser_session(&state, &method, &headers).await {
        Ok(auth) => auth,
        Err(e) => return browser_refusal(e),
    };
    let user_id = auth.user.id;

    // A session signed in through an organization's IdP never has console power, whatever the
    // account holds and whatever `ADMIN_MFA_REQUIRED` says.
    let binding = SessionBinding::of_browser(&auth);
    if binding.is_bound() {
        use axum::response::IntoResponse;
        tracing::warn!(user_id = %user_id, "SSO-bound session refused on a console route");
        return Ok(crate::sso_binding::org_bound().into_response());
    }

    let allowed =
        crate::handlers::console_guard::required_console_role(&method, matched.as_deref())
            .is_some_and(|needed| auth.user.console_role() >= Some(needed));
    if !allowed {
        tracing::warn!(user_id = %user_id, "Non-admin attempted admin access");
        return Ok(console_role_required());
    }
    // An administrator needs a second factor, used at this session's sign-in. The enrolment and
    // account routes are not behind this middleware, so one without a factor can still set one
    // up (see `console_guard`).
    if let Some(refusal) =
        crate::handlers::console_guard::admin_mfa_refusal(&state, &auth.user, &auth.claims.amr)
    {
        tracing::warn!(user_id = %user_id, "Administrator without a second factor at sign-in refused");
        return Ok(refusal);
    }

    let second_factor_used =
        crate::handlers::console_guard::signed_in_with_second_factor(&auth.claims.amr);
    request.extensions_mut().insert(user_id);
    request.extensions_mut().insert(auth.claims);
    request.extensions_mut().insert(Credential::BrowserSession);
    request.extensions_mut().insert(binding);
    Ok(crate::sso_binding::SSO_BINDING
        .scope(
            binding,
            crate::handlers::console_guard::BROWSER_SESSION.scope(
                true,
                crate::handlers::console_guard::SECOND_FACTOR_USED.scope(
                    second_factor_used,
                    crate::handlers::console_audit::REQUEST_HEADERS
                        .scope(headers, next.run(request)),
                ),
            ),
        )
        .await)
}

/// The same-origin check for every `/setup/*` request, `GET` included, the two public sign-in
/// routes (which lead to the cookie) and `DELETE /setup/session` (which ends it): the portal's
/// cookie is `SameSite=Strict`, and this is the second line (`web_session::origin_allows`, as the
/// console applies it to every cookie request). It wraps the whole `/setup` router.
pub async fn setup_origin_layer(
    State(state): State<AppState>,
    request: Request,
    next: Next,
) -> Response {
    use axum::response::IntoResponse;
    let origin = match crate::web_session::issuer_origin(&state.config.jwt.issuer) {
        Ok(origin) => origin,
        Err(e) => return crate::error::ApiError::internal_from(e).into_response(),
    };
    if !crate::web_session::origin_allows(request.method(), request.headers(), &origin) {
        tracing::warn!(
            path = %crate::security_headers::loggable_path(&request),
            "Cross-origin setup request refused"
        );
        return crate::error::ApiError::from_code(
            crate::error::ErrorCode::OriginRefused,
            "The request came from an origin that is not allowed",
        )
        .into_response();
    }
    next.run(request).await
}

/// The portal-session middleware (`RouteClass::Setup`, past the two public sign-in routes).
///
/// It reads only the `__Host-lullaby_setup` cookie and refuses any `Authorization` header
/// (`401 setup_session_required`; a Lullaby token never opens a portal route, and the cookie never
/// opens anything else, because no other middleware reads its name). It loads the session **and
/// its link on every request**: a revoked, expired or completed link is `401
/// setup_link_unavailable`; a lock does not end a session. It checks the route's intent against
/// the link's, touches `last_used_at`, scopes the request's headers for the audit helpers (as
/// `auth_middleware` and `admin_middleware` do, so a core's audit row carries the address) and
/// inserts [`SetupContext`](crate::handlers::setup_portal::SetupContext).
pub async fn setup_middleware(
    State(state): State<AppState>,
    mut request: Request,
    next: Next,
) -> Response {
    use crate::handlers::setup_portal::{required_intent, SetupContext};
    use axum::response::IntoResponse;
    let session_required = || {
        crate::error::ApiError::from_code(
            crate::error::ErrorCode::SetupSessionRequired,
            "Open the setup link again to continue",
        )
        .into_response()
    };
    if request
        .headers()
        .contains_key(axum::http::header::AUTHORIZATION)
    {
        return session_required();
    }
    let Some(secret) =
        crate::cookies::cookie_value(request.headers(), crate::cookies::SETUP_COOKIE)
            .filter(|s| !s.is_empty() && s.len() <= 200)
    else {
        return session_required();
    };
    let found = state
        .storage
        .setup_links()
        .find_session(&JwtService::hash_refresh_token(&secret))
        .await;
    let (session, link) = match found {
        Ok(Some(found)) => found,
        Ok(None) => return session_required(),
        Err(e) => return crate::error::ApiError::from(e).into_response(),
    };
    if !link.is_live(chrono::Utc::now()) {
        // A session of a revoked, expired or completed link: `401`, where the public routes
        // answer a link that is gone with `410`.
        return crate::error::ApiError::from_code(
            crate::error::ErrorCode::SetupLinkUnavailable,
            "This setup link is no longer available",
        )
        .into_response();
    }
    if let Some(intent) = required_intent(request.uri().path()) {
        if !link.has_intent(intent) {
            return crate::error::ApiError::from_code(
                crate::error::ErrorCode::IntentNotAllowed,
                "This setup link does not allow that step",
            )
            .into_response();
        }
    }
    if let Err(e) = state.storage.setup_links().touch_session(session.id).await {
        return crate::error::ApiError::from(e).into_response();
    }
    let fresh = session
        .fresh_until
        .is_some_and(|until| until > chrono::Utc::now());
    request.extensions_mut().insert(SetupContext {
        link_id: link.id,
        org_id: link.organization_id,
        session_id: session.id,
        intents: link.intents.clone(),
        fresh,
    });
    let headers = request.headers().clone();
    crate::handlers::console_audit::REQUEST_HEADERS
        .scope(headers, next.run(request))
        .await
}

/// Authenticate `GET /userinfo`: a user's access token in the `Authorization` header, with the
/// same revocation and account checks as the account routes ([`bearer_checks`]), so a revoked
/// session's access token is refused here at once rather than at its expiry. Puts the user id
/// and the token's scopes in the request extensions.
pub async fn userinfo_middleware(
    State(state): State<AppState>,
    mut request: Request,
    next: Next,
) -> Result<Response, StatusCode> {
    let auth_header = request
        .headers()
        .get("Authorization")
        .and_then(|h| h.to_str().ok());

    let token = match auth_header {
        Some(h) if h.starts_with("Bearer ") => &h[7..],
        _ => return Err(StatusCode::UNAUTHORIZED),
    };

    // The signature and claims; the revocation check is the record read below, which also
    // carries the token's scopes.
    let claims = state
        .verify_bearer_signature(token)
        .await
        .map_err(|_| StatusCode::UNAUTHORIZED)?;

    if is_m2m_subject(&claims.sub) {
        return Err(StatusCode::UNAUTHORIZED);
    }
    let user_id = Uuid::parse_str(&claims.sub).map_err(|_| StatusCode::UNAUTHORIZED)?;
    let token = token.to_string();
    match bearer_checks(&state, RequestFacts::of(&request), &claims, user_id)
        .await
        .map_err(|e| e.status())?
    {
        BearerGate::Pass(..) => {}
        BearerGate::Respond(response) => return Ok(response),
    }

    // The stored record of an OAuth access token carries its scopes, and says whether the token
    // itself was revoked (`POST /token/revoke` with the access token): the same check
    // `AppState::verify_bearer` runs on every other route. A token issued outside the OAuth flows
    // has no record (until it is revoked) and gets the default scopes.
    let token_hash = JwtService::hash_refresh_token(&token);
    let record = state
        .storage
        .tokens()
        .get(&token_hash)
        .await
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    if record.as_ref().is_some_and(|info| !info.is_active()) {
        return Err(StatusCode::UNAUTHORIZED);
    }
    let scopes = record.map(|info| info.scopes).unwrap_or_else(|| {
        vec![
            "openid".to_string(),
            "profile".to_string(),
            "email".to_string(),
        ]
    });

    // Add user_id and scopes to request extensions
    request.extensions_mut().insert(user_id);
    request.extensions_mut().insert(scopes);

    Ok(next.run(request).await)
}

// ---------------------------------------------------------------------------------------------
// Service (machine client) authentication: `/internal/*`
// ---------------------------------------------------------------------------------------------

/// Scope that lets a machine client erase an identity (`POST /internal/users/:id/erase`).
pub const SCOPE_INTERNAL_ERASE: &str = "internal:erase";
/// Scope that lets a machine client read an erasure proof (`GET /internal/users/:id/erasure`).
pub const SCOPE_INTERNAL_READ: &str = "internal:read";
/// Scope that lets a machine client spend a step-up proof (`POST /internal/step-up/consume`).
pub const SCOPE_INTERNAL_STEP_UP: &str = "internal:step_up";
/// Scope that lets a machine client read a person's profile (`GET /internal/users/:id`).
pub const SCOPE_USERS_READ: &str = "users:read";
/// Scope that lets a machine client read memberships (`GET /internal/users/:id/memberships`,
/// `POST /internal/users/memberships/bulk`). [`SCOPE_DIRECTORY_WRITE`] opens them too.
pub const SCOPE_DIRECTORY_READ: &str = "directory:read";
/// Scope that lets a machine client create organizations and set or remove memberships
/// (`/internal/organizations*`), and read memberships.
pub const SCOPE_DIRECTORY_WRITE: &str = "directory:write";
/// Scope that lets a machine client grant and revoke global roles (`roles` with no
/// organization type) (`PUT /internal/users/:id/global-roles` and its bulk form).
pub const SCOPE_GLOBAL_ROLES_WRITE: &str = "global_roles:write";
/// Scope that lets a machine client ask whether an organization's API key is valid
/// (`POST /internal/api-keys/verify`).
pub const SCOPE_API_KEYS_VERIFY: &str = "api_keys:verify";
/// Scope that lets a machine client have a person's own verified address mailed a sign-in
/// link (`POST /internal/sign-in-links`).
pub const SCOPE_SIGN_IN_LINKS_SEND: &str = "sign_in_links:send";
/// Scope that lets an organization credential, or a machine client, read the event feed
/// (`GET /developer/v1/events`, `GET /internal/events`).
pub const SCOPE_EVENTS_READ: &str = "events:read";

/// Every scope a route under `/internal/*` accepts. An operator grants one to a machine client
/// (see [`is_machine_client`]) to open that route to it; no client id is special.
/// `site/content/docs/clients/machine-clients.mdx` documents each one.
pub const MACHINE_SCOPES: &[&str] = &[
    SCOPE_INTERNAL_ERASE,
    SCOPE_INTERNAL_READ,
    SCOPE_INTERNAL_STEP_UP,
    SCOPE_USERS_READ,
    SCOPE_DIRECTORY_READ,
    SCOPE_DIRECTORY_WRITE,
    SCOPE_GLOBAL_ROLES_WRITE,
    SCOPE_API_KEYS_VERIFY,
    SCOPE_SIGN_IN_LINKS_SEND,
    SCOPE_EVENTS_READ,
];

/// True for the subject of an organization machine app's token (`m2m:<client id>`): never a
/// person, never accepted where a user is expected.
pub fn is_m2m_subject(sub: &str) -> bool {
    sub.starts_with("m2m:")
}

/// A machine client: first-party, confidential (it proves a secret) and with no redirect URI,
/// so no person can ever sign in through it. Only such a client gets a service token.
pub fn is_machine_client(client: &lullaby_common::OAuthClient) -> bool {
    client.first_party && client.secret_hash.is_some() && client.redirect_uris.is_empty()
}

/// The client behind a request that passed [`service_middleware`], for logs and audit.
#[derive(Debug, Clone)]
pub struct ServiceClient(pub String);

/// State of [`service_middleware`]: the app and the scopes the route accepts (any one of them).
#[derive(Clone)]
pub struct ServiceAuth {
    state: AppState,
    accepted_scopes: std::sync::Arc<[&'static str]>,
}

impl ServiceAuth {
    pub fn new(state: AppState, required_scope: &'static str) -> Self {
        Self::any_of(state, &[required_scope])
    }

    /// A route that accepts any one of `scopes`. Each must be in [`MACHINE_SCOPES`], the list
    /// the operator guide documents (checked when the router is built, in debug builds).
    pub fn any_of(state: AppState, scopes: &[&'static str]) -> Self {
        debug_assert!(
            scopes.iter().all(|s| MACHINE_SCOPES.contains(s)),
            "a service route scope missing from MACHINE_SCOPES: {scopes:?}"
        );
        Self {
            state,
            accepted_scopes: std::sync::Arc::from(scopes),
        }
    }
}

/// `service_middleware(required_scope)`: let a request through only when its bearer is a
/// client-credentials access token of a machine client that holds `required_scope` (or, for a
/// route built with [`ServiceAuth::any_of`], one of its scopes). Use
/// `from_fn_with_state(ServiceAuth::new(state, scope), service_middleware)`.
///
/// Accepted when all hold, otherwise 401 (a storage failure is 503; nothing is let through):
/// - the JWT verifies (signature, issuer, expiry, `aud` in the registered audiences);
/// - `aud` is exactly one value, the id of a registered machine client, and `sub` is the nil
///   UUID: no user, no session, no impersonation, no `act` claim. A user or admin bearer has a
///   real `sub` and the audience of a client with redirect URIs, so it never qualifies;
/// - the token's record (made when the token was issued) names the same client, the nil user,
///   is an unexpired, unrevoked access token and lists `required_scope`;
/// - the client still lists `required_scope` among its allowed scopes (an administrator who
///   removes the scope from the client cuts off its tokens at once).
///
/// Inserts [`ServiceClient`] into the request. Logs the client id only.
pub async fn service_middleware(
    State(auth): State<ServiceAuth>,
    mut request: Request,
    next: Next,
) -> Result<Response, crate::error::ApiError> {
    let state = &auth.state;
    let token = match request
        .headers()
        .get("Authorization")
        .and_then(|h| h.to_str().ok())
    {
        Some(h) if h.starts_with("Bearer ") => &h[7..],
        _ => return Err(invalid_access_token()),
    };
    // The signature and claims; the token's record, read below, is the revocation check.
    let claims = state
        .verify_bearer_signature(token)
        .await
        .map_err(|_| invalid_access_token())?;

    let machine_sub = Uuid::parse_str(&claims.sub).is_ok_and(|id| id.is_nil());
    let client_id = match claims.aud.as_deref() {
        Some([one]) => one.as_str(),
        _ => return Err(invalid_access_token()),
    };
    if !machine_sub
        || claims.sid.is_some()
        || claims.act.is_some()
        || claims.impersonator_id.is_some()
    {
        return Err(invalid_access_token());
    }

    let unavailable = |what: &str, e: lullaby_common::Error| {
        tracing::error!(error = %e, step = what, "Service authentication failed closed");
        crate::error::ApiError::from_code(
            crate::error::ErrorCode::TemporarilyUnavailable,
            "Temporarily unavailable",
        )
    };
    let client = state
        .storage
        .clients()
        .get(client_id)
        .await
        .map_err(|e| unavailable("client lookup", e))?
        .filter(is_machine_client)
        .ok_or_else(invalid_access_token)?;
    let record = state
        .storage
        .tokens()
        .get(&JwtService::hash_refresh_token(token))
        .await
        .map_err(|e| unavailable("token lookup", e))?
        .ok_or_else(invalid_access_token)?;

    let held: Vec<&'static str> = auth
        .accepted_scopes
        .iter()
        .copied()
        .filter(|scope| {
            record.scopes.iter().any(|s| s == scope) && client.scopes.iter().any(|s| s == scope)
        })
        .collect();
    let allowed = record.token_type == lullaby_common::TokenType::Access
        && !record.revoked
        && record.expires_at > chrono::Utc::now()
        && record.user_id.is_nil()
        && record.client_id == client.id
        && !held.is_empty();
    if !allowed {
        tracing::warn!(client_id = %client.id, scopes = ?auth.accepted_scopes, "Service token refused");
        return Err(invalid_access_token());
    }

    request.extensions_mut().insert(ServiceClient(client.id));
    Ok(next.run(request).await)
}

// ---------------------------------------------------------------------------------------------
// Developer authentication: `/developer/v1/*`
// ---------------------------------------------------------------------------------------------

/// The developer middleware and its types (`/developer/v1/*`).
mod developer {
    use super::*;

    /// The credential a developer bearer is.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum BearerKind {
        /// Starts `lsk_`: an organization API key. Only the key check ever sees it.
        ApiKey,
        /// Anything else: an organization M2M token. Only `verify_org_m2m_token` ever sees it.
        Jwt,
    }

    /// Which credential `token` is, by its first four bytes and nothing else. There is no fallback
    /// from one kind to the other: a `lsk_` string that is not a good key is refused, never read as a
    /// token, and a string that does not start `lsk_` is never looked up as a key.
    pub fn bearer_kind(token: &str) -> BearerKind {
        if token.starts_with(lullaby_core::api_key::API_KEY_PREFIX) {
            BearerKind::ApiKey
        } else {
            BearerKind::Jwt
        }
    }

    /// Which organization credential made a developer request.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum DeveloperCredential {
        /// An API key, by the `id` column.
        ApiKey { key_id: String },
        /// A machine app, by its client id.
        MachineApp { client_id: String },
    }

    impl DeveloperCredential {
        pub fn kind(&self) -> &'static str {
            match self {
                Self::ApiKey { .. } => "api_key",
                Self::MachineApp { .. } => "machine_app",
            }
        }

        /// The credential's id: the key id or the app's client id.
        pub fn id(&self) -> &str {
            match self {
                Self::ApiKey { key_id } => key_id,
                Self::MachineApp { client_id } => client_id,
            }
        }
    }

    /// Who a `/developer/v1` request is: the organization behind the credential, the credential, and
    /// the scopes it holds right now (the credential's scopes minus any the registry retired). Inserted
    /// by [`developer_middleware`]; every `/developer/v1` handler filters by `organization_id` in SQL.
    #[derive(Debug, Clone)]
    pub struct DeveloperCaller {
        pub organization_id: Uuid,
        pub credential: DeveloperCredential,
        pub scopes: Vec<String>,
    }

    /// State of [`developer_middleware`]: the app and the one scope the route needs.
    #[derive(Clone)]
    pub struct DeveloperAuth {
        state: AppState,
        required_scope: &'static str,
    }

    impl DeveloperAuth {
        pub fn new(state: AppState, required_scope: &'static str) -> Self {
            Self {
                state,
                required_scope,
            }
        }
    }

    /// Longest bearer the key path looks at. A real key is 80 characters.
    const MAX_DEVELOPER_KEY_CHARS: usize = 200;

    fn developer_unauthorized() -> crate::error::ApiError {
        crate::error::ApiError::from_code(
            crate::error::ErrorCode::InvalidApiCredential,
            "The credential is missing, invalid, expired or revoked",
        )
    }

    fn developer_unavailable(what: &str, e: impl std::fmt::Display) -> crate::error::ApiError {
        tracing::error!(error = %e, step = what, "Developer authentication failed closed");
        crate::error::ApiError::from_code(
            crate::error::ErrorCode::TemporarilyUnavailable,
            "Temporarily unavailable",
        )
    }

    /// `developer_middleware(required_scope)`: let a request through only when its bearer is a good
    /// organization credential that holds `required_scope`. Use
    /// `from_fn_with_state(DeveloperAuth::new(state, scope), developer_middleware)`, behind
    /// `ratelimit::developer_rate_limit_middleware` (the address limit, before authentication).
    ///
    /// A bearer starting `lsk_` is an API key and goes only to the key check: the key's marker is this
    /// deployment's, its id is known, its digest matches (constant time, a dummy digest for an unknown
    /// id), it is not revoked or expired, and its organization is `active`. Any other bearer goes only
    /// to `verify_org_m2m_token`: and the token's record is an unrevoked, unexpired access token of the
    /// same client with a nil user, the app is enabled, its organization is the token's `org_id` and
    /// `active`. Every reason to refuse is the same `401 invalid_credential`; a storage failure is
    /// `503`. Then the per-credential limit (120 a minute) counts, then the scope is checked (`403
    /// insufficient_scope`).
    ///
    /// Inserts [`DeveloperCaller`]. Logs the credential's id only, never a key or a token.
    pub async fn developer_middleware(
        State(auth): State<DeveloperAuth>,
        mut request: Request,
        next: Next,
    ) -> Result<Response, Response> {
        use axum::response::IntoResponse;
        let state = &auth.state;
        let token = match request
            .headers()
            .get("Authorization")
            .and_then(|h| h.to_str().ok())
        {
            Some(h) if h.starts_with("Bearer ") => &h[7..],
            _ => return Err(developer_unauthorized().into_response()),
        };
        let caller = match bearer_kind(token) {
            BearerKind::ApiKey => authenticate_key(state, token).await,
            BearerKind::Jwt => authenticate_machine_token(state, token).await,
        }
        .map_err(IntoResponse::into_response)?;

        let bucket = format!("{}:{}", caller.credential.kind(), caller.credential.id());
        if !state
            .developer_credential_rate_limiter
            .check_shared(&state.cache, &bucket)
            .await
        {
            tracing::warn!(
                credential = caller.credential.id(),
                "Developer API credential rate limit exceeded"
            );
            return Err(crate::ratelimit::too_many(
                state.developer_credential_rate_limiter.retry_after_secs(),
            ));
        }
        if !caller.scopes.iter().any(|s| s == auth.required_scope) {
            return Err(crate::error::ApiError::from_code(
                crate::error::ErrorCode::InsufficientScope,
                "The credential does not hold the scope this route needs",
            )
            .into_response());
        }
        request.extensions_mut().insert(caller);
        Ok(next.run(request).await)
    }

    /// The key path of [`developer_middleware`].
    async fn authenticate_key(
        state: &AppState,
        token: &str,
    ) -> Result<DeveloperCaller, crate::error::ApiError> {
        use lullaby_core::api_key::{self, SecretKind};
        let parsed = if token.chars().count() > MAX_DEVELOPER_KEY_CHARS {
            None
        } else {
            api_key::parse(
                SecretKind::ApiKey,
                state.config.deployment.key_marker(),
                token,
            )
            .ok()
        };
        let parsed = parsed.ok_or_else(developer_unauthorized)?;
        let found = state
            .storage
            .org_api_keys()
            .find_for_verify(&parsed.id)
            .await
            .map_err(|e| developer_unavailable("key lookup", e))?;
        let stored: &[u8] = found
            .as_ref()
            .map(|k| k.secret_hash.as_slice())
            .unwrap_or(api_key::dummy_hash());
        let matches = api_key::digests_match(stored, &parsed.secret_hash);
        let key = found
            .filter(|k| matches && k.is_usable(chrono::Utc::now()))
            .ok_or_else(developer_unauthorized)?;
        let scopes = state
            .storage
            .developer_scopes()
            .active_among(&key.scopes)
            .await
            .map_err(|e| developer_unavailable("scope registry", e))?;
        if let Err(e) = state.storage.org_api_keys().touch(&key.id).await {
            tracing::warn!(key_id = %key.id, error = %e, "Failed to record an API key use");
        }
        Ok(DeveloperCaller {
            organization_id: key.organization_id,
            credential: DeveloperCredential::ApiKey { key_id: key.id },
            scopes,
        })
    }

    /// The token path of [`developer_middleware`].
    async fn authenticate_machine_token(
        state: &AppState,
        token: &str,
    ) -> Result<DeveloperCaller, crate::error::ApiError> {
        let claims = state
            .verify_org_m2m_bearer(token)
            .await
            .map_err(|_| developer_unauthorized())?;
        let record = state
            .storage
            .tokens()
            .get(&JwtService::hash_refresh_token(token))
            .await
            .map_err(|e| developer_unavailable("token lookup", e))?
            .ok_or_else(developer_unauthorized)?;
        let live = record.token_type == lullaby_common::TokenType::Access
            && !record.revoked
            && record.expires_at > chrono::Utc::now()
            && record.user_id.is_nil()
            && record.client_id == claims.azp
            && claims.sub == format!("m2m:{}", claims.azp);
        if !live {
            return Err(developer_unauthorized());
        }
        let app = state
            .storage
            .machine_apps()
            .app_for_developer(&claims.azp)
            .await
            .map_err(|e| developer_unavailable("app lookup", e))?
            .filter(|a| a.is_usable())
            .ok_or_else(developer_unauthorized)?;
        if claims.org_id != app.organization_id.to_string() {
            return Err(developer_unauthorized());
        }
        // What it may do now: the granted scopes the app still holds and the registry still offers.
        let held: Vec<String> = claims
            .scopes()
            .filter(|s| app.scopes.iter().any(|a| a == s))
            .map(String::from)
            .collect();
        let scopes = state
            .storage
            .developer_scopes()
            .active_among(&held)
            .await
            .map_err(|e| developer_unavailable("scope registry", e))?;
        Ok(DeveloperCaller {
            organization_id: app.organization_id,
            credential: DeveloperCredential::MachineApp {
                client_id: app.client_id,
            },
            scopes,
        })
    }

    /// The route the developer middleware tests call (test builds only): who the caller is.
    #[cfg(test)]
    pub(crate) async fn developer_test_whoami(
        axum::Extension(caller): axum::Extension<DeveloperCaller>,
    ) -> axum::Json<serde_json::Value> {
        let client_id = match &caller.credential {
            DeveloperCredential::MachineApp { client_id } => Some(client_id.clone()),
            DeveloperCredential::ApiKey { .. } => None,
        };
        axum::Json(serde_json::json!({
            "organization_id": caller.organization_id,
            "credential": caller.credential.kind(),
            "credential_id": caller.credential.id(),
            "client_id": client_id,
            "scopes": caller.scopes,
        }))
    }
}
pub use developer::*;

// ---------------------------------------------------------------------------------------------
// Tests: suspended accounts
// ---------------------------------------------------------------------------------------------

#[cfg(test)]
pub(crate) mod suspension_tests {
    //! A suspended account's valid bearer is refused by `auth_middleware`, `userinfo_middleware`
    //! and `admin_middleware` with `403 {"error":"account_suspended"}`, and suspending through
    //! `PUT /admin/users/:id/status` revokes the account's sessions and tokens.
    //! Every test here needs a user, so each returns at once when `LULLABY_TEST_DATABASE_URL`
    //! is unset.

    use axum::{
        body::Body,
        http::{header, Method, Request, StatusCode},
        Router,
    };
    use lullaby_common::{Session, TokenInfo, TokenType, User, UserRole, UserStatus};
    use serde_json::json;
    use uuid::Uuid;

    use crate::test_support::{app_for, send, test_database_url, test_state, TestResponse};
    use crate::AppState;

    pub(crate) async fn make_user(state: &AppState, status: UserStatus, role: UserRole) -> User {
        let mut user = User::new(
            format!("suspend-{}@example.invalid", Uuid::new_v4()),
            "not-a-real-hash".to_string(),
        );
        user.status = status;
        user.role = role;
        state.storage.users().create(&user).await.unwrap();
        user
    }

    /// A session of `user` in the store and an access token bound to it (`sid`).
    pub(crate) async fn session_token(state: &AppState, user: &User) -> (String, Uuid) {
        let session = Session::new(
            user.id,
            format!("hash-{}", Uuid::new_v4()),
            chrono::Utc::now() + chrono::Duration::hours(1),
        );
        state.storage.sessions().create(&session).await.unwrap();
        let token = state
            .jwt_service
            .create_access_token_with_session(
                user.id,
                &user.email,
                None,
                None,
                None,
                None,
                None,
                session.id,
            )
            .unwrap();
        (token, session.id)
    }

    /// [`session_token`] for a sign-in that used a second factor: the token records the `amr`
    /// of a password plus authenticator code (`/login/mfa`), as the browser exchange stores it.
    pub(crate) async fn mfa_session_token(state: &AppState, user: &User) -> (String, Uuid) {
        let session = Session::new(
            user.id,
            format!("hash-{}", Uuid::new_v4()),
            chrono::Utc::now() + chrono::Duration::hours(1),
        );
        state.storage.sessions().create(&session).await.unwrap();
        let methods: Vec<String> = crate::test_support::AMR_PASSWORD_TOTP
            .iter()
            .map(|m| m.to_string())
            .collect();
        let token = state
            .jwt_service
            .create_access_token_with_rbac_for_session(
                user.id,
                &user.email,
                None,
                None,
                None,
                None,
                None,
                Some(&methods),
                session.id,
            )
            .unwrap();
        (token, session.id)
    }

    /// A token with no session behind it.
    pub(crate) fn unbound_token(state: &AppState, user: &User) -> String {
        state
            .jwt_service
            .create_access_token(user.id, &user.email, None)
            .unwrap()
    }

    pub(crate) async fn call(
        app: &Router,
        method: Method,
        uri: &str,
        token: &str,
        body: Option<serde_json::Value>,
    ) -> TestResponse {
        let mut builder = Request::builder()
            .method(method)
            .uri(uri)
            .header(header::AUTHORIZATION, format!("Bearer {token}"));
        let body = match body {
            Some(b) => {
                builder = builder.header(header::CONTENT_TYPE, "application/json");
                Body::from(b.to_string())
            }
            None => Body::empty(),
        };
        send(app, builder.body(body).expect("valid request")).await
    }

    fn assert_suspended(res: &TestResponse) {
        assert_eq!(res.status, StatusCode::FORBIDDEN, "{}", res.text());
        assert_eq!(
            res.json(),
            json!({ "error": "account_suspended", "message": "This account is suspended" })
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_suspended_users_valid_bearer_is_403_on_profile_userinfo_and_admin() {
        if test_database_url().is_none() {
            return;
        }
        let state = test_state().await;
        let app = app_for(state.clone()).await;

        // Controls: an active user and an active admin pass the same routes.
        let active = make_user(&state, UserStatus::Active, UserRole::User).await;
        let (active_token, _) = session_token(&state, &active).await;
        for uri in ["/profile", "/userinfo"] {
            let res = call(&app, Method::GET, uri, &active_token, None).await;
            assert_eq!(res.status, StatusCode::OK, "{uri}: {}", res.text());
        }
        let admin = make_user(&state, UserStatus::Active, UserRole::Admin).await;
        let (admin_token, _) = session_token(&state, &admin).await;
        let res = call(&app, Method::GET, "/admin/users", &admin_token, None).await;
        assert_eq!(res.status, StatusCode::OK, "{}", res.text());

        // A suspended user, with and without a session behind the token.
        let suspended = make_user(&state, UserStatus::Suspended, UserRole::User).await;
        let (bound, _) = session_token(&state, &suspended).await;
        let unbound = unbound_token(&state, &suspended);
        for token in [&bound, &unbound] {
            for uri in ["/profile", "/userinfo"] {
                assert_suspended(&call(&app, Method::GET, uri, token, None).await);
            }
        }

        // A suspended administrator is refused on /admin/users too (the role does not matter).
        let suspended_admin = make_user(&state, UserStatus::Suspended, UserRole::Admin).await;
        let (token, _) = session_token(&state, &suspended_admin).await;
        assert_suspended(&call(&app, Method::GET, "/admin/users", &token, None).await);

        // A deleted account stays 401.
        let deleted = make_user(&state, UserStatus::Deleted, UserRole::User).await;
        let token = unbound_token(&state, &deleted);
        for uri in ["/profile", "/userinfo"] {
            let res = call(&app, Method::GET, uri, &token, None).await;
            assert_eq!(res.status, StatusCode::UNAUTHORIZED, "{uri}");
        }
    }

    /// `/userinfo` refuses an access token as soon as its session is revoked or gone, exactly
    /// as the account routes do, and both refuse an access token whose own record was revoked.
    #[tokio::test(flavor = "multi_thread")]
    async fn userinfo_refuses_a_revoked_session_or_token_at_once() {
        if test_database_url().is_none() {
            return;
        }
        let state = test_state().await;
        let app = app_for(state.clone()).await;
        let user = make_user(&state, UserStatus::Active, UserRole::User).await;

        // A revoked session: both the account route and userinfo answer 401.
        let (token, session_id) = session_token(&state, &user).await;
        for uri in ["/profile", "/userinfo"] {
            let res = call(&app, Method::GET, uri, &token, None).await;
            assert_eq!(res.status, StatusCode::OK, "{uri}: {}", res.text());
        }
        assert!(state
            .storage
            .sessions()
            .revoke_session(session_id)
            .await
            .unwrap());
        for uri in ["/profile", "/userinfo"] {
            let res = call(&app, Method::GET, uri, &token, None).await;
            assert_eq!(
                res.status,
                StatusCode::UNAUTHORIZED,
                "{uri}: {}",
                res.text()
            );
        }

        // A session that was deleted (signing out with the refresh token deletes it).
        let (token, session_id) = session_token(&state, &user).await;
        state.storage.sessions().delete(session_id).await.unwrap();
        let res = call(&app, Method::GET, "/userinfo", &token, None).await;
        assert_eq!(res.status, StatusCode::UNAUTHORIZED, "{}", res.text());

        // An OAuth access token revoked by itself (RFC 7009) while its session lives on.
        let (token, _) = session_token(&state, &user).await;
        let stored = TokenInfo {
            token_hash: lullaby_core::JwtService::hash_refresh_token(&token),
            token_type: TokenType::Access,
            client_id: "example-web".to_string(),
            user_id: user.id,
            scopes: vec!["openid".to_string(), "email".to_string()],
            created_at: chrono::Utc::now(),
            expires_at: chrono::Utc::now() + chrono::Duration::hours(1),
            revoked: false,
        };
        state.storage.tokens().create(&stored).await.unwrap();
        let res = call(&app, Method::GET, "/userinfo", &token, None).await;
        assert_eq!(res.status, StatusCode::OK, "{}", res.text());
        assert_eq!(res.json()["email"], json!(user.email));
        assert!(state
            .storage
            .tokens()
            .revoke(&stored.token_hash)
            .await
            .unwrap());
        for uri in ["/profile", "/userinfo"] {
            let res = call(&app, Method::GET, uri, &token, None).await;
            assert_eq!(
                res.status,
                StatusCode::UNAUTHORIZED,
                "{uri}: {}",
                res.text()
            );
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn suspending_through_the_admin_route_revokes_sessions_and_tokens() {
        if test_database_url().is_none() {
            return;
        }
        let state = test_state().await;
        let app = app_for(state.clone()).await;
        let admin = make_user(&state, UserStatus::Active, UserRole::Admin).await;
        let (admin_token, _) = session_token(&state, &admin).await;
        let target = make_user(&state, UserStatus::Active, UserRole::User).await;
        let (old_token, session_id) = session_token(&state, &target).await;
        let unbound = unbound_token(&state, &target);

        // A stored OAuth access token of the target, to be revoked with the sessions.
        let stored = TokenInfo {
            token_hash: format!("suspend-test-{}", Uuid::new_v4()),
            token_type: TokenType::Access,
            client_id: "example-web".to_string(),
            user_id: target.id,
            scopes: vec!["openid".to_string()],
            created_at: chrono::Utc::now(),
            expires_at: chrono::Utc::now() + chrono::Duration::hours(1),
            revoked: false,
        };
        state.storage.tokens().create(&stored).await.unwrap();

        let res = call(&app, Method::GET, "/profile", &old_token, None).await;
        assert_eq!(res.status, StatusCode::OK, "{}", res.text());

        let uri = format!("/admin/users/{}/status", target.id);
        let res = call(
            &app,
            Method::PUT,
            &uri,
            &admin_token,
            Some(json!({ "status": "suspended", "reason": "test" })),
        )
        .await;
        assert_eq!(res.status, StatusCode::OK, "{}", res.text());

        // The session is gone, so the session-bound token is a 401; a token with no session
        // is the 403 for the suspended account.
        assert!(state
            .storage
            .sessions()
            .get(session_id)
            .await
            .unwrap()
            .is_none());
        for uri in ["/profile", "/userinfo"] {
            let res = call(&app, Method::GET, uri, &old_token, None).await;
            assert_eq!(
                res.status,
                StatusCode::UNAUTHORIZED,
                "{uri}: {}",
                res.text()
            );
            assert_suspended(&call(&app, Method::GET, uri, &unbound, None).await);
        }

        let after = state
            .storage
            .tokens()
            .get(&stored.token_hash)
            .await
            .unwrap()
            .unwrap();
        assert!(after.revoked, "stored token must be revoked");

        // One Session.Revoked event names the user and the administrator.
        let filter = lullaby_storage::audit::AuditEventFilter {
            key_prefix: Some("Session.Revoked".to_string()),
            target_id: Some(target.id.to_string()),
            limit: 10,
            ..Default::default()
        };
        let page = state.storage.audit().list_events(&filter).await.unwrap();
        assert_eq!(page.events.len(), 1, "one Session.Revoked event");
        let actor = page.events[0].actor.as_ref().expect("actor");
        assert_eq!(actor.id, admin.id.to_string());
    }
}

#[cfg(test)]
mod admin_gate_tests {
    //! `admin_middleware` runs the same session and impersonation checks as `auth_middleware`.
    //! Every test here needs a user, so each returns at once when `LULLABY_TEST_DATABASE_URL`
    //! is unset.

    use axum::http::{Method, StatusCode};
    use lullaby_common::{UserRole, UserStatus};
    use serde_json::json;
    use uuid::Uuid;

    use super::suspension_tests::{call, make_user, session_token};
    use crate::test_support::{app_for, test_database_url, test_state};

    #[tokio::test(flavor = "multi_thread")]
    async fn a_revoked_admin_session_is_401_on_admin_routes() {
        if test_database_url().is_none() {
            return;
        }
        let state = test_state().await;
        let app = app_for(state.clone()).await;
        let admin = make_user(&state, UserStatus::Active, UserRole::Admin).await;
        let (token, session_id) = session_token(&state, &admin).await;

        let res = call(&app, Method::GET, "/admin/users", &token, None).await;
        assert_eq!(res.status, StatusCode::OK, "{}", res.text());

        let mut session = state
            .storage
            .sessions()
            .get(session_id)
            .await
            .unwrap()
            .unwrap();
        session.is_revoked = true;
        state.storage.sessions().update(&session).await.unwrap();

        for (method, uri) in [
            (Method::GET, "/admin/users".to_string()),
            (Method::GET, "/admin/stats".to_string()),
            (Method::PUT, format!("/admin/users/{}/role", admin.id)),
        ] {
            let res = call(&app, method, &uri, &token, Some(json!({ "role": "user" }))).await;
            assert_eq!(
                res.status,
                StatusCode::UNAUTHORIZED,
                "{uri}: {}",
                res.text()
            );
        }
        let after = state.storage.users().get(admin.id).await.unwrap().unwrap();
        assert_eq!(after.role, UserRole::Admin);

        // A deleted session is refused the same way.
        let (token, session_id) = session_token(&state, &admin).await;
        state.storage.sessions().delete(session_id).await.unwrap();
        let res = call(&app, Method::GET, "/admin/users", &token, None).await;
        assert_eq!(res.status, StatusCode::UNAUTHORIZED, "{}", res.text());
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn an_impersonation_token_never_reaches_an_admin_route() {
        if test_database_url().is_none() {
            return;
        }
        let state = test_state().await;
        let app = app_for(state.clone()).await;
        let impersonator = make_user(&state, UserStatus::Active, UserRole::SuperAdmin).await;
        // The worst case: a token whose subject is an administrator.
        let target = make_user(&state, UserStatus::Active, UserRole::Admin).await;
        let victim = make_user(&state, UserStatus::Active, UserRole::User).await;
        let (token, _) = state
            .jwt_service
            .create_impersonation_token(
                target.id,
                &target.email,
                None,
                None,
                impersonator.id,
                &impersonator.email,
                None,
                Uuid::new_v4(),
                600,
                None,
            )
            .unwrap();

        let uri = format!("/admin/users/{}/status", victim.id);
        let res = call(
            &app,
            Method::PUT,
            &uri,
            &token,
            Some(json!({ "status": "suspended", "reason": "impersonation test" })),
        )
        .await;
        // An impersonation token is a bearer, and console routes take only a browser session.
        assert_eq!(res.status, StatusCode::UNAUTHORIZED, "{}", res.text());
        assert_eq!(res.json()["error"], "console_session_required");
        let after = state.storage.users().get(victim.id).await.unwrap().unwrap();
        assert_eq!(
            after.status,
            UserStatus::Active,
            "the write must not happen"
        );

        // Reads are refused too.
        let res = call(&app, Method::GET, "/admin/users", &token, None).await;
        assert_eq!(res.status, StatusCode::UNAUTHORIZED, "{}", res.text());
    }
}
