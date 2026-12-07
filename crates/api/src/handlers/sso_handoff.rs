//! `POST /sso/handoff {handoff, use}`: the hosted page picks up a finished SSO sign-in (design
//! §A.1 step 4). Nothing here trusts the page: the secret came in the URL fragment, the browser
//! token in an `HttpOnly` cookie, and both must match what the callback stored.
//!
//! - One `DELETE ... RETURNING` takes the handoff (`SsoHandoffStore::consume_in`); of two
//!   concurrent consumes one wins. It is taken even when the cookie does not match, so a stolen
//!   secret cannot be tried again.
//! - The cookie's hash is compared in constant time, and the cookie is cleared on every answer.
//! - `use = "authorize"` (only for `initiated = "sp"`): an access token and no refresh token,
//!   which the page spends on `POST /oauth/authorize`.
//! - `use = "web_session"`: in the same transaction `SessionStore::rotate_refresh_in` gives the
//!   hosted session a new refresh token (the stored hash is replaced, so no other copy works),
//!   and the pair is spent on `POST /web/session`.
//! - The answer says who is signing in, for the page's "Continue as <email_masked> from
//!   <org_name>?" (`account`: the address masked, the organization's name), and whether
//!   continuing would end the browser's own session of someone else (`replaces_other_account`:
//!   the request carries a live `__Host-lullaby_session` cookie of a different user). An
//!   IdP-initiated sign-in is spent only after the person clicks.
//! - `use = "auto"`: the page cannot know `initiated` before the handoff is
//!   spent, so the server chooses on the row it just took, before any rotation, with the optional
//!   `flow_id` of the OAuth request the tab parked. `idp` gives `web_session`; `sp` gives
//!   `authorize` only when the row carries a `flow_id` equal to the request's, `web_session` when
//!   either side has none, and `409 handoff_other_tab` (the handoff spent) when both are set and
//!   differ. A cookie mismatch is `invalid_handoff` first, so the other-tab answer is only ever
//!   given to the browser that holds the cookie.
//! - A handoff whose session names no organization is a browser social or upstream sign-in
//!   (`social::hand_off_to_hosted_page`) that owes the app's consent or terms. It can only be
//!   spent as `use = "authorize"` (initiated `sp`): no refresh token exists for its session, and
//!   `web_session` or an `auto` that would choose it is refused, spending the handoff. Its answer
//!   `org_name` is empty.
//! - Anything wrong is `400 invalid_handoff`, whatever the cause, so the page learns nothing it
//!   could use against a guess.

use axum::{
    extract::State,
    http::{header, HeaderMap, HeaderValue},
    response::{IntoResponse, Response},
    Json,
};
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;

use lullaby_common::UserStatus;
use lullaby_core::JwtService;
use lullaby_storage::Initiated;

use super::sso::{handoff_cookie, HANDOFF_COOKIE};
use super::sso_flow::handoff_hash;
use crate::cookies::cookie_value;
use crate::error::{ApiError, ErrorCode};
use crate::sso_binding::SessionBinding;
use crate::AppState;

/// A handoff secret or browser token is 43 characters; anything longer is not ours.
const MAX_TOKEN_LEN: usize = 128;

#[derive(Debug, Deserialize, utoipa::ToSchema)]
pub struct HandoffRequest {
    pub handoff: String,
    #[serde(rename = "use")]
    pub use_: String,
    /// The tab's parked OAuth request, for `use = "auto"` only; ignored for the other two.
    #[serde(default)]
    pub flow_id: Option<String>,
}

#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct HandoffResponse {
    pub access_token: String,
    /// Only for `use = "web_session"`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub refresh_token: Option<String>,
    pub token_type: &'static str,
    pub expires_in: u64,
    /// `"sp"` or `"idp"`.
    pub initiated: &'static str,
    /// The hosted page's id of the sign-in it started; `null` when the IdP started it.
    pub flow_id: Option<String>,
    /// Who signed in, for "Continue as ...".
    pub account: HandoffAccount,
    /// The browser holds a live session of another account, which continuing replaces.
    pub replaces_other_account: bool,
}

#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct HandoffAccount {
    /// `a***@acme.example`: enough to recognise, not enough to learn an address.
    pub email_masked: String,
    /// The organization whose IdP signed the person in; empty for a social or upstream sign-in
    /// handed over for the app's consent or terms.
    pub org_name: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Use {
    Authorize,
    WebSession,
}

/// What the page asked for: a fixed use, or the server's choice from the consumed row.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Requested {
    Use(Use),
    Auto,
}

/// The use `auto` resolves to for a consumed row and the request's `flow_id`; `None` is the
/// other-tab answer (both ids set and different).
fn resolve_auto(
    initiated: Initiated,
    row_flow: Option<&str>,
    request_flow: Option<&str>,
) -> Option<Use> {
    match (initiated, row_flow, request_flow) {
        (Initiated::Sp, Some(row), Some(request)) if row == request => Some(Use::Authorize),
        (Initiated::Sp, Some(_), Some(_)) => None,
        _ => Some(Use::WebSession),
    }
}

fn other_tab() -> ApiError {
    ApiError::from_code(
        ErrorCode::HandoffOtherTab,
        "This sign-in belongs to another tab or window. Go back to it, or sign in again here.",
    )
}

fn invalid() -> ApiError {
    ApiError::from_code(
        ErrorCode::InvalidHandoff,
        "This sign-in link is no longer valid. Sign in again.",
    )
}

/// `POST /sso/handoff`. The answer, whatever it was, clears the handoff cookie.
#[utoipa::path(
    post,
    path = "/sso/handoff",
    tag = "Sign in",
    operation_id = "sso_handoff",
    request_body = HandoffRequest,
    responses(
        (status = 200, description = "The sign-in the identity provider completed", body = HandoffResponse),
        (status = 400, description = "Bad request", body = crate::openapi::ErrorBody),
        (status = 401, description = "The handoff is invalid, spent or expired", body = crate::openapi::ErrorBody),
        (status = 409, description = "The sign-in belongs to another tab", body = crate::openapi::ErrorBody),
        (status = 429, description = "Too many requests", body = crate::openapi::ErrorBody)
    )
)]
pub async fn sso_handoff(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<HandoffRequest>,
) -> Response {
    let mut response = match consume(&state, &headers, req).await {
        Ok(body) => Json(body).into_response(),
        Err(e) => e.into_response(),
    };
    if let Ok(value) = HeaderValue::from_str(&handoff_cookie(&state, "", 0)) {
        response.headers_mut().append(header::SET_COOKIE, value);
    }
    response
}

async fn consume(
    state: &AppState,
    headers: &HeaderMap,
    req: HandoffRequest,
) -> Result<HandoffResponse, ApiError> {
    let requested = match req.use_.as_str() {
        "authorize" => Requested::Use(Use::Authorize),
        "web_session" => Requested::Use(Use::WebSession),
        "auto" => Requested::Auto,
        _ => return Err(invalid()),
    };
    if req
        .flow_id
        .as_deref()
        .is_some_and(|f| f.len() > MAX_TOKEN_LEN)
    {
        return Err(invalid());
    }
    if req.handoff.is_empty() || req.handoff.len() > MAX_TOKEN_LEN {
        return Err(invalid());
    }
    let browser_token =
        cookie_value(headers, HANDOFF_COOKIE).filter(|t| !t.is_empty() && t.len() <= MAX_TOKEN_LEN);

    let storage = &state.storage;
    let mut tx = storage.begin().await?;
    let Some(handoff) = storage
        .sso_handoffs()
        .consume_in(&mut tx, &handoff_hash(&req.handoff))
        .await?
    else {
        return Err(invalid());
    };
    let same_browser = browser_token.is_some_and(|token| {
        bool::from(
            handoff_hash(&token)
                .as_bytes()
                .ct_eq(handoff.browser_hash.as_bytes()),
        )
    });
    if !same_browser
        || (requested == Requested::Use(Use::Authorize) && handoff.initiated != Initiated::Sp)
    {
        // The handoff is spent either way: commit the delete, answer nothing more.
        tx.commit().await.map_err(ApiError::internal_from)?;
        tracing::warn!(session_id = %handoff.session_id, same_browser, "SSO handoff refused");
        return Err(invalid());
    }

    // The session the handoff points at. One without an organization came from a browser social
    // or upstream sign-in: it is spent only as `authorize`.
    let session = storage.sessions().get(handoff.session_id).await?;
    let org_bound = session.as_ref().is_some_and(|s| s.sso_org_id.is_some());

    let use_ = match requested {
        Requested::Use(use_) => use_,
        Requested::Auto => {
            match resolve_auto(
                handoff.initiated,
                handoff.flow_id.as_deref(),
                req.flow_id.as_deref(),
            ) {
                Some(use_) => use_,
                None => {
                    // Spent like every other refusal: the secret lives only in the other tab's
                    // fragment, so a row kept here could never be reached again.
                    tx.commit().await.map_err(ApiError::internal_from)?;
                    tracing::warn!(session_id = %handoff.session_id, "SSO handoff for another tab");
                    return Err(other_tab());
                }
            }
        }
    };

    if !org_bound && use_ != Use::Authorize {
        tx.commit().await.map_err(ApiError::internal_from)?;
        tracing::warn!(session_id = %handoff.session_id, "Handoff without an organization asked for a web session");
        return Err(invalid());
    }

    let (session, refresh_token) = match use_ {
        Use::WebSession => {
            let refresh_token = state.jwt_service.create_refresh_token();
            let rotated = storage
                .sessions()
                .rotate_refresh_in(
                    &mut tx,
                    handoff.session_id,
                    &JwtService::hash_refresh_token(&refresh_token),
                )
                .await?;
            (rotated, Some(refresh_token))
        }
        Use::Authorize => (session, None),
    };
    tx.commit().await.map_err(ApiError::internal_from)?;

    let Some(session) = session.filter(|s| !s.is_revoked && !s.is_expired()) else {
        return Err(invalid());
    };
    let Some(user) = storage
        .users()
        .get(session.user_id)
        .await?
        .filter(|u| u.status == UserStatus::Active)
    else {
        return Err(invalid());
    };

    // The token acts in the organization whose IdP signed the person in, and in no other:
    // claims come from the session's binding.
    let claims = super::claims::build_lullaby_claims_for_session(
        state,
        &crate::handlers::claims::ClaimsRequest::new(
            user.id,
            &SessionBinding::of_session(&session),
        )
        .client(session.client_id.as_deref()),
    )
    .await;
    let audience = state.sign_in_audience(session.client_id.as_deref()).await;
    let access_token = state
        .jwt_service
        .create_access_token_with_rbac_for_session_and_assurance(
            user.id,
            user.token_email(),
            user.name.as_deref(),
            user.phone.as_deref(),
            user.phone.as_ref().map(|_| user.phone_verified),
            claims,
            audience.as_deref(),
            session.id,
            session.assurance.acr.as_deref(),
            &session.assurance.amr,
            session.assurance.auth_time_secs(),
        )
        .map_err(ApiError::internal_from)?;

    let org_name = match session.sso_org_id {
        Some(org_id) => storage
            .organizations()
            .get_organization(org_id)
            .await?
            .map(|org| org.name)
            .ok_or_else(invalid)?,
        None => String::new(),
    };
    let replaces_other_account = crate::web_session::live_browser_user(state, headers)
        .await
        .is_some_and(|other| other != user.id);

    Ok(HandoffResponse {
        access_token,
        refresh_token,
        token_type: "Bearer",
        expires_in: state.config.jwt.access_token_ttl_secs,
        initiated: handoff.initiated.as_str(),
        flow_id: handoff.flow_id,
        account: HandoffAccount {
            email_masked: super::sso::mask_email(&user.email),
            org_name,
        },
        replaces_other_account,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn auto_never_gives_authorize_without_two_equal_flow_ids() {
        use Initiated::{Idp, Sp};
        let f = Some("flow_a");
        let g = Some("flow_b");
        assert_eq!(resolve_auto(Sp, f, f), Some(Use::Authorize));
        assert_eq!(resolve_auto(Sp, f, g), None);
        assert_eq!(resolve_auto(Sp, f, None), Some(Use::WebSession));
        assert_eq!(resolve_auto(Sp, None, f), Some(Use::WebSession));
        assert_eq!(resolve_auto(Sp, None, None), Some(Use::WebSession));
        for request in [None, f, g] {
            assert_eq!(resolve_auto(Idp, f, request), Some(Use::WebSession));
            assert_eq!(resolve_auto(Idp, None, request), Some(Use::WebSession));
        }
    }
}
