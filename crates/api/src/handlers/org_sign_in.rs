//! Organization sign-in policy at sign-in: `settings.enforce_sso` and
//! `settings.allow_password_login` (`crates/common/src/organization.rs`).
//!
//! # Who the policy applies to
//!
//! The organization that has **verified the email domain** of the account
//! (`domain_verifications.verified` and approved, the same owner `approved_domain_owner` finds for
//! SSO discovery). Membership is not used: one Lullaby serves many seats, and a person who joins
//! an organization as a member must not lose password or code sign-in to their own account. An
//! address on a domain the organization has proven it owns is the organization's identity, as
//! with Clerk and WorkOS domain-based enforcement.
//!
//! # Rules (active organization only)
//!
//! - `enforce_sso` and an SSO connection configured: password, email code, magic link, phone
//!   code and Google/Apple/upstream sign-ins, and email sign-up with a password, are refused
//!   with `403 {"error":"sso_required","org_slug","sso_url"}`. When `allow_password_login` is
//!   also on, a password stays allowed as the fallback for an IdP
//!   outage; codes and links do not.
//! - `enforce_sso` without an SSO connection is not enforced (nothing to sign in with); it is
//!   logged.
//! - `allow_password_login` off: a password sign-in is refused (`sso_required` when the
//!   organization has SSO, `password_login_disabled` otherwise). Codes and links are not.
//! - `is_mfa_required` ([`org_requires_mfa`]): the sign-in ends with a second factor. A user with
//!   an authenticator app gets the challenge; a user without one gets the enrollment step (as
//!   under the `mandatory` MFA policy), also when they only hold a passkey, because a code after a
//!   passkey-only account cannot ask for a passkey. `crate::handlers::mfa_policy` applies it, so it
//!   covers every first-factor path that asks for a second factor. `/switch-org` keeps its own
//!   check for members of an organization that is not the account's domain owner.
//!
//! - Passkeys and LDAP: a passkey sign-in is refused like any other under
//!   `enforce_sso`, except that `allow_password_login` keeps it too (a passkey is stronger than the
//!   password the organization already accepts). LDAP is governed exactly like a password.
//! - **Owner break-glass:** the organization's `owner_id`, or an Owner seat, signs in despite
//!   `enforce_sso` with a passkey anchored for the organization
//!   ([`require_org_sign_in_by_passkey`]), or with the password followed by the authenticator
//!   app, which must be anchored too ([`require_org_sign_in_by_password`], finished at
//!   `/login/mfa`). Each writes `Organization.Sso.OwnerBreakGlass`, raises the
//!   `owner_break_glass` alert and mails the owners. The session is a normal one, not bound.
//!   Without a way in an owner is *stranded*; the legacy `PUT` refuses to enforce SSO over one
//!   (`org_owner_guard`).
//!
//! Every check runs after the first factor has been proven, so a refusal tells nothing about an
//! account to someone who does not hold its password or code. A failed lookup refuses with 503.
//! SSO sign-in itself is not gated here.

use axum::{
    response::{IntoResponse, Response},
    Json,
};
use lullaby_common::{Organization, OrganizationStatus, User};
use lullaby_core::domain_verification::normalize_domain;
use lullaby_storage::organizations::DomainRow;
use serde::Serialize;

use crate::error::{ApiError, ErrorCode};
use crate::AppState;

/// Error body `error` when the organization requires its SSO connection.
pub(crate) const SSO_REQUIRED: &str = "sso_required";
/// Error body `error` when the organization has turned password sign-in off and has no SSO.
pub(crate) const PASSWORD_LOGIN_DISABLED: &str = "password_login_disabled";

/// The first factor a sign-in completed with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SignInMethod {
    Password,
    EmailOtp,
    MagicLink,
    PhoneOtp,
    /// Google, Apple or an upstream identity provider (not the organization's own SSO).
    Social,
    /// A passkey: allowed with `allow_password_login`, which keeps it as the IdP-outage fallback.
    Passkey,
    /// The directory password of an LDAP sign-in: governed like [`SignInMethod::Password`].
    Ldap,
}

/// `403` body of an organization policy refusal.
#[derive(Debug, Serialize, PartialEq, Eq, utoipa::ToSchema)]
pub struct OrgSignInRefusal {
    /// [`SSO_REQUIRED`] or [`PASSWORD_LOGIN_DISABLED`].
    pub error: &'static str,
    pub message: &'static str,
    /// The organization's slug, for `/sso/:org_slug/login`.
    pub org_slug: String,
    /// Where to send the user: `/sso/<slug>/login` (relative to this service), only with
    /// [`SSO_REQUIRED`].
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sso_url: Option<String>,
    /// `sso_enroll:<43 base64url>`, only on a refused phone-code sign-in of an account with no
    /// passkey and no authenticator app, whose phone is anchored for this organization
    /// (`super::sso_enrol`): it enrols a first factor and nothing else.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub enroll_token: Option<String>,
}

/// The error type of the sign-in routes the organization policy gates: an [`ApiError`] in the
/// one error shape, or the policy refusal, whose body is that shape plus the organization's slug.
#[derive(Debug)]
pub enum SignInError {
    Api(ApiError),
    OrgPolicy(OrgSignInRefusal),
}

impl From<ApiError> for SignInError {
    fn from(e: ApiError) -> Self {
        Self::Api(e)
    }
}

impl IntoResponse for SignInError {
    fn into_response(self) -> Response {
        match self {
            Self::Api(e) => e.into_response(),
            Self::OrgPolicy(refusal) => {
                let code = if refusal.error == SSO_REQUIRED {
                    ErrorCode::SsoRequired
                } else {
                    ErrorCode::PasswordLoginDisabled
                };
                let mut response = (code.status(), Json(refusal)).into_response();
                response.extensions_mut().insert(code);
                response
            }
        }
    }
}

/// The domain of an account's email as `normalize_domain` gives it (the form a verified domain
/// is stored in), or `None` for a phone-only account (its placeholder address is not a real
/// domain), an address without one, or one on a domain no organization can own.
fn email_domain(user: &User) -> Option<String> {
    if user.is_phone_only() {
        return None;
    }
    let (_, domain) = user.email.rsplit_once('@')?;
    normalize_domain(domain).ok()
}

/// Whether the organization's SSO is enforced right now: `settings.enforce_sso`, a live
/// connection, and at least one approved domain that is enforced (B3c; enforcement without a
/// connection, or with no enforced domain, enforces nothing, see [`decide`]). The one place
/// "enforcement is active" is decided: the approval routes read it to refuse removing the
/// connection (`409 sso_enforced`) and to ask for a tested draft (`409 draft_not_tested`).
pub(crate) fn enforcement_active(org: &Organization, domains: &[DomainRow]) -> bool {
    org.settings.enforce_sso
        && org.has_sso()
        && domains.iter().any(|d| {
            d.verification.verified && d.approval.approved_at.is_some() && d.approval.enforced
        })
}

/// [`enforcement_active`] with the organization's domains read from the store.
pub(crate) async fn enforcement_active_now(
    state: &AppState,
    org: &Organization,
) -> Result<bool, ApiError> {
    if !(org.settings.enforce_sso && org.has_sso()) {
        return Ok(false);
    }
    let domains = state
        .storage
        .organizations()
        .list_domain_rows(org.id)
        .await?;
    Ok(enforcement_active(org, &domains))
}

/// The organization that governs an address, and whether `enforce_sso` applies to the domain the
/// address is on.
#[derive(Debug, Clone)]
pub(crate) struct Governing {
    pub org: Organization,
    /// `domain_verifications.enforced` of the governing domain. Only the first branch of
    /// [`decide`] reads it.
    pub enforced: bool,
}

/// The policy decision for `org` and `method`, without any lookup.
///
/// `domain_enforced` is whether `enforce_sso` applies to the domain the address is on. It
/// gates the first branch only: the password-off branch and the warning follow approval, not
/// enforcement (QB2).
pub(crate) fn decide(
    org: &Organization,
    method: SignInMethod,
    domain_enforced: bool,
) -> Option<OrgSignInRefusal> {
    if org.status != OrganizationStatus::Active {
        return None;
    }
    let settings = &org.settings;
    let has_sso = org.sso_config.is_some();
    let sso_required = || OrgSignInRefusal {
        error: SSO_REQUIRED,
        message: "This organization requires single sign-on",
        org_slug: org.slug.clone(),
        sso_url: Some(format!("/sso/{}/login", org.slug)),
        enroll_token: None,
    };
    let password = matches!(method, SignInMethod::Password | SignInMethod::Ldap);
    // The fallback an organization keeps for an IdP outage: a password, and a passkey, which
    // is stronger than it.
    let fallback = (password || method == SignInMethod::Passkey) && settings.allow_password_login;

    if settings.enforce_sso && domain_enforced && has_sso && !fallback {
        return Some(sso_required());
    }
    if password && !settings.allow_password_login {
        return Some(if has_sso {
            sso_required()
        } else {
            OrgSignInRefusal {
                error: PASSWORD_LOGIN_DISABLED,
                message: "This organization does not allow password sign-in",
                org_slug: org.slug.clone(),
                sso_url: None,
                enroll_token: None,
            }
        });
    }
    if settings.enforce_sso && !has_sso {
        tracing::warn!(org_id = %org.id, "enforce_sso is set without an SSO connection; not enforced");
    }
    None
}

/// The organization that governs the email domain of `user` (verified and approved), or `None`.
///
/// # Errors
/// `503` when the lookup fails: a policy must not turn off when the database blips.
pub(crate) async fn governing_org(
    state: &AppState,
    user: &User,
) -> Result<Option<Organization>, ApiError> {
    Ok(governing(state, user).await?.map(|g| g.org))
}

/// [`governing_org`] with whether `enforce_sso` applies to the user's domain.
pub(crate) async fn governing(
    state: &AppState,
    user: &User,
) -> Result<Option<Governing>, ApiError> {
    match email_domain(user) {
        Some(domain) => governing_for_domain(state, &domain).await,
        None => Ok(None),
    }
}

/// The organization whose SSO an address on a verified domain signs in with: active, with a live
/// connection (`sso_config` present; phase B adds approval). `None` for anything else, including
/// an address without a usable domain. Two indexed reads: the domain owner, then the organization.
///
/// # Errors
/// `503` when a lookup fails: home-realm discovery must not quietly send an enforced address to
/// the password page.
pub(crate) async fn sso_org_for_address(
    state: &AppState,
    address: &str,
) -> Result<Option<Governing>, ApiError> {
    let Some((_, domain)) = address.trim().rsplit_once('@') else {
        return Ok(None);
    };
    let Ok(domain) = normalize_domain(domain) else {
        return Ok(None);
    };
    Ok(governing_for_domain(state, &domain)
        .await?
        .filter(|g| g.org.status == OrganizationStatus::Active && g.org.has_sso()))
}

async fn governing_for_domain(
    state: &AppState,
    domain: &str,
) -> Result<Option<Governing>, ApiError> {
    let unavailable = |e: lullaby_common::Error| {
        tracing::error!(error = %e, "Organization sign-in policy lookup failed");
        ApiError::from_code(ErrorCode::OrgPolicyUnavailable, "Service unavailable")
    };
    let store = state.storage.organizations();
    // A verified domain governs only once an owner approved it.
    let Some(owner) = store
        .approved_domain_owner(domain)
        .await
        .map_err(unavailable)?
    else {
        return Ok(None);
    };
    let org = store
        .get_organization(owner.organization_id)
        .await
        .map_err(unavailable)?;
    Ok(org.map(|org| Governing {
        org,
        enforced: owner.enforced,
    }))
}

/// Whether sign-in must end with a second factor: the organization owning the account's
/// verified email domain is active and has `is_mfa_required`.
pub(crate) async fn org_requires_mfa(state: &AppState, user: &User) -> Result<bool, ApiError> {
    Ok(governing_org(state, user)
        .await?
        .is_some_and(|org| org.status == OrganizationStatus::Active && org.is_mfa_required))
}

/// Refuse a sign-in the organization owning the account's email domain does not allow. Call
/// after the first factor is proven and before any token or MFA challenge is issued.
pub(crate) async fn require_org_sign_in(
    state: &AppState,
    user: &User,
    method: SignInMethod,
) -> Result<(), SignInError> {
    let Some(domain) = email_domain(user) else {
        return Ok(());
    };
    refuse_by_policy(state, &domain, method, Some(user.id)).await
}

/// The same check for an address that has no account yet (email sign-up).
pub(crate) async fn require_org_sign_in_for_email(
    state: &AppState,
    email: &str,
    method: SignInMethod,
) -> Result<(), SignInError> {
    let Some((_, domain)) = email.rsplit_once('@') else {
        return Ok(());
    };
    refuse_by_policy(state, &domain.trim().to_ascii_lowercase(), method, None).await
}

/// An owner (`owner_id` or an Owner seat) of `org`.
async fn is_owner_of(state: &AppState, org: &Organization, user: &User) -> Result<bool, ApiError> {
    Ok(org.owner_id == user.id
        || super::organizations::holds_owner_seat(state, org.id, user.id).await?)
}

/// What a break-glass password sign-in leaves for `/login/mfa` to finish.
#[derive(Debug, Clone, Copy)]
pub(crate) struct BreakGlass {
    pub org_id: uuid::Uuid,
}

/// [`require_org_sign_in`] for a password at `POST /login`, which may be the first step of an
/// owner's break-glass: refused with `sso_required`, an owner who has an anchored authenticator
/// app gets `Some`, and the caller must then ask for that app (never a trusted device, a backup
/// code or a passkey) before any token, and call [`finish_break_glass`] when it is given.
pub(crate) async fn require_org_sign_in_by_password(
    state: &AppState,
    user: &User,
) -> Result<Option<BreakGlass>, SignInError> {
    let Some(Governing { org, enforced }) = governing(state, user).await? else {
        return Ok(None);
    };
    let Some(refusal) = decide(&org, SignInMethod::Password, enforced) else {
        return Ok(None);
    };
    if refusal.error == SSO_REQUIRED
        && user.has_totp()
        && is_owner_of(state, &org, user).await?
        && super::factor_anchor::is_anchored_for_org(
            state,
            user.id,
            org.id,
            super::factor_anchor::FactorId::Totp,
        )
        .await?
    {
        tracing::info!(user_id = %user.id, org_id = %org.id, "Owner password sign-in awaits the authenticator app (break-glass)");
        return Ok(Some(BreakGlass { org_id: org.id }));
    }
    log_refusal(&org, &refusal, SignInMethod::Password, Some(user.id));
    Err(SignInError::OrgPolicy(refusal))
}

/// [`require_org_sign_in`] for a passkey sign-in with the passkey whose row id is `passkey_id`.
/// An owner whose passkey is anchored for the organization signs in despite `enforce_sso`
/// (break-glass): audited, alerted, mailed.
pub(crate) async fn require_org_sign_in_by_passkey(
    state: &AppState,
    headers: &axum::http::HeaderMap,
    user: &User,
    passkey_id: uuid::Uuid,
) -> Result<(), SignInError> {
    let Some(Governing { org, enforced }) = governing(state, user).await? else {
        return Ok(());
    };
    let Some(refusal) = decide(&org, SignInMethod::Passkey, enforced) else {
        return Ok(());
    };
    if refusal.error == SSO_REQUIRED
        && is_owner_of(state, &org, user).await?
        && super::factor_anchor::is_anchored_for_org(
            state,
            user.id,
            org.id,
            super::factor_anchor::FactorId::Passkey(passkey_id),
        )
        .await?
    {
        raise_break_glass(state, headers, &org, user, "passkey").await;
        return Ok(());
    }
    log_refusal(&org, &refusal, SignInMethod::Passkey, Some(user.id));
    Err(SignInError::OrgPolicy(refusal))
}

/// The authenticator app finished a break-glass password sign-in: audit it, alert, mail.
pub(crate) async fn finish_break_glass(
    state: &AppState,
    headers: &axum::http::HeaderMap,
    user: &User,
    grant: BreakGlass,
) {
    match state
        .storage
        .organizations()
        .get_organization(grant.org_id)
        .await
    {
        Ok(Some(org)) => raise_break_glass(state, headers, &org, user, "password_totp").await,
        Ok(None) => {}
        Err(e) => {
            tracing::error!(user_id = %user.id, error = %e, "Could not read the organization of a break-glass sign-in");
        }
    }
}

async fn raise_break_glass(
    state: &AppState,
    headers: &axum::http::HeaderMap,
    org: &Organization,
    user: &User,
    method: &'static str,
) {
    tracing::warn!(user_id = %user.id, org_id = %org.id, method, "Owner signed in despite enforced SSO (break-glass)");
    super::security_alert::raise(
        state,
        headers,
        super::security_alert::Alert {
            kind: super::security_alert::AlertKind::OwnerBreakGlass,
            scope: super::security_alert::Scope::Org(org),
            user_id: Some(user.id),
            method: Some(method),
            email: true,
            extra: None,
            actor: None,
        },
    )
    .await;
}

/// [`require_org_sign_in`] for a phone-code sign-in with `phone` (the number the code went to).
/// A refusal with `sso_required` carries an `enroll_token` when the account has no passkey and
/// no authenticator app and the phone is anchored for the organization.
pub(crate) async fn require_org_sign_in_by_phone(
    state: &AppState,
    user: &User,
    phone: &str,
) -> Result<(), SignInError> {
    let Some(Governing { org, enforced }) = governing(state, user).await? else {
        return Ok(());
    };
    let Some(mut refusal) = decide(&org, SignInMethod::PhoneOtp, enforced) else {
        return Ok(());
    };
    log_refusal(&org, &refusal, SignInMethod::PhoneOtp, Some(user.id));
    if refusal.error == SSO_REQUIRED {
        refusal.enroll_token = super::sso_enrol::issue(state, user, org.id, phone).await;
    }
    Err(SignInError::OrgPolicy(refusal))
}

fn log_refusal(
    org: &Organization,
    refusal: &OrgSignInRefusal,
    method: SignInMethod,
    user_id: Option<uuid::Uuid>,
) {
    tracing::info!(
        user_id = ?user_id,
        org_id = %org.id,
        refusal = refusal.error,
        method = ?method,
        "Sign-in refused by organization policy"
    );
}

async fn refuse_by_policy(
    state: &AppState,
    domain: &str,
    method: SignInMethod,
    user_id: Option<uuid::Uuid>,
) -> Result<(), SignInError> {
    let Some(Governing { org, enforced }) = governing_for_domain(state, domain).await? else {
        return Ok(());
    };
    match decide(&org, method, enforced) {
        None => Ok(()),
        Some(refusal) => {
            log_refusal(&org, &refusal, method, user_id);
            Err(SignInError::OrgPolicy(refusal))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::StatusCode;
    use lullaby_common::OrganizationSettings;

    fn org(enforce_sso: bool, allow_password_login: bool, sso: bool) -> Organization {
        let json = serde_json::json!({
            "id": uuid::Uuid::new_v4(),
            "name": "Policy Org",
            "slug": "policy-org",
            "domains": [],
            "sso_config": null,
            "settings": OrganizationSettings {
                enforce_sso,
                allow_password_login,
                ..Default::default()
            },
            "created_at": chrono::Utc::now(),
            "updated_at": chrono::Utc::now(),
            "owner_id": uuid::Uuid::new_v4(),
        });
        let mut org: Organization = serde_json::from_value(json).expect("organization fixture");
        if sso {
            org.sso_config = Some(lullaby_common::SsoConfig::Oidc(
                lullaby_common::OidcConfig {
                    issuer: "https://idp.example.invalid".to_string(),
                    client_id: "x".to_string(),
                    client_secret: "not-a-secret".to_string(),
                    authorization_endpoint: None,
                    token_endpoint: None,
                    userinfo_endpoint: None,
                    jwks_uri: None,
                    scopes: vec!["openid".to_string()],
                    claim_mapping: Default::default(),
                    idp_enforces_mfa: false,
                },
            ));
        }
        org
    }

    const ALL: [SignInMethod; 7] = [
        SignInMethod::Password,
        SignInMethod::EmailOtp,
        SignInMethod::MagicLink,
        SignInMethod::PhoneOtp,
        SignInMethod::Social,
        SignInMethod::Passkey,
        SignInMethod::Ldap,
    ];

    #[test]
    fn enforce_sso_refuses_every_method_and_names_the_org() {
        let o = org(true, false, true);
        for m in ALL {
            let r = decide(&o, m, true).expect("refused");
            assert_eq!(r.error, SSO_REQUIRED, "{m:?}");
            assert_eq!(r.org_slug, "policy-org");
            assert_eq!(r.sso_url.as_deref(), Some("/sso/policy-org/login"));
        }
    }

    #[test]
    fn an_unenforced_domain_skips_only_the_enforcement_branch() {
        // `enforce_sso` on, the password off, a live connection: on an unenforced domain only
        // the password-off branch is left, so codes, links, passkeys and social pass.
        let o = org(true, false, true);
        for m in ALL {
            let password = matches!(m, SignInMethod::Password | SignInMethod::Ldap);
            let r = decide(&o, m, false);
            assert_eq!(r.is_some(), password, "{m:?}");
            if let Some(r) = r {
                assert_eq!(
                    r.error, SSO_REQUIRED,
                    "password-off with a connection says so"
                );
            }
        }
        // And the same organization refuses all of them on an enforced domain.
        for m in ALL {
            assert!(decide(&o, m, true).is_some(), "{m:?}");
        }
    }

    #[test]
    fn allow_password_login_keeps_only_the_password_and_passkeys_as_fallback() {
        let o = org(true, true, true);
        for m in [
            SignInMethod::Password,
            SignInMethod::Ldap,
            SignInMethod::Passkey,
        ] {
            assert!(decide(&o, m, true).is_none(), "{m:?}");
        }
        for m in [
            SignInMethod::EmailOtp,
            SignInMethod::MagicLink,
            SignInMethod::PhoneOtp,
            SignInMethod::Social,
        ] {
            assert_eq!(decide(&o, m, true).unwrap().error, SSO_REQUIRED, "{m:?}");
        }
    }

    #[test]
    fn password_off_without_sso_refuses_only_the_password_and_ldap() {
        let o = org(false, false, false);
        for m in [SignInMethod::Password, SignInMethod::Ldap] {
            let r = decide(&o, m, true).unwrap();
            assert_eq!(r.error, PASSWORD_LOGIN_DISABLED);
            assert!(r.sso_url.is_none());
        }
        for m in [
            SignInMethod::EmailOtp,
            SignInMethod::MagicLink,
            SignInMethod::PhoneOtp,
            SignInMethod::Social,
            SignInMethod::Passkey,
        ] {
            assert!(decide(&o, m, true).is_none(), "{m:?}");
        }
    }

    #[test]
    fn defaults_inactive_orgs_and_enforce_without_a_connection_allow_everything() {
        for o in [org(false, true, true), org(true, true, false), {
            let mut o = org(true, false, true);
            o.status = OrganizationStatus::Suspended;
            o
        }] {
            for m in ALL {
                assert!(decide(&o, m, true).is_none(), "{m:?}");
            }
        }
        // enforce_sso with no connection still lets codes through, and a password too when
        // allowed.
        let o = org(true, false, false);
        assert!(decide(&o, SignInMethod::EmailOtp, true).is_none());
    }

    #[test]
    fn the_refusal_body_is_the_documented_shape() {
        let body = serde_json::to_value(decide(
            &org(true, false, true),
            SignInMethod::EmailOtp,
            true,
        ))
        .unwrap();
        assert_eq!(
            body,
            serde_json::json!({
                "error": "sso_required",
                "message": "This organization requires single sign-on",
                "org_slug": "policy-org",
                "sso_url": "/sso/policy-org/login"
            })
        );
    }

    #[test]
    fn phone_only_accounts_have_no_domain() {
        let user = User::new("+919999999999@lullaby.local".to_string(), String::new());
        assert!(email_domain(&user).is_none());
        let user = User::new("Dr.A@Apollo.Example".to_string(), String::new());
        assert_eq!(email_domain(&user).as_deref(), Some("apollo.example"));
    }

    #[test]
    fn the_domain_is_the_form_a_verified_domain_is_stored_in() {
        let domain = |email: &str| email_domain(&User::new(email.to_string(), String::new()));
        // Trimmed, lower case, without a trailing dot, in ASCII (IDNA).
        assert_eq!(
            domain("a@ Apollo.Example. ").as_deref(),
            Some("apollo.example")
        );
        assert_eq!(
            domain("a@b\u{fc}cher.example.org").as_deref(),
            Some("xn--bcher-kva.example.org")
        );
        // Nothing an organization can own: a shared mailbox provider, a bare label, an IP.
        for address in ["a@gmail.com", "a@localhost", "a@127.0.0.1", "a@"] {
            assert_eq!(domain(address), None, "{address}");
        }
    }

    // ── DB-backed: through the real router ───────────────────────────────────────────────────
    //
    // Each returns at once without `LULLABY_TEST_DATABASE_URL`. They sign in at `/login`, the
    // magic link and the browser social path, and hold `ROW_LOCK` because the first-factor
    // routes read the one global sign-in experience row.

    use axum::http::Method;
    use lullaby_common::{DomainVerification, SignInExperience, VerificationMethod};
    use lullaby_storage::{NewOneTimeToken, OneTimeTokenPurpose};
    use serde_json::{json, Value};
    use uuid::Uuid;

    use crate::handlers::sign_in_experience::tests::ROW_LOCK;
    use crate::test_support::{app_for, request_json, test_database_url, test_state};

    const PASSWORD: &str = "Str0ng-Passw0rd";

    struct Fx {
        state: AppState,
        app: axum::Router,
        org: Organization,
        domain: String,
        users: Vec<Uuid>,
    }

    impl Fx {
        /// An organization owning a fresh domain (verified or not) with the given policy.
        async fn new(verified: bool, settings: OrganizationSettings, sso: bool, mfa: bool) -> Self {
            let state = test_state().await;
            let app = app_for(state.clone()).await;
            let tag = Uuid::new_v4().simple().to_string();
            let owner = User::new(format!("own-{tag}@example.invalid"), String::new());
            state.storage.users().create(&owner).await.unwrap();
            let mut org = Organization::new(format!("Pol {tag}"), format!("pol-{tag}"), owner.id);
            org.settings = settings;
            org.sso_config = sso.then(org_sso);
            let store = state.storage.organizations();
            store.create_organization(&org).await.unwrap();
            if mfa {
                store.set_mfa_required(org.id, true).await.unwrap();
            }
            let domain = format!("pol-{tag}.example.invalid");
            let row = DomainVerification {
                id: Uuid::new_v4(),
                organization_id: org.id,
                domain: domain.clone(),
                verification_method: VerificationMethod::DnsText,
                verification_token: "t".to_string(),
                verified: false,
                verified_at: None,
                created_at: chrono::Utc::now(),
            };
            store.create_domain_verification(&row).await.unwrap();
            if verified {
                store.mark_domain_verified(row.id).await.unwrap();
                crate::test_support::govern_domain(&state, org.id, row.id, org.owner_id).await;
            }
            Self {
                state,
                app,
                org,
                domain,
                users: vec![owner.id],
            }
        }

        /// A user with a password on `domain`.
        async fn user_on(&mut self, domain: &str) -> User {
            let hash = lullaby_core::PasswordService::hash_async(PASSWORD.to_string())
                .await
                .unwrap();
            let mut user = User::new(format!("u-{}@{domain}", Uuid::new_v4().simple()), hash);
            // A password signs in only by a proven address.
            user.email_verified = true;
            self.state.storage.users().create(&user).await.unwrap();
            self.users.push(user.id);
            user
        }

        async fn set_policy(&self, enforce_sso: bool, allow_password_login: bool, sso: bool) {
            let store = self.state.storage.organizations();
            let mut org = store.get_organization(self.org.id).await.unwrap().unwrap();
            org.settings.enforce_sso = enforce_sso;
            org.settings.allow_password_login = allow_password_login;
            org.sso_config = sso.then(org_sso);
            store.update_organization(&org).await.unwrap();
        }

        async fn login(&self, user: &User, password: &str) -> crate::test_support::TestResponse {
            request_json(
                &self.app,
                Method::POST,
                "/login",
                &json!({"email": user.email, "password": password}),
            )
            .await
        }

        async fn cleanup(self) {
            let _ = self
                .state
                .storage
                .organizations()
                .delete_organization(self.org.id)
                .await;
            for id in self.users {
                let _ = self.state.storage.users().delete(id).await;
            }
        }
    }

    fn org_sso() -> lullaby_common::SsoConfig {
        org(false, true, true).sso_config.unwrap()
    }

    fn settings(enforce_sso: bool, allow_password_login: bool) -> OrganizationSettings {
        OrganizationSettings {
            enforce_sso,
            allow_password_login,
            ..Default::default()
        }
    }

    fn assert_refused(res: &crate::test_support::TestResponse, error: &str) {
        assert_eq!(res.status, StatusCode::FORBIDDEN, "{}", res.text());
        let body = res.json();
        assert_eq!(body["error"], error, "{body}");
        assert!(body.get("access_token").is_none(), "{body}");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_password_sign_in_follows_the_domain_owners_policy() {
        // DB-backed. Before this, `enforce_sso` and `allow_password_login` were never read.
        if test_database_url().is_none() {
            return;
        }
        let _row = ROW_LOCK.lock().await;
        let mut fx = Fx::new(true, settings(true, false), true, false).await;
        let user = fx.user_on(&fx.domain.clone()).await;
        let elsewhere = fx.user_on("elsewhere.example.invalid").await;

        // SSO enforced: the right password is refused and names the organization's SSO.
        let res = fx.login(&user, PASSWORD).await;
        assert_refused(&res, SSO_REQUIRED);
        let body = res.json();
        assert_eq!(body["org_slug"], json!(fx.org.slug));
        assert_eq!(
            body["sso_url"],
            json!(format!("/sso/{}/login", fx.org.slug))
        );
        // A wrong password still looks like any other wrong password.
        let res = fx.login(&user, "wrong-Passw0rd!").await;
        assert_eq!(res.status, StatusCode::UNAUTHORIZED, "{}", res.text());
        // A user on another domain is not touched.
        let res = fx.login(&elsewhere, PASSWORD).await;
        assert_eq!(res.status, StatusCode::OK, "{}", res.text());

        // Password kept as the IdP-outage fallback.
        fx.set_policy(true, true, true).await;
        let res = fx.login(&user, PASSWORD).await;
        assert_eq!(res.status, StatusCode::OK, "{}", res.text());

        // Password off and no SSO to send the user to.
        fx.set_policy(false, false, false).await;
        assert_refused(&fx.login(&user, PASSWORD).await, PASSWORD_LOGIN_DISABLED);

        // Everything allowed.
        fx.set_policy(false, true, false).await;
        let res = fx.login(&user, PASSWORD).await;
        assert_eq!(res.status, StatusCode::OK, "{}", res.text());
        fx.cleanup().await;
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn an_unverified_domain_claim_enforces_nothing() {
        // DB-backed. An organization that has not proven it owns the domain cannot lock its
        // addresses out.
        if test_database_url().is_none() {
            return;
        }
        let _row = ROW_LOCK.lock().await;
        let mut fx = Fx::new(false, settings(true, false), true, false).await;
        let user = fx.user_on(&fx.domain.clone()).await;
        let res = fx.login(&user, PASSWORD).await;
        assert_eq!(res.status, StatusCode::OK, "{}", res.text());
        fx.cleanup().await;
    }

    /// The sign-in experience with the email magic link on; the original comes back after.
    async fn magic_link_on(state: &AppState) -> SignInExperience {
        let store = state.storage.sign_in_experience();
        let original = store.get().await.unwrap();
        let mut exp = original.clone();
        for m in exp.sign_in.iter_mut().filter(|m| m.identifier == "email") {
            m.magic_link = true;
        }
        store.update(&exp, None).await.unwrap();
        original
    }

    async fn link_for(state: &AppState, email: &str) -> String {
        state
            .storage
            .one_time_tokens()
            .create(NewOneTimeToken {
                email,
                purpose: OneTimeTokenPurpose::SignIn,
                client_id: None,
                app_source: None,
                request_ip: None,
                ttl: std::time::Duration::from_secs(900),
            })
            .await
            .unwrap()
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_magic_link_is_refused_for_an_sso_enforcing_domain() {
        // DB-backed. The link, the email code and the phone code share this gate (`/magic-link`
        // goes through `complete_email_login`).
        if test_database_url().is_none() {
            return;
        }
        let _row = ROW_LOCK.lock().await;
        let mut fx = Fx::new(true, settings(true, true), true, false).await;
        let user = fx.user_on(&fx.domain.clone()).await;
        let original = magic_link_on(&fx.state).await;

        let app = fx.app.clone();
        let (state, email) = (fx.state.clone(), user.email.clone());
        let outcome = tokio::spawn(async move {
            let token = link_for(&state, &email).await;
            let res = request_json(
                &app,
                Method::POST,
                "/magic-link/verify",
                &json!({"token": token}),
            )
            .await;
            res
        })
        .await;
        fx.state
            .storage
            .sign_in_experience()
            .update(&original, None)
            .await
            .unwrap();
        assert_refused(&outcome.unwrap(), SSO_REQUIRED);

        // With enforcement off, the same link signs in.
        fx.set_policy(false, true, true).await;
        let original = magic_link_on(&fx.state).await;
        let token = link_for(&fx.state, &user.email).await;
        let res = request_json(
            &fx.app,
            Method::POST,
            "/magic-link/verify",
            &json!({"token": token}),
        )
        .await;
        fx.state
            .storage
            .sign_in_experience()
            .update(&original, None)
            .await
            .unwrap();
        assert_eq!(res.status, StatusCode::OK, "{}", res.text());
        assert!(res.json()["access_token"].is_string());
        fx.cleanup().await;
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_browser_social_sign_in_is_sent_back_for_an_sso_enforcing_domain() {
        // DB-backed. Google, Apple and upstream callbacks end in `complete_social_web_login`.
        if test_database_url().is_none() {
            return;
        }
        let _row = ROW_LOCK.lock().await;
        let mut fx = Fx::new(true, settings(true, true), true, false).await;
        let user = fx.user_on(&fx.domain.clone()).await;
        // The code that is issued once the policy allows it goes through the `/authorize`
        // checks, so the app is registered (first party; a public client sends PKCE).
        let client_id = format!("org-social-{}", Uuid::new_v4().simple());
        fx.state
            .storage
            .clients()
            .upsert(
                &lullaby_common::OAuthClient::new(
                    client_id.clone(),
                    "Org social test".to_string(),
                    vec!["https://app.example.invalid/callback".to_string()],
                    vec!["openid".to_string()],
                )
                .as_first_party(),
            )
            .await
            .unwrap();
        let go = |state: AppState, user: User| {
            let client_id = client_id.clone();
            async move {
                let res = crate::handlers::social::complete_social_web_login(
                    &state,
                    &user,
                    &crate::handlers::authorize::AuthorizeRequest {
                        response_type: "code".to_string(),
                        client_id,
                        redirect_uri: "https://app.example.invalid/callback".to_string(),
                        state: Some("st-9".to_string()),
                        code_challenge: Some(
                            "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM".to_string(),
                        ),
                        code_challenge_method: Some("S256".to_string()),
                        ..Default::default()
                    },
                    &axum::http::HeaderMap::new(),
                )
                .await
                .unwrap();
                res.headers()
                    .get(axum::http::header::LOCATION)
                    .unwrap()
                    .to_str()
                    .unwrap()
                    .to_string()
            }
        };
        let location = go(fx.state.clone(), user.clone()).await;
        assert!(
            location.starts_with(
                "https://app.example.invalid/callback?error=access_denied&error_description=sso_required"
            ),
            "{location}"
        );
        assert!(location.ends_with("&state=st-9"), "{location}");
        assert!(!location.contains("code="), "{location}");

        fx.set_policy(false, true, true).await;
        let location = go(fx.state.clone(), user).await;
        assert!(location.contains("code="), "{location}");
        let _ = fx.state.storage.clients().delete(&client_id).await;
        fx.cleanup().await;
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn organization_mfa_is_enforced_at_sign_in_and_not_only_at_switch_org() {
        // DB-backed. Before this a password or a link signed in with no second factor and only
        // `/switch-org` looked at `is_mfa_required`.
        if test_database_url().is_none() {
            return;
        }
        let _row = ROW_LOCK.lock().await;
        let mut fx = Fx::new(true, settings(false, true), false, true).await;
        let plain = Fx::new(true, settings(false, true), false, false).await;
        let user = fx.user_on(&fx.domain.clone()).await;
        let mut plain = plain;
        let free = plain.user_on(&plain.domain.clone()).await;

        // A password sign-in with no factor must enroll one first.
        let res = fx.login(&user, PASSWORD).await;
        assert_eq!(res.status, StatusCode::OK, "{}", res.text());
        let body = res.json();
        assert_eq!(body["requires_mfa"], json!(true), "{body}");
        assert_eq!(body["enrollment_required"], json!(true), "{body}");
        assert!(body["mfa_token"].is_string(), "{body}");
        assert!(body.get("access_token").is_none(), "{body}");

        // So does a magic link.
        let original = magic_link_on(&fx.state).await;
        let token = link_for(&fx.state, &user.email).await;
        let res = request_json(
            &fx.app,
            Method::POST,
            "/magic-link/verify",
            &json!({"token": token}),
        )
        .await;
        fx.state
            .storage
            .sign_in_experience()
            .update(&original, None)
            .await
            .unwrap();
        let body: Value = res.json();
        assert_eq!(body["enrollment_required"], json!(true), "{body}");
        assert!(body.get("access_token").is_none(), "{body}");

        // An account on an organization without the flag is unaffected.
        let res = plain.login(&free, PASSWORD).await;
        assert_eq!(res.status, StatusCode::OK, "{}", res.text());
        assert!(res.json()["access_token"].is_string());

        assert!(super::org_requires_mfa(&fx.state, &user).await.unwrap());
        assert!(!super::org_requires_mfa(&plain.state, &free).await.unwrap());
        fx.cleanup().await;
        plain.cleanup().await;
    }
}
