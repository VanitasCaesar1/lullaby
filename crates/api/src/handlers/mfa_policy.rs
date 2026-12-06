//! MFA policy enforcement (`sign_in_experience.mfa.policy`, `organizations.is_mfa_required`).
//!
//! # First-factor logins (`POST /login`, `POST /login/phone`)
//!
//! After the first factor succeeds, a user who already has a second factor goes through the
//! existing `mfa_required` challenge and `/login/mfa`. For a user with none, the policy decides:
//!
//! | policy                                              | no-factor user                          |
//! |-----------------------------------------------------|-----------------------------------------|
//! | `mandatory`                                         | `requires_mfa` + `enrollment_required`  |
//! | `prompt_only_at_sign_in`, `prompt_at_sign_in_and_sign_up` | tokens, plus `mfa_prompt: true`    |
//! | `no_prompt`                                         | tokens, nothing added                   |
//!
//! Sign-up (`POST /register/email/complete`) differs: an organization that requires MFA and owns the
//! domain still gets the enrolment challenge, but the global `mandatory` policy returns tokens with
//! `mfa_prompt: true` ([`sign_up_policy`]).
//!
//! # Passwordless first factors
//!
//! SMS and email codes (`/otp/verify`, `/phone/otp/verify`, `/email/otp/verify`), magic links,
//! Google and Apple ID tokens (`/social/token`) and upstream ID tokens go through [`passwordless_second_factor`]: a user with an authenticator app gets the same
//! `requires_mfa` challenge as after a password, and a user with no factor under `mandatory` gets
//! the enrollment step. A passkey alone is not asked for after a code. The browser redirect
//! sign-ins (Google, Apple, upstream callbacks) cannot show a step, so an account that owes one
//! goes back to the client with `error=interaction_required`.
//!
//! # Enrollment token
//!
//! In the `mandatory` case the response's `mfa_token` is also an *enrollment token*. It is an
//! opaque random id kept server-side (not a JWT), so no JWT-accepting route (admin, userinfo,
//! introspection, token exchange) can mistake it for an access token. `auth_middleware`
//! accepts it, in place of a bearer access token, on exactly the routes in
//! [`is_enrollment_route`] and nowhere else. It lives while its `mfa_challenge:` entry lives
//! (10 minutes, and until five failed `/login/mfa` attempts burn it), so after enrolling the
//! client finishes with `/login/mfa` and the same token.
//!
//! # Organization MFA
//!
//! At sign-in, the organization that owns the account's verified email domain and has
//! `is_mfa_required` makes the sign-in owe a second factor (`super::org_sign_in`): the
//! authenticator challenge, or enrollment when the account has none, on every path above.
//!
//! [`require_org_mfa`] backs `/switch-org`: when the organization has `is_mfa_required` and the
//! session's `amr` shows no second factor, the switch is refused with
//! `403 {"error":"mfa_required_for_organization"}`. The base login is never blocked.

use axum::http::Method;
use lullaby_common::MfaPolicy;
use serde::Serialize;
use uuid::Uuid;

use super::adaptive_mfa::{AdaptiveReason, SignInContext};
use super::login::{LoginResponse, MFA_CHALLENGE_PREFIX};
use crate::error::{ApiError, ErrorCode};
use crate::AppState;

/// Cache key prefix marking a `mfa_challenge:` id as an enrollment-scoped token.
pub(crate) const ENROLL_PREFIX: &str = "mfa_enroll:";
/// Enrollment takes longer than typing a code: 10 minutes.
const ENROLL_TTL_SECS: u64 = 600;

/// What the MFA policy asks of a first-factor login.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum FirstFactorMfa {
    /// Nothing to add: the user has a factor (the existing challenge handles it), or the policy
    /// is `no_prompt`.
    None,
    /// Issue tokens and add `mfa_prompt: true`.
    Prompt,
    /// Do not issue tokens; the user must enroll a factor first.
    EnrollmentRequired,
}

/// Decide what a successful first-factor login owes the MFA policy.
///
/// Fails closed: if the row cannot be read the login is refused with 503, because `mandatory`
/// must not turn off when the database blips.
pub(crate) async fn first_factor_policy(
    state: &AppState,
    user: &lullaby_common::User,
) -> Result<FirstFactorMfa, ApiError> {
    if user.has_2fa_enabled() {
        return Ok(FirstFactorMfa::None);
    }
    // The organization that owns the account's email domain requires a second factor, whatever
    // the global policy says.
    if super::org_sign_in::org_requires_mfa(state, user).await? {
        return Ok(FirstFactorMfa::EnrollmentRequired);
    }
    let exp = state
        .storage
        .sign_in_experience()
        .get()
        .await
        .map_err(|e| {
            tracing::error!(error = %e, "sign_in_experience unavailable; refusing login");
            ApiError::from_code(
                ErrorCode::SignInExperienceUnavailable,
                "Service unavailable",
            )
        })?;
    Ok(match exp.mfa.policy {
        MfaPolicy::Mandatory => FirstFactorMfa::EnrollmentRequired,
        MfaPolicy::PromptOnlyAtSignIn | MfaPolicy::PromptAtSignInAndSignUp => {
            FirstFactorMfa::Prompt
        }
        MfaPolicy::NoPrompt => FirstFactorMfa::None,
    })
}

/// What the MFA policy asks of a brand-new account (`POST /register/email/complete`).
///
/// The founder's decision (28 Nov 2026): the organization that owns the address's domain and
/// requires MFA keeps its enrolment challenge before tokens (its admin chose that), but the
/// global `mandatory` policy does not block sign-up. A new person gets tokens and `mfa_prompt:
/// true`, and the app or site decides whether to ask for a passkey. The `prompt_*` policies
/// also say `mfa_prompt: true`; `no_prompt` adds nothing. Fails closed like
/// [`first_factor_policy`].
pub(crate) async fn sign_up_policy(
    state: &AppState,
    user: &lullaby_common::User,
) -> Result<FirstFactorMfa, ApiError> {
    if super::org_sign_in::org_requires_mfa(state, user).await? {
        return Ok(FirstFactorMfa::EnrollmentRequired);
    }
    let exp = state
        .storage
        .sign_in_experience()
        .get()
        .await
        .map_err(|e| {
            tracing::error!(error = %e, "sign_in_experience unavailable; refusing sign-up");
            ApiError::from_code(
                ErrorCode::SignInExperienceUnavailable,
                "Service unavailable",
            )
        })?;
    Ok(match exp.mfa.policy {
        MfaPolicy::Mandatory
        | MfaPolicy::PromptOnlyAtSignIn
        | MfaPolicy::PromptAtSignInAndSignUp => FirstFactorMfa::Prompt,
        MfaPolicy::NoPrompt => FirstFactorMfa::None,
    })
}

/// The `mfa_required` response for a user who must enroll a factor, with an enrollment token.
pub(crate) async fn create_enrollment_challenge(
    state: &AppState,
    user: &lullaby_common::User,
    first_factor: &str,
) -> Result<LoginResponse, ApiError> {
    let token = Uuid::new_v4().to_string();
    let sessions = state.storage.sessions();
    // The challenge entry is what `/login/mfa` redeems; the enrollment entry only marks the scope.
    let stored = async {
        sessions
            .store_temp(
                &format!("{MFA_CHALLENGE_PREFIX}{token}"),
                &user.id.to_string(),
                ENROLL_TTL_SECS,
            )
            .await?;
        sessions
            .store_temp(
                &format!("{ENROLL_PREFIX}{token}"),
                &user.id.to_string(),
                ENROLL_TTL_SECS,
            )
            .await
    }
    .await;
    if let Err(e) = stored {
        tracing::error!(error = %e, "Failed to store MFA enrollment challenge");
        return Err(ApiError::internal());
    }
    remember_first_factor(state, &token, first_factor).await?;
    tracing::info!(user_id = %user.id, "MFA enrollment required before tokens are issued");
    crate::sign_in_counters::note_mfa_required();
    Ok(LoginResponse {
        requires_mfa: Some(true),
        mfa_token: Some(token),
        mfa_methods: Some(Vec::new()),
        enrollment_required: Some(true),
        ..Default::default()
    })
}

/// A passwordless sign-in's answer: tokens in the route's own shape, or the `POST /login`
/// challenge (`requires_mfa`, `mfa_token`, `mfa_methods`, maybe `enrollment_required`) when a
/// second factor is owed. Both are 200, as `POST /login/phone` already answers; a client that
/// does not know the challenge finds no tokens and stops. `/login/mfa` finishes the sign-in.
#[derive(Debug, Serialize, utoipa::ToSchema)]
#[serde(untagged)]
pub enum SignInOutcome<T> {
    Tokens(T),
    MfaRequired(Box<LoginResponse>),
}

/// What a passwordless first factor owes: the challenge to answer instead of tokens, if any, and
/// the adaptive rule that fired, if any.
pub(crate) struct SecondFactorStep {
    /// `Some` is the challenge to answer with instead of tokens.
    pub challenge: Option<LoginResponse>,
    /// The adaptive rule that fired (`adaptive_mfa`). With a challenge it is already kept with it
    /// for the audit event the completed sign-in writes; without one the caller writes it on its
    /// own sign-in event.
    pub adaptive: Option<AdaptiveReason>,
}

/// The MFA step after a passwordless first factor: an SMS or email code, a magic link, a
/// social or upstream ID token. The adaptive rules are evaluated
/// here, once, from `ctx`.
///
/// - An authenticator app (TOTP) the user turned on is always asked for. Before this, any of
///   these methods skipped it. The response is the same whether or not an adaptive rule fired
///   (no `reason`): the reason is kept for the audit event.
/// - A user with no second factor under the `mandatory` policy must enroll one, as after a
///   password.
/// - A passkey alone is not asked for: passkeys sign in by themselves, an app may enroll them
///   without asking, and no client can answer a passkey step after a code.
/// - A person with no factor is never blocked by an adaptive rule: it only reaches the audit
///   event (and, in a later commit, the alert).
pub(crate) async fn passwordless_second_factor(
    state: &AppState,
    user: &lullaby_common::User,
    ctx: &SignInContext<'_>,
) -> Result<SecondFactorStep, ApiError> {
    let adaptive = super::adaptive_mfa::adaptive_reason(state, user, ctx).await;
    let challenge = match owed_after_passwordless(state, user).await? {
        Some(Owed::Code) => {
            tracing::info!(
                user_id = %user.id,
                adaptive_reason = adaptive.map(AdaptiveReason::as_str),
                "Authenticator code required after a passwordless sign-in"
            );
            Some(
                super::login::create_mfa_challenge_with(
                    state,
                    user,
                    None,
                    adaptive,
                    ctx.first_factor,
                )
                .await?,
            )
        }
        Some(Owed::Enrollment) => {
            let challenge = create_enrollment_challenge(state, user, ctx.first_factor).await?;
            if let (Some(reason), Some(token)) = (adaptive, challenge.mfa_token.as_deref()) {
                super::adaptive_mfa::remember_reason(state, token, reason).await;
            }
            Some(challenge)
        }
        None => None,
    };
    Ok(SecondFactorStep {
        challenge,
        adaptive,
    })
}

/// Whether a passwordless sign-in owes a second factor, without starting a challenge, and the
/// adaptive rule that fired. For the browser redirect sign-ins (Google, Apple, upstream), which
/// have no page to ask for a step: one that owes it goes back with `interaction_required`.
pub(crate) async fn owes_second_factor(
    state: &AppState,
    user: &lullaby_common::User,
    ctx: &SignInContext<'_>,
) -> Result<Owes, ApiError> {
    let adaptive = super::adaptive_mfa::adaptive_reason(state, user, ctx).await;
    Ok(Owes {
        owed: owed_after_passwordless(state, user).await?.is_some(),
        adaptive,
    })
}

/// The answer of [`owes_second_factor`].
pub(crate) struct Owes {
    pub owed: bool,
    pub adaptive: Option<AdaptiveReason>,
}

/// What [`passwordless_second_factor`] asks for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Owed {
    /// The authenticator code (or a backup code, or a passkey the user also has).
    Code,
    /// No factor yet under the `mandatory` policy: enroll one first.
    Enrollment,
}

/// Whether a code or a link alone signs `user` in: [`passwordless_second_factor`] would ask for
/// nothing more (no authenticator code, no enrolment owed). Adaptive rules are left out: they
/// depend on the sign-in, not the account.
pub(crate) async fn code_alone_signs_in(
    state: &AppState,
    user: &lullaby_common::User,
) -> Result<bool, ApiError> {
    Ok(owed_after_passwordless(state, user).await?.is_none())
}

async fn owed_after_passwordless(
    state: &AppState,
    user: &lullaby_common::User,
) -> Result<Option<Owed>, ApiError> {
    if user.has_totp() {
        return Ok(Some(Owed::Code));
    }
    // A code or a link cannot be followed by a passkey step, so under organization MFA even a
    // passkey-only account owes enrolment. Its enrolment token is refused there (an account
    // with a factor adds another only with a `factor_enrol` proof, `passkey::require_enrol_proof`),
    // so that person signs in with the passkey and adds the app from the account pages.
    if super::org_sign_in::org_requires_mfa(state, user).await? {
        return Ok(Some(Owed::Enrollment));
    }
    Ok(match first_factor_policy(state, user).await? {
        FirstFactorMfa::EnrollmentRequired => Some(Owed::Enrollment),
        FirstFactorMfa::None | FirstFactorMfa::Prompt => None,
    })
}

/// Drop the enrollment scope once the login it belonged to is complete.
pub(crate) async fn burn_enrollment(state: &AppState, token: &str) {
    if let Err(e) = state
        .storage
        .sessions()
        .delete_temp(&format!("{ENROLL_PREFIX}{token}"))
        .await
    {
        tracing::warn!(error = %e, "Failed to delete MFA enrollment scope");
    }
}

/// The factor an enrollment-scoped request enrolls, if the route is one enrollment may reach.
/// This is the whole allowlist: no other route accepts an enrollment token.
pub(crate) fn is_enrollment_route(method: &Method, path: &str) -> Option<&'static str> {
    if method != Method::POST {
        return None;
    }
    match path {
        "/2fa/totp/setup" | "/2fa/totp/enable" => Some("totp"),
        "/2fa/passkey/register/start" | "/2fa/passkey/register/finish" => Some("webauthn"),
        _ => None,
    }
}

/// Resolve an enrollment token to its user for an allowlisted route.
///
/// `factor` is what the route enrolls (from [`is_enrollment_route`]); the factor must still be
/// enabled in the sign-in experience. `Ok(None)` means the token is not a live enrollment token.
pub(crate) async fn resolve_enrollment_token(
    state: &AppState,
    token: &str,
    factor: &str,
) -> Result<Option<Uuid>, ApiError> {
    // Tokens are 36-character UUIDs. Anything else is not one; do not query with it.
    if token.len() != 36 {
        return Ok(None);
    }
    let sessions = state.storage.sessions();
    let enrolled = sessions
        .get_temp(&format!("{ENROLL_PREFIX}{token}"))
        .await
        .map_err(ApiError::internal_from)?;
    let challenge = sessions
        .get_temp(&format!("{MFA_CHALLENGE_PREFIX}{token}"))
        .await
        .map_err(ApiError::internal_from)?;
    // Both entries must name the same user. A burned challenge (too many failed attempts) or a
    // finished login ends the enrollment scope even if its own entry has not expired yet.
    let user_id = match (enrolled, challenge) {
        (Some(a), Some(b)) if a == b => Uuid::parse_str(&a).ok(),
        _ => None,
    };
    let Some(user_id) = user_id else {
        return Ok(None);
    };

    let exp = state
        .storage
        .sign_in_experience()
        .get()
        .await
        .map_err(ApiError::internal_from)?;
    if !exp.mfa.factors.iter().any(|f| f == factor) {
        return Ok(None);
    }

    let user = state
        .storage
        .users()
        .get(user_id)
        .await
        .map_err(ApiError::internal_from)?;
    Ok(user.filter(|u| !u.status.is_retired()).map(|u| u.id))
}

/// Whether `amr` records a second factor: two verified factor classes
/// (`lullaby_common::amr::is_multi_factor`). The `mfa` marker counts for nothing, so a single
/// factor (an email or phone code, a link, a federated sign-in, a passkey without `uv`) never
/// passes; a passkey the authenticator user-verified (`passkey` + `uv`) does.
pub(crate) fn has_second_factor(amr: &[String]) -> bool {
    lullaby_common::amr::is_multi_factor(amr)
}

/// The `amr` value that says the organization's IdP used more than one factor.
pub(crate) const IDP_MFA: &str = "idp_mfa";

/// Whether `amr` carries `idp_mfa` from the IdP of `org_id`: the session is bound to that
/// organization and records it.
fn idp_mfa_for(amr: &[String], sso_org_id: Option<Uuid>, org_id: Uuid) -> bool {
    sso_org_id == Some(org_id) && amr.iter().any(|m| m == IDP_MFA)
}

/// Whether a session with `amr`, bound to `sso_org_id`, meets `org`'s MFA requirement: no
/// requirement, a second factor, or (bound to `org` only) the IdP's `idp_mfa` or the connection's
/// attestation.
fn org_mfa_satisfied(
    org: &lullaby_common::Organization,
    amr: &[String],
    sso_org_id: Option<Uuid>,
) -> bool {
    !org.is_mfa_required
        || has_second_factor(amr)
        || idp_mfa_for(amr, sso_org_id, org.id)
        || (sso_org_id == Some(org.id) && super::sso_mfa::attests(org.sso_config.as_ref()))
}

/// Cache key prefix for the first factor an MFA challenge followed.
const FIRST_FACTOR_PREFIX: &str = "mfa_first_factor:";

/// Keep the first factor a challenge (`mfa_token`) followed, so `/login/mfa` records the real
/// methods (`email_otp` + `totp`, not `password` + `totp`). A failed write refuses the sign-in.
pub(crate) async fn remember_first_factor(
    state: &AppState,
    mfa_id: &str,
    first_factor: &str,
) -> Result<(), ApiError> {
    state
        .storage
        .sessions()
        .store_temp(
            &format!("{FIRST_FACTOR_PREFIX}{mfa_id}"),
            first_factor,
            ENROLL_TTL_SECS,
        )
        .await
        .map_err(|e| {
            tracing::error!(error = %e, "Failed to store the first factor of an MFA challenge");
            ApiError::internal()
        })
}

/// The login-history method of a sign-in whose first factor was `first_factor` (an `amr` value kept
/// with its MFA challenge). `/login/mfa` records the sign-in it finishes as this method, so a
/// magic-link or e-mail-code sign-in that owed an authenticator code is not logged as a password
/// one. `None` (a challenge older than the kept factor, or a lost write) and any value this
/// table does not know stay `Password`, as every such sign-in was recorded before.
pub(crate) fn login_method_of(first_factor: Option<&str>) -> lullaby_common::LoginMethod {
    use lullaby_common::amr::method;
    use lullaby_common::LoginMethod;
    match first_factor {
        Some(method::EMAIL_OTP) => LoginMethod::EmailOtp,
        Some(method::MAGIC_LINK) => LoginMethod::MagicLink,
        Some(method::SMS) => LoginMethod::PhoneOtp,
        Some(method::PASSKEY) => LoginMethod::Passkey,
        Some(method::FEDERATED) => LoginMethod::Sso,
        Some("ldap") => LoginMethod::Ldap,
        _ => LoginMethod::Password,
    }
}

/// The first factor kept for `mfa_id`, left in place (a failed second-factor check reads it
/// without spending it). `None` when unknown, which callers treat as "not a password".
pub(crate) async fn peek_first_factor(state: &AppState, mfa_id: &str) -> Option<String> {
    state
        .storage
        .sessions()
        .get_temp(&format!("{FIRST_FACTOR_PREFIX}{mfa_id}"))
        .await
        .ok()
        .flatten()
}

/// The first factor kept for `mfa_id`, taken once. `None` (an older challenge, or a lost write)
/// records the second factor alone, which is not multi-factor: it fails closed.
pub(crate) async fn take_first_factor(state: &AppState, mfa_id: &str) -> Option<String> {
    state
        .storage
        .sessions()
        .consume_temp(&format!("{FIRST_FACTOR_PREFIX}{mfa_id}"))
        .await
        .ok()
        .flatten()
}

/// Refuse a token for an organization that requires MFA unless the session's `amr` shows a
/// second factor. `Ok(())` for organizations without the flag.
///
/// `idp_mfa` (the organization's IdP says the person used more than one factor)
/// and the organization's connection attestation `idp_enforces_mfa` count only for a
/// session bound to this organization (`sso_org_id == org_id`): another organization's IdP
/// vouches for nothing here.
pub(crate) async fn require_org_mfa(
    state: &AppState,
    org_id: Uuid,
    amr: &[String],
    sso_org_id: Option<Uuid>,
) -> Result<(), ApiError> {
    let org = state
        .storage
        .organizations()
        .get_organization(org_id)
        .await
        .map_err(|e| {
            tracing::error!(error = %e, "Failed to read organization for MFA check");
            ApiError::internal()
        })?;
    // A missing organization has no membership either; the caller has already rejected that.
    let Some(org) = org else { return Ok(()) };
    if !org_mfa_satisfied(&org, amr, sso_org_id) {
        tracing::info!(org_id = %org_id, "Organization requires MFA; session has no second factor");
        return Err(ApiError::from_code(
            ErrorCode::MfaRequiredForOrganization,
            "This organization requires a second factor",
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    //! The tests marked "DB-backed" return at once when `LULLABY_TEST_DATABASE_URL` is unset.
    //! They change the one global sign-in experience row, so each holds `ROW_LOCK` and puts the
    //! original row back before it releases it.

    use axum::{http::StatusCode, Router};
    use lullaby_common::{
        MemberRole, Organization, OrganizationMember, Session, SignInExperience, User, UserRole,
    };
    use serde_json::{json, Value};

    use super::*;

    use crate::handlers::sign_in_experience::tests::{authed, user_with_token, ROW_LOCK};
    use crate::test_support::{app_for, request_json, test_database_url, test_state};

    #[test]
    fn the_attestation_counts_only_for_a_session_bound_to_that_organization() {
        let mut org = lullaby_common::Organization::new("A".into(), "a".into(), Uuid::new_v4());
        org.is_mfa_required = true;
        org.sso_config = Some(lullaby_common::SsoConfig::Oidc(
            lullaby_common::OidcConfig {
                issuer: "https://idp.example.test".into(),
                client_id: "c".into(),
                client_secret: "s".into(),
                authorization_endpoint: None,
                token_endpoint: None,
                userinfo_endpoint: None,
                jwks_uri: None,
                scopes: vec!["openid".into()],
                claim_mapping: lullaby_common::OidcClaimMapping::default(),
                idp_enforces_mfa: false,
            },
        ));
        let sso = amr(&["sso"]);
        assert!(
            !org_mfa_satisfied(&org, &sso, Some(org.id)),
            "no signal, no attestation"
        );
        if let Some(lullaby_common::SsoConfig::Oidc(c)) = &mut org.sso_config {
            c.idp_enforces_mfa = true;
        }
        assert!(org_mfa_satisfied(&org, &sso, Some(org.id)));
        // The session's `amr` is not changed by it, and another org's session gains nothing.
        assert!(!org_mfa_satisfied(&org, &sso, Some(Uuid::new_v4())));
        assert!(!org_mfa_satisfied(&org, &sso, None));
        org.is_mfa_required = false;
        assert!(org_mfa_satisfied(&org, &sso, None));
    }

    #[test]
    fn idp_mfa_counts_only_for_the_organization_that_vouched() {
        let (org, other) = (Uuid::new_v4(), Uuid::new_v4());
        let amr = |m: &[&str]| m.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        assert!(idp_mfa_for(&amr(&["sso", "idp_mfa"]), Some(org), org));
        assert!(!idp_mfa_for(&amr(&["sso", "idp_mfa"]), Some(other), org));
        assert!(!idp_mfa_for(&amr(&["sso", "idp_mfa"]), None, org));
        assert!(!idp_mfa_for(&amr(&["sso"]), Some(org), org));
    }

    const PASSWORD: &str = "Str0ng-Passw0rd";

    async fn user_with_password(state: &AppState) -> User {
        let hash = lullaby_core::PasswordService::hash_async(PASSWORD.to_string())
            .await
            .unwrap();
        let mut user = User::new(format!("mfa-{}@example.invalid", Uuid::new_v4()), hash);
        // A password signs in only by a proven address.
        user.email_verified = true;
        state.storage.users().create(&user).await.unwrap();
        user
    }

    async fn set_policy(app: &Router, admin_token: &str, state: &AppState, policy: MfaPolicy) {
        let mut exp = state.storage.sign_in_experience().get().await.unwrap();
        exp.mfa.policy = policy;
        let res = authed(
            app,
            Method::PUT,
            "/admin/sign-in-experience",
            admin_token,
            Some(&serde_json::to_value(&exp).unwrap()),
        )
        .await;
        assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    }

    async fn login(app: &Router, user: &User) -> crate::test_support::TestResponse {
        request_json(
            app,
            Method::POST,
            "/login",
            &json!({"email": user.email, "password": PASSWORD}),
        )
        .await
    }

    fn with_passkey(mut user: User) -> User {
        user.webauthn_credentials
            .push(lullaby_common::user::WebAuthnCredential {
                id: "cred-1".into(),
                name: "Phone".into(),
                credential_data: "{}".into(),
                created_at: chrono::Utc::now(),
                last_used: None,
            });
        user
    }

    /// An email-code sign-in from an unknown address.
    fn ctx() -> SignInContext<'static> {
        SignInContext::from_headers(&axum::http::HeaderMap::new(), "email_otp")
    }

    fn with_totp(mut user: User) -> User {
        user.totp_secret = Some(lullaby_core::TotpService::generate_secret().unwrap());
        user.totp_enabled = true;
        user
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_code_sign_in_asks_for_the_authenticator_app_and_not_for_a_passkey() {
        // DB-backed (the challenge is stored).
        if test_database_url().is_none() {
            return;
        }
        let state = test_state().await;
        let email = format!("mfa-pl-{}@example.invalid", Uuid::new_v4());

        let totp = with_totp(User::new(email.clone(), String::new()));
        let challenge = passwordless_second_factor(&state, &totp, &ctx())
            .await
            .unwrap()
            .challenge
            .expect("an authenticator app is asked for");
        assert_eq!(challenge.requires_mfa, Some(true));
        assert_eq!(challenge.mfa_methods, Some(vec!["totp".to_string()]));
        assert!(challenge.access_token.is_none());
        assert!(
            owes_second_factor(&state, &totp, &ctx())
                .await
                .unwrap()
                .owed
        );

        // An app may enroll passkeys without asking; a passkey alone never blocks a code sign-in,
        // whatever the policy (a passkey counts as the factor `mandatory` wants).
        let passkey = with_passkey(User::new(email, String::new()));
        assert!(passwordless_second_factor(&state, &passkey, &ctx())
            .await
            .unwrap()
            .challenge
            .is_none());
        assert!(
            !owes_second_factor(&state, &passkey, &ctx())
                .await
                .unwrap()
                .owed
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_code_sign_in_without_a_factor_follows_the_policy() {
        // DB-backed.
        if test_database_url().is_none() {
            return;
        }
        let _row = ROW_LOCK.lock().await;
        let state = test_state().await;
        let app = app_for(state.clone()).await;
        let (admin, admin_token) = user_with_token(&state, UserRole::Admin).await;
        let original: SignInExperience = state.storage.sign_in_experience().get().await.unwrap();
        let user = User::new(
            format!("mfa-pl-{}@example.invalid", Uuid::new_v4()),
            String::new(),
        );

        for policy in [
            MfaPolicy::NoPrompt,
            MfaPolicy::PromptOnlyAtSignIn,
            MfaPolicy::PromptAtSignInAndSignUp,
        ] {
            set_policy(&app, &admin_token, &state, policy).await;
            assert!(
                passwordless_second_factor(&state, &user, &ctx())
                    .await
                    .unwrap()
                    .challenge
                    .is_none(),
                "{policy:?}"
            );
        }
        set_policy(&app, &admin_token, &state, MfaPolicy::Mandatory).await;
        let challenge = passwordless_second_factor(&state, &user, &ctx())
            .await
            .unwrap()
            .challenge;

        state
            .storage
            .sign_in_experience()
            .update(&original, None)
            .await
            .unwrap();
        let _ = state.storage.users().delete(admin.id).await;
        let challenge = challenge.expect("mandatory: enroll first");
        assert_eq!(challenge.enrollment_required, Some(true));
        assert!(challenge.access_token.is_none());
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_browser_social_sign_in_that_owes_a_factor_goes_back_with_an_error() {
        // DB-backed (the code row would be stored).
        if test_database_url().is_none() {
            return;
        }
        let state = test_state().await;
        let user = with_totp(User::new(
            format!("mfa-pl-{}@example.invalid", Uuid::new_v4()),
            String::new(),
        ));
        let res = super::super::social::complete_social_web_login(
            &state,
            &user,
            &super::super::authorize::AuthorizeRequest {
                client_id: "test-client".to_string(),
                redirect_uri: "https://app.example.invalid/callback".to_string(),
                state: Some("st-1".to_string()),
                ..Default::default()
            },
            &axum::http::HeaderMap::new(),
        )
        .await
        .unwrap();
        let location = res
            .headers()
            .get(axum::http::header::LOCATION)
            .unwrap()
            .to_str()
            .unwrap()
            .to_string();
        assert!(
            location.starts_with("https://app.example.invalid/callback?error=interaction_required"),
            "{location}"
        );
        assert!(location.ends_with("&state=st-1"), "{location}");
        assert!(!location.contains("code="), "{location}");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn policy_decides_what_a_factorless_login_gets() {
        // DB-backed.
        if test_database_url().is_none() {
            return;
        }
        let _row = ROW_LOCK.lock().await;
        let state = test_state().await;
        let app = app_for(state.clone()).await;
        let (admin, admin_token) = user_with_token(&state, UserRole::Admin).await;
        let original: SignInExperience = state.storage.sign_in_experience().get().await.unwrap();
        let user = user_with_password(&state).await;

        // Prompting policies (the seed is prompt_only_at_sign_in): tokens plus mfa_prompt.
        for policy in [
            MfaPolicy::PromptOnlyAtSignIn,
            MfaPolicy::PromptAtSignInAndSignUp,
        ] {
            set_policy(&app, &admin_token, &state, policy).await;
            let res = login(&app, &user).await;
            assert_eq!(res.status, StatusCode::OK, "{}", res.text());
            let body = res.json();
            assert!(body["access_token"].is_string(), "{policy:?}");
            assert_eq!(body["mfa_prompt"], json!(true), "{policy:?}");
            assert!(body.get("requires_mfa").is_none());
            assert!(body.get("enrollment_required").is_none());
        }

        // no_prompt: tokens, and the response is exactly what it was before this field existed.
        set_policy(&app, &admin_token, &state, MfaPolicy::NoPrompt).await;
        let res = login(&app, &user).await;
        assert_eq!(res.status, StatusCode::OK, "{}", res.text());
        let body = res.json();
        assert!(body["access_token"].is_string());
        assert!(body.get("mfa_prompt").is_none());

        // mandatory: no tokens, an MFA-required step that says enrollment is needed.
        set_policy(&app, &admin_token, &state, MfaPolicy::Mandatory).await;
        let res = login(&app, &user).await;
        assert_eq!(res.status, StatusCode::OK, "{}", res.text());
        let body = res.json();
        assert_eq!(body["requires_mfa"], json!(true));
        assert_eq!(body["enrollment_required"], json!(true));
        assert!(body["mfa_token"].is_string());
        assert_eq!(body["mfa_methods"], json!([]));
        assert!(body.get("access_token").is_none());
        assert!(body.get("refresh_token").is_none());
        assert!(body.get("mfa_prompt").is_none());

        state
            .storage
            .sign_in_experience()
            .update(&original, None)
            .await
            .unwrap();
        state.storage.users().delete(user.id).await.unwrap();
        state.storage.users().delete(admin.id).await.unwrap();
    }

    /// Sign up a new password account through the four `/register/email/*` steps.
    async fn sign_up(
        app: &Router,
        mail: &crate::handlers::reauth::test_helpers::MailStub,
        email: &str,
    ) -> (StatusCode, Value) {
        let post = |uri: &'static str, body: Value| async move {
            let n = Uuid::new_v4().as_u128();
            let ip = format!("198.18.{}.{}", (n >> 8) as u8, n as u8);
            let res = crate::test_support::request_json_with(
                app,
                axum::http::Method::POST,
                uri,
                &body,
                &[("x-real-ip", ip.as_str())],
            )
            .await;
            (res.status, res.json())
        };
        let (status, started) = post("/register/email/start", json!({"email": email})).await;
        assert_eq!(status, StatusCode::OK, "{started}");
        let signup = started["signup_token"].clone();
        let code = mail.last_code().expect("a mailed code");
        let (status, body) = post(
            "/register/email/verify",
            json!({"signup_token": signup, "code": code}),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let (status, body) = post(
            "/register/email/password",
            json!({"signup_token": signup, "password": PASSWORD}),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        post("/register/email/complete", json!({"signup_token": signup})).await
    }

    /// Sign-up and the MFA policy (founder, 28 Nov 2026): an organization that requires MFA and
    /// owns the address's domain keeps its enrolment challenge before tokens; the global
    /// `mandatory` and `prompt_*` policies return tokens with `mfa_prompt: true`; `no_prompt`
    /// adds nothing.
    #[tokio::test(flavor = "multi_thread")]
    async fn register_email_complete_follows_the_sign_up_rule() {
        if test_database_url().is_none() {
            return;
        }
        let Some(redis) = crate::test_support::test_redis().await else {
            return;
        };
        let mail = crate::handlers::reauth::test_helpers::MailStub::start().await;
        let mail_base = mail.base.clone();
        let state = crate::test_support::test_state_with_cache(redis.cache.clone(), move |c| {
            c.email.api_key = "test-key".to_string();
            c.email.api_base = mail_base;
        })
        .await;
        let app = app_for(state.clone()).await;
        let _row = ROW_LOCK.lock().await;
        let original: SignInExperience = state.storage.sign_in_experience().get().await.unwrap();
        let set_policy = |policy: MfaPolicy| {
            let mut exp = original.clone();
            exp.mfa.policy = policy;
            let state = state.clone();
            async move {
                state
                    .storage
                    .sign_in_experience()
                    .update(&exp, None)
                    .await
                    .unwrap();
            }
        };
        let mut emails = Vec::new();
        let mut address = |domain: &str| {
            let email = format!("signup-{}@{domain}", Uuid::new_v4().simple());
            emails.push(email.clone());
            email
        };

        // Policy cases, no organization involved.
        for (policy, prompt) in [
            (MfaPolicy::Mandatory, true),
            (MfaPolicy::PromptOnlyAtSignIn, true),
            (MfaPolicy::PromptAtSignInAndSignUp, true),
            (MfaPolicy::NoPrompt, false),
        ] {
            set_policy(policy).await;
            let (status, body) = sign_up(&app, &mail, &address("example.invalid")).await;
            assert_eq!(status, StatusCode::OK, "{policy:?}: {body}");
            assert!(body["access_token"].is_string(), "{policy:?}: {body}");
            assert!(body.get("requires_mfa").is_none(), "{policy:?}: {body}");
            if prompt {
                assert_eq!(body["mfa_prompt"], json!(true), "{policy:?}: {body}");
            } else {
                assert!(body.get("mfa_prompt").is_none(), "{policy:?}: {body}");
            }
        }

        // An organization that requires MFA owns the domain: enrolment before tokens, even
        // when the global policy would only prompt or say nothing.
        let (owner, _) = user_with_token(&state, UserRole::Admin).await;
        let tag = Uuid::new_v4().simple().to_string();
        let org = Organization::new(format!("Signup {tag}"), format!("signup-{tag}"), owner.id);
        let orgs = state.storage.organizations();
        orgs.create_organization(&org).await.unwrap();
        assert!(orgs.set_mfa_required(org.id, true).await.unwrap());
        let domain = format!("signup-{tag}.example.invalid");
        let now = chrono::Utc::now();
        let row = lullaby_common::DomainVerification {
            id: Uuid::new_v4(),
            organization_id: org.id,
            domain: domain.clone(),
            verification_method: lullaby_common::VerificationMethod::DnsText,
            verification_token: "t".to_string(),
            verified: false,
            verified_at: None,
            created_at: now,
        };
        orgs.create_domain_verification(&row).await.unwrap();
        orgs.mark_domain_verified(row.id).await.unwrap();
        crate::test_support::govern_domain(&state, org.id, row.id, owner.id).await;
        let outcome = async {
            for policy in [MfaPolicy::NoPrompt, MfaPolicy::Mandatory] {
                set_policy(policy).await;
                let (status, body) = sign_up(&app, &mail, &address(&domain)).await;
                assert_owes_enrolment(policy, status, &body);
            }
        }
        .await;

        state
            .storage
            .sign_in_experience()
            .update(&original, None)
            .await
            .unwrap();
        let _ = orgs.delete_organization(org.id).await;
        let _ = state.storage.users().delete(owner.id).await;
        for email in &emails {
            if let Ok(Some(u)) = state.storage.users().get_by_email(email).await {
                let _ = state.storage.users().delete(u.id).await;
            }
        }
        outcome
    }

    fn assert_owes_enrolment(policy: MfaPolicy, status: StatusCode, body: &Value) {
        assert_eq!(status, StatusCode::OK, "{policy:?}: {body}");
        assert!(
            body.get("access_token").is_none() && body.get("refresh_token").is_none(),
            "SECURITY: sign-up issued tokens under organization MFA ({policy:?}): {body}"
        );
        assert_eq!(
            body["enrollment_required"],
            json!(true),
            "{policy:?}: {body}"
        );
        assert!(body["mfa_token"].is_string(), "{policy:?}: {body}");
        assert!(body.get("mfa_prompt").is_none(), "{policy:?}: {body}");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn enrollment_token_enrolls_a_factor_and_nothing_else() {
        // DB-backed.
        if test_database_url().is_none() {
            return;
        }
        let _row = ROW_LOCK.lock().await;
        let mut state = test_state().await;
        // `/login/mfa` counts its attempts in the cache.
        let Some(_redis) = crate::test_support::give_redis(&mut state).await else {
            return;
        };
        let app = app_for(state.clone()).await;
        let (admin, admin_token) = user_with_token(&state, UserRole::Admin).await;
        let original: SignInExperience = state.storage.sign_in_experience().get().await.unwrap();
        let user = user_with_password(&state).await;
        set_policy(&app, &admin_token, &state, MfaPolicy::Mandatory).await;

        let res = login(&app, &user).await;
        let enroll: String = res.json()["mfa_token"].as_str().unwrap().to_string();

        // Rejected anywhere an access token is expected.
        for (method, uri) in [
            (Method::GET, "/profile"),
            (Method::GET, "/2fa/totp/status"),
            (Method::GET, "/2fa/passkeys"),
            (Method::GET, "/sessions"),
            (Method::GET, "/admin/users"),
            (Method::GET, "/userinfo"),
        ] {
            let res = authed(&app, method.clone(), uri, &enroll, None).await;
            assert_eq!(res.status, StatusCode::UNAUTHORIZED, "{method} {uri}");
        }
        let res = authed(
            &app,
            Method::DELETE,
            "/2fa/totp",
            &enroll,
            Some(&json!({"code": "123456"})),
        )
        .await;
        assert_eq!(res.status, StatusCode::UNAUTHORIZED, "disable");
        let res = authed(
            &app,
            Method::POST,
            "/switch-org",
            &enroll,
            Some(&json!({"org_id": Uuid::new_v4()})),
        )
        .await;
        assert_eq!(res.status, StatusCode::UNAUTHORIZED, "switch-org");
        // A token that is not an enrollment token is rejected on the enrollment routes too.
        for bad in ["not-a-token", &Uuid::new_v4().to_string()] {
            let res = authed(&app, Method::POST, "/2fa/totp/setup", bad, None).await;
            assert_eq!(res.status, StatusCode::UNAUTHORIZED, "{bad}");
        }

        // Accepted on the enrollment routes.
        let res = authed(&app, Method::POST, "/2fa/totp/setup", &enroll, None).await;
        assert_eq!(res.status, StatusCode::OK, "{}", res.text());
        let secret = res.json()["secret"].as_str().unwrap().to_string();

        // The existing /login/mfa cannot finish before a factor is enabled.
        let code =
            lullaby_core::TotpService::generate_current(&secret, &user.email, "Lullaby").unwrap();
        let res = request_json(
            &app,
            Method::POST,
            "/login/mfa",
            &json!({"mfa_token": enroll, "code": code}),
        )
        .await;
        assert_ne!(
            res.status,
            StatusCode::OK,
            "no tokens before enabling a factor"
        );

        let res = authed(
            &app,
            Method::POST,
            "/2fa/totp/enable",
            &enroll,
            Some(&json!({"code": code})),
        )
        .await;
        assert_eq!(res.status, StatusCode::OK, "{}", res.text());

        // Now /login/mfa with the same token completes the login, with a second factor in amr.
        let code =
            lullaby_core::TotpService::generate_current(&secret, &user.email, "Lullaby").unwrap();
        let res = request_json(
            &app,
            Method::POST,
            "/login/mfa",
            &json!({"mfa_token": enroll, "code": code}),
        )
        .await;
        assert_eq!(res.status, StatusCode::OK, "{}", res.text());
        let body: Value = res.json();
        let access = body["access_token"].as_str().unwrap();
        let claims = state.jwt_service.verify_access_token(access).unwrap();
        assert!(has_second_factor(&claims.amr), "amr {:?}", claims.amr);

        // The enrollment scope ended with the login.
        let res = authed(&app, Method::POST, "/2fa/totp/setup", &enroll, None).await;
        assert_eq!(res.status, StatusCode::UNAUTHORIZED, "token is spent");

        state
            .storage
            .sign_in_experience()
            .update(&original, None)
            .await
            .unwrap();
        state.storage.users().delete(user.id).await.unwrap();
        state.storage.users().delete(admin.id).await.unwrap();
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn enrollment_needs_the_factor_enabled_in_the_row() {
        // DB-backed.
        if test_database_url().is_none() {
            return;
        }
        let _row = ROW_LOCK.lock().await;
        let state = test_state().await;
        let app = app_for(state.clone()).await;
        let (admin, admin_token) = user_with_token(&state, UserRole::Admin).await;
        let original: SignInExperience = state.storage.sign_in_experience().get().await.unwrap();
        let user = user_with_password(&state).await;

        let mut exp = original.clone();
        exp.mfa.policy = MfaPolicy::Mandatory;
        exp.mfa.factors = vec!["webauthn".to_string()];
        let res = authed(
            &app,
            Method::PUT,
            "/admin/sign-in-experience",
            &admin_token,
            Some(&serde_json::to_value(&exp).unwrap()),
        )
        .await;
        assert_eq!(res.status, StatusCode::OK, "{}", res.text());

        let enroll = login(&app, &user).await.json()["mfa_token"]
            .as_str()
            .unwrap()
            .to_string();
        let res = authed(&app, Method::POST, "/2fa/totp/setup", &enroll, None).await;
        assert_eq!(
            res.status,
            StatusCode::UNAUTHORIZED,
            "totp is not an allowed factor"
        );
        let res = authed(
            &app,
            Method::POST,
            "/2fa/passkey/register/start",
            &enroll,
            None,
        )
        .await;
        assert_eq!(res.status, StatusCode::OK, "{}", res.text());

        state
            .storage
            .sign_in_experience()
            .update(&original, None)
            .await
            .unwrap();
        state.storage.users().delete(user.id).await.unwrap();
        state.storage.users().delete(admin.id).await.unwrap();
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn org_mfa_flag_blocks_switch_org_without_a_second_factor() {
        // DB-backed.
        if test_database_url().is_none() {
            return;
        }
        let state = test_state().await;
        let app = app_for(state.clone()).await;
        let (admin, admin_token) = user_with_token(&state, UserRole::Admin).await;
        let user = user_with_password(&state).await;

        let org = Organization::new(
            "MFA org".to_string(),
            format!("mfa-{}", Uuid::new_v4()),
            admin.id,
        );
        state
            .storage
            .organizations()
            .create_organization(&org)
            .await
            .unwrap();
        state
            .storage
            .organizations()
            .add_member(&OrganizationMember::new(
                org.id,
                user.id,
                MemberRole::Member,
            ))
            .await
            .unwrap();
        let session = Session::new(
            user.id,
            format!("hash-{}", Uuid::new_v4()),
            chrono::Utc::now() + chrono::Duration::hours(1),
        );
        state.storage.sessions().create(&session).await.unwrap();

        let plain_token = state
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
        let amr = vec![
            "password".to_string(),
            "totp".to_string(),
            "mfa".to_string(),
        ];
        let mfa_token = state
            .jwt_service
            .create_access_token_with_rbac_for_session(
                user.id,
                &user.email,
                None,
                None,
                None,
                None,
                None,
                Some(&amr),
                session.id,
            )
            .unwrap();
        let body = json!({"org_id": org.id});

        // Flag off: a session without a second factor switches fine.
        let res = authed(&app, Method::POST, "/switch-org", &plain_token, Some(&body)).await;
        assert_eq!(res.status, StatusCode::OK, "{}", res.text());

        // Flag on via the admin endpoint.
        let res = authed(
            &app,
            Method::PUT,
            &format!("/admin/organizations/{}/mfa-required", org.id),
            &admin_token,
            Some(&json!({"required": true})),
        )
        .await;
        assert_eq!(res.status, StatusCode::OK, "{}", res.text());

        let res = authed(&app, Method::POST, "/switch-org", &plain_token, Some(&body)).await;
        assert_eq!(res.status, StatusCode::FORBIDDEN);
        assert_eq!(res.json()["error"], "mfa_required_for_organization");

        // With a second factor in amr it goes through, and the base login was never blocked.
        let res = authed(&app, Method::POST, "/switch-org", &mfa_token, Some(&body)).await;
        assert_eq!(res.status, StatusCode::OK, "{}", res.text());
        assert_eq!(
            res.json()["active_org"]["org_id"],
            json!(org.id.to_string())
        );
        let res = login(&app, &user).await;
        assert_eq!(res.status, StatusCode::OK, "{}", res.text());

        // A non-member still gets the membership error, not an MFA hint.
        let (other, other_token) = user_with_token(&state, UserRole::User).await;
        let other_session = Session::new(
            other.id,
            format!("hash-{}", Uuid::new_v4()),
            chrono::Utc::now() + chrono::Duration::hours(1),
        );
        state
            .storage
            .sessions()
            .create(&other_session)
            .await
            .unwrap();
        let other_token_with_sid = state
            .jwt_service
            .create_access_token_with_session(
                other.id,
                &other.email,
                None,
                None,
                None,
                None,
                None,
                other_session.id,
            )
            .unwrap();
        let _ = other_token;
        let res = authed(
            &app,
            Method::POST,
            "/switch-org",
            &other_token_with_sid,
            Some(&body),
        )
        .await;
        assert_eq!(res.status, StatusCode::FORBIDDEN);
        assert_eq!(
            res.json(),
            json!({
                "error": "not_an_organization_member",
                "message": "You are not a member of this organization"
            })
        );

        state
            .storage
            .organizations()
            .delete_organization(org.id)
            .await
            .unwrap();
        state.storage.users().delete(other.id).await.unwrap();
        state.storage.users().delete(user.id).await.unwrap();
        state.storage.users().delete(admin.id).await.unwrap();
    }

    // ── No access token until policy MFA is satisfied (flows-and-contracts §1.2) ─────────

    /// How MFA is made required for the account that signs in.
    #[derive(Clone, Copy, Debug)]
    enum Required {
        /// `sign_in_experience.mfa.policy = mandatory`; no organization involved.
        Policy,
        /// An organization with `is_mfa_required` owns the account's verified email domain; the
        /// policy is `no_prompt`, so only the organization asks.
        Org,
    }

    /// The first factors the rule covers. Each is driven through its own route; the account has
    /// no second factor, so every one of them must end in enrolment, never in tokens.
    #[derive(Clone, Copy, Debug)]
    enum First {
        Password,
        PhonePassword,
        EmailCode,
        SmsCode,
        OtpVerify,
        MagicLink,
        Social,
        Upstream,
        Ldap,
        RegisterEmail,
    }

    /// The matrix: every way MFA is required against every first factor.
    const WAYS: [Required; 2] = [Required::Policy, Required::Org];
    const FIRST_FACTORS: [First; 10] = [
        First::Password,
        First::PhonePassword,
        First::EmailCode,
        First::SmsCode,
        First::OtpVerify,
        First::MagicLink,
        First::Social,
        First::Upstream,
        First::Ldap,
        First::RegisterEmail,
    ];

    impl First {
        fn route(self) -> &'static str {
            match self {
                First::Password => "POST /login",
                First::PhonePassword => "POST /login/phone",
                First::EmailCode => "POST /email/otp/verify",
                First::SmsCode => "POST /phone/otp/verify",
                First::OtpVerify => "POST /otp/verify",
                First::MagicLink => "POST /magic-link/verify",
                First::Social => "POST /social/token",
                First::Upstream => "POST /upstream/:provider/token",
                First::Ldap => "POST /login/ldap (after the directory bind)",
                First::RegisterEmail => "POST /register/email/complete",
            }
        }
    }

    const UPSTREAM_CLIENT: &str = "mfa-matrix-upstream";

    struct Matrix {
        state: AppState,
        app: Router,
        mail: crate::handlers::reauth::test_helpers::MailStub,
        sms: crate::handlers::sms_delivery_tests::Inbox,
        stub: crate::test_support::Stub,
        google_native_id: String,
        org_domain: String,
        password_hash: String,
        emails: Vec<String>,
    }

    impl Matrix {
        async fn post(&self, uri: &str, body: Value) -> (StatusCode, Value) {
            let n = Uuid::new_v4().as_u128();
            let ip = format!("198.19.{}.{}", (n >> 8) as u8, n as u8);
            let res = crate::test_support::request_json_with(
                &self.app,
                Method::POST,
                uri,
                &body,
                &[("x-real-ip", ip.as_str())],
            )
            .await;
            (res.status, res.json())
        }

        fn address(&mut self, way: Required) -> String {
            let domain = match way {
                Required::Policy => "example.invalid",
                Required::Org => self.org_domain.as_str(),
            };
            let email = format!("matrix-{}@{domain}", Uuid::new_v4().simple());
            self.emails.push(email.clone());
            email
        }

        /// A stored account with a verified email, a password and a verified phone, and no
        /// second factor.
        async fn account(&mut self, way: Required) -> User {
            let mut user = User::new(self.address(way), self.password_hash.clone());
            user.email_verified = true;
            user.phone = Some(format!("+1415{:07}", Uuid::new_v4().as_u128() % 10_000_000));
            user.phone_verified = true;
            self.state.storage.users().create(&user).await.unwrap();
            user
        }

        fn last_sms_code(&self) -> String {
            let (_, body) = self.sms.lock().unwrap().last().cloned().expect("an SMS");
            let sent: Value = serde_json::from_slice(&body).unwrap();
            sent["code"].as_str().unwrap().to_string()
        }

        /// Drive `first` for a fresh account with the given way of requiring MFA.
        async fn drive(&mut self, first: First, way: Required) -> (StatusCode, Value) {
            match first {
                First::Password => {
                    let user = self.account(way).await;
                    self.post("/login", json!({"email": user.email, "password": PASSWORD}))
                        .await
                }
                First::PhonePassword => {
                    let user = self.account(way).await;
                    self.post(
                        "/login/phone",
                        json!({"phone": user.phone, "password": PASSWORD}),
                    )
                    .await
                }
                First::EmailCode => {
                    let user = self.account(way).await;
                    let (status, body) = self
                        .post("/email/otp/send", json!({"email": user.email}))
                        .await;
                    assert_eq!(status, StatusCode::OK, "{body}");
                    let code = self.mail.last_code().expect("a mailed code");
                    self.post(
                        "/email/otp/verify",
                        json!({"email": user.email, "code": code}),
                    )
                    .await
                }
                First::SmsCode => {
                    let user = self.account(way).await;
                    let phone = user.phone.clone().unwrap();
                    let (status, sent) = self
                        .post("/phone/otp/request", json!({"phone": phone}))
                        .await;
                    assert_eq!(status, StatusCode::OK, "{sent}");
                    self.post(
                        "/phone/otp/verify",
                        json!({
                            "request_id": sent["request_id"],
                            "phone": phone,
                            "otp": self.last_sms_code(),
                        }),
                    )
                    .await
                }
                First::OtpVerify => {
                    let user = self.account(way).await;
                    let phone = user.phone.clone().unwrap();
                    let (status, sent) = self.post("/otp/send", json!({"identifier": phone})).await;
                    assert_eq!(status, StatusCode::OK, "{sent}");
                    // A code the webhook gateway delivered has no by-phone pointer (only a
                    // provider-verified backend writes one), which `/otp/verify` looks up: write
                    // it the way that backend does.
                    self.state
                        .cache
                        .set(
                            &format!("sms_otp_phone:{phone}"),
                            sent["request_id"].as_str().unwrap(),
                            300,
                        )
                        .await
                        .unwrap();
                    self.post(
                        "/otp/verify",
                        json!({"identifier": phone, "code": self.last_sms_code()}),
                    )
                    .await
                }
                First::MagicLink => {
                    let user = self.account(way).await;
                    let n = Uuid::new_v4().as_u128();
                    let ip = format!("198.19.{}.{}", (n >> 8) as u8, n as u8);
                    let res = crate::handlers::adaptive_mfa::handler_tests::redeem_link(
                        &self.state,
                        &self.app,
                        &user.email,
                        &ip,
                    )
                    .await;
                    (res.status, res.json())
                }
                First::Social => {
                    let user = self.account(way).await;
                    let claims = json!({
                        "sub": format!("g-{}", Uuid::new_v4().simple()),
                        "email": user.email,
                        "email_verified": true,
                        "name": "Asha Rao",
                        "azp": self.google_native_id,
                    });
                    let id_token = self.stub.sign(claims, &self.google_native_id, 300);
                    self.post(
                        "/social/token",
                        json!({"provider": "google", "id_token": id_token}),
                    )
                    .await
                }
                First::Upstream => {
                    let user = self.account(way).await;
                    let nonce = Uuid::new_v4().simple().to_string();
                    let claims = json!({
                        "sub": format!("ms-{}", Uuid::new_v4().simple()),
                        "nonce": nonce,
                        "email": user.email,
                        "email_verified": true,
                        "name": "Asha Rao",
                    });
                    let id_token = self.stub.sign(claims, UPSTREAM_CLIENT, 300);
                    self.post(
                        "/upstream/microsoft/token",
                        json!({"id_token": id_token, "nonce": nonce}),
                    )
                    .await
                }
                First::Ldap => {
                    // The directory bind needs an LDAP server; what follows it is the handler's
                    // own `complete_ldap_sign_in`, called with the bound account.
                    let user = self.account(way).await;
                    let req = crate::handlers::login::LdapLoginRequest {
                        login: user.email.clone(),
                        password: "ignored".into(),
                        app_source: None,
                        client_id: None,
                    };
                    match crate::handlers::login::complete_ldap_sign_in(
                        &self.state,
                        &axum::http::HeaderMap::new(),
                        user,
                        &req,
                    )
                    .await
                    {
                        Ok(axum::Json(answer)) => {
                            (StatusCode::OK, serde_json::to_value(&answer).unwrap())
                        }
                        Err(e) => {
                            use axum::response::IntoResponse;
                            (e.into_response().status(), Value::Null)
                        }
                    }
                }
                First::RegisterEmail => {
                    let email = self.address(way);
                    let (status, started) = self
                        .post("/register/email/start", json!({"email": email}))
                        .await;
                    assert_eq!(status, StatusCode::OK, "{started}");
                    let signup = started["signup_token"].clone();
                    let code = self.mail.last_code().expect("a mailed code");
                    let (status, body) = self
                        .post(
                            "/register/email/verify",
                            json!({"signup_token": signup, "code": code}),
                        )
                        .await;
                    assert_eq!(status, StatusCode::OK, "{body}");
                    let (status, body) = self
                        .post(
                            "/register/email/password",
                            json!({"signup_token": signup, "password": PASSWORD}),
                        )
                        .await;
                    assert_eq!(status, StatusCode::OK, "{body}");
                    self.post("/register/email/complete", json!({"signup_token": signup}))
                        .await
                }
            }
        }
    }

    /// No tokens, and an `mfa_token` for the step that is owed.
    fn assert_owes_second_factor(label: &str, status: StatusCode, body: &Value) {
        assert!(
            body.get("access_token").is_none() && body.get("refresh_token").is_none(),
            "SECURITY: {label} issued tokens while MFA is required: {status} {body}"
        );
        assert_eq!(status, StatusCode::OK, "{label}: {body}");
        assert!(body["mfa_token"].is_string(), "{label}: {body}");
        assert!(
            body["requires_mfa"] == json!(true) || body["enrollment_required"] == json!(true),
            "{label}: {body}"
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn no_access_token_exists_until_policy_mfa_is_satisfied() {
        no_token_matrix(&FIRST_FACTORS).await;
    }

    async fn no_token_matrix(factors: &'static [First]) {
        // DB-backed, and Redis-backed (codes, the MFA challenge).
        if test_database_url().is_none() {
            return;
        }
        let Some(redis) = crate::test_support::test_redis().await else {
            return;
        };
        let mail = crate::handlers::reauth::test_helpers::MailStub::start().await;
        let (sms_url, sms) = crate::handlers::sms_delivery_tests::gateway(StatusCode::OK).await;
        let stub = crate::test_support::spawn_stub(crate::test_support::stub_idp_key()).await;
        let google_native_id = format!("google-native-{}", Uuid::new_v4().simple());
        let state = {
            let (mail_base, issuer, native) = (
                mail.base.clone(),
                stub.base.clone(),
                google_native_id.clone(),
            );
            crate::test_support::test_state_with_cache(redis.cache.clone(), move |c| {
                c.email.api_key = "test-key".to_string();
                c.email.api_base = mail_base;
                c.sms.enabled = true;
                c.sms.provider = Some(lullaby_common::SmsProviderKind::Webhook);
                c.sms.webhook.url = sms_url;
                c.sms.webhook.secret = crate::handlers::sms_delivery_tests::SECRET.into();
                c.social.google.issuer_override = Some(issuer);
                c.social.google.native_client_ids = vec![native];
            })
            .await
        };
        state.jwt_service.add_expected_audience("test-native");
        let app = app_for(state.clone()).await;
        let _row = ROW_LOCK.lock().await;
        let original: SignInExperience = state.storage.sign_in_experience().get().await.unwrap();

        // Every first factor on: magic links, and the upstream provider in the row.
        let mut base = original.clone();
        for m in base.sign_in.iter_mut().filter(|m| m.identifier == "email") {
            m.magic_link = true;
        }
        base.social.push("microsoft".to_string());
        base.validate().unwrap();
        let row_state = state.clone();
        let set_row = move |policy: MfaPolicy| {
            let mut exp = base.clone();
            exp.mfa.policy = policy;
            let state = row_state.clone();
            async move {
                state
                    .storage
                    .sign_in_experience()
                    .update(&exp, None)
                    .await
                    .unwrap();
            }
        };

        let now = chrono::Utc::now();
        state
            .storage
            .upstream_providers()
            .upsert(&lullaby_storage::UpstreamProvider {
                id: "microsoft".to_string(),
                display_name: "Microsoft".to_string(),
                kind: "oidc".to_string(),
                issuer: stub.base.clone(),
                client_id: UPSTREAM_CLIENT.to_string(),
                client_secret_ref: None,
                scopes: vec!["openid".into(), "profile".into(), "email".into()],
                use_pkce: true,
                auto_link: true,
                auto_onboarding: true,
                trust_email: false,
                allowed_domains: None,
                enabled: true,
                created_at: now,
                updated_at: now,
            })
            .await
            .unwrap();

        // The organization that owns `org_domain` requires MFA.
        let (owner, _) = user_with_token(&state, UserRole::Admin).await;
        let tag = Uuid::new_v4().simple().to_string();
        let org = Organization::new(format!("MFA {tag}"), format!("mfa-matrix-{tag}"), owner.id);
        let orgs = state.storage.organizations();
        orgs.create_organization(&org).await.unwrap();
        assert!(orgs.set_mfa_required(org.id, true).await.unwrap());
        let org_domain = format!("mfa-matrix-{tag}.example.invalid");
        let row = lullaby_common::DomainVerification {
            id: Uuid::new_v4(),
            organization_id: org.id,
            domain: org_domain.clone(),
            verification_method: lullaby_common::VerificationMethod::DnsText,
            verification_token: "t".to_string(),
            verified: false,
            verified_at: None,
            created_at: now,
        };
        orgs.create_domain_verification(&row).await.unwrap();
        orgs.mark_domain_verified(row.id).await.unwrap();
        crate::test_support::govern_domain(&state, org.id, row.id, owner.id).await;

        let mut matrix = Matrix {
            password_hash: lullaby_core::PasswordService::hash_async(PASSWORD.to_string())
                .await
                .unwrap(),
            state: state.clone(),
            app: app.clone(),
            mail,
            sms,
            stub,
            google_native_id,
            org_domain,
            emails: Vec::new(),
        };

        // Run the matrix on its own task so a failed assertion still reaches the cleanup.
        let run = tokio::spawn(async move {
            for way in WAYS {
                set_row(match way {
                    Required::Policy => MfaPolicy::Mandatory,
                    Required::Org => MfaPolicy::NoPrompt,
                })
                .await;

                for &first in factors {
                    let (status, body) = matrix.drive(first, way).await;
                    // The second exception (founder, 28 Nov 2026): the global `mandatory` policy
                    // does not block sign-up. A new account gets tokens and `mfa_prompt: true`,
                    // and the app or site decides whether to ask for a passkey. An organization
                    // that requires MFA still owes enrolment before tokens (the arm below).
                    if matches!((first, way), (First::RegisterEmail, Required::Policy)) {
                        assert_eq!(status, StatusCode::OK, "{}: {body}", first.route());
                        assert!(body["access_token"].is_string(), "{body}");
                        assert_eq!(body["mfa_prompt"], json!(true), "{body}");
                        assert!(body.get("requires_mfa").is_none(), "{body}");
                        continue;
                    }
                    assert_owes_second_factor(
                        &format!("{} ({way:?})", first.route()),
                        status,
                        &body,
                    );
                }

                // The exemption: a user-verified passkey counts as two factors, so it is the one
                // first factor that returns tokens, and the token says why (`uv`, `mfa`).
                let email = matrix.address(way);
                let (user, mut key) =
                    crate::handlers::passkey_adaptive_tests::user_with_passkey_at(
                        &matrix.state,
                        false,
                        email,
                    )
                    .await;
                let res = crate::handlers::passkey_adaptive_tests::passkey_sign_in_on(
                    &matrix.app,
                    &user,
                    &mut key,
                    "198.19.7.7",
                    None,
                )
                .await;
                assert_eq!(
                    res.status,
                    StatusCode::OK,
                    "passkey ({way:?}): {}",
                    res.text()
                );
                let body = res.json();
                let token = body["access_token"].as_str().unwrap_or_else(|| {
                    panic!("passkey ({way:?}) is the exemption and returns tokens: {body}")
                });
                let payload = token.split('.').nth(1).unwrap();
                let claims: Value = serde_json::from_slice(
                    &base64::Engine::decode(
                        &base64::engine::general_purpose::URL_SAFE_NO_PAD,
                        payload,
                    )
                    .unwrap(),
                )
                .unwrap();
                let amr = claims["amr"].to_string();
                assert!(amr.contains("\"uv\"") && amr.contains("\"mfa\""), "{amr}");
            }
            matrix
        });
        let outcome = run.await;

        // Put everything back, pass or fail.
        state
            .storage
            .sign_in_experience()
            .update(&original, None)
            .await
            .unwrap();
        let _ = state.storage.upstream_providers().delete("microsoft").await;
        let _ = orgs.delete_organization(org.id).await;
        let _ = state.storage.users().delete(owner.id).await;
        match outcome {
            Ok(matrix) => {
                for email in &matrix.emails {
                    if let Ok(Some(u)) = state.storage.users().get_by_email(email).await {
                        let _ = state.storage.users().delete(u.id).await;
                    }
                }
            }
            Err(e) => std::panic::resume_unwind(e.into_panic()),
        }
    }

    fn amr(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn second_factor_is_read_from_amr() {
        assert!(has_second_factor(&amr(&["password", "totp", "mfa"])));
        assert!(has_second_factor(&amr(&["password", "passkey", "mfa"])));
        assert!(has_second_factor(&amr(&["email_otp", "totp", "mfa"])));
        // One factor is not a second factor, whatever marker comes with it.
        assert!(!has_second_factor(&amr(&["backup"])));
        assert!(!has_second_factor(&amr(&["passkey", "mfa"])));
        // A user-verified passkey is a second factor on its own (product decision), so an
        // organization that requires MFA accepts it; `uv` alone or beside a code is no factor.
        assert!(has_second_factor(&amr(&["passkey", "uv", "mfa"])));
        assert!(!has_second_factor(&amr(&["uv", "mfa"])));
        assert!(!has_second_factor(&amr(&["email_otp", "uv", "mfa"])));
        assert!(!has_second_factor(&amr(&["mfa"])));
        assert!(!has_second_factor(&[]));
        assert!(!has_second_factor(&amr(&["sms"])));
        assert!(!has_second_factor(&amr(&["password"])));
    }

    #[test]
    fn enrollment_allowlist_is_exact() {
        let post = Method::POST;
        assert_eq!(is_enrollment_route(&post, "/2fa/totp/setup"), Some("totp"));
        assert_eq!(is_enrollment_route(&post, "/2fa/totp/enable"), Some("totp"));
        assert_eq!(
            is_enrollment_route(&post, "/2fa/passkey/register/start"),
            Some("webauthn")
        );
        assert_eq!(
            is_enrollment_route(&post, "/2fa/passkey/register/finish"),
            Some("webauthn")
        );
        for path in [
            "/profile",
            "/2fa/totp",
            "/2fa/totp/status",
            "/2fa/totp/verify",
            "/2fa/passkeys",
            "/2fa/backup/regenerate",
            "/switch-org",
            "/2fa/totp/setup/",
            "/admin/users",
        ] {
            assert_eq!(is_enrollment_route(&post, path), None, "{path}");
        }
        assert_eq!(is_enrollment_route(&Method::GET, "/2fa/totp/setup"), None);
        assert_eq!(
            is_enrollment_route(&Method::DELETE, "/2fa/totp/setup"),
            None
        );
    }

    #[test]
    fn a_challenge_is_recorded_under_the_first_factor_it_followed() {
        use lullaby_common::LoginMethod as M;
        for (first, want) in [
            (Some("password"), M::Password),
            (Some("magic_link"), M::MagicLink),
            (Some("email_otp"), M::EmailOtp),
            (Some("sms"), M::PhoneOtp),
            (Some("passkey"), M::Passkey),
            (Some("fed"), M::Sso),
            (Some("ldap"), M::Ldap),
            // Nothing kept, or a value this table does not know, is what it always was.
            (None, M::Password),
            (Some("something-new"), M::Password),
        ] {
            assert_eq!(login_method_of(first), want, "{first:?}");
        }
    }
}
