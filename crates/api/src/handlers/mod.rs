pub mod access_catalog;
#[cfg(test)]
mod access_catalog_tests;
pub mod account;
pub mod account_deletion_otp;
#[cfg(test)]
mod account_deletion_tests;
pub mod activity;
pub mod adaptive_mfa;
pub mod admin;
pub mod admin_users;
pub mod analytics;
pub mod api_keys;
pub mod audit_events;
pub mod audit_export;
pub mod authorize;
pub mod authz_admin;
pub mod backup;
pub mod branding;
pub mod branding_admin;
#[cfg(test)]
mod captcha_risk_tests;
pub mod claims;
pub mod client_auth;
#[cfg(test)]
mod client_session_policy_tests;
pub mod clients;
#[cfg(test)]
mod code_replay_tests;
pub mod coded_error;
pub mod consents;
pub mod console_audit;
pub mod console_guard;
pub mod console_roles;
pub mod developer_scopes;
pub mod device;
#[cfg(test)]
mod device_tests;
pub mod devices;
pub mod discovery;
pub mod dynamic_registration;
pub mod email;
pub mod email_change;
#[cfg(test)]
mod email_change_tests;
#[cfg(test)]
mod email_verify_tests;
pub mod events_feed;
#[cfg(test)]
mod events_feed_tests;
pub mod grants;
pub mod groups;
pub mod identify;
pub mod incidents_admin;
pub mod internal_api_keys;
#[cfg(test)]
mod internal_api_keys_tests;
pub mod internal_directory;
pub mod internal_erasure;
pub mod internal_sign_in_links;
pub mod internal_users;
pub mod introspect;
pub mod jit;
pub mod jwt_templates;
#[cfg(test)]
mod lockout_tests;
pub mod log_streams;
pub mod login;
pub mod logout;
pub mod magic_link;
pub(crate) mod managed_account;
pub mod management_keys;
pub mod messaging_admin;
pub mod metrics;
pub mod mfa_policy;
#[cfg(test)]
mod mfa_writers_tests;
pub mod org_admin;
#[cfg(test)]
mod org_admin_tests;
pub mod org_branding;
#[cfg(test)]
mod org_credential_scope_tests;
pub mod org_credentials;
#[cfg(test)]
mod org_credentials_tests;
pub mod org_m2m;
#[cfg(test)]
mod org_m2m_tests;
pub mod org_owner_guard;
pub mod org_roles;
#[cfg(test)]
mod org_roles_tests;
pub mod org_sign_in;
pub mod org_webhooks;
#[cfg(test)]
mod org_webhooks_tests;
pub mod organizations;
pub mod par;
pub mod passkey;
#[cfg(test)]
mod passkey_adaptive_tests;
pub mod passkey_login;
pub mod password;
#[cfg(test)]
mod password_status_tests;
pub mod phone;
#[cfg(test)]
mod phone_password_tests;
pub mod profile;
#[cfg(test)]
mod protection_alert_tests;
#[cfg(test)]
mod protection_spike_tests;
#[cfg(test)]
mod protection_tests;
mod proven_identifier;
pub mod reauth;
pub mod refresh;
#[cfg(test)]
mod refresh_binding_tests;
pub mod register;
#[cfg(test)]
mod register_unverified_tests;
pub mod retention_admin;
pub mod revoke;
#[cfg(test)]
mod revoke_tests;
pub mod rights_requests;
pub(crate) mod scim_admin;
#[cfg(test)]
mod scim_admin_tests;
pub(crate) mod scim_authority;
#[cfg(test)]
mod scim_authority_tests;
pub(crate) mod scim_deactivate;
#[cfg(test)]
mod scim_enforcement_tests;
pub(crate) mod scim_limits;
pub(crate) mod scim_mappings;
#[cfg(test)]
mod scim_mappings_tests;
#[cfg(test)]
mod scim_view_tests;
pub mod scopes;
pub mod secrets_admin;
pub mod security;
pub mod security_alert;
#[cfg(test)]
mod security_alert_tests;
#[cfg(test)]
mod session_assurance_tests;
#[cfg(test)]
mod session_revoke_on_change_tests;
mod setup_limits;
pub mod setup_link;
pub mod setup_portal;
pub mod setup_scim;
pub mod sign_in_breach;
#[cfg(test)]
mod sign_in_breach_tests;
pub mod sign_in_experience;
#[cfg(test)]
mod sms_delivery_tests;
#[cfg(test)]
mod sms_pumping_tests;
#[cfg(test)]
mod sms_test_mode_tests;
#[cfg(test)]
mod social_tests;
pub mod sso;
pub mod sso_approval;
mod sso_capacity;
pub(crate) mod sso_cert_notice;
pub mod sso_domain;
pub mod sso_draft;
pub(crate) mod sso_enrol;
mod sso_flow;
pub mod sso_handoff;
pub(crate) mod sso_key;
pub mod sso_link;
mod sso_link_limits;
pub(crate) mod sso_mfa;
pub(crate) mod sso_policy;
pub mod sso_reauth;
pub mod sso_test;
pub mod step_up;
pub(crate) mod test_mode;
#[cfg(test)]
mod token_email_tests;
#[cfg(test)]
mod token_lifetime_tests;
#[cfg(test)]
mod token_suspended_tests;

#[cfg(test)]
mod admin_status_tests;
#[cfg(test)]
mod admin_users_tests;
#[cfg(test)]
mod audit_context_tests;
#[cfg(test)]
mod authorize_params_tests;
#[cfg(test)]
mod authz_reconcile_tests;
#[cfg(test)]
mod client_url_tests;
#[cfg(test)]
mod console_api_tests;
#[cfg(test)]
mod console_mfa_tests;
#[cfg(test)]
mod console_owners_tests;
#[cfg(test)]
mod console_roles_tests;
#[cfg(test)]
mod end_session_tests;
#[cfg(test)]
mod factor_change_tests;
#[cfg(test)]
mod factor_enrol_tests;
#[cfg(test)]
mod merge_tests;
#[cfg(test)]
mod org_archive_tests;
#[cfg(test)]
mod org_break_glass_tests;
#[cfg(test)]
mod org_owner_guard_tests;
#[cfg(test)]
mod passwordless_sign_up_tests;
#[cfg(test)]
mod redirect_uri_tests;
#[cfg(test)]
mod setup_link_tests;
#[cfg(test)]
mod setup_portal_tests;
#[cfg(test)]
mod setup_scim_tests;
#[cfg(test)]
mod sso_actor_tests;
#[cfg(test)]
mod sso_approval_tests;
#[cfg(test)]
mod sso_cert_notice_tests;
#[cfg(test)]
mod sso_directory_tests;
#[cfg(test)]
mod sso_domain_approval_tests;
#[cfg(test)]
mod sso_domain_enforcement_tests;
#[cfg(test)]
mod sso_domain_tests;
#[cfg(test)]
mod sso_enrol_tests;
#[cfg(test)]
mod sso_key_tests;
#[cfg(test)]
mod sso_links_tests;
pub mod sso_oidc;
#[cfg(test)]
mod sso_oidc_tests;
#[cfg(test)]
mod sso_policy_tests;
pub mod sso_saml;
#[cfg(test)]
mod sso_saml_tests;
pub mod sso_slo;
pub mod sso_sp_key;
#[cfg(test)]
mod sso_widen_tests;
#[cfg(test)]
mod step_up_hardening_tests;
#[cfg(test)]
mod step_up_routes_tests;
#[cfg(test)]
mod step_up_sweep_tests;
pub mod token;
pub mod token_exchange;
pub mod totp;
#[cfg(test)]
mod totp_setup_tests;
#[cfg(test)]
mod user_delete_tests;
pub mod userinfo;
pub mod webhooks_admin;

pub use account::{change_password, export_data, update_profile};
pub use account_deletion_otp::{
    delete_account, deletion_methods, start_deletion_otp, verify_deletion_otp,
    verify_deletion_password,
};
pub use activity::get_account_activity;
pub use admin::{
    delete_user, get_audit_logs, get_stats, get_user, list_users, unlock_user, update_user_role,
    update_user_status,
};
pub use api_keys::{create_api_key, list_api_keys, revoke_api_key};
pub use audit_events::{
    export_audit_events_v2, export_organization_audit, list_audit_events, list_organization_audit,
    verify_audit_chain,
};
pub use audit_export::export_audit_logs;
pub use authorize::{authorize, authorize_consent, authorize_login};
pub use backup::{backup_count, backup_regenerate, backup_verify};
pub use clients::{
    create_client, delete_client, get_client, list_clients, rotate_client_secret, update_client,
};
pub use device::{device_authorize, device_code, device_status, device_token};
pub use devices::{get_trusted_devices, remove_trusted_device, revoke_all_trusted_devices};
pub use discovery::{jwks, oauth_authorization_server, openid_configuration};
pub use dynamic_registration::dynamic_register_client;
pub use email::{resend_verification, send_verification, verify_email};
pub use email_change::{confirm_email_change, request_email_change, send_email_change_otp};
pub use introspect::introspect;
pub use login::{login, login_ldap, login_mfa, login_mfa_passkey_finish, login_mfa_passkey_start};
pub use logout::logout;
pub use metrics::prometheus_metrics;
pub use par::pushed_authorization_request;
pub use passkey::{passkey_delete, passkey_list, passkey_register_finish, passkey_register_start};
pub use passkey_login::{passkey_login_finish, passkey_login_start};
pub use password::{complete_reset, get_password_policy, request_reset, validate_reset_token};
pub use phone::{login_phone_password, request_otp, set_phone_password, verify_otp};
pub use profile::get_profile;
pub use refresh::refresh;
pub use register::register;
pub use revoke::{oauth_revoke, revoke};
pub use security::{
    get_connected_apps, get_login_history, get_security_activity, get_sessions,
    revoke_all_sessions, revoke_app, revoke_session,
};
pub use sign_in_experience::{
    admin_get_sign_in_experience, admin_put_sign_in_experience, admin_set_org_mfa_required,
    get_public_sign_in_experience,
};
pub use token::token;
pub use totp::{totp_disable, totp_enable, totp_setup, totp_status, totp_verify};
pub use userinfo::userinfo;

// SSO exports
pub use sso::{
    add_domain, add_member, archive_organization, create_organization, get_organization,
    get_sso_config, list_domains, list_members, list_user_organizations, remove_member, remove_sso,
    sso_login, sso_start, update_member_role, update_organization, verify_domain,
};
pub use sso_approval::{approve_draft, get_status};
pub use sso_domain::{approve_domain, remove_domain};
pub use sso_draft::{discard_draft, get_draft, submit_draft};
pub use sso_handoff::sso_handoff;
pub use sso_key::carry_over as carry_over_links;
pub use sso_link::{
    allow_sso_linking, get_link_status, link_email_code, link_passkey_options, link_verify,
    list_sso_links, remove_sso_link,
};
pub use sso_oidc::{configure_oidc, oidc_callback, refresh_oidc_discovery};
pub use sso_policy::{get_policy, put_policy};
pub use sso_reauth::{reauth_claim, reauth_start};
pub use sso_saml::{configure_saml, prepare_saml, refresh_saml_metadata, saml_acs, saml_metadata};
pub use sso_slo::{saml_slo_post, saml_slo_redirect};
pub use sso_sp_key::{cancel_next_sp_key, promote_sp_key, revoke_sp_key, rotate_sp_key};
pub use sso_test::{list_tests, start_test};

// Organizations v2 exports
pub use org_admin::{
    admin_get_organization, admin_restore_organization, admin_set_organization_metadata,
    leave_organization, transfer_organization_ownership,
};
pub use organizations::{
    accept_invitation, bulk_create_invitations, create_child_organization, create_invitation,
    get_jit, list_invitations, list_organization_scopes, organization_scopes, organization_tree,
    resend_invitation, revoke_invitation, set_jit, set_member_roles,
};

// Groups exports
pub use groups::{
    add_group_member, create_group, delete_group, get_group, list_group_members, list_groups,
    remove_group_member, update_group, update_group_member_role,
};

// Scopes export
pub use scopes::list_scopes;

// Branding export
pub use branding::get_client_branding;

// Identify (identifier-first flow)
pub use identify::identify;

// Switch org context
pub mod switch_org;
pub use switch_org::switch_org;

// OTP-based password reset
pub mod password_change;
pub mod password_reset;
pub use password_reset::{complete_password_reset, initiate_password_reset};

// Passkey promotion check
pub mod passkey_promote;
pub use passkey_promote::passkey_promote;

// Webhooks admin exports
pub use webhooks_admin::{
    create_webhook, delete_webhook, get_webhook, get_webhook_deliveries, list_webhook_events,
    list_webhooks, replay_webhook_delivery, rotate_webhook_secret, test_webhook, update_webhook,
};

// Impersonation
pub mod impersonate;
pub use impersonate::{
    end_impersonation, get_impersonation_logs, impersonate_user, list_active_sessions,
    revoke_impersonation,
};

// LDAP admin
pub mod ldap;
pub use ldap::{get_ldap_config, get_ldap_status, test_ldap_connection};

// Enhanced admin stats + session management + security events + health
pub mod admin_stats;
pub use admin_stats::{
    admin_revoke_session, get_enhanced_stats, get_security_events, health_detailed,
    list_all_organizations, list_all_sessions,
};

// Credential management (Section 18: Account Integrity)
#[cfg(test)]
mod credential_email_tests;
pub mod credentials;
pub use credentials::{
    add_credential, detach_credential, list_credentials, security_score, set_primary_credential,
};

// Recovery contacts (Section 18: Account Integrity)
pub mod recovery_contacts;
pub use recovery_contacts::{
    add_recovery_contact, list_recovery_contacts, remove_recovery_contact,
};

// Account merge (Section 18: Account Integrity)
pub mod merge;
pub use merge::{confirm_merge, initiate_merge};

// Recovery ladder (Section 18: Account Integrity)
pub mod recovery_hold;
#[cfg(test)]
mod recovery_hold_tests;
pub mod recovery_ladder;
pub use recovery_ladder::{
    complete_recovery, initiate_recovery, send_recovery_code, verify_recovery,
};

// Unified OTP endpoints (v2 — used by example-mobile)
pub mod otp;
pub use otp::{otp_send, otp_verify};

// Email OTP endpoints (used by example-admin)
pub mod email_otp;
pub mod end_session;
pub mod environment;
pub(crate) mod factor_anchor;
pub mod signing_keys;
pub mod stale_phone;
#[cfg(test)]
mod stale_phone_tests;
pub use email_otp::{email_otp_send, email_otp_verify};
pub use magic_link::{magic_link_send, magic_link_verify};

// Social login (Google + Sign in with Apple) — native token exchange + web redirect flow
pub mod social;
pub use social::{
    apple_authorize, apple_callback, google_authorize, google_callback, link_social_account,
    list_social_accounts, social_token, unlink_social_account,
};

// Upstream OIDC providers (Microsoft first): browser redirect flow, native ID-token exchange
// and the admin API
pub mod upstream;
pub use upstream::{
    delete_upstream_provider, list_upstream_providers, put_upstream_provider, upstream_authorize,
    upstream_callback, upstream_token,
};

// Attach a verified phone to the authenticated account (post social login)
#[cfg(test)]
mod claims_baseline_tests;
#[cfg(test)]
mod email_otp_purpose_tests;
#[cfg(test)]
mod factor_pending_tests;
#[cfg(test)]
mod factor_provenance_tests;
#[cfg(test)]
mod jwt_template_claims_tests;
pub mod phone_attach;
#[cfg(test)]
mod phone_attach_tests;
#[cfg(test)]
mod proven_identifier_tests;
#[cfg(test)]
mod sso_binding_people_tests;
#[cfg(test)]
mod sso_binding_policy_tests;
#[cfg(test)]
pub(crate) mod sso_binding_tests;
#[cfg(test)]
mod suspended_tests;
pub use phone_attach::{phone_attach_send, phone_attach_verify};

// Email-first signup (email → OTP → password → account)
pub mod register_email;
pub use register_email::{
    register_email_complete, register_email_password, register_email_resume, register_email_start,
    register_email_verify,
};

// ---------------------------------------------------------------------------
// Bearer token to user
// ---------------------------------------------------------------------------

/// The active user behind a verified access token and the binding of its session, for handlers
/// that take a Bearer token without `auth_middleware` (the Universal Login authorize step and
/// the `mode=link` starts). The callers decide what a bound session may do
/// (`sso_binding::refuse_if_bound`, or carry the binding into what they mint).
///
/// The token must name a live session: a `sid` of a session of this user that is neither revoked
/// nor expired. A token with no `sid` (client-credentials, impersonation, an old token) has no
/// binding to read and is refused. Impersonation, which has no `sid` by design, uses
/// [`require_user_subject_without_session`].
///
/// - `401` `impersonation_not_allowed`, `invalid_subject`, `account_inactive`, `403`
///   `account_suspended`, `500` / `503`: as [`require_user_subject_without_session`].
/// - `401` `invalid_session`: no `sid`, or the session is missing, foreign, revoked or expired.
pub(crate) async fn require_user_subject(
    state: &crate::AppState,
    claims: &lullaby_core::Claims,
) -> Result<(lullaby_common::User, crate::sso_binding::SessionBinding), crate::error::ApiError> {
    use crate::error::{ApiError, ErrorCode};

    let user = require_user_subject_without_session(state, claims).await?;
    let invalid = || ApiError::from_code(ErrorCode::InvalidSession, "Invalid session");
    let session_id = claims
        .sid
        .as_deref()
        .and_then(|sid| uuid::Uuid::parse_str(sid).ok())
        .ok_or_else(invalid)?;
    let session = state
        .storage
        .sessions()
        .get(session_id)
        .await?
        .filter(|s| s.user_id == user.id && !s.is_revoked && !s.is_expired())
        .ok_or_else(invalid)?;
    Ok((
        user,
        crate::sso_binding::SessionBinding::of_session(&session),
    ))
}

/// The active user behind a verified access token, with no session lookup: for a token that
/// has no `sid` by design (an impersonation token on the route that refuses it).
///
/// A valid signature is not enough: a client-credentials token is signed by the same key and
/// carries the nil UUID as `sub`. This refuses it, and any other subject that does not parse,
/// then loads the user and refuses an account that is not `Active`.
///
/// - `401` `impersonation_not_allowed`: the token is an impersonation token.
/// - `401` `invalid_subject`: `sub` is nil or not a UUID, or no such user.
/// - `401` `account_inactive`: the account is deleted.
/// - `403` `account_suspended`: the account is suspended.
/// - `500` / `503`: the lookup failed (the storage error is not shown to the client).
pub(crate) async fn require_user_subject_without_session(
    state: &crate::AppState,
    claims: &lullaby_core::Claims,
) -> Result<lullaby_common::User, crate::error::ApiError> {
    use crate::error::ErrorCode;

    // Every caller turns the token into something new for the user (an authorization code, a
    // device approval, a linked provider). An administrator acting as the user may only read,
    // so an impersonation token is refused before any lookup.
    if impersonate::is_impersonation(claims) {
        return Err(crate::error::ApiError::from_code(
            ErrorCode::ImpersonationNotAllowed,
            "Impersonation tokens cannot be used here",
        ));
    }
    let user_id = uuid::Uuid::parse_str(&claims.sub).map_err(|_| {
        crate::error::ApiError::from_code(ErrorCode::InvalidSubject, "Invalid subject")
    })?;
    require_active_user(state, user_id).await
}

/// The active user with this id: the same checks as [`require_user_subject_without_session`] for a subject that
/// did not come from a JWT's claims (a token-store record, a device code). The nil UUID (the
/// machine-client subject) is refused before any lookup.
pub(crate) async fn require_active_user(
    state: &crate::AppState,
    user_id: uuid::Uuid,
) -> Result<lullaby_common::User, crate::error::ApiError> {
    use crate::error::{ApiError, ErrorCode};

    let invalid = || ApiError::from_code(ErrorCode::InvalidSubject, "Invalid subject");
    if user_id.is_nil() {
        return Err(invalid());
    }
    let user = state
        .storage
        .users()
        .get(user_id)
        .await?
        .ok_or_else(invalid)?;
    ensure_user_active(user)
}

/// Pass an `Active` user through; refuse a suspended account with `403` `account_suspended`
/// and a deleted or merged one with `401` `account_inactive`.
pub(crate) fn ensure_user_active(
    user: lullaby_common::User,
) -> Result<lullaby_common::User, crate::error::ApiError> {
    use crate::error::{ApiError, ErrorCode};
    use lullaby_common::UserStatus;

    match user.status {
        UserStatus::Active => Ok(user),
        UserStatus::Suspended => Err(ApiError::from_code(
            ErrorCode::AccountSuspended,
            "This account is suspended",
        )),
        UserStatus::Deleted | UserStatus::Merged => Err(ApiError::from_code(
            ErrorCode::AccountInactive,
            "Account is not active",
        )),
    }
}

/// Body text (and error label) of the `403` every route sends for a suspended account.
pub(crate) const ACCOUNT_SUSPENDED: &str = "account_suspended";

// ---------------------------------------------------------------------------
// Known-breach password check
// ---------------------------------------------------------------------------

/// Message of the validation error for a breached password in `enforce` mode.
pub(crate) const BREACHED_PASSWORD_MESSAGE: &str =
    "This password has appeared in a data breach. Choose a different one.";

/// Value of the additive `warnings` entry in `warn` mode.
pub(crate) const PASSWORD_BREACHED_WARNING: &str = "password_breached";

/// The password is in a known breach but the mode is `warn`: the request goes ahead and the
/// response says so.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct BreachWarning;

/// A new password was refused. The message is written for the client.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ValidationError {
    message: String,
}

impl ValidationError {
    pub(crate) fn into_message(self) -> String {
        self.message
    }
}

impl From<ValidationError> for crate::error::ApiError {
    fn from(e: ValidationError) -> Self {
        crate::error::ApiError::from_code(crate::error::ErrorCode::PasswordBreached, e.message)
    }
}

/// `warnings` body field for a handler response: empty (and skipped on the wire) unless the
/// breach check warned.
pub(crate) fn warnings(warning: Option<BreachWarning>) -> Vec<&'static str> {
    match warning {
        Some(BreachWarning) => vec![PASSWORD_BREACHED_WARNING],
        None => Vec::new(),
    }
}

/// The breach mode in force: `PASSWORD_BREACH_CHECK_MODE` when set, else the stored password
/// policy (`reject_breached` false means `off`).
pub(crate) async fn breach_mode(state: &crate::AppState) -> lullaby_common::BreachCheckMode {
    use lullaby_common::BreachCheckMode;
    match state.breach_checker.mode_override() {
        Some(mode) => mode,
        None => {
            let policy = sign_in_experience::password_policy(state).await;
            if policy.reject_breached {
                policy.breach_check_mode
            } else {
                BreachCheckMode::Off
            }
        }
    }
}

/// Check a new password against known breaches. Every handler that accepts a new password
/// calls this after the policy check and before hashing, so the behaviour is one piece of code.
///
/// The mode is `PASSWORD_BREACH_CHECK_MODE` when set, else the stored password policy
/// (`reject_breached` false means `off`).
/// - `off`: no request is made, `Ok(None)`.
/// - `enforce`: a breached password is a [`ValidationError`].
/// - `warn`: a breached password is `Ok(Some(BreachWarning))`.
///
/// A timeout, network error or bad upstream answer allows the password and logs the error
/// class at warn: sign-up never depends on a third party being up.
pub(crate) async fn check_breach(
    state: &crate::AppState,
    password: &str,
) -> Result<Option<BreachWarning>, ValidationError> {
    use lullaby_common::BreachCheckMode;
    use lullaby_core::BreachResult;

    let mode = breach_mode(state).await;
    if mode == BreachCheckMode::Off {
        return Ok(None);
    }

    match state.breach_checker.is_breached(password).await {
        Ok(BreachResult::Clean) => Ok(None),
        Ok(BreachResult::Breached(_)) => match mode {
            BreachCheckMode::Enforce => Err(ValidationError {
                message: BREACHED_PASSWORD_MESSAGE.to_string(),
            }),
            _ => Ok(Some(BreachWarning)),
        },
        Err(e) => {
            tracing::warn!(
                error_class = e.class(),
                "Breach check failed; allowing password"
            );
            Ok(None)
        }
    }
}

#[cfg(test)]
pub(crate) mod breach_tests {
    //! Breach check against a local stub of `/range/{prefix}`. Handler tests that need a
    //! database to finish (the success path of `/register`) assert the stronger result only
    //! when `LULLABY_TEST_DATABASE_URL` is set; without it they assert the request got past the
    //! breach check (anything but 400).

    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    use axum::extract::{Path, State};
    use axum::http::{HeaderMap, Method, StatusCode};
    use axum::routing::get;
    use axum::Router;
    use lullaby_common::BreachCheckMode;
    use lullaby_core::BreachChecker;
    use serde_json::json;

    use super::*;
    use crate::test_support::{app_for, request_json, test_database_url, test_state_with};
    use crate::AppState;

    /// SHA-1 prefix and suffix of BREACHED (computed offline).
    pub(crate) const BREACHED: &str = "Lullaby-Breach-Test-1";
    const BREACHED_PREFIX: &str = "0F7AF";
    const BREACHED_SUFFIX: &str = "1112231045F7994E8F9C99369CF176EF671";
    /// A policy-valid password whose hash prefix (B2E12) the stub answers without its suffix.
    pub(crate) const CLEAN: &str = "Zebra-Quartz-Maple-7";

    /// (path prefix, Add-Padding header, User-Agent header) of one stub request.
    pub(crate) type SeenRequest = (String, Option<String>, Option<String>);

    #[derive(Default)]
    pub(crate) struct Stub {
        pub(crate) hits: AtomicUsize,
        pub(crate) seen: Mutex<Vec<SeenRequest>>,
        pub(crate) delay: Mutex<Option<Duration>>,
    }

    async fn range(
        State(stub): State<Arc<Stub>>,
        Path(prefix): Path<String>,
        headers: HeaderMap,
    ) -> String {
        stub.hits.fetch_add(1, Ordering::SeqCst);
        let header = |name: &str| {
            headers
                .get(name)
                .and_then(|v| v.to_str().ok())
                .map(str::to_string)
        };
        if let Ok(mut seen) = stub.seen.lock() {
            seen.push((prefix.clone(), header("add-padding"), header("user-agent")));
        }
        let delay = stub.delay.lock().ok().and_then(|d| *d);
        if let Some(delay) = delay {
            tokio::time::sleep(delay).await;
        }
        let mut body = String::from("0018A45C4D1DEF81644B54AB7F969B88D65:3\r\n");
        if prefix == BREACHED_PREFIX {
            body.push_str(&format!("{BREACHED_SUFFIX}:42\r\n"));
        }
        body.push_str("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF:0\r\n");
        body
    }

    pub(crate) async fn start_stub() -> (String, Arc<Stub>) {
        let stub = Arc::new(Stub::default());
        let app = Router::new()
            .route("/range/:prefix", get(range))
            .with_state(Arc::clone(&stub));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind stub");
        let addr = listener.local_addr().expect("stub addr");
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        (format!("http://{addr}"), stub)
    }

    async fn state_with(checker: BreachChecker) -> AppState {
        // These go through the test-account route (`.invalid` addresses), open only by config.
        let mut state = test_state_with(|c| c.security.test_account_register = true).await;
        state.breach_checker = Arc::new(checker);
        state
    }

    pub(crate) fn stub_checker(url: &str, mode: BreachCheckMode) -> BreachChecker {
        BreachChecker::with_base_url(url).with_mode_override(mode)
    }

    async fn register(app: &Router, password: &str) -> crate::test_support::TestResponse {
        let body = json!({
            "email": format!("breach-{}@example.invalid", uuid::Uuid::new_v4()),
            "password": password,
        });
        request_json(app, Method::POST, "/register", &body).await
    }

    async fn cleanup(state: &AppState, email: &str) {
        if let Ok(Some(user)) = state.storage.users().get_by_email(email).await {
            let _ = state.storage.users().delete(user.id).await;
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn helper_enforce_rejects_a_breached_password_with_the_message() {
        let (url, stub) = start_stub().await;
        let state = state_with(stub_checker(&url, BreachCheckMode::Enforce)).await;

        let err = check_breach(&state, BREACHED).await.unwrap_err();
        assert_eq!(err.into_message(), BREACHED_PASSWORD_MESSAGE);
        assert_eq!(check_breach(&state, CLEAN).await, Ok(None));

        // Only the 5-character prefix reached the stub, with padding and the agent header.
        let seen = stub.seen.lock().unwrap().clone();
        assert_eq!(seen.len(), 2);
        assert_eq!(seen[0].0, BREACHED_PREFIX);
        assert!(seen.iter().all(|(p, pad, ua)| p.len() == 5
            && pad.as_deref() == Some("true")
            && ua.as_deref() == Some("lullaby")));
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn helper_warn_allows_and_flags() {
        let (url, _stub) = start_stub().await;
        let state = state_with(stub_checker(&url, BreachCheckMode::Warn)).await;
        assert_eq!(
            check_breach(&state, BREACHED).await,
            Ok(Some(BreachWarning))
        );
        assert_eq!(check_breach(&state, CLEAN).await, Ok(None));
        assert_eq!(warnings(Some(BreachWarning)), vec!["password_breached"]);
        assert!(warnings(None).is_empty());
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn helper_off_never_calls_the_stub() {
        let (url, stub) = start_stub().await;
        let state = state_with(stub_checker(&url, BreachCheckMode::Off)).await;
        assert_eq!(check_breach(&state, BREACHED).await, Ok(None));
        assert_eq!(stub.hits.load(Ordering::SeqCst), 0);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn helper_fails_open_on_timeout_and_errors() {
        let (url, stub) = start_stub().await;
        *stub.delay.lock().unwrap() = Some(Duration::from_millis(600));
        let checker =
            stub_checker(&url, BreachCheckMode::Enforce).with_timeout(Duration::from_millis(100));
        let state = state_with(checker).await;
        assert_eq!(check_breach(&state, BREACHED).await, Ok(None));
        assert_eq!(stub.hits.load(Ordering::SeqCst), 1);

        // Connection refused.
        let state = state_with(stub_checker("http://127.0.0.1:1", BreachCheckMode::Enforce)).await;
        assert_eq!(check_breach(&state, BREACHED).await, Ok(None));
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn helper_serves_repeat_lookups_from_the_cache() {
        let (url, stub) = start_stub().await;
        let state = state_with(stub_checker(&url, BreachCheckMode::Enforce)).await;
        for _ in 0..3 {
            assert!(check_breach(&state, BREACHED).await.is_err());
        }
        assert_eq!(stub.hits.load(Ordering::SeqCst), 1);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn policy_off_switches_skip_the_check() {
        // Reads the policy from config only: without a database the sign-in-experience row is
        // unreadable. With LULLABY_TEST_DATABASE_URL set the row decides, so this test returns.
        if test_database_url().is_some() {
            return;
        }
        let (url, stub) = start_stub().await;
        for tweak in [
            (|c: &mut lullaby_common::Config| c.password_policy.reject_breached = false)
                as fn(&mut lullaby_common::Config),
            |c| c.password_policy.breach_check_mode = BreachCheckMode::Off,
        ] {
            let mut state = test_state_with(tweak).await;
            state.breach_checker = Arc::new(BreachChecker::with_base_url(&url));
            assert_eq!(check_breach(&state, BREACHED).await, Ok(None));
        }
        assert_eq!(stub.hits.load(Ordering::SeqCst), 0);

        // And the config policy alone enforces, with no override set.
        let mut state = test_state_with(|_| {}).await;
        state.breach_checker = Arc::new(BreachChecker::with_base_url(&url));
        assert!(check_breach(&state, BREACHED).await.is_err());
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn register_enforce_is_400_with_the_message() {
        // The captcha gate reads the sign-in experience row first and fails closed
        // without a database, so this test needs one.
        if test_database_url().is_none() {
            return;
        }
        let (url, stub) = start_stub().await;
        let state = state_with(stub_checker(&url, BreachCheckMode::Enforce)).await;
        let app = app_for(state).await;

        let res = register(&app, BREACHED).await;
        assert_eq!(res.status, StatusCode::BAD_REQUEST, "{}", res.text());
        assert_eq!(
            res.json(),
            json!({ "error": "password_policy", "message": BREACHED_PASSWORD_MESSAGE })
        );
        assert_eq!(stub.hits.load(Ordering::SeqCst), 1);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn register_warn_is_200_with_warnings() {
        // DB-backed: the 200 needs the user insert. Skipped without LULLABY_TEST_DATABASE_URL.
        if test_database_url().is_none() {
            return;
        }
        let (url, _stub) = start_stub().await;
        let state = state_with(stub_checker(&url, BreachCheckMode::Warn)).await;
        let app = app_for(state.clone()).await;

        let email = format!("breach-{}@example.invalid", uuid::Uuid::new_v4());
        let body = json!({ "email": email, "password": BREACHED });
        let res = request_json(&app, Method::POST, "/register", &body).await;
        assert_eq!(res.status, StatusCode::OK, "{}", res.text());
        assert_eq!(res.json()["warnings"], json!(["password_breached"]));
        cleanup(&state, &email).await;

        // A clean password carries no warnings field.
        let email = format!("breach-{}@example.invalid", uuid::Uuid::new_v4());
        let body = json!({ "email": email, "password": CLEAN });
        let res = request_json(&app, Method::POST, "/register", &body).await;
        assert_eq!(res.status, StatusCode::OK, "{}", res.text());
        assert!(res.json().get("warnings").is_none());
        cleanup(&state, &email).await;
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn register_off_never_calls_the_stub() {
        let (url, stub) = start_stub().await;
        let state = state_with(stub_checker(&url, BreachCheckMode::Off)).await;
        let app = app_for(state.clone()).await;

        let res = register(&app, BREACHED).await;
        assert_ne!(res.status, StatusCode::BAD_REQUEST, "{}", res.text());
        if test_database_url().is_some() {
            assert_eq!(res.status, StatusCode::OK, "{}", res.text());
        }
        assert_eq!(stub.hits.load(Ordering::SeqCst), 0);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn register_timeout_is_allowed() {
        // The captcha gate reads the sign-in experience row first and fails closed
        // without a database, so this test needs one.
        if test_database_url().is_none() {
            return;
        }
        let (url, stub) = start_stub().await;
        *stub.delay.lock().unwrap() = Some(Duration::from_millis(600));
        let checker =
            stub_checker(&url, BreachCheckMode::Enforce).with_timeout(Duration::from_millis(100));
        let state = state_with(checker).await;
        let app = app_for(state).await;

        let res = register(&app, BREACHED).await;
        assert_ne!(res.status, StatusCode::BAD_REQUEST, "{}", res.text());
        if test_database_url().is_some() {
            assert_eq!(res.status, StatusCode::OK, "{}", res.text());
        }
        assert_eq!(stub.hits.load(Ordering::SeqCst), 1);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn complete_reset_enforce_is_400_with_the_message_and_keeps_the_token() {
        let (url, _stub) = start_stub().await;
        let state = state_with(stub_checker(&url, BreachCheckMode::Enforce)).await;
        let app = app_for(state).await;

        let res = request_json(
            &app,
            Method::POST,
            "/password/reset/not-a-real-token",
            &json!({ "new_password": BREACHED }),
        )
        .await;
        assert_eq!(res.status, StatusCode::BAD_REQUEST);
        assert_eq!(
            res.json(),
            json!({ "error": "password_policy", "message": BREACHED_PASSWORD_MESSAGE })
        );
    }
}

#[cfg(test)]
pub(crate) mod subject_tests {
    //! `require_user_subject` and the three routes that call it before any other work: the
    //! Universal Login authorize step, `GET /social/:provider/authorize?mode=link` and
    //! `GET /upstream/:provider/authorize?mode=link` (the last is covered in `upstream`'s flow
    //! test, which owns the provider row). Tests that need a user or a machine client return at
    //! once when `LULLABY_TEST_DATABASE_URL` is unset; the nil-subject checks run everywhere.

    use axum::{
        body::Body,
        http::{header, Method, Request, StatusCode},
        Router,
    };
    use lullaby_common::{OAuthClient, User, UserStatus};
    use lullaby_core::JwtService;
    use uuid::Uuid;

    use super::*;
    use crate::handlers::sign_in_experience::tests::ROW_LOCK;
    use crate::test_support::{
        app_for, send, test_database_url, test_state, test_state_with, TestResponse,
    };
    use crate::AppState;

    const SECRET: &str = "test-only-machine-secret-0123456789abcdef";

    /// A machine client of its own, and an access token for it from the real
    /// `client_credentials` grant (so `aud` is the client and `sub` the nil UUID).
    pub(crate) async fn machine_token(state: &AppState, app: &Router) -> String {
        let id = format!("test-machine-{}", Uuid::new_v4());
        let client = OAuthClient::new(
            id.clone(),
            "Test machine".to_string(),
            Vec::new(),
            vec!["internal:read".to_string()],
        )
        .as_first_party()
        .with_secret(JwtService::hash_refresh_token(SECRET));
        state.storage.clients().upsert(&client).await.unwrap();
        state.jwt_service.add_expected_audience(&id);
        let body = format!("grant_type=client_credentials&client_id={id}&client_secret={SECRET}");
        let req = Request::builder()
            .method(Method::POST)
            .uri("/token")
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(Body::from(body))
            .expect("valid request");
        let res = send(app, req).await;
        assert_eq!(res.status, StatusCode::OK, "{}", res.text());
        res.json()["access_token"].as_str().unwrap().to_string()
    }

    async fn user_with_status(state: &AppState, status: UserStatus) -> User {
        let mut user = User::new(
            format!("subject-{}@example.invalid", Uuid::new_v4()),
            "not-a-real-hash".to_string(),
        );
        user.status = status;
        state.storage.users().create(&user).await.unwrap();
        user
    }

    fn claims_for(state: &AppState, sub: &str) -> lullaby_core::Claims {
        // Mint for a real subject, then swap `sub`: the helper reads only the claims struct.
        let token = state
            .jwt_service
            .create_access_token(Uuid::new_v4(), "claims@example.invalid", None)
            .unwrap();
        let mut claims = state.jwt_service.verify_access_token(&token).unwrap();
        claims.sub = sub.to_string();
        claims
    }

    async fn post_authorize(app: &Router, token: &str) -> TestResponse {
        let body =
            "client_id=example-web&redirect_uri=https%3A%2F%2Fapp.example.invalid%2Fcb&scope=openid";
        let req = Request::builder()
            .method(Method::POST)
            .uri("/authorize")
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .header(header::AUTHORIZATION, format!("Bearer {token}"))
            .body(Body::from(body))
            .expect("valid request");
        send(app, req).await
    }

    async fn social_link_start(app: &Router, token: &str, client_id: &str) -> TestResponse {
        let req = Request::builder()
            .method(Method::GET)
            .uri(format!("/social/google/authorize?client_id={client_id}&redirect_uri=https%3A%2F%2Fapp.example.invalid%2Fcb&mode=link"))
            .header(header::AUTHORIZATION, format!("Bearer {token}"))
            .body(Body::empty())
            .expect("valid request");
        send(app, req).await
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn nil_and_unparseable_subjects_are_refused_before_any_lookup() {
        // No database needed: both are refused before the user is loaded.
        let state = test_state().await;
        for sub in [
            Uuid::nil().to_string(),
            "not-a-uuid".to_string(),
            String::new(),
        ] {
            let err = require_user_subject_without_session(&state, &claims_for(&state, &sub))
                .await
                .unwrap_err();
            assert_eq!(err.status(), StatusCode::UNAUTHORIZED, "sub {sub:?}");
            assert_eq!(err.code(), "invalid_subject");
        }
        // A nil-subject token on the authorize step is a 401 even with no database.
        let app = app_for(state.clone()).await;
        let nil = state
            .jwt_service
            .create_access_token(Uuid::nil(), "machine", None)
            .unwrap();
        assert_eq!(
            post_authorize(&app, &nil).await.status,
            StatusCode::UNAUTHORIZED
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn only_an_active_user_passes() {
        if test_database_url().is_none() {
            return;
        }
        let state = test_state().await;
        let active = user_with_status(&state, UserStatus::Active).await;
        let got = require_user_subject_without_session(
            &state,
            &claims_for(&state, &active.id.to_string()),
        )
        .await
        .unwrap();
        assert_eq!(got.id, active.id);

        let suspended = user_with_status(&state, UserStatus::Suspended).await;
        let err = require_user_subject_without_session(
            &state,
            &claims_for(&state, &suspended.id.to_string()),
        )
        .await
        .unwrap_err();
        assert_eq!(err.status(), StatusCode::FORBIDDEN);

        let deleted = user_with_status(&state, UserStatus::Deleted).await;
        let err = require_user_subject_without_session(
            &state,
            &claims_for(&state, &deleted.id.to_string()),
        )
        .await
        .unwrap_err();
        assert_eq!(err.status(), StatusCode::UNAUTHORIZED);

        let unknown = Uuid::new_v4().to_string();
        let err = require_user_subject_without_session(&state, &claims_for(&state, &unknown))
            .await
            .unwrap_err();
        assert_eq!(err.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn require_user_subject_needs_a_live_session_and_reports_its_binding() {
        if test_database_url().is_none() {
            return;
        }
        use crate::sso_binding::SessionBinding;
        let state = test_state().await;
        let user = user_with_status(&state, UserStatus::Active).await;

        // A token with no `sid` is refused: there is no binding to read.
        let no_sid = claims_for(&state, &user.id.to_string());
        let err = require_user_subject(&state, &no_sid).await.unwrap_err();
        assert_eq!(err.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(err.code(), "invalid_session");
        // The same token is fine for the helper that does not need a session.
        assert_eq!(
            require_user_subject_without_session(&state, &no_sid)
                .await
                .unwrap()
                .id,
            user.id
        );

        // A live session: unbound, then bound by setting `sso_org_id` directly.
        let (token, sid) = crate::middleware::suspension_tests::session_token(&state, &user).await;
        let claims = state.jwt_service.verify_access_token(&token).unwrap();
        let (got, binding) = require_user_subject(&state, &claims).await.unwrap();
        assert_eq!(got.id, user.id);
        assert_eq!(binding, SessionBinding::unbound(sid));
        let org = Uuid::new_v4();
        crate::test_support::bind_session(sid, org).await;
        let (_, binding) = require_user_subject(&state, &claims).await.unwrap();
        assert_eq!(binding.sso_org_id, Some(org));
        assert_eq!(binding.session_id, Some(sid));

        // A revoked session, a session of someone else and an unknown one are refused.
        state.storage.sessions().revoke_session(sid).await.unwrap();
        let err = require_user_subject(&state, &claims).await.unwrap_err();
        assert_eq!(err.code(), "invalid_session");
        let other = user_with_status(&state, UserStatus::Active).await;
        let (_, other_sid) =
            crate::middleware::suspension_tests::session_token(&state, &other).await;
        let mut foreign = claims_for(&state, &user.id.to_string());
        foreign.sid = Some(other_sid.to_string());
        let err = require_user_subject(&state, &foreign).await.unwrap_err();
        assert_eq!(err.code(), "invalid_session");
        foreign.sid = Some(Uuid::new_v4().to_string());
        let err = require_user_subject(&state, &foreign).await.unwrap_err();
        assert_eq!(err.code(), "invalid_session");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_machine_token_is_refused_on_authorize_and_social_link() {
        if test_database_url().is_none() {
            return;
        }
        let _row = ROW_LOCK.lock().await; // the social route reads the sign-in experience row
        let state = test_state_with(|c| {
            c.social.google.web_client_id = Some("test-google-client.invalid".to_string());
        })
        .await;
        let app = app_for(state.clone()).await;
        let machine = machine_token(&state, &app).await;
        // The browser flow only starts for a registered client and one of its redirect URIs.
        let web_client = format!("test-web-{}", Uuid::new_v4());
        state
            .storage
            .clients()
            .upsert(&OAuthClient::new(
                web_client.clone(),
                "Test web".to_string(),
                vec!["https://app.example.invalid/cb".to_string()],
                vec!["openid".to_string()],
            ))
            .await
            .unwrap();
        let user = user_with_status(&state, UserStatus::Active).await;
        let (user_token, _) =
            crate::middleware::suspension_tests::session_token(&state, &user).await;

        let res = post_authorize(&app, &machine).await;
        assert_eq!(res.status, StatusCode::UNAUTHORIZED, "{}", res.text());
        let res = social_link_start(&app, &machine, &web_client).await;
        assert_eq!(res.status, StatusCode::UNAUTHORIZED, "{}", res.text());

        // A normal user token still starts the link flow: a redirect to the provider.
        let res = social_link_start(&app, &user_token, &web_client).await;
        assert!(res.status.is_redirection(), "{} {}", res.status, res.text());

        // A token with no session has no binding to read, and a session bound to an
        // organization's IdP cannot link a provider.
        let no_session = state
            .jwt_service
            .create_access_token(user.id, &user.email, None)
            .unwrap();
        let res = social_link_start(&app, &no_session, &web_client).await;
        assert_eq!(res.status, StatusCode::UNAUTHORIZED, "{}", res.text());
        let org = crate::handlers::sso_binding_tests::org_with(&state, &user).await;
        let bound = crate::test_support::bound_sessions(&state, &user, org).await;
        let res = social_link_start(&app, &bound.bearer, &web_client).await;
        assert_eq!(res.status, StatusCode::FORBIDDEN, "{}", res.text());
        assert_eq!(res.json()["error"], "sso_session_org_bound");
        let _ = state.storage.organizations().delete_organization(org).await;
    }
}
