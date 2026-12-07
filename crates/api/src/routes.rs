use std::path::{Path, PathBuf};

use axum::{
    body::Body,
    http::{header, HeaderMap, HeaderName, HeaderValue, Method, Request, Uri},
    middleware,
    response::{Html, IntoResponse, Response},
    routing::MethodRouter,
    Router,
};
use tower_http::cors::{Any, CorsLayer};
use tower_http::services::ServeDir;
use tower_http::trace::TraceLayer;

use crate::{
    handlers,
    handlers::console_guard::{step_up_layer, ConsolePurpose},
    middleware::{
        admin_middleware, auth_middleware, developer_middleware, service_middleware,
        userinfo_middleware, DeveloperAuth, ServiceAuth, SCOPE_API_KEYS_VERIFY,
        SCOPE_DIRECTORY_READ, SCOPE_DIRECTORY_WRITE, SCOPE_EVENTS_READ, SCOPE_GLOBAL_ROLES_WRITE,
        SCOPE_INTERNAL_ERASE, SCOPE_INTERNAL_READ, SCOPE_INTERNAL_STEP_UP,
        SCOPE_SIGN_IN_LINKS_SEND, SCOPE_USERS_READ,
    },
    route_policy::{ClassedRoutes, Recorded},
    AppState,
};

pub fn create_router(state: AppState) -> Router {
    create_router_recorded(state).0
}

/// Check that every route behind `auth_middleware` has a bound policy in
/// `route_policy::PROTECTED_ROUTES` (and the other way round). Called at boot: the server
/// refuses to start on any difference, so a route cannot ship unclassified.
pub fn verify_protected_routes(state: &AppState) -> Result<(), String> {
    let (_, recorded) = create_router_recorded(state.clone());
    crate::route_policy::verify_declared(&recorded)
}

/// A route's one-method router wrapped in the console's step-up gate for `purpose`.
fn step_up(
    state: &AppState,
    purpose: ConsolePurpose,
) -> impl FnOnce(MethodRouter<AppState>) -> MethodRouter<AppState> {
    let layer = step_up_layer!(state, purpose);
    move |method_router| method_router.route_layer(layer)
}

/// [`create_router`], with the class, method and path of every route as the [`ClassedRoutes`]
/// builders recorded them (axum 0.7 cannot list its routes). Every route is registered through
/// one of them; `routes_tests` fails on a raw `.route(` in this file.
pub fn create_router_recorded(state: AppState) -> (Router, Vec<Recorded>) {
    let mut recorded: Vec<Recorded> = Vec::new();

    // Public routes (no auth required) — rate limited
    let public_routes = ClassedRoutes::public()
        // Basic auth
        .post("/register", handlers::register)
        .post("/login", handlers::login)
        .post("/login/mfa", handlers::login_mfa)
        .post(
            "/login/mfa/passkey/start",
            handlers::login_mfa_passkey_start,
        )
        .post(
            "/login/mfa/passkey/finish",
            handlers::login_mfa_passkey_finish,
        )
        .post("/logout", handlers::logout)
        .post("/refresh", handlers::refresh)
        .get("/health", health_check)
        .get("/health/detailed", handlers::health_detailed)
        .get("/version", handlers::admin_stats::version)
        // Phone auth (OTP)
        .post("/phone/otp/request", handlers::request_otp)
        .post("/phone/otp/verify", handlers::verify_otp)
        .post("/login/phone", handlers::login_phone_password)
        // Unified OTP (v2 — used by example-mobile)
        .post("/otp/send", handlers::otp_send)
        .post("/otp/verify", handlers::otp_verify)
        // Email OTP (used by example-admin)
        .post("/email/otp/send", handlers::email_otp_send)
        .post("/email/otp/verify", handlers::email_otp_verify)
        // Magic link: passwordless email sign-in (hosted page: /magic/:token)
        .post("/magic-link/send", handlers::magic_link_send)
        .post("/magic-link/verify", handlers::magic_link_verify)
        // Social login — native ID-token exchange (Google + Apple)
        .post("/social/token", handlers::social_token)
        // Email-first signup (email → OTP → password → account)
        .post("/register/email/start", handlers::register_email_start)
        .post("/register/email/verify", handlers::register_email_verify)
        .post(
            "/register/email/password",
            handlers::register_email_password,
        )
        .post(
            "/register/email/complete",
            handlers::register_email_complete,
        )
        .post("/register/email/resume", handlers::register_email_resume)
        // Social login — web redirect flow (browser apps)
        .get("/social/google/authorize", handlers::google_authorize)
        .get("/social/google/callback", handlers::google_callback)
        .get("/social/apple/authorize", handlers::apple_authorize)
        .post("/social/apple/callback", handlers::apple_callback)
        // Upstream OIDC providers (Microsoft first): browser flow + native ID-token exchange
        .get(
            "/upstream/:provider/authorize",
            handlers::upstream_authorize,
        )
        .get("/upstream/:provider/callback", handlers::upstream_callback)
        .post("/upstream/:provider/token", handlers::upstream_token)
        // OAuth 2.0
        .get("/authorize", handlers::authorize)
        .post("/authorize", handlers::authorize_login)
        .post("/token", handlers::token)
        .post("/oauth/token", handlers::token)
        .get("/oauth/authorize", handlers::authorize)
        .post("/oauth/authorize", handlers::authorize_login)
        .post("/oauth/revoke", handlers::oauth_revoke)
        // OpenID Connect RP-Initiated Logout (`end_session_endpoint`).
        .get("/oauth/end-session", handlers::end_session::end_session)
        .post("/token/introspect", handlers::introspect)
        .post("/token/revoke", handlers::revoke)
        // OIDC Discovery
        .get(
            "/.well-known/openid-configuration",
            handlers::openid_configuration,
        )
        .get(
            "/.well-known/oauth-authorization-server",
            handlers::oauth_authorization_server,
        )
        .get("/.well-known/jwks.json", handlers::jwks)
        // The OpenAPI document (O1)
        .get("/openapi.json", crate::openapi::openapi_json)
        // Email verification (public - token-based)
        .post("/email/verify/:token", handlers::verify_email)
        // Password reset (public)
        // First sign-in with a starting password: set the new one with the change token
        .post(
            "/login/password-change",
            handlers::password_change::complete_password_change,
        )
        .post("/password/reset/request", handlers::request_reset)
        .post("/password/reset/:token", handlers::complete_reset)
        .get(
            "/password/reset/:token/validate",
            handlers::validate_reset_token,
        )
        // Password policy (public — for client-side validation UI)
        .get("/password/policy", handlers::get_password_policy)
        // Sign-in experience (public — what the hosted login page needs)
        .get(
            "/sign-in-experience",
            handlers::get_public_sign_in_experience,
        )
        // OTP-based password reset (public — for phone users)
        .post(
            "/reset-password/initiate",
            handlers::initiate_password_reset,
        )
        .post(
            "/reset-password/complete",
            handlers::complete_password_reset,
        )
        // SSO login flows (public)
        .get("/sso/:org_slug/login", handlers::sso_login)
        .post("/sso/:org_slug/start", handlers::sso_start)
        .post("/sso/handoff", handlers::sso_handoff)
        // First-link proof of an SSO sign-in: public, bound to the browser by
        // the pending link's cookie and secret.
        .post("/sso/link/passkey-options", handlers::link_passkey_options)
        .post("/sso/link/email-code", handlers::link_email_code)
        .post("/sso/link/verify", handlers::link_verify)
        .post("/sso/saml/:org_slug/acs", handlers::saml_acs)
        .get("/sso/saml/:org_slug/metadata", handlers::saml_metadata)
        // IdP-initiated single logout: both bindings, verified before anything ends.
        .get("/sso/saml/:org_slug/slo", handlers::saml_slo_redirect)
        .post("/sso/saml/:org_slug/slo", handlers::saml_slo_post)
        .get("/sso/oidc/:org_slug/callback", handlers::oidc_callback)
        // Device Authorization Grant (RFC 8628)
        .post("/device/code", handlers::device_code)
        .post("/device/token", handlers::device_token)
        // GET /device is handled by the SPA (the web app's device page)
        .get("/device/status", handlers::device_status)
        .post("/device/authorize", handlers::device_authorize)
        // Passkey login (passwordless)
        .post("/login/passkey/start", handlers::passkey_login_start)
        .post("/login/passkey/finish", handlers::passkey_login_finish)
        // LDAP login (corporate directory)
        .post("/login/ldap", handlers::login_ldap)
        // Pushed Authorization Requests (RFC 9126)
        .post("/par", handlers::pushed_authorization_request)
        // Branding (public): the resolved brand, the custom stylesheets and the uploaded files
        .get("/branding", handlers::branding::get_branding)
        .get("/branding/custom.css", handlers::branding::deployment_css)
        .get(
            "/branding/apps/:client_id/custom.css",
            handlers::branding::app_css,
        )
        .get("/branding/assets/:file", handlers::branding::asset)
        // Client branding (public — for login page theming)
        .get(
            "/clients/:client_id/branding",
            handlers::get_client_branding,
        )
        // Scopes discovery (public)
        .get("/scopes", handlers::list_scopes)
        // Identifier-first flow (Universal Login)
        .post("/identify", handlers::identify)
        // Recovery ladder (Section 18: Account Integrity — public, user is locked out)
        .post("/recovery/initiate", handlers::initiate_recovery)
        .post("/recovery/send", handlers::send_recovery_code)
        .post("/recovery/verify", handlers::verify_recovery)
        .post("/recovery/complete", handlers::complete_recovery)
        .post(
            "/recovery/hold/cancel",
            handlers::recovery_hold::cancel_by_link,
        )
        // Documentation site
        .get("/docs", serve_docs)
        .get("/docs/", serve_docs)
        .mount(&mut recorded)
        // Rate limit all public endpoints
        .layer(middleware::from_fn_with_state(
            state.clone(),
            crate::ratelimit::public_rate_limit_middleware,
        ));

    // The browser session of the Lullaby web app (site/content/docs/operations/admin-console.mdx): the strict
    // rate limit on top of the public one, and the same-origin check inside the handlers.
    let web_session_routes = ClassedRoutes::public()
        .post("/web/session", crate::web_session::create_web_session)
        .delete("/web/session", crate::web_session::end_web_session)
        .mount(&mut recorded)
        .layer(middleware::from_fn_with_state(
            state.clone(),
            crate::ratelimit::strict_rate_limit_middleware,
        ))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            crate::ratelimit::public_rate_limit_middleware,
        ));

    // The enterprise SSO setup-link portal (`/setup/*`). Two groups of class `Setup`: the
    // sign-in routes, open to anyone with a token (their budgets and the lock live in the
    // handlers), and the session routes behind `setup_middleware`. The same-origin check wraps
    // the whole router, `GET` and the sign-in routes included.
    let setup_sign_in = ClassedRoutes::setup()
        .post("/setup/open", handlers::setup_portal::setup_open)
        .post("/setup/verify", handlers::setup_portal::setup_verify)
        .mount(&mut recorded);
    let setup_session = ClassedRoutes::setup()
        .get("/setup/state", handlers::setup_portal::setup_state)
        .delete("/setup/session", handlers::setup_portal::setup_logout)
        .post(
            "/setup/sso/saml",
            handlers::setup_portal::setup_configure_saml,
        )
        .post(
            "/setup/sso/saml/refresh-metadata",
            handlers::setup_portal::setup_refresh_saml,
        )
        .post(
            "/setup/sso/saml/prepare",
            handlers::setup_portal::setup_prepare_saml,
        )
        .post(
            "/setup/sso/oidc",
            handlers::setup_portal::setup_configure_oidc,
        )
        .post(
            "/setup/sso/oidc/refresh",
            handlers::setup_portal::setup_refresh_oidc,
        )
        .post("/setup/sso/tests", handlers::setup_portal::setup_start_test)
        .get("/setup/sso/tests", handlers::setup_portal::setup_list_tests)
        .post(
            "/setup/sso/draft/submit",
            handlers::setup_portal::setup_submit_draft,
        )
        .delete(
            "/setup/sso/draft",
            handlers::setup_portal::setup_discard_draft,
        )
        .get("/setup/scim", handlers::setup_scim::setup_scim_state)
        .post(
            "/setup/scim/directory",
            handlers::setup_scim::setup_create_directory,
        )
        .post(
            "/setup/scim/tokens",
            handlers::setup_scim::setup_create_token,
        )
        .delete(
            "/setup/scim/tokens/:token_id",
            handlers::setup_scim::setup_revoke_token,
        )
        .post("/setup/complete", handlers::setup_portal::setup_complete)
        .post("/setup/domains", handlers::setup_portal::setup_add_domain)
        .post(
            "/setup/domains/:domain_id/verify",
            handlers::setup_portal::setup_verify_domain,
        )
        .delete(
            "/setup/domains/:domain_id",
            handlers::setup_portal::setup_delete_domain,
        )
        .post(
            "/setup/fresh-code",
            handlers::setup_portal::setup_fresh_code,
        )
        .post(
            "/setup/fresh-code/verify",
            handlers::setup_portal::setup_fresh_verify,
        )
        .mount(&mut recorded)
        .layer(middleware::from_fn_with_state(
            state.clone(),
            crate::middleware::setup_middleware,
        ));
    let setup_routes = setup_sign_in
        .merge(setup_session)
        .layer(middleware::from_fn_with_state(
            state.clone(),
            crate::ratelimit::public_rate_limit_middleware,
        ))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            crate::middleware::setup_origin_layer,
        ));

    // SCIM 2.0 directory sync (`/scim/v2/:directory_id/*`). Class `Scim`: a directory
    // token (`scim_middleware`) is the only credential, so no Lullaby session or JWT works here
    // and no path is in `PROTECTED_ROUTES`. Outside `public_rate_limit_middleware`, which would put
    // it in the `general` tier: its limits are the failed-attempt limiter and the token and
    // directory budgets. With `SCIM_ENABLED` false every path answers a SCIM `404`.
    let scim_routes = ClassedRoutes::scim()
        .get(
            "/scim/v2/:directory_id/ServiceProviderConfig",
            crate::scim::discovery::get_service_provider_config,
        )
        .get(
            "/scim/v2/:directory_id/ResourceTypes",
            crate::scim::discovery::list_resource_types,
        )
        .get(
            "/scim/v2/:directory_id/ResourceTypes/:id",
            crate::scim::discovery::get_resource_type,
        )
        .get(
            "/scim/v2/:directory_id/Schemas",
            crate::scim::discovery::list_schemas,
        )
        .get(
            "/scim/v2/:directory_id/Schemas/:id",
            crate::scim::discovery::get_schema,
        )
        .get(
            "/scim/v2/:directory_id/Users",
            crate::scim::users::list_users,
        )
        .post(
            "/scim/v2/:directory_id/Users",
            crate::scim::users::create_user,
        )
        .get(
            "/scim/v2/:directory_id/Users/:id",
            crate::scim::users::get_user,
        )
        .put(
            "/scim/v2/:directory_id/Users/:id",
            crate::scim::users::replace_user,
        )
        .patch(
            "/scim/v2/:directory_id/Users/:id",
            crate::scim::users::patch_user,
        )
        .delete(
            "/scim/v2/:directory_id/Users/:id",
            crate::scim::users::delete_user,
        )
        .get(
            "/scim/v2/:directory_id/Groups",
            crate::scim::groups::list_groups,
        )
        .post(
            "/scim/v2/:directory_id/Groups",
            crate::scim::groups::create_group,
        )
        .get(
            "/scim/v2/:directory_id/Groups/:id",
            crate::scim::groups::get_group,
        )
        .put(
            "/scim/v2/:directory_id/Groups/:id",
            crate::scim::groups::replace_group,
        )
        .patch(
            "/scim/v2/:directory_id/Groups/:id",
            crate::scim::groups::patch_group,
        )
        .delete(
            "/scim/v2/:directory_id/Groups/:id",
            crate::scim::groups::delete_group,
        )
        .any(
            "/scim/v2/:directory_id/Me",
            crate::scim::discovery::not_implemented,
        )
        .any(
            "/scim/v2/:directory_id/Bulk",
            crate::scim::discovery::not_implemented,
        )
        .any(
            "/scim/v2/:directory_id/.search",
            crate::scim::discovery::not_implemented,
        )
        .any("/scim/v2/:directory_id", crate::scim::discovery::not_found)
        .any("/scim/v2/:directory_id/", crate::scim::discovery::not_found)
        .any(
            "/scim/v2/:directory_id/*rest",
            crate::scim::discovery::not_found,
        )
        .mount(&mut recorded)
        .layer(middleware::from_fn_with_state(
            state.clone(),
            crate::scim::middleware::scim_middleware,
        ));

    // Protected routes (auth required). Registered as `Protected`: the route-policy table
    // (`route_policy.rs`) must declare every one.
    let protected_routes = ClassedRoutes::protected()
        // OAuth consent decision: the user comes only from the bearer token
        .post("/authorize/consent", handlers::authorize_consent)
        // Profile
        .get("/profile", handlers::get_profile)
        .put("/profile", handlers::update_profile)
        .put("/password", handlers::change_password)
        // Email verification (authenticated)
        .post("/email/verify/send", handlers::send_verification)
        .post("/email/resend", handlers::resend_verification)
        // TOTP 2FA
        .post("/2fa/totp/setup", handlers::totp_setup)
        .post("/2fa/totp/enable", handlers::totp_enable)
        .post("/2fa/totp/verify", handlers::totp_verify)
        .get("/2fa/totp/status", handlers::totp_status)
        .delete("/2fa/totp", handlers::totp_disable)
        // Passkeys/WebAuthn
        .post(
            "/2fa/passkey/register/start",
            handlers::passkey_register_start,
        )
        .post(
            "/2fa/passkey/register/finish",
            handlers::passkey_register_finish,
        )
        .get("/2fa/passkeys", handlers::passkey_list)
        .delete("/2fa/passkeys/:id", handlers::passkey_delete)
        // Backup codes
        .post("/2fa/backup/verify", handlers::backup_verify)
        .post("/2fa/backup/regenerate", handlers::backup_regenerate)
        .get("/2fa/backup/count", handlers::backup_count)
        // Security - Sessions
        .get("/sessions", handlers::get_sessions)
        .delete("/sessions/:id", handlers::revoke_session)
        .post("/sessions/revoke-all", handlers::revoke_all_sessions)
        .post("/v1/security/deletion-otp", handlers::start_deletion_otp)
        .post(
            "/v1/security/deletion-otp/:challenge_id/verify",
            handlers::verify_deletion_otp,
        )
        .get("/v1/security/deletion-methods", handlers::deletion_methods)
        .post(
            "/v1/security/deletion-password",
            handlers::verify_deletion_password,
        )
        // Security - Login History
        .get("/security/login-history", handlers::get_login_history)
        .get("/security/activity", handlers::get_security_activity)
        // Connected Apps
        .get("/apps", handlers::get_connected_apps)
        .delete("/apps/:client_id", handlers::revoke_app)
        // Account Management
        .get("/account/export", handlers::export_data)
        .delete("/account", handlers::delete_account)
        // Account Activity (Google-style security timeline)
        .get("/account/activity", handlers::get_account_activity)
        // Email Change Flow
        .post("/account/reauth/otp", handlers::reauth::send_reauth_otp)
        .post("/account/step-up/otp", handlers::step_up::send_step_up_code)
        .post(
            "/account/step-up/passkey/start",
            handlers::step_up::start_step_up_passkey,
        )
        .post("/account/step-up", handlers::step_up::complete_step_up)
        // IdP re-authentication for the org-scoped step-ups of an SSO-bound session.
        .post("/sso/reauth/start", handlers::reauth_start)
        .post("/account/step-up/reauth/claim", handlers::reauth_claim)
        // The holder lets SSO link proofs run again after the 30-day stop.
        .post("/account/sso-links/allow", handlers::allow_sso_linking)
        // The organizations whose sign-in is linked to the account, and the holder ending one.
        .get("/account/sso-links", handlers::list_sso_links)
        .delete("/account/sso-links/:org_id", handlers::remove_sso_link)
        .post("/account/email/change/otp", handlers::send_email_change_otp)
        .post("/account/email/change", handlers::request_email_change)
        .post(
            "/account/email/change/:token",
            handlers::confirm_email_change,
        )
        // Trusted Devices
        .get("/account/devices", handlers::get_trusted_devices)
        .delete(
            "/account/devices/:device_id",
            handlers::remove_trusted_device,
        )
        .post(
            "/account/devices/revoke-all",
            handlers::revoke_all_trusted_devices,
        )
        // Phone - set password for OTP-only users
        .post("/phone/password", handlers::set_phone_password)
        // Attach a verified phone to the current account (post social login)
        .post("/phone/attach/send", handlers::phone_attach_send)
        .post("/phone/attach/verify", handlers::phone_attach_verify)
        // Social account management (link / unlink)
        .get("/social/accounts", handlers::list_social_accounts)
        .post("/social/link", handlers::link_social_account)
        .delete(
            "/social/accounts/:provider",
            handlers::unlink_social_account,
        )
        // Switch org context (RBAC)
        .post("/switch-org", handlers::switch_org)
        // Passkey promotion check
        .get("/passkey/promote", handlers::passkey_promote)
        // Credential management (Section 18: Account Integrity)
        .get("/credentials", handlers::list_credentials)
        .post("/credentials", handlers::add_credential)
        .delete("/credentials/:id", handlers::detach_credential)
        .put("/credentials/:id/primary", handlers::set_primary_credential)
        .get("/security-score", handlers::security_score)
        // Recovery contacts (Section 18: Account Integrity)
        .get(
            "/account/recovery-hold",
            handlers::recovery_hold::account_hold_status,
        )
        .post(
            "/account/recovery-hold/cancel",
            handlers::recovery_hold::account_hold_cancel,
        )
        .get("/recovery/contacts", handlers::list_recovery_contacts)
        .post("/recovery/contacts", handlers::add_recovery_contact)
        .delete("/recovery/contacts/:id", handlers::remove_recovery_contact)
        // Account merge (Section 18: Account Integrity)
        .post("/merge/initiate", handlers::initiate_merge)
        .post("/merge/confirm", handlers::confirm_merge)
        // API Keys
        .post("/account/api-keys", handlers::create_api_key)
        .get("/account/api-keys", handlers::list_api_keys)
        .delete("/account/api-keys/:id", handlers::revoke_api_key)
        // Groups
        .post("/groups", handlers::create_group)
        .get("/groups", handlers::list_groups)
        .get("/groups/:group_id", handlers::get_group)
        .put("/groups/:group_id", handlers::update_group)
        .delete("/groups/:group_id", handlers::delete_group)
        .post("/groups/:group_id/members", handlers::add_group_member)
        .get("/groups/:group_id/members", handlers::list_group_members)
        .put(
            "/groups/:group_id/members/:user_id",
            handlers::update_group_member_role,
        )
        .delete(
            "/groups/:group_id/members/:user_id",
            handlers::remove_group_member,
        )
        // Organizations
        .post("/organizations", handlers::create_organization)
        .get("/organizations", handlers::list_user_organizations)
        .get("/organizations/:org_id", handlers::get_organization)
        .put("/organizations/:org_id", handlers::update_organization)
        .delete("/organizations/:org_id", handlers::archive_organization)
        // Organization SSO config
        .get("/organizations/:org_id/sso", handlers::get_sso_config)
        .get(
            "/organizations/:org_id/sso/link-status",
            handlers::get_link_status,
        )
        .delete("/organizations/:org_id/sso", handlers::remove_sso)
        .get("/organizations/:org_id/sso/draft", handlers::get_draft)
        .delete("/organizations/:org_id/sso/draft", handlers::discard_draft)
        .post(
            "/organizations/:org_id/sso/draft/submit",
            handlers::submit_draft,
        )
        .post(
            "/organizations/:org_id/sso/draft/approve",
            handlers::approve_draft,
        )
        .get("/organizations/:org_id/sso/status", handlers::get_status)
        .post(
            "/organizations/:org_id/setup-link",
            handlers::setup_link::issue_setup_link,
        )
        .get(
            "/organizations/:org_id/setup-link",
            handlers::setup_link::get_setup_link,
        )
        .delete(
            "/organizations/:org_id/setup-link",
            handlers::setup_link::revoke_setup_link,
        )
        .post(
            "/organizations/:org_id/directory",
            handlers::scim_admin::create_directory_route,
        )
        .get(
            "/organizations/:org_id/directory",
            handlers::scim_admin::get_directory,
        )
        .get(
            "/organizations/:org_id/directory/users",
            handlers::scim_admin::list_directory_users,
        )
        .get(
            "/organizations/:org_id/directory/groups",
            handlers::scim_admin::list_directory_groups,
        )
        .post(
            "/organizations/:org_id/directory/dry-run",
            handlers::scim_authority::dry_run_route,
        )
        .put(
            "/organizations/:org_id/directory/state",
            handlers::scim_authority::put_state,
        )
        .get(
            "/organizations/:org_id/directory/mappings",
            handlers::scim_mappings::list_mappings,
        )
        .put(
            "/organizations/:org_id/directory/mappings",
            handlers::scim_mappings::put_mapping,
        )
        .delete(
            "/organizations/:org_id/directory/mappings/:mapping_id",
            handlers::scim_mappings::delete_mapping_route,
        )
        .post(
            "/organizations/:org_id/directory/tokens",
            handlers::scim_admin::create_token_route,
        )
        .delete(
            "/organizations/:org_id/directory/tokens/:token_id",
            handlers::scim_admin::revoke_token_route,
        )
        .post(
            "/organizations/:org_id/sso/key-change/carry-over",
            handlers::carry_over_links,
        )
        .get("/organizations/:org_id/policy", handlers::get_policy)
        .put("/organizations/:org_id/policy", handlers::put_policy)
        .get("/organizations/:org_id/sso/tests", handlers::list_tests)
        .post("/organizations/:org_id/sso/tests", handlers::start_test)
        .post("/organizations/:org_id/sso/saml", handlers::configure_saml)
        .post(
            "/organizations/:org_id/sso/saml/prepare",
            handlers::prepare_saml,
        )
        .post(
            "/organizations/:org_id/sso/saml/sp-key/rotate",
            handlers::rotate_sp_key,
        )
        .post(
            "/organizations/:org_id/sso/saml/sp-key/promote",
            handlers::promote_sp_key,
        )
        .post(
            "/organizations/:org_id/sso/saml/sp-key/revoke",
            handlers::revoke_sp_key,
        )
        .delete(
            "/organizations/:org_id/sso/saml/sp-key/next",
            handlers::cancel_next_sp_key,
        )
        .post(
            "/organizations/:org_id/sso/saml/refresh-metadata",
            handlers::refresh_saml_metadata,
        )
        .post("/organizations/:org_id/sso/oidc", handlers::configure_oidc)
        .post(
            "/organizations/:org_id/sso/oidc/refresh",
            handlers::refresh_oidc_discovery,
        )
        // Organization domains
        .get("/organizations/:org_id/domains", handlers::list_domains)
        .post("/organizations/:org_id/domains", handlers::add_domain)
        .post(
            "/organizations/:org_id/domains/:domain_id/verify",
            handlers::verify_domain,
        )
        .post(
            "/organizations/:org_id/domains/:domain_id/approve",
            handlers::approve_domain,
        )
        .delete(
            "/organizations/:org_id/domains/:domain_id",
            handlers::remove_domain,
        )
        // Organization members
        .get("/organizations/:org_id/members", handlers::list_members)
        .post("/organizations/:org_id/members", handlers::add_member)
        .put(
            "/organizations/:org_id/members/:user_id",
            handlers::update_member_role,
        )
        .delete(
            "/organizations/:org_id/members/:user_id",
            handlers::remove_member,
        )
        // Organizations v2: hierarchy, member roles, invitations, auto-join, scopes
        .post(
            "/organizations/:org_id/children",
            handlers::create_child_organization,
        )
        .get("/organizations/:org_id/tree", handlers::organization_tree)
        .put(
            "/organizations/:org_id/members/:user_id/roles",
            handlers::set_member_roles,
        )
        .post(
            "/organizations/:org_id/invitations",
            handlers::create_invitation,
        )
        .get(
            "/organizations/:org_id/invitations",
            handlers::list_invitations,
        )
        .delete(
            "/organizations/:org_id/invitations/:invitation_id",
            handlers::revoke_invitation,
        )
        .post(
            "/organizations/:org_id/invitations/bulk",
            handlers::bulk_create_invitations,
        )
        .post(
            "/organizations/:org_id/invitations/:invitation_id/resend",
            handlers::resend_invitation,
        )
        .post("/organizations/:org_id/leave", handlers::leave_organization)
        .post(
            "/organizations/:org_id/transfer-ownership",
            handlers::transfer_organization_ownership,
        )
        .post(
            "/organizations/invitations/:token/accept",
            handlers::accept_invitation,
        )
        .get("/organizations/:org_id/jit", handlers::get_jit)
        .put("/organizations/:org_id/jit", handlers::set_jit)
        .get(
            "/organizations/:org_id/scopes",
            handlers::organization_scopes,
        )
        // Custom roles per organization: writes; the roles are listed by the
        // scopes route above.
        .post(
            "/organizations/:org_id/roles",
            handlers::org_roles::create_role,
        )
        .put(
            "/organizations/:org_id/roles/:role_id",
            handlers::org_roles::update_role,
        )
        .delete(
            "/organizations/:org_id/roles/:role_id",
            handlers::org_roles::delete_role,
        )
        .get(
            "/organizations/:org_id/branding",
            handlers::org_branding::get_org_branding,
        )
        .put(
            "/organizations/:org_id/branding",
            handlers::org_branding::save_org_branding,
        )
        .delete(
            "/organizations/:org_id/branding",
            handlers::org_branding::reset_org_branding,
        )
        .get(
            "/organizations/:org_id/audit",
            handlers::list_organization_audit,
        )
        .get(
            "/organizations/:org_id/audit/export",
            handlers::export_organization_audit,
        )
        .get("/organization-scopes", handlers::list_organization_scopes)
        // API keys and machine apps of an organization: a seat with
        // `org:credentials:write`, or a platform admin who may only list, revoke and disable.
        .get(
            "/organizations/:org_id/api-keys",
            handlers::org_credentials::list_api_keys,
        )
        .post(
            "/organizations/:org_id/api-keys",
            handlers::org_credentials::create_api_key,
        )
        .delete(
            "/organizations/:org_id/api-keys/:key_id",
            handlers::org_credentials::revoke_api_key,
        )
        .get(
            "/organizations/:org_id/developer/scopes",
            handlers::org_credentials::list_developer_scopes,
        )
        .get(
            "/organizations/:org_id/machine-apps",
            handlers::org_credentials::list_machine_apps,
        )
        .post(
            "/organizations/:org_id/machine-apps",
            handlers::org_credentials::create_machine_app,
        )
        .patch(
            "/organizations/:org_id/machine-apps/:client_id",
            handlers::org_credentials::patch_machine_app,
        )
        .delete(
            "/organizations/:org_id/machine-apps/:client_id",
            handlers::org_credentials::delete_machine_app,
        )
        .post(
            "/organizations/:org_id/machine-apps/:client_id/credentials",
            handlers::org_credentials::create_machine_credential,
        )
        .delete(
            "/organizations/:org_id/machine-apps/:client_id/credentials/:credential_id",
            handlers::org_credentials::revoke_machine_credential,
        )
        // An organization's own webhooks: a seat with `org:credentials:write`;
        // every write spends an anchored `org_webhook_change` proof.
        .get(
            "/organizations/:org_id/webhooks",
            handlers::org_webhooks::list_webhooks,
        )
        .post(
            "/organizations/:org_id/webhooks",
            handlers::org_webhooks::create_webhook,
        )
        .get(
            "/organizations/:org_id/webhooks/:id",
            handlers::org_webhooks::get_webhook,
        )
        .patch(
            "/organizations/:org_id/webhooks/:id",
            handlers::org_webhooks::update_webhook,
        )
        .delete(
            "/organizations/:org_id/webhooks/:id",
            handlers::org_webhooks::delete_webhook,
        )
        .post(
            "/organizations/:org_id/webhooks/:id/rotate-secret",
            handlers::org_webhooks::rotate_webhook_secret,
        )
        .post(
            "/organizations/:org_id/webhooks/:id/test",
            handlers::org_webhooks::test_webhook,
        )
        .get(
            "/organizations/:org_id/webhooks/:id/deliveries",
            handlers::org_webhooks::get_webhook_deliveries,
        )
        .post(
            "/organizations/:org_id/webhooks/:id/deliveries/:delivery_id/replay",
            handlers::org_webhooks::replay_webhook_delivery,
        )
        .mount(&mut recorded)
        // The per-account limit goes on first, so it is the inner layer: it runs after
        // `auth_middleware` (layers added later run first) and reads the user id that inserts.
        .layer(middleware::from_fn_with_state(
            state.clone(),
            crate::ratelimit::account_rate_limit_middleware,
        ))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            auth_middleware,
        ));

    // Admin routes (admin role required + rate limited)
    let admin_routes = ClassedRoutes::admin()
        .get(
            "/admin/console-roles",
            handlers::console_roles::console_roles,
        )
        .get("/admin/users", handlers::list_users)
        .get("/admin/users/:id", handlers::get_user)
        .delete_with(
            "/admin/users/:id",
            handlers::delete_user,
            step_up(&state, ConsolePurpose::UserDelete),
        )
        .put("/admin/users/:id/status", handlers::update_user_status)
        .post(
            "/admin/users/bulk-status",
            handlers::admin::bulk_update_user_status,
        )
        .put_with(
            "/admin/users/:id/role",
            handlers::update_user_role,
            step_up(&state, ConsolePurpose::RoleChange),
        )
        .post("/admin/users/:id/unlock", handlers::unlock_user)
        // Users, end to end: create, invite, edit, metadata, verification, factors,
        // per-user feeds and the CSV export.
        .post("/admin/users", handlers::admin_users::create_user)
        .get_with(
            "/admin/users/export",
            handlers::admin_users::export_users,
            step_up(&state, ConsolePurpose::UsersExport),
        )
        .patch("/admin/users/:id", handlers::admin_users::update_profile)
        .post(
            "/admin/users/:id/invite",
            handlers::admin_users::invite_user,
        )
        .put_with(
            "/admin/users/:id/verification",
            handlers::admin_users::set_verification,
            step_up(&state, ConsolePurpose::UserVerification),
        )
        .post(
            "/admin/users/:id/verification-email",
            handlers::admin_users::send_verification,
        )
        .post(
            "/admin/users/:id/sign-in-link",
            handlers::admin_users::send_sign_in_link,
        )
        .post_with(
            "/admin/users/:id/password-reset",
            handlers::admin_users::send_password_reset,
            step_up(&state, ConsolePurpose::UserPasswordReset),
        )
        .get(
            "/admin/users/:id/metadata",
            handlers::admin_users::get_metadata,
        )
        .put_with(
            "/admin/users/:id/metadata",
            handlers::admin_users::set_metadata,
            step_up(&state, ConsolePurpose::MetadataChange),
        )
        .get("/admin/users/:id/mfa", handlers::admin_users::get_mfa)
        .delete_with(
            "/admin/users/:id/mfa/totp",
            handlers::admin_users::remove_totp,
            step_up(&state, ConsolePurpose::MfaRemove),
        )
        .delete_with(
            "/admin/users/:id/mfa/passkeys/:passkey_id",
            handlers::admin_users::remove_passkey,
            step_up(&state, ConsolePurpose::MfaRemove),
        )
        .post_with(
            "/admin/users/:id/sessions/revoke",
            handlers::admin_users::revoke_sessions,
            step_up(&state, ConsolePurpose::SessionsRevokeAll),
        )
        .get(
            "/admin/users/:id/devices",
            handlers::admin_users::list_devices,
        )
        .get(
            "/admin/users/:id/identities",
            handlers::admin_users::list_identities,
        )
        .get(
            "/admin/users/:id/login-history",
            handlers::admin_users::login_history,
        )
        .get(
            "/admin/users/:id/memberships",
            handlers::admin_users::list_memberships,
        )
        .get("/admin/audit", handlers::get_audit_logs)
        .get("/admin/audit/export", handlers::export_audit_logs)
        .get("/admin/audit/export/v2", handlers::export_audit_events_v2)
        .get("/admin/audit/events", handlers::list_audit_events)
        .get("/admin/audit/verify", handlers::verify_audit_chain)
        .post(
            "/admin/setup-links/scrub-contact",
            handlers::setup_link::scrub_contact,
        )
        .get("/admin/stats", handlers::get_stats)
        // Sign-in experience and per-organization MFA requirement
        .get(
            "/admin/sign-in-experience",
            handlers::admin_get_sign_in_experience,
        )
        .put_with(
            "/admin/sign-in-experience",
            handlers::admin_put_sign_in_experience,
            step_up(&state, ConsolePurpose::SignInExperienceChange),
        )
        .put_with(
            "/admin/organizations/:org_id/mfa-required",
            handlers::admin_set_org_mfa_required,
            step_up(&state, ConsolePurpose::OrgMfaChange),
        )
        // Webhooks admin (hooks v2)
        .get("/admin/webhooks", handlers::list_webhooks)
        .post_with(
            "/admin/webhooks",
            handlers::create_webhook,
            step_up(&state, ConsolePurpose::WebhookChange),
        )
        .get("/admin/webhooks/events", handlers::list_webhook_events)
        // PUT is an alias of PATCH (both change only the fields sent): the CORS layer
        // allows PUT but not PATCH. A new URL or PII needs a proof (in the handler).
        .get("/admin/webhooks/:id", handlers::get_webhook)
        .patch("/admin/webhooks/:id", handlers::update_webhook)
        .put("/admin/webhooks/:id", handlers::update_webhook)
        .delete_with(
            "/admin/webhooks/:id",
            handlers::delete_webhook,
            step_up(&state, ConsolePurpose::WebhookChange),
        )
        .post_with(
            "/admin/webhooks/:id/rotate-secret",
            handlers::rotate_webhook_secret,
            step_up(&state, ConsolePurpose::SecretRotate),
        )
        .get(
            "/admin/webhooks/:id/deliveries",
            handlers::get_webhook_deliveries,
        )
        .post(
            "/admin/webhooks/:id/deliveries/:delivery_id/replay",
            handlers::replay_webhook_delivery,
        )
        .post("/admin/webhooks/:id/test", handlers::test_webhook)
        // Which deployment this is, for the console header (V1)
        .get("/admin/environment", handlers::environment::environment)
        // Signing keys: list, rotate, revoke. Writes are Owner-only
        // (`required_console_role`) and spend a step-up proof.
        .get(
            "/admin/signing-keys",
            handlers::signing_keys::list_signing_keys,
        )
        .post_with(
            "/admin/signing-keys/rotate",
            handlers::signing_keys::rotate_signing_key,
            step_up(&state, ConsolePurpose::SigningKeyRotate),
        )
        .post_with(
            "/admin/signing-keys/:kid/revoke",
            handlers::signing_keys::revoke_signing_key,
            step_up(&state, ConsolePurpose::SigningKeyRevoke),
        )
        // Management keys: the admin API's bearer credentials (Owner; creating one spends a
        // step-up proof in the handler). A key never reaches these routes.
        .get(
            "/admin/management-keys",
            handlers::management_keys::list_management_keys,
        )
        .post(
            "/admin/management-keys",
            handlers::management_keys::create_management_key,
        )
        .delete(
            "/admin/management-keys/:id",
            handlers::management_keys::revoke_management_key,
        )
        // Log streams: reading needs Admin; every write, `test` included, needs the
        // Owner role (`required_console_role`) and a step-up proof, because it sends audit data
        // to a third party.
        .get(
            "/admin/log-streams",
            handlers::log_streams::list_log_streams,
        )
        .post_with(
            "/admin/log-streams",
            handlers::log_streams::create_log_stream,
            step_up(&state, ConsolePurpose::LogStreamChange),
        )
        .patch_with(
            "/admin/log-streams/:id",
            handlers::log_streams::update_log_stream,
            step_up(&state, ConsolePurpose::LogStreamChange),
        )
        .delete_with(
            "/admin/log-streams/:id",
            handlers::log_streams::delete_log_stream,
            step_up(&state, ConsolePurpose::LogStreamChange),
        )
        .post_with(
            "/admin/log-streams/:id/test",
            handlers::log_streams::test_log_stream,
            step_up(&state, ConsolePurpose::LogStreamChange),
        )
        // Email and SMS providers: reading and test sends need Admin; saving or removing a
        // provider needs a step-up proof (whoever sets it receives every sign-in code).
        .get("/admin/messaging", handlers::messaging_admin::get_messaging)
        .put_with(
            "/admin/messaging/:channel",
            handlers::messaging_admin::save_messaging,
            step_up(&state, ConsolePurpose::MessagingChange),
        )
        .delete_with(
            "/admin/messaging/:channel",
            handlers::messaging_admin::reset_messaging,
            step_up(&state, ConsolePurpose::MessagingChange),
        )
        .post(
            "/admin/messaging/:channel/test",
            handlers::messaging_admin::test_messaging,
        )
        // Branding: reading and files need Admin; saving or resetting a brand needs a step-up
        // proof (it changes what every sign-in page shows and says).
        .get("/admin/branding", handlers::branding_admin::get_branding)
        .put_with(
            "/admin/branding",
            handlers::branding_admin::save_branding,
            step_up(&state, ConsolePurpose::BrandingChange),
        )
        .delete_with(
            "/admin/branding",
            handlers::branding_admin::reset_branding,
            step_up(&state, ConsolePurpose::BrandingChange),
        )
        // What a brand would look like, before it is saved: resolved by the server (the console's preview never
        // computes colours itself), with the contrast gate's and the CSS contract's findings.
        .post(
            "/admin/branding/preview",
            handlers::branding_admin::preview_branding,
        )
        .post(
            "/admin/clients/:client_id/branding/preview",
            handlers::branding_admin::preview_app_branding,
        )
        .get(
            "/admin/branding/assets",
            handlers::branding_admin::list_assets,
        )
        .post(
            "/admin/branding/assets",
            handlers::branding_admin::upload_asset,
        )
        .delete(
            "/admin/branding/assets/:id",
            handlers::branding_admin::delete_asset,
        )
        .get(
            "/admin/clients/:client_id/branding",
            handlers::branding_admin::get_app_branding,
        )
        .put_with(
            "/admin/clients/:client_id/branding",
            handlers::branding_admin::save_app_branding,
            step_up(&state, ConsolePurpose::BrandingChange),
        )
        .delete_with(
            "/admin/clients/:client_id/branding",
            handlers::branding_admin::reset_app_branding,
            step_up(&state, ConsolePurpose::BrandingChange),
        )
        // Secrets at rest: key status and rotation
        .get(
            "/admin/secrets/status",
            handlers::secrets_admin::secrets_status,
        )
        // Seat pipeline to OpenFGA
        .get("/admin/authz/outbox", handlers::authz_admin::outbox_status)
        .post_with(
            "/admin/authz/outbox/:id/retry",
            handlers::authz_admin::retry_outbox_row,
            step_up(&state, ConsolePurpose::AuthzRepair),
        )
        .post_with(
            "/admin/authz/reconcile",
            handlers::authz_admin::start_reconcile,
            step_up(&state, ConsolePurpose::AuthzRepair),
        )
        .get(
            "/admin/authz/reconcile/runs/:id",
            handlers::authz_admin::reconcile_run,
        )
        .post_with(
            "/admin/secrets/rotate",
            handlers::secrets_admin::rotate_secrets,
            step_up(&state, ConsolePurpose::SecretRotate),
        )
        // Retention schedule and erasure jobs
        .get(
            "/admin/retention",
            handlers::retention_admin::list_retention,
        )
        .put_with(
            "/admin/retention/:class",
            handlers::retention_admin::set_retention,
            step_up(&state, ConsolePurpose::RetentionChange),
        )
        .get(
            "/admin/erasure-jobs",
            handlers::retention_admin::list_erasure_jobs,
        )
        .post_with(
            "/admin/erasure-jobs/:id/cancel",
            handlers::retention_admin::cancel_erasure_job,
            step_up(&state, ConsolePurpose::ErasureCancel),
        )
        // Incident register
        .get(
            "/admin/incidents",
            handlers::incidents_admin::list_incidents,
        )
        .post(
            "/admin/incidents",
            handlers::incidents_admin::create_incident,
        )
        .put(
            "/admin/incidents/:id",
            handlers::incidents_admin::update_incident,
        )
        // Impersonation
        .post_with(
            "/admin/impersonate/:user_id",
            handlers::impersonate_user,
            step_up(&state, ConsolePurpose::ImpersonationStart),
        )
        .get("/admin/impersonate/active", handlers::list_active_sessions)
        .delete_with(
            "/admin/impersonate/sessions/:session_id",
            handlers::end_impersonation,
            step_up(&state, ConsolePurpose::ImpersonationEnd),
        )
        .post_with(
            "/admin/impersonate/sessions/:session_id/revoke",
            handlers::revoke_impersonation,
            step_up(&state, ConsolePurpose::ImpersonationEnd),
        )
        .get(
            "/admin/impersonation-logs",
            handlers::get_impersonation_logs,
        )
        // LDAP Directory
        .get("/admin/ldap/config", handlers::get_ldap_config)
        .post("/admin/ldap/test", handlers::test_ldap_connection)
        .get("/admin/ldap/status", handlers::get_ldap_status)
        // Client secret rotation (admin only)
        .post_with(
            "/admin/clients/:client_id/rotate-secret",
            handlers::rotate_client_secret,
            step_up(&state, ConsolePurpose::SecretRotate),
        )
        // JWT templates: an application's own claims in its access tokens. The
        // writes carry the same step-up proof as changing the client.
        .get(
            "/admin/clients/:client_id/jwt-template",
            handlers::jwt_templates::get_template,
        )
        .put_with(
            "/admin/clients/:client_id/jwt-template",
            handlers::jwt_templates::put_template,
            step_up(&state, ConsolePurpose::ClientChange),
        )
        .delete_with(
            "/admin/clients/:client_id/jwt-template",
            handlers::jwt_templates::delete_template,
            step_up(&state, ConsolePurpose::ClientChange),
        )
        .post(
            "/admin/clients/:client_id/jwt-template/preview",
            handlers::jwt_templates::preview,
        )
        // The developer scope registry: what a key or a machine app may hold.
        .get("/admin/developer-scopes", handlers::developer_scopes::list)
        .post_with(
            "/admin/developer-scopes",
            handlers::developer_scopes::create,
            step_up(&state, ConsolePurpose::DeveloperScopeChange),
        )
        .put_with(
            "/admin/developer-scopes/:name",
            handlers::developer_scopes::update,
            step_up(&state, ConsolePurpose::DeveloperScopeChange),
        )
        .delete_with(
            "/admin/developer-scopes/:name",
            handlers::developer_scopes::retire,
            step_up(&state, ConsolePurpose::DeveloperScopeChange),
        )
        // The access catalog: global roles, organization scopes and the organization role
        // template. Every write needs a `console_access_catalog_change` proof.
        .get(
            "/admin/global-roles",
            handlers::access_catalog::list_global_roles,
        )
        .post_with(
            "/admin/global-roles",
            handlers::access_catalog::create_global_role,
            step_up(&state, ConsolePurpose::AccessCatalogChange),
        )
        .put_with(
            "/admin/global-roles/:name",
            handlers::access_catalog::update_global_role,
            step_up(&state, ConsolePurpose::AccessCatalogChange),
        )
        .delete_with(
            "/admin/global-roles/:name",
            handlers::access_catalog::delete_global_role,
            step_up(&state, ConsolePurpose::AccessCatalogChange),
        )
        .get(
            "/admin/organization-scopes",
            handlers::access_catalog::list_scopes,
        )
        .post_with(
            "/admin/organization-scopes",
            handlers::access_catalog::create_scope,
            step_up(&state, ConsolePurpose::AccessCatalogChange),
        )
        .put_with(
            "/admin/organization-scopes/:name",
            handlers::access_catalog::update_scope,
            step_up(&state, ConsolePurpose::AccessCatalogChange),
        )
        .delete_with(
            "/admin/organization-scopes/:name",
            handlers::access_catalog::delete_scope,
            step_up(&state, ConsolePurpose::AccessCatalogChange),
        )
        .get(
            "/admin/organization-roles",
            handlers::access_catalog::list_template_roles,
        )
        .post_with(
            "/admin/organization-roles",
            handlers::access_catalog::create_template_role,
            step_up(&state, ConsolePurpose::AccessCatalogChange),
        )
        .put_with(
            "/admin/organization-roles/:name",
            handlers::access_catalog::update_template_role,
            step_up(&state, ConsolePurpose::AccessCatalogChange),
        )
        .delete_with(
            "/admin/organization-roles/:name",
            handlers::access_catalog::delete_template_role,
            step_up(&state, ConsolePurpose::AccessCatalogChange),
        )
        // Enhanced admin stats
        .get("/admin/stats/enhanced", handlers::get_enhanced_stats)
        // Console analytics: time series over a date range
        .get("/admin/analytics/signups", handlers::analytics::signups)
        .get(
            "/admin/analytics/active-users",
            handlers::analytics::active_users,
        )
        .get("/admin/analytics/sign-ins", handlers::analytics::sign_ins)
        .get("/admin/analytics/mfa", handlers::analytics::mfa_adoption)
        // Global session management
        .get("/admin/sessions", handlers::list_all_sessions)
        .delete("/admin/sessions/:id", handlers::admin_revoke_session)
        // Security events feed
        .get("/admin/security/events", handlers::get_security_events)
        .get("/admin/organizations", handlers::list_all_organizations)
        .get(
            "/admin/organizations/:org_id",
            handlers::admin_get_organization,
        )
        .get(
            "/admin/organizations/:org_id/branding",
            handlers::org_branding::admin_get_org_branding,
        )
        .put_with(
            "/admin/organizations/:org_id/branding",
            handlers::org_branding::admin_save_org_branding,
            step_up(&state, ConsolePurpose::BrandingChange),
        )
        .delete_with(
            "/admin/organizations/:org_id/branding",
            handlers::org_branding::admin_reset_org_branding,
            step_up(&state, ConsolePurpose::BrandingChange),
        )
        .put_with(
            "/admin/organizations/:org_id/metadata",
            handlers::admin_set_organization_metadata,
            step_up(&state, ConsolePurpose::MetadataChange),
        )
        .post_with(
            "/admin/organizations/:org_id/restore",
            handlers::admin_restore_organization,
            step_up(&state, ConsolePurpose::OrgRestore),
        )
        // Upstream OIDC provider configuration
        .get(
            "/admin/upstream-providers",
            handlers::list_upstream_providers,
        )
        .put_with(
            "/admin/upstream-providers/:id",
            handlers::put_upstream_provider,
            step_up(&state, ConsolePurpose::UpstreamChange),
        )
        .delete_with(
            "/admin/upstream-providers/:id",
            handlers::delete_upstream_provider,
            step_up(&state, ConsolePurpose::UpstreamChange),
        )
        // Client management (admin only, not public)
        .post("/clients", handlers::create_client)
        .get("/clients", handlers::list_clients)
        .get("/clients/:client_id", handlers::get_client)
        .put_with(
            "/clients/:client_id",
            handlers::update_client,
            step_up(&state, ConsolePurpose::ClientChange),
        )
        .delete_with(
            "/clients/:client_id",
            handlers::delete_client,
            step_up(&state, ConsolePurpose::ClientDelete),
        )
        // Dynamic Client Registration (admin only, not public)
        .post("/clients/register", handlers::dynamic_register_client)
        // Prometheus metrics (H9: moved behind admin auth)
        .get("/metrics", handlers::prometheus_metrics)
        .mount(&mut recorded)
        .layer(middleware::from_fn_with_state(
            state.clone(),
            admin_middleware,
        ))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            crate::ratelimit::strict_rate_limit_middleware,
        ));

    // The caller's own consents and rights requests sit behind `auth_middleware`, so they are
    // protected routes too: declared in `route_policy.rs` and recorded here.
    let privacy_account_routes = ClassedRoutes::protected()
        .get("/account/consents", handlers::consents::list_consents)
        .post("/account/consents", handlers::consents::grant_consent)
        .delete(
            "/account/consents/:purpose",
            handlers::consents::withdraw_consent,
        )
        .get(
            "/account/legal/pending",
            handlers::consents::pending_notices,
        )
        .get(
            "/account/rights-requests",
            handlers::rights_requests::list_rights_requests,
        )
        .post(
            "/account/rights-requests",
            handlers::rights_requests::create_rights_request,
        )
        .mount(&mut recorded)
        .layer(middleware::from_fn_with_state(
            state.clone(),
            crate::ratelimit::account_rate_limit_middleware,
        ))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            auth_middleware,
        ));

    // Privacy consent and rights requests: the public notices, the caller's own
    // consents and rights requests, and the staff queue, notices and minor flag.
    let privacy_routes = Router::new()
        .merge(
            ClassedRoutes::public()
                .get("/legal/notices", handlers::consents::list_public_notices)
                .mount(&mut recorded)
                .layer(middleware::from_fn_with_state(
                    state.clone(),
                    crate::ratelimit::public_rate_limit_middleware,
                )),
        )
        .merge(privacy_account_routes)
        .merge(
            ClassedRoutes::admin()
                .get(
                    "/admin/consent-notices",
                    handlers::consents::admin_list_notices,
                )
                .post_with(
                    "/admin/consent-notices",
                    handlers::consents::admin_publish_notice,
                    step_up(&state, ConsolePurpose::ConsentNoticePublish),
                )
                .get(
                    "/admin/rights-requests",
                    handlers::rights_requests::admin_list_rights_requests,
                )
                .put(
                    "/admin/rights-requests/:id",
                    handlers::rights_requests::admin_update_rights_request,
                )
                .put_with(
                    "/admin/users/:id/minor",
                    handlers::admin::set_user_minor,
                    step_up(&state, ConsolePurpose::UserMinorChange),
                )
                .mount(&mut recorded)
                .layer(middleware::from_fn_with_state(
                    state.clone(),
                    admin_middleware,
                ))
                .layer(middleware::from_fn_with_state(
                    state.clone(),
                    crate::ratelimit::strict_rate_limit_middleware,
                )),
        );

    // Machine-client routes (`site/content/docs/clients/machine-clients.mdx`): any machine client
    // holding the route's scope (`service_middleware`); no client id is special. These share the
    // strict rate limit, which runs first.
    let internal_routes = Router::new()
        .merge(
            ClassedRoutes::service()
                .post(
                    "/internal/users/:user_id/erase",
                    handlers::internal_erasure::erase_user,
                )
                .mount(&mut recorded)
                .layer(middleware::from_fn_with_state(
                    ServiceAuth::new(state.clone(), SCOPE_INTERNAL_ERASE),
                    service_middleware,
                )),
        )
        .merge(
            ClassedRoutes::service()
                .get(
                    "/internal/users/:user_id/erasure",
                    handlers::internal_erasure::get_erasure,
                )
                .mount(&mut recorded)
                .layer(middleware::from_fn_with_state(
                    ServiceAuth::new(state.clone(), SCOPE_INTERNAL_READ),
                    service_middleware,
                )),
        )
        .merge(
            ClassedRoutes::service()
                .get(
                    "/internal/users/:user_id",
                    handlers::internal_users::get_user,
                )
                .mount(&mut recorded)
                .layer(middleware::from_fn_with_state(
                    ServiceAuth::new(state.clone(), SCOPE_USERS_READ),
                    service_middleware,
                )),
        )
        .merge(
            ClassedRoutes::service()
                .post(
                    "/internal/step-up/consume",
                    handlers::step_up::consume_step_up,
                )
                .mount(&mut recorded)
                .layer(middleware::from_fn_with_state(
                    ServiceAuth::new(state.clone(), SCOPE_INTERNAL_STEP_UP),
                    service_middleware,
                )),
        )
        .merge(
            ClassedRoutes::service()
                .post(
                    "/internal/sign-in-links",
                    handlers::internal_sign_in_links::send_sign_in_link,
                )
                .mount(&mut recorded)
                .layer(middleware::from_fn_with_state(
                    ServiceAuth::new(state.clone(), SCOPE_SIGN_IN_LINKS_SEND),
                    service_middleware,
                )),
        )
        .layer(middleware::from_fn_with_state(
            state.clone(),
            crate::ratelimit::strict_rate_limit_middleware,
        ));

    // The machine directory: organizations, memberships and global roles by id. Writes need
    // `directory:write` or `global_roles:write`; the membership reads take either directory
    // scope. Their own rate-limit bucket, so a bulk provisioning run cannot starve the routes
    // above.
    let directory_routes = Router::new()
        .merge(
            ClassedRoutes::service()
                .post(
                    "/internal/organizations",
                    handlers::internal_directory::create_organization,
                )
                .put(
                    "/internal/organizations/:org_id/members/:user_id",
                    handlers::internal_directory::put_membership,
                )
                .delete(
                    "/internal/organizations/:org_id/members/:user_id",
                    handlers::internal_directory::remove_membership,
                )
                .mount(&mut recorded)
                .layer(middleware::from_fn_with_state(
                    ServiceAuth::new(state.clone(), SCOPE_DIRECTORY_WRITE),
                    service_middleware,
                )),
        )
        .merge(
            ClassedRoutes::service()
                .get(
                    "/internal/users/:user_id/memberships",
                    handlers::internal_directory::get_memberships,
                )
                .post(
                    "/internal/users/memberships/bulk",
                    handlers::internal_directory::bulk_memberships,
                )
                .mount(&mut recorded)
                .layer(middleware::from_fn_with_state(
                    ServiceAuth::any_of(
                        state.clone(),
                        &[SCOPE_DIRECTORY_READ, SCOPE_DIRECTORY_WRITE],
                    ),
                    service_middleware,
                )),
        )
        .merge(
            ClassedRoutes::service()
                .put(
                    "/internal/users/:user_id/global-roles",
                    handlers::internal_directory::put_global_roles,
                )
                .post(
                    "/internal/users/global-roles/bulk",
                    handlers::internal_directory::bulk_global_roles,
                )
                .mount(&mut recorded)
                .layer(middleware::from_fn_with_state(
                    ServiceAuth::new(state.clone(), SCOPE_GLOBAL_ROLES_WRITE),
                    service_middleware,
                )),
        )
        .layer(middleware::from_fn_with_state(
            state.clone(),
            crate::ratelimit::directory_rate_limit_middleware,
        ));

    // API key verification: a machine client asks whether an organization's key is good. Its own scope and its own bucket, 600 a minute per address, which runs first and is
    // counted apart from the strict 30 a minute above.
    let api_key_routes = ClassedRoutes::service()
        .post(
            "/internal/api-keys/verify",
            handlers::internal_api_keys::verify,
        )
        .mount(&mut recorded)
        .layer(middleware::from_fn_with_state(
            ServiceAuth::new(state.clone(), SCOPE_API_KEYS_VERIFY),
            service_middleware,
        ))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            crate::ratelimit::api_key_rate_limit_middleware,
        ));

    // Event feed for a machine client: every hook event, optionally one organization.
    // Its own scope and its own bucket, 120 a minute per address, which runs first.
    let events_routes = ClassedRoutes::service()
        .get("/internal/events", handlers::events_feed::internal_events)
        .mount(&mut recorded)
        .layer(middleware::from_fn_with_state(
            ServiceAuth::new(state.clone(), SCOPE_EVENTS_READ),
            service_middleware,
        ))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            crate::ratelimit::events_rate_limit_middleware,
        ));

    // Developer routes: organization credentials (an API key or a machine
    // app's token) under `/developer/v1/*`, each route registered explicitly (no `nest`), outside
    // `auth_middleware` and so outside `route_policy.rs`. The address limit runs first, then the
    // credential check, then the credential limit.
    let developer_routes = Router::new().merge(
        ClassedRoutes::developer()
            .get(
                "/developer/v1/events",
                handlers::events_feed::developer_events,
            )
            .mount(&mut recorded)
            .layer(middleware::from_fn_with_state(
                DeveloperAuth::new(state.clone(), SCOPE_EVENTS_READ),
                developer_middleware,
            )),
    );
    // Test builds also mount two routes that only say who the caller is.
    #[cfg(test)]
    let developer_routes = developer_routes
        .merge(
            ClassedRoutes::developer()
                .get(
                    "/developer/v1/_test/events",
                    crate::middleware::developer_test_whoami,
                )
                .mount(&mut recorded)
                .layer(middleware::from_fn_with_state(
                    DeveloperAuth::new(state.clone(), SCOPE_EVENTS_READ),
                    developer_middleware,
                )),
        )
        .merge(
            ClassedRoutes::developer()
                .get(
                    "/developer/v1/_test/members",
                    crate::middleware::developer_test_whoami,
                )
                .mount(&mut recorded)
                .layer(middleware::from_fn_with_state(
                    DeveloperAuth::new(state.clone(), "org:members:read"),
                    developer_middleware,
                )),
        );
    let developer_routes = developer_routes.layer(middleware::from_fn_with_state(
        state.clone(),
        crate::ratelimit::developer_rate_limit_middleware,
    ));

    // UserInfo route (needs scope extraction)
    let userinfo_route = ClassedRoutes::userinfo()
        .get("/userinfo", handlers::userinfo)
        .mount(&mut recorded)
        .layer(middleware::from_fn_with_state(
            state.clone(),
            userinfo_middleware,
        ));

    let router = Router::new()
        .merge(public_routes)
        .merge(web_session_routes)
        .merge(setup_routes)
        .merge(scim_routes)
        .merge(protected_routes)
        .merge(admin_routes)
        .merge(privacy_routes)
        .merge(internal_routes)
        .merge(directory_routes)
        .merge(api_key_routes)
        .merge(events_routes)
        .merge(developer_routes)
        .merge(userinfo_route);
    // The sign-in counters (`sign_in_counters.rs`): a layer over the routes `recorded` lists, and
    // none at all when `[telemetry] sign_in_counters` is off.
    let router = match crate::sign_in_counters::plan(&state, &recorded) {
        Some(plan) => router.layer(middleware::from_fn_with_state(
            plan,
            crate::sign_in_counters::layer,
        )),
        None => router,
    };
    // Deprecated names (`deprecation.rs`): a layer only while `contracts/deprecations.toml` has an
    // HTTP operation or an authorize parameter in it, so none runs today.
    let router =
        match crate::deprecation::plan(lullaby_common::deprecation::Registry::embedded()) {
            Some(registry) => router.layer(middleware::from_fn_with_state(
                registry,
                crate::deprecation::layer,
            )),
            None => router,
        }
        .with_state(state);
    (router, recorded)
}

/// The `Cache-Control` of `/fonts/*`: the files' names hold their content hash.
const IMMUTABLE_FONT_CACHE_CONTROL: &str = "public, max-age=31536000, immutable";

/// Assemble the full application: API routes, SPA/static fallback, and the
/// security-header / request-id / CORS / trace layers.
///
/// Several POST-only API routes share their path with a page of the web app
/// (`/login`, `/register`, `/password/reset/:token`, ...). A browser GET on
/// those paths would otherwise answer 405, so the method-not-allowed fallback
/// serves `index.html` for GET/HEAD and a JSON 405 for everything else.
pub async fn build_app(state: AppState, static_dir: &Path) -> Router {
    // CORS — configurable origins + per-client origins from OAuth clients
    let cors = {
        // Collect per-client CORS origins from all registered OAuth clients
        let mut all_origins: Vec<String> = state.config.cors.allowed_origins.clone();
        if let Ok(clients) = state.storage.clients().list().await {
            for client in clients {
                for origin in &client.allowed_origins {
                    if !all_origins.contains(origin) {
                        all_origins.push(origin.clone());
                    }
                }
            }
        }

        let mut cors = CorsLayer::new()
            .allow_methods([
                Method::GET,
                Method::POST,
                Method::PUT,
                Method::DELETE,
                Method::OPTIONS,
            ])
            .allow_headers([
                header::AUTHORIZATION,
                header::CONTENT_TYPE,
                header::ACCEPT,
                HeaderName::from_static("x-request-id"),
                HeaderName::from_static("idempotency-key"),
                HeaderName::from_static("x-installation-id"),
                HeaderName::from_static(lullaby_common::headers::STEP_UP),
                HeaderName::from_static("x-device-name"),
                HeaderName::from_static("x-device-os"),
            ])
            .max_age(std::time::Duration::from_secs(
                state.config.cors.max_age_secs,
            ));

        if all_origins.is_empty() || all_origins.iter().any(|o| o == "*") {
            // Wildcard origin cannot be combined with allow_credentials(true)
            cors = cors.allow_origin(Any);
        } else {
            let origins: Vec<_> = all_origins
                .iter()
                .filter_map(|o| o.parse::<HeaderValue>().ok())
                .collect();
            cors = cors.allow_origin(origins).allow_credentials(true);
        }
        cors
    };

    // Static files; every other GET is the single-page app's `index.html`, branded per request
    // (`brand_page`): a directory and `/index.html` itself too, so no path serves the bare file.
    let index_path = static_dir.join("index.html");
    let static_dir = static_dir.to_path_buf();
    let fallback_state = state.clone();
    let fallback_index = index_path.clone();
    let static_or_index = move |uri: Uri, req: Request<Body>| {
        let state = fallback_state.clone();
        let index = fallback_index.clone();
        let dir = static_dir.clone();
        async move {
            let page = tower::service_fn(move |req: Request<Body>| {
                let state = state.clone();
                let index = index.clone();
                async move {
                    let (parts, _) = req.into_parts();
                    let resp = crate::brand_page::serve(
                        &state,
                        &index,
                        &parts.method,
                        &parts.uri,
                        &parts.headers,
                    )
                    .await;
                    Ok::<_, std::convert::Infallible>(resp)
                }
            });
            let result = if uri.path() == "/index.html" {
                tower::ServiceExt::oneshot(page, req).await
            } else if uri.path().starts_with("/fonts/") {
                // Fonts carry their content hash in the file name (web/public/fonts/), so they are cached for a
                // year and never revalidated. A missing font is a 404, not the single-page app's `index.html`, and
                // a 404 is never cached. Without `public`, `security_headers` would give the file `no-store`.
                let files = ServeDir::new(&dir).append_index_html_on_directories(false);
                tower::ServiceExt::oneshot(files, req).await.map(|resp| {
                    let cacheable = resp.status().is_success()
                        || resp.status() == axum::http::StatusCode::NOT_MODIFIED;
                    let mut resp = resp.map(Body::new);
                    if cacheable {
                        resp.headers_mut().insert(
                            header::CACHE_CONTROL,
                            HeaderValue::from_static(IMMUTABLE_FONT_CACHE_CONTROL),
                        );
                    }
                    resp
                })
            } else {
                let files = ServeDir::new(&dir)
                    .append_index_html_on_directories(false)
                    .fallback(page);
                tower::ServiceExt::oneshot(files, req)
                    .await
                    .map(|resp| resp.map(Body::new))
            };
            match result {
                Ok(resp) => resp,
                Err(never) => match never {},
            }
        }
    };

    // The method-not-allowed fallback must be attached AFTER every merge so it
    // reaches all registered MethodRouters.
    let spa_state = state.clone();
    let spa_index = index_path.clone();
    let config = std::sync::Arc::clone(&state.config);
    let app = create_router(state)
        .method_not_allowed_fallback(move |method: Method, uri: Uri, headers: HeaderMap| {
            let index = spa_index.clone();
            let state = spa_state.clone();
            async move { method_not_allowed(&state, method, uri, headers, index).await }
        })
        .fallback(static_or_index);

    // API routes take priority, static files are the fallback
    // Layers run outermost-last: request id first, so the trace span carries it.
    let limits = std::sync::Arc::new(crate::request_limits::RequestLimits::from_config(
        &config.server,
    ));
    app.layer(axum::middleware::from_fn(
        crate::error::json_for_bare_errors,
    ))
    // The body ceiling and the timeout: outside every route, inside the headers, request id and
    // trace, so a 413 or 408 is logged and carries the security headers.
    .layer(axum::middleware::from_fn_with_state(
        limits,
        crate::request_limits::request_limits,
    ))
    .layer(axum::middleware::from_fn(
        crate::security_headers::security_headers_middleware,
    ))
    .layer(cors)
    .layer(
        TraceLayer::new_for_http()
            .make_span_with(crate::security_headers::make_request_span)
            .on_request(())
            .on_response(crate::security_headers::log_response)
            .on_failure(crate::security_headers::log_failure),
    )
    .layer(axum::middleware::from_fn(
        crate::security_headers::request_id_middleware,
    ))
    // Outermost: every layer and handler below sees the resolved client
    // address and never a caller-chosen one.
    .layer(axum::middleware::from_fn_with_state(
        std::sync::Arc::new(crate::client_ip::ClientIpPolicy::from_env()),
        crate::client_ip::client_ip_middleware,
    ))
}

/// True when the client asked for HTML (browser navigation). A bare `*/*`
/// (curl, fetch defaults) does not count.
fn accepts_html(headers: &HeaderMap) -> bool {
    headers
        .get_all(header::ACCEPT)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .any(|v| v.to_ascii_lowercase().contains("text/html"))
}

/// Fallback for a known path hit with an unsupported method.
///
/// Browser navigation (GET/HEAD with `Accept: text/html`) gets the SPA shell;
/// everything else gets a JSON 405. axum appends the route's real `Allow`
/// header to whatever this returns, so it is not set here.
async fn method_not_allowed(
    state: &AppState,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    index: PathBuf,
) -> Response {
    if (method == Method::GET || method == Method::HEAD) && accepts_html(&headers) {
        return crate::brand_page::serve(state, &index, &method, &uri, &headers).await;
    }
    let mut response = crate::error::ApiError::from_code(
        crate::error::ErrorCode::MethodNotAllowed,
        "This method is not allowed here",
    )
    .into_response();
    response
        .headers_mut()
        .insert(header::VARY, axum::http::HeaderValue::from_static("Accept"));
    response
}

async fn health_check() -> &'static str {
    "OK"
}

async fn serve_docs() -> Html<String> {
    match tokio::fs::read_to_string("static/docs.html").await {
        Ok(html) => Html(html),
        Err(_) => Html("<h1>Documentation not found</h1>".to_string()),
    }
}
