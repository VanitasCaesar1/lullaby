//! The error-code list: every `error` value the API sends in the one error shape
//! (`docs/designs/flows-and-contracts.md` §3.2).
//!
//! Each code has one HTTP status, a one-line meaning, whether it carries `retry_after`, and an
//! audience: `Hosted` (the sign-in pages), `Account` (the signed-in account pages), `Admin` (the
//! console and the management API) or `Reserved` (sent only by the bare-error layer, or only in
//! an OAuth redirect). A code's audience comes from the route that sends it.
//!
//! From 1.0 a code is never renamed and never changes meaning; a minor release adds a code only
//! for a new situation.

use axum::http::StatusCode;

/// Who reads a code.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Audience {
    /// The hosted sign-in pages: every code has text in each web catalogue.
    Hosted,
    /// The signed-in account pages: every code has text in each web catalogue.
    Account,
    /// The console and the management API: English only.
    Admin,
    /// Sent only by `json_for_bare_errors`, or only in an OAuth redirect.
    Reserved,
}

macro_rules! error_codes {
    ($($variant:ident = $code:literal, $status:ident, $retry:literal, $audience:ident, $meaning:literal;)*) => {
        /// One `error` value of the one error shape.
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
        pub enum ErrorCode {
            $(
                #[doc = $meaning]
                $variant,
            )*
        }

        // Not every accessor is used by every build of the crate.
        #[allow(dead_code)]
        impl ErrorCode {
            /// Every code, in alphabetical order.
            pub const ALL: &'static [ErrorCode] = &[$(ErrorCode::$variant),*];

            /// The code as it appears in `{"error": "<code>"}`.
            pub const fn as_str(self) -> &'static str {
                match self { $(ErrorCode::$variant => $code,)* }
            }

            /// The one status this code is sent with. Redirect-only codes answer `302 Found`,
            /// the status of the redirect that carries them.
            pub const fn status(self) -> StatusCode {
                match self { $(ErrorCode::$variant => StatusCode::$status,)* }
            }

            /// What the code means, in one line (for the generated reference).
            pub const fn meaning(self) -> &'static str {
                match self { $(ErrorCode::$variant => $meaning,)* }
            }

            /// Whether the body carries `retry_after` (and the response `Retry-After`).
            pub const fn carries_retry_after(self) -> bool {
                match self { $(ErrorCode::$variant => $retry,)* }
            }

            /// Who reads this code.
            pub const fn audience(self) -> Audience {
                match self { $(ErrorCode::$variant => Audience::$audience,)* }
            }
        }
    };
}

error_codes! {
    AccountErased = "account_erased", CONFLICT, false, Admin, "This account was erased.";
    AccountInactive = "account_inactive", UNAUTHORIZED, false, Hosted, "The account was deleted or merged and can no longer sign in.";
    AccountLocked = "account_locked", FORBIDDEN, true, Hosted, "The account is temporarily locked after too many failed password sign-ins.";
    AccountMerged = "account_merged", CONFLICT, false, Admin, "This account was merged into another account.";
    AccountNotActive = "account_not_active", FORBIDDEN, false, Hosted, "The account is not active (suspended, merged or deleted).";
    AccountNotLinked = "account_not_linked", FORBIDDEN, false, Hosted, "No account is linked to this upstream identity.";
    AccountSelectionRequired = "account_selection_required", FOUND, false, Reserved, "OAuth redirect error: the user must pick an account; never a JSON body.";
    AccountSuspended = "account_suspended", FORBIDDEN, false, Hosted, "The account is suspended.";
    AccountUnavailable = "account_unavailable", UNAUTHORIZED, false, Hosted, "The account behind the token is not available (suspended, merged or deleted).";
    AdminCustomRolesHeld = "admin_custom_roles_held", CONFLICT, false, Admin, "The admin still holds custom roles that must be moved first.";
    AdminMfaRequired = "admin_mfa_required", FORBIDDEN, false, Admin, "The administrator account has no second factor.";
    AdminMfaSignInRequired = "admin_mfa_sign_in_required", FORBIDDEN, false, Admin, "The console session was not signed in with a second factor.";
    AdministrativeRoleNotAllowed = "administrative_role_not_allowed", BAD_REQUEST, false, Admin, "Auto-join cannot grant administrative roles.";
    AdministrativeRoleNotInvitable = "administrative_role_not_invitable", BAD_REQUEST, false, Admin, "Administrative roles cannot be given by invitation.";
    AlreadyCarried = "already_carried", CONFLICT, false, Admin, "The links of this change were already carried over.";
    AlreadyLinked = "already_linked", CONFLICT, false, Hosted, "The upstream identity is already linked to another account.";
    AlreadySignedIn = "already_signed_in", CONFLICT, false, Admin, "This person has already signed in.";
    AlreadyTheOwner = "already_the_owner", BAD_REQUEST, false, Admin, "That member already owns the organization.";
    AlreadyVerified = "already_verified", CONFLICT, false, Account, "This email address is already verified.";
    ApiKeyLimitReached = "api_key_limit_reached", CONFLICT, false, Admin, "This organization already has the most live API keys. Revoke one first.";
    ApiKeyNotFound = "api_key_not_found", NOT_FOUND, false, Account, "API key not found.";
    ApiKeysNotAvailable = "api_keys_not_available", NOT_IMPLEMENTED, false, Account, "API keys are not available yet.";
    AssetInUse = "asset_in_use", CONFLICT, false, Admin, "Branding uses this file; remove it from the branding first.";
    AssetNotFound = "asset_not_found", NOT_FOUND, false, Admin, "No such file.";
    AutoProvisionEnabled = "auto_provision_enabled", CONFLICT, false, Admin, "Turn off automatic accounts in the sign-in policy first: the directory decides who gets a seat.";
    AutoProvisioningDisabled = "auto_provisioning_disabled", FORBIDDEN, false, Hosted, "The person has no account here and the organization does not create accounts at first sign-in.";
    BearerTokenRequiredForMode = "bearer_token_required_for_mode", UNAUTHORIZED, false, Hosted, "mode=link needs a bearer token.";
    BuiltIn = "built_in", CONFLICT, false, Admin, "Built-in roles and scopes cannot be deleted.";
    CannotGrantUnheldScope = "cannot_grant_unheld_scope", FORBIDDEN, false, Admin, "A role with permissions the caller does not hold cannot be assigned.";
    CannotImpersonateSelf = "cannot_impersonate_self", BAD_REQUEST, false, Admin, "You cannot impersonate yourself.";
    CannotMergeWithSelf = "cannot_merge_with_self", BAD_REQUEST, false, Account, "Cannot merge an account with itself.";
    CannotRemoveTheOrganizationOwner = "cannot_remove_the_organization_owner", FORBIDDEN, false, Admin, "The organization owner cannot be removed.";
    CaptchaFailed = "captcha_failed", FORBIDDEN, false, Hosted, "The captcha token was rejected or could not be verified.";
    CaptchaNotConfigured = "captcha_not_configured", BAD_REQUEST, false, Admin, "Captcha cannot be enabled without a configured provider.";
    CaptchaRequired = "captcha_required", FORBIDDEN, false, Hosted, "A captcha token is required for this request and none was sent.";
    CatalogFull = "catalog_full", CONFLICT, false, Admin, "The most roles or scopes of this kind are defined already.";
    ClientIdReserved = "client_id_reserved", BAD_REQUEST, false, Admin, "That client id is reserved.";
    ClientIdTaken = "client_id_taken", CONFLICT, false, Admin, "A client with that id already exists.";
    ClientNotFound = "client_not_found", NOT_FOUND, false, Admin, "Client not found.";
    ClientTypeImmutable = "client_type_immutable", BAD_REQUEST, false, Admin, "A client cannot change between public and confidential; create a new client.";
    CnameVerificationUnavailable = "cname_verification_unavailable", BAD_REQUEST, false, Admin, "CNAME domain verification is not available on this server.";
    CodeAttemptsExceeded = "code_attempts_exceeded", BAD_REQUEST, false, Hosted, "Too many wrong guesses burned the code; request a new one.";
    CodeExpired = "code_expired", BAD_REQUEST, false, Hosted, "A one-time code has expired, was never requested, or cannot be found; ask for a new one.";
    CodeSendFailed = "code_send_failed", SERVICE_UNAVAILABLE, false, Hosted, "The one-time code could not be sent right now; try again shortly.";
    ConsentNotFound = "consent_not_found", NOT_FOUND, false, Account, "There is no active consent for this purpose.";
    ConsentNoticeChanged = "consent_notice_changed", CONFLICT, false, Account, "The notice was replaced; read the current one.";
    ConsentNoticeNotFound = "consent_notice_not_found", NOT_FOUND, false, Account, "There is no notice for this purpose.";
    ConsentRequired = "consent_required", FORBIDDEN, false, Hosted, "The user must grant consent to this client before a code is issued.";
    ConsoleRoleRequired = "console_role_required", FORBIDDEN, false, Admin, "The console role is not enough.";
    ConsoleSessionRequired = "console_session_required", UNAUTHORIZED, false, Admin, "A console session is required.";
    ContactRequired = "contact_required", BAD_REQUEST, false, Admin, "The account needs an email address, a phone number, or both.";
    ContactTaken = "contact_taken", CONFLICT, false, Admin, "That email or phone number already belongs to another account.";
    ContrastTooLow = "contrast_too_low", BAD_REQUEST, false, Admin, "The brand colours do not have enough contrast.";
    CredentialLimitReached = "credential_limit_reached", CONFLICT, false, Admin, "This app already has two live credentials. Revoke one first.";
    CredentialNotFound = "credential_not_found", NOT_FOUND, false, Account, "Credential not found.";
    CredentialNotVerified = "credential_not_verified", BAD_REQUEST, false, Account, "Only a verified credential can be made primary.";
    CsrfMismatch = "csrf_mismatch", BAD_REQUEST, false, Hosted, "The sign-in was not started in this browser.";
    CursorExpired = "cursor_expired", GONE, false, Admin, "The cursor is older than the audit log is kept; restart with range_start.";
    CustomRoleNotAllowed = "custom_role_not_allowed", BAD_REQUEST, false, Admin, "Auto-join grants template roles only.";
    DeliveryNotFound = "delivery_not_found", NOT_FOUND, false, Admin, "Delivery not found.";
    DeveloperApiUnavailable = "developer_api_unavailable", SERVICE_UNAVAILABLE, false, Admin, "The developer API is temporarily unavailable.";
    DeviceCodeExpired = "device_code_expired", BAD_REQUEST, false, Hosted, "This code has expired.";
    DeviceCodeUsed = "device_code_used", BAD_REQUEST, false, Hosted, "This code has already been used.";
    DeviceSignInRequired = "device_sign_in_required", UNAUTHORIZED, false, Hosted, "You must be signed in to authorize a device.";
    DirectoryAdminCannotPause = "directory_admin_cannot_pause", FORBIDDEN, false, Admin, "Only an owner can pause the directory.";
    DirectoryAuthoritative = "directory_authoritative", CONFLICT, false, Admin, "The directory decides who gets a seat, so automatic accounts and auto-join are off.";
    DirectoryAuthoritativeOwner = "directory_authoritative_owner", CONFLICT, false, Admin, "The organization's identity provider decides its members: an owner is made from the console.";
    DirectoryExists = "directory_exists", CONFLICT, false, Admin, "This organization already has a directory.";
    DirectoryNotFound = "directory_not_found", NOT_FOUND, false, Admin, "This organization has no directory.";
    DirectoryNotObserving = "directory_not_observing", CONFLICT, false, Admin, "Directory sync is already switched on for this organization. Ask an owner for a token.";
    DiscoveryFailed = "discovery_failed", BAD_REQUEST, false, Admin, "The provider's OpenID configuration could not be read.";
    DomainAlreadyAdded = "domain_already_added", CONFLICT, false, Admin, "The domain is already on the organization.";
    DomainAlreadyClaimed = "domain_already_claimed", CONFLICT, false, Admin, "The domain is already claimed.";
    DomainChanged = "domain_changed", CONFLICT, false, Admin, "The domain changed. Reload it and try again.";
    DomainClaimedElsewhere = "domain_claimed_elsewhere", CONFLICT, false, Admin, "Another organization has already verified this domain.";
    DomainIsMailboxProvider = "domain_is_mailbox_provider", BAD_REQUEST, false, Admin, "The domain is a shared mailbox provider.";
    DomainNotAllowed = "domain_not_allowed", FORBIDDEN, false, Hosted, "The email domain is not allowed for this upstream provider.";
    DomainNotApproved = "domain_not_approved", BAD_REQUEST, false, Admin, "Only an approved domain of the organization can be enforced.";
    DomainNotRegistrable = "domain_not_registrable", BAD_REQUEST, false, Admin, "The domain is a public suffix or a single label.";
    DomainNotRemovable = "domain_not_removable", CONFLICT, false, Admin, "Only an unverified domain that this link added can be removed.";
    DomainNotVerified = "domain_not_verified", CONFLICT, false, Admin, "The domain must be verified before it can be approved.";
    DomainVerificationNotFound = "domain_verification_not_found", NOT_FOUND, false, Admin, "No such domain verification.";
    DraftChanged = "draft_changed", CONFLICT, false, Admin, "The draft changed. Reload it and try again.";
    DraftNotEditing = "draft_not_editing", CONFLICT, false, Admin, "The draft was already sent to the owners. Only an owner can discard it.";
    DraftNotFound = "draft_not_found", NOT_FOUND, false, Admin, "There is no pending draft.";
    DraftNotSubmitted = "draft_not_submitted", CONFLICT, false, Admin, "The draft must be submitted for approval first.";
    DraftNotTested = "draft_not_tested", CONFLICT, false, Admin, "The draft needs a successful test sign-in first.";
    DraftVersionMismatch = "draft_version_mismatch", PRECONDITION_FAILED, false, Admin, "The draft changed. Reload it and try again.";
    DraftVersionRequired = "draft_version_required", PRECONDITION_REQUIRED, false, Admin, "The draft write needs its version in If-Match.";
    DryRunRequired = "dry_run_required", CONFLICT, false, Admin, "Look at a dry run of the directory switch first; it counts for 24 hours.";
    EmailAlreadyInUse = "email_already_in_use", CONFLICT, false, Account, "That email address is already in use.";
    EmailAlreadyRegistered = "email_already_registered", CONFLICT, false, Hosted, "An account with this email address already exists; sign in instead.";
    EmailNotConfigured = "email_not_configured", SERVICE_UNAVAILABLE, false, Hosted, "Email sending is not configured on this server.";
    EmailNotVerified = "email_not_verified", FORBIDDEN, false, Hosted, "The email address has not been verified.";
    EmailRequired = "email_required", BAD_REQUEST, false, Hosted, "The upstream provider returned no email.";
    EmailUnchanged = "email_unchanged", BAD_REQUEST, false, Account, "That is already your current email address.";
    EmailVerificationRequired = "email_verification_required", BAD_REQUEST, false, Hosted, "Verify the email address before the next signup step.";
    EnrolTokenSpent = "enrol_token_spent", UNAUTHORIZED, false, Hosted, "This enrolment link was already used. Sign in again.";
    ErasureNotEligible = "erasure_not_eligible", CONFLICT, false, Admin, "The account cannot be erased until the reason is resolved.";
    EventNoLongerAvailable = "event_no_longer_available", GONE, false, Admin, "The event behind this delivery is no longer kept, so it cannot be sent again.";
    EventNotAllowed = "event_not_allowed", BAD_REQUEST, false, Admin, "An organization cannot subscribe to that event.";
    EventsRequired = "events_required", BAD_REQUEST, false, Admin, "A webhook needs at least one event.";
    ExistingFactorSignInRequired = "existing_factor_sign_in_required", FORBIDDEN, false, Account, "The account already has a passkey or authenticator; sign in with it to add another.";
    FactorNotAnchored = "factor_not_anchored", FORBIDDEN, false, Account, "The passkey or authenticator was added after single sign-on was turned on and cannot approve this.";
    FactorProofRequired = "factor_proof_required", BAD_REQUEST, false, Account, "Changing sign-in methods needs a passkey or authenticator proof, not a code.";
    Forbidden = "forbidden", FORBIDDEN, false, Reserved, "Bodiless 403 from middleware (reserved).";
    FreshCodeRequired = "fresh_code_required", FORBIDDEN, false, Admin, "The setup action needs a new emailed code first.";
    GroupNotFound = "group_not_found", NOT_FOUND, false, Admin, "Group not found.";
    GroupOwnerRequired = "group_owner_required", FORBIDDEN, false, Admin, "Only the owner can delete a group.";
    GuardianRequired = "guardian_required", UNPROCESSABLE_ENTITY, false, Account, "A parent or guardian must be linked before the account can consent.";
    GuardianWithoutMinor = "guardian_without_minor", BAD_REQUEST, false, Admin, "A guardian can only be set on an account marked as a minor.";
    HandoffOtherTab = "handoff_other_tab", CONFLICT, false, Hosted, "The sign-in handoff belongs to another browser tab.";
    IdTokenMissing = "id_token_missing", BAD_GATEWAY, false, Hosted, "The provider returned no ID token.";
    IdTokenValidationFailed = "id_token_validation_failed", BAD_REQUEST, false, Hosted, "The provider ID token failed validation.";
    IdempotencyConflict = "idempotency_conflict", CONFLICT, false, Admin, "This idempotency key was used for another identity.";
    IdentifierAlreadyLinked = "identifier_already_linked", CONFLICT, false, Account, "This email address or phone number is already linked to another account.";
    IdentifierRequired = "identifier_required", BAD_REQUEST, false, Hosted, "An identifier (phone number or email address) is required.";
    IdpMfaRequired = "idp_mfa_required", FORBIDDEN, false, Hosted, "The organization requires a second factor at its identity provider.";
    IdpMfaUnproven = "idp_mfa_unproven", CONFLICT, false, Admin, "Nothing shows the organization's identity provider asks for a second factor.";
    IdpReauthNotFresh = "idp_reauth_not_fresh", FORBIDDEN, false, Account, "The identity provider did not confirm a fresh authentication.";
    ImpersonationDisabled = "impersonation_disabled", FORBIDDEN, false, Admin, "Admin impersonation is disabled.";
    ImpersonationNotAllowed = "impersonation_not_allowed", UNAUTHORIZED, false, Account, "Impersonation tokens cannot be used here.";
    ImpersonationReadOnly = "impersonation_read_only", FORBIDDEN, false, Admin, "An impersonation session can only read.";
    ImpersonationSessionNotFound = "impersonation_session_not_found", NOT_FOUND, false, Admin, "Session not found or already ended.";
    ImpersonationTargetIsAdmin = "impersonation_target_is_admin", FORBIDDEN, false, Admin, "Administrators cannot be impersonated.";
    IncidentNotFound = "incident_not_found", NOT_FOUND, false, Admin, "Incident not found.";
    InsufficientGroupRole = "insufficient_group_role", FORBIDDEN, false, Admin, "Your role in this group does not allow this.";
    InsufficientOrganizationScope = "insufficient_organization_scope", FORBIDDEN, false, Admin, "The caller lacks the organization permission this action needs.";
    InsufficientScope = "insufficient_scope", FORBIDDEN, false, Admin, "The developer credential lacks the scope this route needs.";
    IntentNotAllowed = "intent_not_allowed", FORBIDDEN, false, Admin, "The setup link does not allow this step.";
    IntentUnavailable = "intent_unavailable", BAD_REQUEST, false, Admin, "That step is not available yet.";
    InteractionRequired = "interaction_required", FOUND, false, Reserved, "OAuth redirect error: the user must interact (for example a second factor); never a JSON body.";
    InternalError = "internal_error", INTERNAL_SERVER_ERROR, false, Hosted, "An unexpected server error; the cause is only in the logs.";
    InvalidAccessToken = "invalid_access_token", UNAUTHORIZED, false, Hosted, "The bearer access token is invalid or expired.";
    InvalidAffectedUserCount = "invalid_affected_user_count", BAD_REQUEST, false, Admin, "The affected user count cannot be negative.";
    InvalidApiCredential = "invalid_api_credential", UNAUTHORIZED, false, Admin, "The developer API credential is missing, invalid, expired or revoked.";
    InvalidAsset = "invalid_asset", BAD_REQUEST, false, Admin, "The file is not an allowed branding asset.";
    InvalidAttributeMapping = "invalid_attribute_mapping", BAD_REQUEST, false, Admin, "Attribute names must be 1 to 512 characters.";
    InvalidBody = "invalid_body", BAD_REQUEST, false, Admin, "The request body is not the shape the route takes.";
    InvalidBodyHash = "invalid_body_hash", BAD_REQUEST, false, Admin, "body_sha256 must be a 64-character hex digest.";
    InvalidBodyUrl = "invalid_body_url", BAD_REQUEST, false, Admin, "body_url must be a path starting with / or an https URL.";
    InvalidBranding = "invalid_branding", BAD_REQUEST, false, Admin, "The branding settings are not valid.";
    InvalidChannel = "invalid_channel", BAD_REQUEST, false, Account, "The consent channel is not web or mobile.";
    InvalidClaim = "invalid_claim", BAD_REQUEST, false, Account, "This confirmation is no longer valid. Start again.";
    InvalidClaimMapping = "invalid_claim_mapping", BAD_REQUEST, false, Admin, "Claim names must be 1 to 128 characters.";
    InvalidClasses = "invalid_classes", BAD_REQUEST, false, Admin, "The list of account classes is empty or has an unknown class.";
    InvalidClient = "invalid_client", BAD_REQUEST, false, Hosted, "The client is unknown.";
    InvalidClientId = "invalid_client_id", BAD_REQUEST, false, Hosted, "The client_id is not a registered client.";
    InvalidCode = "invalid_code", BAD_REQUEST, false, Hosted, "A one-time code (SMS, email, authenticator app or backup code) is wrong.";
    InvalidConfirmationLink = "invalid_confirmation_link", BAD_REQUEST, false, Account, "This confirmation link is invalid or has expired.";
    InvalidCredential = "invalid_credential", BAD_REQUEST, false, Hosted, "The passkey (WebAuthn) credential could not be parsed or is invalid.";
    InvalidCredentialType = "invalid_credential_type", BAD_REQUEST, false, Account, "The credential type is not valid.";
    InvalidCredentials = "invalid_credentials", UNAUTHORIZED, false, Hosted, "The identifier and password do not match (or the account has no usable password).";
    InvalidCurrentCode = "invalid_current_code", UNAUTHORIZED, false, Account, "The current authenticator or backup code supplied to authorise an MFA change is wrong.";
    InvalidDays = "invalid_days", BAD_REQUEST, false, Admin, "A setup link lasts 1 to 30 days.";
    InvalidDefaultRole = "invalid_default_role", BAD_REQUEST, false, Admin, "The default role of a new member can only be member.";
    InvalidDescription = "invalid_description", BAD_REQUEST, false, Admin, "The description is too long or has control characters.";
    InvalidDetails = "invalid_details", BAD_REQUEST, false, Account, "The rights-request details are not a small JSON object.";
    InvalidDisplayName = "invalid_display_name", BAD_REQUEST, false, Admin, "A display name is 1 to 60 characters.";
    InvalidDomain = "invalid_domain", BAD_REQUEST, false, Admin, "The value is not a usable domain name.";
    InvalidEmail = "invalid_email", BAD_REQUEST, false, Hosted, "The value is not a valid email address.";
    InvalidEndpoint = "invalid_endpoint", BAD_REQUEST, false, Admin, "The log-stream endpoint is not an allowed address.";
    InvalidExpiry = "invalid_expiry", BAD_REQUEST, false, Admin, "The invitation expiry is out of range.";
    InvalidExportFormat = "invalid_export_format", BAD_REQUEST, false, Admin, "The export format is not csv or json.";
    InvalidFilter = "invalid_filter", BAD_REQUEST, false, Admin, "A list filter value is unknown or too long.";
    InvalidGrant = "invalid_grant", BAD_REQUEST, false, Hosted, "An OAuth grant (code, refresh token or verifier) is invalid or expired.";
    InvalidGrantsAdmin = "invalid_grants_admin", BAD_REQUEST, false, Admin, "Only the administrator role can be given through a group that grants administration.";
    InvalidGranularity = "invalid_granularity", BAD_REQUEST, false, Admin, "The analytics granularity is not day or month.";
    InvalidGuardian = "invalid_guardian", BAD_REQUEST, false, Admin, "A user cannot be their own guardian.";
    InvalidHandoff = "invalid_handoff", BAD_REQUEST, false, Hosted, "The sign-in handoff is no longer valid.";
    InvalidId = "invalid_id", BAD_REQUEST, false, Admin, "An id in the path or body is not a valid id.";
    InvalidIdentifier = "invalid_identifier", BAD_REQUEST, false, Hosted, "The value is not a usable phone number or email address.";
    InvalidIdentifierType = "invalid_identifier_type", BAD_REQUEST, false, Account, "The merge identifier type is not phone or email.";
    InvalidIdentifiers = "invalid_identifiers", BAD_REQUEST, false, Admin, "The invitation list must hold 1 to 20 identifiers.";
    InvalidIdpInitiatedClient = "invalid_idp_initiated_client", BAD_REQUEST, false, Admin, "IdP-initiated sign-in needs a client.";
    InvalidIdpMetadata = "invalid_idp_metadata", BAD_REQUEST, false, Admin, "The IdP metadata cannot be used.";
    InvalidIdpSloUrl = "invalid_idp_slo_url", BAD_REQUEST, false, Admin, "The IdP logout URL must be an https address with no user name or fragment.";
    InvalidIntent = "invalid_intent", BAD_REQUEST, false, Admin, "A setup link names a step that does not exist or too many steps.";
    InvalidJson = "invalid_json", BAD_REQUEST, false, Admin, "custom_data and branding must be small JSON objects.";
    InvalidKid = "invalid_kid", BAD_REQUEST, false, Admin, "Not a signing key id.";
    InvalidKind = "invalid_kind", BAD_REQUEST, false, Account, "The rights-request kind is not one of the five allowed.";
    InvalidLabel = "invalid_label", BAD_REQUEST, false, Admin, "A label is at most 80 characters.";
    InvalidLanguage = "invalid_language", BAD_REQUEST, false, Account, "The language tag is malformed.";
    InvalidManagementKey = "invalid_management_key", UNAUTHORIZED, false, Admin, "The management key is missing, invalid, expired or revoked.";
    InvalidMaxSessions = "invalid_max_sessions", BAD_REQUEST, false, Admin, "max_sessions_per_user is not 1 to 100.";
    InvalidMergeId = "invalid_merge_id", BAD_REQUEST, false, Account, "Invalid merge_id.";
    InvalidMessagingSettings = "invalid_messaging_settings", BAD_REQUEST, false, Admin, "The messaging settings are not valid.";
    InvalidMetadata = "invalid_metadata", BAD_REQUEST, false, Admin, "Metadata must be a JSON object of at most 16 KiB.";
    InvalidMetadataUrl = "invalid_metadata_url", BAD_REQUEST, false, Admin, "The metadata URL is not allowed.";
    InvalidMfaContextClasses = "invalid_mfa_context_classes", BAD_REQUEST, false, Admin, "The authentication context class list is too long or has a bad entry.";
    InvalidMode = "invalid_mode", BAD_REQUEST, false, Hosted, "The upstream mode is not login or link.";
    InvalidName = "invalid_name", BAD_REQUEST, false, Hosted, "The name is empty, too long or not plain text.";
    InvalidOidcClientId = "invalid_oidc_client_id", BAD_REQUEST, false, Admin, "The client id must be 1 to 512 characters.";
    InvalidOidcEndpoint = "invalid_oidc_endpoint", BAD_REQUEST, false, Admin, "Endpoints must be https URLs.";
    InvalidOidcIssuer = "invalid_oidc_issuer", BAD_REQUEST, false, Admin, "The issuer must be an https URL without a query or fragment.";
    InvalidOidcScopes = "invalid_oidc_scopes", BAD_REQUEST, false, Admin, "Scopes must be 1 to 128 characters without spaces, and at most 50.";
    InvalidOidcSecret = "invalid_oidc_secret", BAD_REQUEST, false, Admin, "The client secret is too long.";
    InvalidOrExpiredLink = "invalid_or_expired_link", UNAUTHORIZED, false, Hosted, "A magic link or its token is invalid, already used or expired.";
    InvalidOrExpiredRequestUri = "invalid_or_expired_request_uri", BAD_REQUEST, false, Admin, "The authorize request_uri is invalid or expired.";
    InvalidOrExpiredSession = "invalid_or_expired_session", BAD_REQUEST, false, Account, "The passkey registration session is invalid or expired.";
    InvalidOrExpiredState = "invalid_or_expired_state", BAD_REQUEST, false, Hosted, "The sign-in state is invalid or expired.";
    InvalidOrganization = "invalid_organization", BAD_REQUEST, false, Account, "Organization not found.";
    InvalidOrganizationId = "invalid_organization_id", BAD_REQUEST, false, Account, "Invalid org_id format.";
    InvalidPasskeySession = "invalid_passkey_session", UNAUTHORIZED, false, Hosted, "The passkey ceremony state is missing, invalid or expired.";
    InvalidPhoneNumber = "invalid_phone_number", BAD_REQUEST, false, Hosted, "The value is not a valid phone number in E.164 format.";
    InvalidPrivateMetadata = "invalid_private_metadata", BAD_REQUEST, false, Admin, "The metadata must be a JSON object.";
    InvalidProfile = "invalid_profile", BAD_REQUEST, false, Account, "The name, picture address or recovery email is not valid.";
    InvalidProof = "invalid_proof", BAD_REQUEST, false, Hosted, "The proof did not confirm the account.";
    InvalidProvider = "invalid_provider", BAD_REQUEST, false, Admin, "The upstream provider definition is invalid.";
    InvalidPublicMetadata = "invalid_public_metadata", BAD_REQUEST, false, Admin, "The metadata must be a JSON object.";
    InvalidPurpose = "invalid_purpose", BAD_REQUEST, false, Account, "The consent purpose is malformed.";
    InvalidRange = "invalid_range", BAD_REQUEST, false, Admin, "The date range is not valid.";
    InvalidReason = "invalid_reason", BAD_REQUEST, false, Admin, "A required reason is missing or too long.";
    InvalidRedirectUri = "invalid_redirect_uri", BAD_REQUEST, false, Hosted, "The redirect_uri is not registered for this client.";
    InvalidRedirectUris = "invalid_redirect_uris", BAD_REQUEST, false, Admin, "A redirect URI is not valid for this kind of client.";
    InvalidRefreshToken = "invalid_refresh_token", UNAUTHORIZED, false, Hosted, "The refresh token is unknown or already rotated.";
    InvalidRegistration = "invalid_registration", BAD_REQUEST, false, Hosted, "The registration request failed field validation (email, password length or name length).";
    InvalidRequest = "invalid_request", BAD_REQUEST, false, Hosted, "A request parameter is malformed (too long, bad id_token, missing nonce).";
    InvalidResetToken = "invalid_reset_token", NOT_FOUND, false, Hosted, "A password-reset link token is unknown or already used.";
    InvalidResponse = "invalid_response", BAD_REQUEST, false, Admin, "The response to a rights request is too long.";
    InvalidResumeState = "invalid_resume_state", CONFLICT, false, Admin, "A paused directory resumes to the state it had.";
    InvalidReturnTo = "invalid_return_to", BAD_REQUEST, false, Account, "return_to is not a path on this site.";
    InvalidRole = "invalid_role", BAD_REQUEST, false, Admin, "The console role is not one of user, read_only, support, admin or owner.";
    InvalidRoleName = "invalid_role_name", BAD_REQUEST, false, Admin, "A role name is 1 to 60 characters and a description at most 300.";
    InvalidRoleScope = "invalid_role_scope", BAD_REQUEST, false, Admin, "That scope is not one this organization's roles may carry.";
    InvalidRoleSlug = "invalid_role_slug", BAD_REQUEST, false, Admin, "A role slug is 2 to 40 lower-case letters, digits and single hyphens.";
    InvalidSamlCertificate = "invalid_saml_certificate", BAD_REQUEST, false, Admin, "The IdP certificate is not a valid PEM certificate.";
    InvalidSamlConfig = "invalid_saml_config", BAD_REQUEST, false, Admin, "The IdP entity id is missing or too long.";
    InvalidSamlSource = "invalid_saml_source", BAD_REQUEST, false, Admin, "The SAML setup must give exactly one of metadata URL, metadata XML or the manual fields.";
    InvalidScope = "invalid_scope", BAD_REQUEST, false, Hosted, "The requested scope is not allowed for this client.";
    InvalidScopeName = "invalid_scope_name", BAD_REQUEST, false, Admin, "A scope name is lowercase words joined by colons, like projects:write.";
    InvalidScopes = "invalid_scopes", BAD_REQUEST, false, Admin, "The scope list is empty, too long or has a scope the key cannot hold.";
    InvalidSeatRule = "invalid_seat_rule", BAD_REQUEST, false, Admin, "The seat rule is not mapped_groups or all.";
    InvalidSecret = "invalid_secret", BAD_REQUEST, false, Admin, "The key is 1 to 512 visible characters.";
    InvalidSession = "invalid_session", UNAUTHORIZED, false, Account, "The browser session cookie is missing or no longer valid.";
    InvalidSessionCap = "invalid_session_cap", BAD_REQUEST, false, Admin, "The session cap is 1 to 720 hours and the idle limit 5 to 1440 minutes, or 0 for none.";
    InvalidSessionId = "invalid_session_id", BAD_REQUEST, false, Account, "Invalid session id.";
    InvalidSettings = "invalid_settings", BAD_REQUEST, false, Admin, "The settings are not a valid object for this channel or stream.";
    InvalidSeverity = "invalid_severity", BAD_REQUEST, false, Admin, "The incident severity is not an allowed value.";
    InvalidSignInExperience = "invalid_sign_in_experience", BAD_REQUEST, false, Admin, "The body is not a valid sign-in experience.";
    InvalidSlug = "invalid_slug", BAD_REQUEST, false, Admin, "The slug is not 3 to 63 lowercase letters, digits or dashes.";
    InvalidState = "invalid_state", BAD_REQUEST, false, Admin, "The directory state is not observing, authoritative or paused.";
    InvalidStateChange = "invalid_state_change", CONFLICT, false, Admin, "That change is not possible.";
    InvalidStatus = "invalid_status", BAD_REQUEST, false, Admin, "The status filter or value is not one this route knows.";
    InvalidSubject = "invalid_subject", UNAUTHORIZED, false, Account, "The token does not name a user.";
    InvalidSummary = "invalid_summary", BAD_REQUEST, false, Admin, "The incident summary is too long.";
    InvalidTestRecipient = "invalid_test_recipient", BAD_REQUEST, false, Admin, "The test message address is not an email address or phone number.";
    InvalidTestTarget = "invalid_test_target", BAD_REQUEST, false, Admin, "The SSO test target is not draft or live.";
    InvalidTimestamp = "invalid_timestamp", BAD_REQUEST, false, Admin, "A time is in the future or earlier than it may be.";
    InvalidTitle = "invalid_title", BAD_REQUEST, false, Admin, "The notice title is too long.";
    InvalidToken = "invalid_token", BAD_REQUEST, false, Hosted, "A recovery link token is unknown, spent or expired.";
    InvalidUrl = "invalid_url", BAD_REQUEST, false, Admin, "The value must be an https URL (or an uploaded asset) without credentials, spaces or control characters.";
    InvalidVerificationLink = "invalid_verification_link", BAD_REQUEST, false, Account, "This verification link is invalid or has expired.";
    InvalidWebhookSecret = "invalid_webhook_secret", BAD_REQUEST, false, Admin, "The webhook secret is not 16 to 256 characters.";
    InvalidWebhookUrl = "invalid_webhook_url", BAD_REQUEST, false, Admin, "The request is not valid.";
    InvitationAlreadyPending = "invitation_already_pending", CONFLICT, false, Admin, "The person already has a pending invitation.";
    InvitationForAnotherAccount = "invitation_for_another_account", FORBIDDEN, false, Account, "The invitation was sent to a different account.";
    InvitationNotFound = "invitation_not_found", NOT_FOUND, false, Account, "No such invitation (or it is no longer pending).";
    JitEnabled = "jit_enabled", CONFLICT, false, Admin, "Auto-join by email domain must be turned off before the directory takes over seats.";
    JobNotFound = "job_not_found", NOT_FOUND, false, Admin, "No such erasure job.";
    JobNotPending = "job_not_pending", CONFLICT, false, Admin, "The erasure job is already executed or cancelled.";
    KeyChangeClosed = "key_change_closed", CONFLICT, false, Admin, "This change was superseded or the connection was removed; its links can no longer be carried over.";
    LastOwner = "last_owner", CONFLICT, false, Admin, "The last active owner of the console cannot be demoted or suspended.";
    LastSignInMethod = "last_sign_in_method", BAD_REQUEST, false, Account, "The last remaining sign-in method cannot be removed.";
    LdapConfigNotFound = "ldap_config_not_found", NOT_FOUND, false, Admin, "LDAP is not configured.";
    LdapNotConfigured = "ldap_not_configured", BAD_REQUEST, false, Hosted, "LDAP sign-in is not configured or is turned off.";
    LegalBasisRequired = "legal_basis_required", BAD_REQUEST, false, Admin, "A legal basis is required for a data class that has no policy yet.";
    LinkStateMissingUser = "link_state_missing_user", BAD_REQUEST, false, Hosted, "The link state names no user.";
    LogStreamNotFound = "log_stream_not_found", NOT_FOUND, false, Admin, "Log stream not found.";
    MachineAppDisabled = "machine_app_disabled", CONFLICT, false, Admin, "This machine app is disabled.";
    MachineAppLimitReached = "machine_app_limit_reached", CONFLICT, false, Admin, "This organization already has the most machine apps. Disable one first.";
    MachineAppNotFound = "machine_app_not_found", NOT_FOUND, false, Admin, "No such machine app.";
    ManagementKeyLimit = "management_key_limit", CONFLICT, false, Admin, "At most 10 live management keys; revoke one first.";
    ManagementKeyNotAllowed = "management_key_not_allowed", FORBIDDEN, false, Admin, "A management key cannot do this.";
    ManagementKeyNotFound = "management_key_not_found", NOT_FOUND, false, Admin, "Management key not found.";
    MappingNotFound = "mapping_not_found", NOT_FOUND, false, Admin, "No such mapping.";
    MemberNotFound = "member_not_found", NOT_FOUND, false, Admin, "No such organization member.";
    MemberTargetRequired = "member_target_required", BAD_REQUEST, false, Admin, "Send exactly one of user_id, email or phone.";
    MembershipNotFound = "membership_not_found", NOT_FOUND, false, Admin, "You are not a member of this organization.";
    MembershipSuspended = "membership_suspended", FORBIDDEN, false, Account, "The membership of the organization is suspended.";
    MergeClosed = "merge_closed", CONFLICT, false, Account, "This merge is already closed.";
    MergeCodeExpired = "merge_code_expired", UNAUTHORIZED, false, Account, "That code has expired or was already used. Start the merge again to get a new one.";
    MergeCodeRejected = "merge_code_rejected", UNAUTHORIZED, false, Account, "Incorrect or expired code. Check it and try again.";
    MergeCodeRequired = "merge_code_required", BAD_REQUEST, false, Account, "A code is required to confirm the merge.";
    MergeCodeUnavailable = "merge_code_unavailable", SERVICE_UNAVAILABLE, false, Account, "Verification codes are temporarily unavailable. Try again shortly.";
    MergeDonorHasConsoleRole = "merge_donor_has_console_role", CONFLICT, false, Account, "That account holds a console role and cannot be merged. An owner must remove the role first.";
    MergeDonorUnverified = "merge_donor_unverified", BAD_REQUEST, false, Account, "That account has no verified email or phone to confirm the merge with.";
    MergeNotFound = "merge_not_found", NOT_FOUND, false, Account, "Merge not found.";
    MergeNotYours = "merge_not_yours", FORBIDDEN, false, Account, "This merge does not belong to you.";
    MergeSessionMismatch = "merge_session_mismatch", FORBIDDEN, false, Account, "This merge was started in another session. Start it again here to get a new code.";
    MetadataFetchFailed = "metadata_fetch_failed", BAD_GATEWAY, false, Admin, "The IdP metadata could not be fetched.";
    MetadataRequired = "metadata_required", BAD_REQUEST, false, Admin, "The request gave neither public nor private metadata.";
    MethodDisabled = "method_disabled", FORBIDDEN, false, Hosted, "This sign-in or sign-up method is turned off in the sign-in experience.";
    MethodNotAllowed = "method_not_allowed", METHOD_NOT_ALLOWED, false, Reserved, "Bodiless 405 (reserved).";
    MfaAttemptsExceeded = "mfa_attempts_exceeded", TOO_MANY_REQUESTS, false, Hosted, "The second-factor challenge took too many wrong answers; sign in again.";
    MfaExpired = "mfa_expired", UNAUTHORIZED, false, Hosted, "The second-factor challenge token is invalid or has expired; start the sign-in again.";
    MfaRequiredForOrganization = "mfa_required_for_organization", FORBIDDEN, false, Hosted, "The organization requires a second factor and this session has none.";
    MissingAuthorizationCode = "missing_authorization_code", BAD_REQUEST, false, Hosted, "The callback has no authorization code.";
    MissingState = "missing_state", BAD_REQUEST, false, Hosted, "The callback has no state.";
    NameTooLong = "name_too_long", BAD_REQUEST, false, Admin, "The name is too long.";
    NextKeyExists = "next_key_exists", CONFLICT, false, Admin, "A next key is already published: promote or cancel it first.";
    NoAccount = "no_account", NOT_FOUND, false, Hosted, "No account matches the email address, phone number or identifier.";
    NoBackupCodes = "no_backup_codes", BAD_REQUEST, false, Account, "The account has no unused backup codes.";
    NoEmail = "no_email", BAD_REQUEST, false, Admin, "There is no email to mark verified.";
    NoKeyChange = "no_key_change", NOT_FOUND, false, Admin, "There is no change of identity provider.";
    NoLiveLink = "no_live_link", CONFLICT, false, Admin, "No one has signed in through the identity provider yet.";
    NoMappings = "no_mappings", CONFLICT, false, Admin, "The directory needs at least one group mapped to a role first.";
    NoNextKey = "no_next_key", CONFLICT, false, Admin, "There is no next key to promote.";
    NoOwner = "no_owner", CONFLICT, false, Admin, "The organization has no owner with an active seat.";
    NoPasskeys = "no_passkeys", BAD_REQUEST, false, Hosted, "The account has no registered passkeys.";
    NoPassword = "no_password", BAD_REQUEST, false, Hosted, "The account has no password set; sign in another way.";
    NoPhone = "no_phone", BAD_REQUEST, false, Admin, "There is no phone to mark verified.";
    NoSetupLink = "no_setup_link", NOT_FOUND, false, Admin, "There is no setup link to revoke.";
    NoSigningKeyLeft = "no_signing_key_left", CONFLICT, false, Admin, "Revoking the active key needs a replacement: ask for one with replace.";
    NoUsers = "no_users", BAD_REQUEST, false, Admin, "The request names no users.";
    NoVerifiedEmail = "no_verified_email", CONFLICT, false, Hosted, "The account has no verified email address that can receive a link.";
    NotAGroupMember = "not_a_group_member", FORBIDDEN, false, Admin, "You are not a member of this group.";
    NotAnOrganizationMember = "not_an_organization_member", FORBIDDEN, false, Account, "The caller is not a member of this organization.";
    NotAnOrganizationWebhook = "not_an_organization_webhook", BAD_REQUEST, false, Admin, "The suspended flag only applies to an organization webhook.";
    NotAnSsoSession = "not_an_sso_session", BAD_REQUEST, false, Account, "Only a session signed in through your organization re-authenticates there.";
    NotEligible = "not_eligible", BAD_REQUEST, false, Admin, "This account cannot be given a console role until the reason is resolved.";
    NotErased = "not_erased", NOT_FOUND, false, Admin, "This identity has no executed erasure.";
    NotFound = "not_found", NOT_FOUND, false, Reserved, "Bodiless 404 (reserved).";
    NotYourApiKey = "not_your_api_key", FORBIDDEN, false, Account, "Not your API key.";
    NotYourDevice = "not_your_device", FORBIDDEN, false, Account, "Not your device.";
    NotYourSession = "not_your_session", FORBIDDEN, false, Account, "Not your session.";
    NothingSaved = "nothing_saved", NOT_FOUND, false, Admin, "No provider is saved for this channel; it already runs from the environment.";
    NothingToChange = "nothing_to_change", BAD_REQUEST, false, Admin, "The request changes nothing.";
    NothingToUpdate = "nothing_to_update", BAD_REQUEST, false, Admin, "The request names no field to change.";
    NoticeConflict = "notice_conflict", CONFLICT, false, Admin, "A notice with these details already exists.";
    OidcDiscoveryFailed = "oidc_discovery_failed", BAD_REQUEST, false, Admin, "The provider's OpenID configuration could not be read.";
    OidcEmailMissing = "oidc_email_missing", BAD_REQUEST, false, Hosted, "The identity provider did not send a usable e-mail address.";
    OidcMultiTenantIssuer = "oidc_multi_tenant_issuer", BAD_REQUEST, false, Admin, "The issuer admits every tenant; use the tenant issuer.";
    OidcNotConfigured = "oidc_not_configured", BAD_REQUEST, false, Hosted, "OIDC is not configured.";
    OidcProviderError = "oidc_provider_error", BAD_REQUEST, false, Hosted, "The identity provider did not complete the sign-in.";
    OidcProviderUnavailable = "oidc_provider_unavailable", BAD_GATEWAY, false, Hosted, "The identity provider is unavailable.";
    OpenfgaNotConfigured = "openfga_not_configured", CONFLICT, false, Admin, "OpenFGA is not configured on this server.";
    OrgPolicyUnavailable = "org_policy_unavailable", SERVICE_UNAVAILABLE, false, Hosted, "The organization's sign-in policy could not be read, so the sign-in is refused.";
    OrgWebhookReadOnly = "org_webhook_read_only", FORBIDDEN, false, Admin, "This webhook belongs to an organization. You can suspend, lift or delete it, not change it.";
    OrganizationArchived = "organization_archived", CONFLICT, false, Admin, "The organization is archived.";
    OrganizationConflict = "organization_conflict", CONFLICT, false, Admin, "An organization with this id exists with another name or parent.";
    OrganizationHasChildren = "organization_has_children", CONFLICT, false, Admin, "The organization still has child organizations.";
    OrganizationNotActive = "organization_not_active", CONFLICT, false, Admin, "The organization is not active.";
    OrganizationNotArchived = "organization_not_archived", CONFLICT, false, Admin, "Only an archived organization can be restored.";
    OrganizationNotFound = "organization_not_found", NOT_FOUND, false, Hosted, "No such organization.";
    OrganizationRequired = "organization_required", BAD_REQUEST, false, Account, "The request must name an organization.";
    OriginRefused = "origin_refused", FORBIDDEN, false, Hosted, "A cookie-authenticated request came from an origin that is not allowed.";
    OtpNotFound = "otp_not_found", UNAUTHORIZED, false, Account, "No code is pending for this phone number.";
    OtpSendFailed = "otp_send_failed", BAD_GATEWAY, false, Account, "The one-time code could not be sent.";
    OtpUnavailable = "otp_unavailable", SERVICE_UNAVAILABLE, false, Hosted, "The pending-code store is unavailable, so a code cannot be sent or checked right now.";
    OutboxRowNotFailed = "outbox_row_not_failed", NOT_FOUND, false, Admin, "No failed outbox row with that id.";
    OwnAccount = "own_account", FORBIDDEN, false, Admin, "The action is not allowed on your own account.";
    OwnerMappingNotAllowed = "owner_mapping_not_allowed", BAD_REQUEST, false, Admin, "A directory group can never make someone an owner.";
    OwnerMustKeepOwnerRole = "owner_must_keep_owner_role", CONFLICT, false, Admin, "The organization owner must keep the owner role.";
    OwnerMustTransfer = "owner_must_transfer", CONFLICT, false, Admin, "The owner cannot leave. Transfer ownership to another member first.";
    OwnerOrAdminRequired = "owner_or_admin_required", FORBIDDEN, false, Admin, "Only an owner or admin of the organization may do this.";
    OwnerRequired = "owner_required", FORBIDDEN, false, Admin, "Only an owner of the organization may do this.";
    OwnerScopeRequired = "owner_scope_required", CONFLICT, false, Admin, "The owner role always holds every built-in scope.";
    OwnerStranded = "owner_stranded", CONFLICT, false, Admin, "An owner would be locked out if single sign-on went down.";
    OwnershipChanged = "ownership_changed", CONFLICT, false, Admin, "Ownership changed while this request ran. Reload and try again.";
    ParentArchived = "parent_archived", CONFLICT, false, Admin, "The parent organization is archived and must be restored first.";
    ParentNotActive = "parent_not_active", CONFLICT, false, Admin, "The parent organization is not active.";
    ParentNotFound = "parent_not_found", NOT_FOUND, false, Admin, "No such parent organization.";
    PasskeyAlreadyRegistered = "passkey_already_registered", CONFLICT, false, Account, "This passkey is already registered.";
    PasskeyNotFound = "passkey_not_found", NOT_FOUND, false, Account, "No such passkey on this account.";
    PasskeyVerificationFailed = "passkey_verification_failed", UNAUTHORIZED, false, Hosted, "The passkey assertion could not be verified.";
    PasswordAlreadySet = "password_already_set", CONFLICT, false, Account, "The account already has a password; use change password.";
    PasswordAndInvite = "password_and_invite", BAD_REQUEST, false, Admin, "A new user cannot get both a password and an invitation.";
    PasswordBreached = "password_breached", BAD_REQUEST, false, Account, "That password has appeared in a known data breach. Choose another.";
    PasswordChangeExpired = "password_change_expired", BAD_REQUEST, false, Hosted, "The forced password-change token is unknown, spent or expired; sign in again.";
    PasswordChangeUnavailable = "password_change_unavailable", SERVICE_UNAVAILABLE, false, Hosted, "The password-change token could not be stored; try again shortly.";
    PasswordExpired = "password_expired", FORBIDDEN, false, Hosted, "The password has expired and must be reset.";
    PasswordLoginDisabled = "password_login_disabled", FORBIDDEN, false, Hosted, "The organization has turned password sign-in off.";
    PayloadTooLarge = "payload_too_large", PAYLOAD_TOO_LARGE, false, Reserved, "The request body is over the limit for its route (server.max_body_bytes, or the larger ceiling of an upload, SAML or SCIM route).";
    PasswordPolicy = "password_policy", BAD_REQUEST, false, Hosted, "The new password breaks the password policy or is a known-breached password; the message lists the rules joined with \";\".";
    PasswordRequired = "password_required", BAD_REQUEST, false, Hosted, "A password must be set before the signup can finish.";
    PasswordReused = "password_reused", BAD_REQUEST, false, Hosted, "The new password is the same as the current one.";
    PhoneMismatch = "phone_mismatch", BAD_REQUEST, false, Hosted, "The code was requested for a different phone number.";
    PhoneNotConfigured = "phone_not_configured", SERVICE_UNAVAILABLE, false, Hosted, "Phone (SMS) sign-in is not configured on this server.";
    PhoneNumberRejected = "phone_number_rejected", BAD_REQUEST, false, Hosted, "The SMS provider rejected the phone number; check it and try again.";
    PhoneSignInStale = "phone_sign_in_stale", FORBIDDEN, false, Hosted, "A code to a phone number unused for longer than the deployment's period no longer signs in or resets a password alone; sign in another way.";
    PhoneRequired = "phone_required", BAD_REQUEST, false, Admin, "This account has no email, so its phone cannot be removed.";
    PlatformStaffOnDomain = "platform_staff_on_domain", CONFLICT, false, Admin, "A platform staff account sits on an enforced domain and needs confirming.";
    PolicyChanged = "policy_changed", CONFLICT, false, Admin, "The policy changed under this request; reload and retry.";
    PreconditionRequired = "precondition_required", PRECONDITION_REQUIRED, false, Admin, "The write needs the role version in If-Match.";
    PrivateMetadataTooLarge = "private_metadata_too_large", PAYLOAD_TOO_LARGE, false, Admin, "The metadata is too large.";
    ProofAttemptsExceeded = "proof_attempts_exceeded", TOO_MANY_REQUESTS, false, Hosted, "Too many attempts. Try again later.";
    ProofInvalid = "proof_invalid", FORBIDDEN, false, Account, "The step-up proof is invalid, spent or not for this purpose.";
    ProofPendingExpired = "proof_pending_expired", GONE, false, Hosted, "The SSO link proof took too long.";
    ProtectionUnavailable = "protection_unavailable", SERVICE_UNAVAILABLE, false, Hosted, "A security check (lockout book or attempt counter) could not be read, so the request is refused.";
    ProviderAlreadyLinked = "provider_already_linked", CONFLICT, false, Hosted, "The account already has an identity for this provider.";
    ProviderError = "provider_error", BAD_REQUEST, false, Hosted, "The identity provider returned an error or the user cancelled.";
    ProviderNotConfigured = "provider_not_configured", SERVICE_UNAVAILABLE, false, Hosted, "The upstream provider is not configured.";
    ProviderUnavailable = "provider_unavailable", BAD_GATEWAY, false, Hosted, "The identity provider could not be reached.";
    PublicClientHasNoSecret = "public_client_has_no_secret", BAD_REQUEST, false, Admin, "Public clients do not have secrets.";
    PublicMailDomain = "public_mail_domain", BAD_REQUEST, false, Admin, "Public mail providers cannot be used for auto-join.";
    PublicMetadataTooLarge = "public_metadata_too_large", PAYLOAD_TOO_LARGE, false, Admin, "The metadata is too large.";
    RateLimitUnavailable = "rate_limit_unavailable", SERVICE_UNAVAILABLE, false, Account, "Phone verification is temporarily unavailable. Try again shortly.";
    RateLimited = "rate_limited", TOO_MANY_REQUESTS, true, Hosted, "Too many requests; wait retry_after seconds before trying again.";
    ReauthChannelUnavailable = "reauth_channel_unavailable", SERVICE_UNAVAILABLE, false, Account, "Verification codes are temporarily unavailable. Try again shortly.";
    ReauthFailed = "reauth_failed", UNAUTHORIZED, false, Account, "We could not verify it is you. Check and try again.";
    ReauthNotAvailable = "reauth_not_available", FORBIDDEN, false, Account, "The account has nothing to prove with for this re-authentication (403).";
    ReauthPasswordAccount = "reauth_password_account", BAD_REQUEST, false, Account, "This account uses a password. Enter your password to change email.";
    ReauthRequired = "reauth_required", BAD_REQUEST, false, Account, "Confirm it is you to continue.";
    ReauthUnavailable = "reauth_unavailable", BAD_REQUEST, false, Account, "The account has no verified phone, email or password to prove it is the owner (400).";
    ReconcileRunNotFound = "reconcile_run_not_found", NOT_FOUND, false, Admin, "No such reconcile run.";
    ReconcileRunning = "reconcile_running", CONFLICT, false, Admin, "A reconcile is already running.";
    RecoveryContactFieldsRequired = "recovery_contact_fields_required", BAD_REQUEST, false, Account, "A recovery contact needs a phone number, a name and a relationship.";
    RecoveryContactLimit = "recovery_contact_limit", BAD_REQUEST, false, Account, "At most 3 recovery contacts are allowed.";
    RecoveryContactNotFound = "recovery_contact_not_found", NOT_FOUND, false, Account, "Contact not found.";
    RefreshSessionExpired = "refresh_session_expired", UNAUTHORIZED, false, Hosted, "The session behind a refresh token has expired.";
    RefreshUnavailable = "refresh_unavailable", SERVICE_UNAVAILABLE, false, Admin, "Fetching or refreshing is temporarily unavailable.";
    RegistrationDisabled = "registration_disabled", NOT_FOUND, false, Hosted, "Direct password registration is switched off; sign up with an emailed code.";
    RegistrationFailed = "registration_failed", BAD_REQUEST, false, Account, "Passkey registration could not be completed.";
    RequestNotSupported = "request_not_supported", FOUND, false, Reserved, "OAuth redirect error: the request object is not supported; never a JSON body.";
    RequestTimeout = "request_timeout", REQUEST_TIMEOUT, false, Reserved, "The request took longer than server.request_timeout_secs to produce its response head.";
    ReservedName = "reserved_name", BAD_REQUEST, false, Admin, "Scope names starting with org: are reserved.";
    ReservedSlug = "reserved_slug", BAD_REQUEST, false, Admin, "That slug is reserved: it names a template role or starts with custom.";
    ResetLinkExpired = "reset_link_expired", GONE, false, Hosted, "A password-reset link has expired.";
    ResponseRequired = "response_required", BAD_REQUEST, false, Admin, "A rejection needs a response saying why.";
    RetiredKeyPending = "retired_key_pending", CONFLICT, false, Admin, "The previous key is still kept for decryption. Wait for it to be wiped, or revoke the keys.";
    RevocationNotEnabled = "revocation_not_enabled", CONFLICT, false, Admin, "Revoking a signing key is not enabled on production yet.";
    RightsRequestClosed = "rights_request_closed", CONFLICT, false, Admin, "The request is already closed.";
    RightsRequestNotFound = "rights_request_not_found", NOT_FOUND, false, Admin, "Rights request not found.";
    RoleChanged = "role_changed", PRECONDITION_FAILED, false, Admin, "The role changed since it was read.";
    RoleDelegated = "role_delegated", CONFLICT, false, Admin, "A directory group or a pending invitation hands out this role, so it cannot gain an administrative scope.";
    RoleExists = "role_exists", CONFLICT, false, Admin, "That role exists already.";
    RoleInUse = "role_in_use", CONFLICT, false, Admin, "Members hold this role; remove it from them first.";
    RoleLimit = "role_limit", CONFLICT, false, Admin, "An organization may have at most 20 custom roles.";
    RoleNotFound = "role_not_found", NOT_FOUND, false, Admin, "Role not found.";
    RoleSlugTaken = "role_slug_taken", CONFLICT, false, Admin, "This organization already has a role with that slug.";
    RolesRequired = "roles_required", BAD_REQUEST, false, Admin, "At least one role is required.";
    RotationInProgress = "rotation_in_progress", CONFLICT, false, Admin, "A new signing key is already waiting to become active.";
    SamlAssertionReplayed = "saml_assertion_replayed", BAD_REQUEST, false, Hosted, "SAML assertion already used.";
    SamlCertificateExpired = "saml_certificate_expired", BAD_REQUEST, false, Admin, "The IdP signing certificate has expired.";
    SamlConfigInvalid = "saml_config_invalid", BAD_REQUEST, false, Hosted, "SAML is not configured correctly.";
    SamlEmailMissing = "saml_email_missing", BAD_REQUEST, false, Hosted, "The identity provider did not send a usable e-mail address.";
    SamlEntityIdChanged = "saml_entity_id_changed", BAD_REQUEST, false, Admin, "The IdP entity id in the metadata changed; configure SAML again.";
    SamlIdpInitiatedDisabled = "saml_idp_initiated_disabled", BAD_REQUEST, false, Hosted, "IdP-initiated sign-in is not enabled.";
    SamlNoMetadataUrl = "saml_no_metadata_url", BAD_REQUEST, false, Admin, "This SAML setup was not made from a metadata URL.";
    SamlNotConfigured = "saml_not_configured", BAD_REQUEST, false, Hosted, "SAML is not configured.";
    SamlValidationFailed = "saml_validation_failed", BAD_REQUEST, false, Hosted, "SAML validation failed.";
    ScimUnavailable = "scim_unavailable", CONFLICT, false, Admin, "Directory sync is not available yet.";
    ScopeExists = "scope_exists", CONFLICT, false, Admin, "That scope exists already.";
    ScopeInUse = "scope_in_use", CONFLICT, false, Admin, "Custom roles carry this scope; they need it to stay on a template role.";
    ScopeNotFound = "scope_not_found", NOT_FOUND, false, Admin, "No such scope.";
    SeatRequired = "seat_required", FORBIDDEN, false, Admin, "Only a seat holder of the organization may do this.";
    SecretRequiredForNewEndpoint = "secret_required_for_new_endpoint", BAD_REQUEST, false, Admin, "A new endpoint needs a new key.";
    SecretsMasterKeyRequired = "secrets_master_key_required", CONFLICT, false, Admin, "SECRETS_MASTER_KEYS is not set: signing keys are stored only when they can be sealed.";
    SecretsNotConfigured = "secrets_not_configured", CONFLICT, false, Admin, "SECRETS_MASTER_KEYS is not set; there is no key to rotate to.";
    SendFailed = "send_failed", BAD_GATEWAY, false, Hosted, "The sign-in link email could not be sent.";
    ServiceUnavailable = "service_unavailable", SERVICE_UNAVAILABLE, false, Reserved, "Bodiless 503 (reserved).";
    SessionBindingMismatch = "session_binding_mismatch", UNAUTHORIZED, false, Admin, "This session is not bound to this device.";
    SessionExpired = "session_expired", BAD_REQUEST, false, Hosted, "The passkey ceremony session expired.";
    SessionNotFound = "session_not_found", NOT_FOUND, false, Account, "Session not found.";
    SessionRequired = "session_required", UNAUTHORIZED, false, Account, "A fresh sign-in is needed to continue.";
    SessionRevoked = "session_revoked", UNAUTHORIZED, false, Hosted, "The session behind a refresh token has been revoked.";
    SessionUserNotFound = "session_user_not_found", UNAUTHORIZED, false, Hosted, "The signed-in or in-progress session belongs to an account that no longer exists.";
    SetupCodeInvalid = "setup_code_invalid", UNAUTHORIZED, false, Admin, "That code is not right.";
    SetupDomainLimit = "setup_domain_limit", CONFLICT, false, Admin, "A setup link can add up to 10 domains.";
    SetupFreshLocked = "setup_fresh_locked", TOO_MANY_REQUESTS, true, Admin, "Too many wrong fresh codes for this setup link; wait an hour.";
    SetupLinkConflict = "setup_link_conflict", CONFLICT, false, Admin, "A setup link was just issued for this organization. Reload and try again.";
    SetupLinkIssueLimit = "setup_link_issue_limit", TOO_MANY_REQUESTS, true, Admin, "Too many setup links issued today.";
    SetupLinkLocked = "setup_link_locked", TOO_MANY_REQUESTS, true, Admin, "Too many wrong codes: the setup link is locked for a while.";
    SetupLinkTestDraftOnly = "setup_link_test_draft_only", FORBIDDEN, false, Admin, "A setup link can test the draft, not the live connection.";
    SetupLinkTokensLive = "setup_link_tokens_live", CONFLICT, false, Admin, "A token made through a setup link is still live.";
    SetupLinkUnavailable = "setup_link_unavailable", GONE, false, Admin, "The setup link was revoked, finished or expired.";
    SetupMailUnavailable = "setup_mail_unavailable", SERVICE_UNAVAILABLE, false, Admin, "The code could not be sent. Try again later.";
    SetupScimTokenLimit = "setup_scim_token_limit", TOO_MANY_REQUESTS, false, Admin, "This setup link has made all the tokens it can. Ask an owner for a new link.";
    SetupSessionRequired = "setup_session_required", UNAUTHORIZED, false, Admin, "The setup link must be opened again.";
    SignInExperienceUnavailable = "sign_in_experience_unavailable", SERVICE_UNAVAILABLE, false, Hosted, "The sign-in experience row could not be read, so the gate fails closed.";
    SigningKeyNotFound = "signing_key_not_found", NOT_FOUND, false, Admin, "No such signing key.";
    SigningKeyNotRevocable = "signing_key_not_revocable", CONFLICT, false, Admin, "That key is already expired or revoked.";
    SigningKeyStateChanged = "signing_key_state_changed", CONFLICT, false, Admin, "The signing keys changed while this ran; read them again and retry.";
    SigningUnavailable = "signing_unavailable", SERVICE_UNAVAILABLE, false, Admin, "Sign-in is temporarily unavailable. Try again shortly.";
    SignupSessionExpired = "signup_session_expired", BAD_REQUEST, false, Hosted, "The signup session expired; start again.";
    SlugAlreadyTaken = "slug_already_taken", CONFLICT, false, Admin, "The slug is already taken.";
    SlugLockedBySso = "slug_locked_by_sso", CONFLICT, false, Admin, "Remove single sign-on before changing the slug.";
    SocialAccountInUse = "social_account_in_use", CONFLICT, false, Hosted, "This social account is already linked to another user.";
    SocialAccountNotLinked = "social_account_not_linked", NOT_FOUND, false, Account, "The social provider is not linked to this account.";
    SocialEmailInUse = "social_email_in_use", CONFLICT, false, Account, "The provider email already belongs to another account.";
    SocialEmailMissing = "social_email_missing", BAD_REQUEST, false, Hosted, "The social provider did not return an email address.";
    SocialProviderNotConfigured = "social_provider_not_configured", BAD_REQUEST, false, Hosted, "This social sign-in provider is not configured on this server.";
    SocialTokenInvalid = "social_token_invalid", UNAUTHORIZED, false, Hosted, "The Google or Apple identity token was rejected.";
    SpKeyMissing = "sp_key_missing", CONFLICT, false, Admin, "This connection has no SP key yet: prepare it first.";
    SpKeyRateLimited = "sp_key_rate_limited", TOO_MANY_REQUESTS, true, Admin, "Too many SP key changes for this organization this hour.";
    SpKeyUnusable = "sp_key_unusable", CONFLICT, false, Admin, "This connection's SP key cannot be used; rotate or revoke it.";
    SsoAccountInactive = "sso_account_inactive", FORBIDDEN, false, Hosted, "The account signing in through single sign-on is not active.";
    SsoBusy = "sso_busy", SERVICE_UNAVAILABLE, false, Hosted, "Too many single sign-on attempts for this organization at once; try again in a few minutes.";
    SsoConfigNotFound = "sso_config_not_found", NOT_FOUND, false, Admin, "The organization has no SSO configuration to read.";
    SsoDeprovisioned = "sso_deprovisioned", FORBIDDEN, false, Hosted, "Your organization has removed your access.";
    SsoDomainNotAllowed = "sso_domain_not_allowed", FORBIDDEN, false, Hosted, "This e-mail domain is not allowed for this organization.";
    SsoEmailMissing = "sso_email_missing", FORBIDDEN, false, Hosted, "The organization's identity provider sent no email address.";
    SsoEmailUnverified = "sso_email_unverified", FORBIDDEN, false, Hosted, "The identity provider has not verified this e-mail address.";
    SsoEnforced = "sso_enforced", CONFLICT, false, Admin, "SSO is enforced, so it cannot be removed.";
    SsoFailed = "sso_failed", FORBIDDEN, false, Account, "Sign-in through the organization failed for a reason that is not shown to the person.";
    SsoInvalidState = "sso_invalid_state", FORBIDDEN, false, Hosted, "The single sign-on attempt expired or was opened in another browser; start again.";
    SsoLinkAmbiguous = "sso_link_ambiguous", FORBIDDEN, false, Hosted, "This address belongs to more than one account.";
    SsoLinkNotFound = "sso_link_not_found", NOT_FOUND, false, Account, "The account is not linked to that organization's sign-in.";
    SsoLinkPaused = "sso_link_paused", SERVICE_UNAVAILABLE, false, Hosted, "Linking accounts to your organization's sign-in is paused for now.";
    SsoLinkUnverified = "sso_link_unverified", FORBIDDEN, false, Hosted, "This address belongs to an account that has not verified it.";
    SsoMembershipSuspended = "sso_membership_suspended", FORBIDDEN, false, Hosted, "The person's membership of the organization is suspended.";
    SsoNotConfigured = "sso_not_configured", BAD_REQUEST, false, Hosted, "The organization has no SSO connection configured.";
    SsoNotLive = "sso_not_live", CONFLICT, false, Admin, "No single sign-on connection is live yet.";
    SsoNotMember = "sso_not_member", FORBIDDEN, false, Hosted, "The person is not a member of the organization and cannot be added automatically.";
    SsoNotProvisioned = "sso_not_provisioned", FORBIDDEN, false, Hosted, "Your organization has not set you up to sign in here.";
    SsoNotTested = "sso_not_tested", CONFLICT, false, Admin, "The live connection has no recent successful test sign-in.";
    SsoProviderError = "sso_provider_error", FORBIDDEN, false, Hosted, "The organization's identity provider did not finish the sign-in.";
    SsoRequired = "sso_required", FORBIDDEN, false, Hosted, "The organization requires single sign-on; use the organization's SSO.";
    SsoSessionOrgBound = "sso_session_org_bound", FORBIDDEN, false, Hosted, "A session signed in through an organization identity provider cannot do this.";
    SsoSubjectMissing = "sso_subject_missing", BAD_REQUEST, false, Hosted, "The identity provider did not send the user id attribute.";
    SsoTestBudget = "sso_test_budget", TOO_MANY_REQUESTS, true, Admin, "The hourly budget of SSO test sign-ins is spent.";
    SsoUnavailable = "sso_unavailable", SERVICE_UNAVAILABLE, false, Hosted, "Single sign-on is not available on this server.";
    StateChanged = "state_changed", CONFLICT, false, Admin, "The directory changed while you were working. Reload and try again.";
    StateMissingRedirectUri = "state_missing_redirect_uri", BAD_REQUEST, false, Hosted, "The state carries no redirect_uri.";
    StateProviderMismatch = "state_provider_mismatch", BAD_REQUEST, false, Hosted, "The state belongs to a different provider.";
    StepUpFailed = "step_up_failed", UNAUTHORIZED, false, Account, "We could not verify it is you. Check and try again.";
    StepUpRequired = "step_up_required", FORBIDDEN, false, Admin, "A fresh step-up proof is needed for this action.";
    SuperAdminRequired = "super_admin_required", FORBIDDEN, false, Admin, "Only an owner can change another administrator.";
    TargetNotAMember = "target_not_a_member", FORBIDDEN, false, Hosted, "The person is not a member of the organization.";
    TargetNotActiveMember = "target_not_active_member", CONFLICT, false, Admin, "The new owner must be an active member of the organization.";
    TemplateInvalid = "template_invalid", BAD_REQUEST, false, Admin, "The template is not valid.";
    TemplateNotFound = "template_not_found", NOT_FOUND, false, Admin, "This application has no template.";
    TemplateTooLarge = "template_too_large", BAD_REQUEST, false, Admin, "The template is over 4 KiB.";
    TemplateVersionMismatch = "template_version_mismatch", CONFLICT, false, Admin, "The template changed since you read it; read it again and retry.";
    TemporarilyUnavailable = "temporarily_unavailable", SERVICE_UNAVAILABLE, false, Account, "A service this route depends on is down; try again shortly.";
    TermsRequired = "terms_required", FORBIDDEN, false, Hosted, "The current terms must be accepted before this action.";
    TestAddressRequired = "test_address_required", BAD_REQUEST, false, Hosted, "This route only creates test accounts on a .invalid address.";
    TokenExchangeFailed = "token_exchange_failed", BAD_GATEWAY, false, Hosted, "The provider's token endpoint refused the code exchange.";
    TokenLimit = "token_limit", CONFLICT, false, Admin, "A directory holds at most two live tokens.";
    TokenNotFound = "token_not_found", NOT_FOUND, false, Admin, "No such live token for this directory.";
    TooManyAssets = "too_many_assets", CONFLICT, false, Admin, "The deployment holds the most files allowed; delete one that is not in use.";
    TooManyDomains = "too_many_domains", BAD_REQUEST, false, Admin, "Too many auto-join domains.";
    TooManyOpenRequests = "too_many_open_requests", TOO_MANY_REQUESTS, false, Account, "You have too many open requests; wait for them to be answered.";
    TooManyRoles = "too_many_roles", BAD_REQUEST, false, Admin, "Too many roles.";
    TooManyScopes = "too_many_scopes", BAD_REQUEST, false, Admin, "A role holds at most 50 scopes.";
    TooManyUsers = "too_many_users", BAD_REQUEST, false, Admin, "Too many users in one request.";
    TotpCodeRequired = "totp_code_required", CONFLICT, false, Account, "Authenticator setup again needs a current code.";
    TotpNotEnabled = "totp_not_enabled", BAD_REQUEST, false, Hosted, "The authenticator app (TOTP) is not enabled on this account.";
    TotpNotFound = "totp_not_found", NOT_FOUND, false, Admin, "This account has no authenticator app.";
    TotpNotSetUp = "totp_not_set_up", BAD_REQUEST, false, Account, "TOTP setup was not started.";
    TotpSetupChanged = "totp_setup_changed", CONFLICT, false, Account, "The authenticator setup changed under this request; start again.";
    TotpSetupExpired = "totp_setup_expired", BAD_REQUEST, false, Account, "The authenticator setup expired; start again.";
    TransientNameIdNeedsId = "transient_name_id_needs_id", BAD_REQUEST, false, Admin, "A transient NameID changes at every sign-in: map the user id attribute (attribute_mapping.id).";
    TwoFactorNotEnabled = "two_factor_not_enabled", BAD_REQUEST, false, Account, "No second factor is enabled on this account.";
    Unauthorized = "unauthorized", UNAUTHORIZED, false, Reserved, "Bodiless 401 from middleware (reserved: never sent by a handler).";
    UnknownChannel = "unknown_channel", NOT_FOUND, false, Admin, "The channel is email or sms.";
    UnknownDataClass = "unknown_data_class", NOT_FOUND, false, Admin, "No such data class.";
    UnknownHookEvent = "unknown_hook_event", BAD_REQUEST, false, Admin, "An event name is not in the hook event catalogue.";
    UnknownMessagingProvider = "unknown_messaging_provider", BAD_REQUEST, false, Admin, "The email provider is resend, smtp, webhook or log.";
    UnknownProvider = "unknown_provider", NOT_FOUND, false, Hosted, "No such upstream provider.";
    UnknownRole = "unknown_role", BAD_REQUEST, false, Admin, "No such role.";
    UnknownScope = "unknown_scope", BAD_REQUEST, false, Admin, "No such scope.";
    UnknownSecret = "unknown_secret", BAD_REQUEST, false, Admin, "The provider takes no secret with that name.";
    UnsupportedCredentialType = "unsupported_credential_type", BAD_REQUEST, false, Account, "Only phone and email credentials can be added.";
    UnsupportedIdentifierType = "unsupported_identifier_type", BAD_REQUEST, false, Account, "Only phone or email identifiers are supported for a merge.";
    UnsupportedMfaMethod = "unsupported_mfa_method", BAD_REQUEST, false, Hosted, "The second-factor method is not one the server supports.";
    UnsupportedProvider = "unsupported_provider", BAD_REQUEST, false, Hosted, "The social provider is not google or apple.";
    UnsupportedResponseType = "unsupported_response_type", BAD_REQUEST, false, Admin, "The response_type is not supported.";
    UseCustomRoleIds = "use_custom_role_ids", BAD_REQUEST, false, Admin, "Custom roles are given by custom_role_ids, not by name.";
    UseEmailChangeFlow = "use_email_change_flow", BAD_REQUEST, false, Account, "To use a different email address, start from the email change flow.";
    UseTransferOwnership = "use_transfer_ownership", BAD_REQUEST, false, Admin, "Ownership moves with transfer-ownership.";
    UserIsAlreadyAMember = "user_is_already_a_member", CONFLICT, false, Admin, "The user is already a member of the organization.";
    UserMismatch = "user_mismatch", FORBIDDEN, false, Hosted, "The passkey ceremony belongs to a different user.";
    UserNotFound = "user_not_found", NOT_FOUND, false, Hosted, "No user matches the id or token holder (account routes).";
    ValidationFailed = "validation_failed", BAD_REQUEST, false, Admin, "A coarse request-validation failure from lullaby_common::Error::Validation; the message varies.";
    VerificationLinkNotFound = "verification_link_not_found", NOT_FOUND, false, Account, "This verification link is invalid or has expired.";
    VerificationUnavailable = "verification_unavailable", SERVICE_UNAVAILABLE, false, Admin, "Domain verification is temporarily unavailable.";
    WebhookDisabled = "webhook_disabled", CONFLICT, false, Admin, "This webhook is turned off.";
    WebhookLimitReached = "webhook_limit_reached", CONFLICT, false, Admin, "This organization already has the most webhooks. Delete one first.";
    WebhookNotFound = "webhook_not_found", NOT_FOUND, false, Admin, "Webhook not found.";
    WebhookSuspended = "webhook_suspended", CONFLICT, false, Admin, "This webhook is suspended. Ask your administrator to lift the suspension.";
    WriterDisabled = "writer_disabled", CONFLICT, false, Admin, "The OpenFGA mirror does not write ([openfga] write = false).";
    WrongPassword = "wrong_password", UNAUTHORIZED, false, Account, "The current password is wrong.";
}

impl std::fmt::Display for ErrorCode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn all_has_no_duplicates_and_codes_are_snake_case() {
        let mut seen = HashSet::new();
        for code in ErrorCode::ALL {
            assert!(
                seen.insert(code.as_str()),
                "{} is listed twice",
                code.as_str()
            );
            assert!(
                code.as_str()
                    .chars()
                    .all(|c| c.is_ascii_lowercase() || c == '_'),
                "{} is not snake case",
                code.as_str()
            );
        }
    }

    #[test]
    fn retry_after_codes_and_reserved_codes_are_the_ones_the_contract_names() {
        assert!(ErrorCode::RateLimited.carries_retry_after());
        assert!(ErrorCode::AccountLocked.carries_retry_after());
        assert_eq!(
            ErrorCode::RateLimited.status(),
            StatusCode::TOO_MANY_REQUESTS
        );
        assert_eq!(ErrorCode::AccountLocked.status(), StatusCode::FORBIDDEN);
        assert_eq!(ErrorCode::Unauthorized.audience(), Audience::Reserved);
        assert_eq!(ErrorCode::Unauthorized.status(), StatusCode::UNAUTHORIZED);
    }

    /// `unauthorized` is the code of bodiless refusals only (`json_for_bare_errors`). A handler
    /// that sends a 401 with its own reason uses that reason's code.
    #[test]
    fn handlers_and_middleware_never_send_unauthorized() {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        let mut files = vec![root.join("middleware.rs")];
        for entry in std::fs::read_dir(root.join("handlers")).expect("handlers dir") {
            let path = entry.expect("entry").path();
            if path.extension().is_some_and(|e| e == "rs") {
                files.push(path);
            }
        }
        let needle = ["ErrorCode", "::Unauthorized"].concat();
        let offenders: Vec<_> = files
            .iter()
            .filter(|p| std::fs::read_to_string(p).expect("read").contains(&needle))
            .collect();
        assert!(offenders.is_empty(), "{needle} used in {offenders:?}");
    }
}
