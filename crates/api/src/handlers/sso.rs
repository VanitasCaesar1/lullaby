use axum::{
    extract::{Path, Query, State},
    http::{header, HeaderMap, HeaderValue, StatusCode},
    response::{IntoResponse, Redirect, Response},
    Json,
};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use uuid::Uuid;

use lullaby_common::audit::{key as audit_key, AuditActor, AuditEvent, AuditTarget};
use lullaby_common::{
    DomainVerification, InviteeKind, MemberRole, MemberStatus, Organization, OrganizationKind,
    OrganizationMember, OrganizationSettings, OrganizationStatus, SsoConfig, User,
    VerificationMethod,
};
use lullaby_core::domain_verification::{
    check, instructions as domain_instructions, normalize_domain, DomainError, Outcome, ProbeError,
};
use lullaby_storage::organizations::{
    ArchiveOutcome, DomainVerifyResult, ProfileUpdate, RemoveOutcome,
};

use crate::cookies::with_cookie;
use crate::error::{ApiError, ErrorCode};
use crate::AppState;

// ============================================================================
// Request/Response Types
// ============================================================================

#[derive(Debug, Deserialize)]
pub struct CreateOrganizationRequest {
    pub name: String,
    pub slug: String,
}

#[derive(Debug, Serialize)]
pub struct OrganizationResponse {
    pub id: Uuid,
    pub name: String,
    pub slug: String,
    pub domains: Vec<String>,
    pub has_sso: bool,
    pub settings: OrganizationSettings,
    pub created_at: String,
    /// Members must use a second factor (additive).
    pub is_mfa_required: bool,
    /// `organization`, `department` or `team` (additive).
    pub kind: OrganizationKind,
    /// Parent organization, null for a root (additive).
    pub parent_id: Option<Uuid>,
    /// Public metadata: readable by every member and app that can read the organization
    /// (additive). The private object is never part of this response.
    pub public_metadata: serde_json::Value,
    /// `active`, `suspended` or `archived` (additive). An archived organization is inert.
    pub status: OrganizationStatus,
}

impl From<Organization> for OrganizationResponse {
    fn from(org: Organization) -> Self {
        let has_sso = org.has_sso();
        Self {
            id: org.id,
            name: org.name,
            slug: org.slug,
            domains: org.domains,
            has_sso,
            settings: org.settings,
            created_at: org.created_at.to_rfc3339(),
            is_mfa_required: org.is_mfa_required,
            kind: org.kind,
            parent_id: org.parent_id,
            public_metadata: org.custom_data,
            status: org.status,
        }
    }
}

#[derive(Debug, Deserialize)]
pub struct UpdateOrganizationRequest {
    pub name: Option<String>,
    /// New slug. Refused while the organization has SSO configured: the IdP holds URLs built
    /// from the slug.
    pub slug: Option<String>,
    /// A field left out keeps its stored value.
    pub settings: Option<super::org_owner_guard::SettingsPatch>,
}

#[derive(Debug, Deserialize)]
pub struct AddDomainRequest {
    pub domain: String,
    pub verification_method: Option<VerificationMethod>,
}

#[derive(Debug, Serialize)]
pub struct DomainVerificationResponse {
    pub id: Uuid,
    pub domain: String,
    pub verification_method: VerificationMethod,
    pub verification_token: String,
    pub verified: bool,
    /// When the domain was verified (additive).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub verified_at: Option<String>,
    /// Whether the domain governs sign-ins: verified and approved by an owner (additive).
    pub approved: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub approved_at: Option<String>,
    /// Whether `enforce_sso` applies to the domain (additive).
    pub enforced: bool,
    pub instructions: String,
    /// The CNAME target to publish (`{token}.{cname_zone}`), for a `dns_cname` row on a server
    /// with a `[domain_verification] cname_zone`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cname_target: Option<String>,
}

/// The CNAME target of a `dns_cname` row, when the server has a zone.
fn cname_target_for(
    method: &VerificationMethod,
    token: &str,
    zone: Option<&str>,
) -> Option<String> {
    match (method, zone) {
        (VerificationMethod::DnsCname, Some(zone)) => {
            Some(lullaby_core::domain_verification::cname_target(token, zone))
        }
        _ => None,
    }
}

#[derive(Debug, Deserialize)]
pub struct AddMemberRequest {
    /// Exactly one of `user_id`, `email` and `phone`.
    pub user_id: Option<Uuid>,
    pub email: Option<String>,
    /// International format, `+` and digits.
    pub phone: Option<String>,
    pub role: Option<MemberRole>,
    /// Organization role names. Required for an email or phone from a caller who is not a
    /// platform admin (they become an invitation).
    #[serde(default)]
    pub roles: Vec<String>,
}

#[derive(Debug, Serialize)]
pub struct MemberResponse {
    pub id: Uuid,
    pub user_id: Uuid,
    pub role: MemberRole,
    pub joined_at: String,
    pub has_sso_identity: bool,
    /// `active`, `invited` or `suspended` (additive).
    pub status: MemberStatus,
    /// Organization role names (additive).
    pub roles: Vec<String>,
    /// Custom roles the member holds (additive): never in `roles`.
    pub custom_roles: Vec<lullaby_common::MemberCustomRole>,
    /// Display name, in the member list only (additive).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// `a***@domain`, in the member list only. The full address is never returned here.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub email_masked: Option<String>,
    /// `***1234` (last four digits), in the member list only, when the user has a phone.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub phone_masked: Option<String>,
    /// Full address, in the member list for platform admins only.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub email: Option<String>,
    /// Full number, in the member list for platform admins only.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub phone: Option<String>,
}

/// `a***@domain`: the first character of the local part, then `***`. Input without a usable
/// `local@domain` shape is fully masked.
pub(crate) fn mask_email(email: &str) -> String {
    match email.rsplit_once('@') {
        Some((local, domain)) if !domain.is_empty() => match local.chars().next() {
            Some(first) => format!("{first}***@{domain}"),
            None => format!("***@{domain}"),
        },
        _ => "***".to_string(),
    }
}

/// `***1234`: the last four digits. A number with fewer than four digits shows none.
pub(crate) fn mask_phone(phone: &str) -> String {
    let digits: Vec<char> = phone.chars().filter(char::is_ascii_digit).collect();
    if digits.len() < 4 {
        return "***".to_string();
    }
    let tail: String = digits[digits.len() - 4..].iter().collect();
    format!("***{tail}")
}

impl MemberResponse {
    fn with_contact(
        mut self,
        contact: Option<&lullaby_storage::organizations::MemberContact>,
        full: bool,
    ) -> Self {
        if let Some(c) = contact {
            self.name = c.name.clone().filter(|n| !n.trim().is_empty());
            self.email_masked = Some(mask_email(&c.email));
            self.phone_masked = c.phone.as_deref().filter(|p| !p.is_empty()).map(mask_phone);
            if full {
                self.email = Some(c.email.clone());
                self.phone = c.phone.clone().filter(|p| !p.is_empty());
            }
        }
        self
    }
}

impl From<OrganizationMember> for MemberResponse {
    fn from(m: OrganizationMember) -> Self {
        Self {
            id: m.id,
            user_id: m.user_id,
            role: m.role,
            joined_at: m.joined_at.to_rfc3339(),
            has_sso_identity: m.sso_identity.is_some(),
            status: m.status,
            roles: m.roles,
            custom_roles: m.custom_roles,
            name: None,
            email_masked: None,
            phone_masked: None,
            email: None,
            phone: None,
        }
    }
}

/// `GET /sso/:org_slug/login`. The hosted page's `flow_id` is the only parameter; an old
/// caller that still sends `client_id` or `redirect_uri` has them ignored: the sign-in ends in
/// the hosted page's handoff, never in a redirect to a client.
#[derive(Debug, Deserialize)]
pub struct SsoLoginQuery {
    pub flow_id: Option<String>,
}

// ============================================================================
// Organization Management Handlers
// ============================================================================

/// Records an organization change as an audit event, which fires its hook
/// (`Organization.Created`, `Organization.Data.Updated`) after the row commits. Metadata holds
/// ids only; the organization name and slug are not sent. A failed audit write is logged and
/// does not undo the change.
async fn audit_organization(state: &AppState, audit_key: &str, actor: Uuid, org_id: Uuid) {
    let event = AuditEvent::new(audit_key)
        .actor(AuditActor::user(actor))
        .target(AuditTarget::new("organization", org_id))
        .org(org_id);
    let event = super::console_audit::org_route_event(state, event).await;
    if let Err(e) = state.storage.audit().record_event(&event).await {
        tracing::error!(organization_id = %org_id, error = %e, "Failed to audit organization change");
    }
}

/// A platform admin (`users.role` admin or super_admin) manages any organization's settings,
/// members, domains and SSO without being a member of it. Everything else needs the organization
/// roles each handler names.
pub(super) async fn is_platform_admin(state: &AppState, user_id: Uuid) -> Result<bool, ApiError> {
    let user = state
        .storage
        .users()
        .get(user_id)
        .await?
        .ok_or_else(|| ApiError::from_code(ErrorCode::SessionUserNotFound, "Unauthorized"))?;
    Ok(super::console_guard::console_power(state, &user))
}

/// Audit a membership or SSO change, with what changed and whom it touched.
async fn audit_org_change(
    state: &AppState,
    audit_key: &str,
    actor: Uuid,
    org_id: Uuid,
    change: &str,
    target_user: Option<Uuid>,
) {
    let event = AuditEvent::new(audit_key)
        .actor(AuditActor::user(actor))
        .target(AuditTarget::new("organization", org_id))
        .org(org_id)
        .metadata(serde_json::json!({ "change": change, "user_id": target_user }));
    let event = super::console_audit::org_route_event(state, event).await;
    if let Err(e) = state.storage.audit().record_event(&event).await {
        tracing::error!(organization_id = %org_id, error = %e, "Failed to audit organization change");
    }
}

pub async fn create_organization(
    State(state): State<AppState>,
    axum::Extension(user_id): axum::Extension<Uuid>,
    Json(req): Json<CreateOrganizationRequest>,
) -> Result<Json<OrganizationResponse>, ApiError> {
    let org_store = state.storage.organizations();

    if org_store
        .get_organization_by_slug(&req.slug)
        .await?
        .is_some()
    {
        return Err(ApiError::from_code(
            ErrorCode::SlugAlreadyTaken,
            "Slug already taken",
        ));
    }

    let org = Organization::new(req.name, req.slug, user_id);
    org_store.create_organization(&org).await?;

    let member = OrganizationMember::new(org.id, user_id, MemberRole::Owner);
    org_store.add_member(&member).await?;
    audit_organization(&state, audit_key::ORGANIZATION_CREATED, user_id, org.id).await;

    Ok(Json(org.into()))
}

pub async fn get_organization(
    State(state): State<AppState>,
    axum::Extension(user_id): axum::Extension<Uuid>,
    Path(org_id): Path<Uuid>,
) -> Result<Json<OrganizationResponse>, ApiError> {
    // Organization settings (MFA requirement, hierarchy) are for members and
    // global admins only; the response carries nothing an outsider may see.
    super::organizations::require_member(&state, user_id, org_id).await?;
    let org = state
        .storage
        .organizations()
        .get_organization(org_id)
        .await?
        .ok_or(ApiError::from_code(
            ErrorCode::OrganizationNotFound,
            "Organization not found",
        ))?;

    Ok(Json(org.into()))
}

fn slug_locked() -> ApiError {
    ApiError::from_code(
        ErrorCode::SlugLockedBySso,
        "Remove single sign-on before changing the slug: your identity provider holds links built from it",
    )
}

async fn has_draft(state: &AppState, org_id: Uuid) -> Result<bool, ApiError> {
    Ok(state.storage.sso_drafts().get(org_id).await?.is_some())
}

/// `PUT /organizations/:org_id` (owner or admin; a platform admin): rename, change the slug, or
/// change settings. A settings field left out keeps its stored value. A change to how members sign
/// in goes through the policy route's checks and needs an owner and the anchored
/// `sso_policy_change` proof, spent in the transaction that writes it (QB13).
pub async fn update_organization(
    State(state): State<AppState>,
    axum::Extension(user_id): axum::Extension<Uuid>,
    axum::Extension(claims): axum::Extension<lullaby_core::Claims>,
    headers: axum::http::HeaderMap,
    Path(org_id): Path<Uuid>,
    Json(req): Json<UpdateOrganizationRequest>,
) -> Result<Json<OrganizationResponse>, ApiError> {
    let org_store = state.storage.organizations();

    // M12: Verify the caller is an owner or admin of this organization (or a platform admin)
    let platform_admin = is_platform_admin(&state, user_id).await?;
    if !platform_admin {
        let member = org_store
            .get_member(org_id, user_id)
            .await?
            .ok_or(ApiError::from_code(
                ErrorCode::NotAnOrganizationMember,
                "Not a member of this organization",
            ))?;
        if !matches!(member.role, MemberRole::Owner | MemberRole::Admin) {
            return Err(ApiError::from_code(
                ErrorCode::OwnerOrAdminRequired,
                "Only owners and admins can update the organization",
            ));
        }
    }

    let mut org = super::organizations::load_active_org(&state, org_id).await?;
    // How members sign in is the owner's to change, through the policy route's checks (design
    // §A.15, B5b). Checked before anything is written.
    let mut change = None;
    if let Some(patch) = &req.settings {
        change = Some(
            super::org_owner_guard::guard_settings_change(
                &state,
                &org,
                user_id,
                platform_admin,
                patch,
            )
            .await?,
        );
    }
    let owner_fields: Vec<&str> = change
        .as_ref()
        .map(|c| c.security_fields.clone())
        .unwrap_or_default();

    let mut fields: Vec<&str> = Vec::new();
    if let Some(name) = req.name {
        if !super::organizations::valid_name(&name) {
            return Err(ApiError::from_code(
                ErrorCode::InvalidName,
                "Name must be 1 to 120 characters",
            ));
        }
        org.name = name.trim().to_string();
        fields.push("name");
    }
    if let Some(slug) = req.slug {
        if slug != org.slug {
            if !super::organizations::valid_slug(&slug) {
                return Err(ApiError::from_code(
                    ErrorCode::InvalidSlug,
                    "Slug must be 3 to 63 lowercase letters, digits or dashes",
                ));
            }
            // A draft locks the slug too: a SAML draft's entity id is built from it. The writer
            // below checks again in its own statement.
            if org.has_sso() || has_draft(&state, org_id).await? {
                return Err(slug_locked());
            }
            if org_store.get_organization_by_slug(&slug).await?.is_some() {
                return Err(ApiError::from_code(
                    ErrorCode::SlugAlreadyTaken,
                    "Slug already taken",
                ));
            }
            org.slug = slug;
            fields.push("slug");
        }
    }
    if let Some(change) = &change {
        org.settings = change.settings();
        fields.push("settings");
    }
    org.updated_at = Utc::now();

    // Name, slug and settings only: `update_organization` writes the whole row, `sso_config`
    // included, and this read is not locked, so an approval in between would be undone.
    let mut tx = state.storage.begin().await?;
    let spent = match &change {
        Some(change) if !change.security_fields.is_empty() => {
            let session_id = super::sso_approval::session_of(&claims)?;
            Some(
                super::step_up::spend_account_proof_for_org_in(
                    &state,
                    &mut tx,
                    &headers,
                    user_id,
                    session_id,
                    super::sso_policy::PURPOSE,
                    org_id,
                )
                .await?,
            )
        }
        _ => None,
    };
    if let Some(change) = &change {
        // The policy the checks read must still be the stored one.
        let Some((settings, mfa)) = org_store.lock_policy_in(&mut tx, org_id).await? else {
            return Err(ApiError::from_code(
                ErrorCode::OrganizationNotFound,
                "Organization not found",
            ));
        };
        if serde_json::to_value(&settings).ok() != serde_json::to_value(change.old.settings()).ok()
            || mfa != change.old.mfa_required
        {
            return Err(ApiError::from_code(
                ErrorCode::PolicyChanged,
                "The policy changed. Reload it and try again",
            ));
        }
    }
    let written = org_store
        .update_profile_and_settings_in(
            &mut tx,
            org.id,
            &org.name,
            &org.slug,
            &org.settings,
            org.updated_at,
        )
        .await?;
    if written == ProfileUpdate::Updated {
        tx.commit().await.map_err(ApiError::internal_from)?;
    }
    if let Some(spent) = &spent {
        if written == ProfileUpdate::Updated {
            super::security_alert::raise(
                &state,
                &headers,
                super::security_alert::Alert {
                    kind: super::security_alert::AlertKind::PolicyUpdated,
                    scope: super::security_alert::Scope::Org(&org),
                    user_id: Some(user_id),
                    method: spent.method.as_deref(),
                    email: true,
                    extra: Some(serde_json::json!({ "fields": owner_fields })),
                    actor: None,
                },
            )
            .await;
        }
    }
    match written {
        ProfileUpdate::Updated => {}
        ProfileUpdate::SlugLocked => return Err(slug_locked()),
        ProfileUpdate::NotFound => {
            return Err(ApiError::from_code(
                ErrorCode::OrganizationNotFound,
                "Organization not found",
            ))
        }
    }
    let event = AuditEvent::new(audit_key::ORGANIZATION_DATA_UPDATED)
        .actor(AuditActor::user(user_id))
        .target(AuditTarget::new("organization", org.id))
        .org(org.id)
        .metadata(serde_json::json!({ "fields": fields, "sign_in_fields": owner_fields }));
    let event = super::console_audit::org_route_event(&state, event).await;
    if let Err(e) = state.storage.audit().record_event(&event).await {
        tracing::error!(organization_id = %org.id, error = %e, "Failed to audit organization change");
    }

    Ok(Json(org.into()))
}

/// `DELETE /organizations/:org_id`: archives the organization. Nothing is deleted. The apps an
/// organization signs in to may keep records that point at it, and a real delete cascades away members, roles, invitations, domains and SSO, and (through the seat
/// sync) every OpenFGA tuple. Archived is inert: no sign-in, token claim, switch, invitation or
/// member write goes through it, and a platform admin can restore it
/// (`POST /admin/organizations/:id/restore`). The answer is `204` as before, and `204` again
/// for an organization that is archived already (nothing is audited twice).
pub async fn archive_organization(
    State(state): State<AppState>,
    axum::Extension(user_id): axum::Extension<Uuid>,
    step_up: super::console_guard::StepUp,
    Path(org_id): Path<Uuid>,
) -> Result<StatusCode, ApiError> {
    // M12: Only the owner (or a platform admin) can archive an organization
    let org_store = state.storage.organizations();
    let platform_admin = is_platform_admin(&state, user_id).await?;
    // The owner is `organizations.owner_id`, not whoever holds the `owner` member role.
    let is_owner = org_store
        .get_organization(org_id)
        .await?
        .is_some_and(|o| o.owner_id == user_id);
    // A platform admin acting by that power, as the console does, needs a step-up proof. An
    // owner archiving their own organization from the account pages does not.
    let acting_as_admin = platform_admin && !is_owner;
    if acting_as_admin {
        step_up
            .require(&state, super::console_guard::ConsolePurpose::OrgDelete)
            .await?;
    }
    if !platform_admin && !is_owner {
        return Err(match org_store.get_member(org_id, user_id).await? {
            Some(_) => ApiError::from_code(
                ErrorCode::OwnerRequired,
                "Only the owner can archive the organization",
            ),
            None => ApiError::from_code(
                ErrorCode::NotAnOrganizationMember,
                "Not a member of this organization",
            ),
        });
    }
    let org = org_store
        .get_organization(org_id)
        .await?
        .ok_or(ApiError::from_code(
            ErrorCode::OrganizationNotFound,
            "Organization not found",
        ))?;
    match org_store.archive_organization(org_id, user_id).await? {
        ArchiveOutcome::Archived => {}
        ArchiveOutcome::AlreadyArchived => return Ok(StatusCode::NO_CONTENT),
        ArchiveOutcome::NotFound => {
            return Err(ApiError::from_code(
                ErrorCode::OrganizationNotFound,
                "Organization not found",
            ))
        }
        // A child that is not archived yet would keep working under an archived parent.
        ArchiveOutcome::HasLiveChildren => {
            return Err(ApiError::from_code(
                ErrorCode::OrganizationHasChildren,
                "Archive the child organizations first",
            ))
        }
    }
    let event = AuditEvent::new(audit_key::ORGANIZATION_ARCHIVED)
        .actor(if acting_as_admin {
            AuditActor::admin(user_id)
        } else {
            AuditActor::user(user_id)
        })
        .target(AuditTarget::new("organization", org_id).named(org.name))
        .org(org_id)
        .metadata(serde_json::json!({ "kind": org.kind.as_str() }));
    let event = super::console_audit::with_current_request(event);
    if let Err(e) = state.storage.audit().record_event(&event).await {
        tracing::error!(organization_id = %org_id, error = %e, "Failed to audit organization archive");
    }

    Ok(StatusCode::NO_CONTENT)
}

pub async fn list_user_organizations(
    State(state): State<AppState>,
    axum::Extension(user_id): axum::Extension<Uuid>,
) -> Result<Json<Vec<OrganizationResponse>>, ApiError> {
    let org_store = state.storage.organizations();
    let mut org_ids = org_store.get_user_organizations(user_id).await?;
    // A bound session lists only its own organization.
    let binding = crate::sso_binding::current_or_none();
    org_ids.retain(|id| binding.allows_org(*id));

    let mut orgs = Vec::new();
    for id in org_ids {
        if let Some(org) = org_store.get_organization(id).await? {
            orgs.push(org.into());
        }
    }

    Ok(Json(orgs))
}

// ============================================================================
// SSO Configuration Handlers
// ============================================================================

/// `DELETE /organizations/:org_id/sso` (owner or platform admin, `X-Lullaby-Step-Up`
/// `sso_config_approve`): remove the live connection and any draft. `409 sso_enforced` while
/// enforcement is active: an admin must not be able to lift enforcement by removing the connection.
/// The proof is spent in the transaction that removes it, so a refusal
/// spends nothing. Links stay dormant under their IdP key. `204`.
pub async fn remove_sso(
    State(state): State<AppState>,
    axum::Extension(user_id): axum::Extension<Uuid>,
    axum::Extension(claims): axum::Extension<lullaby_core::Claims>,
    headers: axum::http::HeaderMap,
    Path(org_id): Path<Uuid>,
) -> Result<StatusCode, ApiError> {
    crate::sso_binding::refuse_current_if_bound()?;
    let org_store = state.storage.organizations();
    let org = org_store
        .get_organization(org_id)
        .await?
        .ok_or(ApiError::from_code(
            ErrorCode::OrganizationNotFound,
            "Organization not found",
        ))?;
    super::sso_approval::require_owner(&state, user_id, &org).await?;
    let session_id = super::sso_approval::session_of(&claims)?;
    if super::org_sign_in::enforcement_active_now(&state, &org).await? {
        return Err(ApiError::from_code(
            ErrorCode::SsoEnforced,
            "Single sign-on is required for this organization. Turn enforcement off before \
             removing the connection",
        ));
    }

    // The live connection and any draft go together; the versions stay, links stay dormant.
    let mut tx = state.storage.begin().await?;
    let spent = super::step_up::spend_account_proof_for_org_in(
        &state,
        &mut tx,
        &headers,
        user_id,
        session_id,
        super::sso_approval::APPROVE_PURPOSE,
        org_id,
    )
    .await?;
    org_store.remove_live_in(&mut tx, org_id).await?;
    tx.commit().await.map_err(ApiError::internal_from)?;
    super::security_alert::raise(
        &state,
        &headers,
        super::security_alert::Alert {
            kind: super::security_alert::AlertKind::Removed,
            scope: super::security_alert::Scope::Org(&org),
            user_id: Some(user_id),
            method: spent.method.as_deref(),
            email: true,
            extra: None,
            actor: None,
        },
    )
    .await;

    Ok(StatusCode::NO_CONTENT)
}

/// `GET /organizations/:org_id/sso`: any member reads the live connection. Since B1 the answer
/// also says which version is live and when it was approved (`version`, `approved_at`;
/// `tested_at` is when a test sign-in of the live version last verified), and, for an owner, an admin or a
/// platform admin, whether a draft is pending (`draft`). Never the draft's settings: those are
/// `GET .../sso/draft`.
pub async fn get_sso_config(
    State(state): State<AppState>,
    axum::Extension(user_id): axum::Extension<Uuid>,
    Path(org_id): Path<Uuid>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let access = super::organizations::require_member(&state, user_id, org_id).await?;
    let org_store = state.storage.organizations();
    let org = org_store
        .get_organization(org_id)
        .await?
        .ok_or(ApiError::from_code(
            ErrorCode::OrganizationNotFound,
            "Organization not found",
        ))?;

    let mut body = match &org.sso_config {
        Some(SsoConfig::Saml(config)) => super::sso_saml::config_json(&state, &org, config),
        Some(SsoConfig::Oidc(config)) => super::sso_oidc::config_json(&state, &org, config),
        None => {
            return Err(ApiError::from_code(
                ErrorCode::SsoConfigNotFound,
                "SSO not configured",
            ))
        }
    };
    let versions = org_store.sso_versions(org_id).await?;
    // When a test sign-in of the live version last verified (a test of the draft that became it
    // counts).
    let tested_at = state
        .storage
        .sso_tests()
        .last_verified_at(org_id, versions.as_ref().map_or(0, |v| v.config_version))
        .await?;
    let admin = access.is_admin
        || org_store
            .get_member(org_id, user_id)
            .await?
            .is_some_and(|m| {
                m.status == MemberStatus::Active
                    && matches!(m.role, MemberRole::Owner | MemberRole::Admin)
            });
    let draft = if admin {
        Some(
            state
                .storage
                .sso_drafts()
                .get(org_id)
                .await?
                .map(|d| serde_json::json!({ "version": d.version, "status": "editing" })),
        )
    } else {
        None
    };
    // The SP key of a SAML connection (public data: the fingerprint and the expiry), for the
    // people who set the connection up.
    let sp_key = if admin && matches!(org.sso_config, Some(SsoConfig::Saml(_))) {
        // How this caller changes the key, so the console picks the right proof and shows the
        // key buttons only to someone the server will let use them (an owner seat or a platform
        // admin). A read error shows no buttons rather than the wrong ones.
        let change_as = super::sso_approval::require_owner(&state, user_id, &org)
            .await
            .ok();
        Some(super::sso_saml::sp_key_json_as(&state, org_id, change_as).await)
    } else {
        None
    };
    if let Some(map) = body.as_object_mut() {
        if let Some(sp_key) = sp_key {
            map.insert("sp_key".into(), sp_key);
        }
        map.insert(
            "version".into(),
            serde_json::json!(versions.as_ref().map_or(0, |v| v.config_version)),
        );
        map.insert(
            "approved_at".into(),
            serde_json::json!(versions.as_ref().and_then(|v| v.approved_at)),
        );
        map.insert("tested_at".into(), serde_json::json!(tested_at));
        if let Some(draft) = draft {
            map.insert("draft".into(), draft.unwrap_or(serde_json::Value::Null));
        }
    }
    Ok(Json(body))
}

// ============================================================================
// Domain Verification Handlers
// ============================================================================

/// Owners and active admins of the organization may manage its domains. Anyone else, members
/// included, gets 403: a domain row holds the verification token, and verifying a domain lets
/// the organization admit people by e-mail address.
pub(super) async fn require_domain_admin(
    state: &AppState,
    user_id: Uuid,
    org_id: Uuid,
) -> Result<(), ApiError> {
    crate::sso_binding::require_current_org(org_id)?;
    if is_platform_admin(state, user_id).await? {
        return Ok(());
    }
    let member = state
        .storage
        .organizations()
        .get_member(org_id, user_id)
        .await?
        .ok_or(ApiError::from_code(
            ErrorCode::NotAnOrganizationMember,
            "Not a member of this organization",
        ))?;
    if member.status != MemberStatus::Active
        || !matches!(member.role, MemberRole::Owner | MemberRole::Admin)
    {
        return Err(ApiError::from_code(
            ErrorCode::OwnerOrAdminRequired,
            "Only owners and admins can manage domains",
        ));
    }
    Ok(())
}

fn domain_error(e: DomainError) -> ApiError {
    match e {
        DomainError::Invalid => ApiError::from_code(
            ErrorCode::InvalidDomain,
            "Enter a domain name such as example.com",
        ),
        DomainError::NotRegistrable => ApiError::from_code(
            ErrorCode::DomainNotRegistrable,
            "This is a public suffix or a single label; enter a domain your organization owns",
        ),
        DomainError::MailboxProvider => ApiError::from_code(
            ErrorCode::DomainIsMailboxProvider,
            "This is a shared mailbox provider; enter a domain your organization owns",
        ),
    }
}

fn claimed_elsewhere() -> ApiError {
    ApiError::from_code(
        ErrorCode::DomainClaimedElsewhere,
        "This domain is already verified by another organization",
    )
}

pub async fn add_domain(
    State(state): State<AppState>,
    axum::Extension(user_id): axum::Extension<Uuid>,
    Path(org_id): Path<Uuid>,
    Json(req): Json<AddDomainRequest>,
) -> Result<Json<DomainVerificationResponse>, ApiError> {
    require_domain_admin(&state, user_id, org_id).await?;
    let actor = super::sso_draft::actor_for(&state, user_id, org_id).await?;
    add_domain_core(&state, actor, org_id, &req.domain, req.verification_method)
        .await
        .map(Json)
}

/// Add a domain to the organization, unverified, and audit it as `actor`. The caller has done the
/// authorization (an owner or admin, or a setup link with the `domain` intent). The audit event
/// carries the request's context from `console_audit::REQUEST_HEADERS`, which the middleware of
/// the route scopes.
pub(super) async fn add_domain_core(
    state: &AppState,
    actor: super::sso_draft::Actor,
    org_id: Uuid,
    domain: &str,
    method: Option<VerificationMethod>,
) -> Result<DomainVerificationResponse, ApiError> {
    let org_store = state.storage.organizations();

    let domain = normalize_domain(domain).map_err(domain_error)?;

    if org_store.verified_domain_owner(&domain).await?.is_some() {
        return Err(claimed_elsewhere());
    }
    if org_store
        .get_organization_by_domain(&domain)
        .await?
        .is_some_and(|o| o.id != org_id)
    {
        // A setup link's holder is an outsider: it gets the one neutral answer for a domain that
        // belongs to another organization, whichever way it belongs.
        if matches!(actor, super::sso_draft::Actor::SetupLink(_)) {
            return Err(claimed_elsewhere());
        }
        return Err(ApiError::from_code(
            ErrorCode::DomainAlreadyClaimed,
            "Domain already claimed",
        ));
    }
    if org_store
        .get_domain_verification_by_domain(org_id, &domain)
        .await?
        .is_some()
    {
        return Err(ApiError::from_code(
            ErrorCode::DomainAlreadyAdded,
            "This domain is already on your organization",
        ));
    }

    let method = method.unwrap_or(VerificationMethod::DnsText);
    let cname_zone = state.config.domain_verification.zone();
    if matches!(method, VerificationMethod::DnsCname) && cname_zone.is_none() {
        return Err(ApiError::from_code(
            ErrorCode::CnameVerificationUnavailable,
            "CNAME verification is not available on this server: use a TXT record or a file",
        ));
    }
    let token = generate_token();

    let verification = DomainVerification {
        id: Uuid::new_v4(),
        organization_id: org_id,
        domain,
        verification_method: method.clone(),
        verification_token: token.clone(),
        verified: false,
        verified_at: None,
        created_at: Utc::now(),
    };

    // A setup link's row remembers the link: only it may delete the row, while it is unverified.
    let via_link = match actor {
        super::sso_draft::Actor::SetupLink(link_id) => Some(link_id),
        _ => None,
    };
    match via_link {
        // A link has a lifetime allowance, counted in the insert's own transaction.
        Some(link_id) => {
            if !org_store
                .create_domain_verification_for_link(
                    &verification,
                    link_id,
                    lullaby_storage::setup_links::DOMAINS_PER_LINK,
                )
                .await?
            {
                return Err(ApiError::from_code(
                    ErrorCode::SetupDomainLimit,
                    "A setup link can add up to 10 domains",
                ));
            }
        }
        None => {
            org_store
                .create_domain_verification_via(&verification, None)
                .await?
        }
    }

    // Actor, organization, request id, domain and method; never the token.
    let event = AuditEvent::new(audit_key::ORGANIZATION_DOMAIN_ADDED)
        .actor(actor.audit())
        .target(AuditTarget::new("organization", org_id))
        .org(org_id)
        .metadata(serde_json::json!({
            "domain": verification.domain,
            "method": method_label(&verification.verification_method),
        }));
    let event = super::console_audit::org_route_event(state, event).await;
    super::consents::record_event(state, event).await;

    let instructions =
        domain_instructions(&method, &verification.domain, &token, cname_zone.as_deref());
    let cname_target = cname_target_for(&method, &token, cname_zone.as_deref());
    Ok(DomainVerificationResponse {
        id: verification.id,
        domain: verification.domain,
        verification_method: verification.verification_method,
        verification_token: token,
        verified: false,
        verified_at: None,
        approved: false,
        approved_at: None,
        enforced: false,
        instructions,
        cname_target,
    })
}

/// How an outbound IdP fetch (a metadata URL, an OIDC discovery document) is metered. The core
/// that fetches does not choose: the caller does, because the console meters per organization
/// and the setup portal per link.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum FetchBudget {
    /// No claim: the console's configure routes, which have never metered a save.
    None,
    /// One refresh per organization and kind per 30 seconds ([`claim_refresh`]).
    Org,
    /// A setup link's own budget: one fetch per link and kind per 30 seconds and 100 a day, none
    /// of it shared with the organization's key (an outsider must not spend the owners' refresh).
    Link(Uuid),
}

/// Fetches a setup link may make in a day, across both kinds.
pub(super) const LINK_FETCHES_PER_DAY: u64 = 100;

/// The cache key of a link's fetches in the current day (UTC).
pub(super) fn link_fetch_day_key(link_id: Uuid) -> String {
    let day = u64::try_from(Utc::now().timestamp()).unwrap_or(0) / 86_400;
    format!("setup_fetch_day:{link_id}:{day}")
}

/// Claim one fetch of a setup link: 30 seconds apart per kind, 100 a day. A cache that cannot be
/// read is a `503`; the 30 second claim comes first so a refused fetch spends no daily budget.
async fn claim_link_fetch(
    state: &AppState,
    kind: &'static str,
    link_id: Uuid,
) -> Result<(), ApiError> {
    let unavailable = |e: lullaby_common::Error| {
        tracing::error!(link_id = %link_id, kind, error = %e, "Setup link fetch budget unavailable");
        ApiError::from_code(
            ErrorCode::RefreshUnavailable,
            "Fetching is temporarily unavailable",
        )
    };
    let claimed = state
        .cache
        .set_if_absent(
            &format!("sso_refresh:{kind}:link:{link_id}"),
            "1",
            REFRESH_COOLDOWN_SECS,
        )
        .await
        .map_err(unavailable)?;
    if !claimed {
        return Err(ApiError::from_code(
            ErrorCode::RateLimited,
            "This was fetched a moment ago; wait 30 seconds and try again",
        )
        .with_retry_after(REFRESH_COOLDOWN_SECS));
    }
    let count = state
        .cache
        .incr_with_ttl(&link_fetch_day_key(link_id), 86_400)
        .await
        .map_err(unavailable)?
        .ok_or_else(|| {
            ApiError::from_code(
                ErrorCode::RefreshUnavailable,
                "Fetching is temporarily unavailable",
            )
        })?;
    if count > LINK_FETCHES_PER_DAY {
        return Err(ApiError::from_code(
            ErrorCode::RateLimited,
            "This setup link has fetched its limit for today. Try again tomorrow",
        )
        .with_retry_after(86_400));
    }
    Ok(())
}

/// Claim the fetch `budget` allows for `kind` (`saml`, `oidc`) of `org_id`, or refuse.
pub(super) async fn claim_fetch(
    state: &AppState,
    kind: &'static str,
    org_id: Uuid,
    budget: FetchBudget,
) -> Result<(), ApiError> {
    match budget {
        FetchBudget::None => Ok(()),
        FetchBudget::Org => claim_refresh(state, kind, org_id).await,
        FetchBudget::Link(link_id) => claim_link_fetch(state, kind, link_id).await,
    }
}

/// Seconds between two refreshes of one organization's IdP metadata or discovery document.
const REFRESH_COOLDOWN_SECS: u64 = 30;

/// One refresh per organization and kind (`saml`, `oidc`) per 30 seconds. Each refresh makes an
/// outbound request to an address an administrator typed in, so without the limit the route is
/// a request cannon. A cache that cannot be reached is a 503, never a free pass.
pub(super) async fn claim_refresh(
    state: &AppState,
    kind: &'static str,
    org_id: Uuid,
) -> Result<(), ApiError> {
    let claimed = state
        .cache
        .set_if_absent(
            &format!("sso_refresh:{kind}:{org_id}"),
            "1",
            REFRESH_COOLDOWN_SECS,
        )
        .await
        .map_err(|e| {
            tracing::error!(org_id = %org_id, kind, error = %e, "SSO refresh rate limit unavailable");
            ApiError::from_code(
                ErrorCode::RefreshUnavailable,
                "Refreshing is temporarily unavailable",
            )
        })?;
    if claimed {
        Ok(())
    } else {
        Err(ApiError::from_code(
            ErrorCode::RateLimited,
            "This was refreshed a moment ago; wait 30 seconds and try again",
        )
        .with_retry_after(REFRESH_COOLDOWN_SECS))
    }
}

/// Seconds between two probes of the same domain row.
const VERIFY_COOLDOWN_SECS: u64 = 30;

/// Why a check did not verify, as the short code the dashboard turns into a sentence.
fn pending_detail(
    method: &VerificationMethod,
    outcome: Result<Outcome, ProbeError>,
) -> &'static str {
    let prefix = match method {
        VerificationMethod::DnsText => "txt",
        VerificationMethod::DnsCname => "cname",
        VerificationMethod::HttpFile => "http",
    };
    match (outcome, prefix) {
        (Ok(Outcome::NotFound { .. }), "txt") => "txt_not_found",
        (Ok(Outcome::NotFound { .. }), "cname") => "cname_not_found",
        (Ok(Outcome::NotFound { .. }), _) => "http_not_found",
        (Ok(Outcome::Mismatch), "txt") => "txt_mismatch",
        (Ok(Outcome::Mismatch), "cname") => "cname_mismatch",
        (Ok(Outcome::Mismatch), _) => "http_mismatch",
        (Err(_), "http") => "http_error",
        (Err(_), _) => "dns_error",
        // Verified never reaches here; the safe answer is "not found".
        (Ok(Outcome::Verified), _) => "not_found",
    }
}

pub async fn verify_domain(
    State(state): State<AppState>,
    axum::Extension(user_id): axum::Extension<Uuid>,
    Path((org_id, domain_id)): Path<(Uuid, Uuid)>,
) -> Result<Json<serde_json::Value>, ApiError> {
    require_domain_admin(&state, user_id, org_id).await?;
    let actor = super::sso_draft::actor_for(&state, user_id, org_id).await?;
    verify_domain_core(&state, actor, org_id, domain_id).await
}

/// Probe one domain row of the organization, once per 30 seconds, and mark it verified when the
/// proof is found. The caller has done the authorization. Audited as `actor`.
pub(super) async fn verify_domain_core(
    state: &AppState,
    actor: super::sso_draft::Actor,
    org_id: Uuid,
    domain_id: Uuid,
) -> Result<Json<serde_json::Value>, ApiError> {
    let org_store = state.storage.organizations();

    // A row of another organization is "not found", not "forbidden": the caller is an admin of
    // `org_id` only, and must not learn which ids exist elsewhere.
    let not_found = || {
        ApiError::from_code(
            ErrorCode::DomainVerificationNotFound,
            "Domain verification not found",
        )
    };
    let verification = org_store
        .get_domain_verification(domain_id)
        .await?
        .filter(|v| v.organization_id == org_id)
        .ok_or_else(not_found)?;

    if verification.verified {
        return Ok(Json(verified_body(&verification)));
    }

    // One probe per row per 30 seconds. A cache that cannot be reached is a 503: without the
    // limit this endpoint would turn into a DNS and HTTP request cannon.
    let claimed = state
        .cache
        .set_if_absent(
            &format!("domain_verify:{domain_id}"),
            "1",
            VERIFY_COOLDOWN_SECS,
        )
        .await
        .map_err(|e| {
            tracing::error!(error = %e, "domain verification rate limit unavailable");
            ApiError::from_code(
                ErrorCode::VerificationUnavailable,
                "Domain verification is temporarily unavailable",
            )
        })?;
    if !claimed {
        return Err(ApiError::from_code(
            ErrorCode::RateLimited,
            "This domain was checked a moment ago; wait 30 seconds and try again",
        )
        .with_retry_after(VERIFY_COOLDOWN_SECS));
    }

    let cname_zone = state.config.domain_verification.zone();
    let outcome = check(
        state.domain_probe.as_ref(),
        &verification,
        cname_zone.as_deref(),
    )
    .await;
    if matches!(outcome, Ok(Outcome::Verified)) {
        return match org_store.mark_domain_verified(domain_id).await? {
            DomainVerifyResult::Verified(done) => {
                let event = AuditEvent::new(audit_key::ORGANIZATION_DOMAIN_VERIFIED)
                    .actor(actor.audit())
                    .target(AuditTarget::new("organization", org_id))
                    .org(org_id)
                    .metadata(serde_json::json!({
                        "domain": done.domain,
                        "method": method_label(&done.verification_method),
                    }));
                let event = super::console_audit::org_route_event(state, event).await;
                super::consents::record_event(state, event).await;
                Ok(Json(verified_body(&done)))
            }
            DomainVerifyResult::AlreadyVerified(done) => Ok(Json(verified_body(&done))),
            DomainVerifyResult::ClaimedElsewhere => Err(claimed_elsewhere()),
            DomainVerifyResult::NotFound => Err(not_found()),
        };
    }

    if let Err(e) = &outcome {
        // The probe error type carries no resolver text; log the kind, never return it.
        tracing::warn!(domain_id = %domain_id, error = %e, "domain verification probe failed");
    }
    let detail = pending_detail(&verification.verification_method, outcome);
    Ok(Json(serde_json::json!({
        "verified": false,
        "domain": verification.domain,
        "status": "pending_verification",
        "checked_at": Utc::now().to_rfc3339(),
        "detail": detail,
    })))
}

fn verified_body(v: &DomainVerification) -> serde_json::Value {
    serde_json::json!({
        "verified": true,
        "domain": v.domain,
        "status": "verified",
        "verified_at": v.verified_at.map(|t| t.to_rfc3339()),
    })
}

fn method_label(method: &VerificationMethod) -> &'static str {
    match method {
        VerificationMethod::DnsText => "dns_text",
        VerificationMethod::DnsCname => "dns_cname",
        VerificationMethod::HttpFile => "http_file",
    }
}

pub async fn list_domains(
    State(state): State<AppState>,
    axum::Extension(user_id): axum::Extension<Uuid>,
    Path(org_id): Path<Uuid>,
) -> Result<Json<Vec<DomainVerificationResponse>>, ApiError> {
    // Rows carry the verification tokens: admins only.
    require_domain_admin(&state, user_id, org_id).await?;
    let rows = state
        .storage
        .organizations()
        .list_domain_rows(org_id)
        .await?;

    let cname_zone = state.config.domain_verification.zone();
    let responses: Vec<_> = rows
        .into_iter()
        .map(|row| {
            let v = row.verification;
            let instructions = domain_instructions(
                &v.verification_method,
                &v.domain,
                &v.verification_token,
                cname_zone.as_deref(),
            );
            let cname_target = cname_target_for(
                &v.verification_method,
                &v.verification_token,
                cname_zone.as_deref(),
            );
            DomainVerificationResponse {
                id: v.id,
                domain: v.domain,
                verification_method: v.verification_method,
                verification_token: v.verification_token,
                // A domain governs only when it is verified and approved.
                approved: v.verified && row.approval.approved_at.is_some(),
                approved_at: row.approval.approved_at.map(|t| t.to_rfc3339()),
                enforced: row.approval.enforced,
                verified: v.verified,
                verified_at: v.verified_at.map(|t| t.to_rfc3339()),
                instructions,
                cname_target,
            }
        })
        .collect();

    Ok(Json(responses))
}

// ============================================================================
// Member Management Handlers
// ============================================================================

/// Who `POST /organizations/:org_id/members` adds: exactly one of a user id, an email or a phone.
enum MemberTarget {
    UserId(Uuid),
    Email(String),
    Phone(String),
}

impl AddMemberRequest {
    fn target(&self) -> Result<MemberTarget, ApiError> {
        match (&self.user_id, &self.email, &self.phone) {
            (Some(id), None, None) => Ok(MemberTarget::UserId(*id)),
            (None, Some(e), None) => Ok(MemberTarget::Email(e.clone())),
            (None, None, Some(p)) => Ok(MemberTarget::Phone(p.clone())),
            _ => Err(ApiError::from_code(
                ErrorCode::MemberTargetRequired,
                "Send exactly one of user_id, email or phone",
            )),
        }
    }
}

/// `POST /organizations/:org_id/members`
///
/// Adds a member by `user_id`, `email` or `phone`.
/// - A platform admin adding by user id, email or phone adds the account here: 200 with the
///   member, or 404 `user_not_found`.
/// - Anyone else adding by email or phone always creates an invitation (202, `{result:
///   "invited", invitation}`), whether or not an account exists, so the answer never says
///   whether the address belongs to someone. The invitee accepts it while signed in with that
///   address. It needs `roles` (template role names).
/// - Anyone else adding by `user_id` gets `202 {"result": "invited"}` and nothing more, whether
///   or not the id names an account: an account with an email address is sent an invitation to
///   it (the invitation shows the account id, never the address); an unknown, deleted,
///   phone-only or already-member account gets nothing. The same hourly invitation budget is
///   spent either way.
/// - `role: "owner"` is refused on every path (`use_transfer_ownership`).
/// - `roles` on any path also sets the member's organization roles.
pub async fn add_member(
    State(state): State<AppState>,
    axum::Extension(caller_id): axum::Extension<Uuid>,
    Path(org_id): Path<Uuid>,
    Json(req): Json<AddMemberRequest>,
) -> Result<Response, ApiError> {
    let target = req.target()?;
    let org_store = state.storage.organizations();
    crate::sso_binding::require_current_org(org_id)?;

    // M12: Only owners/admins (or a platform admin) can add members
    let platform_admin = is_platform_admin(&state, caller_id).await?;
    if !platform_admin {
        let caller_member =
            org_store
                .get_member(org_id, caller_id)
                .await?
                .ok_or(ApiError::from_code(
                    ErrorCode::NotAnOrganizationMember,
                    "Not a member of this organization",
                ))?;
        if !matches!(caller_member.role, MemberRole::Owner | MemberRole::Admin) {
            return Err(ApiError::from_code(
                ErrorCode::OwnerOrAdminRequired,
                "Only owners and admins can add members",
            ));
        }
    }

    let org = super::organizations::load_active_org(&state, org_id).await?;
    // A bound session never adds an owner or an admin (named roles are checked in the plan).
    crate::sso_binding::people_limits(
        &state,
        &crate::sso_binding::current_or_none(),
        &org,
        None,
        &[],
        req.role,
        &[],
    )
    .await?;

    let (kind, raw) = match target {
        MemberTarget::UserId(id) if !platform_admin => {
            return invite_account(&state, caller_id, org_id, id, &req).await;
        }
        MemberTarget::UserId(id) => {
            let user = state
                .storage
                .users()
                .get(id)
                .await?
                .ok_or(ApiError::from_code(
                    ErrorCode::UserNotFound,
                    "User not found",
                ))?;
            return add_user(&state, caller_id, org_id, user.id, &req).await;
        }
        MemberTarget::Email(raw) => (InviteeKind::Email, raw),
        MemberTarget::Phone(raw) => (InviteeKind::Phone, raw),
    };
    let identifier = super::organizations::normalize_identifier(kind, &raw).ok_or_else(|| {
        ApiError::from_code(
            ErrorCode::InvalidIdentifier,
            "Invalid email address or phone number",
        )
    })?;
    if !platform_admin {
        return invite_instead(&state, caller_id, org_id, kind, &raw, &req).await;
    }
    let found = match kind {
        InviteeKind::Email => state.storage.users().get_by_email(&identifier).await?,
        InviteeKind::Phone => state.storage.users().get_by_phone(&identifier).await?,
    };
    let user = found.ok_or(ApiError::from_code(
        ErrorCode::UserNotFound,
        "No account has that email address or phone number",
    ))?;
    add_user(&state, caller_id, org_id, user.id, &req).await
}

/// Add an existing account to the organization (the caller is already authorized).
async fn add_user(
    state: &AppState,
    caller_id: Uuid,
    org_id: Uuid,
    user_id: Uuid,
    req: &AddMemberRequest,
) -> Result<Response, ApiError> {
    refuse_owner_role(req)?;
    let org_store = state.storage.organizations();
    if org_store.get_member(org_id, user_id).await?.is_some() {
        return Err(ApiError::from_code(
            ErrorCode::UserIsAlreadyAMember,
            "User is already a member",
        ));
    }
    // Check the roles before the member exists, so a bad role name adds nobody.
    let role_ids =
        super::organizations::grantable_role_ids(state, caller_id, org_id, &req.roles).await?;

    let member = OrganizationMember::new(org_id, user_id, req.role.unwrap_or(MemberRole::Member));
    org_store.add_member(&member).await?;
    if !role_ids.is_empty() {
        org_store
            .set_member_roles(org_id, user_id, &role_ids, Some(caller_id))
            .await?;
    }
    audit_org_change(
        state,
        audit_key::ORGANIZATION_MEMBERSHIP_UPDATED,
        caller_id,
        org_id,
        "member_added",
        Some(user_id),
    )
    .await;

    let member = org_store
        .get_member(org_id, user_id)
        .await?
        .unwrap_or(member);
    Ok(Json(MemberResponse::from(member)).into_response())
}

/// Ownership moves only with `transfer-ownership`: adding or inviting someone as `owner` is
/// refused.
fn refuse_owner_role(req: &AddMemberRequest) -> Result<(), ApiError> {
    if matches!(req.role, Some(MemberRole::Owner)) {
        return Err(ApiError::from_code(
            ErrorCode::UseTransferOwnership,
            "Ownership moves with transfer-ownership, not an invitation",
        ));
    }
    Ok(())
}

/// The invitation plan for an add: `roles`, or `admin` for `role: "admin"` with no `roles`.
async fn add_plan(
    state: &AppState,
    caller_id: Uuid,
    org_id: Uuid,
    req: &AddMemberRequest,
) -> Result<super::organizations::InvitePlan, ApiError> {
    refuse_owner_role(req)?;
    let mut names = req.roles.clone();
    if names.is_empty() && matches!(req.role, Some(MemberRole::Admin)) {
        names.push("admin".to_string());
    }
    super::organizations::plan_invitations(state, caller_id, org_id, &[], &names).await
}

/// A caller who is not a platform admin adds by `user_id`: invite the account at its email
/// address, and answer `202 {"result":"invited"}` whatever the id names (see [`add_member`]).
/// Everything that could tell the answers apart is checked first (the role, the plan) or spent
/// the same way (the invitation budget); a pending invitation already there is the same
/// answer.
async fn invite_account(
    state: &AppState,
    caller_id: Uuid,
    org_id: Uuid,
    user_id: Uuid,
    req: &AddMemberRequest,
) -> Result<Response, ApiError> {
    use super::organizations::InviteFailure;
    let plan = add_plan(state, caller_id, org_id, req).await?;
    let user = state.storage.users().get(user_id).await?;
    let already_member = match &user {
        Some(u) => state
            .storage
            .organizations()
            .get_member(org_id, u.id)
            .await?
            .is_some(),
        None => false,
    };
    let invitable =
        user.filter(|u| !u.status.is_retired() && !u.is_phone_only() && !already_member);
    match invitable {
        Some(u) => {
            let outcome = super::organizations::issue_invitation_to(
                state,
                caller_id,
                &plan,
                InviteeKind::Email,
                &u.email,
                super::organizations::invitation_ttl(None)?,
                Some(u.id),
            )
            .await;
            match outcome {
                Ok(_) | Err(InviteFailure::AlreadyPending) => {}
                Err(e) => return Err(e.into_api()),
            }
        }
        None => {
            if !super::organizations::take_invitation_budget(state, org_id).await? {
                return Err(InviteFailure::RateLimited.into_api());
            }
        }
    }
    tracing::info!(user_id = %caller_id, org_id = %org_id, "Add by account id answered as an invitation");
    Ok((
        StatusCode::ACCEPTED,
        Json(serde_json::json!({ "result": "invited" })),
    )
        .into_response())
}

/// A caller who is not a platform admin adds by email or phone: send an invitation, the same
/// answer whether or not the address has an account.
async fn invite_instead(
    state: &AppState,
    caller_id: Uuid,
    org_id: Uuid,
    kind: InviteeKind,
    raw: &str,
    req: &AddMemberRequest,
) -> Result<Response, ApiError> {
    let plan = add_plan(state, caller_id, org_id, req).await?;
    let invitation = super::organizations::issue_invitation(
        state,
        caller_id,
        &plan,
        kind,
        raw,
        super::organizations::invitation_ttl(None)?,
    )
    .await
    .map_err(super::organizations::InviteFailure::into_api)?;
    Ok((
        StatusCode::ACCEPTED,
        Json(serde_json::json!({ "result": "invited", "invitation": invitation })),
    )
        .into_response())
}

pub async fn list_members(
    State(state): State<AppState>,
    axum::Extension(caller_id): axum::Extension<Uuid>,
    Path(org_id): Path<Uuid>,
) -> Result<Json<Vec<MemberResponse>>, ApiError> {
    // Members of the organization (and global admins) only; this used to answer any signed-in
    // user.
    let access = super::organizations::require_member(&state, caller_id, org_id).await?;
    let members = state
        .storage
        .organizations()
        .list_organization_members(org_id)
        .await?;
    let contacts: std::collections::HashMap<Uuid, _> = state
        .storage
        .organizations()
        .list_member_contacts(org_id)
        .await?
        .into_iter()
        .map(|c| (c.user_id, c))
        .collect();

    Ok(Json(
        members
            .into_iter()
            .map(|m| {
                let contact = contacts.get(&m.user_id);
                MemberResponse::from(m).with_contact(contact, access.is_admin)
            })
            .collect(),
    ))
}

pub async fn update_member_role(
    State(state): State<AppState>,
    axum::Extension(caller_id): axum::Extension<Uuid>,
    Path((org_id, user_id)): Path<(Uuid, Uuid)>,
    step_up: super::console_guard::StepUp,
    Json(role): Json<MemberRole>,
) -> Result<Json<MemberResponse>, ApiError> {
    let org_store = state.storage.organizations();
    crate::sso_binding::require_current_org(org_id)?;

    // M12: Only the owner (`organizations.owner_id`, not the `owner` member role) or a
    // platform admin can change roles.
    let org = super::organizations::load_active_org(&state, org_id).await?;
    // A bound session neither promotes to Admin or Owner nor changes an owner or an admin.
    crate::sso_binding::people_limits(
        &state,
        &crate::sso_binding::current_or_none(),
        &org,
        Some(user_id),
        &[],
        Some(role),
        &[],
    )
    .await?;
    if org.owner_id != caller_id && !is_platform_admin(&state, caller_id).await? {
        return Err(match org_store.get_member(org_id, caller_id).await? {
            Some(_) => ApiError::from_code(
                ErrorCode::OwnerRequired,
                "Only the owner can change member roles",
            ),
            None => ApiError::from_code(
                ErrorCode::NotAnOrganizationMember,
                "Not a member of this organization",
            ),
        });
    }
    // Ownership moves only with transfer-ownership: nobody is made an `owner` member here.
    if matches!(role, MemberRole::Owner) {
        return Err(ApiError::from_code(
            ErrorCode::UseTransferOwnership,
            "Ownership moves with transfer-ownership, not a role change",
        ));
    }
    // Demoting a co-owner: the owner, or a platform admin with a proof.
    if org.owner_id != user_id
        && super::organizations::holds_owner_seat(&state, org_id, user_id).await?
    {
        super::organizations::require_owner_authority(&state, caller_id, &org, &step_up).await?;
    }
    let mut member = org_store
        .get_member(org_id, user_id)
        .await?
        .ok_or(ApiError::from_code(
            ErrorCode::MemberNotFound,
            "Member not found",
        ))?;
    // The owner keeps the owner role until ownership is transferred.
    if org.owner_id == user_id {
        return Err(ApiError::from_code(
            ErrorCode::OwnerMustKeepOwnerRole,
            "The organization owner must keep the owner role. Transfer ownership first.",
        ));
    }

    // This route writes the legacy role text and knows nothing of custom roles. A person who
    // holds one with an administrative scope stays privileged whatever it is set to here, so a
    // demotion that left them so would be a lie: it goes through the member roles editor, where
    // taking such a role away has its own authority and proof.
    if !matches!(role, MemberRole::Admin)
        && state
            .storage
            .custom_roles()
            .holds_administrative(org_id, user_id)
            .await?
    {
        return Err(ApiError::from_code(
            ErrorCode::AdminCustomRolesHeld,
            "This person holds a custom role that manages the organization. Change their roles in \
             the member roles editor first",
        ));
    }

    member.role = role;

    org_store.update_member(&member).await?;
    audit_org_change(
        &state,
        audit_key::ORGANIZATION_MEMBERSHIP_UPDATED,
        caller_id,
        org_id,
        "member_role_changed",
        Some(user_id),
    )
    .await;

    Ok(Json(member.into()))
}

pub async fn remove_member(
    State(state): State<AppState>,
    axum::Extension(caller_id): axum::Extension<Uuid>,
    step_up: super::console_guard::StepUp,
    Path((org_id, user_id)): Path<(Uuid, Uuid)>,
) -> Result<StatusCode, ApiError> {
    // M12: Only owners/admins can remove members (and owners can't be removed)
    let org_store = state.storage.organizations();
    crate::sso_binding::require_current_org(org_id)?;
    if !is_platform_admin(&state, caller_id).await? {
        let caller_member =
            org_store
                .get_member(org_id, caller_id)
                .await?
                .ok_or(ApiError::from_code(
                    ErrorCode::NotAnOrganizationMember,
                    "Not a member of this organization",
                ))?;
        if !matches!(caller_member.role, MemberRole::Owner | MemberRole::Admin) {
            return Err(ApiError::from_code(
                ErrorCode::OwnerOrAdminRequired,
                "Only owners and admins can remove members",
            ));
        }
    }
    let org = super::organizations::load_active_org(&state, org_id).await?;
    // A bound session never removes an owner or an admin.
    crate::sso_binding::people_limits(
        &state,
        &crate::sso_binding::current_or_none(),
        &org,
        Some(user_id),
        &[],
        None,
        &[],
    )
    .await?;
    // A co-owner (an owner seat that is not `owner_id`) is removed only by the owner, or by a
    // platform admin with a proof; an org Admin cannot.
    if org.owner_id != user_id
        && super::organizations::holds_owner_seat(&state, org_id, user_id).await?
    {
        super::organizations::require_owner_authority(&state, caller_id, &org, &step_up).await?;
    }
    // The owner (`organizations.owner_id`) cannot be removed: one statement refuses that user,
    // so a concurrent transfer cannot leave an organization without its owner.
    match org_store
        .remove_member_unless_owner(org_id, user_id)
        .await?
    {
        RemoveOutcome::Removed => {}
        RemoveOutcome::IsOwner => {
            return Err(ApiError::from_code(
                ErrorCode::CannotRemoveTheOrganizationOwner,
                "Cannot remove the organization owner",
            ))
        }
        RemoveOutcome::NotMember => {
            return Err(ApiError::from_code(
                ErrorCode::MemberNotFound,
                "Member not found",
            ))
        }
    }
    audit_org_change(
        &state,
        audit_key::ORGANIZATION_MEMBERSHIP_UPDATED,
        caller_id,
        org_id,
        "member_removed",
        Some(user_id),
    )
    .await;

    Ok(StatusCode::NO_CONTENT)
}

// ============================================================================
// SSO Login Flow
// ============================================================================

/// `GET /sso/:org_slug/login`: start a sign-in through the organization's IdP, for callers that
/// navigate (the hosted page calls [`sso_start`] instead). Each protocol builds its own IdP URL
/// (`sso_saml::login`, `sso_oidc::login`); the shared parts are the launch gate, the
/// organization lookup, the state id, the binding cookie and everything after the IdP answers
/// (`sign_in`, then the handoff, [`handoff_redirect`]).
///
/// A browser navigation: a refusal (an unknown slug included) is a `303` to the hosted page with
/// a public code ([`refusal_redirect`]), never JSON.
pub async fn sso_login(
    State(state): State<AppState>,
    Path(org_slug): Path<String>,
    Query(query): Query<SsoLoginQuery>,
) -> Response {
    let flow_id = valid_flow_id(query.flow_id.as_deref());
    let started = begin(
        &state,
        &org_slug,
        Start {
            flow_id,
            login_hint: None,
            reauth: None,
            test: None,
        },
    )
    .await;
    started
        .and_then(|started| {
            let response = if started.cross_site {
                Redirect::temporary(&started.url)
            } else {
                Redirect::to(&started.url)
            }
            .into_response();
            with_cookie(response, &started.cookie)
        })
        .unwrap_or_else(|e| refusal_redirect(&e))
}

/// `POST /sso/:org_slug/start {flow_id, login_hint}`: the hosted page starts a sign-in (design
/// §A.1 step 1). The address is in a JSON body, so it never enters an access log. `200
/// {"redirect": "<IdP URL>"}` and the binding cookie; every refusal is a coded JSON error
/// (`503 sso_unavailable` with the launch gate off). A `flow_id` that does not match
/// `^[A-Za-z0-9_-]{16,64}$` or a `login_hint` that is not an address is ignored.
#[utoipa::path(
    post,
    path = "/sso/{org_slug}/start",
    tag = "Sign in",
    params(("org_slug" = String, Path, description = "The organization's slug")),
    operation_id = "sso_start",
    request_body = StartRequest,
    responses(
        (status = 200, description = "The identity provider URL to send the browser to (and the binding cookie)", body = crate::openapi::RedirectResponse),
        (status = 400, description = "Bad request", body = crate::openapi::ErrorBody),
        (status = 404, description = "No such organization", body = crate::openapi::ErrorBody),
        (status = 429, description = "Too many requests", body = crate::openapi::ErrorBody),
        (status = 503, description = "Single sign-on is unavailable", body = crate::openapi::ErrorBody)
    )
)]
pub async fn sso_start(
    State(state): State<AppState>,
    Path(org_slug): Path<String>,
    Json(req): Json<StartRequest>,
) -> Result<Response, ApiError> {
    let start = Start {
        flow_id: valid_flow_id(req.flow_id.as_deref()),
        login_hint: req.login_hint.as_deref().and_then(normalize_email),
        reauth: None,
        test: None,
    };
    let started = begin(&state, &org_slug, start).await?;
    started_response(started)
}

/// The answer of a start that returns JSON: `200 {"redirect": "<IdP URL>"}` and the binding
/// cookie.
pub(super) fn started_response(started: Started) -> Result<Response, ApiError> {
    with_cookie(
        Json(serde_json::json!({ "redirect": started.url })).into_response(),
        &started.cookie,
    )
}

#[derive(Debug, Deserialize, utoipa::ToSchema)]
#[schema(as = SsoStartRequest)]
pub struct StartRequest {
    #[serde(default)]
    pub flow_id: Option<String>,
    #[serde(default)]
    pub login_hint: Option<String>,
}

/// What a start carries to the protocol: the hosted page's `flow_id` and the address the person
/// typed, both already checked.
pub(super) struct Start {
    pub flow_id: Option<String>,
    pub login_hint: Option<String>,
    /// Set when the start is a bound session's re-authentication for a step-up
    /// (`sso_reauth`), not a sign-in: the IdP must ask again, and the callback signs nobody in.
    pub reauth: Option<super::sso_reauth::ReauthState>,
    /// Set when the start is an administrator's test of the draft or live connection
    /// (`sso_test`): the callback signs nobody in and stores a masked result.
    pub test: Option<super::sso_test::TestState>,
}

/// A started sign-in: where to send the browser, and the binding cookie that goes with it.
pub(super) struct Started {
    url: String,
    cookie: String,
    /// SAML: the IdP's answer is a cross-site POST, so the cookie is `SameSite=None`.
    cross_site: bool,
}

/// The launch gate (design §A): organization SSO signs people in only when
/// `ENTERPRISE_SSO_ENABLED` is on. Checked at the start and again where the IdP's answer
/// arrives, so an answer to a sign-in begun before the gate closed (or an IdP-initiated one)
/// signs nobody in either.
pub(super) fn require_enabled(state: &AppState) -> Result<(), ApiError> {
    if state.config.security.enterprise_sso_enabled {
        Ok(())
    } else {
        Err(ApiError::from_code(
            ErrorCode::SsoUnavailable,
            "Single sign-on is not available",
        ))
    }
}

async fn begin(state: &AppState, org_slug: &str, start: Start) -> Result<Started, ApiError> {
    require_enabled(state)?;
    let org = state
        .storage
        .organizations()
        .get_organization_by_slug(org_slug)
        .await?
        .ok_or(ApiError::from_code(
            ErrorCode::OrganizationNotFound,
            "Organization not found",
        ))?;
    // An anonymous start: it counts against the organization's rate and pending cap (the
    // re-authentication of a signed-in session enters at `begin_in_org` and does not).
    super::sso_capacity::admit_start(state, &org).await?;
    begin_in_org(state, org, start).await
}

/// [`begin`] for an organization already read (a re-authentication knows it from the session).
pub(super) async fn begin_in_org(
    state: &AppState,
    org: Organization,
    start: Start,
) -> Result<Started, ApiError> {
    require_enabled(state)?;
    super::organizations::require_active_for_sign_in(&org)?;

    let sso_config = org.sso_config.as_ref().ok_or(ApiError::from_code(
        ErrorCode::SsoNotConfigured,
        "SSO not configured",
    ))?;
    begin_with(state, &org, sso_config, start).await
}

/// Start the round trip against `sso_config`, which is the organization's live connection for a
/// sign-in and may be its draft for a test (`sso_test`). The caller has made every check: this
/// asks neither the launch gate nor whether there is a live connection.
pub(super) async fn begin_with(
    state: &AppState,
    org: &Organization,
    sso_config: &SsoConfig,
    start: Start,
) -> Result<Started, ApiError> {
    let state_id = generate_token();
    // The browser that starts the sign-in is the only one the callback accepts: it gets a
    // random token in a cookie, and the state row keeps only the token's hash.
    let browser_token = generate_token();
    let browser_hash = bind_hash(&browser_token);
    let (url, cross_site) = match sso_config {
        SsoConfig::Saml(config) => (
            super::sso_saml::login(state, org, config, start, state_id, browser_hash).await?,
            true,
        ),
        SsoConfig::Oidc(config) => (
            super::sso_oidc::login(state, org, config, start, state_id, browser_hash).await?,
            false,
        ),
    };
    Ok(Started {
        url,
        cookie: bind_cookie(state, &browser_token, BIND_COOKIE_SECS, cross_site),
        cross_site,
    })
}

// ============================================================================
// Browser binding of the SSO round trip (login CSRF)
// ============================================================================

/// The cookie that ties a callback to the browser that started the sign-in.
const BIND_COOKIE: &str = "lullaby_sso_bind";
/// As long as a login state lives.
const BIND_COOKIE_SECS: i64 = 600;
/// A token is 43 characters; anything longer is not ours.
const MAX_BIND_TOKEN_LEN: usize = 128;

/// SHA-256 of the cookie token, hex: what the state row stores.
pub(super) fn bind_hash(token: &str) -> String {
    hex::encode(Sha256::digest(token.as_bytes()))
}

/// `Secure` unless the service runs on plain http (local development).
fn bind_cookie(state: &AppState, value: &str, max_age: i64, cross_site: bool) -> String {
    // A SAML response is a cross-site POST from the IdP, and the browser sends the cookie on it
    // only as `SameSite=None`. The OIDC callback is a top-level GET, which `Lax` covers.
    format!(
        "{BIND_COOKIE}={value}; Path=/sso/; Max-Age={max_age}; HttpOnly; SameSite={}{}",
        if cross_site { "None" } else { "Lax" },
        if super::upstream::secure_cookies(state) {
            "; Secure"
        } else {
            ""
        }
    )
}

/// True when the request carries the binding cookie and its hash equals the one the state row
/// stored. A row with no hash never matches.
pub(super) fn browser_matches(headers: &HeaderMap, stored_hash: Option<&str>) -> bool {
    let (Some(stored), Some(token)) = (
        stored_hash,
        crate::cookies::cookie_value(headers, BIND_COOKIE)
            .filter(|t| !t.is_empty() && t.len() <= MAX_BIND_TOKEN_LEN),
    ) else {
        return false;
    };
    bool::from(bind_hash(&token).as_bytes().ct_eq(stored.as_bytes()))
}

/// The answer of a callback, whatever it was, with the binding cookie cleared: the state it
/// belonged to is spent.
pub(super) fn clear_bind_cookie(
    state: &AppState,
    result: Result<Response, ApiError>,
    cross_site: bool,
) -> Response {
    let mut response = result.unwrap_or_else(|e| refusal_redirect(&e));
    if let Ok(value) = HeaderValue::from_str(&bind_cookie(state, "", 0, cross_site)) {
        response.headers_mut().append(header::SET_COOKIE, value);
    }
    response
}

// ============================================================================
// Refusals of the browser navigations (login, ACS, OIDC callback)
// ============================================================================

/// Where a refused SSO navigation lands: the hosted page, which shows the text for the code.
const REFUSAL_PAGE: &str = "/sign-in/sso";

/// Public codes this design adds; each is its own public code.
/// The public codes of the design's first list, which other internal codes map to.
const DESIGN_PUBLIC_CODES: &[ErrorCode] = &[
    ErrorCode::SsoInvalidState,
    ErrorCode::SsoProviderError,
    ErrorCode::SsoNotConfigured,
    ErrorCode::SsoEmailMissing,
    ErrorCode::SsoDomainNotAllowed,
    ErrorCode::SsoEmailUnverified,
    ErrorCode::SsoMembershipSuspended,
    ErrorCode::SsoAccountInactive,
    ErrorCode::SsoNotMember,
];

const NEW_PUBLIC_CODES: &[ErrorCode] = &[
    ErrorCode::SsoUnavailable,
    ErrorCode::SsoNotProvisioned,
    ErrorCode::SsoDeprovisioned,
    ErrorCode::SsoLinkUnverified,
    ErrorCode::SsoLinkAmbiguous,
    ErrorCode::SsoLinkPaused,
    ErrorCode::SsoBusy,
    ErrorCode::IdpMfaRequired,
    ErrorCode::SsoSessionOrgBound,
    ErrorCode::InvalidHandoff,
    ErrorCode::InvalidProof,
    ErrorCode::ProofAttemptsExceeded,
    ErrorCode::ProofPendingExpired,
    ErrorCode::SsoRequired,
    ErrorCode::SsoFailed,
    ErrorCode::IdpReauthNotFresh,
];

/// The public code a browser is shown for an internal SSO error code. The
/// internal code, and the audit reason [`reject`] records, never leave the server.
pub(super) fn public_sso_code(internal: &str) -> ErrorCode {
    match internal {
        "invalid_or_expired_state"
        | "state_unknown"
        | "state_wrong_flow"
        | "state_wrong_organization"
        | "state_without_request"
        | "state_unknown_idp_initiated_disabled"
        | "browser_mismatch"
        | "code_missing"
        | "missing_authorization_code" => ErrorCode::SsoInvalidState,
        "idp_error"
        | "oidc_provider_error"
        | "exchange_failed"
        | "token_exchange_failed"
        | "id_token_invalid"
        | "id_token_validation_failed"
        | "nonce_mismatch"
        | "saml_validation_failed"
        | "verification_failed"
        | "response_too_large"
        | "unsolicited_with_request_id"
        | "assertion_replayed"
        | "saml_assertion_replayed" => ErrorCode::SsoProviderError,
        "oidc_provider_unavailable"
        | "replay_guard_unavailable"
        | "service_unavailable"
        | "temporarily_unavailable"
        | "storage_error" => ErrorCode::SsoUnavailable,
        // `invalid_redirect_uri` is the code of the error whose audit reason is
        // `redirect_uri_invalid` (`check_login_target`).
        "saml_not_configured"
        | "oidc_not_configured"
        | "sso_not_configured"
        | "saml_config_invalid"
        | "saml_certificate_expired"
        | "redirect_uri_invalid"
        | "invalid_redirect_uri"
        | "saml_idp_initiated_disabled"
        | "idp_initiated_disabled"
        | "saml_idp_initiated_unavailable"
        | "idp_initiated_client_unavailable"
        | "organization_not_found"
        | "invalid_organization"
        | "sso_config_not_found" => ErrorCode::SsoNotConfigured,
        "email_missing" | "saml_email_missing" | "oidc_email_missing" | "sso_subject_missing" => {
            ErrorCode::SsoEmailMissing
        }
        "sso_domain_not_allowed" | "domain_not_allowed" | "no_verified_domains" => {
            ErrorCode::SsoDomainNotAllowed
        }
        "sso_email_unverified" | "email_unverified" => ErrorCode::SsoEmailUnverified,
        "membership_suspended" => ErrorCode::SsoMembershipSuspended,
        "account_not_active" => ErrorCode::SsoAccountInactive,
        "user_is_not_a_member"
        | "user_not_found_and_auto"
        | "target_not_a_member"
        | "auto_provisioning_disabled" => ErrorCode::SsoNotMember,
        // A public code maps to itself, so a refusal that already carries one (`From<Refusal>`)
        // keeps it.
        other => NEW_PUBLIC_CODES
            .iter()
            .chain(DESIGN_PUBLIC_CODES)
            .find(|code| code.as_str() == other)
            .copied()
            .unwrap_or(ErrorCode::SsoFailed),
    }
}

/// A refused SSO navigation: `303 /sign-in/sso#e=<public code>`. The code is in the fragment,
/// so it never reaches an access log; the body is empty.
pub(super) fn refusal_redirect(err: &ApiError) -> Response {
    let code = public_sso_code(err.code()).as_str();
    Redirect::to(&format!("{REFUSAL_PAGE}#e={code}")).into_response()
}

// ============================================================================
// SSO Helper Functions
// ============================================================================

/// A user who has signed in through the organization's IdP.
pub(super) struct SignedIn {
    pub user: User,
    /// This sign-in created the account.
    pub new_account: bool,
    /// The secret of the handoff, for the page's URL fragment ([`handoff_redirect`]).
    pub handoff_secret: String,
    /// The token of the handoff's browser cookie.
    pub browser_token: String,
}

/// Record a finished SSO sign-in the way `upstream.rs` records an upstream one, through
/// `login::fire_login_events_with`: one login-history row, one `Interaction.SignIn.Submit`
/// event carrying `{channel: "sso", provider, organization_id}`, and the new-IP and new-device
/// alert emails. The first sign-in of an account this sign-in created sends no alert. Returns
/// whether an alert email was queued.
pub(super) async fn record_sso_sign_in(
    state: &AppState,
    org: &Organization,
    headers: &HeaderMap,
    provider: &'static str,
    signed_in: &SignedIn,
    client_id: Option<&str>,
) -> bool {
    let ip = super::login::extract_ip(headers);
    let ua = super::login::extract_ua(headers);
    let mut metadata = serde_json::Map::new();
    metadata.insert("channel".to_string(), "sso".into());
    metadata.insert("provider".to_string(), provider.into());
    metadata.insert("organization_id".to_string(), org.id.to_string().into());
    super::login::fire_login_events_with(
        state,
        &signed_in.user,
        super::login::LoginEvent {
            ip: &ip,
            ua: &ua,
            method: lullaby_common::LoginMethod::Sso,
            client_id,
            app_source: None,
            metadata: Some(metadata),
            new_account: signed_in.new_account,
            adaptive_reason: None,
            unchallenged: false,
        },
    )
    .await
}

// ============================================================================
// The handoff: how a finished sign-in reaches the browser
// ============================================================================

/// The cookie that ties the handoff to the browser the callback answered.
pub(super) const HANDOFF_COOKIE: &str = "lullaby_sso_handoff";
/// The hosted page that picks the handoff up (`SsoFinish`); the secret rides in the fragment.
pub(super) const HANDOFF_PAGE: &str = "/sign-in/sso";

/// `Set-Cookie` of the handoff's browser token: `HttpOnly`, for the handoff route only, and as
/// short as the handoff. `Lax` is enough: the page is a same-site navigation and its `fetch`
/// is same-origin. `Secure` unless the service runs on plain http (local development).
pub(super) fn handoff_cookie(state: &AppState, value: &str, max_age: i64) -> String {
    format!(
        "{HANDOFF_COOKIE}={value}; Path=/sso/; Max-Age={max_age}; HttpOnly; SameSite=Lax{}",
        if super::upstream::secure_cookies(state) {
            "; Secure"
        } else {
            ""
        }
    )
}

/// The answer of a finished sign-in: `303 /sign-in/sso#h=<secret>` and the browser token in its
/// cookie. The secret is in the fragment, so it never reaches an access log or a `Referer`; 303,
/// not 307, because the SAML ACS answers a POST.
pub(super) fn handoff_redirect(
    state: &AppState,
    signed_in: &SignedIn,
) -> Result<Response, ApiError> {
    let response =
        Redirect::to(&format!("{HANDOFF_PAGE}#h={}", signed_in.handoff_secret)).into_response();
    with_cookie(
        response,
        &handoff_cookie(
            state,
            &signed_in.browser_token,
            super::sso_flow::HANDOFF_TTL_SECS,
        ),
    )
}

/// The hosted page that asks for the first-link proof (`SsoConfirm`); the pending link's secret
/// rides in the fragment.
const CONFIRM_PAGE: &str = "/sign-in/sso-confirm";

/// The answer of a sign-in that needs the person to prove the account:
/// `303 /sign-in/sso-confirm#p=<secret>` and the browser token in its cookie, which lives as long
/// as the pending link (ten minutes). The secret is in the fragment for the same reason as the
/// handoff's.
pub(super) fn pending_redirect(
    state: &AppState,
    pending: &super::sso_flow::PendingLink,
) -> Result<Response, ApiError> {
    let response = Redirect::to(&format!("{CONFIRM_PAGE}#p={}", pending.secret)).into_response();
    with_cookie(
        response,
        &handoff_cookie(state, &pending.browser_token, PENDING_COOKIE_SECS),
    )
}

/// The pending link's life, which is also the browser cookie's.
pub(super) const PENDING_COOKIE_SECS: i64 = lullaby_storage::PENDING_TTL_SECS;

/// A `flow_id` as the hosted page makes it: 16 to 64 of `A-Za-z0-9_-`. Anything
/// else is ignored, never an error.
pub(super) fn valid_flow_id(raw: Option<&str>) -> Option<String> {
    raw.filter(|id| {
        (16..=64).contains(&id.len())
            && id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    })
    .map(str::to_string)
}

// ============================================================================
// Helper Functions
// ============================================================================

pub(super) fn generate_token() -> String {
    use rand::rngs::OsRng;
    use rand::Rng;
    let bytes: [u8; 32] = OsRng.gen();
    base64::Engine::encode(&base64::engine::general_purpose::URL_SAFE_NO_PAD, bytes)
}

// ============================================================================
// Shared by the SAML and OIDC sign-in
// ============================================================================

/// The public base URL of this service: `jwt.issuer`, without a trailing slash.
pub(super) fn base_url(state: &AppState) -> &str {
    state.config.jwt.issuer.trim_end_matches('/')
}

/// A platform admin acting on an organization by that power, as the console does (not as its
/// owner or one of its active admins), spends a step-up proof for `purpose`. Anyone else spends
/// none: an owner or admin acts as themself, and a caller with neither is refused by the
/// handler's own check.
pub(super) async fn require_proof_when_acting_by_power(
    state: &AppState,
    user_id: Uuid,
    org_id: Uuid,
    step_up: &super::console_guard::StepUp,
    purpose: super::console_guard::ConsolePurpose,
) -> Result<(), ApiError> {
    let org_store = state.storage.organizations();
    let owner = org_store
        .get_organization(org_id)
        .await?
        .is_some_and(|o| o.owner_id == user_id);
    let member_admin = org_store
        .get_member(org_id, user_id)
        .await?
        .is_some_and(|m| {
            m.status == MemberStatus::Active
                && matches!(m.role, MemberRole::Owner | MemberRole::Admin)
        });
    if !owner && !member_admin && is_platform_admin(state, user_id).await? {
        step_up.require(state, purpose).await?;
    }
    Ok(())
}

/// The caller must be an owner or admin of the organization; returns the organization.
pub(super) async fn require_org_admin(
    state: &AppState,
    user_id: Uuid,
    org_id: Uuid,
) -> Result<Organization, ApiError> {
    crate::sso_binding::require_current_org(org_id)?;
    let org_store = state.storage.organizations();
    if !is_platform_admin(state, user_id).await? {
        let member = org_store
            .get_member(org_id, user_id)
            .await?
            .ok_or(ApiError::from_code(
                ErrorCode::NotAnOrganizationMember,
                "Not a member of this organization",
            ))?;
        if !matches!(member.role, MemberRole::Owner | MemberRole::Admin) {
            return Err(ApiError::from_code(
                ErrorCode::OwnerOrAdminRequired,
                "Only owners and admins can configure SSO",
            ));
        }
    }
    org_store
        .get_organization(org_id)
        .await?
        .ok_or(ApiError::from_code(
            ErrorCode::OrganizationNotFound,
            "Organization not found",
        ))
}

/// A sign-in that names a redirect URI must name a registered client and one of its URIs,
/// exactly; one that names only a client must name a registered client.
pub(super) async fn check_login_target(
    state: &AppState,
    client_id: Option<&str>,
    redirect_uri: Option<&str>,
) -> Result<(), ApiError> {
    let invalid = || {
        ApiError::from_code(
            ErrorCode::InvalidRedirectUri,
            "Invalid client or redirect_uri",
        )
    };
    let (client_id, redirect_uri) = match (client_id, redirect_uri) {
        (None, None) => return Ok(()),
        (Some(c), r) => (c, r),
        (None, Some(_)) => return Err(invalid()),
    };
    let client = state
        .storage
        .clients()
        .get(client_id)
        .await?
        .ok_or_else(invalid)?;
    match redirect_uri {
        Some(uri) if !client.redirect_uris.iter().any(|r| r == uri) => Err(invalid()),
        _ => Ok(()),
    }
}

/// Lower-cased, trimmed address with one `@` and something on both sides.
pub(super) fn normalize_email(raw: &str) -> Option<String> {
    let email = raw.trim().to_lowercase();
    let (local, domain) = email.split_once('@')?;
    let ok = !local.is_empty()
        && !domain.is_empty()
        && !domain.contains('@')
        && email.len() <= 254
        && !email.chars().any(|c| c.is_whitespace() || c.is_control());
    ok.then_some(email)
}

/// Audit a refused SSO sign-in and hand back the error to return: an
/// `Interaction.SignIn.Submit` event with `result = error`, the organization id, the method
/// (`saml` or `oidc`), a short reason code and, when given, one more metadata field (a hash,
/// never a value). Never the e-mail address, a token, a code or an assertion.
pub(super) async fn reject(
    state: &AppState,
    headers: &HeaderMap,
    org_id: Uuid,
    method: &'static str,
    reason: &'static str,
    extra: Option<(&'static str, String)>,
    err: ApiError,
) -> ApiError {
    let extra = extra.map(|(key, value)| (key, serde_json::json!(value)));
    reject_with(state, headers, org_id, method, reason, extra, err).await
}

/// [`reject`] with one more metadata field of any JSON shape (the refused algorithms of an
/// encrypted assertion: fixed identifiers, never a value the person typed).
pub(super) async fn reject_with(
    state: &AppState,
    headers: &HeaderMap,
    org_id: Uuid,
    method: &'static str,
    reason: &'static str,
    extra: Option<(&'static str, serde_json::Value)>,
    err: ApiError,
) -> ApiError {
    let mut metadata = serde_json::json!({ "method": method, "reason": reason });
    if let (Some((key, value)), Some(map)) = (extra, metadata.as_object_mut()) {
        map.insert(key.into(), value);
    }
    let event = AuditEvent::new(audit_key::INTERACTION_SIGN_IN_SUBMIT)
        .org(org_id)
        .context_from(None, None, super::consents::request_id(headers).as_deref())
        .error(reason)
        .metadata(metadata);
    super::consents::record_event(state, event).await;
    tracing::warn!(org_id = %org_id, method, reason, "SSO sign-in refused");
    err
}

#[cfg(test)]
mod refusal_tests {
    use axum::http::{header, StatusCode};

    use super::{public_sso_code, refusal_redirect, NEW_PUBLIC_CODES};
    use crate::error::{ApiError, ErrorCode};

    #[test]
    fn internal_codes_map_to_the_public_codes_of_the_design() {
        for (internal, public) in [
            ("invalid_or_expired_state", "sso_invalid_state"),
            ("missing_authorization_code", "sso_invalid_state"),
            ("id_token_validation_failed", "sso_provider_error"),
            ("token_exchange_failed", "sso_provider_error"),
            ("saml_validation_failed", "sso_provider_error"),
            ("saml_assertion_replayed", "sso_provider_error"),
            ("oidc_provider_error", "sso_provider_error"),
            ("oidc_provider_unavailable", "sso_unavailable"),
            ("service_unavailable", "sso_unavailable"),
            ("temporarily_unavailable", "sso_unavailable"),
            ("sso_config_not_found", "sso_not_configured"),
            ("organization_not_found", "sso_not_configured"),
            ("sso_not_configured", "sso_not_configured"),
            ("saml_idp_initiated_disabled", "sso_not_configured"),
            ("invalid_redirect_uri", "sso_not_configured"),
            ("saml_email_missing", "sso_email_missing"),
            ("oidc_email_missing", "sso_email_missing"),
            ("sso_subject_missing", "sso_email_missing"),
            ("sso_domain_not_allowed", "sso_domain_not_allowed"),
            ("sso_email_unverified", "sso_email_unverified"),
            ("membership_suspended", "sso_membership_suspended"),
            ("account_not_active", "sso_account_inactive"),
            ("user_is_not_a_member", "sso_not_member"),
            ("user_not_found_and_auto", "sso_not_member"),
        ] {
            assert_eq!(public_sso_code(internal).as_str(), public, "{internal}");
        }
    }

    #[test]
    fn new_codes_are_their_own_public_code_and_anything_else_is_sso_failed() {
        for code in NEW_PUBLIC_CODES.iter().chain(super::DESIGN_PUBLIC_CODES) {
            assert_eq!(public_sso_code(code.as_str()), *code);
        }
        for internal in ["internal_error", "validation_failed", "", "SSO_BUSY"] {
            assert_eq!(
                public_sso_code(internal),
                ErrorCode::SsoFailed,
                "{internal:?}"
            );
        }
    }

    #[tokio::test]
    async fn a_refusal_is_a_303_to_the_hosted_page_with_an_empty_body() {
        let res = refusal_redirect(&ApiError::from_code(
            ErrorCode::SsoDomainNotAllowed,
            "This e-mail domain is not allowed for this organization",
        ));
        assert_eq!(res.status(), StatusCode::SEE_OTHER);
        assert_eq!(
            res.headers()
                .get(header::LOCATION)
                .and_then(|v| v.to_str().ok()),
            Some("/sign-in/sso#e=sso_domain_not_allowed")
        );
        let body = axum::body::to_bytes(res.into_body(), usize::MAX)
            .await
            .expect("body");
        assert!(body.is_empty());
    }
}

#[cfg(test)]
mod mask_tests {
    use super::{mask_email, mask_phone};

    #[test]
    fn email_keeps_the_first_character_and_the_domain() {
        assert_eq!(mask_email("asha.rao@acme.in"), "a***@acme.in");
        assert_eq!(mask_email("x@y.io"), "x***@y.io");
        assert_eq!(mask_email("Émile@example.fr"), "É***@example.fr");
        for odd in ["", "no-at-sign", "@", "trailing@"] {
            assert_eq!(mask_email(odd), "***", "{odd}");
        }
        assert_eq!(mask_email("@acme.in"), "***@acme.in");
    }

    #[test]
    fn phone_keeps_only_the_last_four_digits() {
        assert_eq!(mask_phone("+919876543210"), "***3210");
        assert_eq!(mask_phone("+91 98765-43210"), "***3210");
        assert_eq!(mask_phone("123"), "***");
        assert_eq!(mask_phone(""), "***");
    }
}

#[cfg(test)]
mod binding_tests {
    //! The binding cookie's attributes and the check against the stored hash. No database.

    use axum::http::{header, HeaderMap, HeaderValue};

    use super::*;
    use crate::test_support::test_state_with;

    #[tokio::test]
    async fn the_cookie_is_secure_on_https_and_cross_site_only_for_saml() {
        let https = test_state_with(|c| c.jwt.issuer = "https://id.example.test".into()).await;
        let http = test_state_with(|c| c.jwt.issuer = "http://localhost:3005".into()).await;

        let saml = bind_cookie(&https, "tok", 600, true);
        assert_eq!(
            saml,
            "lullaby_sso_bind=tok; Path=/sso/; Max-Age=600; HttpOnly; SameSite=None; Secure"
        );
        let oidc = bind_cookie(&https, "tok", 600, false);
        assert_eq!(
            oidc,
            "lullaby_sso_bind=tok; Path=/sso/; Max-Age=600; HttpOnly; SameSite=Lax; Secure"
        );
        // Plain http (local development) is the only case without `Secure`.
        let local = bind_cookie(&http, "tok", 600, true);
        assert!(!local.contains("Secure"), "{local}");
        let cleared = bind_cookie(&https, "", 0, true);
        assert!(cleared.starts_with("lullaby_sso_bind=; Path=/sso/; Max-Age=0;"));
    }

    #[test]
    fn a_browser_matches_only_with_the_token_whose_hash_is_stored() {
        let stored = bind_hash("the-token");
        let with = |cookie: &str| {
            let mut h = HeaderMap::new();
            h.insert(header::COOKIE, HeaderValue::from_str(cookie).unwrap());
            h
        };
        assert!(browser_matches(
            &with("a=b; lullaby_sso_bind=the-token; c=d"),
            Some(&stored)
        ));
        assert!(!browser_matches(
            &with("lullaby_sso_bind=other"),
            Some(&stored)
        ));
        assert!(!browser_matches(&with("lullaby_sso_bind="), Some(&stored)));
        assert!(!browser_matches(&with("x=the-token"), Some(&stored)));
        assert!(!browser_matches(&HeaderMap::new(), Some(&stored)));
        // No stored hash: nothing matches.
        assert!(!browser_matches(&with("lullaby_sso_bind=the-token"), None));
        // The stored hash itself is not a credential.
        assert!(!browser_matches(
            &with(&format!("lullaby_sso_bind={stored}")),
            Some(&stored)
        ));
        // An oversized value is not hashed at all.
        let long = "a".repeat(MAX_BIND_TOKEN_LEN + 1);
        assert!(!browser_matches(
            &with(&format!("lullaby_sso_bind={long}")),
            Some(&bind_hash(&long))
        ));
    }
}

#[cfg(test)]
mod alert_tests {
    //! `record_sso_sign_in` and whether it queues an alert e-mail. DB-backed: skipped (returns
    //! at once) without `LULLABY_TEST_DATABASE_URL`. The e-mail service cannot be observed, so
    //! the return value of the shared helper is what is asserted.

    use axum::http::{HeaderMap, HeaderValue};

    use super::*;
    use crate::test_support::{test_database_url, test_state_with};

    fn from(ip: &str) -> HeaderMap {
        let mut h = HeaderMap::new();
        // Handlers read the address the client-ip middleware resolved.
        h.insert(
            crate::client_ip::CLIENT_IP_HEADER,
            HeaderValue::from_str(ip).unwrap(),
        );
        h.insert(
            header::USER_AGENT,
            HeaderValue::from_static("Safari/605.1.15"),
        );
        h
    }

    fn signed_in(user: &User, new_account: bool) -> SignedIn {
        SignedIn {
            user: user.clone(),
            new_account,
            handoff_secret: String::new(),
            browser_token: String::new(),
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_new_account_gets_no_alert_and_a_new_device_does() {
        if test_database_url().is_none() {
            return;
        }
        let state = test_state_with(|c| c.security.detect_suspicious_logins = true).await;
        let org = Organization::new("A".into(), "alert-org".into(), Uuid::new_v4());
        let mut user = User::new(
            format!("alert-{}@example.invalid", Uuid::new_v4()),
            String::new(),
        );
        user.security_alerts.new_device_login = true;
        state.storage.users().create(&user).await.unwrap();
        let (home, away) = (
            format!(
                "10.{}.{}.{}",
                rand::random::<u8>(),
                rand::random::<u8>(),
                rand::random::<u8>()
            ),
            format!(
                "10.{}.{}.{}",
                rand::random::<u8>(),
                rand::random::<u8>(),
                rand::random::<u8>()
            ),
        );
        let record = |user: &User, ip: &str, new_account: bool| {
            let (state, org, user, headers) = (state.clone(), org.clone(), user.clone(), from(ip));
            async move {
                record_sso_sign_in(
                    &state,
                    &org,
                    &headers,
                    "oidc",
                    &signed_in(&user, new_account),
                    None,
                )
                .await
            }
        };

        // The alert preference is on, and still the sign-in that made the account sends nothing.
        assert!(
            !record(&user, &home, true).await,
            "the first sign-in alerted"
        );

        // Preference off: an alert means a device the account has not used.
        user.security_alerts.new_device_login = false;
        state.storage.users().update(&user).await.unwrap();
        assert!(!record(&user, &home, false).await, "a known device alerted");
        assert!(
            record(&user, &away, false).await,
            "a new device did not alert"
        );
        assert!(
            !record(&user, &away, false).await,
            "the new device alerted twice"
        );

        // Preference on: a known device still sends nothing (it used to alert on every sign-in).
        user.security_alerts.new_device_login = true;
        state.storage.users().update(&user).await.unwrap();
        assert!(!record(&user, &home, false).await, "a known device alerted");

        let _ = state.storage.users().delete(user.id).await;
    }
}

#[cfg(test)]
mod hook_tests {
    //! DB-backed: skipped (returns at once) without `LULLABY_TEST_DATABASE_URL`.

    use axum::http::Method;
    use lullaby_common::webhook::HookEvent;
    use lullaby_common::{User, UserRole};
    use serde_json::json;

    use super::*;
    use crate::handlers::phone::hook_tests::{fired_by, subscribe};
    use crate::handlers::sign_in_experience::tests::authed;
    use crate::test_support::{app_for, test_database_url, test_state};

    #[tokio::test(flavor = "multi_thread")]
    async fn creating_and_updating_an_organization_queue_their_hooks() {
        if test_database_url().is_none() {
            return;
        }
        let state = test_state().await;
        let app = app_for(state.clone()).await;
        let hook = subscribe(
            &state,
            &[
                HookEvent::OrganizationCreated,
                HookEvent::OrganizationDataUpdated,
            ],
        )
        .await;
        let mut user = User::new(
            format!("orghook-{}@example.invalid", Uuid::new_v4()),
            String::new(),
        );
        user.role = UserRole::User;
        user.email_verified = true;
        state.storage.users().create(&user).await.unwrap();
        let token = state
            .jwt_service
            .create_access_token(user.id, &user.email, None)
            .unwrap();

        let slug = format!("orghook-{}", Uuid::new_v4().simple());
        let res = authed(
            &app,
            Method::POST,
            "/organizations",
            &token,
            Some(&json!({"name": "Hook Org", "slug": slug})),
        )
        .await;
        assert_eq!(res.status, StatusCode::OK, "{}", res.text());
        let org_id: Uuid = res.json()["id"].as_str().unwrap().parse().unwrap();

        let rows = |state: AppState| async move {
            state
                .storage
                .audit()
                .list_events(&lullaby_storage::audit::AuditEventFilter {
                    organization_id: Some(org_id),
                    key_prefix: Some("Organization.".to_string()),
                    limit: 100,
                    ..Default::default()
                })
                .await
                .unwrap()
                .events
        };
        let created = rows(state.clone()).await;
        assert_eq!(created.len(), 1);
        assert_eq!(created[0].key, "Organization.Created");
        assert_eq!(created[0].actor.as_ref().unwrap().id, user.id.to_string());
        assert_eq!(created[0].targets[0].id, org_id.to_string());
        let ids: Vec<Uuid> = created.iter().map(|e| e.id).collect();
        assert_eq!(
            fired_by(&state, hook, &ids).await,
            vec!["Organization.Created"]
        );

        let res = authed(
            &app,
            Method::PUT,
            &format!("/organizations/{org_id}"),
            &token,
            Some(&json!({"name": "Hook Org Renamed"})),
        )
        .await;
        assert_eq!(res.status, StatusCode::OK, "{}", res.text());
        let all = rows(state.clone()).await;
        assert_eq!(all.len(), 2);
        let updated: Vec<Uuid> = all
            .iter()
            .filter(|e| e.key == "Organization.Data.Updated")
            .map(|e| e.id)
            .collect();
        assert_eq!(updated.len(), 1);
        assert_eq!(
            fired_by(&state, hook, &updated).await,
            vec!["Organization.Data.Updated"]
        );
        // Names are not in the audit row (ids only).
        assert!(!serde_json::to_string(&all).unwrap().contains("Hook Org"));

        let _ = state.storage.webhooks().delete(hook).await;
        let _ = state
            .storage
            .organizations()
            .delete_organization(org_id)
            .await;
        let _ = state.storage.users().delete(user.id).await;
    }
}
