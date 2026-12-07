//! Branding in the console. All under `/admin` (`admin_middleware`, the browser session),
//! console Admin role.
//!
//! - `GET    /admin/branding`: the deployment's saved branding and text overrides, what
//!   `[branding]` gives underneath, the resolved brand, contrast warnings, every text key with its
//!   default, and the fonts.
//! - `PUT    /admin/branding` `{settings, texts}`: replace them. Step-up
//!   (`console_branding_change`): it changes what every sign-in page shows and says.
//! - `DELETE /admin/branding`: back to `[branding]` and the defaults. Step-up.
//! - `GET    /admin/clients/:client_id/branding`: an app's own branding, what it inherits, and
//!   the result.
//! - `PUT    /admin/clients/:client_id/branding` `{settings}`, `DELETE` (inherit everything).
//!   Step-up.
//! - `GET    /admin/branding/assets`, `POST /admin/branding/assets` (the file's bytes as the
//!   body), `DELETE /admin/branding/assets/:id` (refused while any branding names it).
//!
//! Every change takes effect at once on this instance and within ten seconds on the others.
//! Audit: `Branding.Updated` / `Branding.Reset` / `Branding.App.Updated` / `Branding.App.Reset`
//! (changed field names and text keys, never values), `Branding.Asset.Uploaded` / `Deleted`.

use axum::{
    body::Bytes,
    extract::{rejection::JsonRejection, Path, State},
    http::{HeaderMap, StatusCode},
    Extension, Json,
};
use chrono::{DateTime, Utc};
use lullaby_common::audit::{key as audit_key, AuditActor, AuditEvent, AuditTarget};
use lullaby_common::branding::texts::{check_texts, text_keys, TextKey, Texts};
use lullaby_common::branding::{
    check_product_name, contrast_gate, contrast_warnings, css, AppLayer, BrandLook, BrandProblem,
    BrandSettings, ContrastWarning, Font, GateProblem, ResolvedBrand, LOOK_FIELDS,
};
use lullaby_storage::branding::{AssetMeta, NewAsset, StoredBrand};
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use uuid::Uuid;

use super::console_audit;
use crate::branding_runtime;
use crate::error::{ApiError, ErrorCode};
use crate::AppState;

pub(super) fn invalid(problems: Vec<BrandProblem>) -> ApiError {
    let message = problems
        .first()
        .map(|p| format!("{}: {}", p.field, p.message))
        .unwrap_or_else(|| "The branding is not valid".to_string());
    ApiError::from_code(ErrorCode::InvalidBranding, message).with_field("problems", json!(problems))
}

/// The save-time contrast gate refused the brand: each pair that failed, its ratio, and for a page colour the nearest
/// one that passes.
pub(super) fn gate_refusal(problems: Vec<GateProblem>) -> ApiError {
    let message = problems
        .first()
        .map(|p| format!("{}: {}", p.field, p.message))
        .unwrap_or_else(|| "The colours do not reach the contrast text needs".to_string());
    ApiError::from_code(ErrorCode::ContrastTooLow, message).with_field("problems", json!(problems))
}

/// Ready a layer for saving: run the contrast gate on `resolved` (the brand with this layer on top), keep the scales
/// generated for it, and check its custom CSS against the part contract. A layer saved under contract 1 keeps
/// working with warnings; one whose CSS passes contract 2 moves to it, and from then on a selector outside the
/// parts, or hiding the security text, is refused.
pub(super) fn prepare_layer(
    settings: &mut BrandSettings,
    resolved: &ResolvedBrand,
    previous_contract: Option<u32>,
) -> Result<(), ApiError> {
    let gate = contrast_gate(resolved);
    if !gate.is_empty() {
        return Err(gate_refusal(gate));
    }
    settings.scales = Some(resolved.stored_scales());
    let contract = previous_contract.unwrap_or(1);
    settings.contract_version = Some(match set_css(settings) {
        None => contract.max(1),
        Some(css_text) => {
            let report = css::check_parts(&css_text, contract);
            if !report.refused.is_empty() {
                return Err(css_refusal(report.refused));
            }
            if css::check_parts(&css_text, css::CONTRACT_VERSION)
                .refused
                .is_empty()
            {
                css::CONTRACT_VERSION
            } else {
                contract
            }
        }
    });
    Ok(())
}

fn set_css(settings: &BrandSettings) -> Option<String> {
    settings
        .look
        .custom_css
        .as_ref()
        .filter(|c| !c.trim().is_empty())
        .cloned()
}

fn css_refusal(issues: Vec<css::CssIssue>) -> ApiError {
    let message = issues
        .first()
        .map(|i| format!("custom_css line {}: {}", i.line, i.message))
        .unwrap_or_else(|| "The custom CSS is not valid".to_string());
    ApiError::from_code(ErrorCode::InvalidBranding, message).with_field("css_issues", json!(issues))
}

/// What the part contract says about a layer's saved CSS: the rules it refuses under the layer's own contract
/// (none, or it would not have been saved) and the warnings the console lists with their replacement parts.
pub(super) fn css_warnings(settings: &BrandSettings) -> Vec<css::CssIssue> {
    match set_css(settings) {
        None => Vec::new(),
        Some(c) => {
            let r = css::check_parts(&c, 1);
            r.warnings
                .into_iter()
                .chain(r.refused)
                .chain(crate::deprecation::css_issues(
                    lullaby_common::deprecation::Registry::embedded(),
                    &c,
                ))
                .collect()
        }
    }
}

/// A brand before it is saved, as the console's preview shows it.
#[derive(Debug, Serialize)]
pub struct BrandPreview {
    pub resolved: ResolvedBrand,
    pub warnings: Vec<ContrastWarning>,
    /// What saving would refuse for contrast (empty: it passes).
    pub gate: Vec<GateProblem>,
    pub css_warnings: Vec<css::CssIssue>,
    /// What saving would refuse in the custom CSS under the layer's contract.
    pub css_refused: Vec<css::CssIssue>,
}

fn preview_of(
    resolved: ResolvedBrand,
    settings: &BrandSettings,
    contract: Option<u32>,
) -> BrandPreview {
    let mut report = set_css(settings)
        .map(|c| css::check_parts(&c, contract.unwrap_or(1)))
        .unwrap_or_default();
    // A deprecated name still works, so it only ever warns.
    if let Some(c) = set_css(settings) {
        report.warnings.extend(crate::deprecation::css_issues(
            lullaby_common::deprecation::Registry::embedded(),
            &c,
        ));
    }
    BrandPreview {
        warnings: contrast_warnings(&resolved),
        gate: contrast_gate(&resolved),
        css_warnings: report.warnings,
        css_refused: report.refused,
        resolved,
    }
}

/// POST /admin/branding/preview `{"settings": {...}}`: the deployment's brand with these settings, unsaved.
pub async fn preview_branding(
    State(state): State<AppState>,
    body: Result<Json<Value>, JsonRejection>,
) -> Result<Json<BrandPreview>, ApiError> {
    let obj = object(body, &["settings", "texts"])?;
    let settings = parse_settings(obj.get("settings"), true).map_err(invalid)?;
    let before = state.storage.branding().deployment().await?;
    let candidate = StoredBrand {
        settings: settings.clone(),
        ..before.clone()
    };
    let resolved = branding_runtime::resolve_with(&state, &candidate, None, &[]);
    Ok(Json(preview_of(
        resolved,
        &settings,
        before.settings.contract_version,
    )))
}

/// POST /admin/clients/:client_id/branding/preview `{"settings": {...}}`: the app's brand with these settings, unsaved.
pub async fn preview_app_branding(
    State(state): State<AppState>,
    Path(client_id): Path<String>,
    body: Result<Json<Value>, JsonRejection>,
) -> Result<Json<BrandPreview>, ApiError> {
    let obj = object(body, &["settings"])?;
    let settings = parse_settings(obj.get("settings"), true).map_err(invalid)?;
    let client = state
        .storage
        .clients()
        .get(&client_id)
        .await?
        .ok_or_else(|| ApiError::from_code(ErrorCode::ClientNotFound, "No such app"))?;
    let before = state.storage.branding().client(&client_id).await?;
    let resolved = branding_runtime::resolve_with(
        &state,
        &state.brand.deployment(),
        Some(&AppLayer {
            metadata: branding_runtime::metadata_of(&state, &client),
            settings: Some(settings.clone()),
        }),
        &[],
    );
    let contract = before.and_then(|b| b.settings.contract_version);
    Ok(Json(preview_of(resolved, &settings, contract)))
}

fn bad_body() -> ApiError {
    ApiError::from_code(ErrorCode::InvalidRequest, "The request body is not valid")
}

// ---- views ----

#[derive(Debug, Serialize)]
pub struct FontOption {
    pub id: Font,
    pub label: &'static str,
    pub stack: &'static str,
}

const FONT_LABELS: &[(Font, &str)] = &[
    (Font::Default, "Instrument Sans and Fraunces (bundled)"),
    (Font::System, "System UI"),
    (Font::Humanist, "Humanist sans"),
    (Font::Geometric, "Geometric sans"),
    (Font::Serif, "Serif"),
    (Font::Rounded, "Rounded"),
    (Font::Mono, "Monospace"),
    (Font::Custom, "Uploaded font"),
];

#[derive(Debug, Serialize)]
pub struct BrandingView {
    /// What the console saved (only the fields it changed).
    pub settings: BrandSettings,
    pub texts: Texts,
    /// What `[branding]` in config.toml and the environment give underneath.
    pub defaults: BrandSettings,
    /// The result: the brand of every page without an app.
    pub resolved: ResolvedBrand,
    pub warnings: Vec<ContrastWarning>,
    /// Custom CSS rules the part contract will refuse, with the part to use instead.
    pub css_warnings: Vec<css::CssIssue>,
    pub text_keys: Vec<TextKey>,
    pub fonts: Vec<FontOption>,
    pub updated_at: Option<DateTime<Utc>>,
    pub updated_by: Option<Uuid>,
}

#[derive(Debug, Serialize)]
pub struct AppBrandingView {
    pub client_id: String,
    pub app_name: String,
    /// The app's own branding (empty when it inherits everything).
    pub settings: BrandSettings,
    /// What the app gets without its own branding: its registration over the deployment's.
    pub inherited: ResolvedBrand,
    pub resolved: ResolvedBrand,
    pub warnings: Vec<ContrastWarning>,
    pub css_warnings: Vec<css::CssIssue>,
    pub updated_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Serialize)]
pub struct AssetView {
    pub id: String,
    pub url: String,
    pub content_type: String,
    pub byte_size: i32,
    pub created_at: DateTime<Utc>,
    /// Some branding names it (it cannot be deleted).
    pub in_use: bool,
}

fn asset_view(meta: &AssetMeta, in_use: bool) -> AssetView {
    AssetView {
        id: meta.id.clone(),
        url: meta.path(),
        content_type: meta.content_type.clone(),
        byte_size: meta.byte_size,
        created_at: meta.created_at,
        in_use,
    }
}

fn defaults_of(state: &AppState) -> BrandSettings {
    BrandSettings {
        product_name: Some(state.config.branding.product_name.clone()),
        look: state.config.branding.look.clone(),
        ..Default::default()
    }
}

async fn deployment_view(state: &AppState) -> Result<BrandingView, ApiError> {
    let stored = state.storage.branding().deployment().await?;
    let resolved = branding_runtime::resolve_with(state, &stored, None, &[]);
    Ok(BrandingView {
        warnings: contrast_warnings(&resolved),
        css_warnings: css_warnings(&stored.settings),
        settings: stored.settings,
        texts: stored.texts,
        defaults: defaults_of(state),
        resolved,
        text_keys: text_keys(),
        fonts: FONT_LABELS
            .iter()
            .map(|(id, label)| FontOption {
                id: *id,
                label,
                stack: id.stack(),
            })
            .collect(),
        updated_at: stored.updated_at,
        updated_by: stored.updated_by,
    })
}

// ---- checking a body ----

/// Parse a settings object field by field, so a bad value is reported against its field and an
/// unknown key is refused.
pub(super) fn parse_settings(
    raw: Option<&Value>,
    allow_name: bool,
) -> Result<BrandSettings, Vec<BrandProblem>> {
    let Some(raw) = raw else {
        return Ok(BrandSettings::default());
    };
    let Some(obj) = raw.as_object() else {
        return Err(vec![BrandProblem {
            field: "settings".into(),
            message: "Must be an object".into(),
        }]);
    };
    let mut problems = Vec::new();
    for (k, v) in obj {
        let known = LOOK_FIELDS.contains(&k.as_str()) || (allow_name && k == "product_name");
        if !known {
            problems.push(BrandProblem {
                field: k.clone(),
                message: "Unknown field".into(),
            });
            continue;
        }
        if v.is_null() {
            continue;
        }
        let mut one = Map::new();
        one.insert(k.clone(), v.clone());
        if serde_json::from_value::<BrandSettings>(Value::Object(one)).is_err() {
            problems.push(BrandProblem {
                field: k.clone(),
                message: "Not a valid value".into(),
            });
        }
    }
    if !problems.is_empty() {
        return Err(problems);
    }
    let mut settings: BrandSettings = serde_json::from_value(raw.clone()).map_err(|_| {
        vec![BrandProblem {
            field: "settings".into(),
            message: "Not valid".into(),
        }]
    })?;
    settings.look = settings.look.normalized();
    settings.product_name = settings.product_name.map(|n| n.trim().to_string());
    if let Some(name) = settings.product_name.as_deref().filter(|n| !n.is_empty()) {
        if let Err(why) = check_product_name(name) {
            return Err(vec![BrandProblem {
                field: "product_name".into(),
                message: format!("The name {why}"),
            }]);
        }
    }
    let problems = settings.look.problems();
    if problems.is_empty() {
        Ok(settings)
    } else {
        Err(problems)
    }
}

/// Every uploaded file `look` names must exist.
pub(super) async fn check_assets_exist(state: &AppState, look: &BrandLook) -> Result<(), ApiError> {
    let store = state.storage.branding();
    let mut missing = Vec::new();
    for path in look.asset_paths() {
        let id = path
            .trim_start_matches("/branding/assets/")
            .split('.')
            .next()
            .unwrap_or_default()
            .to_string();
        if store.asset(&id).await?.is_none() {
            missing.push(BrandProblem {
                field: "settings".into(),
                message: format!("No uploaded file at {path}"),
            });
        }
    }
    if missing.is_empty() {
        Ok(())
    } else {
        Err(invalid(missing))
    }
}

pub(super) fn object(
    body: Result<Json<Value>, JsonRejection>,
    allowed: &[&str],
) -> Result<Map<String, Value>, ApiError> {
    let Json(body) = body.map_err(|_| bad_body())?;
    let Value::Object(obj) = body else {
        return Err(bad_body());
    };
    if let Some(k) = obj.keys().find(|k| !allowed.contains(&k.as_str())) {
        return Err(invalid(vec![BrandProblem {
            field: k.clone(),
            message: "Unknown field".into(),
        }]));
    }
    Ok(obj)
}

fn text_changes(old: &Texts, new: &Texts) -> Vec<String> {
    let mut keys: Vec<String> = Vec::new();
    for (locale, entries) in old.iter().chain(new.iter()) {
        for k in entries.keys() {
            let a = old.get(locale).and_then(|e| e.get(k));
            let b = new.get(locale).and_then(|e| e.get(k));
            if a != b {
                keys.push(format!("{locale}.{k}"));
            }
        }
    }
    keys.sort();
    keys.dedup();
    keys
}

async fn audit(
    state: &AppState,
    headers: &HeaderMap,
    admin: Uuid,
    key: &str,
    target: AuditTarget,
    metadata: Value,
) {
    let event = AuditEvent::new(key)
        .actor(AuditActor::admin(admin))
        .target(target)
        .metadata(metadata);
    console_audit::record(state, console_audit::with_request(event, headers)).await;
}

// ---- deployment ----

/// GET /admin/branding
pub async fn get_branding(State(state): State<AppState>) -> Result<Json<BrandingView>, ApiError> {
    Ok(Json(deployment_view(&state).await?))
}

/// PUT /admin/branding
pub async fn save_branding(
    State(state): State<AppState>,
    Extension(admin): Extension<Uuid>,
    headers: HeaderMap,
    body: Result<Json<Value>, JsonRejection>,
) -> Result<Json<BrandingView>, ApiError> {
    let obj = object(body, &["settings", "texts"])?;
    let settings = parse_settings(obj.get("settings"), true).map_err(invalid)?;
    let texts: Texts = match obj.get("texts") {
        None | Some(Value::Null) => Texts::new(),
        Some(v) => serde_json::from_value(v.clone()).map_err(|_| {
            invalid(vec![BrandProblem {
                field: "texts".into(),
                message: "Texts are {\"<language>\": {\"<key>\": \"<text>\"}}".into(),
            }])
        })?,
    };
    let text_problems: Vec<BrandProblem> = check_texts(&texts)
        .into_iter()
        .map(|(field, message)| BrandProblem { field, message })
        .collect();
    if !text_problems.is_empty() {
        return Err(invalid(text_problems));
    }
    // Blank overrides mean "the default": they are not kept.
    let texts: Texts = texts
        .into_iter()
        .map(|(l, e)| {
            (
                l,
                e.into_iter()
                    .filter(|(_, t)| !t.trim().is_empty())
                    .map(|(k, t)| (k, t.trim().to_string()))
                    .collect(),
            )
        })
        .filter(|(_, e): &(String, std::collections::BTreeMap<String, String>)| !e.is_empty())
        .collect();
    check_assets_exist(&state, &settings.look).await?;

    let store = state.storage.branding();
    let before = store.deployment().await?;
    let mut settings = settings;
    let candidate = StoredBrand {
        settings: settings.clone(),
        ..before.clone()
    };
    let resolved = branding_runtime::resolve_with(&state, &candidate, None, &[]);
    prepare_layer(&mut settings, &resolved, before.settings.contract_version)?;
    store.save_deployment(&settings, &texts, admin).await?;
    branding_runtime::apply(&state).await?;
    let mut changed: Vec<&str> = settings.look.changed_fields(&before.settings.look);
    if settings.product_name != before.settings.product_name {
        changed.insert(0, "product_name");
    }
    audit(
        &state,
        &headers,
        admin,
        audit_key::BRANDING_UPDATED,
        AuditTarget::new("branding", "deployment"),
        json!({ "changed": changed, "texts_changed": text_changes(&before.texts, &texts) }),
    )
    .await;
    tracing::info!(user_id = %admin, "Branding saved");
    Ok(Json(deployment_view(&state).await?))
}

/// DELETE /admin/branding
pub async fn reset_branding(
    State(state): State<AppState>,
    Extension(admin): Extension<Uuid>,
    headers: HeaderMap,
) -> Result<Json<BrandingView>, ApiError> {
    state
        .storage
        .branding()
        .save_deployment(&BrandSettings::default(), &Texts::new(), admin)
        .await?;
    branding_runtime::apply(&state).await?;
    audit(
        &state,
        &headers,
        admin,
        audit_key::BRANDING_RESET,
        AuditTarget::new("branding", "deployment"),
        json!({}),
    )
    .await;
    tracing::info!(user_id = %admin, "Branding reset to the defaults");
    Ok(Json(deployment_view(&state).await?))
}

// ---- an app ----

async fn app_view(state: &AppState, client_id: &str) -> Result<AppBrandingView, ApiError> {
    let client = state
        .storage
        .clients()
        .get(client_id)
        .await?
        .ok_or_else(|| ApiError::from_code(ErrorCode::ClientNotFound, "No such app"))?;
    let row = state.storage.branding().client(client_id).await?;
    let deployment = state.brand.deployment();
    let metadata = branding_runtime::metadata_of(state, &client);
    let inherited = branding_runtime::resolve_with(
        state,
        &deployment,
        Some(&AppLayer {
            metadata: metadata.clone(),
            settings: None,
        }),
        &[],
    );
    let resolved = branding_runtime::resolve_with(
        state,
        &deployment,
        Some(&AppLayer {
            metadata,
            settings: row.as_ref().map(|r| r.settings.clone()),
        }),
        &[],
    );
    Ok(AppBrandingView {
        client_id: client.id,
        app_name: client.name,
        settings: row.as_ref().map(|r| r.settings.clone()).unwrap_or_default(),
        warnings: contrast_warnings(&resolved),
        css_warnings: row
            .as_ref()
            .map(|r| css_warnings(&r.settings))
            .unwrap_or_default(),
        inherited,
        resolved,
        updated_at: row.map(|r| r.updated_at),
    })
}

/// GET /admin/clients/:client_id/branding
pub async fn get_app_branding(
    State(state): State<AppState>,
    Path(client_id): Path<String>,
) -> Result<Json<AppBrandingView>, ApiError> {
    Ok(Json(app_view(&state, &client_id).await?))
}

/// PUT /admin/clients/:client_id/branding
pub async fn save_app_branding(
    State(state): State<AppState>,
    Extension(admin): Extension<Uuid>,
    Path(client_id): Path<String>,
    headers: HeaderMap,
    body: Result<Json<Value>, JsonRejection>,
) -> Result<Json<AppBrandingView>, ApiError> {
    let obj = object(body, &["settings"])?;
    let settings = parse_settings(obj.get("settings"), true).map_err(invalid)?;
    check_assets_exist(&state, &settings.look).await?;
    let store = state.storage.branding();
    let before = store.client(&client_id).await?;
    let mut settings = settings;
    if let Some(client) = state.storage.clients().get(&client_id).await? {
        let resolved = branding_runtime::resolve_with(
            &state,
            &state.brand.deployment(),
            Some(&AppLayer {
                metadata: branding_runtime::metadata_of(&state, &client),
                settings: Some(settings.clone()),
            }),
            &[],
        );
        prepare_layer(
            &mut settings,
            &resolved,
            before.as_ref().and_then(|b| b.settings.contract_version),
        )?;
    }
    let saved = store.save_client(&client_id, &settings, admin).await?;
    if saved.is_none() {
        return Err(ApiError::from_code(
            ErrorCode::ClientNotFound,
            "No such app",
        ));
    }
    let before_look = before.map(|b| b.settings).unwrap_or_default();
    let mut changed: Vec<&str> = settings.look.changed_fields(&before_look.look);
    if settings.product_name != before_look.product_name {
        changed.insert(0, "product_name");
    }
    audit(
        &state,
        &headers,
        admin,
        audit_key::BRANDING_APP_UPDATED,
        AuditTarget::new("branding", format!("client:{client_id}")),
        json!({ "client_id": client_id, "changed": changed }),
    )
    .await;
    tracing::info!(user_id = %admin, "App branding saved");
    Ok(Json(app_view(&state, &client_id).await?))
}

/// DELETE /admin/clients/:client_id/branding
pub async fn reset_app_branding(
    State(state): State<AppState>,
    Extension(admin): Extension<Uuid>,
    Path(client_id): Path<String>,
    headers: HeaderMap,
) -> Result<Json<AppBrandingView>, ApiError> {
    let view = app_view(&state, &client_id).await?;
    if !state.storage.branding().delete_client(&client_id).await? {
        return Ok(Json(view));
    }
    audit(
        &state,
        &headers,
        admin,
        audit_key::BRANDING_APP_RESET,
        AuditTarget::new("branding", format!("client:{client_id}")),
        json!({ "client_id": client_id }),
    )
    .await;
    Ok(Json(app_view(&state, &client_id).await?))
}

// ---- files ----

/// GET /admin/branding/assets
pub async fn list_assets(State(state): State<AppState>) -> Result<Json<Value>, ApiError> {
    let store = state.storage.branding();
    let used = store.all_settings_text().await?;
    let assets: Vec<AssetView> = store
        .assets()
        .await?
        .iter()
        .map(|m| {
            let path = m.path();
            asset_view(m, used.iter().any(|t| t.contains(&path)))
        })
        .collect();
    Ok(Json(json!({
        "assets": assets,
        "limits": {
            "image_bytes": crate::brand_assets::MAX_IMAGE_BYTES,
            "font_bytes": crate::brand_assets::MAX_FONT_BYTES,
            "files": crate::brand_assets::MAX_ASSETS,
        }
    })))
}

/// POST /admin/branding/assets (the file's bytes as the body)
pub async fn upload_asset(
    State(state): State<AppState>,
    Extension(admin): Extension<Uuid>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<(StatusCode, Json<AssetView>), ApiError> {
    let kind = crate::brand_assets::check_upload(&body)
        .map_err(|r| ApiError::from_code(ErrorCode::InvalidAsset, r.0))?;
    let store = state.storage.branding();
    let id = {
        use sha2::{Digest, Sha256};
        hex::encode(Sha256::digest(&body))
    };
    if store.asset(&id).await?.is_none()
        && store.asset_count().await? >= crate::brand_assets::MAX_ASSETS
    {
        return Err(ApiError::from_code(
            ErrorCode::TooManyAssets,
            "The deployment holds the most files allowed; delete one that is not in use",
        ));
    }
    let (meta, created) = store
        .put_asset(&NewAsset {
            id: &id,
            content_type: kind.content_type,
            extension: kind.extension,
            bytes: &body,
            created_by: admin,
        })
        .await?;
    if created {
        audit(
            &state,
            &headers,
            admin,
            audit_key::BRANDING_ASSET_UPLOADED,
            AuditTarget::new("branding_asset", &id),
            json!({ "content_type": kind.content_type, "byte_size": body.len() }),
        )
        .await;
    }
    let status = if created {
        StatusCode::CREATED
    } else {
        StatusCode::OK
    };
    Ok((status, Json(asset_view(&meta, false))))
}

#[derive(Debug, Deserialize)]
pub struct AssetPath {
    pub id: String,
}

/// DELETE /admin/branding/assets/:id
pub async fn delete_asset(
    State(state): State<AppState>,
    Extension(admin): Extension<Uuid>,
    Path(AssetPath { id }): Path<AssetPath>,
    headers: HeaderMap,
) -> Result<StatusCode, ApiError> {
    let not_found = || ApiError::from_code(ErrorCode::AssetNotFound, "No such file");
    if id.len() != 64 || !id.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(not_found());
    }
    let store = state.storage.branding();
    let Some((meta, _)) = store.asset(&id).await? else {
        return Err(not_found());
    };
    if store.asset_in_use(&meta.path()).await? {
        return Err(ApiError::from_code(
            ErrorCode::AssetInUse,
            "Branding uses this file; remove it from the branding first",
        ));
    }
    store.delete_asset(&id).await?;
    audit(
        &state,
        &headers,
        admin,
        audit_key::BRANDING_ASSET_DELETED,
        AuditTarget::new("branding_asset", &id),
        json!({ "content_type": meta.content_type }),
    )
    .await;
    Ok(StatusCode::NO_CONTENT)
}
