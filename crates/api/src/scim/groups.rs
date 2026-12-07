//! `/Groups` (RFC 7644 §3.4 to 3.6): list, create, read, replace, patch and delete a directory's
//! groups and their members.
//!
//! A member is a directory user, named by its **directory user id**. A write that names a user
//! of another directory, a deleted user or an id that is not one is `400 invalidValue` and changes
//! nothing. Every membership change queues one coalesced recompute row for each user it touched
//! (adding, removing, or the whole group going), in any directory state: rows wait unclaimed until
//! the directory is authoritative.
//!
//! `PUT` replaces the members only when the body has a `members` attribute; one without it keeps
//! them (Okta's group rename carries none). `PATCH` takes the forms Entra and Okta send:
//! `add`/`replace` of `members` with a value list, `remove` of `members[value eq "x"]`, and `remove`
//! of `members` with a value list.

use std::collections::{HashMap, HashSet};

use axum::body::Bytes;
use axum::extract::{Extension, Path, Query, State};
use axum::http::{header, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use lullaby_common::audit::key as audit_key;
use lullaby_storage::scim::{GroupQuery, GroupWriteError, ScimGroup};
use scim_v2::filter::PatchPath;
use scim_v2::models::errors::ScimType;
use serde_json::{json, Value};
use uuid::Uuid;

use super::audit as scim_audit;
use super::errors::{scim_json, ScimError};
use super::filter_sql::group_conditions;
use super::middleware::ScimContext;
use super::resource::{render_group, Selection, GROUP_SCHEMA};
use super::types::{PatchKind, PatchOperation, PatchRequest};
use super::users::{apply_patch, body_json, clamp_count, patch_request};
use crate::AppState;

const MAX_DISPLAY_NAME_CHARS: usize = 255;
const MAX_EXTERNAL_ID_CHARS: usize = 255;
const MAX_MEMBERS_PER_REQUEST: usize = 10_000;
pub(crate) const MAX_DOC_BYTES: usize = 256 * 1024;

fn invalid(detail: &'static str) -> ScimError {
    ScimError::bad_request(ScimType::InvalidValue, detail)
}

fn internal(e: impl std::fmt::Display) -> Response {
    tracing::error!(error = %e, "A SCIM group request failed in storage");
    ScimError::internal().into_response()
}

/// An incoming `Group`, validated.
#[derive(Debug, Clone, PartialEq)]
pub struct ParsedGroup {
    pub display_name: String,
    pub external_id: Option<String>,
    /// `None`: the document has no `members` attribute.
    pub members: Option<Vec<Uuid>>,
    pub resource: Value,
}

fn text(
    value: Option<&Value>,
    max: usize,
    what: &'static str,
) -> Result<Option<String>, ScimError> {
    match value {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => {
            let s = s.trim();
            if s.is_empty() {
                return Ok(None);
            }
            if s.chars().count() > max || s.chars().any(char::is_control) {
                return Err(invalid(what));
            }
            Ok(Some(s.to_string()))
        }
        Some(_) => Err(invalid(what)),
    }
}

impl ParsedGroup {
    /// A document a request sent (`POST`, `PUT`): its size and its member count are capped.
    pub fn parse(doc: &Value) -> Result<Self, ScimError> {
        Self::parse_with(doc, true)
    }

    /// A document a `PATCH` produced from the stored group. It carries every stored member, so the
    /// member caps would fail any group past 10,000 (or about 1,300 by size) on every PATCH and
    /// stop it syncing: they are applied to what the request supplied instead
    /// ([`supplied_members`]); the rest of the document is still size-capped.
    fn parse_patched(doc: &Value) -> Result<Self, ScimError> {
        Self::parse_with(doc, false)
    }

    fn parse_with(doc: &Value, cap_members: bool) -> Result<Self, ScimError> {
        let Some(obj) = doc.as_object() else {
            return Err(ScimError::bad_request(
                ScimType::InvalidSyntax,
                "The body must be a JSON object.",
            ));
        };
        let size = if cap_members {
            serde_json::to_vec(doc).map(|b| b.len())
        } else {
            let rest: serde_json::Map<String, Value> = obj
                .iter()
                .filter(|(k, _)| !k.eq_ignore_ascii_case("members"))
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect();
            serde_json::to_vec(&rest).map(|b| b.len())
        };
        if size.map_or(true, |b| b > MAX_DOC_BYTES) {
            return Err(invalid("The group is too large."));
        }
        let display_name = text(
            obj.get("displayName"),
            MAX_DISPLAY_NAME_CHARS,
            "displayName is not valid",
        )?
        .ok_or_else(|| invalid("displayName is required"))?;
        let external_id = text(
            obj.get("externalId"),
            MAX_EXTERNAL_ID_CHARS,
            "externalId is not valid",
        )?;
        let members = match obj.get("members") {
            None | Some(Value::Null) => None,
            Some(Value::Array(list)) => {
                if cap_members && list.len() > MAX_MEMBERS_PER_REQUEST {
                    return Err(invalid("Too many members."));
                }
                let mut seen = HashSet::new();
                let mut ids = Vec::with_capacity(list.len());
                for m in list {
                    let id = m
                        .get("value")
                        .and_then(Value::as_str)
                        .and_then(|v| Uuid::parse_str(v.trim()).ok())
                        .ok_or_else(|| invalid("A member must name a user of this directory."))?;
                    if seen.insert(id) {
                        ids.push(id);
                    }
                }
                Some(ids)
            }
            Some(_) => return Err(invalid("members must be a list")),
        };
        let mut resource = obj.clone();
        resource.retain(|k, _| {
            !["id", "meta", "members"]
                .iter()
                .any(|n| n.eq_ignore_ascii_case(k))
        });
        resource.insert("schemas".into(), json!([GROUP_SCHEMA]));
        Ok(Self {
            display_name,
            external_id,
            members,
            resource: Value::Object(resource),
        })
    }
}

fn group_write_error(e: GroupWriteError) -> ScimError {
    match e {
        GroupWriteError::ExternalIdTaken => {
            ScimError::conflict_uniqueness("externalId is already taken.")
        }
        GroupWriteError::ForeignMember => invalid("A member must name a user of this directory."),
        GroupWriteError::DirectoryNotFound => {
            tracing::error!("A group write broke an internal rule");
            ScimError::internal()
        }
        GroupWriteError::Storage(e) => {
            tracing::error!(error = %e, "A group write failed in storage");
            ScimError::internal()
        }
    }
}

/// The members of a group as the document shows them.
async fn members_of(
    state: &AppState,
    ctx: &ScimContext,
    group_ids: &[Uuid],
) -> Result<HashMap<Uuid, Vec<(Uuid, String)>>, Response> {
    let rows = state
        .storage
        .scim()
        .members_of_groups(ctx.directory_id, group_ids)
        .await
        .map_err(internal)?;
    let mut out: HashMap<Uuid, Vec<(Uuid, String)>> = HashMap::new();
    for r in rows {
        out.entry(r.group_id)
            .or_default()
            .push((r.scim_user_id, r.label));
    }
    Ok(out)
}

fn wants_members(select: &Selection) -> bool {
    !select.excludes("members")
}

/// `GET /Groups`: `filter` (`displayName eq`, `externalId eq`), `startIndex`, `count`,
/// `excludedAttributes=members`.
pub async fn list_groups(
    State(state): State<AppState>,
    Extension(ctx): Extension<ScimContext>,
    Query(params): Query<HashMap<String, String>>,
) -> Response {
    let conditions = match params
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("filter"))
        .map(|(_, v)| v.as_str())
    {
        None => Vec::new(),
        Some(raw) => match group_conditions(raw) {
            Ok(c) => c,
            Err(e) => {
                return ScimError::bad_request(ScimType::InvalidFilter, e.detail()).into_response()
            }
        },
    };
    let int = |name: &str| {
        params
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .and_then(|(_, v)| v.trim().parse::<i64>().ok())
    };
    let start = int("startIndex").unwrap_or(1).max(1);
    let query = GroupQuery {
        conditions,
        offset: start - 1,
        limit: clamp_count(int("count")),
    };
    let (total, groups) = match state
        .storage
        .scim()
        .list_groups(ctx.directory_id, &query)
        .await
    {
        Ok(r) => r,
        Err(e) => return internal(e),
    };
    let select = Selection::from_query(&params);
    let ids: Vec<Uuid> = groups.iter().map(|g| g.id).collect();
    let members = if wants_members(&select) {
        match members_of(&state, &ctx, &ids).await {
            Ok(m) => Some(m),
            Err(r) => return r,
        }
    } else {
        None
    };
    let resources: Vec<Value> = groups
        .iter()
        .map(|g| {
            let mine = members
                .as_ref()
                .map(|m| m.get(&g.id).cloned().unwrap_or_default());
            select.apply(render_group(&state, g, mine.as_deref()))
        })
        .collect();
    scim_json(
        StatusCode::OK,
        &json!({
            "schemas": [scim_v2::schema_urns::LIST_RESPONSE],
            "totalResults": total,
            "startIndex": start,
            "itemsPerPage": resources.len(),
            "Resources": resources,
        }),
    )
}

async fn render(
    state: &AppState,
    ctx: &ScimContext,
    group: &ScimGroup,
    select: &Selection,
) -> Result<Value, Response> {
    let members = if wants_members(select) {
        let mut m = members_of(state, ctx, &[group.id]).await?;
        Some(m.remove(&group.id).unwrap_or_default())
    } else {
        None
    };
    Ok(select.apply(render_group(state, group, members.as_deref())))
}

/// `GET /Groups/:id`. Another directory's id and a deleted group are `404`.
pub async fn get_group(
    State(state): State<AppState>,
    Extension(ctx): Extension<ScimContext>,
    Path((_, id)): Path<(Uuid, String)>,
    Query(params): Query<HashMap<String, String>>,
) -> Response {
    let Ok(id) = Uuid::parse_str(&id) else {
        return ScimError::not_found("No such group.").into_response();
    };
    let group = match state.storage.scim().group(ctx.directory_id, id).await {
        Ok(Some(g)) if g.deleted_at.is_none() => g,
        Ok(_) => return ScimError::not_found("No such group.").into_response(),
        Err(e) => return internal(e),
    };
    match render(&state, &ctx, &group, &Selection::from_query(&params)).await {
        Ok(v) => scim_json(StatusCode::OK, &v),
        Err(r) => r,
    }
}

/// Queue one recompute for each of these directory users (coalesced per user).
async fn queue_all(
    state: &AppState,
    conn: &mut lullaby_storage::PgConnection,
    ctx: &ScimContext,
    users: &[Uuid],
) -> Result<(), Response> {
    for user in users {
        state
            .storage
            .scim()
            .enqueue_in(conn, ctx.directory_id, *user)
            .await
            .map_err(internal)?;
    }
    Ok(())
}

/// Check that every id is a live user of this directory; `400 invalidValue` otherwise.
async fn check_members(
    state: &AppState,
    conn: &mut lullaby_storage::PgConnection,
    ctx: &ScimContext,
    ids: &[Uuid],
) -> Result<(), Response> {
    if ids.is_empty() {
        return Ok(());
    }
    let live = state
        .storage
        .scim()
        .live_user_ids_in(conn, ctx.directory_id, ids)
        .await
        .map_err(internal)?;
    if live.len() == ids.len() {
        Ok(())
    } else {
        Err(invalid("A member must name a user of this directory.").into_response())
    }
}

async fn announce(state: &AppState, ctx: &ScimContext, id: Uuid, change: &str, members: usize) {
    scim_audit::record(
        state,
        scim_audit::event(
            ctx,
            audit_key::DIRECTORY_GROUP_CHANGED,
            "scim_group",
            id,
            json!({ "change": change, "members": members }),
        ),
    )
    .await;
}

/// `POST /Groups`.
pub async fn create_group(
    State(state): State<AppState>,
    Extension(ctx): Extension<ScimContext>,
    body: Bytes,
) -> Response {
    let parsed = match body_json(&body).and_then(|d| ParsedGroup::parse(&d)) {
        Ok(p) => p,
        Err(e) => return e.into_response(),
    };
    let scim = state.storage.scim();
    let mut tx = match state.storage.begin().await {
        Ok(tx) => tx,
        Err(e) => return internal(e),
    };
    let members = parsed.members.clone().unwrap_or_default();
    if let Err(r) = check_members(&state, &mut tx, &ctx, &members).await {
        return r;
    }
    let group = match scim
        .insert_group_in(
            &mut tx,
            ctx.directory_id,
            &parsed.display_name,
            parsed.external_id.as_deref(),
            &parsed.resource,
        )
        .await
    {
        Ok(g) => g,
        Err(e) => return group_write_error(e).into_response(),
    };
    let change = match scim
        .set_members_in(&mut tx, ctx.directory_id, group.id, &members)
        .await
    {
        Ok(c) => c,
        Err(e) => return internal(e),
    };
    if let Err(r) = queue_all(&state, &mut tx, &ctx, &change.added).await {
        return r;
    }
    if let Err(e) = tx.commit().await {
        return internal(e);
    }
    announce(&state, &ctx, group.id, "created", members.len()).await;
    let mut res = match render(&state, &ctx, &group, &Selection::default()).await {
        Ok(v) => scim_json(StatusCode::CREATED, &v),
        Err(r) => return r,
    };
    if let Ok(l) = HeaderValue::from_str(&format!(
        "{}/Groups/{}",
        super::discovery::base_url(&state, ctx.directory_id),
        group.id
    )) {
        res.headers_mut().insert(header::LOCATION, l);
    }
    res
}

/// Replace a group's name, external id, document and (when `build` gives them) members, under the
/// group's lock. `build` gets the group and its live members as they are **after** the lock was
/// taken, so a document it builds from them cannot undo a change that committed while this request
/// waited for the lock (two parallel PATCHes each adding someone must both land).
async fn store_update<F>(state: &AppState, ctx: &ScimContext, id: Uuid, build: F) -> Response
where
    F: FnOnce(&ScimGroup, &[(Uuid, String)]) -> Result<ParsedGroup, ScimError>,
{
    let scim = state.storage.scim();
    let mut tx = match state.storage.begin().await {
        Ok(tx) => tx,
        Err(e) => return internal(e),
    };
    let current = match scim
        .live_group_for_update_in(&mut tx, ctx.directory_id, id)
        .await
    {
        Ok(Some(g)) => g,
        Ok(None) => return ScimError::not_found("No such group.").into_response(),
        Err(e) => return internal(e),
    };
    let existing: Vec<Uuid> = match scim.member_ids(ctx.directory_id, id).await {
        Ok(ids) => ids,
        Err(e) => return internal(e),
    };
    let live = match members_of(state, ctx, &[id]).await {
        Ok(mut m) => m.remove(&id).unwrap_or_default(),
        Err(r) => return r,
    };
    let parsed = match build(&current, &live) {
        Ok(p) => p,
        Err(e) => return e.into_response(),
    };
    let wanted = parsed.members.clone().unwrap_or_else(|| existing.clone());
    if let Err(r) = check_members(state, &mut tx, ctx, &wanted).await {
        return r;
    }
    let group = match scim
        .update_group_in(
            &mut tx,
            ctx.directory_id,
            id,
            &parsed.display_name,
            parsed.external_id.as_deref(),
            &parsed.resource,
        )
        .await
    {
        Ok(Some(g)) => g,
        Ok(None) => return ScimError::not_found("No such group.").into_response(),
        Err(e) => return group_write_error(e).into_response(),
    };
    let change = match scim
        .set_members_in(&mut tx, ctx.directory_id, id, &wanted)
        .await
    {
        Ok(c) => c,
        Err(e) => return internal(e),
    };
    // The members whose seats may move: whoever joined or left, and everyone when the group's
    // key (its external id) changed.
    let mut touched: Vec<Uuid> = change
        .added
        .iter()
        .chain(change.removed.iter())
        .copied()
        .collect();
    if current.external_id != group.external_id {
        touched.extend(wanted.iter().copied());
    }
    touched.sort();
    touched.dedup();
    if let Err(r) = queue_all(state, &mut tx, ctx, &touched).await {
        return r;
    }
    if let Err(e) = tx.commit().await {
        return internal(e);
    }
    announce(state, ctx, id, "updated", wanted.len()).await;
    match render(state, ctx, &group, &Selection::default()).await {
        Ok(v) => scim_json(StatusCode::OK, &v),
        Err(r) => r,
    }
}

/// `PUT /Groups/:id`.
pub async fn replace_group(
    State(state): State<AppState>,
    Extension(ctx): Extension<ScimContext>,
    Path((_, id)): Path<(Uuid, String)>,
    body: Bytes,
) -> Response {
    let Ok(id) = Uuid::parse_str(&id) else {
        return ScimError::not_found("No such group.").into_response();
    };
    let parsed = match body_json(&body).and_then(|d| ParsedGroup::parse(&d)) {
        Ok(p) => p,
        Err(e) => return e.into_response(),
    };
    store_update(&state, &ctx, id, |_, _| Ok(parsed)).await
}

/// `members` removal by value list: `remove` of the path `members` with `[{"value": ...}]`
/// removes those members, not the attribute (Okta; Entra sends the filter form).
fn remove_listed_members(doc: &mut Value, op: &PatchOperation) -> bool {
    let (PatchKind::Remove, Some(PatchPath::Attr(attr)), Some(Value::Array(listed))) =
        (op.kind, &op.path, &op.value)
    else {
        return false;
    };
    if !(attr.name.eq_ignore_ascii_case("members") && attr.sub_attr.is_none() && attr.uri.is_none())
    {
        return false;
    }
    let gone: HashSet<&str> = listed
        .iter()
        .filter_map(|m| m.get("value").and_then(Value::as_str))
        .collect();
    if let Some(Value::Array(members)) = doc.get_mut("members") {
        members.retain(|m| {
            !m.get("value")
                .and_then(Value::as_str)
                .is_some_and(|v| gone.contains(v))
        });
    }
    true
}

/// How many members a PATCH hands over itself: the entries of every operation value that is a
/// list, or an object's `members` list.
fn supplied_members(request: &PatchRequest) -> usize {
    request
        .operations
        .iter()
        .map(|op| match &op.value {
            Some(Value::Array(list)) => list.len(),
            Some(Value::Object(obj)) => obj
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case("members"))
                .and_then(|(_, v)| v.as_array())
                .map_or(0, Vec::len),
            _ => 0,
        })
        .fold(0usize, usize::saturating_add)
}

fn apply_group_patch(doc: &mut Value, request: &PatchRequest) -> Result<(), ScimError> {
    for op in &request.operations {
        if remove_listed_members(doc, op) {
            continue;
        }
        let single = PatchRequest {
            operations: vec![op.clone()],
        };
        apply_patch(doc, &single)?;
    }
    Ok(())
}

/// `PATCH /Groups/:id`.
pub async fn patch_group(
    State(state): State<AppState>,
    Extension(ctx): Extension<ScimContext>,
    Path((_, id)): Path<(Uuid, String)>,
    body: Bytes,
) -> Response {
    let Ok(id) = Uuid::parse_str(&id) else {
        return ScimError::not_found("No such group.").into_response();
    };
    let request = match body_json(&body).and_then(|d| patch_request(&d)) {
        Ok(r) => r,
        Err(e) => return e.into_response(),
    };
    if supplied_members(&request) > MAX_MEMBERS_PER_REQUEST {
        return invalid("Too many members.").into_response();
    }
    let members_state = state.clone();
    // The document the operations apply to carries the members as they are under the group's lock.
    store_update(&state, &ctx, id, move |group, current_members| {
        let mut doc = render_group(&members_state, group, Some(current_members));
        apply_group_patch(&mut doc, &request)?;
        if doc
            .get("displayName")
            .and_then(Value::as_str)
            .is_none_or(|s| s.trim().is_empty())
        {
            return Err(ScimError::bad_request(
                ScimType::Mutability,
                "displayName is required and cannot be removed.",
            ));
        }
        ParsedGroup::parse_patched(&doc)
    })
    .await
}

/// `DELETE /Groups/:id`: soft-deleted; its members are queued; a retry is `404`.
pub async fn delete_group(
    State(state): State<AppState>,
    Extension(ctx): Extension<ScimContext>,
    Path((_, id)): Path<(Uuid, String)>,
) -> Response {
    let Ok(id) = Uuid::parse_str(&id) else {
        return ScimError::not_found("No such group.").into_response();
    };
    let scim = state.storage.scim();
    let mut tx = match state.storage.begin().await {
        Ok(tx) => tx,
        Err(e) => return internal(e),
    };
    match scim
        .live_group_for_update_in(&mut tx, ctx.directory_id, id)
        .await
    {
        Ok(Some(_)) => {}
        Ok(None) => return ScimError::not_found("No such group.").into_response(),
        Err(e) => return internal(e),
    }
    let members = match scim
        .soft_delete_group_in(&mut tx, ctx.directory_id, id)
        .await
    {
        Ok(Some(m)) => m,
        Ok(None) => return ScimError::not_found("No such group.").into_response(),
        Err(e) => return internal(e),
    };
    if let Err(r) = queue_all(&state, &mut tx, &ctx, &members).await {
        return r;
    }
    if let Err(e) = tx.commit().await {
        return internal(e);
    }
    announce(&state, &ctx, id, "deleted", members.len()).await;
    StatusCode::NO_CONTENT.into_response()
}
