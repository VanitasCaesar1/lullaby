//! LDAP admin API handlers for the lullaby admin portal Directory page.
//!
//! Config is managed via `config.toml` + env vars. The admin portal can
//! read the current config and test connectivity, but changes require
//! editing `config.toml` and restarting.

use crate::error::{ApiError, ErrorCode};
use crate::AppState;
use axum::{extract::State, Json};
use lullaby_core::{LdapConfig, LdapPoolConfig, LdapService, LdapSyncStatus, LdapTlsConfig};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

#[derive(Debug, Serialize)]
pub struct LdapConfigResponse {
    pub enabled: bool,
    pub url: String,
    pub base_dn: String,
    pub bind_dn: String,
    pub user_search_base: String,
    pub user_search_filter: String,
    pub attr_email: String,
    pub attr_display_name: String,
    pub group_search_base: String,
    pub group_search_filter: String,
    pub attr_group_name: String,
    pub role_mappings: HashMap<String, String>,
    pub danger_accept_invalid_certs: bool,
}

#[derive(Debug, Deserialize)]
pub struct TestLdapRequest {
    pub test_login: Option<String>,
    pub test_password: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct TestLdapResponse {
    pub success: bool,
    pub message: String,
    pub status: LdapSyncStatus,
    pub test_user: Option<TestUserResult>,
}

#[derive(Debug, Serialize)]
pub struct TestUserResult {
    pub dn: String,
    pub email: String,
    pub display_name: Option<String>,
    pub groups: Vec<String>,
    pub mapped_role: Option<String>,
}

/// Fixed, client-safe description of an LDAP failure, chosen from the error
/// text (`LdapError`'s `Display`, or the `error` string of an `LdapSyncStatus`).
/// The raw text can carry the server URL, bind DN, TLS library details or
/// directory messages, so it is logged and never sent in a response body.
fn classify_ldap_message(raw: &str) -> &'static str {
    let lower = raw.to_ascii_lowercase();
    if lower.starts_with("user not found") {
        "User not found in directory"
    } else if lower.starts_with("invalid credentials") {
        "Invalid credentials"
    } else if lower.starts_with("ldap is not enabled") {
        "LDAP is not enabled"
    } else if lower.starts_with("configuration error") {
        "LDAP configuration is invalid"
    } else if lower.starts_with("ldap bind failed") {
        "LDAP bind failed"
    } else if lower.starts_with("ldap search failed") {
        "LDAP search failed"
    } else if lower.contains("refused") {
        "LDAP connection refused"
    } else if ["tls", "ssl", "certificate", "handshake"]
        .iter()
        .any(|needle| lower.contains(needle))
    {
        "LDAP TLS error"
    } else if lower.starts_with("ldap connection failed") {
        "LDAP connection failed"
    } else {
        "LDAP error"
    }
}

/// Replace the raw error text in a status with its classified message.
fn redacted_status(mut status: LdapSyncStatus) -> LdapSyncStatus {
    status.error = status
        .error
        .as_deref()
        .map(|raw| redact_ldap_error(raw).to_string());
    status
}

/// Log the raw LDAP error detail and return the classified message.
fn redact_ldap_error(raw: &str) -> &'static str {
    tracing::error!(error = %raw, "LDAP diagnostic failed");
    classify_ldap_message(raw)
}

fn build_ldap_config(cfg: &lullaby_common::config::LdapConfigEmbed) -> LdapConfig {
    LdapConfig {
        enabled: cfg.enabled,
        url: cfg.url.clone(),
        base_dn: cfg.base_dn.clone(),
        bind_dn: cfg.bind_dn.clone(),
        bind_password: cfg.bind_password.clone(),
        user_search_base: cfg.user_search_base.clone(),
        user_search_filter: cfg.user_search_filter.clone(),
        attr_email: cfg.attr_email.clone(),
        attr_display_name: cfg.attr_display_name.clone(),
        attr_first_name: cfg.attr_first_name.clone(),
        attr_last_name: cfg.attr_last_name.clone(),
        attr_employee_id: cfg.attr_employee_id.clone(),
        group_search_base: cfg.group_search_base.clone(),
        group_search_filter: cfg.group_search_filter.clone(),
        attr_group_name: cfg.attr_group_name.clone(),
        role_mappings: cfg.role_mappings.clone(),
        pool: LdapPoolConfig {
            min_connections: cfg.pool.min_connections,
            max_connections: cfg.pool.max_connections,
            connection_timeout_secs: cfg.pool.connection_timeout_secs,
            idle_timeout_secs: cfg.pool.idle_timeout_secs,
        },
        tls: LdapTlsConfig {
            danger_accept_invalid_certs: cfg.tls.danger_accept_invalid_certs,
            ca_cert_path: cfg.tls.ca_cert_path.clone(),
            starttls: cfg.tls.starttls,
            allow_plaintext: cfg.tls.allow_plaintext,
        },
    }
}

/// GET /admin/ldap/config — current LDAP config (no bind password).
pub async fn get_ldap_config(
    State(state): State<AppState>,
) -> Result<Json<LdapConfigResponse>, ApiError> {
    let cfg = state.config.ldap.as_ref().ok_or(ApiError::from_code(
        ErrorCode::LdapConfigNotFound,
        "LDAP not configured",
    ))?;
    Ok(Json(LdapConfigResponse {
        enabled: cfg.enabled,
        url: cfg.url.clone(),
        base_dn: cfg.base_dn.clone(),
        bind_dn: cfg.bind_dn.clone(),
        user_search_base: cfg.user_search_base.clone(),
        user_search_filter: cfg.user_search_filter.clone(),
        attr_email: cfg.attr_email.clone(),
        attr_display_name: cfg.attr_display_name.clone(),
        group_search_base: cfg.group_search_base.clone(),
        group_search_filter: cfg.group_search_filter.clone(),
        attr_group_name: cfg.attr_group_name.clone(),
        role_mappings: cfg.role_mappings.clone(),
        danger_accept_invalid_certs: cfg.tls.danger_accept_invalid_certs,
    }))
}

/// POST /admin/ldap/test — test LDAP connection, optionally auth a test user.
pub async fn test_ldap_connection(
    State(state): State<AppState>,
    Json(req): Json<TestLdapRequest>,
) -> Result<Json<TestLdapResponse>, ApiError> {
    let cfg_embed = state.config.ldap.as_ref().ok_or(ApiError::from_code(
        ErrorCode::LdapNotConfigured,
        "LDAP not configured",
    ))?;
    let cfg = build_ldap_config(cfg_embed);

    let service = match LdapService::new(cfg) {
        Ok(s) => s,
        Err(e) => {
            let message = redact_ldap_error(&e.to_string());
            return Ok(Json(TestLdapResponse {
                success: false,
                message: message.into(),
                status: LdapSyncStatus {
                    connected: false,
                    last_sync: None,
                    user_count: None,
                    group_count: None,
                    error: Some(message.into()),
                },
                test_user: None,
            }));
        }
    };

    let status = redacted_status(service.test_connection().await);
    if !status.connected {
        return Ok(Json(TestLdapResponse {
            success: false,
            message: status
                .error
                .clone()
                .unwrap_or_else(|| "Connection failed".into()),
            status,
            test_user: None,
        }));
    }

    let test_user = if let (Some(login), Some(password)) = (req.test_login, req.test_password) {
        match service.authenticate(&login, &password).await {
            Ok(id) => Some(TestUserResult {
                dn: id.dn,
                email: id.email,
                display_name: id.display_name,
                groups: id.groups,
                mapped_role: id.role,
            }),
            Err(e) => {
                let reason = redact_ldap_error(&e.to_string());
                return Ok(Json(TestLdapResponse {
                    success: false,
                    message: format!("User auth test failed: {reason}"),
                    status,
                    test_user: None,
                }));
            }
        }
    } else {
        None
    };

    Ok(Json(TestLdapResponse {
        success: true,
        message: "LDAP connection successful".into(),
        status,
        test_user,
    }))
}

/// GET /admin/ldap/status — sync status (connected, user/group counts).
pub async fn get_ldap_status(
    State(state): State<AppState>,
) -> Result<Json<LdapSyncStatus>, ApiError> {
    let cfg_embed = state.config.ldap.as_ref().ok_or(ApiError::from_code(
        ErrorCode::LdapConfigNotFound,
        "LDAP not configured",
    ))?;
    if !cfg_embed.enabled {
        return Ok(Json(LdapSyncStatus {
            connected: false,
            last_sync: None,
            user_count: None,
            group_count: None,
            error: Some("LDAP is disabled".into()),
        }));
    }
    let cfg = build_ldap_config(cfg_embed);
    let service = LdapService::new(cfg).map_err(ApiError::internal_from)?;
    Ok(Json(redacted_status(service.test_connection().await)))
}

#[cfg(test)]
mod tests {
    use super::classify_ldap_message;

    #[test]
    fn classifies_without_echoing_detail() {
        let cases = [
            (
                "LDAP connection failed: IO error: Connection refused (os error 61) ldaps://10.0.0.5:636",
                "LDAP connection refused",
            ),
            (
                "LDAP connection failed: native-tls error: certificate verify failed",
                "LDAP TLS error",
            ),
            (
                "LDAP connection failed: dns error for ldap.corp.internal",
                "LDAP connection failed",
            ),
            (
                "LDAP bind failed: rc=49 cn=svc,dc=corp,dc=internal",
                "LDAP bind failed",
            ),
            (
                "LDAP search failed: rc=32 ou=people,dc=corp",
                "LDAP search failed",
            ),
            (
                "Configuration error: bad url ldap://svc:hunter2@host",
                "LDAP configuration is invalid",
            ),
            ("User not found in directory", "User not found in directory"),
            ("Invalid credentials", "Invalid credentials"),
            ("LDAP is not enabled in configuration", "LDAP is not enabled"),
            ("something unexpected at 10.1.2.3", "LDAP error"),
        ];
        for (raw, want) in cases {
            let got = classify_ldap_message(raw);
            assert_eq!(got, want, "for {raw:?}");
            for leak in ["10.", "hunter2", "cn=", "corp", "os error"] {
                assert!(!got.contains(leak), "{got:?} leaked {leak:?}");
            }
        }
    }

    #[test]
    fn bind_failure_wins_over_tls_words_in_detail() {
        assert_eq!(
            classify_ldap_message("LDAP bind failed: tls required"),
            "LDAP bind failed"
        );
    }
}
