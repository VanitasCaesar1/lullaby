/// LDAP authentication and directory sync service.
///
/// Supports Active Directory, OpenLDAP, and any RFC 4511-compliant LDAP server.
/// Used to authenticate an operator's internal staff against a corporate directory.
///
/// # Flow
/// 1. Bind with service account to search the directory
/// 2. Find the user's DN by email or sAMAccountName
/// 3. Bind with the user's DN + password to verify credentials
/// 4. Fetch group memberships → map to lullaby roles
/// 5. Return a resolved [`LdapIdentity`] for session issuance
use std::collections::HashMap;

use ldap3::{Ldap, LdapConnAsync, LdapConnSettings, Scope, SearchEntry};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tracing::{debug, info, warn};

// ── Error type ────────────────────────────────────────────────────────────────

#[derive(Debug, Error)]
pub enum LdapError {
    #[error("LDAP connection failed: {0}")]
    Connection(String),

    #[error("LDAP bind failed: {0}")]
    Bind(String),

    #[error("LDAP search failed: {0}")]
    Search(String),

    #[error("User not found in directory")]
    UserNotFound,

    #[error("Invalid credentials")]
    InvalidCredentials,

    #[error("LDAP is not enabled in configuration")]
    NotEnabled,

    #[error("Configuration error: {0}")]
    Config(String),
}

// ── Config types (mirrors config.toml [ldap] section) ────────────────────────

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct LdapConfig {
    pub enabled: bool,
    pub url: String,
    pub base_dn: String,
    pub bind_dn: String,
    pub bind_password: String,
    pub user_search_base: String,
    pub user_search_filter: String,
    pub attr_email: String,
    pub attr_display_name: String,
    pub attr_first_name: String,
    pub attr_last_name: String,
    pub attr_employee_id: String,
    pub group_search_base: String,
    pub group_search_filter: String,
    pub attr_group_name: String,
    pub role_mappings: HashMap<String, String>,
    pub pool: LdapPoolConfig,
    pub tls: LdapTlsConfig,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct LdapPoolConfig {
    pub min_connections: u32,
    pub max_connections: u32,
    pub connection_timeout_secs: u64,
    pub idle_timeout_secs: u64,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct LdapTlsConfig {
    pub danger_accept_invalid_certs: bool,
    pub ca_cert_path: String,
}

// ── Resolved identity returned after successful LDAP auth ────────────────────

#[derive(Debug, Clone)]
pub struct LdapIdentity {
    /// User's DN in the directory (e.g. "CN=John,OU=Users,DC=corp,DC=example,DC=com")
    pub dn: String,
    pub email: String,
    pub display_name: Option<String>,
    pub first_name: Option<String>,
    pub last_name: Option<String>,
    pub employee_id: Option<String>,
    /// LDAP group names the user belongs to
    pub groups: Vec<String>,
    /// Mapped lullaby role (derived from role_mappings)
    pub role: Option<String>,
}

// ── LDAP sync status (for admin Directory page) ───────────────────────────────

#[derive(Debug, Clone, Serialize)]
pub struct LdapSyncStatus {
    pub connected: bool,
    pub last_sync: Option<String>,
    pub user_count: Option<u64>,
    pub group_count: Option<u64>,
    pub error: Option<String>,
}

// ── Service ───────────────────────────────────────────────────────────────────

pub struct LdapService {
    config: LdapConfig,
}

impl LdapService {
    /// Create a new LDAP service from config.
    ///
    /// # Errors
    /// Returns [`LdapError::NotEnabled`] if `config.enabled` is false.
    pub fn new(config: LdapConfig) -> Result<Self, LdapError> {
        if !config.enabled {
            return Err(LdapError::NotEnabled);
        }
        Ok(Self { config })
    }

    /// Authenticate a user against the LDAP directory.
    ///
    /// `login` can be an email address or a sAMAccountName — the
    /// `user_search_filter` template controls which attributes are searched.
    ///
    /// # Errors
    /// - [`LdapError::UserNotFound`] if no matching entry exists
    /// - [`LdapError::InvalidCredentials`] if the user bind fails
    /// - [`LdapError::Connection`] / [`LdapError::Bind`] on network/auth errors
    pub async fn authenticate(
        &self,
        login: &str,
        password: &str,
    ) -> Result<LdapIdentity, LdapError> {
        // A simple bind with a name and an empty password is an unauthenticated bind
        // (RFC 4513 §5.1.2): many directories answer it with success, which would sign
        // anyone in as any account. Refuse it before the directory is asked.
        if password.is_empty() {
            return Err(LdapError::InvalidCredentials);
        }
        let mut ldap = self.connect_and_bind_service().await?;

        // Step 1: find the user's DN
        let user_dn = self.find_user_dn(&mut ldap, login).await?;
        debug!("Found user DN");

        // Step 2: bind as the user to verify password
        let res = ldap
            .simple_bind(&user_dn, password)
            .await
            .map_err(|e| LdapError::Bind(e.to_string()))?;

        if res.rc != 0 {
            warn!(rc = res.rc, "User bind failed — invalid credentials");
            return Err(LdapError::InvalidCredentials);
        }

        // Step 3: re-bind as service account to fetch attributes + groups
        let _ = ldap
            .simple_bind(&self.config.bind_dn, &self.config.bind_password)
            .await;

        // Step 4: fetch user attributes
        let identity = self
            .fetch_user_attributes(&mut ldap, &user_dn, login)
            .await?;

        let _ = ldap.unbind().await;
        info!(
            identity = %lullaby_common::redact::redact(&identity.email),
            "LDAP authentication successful"
        );
        Ok(identity)
    }

    /// Test the LDAP connection and service account bind.
    /// Returns a [`LdapSyncStatus`] suitable for the admin Directory page.
    pub async fn test_connection(&self) -> LdapSyncStatus {
        match self.connect_and_bind_service().await {
            Ok(mut ldap) => {
                // Count users and groups for the status panel
                let user_count = self
                    .count_entries(
                        &mut ldap,
                        &self.config.user_search_base,
                        "(objectClass=person)",
                    )
                    .await
                    .ok();
                let group_count = if !self.config.group_search_base.is_empty() {
                    self.count_entries(
                        &mut ldap,
                        &self.config.group_search_base,
                        "(objectClass=group)",
                    )
                    .await
                    .ok()
                } else {
                    None
                };
                let _ = ldap.unbind().await;
                LdapSyncStatus {
                    connected: true,
                    last_sync: None,
                    user_count,
                    group_count,
                    error: None,
                }
            }
            Err(e) => LdapSyncStatus {
                connected: false,
                last_sync: None,
                user_count: None,
                group_count: None,
                error: Some(e.to_string()),
            },
        }
    }

    // ── Private helpers ───────────────────────────────────────────────────────

    /// Open a connection and bind with the service account.
    async fn connect_and_bind_service(&self) -> Result<Ldap, LdapError> {
        let settings = LdapConnSettings::new().set_conn_timeout(std::time::Duration::from_secs(
            self.config.pool.connection_timeout_secs,
        ));

        let (conn, mut ldap) = LdapConnAsync::with_settings(settings, &self.config.url)
            .await
            .map_err(|e| LdapError::Connection(e.to_string()))?;

        // Drive the connection in the background
        ldap3::drive!(conn);

        // Bind with service account
        let res = ldap
            .simple_bind(&self.config.bind_dn, &self.config.bind_password)
            .await
            .map_err(|e| LdapError::Bind(e.to_string()))?;

        if res.rc != 0 {
            return Err(LdapError::Bind(format!(
                "Service account bind failed (rc={}): {}",
                res.rc, res.text
            )));
        }

        Ok(ldap)
    }

    /// Search for a user and return their DN.
    async fn find_user_dn(&self, ldap: &mut Ldap, login: &str) -> Result<String, LdapError> {
        // Escape special LDAP filter characters to prevent injection
        let safe_login = escape_ldap_filter(login);
        let filter = self
            .config
            .user_search_filter
            .replace("{login}", &safe_login);

        let (entries, _res) = ldap
            .search(
                &self.config.user_search_base,
                Scope::Subtree,
                &filter,
                vec!["dn"],
            )
            .await
            .map_err(|e| LdapError::Search(e.to_string()))?
            .success()
            .map_err(|e| LdapError::Search(e.to_string()))?;

        let entry = entries.into_iter().next().ok_or(LdapError::UserNotFound)?;
        let parsed = SearchEntry::construct(entry);
        Ok(parsed.dn)
    }

    /// Fetch user attributes and group memberships after authentication.
    async fn fetch_user_attributes(
        &self,
        ldap: &mut Ldap,
        user_dn: &str,
        login: &str,
    ) -> Result<LdapIdentity, LdapError> {
        let attrs = vec![
            self.config.attr_email.as_str(),
            self.config.attr_display_name.as_str(),
            self.config.attr_first_name.as_str(),
            self.config.attr_last_name.as_str(),
            self.config.attr_employee_id.as_str(),
        ];

        let (entries, _) = ldap
            .search(user_dn, Scope::Base, "(objectClass=*)", attrs)
            .await
            .map_err(|e| LdapError::Search(e.to_string()))?
            .success()
            .map_err(|e| LdapError::Search(e.to_string()))?;

        let entry = entries.into_iter().next().ok_or(LdapError::UserNotFound)?;
        let parsed = SearchEntry::construct(entry);

        let get = |attr: &str| -> Option<String> { parsed.attrs.get(attr)?.first().cloned() };

        let email = get(&self.config.attr_email).unwrap_or_else(|| login.to_string());

        // Fetch groups
        let groups = self
            .fetch_user_groups(ldap, user_dn)
            .await
            .unwrap_or_default();

        // Map groups to role (first match wins)
        let role = groups
            .iter()
            .find_map(|g| self.config.role_mappings.get(g).cloned());

        Ok(LdapIdentity {
            dn: user_dn.to_string(),
            email,
            display_name: get(&self.config.attr_display_name),
            first_name: get(&self.config.attr_first_name),
            last_name: get(&self.config.attr_last_name),
            employee_id: get(&self.config.attr_employee_id),
            groups,
            role,
        })
    }

    /// Fetch the LDAP groups a user belongs to.
    async fn fetch_user_groups(
        &self,
        ldap: &mut Ldap,
        user_dn: &str,
    ) -> Result<Vec<String>, LdapError> {
        if self.config.group_search_base.is_empty() {
            return Ok(vec![]);
        }

        let safe_dn = escape_ldap_filter(user_dn);
        let filter = self
            .config
            .group_search_filter
            .replace("{user_dn}", &safe_dn);

        let (entries, _) = ldap
            .search(
                &self.config.group_search_base,
                Scope::Subtree,
                &filter,
                vec![self.config.attr_group_name.as_str()],
            )
            .await
            .map_err(|e| LdapError::Search(e.to_string()))?
            .success()
            .map_err(|e| LdapError::Search(e.to_string()))?;

        let groups = entries
            .into_iter()
            .map(SearchEntry::construct)
            .filter_map(|e| {
                e.attrs
                    .get(&self.config.attr_group_name)
                    .and_then(|v| v.first().cloned())
            })
            .collect();

        Ok(groups)
    }

    /// Count entries in a search base (used for sync status).
    async fn count_entries(
        &self,
        ldap: &mut Ldap,
        base: &str,
        filter: &str,
    ) -> Result<u64, LdapError> {
        let (entries, _) = ldap
            .search(base, Scope::Subtree, filter, vec!["dn"])
            .await
            .map_err(|e| LdapError::Search(e.to_string()))?
            .success()
            .map_err(|e| LdapError::Search(e.to_string()))?;

        Ok(entries.len() as u64)
    }
}

// ── LDAP filter injection prevention ─────────────────────────────────────────

/// Escape special characters in LDAP filter values (RFC 4515).
///
/// Prevents LDAP injection attacks when user-supplied input is interpolated
/// into search filters.
fn escape_ldap_filter(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for c in input.chars() {
        match c {
            '\\' => out.push_str("\\5c"),
            '*' => out.push_str("\\2a"),
            '(' => out.push_str("\\28"),
            ')' => out.push_str("\\29"),
            '\0' => out.push_str("\\00"),
            _ => out.push(c),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn service(url: &str) -> LdapService {
        LdapService::new(LdapConfig {
            enabled: true,
            url: url.into(),
            base_dn: "dc=example,dc=org".into(),
            bind_dn: "cn=service,dc=example,dc=org".into(),
            bind_password: "service-secret".into(),
            user_search_base: "ou=people,dc=example,dc=org".into(),
            user_search_filter: "(mail={login})".into(),
            attr_email: "mail".into(),
            attr_display_name: "displayName".into(),
            attr_first_name: "givenName".into(),
            attr_last_name: "sn".into(),
            attr_employee_id: "employeeNumber".into(),
            group_search_base: String::new(),
            group_search_filter: String::new(),
            attr_group_name: "cn".into(),
            role_mappings: HashMap::new(),
            pool: LdapPoolConfig {
                min_connections: 1,
                max_connections: 1,
                connection_timeout_secs: 1,
                idle_timeout_secs: 1,
            },
            tls: LdapTlsConfig {
                danger_accept_invalid_certs: false,
                ca_cert_path: String::new(),
            },
        })
        .expect("enabled config")
    }

    #[tokio::test]
    async fn an_empty_password_is_refused_before_the_directory_is_asked() {
        // Nothing listens on port 1: a request that reached the directory would fail as a
        // connection error, so `InvalidCredentials` shows the guard answered first.
        let ldap = service("ldap://127.0.0.1:1");
        assert!(matches!(
            ldap.authenticate("someone@example.org", "").await,
            Err(LdapError::InvalidCredentials)
        ));
        assert!(matches!(
            ldap.authenticate("someone@example.org", "a password").await,
            Err(LdapError::Connection(_))
        ));
    }
}
