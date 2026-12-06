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
    /// Upgrade a plain `ldap://` connection with STARTTLS before the bind.
    #[serde(default)]
    pub starttls: bool,
    /// Allow `ldap://` with no TLS at all. Unsafe: passwords cross the network in clear text.
    #[serde(default)]
    pub allow_plaintext: bool,
}

/// The URL scheme decides whether the connection is encrypted: refuse clear text unless the
/// operator asked for STARTTLS or named the risk with `allow_plaintext`.
fn check_transport(config: &LdapConfig) -> Result<(), LdapError> {
    let url = config.url.trim();
    let scheme = url.split_once("://").map(|(s, _)| s.to_ascii_lowercase());
    match scheme.as_deref() {
        Some("ldaps") => Ok(()),
        Some("ldap") if config.tls.starttls || config.tls.allow_plaintext => Ok(()),
        Some("ldap") => Err(LdapError::Config(
            "ldap:// sends passwords in clear text: use ldaps://, or set ldap.tls.starttls = true \
             (or, unsafe, ldap.tls.allow_plaintext = true)"
                .into(),
        )),
        _ => Err(LdapError::Config(
            "ldap.url must start with ldaps:// or ldap://".into(),
        )),
    }
}

/// Load the PEM bundle at `ca_cert_path`. Every certificate in it is trusted in addition to
/// the system roots, so a directory with a private CA still verifies like any other server.
fn load_ca_certificates(path: &str) -> Result<Vec<native_tls::Certificate>, LdapError> {
    const END: &str = "-----END CERTIFICATE-----";
    let pem = std::fs::read_to_string(path)
        .map_err(|e| LdapError::Config(format!("ldap.tls.ca_cert_path cannot be read: {e}")))?;
    let mut certs = Vec::new();
    for block in pem.split_inclusive(END).filter(|b| b.contains(END)) {
        let cert = native_tls::Certificate::from_pem(block.as_bytes()).map_err(|e| {
            LdapError::Config(format!(
                "ldap.tls.ca_cert_path holds an invalid certificate: {e}"
            ))
        })?;
        certs.push(cert);
    }
    if certs.is_empty() {
        return Err(LdapError::Config(
            "ldap.tls.ca_cert_path holds no PEM certificate".into(),
        ));
    }
    Ok(certs)
}

/// Build the connection settings: timeout, STARTTLS, the extra root CAs and, only when the
/// operator asked for it, no certificate verification.
fn tls_settings(config: &LdapConfig) -> Result<LdapConnSettings, LdapError> {
    let mut settings = LdapConnSettings::new()
        .set_conn_timeout(std::time::Duration::from_secs(
            config.pool.connection_timeout_secs,
        ))
        .set_starttls(config.tls.starttls);
    let mut builder = native_tls::TlsConnector::builder();
    if !config.tls.ca_cert_path.trim().is_empty() {
        for cert in load_ca_certificates(config.tls.ca_cert_path.trim())? {
            builder.add_root_certificate(cert);
        }
    }
    if config.tls.danger_accept_invalid_certs {
        builder.danger_accept_invalid_certs(true);
        settings = settings.set_no_tls_verify(true);
    }
    let connector = builder
        .build()
        .map_err(|e| LdapError::Config(format!("LDAP TLS setup failed: {e}")))?;
    Ok(settings.set_connector(connector))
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
    /// Returns [`LdapError::NotEnabled`] if `config.enabled` is false, and [`LdapError::Config`]
    /// for a clear-text `ldap://` URL without `starttls` or `allow_plaintext`, another URL
    /// scheme, or a `ca_cert_path` that cannot be read or holds no certificate.
    pub fn new(config: LdapConfig) -> Result<Self, LdapError> {
        if !config.enabled {
            return Err(LdapError::NotEnabled);
        }
        check_transport(&config)?;
        // Fail on an unreadable or malformed CA file now, not at the first sign-in.
        tls_settings(&config)?;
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
        let settings = tls_settings(&self.config)?;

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
        let mut cfg = base_config(url);
        cfg.tls.allow_plaintext = true;
        LdapService::new(cfg).expect("enabled config")
    }

    fn base_config(url: &str) -> LdapConfig {
        LdapConfig {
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
                starttls: false,
                allow_plaintext: false,
            },
        }
    }

    const TEST_CA_PEM: &str = "-----BEGIN CERTIFICATE-----
MIICGjCCAcACCQDonb75tyKH0zAKBggqhkjOPQQDAjAaMRgwFgYDVQQDDA9sdWxs
YWJ5LXRlc3QtY2EwIBcNMjYxMjA2MTkwNjM2WhgPMjEyNjExMTIxOTA2MzZaMBox
GDAWBgNVBAMMD2x1bGxhYnktdGVzdC1jYTCCAUswggEDBgcqhkjOPQIBMIH3AgEB
MCwGByqGSM49AQECIQD/////AAAAAQAAAAAAAAAAAAAAAP///////////////zBb
BCD/////AAAAAQAAAAAAAAAAAAAAAP///////////////AQgWsY12Ko6k+ez671V
dpiGvGUdBrDMU7D2O848PifSYEsDFQDEnTYIhucEk2pmeOETnSa3gZ9+kARBBGsX
0fLhLEJH+Lzm5WOkQPJ3A32BLeszoPShOUXYmMKWT+NC4v4af5uO5+tKfA+eFivO
M1drMV7Oy7ZAaDe/UfUCIQD/////AAAAAP//////////vOb6racXnoTzucrC/GMl
UQIBAQNCAAQJ4MKkT2a3gwa1cafIBwLRw8uKiFbYTtg65Lp8x5Lb2WhqI635HpIg
47MyihgW1cM9D++SPgp74B/d6ZE5LPsoMAoGCCqGSM49BAMCA0gAMEUCICtBTzFF
XycmYtltWtcnmc1kfKzCpzaC4TnuCaIpTIo1AiEA0uRhs9z3ZyMcs/GRXldlHYLN
ymodzNCrt6MpJWdqbNA=
-----END CERTIFICATE-----
";

    fn config_with(url: &str, tls: impl FnOnce(&mut LdapTlsConfig)) -> LdapConfig {
        let mut cfg = base_config(url);
        tls(&mut cfg.tls);
        cfg
    }

    fn temp_file(name: &str, contents: &str) -> std::path::PathBuf {
        let path =
            std::env::temp_dir().join(format!("lullaby_ldap_test_{}_{name}", std::process::id()));
        std::fs::write(&path, contents).expect("write temp file");
        path
    }

    #[test]
    fn plain_ldap_is_refused_without_starttls_or_allow_plaintext() {
        let cfg = config_with("ldap://dir.example.org", |_| {});
        assert!(matches!(LdapService::new(cfg), Err(LdapError::Config(_))));
    }

    #[test]
    fn plain_ldap_is_accepted_with_starttls() {
        let cfg = config_with("ldap://dir.example.org", |t| t.starttls = true);
        assert!(LdapService::new(cfg).is_ok());
    }

    #[test]
    fn plain_ldap_is_accepted_when_plaintext_is_allowed_explicitly() {
        let cfg = config_with("ldap://dir.example.org", |t| t.allow_plaintext = true);
        assert!(LdapService::new(cfg).is_ok());
    }

    #[test]
    fn ldaps_is_accepted() {
        let cfg = config_with("ldaps://dir.example.org", |_| {});
        assert!(LdapService::new(cfg).is_ok());
    }

    #[test]
    fn another_scheme_is_refused() {
        for url in [
            "http://dir.example.org",
            "ldapi:///var/run/ldapi",
            "dir.example.org",
        ] {
            let cfg = config_with(url, |t| t.allow_plaintext = true);
            assert!(
                matches!(LdapService::new(cfg), Err(LdapError::Config(_))),
                "{url}"
            );
        }
    }

    #[test]
    fn an_unreadable_ca_file_is_refused_with_a_config_error() {
        let cfg = config_with("ldaps://dir.example.org", |t| {
            t.ca_cert_path = "/nonexistent/lullaby/ca.pem".into();
        });
        assert!(matches!(tls_settings(&cfg), Err(LdapError::Config(_))));
        assert!(matches!(LdapService::new(cfg), Err(LdapError::Config(_))));
    }

    #[test]
    fn a_ca_file_with_no_certificate_is_refused() {
        let path = temp_file("empty.pem", "not a certificate\n");
        let cfg = config_with("ldaps://dir.example.org", |t| {
            t.ca_cert_path = path.to_string_lossy().into_owned();
        });
        let result = tls_settings(&cfg);
        let _ = std::fs::remove_file(&path);
        assert!(matches!(result, Err(LdapError::Config(_))));
    }

    #[test]
    fn a_valid_ca_file_loads() {
        let path = temp_file("ca.pem", TEST_CA_PEM);
        let cfg = config_with("ldaps://dir.example.org", |t| {
            t.ca_cert_path = path.to_string_lossy().into_owned();
        });
        let result = tls_settings(&cfg);
        let _ = std::fs::remove_file(&path);
        assert!(result.is_ok(), "{:?}", result.err());
    }

    #[test]
    fn starttls_is_applied_to_the_connection_settings() {
        let on = config_with("ldap://dir.example.org", |t| t.starttls = true);
        assert!(tls_settings(&on).expect("settings").starttls());
        let off = config_with("ldaps://dir.example.org", |_| {});
        assert!(!tls_settings(&off).expect("settings").starttls());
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
