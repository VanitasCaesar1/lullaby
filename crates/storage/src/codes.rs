use lullaby_common::{sha256_hex, AuthorizationCode, Error, Result};
use sqlx::{PgConnection, PgPool};

/// How long a used code is remembered, so a replay within it revokes what the first exchange issued.
pub const USED_CODE_RETENTION_MINUTES: i64 = 10;

pub struct CodeStore {
    pool: PgPool,
}

/// Authorization codes are stored as the SHA-256 hash of the code, so a database
/// read yields nothing redeemable. Every method takes the code the client holds and hashes it
/// here; a returned [`AuthorizationCode`] carries that same code back in `code`, never the hash.
impl CodeStore {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    /// Store an authorization code
    pub async fn create(&self, code: &AuthorizationCode) -> Result<()> {
        let mut conn = self
            .pool
            .acquire()
            .await
            .map_err(|e| Error::Storage(format!("Failed to store auth code: {}", e)))?;
        self.create_in(&mut conn, code).await
    }

    /// [`Self::create`] on the caller's connection or transaction (`&mut tx`).
    pub async fn create_in(&self, conn: &mut PgConnection, code: &AuthorizationCode) -> Result<()> {
        sqlx::query(
            "INSERT INTO authorization_codes (code, client_id, user_id, redirect_uri, scopes, \
             code_challenge, code_challenge_method, nonce, created_at, expires_at, used, \
             amr, acr, auth_time, sso_org_id) \
              VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15)",
        )
        .bind(sha256_hex(&code.code))
        .bind(&code.client_id)
        .bind(code.user_id)
        .bind(&code.redirect_uri)
        .bind(serde_json::to_value(&code.scopes).unwrap_or_default())
        .bind(&code.code_challenge)
        .bind(&code.code_challenge_method)
        .bind(&code.nonce)
        .bind(code.created_at)
        .bind(code.expires_at)
        .bind(code.used)
        .bind(&code.amr)
        .bind(&code.acr)
        .bind(code.auth_time)
        .bind(code.sso_org_id)
        .execute(&mut *conn)
        .await
        .map_err(|e| Error::Storage(format!("Failed to store auth code: {}", e)))?;
        tracing::debug!(client_id = %code.client_id, "Authorization code stored");
        Ok(())
    }

    /// Atomically consume an authorization code (one-time use).
    ///
    /// A single `UPDATE ... WHERE used = FALSE AND expires_at > NOW() RETURNING *`
    /// claims the code, so of N concurrent exchanges exactly one gets `Some`.
    /// Missing, already-used and expired codes all return `None`. The returned
    /// code reflects the post-claim row (`used == true`). Expired rows are left
    /// for `cleanup_expired`.
    ///
    /// The claim records `session_id`, the session the exchange creates, and the time, so a later
    /// presentation of the same code can revoke that session ([`Self::replayed_session`]).
    pub async fn consume(
        &self,
        code: &str,
        session_id: uuid::Uuid,
    ) -> Result<Option<AuthorizationCode>> {
        let row = sqlx::query_as::<_, CodeRow>(&format!(
            "UPDATE authorization_codes SET used = TRUE, session_id = $2, consumed_at = NOW() \
             WHERE code = $1 AND used = FALSE AND expires_at > NOW() \
             RETURNING {CODE_COLUMNS}"
        ))
        .bind(sha256_hex(code))
        .bind(session_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| Error::Storage(format!("Failed to consume auth code: {}", e)))?;

        if row.is_some() {
            tracing::debug!("Authorization code consumed");
        }
        Ok(row.map(|r| r.into_code(code)))
    }

    /// The session created by the exchange that used `code`, while its marker is kept
    /// ([`USED_CODE_RETENTION_MINUTES`]). `None` for a code that is unknown, unused or too old.
    pub async fn replayed_session(&self, code: &str) -> Result<Option<(uuid::Uuid, uuid::Uuid)>> {
        sqlx::query_as::<_, (uuid::Uuid, uuid::Uuid)>(&format!(
            "SELECT user_id, session_id FROM authorization_codes \
             WHERE code = $1 AND used = TRUE AND session_id IS NOT NULL \
             AND consumed_at > NOW() - INTERVAL '{USED_CODE_RETENTION_MINUTES} minutes'"
        ))
        .bind(sha256_hex(code))
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| Error::Storage(format!("Failed to look up a used auth code: {e}")))
    }

    pub async fn get(&self, code: &str) -> Result<Option<AuthorizationCode>> {
        let row = sqlx::query_as::<_, CodeRow>(&format!(
            "SELECT {CODE_COLUMNS} FROM authorization_codes WHERE code = $1"
        ))
        .bind(sha256_hex(code))
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| Error::Storage(format!("Failed to get auth code: {e}")))?;
        Ok(row.map(|r| r.into_code(code)))
    }

    /// Delete an authorization code
    pub async fn delete(&self, code: &str) -> Result<()> {
        self.delete_inner(code).await
    }

    async fn delete_inner(&self, code: &str) -> Result<()> {
        sqlx::query("DELETE FROM authorization_codes WHERE code = $1")
            .bind(sha256_hex(code))
            .execute(&self.pool)
            .await
            .map_err(|e| Error::Storage(format!("Failed to delete auth code: {}", e)))?;
        Ok(())
    }

    /// Delete expired authorization codes, and used ones once their replay marker has aged out
    /// ([`USED_CODE_RETENTION_MINUTES`] after the exchange).
    pub async fn cleanup_expired(&self) -> Result<usize> {
        let result = sqlx::query(&format!(
            "DELETE FROM authorization_codes WHERE \
             (used = FALSE AND expires_at < NOW()) OR \
             (used = TRUE AND COALESCE(consumed_at, created_at) \
                < NOW() - INTERVAL '{USED_CODE_RETENTION_MINUTES} minutes')"
        ))
        .execute(&self.pool)
        .await
        .map_err(|e| Error::Storage(format!("Failed to cleanup auth codes: {}", e)))?;
        Ok(result.rows_affected() as usize)
    }
}

/// Every `authorization_codes` column [`CodeRow`] reads, in struct order (no `SELECT *`).
const CODE_COLUMNS: &str = "code, client_id, user_id, redirect_uri, scopes, code_challenge, \
     code_challenge_method, nonce, created_at, expires_at, used, amr, acr, auth_time, sso_org_id";

#[derive(sqlx::FromRow)]
struct CodeRow {
    code: String,
    client_id: String,
    user_id: uuid::Uuid,
    redirect_uri: String,
    scopes: serde_json::Value,
    code_challenge: Option<String>,
    code_challenge_method: Option<String>,
    nonce: Option<String>,
    created_at: chrono::DateTime<chrono::Utc>,
    expires_at: chrono::DateTime<chrono::Utc>,
    used: bool,
    amr: Vec<String>,
    acr: Option<String>,
    auth_time: Option<chrono::DateTime<chrono::Utc>>,
    sso_org_id: Option<uuid::Uuid>,
}

impl CodeRow {
    /// The row as a code, carrying the `code` the caller presented (the row has only its hash).
    fn into_code(self, presented: &str) -> AuthorizationCode {
        let mut code = AuthorizationCode::from(self);
        code.code = presented.to_string();
        code
    }
}

impl From<CodeRow> for AuthorizationCode {
    fn from(r: CodeRow) -> Self {
        AuthorizationCode {
            code: r.code,
            client_id: r.client_id,
            user_id: r.user_id,
            redirect_uri: r.redirect_uri,
            scopes: serde_json::from_value(r.scopes).unwrap_or_default(),
            code_challenge: r.code_challenge,
            code_challenge_method: r.code_challenge_method,
            nonce: r.nonce,
            created_at: r.created_at,
            expires_at: r.expires_at,
            used: r.used,
            amr: r.amr,
            acr: r.acr,
            auth_time: r.auth_time,
            sso_org_id: r.sso_org_id,
        }
    }
}
