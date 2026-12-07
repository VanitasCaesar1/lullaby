use std::sync::{Arc, OnceLock};

use argon2::{
    password_hash::{rand_core::OsRng, PasswordHash, PasswordHasher, PasswordVerifier, SaltString},
    Algorithm, Argon2, Params, Version,
};
use lullaby_common::{Error, Result};
use tokio::sync::Semaphore;

/// Longest password (in bytes) we will hash or verify. Bounds the work an
/// unauthenticated caller can make one request cost.
pub const MAX_PASSWORD_BYTES: usize = 1024;

/// Message carried by the `Error::Validation` returned for an oversize password.
pub const PASSWORD_TOO_LONG: &str = "Password must be at most 1024 bytes";

/// OWASP minimum for Argon2id: 19 MiB memory, 2 iterations, 1 lane.
const ARGON2_M_COST_KIB: u32 = 19_456;
const ARGON2_T_COST: u32 = 2;
const ARGON2_P_COST: u32 = 1;

/// Ceilings on the cost a stored hash may ask for. `verify` runs a stored hash with the
/// parameters written in it, so without a ceiling a hash planted in `users.password_hash` (a
/// hand-edited row, a bulk import) with `m=4194304` makes one sign-in allocate 4 GiB; the
/// semaphore bounds how many run at once, not how big each is. The service writes m=19,456 KiB,
/// t=2, p=1. The ceilings sit well above that so hashes made elsewhere still verify: 64 MiB is
/// the memory most Argon2 libraries recommend (about 3.4x ours), t=10 is five times ours, and
/// p=8 covers servers that tuned for many cores. One verify at the ceiling costs well under a
/// second and 64 MiB.
const MAX_STORED_M_COST_KIB: u32 = 65_536;
const MAX_STORED_T_COST: u32 = 10;
const MAX_STORED_P_COST: u32 = 8;

/// Why a stored hash is not run. Every refusal answers "wrong password" ([`PasswordService::verify`]
/// returns `Ok(false)`), so a bad row never turns a sign-in into a 500 and never costs more than
/// parsing it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum HashRefusal {
    /// Not a PHC string (empty, truncated, another scheme such as bcrypt).
    InvalidFormat,
    /// A PHC string for something other than Argon2id, Argon2i or Argon2d.
    UnsupportedAlgorithm,
    /// An Argon2 version other than 0x10 or 0x13.
    UnsupportedVersion,
    /// `m`, `t` or `p` is not a number or is over its ceiling.
    CostTooHigh,
}

impl HashRefusal {
    /// A stable value for the log line; never part of a response.
    fn code(self) -> &'static str {
        match self {
            Self::InvalidFormat => "invalid_hash_format",
            Self::UnsupportedAlgorithm => "unsupported_hash_algorithm",
            Self::UnsupportedVersion => "unsupported_hash_version",
            Self::CostTooHigh => "hash_cost_too_high",
        }
    }
}

/// Parse a stored hash and check it against the allow-list, before anything expensive runs.
pub(crate) fn parse_stored(hash: &str) -> std::result::Result<PasswordHash<'_>, HashRefusal> {
    let parsed = PasswordHash::new(hash).map_err(|_| HashRefusal::InvalidFormat)?;
    if !matches!(
        parsed.algorithm.as_str(),
        "argon2id" | "argon2i" | "argon2d"
    ) {
        return Err(HashRefusal::UnsupportedAlgorithm);
    }
    if !matches!(parsed.version, None | Some(0x10) | Some(0x13)) {
        return Err(HashRefusal::UnsupportedVersion);
    }
    // An absent parameter takes the Argon2 default (19,456 KiB, 2, 1), inside every ceiling.
    for (name, ceiling) in [
        ("m", MAX_STORED_M_COST_KIB),
        ("t", MAX_STORED_T_COST),
        ("p", MAX_STORED_P_COST),
    ] {
        if let Some(value) = parsed.params.get(name) {
            match value.decimal() {
                Ok(n) if n <= ceiling => {}
                _ => return Err(HashRefusal::CostTooHigh),
            }
        }
    }
    Ok(parsed)
}

/// Caps concurrent Argon2 jobs so a burst of logins cannot occupy the whole
/// blocking pool (and its ~19 MiB per job of memory).
static HASH_PERMITS: OnceLock<Arc<Semaphore>> = OnceLock::new();

fn hash_permits() -> Arc<Semaphore> {
    HASH_PERMITS
        .get_or_init(|| {
            let n = std::thread::available_parallelism()
                .map(|n| n.get())
                .unwrap_or(2)
                .max(2);
            Arc::new(Semaphore::new(n))
        })
        .clone()
}

pub(crate) fn hasher() -> Result<Argon2<'static>> {
    let params = Params::new(ARGON2_M_COST_KIB, ARGON2_T_COST, ARGON2_P_COST, None)
        .map_err(|e| Error::Internal(format!("Invalid Argon2 parameters: {}", e)))?;
    Ok(Argon2::new(Algorithm::Argon2id, Version::V0x13, params))
}

/// Run one CPU-bound Argon2 job on the blocking pool behind the global Argon2 semaphore, the
/// same limit password sign-ins use, so another caller of Argon2 (backup codes) cannot starve them.
pub(crate) async fn run_hashing<T: Send + 'static>(
    job: impl FnOnce() -> T + Send + 'static,
) -> Result<T> {
    let _permit = hash_permits()
        .acquire_owned()
        .await
        .map_err(|e| Error::Internal(format!("Hash semaphore closed: {}", e)))?;
    tokio::task::spawn_blocking(job)
        .await
        .map_err(|e| Error::Internal(format!("Hash task panicked: {}", e)))
}

pub struct PasswordService;

impl PasswordService {
    /// Hash a password using Argon2id with explicit OWASP-minimum parameters.
    /// Rejects passwords over [`MAX_PASSWORD_BYTES`] before hashing.
    /// This is CPU-intensive (~100ms) — async callers use [`Self::hash_async`].
    pub fn hash(password: &str) -> Result<String> {
        if password.len() > MAX_PASSWORD_BYTES {
            return Err(Error::Validation(PASSWORD_TOO_LONG.to_string()));
        }
        let salt = SaltString::generate(&mut OsRng);

        let hash = hasher()?
            .hash_password(password.as_bytes(), &salt)
            .map_err(|e| Error::Validation(format!("Failed to hash password: {}", e)))?;

        Ok(hash.to_string())
    }

    /// Hash a password on the blocking pool, behind the global Argon2 semaphore.
    pub async fn hash_async(password: String) -> Result<String> {
        if password.len() > MAX_PASSWORD_BYTES {
            return Err(Error::Validation(PASSWORD_TOO_LONG.to_string()));
        }
        let _permit = hash_permits()
            .acquire_owned()
            .await
            .map_err(|e| Error::Internal(format!("Hash semaphore closed: {}", e)))?;
        tokio::task::spawn_blocking(move || Self::hash(&password))
            .await
            .map_err(|e| Error::Validation(format!("Hash task panicked: {}", e)))?
    }

    /// Verify a password against a stored PHC hash.
    /// The algorithm, version and cost parameters come from the stored hash,
    /// so hashes created under older parameters keep verifying, within the ceilings above.
    /// A password over [`MAX_PASSWORD_BYTES`] cannot match and returns `Ok(false)` without
    /// hashing. So does a stored hash that is not Argon2id/i/d in PHC form or asks for a cost
    /// over a ceiling: it is refused before any Argon2 work, with a warning that carries only the
    /// reason, and the caller answers it like any wrong password.
    /// This is CPU-intensive — async callers use [`Self::verify_async`].
    pub fn verify(password: &str, hash: &str) -> Result<bool> {
        Self::verify_with(password, hash, |parsed| {
            // `Argon2::default()` is only the carrier here: verify_password reads
            // algorithm, version and params from `parsed`.
            Argon2::default()
                .verify_password(password.as_bytes(), parsed)
                .is_ok()
        })
    }

    /// [`Self::verify`] with the expensive step injected, so a test can prove a refused hash
    /// never reaches it.
    fn verify_with(
        password: &str,
        hash: &str,
        run: impl FnOnce(&PasswordHash<'_>) -> bool,
    ) -> Result<bool> {
        if password.len() > MAX_PASSWORD_BYTES {
            return Ok(false);
        }
        match parse_stored(hash) {
            Ok(parsed) => Ok(run(&parsed)),
            Err(refusal) => {
                tracing::warn!(
                    reason = refusal.code(),
                    "Stored password hash refused; answering as a wrong password"
                );
                Ok(false)
            }
        }
    }

    /// Verify a password on the blocking pool, behind the global Argon2 semaphore.
    pub async fn verify_async(password: String, hash: String) -> Result<bool> {
        if password.len() > MAX_PASSWORD_BYTES {
            return Ok(false);
        }
        let _permit = hash_permits()
            .acquire_owned()
            .await
            .map_err(|e| Error::Internal(format!("Hash semaphore closed: {}", e)))?;
        tokio::task::spawn_blocking(move || Self::verify(&password, &hash))
            .await
            .map_err(|e| Error::Validation(format!("Verify task panicked: {}", e)))?
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn test_hash_and_verify() {
        let password = "secure_password_123";
        let hash = PasswordService::hash(password).unwrap();

        assert!(PasswordService::verify(password, &hash).unwrap());
        assert!(!PasswordService::verify("wrong_password", &hash).unwrap());
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn test_async_hash_and_verify() {
        let password = "secure_password_123".to_string();
        let hash = PasswordService::hash_async(password.clone()).await.unwrap();

        assert!(PasswordService::verify_async(password, hash.clone())
            .await
            .unwrap());
        assert!(!PasswordService::verify_async("wrong".to_string(), hash)
            .await
            .unwrap());
    }

    #[test]
    fn hash_uses_pinned_argon2id_params() {
        let hash = PasswordService::hash("secure_password_123").unwrap();
        assert!(
            hash.starts_with("$argon2id$v=19$m=19456,t=2,p=1$"),
            "{hash}"
        );
    }

    #[test]
    fn verify_accepts_hash_made_with_other_params() {
        let older = Argon2::new(
            Algorithm::Argon2id,
            Version::V0x13,
            Params::new(8 * 1024, 3, 1, None).unwrap(),
        );
        let salt = SaltString::generate(&mut OsRng);
        let stored = older
            .hash_password(b"legacy_password_1", &salt)
            .unwrap()
            .to_string();
        assert!(stored.contains("m=8192,t=3,p=1"));
        assert!(PasswordService::verify("legacy_password_1", &stored).unwrap());
        assert!(!PasswordService::verify("not_the_password", &stored).unwrap());
    }

    /// A well-formed PHC string with the given algorithm and costs and an all-zero 32-byte
    /// output. It parses, so it reaches the cost check; it can never verify.
    fn phc(algorithm: &str, m: u32, t: u32, p: u32) -> String {
        format!(
            "${algorithm}$v=19$m={m},t={t},p={p}$c29tZXNhbHRzb21lc2FsdA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
        )
    }

    /// A stored hash planted with a 1 GiB memory cost (the ceiling is 64 MiB) answers "wrong
    /// password" at once. Unchecked, the verify allocates and fills 1 GiB first; a hash asking for
    /// 4 GiB would allocate that.
    #[test]
    fn a_stored_hash_with_an_extreme_memory_cost_is_refused_quickly() {
        let planted = phc("argon2id", 1 << 20, 1, 1);
        let started = std::time::Instant::now();
        let verdict = PasswordService::verify("password", &planted);
        assert!(!verdict.unwrap());
        assert!(
            started.elapsed() < std::time::Duration::from_millis(250),
            "took {:?}: the planted cost was run",
            started.elapsed()
        );
    }

    /// The refusal happens before the expensive step, for each ceiling and each other reason.
    #[test]
    fn a_refused_stored_hash_never_reaches_the_argon2_run() {
        let refused = [
            phc("argon2id", u32::MAX, 1, 1),
            phc("argon2id", MAX_STORED_M_COST_KIB + 1, 2, 1),
            phc("argon2id", 19_456, MAX_STORED_T_COST + 1, 1),
            phc("argon2id", 19_456, 2, MAX_STORED_P_COST + 1),
            phc("argon2id", 19_456, u32::MAX, 1),
            phc("argon2id", 19_456, 2, u32::MAX),
            phc("argon2id", 19_456, 2, 1).replace("m=19456", "m=abc"),
            phc("scrypt", 19_456, 2, 1),
            phc("argon2id", 19_456, 2, 1).replace("v=19", "v=99"),
            "$2b$12$abcdefghijklmnopqrstuuABCDEFGHIJKLMNOPQRSTUVWXYZ01234".to_string(),
            String::new(),
            "not-a-real-hash".to_string(),
        ];
        for hash in &refused {
            let mut ran = false;
            let verdict = PasswordService::verify_with("password", hash, |_| {
                ran = true;
                true
            });
            assert!(!verdict.unwrap(), "{hash}");
            assert!(!ran, "ran Argon2 for {hash}");
        }
    }

    /// The edge of each ceiling, every Argon2 variant, and an absent parameter pass the check;
    /// the injected step is what decides the verdict.
    #[test]
    fn a_stored_hash_within_the_ceilings_reaches_the_argon2_run() {
        let allowed = [
            phc("argon2id", MAX_STORED_M_COST_KIB, MAX_STORED_T_COST, MAX_STORED_P_COST),
            phc("argon2id", ARGON2_M_COST_KIB, ARGON2_T_COST, ARGON2_P_COST),
            phc("argon2i", 8_192, 3, 1),
            phc("argon2d", 8_192, 3, 1),
            phc("argon2id", 19_456, 2, 1).replace("v=19", "v=16"),
            phc("argon2id", 19_456, 2, 1).replace("m=19456,t=2,p=1", "m=19456"),
            // The hash `PasswordService::hash` writes, and the sign-in path's stand-in for an
            // unknown identifier (`UNKNOWN_IDENTIFIER_HASH` in the API crate): still one verify.
            "$argon2id$v=19$m=19456,t=2,p=1$24spD1HiAgZ3pcGlKHbMng$9KV7BoFoP9o+1XRhuO+F45siqmffz2UPY3MP0/xXTRA"
                .to_string(),
        ];
        for hash in &allowed {
            for answer in [true, false] {
                let mut ran = false;
                let verdict = PasswordService::verify_with("password", hash, |_| {
                    ran = true;
                    answer
                });
                assert_eq!(verdict.unwrap(), answer, "{hash}");
                assert!(ran, "refused {hash}");
            }
        }
    }

    /// Argon2i and Argon2d hashes made elsewhere still verify for real.
    #[test]
    fn argon2i_and_argon2d_hashes_still_verify() {
        for algorithm in [Algorithm::Argon2i, Algorithm::Argon2d] {
            let hasher = Argon2::new(
                algorithm,
                Version::V0x13,
                Params::new(8 * 1024, 2, 2, None).unwrap(),
            );
            let salt = SaltString::generate(&mut OsRng);
            let stored = hasher
                .hash_password(b"elsewhere_password_1", &salt)
                .unwrap()
                .to_string();
            assert!(PasswordService::verify("elsewhere_password_1", &stored).unwrap());
            assert!(!PasswordService::verify("another_password_1", &stored).unwrap());
        }
    }

    #[test]
    fn oversize_password_rejected_before_hashing() {
        let at_cap = "a".repeat(MAX_PASSWORD_BYTES);
        let over = "a".repeat(MAX_PASSWORD_BYTES + 1);
        assert!(PasswordService::hash(&at_cap).is_ok());
        match PasswordService::hash(&over) {
            Err(Error::Validation(msg)) => assert_eq!(msg, PASSWORD_TOO_LONG),
            other => panic!("expected Validation error, got {:?}", other),
        }
        let stored = PasswordService::hash("secure_password_123").unwrap();
        assert!(!PasswordService::verify(&over, &stored).unwrap());
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn async_oversize_rejected() {
        let over = "a".repeat(MAX_PASSWORD_BYTES + 1);
        assert!(matches!(
            PasswordService::hash_async(over.clone()).await,
            Err(Error::Validation(_))
        ));
        let stored = PasswordService::hash_async("secure_password_123".into())
            .await
            .unwrap();
        assert!(!PasswordService::verify_async(over, stored).await.unwrap());
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn concurrent_verifies_complete() {
        let password = "secure_password_123".to_string();
        let hash = PasswordService::hash_async(password.clone()).await.unwrap();
        let mut tasks = tokio::task::JoinSet::new();
        for i in 0..32 {
            let (p, h) = (password.clone(), hash.clone());
            tasks.spawn(async move {
                let guess = if i % 2 == 0 { p } else { "wrong".to_string() };
                (i, PasswordService::verify_async(guess, h).await)
            });
        }
        let mut done = 0;
        while let Some(res) = tasks.join_next().await {
            let (i, verified) = res.unwrap();
            assert_eq!(verified.unwrap(), i % 2 == 0);
            done += 1;
        }
        assert_eq!(done, 32);
    }

    // --- Property-based tests ---
    // Note: Argon2 is intentionally slow (~100ms per hash), so we limit cases.

    proptest! {
        #![proptest_config(proptest::prelude::ProptestConfig::with_cases(5))]

        /// Any password must roundtrip through hash → verify.
        #[test]
        fn hash_verify_roundtrip(password in ".{8,64}") {
            let hash = PasswordService::hash(&password).unwrap();
            prop_assert!(PasswordService::verify(&password, &hash).unwrap());
        }

        /// A wrong password must never verify against a hash.
        #[test]
        fn wrong_password_rejected(
            real in "[a-zA-Z0-9!@#$%]{8,32}",
            fake in "[a-zA-Z0-9!@#$%]{8,32}",
        ) {
            prop_assume!(real != fake);
            let hash = PasswordService::hash(&real).unwrap();
            prop_assert!(!PasswordService::verify(&fake, &hash).unwrap());
        }

        /// Same password hashed twice produces different hashes (unique salts).
        #[test]
        fn different_salts(password in ".{8,32}") {
            let h1 = PasswordService::hash(&password).unwrap();
            let h2 = PasswordService::hash(&password).unwrap();
            prop_assert!(h1 != h2, "Same password should produce different hashes due to unique salts");
            // But both must verify
            prop_assert!(PasswordService::verify(&password, &h1).unwrap());
            prop_assert!(PasswordService::verify(&password, &h2).unwrap());
        }

        /// Garbage hash strings must not cause panics, and never match: a refused stored hash is
        /// a wrong password (`Ok(false)`), not an error that would answer a sign-in with a 500.
        #[test]
        fn garbage_hash_no_panic(garbage in "\\PC{1,100}") {
            let result = PasswordService::verify("password", &garbage);
            prop_assert!(!result.unwrap());
        }
    }
}
