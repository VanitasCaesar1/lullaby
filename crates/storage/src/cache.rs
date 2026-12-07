//! Dragonfly/Redis cache layer for lullaby.
//!
//! Provides fast ephemeral storage for rate limiting, WebAuthn challenges,
//! OTP state, and session caching. Falls back gracefully when unavailable.

use lullaby_common::{CacheConfig, Error, Result};
use redis::aio::{ConnectionManager, ConnectionManagerConfig};
use redis::AsyncCommands;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::RwLock;

/// The capped set of last-seen times of [`CacheStore::recent_add`]. `KEYS[1]` is the sorted set;
/// `ARGV` is the member, now (whole seconds), the span in seconds and the cap. It drops members
/// last seen at or before `now - span`, moves a present member's time forward (never back), adds a
/// new one while the set holds fewer than `cap`, keeps the key for `span` and returns its size.
/// Every key it touches is `KEYS[1]`.
pub const RECENT_ADD_SCRIPT: &str = r#"
local now = tonumber(ARGV[2])
local span = tonumber(ARGV[3])
redis.call('ZREMRANGEBYSCORE', KEYS[1], '-inf', now - span)
local seen = redis.call('ZSCORE', KEYS[1], ARGV[1])
if seen then
  if tonumber(seen) < now then
    redis.call('ZADD', KEYS[1], now, ARGV[1])
  end
elseif redis.call('ZCARD', KEYS[1]) < tonumber(ARGV[4]) then
  redis.call('ZADD', KEYS[1], now, ARGV[1])
end
redis.call('EXPIRE', KEYS[1], span)
return redis.call('ZCARD', KEYS[1])
"#;

/// One connection attempt, including the protocol handshake.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(3);
/// One command. No caller uses a blocking command, so a reply later than this means the cache is
/// stuck, and the caller's fallback is better than waiting.
const RESPONSE_TIMEOUT: Duration = Duration::from_secs(3);
/// The whole first connect at boot (attempt plus the manager's own short retries).
const BOOT_CONNECT_BUDGET: Duration = Duration::from_secs(10);
const RECONNECT_FIRST_DELAY: Duration = Duration::from_secs(5);
const RECONNECT_MAX_DELAY: Duration = Duration::from_secs(60);

fn manager_config() -> ConnectionManagerConfig {
    ConnectionManagerConfig::new()
        .set_connection_timeout(Some(CONNECT_TIMEOUT))
        .set_response_timeout(Some(RESPONSE_TIMEOUT))
        .set_number_of_retries(2)
        .set_max_delay(Duration::from_millis(1000))
}

/// `redis` 0.27 switched on TCP keepalive (the operating system's defaults) and left `TCP_NODELAY`
/// off; 1.x turns both off unless asked, so ask for the same sockets.
fn tcp_settings() -> redis::io::tcp::TcpSettings {
    redis::io::tcp::TcpSettings::default().set_keepalive(socket2::TcpKeepalive::new())
}

fn open_client(url: &str) -> redis::RedisResult<redis::Client> {
    use redis::IntoConnectionInfo;
    redis::Client::open(url.into_connection_info()?.set_tcp_settings(tcp_settings()))
}

async fn try_connect(client: &redis::Client) -> std::result::Result<ConnectionManager, String> {
    match tokio::time::timeout(
        BOOT_CONNECT_BUDGET,
        ConnectionManager::new_with_config(client.clone(), manager_config()),
    )
    .await
    {
        Ok(Ok(mgr)) => Ok(mgr),
        Ok(Err(e)) => Err(e.to_string()),
        Err(_) => Err(format!(
            "no answer within {}s",
            BOOT_CONNECT_BUDGET.as_secs()
        )),
    }
}

/// Cache store backed by Dragonfly/Redis.
///
/// All methods are async and return `Result`. Callers should treat cache
/// failures as non-fatal — fall back to PostgreSQL `temp_data` table.
#[derive(Clone)]
pub struct CacheStore {
    conn: Arc<RwLock<Option<ConnectionManager>>>,
    default_ttl: u64,
}

impl CacheStore {
    /// Connect to Dragonfly/Redis. Returns a CacheStore even if connection fails
    /// (methods will return errors, callers fall back to PostgreSQL).
    pub async fn connect(config: &CacheConfig) -> Self {
        if !config.enabled {
            tracing::info!("Cache layer disabled — using PostgreSQL for temp data");
            return Self {
                conn: Arc::new(RwLock::new(None)),
                default_ttl: config.default_ttl_secs,
            };
        }

        // Dragonfly speaks the Redis protocol, so REDIS_URL works as well.
        let url = ["DRAGONFLY_URL", "REDIS_URL"]
            .iter()
            .find_map(|k| std::env::var(k).ok().filter(|v| !v.is_empty()))
            .unwrap_or_else(|| config.url.clone());

        if url.is_empty() {
            tracing::warn!("Cache enabled but no URL configured — falling back to PostgreSQL");
            return Self {
                conn: Arc::new(RwLock::new(None)),
                default_ttl: config.default_ttl_secs,
            };
        }

        Self::connect_url(&url, config.default_ttl_secs).await
    }

    /// Connect to `url` without ever waiting on it for long. Each attempt and each command time
    /// out (`CONNECT_TIMEOUT`, `RESPONSE_TIMEOUT`), so a cache that accepts the connection but
    /// never answers cannot hang boot or a request. When the first attempt fails, the store starts
    /// unavailable (callers fall back to PostgreSQL or in-process counters) and a background task
    /// keeps trying, with a growing pause up to `RECONNECT_MAX_DELAY`, until it connects.
    ///
    /// Found 5 Nov 2026: a production Dragonfly restart left Lullaby stuck at boot in
    /// `ConnectionManager::new`, so every replacement container was killed by its health check
    /// and sign-in answered 502 for about eight minutes.
    pub async fn connect_url(url: &str, default_ttl: u64) -> Self {
        let store = Self {
            conn: Arc::new(RwLock::new(None)),
            default_ttl,
        };
        let client = match open_client(url) {
            Ok(client) => client,
            Err(e) => {
                tracing::error!("Invalid cache URL: {} — falling back to PostgreSQL", e);
                return store;
            }
        };
        match try_connect(&client).await {
            Ok(mgr) => {
                tracing::info!("Connected to Dragonfly/Redis cache");
                *store.conn.write().await = Some(mgr);
            }
            Err(e) => {
                tracing::error!(
                    "Failed to connect to cache: {} — falling back to PostgreSQL and retrying in the background",
                    e
                );
                let slot = store.conn.clone();
                tokio::spawn(async move {
                    let mut delay = RECONNECT_FIRST_DELAY;
                    loop {
                        tokio::time::sleep(delay).await;
                        match try_connect(&client).await {
                            Ok(mgr) => {
                                *slot.write().await = Some(mgr);
                                tracing::info!(
                                    "Connected to Dragonfly/Redis cache (background retry)"
                                );
                                return;
                            }
                            Err(e) => {
                                tracing::warn!(error = %e, retry_in_secs = delay.as_secs(), "cache still unavailable");
                                delay = (delay * 2).min(RECONNECT_MAX_DELAY);
                            }
                        }
                    }
                });
            }
        }
        store
    }

    /// Check if cache is connected and available.
    pub async fn is_available(&self) -> bool {
        self.conn.read().await.is_some()
    }

    /// Store a value with TTL (seconds). Returns Ok(true) if stored in cache.
    pub async fn set(&self, key: &str, value: &str, ttl_secs: u64) -> Result<bool> {
        let guard = self.conn.read().await;
        let Some(ref conn) = *guard else {
            return Ok(false);
        };
        let mut conn = conn.clone();

        let ttl = if ttl_secs == 0 {
            self.default_ttl
        } else {
            ttl_secs
        };

        conn.set_ex::<_, _, ()>(key, value, ttl)
            .await
            .map_err(|e| Error::Storage(format!("Cache set failed: {}", e)))?;

        Ok(true)
    }

    /// Store `value` under `key` for `ttl_secs` only when the key is not set (`SET NX EX`), in
    /// one atomic command. `Ok(true)`: this call set it. `Ok(false)`: it already existed.
    ///
    /// Unlike [`CacheStore::set`], a missing connection is an error, not `Ok(false)`: callers use
    /// this to claim something exactly once, and "no cache" must not look like "already
    /// claimed" or like "claimed".
    pub async fn set_if_absent(&self, key: &str, value: &str, ttl_secs: u64) -> Result<bool> {
        let guard = self.conn.read().await;
        let Some(ref conn) = *guard else {
            return Err(Error::Storage("Cache is not connected".to_string()));
        };
        let mut conn = conn.clone();
        let reply: Option<String> = redis::cmd("SET")
            .arg(key)
            .arg(value)
            .arg("NX")
            .arg("EX")
            .arg(ttl_secs.max(1))
            .query_async(&mut conn)
            .await
            .map_err(|e| Error::Storage(format!("Cache set_if_absent failed: {}", e)))?;
        Ok(reply.is_some())
    }

    /// Get a value by key. Returns None if not found or cache unavailable.
    pub async fn get(&self, key: &str) -> Result<Option<String>> {
        let guard = self.conn.read().await;
        let Some(ref conn) = *guard else {
            return Ok(None);
        };
        let mut conn = conn.clone();

        let val: Option<String> = conn
            .get(key)
            .await
            .map_err(|e| Error::Storage(format!("Cache get failed: {}", e)))?;

        Ok(val)
    }

    /// Delete a key. Returns Ok(true) if deleted from cache.
    pub async fn delete(&self, key: &str) -> Result<bool> {
        let guard = self.conn.read().await;
        let Some(ref conn) = *guard else {
            return Ok(false);
        };
        let mut conn = conn.clone();

        let deleted: i64 = conn
            .del(key)
            .await
            .map_err(|e| Error::Storage(format!("Cache delete failed: {}", e)))?;

        Ok(deleted > 0)
    }

    /// Check if a key exists.
    pub async fn exists(&self, key: &str) -> Result<bool> {
        let guard = self.conn.read().await;
        let Some(ref conn) = *guard else {
            return Ok(false);
        };
        let mut conn = conn.clone();

        let exists: bool = conn
            .exists(key)
            .await
            .map_err(|e| Error::Storage(format!("Cache exists failed: {}", e)))?;

        Ok(exists)
    }

    /// Increment a counter with TTL (for rate limiting).
    /// Returns the new count after increment.
    pub async fn incr_with_ttl(&self, key: &str, ttl_secs: u64) -> Result<Option<u64>> {
        let guard = self.conn.read().await;
        let Some(ref conn) = *guard else {
            return Ok(None);
        };
        let mut conn = conn.clone();

        // INCR + EXPIRE in a pipeline for atomicity
        let (count, _): (u64, bool) = redis::pipe()
            .atomic()
            .incr(key, 1u64)
            .expire(key, ttl_secs as i64)
            .query_async(&mut conn)
            .await
            .map_err(|e| Error::Storage(format!("Cache incr failed: {}", e)))?;

        Ok(Some(count))
    }

    /// Add `by` to the counter at `key` and set its TTL, atomically; the counter afterwards.
    /// `Ok(None)`: no cache connected.
    pub async fn incr_by_with_ttl(&self, key: &str, by: u64, ttl_secs: u64) -> Result<Option<u64>> {
        let guard = self.conn.read().await;
        let Some(ref conn) = *guard else {
            return Ok(None);
        };
        let mut conn = conn.clone();
        let (count, _): (u64, bool) = redis::pipe()
            .atomic()
            .incr(key, by)
            .expire(key, ttl_secs as i64)
            .query_async(&mut conn)
            .await
            .map_err(|e| Error::Storage(format!("Cache incr failed: {}", e)))?;
        Ok(Some(count))
    }

    /// Take `by` back off the counter at `key` (a refused charge). A counter that is gone stays
    /// gone. `Ok(None)`: no cache connected.
    pub async fn decr_by(&self, key: &str, by: u64) -> Result<Option<()>> {
        let guard = self.conn.read().await;
        let Some(ref conn) = *guard else {
            return Ok(None);
        };
        let mut conn = conn.clone();
        let _: i64 = redis::cmd("DECRBY")
            .arg(key)
            .arg(by)
            .query_async(&mut conn)
            .await
            .map_err(|e| Error::Storage(format!("Cache decr failed: {}", e)))?;
        Ok(Some(()))
    }

    /// Count `member` as seen at `now` in the set at `key`, and return how many distinct members
    /// were seen in the last `span` seconds (`now - span` excluded). A member already in the set is
    /// not counted twice; a new member while the set holds `cap` is not added (the size stays
    /// `cap`, so the caller reads "at least cap"). Members older than the span are dropped first, so
    /// the count is exact and the key never outgrows the cap. `Ok(None)`: no cache connected.
    ///
    /// One `EVAL` over one key, declared in `KEYS[1]` (Dragonfly refuses a script that builds its
    /// keys inside), so the check and the write cannot interleave with another caller's.
    pub async fn recent_add(
        &self,
        key: &str,
        member: &str,
        now: u64,
        span: u64,
        cap: u64,
    ) -> Result<Option<u64>> {
        let guard = self.conn.read().await;
        let Some(ref conn) = *guard else {
            return Ok(None);
        };
        let mut conn = conn.clone();

        let size: u64 = redis::Script::new(RECENT_ADD_SCRIPT)
            .key(key)
            .arg(member)
            .arg(now)
            .arg(span.max(1))
            .arg(cap)
            .invoke_async(&mut conn)
            .await
            .map_err(|e| Error::Storage(format!("Cache recent_add failed: {}", e)))?;

        Ok(Some(size))
    }

    /// How many members of the set at `key` were seen in the last `span` seconds before `now`
    /// (`ZCOUNT`), 0 when it does not exist. `Ok(None)`: no cache connected. The read side of
    /// [`CacheStore::recent_add`].
    pub async fn recent_count(&self, key: &str, now: u64, span: u64) -> Result<Option<u64>> {
        let guard = self.conn.read().await;
        let Some(ref conn) = *guard else {
            return Ok(None);
        };
        let mut conn = conn.clone();

        let size: u64 = redis::cmd("ZCOUNT")
            .arg(key)
            .arg(format!("({}", now.saturating_sub(span)))
            .arg("+inf")
            .query_async(&mut conn)
            .await
            .map_err(|e| Error::Storage(format!("Cache recent_count failed: {}", e)))?;

        Ok(Some(size))
    }

    /// The counters at `first` and `second` in one round trip (`MGET`), 0 for one that does not
    /// exist. `Ok(None)`: no cache connected.
    pub async fn get_counts(&self, first: &str, second: &str) -> Result<Option<(u64, u64)>> {
        let guard = self.conn.read().await;
        let Some(ref conn) = *guard else {
            return Ok(None);
        };
        let mut conn = conn.clone();

        let (a, b): (Option<u64>, Option<u64>) = redis::cmd("MGET")
            .arg(first)
            .arg(second)
            .query_async(&mut conn)
            .await
            .map_err(|e| Error::Storage(format!("Cache get_counts failed: {}", e)))?;

        Ok(Some((a.unwrap_or(0), b.unwrap_or(0))))
    }

    /// Get current count for a rate limit key without incrementing.
    pub async fn get_count(&self, key: &str) -> Result<Option<u64>> {
        let guard = self.conn.read().await;
        let Some(ref conn) = *guard else {
            return Ok(None);
        };
        let mut conn = conn.clone();

        let count: Option<u64> = conn
            .get(key)
            .await
            .map_err(|e| Error::Storage(format!("Cache get_count failed: {}", e)))?;

        Ok(count)
    }

    /// Get TTL remaining for a key (seconds). Returns None if key doesn't exist.
    pub async fn ttl(&self, key: &str) -> Result<Option<i64>> {
        let guard = self.conn.read().await;
        let Some(ref conn) = *guard else {
            return Ok(None);
        };
        let mut conn = conn.clone();

        let ttl: i64 = conn
            .ttl(key)
            .await
            .map_err(|e| Error::Storage(format!("Cache ttl failed: {}", e)))?;

        if ttl < 0 {
            Ok(None)
        } else {
            Ok(Some(ttl))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Instant;

    /// A server that accepts the connection and never answers (the 5 Nov 2026 hang): connect
    /// gives up within its budget and the store starts unavailable instead of blocking boot.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_cache_that_never_answers_does_not_hang_connect() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let mut held = Vec::new();
            while let Ok((socket, _)) = listener.accept().await {
                held.push(socket); // keep it open, say nothing
            }
        });
        let started = Instant::now();
        let store = tokio::time::timeout(
            Duration::from_secs(20),
            CacheStore::connect_url(&format!("redis://{addr}"), 60),
        )
        .await
        .expect("connect must not hang on a silent cache");
        assert!(!store.is_available().await);
        assert!(started.elapsed() <= BOOT_CONNECT_BUDGET + Duration::from_secs(2));
    }

    /// The cache is down at boot and comes up later: the background retry connects without a
    /// restart. Skipped when no `redis-server` binary is on PATH.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_cache_that_comes_up_after_boot_is_picked_up() {
        let port = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let store = CacheStore::connect_url(&format!("redis://127.0.0.1:{port}"), 60).await;
        assert!(!store.is_available().await, "nothing listens yet");

        let Ok(mut child) = std::process::Command::new("redis-server")
            .args(["--port", &port.to_string(), "--bind", "127.0.0.1"])
            .args(["--save", "", "--appendonly", "no"])
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
        else {
            eprintln!("skipped: no redis-server binary on PATH");
            return;
        };
        let deadline = Instant::now() + RECONNECT_FIRST_DELAY + Duration::from_secs(15);
        while !store.is_available().await && Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
        let up = store.is_available().await;
        let wrote = if up {
            store
                .set("cache_reconnect_test", "1", 30)
                .await
                .unwrap_or(false)
        } else {
            false
        };
        let _ = child.kill();
        let _ = child.wait();
        assert!(up, "the background retry did not connect");
        assert!(wrote, "the reconnected store does not write");
    }

    /// Every command the store sends, against a real server (Lua script, pipelines with expiry,
    /// MGET with missing keys, TTL and nil replies). Skipped when no `redis-server` is on PATH.
    #[tokio::test(flavor = "multi_thread")]
    async fn every_command_round_trips_against_a_real_server() {
        let port = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let Ok(mut child) = std::process::Command::new("redis-server")
            .args(["--port", &port.to_string(), "--bind", "127.0.0.1"])
            .args(["--save", "", "--appendonly", "no"])
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
        else {
            eprintln!("skipped: no redis-server binary on PATH");
            return;
        };
        let mut store = CacheStore::connect_url(&format!("redis://127.0.0.1:{port}"), 60).await;
        let deadline = Instant::now() + Duration::from_secs(15);
        while !store.is_available().await && Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(250)).await;
            store = CacheStore::connect_url(&format!("redis://127.0.0.1:{port}"), 60).await;
        }
        let outcome = async {
            assert!(
                store.is_available().await,
                "no connection to the test server"
            );
            // plain keys: SET .. EX, nil GET, NX, EXISTS, DEL, TTL
            assert_eq!(store.get("k").await.unwrap(), None);
            assert!(store.set("k", "v", 30).await.unwrap());
            assert_eq!(store.get("k").await.unwrap().as_deref(), Some("v"));
            assert!(store.exists("k").await.unwrap());
            assert!(!store.set_if_absent("k", "w", 30).await.unwrap());
            assert!(store.set_if_absent("n", "w", 30).await.unwrap());
            let ttl = store.ttl("k").await.unwrap().unwrap();
            assert!((1..=30).contains(&ttl));
            assert_eq!(store.ttl("missing").await.unwrap(), None);
            assert!(store.delete("k").await.unwrap());
            assert!(!store.delete("k").await.unwrap());
            // counters: pipeline INCR + EXPIRE, DECRBY, MGET with a missing key
            assert_eq!(store.incr_with_ttl("c", 40).await.unwrap(), Some(1));
            assert_eq!(store.incr_by_with_ttl("c", 4, 40).await.unwrap(), Some(5));
            assert!((1..=40).contains(&store.ttl("c").await.unwrap().unwrap()));
            store.decr_by("c", 2).await.unwrap();
            assert_eq!(store.get_count("c").await.unwrap(), Some(3));
            assert_eq!(store.get_count("none").await.unwrap(), None);
            assert_eq!(store.get_counts("c", "none").await.unwrap(), Some((3, 0)));
            // the Lua script and ZCOUNT: dedupe, cap, expiry of old members
            assert_eq!(
                store.recent_add("r", "a", 100, 50, 2).await.unwrap(),
                Some(1)
            );
            assert_eq!(
                store.recent_add("r", "a", 101, 50, 2).await.unwrap(),
                Some(1)
            );
            assert_eq!(
                store.recent_add("r", "b", 102, 50, 2).await.unwrap(),
                Some(2)
            );
            assert_eq!(
                store.recent_add("r", "c", 103, 50, 2).await.unwrap(),
                Some(2)
            );
            assert_eq!(store.recent_count("r", 110, 50).await.unwrap(), Some(2));
            assert_eq!(store.recent_count("r", 151, 50).await.unwrap(), Some(1));
            assert_eq!(
                store.recent_count("nothing", 110, 50).await.unwrap(),
                Some(0)
            );
        }
        .await;
        let _ = child.kill();
        let _ = child.wait();
        outcome
    }
}
