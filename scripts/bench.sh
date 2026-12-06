#!/usr/bin/env bash
# Throughput and latency benchmark of the real `lullaby` server, driven with `oha`.
#
# It starts a release binary against a fresh database and a private Redis (the same bootstrap as
# scripts/smoke.sh, through scripts/lib/server.sh), seeds about 10,000 people with sessions, tokens
# and audit rows, then drives each scenario below at fixed concurrency for a fixed time and writes
# bench-results.json and bench-results.md:
#
#   discovery            GET  /.well-known/openid-configuration
#   jwks                 GET  /.well-known/jwks.json
#   userinfo             GET  /userinfo with a valid bearer token
#   introspect           POST /token/introspect as a confidential client
#   token_client_credentials   POST /token, grant_type=client_credentials (a machine client)
#   token_refresh        POST /token, grant_type=refresh_token (a client that does not rotate)
#   login                POST /login, a different seeded person each request (Argon2-bound)
#
#   LULLABY_BIN=target/release/lullaby \
#   BENCH_DATABASE_URL=postgres://lullaby@127.0.0.1:55432/lullaby_test_bench scripts/bench.sh
#
# The database name must start with lullaby_test_; it is dropped and created again. Needs curl, jq,
# openssl, psql, createdb, dropdb, redis-server and oha; nginx too unless BENCH_PROXY=none; taskset
# (Linux) unless BENCH_PIN=0. Docs: site/content/docs/contributing/benchmarks.mdx.
#
# Rate limits. Lullaby limits public routes per client address (30 a minute on /token, 10 on /login,
# 60 on discovery and the key set) and the limits have no switch. A benchmark from one address would
# measure the limiter, so each request goes through a small nginx that gives it a random IPv6
# `X-Real-IP` (Lullaby trusts that header from a loopback caller) and, for /login, a random seeded
# person. BENCH_PROXY=none sends straight to the server instead; expect 429s past the limits.
#
# Attach to a server that is already running instead of starting one: set LULLABY_URL (its public
# origin, which must also be its issuer), BENCH_WEB_SECRET and BENCH_MACHINE_SECRET. The server must be
# set up like the one this script starts: the clients `bench-web` (confidential, no refresh rotation,
# scopes openid profile email offline_access, redirect URI http://127.0.0.1:9/callback) and
# `bench-machine` (confidential, scope users:read), `[test_mode]` for bench-template@example.test
# with code 424242, PASSWORD_BREACH_CHECK_MODE=off. The Redis and Postgres it uses are yours to pin.
#
# Settings (environment), default in brackets:
#   BENCH_DATABASE_URL  Postgres URL, name lullaby_test_*  (required)
#   LULLABY_BIN         the server binary to start         (required unless LULLABY_URL is set)
#   BENCH_STATIC_DIR    static/ of the build under test    [<repo>/static]
#   BENCH_DURATION      seconds measured per scenario      [20]
#   BENCH_WARMUP        seconds of warm-up per scenario    [5]
#   BENCH_CONCURRENCY   open connections                  [32]
#   BENCH_LOGIN_CONCURRENCY  connections for login          [16]
#   BENCH_USERS         people to seed, 1 to 10000         [10000]
#   BENCH_AUDIT_ROWS    audit rows to seed                 [200000]
#   BENCH_ONLY          comma-separated scenario names to run [all]
#   BENCH_OUT           result file                        [bench-results.json]; the table goes beside
#                       it with the extension .md, and server.log too
#   BENCH_LABEL         free text for the results (a ref)  []
#   BENCH_PIN           1 pins the processes with taskset  [1]
#   BENCH_SERVER_CPUS   CPUs of the server                 [0,1]
#   BENCH_DB_CPUS       CPUs of the private Redis          [2]
#   BENCH_PROXY_CPUS    CPUs of nginx                      [3]
#   BENCH_LOAD_CPUS     CPUs of oha                        [3]
#   BENCH_PROXY         nginx or none                      [nginx]
#   BENCH_PORT, BENCH_PROXY_PORT, BENCH_REDIS_PORT         [3927, 3928, 6392]
#   BENCH_KEEP=1        keep the work directory
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
# shellcheck source=lib/server.sh
source "$root/scripts/lib/server.sh"

die() { echo "bench: $*" >&2; exit 1; }
rand() { openssl rand -hex "$1"; }

db="${BENCH_DATABASE_URL:-}"
[ -n "$db" ] || die "BENCH_DATABASE_URL is required (a database named lullaby_test_*)"
lullaby_server_check_db "$db" || exit 1

duration="${BENCH_DURATION:-20}"
warmup="${BENCH_WARMUP:-5}"
concurrency="${BENCH_CONCURRENCY:-32}"
login_concurrency="${BENCH_LOGIN_CONCURRENCY:-16}"
users="${BENCH_USERS:-10000}"
audit_rows="${BENCH_AUDIT_ROWS:-200000}"
only="${BENCH_ONLY:-}"
out="${BENCH_OUT:-bench-results.json}"
label="${BENCH_LABEL:-}"
pin_on="${BENCH_PIN:-1}"
server_cpus="${BENCH_SERVER_CPUS:-0,1}"
db_cpus="${BENCH_DB_CPUS:-2}"
proxy_cpus="${BENCH_PROXY_CPUS:-3}"
load_cpus="${BENCH_LOAD_CPUS:-3}"
proxy_mode="${BENCH_PROXY:-nginx}"
port="${BENCH_PORT:-3927}"
proxy_port="${BENCH_PROXY_PORT:-3928}"
redis_port="${BENCH_REDIS_PORT:-6392}"

case "$users" in ''|*[!0-9]*) die "BENCH_USERS must be a number" ;; esac
[ "$users" -ge 1 ] && [ "$users" -le 10000 ] || die "BENCH_USERS must be 1 to 10000"
case "$proxy_mode" in nginx|none) ;; *) die "BENCH_PROXY must be nginx or none" ;; esac
mkdir -p "$(dirname "$out")"
out_dir="$(cd "$(dirname "$out")" && pwd)"
out="$out_dir/$(basename "$out")"
out_md="${out%.json}.md"

tools=(curl jq openssl psql createdb dropdb oha)
[ -n "${LULLABY_URL:-}" ] || tools+=(redis-server)
[ "$proxy_mode" = nginx ] && tools+=(nginx)
[ "$pin_on" = 1 ] && tools+=(taskset)
for tool in "${tools[@]}"; do
  command -v "$tool" > /dev/null || die "missing tool: $tool"
done
ncpu="$(nproc 2> /dev/null || sysctl -n hw.ncpu 2> /dev/null || echo 1)"
if [ "$pin_on" = 1 ] && [ "$ncpu" -lt 4 ]; then
  die "pinning wants 4 CPUs (server 2, Redis 1, nginx and oha 1); this machine has $ncpu. Set BENCH_PIN=0 to run unpinned."
fi

work="$(mktemp -d "${TMPDIR:-/tmp}/lullaby-bench.XXXXXX")"
proxy_pid=""
booted=0
cleanup() {
  [ -f "$work/server.log" ] && tail -n 500 "$work/server.log" > "$out_dir/server.log" 2>/dev/null || true
  if [ -n "$proxy_pid" ]; then kill "$proxy_pid" 2>/dev/null && wait "$proxy_pid" 2>/dev/null || true; fi
  if [ "$booted" = 1 ]; then lullaby_server_stop "$port" "$work" || true; fi
  if [ "${BENCH_KEEP:-0}" = 1 ]; then echo "work directory kept: $work"; else rm -rf "$work"; fi
}
trap cleanup EXIT

pin() { # pin <cpus> <command...>
  local cpus="$1"; shift
  if [ "$pin_on" = 1 ]; then taskset -c "$cpus" "$@"; else "$@"; fi
}

# ── The server ─────────────────────────────────────────────────────────────────────────────────
web_secret="${BENCH_WEB_SECRET:-$(rand 32)}"
machine_secret="${BENCH_MACHINE_SECRET:-$(rand 32)}"
template_email="bench-template@example.test"
test_code="424242"

if [ -n "${LULLABY_URL:-}" ]; then
  base="${LULLABY_URL%/}"
  [ -n "${BENCH_WEB_SECRET:-}" ] && [ -n "${BENCH_MACHINE_SECRET:-}" ] \
    || die "attaching to LULLABY_URL needs BENCH_WEB_SECRET and BENCH_MACHINE_SECRET"
  echo "attached to $base"
else
  [ -n "${LULLABY_BIN:-}" ] && [ -x "$LULLABY_BIN" ] || die "LULLABY_BIN must name the server binary"
  base="http://localhost:${port}"
  static_dir="${BENCH_STATIC_DIR:-$root/static}"
  mkdir -p "$work/keys" "$work/bin"
  [ -d "$static_dir" ] && ln -s "$static_dir" "$work/static"
  cat > "$work/config.toml" <<TOML
[server]
host = "127.0.0.1"
port = ${port}

[jwt]
access_token_ttl_secs = 7200
refresh_token_ttl_secs = 2592000
issuer = "${base}"

[storage]
database_url = ""

[security]
password_min_length = 8
max_login_attempts = 5
lockout_duration_secs = 900

[cache]
enabled = true

[sms]
enabled = true
provider = "log"

[email]
provider = "log"
from_email = "no-reply@example.invalid"
base_url = "${base}"

[webauthn]
rp_id = "localhost"
origins = ["${base}"]

[test_mode]
identifiers = ["${template_email}"]
code = "${test_code}"

[[clients]]
id = "bench-web"
name = "Bench web app"
type = "confidential"
secret_env = "BENCH_WEB_SECRET"
redirect_uris = ["http://127.0.0.1:9/callback"]
scopes = ["openid", "profile", "email", "offline_access"]
first_party = true
rotate_refresh_tokens = false

[[clients]]
id = "bench-machine"
name = "Bench machine client"
type = "confidential"
secret_env = "BENCH_MACHINE_SECRET"
redirect_uris = []
scopes = ["users:read"]
first_party = true
TOML

  # Pinning: the server and the private Redis run through taskset. The server counts its worker
  # threads from the CPUs it may use, so two CPUs means two workers.
  bin="$LULLABY_BIN"
  if [ "$pin_on" = 1 ]; then
    real_redis="$(command -v redis-server)"
    printf '#!/bin/sh\nexec taskset -c "%s" "%s" "$@"\n' "$db_cpus" "$real_redis" > "$work/bin/redis-server"
    printf '#!/bin/sh\nexec taskset -c "%s" "%s" "$@"\n' "$server_cpus" "$LULLABY_BIN" > "$work/bin/lullaby"
    chmod +x "$work/bin/redis-server" "$work/bin/lullaby"
    export PATH="$work/bin:$PATH"
    bin="$work/bin/lullaby"
  fi

  # Development settings as in smoke.sh. The breach check is off: it would call a public service on
  # every sign-up and sign-in. Logging is at warn so the log is not part of what is measured.
  run_env=(
    HOST=127.0.0.1 PORT="$port" LOG_FORMAT=json RUST_LOG="warn"
    DATABASE_URL="$db" REDIS_URL="redis://127.0.0.1:${redis_port}"
    JWT_ISSUER="$base" BASE_URL="$base" KEYS_PATH="$work/keys"
    CORS_ALLOWED_ORIGINS="$base"
    SECRETS_MASTER_KEYS="bench:$(openssl rand -base64 32)"
    PROTECTION_KEY="$(rand 32)"
    DEPLOYMENT_NAME=development
    ADMIN_MFA_REQUIRED=false
    PASSWORD_BREACH_CHECK_MODE=off
    BENCH_WEB_SECRET="$web_secret" BENCH_MACHINE_SECRET="$machine_secret"
  )
  LULLABY_BIN="$bin" LULLABY_REDIS_PORT="$redis_port" LULLABY_SERVER_ENV=("${run_env[@]}")
  echo "starting lullaby (pinned to CPUs $server_cpus: $([ "$pin_on" = 1 ] && echo yes || echo no))"
  booted=1
  lullaby_server_start "$port" "$db" "$work" || exit 1
  server_pid="${LULLABY_SERVER_PID:-}"
fi
server_pid="${server_pid:-${BENCH_SERVER_PID:-}}"

# ── One person through the API: the password hash and the tokens the scenarios use ─────────────
RESP_CODE="" RESP_BODY=""
call() { # call <method> <path> <json body>; sets RESP_CODE and RESP_BODY
  local method="$1" path="$2" body="${3:-}" raw
  raw="$(curl -sS -w '\n%{http_code}' -X "$method" "$base$path" -H 'content-type: application/json' -d "$body")"
  RESP_CODE="${raw##*$'\n'}"
  RESP_BODY="${raw%$'\n'*}"
}
expect() { # expect <description>: the last call must have been a 200
  [ "$RESP_CODE" = 200 ] || die "$1 failed ($RESP_CODE): $RESP_BODY"
}
b64url() { openssl base64 -A | tr '+/' '-_' | tr -d '='; }

echo "== setting up"
template_password="Bench-$(rand 8)-Pw1"
call POST /register/email/start "$(jq -n --arg e "$template_email" '{email: $e}')"
signup_token="$(jq -r '.signup_token // empty' <<< "$RESP_BODY")"
[ -n "$signup_token" ] || die "sign-up did not start ($RESP_CODE): $RESP_BODY"
call POST /register/email/verify "$(jq -n --arg t "$signup_token" --arg c "$test_code" '{signup_token: $t, code: $c}')"
expect "sign-up code"
call POST /register/email/password "$(jq -n --arg t "$signup_token" --arg p "$template_password" '{signup_token: $t, password: $p}')"
expect "sign-up password"
call POST /register/email/complete "$(jq -n --arg t "$signup_token" '{signup_token: $t, name: "Bench Template"}')"
expect "sign-up completion"

# Authorization code with PKCE for bench-web, as the hosted sign-in page drives it (smoke.sh).
call POST /email/otp/send "$(jq -n --arg e "$template_email" '{email: $e, client_id: "bench-web"}')"
expect "email code request"
call POST /email/otp/verify "$(jq -n --arg e "$template_email" --arg c "$test_code" '{email: $e, code: $c, client_id: "bench-web"}')"
expect "email code sign-in"
page_token="$(jq -r '.access_token // empty' <<< "$RESP_BODY")"
[ -n "$page_token" ] || die "no access token from the email code sign-in: $RESP_BODY"
verifier="$(rand 32)"
challenge="$(printf %s "$verifier" | openssl dgst -sha256 -binary | b64url)"
redirect="http://127.0.0.1:9/callback"
authz="$(curl -sS -X POST "$base/authorize" -H "authorization: Bearer $page_token" \
  --data-urlencode client_id=bench-web --data-urlencode "redirect_uri=$redirect" \
  --data-urlencode 'scope=openid profile email offline_access' --data-urlencode "state=$(rand 8)" \
  --data-urlencode "nonce=$(rand 8)" --data-urlencode "code_challenge=$challenge" \
  --data-urlencode code_challenge_method=S256 --data-urlencode response_type=code)"
auth_code="$(jq -r '.redirect_uri // empty' <<< "$authz" | sed -nE 's/.*[?&]code=([^&]+).*/\1/p')"
[ -n "$auth_code" ] || die "/authorize issued no code: $authz"
basic_web="$(printf '%s:%s' bench-web "$web_secret" | openssl base64 -A)"
tokens="$(curl -sS -X POST "$base/token" -H "authorization: Basic $basic_web" \
  --data-urlencode grant_type=authorization_code --data-urlencode "code=$auth_code" \
  --data-urlencode "redirect_uri=$redirect" --data-urlencode "code_verifier=$verifier")"
access_token="$(jq -r '.access_token // empty' <<< "$tokens")"
refresh_token="$(jq -r '.refresh_token // empty' <<< "$tokens")"
{ [ -n "$access_token" ] && [ -n "$refresh_token" ]; } || die "code exchange gave no tokens: $tokens"

# ── The dataset ────────────────────────────────────────────────────────────────────────────────
# The 10,000 people copy the template's password hash (an Argon2id hash of the password above, made
# by the server), so each can sign in with it. Sessions, tokens and audit rows are filler for the
# size of the tables; the audit rows are not chained (hash is null) and nothing reads them back.
echo "== seeding $users people and $audit_rows audit rows"
psql -X -q -v ON_ERROR_STOP=1 -v users="$users" -v audit_rows="$audit_rows" -v tpl_email="$template_email" "$db" <<'SQL'
BEGIN;

CREATE TEMP TABLE tpl ON COMMIT DROP AS
  SELECT password_hash, password_changed_at FROM users WHERE lower(email) = lower(:'tpl_email');
DO $$
BEGIN
  IF (SELECT count(*) FROM tpl) <> 1 THEN
    RAISE EXCEPTION 'the template person is not in the database';
  END IF;
END $$;

INSERT INTO users (id, email, email_verified, password_hash, name, created_at, updated_at, status, role,
                   has_password, password_changed_at, security_alerts)
SELECT uuid_generate_v4(), 'bench-user-' || lpad(n::text, 4, '0') || '@example.test', true, t.password_hash,
       'Bench User ' || n, now() - make_interval(secs => n), now(), 'active', 'user', true,
       t.password_changed_at,
       '{"new_device_login": false, "password_changed": false, "new_app_authorized": false, "two_factor_changed": false}'
FROM generate_series(0, :users - 1) AS n CROSS JOIN tpl t;

CREATE TEMP TABLE bu ON COMMIT DROP AS
  SELECT id, row_number() OVER (ORDER BY email) - 1 AS i FROM users WHERE email LIKE 'bench-user-%';

INSERT INTO user_credentials (user_id, credential_type, identifier, identifier_normalized, is_verified,
                              verified_at, is_primary, attached_proof)
SELECT u.id, 'email', u.email, lower(u.email), true, now(), true, 'email'
FROM users u WHERE u.email LIKE 'bench-user-%';

INSERT INTO sessions (user_id, refresh_token_hash, user_agent, ip_address, created_at, last_used, expires_at,
                      family_id, client_id, absolute_expires_at, device_name)
SELECT bu.id,
       encode(sha256(convert_to(md5(random()::text || bu.id::text) || md5(clock_timestamp()::text || bu.id::text), 'UTF8')), 'hex'),
       'bench', '203.0.113.1', now() - interval '1 hour', now() - interval '5 minutes',
       now() + interval '30 days', uuid_generate_v4(), 'bench-web', now() + interval '90 days', 'bench'
FROM bu;

INSERT INTO tokens (token_hash, token_type, client_id, user_id, scopes, created_at, expires_at, revoked)
SELECT encode(sha256(convert_to('bench-token-' || g::text || random()::text, 'UTF8')), 'hex'),
       CASE WHEN g % 5 = 0 THEN 'refresh' ELSE 'access' END, 'bench-web', bu.id,
       '["openid", "profile", "email"]'::jsonb, now() - interval '10 minutes',
       CASE WHEN g % 3 = 0 THEN now() - interval '5 minutes' ELSE now() + interval '50 minutes' END,
       g % 7 = 0
FROM generate_series(1, :users * 3) AS g JOIN bu ON bu.i = g % :users;

INSERT INTO audit_logs (user_id, action, ip_address, user_agent, details, "timestamp", key, actor, result)
SELECT bu.id, 'login', '203.0.113.7', 'bench', 'seeded', now() - make_interval(secs => g), 'Auth.SignIn',
       jsonb_build_object('id', bu.id::text, 'type', 'user'), 'success'
FROM generate_series(1, :audit_rows) AS g JOIN bu ON bu.i = g % :users;

COMMIT;
ANALYZE;
SQL

# ── The proxy: a random address per request, a random seeded person for /login ─────────────────
upstream="${base#*://}"
upstream="${upstream%%/*}"
upstream="${upstream/#localhost/127.0.0.1}"
target="http://127.0.0.1:${proxy_port}"
if [ "$proxy_mode" = nginx ]; then
  mkdir -p "$work/nginx"
  sed -e "s|@@DIR@@|$work/nginx|g" -e "s|@@PORT@@|$proxy_port|g" -e "s|@@UPSTREAM@@|$upstream|g" \
      -e "s|@@HOST@@|${base#*://}|g" -e "s|@@PASSWORD@@|$template_password|g" > "$work/nginx/nginx.conf" <<'NGINX'
worker_processes 1;
daemon off;
pid @@DIR@@/nginx.pid;
error_log @@DIR@@/error.log warn;
events { worker_connections 4096; }
http {
  access_log off;
  client_body_temp_path @@DIR@@/body;
  proxy_temp_path @@DIR@@/proxy;
  fastcgi_temp_path @@DIR@@/fastcgi;
  uwsgi_temp_path @@DIR@@/uwsgi;
  scgi_temp_path @@DIR@@/scgi;

  # $request_id is 32 random hex digits: eight groups of four make an IPv6 address.
  map $request_id $bench_ip {
    "~^(?<ga>[0-9a-f]{4})(?<gb>[0-9a-f]{4})(?<gc>[0-9a-f]{4})(?<gd>[0-9a-f]{4})(?<ge>[0-9a-f]{4})(?<gf>[0-9a-f]{4})(?<gg>[0-9a-f]{4})(?<gh>[0-9a-f]{4})$" "$ga:$gb:$gc:$gd:$ge:$gf:$gg:$gh";
    default "::1";
  }
  # The first run of four digits in it picks one of bench-user-0000 to bench-user-9999.
  map $request_id $bench_user {
    "~(?<gu>[0-9]{4})" $gu;
    default 0000;
  }
  upstream lullaby {
    server @@UPSTREAM@@;
    keepalive 256;
  }
  server {
    listen 127.0.0.1:@@PORT@@ backlog=4096;
    proxy_http_version 1.1;
    proxy_set_header Connection "";
    proxy_set_header Host "@@HOST@@";
    proxy_set_header X-Real-IP $bench_ip;
    location = /login {
      proxy_set_body '{"email":"bench-user-$bench_user@example.test","password":"@@PASSWORD@@"}';
      proxy_pass http://lullaby;
    }
    location / {
      proxy_pass http://lullaby;
    }
  }
}
NGINX
  nginx -t -p "$work/nginx" -c "$work/nginx/nginx.conf" -e "$work/nginx/error.log" > "$work/nginx/test.log" 2>&1 \
    || { cat "$work/nginx/test.log" >&2; die "the nginx configuration does not load"; }
  # Started through taskset directly (not the pin function) so that $! is nginx's own process.
  proxy_prefix=()
  [ "$pin_on" = 1 ] && proxy_prefix=(taskset -c "$proxy_cpus")
  "${proxy_prefix[@]+"${proxy_prefix[@]}"}" nginx -p "$work/nginx" -c "$work/nginx/nginx.conf" \
    -e "$work/nginx/error.log" > "$work/nginx/stdout.log" 2>&1 &
  proxy_pid=$!
  for _ in $(seq 1 40); do
    curl -fsS -o /dev/null "$target/health" 2>/dev/null && break
    kill -0 "$proxy_pid" 2>/dev/null || { cat "$work/nginx/error.log" >&2; die "nginx exited"; }
    sleep 0.25
  done
  curl -fsS -o /dev/null "$target/health" || die "nginx does not answer on $target"
elif [ -n "${LULLABY_URL:-}" ]; then
  target="$base"
else
  target="http://127.0.0.1:${port}"
fi

# ── Measuring ──────────────────────────────────────────────────────────────────────────────────
clk_tck="$(getconf CLK_TCK 2> /dev/null || echo 100)"
cpu_ticks() { # the server's user plus system time in clock ticks, or nothing
  [ -n "$server_pid" ] && [ -r "/proc/$server_pid/stat" ] || return 0
  sed 's/^.*) //' "/proc/$server_pid/stat" | awk '{ print $12 + $13 }'
}

oha_run() { # oha_run <seconds> <connections> <method> <url> <content type> <body> [header...]
  local secs="$1" conns="$2" method="$3" url="$4" ctype="$5" body="$6" h
  shift 6
  local args=(--no-tui --output-format json -z "${secs}s" -c "$conns" -m "$method")
  for h in "$@"; do args+=(-H "$h"); done
  [ -n "$ctype" ] && args+=(-T "$ctype")
  [ -n "$body" ] && args+=(-d "$body")
  pin "$load_cpus" oha "${args[@]}" "$url"
}

wanted() { [ -z "$only" ] || case ",$only," in *",$1,"*) return 0 ;; *) return 1 ;; esac; }

bad=0
index=0
scenario() { # scenario <name> <connections> <method> <path> <content type> <body> [header...]
  local name="$1" conns="$2" method="$3" path="$4" ctype="$5" body="$6" file ticks0 ticks1 cpu_ms
  shift 6
  wanted "$name" || return 0
  index=$((index + 1))
  file="$work/$(printf '%02d' "$index")-$name"
  echo "== $name ($method $path, $conns connections, ${warmup}s warm-up, ${duration}s measured)"
  [ "$warmup" -gt 0 ] && { oha_run "$warmup" "$conns" "$method" "$target$path" "$ctype" "$body" "$@" > /dev/null || true; }
  ticks0="$(cpu_ticks)"
  oha_run "$duration" "$conns" "$method" "$target$path" "$ctype" "$body" "$@" > "$file.oha" \
    || die "oha failed on $name"
  ticks1="$(cpu_ticks)"
  cpu_ms=null
  if [ -n "$ticks0" ] && [ -n "$ticks1" ]; then cpu_ms="$(( (ticks1 - ticks0) * 1000 / clk_tck ))"; fi
  jq --arg name "$name" --arg method "$method" --arg path "$path" --argjson conns "$conns" \
     --argjson secs "$duration" --argjson cpu_ms "$cpu_ms" '
    def r: (. * 1000 | round) / 1000;
    ((.statusCodeDistribution // {}) | to_entries) as $sc
    | ([$sc[] | select(.key | startswith("2")) | .value] | add // 0) as $ok
    | (([$sc[] | .value] | add // 0) + (((.errorDistribution // {}) | [.[]] | add) // 0)) as $total
    | { name: $name, method: $method, path: $path, connections: $conns, duration_s: $secs,
        requests: $total,
        rps: (.summary.requestsPerSec | r),
        p50_ms: (.latencyPercentiles.p50 * 1000 | r),
        p95_ms: (.latencyPercentiles.p95 * 1000 | r),
        p99_ms: (.latencyPercentiles.p99 * 1000 | r),
        error_rate: (if $total == 0 then 1 else (($total - $ok) / $total | r) end),
        server_cpu_ms_per_req: (if $cpu_ms == null or $total == 0 then null else ($cpu_ms / $total | r) end),
        status: (.statusCodeDistribution // {}) }' "$file.oha" > "$file.json"
  jq -r '"  \(.rps) req/s, p50 \(.p50_ms) ms, p95 \(.p95_ms) ms, p99 \(.p99_ms) ms, errors \(.error_rate * 100)%"' "$file.json"
  if [ "$(jq '.error_rate > 0.01' "$file.json")" = true ]; then
    echo "  WARNING: more than 1% of the requests in $name did not get a 2xx: $(jq -c .status "$file.json")" >&2
    bad=1
  fi
}

basic_machine_body="grant_type=client_credentials&client_id=bench-machine&client_secret=${machine_secret}&scope=users:read"
login_body="$(jq -nc --arg e "bench-user-0000@example.test" --arg p "$template_password" '{email: $e, password: $p}')"
form=application/x-www-form-urlencoded

scenario discovery "$concurrency" GET /.well-known/openid-configuration "" ""
scenario jwks "$concurrency" GET /.well-known/jwks.json "" ""
scenario userinfo "$concurrency" GET /userinfo "" "" "authorization: Bearer $access_token"
scenario introspect "$concurrency" POST /token/introspect "$form" "token=$access_token" "authorization: Basic $basic_web"
scenario token_client_credentials "$concurrency" POST /token "$form" "$basic_machine_body"
scenario token_refresh "$concurrency" POST /token "$form" "grant_type=refresh_token&refresh_token=$refresh_token" "authorization: Basic $basic_web"
scenario login "$login_concurrency" POST /login application/json "$login_body"

[ "$index" -gt 0 ] || die "no scenario matched BENCH_ONLY=$only"

# ── Results ────────────────────────────────────────────────────────────────────────────────────
sha="${BENCH_SHA:-$(git -C "$root" rev-parse HEAD 2> /dev/null || echo unknown)}"
cpu_model="$(grep -m1 'model name' /proc/cpuinfo 2> /dev/null | sed 's/.*: //' || true)"
meta="$(jq -n --arg label "$label" --arg sha "$sha" --arg date "$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
  --arg oha "$(oha --version 2> /dev/null | head -1)" --arg kernel "$(uname -sr)" --arg cpu "${cpu_model:-unknown}" \
  --arg proxy "$proxy_mode" --arg server_cpus "$([ "$pin_on" = 1 ] && echo "$server_cpus" || echo unpinned)" \
  --argjson nproc "$ncpu" --argjson users "$users" --argjson audit "$audit_rows" \
  --argjson duration "$duration" --argjson warmup "$warmup" --argjson concurrency "$concurrency" \
  --argjson login_concurrency "$login_concurrency" \
  '{label: $label, sha: $sha, date: $date, oha: $oha, kernel: $kernel, cpu_model: $cpu, nproc: $nproc,
    server_cpus: $server_cpus, proxy: $proxy, users: $users, audit_rows: $audit,
    duration_s: $duration, warmup_s: $warmup, concurrency: $concurrency, login_concurrency: $login_concurrency}')"
jq -s --argjson meta "$meta" '{meta: $meta, scenarios: (map({(.name): .}) | add)}' "$work"/[0-9][0-9]-*.json \
  | jq 'del(.scenarios[].name)' > "$out"
{
  jq -r '"Benchmark \(.meta.label) (\(.meta.sha[0:12])): \(.meta.duration_s) s per scenario after \(.meta.warmup_s) s of warm-up, server on CPUs \(.meta.server_cpus), \(.meta.users) people.\n"' "$out"
  echo '| Scenario | Connections | Requests/s | p50 (ms) | p95 (ms) | p99 (ms) | Server CPU ms/request | Errors |'
  echo '|---|---:|---:|---:|---:|---:|---:|---:|'
  jq -r '.scenarios | to_entries[] | .key as $k | .value
    | "| \($k) | \(.connections) | \(.rps) | \(.p50_ms) | \(.p95_ms) | \(.p99_ms) | \(.server_cpu_ms_per_req // "n/a") | \(.error_rate * 100)% |"' "$out"
} > "$out_md"
echo "wrote $out and $out_md"
cat "$out_md"
exit "$bad"
