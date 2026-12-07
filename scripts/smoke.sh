#!/usr/bin/env bash
# End-to-end smoke test of the real `lullaby` server, driven with curl.
#
# It builds the binary, creates a fresh database, starts a private redis-server and the server on
# 127.0.0.1 with development settings (the `log` SMS and email providers, generated keys and
# secrets), then walks the paths an operator and an app depend on:
#
#   health and OIDC discovery + JWKS; email sign-up (codes read from the log provider); email-code
#   sign-in; the first console Owner (`lullaby grant-owner`, run from another directory); the
#   console's browser session and an admin API call (creating an OAuth client); authorization code
#   + PKCE through /authorize the way the hosted sign-in page drives it; the code exchange,
#   userinfo, refresh, introspection and revocation; a client-credentials token for a machine
#   client calling an /internal route; and, with python3, an email provider saved in the console
#   (a signed webhook to a local receiver) that the next sign-in code goes through; and the
#   branding: the served page's title follows PRODUCT_NAME, then a brand saved in the console
#   (an uploaded icon, a colour, a text) is in the page at once, and a reset goes back.
#
# Everything is torn down at the end (server, redis, the database), pass or fail.
#
#   LULLABY_SMOKE_DATABASE_URL=postgres://lullaby@127.0.0.1:55432/lullaby_test_smoke scripts/smoke.sh
#
# The database name must start with lullaby_test_; it is dropped and created again. Needs cargo,
# curl, jq, openssl, redis-server, and createdb/dropdb (PostgreSQL client tools). Optional:
# python3 (the messaging section is skipped without it), SMOKE_PORT (default 3917),
# SMOKE_REDIS_PORT (default 6391), SMOKE_HOOK_PORT (default 3919), SMOKE_KEEP=1 to leave the work
# directory (config, keys, server log) in place, SMOKE_SKIP_BUILD=1 to use target/debug/lullaby (under CARGO_TARGET_DIR when set).
set -euo pipefail

db="${LULLABY_SMOKE_DATABASE_URL:?set LULLABY_SMOKE_DATABASE_URL (a lullaby_test_* database)}"
root="$(cd "$(dirname "$0")/.." && pwd)"
# shellcheck source=lib/server.sh
source "$root/scripts/lib/server.sh"
lullaby_server_check_db "$db" || exit 1
port="${SMOKE_PORT:-3917}"
redis_port="${SMOKE_REDIS_PORT:-6391}"
hook_port="${SMOKE_HOOK_PORT:-3919}"
# WebAuthn needs a domain for its relying party, so the public origin is localhost.
base="http://localhost:${port}"

for tool in cargo curl jq openssl redis-server createdb dropdb; do
  command -v "$tool" > /dev/null || { echo "missing tool: $tool" >&2; exit 1; }
done

work="$(mktemp -d "${TMPDIR:-/tmp}/lullaby-smoke.XXXXXX")"
log="$work/server.log"
pass=0; fail=0

cleanup() {
  lullaby_server_stop "$port" "$work" || true
  [ -n "${hook_pid:-}" ] && kill "$hook_pid" 2>/dev/null && wait "$hook_pid" 2>/dev/null || true
  if [ "${SMOKE_KEEP:-0}" = 1 ]; then echo "work directory kept: $work"; else rm -rf "$work"; fi
}
trap cleanup EXIT

ok()   { pass=$((pass + 1)); printf '  ok    %s\n' "$1"; }
bad()  { fail=$((fail + 1)); printf '  FAIL  %s\n' "$1"; [ -n "${2:-}" ] && printf '        %s\n' "$2"; return 0; }
note() { printf '  note  %s\n' "$1"; }
check() { # check <description> <condition...>
  local what="$1"; shift
  if "$@"; then ok "$what"; else bad "$what"; fi
}
b64url() { openssl base64 -A | tr '+/' '-_' | tr -d '='; }
rand() { openssl rand -hex "$1"; }

# The log provider never writes the address (only a hash of it), so a code is found by position:
# `mark` remembers how long the log is, and `code_since` reads the first 6-digit code the log
# provider wrote after that.
mark() { wc -l < "$log" | tr -d ' '; }
code_since() {
  local from="$1" i c
  for i in $(seq 1 40); do
    c="$(tail -n +"$((from + 1))" "$log" | grep -F "log provider" | head -1 \
      | grep -oE 'code[^0-9]{0,40}[0-9]{6}' | grep -oE '[0-9]{6}' | head -1 || true)"
    if [ -n "$c" ]; then echo "$c"; return 0; fi
    sleep 0.25
  done
  return 1
}
# jq -e as a quiet condition for `check`.
jqt() { jq -e "$@" > /dev/null 2>&1; }

# ── Build ──────────────────────────────────────────────────────────────────────────────────────
cd "$root"
if [ "${SMOKE_SKIP_BUILD:-0}" != 1 ]; then
  echo "building lullaby (debug)…"
  cargo build -q -p lullaby-api --bin lullaby
fi
bin="${CARGO_TARGET_DIR:-$root/target}/debug/lullaby"

# ── Config: two clients declared in [[clients]] ───────────────────────────────────────────────
web_secret="$(rand 32)"
machine_secret="$(rand 32)"
mkdir -p "$work/keys"
ln -s "$root/static" "$work/static"
cat > "$work/config.toml" <<TOML
[server]
host = "127.0.0.1"
port = ${port}

[jwt]
access_token_ttl_secs = 900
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

[[clients]]
id = "smoke-web"
name = "Smoke web app"
type = "confidential"
secret_env = "SMOKE_WEB_SECRET"
redirect_uris = ["http://127.0.0.1:9/callback"]
scopes = ["openid", "profile", "email", "offline_access"]
first_party = true

[[clients]]
id = "smoke-machine"
name = "Smoke machine client"
type = "confidential"
secret_env = "SMOKE_MACHINE_SECRET"
redirect_uris = []
scopes = ["users:read"]
first_party = true
TOML

# Development run: loopback only, generated keys, log providers. ADMIN_MFA_REQUIRED=false lets the
# new Owner use the console without enrolling a second factor first (production keeps it on).
run_env=(
  HOST=127.0.0.1 PORT="$port" LOG_FORMAT=json RUST_LOG="info"
  DATABASE_URL="$db" REDIS_URL="redis://127.0.0.1:${redis_port}"
  JWT_ISSUER="$base" BASE_URL="$base" KEYS_PATH="$work/keys"
  CORS_ALLOWED_ORIGINS="$base"
  SECRETS_MASTER_KEYS="smoke:$(openssl rand -base64 32)"
  PROTECTION_KEY="$(rand 32)"
  DEPLOYMENT_NAME=development
  ADMIN_MFA_REQUIRED=false
  PRODUCT_NAME="Smoke ID"
  SMOKE_WEB_SECRET="$web_secret" SMOKE_MACHINE_SECRET="$machine_secret"
)

# scripts/lib/server.sh creates the database, starts the private redis and the server (from /,
# with LULLABY_CONFIG and static/ beside it, as in the image) and waits for /health.
LULLABY_BIN="$bin" LULLABY_REDIS_PORT="$redis_port" LULLABY_SERVER_ENV=("${run_env[@]}")
lullaby_server_start "$port" "$db" "$work" || exit 1

echo "== health and discovery"
check "GET /health is 200" curl -fsS -o /dev/null "$base/health"
disco="$(curl -fsS "$base/.well-known/openid-configuration")"
check "discovery names the issuer" test "$(jq -r .issuer <<< "$disco")" = "$base"
check "discovery lists S256 PKCE" jqt '.code_challenge_methods_supported | index("S256")' <<< "$disco"
check "discovery names the end_session_endpoint" test "$(jq -r .end_session_endpoint <<< "$disco")" = "$base/oauth/end-session"
eso="$(curl -sS -o /dev/null -w '%{http_code} %{redirect_url}' "$base/oauth/end-session")"
check "GET /oauth/end-session with nothing sends the browser to the hosted signed-out page" test "$eso" = "303 $base/signed-out"
check "the signed-out page is served" test "$(curl -sS -o /dev/null -w '%{http_code}' "$base/signed-out")" = 200
jwks="$(curl -fsS "$base/.well-known/jwks.json")"
check "JWKS has an RSA signing key" jqt '[.keys[] | select(.kty == "RSA")] | length > 0' <<< "$jwks"

echo "== email sign-up (codes from the log provider)"
email="smoke-$(rand 4)@example.com"
password="Smoke-$(rand 8)-Pw1"
m="$(mark)"
start="$(curl -sS -X POST "$base/register/email/start" -H 'content-type: application/json' \
  -d "$(jq -n --arg e "$email" '{email: $e}')")"
signup_token="$(jq -r '.signup_token // empty' <<< "$start")"
if [ -n "$signup_token" ]; then ok "POST /register/email/start"; else bad "POST /register/email/start" "$start"; fi
code="$(code_since "$m" || true)"
if [ -n "$code" ]; then ok "sign-up code found in the log provider's output"; else bad "sign-up code in the log"; fi
v="$(curl -sS -o /dev/null -w '%{http_code}' -X POST "$base/register/email/verify" -H 'content-type: application/json' \
  -d "$(jq -n --arg t "$signup_token" --arg c "$code" '{signup_token: $t, code: $c}')")"
check "POST /register/email/verify is 200" test "$v" = 200
v="$(curl -sS -o /dev/null -w '%{http_code}' -X POST "$base/register/email/password" -H 'content-type: application/json' \
  -d "$(jq -n --arg t "$signup_token" --arg p "$password" '{signup_token: $t, password: $p}')")"
check "POST /register/email/password is 200" test "$v" = 200
done_body="$(curl -sS -X POST "$base/register/email/complete" -H 'content-type: application/json' \
  -d "$(jq -n --arg t "$signup_token" '{signup_token: $t, name: "Smoke Test"}')")"
if jq -e '.access_token' <<< "$done_body" > /dev/null 2>&1; then ok "POST /register/email/complete returns tokens"
else bad "POST /register/email/complete" "$done_body"; fi

echo "== email-code sign-in (hosted sign-in session, no client)"
m="$(mark)"
s="$(curl -sS -o /dev/null -w '%{http_code}' -X POST "$base/email/otp/send" -H 'content-type: application/json' \
  -d "$(jq -n --arg e "$email" '{email: $e}')")"
check "POST /email/otp/send is 200" test "$s" = 200
code2="$(code_since "$m" || true)"
signin="$(curl -sS -X POST "$base/email/otp/verify" -H 'content-type: application/json' \
  -d "$(jq -n --arg e "$email" --arg c "$code2" '{email: $e, code: $c}')")"
access="$(jq -r '.access_token // empty' <<< "$signin")"
refresh="$(jq -r '.refresh_token // empty' <<< "$signin")"
user_id="$(jq -r '.user_id // empty' <<< "$signin")"
if [ -n "$access" ] && [ -n "$refresh" ]; then ok "POST /email/otp/verify signs in"; else bad "POST /email/otp/verify" "$signin"; fi

echo "== first console Owner: lullaby grant-owner"
# From / with no configuration named: the error says where it looked.
lost="$(cd / && env "${run_env[@]}" "$bin" grant-owner "$email" 2>&1 | tail -1 || true)"
case "$lost" in *"no configuration file found"*"LULLABY_CONFIG"*) ok "grant-owner without a config names the paths it tried" ;;
  *) bad "grant-owner without a config" "$lost" ;; esac
grant="$(cd / && env "${run_env[@]}" LULLABY_CONFIG="$work/config.toml" "$bin" grant-owner "$email" 2>/dev/null | tail -1 || true)"
case "$grant" in *"now an Owner"*) ok "grant-owner from / with LULLABY_CONFIG: $grant" ;; *) bad "grant-owner" "$grant" ;; esac

echo "== console session and an admin API call"
bearer_admin="$(curl -sS -o /dev/null -w '%{http_code}' "$base/clients" -H "authorization: Bearer $access")"
check "a bearer token is refused on a console route (401)" test "$bearer_admin" = 401
cookie_line="$(curl -sS -D - -o /dev/null -X POST "$base/web/session" -H "origin: $base" -H 'content-type: application/json' \
  -d "$(jq -n --arg a "$access" --arg r "$refresh" '{access_token: $a, refresh_token: $r}')" \
  | tr -d '\r' | grep -i '^set-cookie: __Host-' | head -1 || true)"
cookie="$(sed -E 's/^[Ss]et-[Cc]ookie: ([^;]+);.*/\1/' <<< "$cookie_line")"
if [ -n "$cookie" ]; then ok "POST /web/session sets the console cookie"; else bad "POST /web/session" "no __Host- cookie"; fi
third_party="$(curl -sS -X POST "$base/clients" -H "origin: $base" -H "cookie: $cookie" -H 'content-type: application/json' \
  -d '{"client_id":"smoke-third-party","name":"Smoke third-party app","redirect_uris":["http://127.0.0.1:9/tp"],"scopes":["openid","profile"],"client_type":"public"}')"
if jq -e '.client_id == "smoke-third-party" or .client.client_id == "smoke-third-party" or .id == "smoke-third-party"' <<< "$third_party" > /dev/null 2>&1; then
  ok "POST /clients (console session) creates a client"
else bad "POST /clients (console session)" "$third_party"; fi
listed="$(curl -sS "$base/clients" -H "origin: $base" -H "cookie: $cookie")"
check "GET /clients lists the [[clients]] entries" jqt 'tostring | contains("smoke-web") and contains("smoke-machine")' <<< "$listed"

echo "== authorization code + PKCE (driven as the hosted sign-in page does)"
# The page signs the person in for the app (client_id rides on the sign-in), then POSTs /authorize
# with the bearer it got and the app's OAuth parameters; the answer is where to send the browser.
verifier="$(rand 32)"
challenge="$(printf %s "$verifier" | openssl dgst -sha256 -binary | b64url)"
state="$(rand 8)"; nonce="$(rand 8)"
redirect="http://127.0.0.1:9/callback"
loc="$(curl -sS -o /dev/null -w '%{redirect_url}' "$base/authorize?response_type=code&client_id=smoke-web&redirect_uri=$(jq -rn --arg u "$redirect" '$u|@uri')&scope=openid%20profile%20email%20offline_access&state=$state&nonce=$nonce&code_challenge=$challenge&code_challenge_method=S256")"
case "$loc" in *"/universal-login?"*"client_id=smoke-web"*) ok "GET /authorize sends a signed-out browser to the hosted sign-in" ;;
  *) bad "GET /authorize redirect" "$loc" ;; esac
m="$(mark)"
curl -sS -o /dev/null -X POST "$base/email/otp/send" -H 'content-type: application/json' \
  -d "$(jq -n --arg e "$email" '{email: $e, client_id: "smoke-web"}')"
code3="$(code_since "$m" || true)"
app_signin="$(curl -sS -X POST "$base/email/otp/verify" -H 'content-type: application/json' \
  -d "$(jq -n --arg e "$email" --arg c "$code3" '{email: $e, code: $c, client_id: "smoke-web"}')")"
page_token="$(jq -r '.access_token // empty' <<< "$app_signin")"
authz="$(curl -sS -X POST "$base/authorize" -H "authorization: Bearer $page_token" \
  --data-urlencode client_id=smoke-web --data-urlencode "redirect_uri=$redirect" \
  --data-urlencode 'scope=openid profile email offline_access' --data-urlencode "state=$state" \
  --data-urlencode "nonce=$nonce" --data-urlencode "code_challenge=$challenge" \
  --data-urlencode code_challenge_method=S256 --data-urlencode response_type=code)"
back="$(jq -r '.redirect_uri // empty' <<< "$authz")"
auth_code="$(sed -nE 's/.*[?&]code=([^&]+).*/\1/p' <<< "$back")"
if [ -n "$auth_code" ] && grep -q "state=$state" <<< "$back"; then ok "POST /authorize issues a code and echoes state"
else bad "POST /authorize" "$authz"; fi

tokens="$(curl -sS -X POST "$base/token" -u "smoke-web:$web_secret" \
  --data-urlencode grant_type=authorization_code --data-urlencode "code=$auth_code" \
  --data-urlencode "redirect_uri=$redirect" --data-urlencode "code_verifier=$verifier")"
app_access="$(jq -r '.access_token // empty' <<< "$tokens")"
app_refresh="$(jq -r '.refresh_token // empty' <<< "$tokens")"
id_token="$(jq -r '.id_token // empty' <<< "$tokens")"
if [ -n "$app_access" ] && [ -n "$app_refresh" ] && [ -n "$id_token" ]; then ok "code exchange returns access, refresh and ID tokens"
else bad "code exchange" "$tokens"; fi
id_claims="$(cut -d. -f2 <<< "$id_token" | tr '_-' '/+' | { read -r p; pad=$(( (4 - ${#p} % 4) % 4 )); printf '%s%s' "$p" "$(printf '=%.0s' $(seq 1 $pad))"; } | openssl base64 -d -A 2>/dev/null || true)"
check "the ID token carries the nonce and the app as audience" jqt --arg n "$nonce" '.nonce == $n and ((.aud | tostring) | contains("smoke-web"))' <<< "$id_claims"

ui="$(curl -sS "$base/userinfo" -H "authorization: Bearer $app_access")"
check "GET /userinfo returns the person" jqt --arg e "$email" --arg u "$user_id" '.sub == $u and .email == $e' <<< "$ui"

refreshed="$(curl -sS -X POST "$base/token" -u "smoke-web:$web_secret" \
  --data-urlencode grant_type=refresh_token --data-urlencode "refresh_token=$app_refresh")"
new_access="$(jq -r '.access_token // empty' <<< "$refreshed")"
new_refresh="$(jq -r '.refresh_token // empty' <<< "$refreshed")"
if [ -n "$new_access" ] && [ -n "$new_refresh" ] && [ "$new_refresh" != "$app_refresh" ]; then ok "refresh rotates the refresh token"
else bad "refresh" "$refreshed"; fi
intro="$(curl -sS -X POST "$base/token/introspect" -u "smoke-web:$web_secret" --data-urlencode "token=$new_access")"
check "introspection says the new access token is active" jqt '.active == true' <<< "$intro"

# Revoking an access token by itself ends that token on every route; its session lives on.
rva="$(curl -sS -o /dev/null -w '%{http_code}' -X POST "$base/token/revoke" -u "smoke-web:$web_secret" \
  --data-urlencode "token=$new_access" --data-urlencode token_type_hint=access_token)"
check "POST /token/revoke with an access token is 200" test "$rva" = 200
acc="$(curl -sS -o /dev/null -w '%{http_code}' "$base/profile" -H "authorization: Bearer $new_access")"
check "the revoked access token is refused on an account route (401)" test "$acc" = 401
acc_ui="$(curl -sS -o /dev/null -w '%{http_code}' "$base/userinfo" -H "authorization: Bearer $new_access")"
check "the revoked access token is refused at /userinfo (401)" test "$acc_ui" = 401
acc_intro="$(curl -sS -X POST "$base/token/introspect" -u "smoke-web:$web_secret" --data-urlencode "token=$new_access")"
check "introspection says the revoked access token is inactive" jqt '.active == false' <<< "$acc_intro"
kept="$(curl -sS -X POST "$base/token" -u "smoke-web:$web_secret" \
  --data-urlencode grant_type=refresh_token --data-urlencode "refresh_token=$new_refresh")"
new_access="$(jq -r '.access_token // empty' <<< "$kept")"
new_refresh="$(jq -r '.refresh_token // empty' <<< "$kept")"
if [ -n "$new_access" ] && [ -n "$new_refresh" ]; then ok "its session still refreshes"
else bad "refresh after revoking an access token" "$kept"; fi
live="$(curl -sS -o /dev/null -w '%{http_code}' "$base/profile" -H "authorization: Bearer $new_access")"
check "the session's new access token works on an account route (200)" test "$live" = 200

rv="$(curl -sS -o /dev/null -w '%{http_code}' -X POST "$base/token/revoke" -u "smoke-web:$web_secret" \
  --data-urlencode "token=$new_refresh" --data-urlencode token_type_hint=refresh_token)"
check "POST /token/revoke is 200" test "$rv" = 200
after="$(curl -sS -o /dev/null -w '%{http_code}' -X POST "$base/token" -u "smoke-web:$web_secret" \
  --data-urlencode grant_type=refresh_token --data-urlencode "refresh_token=$new_refresh")"
check "the revoked refresh token is refused" test "$after" != 200
gone="$(curl -sS -o /dev/null -w '%{http_code}' "$base/profile" -H "authorization: Bearer $new_access")"
check "the revoked session's access token is refused on an account route (401)" test "$gone" = 401
ui_after="$(curl -sS -o /dev/null -w '%{http_code}' "$base/userinfo" -H "authorization: Bearer $new_access")"
check "the revoked session's access token is refused at /userinfo (401)" test "$ui_after" = 401
intro_after="$(curl -sS -X POST "$base/token/introspect" -u "smoke-web:$web_secret" --data-urlencode "token=$new_access")"
check "introspection says the revoked session's access token is inactive" jqt '.active == false' <<< "$intro_after"
# A rotated-out refresh token is refused. It is replayed last: a replay revokes the whole token family (reuse
# detection), which would end the session the checks above still use.
old="$(curl -sS -o /dev/null -w '%{http_code}' -X POST "$base/token" -u "smoke-web:$web_secret" \
  --data-urlencode grant_type=refresh_token --data-urlencode "refresh_token=$app_refresh")"
check "the rotated-out refresh token is refused" test "$old" != 200
# A spent code is refused. Also replayed last: a replayed code revokes the session its first exchange
# started (RFC 6749 section 4.1.2), which the checks above use.
replay="$(curl -sS -o /dev/null -w '%{http_code}' -X POST "$base/token" -u "smoke-web:$web_secret" \
  --data-urlencode grant_type=authorization_code --data-urlencode "code=$auth_code" \
  --data-urlencode "redirect_uri=$redirect" --data-urlencode "code_verifier=$verifier")"
check "a spent code is refused (400)" test "$replay" = 400

echo "== machine client: client credentials and an /internal route"
m2m="$(curl -sS -X POST "$base/token" --data-urlencode grant_type=client_credentials \
  --data-urlencode client_id=smoke-machine --data-urlencode "client_secret=$machine_secret" \
  --data-urlencode scope=users:read)"
m2m_token="$(jq -r '.access_token // empty' <<< "$m2m")"
if [ -n "$m2m_token" ]; then ok "client-credentials token issued"; else bad "client credentials" "$m2m"; fi
internal="$(curl -sS "$base/internal/users/$user_id" -H "authorization: Bearer $m2m_token")"
check "GET /internal/users/:id with users:read returns the profile" jqt --arg u "$user_id" '.id == $u' <<< "$internal"
denied="$(curl -sS -o /dev/null -w '%{http_code}' -X POST "$base/internal/users/$user_id/erase" \
  -H "authorization: Bearer $m2m_token" -H 'content-type: application/json' -H "idempotency-key: $(rand 8)" -d '{}')"
check "a route needing another scope is refused (401/403)" test "$denied" = 401 -o "$denied" = 403
wrong="$(curl -sS -o /dev/null -w '%{http_code}' -X POST "$base/token" --data-urlencode grant_type=client_credentials \
  --data-urlencode client_id=smoke-machine --data-urlencode client_secret=wrong)"
check "a wrong client secret is refused (401)" test "$wrong" = 401

echo "== email provider saved in the console (a signed webhook to a local receiver)"
if command -v python3 > /dev/null; then
  hooks="$work/hooks.jsonl"; : > "$hooks"
  cat > "$work/receiver.py" <<'PY'
import http.server, sys
class Receiver(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("content-length", 0)))
        with open(sys.argv[2], "ab") as out:
            out.write(body + b"\n")
        self.send_response(204)
        self.end_headers()
    def log_message(self, *args):
        pass
http.server.HTTPServer(("127.0.0.1", int(sys.argv[1])), Receiver).serve_forever()
PY
  python3 -I "$work/receiver.py" "$hook_port" "$hooks" > "$work/receiver.log" 2>&1 &
  hook_pid=$!
  for _ in $(seq 1 40); do
    [ "$(curl -sS -o /dev/null -w '%{http_code}' -X POST "http://127.0.0.1:${hook_port}/ready" 2>/dev/null)" = 204 ] && break
    sleep 0.25
  done
  # The first 6-digit code a mail of this `kind` carried after line <from> of the receiver's file.
  hook_mark() { wc -l < "$hooks" | tr -d ' '; }
  hook_code() { # hook_code <kind> <from>
    local kind="$1" from="$2" i c
    for i in $(seq 1 40); do
      c="$(tail -n +"$((from + 1))" "$hooks" | jq -r --arg k "$kind" 'select(.kind == $k) | .text' 2>/dev/null \
        | grep -oE '[0-9]{6}' | head -1 || true)"
      if [ -n "$c" ]; then echo "$c"; return 0; fi
      sleep 0.25
    done
    return 1
  }
  # A step-up proof for a console write: a code to the Owner's inbox.
  step_up_proof() { # step_up_proof <code source: log|hook> [purpose]
    local m h req code proof purpose="${2:-console_messaging_change}"
    m="$(mark)"; h="$(hook_mark)"
    req="$(curl -sS -X POST "$base/account/step-up/otp" -H "authorization: Bearer $access" -H 'content-type: application/json' -d '{}')"
    if [ "$1" = log ]; then code="$(code_since "$m" || true)"; else code="$(hook_code email_code "$h" || true)"; fi
    proof="$(curl -sS -X POST "$base/account/step-up" -H "authorization: Bearer $access" -H 'content-type: application/json' \
      -d "$(jq -n --arg r "$(jq -r '.request_id // empty' <<< "$req")" --arg c "$code" --arg p "$purpose" '{purpose: $p, method: "otp", request_id: $r, otp: $c}')")"
    jq -r '.proof_token // empty' <<< "$proof"
  }
  console() { curl -sS -H "origin: $base" -H "cookie: $cookie" "$@"; }

  before="$(console "$base/admin/messaging")"
  check "GET /admin/messaging: email runs from the environment (log)" jqt '.email.source == "environment" and .email.provider == "log"' <<< "$before"
  hook_secret="$(rand 32)"
  proof="$(step_up_proof log)"
  if [ -n "$proof" ]; then ok "step-up proof for console_messaging_change"; else bad "step-up proof"; fi
  saved="$(console -X PUT "$base/admin/messaging/email" -H "x-lullaby-step-up: $proof" -H 'content-type: application/json' \
    -d "$(jq -n --arg u "http://127.0.0.1:${hook_port}/mail" --arg s "$hook_secret" \
      '{provider: "webhook", settings: {from_email: "no-reply@example.invalid", webhook_url: $u}, secrets: {webhook_secret: $s}}')")"
  check "PUT /admin/messaging/email saves a webhook provider" jqt '.source == "database" and .provider == "webhook"' <<< "$saved"
  check "the signing secret never comes back" test "$(grep -c "$hook_secret" <<< "$saved$(console "$base/admin/messaging")" || true)" = 0
  h="$(hook_mark)"
  curl -sS -o /dev/null -X POST "$base/email/otp/send" -H 'content-type: application/json' \
    -d "$(jq -n --arg e "$email" '{email: $e}')"
  hook_c="$(hook_code email_code "$h" || true)"
  if [ -n "$hook_c" ]; then ok "the next sign-in code arrives at the webhook, without a restart"; else bad "sign-in code at the webhook"; fi
  via_hook="$(curl -sS -X POST "$base/email/otp/verify" -H 'content-type: application/json' \
    -d "$(jq -n --arg e "$email" --arg c "$hook_c" '{email: $e, code: $c}')")"
  check "that code signs in" jqt '.access_token' <<< "$via_hook"
  tested="$(console -X POST "$base/admin/messaging/email/test" -H 'content-type: application/json' -d '{"to":"admin@example.com"}')"
  check "POST /admin/messaging/email/test goes through the webhook" jqt '.ok == true and .provider == "webhook"' <<< "$tested"
  check "the receiver got the test mail" jqt -s 'map(select(.kind == "test")) | length == 1' "$hooks"
  proof="$(step_up_proof hook)"
  reset="$(console -X DELETE "$base/admin/messaging/email" -H "x-lullaby-step-up: $proof")"
  check "DELETE /admin/messaging/email falls back to the environment" jqt '.source == "environment" and .provider == "log"' <<< "$reset"

  echo "== branding: the served page follows the product name and the console's brand"
  title_of() { curl -sS "$base$1" | sed -n 's:.*<title>\(.*\)</title>.*:\1:p' | head -1; }
  check "the sign-in page's title names PRODUCT_NAME before any script runs" test "$(title_of /universal-login)" = "Sign in · Smoke ID"
  check "the console's title names PRODUCT_NAME too" test "$(title_of /dashboard)" = "Admin console · Smoke ID"
  printf '\x89PNG\r\n\x1a\n%s' "$(rand 16)" > "$work/icon.png"
  icon="$(console -X POST "$base/admin/branding/assets" --data-binary @"$work/icon.png" -H 'content-type: image/png')"
  icon_url="$(jq -r '.url // empty' <<< "$icon")"
  check "POST /admin/branding/assets stores a PNG" test -n "$icon_url"
  check "the file is served as image/png, cached for good" \
    sh -c "curl -sS -D - -o /dev/null '$base$icon_url' | grep -qi 'cache-control: public, max-age=31536000, immutable'"
  proof="$(step_up_proof log console_branding_change)"
  branded="$(console -X PUT "$base/admin/branding" -H "x-lullaby-step-up: $proof" -H 'content-type: application/json' \
    -d "$(jq -n --arg i "$icon_url" '{settings: {product_name: "Acme", primary_color: "#0b1f4d", icon_url: $i, layout: "split"}, texts: {en: {"sign_in.title": "Welcome to {product}"}}}')")"
  check "PUT /admin/branding saves the brand" jqt '.resolved.product_name == "Acme" and .resolved.colors.primary == "#0b1f4d"' <<< "$branded"
  check "the page title follows at once" test "$(title_of /universal-login)" = "Sign in · Acme"
  page="$(curl -sS "$base/universal-login")"
  check "the page's icon is the uploaded file" grep -q "rel=\"icon\" type=\"image/png\" href=\"$icon_url\"" <<< "$page"
  check "the brand's colour is in the page before any script runs" grep -q -- "--b-accent-9:#0b1f4d;" <<< "$page"
  check "GET /branding answers the brand" jqt '.display_name == "Acme" and .layout == "split"' <<< "$(curl -sS "$base/branding")"
  proof="$(step_up_proof log console_branding_change)"
  console -o /dev/null -X DELETE "$base/admin/branding" -H "x-lullaby-step-up: $proof"
  check "DELETE /admin/branding goes back to PRODUCT_NAME" test "$(title_of /universal-login)" = "Sign in · Smoke ID"
else
  note "python3 not found: the messaging section is skipped"
fi

echo
echo "smoke: $pass passed, $fail failed"
if [ "$fail" -gt 0 ]; then
  echo "last server log lines:" >&2; tail -20 "$log" >&2
  exit 1
fi
