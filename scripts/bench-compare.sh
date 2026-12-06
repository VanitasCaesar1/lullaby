#!/usr/bin/env bash
# Compares two bench-results.json files from scripts/bench.sh and prints a Markdown table.
#
#   scripts/bench-compare.sh base/bench-results.json head/bench-results.json >> "$GITHUB_STEP_SUMMARY"
#
# A ratio is head over base: above 1 is better for requests per second, below 1 is better for
# latency and CPU. The 2.3x column judges the four scenarios of the performance target (token,
# userinfo, introspect): met when requests per second rise 2.3 times or p95 falls to 43% of the base.
# Compare two files from the same workflow run only; see site/content/docs/contributing/benchmarks.mdx.
set -euo pipefail

[ "$#" -eq 2 ] || { echo "usage: $0 <base bench-results.json> <head bench-results.json>" >&2; exit 2; }
command -v jq > /dev/null || { echo "missing tool: jq" >&2; exit 1; }
base="$1"
head="$2"

jq -r --slurpfile head "$head" \
  --argjson targets '["userinfo", "introspect", "token_client_credentials", "token_refresh"]' '
  def num($x; $d): if $x == null then "n/a" else (($x * pow(10; $d) | round) / pow(10; $d) | tostring) end;
  def ratio($a; $b): if $a == null or $b == null or $a == 0 then null else $b / $a end;
  def times($x): if $x == null then "n/a" else "\(num($x; 2))x" end;
  . as $base
  | $head[0] as $head
  | "Base `\($base.meta.label)` (\($base.meta.sha[0:12])), head `\($head.meta.label)` (\($head.meta.sha[0:12])). "
    + "\($head.meta.duration_s) s per scenario after \($head.meta.warmup_s) s of warm-up, "
    + "\($head.meta.concurrency) connections (\($head.meta.login_concurrency) for login), "
    + "server on CPUs \($head.meta.server_cpus), \($head.meta.cpu_model).\n",
  "| Scenario | Base req/s | Head req/s | Ratio | Base p95 (ms) | Head p95 (ms) | Ratio | Base CPU ms/req | Head CPU ms/req | Ratio | 2.3x target |",
  "|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---|",
  ( $head.scenarios | to_entries[] | .key as $k | .value as $h | ($base.scenarios[$k] // {}) as $b
    | ratio($b.rps; $h.rps) as $rr
    | ratio($b.p95_ms; $h.p95_ms) as $pr
    | ratio($b.server_cpu_ms_per_req; $h.server_cpu_ms_per_req) as $cr
    | (if ($targets | index($k)) == null then "-"
       elif ($rr != null and $rr >= 2.3) or ($pr != null and $pr <= 0.43) then "met"
       else "not met" end) as $t
    | "| \($k) | \(num($b.rps; 1)) | \(num($h.rps; 1)) | \(times($rr)) | \(num($b.p95_ms; 2)) | \(num($h.p95_ms; 2)) | \(times($pr)) | \(num($b.server_cpu_ms_per_req; 3)) | \(num($h.server_cpu_ms_per_req; 3)) | \(times($cr)) | \($t) |" ),
  ( [ $head.scenarios | to_entries[] | .key as $k | .value as $h | ($base.scenarios[$k] // {}) as $b
      | select(($h.error_rate // 0) > 0 or ($b.error_rate // 0) > 0)
      | "- \($k): \(($b.error_rate // 0) * 100)% of base requests and \(($h.error_rate // 0) * 100)% of head requests were not 2xx" ]
    | if length > 0 then "", "Requests that did not get a 2xx:", "", .[] else empty end )
' "$base"
