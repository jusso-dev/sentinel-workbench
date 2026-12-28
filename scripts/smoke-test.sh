#!/usr/bin/env bash
# Checks a published binary without needing a tenant: help, scaffolding, validation and the local web server.
# Usage: scripts/smoke-test.sh path/to/sentinel-workbench
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
binary="$(cd "$(dirname "$1")" && pwd)/$(basename "$1")"
work="$(mktemp -d)"
server=""
cleanup() {
  if [ -n "$server" ]; then kill "$server" 2>/dev/null || true; fi
  cd / && rm -rf "${work:?}" || true
}
trap cleanup EXIT
pass() { echo "ok   $1"; }
fail() { echo "FAIL $1" >&2; exit 1; }

# Output is saved before it is searched. "grep -q" stops at the first match, which makes the program feeding it fail at random.
"$binary" --help > "$work/help.txt"
grep -q "gitops" "$work/help.txt" || fail "--help"
pass "--help"

cd "$work"
"$binary" gitops init --provider both > /dev/null
for file in sentinel-workbench.yaml .github/workflows/sentinel-plan.yml .github/workflows/sentinel-apply.yml \
  .azure-pipelines/sentinel-plan.yml .azure-pipelines/sentinel-apply.yml; do
  [ -s "$file" ] || fail "gitops init did not write $file"
done
pass "gitops init --provider both"

"$binary" gitops validate > /dev/null || fail "gitops validate on a new repository"
"$binary" gitops validate --config "$root/examples/sentinel-workbench.yaml" || fail "gitops validate on the examples"
printf 'T | wher x' > bad.kql
if "$binary" kql validate bad.kql 2> /dev/null; then fail "kql validate accepted a broken query"; fi
pass "gitops validate and kql validate"

# A pipe has to be read as UTF-8 on every system, whatever the console uses. The query is refused before anything is sent.
printf 'T | where a == \302\2531\n' | "$binary" kql run - > piped.txt 2>&1 && fail "kql run accepted a broken query"
grep -qF "column 16: '$(printf '\302\253')' is not valid" piped.txt || { cat piped.txt >&2; fail "kql run read piped text in the wrong encoding"; }
pass "piped query"

library="$root/tests/SentinelWorkbench.MockTenant/Data/library"
"$binary" library list --path "$library" > library.txt
grep -q "4 rules and 2 hunting queries" library.txt || fail "library list"
"$binary" library import --all --target both --path "$library" > /dev/null || fail "library import"
"$binary" gitops validate > validated.txt || fail "gitops validate on imported rules"
grep -q "7 rules checked. 0 errors, 0 warnings." validated.txt || fail "imported rules have findings"
pass "library list and import"

port="${SMOKE_TEST_PORT:-5178}"
"$binary" serve --port "$port" > serve.log 2>&1 &
server=$!
for _ in $(seq 1 50); do
  if curl -fsS "http://127.0.0.1:$port/healthz" > health.json 2> /dev/null; then break; fi
  sleep 0.1
done
grep -q '"status":"ok"' health.json || { cat serve.log >&2; fail "serve /healthz"; }
pass "serve /healthz"

curl -fsS -o index.html "http://127.0.0.1:$port/"
grep -q "<title>Sentinel Workbench</title>" index.html || fail "serve /"
curl -fsS -o app.js "http://127.0.0.1:$port/app.js"
grep -q "X-Workbench-Key" app.js || fail "serve /app.js"
pass "serve UI files"

status() { curl -s -o /dev/null -w '%{http_code}' "$@"; }
key="$(sed -n 's/.*#key=\([0-9a-f]*\).*/\1/p' serve.log)"
[ "$(status "http://127.0.0.1:$port/api/status")" = 401 ] || fail "the API answered without a key"
[ "$(status -H "X-Workbench-Key: $key" "http://127.0.0.1:$port/api/status")" = 200 ] || fail "the API refused its own key"
[ "$(status -H "Host: evil.example" "http://127.0.0.1:$port/")" = 421 ] || fail "a foreign Host header was accepted"
pass "serve access checks"
