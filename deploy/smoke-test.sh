#!/usr/bin/env bash
# Smoke test for a running header-auditor deployment.
#
#   deploy/smoke-test.sh [base-url] [public-origin]
#
#   deploy/smoke-test.sh                                   # docker compose --profile app
#   deploy/smoke-test.sh https://audit.example.com         # a real deploy
#
# Checks, through the dashboard only (the API is never reached directly):
#   1. the dashboard serves /login
#   2. /api/health/ready is ok: web -> API proxy, API -> Postgres, API -> Redis
#   3. /dashboard without a session redirects to <public-origin>/login
#   4. the security headers our own scanner grades are present
#
# Read-only: it creates no account and no data, so it is safe to run against
# production after every deploy. Exits non-zero on the first failure.
set -euo pipefail

BASE_URL="${1:-http://127.0.0.1:3000}"
PUBLIC_ORIGIN="${2:-${WEB_PUBLIC_ORIGIN:-http://localhost:3000}}"
WAIT_SECONDS="${SMOKE_WAIT_SECONDS:-180}"

fail() {
  echo "smoke test FAILED: $*" >&2
  exit 1
}

case "$BASE_URL" in
  http://* | https://*) ;;
  *) fail "base URL must start with http:// or https://, got '$BASE_URL'" ;;
esac
BASE_URL="${BASE_URL%/}"
PUBLIC_ORIGIN="${PUBLIC_ORIGIN%/}"

echo "waiting up to ${WAIT_SECONDS}s for ${BASE_URL}/login"
deadline=$((SECONDS + WAIT_SECONDS))
until [ "$(curl -s -o /dev/null -w '%{http_code}' --max-time 5 "${BASE_URL}/login" || true)" = "200" ]; do
  [ "$SECONDS" -lt "$deadline" ] || fail "${BASE_URL}/login did not return 200 in ${WAIT_SECONDS}s"
  sleep 3
done
echo "ok   dashboard serves /login"

ready="$(curl -s --max-time 10 "${BASE_URL}/api/health/ready" || true)"
case "$ready" in
  *'"status":"ok"'*'"database":"ok"'*'"redis":"ok"'*) echo "ok   API ready: ${ready}" ;;
  *) fail "/api/health/ready: ${ready:-no response}" ;;
esac

location="$(curl -s -o /dev/null -w '%{redirect_url}' --max-time 10 "${BASE_URL}/dashboard")"
[ "$location" = "${PUBLIC_ORIGIN}/login" ] ||
  fail "/dashboard redirected to '${location}', expected '${PUBLIC_ORIGIN}/login'"
echo "ok   signed-out redirect goes to ${location}"

headers="$(curl -s -D - -o /dev/null --max-time 10 "${BASE_URL}/login" | tr -d '\r' | tr '[:upper:]' '[:lower:]')"
for header in content-security-policy strict-transport-security x-content-type-options \
  referrer-policy x-frame-options cross-origin-opener-policy permissions-policy; do
  grep -q "^${header}:" <<<"$headers" || fail "/login is missing the ${header} header"
done
grep -q '^x-powered-by:' <<<"$headers" && fail "/login sends X-Powered-By"
echo "ok   security headers present, no X-Powered-By"

echo "smoke test passed: ${BASE_URL}"
