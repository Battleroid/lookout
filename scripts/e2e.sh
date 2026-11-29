#!/usr/bin/env bash
# The Playwright e2e suite against lookout-fakes, in an isolated compose project
# (deploy/e2e/compose.yml). `make e2e-isolated` and the CI e2e job run this.
#
# 1. Build lookout:dev, install the suite's npm packages, start fakes and lookout.
# 2. Create an admin with a generated password (stdin only, never an argument).
# 3. Run Playwright, then always tear the project down with its volumes.
# The exit status is the tests'. The report lands in test/e2e/playwright-report.
set -euo pipefail

cd "$(dirname "$0")/.."

PLAYWRIGHT_IMAGE=mcr.microsoft.com/playwright:v1.65.1-noble
export IMAGE="${IMAGE:-lookout:dev}"
export E2E_UID E2E_GID
E2E_UID="$(id -u)"
E2E_GID="$(id -g)"
compose=(docker compose -p lookout-e2e -f deploy/e2e/compose.yml)

cleanup() {
	"${compose[@]}" down -v --remove-orphans >/dev/null 2>&1 || true
}
trap cleanup EXIT
cleanup # a project left over from an interrupted run

make image IMAGE="$IMAGE"

# The packages come from the lockfile, on the default network: the e2e service itself shares
# lookout's network namespace, which has no route out. --ignore-scripts: none are needed.
docker run --rm -u "$E2E_UID:$E2E_GID" -e HOME=/tmp -e npm_config_update_notifier=false \
	-v "$PWD/test/e2e:/e2e" -w /e2e "$PLAYWRIGHT_IMAGE" \
	npm ci --ignore-scripts --no-audit --no-fund --loglevel=error

if ! "${compose[@]}" up -d --build --wait --wait-timeout 120 fakes lookout; then
	"${compose[@]}" logs fakes lookout || true
	exit 1
fi

E2E_USER=e2e-admin
E2E_PASS="$(head -c 24 /dev/urandom | base64 | tr -d '\n/+=')"
export E2E_USER E2E_PASS
printf '%s\n' "$E2E_PASS" | "${compose[@]}" exec -T lookout \
	lookout admin create-user --username "$E2E_USER" --email e2e-admin@example.com --admin --keep-password --password-stdin >/dev/null

status=0
"${compose[@]}" run --rm e2e npx playwright test "$@" || status=$?
if [ "$status" -ne 0 ]; then
	"${compose[@]}" logs lookout || true
fi
exit "$status"
