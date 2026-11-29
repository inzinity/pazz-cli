#!/bin/bash
# End-to-end check of contrib/backends/pazz-backend-himitsu: real pazz, through the helper, against
# scripts/himitsu-stub.py, an in-memory stand-in for the Himitsu REST API v1 routes the helper uses.
# Everything runs in a temporary home; your own vaults are never touched.
#
#   scripts/e2e-himitsu.sh          needs python3 and curl
set -uo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)
PAZZ=${PAZZ_BIN:-$ROOT/target/debug/pazz}
[ -x "$PAZZ" ] || { echo "build first: cargo build"; exit 1; }
for v in CLAUDECODE CLAUDE_CODE_ENTRYPOINT AI_AGENT CODEX_SANDBOX PAZZ_AGENT; do
  [ -n "${!v:-}" ] && { echo "$v is set: run this from a normal terminal, not from an agent session"; exit 1; }
done
unset PAZZ_DIR PAZZ_VAULT PAZZ_ENV PAZZ_BROKER PAZZ_DEPLOY PAZZ_DEPLOY_FILE

WORK=$(cd "$(mktemp -d /tmp/pazz-e2e-himitsu.XXXXXX)" && pwd -P)
export HOME=$WORK/home XDG_CONFIG_HOME=$WORK/home/.config XDG_RUNTIME_DIR=$WORK/rt PAZZ_REVEAL=1
mkdir -p "$HOME/acme/api" "$XDG_RUNTIME_DIR" && chmod 700 "$XDG_RUNTIME_DIR"
PROJECT=11111111-1111-4111-8111-111111111111
PORT=$(python3 -I -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1])')
python3 -I "$ROOT/scripts/himitsu-stub.py" "$PORT" "$PROJECT" &
STUB=$!
trap 'kill $STUB 2>/dev/null; wait $STUB 2>/dev/null; rm -rf "$WORK"' EXIT
for _ in $(seq 50); do curl -s "http://127.0.0.1:$PORT/dump" >/dev/null && break; sleep 0.1; done
export HIMITSU_TOKEN=himi_test_secret

fails=0
check() { if eval "$2"; then echo "ok   $1"; else echo "FAIL $1"; fails=$((fails + 1)); fi; }
cd "$HOME/acme/api" || exit 1

"$PAZZ" vault add team --backend "$ROOT/contrib/backends/pazz-backend-himitsu" \
  --backend-arg "url=http://127.0.0.1:$PORT" --backend-arg "map=acme/api=$PROJECT" >/dev/null 2>&1
"$PAZZ" bind team "$HOME/acme/api" >/dev/null 2>&1
printf 'postgres://dev' | "$PAZZ" insert DATABASE_URL 2>/dev/null
printf 'postgres://prod' | "$PAZZ" --env production insert DATABASE_URL 2>/dev/null
printf 'sk_test_123' | "$PAZZ" --env none insert stripe-key 2>/dev/null
"$PAZZ" tag stripe-key --host api.stripe.com 2>/dev/null
# shared on purpose: beside a protected environment, pazz asks otherwise
printf 'postgres://dev2' | "$PAZZ" --env none insert -f DATABASE_URL 2>/dev/null

dump() { curl -s "http://127.0.0.1:$PORT/dump"; }
state=$(dump | python3 -I -c '
import json, sys
d = json.load(sys.stdin); envs = {v: k for k, v in d["envs"].items()}
for s in d["secrets"]: print(envs[s["environmentId"]], s["key"], s["value"], s["currentVersion"], s["notes"] or "")')

check "values land in the mapped environments" \
  'grep -q "^development DATABASE_URL postgres://dev2 2" <<<"$state" && grep -q "^production DATABASE_URL postgres://prod 1" <<<"$state"'
check "tags are kept in the notes" 'grep -q "stripe-key sk_test_123 .*pazz-meta: .*api.stripe.com" <<<"$state"'
check "ls shows the environment level" '"$PAZZ" ls 2>/dev/null | grep "@production" >/dev/null'
check "run gets the development value" \
  '"$PAZZ" run -- sh -c "[ \"\$DATABASE_URL\" = postgres://dev2 ] && echo yes" 2>/dev/null | grep yes >/dev/null'
check "run --env production gets the production value" \
  '"$PAZZ" --env production run -- sh -c "[ \"\$DATABASE_URL\" = postgres://prod ] && echo yes" 2>/dev/null | grep yes >/dev/null'
check "info shows the tagged host" '"$PAZZ" info stripe-key 2>&1 | grep api.stripe.com >/dev/null'
check "the base environment has only one name" \
  '! printf x | "$PAZZ" --env development insert DATABASE_URL >/dev/null 2>&1 && dump | grep postgres://dev2 >/dev/null'
"$PAZZ" rm -f stripe-key 2>/dev/null
check "rm deletes it in the store" '! dump | grep stripe-key >/dev/null'
check "a wrong token is an error, not an empty vault" \
  '! HIMITSU_TOKEN=wrong "$PAZZ" ls >/dev/null 2>&1'

[ "$fails" = 0 ] && echo "all passed" || { echo "$fails failed"; exit 1; }
