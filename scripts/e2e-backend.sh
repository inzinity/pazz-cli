#!/bin/bash
# End-to-end check of a vault kept in another store: a real OpenBao dev server (the open-source
# fork of HashiCorp Vault, same API) through pazz's built-in `vault` backend. Everything runs in a
# temporary home and the server keeps nothing on disk; your own vaults are never touched.
#
#   scripts/e2e-backend.sh          needs `bao` (brew install openbao) or `vault` on PATH, and curl
set -uo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)
PAZZ=${PAZZ_BIN:-$ROOT/target/debug/pazz}
[ -x "$PAZZ" ] || { echo "build first: cargo build"; exit 1; }
for v in CLAUDECODE CLAUDE_CODE_ENTRYPOINT AI_AGENT CODEX_SANDBOX PAZZ_AGENT; do
  [ -n "${!v:-}" ] && { echo "$v is set: run this from a normal terminal, not from an agent session"; exit 1; }
done
# your own pazz settings must not steer a test vault (or the test to your vault)
unset PAZZ_DIR PAZZ_VAULT PAZZ_ENV PAZZ_BROKER PAZZ_DEPLOY PAZZ_DEPLOY_FILE
BAO=$(command -v bao || command -v vault) || { echo "needs bao (brew install openbao) or vault"; exit 1; }

WORK=$(cd "$(mktemp -d /tmp/pazz-e2e-backend.XXXXXX)" && pwd -P)
export HOME=$WORK/home XDG_CONFIG_HOME=$WORK/home/.config XDG_RUNTIME_DIR=$WORK/rt
mkdir -p "$HOME/proj/app" "$XDG_RUNTIME_DIR" "$WORK/sock" && chmod 700 "$XDG_RUNTIME_DIR" "$WORK/sock"
PORT=$((18200 + RANDOM % 1000))
export VAULT_ADDR=http://127.0.0.1:$PORT BAO_ADDR=http://127.0.0.1:$PORT VAULT_TOKEN=e2e-root BAO_TOKEN=e2e-root
"$BAO" server -dev -dev-root-token-id=e2e-root -dev-listen-address="127.0.0.1:$PORT" >"$WORK/bao.log" 2>&1 &
BAO_PID=$!; disown
FAILS=0
cleanup() {
  kill $BAO_PID 2>/dev/null
  [ -n "${BROKER:-}" ] && kill "$BROKER" 2>/dev/null
  rm -rf "$WORK"
  echo "cleaned up"
}
trap cleanup EXIT
for _ in $(seq 1 50); do "$BAO" status >/dev/null 2>&1 && break; sleep 0.2; done

ok() { if "$@" >/dev/null 2>&1; then echo "  ok   $D"; else echo "  FAIL $D"; FAILS=$((FAILS+1)); fi; }
no() { if "$@" >/dev/null 2>&1; then echo "  FAIL $D (should fail)"; FAILS=$((FAILS+1)); else echo "  ok   $D"; fi; }
is() { if [ "$1" = "$2" ]; then echo "  ok   $D"; else echo "  FAIL $D: got [$1]"; FAILS=$((FAILS+1)); fi; }
a() { "$PAZZ" "$@"; }
cd "$HOME/proj/app"

echo "== a vault in OpenBao"
D="vault add with the built-in backend";       ok a vault add team --backend vault --backend-arg "addr=$VAULT_ADDR" --backend-arg prefix=pazz
D="bind the project to it";                     ok a bind team "$HOME/proj"
printf postgres://from-bao | a insert db-url
printf prod-db | a --env prod insert db-url
D="the value is in OpenBao";                    is "$("$BAO" kv get -field=value secret/pazz/proj/app/db-url)" postgres://from-bao
D="  … the prod value too";                    is "$("$BAO" kv get -field=value secret/pazz/proj/app/@prod/db-url)" prod-db
D="pazz run gets it, masked";                   is "$(a run -- sh -c 'echo "$DB_URL"')" '***'
D="  … and the environment's value";           is "$(a --env prod run -- sh -c '[ "$DB_URL" = prod-db ] && echo ok')" ok
D="an agent is refused prod";                   no env CLAUDECODE=1 "$PAZZ" --env prod run -- true
D="an agent can't show a value";                no env CLAUDECODE=1 "$PAZZ" show db-url
a tag db-url postgres -d "main database"
D="metadata is kept in OpenBao";                is "$("$BAO" kv metadata get -format=json secret/pazz/proj/app/db-url | grep -o '"pazz_keywords": "[^"]*"')" '"pazz_keywords": "postgres"'
D="  … and found by pazz";                     ok sh -c "\"$PAZZ\" find postgres | grep -q 'main database'"
"$BAO" kv put secret/pazz/proj/app/added-elsewhere value=from-another-tool >/dev/null
D="a value added with the store's own tools";   is "$(a run -- sh -c '[ "$ADDED_ELSEWHERE" = from-another-tool ] && echo ok')" ok
D="git-vault commands explain themselves";     ok sh -c "\"$PAZZ\" history db-url 2>&1 | grep -q 'another store'"

echo "== an agent through the broker: placeholders"
printf tok-E2E-777 | a insert api-token --env none
a tag api-token --host httpbin.org
"$PAZZ" broker --for "$(id -u)" --allow "$HOME/proj/app" --socket "$WORK/sock/b.sock" 2>"$WORK/broker.log" &
BROKER=$!; disown
for _ in $(seq 1 50); do [ -S "$WORK/sock/b.sock" ] && break; sleep 0.1; done
agent() { env HOME="$WORK/agent" PAZZ_BROKER="$WORK/sock/b.sock" "$PAZZ" "$@"; }
D="the agent gets a placeholder";               ok agent run -- sh -c 'case "$API_TOKEN" in pazz_*) ;; *) exit 1;; esac'
D="  … the value reaches only httpbin.org";     is "$(agent run -- sh -c 'curl -s -m 20 "$API_TOKEN_BASE_URL/headers" -H "X-T: $API_TOKEN" | grep -o "\"X-T\": \"[^\"]*\""')" '"X-T": "***********"'
# by length, so the command line the broker logs doesn't carry the value
D="  … and other values as usual";             is "$(agent run -- sh -c 'echo ${#DB_URL}')" 19
D="the broker log has names, never values";     no grep -q 'tok-E2E-777\|from-bao' "$WORK/broker.log"
[ $FAILS = 0 ] || sed 's/^/       broker: /' "$WORK/broker.log" | tail -5

echo "== living alongside the store's own tools"
"$BAO" kv metadata put -custom-metadata=owner=alice secret/pazz/proj/app/added-elsewhere >/dev/null
a tag added-elsewhere from-ops
D="pazz keeps other tools' metadata";           is "$("$BAO" kv metadata get -format=json secret/pazz/proj/app/added-elsewhere | grep -o '"owner": "[^"]*"')" '"owner": "alice"'
"$BAO" kv put secret/pazz/proj/app/one-field password=single >/dev/null
D="a secret stored in one other field reads";   is "$(a run -- sh -c '[ "$ONE_FIELD" = single ] && echo ok')" ok
"$BAO" kv put secret/pazz/proj/app/gone value=x >/dev/null && "$BAO" kv delete secret/pazz/proj/app/gone >/dev/null
D="a soft-deleted secret is skipped, the rest runs"; is "$(a run -- sh -c 'echo ok' 2>/dev/null)" ok
D="a vault without a prefix works too";         ok a vault add whole --backend vault --backend-arg "addr=$VAULT_ADDR"

echo "== removing"
a rm -f db-url
D="rm removes it from OpenBao";                 no "$BAO" kv get secret/pazz/proj/app/db-url

echo; [ $FAILS = 0 ] && echo "E2E PASSED" || echo "E2E FAILED: $FAILS"
exit $FAILS
