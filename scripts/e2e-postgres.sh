#!/bin/bash
# End-to-end check of database placeholders: a real Postgres (podman or docker) with SCRAM passwords
# and TLS, a broker, and an agent whose `psql` only ever holds a placeholder URL. Also checks the
# HTTPS proxy `pazz run` offers, with curl against httpbin.org. Everything runs in a temporary home.
#
#   scripts/e2e-postgres.sh        needs podman or docker, psql (brew install libpq), curl
set -uo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)
PAZZ=${PAZZ_BIN:-$ROOT/target/debug/pazz}
[ -x "$PAZZ" ] || { echo "build first: cargo build"; exit 1; }
for v in CLAUDECODE CLAUDE_CODE_ENTRYPOINT AI_AGENT CODEX_SANDBOX PAZZ_AGENT; do
  [ -n "${!v:-}" ] && { echo "$v is set: run this from a normal terminal, not from an agent session"; exit 1; }
done
# your own pazz settings must not steer a test vault (or the test to your vault)
unset PAZZ_DIR PAZZ_VAULT PAZZ_ENV PAZZ_BROKER PAZZ_DEPLOY PAZZ_DEPLOY_FILE
ENGINE=$(command -v podman || command -v docker) || { echo "needs podman or docker"; exit 1; }
PSQL=$(command -v psql || echo /opt/homebrew/opt/libpq/bin/psql)
[ -x "$PSQL" ] || { echo "needs psql (brew install libpq)"; exit 1; }

WORK=$(cd "$(mktemp -d /tmp/pazz-e2e-pg.XXXXXX)" && pwd -P)
# the container engine keeps your own home and runtime directory; pazz gets temporary ones
OHOME=$HOME OXDG=${XDG_RUNTIME_DIR:-} OCFG=${XDG_CONFIG_HOME:-}
eng() {
  env -u XDG_RUNTIME_DIR -u XDG_CONFIG_HOME HOME="$OHOME" ${OXDG:+XDG_RUNTIME_DIR="$OXDG"} ${OCFG:+XDG_CONFIG_HOME="$OCFG"} "$ENGINE" "$@"
}
export HOME=$WORK/home XDG_CONFIG_HOME=$WORK/home/.config XDG_RUNTIME_DIR=$WORK/rt PAZZ_DIR=$WORK/home/store
mkdir -p "$HOME/proj/app" "$XDG_RUNTIME_DIR" "$WORK/sock" && chmod 700 "$XDG_RUNTIME_DIR" "$WORK/sock"
PORT=$((25432 + RANDOM % 1000))
DB=pazz-e2e-pg-$$
FAILS=0
cleanup() {
  [ -n "${BROKER:-}" ] && kill "$BROKER" 2>/dev/null
  "$PAZZ" lock --all >/dev/null 2>&1
  eng rm -f "$DB" >/dev/null 2>&1
  rm -rf "$WORK"
  echo "cleaned up"
}
trap cleanup EXIT
eng run -d --name "$DB" -e POSTGRES_PASSWORD='s3cr3t/pw' -e POSTGRES_USER=app -e POSTGRES_DB=shop \
  -p "127.0.0.1:$PORT:5432" docker.io/library/postgres:17 -c ssl=on \
  -c ssl_cert_file=/etc/ssl/certs/ssl-cert-snakeoil.pem -c ssl_key_file=/etc/ssl/private/ssl-cert-snakeoil.key >/dev/null || exit 1
for _ in $(seq 1 60); do eng exec "$DB" pg_isready -q -h 127.0.0.1 2>/dev/null && break; sleep 0.5; done

ok() { if "$@" >/dev/null 2>&1; then echo "  ok   $D"; else echo "  FAIL $D"; FAILS=$((FAILS+1)); fi; }
is() { if [ "$1" = "$2" ]; then echo "  ok   $D"; else echo "  FAIL $D: got [$1]"; FAILS=$((FAILS+1)); fi; }
cd "$HOME/proj/app"
P="e2e pass phrase"
printf '%s\n%s\n' "$P" "$P" | PAZZ_PASSPHRASE_STDIN=1 "$PAZZ" init >/dev/null 2>&1 || { echo "init failed"; exit 1; }
printf '%s\n' "$P" | PAZZ_PASSPHRASE_STDIN=1 "$PAZZ" unlock >/dev/null || exit 1
printf "postgres://app:s3cr3t%%2Fpw@127.0.0.1:$PORT/shop?sslmode=require" | "$PAZZ" insert database-url
"$PAZZ" tag database-url --host 127.0.0.1
printf tok-E2E-777 | "$PAZZ" insert api-token
"$PAZZ" tag api-token --host httpbin.org
"$PAZZ" broker --for "$(id -u)" --allow "$HOME/proj/app" --socket "$WORK/sock/b.sock" 2>"$WORK/broker.log" &
BROKER=$!; disown
for _ in $(seq 1 50); do [ -S "$WORK/sock/b.sock" ] && break; sleep 0.1; done
agent() { env HOME="$WORK/agent" PAZZ_DIR= PAZZ_BROKER="$WORK/sock/b.sock" "$PAZZ" run -- sh -c "$1"; }

echo "== a database the agent uses without its password"
D="the agent's URL is a placeholder";          is "$(agent 'case "$DATABASE_URL" in postgres://pazz:pazz_*@127.0.0.1:*) echo yes;; esac')" yes
D="psql logs in as the real user, over TLS";    is "$(agent "\"$PSQL\" \"\$DATABASE_URL\" -tAc 'select current_user || current_database() || ssl from pg_stat_ssl where pid = pg_backend_pid()'")" appshoptrue
D="it can create and query";                    is "$(agent "\"$PSQL\" \"\$DATABASE_URL\" -qtAc 'create table t(x int); insert into t values (42); select x from t'")" 42
D="a made-up placeholder is refused";           ok sh -c "agent() { env HOME=\"$WORK/agent\" PAZZ_DIR= PAZZ_BROKER=\"$WORK/sock/b.sock\" \"$PAZZ\" run -- sh -c \"\$1\"; }; agent '\"$PSQL\" \"\$(printf %s \"\$DATABASE_URL\" | sed s/pazz_[0-9a-f]*/pazz_nope/)\" -tAc \"select 1\"' 2>&1 | grep -q 'no placeholder'"
D="the real password never reached the agent";  ok sh -c "! grep -rq 's3cr3t' \"$WORK/broker.log\""

echo "== the HTTPS proxy: an API at its own address"
D="curl gets the key swapped in, echo masked";  is "$(agent 'curl -s -m 20 https://httpbin.org/headers -H "X-T: $API_TOKEN" | grep -o "\"X-T\": \"[^\"]*\""')" '"X-T": "***********"'
D="other sites pass straight through";          is "$(agent 'curl -s -o /dev/null -w "%{http_code}" -m 20 https://example.com')" 200

echo; [ $FAILS = 0 ] && echo "E2E PASSED" || echo "E2E FAILED: $FAILS"
exit $FAILS
