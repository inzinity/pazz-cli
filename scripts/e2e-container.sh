#!/bin/bash
# End-to-end check of `pazz container` with a real container engine (docker or podman).
#
# Run it yourself, from a normal terminal (not from inside an agent):  scripts/e2e-container.sh
# It creates a throwaway vault and project under $HOME (container engines share $HOME with their
# VM), builds a Linux pazz in a container, starts a dev-container-like container that mounts the
# project, serves it from this host, checks from inside, stops the container and removes everything.
# Refuses to run if you already have a pazz vault, so it can never touch real secrets.
set -uo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)
PAZZ=${PAZZ_BIN:-$ROOT/target/debug/pazz}
ENGINE=${PAZZ_CONTAINER_ENGINE:-$(command -v podman || command -v docker)}
IMAGE=docker.io/library/debian:bookworm-slim
[ -x "$PAZZ" ] || { echo "build first: cargo build"; exit 1; }
[ -n "$ENGINE" ] || { echo "needs podman or docker"; exit 1; }
for v in CLAUDECODE CLAUDE_CODE_ENTRYPOINT AI_AGENT CODEX_SANDBOX PAZZ_AGENT; do
  [ -n "${!v:-}" ] && { echo "$v is set: run this from a normal terminal, not from an agent session"; exit 1; }
done
# your own pazz settings must not steer a test vault (or the test to your vault)
unset PAZZ_DIR PAZZ_VAULT PAZZ_ENV PAZZ_BROKER PAZZ_DEPLOY PAZZ_DEPLOY_FILE
[ -e ~/.pazz-store ] || [ -e ~/.pazz-stores ] && { echo "you already have a pazz vault; refusing"; exit 1; }
case "$(uname)" in Darwin) CFG="$HOME/Library/Application Support/pazz";; *) CFG="${XDG_CONFIG_HOME:-$HOME/.config}/pazz";; esac
[ -e "$CFG" ] && { echo "$CFG exists; refusing"; exit 1; }

WORK=$(mktemp -d "$HOME/pazz-e2e-container.XXXXXX")
PROJ="$WORK/proj"; mkdir -p "$PROJ" "$WORK/bin"
NAME="pazz-e2e-$$"
FAILS=0; HOST=""
cleanup() {
  [ -n "$HOST" ] && kill "$HOST" 2>/dev/null
  "$ENGINE" rm -f "$NAME" >/dev/null 2>&1
  "$PAZZ" lock --all >/dev/null 2>&1
  rm -rf ~/.pazz-store "$CFG" "/tmp/pazz-$(id -u)" "/tmp/pazz-broker-$(id -u)" "$WORK"
  echo "cleaned up"
}
trap cleanup EXIT
ok()   { if "$@" >/dev/null 2>&1; then echo "  ok   $D"; else echo "  FAIL $D"; FAILS=$((FAILS+1)); fi; }
no()   { if "$@" >/dev/null 2>&1; then echo "  FAIL $D (should fail)"; FAILS=$((FAILS+1)); else echo "  ok   $D"; fi; }
in_c() { "$ENGINE" exec -w "${W:-/workspaces/app}" "$NAME" sh -c "$1"; }

echo "== building a Linux pazz (cached between runs)"
"$ENGINE" run --rm -v "$ROOT":/src:ro -v pazz-ci-cache:/cache -v "$WORK/bin":/out docker.io/library/rust:1-bookworm bash -euo pipefail -c '
  mkdir /b && tar -C /src --exclude=./target -cf - . | tar -C /b -xf -
  cd /b && CARGO_HOME=/cache/cargo CARGO_TARGET_DIR=/cache/target-e2e CARGO_BUILD_JOBS=2 CARGO_PROFILE_DEV_DEBUG=0 cargo build -q --locked
  cp /cache/target-e2e/debug/pazz /out/pazz' || { echo "build failed"; exit 1; }

echo "== throwaway vault and project"
cd "$PROJ"
P="e2e pass phrase"
printf '%s\n%s\n' "$P" "$P" | PAZZ_PASSPHRASE_STDIN=1 "$PAZZ" init >/dev/null || { echo "init failed"; exit 1; }
printf '%s\n' "$P" | PAZZ_PASSPHRASE_STDIN=1 "$PAZZ" unlock --ttl 30m >/dev/null || exit 1
"$PAZZ" scope set pazz-e2e-container >/dev/null
printf e2e-db-SECRET-1 | "$PAZZ" insert db-url
printf e2e-dev-SECRET-2 | "$PAZZ" --env dev insert db-url
printf e2e-prod-SECRET-3 | "$PAZZ" --env prod insert db-url
"$PAZZ" lock >/dev/null

echo "== container (labelled like a dev container) and host"
"$ENGINE" run -d --name "$NAME" --label "devcontainer.local_folder=$PROJ" \
  -v "$PROJ":/workspaces/app -e PAZZ_BROKER=/tmp/pazz-relay/broker.sock "$IMAGE" sleep infinity >/dev/null || exit 1
"$ENGINE" cp "$WORK/bin/pazz" "$NAME":/usr/local/bin/pazz
printf '%s\n' "$P" | PAZZ_PASSPHRASE_STDIN=1 "$PAZZ" container 2> "$WORK/host.log" &
HOST=$!
for _ in $(seq 1 100); do in_c 'test -S /tmp/pazz-relay/broker.sock' && break; sleep 0.2; done

echo "== checks inside the container"
# expected values go into files, so no value appears on a command line (the host logs those)
"$ENGINE" exec "$NAME" sh -c 'printf e2e-db-SECRET-1 > /tmp/want-shared && printf e2e-dev-SECRET-2 > /tmp/want-dev'
D="run gets the shared value";         ok in_c '[ "$(pazz run -- sh -c "printf %s \"\$DB_URL\"" )" = "***" ] && pazz run -- sh -c "[ \"\$DB_URL\" = \"\$(cat /tmp/want-shared)\" ]"'
D="--env dev";                         ok in_c 'pazz --env dev run -- sh -c "[ \"\$DB_URL\" = \"\$(cat /tmp/want-dev)\" ]"'
D="--env prod refused";                no in_c 'pazz --env prod run -- true'
D="ls shows this project only";        ok in_c 'pazz ls | grep -q pazz-e2e-container/db-url'
D="generate shared refused (prod)";    no in_c 'pazz generate -q shared-in-container'
D="generate dev, then visible on host"; ok in_c 'pazz --env dev generate -q made-in-container'
D="  … host sees it";                  ok "$PAZZ" --env dev info made-in-container
D="show refused";                      no in_c 'pazz show db-url'
D="no vault in the container";         no in_c 'test -e ~/.pazz-store || test -e /root/.config/pazz'
D="outside the mount refused";         W=/tmp no in_c 'pazz run -- true'
D="values never in the host log";      no grep -q SECRET "$WORK/host.log"

echo "== stopping the container"
"$ENGINE" stop -t 1 "$NAME" >/dev/null
for _ in $(seq 1 50); do kill -0 "$HOST" 2>/dev/null || break; sleep 0.2; done
D="host stopped serving";              no kill -0 "$HOST"
D="vault locked again";                no sh -c "\"$PAZZ\" status | grep -q unlocked"
HOST=""
echo; sed 's/^/  host: /' "$WORK/host.log" | head -12
echo; [ $FAILS = 0 ] && echo "E2E PASSED" || echo "E2E FAILED: $FAILS"
exit $FAILS
