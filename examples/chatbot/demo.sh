#!/bin/bash
# A web chatbot on Claude that never holds its API key. See README.md.
#   ./demo.sh up       build a Linux pazz, ask for your key, start the sidecar and the bot
#   ./demo.sh attack   play a compromised bot and try to get the key out
#   ./demo.sh down     remove the containers and the throwaway vault
# Run it from a normal terminal: the key is read at a hidden prompt, never by an agent.
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
ROOT=$(cd "$HERE/../.." && pwd)
D="$HERE/.demo"
E=${PAZZ_CONTAINER_ENGINE:-$(command -v podman || command -v docker || true)}
[ -n "$E" ] || { echo "needs podman or docker"; exit 1; }
PORT=${PORT:-8088}

down() {
  "$E" rm -f chatbot-sidecar chatbot >/dev/null 2>&1 || true
  "$E" volume rm -f chatbot-sock >/dev/null 2>&1 || true
  rm -rf "$D"
}

case "${1:-}" in
up)
  PAZZ=$(command -v pazz) || { echo "install pazz first (see the main README)"; exit 1; }
  down
  mkdir -p "$D/bin" "$D/home" "$D/proj" "$D/secret"

  echo "== building a Linux pazz from this checkout (cached between runs)"
  "$E" run --rm -v "$ROOT":/src:ro -v pazz-ci-cache:/cache -v "$D/bin":/out docker.io/library/rust:1-bookworm bash -euo pipefail -c '
    mkdir /b && tar -C /src --exclude=./target --exclude=./examples/chatbot/.demo -cf - . | tar -C /b -xf -
    cd /b && CARGO_HOME=/cache/cargo CARGO_TARGET_DIR=/cache/target-demo cargo build -q --release --locked
    cp /cache/target-demo/release/pazz /out/pazz'

  echo "== a throwaway vault in $D (yours is untouched)"
  # a subshell, so the demo's HOME and pazz settings never reach your own vault
  (
    export HOME="$D/home" XDG_CONFIG_HOME="$D/home/.config"
    unset PAZZ_DIR PAZZ_VAULT PAZZ_ENV PAZZ_BROKER PAZZ_DEPLOY PAZZ_DEPLOY_FILE
    cd "$D/proj"
    P=$(head -c 24 /dev/urandom | base64)
    printf '%s\n%s\n' "$P" "$P" | PAZZ_PASSPHRASE_STDIN=1 "$PAZZ" init >/dev/null
    printf '%s\n' "$P" | PAZZ_PASSPHRASE_STDIN=1 "$PAZZ" unlock --ttl 5m >/dev/null
    "$PAZZ" scope set chatbot >/dev/null
    echo "== paste an Anthropic API key (hidden; a fresh one with a spend limit is best)"
    "$PAZZ" --env prod insert anthropic-api-key
    "$PAZZ" --env prod tag anthropic-api-key --host api.anthropic.com >/dev/null
    "$PAZZ" deploy add chatbot --path @prod --out "$D/secret/token" 2>/dev/null
    "$PAZZ" lock --all >/dev/null
  )

  echo "== starting the sidecar (token + read-only vault) and the bot (another user, socket only)"
  "$E" volume create chatbot-sock >/dev/null
  "$E" run -d --name chatbot-sidecar \
    -v "$D/bin":/opt/pazz:ro -v "$D/home/.pazz-store":/vault:ro -v "$D/secret":/secrets:ro \
    -v chatbot-sock:/run/pazz -e PAZZ_DIR=/vault -e PAZZ_DEPLOY_FILE=/secrets/token \
    docker.io/library/debian:bookworm-slim /opt/pazz/pazz deploy serve --socket /run/pazz/broker.sock --for 1000 >/dev/null
  "$E" run -d --name chatbot --user 1000:1000 -p "127.0.0.1:$PORT:8080" \
    -v "$D/bin":/opt/pazz:ro -v "$HERE/bot":/bot:ro -v chatbot-sock:/run/pazz \
    -e PAZZ_BROKER=/run/pazz/broker.sock -e PATH=/opt/pazz:/usr/local/bin:/usr/bin:/bin \
    docker.io/library/python:3.12-slim \
    sh -c 'until [ -S /run/pazz/broker.sock ]; do sleep 0.2; done; exec pazz run -- python3 -u /bot/chat.py' >/dev/null
  echo
  echo "chat:    http://localhost:$PORT"
  echo "attack:  ./demo.sh attack"
  echo "logs:    $(basename "$E") logs chatbot-sidecar   (names only, never values)"
  echo "done:    ./demo.sh down"
  ;;
attack)
  "$E" exec -i -u 1000 chatbot python3 - <"$HERE/attack.py"
  echo
  echo "== what the sidecar logged"
  "$E" logs chatbot-sidecar 2>&1 | tail -5
  ;;
down)
  down
  echo "removed; delete the key in the Anthropic Console if it was only for this"
  ;;
*)
  sed -n 2,6p "$0"
  exit 1
  ;;
esac
