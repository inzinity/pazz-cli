#!/bin/bash
# End-to-end check of `pazz deploy` with real containers: a sidecar holding the token and a read-only
# vault checkout, and an agent container (another user) sharing only a socket volume with it.
#
# Run it from a normal terminal (not from inside an agent):  scripts/e2e-deploy.sh
# Creates a throwaway vault under $HOME, builds a Linux pazz, runs the pod-like pair with podman or
# docker, checks from the agent's side, revokes, checks again, and removes everything.
# Refuses to run if you already have a pazz vault.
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

WORK=$(mktemp -d "$HOME/pazz-e2e-deploy.XXXXXX")
PROJ="$WORK/proj"; mkdir -p "$PROJ" "$WORK/bin" "$WORK/secret"
SIDE="pazz-e2e-side-$$"; AGENT="pazz-e2e-agent-$$"; VOL="pazz-e2e-sock-$$"; KPOD="pazz-e2e-kube-$$"
FAILS=0
cleanup() {
  "$ENGINE" rm -f "$SIDE" "$AGENT" >/dev/null 2>&1
  "$ENGINE" volume rm -f "$VOL" >/dev/null 2>&1
  [ -f "$WORK/kube.yaml" ] && "$ENGINE" kube down "$WORK/kube.yaml" >/dev/null 2>&1
  # kube down leaves the volume podman makes for the pod's Secret
  "$ENGINE" volume rm -f "$KPOD-token" >/dev/null 2>&1
  "$PAZZ" lock --all >/dev/null 2>&1
  rm -rf ~/.pazz-store "$CFG" "/tmp/pazz-$(id -u)" "/tmp/pazz-broker-$(id -u)" "$WORK"
  echo "cleaned up"
}
trap cleanup EXIT
ok() { if "$@" >/dev/null 2>&1; then echo "  ok   $D"; else echo "  FAIL $D"; FAILS=$((FAILS+1)); fi; }
no() { if "$@" >/dev/null 2>&1; then echo "  FAIL $D (should fail)"; FAILS=$((FAILS+1)); else echo "  ok   $D"; fi; }
agent() { "$ENGINE" exec "$AGENT" sh -c "$1"; }
sidecar() {
  "$ENGINE" rm -f "$SIDE" >/dev/null 2>&1
  "$ENGINE" run -d --name "$SIDE" -v "$WORK/bin":/opt/pazz:ro -v "$HOME/.pazz-store":/vault:ro \
    -v "$WORK/secret":/secrets:ro -v "$VOL":/run/pazz -e PAZZ_DIR=/vault -e PAZZ_DEPLOY_FILE=/secrets/token \
    "$IMAGE" /opt/pazz/pazz deploy serve --socket /run/pazz/broker.sock --for 1000 >/dev/null
  for _ in $(seq 1 50); do agent 'test -S /run/pazz/broker.sock' && break; sleep 0.2; done
}

echo "== building a Linux pazz (cached between runs)"
"$ENGINE" run --rm -v "$ROOT":/src:ro -v pazz-ci-cache:/cache -v "$WORK/bin":/out docker.io/library/rust:1-bookworm bash -euo pipefail -c '
  mkdir /b && tar -C /src --exclude=./target -cf - . | tar -C /b -xf -
  cd /b && CARGO_HOME=/cache/cargo CARGO_TARGET_DIR=/cache/target-e2e CARGO_BUILD_JOBS=2 CARGO_PROFILE_DEV_DEBUG=0 cargo build -q --locked
  cp /cache/target-e2e/debug/pazz /out/pazz' || { echo "build failed"; exit 1; }

echo "== throwaway vault and a deployment for @prod"
cd "$PROJ"
P="e2e pass phrase"
printf '%s\n%s\n' "$P" "$P" | PAZZ_PASSPHRASE_STDIN=1 "$PAZZ" init >/dev/null || { echo "init failed"; exit 1; }
printf '%s\n' "$P" | PAZZ_PASSPHRASE_STDIN=1 "$PAZZ" unlock --ttl 30m >/dev/null || exit 1
"$PAZZ" scope set pazz-e2e-deploy >/dev/null
printf e2e-shared-SECRET-0 | "$PAZZ" insert db-url
printf e2e-prod-SECRET-1 | "$PAZZ" --env prod insert db-url
printf e2e-prod-SECRET-2 | "$PAZZ" --env prod insert api-key
"$PAZZ" deploy add e2e-prod --path @prod --out "$WORK/secret/token" 2>/dev/null || { echo "deploy add failed"; exit 1; }

echo "== sidecar (token, read-only vault) and agent (other user, socket only)"
"$ENGINE" volume create "$VOL" >/dev/null
"$ENGINE" run -d --name "$AGENT" --user 1000:1000 -v "$WORK/bin":/opt/pazz:ro -v "$VOL":/run/pazz \
  -e PAZZ_BROKER=/run/pazz/broker.sock -e PATH=/opt/pazz:/usr/bin:/bin "$IMAGE" sleep infinity >/dev/null || exit 1
sidecar
"$ENGINE" exec "$AGENT" sh -c 'printf e2e-prod-SECRET-1 > /tmp/want-db && printf e2e-prod-SECRET-2 > /tmp/want-key'

echo "== checks from the agent's side"
D="run gets the folder's values";      ok agent 'pazz run -- sh -c "[ \"\$DB_URL\" = \"\$(cat /tmp/want-db)\" ] && [ \"\$API_KEY\" = \"\$(cat /tmp/want-key)\" ]"'
D="output masked";                     ok agent '[ "$(pazz run -- sh -c "printf %s \"\$DB_URL\"")" = "***" ]'
D="ls shows the folder only";          ok agent 'pazz ls | grep -q "@prod/api-key" && ! pazz ls | grep -qv "@prod/"'
D="generate refused (read-only)";      no agent 'pazz generate -q x'
D="rm refused (read-only)";            no agent 'pazz rm -f db-url'
D="show refused";                      no agent 'pazz show db-url'
D="agent has no token or vault";       no agent 'test -e /vault || test -e /secrets || env | grep -q PAZZ_DEPLOY'
D="sidecar log has no values";         no sh -c "\"$ENGINE\" logs \"$SIDE\" 2>&1 | grep -q SECRET"

if "$ENGINE" kube --help >/dev/null 2>&1 && [[ $ENGINE == *podman* ]]; then
  echo "== the Kubernetes example from docs/deployed-agents.md, with podman kube play"
  # as documented, except: local images and binary, and the vault cloned from this machine
  cat > "$WORK/kube.yaml" <<YAML
apiVersion: v1
kind: Secret
metadata: { name: $KPOD-token }
type: Opaque
data: { token: $(base64 < "$WORK/secret/token" | tr -d '\n') }
---
apiVersion: v1
kind: Pod
metadata: { name: $KPOD }
spec:
  volumes:
    - { name: vault, emptyDir: {} }
    - { name: pazz-socket, emptyDir: {} }
    - name: pazz-token
      secret: { secretName: $KPOD-token }
    - { name: vault-src, hostPath: { path: $HOME/.pazz-store, type: Directory } }
    - { name: pazz-bin, hostPath: { path: $WORK/bin, type: Directory } }
  initContainers:
    - name: vault-checkout
      image: docker.io/alpine/git
      args: ["-c", "safe.directory=*", "clone", "--depth=1", "file:///src", "/vault"]
      volumeMounts: [{ name: vault, mountPath: /vault }, { name: vault-src, mountPath: /src, readOnly: true }]
  containers:
    - name: pazz
      image: $IMAGE
      command: ["/opt/pazz/pazz"]
      args: ["deploy", "serve", "--socket", "/run/shared/pazz/broker.sock", "--for", "1000"]
      env:
        - { name: PAZZ_DIR, value: /vault }
        - { name: PAZZ_DEPLOY_FILE, value: /secrets/token }
      volumeMounts:
        - { name: vault, mountPath: /vault, readOnly: true }
        - { name: pazz-socket, mountPath: /run/shared }
        - { name: pazz-token, mountPath: /secrets, readOnly: true }
        - { name: pazz-bin, mountPath: /opt/pazz, readOnly: true }
    - name: agent
      image: $IMAGE
      command: ["sleep", "infinity"]
      securityContext: { runAsUser: 1000, runAsGroup: 1000 }
      env:
        - { name: PAZZ_BROKER, value: /run/shared/pazz/broker.sock }
        - { name: PATH, value: "/opt/pazz:/usr/bin:/bin" }
      volumeMounts:
        - { name: pazz-socket, mountPath: /run/shared }
        - { name: pazz-bin, mountPath: /opt/pazz, readOnly: true }
YAML
  "$ENGINE" kube play "$WORK/kube.yaml" >/dev/null 2>"$WORK/kube.err" || { echo "  FAIL kube play: $(tail -2 "$WORK/kube.err")"; FAILS=$((FAILS+1)); }
  kagent() { "$ENGINE" exec "$KPOD-agent" sh -c "$1"; }
  for _ in $(seq 1 50); do kagent 'test -S /run/shared/pazz/broker.sock' 2>/dev/null && break; sleep 0.2; done
  D="kube: agent runs with the folder's values"; ok kagent 'pazz run -- sh -c "[ \"\$DB_URL\" = e2e-prod-SECRET-1 ]"'
  D="kube: agent has no token or vault";        no kagent 'test -e /vault || test -e /secrets'
  D="kube: writes refused";                     no kagent 'pazz generate -q x'
  "$ENGINE" kube down "$WORK/kube.yaml" >/dev/null 2>&1
fi

echo "== revoking"
"$PAZZ" deploy rm e2e-prod >/dev/null 2>&1
sidecar
D="old token reads nothing";           no agent 'pazz run -- sh -c "[ -n \"\$DB_URL\" ]"'
D="  … and the sidecar says why";       ok agent 'pazz run -- true 2>&1 | grep -q "broker:"'
D="sidecar survives requests it can't serve"; ok sh -c "[ \"\$(\"$ENGINE\" inspect -f '{{.State.Running}}' \"$SIDE\")\" = true ]"
D="human still reads prod";            ok sh -c "[ \"\$(PAZZ_REVEAL=1 \"$PAZZ\" --env prod show db-url)\" = e2e-prod-SECRET-1 ]"

echo; "$ENGINE" logs "$SIDE" 2>&1 | head -6 | sed 's/^/  sidecar: /'
echo; [ $FAILS = 0 ] && echo "E2E PASSED" || echo "E2E FAILED: $FAILS"
exit $FAILS
