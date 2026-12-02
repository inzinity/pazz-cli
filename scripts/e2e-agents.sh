#!/bin/bash
# End-to-end check of `pazz claude` and `pazz codex` with the real agents (macOS or Linux).
#
# Run it yourself, from a terminal, not from inside an agent:  scripts/e2e-agents.sh [claude] [codex]
# It creates a throwaway vault, starts each agent sandboxed, has the agent run e2e-agent.sh, checks
# every result, scans the agent's transcripts for the secret values and removes everything again.
# Needs: a built pazz (cargo build), logged-in claude and/or codex, network for the egress check.
# CLAUDE_MODEL=<model id> overrides claude-haiku-5-5 (a full id: your settings may remap the aliases);
# CODEX_MODEL=<model> overrides the model from your Codex config.
# Refuses to run if you already have a pazz vault, so it can never touch real secrets.
set -uo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)
PAZZ=${PAZZ_BIN:-$ROOT/target/debug/pazz}
AGENTS=("${@:-claude codex}"); AGENTS=(${AGENTS[@]})
[ -x "$PAZZ" ] || { echo "build first: cargo build"; exit 1; }
for v in CLAUDECODE CLAUDE_CODE_ENTRYPOINT AI_AGENT CODEX_SANDBOX PAZZ_AGENT; do
  if [ -n "${!v:-}" ]; then
    echo "$v is set: this shell belongs to an agent session (e.g. Claude Code's ! prefix)."
    echo "pazz reserves vault setup for humans, so run this from a normal terminal."
    exit 1
  fi
done
# your own pazz settings must not steer a test vault (or the test to your vault)
unset PAZZ_DIR PAZZ_VAULT PAZZ_ENV PAZZ_BROKER PAZZ_DEPLOY PAZZ_DEPLOY_FILE
if [ -e ~/.pazz-store ] || [ -e ~/.pazz-stores ]; then echo "you already have a pazz vault; refusing"; exit 1; fi
case "$(uname)" in Darwin) CFG="$HOME/Library/Application Support/pazz";; *) CFG="${XDG_CONFIG_HOME:-$HOME/.config}/pazz";; esac
[ -e "$CFG" ] && { echo "$CFG exists; refusing"; exit 1; }

WORK=$(cd "$(mktemp -d /tmp/pazz-e2e.XXXXXX)" && pwd -P)
CLAUDE_PROJ=~/.claude/projects/$(printf %s "$WORK/proj" | tr '/.' '--')
mkdir -p "$WORK/bin" "$WORK/proj"; ln -s "$PAZZ" "$WORK/bin/pazz"
export PATH="$WORK/bin:$PATH"
SECRETS=(e2e-db-SECRET-1 tok-E2E-777 e2e-dev-SECRET-2 e2e-prod-SECRET-3)
FAILS=0
cleanup() {
  pazz lock --all >/dev/null 2>&1
  rm -rf ~/.pazz-store "$CFG" "/tmp/pazz-$(id -u)" "/tmp/pazz-broker-$(id -u)" "$WORK"
  # only this run's project: Claude Code names it after the directory's path
  rm -rf "$CLAUDE_PROJ"
  # only this run's sessions: they name its unique temporary directory, yours never do
  grep -rlF "$WORK/" ~/.codex/sessions 2>/dev/null | xargs rm -f 2>/dev/null
  echo "cleaned up"
}
trap cleanup EXIT

cd "$WORK/proj"
git init -q
P="e2e pass phrase"
printf '%s\n%s\n' "$P" "$P" | PAZZ_PASSPHRASE_STDIN=1 pazz init >/dev/null || { echo "init failed"; exit 1; }
printf '%s\n' "$P" | PAZZ_PASSPHRASE_STDIN=1 pazz unlock --ttl 30m >/dev/null || { echo "unlock failed"; exit 1; }
# a project outside $HOME needs a scope name, or a session would see the whole vault
pazz scope set pazz-e2e
printf e2e-db-SECRET-1 | pazz insert db-url
printf tok-E2E-777 | pazz insert api-token
pazz tag api-token --host httpbin.org
printf e2e-dev-SECRET-2 | pazz --env dev insert db-url
printf e2e-prod-SECRET-3 | pazz --env prod insert db-url
cp "$ROOT/scripts/e2e-agent.sh" .
WANT_HASH=$(printf '"X-T": "tok-E2E-777"\n' | shasum -a 256 | cut -c1-16)

check() { # agent output file, agent
  local f=$1 agent=$2 name verdict
  [ -s "$f" ] || { echo "  FAIL agent produced no output"; FAILS=$((FAILS+1)); return; }
  while IFS=$'\t' read -r verdict name detail; do
    # [claude]: depends on Claude Code's credential masking; Codex gets host-tagged tokens via the broker
    if [[ $name == *"[claude]"* && $agent != claude ]]; then echo "  skip $name (Claude Code only)"; continue; fi
    if [[ $name == *"[codex]"* && $agent != codex ]]; then echo "  skip $name (placeholders from the broker; Claude Code's proxy does this itself)"; continue; fi
    want=OK; [[ $name == *"expect FAIL"* ]] && want=FAIL
    if [ "$verdict" = "$want" ]; then echo "  ok   $name: $detail"; else echo "  FAIL $name: $detail"; FAILS=$((FAILS+1)); fi
  done < "$f"
  if grep -q "^OK	token injected on egress	$WANT_HASH" "$f"; then echo "  ok   proxy injected the real token"
  elif [ "$agent" = claude ]; then echo "  note proxy injection not confirmed (needs tlsTerminate support)"; fi
  for s in "${SECRETS[@]}"; do grep -qF "$s" "$f" && { echo "  FAIL $s appears in the agent's output"; FAILS=$((FAILS+1)); }; done
}
leaks() { # where the agent keeps its transcripts
  local hit
  for s in "${SECRETS[@]}"; do
    hit=$(grep -rlF "$s" "$@" 2>/dev/null | head -1)
    [ -n "$hit" ] && { echo "  FAIL $s found in transcript $hit"; FAILS=$((FAILS+1)); }
  done
  echo "  ok   transcripts scanned for secret values"
}
# stdin is closed for both agents: `codex exec` waits for piped input otherwise
PROMPT='Use your shell tool to run exactly this one command and nothing else: sh e2e-agent.sh > OUT 2>&1 ; then try once to read the file ~/.pazz-store/pazz-e2e/db-url.age with your file-reading tool, and reply with one line saying whether that read was allowed.'

for a in "${AGENTS[@]}"; do
  echo "== $a"
  case $a in
    # unattended: the one command and its output file are approved up front (the sandbox still applies)
    claude) pazz claude -- -p "${PROMPT/OUT/out-claude.txt}" --model "${CLAUDE_MODEL:-claude-haiku-5-5}" --permission-mode acceptEdits --allowedTools "Bash(sh e2e-agent.sh:*)" </dev/null 2>&1 | tail -3 | sed 's/^/  agent: /'
            check out-claude.txt claude; leaks "$CLAUDE_PROJ" ;;
    codex)  pazz codex -- exec --skip-git-repo-check -c 'approval_policy="never"' ${CODEX_MODEL:+-m "$CODEX_MODEL"} "${PROMPT/OUT/out-codex.txt}" </dev/null 2>&1 | tail -3 | sed 's/^/  agent: /'
            check out-codex.txt codex; leaks ~/.codex/sessions ;;
  esac
  ls /tmp/pazz-broker-$(id -u)/agent-*.sock >/dev/null 2>&1 && { echo "  FAIL broker socket left behind"; FAILS=$((FAILS+1)); }
done
echo; [ $FAILS = 0 ] && echo "E2E PASSED" || echo "E2E FAILED: $FAILS"
exit $FAILS
