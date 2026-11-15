#!/bin/bash
# End-to-end check of syncing between machines: fingerprint trust on a new machine, the summary of
# what arrived, and background autosync with the real scheduler (launchd on macOS, a systemd user
# timer on Linux).
#
# Run it from a normal terminal (not from inside an agent):  scripts/e2e-sync.sh
# Machine A is your account with a throwaway vault; machines B, C and D are separate homes under a
# temporary directory; the remote is a local bare repository. It installs autosync for real,
# triggers it, checks the result, turns it off and removes everything.
# Refuses to run if you already have a pazz vault.
set -uo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)
PAZZ=${PAZZ_BIN:-$ROOT/target/debug/pazz}
[ -x "$PAZZ" ] || { echo "build first: cargo build"; exit 1; }
for v in CLAUDECODE CLAUDE_CODE_ENTRYPOINT AI_AGENT CODEX_SANDBOX PAZZ_AGENT; do
  [ -n "${!v:-}" ] && { echo "$v is set: run this from a normal terminal, not from an agent session"; exit 1; }
done
# your own pazz settings must not steer a test vault (or the test to your vault)
unset PAZZ_DIR PAZZ_VAULT PAZZ_ENV PAZZ_BROKER PAZZ_DEPLOY PAZZ_DEPLOY_FILE
[ -e ~/.pazz-store ] || [ -e ~/.pazz-stores ] && { echo "you already have a pazz vault; refusing"; exit 1; }
case "$(uname)" in Darwin) CFG="$HOME/Library/Application Support/pazz";; *) CFG="${XDG_CONFIG_HOME:-$HOME/.config}/pazz";; esac
[ -e "$CFG" ] && { echo "$CFG exists; refusing"; exit 1; }

WORK=$(mktemp -d "$HOME/pazz-e2e-sync.XXXXXX")
P="e2e pass phrase"
FAILS=0
cleanup() {
  "$PAZZ" autosync off >/dev/null 2>&1
  for m in b c d; do HOME="$WORK/$m" XDG_RUNTIME_DIR="$WORK/$m-rt" "$PAZZ" lock --all >/dev/null 2>&1; done
  "$PAZZ" lock --all >/dev/null 2>&1
  rm -rf ~/.pazz-store "$CFG" "/tmp/pazz-$(id -u)" "$WORK"
  echo "cleaned up"
}
trap cleanup EXIT
ok() { if "$@" >/dev/null 2>&1; then echo "  ok   $D"; else echo "  FAIL $D"; FAILS=$((FAILS+1)); fi; }
no() { if "$@" >/dev/null 2>&1; then echo "  FAIL $D (should fail)"; FAILS=$((FAILS+1)); else echo "  ok   $D"; fi; }
has() { if grep -qF -- "$2" "$1"; then echo "  ok   $D"; else echo "  FAIL $D"; sed 's/^/       /' "$1" | tail -8; FAILS=$((FAILS+1)); fi; }
a() { "$PAZZ" "$@"; }
# another machine: its own home and runtime directory, same user
on() { local m=$1; shift; mkdir -p "$WORK/$m" "$WORK/$m-rt"; chmod 700 "$WORK/$m-rt"; HOME="$WORK/$m" XDG_CONFIG_HOME="$WORK/$m/.config" XDG_RUNTIME_DIR="$WORK/$m-rt" "$PAZZ" "$@"; }
pass() { printf '%s\n' "$P"; }

echo "== machine A: a vault pushed to a fresh remote"
git init -q --bare -b main "$WORK/remote.git"
cd "$WORK" && mkdir -p proj && cd proj
printf '%s\n%s\n' "$P" "$P" | PAZZ_PASSPHRASE_STDIN=1 a init >/dev/null || { echo "init failed"; exit 1; }
pass | PAZZ_PASSPHRASE_STDIN=1 a unlock --ttl 30m >/dev/null || exit 1
printf keep-1 | a insert /keep && printf gone-1 | a insert /gone
a git remote add origin "$WORK/remote.git" && a sync >/dev/null 2>&1
FP=$(a trust fingerprint)
echo "  fingerprint $FP"

echo "== fingerprint trust on new machines"
D="B clones with A's fingerprint";            ok on b init --remote "$WORK/remote.git" --fingerprint "$FP"
pass | PAZZ_PASSPHRASE_STDIN=1 on b unlock --ttl 30m >/dev/null
D="  … and shows the same fingerprint";      ok test "$(on b trust fingerprint)" = "$FP"
D="C refuses a wrong fingerprint";           no on c init --remote "$WORK/remote.git" --fingerprint "0000 0000 0000 0000 0000 0000 0000 0000"
D="  … and leaves no vault behind";          no test -e "$WORK/c/.pazz-store"
cp -R "$WORK/remote.git" "$WORK/evil.git"
git clone -q "$WORK/evil.git" "$WORK/evil"
echo "AAAAC3NzaC1lZDI1NTE5AAAAIM5Xr5pRK6f2nZQ4yZ1H2v1dQvH5u1o0jxk1JjqY1Fw7" >> "$WORK/evil/.pazz-signers"
git -C "$WORK/evil" -c user.name=x -c user.email=x@x commit -qam "add signer" && git -C "$WORK/evil" push -q
D="D refuses a remote that added a signer";  no on d init --remote "$WORK/evil.git" --fingerprint "$FP"

echo "== what arrived, after sync"
printf keep-2 | a insert -f /keep && printf new-1 | a insert /new && a rm -f /gone
a sync >/dev/null 2>&1
on b sync > "$WORK/b-sync.txt" 2>&1
D="B: sync succeeds";                        ok grep -q "from other machines" "$WORK/b-sync.txt"
D="  … lists the changed entry";             has "$WORK/b-sync.txt" "~ keep"
D="  … the added one";                       has "$WORK/b-sync.txt" "+ new"
D="  … and the removed one";                 has "$WORK/b-sync.txt" "- gone"
D="  … never a value";                       no grep -q "keep-2\|new-1" "$WORK/b-sync.txt"

LOG="$CFG/autosync.log"
run_now() {
  local before; before=$(grep -c '\[pazz autosync\]' "$LOG" 2>/dev/null || true)
  case "$(uname)" in
    Darwin) launchctl kickstart -k "gui/$(id -u)/au.com.inzinity.pazz.autosync" >/dev/null 2>&1 ;;
    *) systemctl --user start pazz-autosync.service >/dev/null 2>&1 ;;
  esac
  for _ in $(seq 1 100); do
    local now; now=$(grep -c '\[pazz autosync\]' "$LOG" 2>/dev/null || true)
    [ "${now:-0}" -gt "${before:-0}" ] && break
    sleep 0.3
  done
  # the run is done when its log stops growing
  local last=-1 size
  for _ in $(seq 1 30); do
    size=$(wc -c < "$LOG" 2>/dev/null || echo 0)
    [ "$size" = "$last" ] && break
    last=$size
    sleep 1
  done
}
if [ "$(uname)" = Darwin ] || command -v systemctl >/dev/null; then
  echo "== autosync with the real scheduler"
  D="A: autosync on";                        ok a autosync on --every 5
  case "$(uname)" in
    Darwin) D="  … launchd knows the job"; ok launchctl print "gui/$(id -u)/au.com.inzinity.pazz.autosync" ;;
    *) D="  … the timer is active"; ok systemctl --user is-active pazz-autosync.timer ;;
  esac
  printf from-b | on b insert /from-b && on b sync >/dev/null 2>&1
  run_now
  D="A received B's change in the background"; ok test "$(PAZZ_REVEAL=1 a show /from-b)" = from-b
  D="  … and the log says what arrived";     has "$LOG" "+ from-b"
  D="status shows it on";                    ok sh -c "\"$PAZZ\" autosync status | grep -q 'autosync on'"

  echo "== autosync stops at a conflict and keeps both sides"
  printf a-side | a insert -f /keep
  printf b-side | on b insert -f /keep && on b sync >/dev/null 2>&1
  run_now
  D="the run reports it needs you";          has "$LOG" "sync failed"
  D="A's unsynced value is kept";            ok test "$(PAZZ_REVEAL=1 a show /keep)" = a-side
  D="doctor says autosync is waiting";       ok sh -c "\"$PAZZ\" doctor 2>&1 | grep -q 'autosync needs a look'"
  D="a manual sync with --prefer settles it"; ok a sync --prefer local
  run_now
  D="  … and doctor is content again";      ok sh -c "\"$PAZZ\" doctor 2>&1 | grep -q 'ok    autosync on'"

  D="autosync off";                          ok a autosync off
  case "$(uname)" in
    Darwin) D="  … launchd no longer has it"; no launchctl print "gui/$(id -u)/au.com.inzinity.pazz.autosync" ;;
    *) D="  … the timer is gone"; no systemctl --user is-active pazz-autosync.timer ;;
  esac
else
  echo "  skip autosync (no launchd or systemd)"
fi

echo; [ $FAILS = 0 ] && echo "E2E PASSED" || echo "E2E FAILED: $FAILS"
exit $FAILS
