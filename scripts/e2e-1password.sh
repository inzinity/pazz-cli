#!/bin/bash
# End-to-end check of contrib/backends/pazz-backend-1password: real pazz, through the helper.
# By default against scripts/op-stub.py, a stand-in for the 1Password CLI; with OP_REAL=1 against
# your real `op` and a vault you name in OP_TEST_VAULT (create an empty one for this; the items the
# test makes are removed at the end). Everything else runs in a temporary home.
#
#   scripts/e2e-1password.sh                               needs python3
#   OP_REAL=1 OP_TEST_VAULT=pazz-test scripts/e2e-1password.sh   needs `op` signed in
set -uo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)
PAZZ=${PAZZ_BIN:-$ROOT/target/debug/pazz}
[ -x "$PAZZ" ] || { echo "build first: cargo build"; exit 1; }
for v in CLAUDECODE CLAUDE_CODE_ENTRYPOINT AI_AGENT CODEX_SANDBOX PAZZ_AGENT; do
  [ -n "${!v:-}" ] && { echo "$v is set: run this from a normal terminal, not from an agent session"; exit 1; }
done
unset PAZZ_DIR PAZZ_VAULT PAZZ_ENV PAZZ_BROKER PAZZ_DEPLOY PAZZ_DEPLOY_FILE

WORK=$(cd "$(mktemp -d /tmp/pazz-e2e-1password.XXXXXX)" && pwd -P)
REAL_HOME=$HOME
export HOME=$WORK/home XDG_CONFIG_HOME=$WORK/home/.config XDG_RUNTIME_DIR=$WORK/rt PAZZ_REVEAL=1
mkdir -p "$HOME/acme/api" "$XDG_RUNTIME_DIR" "$WORK/bin" && chmod 700 "$XDG_RUNTIME_DIR"
if [ -n "${OP_REAL:-}" ]; then
  VAULT=${OP_TEST_VAULT:?name an empty test vault in OP_TEST_VAULT}
  OP=$(command -v op) || { echo "op not found"; exit 1; }
  # op finds its config and the desktop app from the real home
  printf '#!/bin/sh\nHOME=%q exec %q "$@"\n' "$REAL_HOME" "$OP" > "$WORK/bin/op"
else
  VAULT=Engineering
  export OP_STUB_STATE=$WORK/op-state.json OP_STUB_ARGV=$WORK/op-argv.log
  printf '#!/bin/sh\nexec python3 -I %q "$@"\n' "$ROOT/scripts/op-stub.py" > "$WORK/bin/op"
fi
chmod +x "$WORK/bin/op"
cleanup() {
  if [ -n "${OP_REAL:-}" ]; then
    for t in DATABASE_URL @production/DATABASE_URL stripe-key; do
      "$WORK/bin/op" item delete "$t" --vault "$VAULT" >/dev/null 2>&1
    done
  fi
  rm -rf "$WORK"
}
trap cleanup EXIT

fails=0
check() { if eval "$2"; then echo "ok   $1"; else echo "FAIL $1"; fails=$((fails + 1)); fi; }
cd "$HOME/acme/api" || exit 1

"$PAZZ" vault add team --backend "$ROOT/contrib/backends/pazz-backend-1password" \
  --backend-arg "map=acme/api=$VAULT" --backend-arg "op=$WORK/bin/op" >/dev/null 2>&1
"$PAZZ" bind team "$HOME/acme/api" >/dev/null 2>&1
printf 'postgres://dev' | "$PAZZ" insert DATABASE_URL 2>/dev/null
printf 'postgres://prod' | "$PAZZ" --env production insert DATABASE_URL 2>/dev/null
printf 'sk_test_4eC39HqLyjWDarjtT1zdp7dc' | "$PAZZ" --env none insert stripe-key 2>/dev/null
"$PAZZ" tag stripe-key --host api.stripe.com 2>/dev/null
# shared on purpose: beside a protected environment, pazz asks otherwise
printf 'postgres://dev2' | "$PAZZ" --env none insert -f DATABASE_URL 2>/dev/null

check "ls shows the items, environment level included" \
  '"$PAZZ" ls 2>/dev/null | grep "DATABASE_URL" >/dev/null && "$PAZZ" ls 2>/dev/null | grep "@production" >/dev/null'
check "run gets the changed value" \
  '"$PAZZ" run -- sh -c "[ \"\$DATABASE_URL\" = postgres://dev2 ] && echo yes" 2>/dev/null | grep yes >/dev/null'
check "run --env production gets the production value" \
  '"$PAZZ" --env production run -- sh -c "[ \"\$DATABASE_URL\" = postgres://prod ] && echo yes" 2>/dev/null | grep yes >/dev/null'
check "the tagged host is kept in 1Password" '"$PAZZ" info stripe-key 2>&1 | grep api.stripe.com >/dev/null'
if [ -z "${OP_REAL:-}" ]; then
  check "no value ever on op's command line" \
    '! grep -q -E "postgres://|sk_test_" "$OP_STUB_ARGV"'
  python3 -I - "$OP_STUB_STATE" <<'PY'
import json, sys
s = json.load(open(sys.argv[1])); i = s["vaults"]["Engineering"]
i.append(dict(i[0], id="dup0000000000000000000000"))
json.dump(s, open(sys.argv[1], "w"))
PY
  check "two items with one title are an error, not a guess" \
    '! "$PAZZ" run -- true >/dev/null 2>&1'
  python3 -I - "$OP_STUB_STATE" <<'PY'
import json, sys
s = json.load(open(sys.argv[1])); i = s["vaults"]["Engineering"]
i[:] = [x for x in i if x["id"] != "dup0000000000000000000000"]
json.dump(s, open(sys.argv[1], "w"))
PY
fi
"$PAZZ" rm -f stripe-key 2>/dev/null
check "rm deletes the item" '! "$PAZZ" ls 2>/dev/null | grep stripe-key >/dev/null'
check "a vault op can't reach is an error, not an empty vault" \
  '! "$PAZZ" vault add other --backend "$ROOT/contrib/backends/pazz-backend-1password" --backend-arg map=x=no-such-vault-here --backend-arg "op=$WORK/bin/op" >/dev/null 2>&1 || ! "$PAZZ" --vault other ls >/dev/null 2>&1'

[ "$fails" = 0 ] && echo "all passed" || { echo "$fails failed"; exit 1; }
