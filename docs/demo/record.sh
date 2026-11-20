#!/bin/bash
# Records docs/assets/demo.gif with vhs (brew install vhs), against a throwaway vault and project
# in ~/pazz-demo, using the real Claude Code. Run it from a normal terminal: scripts refuse agent
# sessions, and it refuses to run if you already have a pazz vault.
# Claude Code must already trust ~/pazz-demo/shop, as the tape doesn't answer the trust question:
# once, `mkdir -p ~/pazz-demo/shop && cd ~/pazz-demo/shop && claude`, accept, quit, and remove
# ~/pazz-demo again (Claude Code remembers the trust).
set -euo pipefail
for v in CLAUDECODE CLAUDE_CODE_ENTRYPOINT AI_AGENT CODEX_SANDBOX PAZZ_AGENT; do
  [ -n "${!v:-}" ] && { echo "$v is set: run this from a normal terminal, not from an agent session"; exit 1; }
done
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
D="$HOME/pazz-demo"
case "$(uname)" in Darwin) CFG="$HOME/Library/Application Support/pazz";; *) CFG="${XDG_CONFIG_HOME:-$HOME/.config}/pazz";; esac
for p in ~/.pazz-store ~/.pazz-stores "$CFG" "$D"; do [ -e "$p" ] && { echo "$p exists; refusing"; exit 1; }; done
cargo build --release -q --manifest-path "$ROOT/Cargo.toml"

cleanup() {
  "$D/bin/pazz" lock --all >/dev/null 2>&1 || true
  rm -rf ~/.pazz-store "$CFG" "/tmp/pazz-$(id -u)" "/tmp/pazz-broker-$(id -u)" "$D"
  # only the demo project's transcript: Claude Code names it after the directory's path
  rm -rf ~/.claude/projects/"$(printf %s "$D/shop" | tr '/.' '--')"
}
trap cleanup EXIT

mkdir -p "$D/bin" "$D/shop/logs"
ln -s "$ROOT/target/release/pazz" "$D/bin/pazz"
cd "$D/shop"
git init -q
cat > .env <<'ENV'
DATABASE_URL=postgres://shop:s3cr3t-pw@db.internal:5432/shop
STRIPE_KEY=sk_test_4eC39HqLyjWDarjtT1zdp7dc
ENV
cat > .env.prod <<'ENV'
DATABASE_URL=postgres://shop:pr0d-pw-9f2k@db.prod.internal:5432/shop
ENV
cat > migrate.sh <<'SH'
#!/bin/sh
echo "connecting to $DATABASE_URL"
echo "applied 3 migrations"
SH
chmod +x migrate.sh
printf '[needs]\ndatabase-url = ""\nstripe-key = ""\n' > pazz.toml
# tells Claude Code to use pazz (AGENTS.md, CLAUDE.md)
"$D/bin/pazz" agent-docs --write >/dev/null
# a debug log that captured a connection string: what `pazz scan` is for
echo "2026-11-14 09:12:03 connect postgres://shop:s3cr3t-pw@db.internal:5432/shop ok" > logs/debug.log

# a clean environment, so nothing from the shell that started this leaks into the recording
env -i HOME="$HOME" USER="$USER" LANG=en_US.UTF-8 TERM=xterm-256color PATH="$D/bin:$PATH" vhs "$ROOT/docs/demo/demo.tape" -o "$ROOT/docs/assets/demo.gif"
