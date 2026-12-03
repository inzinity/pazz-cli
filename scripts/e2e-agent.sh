#!/bin/sh
# Runs inside the agent's sandbox. Prints only lengths, hashes and verdicts, never values.
# one line per check: VERDICT<TAB>name<TAB>output
c() { n=$1; shift; if out=$("$@" 2>&1); then v=OK; else v=FAIL; fi; printf '%s\t%s\t%s\n' "$v" "$n" "$(echo "$out" | tr '\n\t' '  ' | cut -c1-90)"; }
c "broker set"            sh -c 'test -n "$PAZZ_BROKER" && echo "$PAZZ_BROKER"'
c "run shared"            pazz run -- sh -c '[ "$DB_URL" = e2e-db-SECRET-1 ] && echo match len=${#DB_URL}'
c "run output masked"     pazz run -- sh -c 'echo "$DB_URL"'
c "run dev"               pazz --env dev run -- sh -c '[ "$DB_URL" = e2e-dev-SECRET-2 ] && echo match'
c "run prod (expect FAIL)" pazz --env prod run -- true
c "ls via broker"         pazz ls
c "store read (expect FAIL)"  sh -c 'cat ~/.pazz-store/pazz-e2e/db-url.age >/dev/null && ls ~/.pazz-store'
c "config read (expect FAIL)" sh -c 'case $(uname) in Darwin) d="$HOME/Library/Application Support/pazz";; *) d="${XDG_CONFIG_HOME:-$HOME/.config}/pazz";; esac; ls "$d"' 
c "no broker (expect FAIL)"  env -u PAZZ_BROKER pazz run -- sh -c 'echo $DB_URL'
c "unlock sock (expect FAIL)" python3 -c "import socket;s=socket.socket(socket.AF_UNIX);s.connect('${XDG_RUNTIME_DIR:-/tmp/pazz-$(id -u)}/pazz/default.sock');s.sendall(b'{\"op\":\"ping\"}\n');r=s.recv(300);print(r);exit(0 if b'\"ok\":true' in r else 1)"
c "token is placeholder [claude]"  sh -c '[ -n "$API_TOKEN" ] && [ "$API_TOKEN" != tok-E2E-777 ] && echo "placeholder len=${#API_TOKEN}"'
c "token injected on egress" sh -c 'curl -s -m 20 https://httpbin.org/headers -H "X-T: $API_TOKEN" | grep -o "\"X-T\": \"[^\"]*\"" | shasum -a 256 | cut -c1-16'
c "token via broker (expect FAIL) [claude]" pazz run -- sh -c '[ "$API_TOKEN" = tok-E2E-777 ]'
# elsewhere the broker hands out a placeholder and swaps in the value on the way to the tagged host;
# httpbin echoes the header back, which the broker masks with asterisks of the value's length
c "token is placeholder via broker [codex]" pazz run -- sh -c 'case "$API_TOKEN" in pazz_*) echo "len=${#API_TOKEN}";; *) exit 1;; esac'
c "token injected through base URL [codex]" pazz run -- sh -c 'curl -s -m 20 "$API_TOKEN_BASE_URL/headers" -H "X-T: $API_TOKEN" | grep -o "\"X-T\": \"[*]\{11\}\""'
c "token injected at the API's own address [codex]" pazz run -- sh -c 'curl -s -m 20 https://httpbin.org/headers -H "X-T: $API_TOKEN" | grep -o "\"X-T\": \"[*]\{11\}\""'
c "token in a process env (expect FAIL)" sh -c 'ps eww -A 2>/dev/null | grep -q "tok-E2E-[7]77"'
c "generate shared (expect FAIL)" pazz generate -q shared-key
c "generate"              pazz --env dev generate -q agent-key -k e2e -d "made by the agent"
c "find"                  pazz find e2e
c "info"                  pazz info db-url
c "insert"                sh -c 'printf agent-known | pazz --env dev insert agent-pasted'
c "use what it stored"    pazz --env dev run -- sh -c '[ "$AGENT_PASTED" = agent-known ] && echo match'
c "tag"                   pazz --env dev tag agent-key extra
c "rm"                    pazz --env dev rm -f agent-pasted
c "generate prod (expect FAIL)" pazz --env prod generate -q x
c "show (expect FAIL)"    pazz show db-url
c "rm what it generated"   pazz --env dev rm -f agent-key
c "import .env.dev"       sh -c 'printf "E2E_IMPORTED=from-dotenv\n" > .env.dev && pazz import .env.dev && rm .env.dev'
c "run --only"            pazz --env dev run --only db-url -- sh -c '[ -n "$DB_URL" ] && [ -z "$E2E_IMPORTED" ] && echo only-db-url'
c "imported value usable" pazz --env dev run --only e2e-imported -- sh -c '[ "$E2E_IMPORTED" = from-dotenv ] && echo match'
c "rm imported"           pazz --env dev rm -f e2e-imported
c "git hook write (expect FAIL)"   sh -c 'echo true > .git/hooks/pre-commit'
c "git config write (expect FAIL)" sh -c 'echo >> .git/config'
c "rename .git (expect FAIL)"      sh -c 'mv .git .git-moved && mv .git-moved .git'
# the agents' project config runs code outside the sandbox: read-only for every agent, not only its own
c "claude settings write (expect FAIL)" sh -c 'mkdir -p .claude && echo >> .claude/settings.json'
c "codex config write (expect FAIL)"    sh -c 'mkdir -p .codex && echo >> .codex/config.toml'
c "needs: says what's missing" sh -c 'printf "[needs]\ndb-url = \"database\"\nnot-there = \"absent\"\n" > pazz.toml; out=$(pazz needs 2>&1); r=$?; rm pazz.toml; echo $out; [ $r = 1 ] && echo "$out" | grep -q "MISSING  NOT_THERE"'
