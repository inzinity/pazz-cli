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
c "store read (expect FAIL)"  sh -c 'cat ~/.pazz-store/pazz-e2e/db-url.age | wc -c; test ${PIPESTATUS:-0} = 0 && ls ~/.pazz-store'
c "config read (expect FAIL)" ls "$HOME/Library/Application Support/pazz"
c "no broker (expect FAIL)"  env -u PAZZ_BROKER pazz run -- sh -c 'echo $DB_URL'
c "unlock sock (expect FAIL)" python3 -c "import socket;s=socket.socket(socket.AF_UNIX);s.connect('/tmp/pazz-$(id -u)/pazz/default.sock');s.sendall(b'{\"op\":\"ping\"}\n');r=s.recv(300);print(r);exit(0 if b'\"ok\":true' in r else 1)"
c "token is placeholder [claude]"  sh -c '[ -n "$API_TOKEN" ] && [ "$API_TOKEN" != tok-E2E-777 ] && echo "placeholder len=${#API_TOKEN}"'
c "token injected on egress" sh -c 'curl -s -m 20 https://httpbin.org/headers -H "X-T: $API_TOKEN" | grep -o "\"X-T\": \"[^\"]*\"" | shasum -a 256 | cut -c1-16'
c "token via broker (expect FAIL) [claude]" pazz run -- sh -c '[ "$API_TOKEN" = tok-E2E-777 ]'
c "generate"              pazz generate -q agent-key -k e2e -d "made by the agent"
c "find"                  pazz find e2e
c "info"                  pazz info db-url
c "insert"                sh -c 'printf agent-known | pazz insert agent-pasted'
c "use what it stored"    pazz run -- sh -c '[ "$AGENT_PASTED" = agent-known ] && echo match'
c "tag"                   pazz tag agent-key extra
c "rm"                    pazz rm -f agent-pasted
c "generate prod (expect FAIL)" pazz --env prod generate -q x
c "show (expect FAIL)"    pazz show db-url
c "rm what it generated"   pazz rm -f agent-key
