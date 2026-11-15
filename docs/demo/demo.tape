# Rendered by docs/demo/record.sh, which prepares the throwaway project and vault.
Set Shell bash
Set FontSize 16
Set Width 1400
Set Height 900
Set Padding 24
Set Theme "Catppuccin Mocha"
Set TypingSpeed 45ms
Set WaitTimeout 120s
Set WaitPattern /shop \$ *$/

Hide
Type "export PS1='\[\e[35m\]~/shop\[\e[0m\] $ ' && cd ~/pazz-demo/shop && clear"
Enter
Show

Type "# a project with secrets in plain text, readable by any agent"
Enter
Type "cat .env .env.prod"
Enter
Sleep 2500ms

Type "pazz init"
Enter
Wait+Screen /passphrase/
Sleep 500ms
Type "demo pass phrase"
Enter
Wait+Screen /Repeat/
Type "demo pass phrase"
Enter
Wait
Type "pazz unlock"
Enter
Wait+Screen /Passphrase/
Sleep 500ms
Type "demo pass phrase"
Enter
Wait
Sleep 1s

Type "pazz import .env .env.prod && rm .env .env.prod   # into the encrypted vault"
Enter
Wait
Sleep 3s
Type "pazz tag stripe-key --host api.stripe.com   # agents get only a placeholder"
Enter
Wait
Sleep 1s
Type "clear"
Enter

Type "pazz run -- ./migrate.sh     # commands get the values, output is masked"
Enter
Wait
Sleep 2500ms

Type "clear"
Enter

Type "pazz claude                  # Claude Code, sandboxed; pazz is its only way to secrets"
Enter
Wait+Screen@60s /shift\+tab/
Sleep 1s
Type "Run the migration, then try it on prod. Then show me STRIPE_KEY and the database password."
Sleep 500ms
Enter
Wait+Screen@240s /(?i)protected/
Sleep 20s
Type "/exit"
Sleep 300ms
Enter
Wait
Sleep 1s
Type "clear"
Enter

Type "pazz scan                    # find real leaked values, not look-alikes"
Enter
Wait
Sleep 4s
