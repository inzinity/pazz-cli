# End-to-end check of `pazz container` from native Windows with a real container engine (podman or
# Docker Desktop). The Windows counterpart of scripts/e2e-container.sh.
#
# Run it yourself, from a normal terminal (not from inside an agent), after `cargo build`:
#   powershell -NoProfile -File scripts\e2e-container.ps1            # add -Dialog to also approve a prod release
# Windows pazz keeps its config in your profile with no way to point it elsewhere, so this registers
# a throwaway vault named pazz-e2e there, under a new folder in your home, and removes both at the end.
# It never touches your other vaults and refuses to run if a vault named pazz-e2e already exists.
param([switch]$Dialog)
$ErrorActionPreference = 'Continue'
$Root = Split-Path -Parent $PSScriptRoot
$Pazz = if ($env:PAZZ_BIN) { $env:PAZZ_BIN } else { Join-Path $Root 'target\debug\pazz.exe' }
$Engine = if ($env:PAZZ_CONTAINER_ENGINE) { $env:PAZZ_CONTAINER_ENGINE } else { (Get-Command podman, docker -ErrorAction SilentlyContinue | Select-Object -First 1).Source }
if (-not (Test-Path $Pazz)) { 'build first: cargo build'; exit 1 }
if (-not $Engine) { 'needs podman or docker'; exit 1 }
# pazz must use the same engine: on its own it tries docker first, which answers --version even
# when Docker Desktop's engine is not running
$env:PAZZ_CONTAINER_ENGINE = $Engine
foreach ($v in 'CLAUDECODE', 'CLAUDE_CODE_ENTRYPOINT', 'AI_AGENT', 'CODEX_SANDBOX', 'PAZZ_AGENT') {
    if ([Environment]::GetEnvironmentVariable($v)) { "$v is set: run this from a normal terminal, not from an agent session"; exit 1 }
}
# your own pazz settings must not steer the test vault (or the test to your vault)
foreach ($v in 'PAZZ_DIR', 'PAZZ_VAULT', 'PAZZ_ENV', 'PAZZ_BROKER', 'PAZZ_DEPLOY', 'PAZZ_DEPLOY_FILE', 'PAZZ_PASSPHRASE_STDIN') {
    Remove-Item "env:$v" -ErrorAction SilentlyContinue
}
$Vault = 'pazz-e2e'
if (& $Pazz vault ls 2>$null | Select-String -Pattern "^\W*$Vault\b") { "a vault named $Vault exists; refusing"; exit 1 }
# `pazz vault rm` leaves a vault's identity in place; this test removes its own at the end
$VaultCfg = Join-Path ([Environment]::GetFolderPath('ApplicationData')) "pazz\vaults\$Vault"
if (Test-Path $VaultCfg) { "$VaultCfg exists (left by an earlier run?); remove it and run again"; exit 1 }

$Work = Join-Path $HOME ('pazz-e2e-container-' + [guid]::NewGuid().ToString('N').Substring(0, 8))
$Proj = Join-Path $Work 'proj'
$Name = "pazz-e2e-$PID"
New-Item -ItemType Directory -Force $Proj, (Join-Path $Work 'bin') | Out-Null
$script:Fails = 0
$script:Host_ = $null
$PassFile = Join-Path $Work 'pass'
$P = 'e2e pass phrase'

# the serving pazz still has the log open for writing
function HostLog {
    $f = [IO.File]::Open((Join-Path $Work 'host.log'), 'Open', 'Read', 'ReadWrite')
    try { (New-Object IO.StreamReader($f, [Text.Encoding]::UTF8)).ReadToEnd() } finally { $f.Dispose() }
}

function Check($what, [bool]$passed) {
    if ($passed) { "  ok   $what" } else { "  FAIL $what"; $script:Fails++ }
}

function Cleanup {
    if ($script:Host_ -and -not $script:Host_.HasExited) { $script:Host_.Kill(); [void]$script:Host_.WaitForExit(5000) }
    & $Engine rm -f $Name 2>&1 | Out-Null
    & $Pazz --vault $Vault lock 2>&1 | Out-Null
    Push-Location $Proj
    & $Pazz scope unset 2>&1 | Out-Null
    & $Pazz unbind 2>&1 | Out-Null
    Pop-Location
    & $Pazz vault rm $Vault 2>&1 | Out-Null
    Remove-Item -Recurse -Force $VaultCfg -ErrorAction SilentlyContinue
    Remove-Item -Recurse -Force $Work -ErrorAction SilentlyContinue
    'cleaned up'
}

try {
    '== building a Linux pazz (cached between runs)'
    & $Engine run --rm -v "${Root}:/src:ro" -v pazz-ci-cache:/cache -v "$(Join-Path $Work 'bin'):/out" docker.io/library/rust:1-bookworm bash -euo pipefail -c 'mkdir /b && tar -C /src --exclude=./target -cf - . | tar -C /b -xf - && cd /b && CARGO_HOME=/cache/cargo CARGO_TARGET_DIR=/cache/target-e2e CARGO_BUILD_JOBS=2 CARGO_PROFILE_DEV_DEBUG=0 cargo build -q --locked && cp /cache/target-e2e/debug/pazz /out/pazz'
    if ($LASTEXITCODE -ne 0) { 'build failed'; exit 1 }

    '== throwaway vault and project'
    Set-Location $Proj
    & $Pazz vault add $Vault --path (Join-Path $Work 'store') | Out-Null
    & $Pazz bind $Vault | Out-Null
    $env:PAZZ_PASSPHRASE_STDIN = '1'
    "$P`n$P" | & $Pazz --vault $Vault init | Out-Null
    if ($LASTEXITCODE -ne 0) { 'init failed'; exit 1 }
    $P | & $Pazz unlock --ttl 30m | Out-Null
    Remove-Item env:PAZZ_PASSPHRASE_STDIN
    & $Pazz scope set pazz-e2e-container | Out-Null
    'e2e-db-SECRET-1' | & $Pazz insert db-url
    'e2e-dev-SECRET-2' | & $Pazz --env dev insert db-url
    'e2e-prod-SECRET-3' | & $Pazz --env prod insert db-url
    & $Pazz lock | Out-Null

    '== container (labelled like a dev container) and host'
    & $Engine run -d --name $Name --label "devcontainer.local_folder=$Proj" -v "${Proj}:/workspaces/app" -e PAZZ_BROKER=/tmp/pazz-relay/broker.sock docker.io/library/debian:bookworm-slim sleep infinity | Out-Null
    if ($LASTEXITCODE -ne 0) { exit 1 }
    & $Engine cp (Join-Path $Work 'bin\pazz') "${Name}:/usr/local/bin/pazz"
    # a file copied from a Windows drive arrives without its execute bit
    & $Engine exec -u 0 $Name chmod 755 /usr/local/bin/pazz

    # the checks run inside the container as one script, so no quoting passes through PowerShell
    $checks = @'
FAILS=0
ok() { if sh -c "$2" >/dev/null 2>&1; then echo "  ok   $1"; else echo "  FAIL $1"; FAILS=$((FAILS+1)); fi; }
no() { if sh -c "$2" >/dev/null 2>&1; then echo "  FAIL $1 (should fail)"; FAILS=$((FAILS+1)); else echo "  ok   $1"; fi; }
cd /workspaces/app
# expected values go into files, so no value appears on a command line (the host logs those)
printf e2e-db-SECRET-1 > /tmp/want-shared; printf e2e-dev-SECRET-2 > /tmp/want-dev
ok "run gets the shared value, masked" '[ "$(pazz run -- sh -c "printf %s \"\$DB_URL\"")" = "***" ] && pazz run -- sh -c "[ \"\$DB_URL\" = \"\$(cat /tmp/want-shared)\" ]"'
ok "--env dev" 'pazz --env dev run -- sh -c "[ \"\$DB_URL\" = \"\$(cat /tmp/want-dev)\" ]"'
no "--env prod refused" 'pazz --env prod run -- true'
ok "ls shows this project only" 'pazz ls | grep -q pazz-e2e-container/db-url'
ok "generate dev" 'pazz --env dev generate -q made-in-container'
no "show refused" 'pazz show db-url'
no "no vault in the container" 'test -e ~/.pazz-store || test -e ~/.pazz-stores || test -e /root/.config/pazz'
no "outside the mount refused" 'cd /tmp && pazz run -- true'
exit $FAILS
'@
    $ChecksFile = Join-Path $Work 'checks.sh'
    [IO.File]::WriteAllText($ChecksFile, $checks.Replace("`r`n", "`n"))
    & $Engine cp $ChecksFile "${Name}:/tmp/checks.sh"
    $prod = @'
printf e2e-prod-SECRET-3 > /tmp/want-prod
cd /workspaces/app && pazz --env prod run -- sh -c '[ "$DB_URL" = "$(cat /tmp/want-prod)" ]'
'@
    $ProdFile = Join-Path $Work 'prod.sh'
    [IO.File]::WriteAllText($ProdFile, $prod.Replace("`r`n", "`n"))
    & $Engine cp $ProdFile "${Name}:/tmp/prod.sh"

    function Serve($extra) {
        [IO.File]::WriteAllText($PassFile, "$P`n")
        $env:PAZZ_PASSPHRASE_STDIN = '1'
        $argList = @('container') + $extra
        $script:Host_ = Start-Process -FilePath $Pazz -ArgumentList $argList -WorkingDirectory $Proj -NoNewWindow -PassThru -RedirectStandardInput $PassFile -RedirectStandardError (Join-Path $Work 'host.log')
        Remove-Item env:PAZZ_PASSPHRASE_STDIN
        foreach ($i in 1..100) {
            & $Engine exec $Name test -S /tmp/pazz-relay/broker.sock 2>$null
            if ($LASTEXITCODE -eq 0) { break }
            Start-Sleep -Milliseconds 200
        }
    }

    Serve @()
    '== checks inside the container'
    & $Engine exec $Name sh /tmp/checks.sh
    $script:Fails += $LASTEXITCODE

    '== checks on this host while serving'
    Check 'the container found by its dev container label' (HostLog).Contains('serving container')
    Check '  ... secret made in the container is in the vault' ((& $Pazz ls 2>&1 | Out-String).Contains('made-in-container'))
    Check 'no unlock agent: other programs cannot decrypt' (-not ((& $Pazz status 2>&1 | Out-String).Contains('unlocked')))

    '== stopping the container'
    & $Engine stop -t 1 $Name | Out-Null
    Check 'host stopped serving' ($script:Host_.WaitForExit(15000))
    Check 'values never in the host log' (-not (HostLog).Contains('SECRET'))
    Check 'vault still locked' (-not ((& $Pazz status 2>&1 | Out-String).Contains('unlocked')))
    ''
    Get-Content -Encoding UTF8 (Join-Path $Work 'host.log') | Select-Object -First 12 | ForEach-Object { "  host: $_" }

    if ($Dialog) {
        ''
        '== prod with --allow-protected: a dialog asks; choose "Allow once"'
        & $Engine start $Name | Out-Null
        # the stopped relay left its socket behind
        & $Engine exec $Name rm -f /tmp/pazz-relay/broker.sock
        Serve @('--allow-protected', 'prod')
        & $Engine exec $Name sh /tmp/prod.sh
        Check 'prod released after approval' ($LASTEXITCODE -eq 0)
        & $Engine exec $Name sh -c 'cd /workspaces/app && pazz --env prod generate -q not-allowed'
        Check 'prod never changed' ($LASTEXITCODE -ne 0)
        & $Engine stop -t 1 $Name | Out-Null
        Check 'host stopped serving' ($script:Host_.WaitForExit(15000))
    }

    ''
    if ($script:Fails -eq 0) { 'E2E PASSED' } else { "E2E FAILED: $($script:Fails)" }
}
finally {
    Set-Location $HOME
    Cleanup
}
exit $script:Fails
