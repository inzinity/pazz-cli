# End-to-end check of contrib/backends/pazz-backend-himitsu from native Windows: real pazz, through
# the helper and the Python launcher, against scripts/himitsu-stub.py. The Windows counterpart of
# scripts/e2e-himitsu.sh.
#
# Run it yourself, from a normal terminal (not from inside an agent), after `cargo build`:
#   powershell -NoProfile -File scripts\e2e-himitsu.ps1
# Windows pazz keeps its config in your profile with no way to point it elsewhere, so this registers
# a vault named pazz-e2e-himitsu there, bound to a new folder in your home, and removes both at the
# end. It never touches your other vaults and refuses to run if that vault already exists.
$ErrorActionPreference = 'Continue'
$Root = Split-Path -Parent $PSScriptRoot
$Pazz = if ($env:PAZZ_BIN) { $env:PAZZ_BIN } else { Join-Path $Root 'target\debug\pazz.exe' }
if (-not (Test-Path $Pazz)) { 'build first: cargo build'; exit 1 }
$Py = (Get-Command py -ErrorAction SilentlyContinue).Source
if (-not $Py) { 'needs the Python launcher (py.exe), installed with Python from python.org'; exit 1 }
foreach ($v in 'CLAUDECODE', 'CLAUDE_CODE_ENTRYPOINT', 'AI_AGENT', 'CODEX_SANDBOX', 'PAZZ_AGENT') {
    if ([Environment]::GetEnvironmentVariable($v)) { "$v is set: run this from a normal terminal, not from an agent session"; exit 1 }
}
foreach ($v in 'PAZZ_DIR', 'PAZZ_VAULT', 'PAZZ_ENV', 'PAZZ_BROKER', 'PAZZ_DEPLOY', 'PAZZ_DEPLOY_FILE') {
    Remove-Item "env:$v" -ErrorAction SilentlyContinue
}
$Vault = 'pazz-e2e-himitsu'
if (& $Pazz vault ls 2>$null | Select-String -Pattern "^\W*$Vault\b") { "a vault named $Vault exists; refusing"; exit 1 }
$VaultCfg = Join-Path ([Environment]::GetFolderPath('ApplicationData')) "pazz\vaults\$Vault"
if (Test-Path $VaultCfg) { "$VaultCfg exists (left by an earlier run?); remove it and run again"; exit 1 }

$Work = Join-Path $HOME ('pazz-e2e-himitsu-' + [guid]::NewGuid().ToString('N').Substring(0, 8))
$Proj = Join-Path $Work 'acme\api'
New-Item -ItemType Directory -Force $Proj | Out-Null
$Project = '11111111-1111-4111-8111-111111111111'
$Port = & $Py -3 -I -c "import socket; s=socket.socket(); s.bind(('127.0.0.1',0)); print(s.getsockname()[1])"
$Stub = Start-Process $Py -ArgumentList @('-3', '-I', "`"$Root\scripts\himitsu-stub.py`"", $Port, $Project) -NoNewWindow -PassThru
$env:HIMITSU_TOKEN = 'himi_test_secret'
$script:Fails = 0

function Check($what, [bool]$passed) {
    if ($passed) { "  ok   $what" } else { "  FAIL $what"; $script:Fails++ }
}
function Dump { (Invoke-WebRequest -UseBasicParsing "http://127.0.0.1:$Port/dump").Content | ConvertFrom-Json }
# the stand-in's state as "environment key value version notes" lines
function State {
    $d = Dump
    $envs = @{}
    $d.envs.PSObject.Properties | ForEach-Object { $envs[$_.Value] = $_.Name }
    $d.secrets | ForEach-Object { "$($envs[$_.environmentId]) $($_.key) $($_.value) $($_.currentVersion) $($_.notes)" }
}
# exit code of a command run with the vault's values, checking one variable without printing it
function RunHas($envArgs, $var, $want) {
    & $Pazz @envArgs run -- $Py -3 -I -c "import os,sys; sys.exit(os.environ.get('$var') != '$want')" 2>$null | Out-Null
    $LASTEXITCODE -eq 0
}

try {
    foreach ($i in 1..50) {
        try { Dump | Out-Null; break } catch { Start-Sleep -Milliseconds 100 }
    }
    Set-Location $Proj
    & $Pazz vault add $Vault --backend (Join-Path $Root 'contrib\backends\pazz-backend-himitsu') `
        --backend-arg "url=http://127.0.0.1:$Port" --backend-arg "map=acme/api=$Project" | Out-Null
    if ($LASTEXITCODE -ne 0) { 'vault add failed'; exit 1 }
    & $Pazz bind $Vault $Proj | Out-Null
    & $Pazz scope set acme/api | Out-Null
    'postgres://dev' | & $Pazz insert DATABASE_URL 2>$null
    'postgres://prod' | & $Pazz --env production insert DATABASE_URL 2>$null
    'sk_test_123' | & $Pazz --env none insert stripe-key 2>$null
    & $Pazz tag stripe-key --host api.stripe.com 2>$null | Out-Null
    # shared on purpose: beside a protected environment, pazz asks otherwise
    'postgres://dev2' | & $Pazz --env none insert -f DATABASE_URL 2>$null

    $state = State
    Check 'values land in the mapped environments' (
        ($state -match '^development DATABASE_URL postgres://dev2 2') -and ($state -match '^production DATABASE_URL postgres://prod 1'))
    Check 'tags are kept in the notes' ([bool]($state -match 'stripe-key sk_test_123 .*pazz-meta: .*api\.stripe\.com'))
    Check 'ls shows the environment level' ([bool](& $Pazz ls 2>$null | Select-String '@production'))
    Check 'run gets the development value' (RunHas @() 'DATABASE_URL' 'postgres://dev2')
    Check 'run --env production gets the production value' (RunHas @('--env', 'production') 'DATABASE_URL' 'postgres://prod')
    Check 'info shows the tagged host' ([bool](& $Pazz info stripe-key 2>&1 | Select-String 'api.stripe.com'))
    'x' | & $Pazz --env development insert DATABASE_URL 2>$null | Out-Null
    Check 'the base environment has only one name' (($LASTEXITCODE -ne 0) -and ((State) -match 'postgres://dev2'))
    & $Pazz rm -f stripe-key 2>$null | Out-Null
    Check 'rm deletes it in the store' (-not ((State) -match 'stripe-key'))
    $env:HIMITSU_TOKEN = 'wrong'
    & $Pazz ls 2>$null | Out-Null
    Check 'a wrong token is an error, not an empty vault' ($LASTEXITCODE -ne 0)
    $env:HIMITSU_TOKEN = 'himi_test_secret'
} finally {
    Set-Location $HOME
    Push-Location $Proj
    & $Pazz scope unset 2>&1 | Out-Null
    & $Pazz unbind 2>&1 | Out-Null
    Pop-Location
    & $Pazz vault rm $Vault 2>&1 | Out-Null
    Remove-Item -Recurse -Force $VaultCfg -ErrorAction SilentlyContinue
    if ($Stub -and -not $Stub.HasExited) { $Stub.Kill() }
    Remove-Item -Recurse -Force $Work -ErrorAction SilentlyContinue
    'cleaned up'
}
if ($script:Fails -eq 0) { 'all passed' } else { "$($script:Fails) failed"; exit 1 }
