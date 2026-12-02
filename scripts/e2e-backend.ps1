# End-to-end check of pazz's built-in `vault` backend from native Windows: a real OpenBao dev server
# (the open-source fork of HashiCorp Vault, same API) in a container. The Windows counterpart of
# scripts/e2e-backend.sh, without its broker part (Windows has no broker socket).
#
# Run it yourself, from a normal terminal (not from inside an agent), after `cargo build`:
#   powershell -NoProfile -File scripts\e2e-backend.ps1
# Needs podman or Docker for the server, which keeps nothing on disk. Windows pazz keeps its config
# in your profile with no way to point it elsewhere, so this registers a vault named pazz-e2e-bao
# there, bound to a new folder in your home, and removes both at the end. It never touches your other
# vaults and refuses to run if that vault already exists.
$ErrorActionPreference = 'Continue'
$Root = Split-Path -Parent $PSScriptRoot
$Pazz = if ($env:PAZZ_BIN) { $env:PAZZ_BIN } else { Join-Path $Root 'target\debug\pazz.exe' }
if (-not (Test-Path $Pazz)) { 'build first: cargo build'; exit 1 }
$Py = (Get-Command py -ErrorAction SilentlyContinue).Source
if (-not $Py) { 'needs the Python launcher (py.exe), installed with Python from python.org'; exit 1 }
$Engine = if ($env:PAZZ_CONTAINER_ENGINE) { $env:PAZZ_CONTAINER_ENGINE } else {
    @('podman', 'docker') | Where-Object { Get-Command $_ -ErrorAction SilentlyContinue } | Select-Object -First 1
}
if (-not $Engine) { 'needs podman or Docker for the OpenBao server'; exit 1 }
foreach ($v in 'CLAUDECODE', 'CLAUDE_CODE_ENTRYPOINT', 'AI_AGENT', 'CODEX_SANDBOX', 'PAZZ_AGENT') {
    if ([Environment]::GetEnvironmentVariable($v)) { "$v is set: run this from a normal terminal, not from an agent session"; exit 1 }
}
foreach ($v in 'PAZZ_DIR', 'PAZZ_VAULT', 'PAZZ_ENV', 'PAZZ_BROKER', 'PAZZ_DEPLOY', 'PAZZ_DEPLOY_FILE', 'VAULT_ADDR', 'BAO_ADDR', 'BAO_TOKEN') {
    Remove-Item "env:$v" -ErrorAction SilentlyContinue
}
$Vault = 'pazz-e2e-bao'
if (& $Pazz vault ls 2>$null | Select-String -Pattern "^\W*$Vault\b") { "a vault named $Vault exists; refusing"; exit 1 }
$VaultCfg = Join-Path ([Environment]::GetFolderPath('ApplicationData')) "pazz\vaults\$Vault"
if (Test-Path $VaultCfg) { "$VaultCfg exists (left by an earlier run?); remove it and run again"; exit 1 }

$Id = [guid]::NewGuid().ToString('N').Substring(0, 8)
$Work = Join-Path $HOME "pazz-e2e-bao-$Id"
$Proj = Join-Path $Work 'proj\app'
New-Item -ItemType Directory -Force $Proj | Out-Null
$Port = & $Py -3 -I -c "import socket; s=socket.socket(); s.bind(('127.0.0.1',0)); print(s.getsockname()[1])"
$Addr = "http://127.0.0.1:$Port"
$Server = "pazz-e2e-bao-$Id"
# the token is the dev server's, valid only for this throwaway server
$env:VAULT_TOKEN = 'e2e-root'
$script:Fails = 0

function Check($what, [bool]$passed) {
    if ($passed) { "  ok   $what" } else { "  FAIL $what"; $script:Fails++ }
}
function Bao($method, $path, $body) {
    $h = @{ 'X-Vault-Token' = 'e2e-root' }
    try {
        if ($body) {
            Invoke-RestMethod -TimeoutSec 10 -Method $method -Uri "$Addr/v1/$path" -Headers $h -Body ($body | ConvertTo-Json -Depth 5) -ContentType 'application/json'
        } else {
            Invoke-RestMethod -TimeoutSec 10 -Method $method -Uri "$Addr/v1/$path" -Headers $h
        }
    } catch { $null }
}
function Value($path) { (Bao GET "secret/data/pazz/$path").data.data.value }
# exit code of a command run with the vault's values, checking one variable without printing it
function RunHas($envArgs, $var, $want) {
    & $Pazz @envArgs run -- $Py -3 -I -c "import os,sys; sys.exit(os.environ.get('$var') != '$want')" 2>$null | Out-Null
    $LASTEXITCODE -eq 0
}
function AsAgent([scriptblock]$b) {
    $env:CLAUDECODE = '1'
    try { & $b } finally { Remove-Item env:CLAUDECODE }
}

try {
    # quoted: PowerShell splits an unquoted `-flag=0.0.0.0:8200` at the first dot
    & $Engine run -d --rm --name $Server -p "127.0.0.1:${Port}:8200" docker.io/openbao/openbao:2.7.2 `
        server -dev '-dev-root-token-id=e2e-root' '-dev-listen-address=0.0.0.0:8200' | Out-Null
    if ($LASTEXITCODE -ne 0) { "starting OpenBao with $Engine failed"; exit 1 }
    $up = $false
    foreach ($i in 1..60) {
        try { Invoke-RestMethod -TimeoutSec 3 "$Addr/v1/sys/health" | Out-Null; $up = $true; break } catch { Start-Sleep -Milliseconds 500 }
    }
    if (-not $up) { "OpenBao didn't start; its log:"; & $Engine logs $Server 2>&1 | Select-Object -Last 5; exit 1 }
    Set-Location $Proj

    & $Pazz vault add $Vault --backend vault --backend-arg "addr=$Addr" --backend-arg prefix=pazz | Out-Null
    Check 'vault add with the built-in backend' ($LASTEXITCODE -eq 0)
    & $Pazz bind $Vault $Work | Out-Null
    & $Pazz scope set proj/app | Out-Null
    'postgres://from-bao' | & $Pazz insert db-url 2>$null
    'prod-db' | & $Pazz --env prod insert db-url 2>$null
    Check 'the value is in OpenBao' ((Value 'proj/app/db-url') -eq 'postgres://from-bao')
    Check '  ... the prod value too' ((Value 'proj/app/@prod/db-url') -eq 'prod-db')
    $shown = & $Pazz run -- $Py -3 -I -c "import os; print(os.environ['DB_URL'])" 2>$null
    Check 'pazz run gets it, masked' ("$shown".Trim() -eq '***')
    Check "  ... and the environment's value" (RunHas @('--env', 'prod') 'DB_URL' 'prod-db')
    AsAgent { & $Pazz --env prod run -- $Py -3 -I -c 'pass' 2>$null | Out-Null }
    Check 'an agent is refused prod' ($LASTEXITCODE -ne 0)
    AsAgent { & $Pazz show db-url 2>$null | Out-Null }
    Check "an agent can't show a value" ($LASTEXITCODE -ne 0)

    & $Pazz tag db-url postgres -d 'main database' 2>$null | Out-Null
    Check 'metadata is kept in OpenBao' ((Bao GET 'secret/metadata/pazz/proj/app/db-url').data.custom_metadata.pazz_keywords -eq 'postgres')
    Check '  ... and found by pazz' ([bool](& $Pazz find postgres 2>$null | Select-String 'main database'))
    Bao POST 'secret/data/pazz/proj/app/added-elsewhere' @{ data = @{ value = 'from-another-tool' } } | Out-Null
    Check "a value added with the store's own tools" (RunHas @() 'ADDED_ELSEWHERE' 'from-another-tool')
    Check 'git-vault commands explain themselves' ([bool](& $Pazz history db-url 2>&1 | Select-String 'another store'))

    Bao POST 'secret/metadata/pazz/proj/app/added-elsewhere' @{ custom_metadata = @{ owner = 'alice' } } | Out-Null
    & $Pazz tag added-elsewhere from-ops 2>$null | Out-Null
    Check "pazz keeps other tools' metadata" ((Bao GET 'secret/metadata/pazz/proj/app/added-elsewhere').data.custom_metadata.owner -eq 'alice')
    Bao POST 'secret/data/pazz/proj/app/one-field' @{ data = @{ password = 'single' } } | Out-Null
    Check 'a secret stored in one other field reads' (RunHas @() 'ONE_FIELD' 'single')

    & $Pazz rm -f db-url 2>$null | Out-Null
    Check 'rm removes it from OpenBao' (-not (Value 'proj/app/db-url'))
    $env:VAULT_TOKEN = 'wrong'
    & $Pazz ls 2>$null | Out-Null
    Check 'a wrong token is an error, not an empty vault' ($LASTEXITCODE -ne 0)
    $env:VAULT_TOKEN = 'e2e-root'
} finally {
    Set-Location $HOME
    Push-Location $Proj
    & $Pazz scope unset 2>&1 | Out-Null
    Pop-Location
    Push-Location $Work
    & $Pazz unbind 2>&1 | Out-Null
    Pop-Location
    & $Pazz vault rm $Vault 2>&1 | Out-Null
    Remove-Item -Recurse -Force $VaultCfg -ErrorAction SilentlyContinue
    & $Engine rm -f $Server 2>&1 | Out-Null
    Remove-Item env:VAULT_TOKEN -ErrorAction SilentlyContinue
    Remove-Item -Recurse -Force $Work -ErrorAction SilentlyContinue
    'cleaned up'
}
if ($script:Fails -eq 0) { 'all passed' } else { "$($script:Fails) failed"; exit 1 }
