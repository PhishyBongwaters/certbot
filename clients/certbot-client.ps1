# certbot-client.ps1 -- pull / renew / request certs from a certbot-api
# server. The server owns the private keys; this script only ever
# downloads the current bundle and installs it locally.
#
# Config (environment variables, or a config file -- see below):
#   CERTBOT_API        e.g. https://1070-d.tail8977ff.ts.net:8443
#   CERTBOT_API_KEY    raw API key (or CERTBOT_API_KEY_FILE, 0600-ish)
#   CERT_NAME          e.g. phishy-net-prod
#   CERT_DIR           where cert.pem / chain.pem / fullchain.pem /
#                      privkey.pem are written (default .\certs\<name>)
#   RELOAD_CMD         run after a changed pull, e.g. "Restart-Service nginx"
#
# Config file: $env:CERTBOT_CLIENT_CONF or
#   $env:USERPROFILE\.config\certbot-client\config.ps1
#   (PowerShell assignments, same names as above; prefer the key file
#   over putting the raw key in the config).
#
# Usage:
#   .\certbot-client.ps1 check                  # is the local bundle current?
#   .\certbot-client.ps1 pull                   # download current bundle if changed
#   .\certbot-client.ps1 pull -Pfx             # also pull <name>.pfx (see below)
#   .\certbot-client.ps1 renew                  # check, pull + reload if changed
#   .\certbot-client.ps1 renew -Pfx            # renew, also (re)pull the .pfx
#   .\certbot-client.ps1 request a.example.com  # new cert, then pull it
#   .\certbot-client.ps1 request a.example.com -Prod
#   .\certbot-client.ps1 status                 # server-side status for the cert
#
# -Pfx pulls a PKCS#12 bundle from the API: the SERVER converts the
# cert to .pfx and generates the import password ONCE per cert. The
# client never converts anything and never sets the password. On the
# first PFX pull the API returns the password; the client saves it to
# <name>.pfx-password next to the certs and prints it once. Later
# pulls return the bundle without the password. If that file is lost,
# an admin resets it (POST /v1/admin/certs/<name>/reset-pfx-password)
# and the next pull provides the new password once.
#
# Renewal happens on the SERVER (auto, 30 days before expiry). A
# client's "renew" is just check + pull: it picks up the new cert
# when the server has issued it. Run `renew` from Task Scheduler
# (daily is plenty); the API key only needs can_subscribe for
# check/pull. `request` needs can_request, and the key must allow
# the cert name and domains. The server never changes a cert's
# private key on renewal -- a pull after renewal gives the SAME
# privkey.pem with a new cert.pem / fullchain.pem.
param(
    [Parameter(Position = 0)][string]$Command,
    [Parameter(Position = 1, ValueFromRemainingArguments = $true)][string[]]$Args
)

$ErrorActionPreference = 'Stop'

$conf = if ($env:CERTBOT_CLIENT_CONF) { $env:CERTBOT_CLIENT_CONF } else { "$env:USERPROFILE\.config\certbot-client\config.ps1" }
if (Test-Path $conf) { . $conf }

$Api      = $env:CERTBOT_API
$Name     = $env:CERT_NAME
$Dir      = if ($env:CERT_DIR) { $env:CERT_DIR } else { ".\certs\$Name" }
$Reload   = $env:RELOAD_CMD
$Key      = $env:CERTBOT_API_KEY
$KeyFile  = if ($env:CERTBOT_API_KEY_FILE) { $env:CERTBOT_API_KEY_FILE } else { "$env:USERPROFILE\.config\certbot-client\api-key" }

if (-not $Api)  { throw 'CERTBOT_API not set' }
if (-not $Name) { throw 'CERT_NAME not set' }
# API keys and cert bundles must not travel over plain HTTP.
# Local test servers are the only exception, and only with the
# flag set explicitly.
if ($Api -like 'http://*') {
    if ($env:CERTBOT_ALLOW_HTTP -ne '1') {
        throw 'refusing plain http API URL: use https, or set CERTBOT_ALLOW_HTTP=1 for a local test server'
    }
}
if (-not $Key) {
    if (-not (Test-Path $KeyFile)) { throw "no API key: set CERTBOT_API_KEY or put it in $KeyFile" }
    $Key = (Get-Content $KeyFile -Raw).Trim()
}

$Headers = @{ Authorization = "Bearer $Key" }

# -Pfx is a flag, not a domain: pull it out of $Args up front so the
# request command's domain parsing never sees it.
$WantPfx = $false
$CmdArgs = @()
foreach ($a in $Args) { if ($a -eq '-Pfx') { $WantPfx = $true } else { $CmdArgs += $a } }

function Invoke-Api {
    param([string]$Method, [string]$Path, [hashtable]$Body)
    $uri = "$Api$Path"
    try {
        if ($Body) {
            return Invoke-RestMethod -Uri $uri -Method $Method -Headers $Headers `
                -ContentType 'application/json' -Body ($Body | ConvertTo-Json)
        }
        return Invoke-RestMethod -Uri $uri -Method $Method -Headers $Headers
    } catch {
        $resp = $_.ErrorDetails.Message
        if ($resp) { Write-Error $resp } else { throw }
        exit 1
    }
}

# Local thumbprint (empty if no local cert yet).
function Get-LocalThumbprint {
    $certPath = Join-Path $Dir 'cert.pem'
    if (-not (Test-Path $certPath)) { return '' }
    $pem = (Get-Content $certPath -Raw) -replace '-----BEGIN CERTIFICATE-----', '' -replace '-----END CERTIFICATE-----', '' -replace '\s', ''
    $bytes = [Convert]::FromBase64String($pem)
    # SHA-256 of the DER cert, matching the server's thumbprint_sha256.
    # (X509Certificate2.Thumbprint is SHA-1 -- using it made check
    # always report current: False and renew re-pull every day.)
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try { $hash = $sha.ComputeHash($bytes) } finally { $sha.Dispose() }
    return ([BitConverter]::ToString($hash) -replace '-', '').ToLower()
}

function Invoke-Check {
    $tp = Get-LocalThumbprint
    $d = Invoke-Api POST "/v1/certs/$Name/check" @{ thumbprint_sha256 = $tp }
    Write-Host ("cert: {0} | status: {1} | current: {2}" -f $d.name, $d.status, $d.current)
    Write-Host ("server thumbprint: {0} | not_after: {1} | days left: {2}" -f $d.thumbprint_sha256.Substring(0, 16), $d.not_after, $d.days_remaining)
    return [bool]$d.current
}

function Invoke-Pull {
    $tp = Get-LocalThumbprint
    $uri = "$Api/v1/certs/$Name"
    if ($tp) { $uri += "?thumbprint=$tp" }
    try {
        $resp = Invoke-WebRequest -Uri $uri -Headers $Headers -UseBasicParsing
    } catch {
        if ($_.Exception.Response -and $_.Exception.Response.StatusCode -eq 304) {
            Write-Host 'unchanged: local bundle is current'
            if ($WantPfx -and -not (Test-Path (Join-Path $Dir "$Name.pfx"))) { Invoke-PfxPull }
            return
        }
        throw
    }
    if ($resp.StatusCode -eq 304) {
        Write-Host 'unchanged: local bundle is current'
        if ($WantPfx -and -not (Test-Path (Join-Path $Dir "$Name.pfx"))) { Invoke-PfxPull }
        return
    }
    $d = $resp.Content | ConvertFrom-Json
    New-Item -ItemType Directory -Force -Path $Dir | Out-Null
    foreach ($pair in @(('private_key','privkey.pem'),('certificate','cert.pem'),('chain','chain.pem'),('fullchain','fullchain.pem'))) {
        $tmp = Join-Path $Dir ($pair[1] + '.tmp')
        [System.IO.File]::WriteAllText($tmp, $d.($pair[0]))
        Move-Item $tmp (Join-Path $Dir $pair[1]) -Force
    }
    Write-Host ("pulled {0} thumbprint {1} not_after {2}" -f $d.name, $d.thumbprint_sha256.Substring(0, 16), $d.not_after)
    if ($WantPfx) { Invoke-PfxPull }
    if ($Reload) { Write-Host "running reload: $Reload"; Invoke-Expression $Reload }
}

# PFX comes from the server, not from local conversion. The API
# returns the bundle plus the import password ONLY the first time;
# the client saves that password next to the certs so the import
# step can read it. Later pulls return the bundle with no password
# and leave the saved file alone.
function Invoke-PfxPull {
    $d = Invoke-Api GET "/v1/certs/$Name/pfx"
    $pfxPath = Join-Path $Dir "$Name.pfx"
    $tmp = "$pfxPath.tmp"
    [System.IO.File]::WriteAllBytes($tmp, [Convert]::FromBase64String($d.pfx_base64))
    Move-Item $tmp $pfxPath -Force
    Write-Host "wrote $pfxPath"
    $pwPath = Join-Path $Dir "$Name.pfx-password"
    if ($d.pfx_password) {
        $ptmp = "$pwPath.tmp"
        [System.IO.File]::WriteAllText($ptmp, $d.pfx_password)
        Move-Item $ptmp $pwPath -Force
        Write-Host "PFX import password provided once, saved to $pwPath -- keep it safe, the API will not show it again"
    } elseif (-not (Test-Path $pwPath)) {
        Write-Host "WARNING: the API already provided this cert's PFX password once and it is not saved here -- ask an admin to reset it (POST /v1/admin/certs/$Name/reset-pfx-password)"
    }
}

function Invoke-Renew {
    if (Invoke-Check) {
        Write-Host "up to date: $Name"
        # Check passed, so pull is a no-op for the PEMs -- but a
        # missing .pfx still needs fetching.
        if ($WantPfx) { Invoke-Pull }
        return
    }
    Write-Host 'new cert available, pulling...'
    Invoke-Pull
}

function Invoke-Status {
    Invoke-Api GET "/v1/certs/$Name/status" | ConvertTo-Json -Depth 5
}

function Wait-Active {
    for ($i = 0; $i -lt 40; $i++) {
        Start-Sleep -Seconds 15
        $st = (Invoke-Api GET "/v1/certs/$Name/status").status
        Write-Host "status: $st"
        if ($st -eq 'active') { return }
        if ($st -eq 'failed') { throw 'issuance failed -- check server status' }
    }
    throw 'timed out waiting for the cert to become active'
}

function Invoke-Request {
    $staging = $true
    $domains = @()
    foreach ($a in $CmdArgs) {
        if ($a -eq '-Prod') { $staging = $false } elseif ($a -eq '-Staging') { $staging = $true } else { $domains += $a }
    }
    if ($domains.Count -lt 1) { throw 'usage: .\certbot-client.ps1 request <domain...> [-Staging|-Prod]' }
    try {
        $r = Invoke-Api POST '/v1/certs' @{ name = $Name; domains = $domains; staging = $staging }
    } catch {
        # 200 (already exists) comes back as a cert object, not an issuance;
        # Invoke-RestMethod throws only on non-2xx, so reaching here is a real error.
        throw
    }
    if ($r.status -eq 'active') { Write-Host 'cert already exists (same SANs)'; Invoke-Pull; return }
    if ($r.dns_placed) {
        Write-Host 'DNS TXT placed automatically by the server; waiting for issuance...'
        Wait-Active
    } else {
        Write-Host 'Place these TXT records, then press Enter:'
        foreach ($c in $r.dns_challenges) { Write-Host ("  {0} TXT {1}" -f $c.txt_name, $c.txt_value) }
        Read-Host 'TXT records placed -- press Enter to finalize'
        Invoke-Api POST "/v1/certs/$Name/finalize" @{} | Out-Null
        Wait-Active
    }
    Invoke-Pull
}

switch ($Command) {
    'check'   { [void](Invoke-Check) }
    'pull'    { Invoke-Pull }
    'renew'   { Invoke-Renew }
    'request' { Invoke-Request }
    'status'  { Invoke-Status }
    default   { Get-Content $PSCommandPath | Select-Object -First 40 | ForEach-Object { Write-Host $_ }; exit 1 }
}
