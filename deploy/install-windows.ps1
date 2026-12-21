param(
    [int]$AdminPort = 5555,
    [int]$McpPort = 55555,
    [ValidateSet("local", "cloudflare-quick", "cloudflare-named", "ngrok")]
    [string]$Tunnel = "local"
)

$ErrorActionPreference = "Stop"

if ($Tunnel -like "cloudflare*" -and -not (Get-Command cloudflared -ErrorAction SilentlyContinue)) {
    Write-Host "Installing cloudflared via winget..."
    winget install --id Cloudflare.cloudflared --accept-source-agreements --accept-package-agreements
}

if ($Tunnel -eq "ngrok" -and -not (Get-Command ngrok -ErrorAction SilentlyContinue)) {
    Write-Host "Installing ngrok via winget..."
    winget install --id Ngrok.Ngrok --accept-source-agreements --accept-package-agreements
}

$dcp = Join-Path $PSScriptRoot "..\target\release\dcp.exe"
if (-not (Test-Path $dcp)) {
    Write-Host "dcp.exe not found at $dcp — download the AMD64 binary from GitHub Releases or run cargo build --release."
    exit 1
}

& $dcp init --admin-port $AdminPort --mcp-port $McpPort --tunnel $Tunnel
Write-Host "Ready. Run: $dcp start"
