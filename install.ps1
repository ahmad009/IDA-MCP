# Install IDA-MCP into IDA Pro's plugins directory (Windows).
#
# Examples:
#   .\install.ps1
#   .\install.ps1 -IdaPath "C:\Program Files\IDA Professional 9.4"
#   .\install.ps1 -UserPlugins
#
# Default install location (recommended):
#   %APPDATA%\Hex-Rays\IDA Pro\plugins\

[CmdletBinding()]
param(
    [string]$IdaPath = "",
    [switch]$UserPlugins = $true,
    [switch]$SystemPlugins
)

$ErrorActionPreference = "Stop"
$ProjectRoot = Split-Path -Parent $MyInvocation.MyCommand.Path
$SourcePluginDir = Join-Path $ProjectRoot "ida_plugin"
$SourceEntry = Join-Path $SourcePluginDir "ida_mcp.py"
$SourcePackage = Join-Path $SourcePluginDir "ida_mcp"

function Find-IdaInstall {
    param([string]$Override)
    if ($Override -and (Test-Path $Override)) {
        return (Resolve-Path $Override).Path
    }
    $candidates = @(
        "C:\Program Files\IDA Professional 9.4",
        "C:\Program Files\IDA Pro 9.4",
        "C:\Program Files\IDA Professional 9.0",
        "C:\Program Files\IDA Pro"
    )
    foreach ($c in $candidates) {
        if (Test-Path (Join-Path $c "ida.exe")) {
            return $c
        }
    }
    # Registry hint
    $reg = Get-ItemProperty -Path "HKLM:\SOFTWARE\Hex-Rays\IDA" -ErrorAction SilentlyContinue
    if ($reg -and $reg.InstallDirectory -and (Test-Path $reg.InstallDirectory)) {
        return $reg.InstallDirectory
    }
    return $null
}

function Get-UserPluginsDir {
    $dir = Join-Path $env:APPDATA "Hex-Rays\IDA Pro\plugins"
    New-Item -ItemType Directory -Force -Path $dir | Out-Null
    return $dir
}

function Get-SystemPluginsDir {
    param([string]$IdaRoot)
    $dir = Join-Path $IdaRoot "plugins"
    if (-not (Test-Path $dir)) {
        throw "IDA plugins directory not found: $dir"
    }
    return $dir
}

Write-Host "=== IDA-MCP Installer ===" -ForegroundColor Cyan

if (-not (Test-Path $SourceEntry)) {
    throw "Missing plugin entry: $SourceEntry"
}
if (-not (Test-Path $SourcePackage)) {
    throw "Missing package directory: $SourcePackage"
}

$idaRoot = Find-IdaInstall -Override $IdaPath
if ($idaRoot) {
    Write-Host "Detected IDA: $idaRoot"
} else {
    Write-Host "Warning: IDA installation not auto-detected. Continuing with user plugins dir." -ForegroundColor Yellow
}

if ($SystemPlugins) {
    if (-not $idaRoot) {
        throw "SystemPlugins requires a valid -IdaPath"
    }
    $destRoot = Get-SystemPluginsDir -IdaRoot $idaRoot
} else {
    $destRoot = Get-UserPluginsDir
}

Write-Host "Install destination: $destRoot"

$destEntry = Join-Path $destRoot "ida_mcp.py"
$destPackage = Join-Path $destRoot "ida_mcp"

# Remove previous install
if (Test-Path $destEntry) { Remove-Item -Force $destEntry }
if (Test-Path $destPackage) { Remove-Item -Recurse -Force $destPackage }

Copy-Item -Force $SourceEntry $destEntry
Copy-Item -Recurse -Force $SourcePackage $destPackage

# Ensure config dir exists
$configDir = Join-Path $env:LOCALAPPDATA "IDA-MCP"
New-Item -ItemType Directory -Force -Path $configDir | Out-Null
$configFile = Join-Path $configDir "config.json"
if (-not (Test-Path $configFile)) {
    $json = @"
{
  "host": "127.0.0.1",
  "port": 8765,
  "token": "",
  "allow_write": false,
  "allow_patch": false,
  "allow_execution": false,
  "max_read_size": 1048576,
  "max_call_depth": 20,
  "log_level": "INFO"
}
"@
    # Write UTF-8 without BOM (PowerShell 5 Set-Content -Encoding UTF8 adds a BOM).
    $utf8NoBom = New-Object System.Text.UTF8Encoding $false
    [System.IO.File]::WriteAllText($configFile, $json, $utf8NoBom)
    Write-Host "Created default config: $configFile"
}

Write-Host ""
Write-Host "Installed successfully." -ForegroundColor Green
Write-Host "  Entry:   $destEntry"
Write-Host "  Package: $destPackage"
Write-Host "  Config:  $configFile"
Write-Host ""
Write-Host "Next steps:"
Write-Host "  1. Start IDA Pro 9.4 and open an IDB"
Write-Host "  2. Edit -> Plugins -> IDA MCP Server -> Start MCP Server"
Write-Host "  3. Configure Cursor (see README / examples/cursor-mcp.json)"
Write-Host "  4. Test with get_database_info"
