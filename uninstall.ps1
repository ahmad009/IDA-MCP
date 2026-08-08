# Uninstall IDA-MCP plugin files.

[CmdletBinding()]
param(
    [string]$IdaPath = "",
    [switch]$SystemPlugins
)

$ErrorActionPreference = "Stop"

function Find-IdaInstall {
    param([string]$Override)
    if ($Override -and (Test-Path $Override)) {
        return (Resolve-Path $Override).Path
    }
    foreach ($c in @(
        "C:\Program Files\IDA Professional 9.4",
        "C:\Program Files\IDA Pro 9.4"
    )) {
        if (Test-Path (Join-Path $c "ida.exe")) { return $c }
    }
    return $null
}

$targets = @()
$userPlugins = Join-Path $env:APPDATA "Hex-Rays\IDA Pro\plugins"
$targets += $userPlugins

if ($SystemPlugins -or $IdaPath) {
    $ida = Find-IdaInstall -Override $IdaPath
    if ($ida) {
        $targets += (Join-Path $ida "plugins")
    }
}

Write-Host "=== IDA-MCP Uninstaller ===" -ForegroundColor Cyan
foreach ($root in $targets) {
    if (-not (Test-Path $root)) { continue }
    $entry = Join-Path $root "ida_mcp.py"
    $pkg = Join-Path $root "ida_mcp"
    if (Test-Path $entry) {
        Remove-Item -Force $entry
        Write-Host "Removed $entry"
    }
    if (Test-Path $pkg) {
        Remove-Item -Recurse -Force $pkg
        Write-Host "Removed $pkg"
    }
}

Write-Host "Done. Config/logs in %LOCALAPPDATA%\IDA-MCP were left intact." -ForegroundColor Green
Write-Host "Delete that folder manually if you also want to remove configuration."
