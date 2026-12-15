[CmdletBinding()]
param()

$ErrorActionPreference = "Stop"
$workspace = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot "..")).Path
$statePath = Join-Path $workspace "artifacts\runtime\myhero_gateway_state.json"

if (-not (Test-Path -LiteralPath $statePath -PathType Leaf)) {
    Write-Output "No recorded MyHero gateway state exists."
    exit 0
}

$state = Get-Content -Raw -LiteralPath $statePath | ConvertFrom-Json
$pidToStop = [int]$state.pid
$process = Get-Process -Id $pidToStop -ErrorAction SilentlyContinue
if (-not $process) {
    Remove-Item -LiteralPath $statePath
    Write-Output "Removed stale state for PID $pidToStop; no process was running."
    exit 0
}

$commandLine = (Get-CimInstance Win32_Process -Filter "ProcessId=$pidToStop").CommandLine
if ($commandLine -notlike "*myhero_gateway.py*") {
    throw "PID $pidToStop does not look like the recorded MyHero gateway; refusing to stop it."
}

Stop-Process -Id $pidToStop
Remove-Item -LiteralPath $statePath
Write-Output "Stopped MyHero local gateway PID $pidToStop."
