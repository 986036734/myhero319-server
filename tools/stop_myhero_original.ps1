[CmdletBinding()]
param([string]$ClientDir = "")
$ErrorActionPreference = "Stop"
$taskWorkspace = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot "..")).Path
$clientDir = if ([string]::IsNullOrWhiteSpace($ClientDir)) {
    Join-Path $taskWorkspace "artifacts\myhero_original_baseline_v3"
} else { (Resolve-Path -LiteralPath $ClientDir).Path }
$probePidPath = Join-Path $clientDir "http.pid"
if (Test-Path -LiteralPath $probePidPath) {
    $probeProcessId = [int](Get-Content -Raw -LiteralPath $probePidPath)
    $probeProcess = Get-CimInstance Win32_Process -Filter "ProcessId=$probeProcessId" -ErrorAction SilentlyContinue
    if ($probeProcess) {
        if ($probeProcess.CommandLine -notlike "*myhero_original_probe.py*" -or
            $probeProcess.CommandLine -notlike "*$clientDir*") {
            throw "Recorded PID does not match the original-client HTTP service."
        }
        Stop-Process -Id $probeProcessId
    }
    Remove-Item -LiteralPath $probePidPath
}
$gatewayState = Join-Path $taskWorkspace "artifacts\runtime\myhero_gateway_state.json"
if (Test-Path -LiteralPath $gatewayState) {
    $record = Get-Content -Raw -LiteralPath $gatewayState | ConvertFrom-Json
    if ($record.client_dir -ne $clientDir) {
        throw "The running gateway belongs to another client. It was left running."
    }
    & (Join-Path $PSScriptRoot "stop_myhero_local.ps1")
}
Write-Output "Stopped the original-client HTTP and login services. The game window was left open."
