[CmdletBinding()]
param([switch]$LaunchClient, [string]$ClientDir = "", [switch]$ExperimentalRooms)

$ErrorActionPreference = "Stop"
$taskWorkspace = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot "..")).Path
$probeClient = if ([string]::IsNullOrWhiteSpace($ClientDir)) {
    Join-Path $taskWorkspace "artifacts\myhero_original_baseline_v3"
} else { (Resolve-Path -LiteralPath $ClientDir).Path }
$accountDb = Join-Path $taskWorkspace "artifacts\runtime\myhero_accounts.sqlite3"
$gatewayState = Join-Path $taskWorkspace "artifacts\runtime\myhero_gateway_state.json"
$httpPidPath = Join-Path $probeClient "http.pid"
$pythonExe = (Get-Command python -ErrorAction Stop).Source
if (-not (Test-Path -LiteralPath (Join-Path $probeClient "original_baseline_manifest.json"))) {
    throw "Prepare the original copy first: python tools/myhero_original_probe.py prepare"
}

$baselineManifest = Get-Content -LiteralPath (Join-Path $probeClient "original_baseline_manifest.json") -Raw | ConvertFrom-Json
$updateUri = [uri]$baselineManifest.update_endpoint
if ($updateUri.Scheme -ne "http" -or $updateUri.Host -ne "127.0.0.1" -or $updateUri.Port -lt 1024) {
    throw "Expected a prepared loopback update endpoint."
}
$probePort = $updateUri.Port
& $pythonExe -B (Join-Path $PSScriptRoot "myhero_original_probe.py") configure --client-dir $probeClient --port $probePort
if ($LASTEXITCODE -ne 0) { throw "Failed to configure original client copy" }
$gatewayProcess = $null
if (Test-Path -LiteralPath $gatewayState) {
    $recordedState = Get-Content -Raw -LiteralPath $gatewayState | ConvertFrom-Json
    $gatewayProcess = Get-CimInstance Win32_Process -Filter "ProcessId=$([int]$recordedState.pid)" -ErrorAction SilentlyContinue
    if ($gatewayProcess -and ($gatewayProcess.CommandLine -notlike "*myhero_gateway.py*" -or
        $recordedState.account_db -ne $accountDb -or $recordedState.client_dir -ne $probeClient)) {
        throw "An existing gateway uses another configuration. Stop it with tools/stop_myhero_local.ps1 first."
    }
}
if (-not $gatewayProcess) {
    & (Join-Path $PSScriptRoot "start_myhero_local.ps1") -ClientDir $probeClient -AccountDb $accountDb -CharacterName "" -Landing square -ExperimentalRooms:$ExperimentalRooms
} elseif ($ExperimentalRooms -and $gatewayProcess.CommandLine -notlike "*--experimental-rooms*") {
    throw "Existing gateway does not enable experimental rooms. Restart the recorded gateway with -ExperimentalRooms."
}

$httpProcess = $null
if (Test-Path -LiteralPath $httpPidPath) {
    $httpProcessId = [int](Get-Content -Raw -LiteralPath $httpPidPath)
    $httpProcess = Get-CimInstance Win32_Process -Filter "ProcessId=$httpProcessId" -ErrorAction SilentlyContinue
    if ($httpProcess -and ($httpProcess.CommandLine -notlike "*myhero_original_probe.py*" -or
        $httpProcess.CommandLine -notlike "*--account-db*" -or
        $httpProcess.CommandLine -notlike "*$accountDb*")) {
        throw "An existing HTTP probe uses another configuration. Stop only the recorded probe first."
    }
}
if (-not $httpProcess) {
    $httpArguments = @('-B', ('"' + (Join-Path $PSScriptRoot "myhero_original_probe.py") + '"'),
        'serve', '--client-dir', ('"' + $probeClient + '"'), '--account-db', ('"' + $accountDb + '"'))
    $httpArguments += @('--port', [string]$probePort)
    $dataIndexPath = Join-Path $probeClient "Data.index.txt"
    if (Test-Path -LiteralPath $dataIndexPath -PathType Leaf) {
        $httpArguments += @('--data-index', ('"' + $dataIndexPath + '"'))
    }
    $httpProcess = Start-Process -FilePath $pythonExe -ArgumentList $httpArguments -WorkingDirectory $taskWorkspace `
        -WindowStyle Hidden -RedirectStandardOutput (Join-Path $probeClient "http.stdout.log") `
        -RedirectStandardError (Join-Path $probeClient "http.stderr.log") -PassThru
    $httpProcess.Id | Set-Content -LiteralPath $httpPidPath -Encoding ascii
}
Write-Output "Register: http://127.0.0.1:$probePort/register"
Write-Output "Accounts: $accountDb"
Write-Output "No startup entry or Windows service was installed."
if ($LaunchClient) {
    Start-Process -FilePath (Join-Path $probeClient "MyHeroes.exe") -WorkingDirectory $probeClient -WindowStyle Normal
}
