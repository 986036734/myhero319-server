[CmdletBinding()]
param([string]$WorkspaceRoot = '', [switch]$CloseClientOnly)

# One bounded repair attempt. No registry, service startup type or binary edits.
$ErrorActionPreference = 'Stop'
$taskRoot = if ($WorkspaceRoot) {
    (Resolve-Path -LiteralPath $WorkspaceRoot).Path
} else {
    (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..')).Path
}
$runtime = Join-Path $taskRoot 'artifacts\runtime'
$clientDir = Join-Path $taskRoot 'artifacts\myhero_original_baseline_v3'
$stamp = Get-Date -Format 'yyyyMMdd_HHmmssfff'
$reportPath = Join-Path $runtime "flash_service_reset_$stamp.json"
$result = [ordered]@{started_at=(Get-Date).ToString('o'); status='running';
    client_dir=$clientDir; services=@(); closed_client_pids=@();
    startup_settings_changed=$false; binaries_changed=$false}
try {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($identity)
    if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw 'Administrator permission is required to restart the two Flash services.'
    }
    $services = @('FlashCenterSvc', 'Flash Helper Service')
    $result.services = @(Get-CimInstance Win32_Service | Where-Object {
        $_.Name -in $services
    } | Select-Object Name,State,StartMode,PathName,ProcessId)
    if ($result.services.Count -ne 2) { throw 'Expected Flash services were not found.' }
    foreach ($process in @(Get-CimInstance Win32_Process | Where-Object {
        $_.Name -in @('MyHeroes.exe', 'MyHeroes.exe.bin') -and
        $_.ExecutablePath -in @((Join-Path $clientDir 'MyHeroes.exe'),
                               (Join-Path $clientDir 'MyHeroes.exe.bin'))
    })) {
        $native = Get-Process -Id $process.ProcessId -ErrorAction SilentlyContinue
        if ($native) {
            $null = $native.CloseMainWindow()
            if (-not $native.WaitForExit(1800)) { Stop-Process -Id $native.Id -Force }
            $result.closed_client_pids += $process.ProcessId
        }
    }
    if ($CloseClientOnly) {
        $result.status = 'client_closed'
        return
    }
    foreach ($name in @('Flash Helper Service','FlashCenterSvc')) {
        $service = Get-Service -Name $name
        if ($service.Status -ne 'Stopped') {
            Stop-Service -Name $name -ErrorAction Stop
            $service.WaitForStatus('Stopped', [TimeSpan]::FromSeconds(12))
        }
    }
    foreach ($name in $services) {
        Start-Service -Name $name -ErrorAction Stop
        (Get-Service -Name $name).WaitForStatus('Running', [TimeSpan]::FromSeconds(12))
    }
    $result.services_after = @(Get-CimInstance Win32_Service | Where-Object {
        $_.Name -in $services
    } | Select-Object Name,State,StartMode,PathName,ProcessId)
    $result.status = 'services_restarted'
} catch {
    $result.status = 'failed'
    $result.error = $_.Exception.Message
} finally {
    $result.completed_at = (Get-Date).ToString('o')
    $result | ConvertTo-Json -Depth 7 | Set-Content -LiteralPath $reportPath -Encoding UTF8
}
if ($result.status -eq 'failed') { exit 1 }
