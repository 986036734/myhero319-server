[CmdletBinding()]
param(
    [string]$CharacterName = "",
    [ValidateSet("hall", "square")]
    [string]$Landing = "hall",
    [string]$ClientDir = "",
    [string]$AccountDb = "",
    [switch]$ExperimentalRooms
)

$ErrorActionPreference = "Stop"
$workspace = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot "..")).Path
$defaultClientDir = Join-Path $workspace "artifacts\myhero_local_client"
if ([string]::IsNullOrWhiteSpace($ClientDir)) {
    $ClientDir = $defaultClientDir
}
$clientDir = (Resolve-Path -LiteralPath $ClientDir).Path
if ($clientDir -ieq "D:\MyHeroes" -or
    $clientDir -match "(?i)\\artifacts\\myhero_client_extracted($|\\)" -or
    $clientDir -match "(?i)\\artifacts\\myhero_official_sina_extracted($|\\)" -or
    $clientDir -match "(?i)\\artifacts\\original($|\\)") {
    throw "Refusing to use original/installed/extracted client directory: $clientDir"
}
$serverList = Join-Path $clientDir "ServerList.txt"
$gatewayScript = Join-Path $workspace "server\myhero_gateway.py"
$runtimeDir = Join-Path $workspace "artifacts\runtime"
if ([string]::IsNullOrWhiteSpace($AccountDb)) {
    $AccountDb = Join-Path $runtimeDir "myhero_accounts.sqlite3"
}
$AccountDb = [IO.Path]::GetFullPath($AccountDb)
$statePath = Join-Path $runtimeDir "myhero_gateway_state.json"
$stdoutPath = Join-Path $runtimeDir "myhero_gateway.stdout.log"
$stderrPath = Join-Path $runtimeDir "myhero_gateway.stderr.log"

foreach ($required in @($serverList, $gatewayScript)) {
    if (-not (Test-Path -LiteralPath $required -PathType Leaf)) {
        throw "Required file is missing: $required"
    }
}

if (Test-Path -LiteralPath $statePath) {
    $oldState = Get-Content -Raw -LiteralPath $statePath | ConvertFrom-Json
    if (Get-Process -Id ([int]$oldState.pid) -ErrorAction SilentlyContinue) {
        throw "Recorded MyHero gateway is already running (PID $($oldState.pid))."
    }
    Remove-Item -LiteralPath $statePath
}

foreach ($port in @(7002, 7003)) {
    $listener = Get-NetTCPConnection -State Listen -LocalPort $port -ErrorAction SilentlyContinue
    if ($listener) {
        throw "TCP port $port is already in use by PID $($listener[0].OwningProcess)."
    }
}

New-Item -ItemType Directory -Path $runtimeDir -Force | Out-Null
$python = (Get-Command python -ErrorAction Stop).Source
$arguments = @(
    $gatewayScript,
    "--server-list", $serverList,
    "--account-db", $AccountDb,
    "--game-port", "7003",
    "--game-redirect-target", "127.0.0.1:7003",
    "--accept-gateway-auth",
    "--local-character-id", "10001",
    "--local-character-sex", "1",
    "--postauth-landing", $Landing,
    "--strict-magic",
    "--strict-login-length",
    "--push-state-after-login",
    "--log-level", "INFO"
)
if (-not [string]::IsNullOrWhiteSpace($CharacterName)) {
    $arguments += @("--local-character-name", $CharacterName)
}
if ($ExperimentalRooms) {
    $arguments += "--experimental-rooms"
}

$process = Start-Process -FilePath $python `
    -ArgumentList $arguments `
    -WorkingDirectory $workspace `
    -WindowStyle Hidden `
    -RedirectStandardOutput $stdoutPath `
    -RedirectStandardError $stderrPath `
    -PassThru

Start-Sleep -Milliseconds 600
if ($process.HasExited) {
    $stderr = if (Test-Path -LiteralPath $stderrPath) {
        Get-Content -Raw -LiteralPath $stderrPath
    } else {
        ""
    }
    throw "Gateway exited during startup with code $($process.ExitCode). $stderr"
}

$state = [ordered]@{
    pid = $process.Id
    started_at = (Get-Date).ToString("o")
    executable = $python
    gateway_script = $gatewayScript
    client_dir = $clientDir
    login_endpoint = "127.0.0.1:7002"
    game_endpoint = "127.0.0.1:7003"
    character_name = $CharacterName
    landing = $Landing
    auto_start_installed = $false
    account_db = $AccountDb
    account_authentication = "sqlite"
    experimental_rooms = [bool]$ExperimentalRooms
}
[IO.File]::WriteAllText(
    $statePath,
    (($state | ConvertTo-Json -Depth 3) + [Environment]::NewLine),
    [Text.UTF8Encoding]::new($false)
)

Write-Output "MyHero local gateway started."
Write-Output "PID: $($process.Id)"
Write-Output "Login: 127.0.0.1:7002"
Write-Output "Game: 127.0.0.1:7003"
Write-Output "ClientDir: $clientDir"
Write-Output "State: $statePath"
Write-Output "AccountDb: $AccountDb"
Write-Output "Log: $stderrPath"
Write-Output "No service, scheduled task, or startup entry was installed."
