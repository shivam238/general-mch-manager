@echo off
title passmyworld-cli - Complete Uninstall ^& Cleanup
set "SELF=%~f0"
powershell -NoProfile -ExecutionPolicy Bypass -Command "$t = Get-Content -Raw -Encoding UTF8 -LiteralPath $env:SELF; Invoke-Expression ($t -split ('#PS' + '_START'),2)[1]"
echo.
pause
exit /b

#PS_START
$ErrorActionPreference = 'Stop'

$installBase = Join-Path $env:LOCALAPPDATA 'mc-host-manager'
$binDir = Join-Path $installBase 'bin'
$cfgPath = Join-Path $installBase 'cluster_config.json'
$ownPath = Join-Path $installBase 'cluster_ownership.json'
$smpRoot = Join-Path $env:USERPROFILE 'Games\minecraft\my_mc_server'
$cfgJson = $null

if (Test-Path -LiteralPath $cfgPath) {
    try {
        $cfgJson = Get-Content -Raw -LiteralPath $cfgPath | ConvertFrom-Json
        if ($cfgJson.smp_root) { $smpRoot = [string]$cfgJson.smp_root }
    } catch {}
}

Write-Host ''
Write-Host '================================================================' -ForegroundColor Yellow
Write-Host '  passmyworld-cli - Complete Windows Uninstall & Cleanup         ' -ForegroundColor Yellow
Write-Host '================================================================' -ForegroundColor Yellow
Write-Host "Yeh remove karega:" -ForegroundColor White
Write-Host "  - MC-Host-Agent background task & running agent process"
Write-Host "  - $installBase (mcserver CLI, config, secret tokens, portable Python)"
Write-Host "  - User PATH entry + Windows Firewall rules (if Admin)"
Write-Host "  - Temp setup/sync leftover files"
Write-Host ''
if ((Read-Host 'Type YES to uninstall passmyworld-cli') -ne 'YES') {
    Write-Host 'Cancelled.'
    return
}

# 1. Safety guard: block if Minecraft is still running locally
$mcPort = 25565
if ($cfgJson -and $cfgJson.mc_port) {
    try { $mcPort = [int]$cfgJson.mc_port } catch {}
}
$mcPortOpen = $false
try {
    $mcPortOpen = [bool](Get-NetTCPConnection -LocalPort $mcPort -State Listen -ErrorAction SilentlyContinue)
} catch {}

$javaRunning = $false
try {
    $javaRunning = [bool](Get-CimInstance Win32_Process -Filter "Name LIKE 'java%'" -ErrorAction SilentlyContinue |
        Where-Object { $_.CommandLine -and ($_.CommandLine -match 'fabric-server-launch|cardboard-server|server\.jar') })
} catch {}

if ($mcPortOpen -or $javaRunning) {
    Write-Host ''
    Write-Host '[FAIL] Minecraft server is currently RUNNING on this PC!' -ForegroundColor Red
    Write-Host "Run 'mcserver off' first so your world saves & syncs to Cloud cleanly before uninstalling." -ForegroundColor Yellow
    return
}

if (Test-Path -LiteralPath $ownPath) {
    try {
        $ownJson = Get-Content -Raw -LiteralPath $ownPath | ConvertFrom-Json
        $myId = if ($cfgJson -and $cfgJson.node_id) { [string]$cfgJson.node_id } else { '' }
        if ($ownJson.owner_id -and $ownJson.owner_id -eq $myId -and $ownJson.mc_state -eq 'running') {
            Write-Host ''
            Write-Host '[WARN] Local state still shows Minecraft running. Run `mcserver off` (or `mcserver sync-push`) first if you have unsynced changes.' -ForegroundColor Yellow
            if ((Read-Host 'Continue uninstall anyway? Type YES') -ne 'YES') {
                Write-Host 'Cancelled.'
                return
            }
        }
    } catch {}
}

# 2. Stop & unregister Scheduled Task + kill mc_agent.py process
Write-Host '[1/5] Stopping & removing MC-Host-Agent scheduled task...' -ForegroundColor Cyan
try {
    if (Get-ScheduledTask -TaskName 'MC-Host-Agent' -ErrorAction SilentlyContinue) {
        Stop-ScheduledTask -TaskName 'MC-Host-Agent' -ErrorAction SilentlyContinue
        Unregister-ScheduledTask -TaskName 'MC-Host-Agent' -Confirm:$false -ErrorAction SilentlyContinue
        Write-Host '[ OK  ] Removed Scheduled Task MC-Host-Agent.' -ForegroundColor Green
    }
} catch {
    Write-Host "[WARN ] Could not remove Scheduled Task: $($_.Exception.Message)" -ForegroundColor Yellow
}

try {
    Get-CimInstance Win32_Process -Filter "Name LIKE 'python%'" -ErrorAction SilentlyContinue |
        Where-Object { $_.CommandLine -and ($_.CommandLine -like '*mc_agent.py*' -or $_.CommandLine -like '*mc-host-manager*') } |
        ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }
    Start-Sleep -Seconds 1
} catch {}

# 3. Remove Windows Firewall rules (if elevated)
Write-Host '[2/5] Removing passmyworld-cli Windows Firewall rules...' -ForegroundColor Cyan
$isAdmin = ([Security.Principal.WindowsPrincipal] [Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if ($isAdmin) {
    foreach ($ruleName in @('MC-Host-Manager-Java-TCP', 'MC-Host-Manager-VoiceChat-UDP', 'MC-Host-Manager-Agent-TCP')) {
        Remove-NetFirewallRule -DisplayName $ruleName -ErrorAction SilentlyContinue
    }
    Write-Host '[ OK  ] Firewall rules removed.' -ForegroundColor Green
} else {
    Write-Host '[WARN ] Not running as Administrator; skipped removing Windows Firewall rules (safe to ignore or re-run as Admin).' -ForegroundColor Yellow
}

# 4. Clean User PATH
Write-Host '[3/5] Removing mcserver from User PATH...' -ForegroundColor Cyan
try {
    $key = Get-Item 'HKCU:\Environment'
    $old = $key.GetValue('Path', '', 'DoNotExpandEnvironmentNames')
    $parts = $old -split ';' | Where-Object { $_ -and ($_.Trim() -ne '') -and ($_.TrimEnd('\') -ne $binDir.TrimEnd('\')) -and ($_ -notmatch '\\mc-host-manager\\') }
    $new = $parts -join ';'
    if ($new -ne $old.TrimEnd(';')) {
        Set-ItemProperty -Path 'HKCU:\Environment' -Name Path -Value $new -Type ExpandString
        Write-Host '[ OK  ] Removed from User PATH.' -ForegroundColor Green
    } else {
        Write-Host '[ OK  ] User PATH already clean.' -ForegroundColor Green
    }
} catch {
    Write-Host "[WARN ] Could not update User PATH: $($_.Exception.Message)" -ForegroundColor Yellow
}

# 5. Remove mc-host-manager install/state directory & temp leftovers
Write-Host '[4/5] Deleting mc-host-manager files, pairing keys & temp cache...' -ForegroundColor Cyan
if (Test-Path -LiteralPath $installBase) {
    Remove-Item -LiteralPath $installBase -Recurse -Force -ErrorAction SilentlyContinue
    if (-not (Test-Path -LiteralPath $installBase)) {
        Write-Host "[ OK  ] Deleted: $installBase" -ForegroundColor Green
    } else {
        Write-Host "[WARN ] Some files in $installBase were locked; restart PC and delete the folder manually if needed." -ForegroundColor Yellow
    }
}

foreach ($glob in @('mc-host-manager*', 'mch-*')) {
    Get-ChildItem -Path $env:TEMP -Filter $glob -ErrorAction SilentlyContinue | ForEach-Object {
        Remove-Item -LiteralPath $_.FullName -Recurse -Force -ErrorAction SilentlyContinue
    }
}

# 6. Optional: delete SMP world & backups folder (~4+ GB)
Write-Host ''
Write-Host "[5/5] Local SMP world/backups folder check: $smpRoot" -ForegroundColor Cyan
if (Test-Path -LiteralPath $smpRoot) {
    Write-Host 'Agar sirf app hatani hai par world/backups rakhne hain toh sirf Enter dabao.' -ForegroundColor Gray
    $delWorld = Read-Host 'Delete local Minecraft server & backups folder too? Type DELETE-WORLD (or Enter to keep)'
    if ($delWorld -eq 'DELETE-WORLD') {
        Remove-Item -LiteralPath $smpRoot -Recurse -Force -ErrorAction SilentlyContinue
        if (-not (Test-Path -LiteralPath $smpRoot)) {
            Write-Host "[ OK  ] Deleted local SMP folder: $smpRoot" -ForegroundColor Green
        } else {
            Write-Host "[WARN ] Could not delete all files in $smpRoot." -ForegroundColor Yellow
        }
    } else {
        Write-Host "[ OK  ] Kept local SMP folder: $smpRoot" -ForegroundColor Green
    }
} else {
    Write-Host '[ OK  ] Local SMP folder already absent.' -ForegroundColor Green
}

Write-Host ''
Write-Host '================================================================' -ForegroundColor Green
Write-Host '  passmyworld-cli Uninstall Complete!                          ' -ForegroundColor Green
Write-Host '================================================================' -ForegroundColor Green
Write-Host '  Note: Shared tools (Java, Python, Tailscale, Playit.gg) ko touch'
Write-Host '  nahi kiya gaya hai - unhe Settings -> Apps se hata sakte ho.'
Write-Host '  Ab naya terminal kholne par `mcserver` band milega.'
