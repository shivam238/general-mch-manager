@echo off
title passmyworld-cli - Complete Uninstall ^& Cleanup
set "SELF=%~f0"
set "PMW_UNINSTALL_NOPAUSE="
for %%A in (%*) do if /i "%%~A"=="--no-pause" set "PMW_UNINSTALL_NOPAUSE=1"
powershell -NoProfile -ExecutionPolicy Bypass -Command "$t = Get-Content -Raw -Encoding UTF8 -LiteralPath $env:SELF; Invoke-Expression ($t -split ('#PS' + '_START'),2)[1]"
set "RC=%ERRORLEVEL%"
if defined PMW_UNINSTALL_NOPAUSE exit /b %RC%
echo.
pause
exit /b %RC%

#PS_START
$ErrorActionPreference = 'Stop'

$installBase = Join-Path $env:LOCALAPPDATA 'mc-host-manager'
$binDir = Join-Path $installBase 'bin'
$cfgPath = Join-Path $installBase 'cluster_config.json'
$ownPath = Join-Path $installBase 'cluster_ownership.json'

function Test-SafeDeleteDir {
    param([string]$CandidatePath)
    if ([string]::IsNullOrWhiteSpace($CandidatePath)) { return $null }
    try {
        $expanded = [Environment]::ExpandEnvironmentVariables($CandidatePath.Trim())
        $full = [System.IO.Path]::GetFullPath($expanded).TrimEnd('\', '/')
    } catch {
        return $null
    }
    if ([string]::IsNullOrWhiteSpace($full)) { return $null }
    try {
        if (Test-Path -LiteralPath $full) {
            $item = Get-Item -LiteralPath $full -Force -ErrorAction Stop
            if (($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) { return $null }
        }
    } catch { return $null }
    $root = [System.IO.Path]::GetPathRoot($full).TrimEnd('\', '/')
    if ($full -ieq $root) { return $null }
    $relParts = ($full.Substring($root.Length).TrimStart('\', '/')) -split '[\\/]' | Where-Object { $_ }
    if ($relParts.Count -lt 2) { return $null }

    $userHome = [System.IO.Path]::GetFullPath($env:USERPROFILE).TrimEnd('\', '/')
    $usersParent = (Split-Path -Parent $userHome).TrimEnd('\', '/')
    $localApp = [System.IO.Path]::GetFullPath($env:LOCALAPPDATA).TrimEnd('\', '/')
    $roamApp = [System.IO.Path]::GetFullPath($env:APPDATA).TrimEnd('\', '/')
    $baseFull = [System.IO.Path]::GetFullPath($installBase).TrimEnd('\', '/')
    $protected = @(
        $userHome,
        $usersParent,
        $localApp,
        $roamApp,
        $baseFull,
        (Join-Path $userHome 'Desktop'),
        (Join-Path $userHome 'Documents'),
        (Join-Path $userHome 'Downloads'),
        (Join-Path $userHome 'Pictures'),
        (Join-Path $userHome 'Videos'),
        (Join-Path $userHome 'Music'),
        (Join-Path $userHome 'Games'),
        ([Environment]::GetFolderPath('Desktop')),
        ([Environment]::GetFolderPath('MyDocuments')),
        ([Environment]::GetFolderPath('MyPictures')),
        ([Environment]::GetFolderPath('ApplicationData')),
        ([Environment]::GetFolderPath('LocalApplicationData')),
        ($env:OneDrive)
    )
    $protectedPrefixes = @()
    if ($env:SystemRoot) {
        $sr = [System.IO.Path]::GetFullPath($env:SystemRoot).TrimEnd('\', '/')
        $protected += $sr
        $protectedPrefixes += $sr
    }
    if ($env:ProgramFiles) {
        $pf = [System.IO.Path]::GetFullPath($env:ProgramFiles).TrimEnd('\', '/')
        $protected += $pf
        $protectedPrefixes += $pf
    }
    if (${env:ProgramFiles(x86)}) {
        $pf86 = [System.IO.Path]::GetFullPath(${env:ProgramFiles(x86)}).TrimEnd('\', '/')
        $protected += $pf86
        $protectedPrefixes += $pf86
    }
    if ($env:ProgramData) {
        $pd = [System.IO.Path]::GetFullPath($env:ProgramData).TrimEnd('\', '/')
        $protected += $pd
        $protectedPrefixes += $pd
    }
    foreach ($prot in $protected) {
        if (-not [string]::IsNullOrWhiteSpace($prot) -and $full -ieq $prot.TrimEnd('\', '/')) {
            return $null
        }
    }
    foreach ($pref in $protectedPrefixes) {
        if (-not [string]::IsNullOrWhiteSpace($pref) -and $full.StartsWith($pref + '\', [System.StringComparison]::OrdinalIgnoreCase)) {
            return $null
        }
    }
    # Block direct children of the Users directory (e.g., C:\Users\SomeOtherUser)
    $fullParent = (Split-Path -Parent $full)
    if (-not [string]::IsNullOrWhiteSpace($usersParent) -and -not [string]::IsNullOrWhiteSpace($fullParent) -and $fullParent.TrimEnd('\', '/') -ieq $usersParent) {
        return $null
    }
    return $full
}

$cfgFiles = @()
if (Test-Path -LiteralPath $cfgPath) { $cfgFiles += $cfgPath }
$profilesDir = Join-Path $installBase 'profiles'
if (Test-Path -LiteralPath $profilesDir) {
    Get-ChildItem -LiteralPath $profilesDir -Directory -ErrorAction SilentlyContinue | ForEach-Object {
        $pcf = Join-Path $_.FullName 'cluster_config.json'
        if (Test-Path -LiteralPath $pcf) { $cfgFiles += $pcf }
    }
}

$cfgJson = $null
$mcPorts = New-Object System.Collections.Generic.HashSet[int]
[void]$mcPorts.Add(25565)
$extraJarPatterns = New-Object System.Collections.Generic.List[string]
$rawServerCandidates = New-Object System.Collections.Generic.List[string]
$rawBackupCandidates = New-Object System.Collections.Generic.List[string]

foreach ($cf in $cfgFiles) {
    try {
        $obj = Get-Content -Raw -Encoding UTF8 -LiteralPath $cf | ConvertFrom-Json
        if ($cf -ieq $cfgPath -or $null -eq $cfgJson) { $cfgJson = $obj }
        if ($obj.mc_port) {
            try { [void]$mcPorts.Add([int]$obj.mc_port) } catch {}
        }
        if ($obj.server_jar) {
            $ej = [string]$obj.server_jar
            if (-not [string]::IsNullOrWhiteSpace($ej)) {
                $esc = [regex]::Escape($ej.Trim())
                if (-not $extraJarPatterns.Contains($esc)) { $extraJarPatterns.Add($esc) }
            }
        }
        if ($obj.server_dir) { $rawServerCandidates.Add([string]$obj.server_dir) }
        if ($obj.backups_dir) { $rawBackupCandidates.Add([string]$obj.backups_dir) }
    } catch {}
}

if ($rawServerCandidates.Count -eq 0 -and $rawBackupCandidates.Count -eq 0) {
    $defaultSmpRoot = Join-Path $env:USERPROFILE 'Games\minecraft\my_mc_server'
    $rawServerCandidates.Add((Join-Path $defaultSmpRoot 'server'))
    $rawBackupCandidates.Add((Join-Path $defaultSmpRoot 'backups'))
}

$safeServerDirs = New-Object System.Collections.Generic.List[string]
$safeBackupDirs = New-Object System.Collections.Generic.List[string]
$unsafeSkipped = New-Object System.Collections.Generic.List[string]
$seenSrv = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
$seenBkp = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
foreach ($cand in $rawServerCandidates) {
    $safe = Test-SafeDeleteDir -CandidatePath $cand
    if ($null -eq $safe) {
        if (-not [string]::IsNullOrWhiteSpace($cand)) { $unsafeSkipped.Add($cand) }
        continue
    }
    if ((Test-Path -LiteralPath $safe) -and $seenSrv.Add($safe)) {
        $safeServerDirs.Add($safe)
    }
}
foreach ($cand in $rawBackupCandidates) {
    $safe = Test-SafeDeleteDir -CandidatePath $cand
    if ($null -eq $safe) {
        if (-not [string]::IsNullOrWhiteSpace($cand)) { $unsafeSkipped.Add($cand) }
        continue
    }
    if ((Test-Path -LiteralPath $safe) -and $seenBkp.Add($safe)) {
        $safeBackupDirs.Add($safe)
    }
}

Write-Host ''
Write-Host '================================================================' -ForegroundColor Yellow
Write-Host '  passmyworld-cli - Complete Windows Uninstall & Cleanup         ' -ForegroundColor Yellow
Write-Host '================================================================' -ForegroundColor Yellow
Write-Host 'This will remove:' -ForegroundColor White
Write-Host '  - MC-Host-Agent background task(s) & running agent process'
Write-Host "  - $installBase (mcserver CLI, config, secret tokens, portable Python)"
Write-Host '  - User PATH entry + Windows Firewall rules (if Admin)'
Write-Host '  - Temp setup/sync leftover files'
Write-Host ''
if ((Read-Host 'Type YES to uninstall passmyworld-cli') -ne 'YES') {
    Write-Host 'Cancelled.'
    return
}

# 1. Safety guard: block if ANY configured Minecraft port or server process is still running locally
$mcPortOpen = $false
try {
    foreach ($pt in $mcPorts) {
        $conns = Get-NetTCPConnection -LocalPort $pt -State Listen -ErrorAction SilentlyContinue
        foreach ($conn in $conns) {
            $ownerProc = Get-CimInstance Win32_Process -Filter "ProcessId=$($conn.OwningProcess)" -ErrorAction SilentlyContinue
            if ($ownerProc -and ([string]$ownerProc.CommandLine) -match 'mc_agent\.py') { continue }
            $mcPortOpen = $true
            break
        }
        if ($mcPortOpen) { break }
    }
} catch {}

$jarPat = 'fabric-server-launch\.jar|quilt-server-launch\.jar|cardboard-server|paper.*\.jar|purpur.*\.jar|folia.*\.jar|pufferfish.*\.jar|leaves.*\.jar|leaf.*\.jar|quilt.*\.jar|forge.*\.jar|neoforge.*\.jar|mohist.*\.jar|arclight.*\.jar|catserver.*\.jar|magma.*\.jar|banner.*\.jar|sponge.*\.jar|spigot.*\.jar|minecraft_server.*\.jar|server\.jar'
if ($extraJarPatterns.Count -gt 0) {
    $jarPat = "$jarPat|$($extraJarPatterns -join '|')"
}
$jarRegex = "-jar\s+.*($jarPat)|(?:win_args|user_jvm_args)\.txt"

$javaRunning = $false
try {
    $javaRunning = [bool](Get-CimInstance Win32_Process -Filter "Name LIKE 'java%'" -ErrorAction SilentlyContinue |
        Where-Object { $_.CommandLine -and ($_.CommandLine -match $jarRegex) })
} catch {}

if ($mcPortOpen -or $javaRunning) {
    Write-Host ''
    Write-Host '[FAIL] Minecraft server is currently RUNNING on this PC!' -ForegroundColor Red
    Write-Host "Run 'mcserver off' first so your world saves & syncs to Cloud cleanly before uninstalling." -ForegroundColor Yellow
    exit 1
}

$pausedProfiles = New-Object System.Collections.Generic.List[string]
$ownCandidates = @($ownPath)
if (Test-Path -LiteralPath $profilesDir) {
    Get-ChildItem -LiteralPath $profilesDir -Directory -ErrorAction SilentlyContinue | ForEach-Object {
        $ownCandidates += (Join-Path $_.FullName 'cluster_ownership.json')
    }
}
foreach ($op in $ownCandidates) {
    if (Test-Path -LiteralPath $op) {
        try {
            $oj = Get-Content -Raw -Encoding UTF8 -LiteralPath $op | ConvertFrom-Json
            if ($oj.mc_state -eq 'paused') {
                $pLabel = if ($op -like '*\profiles\*') { Split-Path -Leaf (Split-Path -Parent $op) } else { 'default' }
                $pausedProfiles.Add($pLabel)
            }
        } catch {}
    }
}
if ($pausedProfiles.Count -gt 0) {
    Write-Host ''
    Write-Host "[FAIL] Server is currently PAUSED with providers active ($($pausedProfiles -join ', '))!" -ForegroundColor Red
    Write-Host "Run 'mcserver off' first before uninstalling." -ForegroundColor Yellow
    exit 1
}

foreach ($op in $ownCandidates) {
    if (Test-Path -LiteralPath $op) {
        try {
            $ownJson = Get-Content -Raw -Encoding UTF8 -LiteralPath $op | ConvertFrom-Json
            $profDir = Split-Path -Parent $op
            $profCfgPath = Join-Path $profDir 'cluster_config.json'
            $profCfg = if (Test-Path -LiteralPath $profCfgPath) { Get-Content -Raw -Encoding UTF8 -LiteralPath $profCfgPath | ConvertFrom-Json } else { $cfgJson }
            $myId = if ($profCfg -and $profCfg.node_id) { [string]$profCfg.node_id } else { '' }
            if ($ownJson.owner_id -and $ownJson.owner_id -eq $myId -and $ownJson.mc_state -eq 'running') {
                $pLabel = if ($op -like '*\profiles\*') { Split-Path -Leaf $profDir } else { 'default' }
                Write-Host ''
                Write-Host "[WARN] Profile '$pLabel' state still shows Minecraft running. Run 'mcserver off' (or 'mcserver sync-push') first if you have unsynced changes." -ForegroundColor Yellow
                if ((Read-Host 'Continue uninstall anyway? Type YES') -ne 'YES') {
                    Write-Host 'Cancelled.'
                    return
                }
                break
            }
        } catch {}
    }
}

# 2. Stop & unregister Scheduled Tasks + kill mc_agent.py process
Write-Host '[1/5] Stopping & removing MC-Host-Agent scheduled task(s)...' -ForegroundColor Cyan
try {
    $agentTasks = Get-ScheduledTask -ErrorAction SilentlyContinue | Where-Object { $_.TaskName -eq 'MC-Host-Agent' -or $_.TaskName -like 'MC-Host-Agent-*' }
    foreach ($tk in $agentTasks) {
        Stop-ScheduledTask -TaskName $tk.TaskName -ErrorAction SilentlyContinue
        Unregister-ScheduledTask -TaskName $tk.TaskName -Confirm:$false -ErrorAction SilentlyContinue
        Write-Host "[ OK  ] Removed Scheduled Task $($tk.TaskName)." -ForegroundColor Green
    }
} catch {
    Write-Host "[WARN ] Could not remove Scheduled Task: $($_.Exception.Message)" -ForegroundColor Yellow
}

try {
    $scopedBase = [System.IO.Path]::GetFullPath($installBase).TrimEnd('\')
    Get-CimInstance Win32_Process -Filter "Name LIKE 'python%'" -ErrorAction SilentlyContinue |
        Where-Object { $_.CommandLine -and ($_.CommandLine.IndexOf('mc_agent.py', [System.StringComparison]::OrdinalIgnoreCase) -ge 0) -and ($_.CommandLine.IndexOf($scopedBase, [System.StringComparison]::OrdinalIgnoreCase) -ge 0) } |
        ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }
    Start-Sleep -Seconds 1
} catch {}

# 3. Remove Windows Firewall rules (if elevated)
Write-Host '[2/5] Removing passmyworld-cli Windows Firewall rules...' -ForegroundColor Cyan
$isAdmin = ([Security.Principal.WindowsPrincipal] [Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if ($isAdmin) {
    Get-NetFirewallRule -ErrorAction SilentlyContinue |
        Where-Object { $_.DisplayName -like 'MC-Host-Manager-*' } |
        Remove-NetFirewallRule -ErrorAction SilentlyContinue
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
try {
    $progDir = [Environment]::GetFolderPath('Programs')
    if ($progDir) {
        $lnkPath = Join-Path $progDir 'PassMyWorld.lnk'
        if (Test-Path -LiteralPath $lnkPath) { Remove-Item -LiteralPath $lnkPath -Force -ErrorAction SilentlyContinue }
    }
} catch {}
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

# 6. Optional: delete ONLY explicit server_dir & backups_dir paths (never parent smp_root)
Write-Host ''
foreach ($u in $unsafeSkipped) {
    Write-Host "[WARN ] Refusing unsafe DELETE-WORLD target (parent/system dir protected): $u" -ForegroundColor Yellow
}
Write-Host '[5/5] Local Minecraft server & backup directories check:' -ForegroundColor Cyan
if ($safeServerDirs.Count -gt 0 -or $safeBackupDirs.Count -gt 0) {
    foreach ($d in $safeServerDirs) {
        Write-Host "  - Server folder: $d"
    }
    foreach ($d in $safeBackupDirs) {
        Write-Host "  - Backup archives in: $d (unrelated files preserved)"
    }
    Write-Host 'Press Enter to keep your world/backups, or type DELETE-WORLD to permanently delete ONLY the listed server folder(s) and passmyworld-cli backup archives.' -ForegroundColor Gray
    $delWorld = Read-Host 'Delete ONLY the listed server folder(s) & tool backup archives? Type DELETE-WORLD (or Enter to keep)'
    if ($delWorld -eq 'DELETE-WORLD') {
        foreach ($d in $safeServerDirs) {
            Remove-Item -LiteralPath $d -Recurse -Force -ErrorAction SilentlyContinue
            if (-not (Test-Path -LiteralPath $d)) {
                Write-Host "[ OK  ] Deleted server folder: $d" -ForegroundColor Green
            } else {
                Write-Host "[WARN ] Could not delete all files in $d." -ForegroundColor Yellow
            }
        }
        $archivePatterns = @(
            'minecraft-server-*.tar.gz', 'minecraft-server-*.tar.gz.sha256',
            'diff-backup-*.tar.gz', 'diff-backup-*.tar.gz.sha256',
            'pre-sync-delta-*.tar.gz', 'pre-sync-delta-*.tar.gz.sha256',
            'backup_*.zip', 'backup_*.zip.sha256',
            '.minecraft-server-*.index.json'
        )
        foreach ($d in $safeBackupDirs) {
            if (Test-Path -LiteralPath $d) {
                foreach ($pat in $archivePatterns) {
                    Get-ChildItem -LiteralPath $d -Filter $pat -Force -ErrorAction SilentlyContinue | ForEach-Object {
                        Remove-Item -LiteralPath $_.FullName -Force -ErrorAction SilentlyContinue
                    }
                }
                Get-ChildItem -LiteralPath $d -Filter '.mcserver-*' -Force -ErrorAction SilentlyContinue | ForEach-Object {
                    Remove-Item -LiteralPath $_.FullName -Recurse -Force -ErrorAction SilentlyContinue
                }
                $remaining = @(Get-ChildItem -LiteralPath $d -Force -ErrorAction SilentlyContinue)
                if ($remaining.Count -eq 0) {
                    Remove-Item -LiteralPath $d -Force -ErrorAction SilentlyContinue
                    Write-Host "[ OK  ] Deleted backup folder: $d" -ForegroundColor Green
                } else {
                    Write-Host "[ OK  ] Deleted passmyworld-cli archives in $d (unrelated files preserved)." -ForegroundColor Green
                }
            }
        }
    } else {
        Write-Host '[ OK  ] Kept all local Minecraft server & backups folders.' -ForegroundColor Green
    }
} else {
    Write-Host '[ OK  ] No removable local Minecraft server/backups folders found.' -ForegroundColor Green
}

Write-Host ''
Write-Host '================================================================' -ForegroundColor Green
Write-Host '  passmyworld-cli Uninstall Complete!                          ' -ForegroundColor Green
Write-Host '================================================================' -ForegroundColor Green
Write-Host '  Note: Shared tools (Java, Python, Tailscale, Playit.gg) were not modified'
Write-Host '  - you can remove them anytime from Settings -> Apps.'
Write-Host '  Open a new terminal to verify `mcserver` has been removed.'
