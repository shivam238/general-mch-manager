@echo off
title passmyworld-cli - 1-Click Installer ^& Updater
set "SELF=%~f0"
set "MCH_UPDATE_ARGS=%*"
for %%A in (%*) do if /i "%%~A"=="--no-pause" set "MCH_UPDATE_NOPAUSE=1"
powershell -NoProfile -ExecutionPolicy Bypass -Command "$t = Get-Content -Raw -Encoding UTF8 -LiteralPath $env:SELF; $code = ($t -split ('#PS' + '_START'), 2)[1]; & ([scriptblock]::Create($code))"
set "RC=%ERRORLEVEL%"
if /i "%MCH_UPDATE_NOPAUSE%"=="1" exit /b %RC%
echo.
pause
exit /b %RC%

#PS_START
$ErrorActionPreference = 'Stop'

function Write-Step([string]$msg) { Write-Host "[STEP] $msg" -ForegroundColor Cyan }
function Write-Ok([string]$msg)   { Write-Host "[ OK ] $msg" -ForegroundColor Green }
function Write-Warn([string]$msg) { Write-Host "[WARN] $msg" -ForegroundColor Yellow }
function Write-Err([string]$msg)  { Write-Host "[FAIL] $msg" -ForegroundColor Red }

$rawArgs = @()
if ($env:MCH_UPDATE_ARGS) {
    $rawArgs = [regex]::Matches($env:MCH_UPDATE_ARGS, '(".*?"|[^=\s]+=".*?"|\S+)') | ForEach-Object { $_.Value }
}

$branch = if ($env:MCH_UPDATE_BRANCH) { $env:MCH_UPDATE_BRANCH } else { 'main' }
$githubRepo = if ($env:MCH_GITHUB_REPO) { $env:MCH_GITHUB_REPO } else { 'shivam238/passmyworld-cli' }
$sourceOverride = if ($env:MCH_UPDATE_SOURCE) { $env:MCH_UPDATE_SOURCE } else { '' }
$noRestart = $false
$forceInstall = $false
$noElevate = $false
$installArgs = New-Object System.Collections.Generic.List[string]

for ($i = 0; $i -lt $rawArgs.Count; $i++) {
    $tok = $rawArgs[$i].Trim('"')
    switch -Regex ($tok) {
        '^--branch$'     {
            if ($i + 1 -ge $rawArgs.Count) { Write-Err 'Missing value for --branch'; exit 1 }
            $branch = $rawArgs[++$i].Trim('"')
            if ([string]::IsNullOrWhiteSpace($branch)) { Write-Err 'Empty value for --branch'; exit 1 }
        }
        '^--branch=(.*)$' {
            $branch = $Matches[1].Trim('"')
            if ([string]::IsNullOrWhiteSpace($branch)) { Write-Err 'Empty value for --branch'; exit 1 }
        }
        '^--source$'     {
            if ($i + 1 -ge $rawArgs.Count) { Write-Err 'Missing value for --source'; exit 1 }
            $sourceOverride = $rawArgs[++$i].Trim('"')
            if ([string]::IsNullOrWhiteSpace($sourceOverride)) { Write-Err 'Empty value for --source'; exit 1 }
        }
        '^--source=(.*)$' {
            $sourceOverride = $Matches[1].Trim('"')
            if ([string]::IsNullOrWhiteSpace($sourceOverride)) { Write-Err 'Empty value for --source'; exit 1 }
        }
        '^--no-restart$' { $noRestart = $true }
        '^--install$'    { $forceInstall = $true }
        '^--no-elevate$' { $noElevate = $true }
        '^--no-pause$'   { $env:MCH_UPDATE_NOPAUSE = '1' }
        '^(-SkipWizard|-NonInteractive|--skip-wizard|--non-interactive)$' {
            $noElevate = $true
            if ($tok -ieq '--skip-wizard') { $installArgs.Add('-SkipWizard') }
            elseif ($tok -ieq '--non-interactive') { $installArgs.Add('-NonInteractive') }
            else { $installArgs.Add($tok) }
        }
        default          { $installArgs.Add($tok) }
    }
}
if ($branch -notmatch '^[A-Za-z0-9._/-]+$' -or $branch.Contains('..') -or $branch.Contains('//') -or $branch.StartsWith('-') -or $branch.StartsWith('/') -or $branch.EndsWith('/') -or $branch.EndsWith('.lock')) {
    Write-Err "Invalid branch name: $branch"
    exit 1
}

$installBase = Join-Path $env:LOCALAPPDATA 'mc-host-manager'
$repoLink    = Join-Path $installBase 'repo'
$binDir      = Join-Path $installBase 'bin'
$scriptsDir  = Join-Path $installBase 'scripts'
$pyPathFile  = Join-Path $installBase 'python_path.txt'
$scriptDir   = Split-Path -Parent $env:SELF

$hasState = (Test-Path -LiteralPath (Join-Path $installBase 'cluster_config.json')) -or (Test-Path -LiteralPath (Join-Path $installBase 'profiles'))
$alreadyInstalled = (-not $forceInstall) -and $hasState

Write-Host ''
Write-Host '==========================================================' -ForegroundColor White
if ($alreadyInstalled) {
    Write-Host '  passmyworld-cli - Windows Updater' -ForegroundColor White
} else {
    Write-Host '  passmyworld-cli - Windows 1-Click Installer' -ForegroundColor White
}
Write-Host '==========================================================' -ForegroundColor White
Write-Host ''

# On fresh install, offer one UAC elevation prompt so Firewall, Tailscale & Scheduled Task succeed cleanly
$isAdmin = ([Security.Principal.WindowsPrincipal] [Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $alreadyInstalled -and -not $isAdmin -and -not $noElevate -and [Environment]::UserInteractive) {
    $ans = Read-Host 'Run first-time Windows setup as Administrator? [Y/n] (recommended for Firewall, Tailscale & clock sync)'
    if ([string]::IsNullOrWhiteSpace($ans) -or $ans -match '^[Yy]') {
        try {
            if ($branch -notmatch '^[A-Za-z0-9._/-]+$' -or $branch.Contains('..') -or $branch.Contains('//') -or $branch.StartsWith('-') -or $branch.StartsWith('/') -or $branch.EndsWith('/') -or $branch.EndsWith('.lock')) { Write-Err "Invalid branch name: $branch"; exit 1 }
            $safeElevArgs = New-Object System.Collections.Generic.List[string]
            $safeElevArgs.Add('--no-elevate')
            if ($branch -ne 'main') { $safeElevArgs.Add('--branch'); $safeElevArgs.Add($branch) }
            if ($noRestart) { $safeElevArgs.Add('--no-restart') }
            if ($forceInstall) { $safeElevArgs.Add('--install') }
            if ($env:MCH_UPDATE_NOPAUSE -eq '1') { $safeElevArgs.Add('--no-pause') }
            foreach ($ia in $installArgs) { if ($ia -match '^[-A-Za-z0-9._]+$') { $safeElevArgs.Add($ia) } }
            $resolvedSource = $sourceOverride
            if (-not [string]::IsNullOrWhiteSpace($resolvedSource)) {
                try {
                    $rp = Resolve-Path -LiteralPath $resolvedSource -ErrorAction Stop
                    if ($rp -and $rp.ProviderPath) { $resolvedSource = $rp.ProviderPath }
                } catch {}
            }
            $srcEsc = $resolvedSource.Replace("'", "''")
            $psCmd = "& { `$env:SELF = '$($env:SELF.Replace("'", "''"))'; `$env:MCH_UPDATE_ARGS = '$((($safeElevArgs -join ' ')).Replace("'", "''"))'; `$env:MCH_UPDATE_SOURCE = '$srcEsc'; `$t = Get-Content -Raw -Encoding UTF8 -LiteralPath `$env:SELF; `$c = (`$t -split ('#PS' + '_START'), 2)[1]; & ([scriptblock]::Create(`$c)) }"
            $enc = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($psCmd))
            $p = Start-Process -FilePath 'powershell.exe' -ArgumentList @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-EncodedCommand', $enc) -Verb RunAs -Wait -PassThru
            exit $p.ExitCode
        } catch {
            Write-Warn 'Continuing in standard user mode (some firewall/system steps may be skipped).'
        }
    }
}

# 1. Safety guard: ALWAYS refuse while any configured Minecraft server or port is running (even with --install)
$mcPorts = New-Object System.Collections.Generic.HashSet[int]
[void]$mcPorts.Add(25565)
$jarPatterns = New-Object System.Collections.Generic.List[string]
foreach ($basePat in @('fabric-server-launch', 'quilt-server-launch', 'cardboard-server', 'paper', 'purpur', 'folia', 'pufferfish', 'leaves', 'leaf', 'quilt', 'forge', 'neoforge', 'mohist', 'arclight', 'catserver', 'magma', 'banner', 'sponge', 'spigot', 'minecraft_server', 'server\.jar')) {
    $jarPatterns.Add($basePat)
}
$cfgCandidates = @((Join-Path $installBase 'cluster_config.json'))
$profRoot = Join-Path $installBase 'profiles'
if (Test-Path -LiteralPath $profRoot) {
    Get-ChildItem -LiteralPath $profRoot -Directory -ErrorAction SilentlyContinue | ForEach-Object {
        $cfgCandidates += (Join-Path $_.FullName 'cluster_config.json')
    }
}
foreach ($cp in $cfgCandidates) {
    if (Test-Path -LiteralPath $cp) {
        try {
            $cj = Get-Content -Raw -Encoding UTF8 -LiteralPath $cp | ConvertFrom-Json
            if ($cj.mc_port) { [void]$mcPorts.Add([int]$cj.mc_port) }
            if ($cj.server_jar) { $jarPatterns.Add([regex]::Escape([string]$cj.server_jar)) }
        } catch {}
    }
}
$jarRegex = ($jarPatterns | Select-Object -Unique) -join '|'
$jarRegex = "-jar\s+.*($jarRegex)|(?:win_args|unix_args|user_jvm_args)\.txt"

$portOpen = $false
foreach ($pt in $mcPorts) {
    try {
        $conns = Get-NetTCPConnection -LocalPort $pt -State Listen -ErrorAction SilentlyContinue
        foreach ($conn in $conns) {
            $ownerProc = Get-CimInstance Win32_Process -Filter "ProcessId=$($conn.OwningProcess)" -ErrorAction SilentlyContinue
            if ($ownerProc -and ([string]$ownerProc.CommandLine) -match 'mc_agent\.py') { continue }
            $portOpen = $true
            break
        }
        if ($portOpen) { break }
    } catch {}
}
$javaRunning = $false
try {
    $javaRunning = [bool](Get-CimInstance Win32_Process -Filter "Name LIKE 'java%'" -ErrorAction SilentlyContinue |
        Where-Object { $_.CommandLine -and ($_.CommandLine -match $jarRegex) })
} catch {}

if ($portOpen -or $javaRunning) {
    Write-Err 'Minecraft server is currently RUNNING on this PC!'
    Write-Host "Run 'mcserver off' first so your world saves & syncs cleanly before continuing." -ForegroundColor Yellow
    exit 1
}

$pausedProfiles = New-Object System.Collections.Generic.List[string]
$ownCandidates = @((Join-Path $installBase 'cluster_ownership.json'))
if (Test-Path -LiteralPath $profRoot) {
    Get-ChildItem -LiteralPath $profRoot -Directory -ErrorAction SilentlyContinue | ForEach-Object {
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
    Write-Err "Server is currently PAUSED with providers active ($($pausedProfiles -join ', '))!"
    Write-Host "Run 'mcserver off' first to stop remaining providers and sync before updating." -ForegroundColor Yellow
    exit 1
}

# 2. Fetch or locate latest source in verified temp staging dir
$tmpStage = Join-Path ([System.IO.Path]::GetTempPath()) ("mch-update-" + [guid]::NewGuid().ToString('N').Substring(0, 8))
New-Item -ItemType Directory -Force -Path $tmpStage | Out-Null
$stagedSrc = ''
$commitLabel = ''
$commitFullSha = ''
$agentStoppedForUpdate = $false
$swap = @{ Pending = $false }
$runningExtraProfiles = New-Object System.Collections.Generic.List[string]
$pythonExe = ''

function Get-LocalPythonPath {
    if (Test-Path -LiteralPath $pyPathFile) {
        $cand = (Get-Content -Raw -Encoding UTF8 -LiteralPath $pyPathFile).Trim()
        if ($cand -and (Test-Path -LiteralPath $cand)) { return $cand }
    }
    $cmdPy = Get-Command python -ErrorAction SilentlyContinue
    if ($cmdPy) { return $cmdPy.Source }
    return ''
}

try {
    $hasGit = [bool](Get-Command git -ErrorAction SilentlyContinue)

    if ($sourceOverride) {
        if (Test-Path -LiteralPath $sourceOverride -PathType Container) {
            Write-Step "Using local source directory: $sourceOverride"
            $stagedSrc = Join-Path $tmpStage 'src'
            New-Item -ItemType Directory -Force -Path $stagedSrc | Out-Null
            Get-ChildItem -LiteralPath $sourceOverride -Force | ForEach-Object { Copy-Item -LiteralPath $_.FullName -Destination (Join-Path $stagedSrc $_.Name) -Recurse -Force }
        } elseif (Test-Path -LiteralPath $sourceOverride -PathType Leaf) {
            Write-Step "Extracting local archive: $sourceOverride"
            $extDir = Join-Path $tmpStage 'ext'
            New-Item -ItemType Directory -Force -Path $extDir | Out-Null
            if ($sourceOverride.ToLower().EndsWith('.zip')) {
                Expand-Archive -LiteralPath $sourceOverride -DestinationPath $extDir -Force
            } elseif (Get-Command tar.exe -ErrorAction SilentlyContinue) {
                & tar.exe -xf $sourceOverride -C $extDir
                if ($LASTEXITCODE -ne 0) { throw "Failed to extract '$sourceOverride'." }
            } else {
                throw "Unsupported archive format for '$sourceOverride'."
            }
            if (Test-Path -LiteralPath (Join-Path $extDir 'mc_cli.py')) {
                $stagedSrc = $extDir
            } else {
                $hit = Get-ChildItem -LiteralPath $extDir -Directory | Where-Object { Test-Path (Join-Path $_.FullName 'mc_cli.py') } | Select-Object -First 1
                if ($hit) { $stagedSrc = $hit.FullName }
            }
        } else {
            throw "Source path not found: $sourceOverride"
        }
    } elseif ($hasGit -and (Test-Path -LiteralPath (Join-Path $scriptDir '.git'))) {
        Write-Step "Pulling latest '$branch' via git in '$scriptDir'..."
        $prevPref = $ErrorActionPreference
        $ErrorActionPreference = 'Continue'
        try {
            & git -C $scriptDir pull --ff-only -- origin $branch 2>$null
            $pullRc = $LASTEXITCODE
            if ($pullRc -eq 0) {
                $revOut = & git -C $scriptDir rev-parse --short HEAD 2>$null
                if ($LASTEXITCODE -eq 0 -and $revOut) { $commitLabel = "$revOut".Trim() }
                $stagedSrc = $scriptDir
            }
        } catch {
        } finally {
            $ErrorActionPreference = $prevPref
        }
    }

    if (-not $stagedSrc) {
        $zipUrl = "https://github.com/$githubRepo/archive/refs/heads/$branch.zip"
        $zipPath = Join-Path $tmpStage 'main.zip'
        $extDir = Join-Path $tmpStage 'ext'
        Write-Step "Downloading latest '$branch' from GitHub (no git required)..."
        try { [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12 } catch {}
        Invoke-WebRequest -Uri $zipUrl -OutFile $zipPath -UseBasicParsing -TimeoutSec 60
        Write-Step 'Extracting package...'
        Expand-Archive -LiteralPath $zipPath -DestinationPath $extDir -Force
        if (Test-Path -LiteralPath (Join-Path $extDir 'mc_cli.py')) {
            $stagedSrc = $extDir
        } else {
            $hit = Get-ChildItem -LiteralPath $extDir -Directory | Where-Object { Test-Path (Join-Path $_.FullName 'mc_cli.py') } | Select-Object -First 1
            if ($hit) { $stagedSrc = $hit.FullName }
        }
    }

    if (
        -not $stagedSrc -or
        -not (Test-Path -LiteralPath (Join-Path $stagedSrc 'mc_cli.py')) -or
        -not (Test-Path -LiteralPath (Join-Path $stagedSrc 'mc_agent.py')) -or
        -not (Test-Path -LiteralPath (Join-Path $stagedSrc 'utils\cluster_state.py'))
    ) {
        throw 'Downloaded package is missing required passmyworld-cli files.'
    }

    # 3A. Fresh install mode: run windows\install-windows.ps1 interactively
    if (-not $alreadyInstalled) {
        $instPs1 = Join-Path $stagedSrc 'windows\install-windows.ps1'
        if (-not (Test-Path -LiteralPath $instPs1)) {
            throw 'Missing windows\install-windows.ps1 in downloaded package.'
        }
        Write-Step 'Fresh PC detected - launching Windows installer + Setup Wizard...'
        & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $instPs1 @installArgs
        $instRc = $LASTEXITCODE
        if ($instRc -eq 0) {
            Write-Host ''
            Write-Ok 'Keep this .bat file! Double-click it anytime later to update without re-installing.'
        }
        exit $instRc
    }

    # 3B. Existing install update mode: snapshot extra running profile agents, stop, pre-check, atomic swap, keep .bak until agent restarts
    $pythonExe = Get-LocalPythonPath
    if (-not $noRestart) {
        $activeFile = Join-Path $installBase 'active_profile.txt'
        $activeSlug = if (Test-Path -LiteralPath $activeFile) { (Get-Content -Raw -Encoding UTF8 -LiteralPath $activeFile).Trim() } else { '' }
        if (Test-Path -LiteralPath $profRoot) {
            Get-ChildItem -LiteralPath $profRoot -Directory -ErrorAction SilentlyContinue | ForEach-Object {
                $pSlug = $_.Name
                $pCfgPath = Join-Path $_.FullName 'cluster_config.json'
                if ($pSlug -and ($pSlug -ne $activeSlug) -and (Test-Path -LiteralPath $pCfgPath)) {
                    try {
                        $pCfg = Get-Content -Raw -Encoding UTF8 -LiteralPath $pCfgPath | ConvertFrom-Json
                        $pPort = [int]$pCfg.agent_port
                        if ($pPort -gt 0) {
                            $rPing = Invoke-WebRequest -Uri "http://127.0.0.1:$pPort/v1/cluster/ping" -TimeoutSec 1 -UseBasicParsing -ErrorAction Stop
                            if ($rPing.StatusCode -eq 200) { $runningExtraProfiles.Add($pSlug) }
                        }
                    } catch {}
                }
            }
        }
        Write-Step 'Stopping local background agent for file swap...'
        $agentStoppedForUpdate = $true
        try {
            $scopedBase = [System.IO.Path]::GetFullPath($installBase).TrimEnd('\')
            Get-CimInstance Win32_Process -Filter "Name LIKE 'python%'" -ErrorAction SilentlyContinue |
                Where-Object { $_.CommandLine -and ($_.CommandLine.IndexOf('mc_agent.py', [System.StringComparison]::OrdinalIgnoreCase) -ge 0) -and ($_.CommandLine.IndexOf($scopedBase, [System.StringComparison]::OrdinalIgnoreCase) -ge 0) } |
                ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }
        } catch {}
        Start-Sleep -Milliseconds 400
    }

    $normStaged = [System.IO.Path]::GetFullPath($stagedSrc).TrimEnd('\')
    $normRepo   = [System.IO.Path]::GetFullPath($repoLink).TrimEnd('\')

    function Test-StagedPython([string]$dirPath) {
        if (-not $pythonExe) { return $true }
        $pyCheck = @"
import py_compile, sys
from pathlib import Path
root = Path(sys.argv[1])
targets = [root / 'mc_cli.py', root / 'mc_agent.py', root / 'setup_wizard.py']
u = root / 'utils'
if u.is_dir():
    targets.extend(sorted(u.glob('*.py')))
for t in targets:
    if t.is_file():
        py_compile.compile(str(t), doraise=True)
"@
        $prevPref = $ErrorActionPreference
        $ErrorActionPreference = 'Continue'
        & $pythonExe -c $pyCheck $dirPath
        $ok = ($LASTEXITCODE -eq 0)
        $ErrorActionPreference = $prevPref
        return $ok
    }

    function Invoke-AtomicRepoSwap([string]$srcPath) {
        $repoNew = "$repoLink.new"
        $repoBak = "$repoLink.bak"
        if (Test-Path -LiteralPath $repoNew) { Remove-Item -LiteralPath $repoNew -Force -Recurse -ErrorAction SilentlyContinue }
        if (Test-Path -LiteralPath $repoBak) { Remove-Item -LiteralPath $repoBak -Force -Recurse -ErrorAction SilentlyContinue }
        New-Item -ItemType Directory -Force -Path $repoNew | Out-Null
        Get-ChildItem -LiteralPath $srcPath -Force | Where-Object { $_.Name -ne '.git' } | ForEach-Object {
            Copy-Item -LiteralPath $_.FullName -Destination (Join-Path $repoNew $_.Name) -Recurse -Force
        }
        if (-not (Test-Path -LiteralPath (Join-Path $repoNew 'mc_cli.py')) -or -not (Test-Path -LiteralPath (Join-Path $repoNew 'utils\cluster_state.py'))) {
            Remove-Item -LiteralPath $repoNew -Force -Recurse -ErrorAction SilentlyContinue
            throw 'Staged repo copy failed verification; existing installation untouched.'
        }
        if (-not (Test-StagedPython $repoNew)) {
            Remove-Item -LiteralPath $repoNew -Force -Recurse -ErrorAction SilentlyContinue
            throw 'Staged Python syntax check failed; existing installation untouched.'
        }
        if (Test-Path -LiteralPath $repoLink) {
            Move-Item -LiteralPath $repoLink -Destination $repoBak -Force
            $swap.Pending = $true
        }
        try {
            Move-Item -LiteralPath $repoNew -Destination $repoLink -Force
        } catch {
            if ((Test-Path -LiteralPath $repoBak) -and -not (Test-Path -LiteralPath $repoLink)) {
                Move-Item -LiteralPath $repoBak -Destination $repoLink -Force -ErrorAction SilentlyContinue
            }
            $swap.Pending = $false
            throw
        }
    }

    if ($normStaged -ne $normRepo) {
        Write-Step "Updating installed repo atomically at '$repoLink'..."
        if ((Test-Path -LiteralPath (Join-Path $repoLink '.git')) -and $hasGit -and -not $sourceOverride) {
            if ($branch -notmatch '^[A-Za-z0-9._/-]+$' -or $branch.Contains('..') -or $branch.Contains('//') -or $branch.StartsWith('-') -or $branch.StartsWith('/') -or $branch.EndsWith('/') -or $branch.EndsWith('.lock')) {
                throw "Invalid branch name: $branch"
            }
            $repoBak = "$repoLink.bak"
            if (Test-Path -LiteralPath $repoBak) { Remove-Item -LiteralPath $repoBak -Force -Recurse -ErrorAction SilentlyContinue }
            Copy-Item -LiteralPath $repoLink -Destination $repoBak -Recurse -Force
            $swap.Pending = $true
            $prevPref = $ErrorActionPreference
            $ErrorActionPreference = 'Continue'
            $pullRc = 1
            try {
                & git -C $repoLink pull --ff-only -- origin $branch 2>$null
                $pullRc = $LASTEXITCODE
            } catch {
            } finally {
                $ErrorActionPreference = $prevPref
            }
            if ($pullRc -ne 0) {
                Write-Err "git pull --ff-only failed in '$repoLink' (local changes, diverged commits, or network error)."
                Write-Err 'Refusing to overwrite your .git history or local commits with a GitHub archive.'
                $swap.Pending = $false
                if (Test-Path -LiteralPath $repoBak) { Remove-Item -LiteralPath $repoBak -Force -Recurse -ErrorAction SilentlyContinue }
                exit 1
            }
            if (-not (Test-StagedPython $repoLink)) {
                throw 'Updated files failed Python verification after git pull; rolling back...'
            }
            $prevPrefRev = $ErrorActionPreference
            $ErrorActionPreference = 'Continue'
            try {
                $revFull = & git -C $repoLink rev-parse HEAD 2>$null
                if ($LASTEXITCODE -eq 0 -and $revFull) {
                    [System.IO.File]::WriteAllText((Join-Path $repoLink '.pmw_commit'), "$revFull".Trim(), (New-Object System.Text.UTF8Encoding($false)))
                }
                if (-not $commitLabel) {
                    $revOut = & git -C $repoLink rev-parse --short HEAD 2>$null
                    if ($LASTEXITCODE -eq 0 -and $revOut) { $commitLabel = "$revOut".Trim() }
                }
            } finally {
                $ErrorActionPreference = $prevPrefRev
            }
        } else {
            Invoke-AtomicRepoSwap $stagedSrc
            if ($commitFullSha) {
                [System.IO.File]::WriteAllText((Join-Path $repoLink '.pmw_commit'), $commitFullSha, (New-Object System.Text.UTF8Encoding($false)))
            } elseif ($pythonExe -and (Test-Path -LiteralPath (Join-Path $repoLink 'mc_cli.py'))) {
                try { & $pythonExe (Join-Path $repoLink 'mc_cli.py') launch-check --record-current 2>$null | Out-Null } catch {}
            }
        }
    }

    New-Item -ItemType Directory -Force -Path $binDir, $scriptsDir | Out-Null
    Copy-Item -LiteralPath (Join-Path $repoLink 'windows\mcserver.ps1') -Destination (Join-Path $scriptsDir 'mcserver.ps1') -Force
    Copy-Item -LiteralPath (Join-Path $repoLink 'windows\mcserver.cmd') -Destination (Join-Path $binDir 'mcserver.cmd') -Force
    if (Test-Path -LiteralPath (Join-Path $repoLink 'windows\passmyworld-launch.cmd')) {
        Copy-Item -LiteralPath (Join-Path $repoLink 'windows\passmyworld-launch.cmd') -Destination (Join-Path $binDir 'passmyworld-launch.cmd') -Force
    }
    $iconFile = Join-Path $repoLink 'assets\icon.ico'
    if (Test-Path -LiteralPath $iconFile) {
        try {
            $progDir = [Environment]::GetFolderPath('Programs')
            if ($progDir) {
                New-Item -ItemType Directory -Force -Path $progDir | Out-Null
                $wsh = New-Object -ComObject WScript.Shell
                $lnk = $wsh.CreateShortcut((Join-Path $progDir 'PassMyWorld.lnk'))
                $launchCmd = Join-Path $binDir 'passmyworld-launch.cmd'
                if (Test-Path -LiteralPath $launchCmd) {
                    $lnk.TargetPath = 'cmd.exe'
                    $lnk.Arguments = "/c `"$launchCmd`""
                } else {
                    $lnk.TargetPath = 'cmd.exe'
                    $lnk.Arguments = "/k `"`"$(Join-Path $binDir 'mcserver.cmd')`" status`""
                }
                $lnk.WorkingDirectory = $installBase
                $lnk.IconLocation = "$iconFile,0"
                $lnk.Description = 'PassMyWorld - Shared Multi-Host Minecraft Server Manager'
                $lnk.Save()
            }
        } catch {}
    }
    Write-Ok 'Updated CLI files and mcserver wrapper.'

    if ($pythonExe) {
        $prevPref = $ErrorActionPreference
        $ErrorActionPreference = 'Continue'
        & $pythonExe -c "import requests, psutil" 2>$null
        $depsOk = ($LASTEXITCODE -eq 0)
        if (-not $depsOk -and (Test-Path -LiteralPath (Join-Path $repoLink 'requirements.txt'))) {
            Write-Step 'Installing updated Python dependencies...'
            & $pythonExe -m pip install -r (Join-Path $repoLink 'requirements.txt') --quiet
            & $pythonExe -c "import requests, psutil" 2>$null
            $depsOk = ($LASTEXITCODE -eq 0)
        }
        $ErrorActionPreference = $prevPref
        if (-not $depsOk) {
            throw "Required Python packages ('requests', 'psutil') are missing. Run: `"$pythonExe`" -m pip install -r `"$repoLink\requirements.txt`""
        }
    }

    $agentPorts = New-Object System.Collections.Generic.HashSet[int]
    foreach ($cp in $cfgCandidates) {
        if (Test-Path -LiteralPath $cp) {
            try {
                $cj = Get-Content -Raw -Encoding UTF8 -LiteralPath $cp | ConvertFrom-Json
                if ($cj.agent_port) { [void]$agentPorts.Add([int]$cj.agent_port) }
            } catch {}
        }
    }
    if ($agentPorts.Count -eq 0) { [void]$agentPorts.Add(7842) }
    $agentPortStrings = @($agentPorts | Sort-Object | ForEach-Object { "$_" })
    if ($isAdmin) {
        try {
            Remove-NetFirewallRule -DisplayName 'MC-Host-Manager-Agent-TCP' -ErrorAction SilentlyContinue
            New-NetFirewallRule -DisplayName 'MC-Host-Manager-Agent-TCP' -Direction Inbound -Action Allow -Protocol TCP -LocalPort $agentPortStrings -RemoteAddress 100.64.0.0/10 -Profile Private,Public | Out-Null
            Write-Ok ("Updated MC-Host-Manager-Agent-TCP firewall rule (Tailscale 100.64.0.0/10, ports: " + ($agentPortStrings -join ', ') + ").")
        } catch {}
    }

    if (-not $noRestart) {
        if (-not $pythonExe) {
            throw 'Files updated, but Python executable could not be located to restart local agent.'
        }
        Write-Step 'Starting updated local agent...'
        $prevPref = $ErrorActionPreference
        $ErrorActionPreference = 'Continue'
        & $pythonExe (Join-Path $repoLink 'mc_cli.py') agent start
        $agentRc = $LASTEXITCODE
        $ErrorActionPreference = $prevPref
        if ($agentRc -ne 0) {
            throw "Files updated, but local agent failed to start (exit code $agentRc). Run 'mcserver agent start'."
        }
        foreach ($pSlug in $runningExtraProfiles) {
            try {
                & $pythonExe (Join-Path $repoLink 'mc_cli.py') --server $pSlug agent start 2>$null | Out-Null
            } catch {}
        }
        $agentStoppedForUpdate = $false
    }

    $swap.Pending = $false
    if (Test-Path -LiteralPath "$repoLink.bak") {
        Remove-Item -LiteralPath "$repoLink.bak" -Force -Recurse -ErrorAction SilentlyContinue
    }

    Write-Host ''
    if ($commitLabel) {
        Write-Ok "passmyworld-cli updated successfully (commit $commitLabel)."
    } else {
        Write-Ok 'passmyworld-cli updated successfully.'
    }
    Write-Host '        Configs, tokens, profiles, worlds, and backups were preserved.' -ForegroundColor Gray
    Write-Host "        Run 'mcserver status' anytime to verify." -ForegroundColor Cyan
}
finally {
    if ($swap.Pending -and (Test-Path -LiteralPath "$repoLink.bak")) {
        try {
            Write-Warn 'Update failed after swap; rolling back to previous version...'
            if (Test-Path -LiteralPath $repoLink) { Remove-Item -LiteralPath $repoLink -Force -Recurse -ErrorAction SilentlyContinue }
            Move-Item -LiteralPath "$repoLink.bak" -Destination $repoLink -Force -ErrorAction SilentlyContinue
            if (Test-Path -LiteralPath (Join-Path $repoLink 'windows\mcserver.ps1')) {
                Copy-Item -LiteralPath (Join-Path $repoLink 'windows\mcserver.ps1') -Destination (Join-Path $scriptsDir 'mcserver.ps1') -Force -ErrorAction SilentlyContinue
            }
            if (Test-Path -LiteralPath (Join-Path $repoLink 'windows\mcserver.cmd')) {
                Copy-Item -LiteralPath (Join-Path $repoLink 'windows\mcserver.cmd') -Destination (Join-Path $binDir 'mcserver.cmd') -Force -ErrorAction SilentlyContinue
            }
            if (Test-Path -LiteralPath (Join-Path $repoLink 'windows\passmyworld-launch.cmd')) {
                Copy-Item -LiteralPath (Join-Path $repoLink 'windows\passmyworld-launch.cmd') -Destination (Join-Path $binDir 'passmyworld-launch.cmd') -Force -ErrorAction SilentlyContinue
            }
        } catch {}
    }
    if ($agentStoppedForUpdate -and -not $noRestart -and $pythonExe -and (Test-Path -LiteralPath (Join-Path $repoLink 'mc_cli.py'))) {
        try {
            Write-Warn 'Restoring local agent after interruption...'
            & $pythonExe (Join-Path $repoLink 'mc_cli.py') agent start 2>$null | Out-Null
            foreach ($pSlug in $runningExtraProfiles) {
                & $pythonExe (Join-Path $repoLink 'mc_cli.py') --server $pSlug agent start 2>$null | Out-Null
            }
        } catch {}
    }
    if (Test-Path -LiteralPath "$repoLink.new") {
        Remove-Item -LiteralPath "$repoLink.new" -Force -Recurse -ErrorAction SilentlyContinue
    }
    if (Test-Path -LiteralPath $tmpStage) {
        Remove-Item -LiteralPath $tmpStage -Force -Recurse -ErrorAction SilentlyContinue
    }
}
