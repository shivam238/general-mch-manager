@echo off
title passmyworld-cli - 1-Click Installer & Updater
set "SELF=%~f0"
set "MCH_UPDATE_ARGS=%*"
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
    $rawArgs = [regex]::Matches($env:MCH_UPDATE_ARGS, '(".*?"|\S+)') | ForEach-Object { $_.Value.Trim('"') }
}

$branch = if ($env:MCH_UPDATE_BRANCH) { $env:MCH_UPDATE_BRANCH } else { 'main' }
$githubRepo = if ($env:MCH_GITHUB_REPO) { $env:MCH_GITHUB_REPO } else { 'shivam238/passmyworld-cli' }
$sourceOverride = ''
$noRestart = $false
$forceInstall = $false
$noElevate = $false
$installArgs = New-Object System.Collections.Generic.List[string]

for ($i = 0; $i -lt $rawArgs.Count; $i++) {
    switch -Regex ($rawArgs[$i]) {
        '^--branch$'     { if ($i + 1 -lt $rawArgs.Count) { $branch = $rawArgs[++$i] } }
        '^--source$'     { if ($i + 1 -lt $rawArgs.Count) { $sourceOverride = $rawArgs[++$i] } }
        '^--no-restart$' { $noRestart = $true }
        '^--install$'    { $forceInstall = $true }
        '^--no-elevate$' { $noElevate = $true }
        '^--no-pause$'   { $env:MCH_UPDATE_NOPAUSE = '1' }
        '^(-SkipWizard|-NonInteractive|--skip-wizard|--non-interactive)$' {
            $noElevate = $true
            $installArgs.Add($rawArgs[$i])
        }
        default          { $installArgs.Add($rawArgs[$i]) }
    }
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
    Write-Host '  passmyworld-cli — Windows Updater' -ForegroundColor White
} else {
    Write-Host '  passmyworld-cli — Windows 1-Click Installer' -ForegroundColor White
}
Write-Host '==========================================================' -ForegroundColor White
Write-Host ''

# On fresh install, offer one UAC elevation prompt so Firewall, Tailscale & Scheduled Task succeed cleanly
$isAdmin = ([Security.Principal.WindowsPrincipal] [Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $alreadyInstalled -and -not $isAdmin -and -not $noElevate -and [Environment]::UserInteractive) {
    $ans = Read-Host 'Run first-time Windows setup as Administrator? [Y/n] (recommended for Firewall, Tailscale & clock sync)'
    if ([string]::IsNullOrWhiteSpace($ans) -or $ans -match '^[Yy]') {
        try {
            $elevArgs = "/c `"$env:SELF`" $($env:MCH_UPDATE_ARGS) --no-elevate"
            $p = Start-Process -FilePath 'cmd.exe' -ArgumentList $elevArgs -Verb RunAs -Wait -PassThru
            exit $p.ExitCode
        } catch {
            Write-Warn 'Continuing in standard user mode (some firewall/system steps may be skipped).'
        }
    }
}

# 1. Safety guard: refuse while Minecraft is running locally
$mcPorts = New-Object System.Collections.Generic.HashSet[int]
[void]$mcPorts.Add(25565)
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
        } catch {}
    }
}

if ($alreadyInstalled) {
    $portOpen = $false
    foreach ($pt in $mcPorts) {
        try {
            if (Get-NetTCPConnection -LocalPort $pt -State Listen -ErrorAction SilentlyContinue) {
                $portOpen = $true
                break
            }
        } catch {}
    }
    $javaRunning = $false
    try {
        $javaRunning = [bool](Get-CimInstance Win32_Process -Filter "Name LIKE 'java%'" -ErrorAction SilentlyContinue |
            Where-Object { $_.CommandLine -and ($_.CommandLine -match 'fabric-server-launch|cardboard-server|server\.jar') })
    } catch {}

    if ($portOpen -or $javaRunning) {
        Write-Err 'Minecraft server is currently RUNNING on this PC!'
        Write-Host "Run 'mcserver off' first so your world saves & syncs cleanly before updating." -ForegroundColor Yellow
        exit 1
    }
}

# 2. Fetch or locate latest source in verified temp staging dir
$tmpStage = Join-Path ([System.IO.Path]::GetTempPath()) ("mch-update-" + [guid]::NewGuid().ToString('N').Substring(0, 8))
New-Item -ItemType Directory -Force -Path $tmpStage | Out-Null
$stagedSrc = ''
$commitLabel = ''

try {
    $hasGit = [bool](Get-Command git -ErrorAction SilentlyContinue)

    if ($sourceOverride) {
        if (Test-Path -LiteralPath $sourceOverride -PathType Container) {
            Write-Step "Using local source directory: $sourceOverride"
            $stagedSrc = Join-Path $tmpStage 'src'
            New-Item -ItemType Directory -Force -Path $stagedSrc | Out-Null
            Copy-Item -Path (Join-Path $sourceOverride '*') -Destination $stagedSrc -Recurse -Force
        } elseif (Test-Path -LiteralPath $sourceOverride -PathType Leaf) {
            Write-Step "Extracting local archive: $sourceOverride"
            $extDir = Join-Path $tmpStage 'ext'
            Expand-Archive -LiteralPath $sourceOverride -DestinationPath $extDir -Force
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
        try {
            & git -C $scriptDir pull --ff-only origin $branch
            if ($LASTEXITCODE -eq 0) {
                $commitLabel = (& git -C $scriptDir rev-parse --short HEAD 2>$null).Trim()
                $stagedSrc = $scriptDir
            }
        } catch {}
    }

    if (-not $stagedSrc) {
        $zipUrl = "https://github.com/$githubRepo/archive/refs/heads/$branch.zip"
        $zipPath = Join-Path $tmpStage 'main.zip'
        $extDir = Join-Path $tmpStage 'ext'
        Write-Step "Downloading latest '$branch' from GitHub (no git required)..."
        try { [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12 } catch {}
        Invoke-WebRequest -Uri $zipUrl -OutFile $zipPath -UseBasicParsing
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
        Write-Step 'Fresh PC detected — launching Windows installer + Setup Wizard...'
        & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $instPs1 @installArgs
        $instRc = $LASTEXITCODE
        if ($instRc -eq 0) {
            Write-Host ''
            Write-Ok 'Keep this .bat file! Double-click it anytime later to update without re-installing.'
        }
        exit $instRc
    }

    # 3B. Existing install update mode: stop agent, swap code, preserve all user state
    if (-not $noRestart) {
        Write-Step 'Stopping local background agent for file swap...'
        try {
            Get-CimInstance Win32_Process -Filter "Name LIKE 'python%'" -ErrorAction SilentlyContinue |
                Where-Object { $_.CommandLine -and $_.CommandLine -like '*mc_agent.py*' } |
                ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }
        } catch {}
        Start-Sleep -Milliseconds 400
    }

    $normStaged = [System.IO.Path]::GetFullPath($stagedSrc).TrimEnd('\')
    $normRepo   = [System.IO.Path]::GetFullPath($repoLink).TrimEnd('\')
    if ($normStaged -ne $normRepo) {
        Write-Step "Updating installed repo at '$repoLink'..."
        if ((Test-Path -LiteralPath (Join-Path $repoLink '.git')) -and $hasGit -and -not $sourceOverride) {
            & git -C $repoLink pull --ff-only origin $branch 2>$null
            if ($LASTEXITCODE -eq 0) {
                if (-not $commitLabel) { $commitLabel = (& git -C $repoLink rev-parse --short HEAD 2>$null).Trim() }
            } else {
                foreach ($sub in @('utils', 'windows', 'linux', 'cloudflare_worker', 'tests')) {
                    $sp = Join-Path $repoLink $sub
                    if (Test-Path -LiteralPath $sp) { Remove-Item -LiteralPath $sp -Force -Recurse -ErrorAction SilentlyContinue }
                }
                Copy-Item -Path (Join-Path $stagedSrc '*') -Destination $repoLink -Recurse -Force
            }
        } else {
            if (Test-Path -LiteralPath $repoLink) {
                Remove-Item -LiteralPath $repoLink -Force -Recurse -ErrorAction SilentlyContinue
            }
            New-Item -ItemType Directory -Force -Path $repoLink | Out-Null
            Get-ChildItem -LiteralPath $stagedSrc -Force | Where-Object { $_.Name -ne '.git' } | ForEach-Object {
                Copy-Item -LiteralPath $_.FullName -Destination $repoLink -Recurse -Force
            }
        }
    }

    New-Item -ItemType Directory -Force -Path $binDir, $scriptsDir | Out-Null
    Copy-Item -LiteralPath (Join-Path $repoLink 'windows\mcserver.ps1') -Destination (Join-Path $scriptsDir 'mcserver.ps1') -Force
    Copy-Item -LiteralPath (Join-Path $repoLink 'windows\mcserver.cmd') -Destination (Join-Path $binDir 'mcserver.cmd') -Force
    Write-Ok 'Updated CLI files and mcserver wrapper.'

    $pythonExe = ''
    if (Test-Path -LiteralPath $pyPathFile) {
        $cand = (Get-Content -Raw -Encoding UTF8 -LiteralPath $pyPathFile).Trim()
        if ($cand -and (Test-Path -LiteralPath $cand)) { $pythonExe = $cand }
    }
    if (-not $pythonExe) {
        $cmdPy = Get-Command python -ErrorAction SilentlyContinue
        if ($cmdPy) { $pythonExe = $cmdPy.Source }
    }
    if ($pythonExe) {
        $prevPref = $ErrorActionPreference
        $ErrorActionPreference = 'Continue'
        & $pythonExe -c "import requests, psutil" 2>$null
        $depsOk = ($LASTEXITCODE -eq 0)
        if (-not $depsOk -and (Test-Path -LiteralPath (Join-Path $repoLink 'requirements.txt'))) {
            Write-Step 'Installing updated Python dependencies...'
            & $pythonExe -m pip install -r (Join-Path $repoLink 'requirements.txt') --quiet 2>$null
        }
        $ErrorActionPreference = $prevPref
    }

    $agentPort = 7842
    foreach ($cp in $cfgCandidates) {
        if (Test-Path -LiteralPath $cp) {
            try {
                $cj = Get-Content -Raw -Encoding UTF8 -LiteralPath $cp | ConvertFrom-Json
                if ($cj.agent_port) { $agentPort = [int]$cj.agent_port; break }
            } catch {}
        }
    }
    if ($isAdmin) {
        try {
            Remove-NetFirewallRule -DisplayName 'MC-Host-Manager-Agent-TCP' -ErrorAction SilentlyContinue
            New-NetFirewallRule -DisplayName 'MC-Host-Manager-Agent-TCP' -Direction Inbound -Action Allow -Protocol TCP -LocalPort $agentPort -RemoteAddress 100.64.0.0/10 -Profile Private,Public | Out-Null
            Write-Ok 'Updated MC-Host-Manager-Agent-TCP firewall rule (Tailscale 100.64.0.0/10).'
        } catch {}
    }

    if (-not $noRestart -and $pythonExe) {
        Write-Step 'Starting updated local agent...'
        $prevPref = $ErrorActionPreference
        $ErrorActionPreference = 'Continue'
        & $pythonExe (Join-Path $repoLink 'mc_cli.py') agent start
        $ErrorActionPreference = $prevPref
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
    if (Test-Path -LiteralPath $tmpStage) {
        Remove-Item -LiteralPath $tmpStage -Force -Recurse -ErrorAction SilentlyContinue
    }
}
