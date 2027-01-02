#Requires -Version 5.1
<#
.SYNOPSIS
    Cross-Platform Installer for passmyworld-cli (Windows 10/11)
.DESCRIPTION
    Verifies Windows environment, installs/checks Python 3.10+, requests, Java 21+,
    Tailscale (auto-install + sign-in link if disconnected), Playit.gg check, configures
    mcserver CLI on PATH, sets up Windows Defender Firewall rules (if elevated), registers
    background MC-Host-Agent scheduled task, and launches the interactive Setup Wizard.
#>

[CmdletBinding()]
param(
    [string]$SmpRoot = (Join-Path $env:USERPROFILE "Games\minecraft\my_mc_server"),
    [string]$NodeName = $env:USERNAME,
    [string]$NodeId = ($env:COMPUTERNAME.ToLower() -replace '[^a-z0-9-]', '-') + "-win11-" + ([Guid]::NewGuid().ToString('N').Substring(0, 4)),
    [string]$PairToken = "",
    [int]$AgentPort = 7842,
    [switch]$SkipFirewall,
    [switch]$SkipScheduledTask,
    [switch]$SkipTailscale,
    [switch]$SkipPlayit,
    [switch]$SkipElevate,
    [switch]$SkipWizard,
    [switch]$NonInteractive
)

$ErrorActionPreference = "Stop"

# Auto-elevate once in interactive mode so Firewall rules, Tailscale, Scheduled Task & clock sync all succeed automatically
$isCurrentlyAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isCurrentlyAdmin -and -not $NonInteractive -and -not $SkipElevate) {
    Write-Host "[SETUP] Requesting Administrator permission once so Firewall, Tailscale, Clock Sync & Background Agent can install automatically..." -ForegroundColor Cyan
    try {
        $argList = @("-NoProfile", "-ExecutionPolicy", "Bypass", "-File", "`"$PSCommandPath`"")
        foreach ($k in $PSBoundParameters.Keys) {
            $v = $PSBoundParameters[$k]
            if ($v -is [System.Management.Automation.SwitchParameter]) {
                if ($v.IsPresent) { $argList += "-$k" }
            } else {
                $escV = ("$v" -replace '(\\+)"', '$1$1"' -replace '(\\+)$', '$1$1' -replace '"', '\"')
                $argList += @("-$k", "`"$escV`"")
            }
        }
        $argList += "-SkipElevate"
        $elevProc = Start-Process -FilePath "powershell.exe" -ArgumentList $argList -Verb RunAs -Wait -PassThru
        exit $elevProc.ExitCode
    } catch {
        Write-Host "[WARN ] Elevation declined or unavailable; continuing in standard user mode (core CLI + Playit + Cloud sync still work)." -ForegroundColor Yellow
    }
}

function Write-Step([string]$msg) {
    Write-Host "[SETUP] $msg" -ForegroundColor Cyan
}

function Write-Ok([string]$msg) {
    Write-Host "[ OK  ] $msg" -ForegroundColor Green
}

function Write-Warn([string]$msg) {
    Write-Host "[WARN ] $msg" -ForegroundColor Yellow
}

function Write-Err([string]$msg) {
    Write-Host "[FAIL ] $msg" -ForegroundColor Red
}

function Test-RealPython([string]$ExePath, [string[]]$ExtraArgs = @()) {
    if (-not $ExePath -or -not (Test-Path $ExePath)) { return $false }
    if ($ExePath -like "*\WindowsApps\*") { return $false }
    $prev = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    try {
        $null = & $ExePath @ExtraArgs -c "import sys; assert sys.version_info >= (3, 10)" 2>$null
        return ($LASTEXITCODE -eq 0)
    } catch {
        return $false
    } finally {
        $ErrorActionPreference = $prev
    }
}

function Find-RealPython {
    $embedded = Join-Path $env:LOCALAPPDATA "mc-host-manager\python\python.exe"
    if (Test-RealPython $embedded) { return $embedded }

    $cmds = Get-Command python -All -ErrorAction SilentlyContinue
    foreach ($c in $cmds) {
        if (Test-RealPython $c.Source) { return $c.Source }
    }

    $pyLauncher = Get-Command py -ErrorAction SilentlyContinue
    if ($pyLauncher) {
        $prev = $ErrorActionPreference
        $ErrorActionPreference = "Continue"
        try {
            $detected = & $pyLauncher.Source -3 -c "import sys; assert sys.version_info >= (3, 10); print(sys.executable)" 2>$null
            if ($LASTEXITCODE -eq 0 -and $detected) {
                $p = ($detected | Select-Object -First 1).ToString().Trim()
                if (Test-RealPython $p) { return $p }
            }
        } catch {} finally {
            $ErrorActionPreference = $prev
        }
    }

    $searchRoots = @(
        (Join-Path $env:LOCALAPPDATA "Programs\Python"),
        (Join-Path $env:ProgramFiles "Python*")
    )
    foreach ($root in $searchRoots) {
        $found = Get-ChildItem -Path $root -Filter "python.exe" -Recurse -Depth 2 -ErrorAction SilentlyContinue
        foreach ($f in $found) {
            if (Test-RealPython $f.FullName) { return $f.FullName }
        }
    }
    return $null
}

function Install-PortablePython([string]$TargetDir) {
    Write-Step "Installing portable Python 3.12 into '$TargetDir'..."
    $prev = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    try {
        [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
        $ProgressPreference = "SilentlyContinue"
        New-Item -ItemType Directory -Force -Path $TargetDir | Out-Null
        $zipPath = Join-Path $env:TEMP "python-3.12.8-embed-amd64.zip"
        Invoke-WebRequest -Uri "https://www.python.org/ftp/python/3.12.8/python-3.12.8-embed-amd64.zip" -OutFile $zipPath -UseBasicParsing
        Expand-Archive -Path $zipPath -DestinationPath $TargetDir -Force
        Remove-Item -Force $zipPath -ErrorAction SilentlyContinue

        $pthFile = Join-Path $TargetDir "python312._pth"
        if (Test-Path $pthFile) {
            $content = @(Get-Content -Path $pthFile)
            $content = $content -replace '#import site', 'import site'
            if ($content -notcontains '..\repo') {
                $content += '..\repo'
            }
            Set-Content -Path $pthFile -Value $content -Encoding ASCII
        }

        $pyExe = Join-Path $TargetDir "python.exe"
        $getPip = Join-Path $env:TEMP "get-pip.py"
        Invoke-WebRequest -Uri "https://bootstrap.pypa.io/get-pip.py" -OutFile $getPip -UseBasicParsing
        & $pyExe $getPip --no-warn-script-location
        Remove-Item -Force $getPip -ErrorAction SilentlyContinue

        if (Test-RealPython $pyExe) {
            return $pyExe
        }
    } catch {
        Write-Warn "Portable Python download failed: $($_.Exception.Message)"
    } finally {
        $ErrorActionPreference = $prev
    }
    return $null
}

Write-Host ""
Write-Host "==========================================================" -ForegroundColor Cyan
Write-Host "  passmyworld-cli — Multi-Host Minecraft Manager (Windows Setup)" -ForegroundColor White
Write-Host "==========================================================" -ForegroundColor Cyan
Write-Host ""

# 1. Verify exact Windows 11 OS & architecture
Write-Step "Verifying Windows version and system architecture..."
$osInfo = Get-CimInstance -ClassName Win32_OperatingSystem
$build = [int]$osInfo.BuildNumber
$is64 = [Environment]::Is64BitOperatingSystem
Write-Host ("  Device:       {0}" -f $env:COMPUTERNAME)
Write-Host ("  OS:           {0} (Version {1}, Build {2})" -f $osInfo.Caption, $osInfo.Version, $build)
Write-Host ("  Architecture: {0}" -f $(if ($is64) { "64-bit (x64)" } else { "32-bit" }))
Write-Host ("  PowerShell:   {0}" -f $PSVersionTable.PSVersion.ToString())

if (-not $is64) {
    throw "64-bit Windows is required."
}
if ($build -lt 22000) {
    Write-Warn "Build $build is older than Windows 11 (22000+). Proceeding, but Windows 11 is recommended."
} else {
    Write-Ok "Verified Windows 11 (Build $build, 64-bit)."
}

$repoRoot = (Resolve-Path (Split-Path -Parent $PSScriptRoot)).Path
if (-not (Test-Path (Join-Path $repoRoot "mc_cli.py"))) {
    throw "Required files (mc_cli.py) not found in '$repoRoot'. If you opened setup.bat directly inside a ZIP file, right-click the ZIP -> 'Extract All...' first, then run setup.bat from the extracted folder."
}
$installBase = Join-Path $env:LOCALAPPDATA "mc-host-manager"
$binDir = Join-Path $installBase "bin"
$scriptsDir = Join-Path $installBase "scripts"
$repoLink = Join-Path $installBase "repo"
$embeddedPyDir = Join-Path $installBase "python"
New-Item -ItemType Directory -Force -Path $installBase, $binDir, $scriptsDir | Out-Null

# 2. Check / Install real Python 3.10+ (skip Windows Store stub)
Write-Step "Checking Python 3.10+..."
$pythonExe = Find-RealPython
if (-not $pythonExe) {
    $winget = Get-Command winget -ErrorAction SilentlyContinue
    if ($winget) {
        Write-Warn "Python 3.10+ not found. Trying winget install (Python.Python.3.12)..."
        $prev = $ErrorActionPreference
        $ErrorActionPreference = "Continue"
        & $winget.Source install --id Python.Python.3.12 -e --source winget --accept-package-agreements --accept-source-agreements
        $ErrorActionPreference = $prev
        $env:Path = [System.Environment]::GetEnvironmentVariable("Path", "Machine") + ";" + [System.Environment]::GetEnvironmentVariable("Path", "User")
        $pythonExe = Find-RealPython
    }
}
if (-not $pythonExe) {
    $pythonExe = Install-PortablePython $embeddedPyDir
}
if (-not $pythonExe) {
    throw "Python 3.10+ could not be installed automatically. Install Python 3.12 from https://www.python.org/downloads/ (check 'Add Python to PATH') and re-run setup.bat."
}

$prev = $ErrorActionPreference
$ErrorActionPreference = "Continue"
$pyVer = (& $pythonExe -c "import sys; print(f'{sys.version_info.major}.{sys.version_info.minor}')" 2>$null | Select-Object -First 1)
$ErrorActionPreference = $prev
Write-Ok "Python $pyVer ($pythonExe)"

# 3. Install Python dependencies (requests + psutil)
Write-Step "Checking Python packages..."
$prev = $ErrorActionPreference
$ErrorActionPreference = "Continue"
& $pythonExe -c "import requests" 2>$null
$hasReq = ($LASTEXITCODE -eq 0)
if (-not $hasReq) {
    Write-Step "Installing 'requests' package..."
    & $pythonExe -m pip install --upgrade requests --no-warn-script-location
    if ($LASTEXITCODE -ne 0) {
        & $pythonExe -m pip install --user --upgrade requests --no-warn-script-location
    }
    & $pythonExe -c "import requests" 2>$null
    if ($LASTEXITCODE -ne 0) {
        $ErrorActionPreference = $prev
        throw "Failed to install Python 'requests' package."
    }
}
& $pythonExe -c "import psutil" 2>$null
if ($LASTEXITCODE -ne 0) {
    Write-Step "Installing 'psutil' package (fast exact Java process detection)..."
    & $pythonExe -m pip install --upgrade psutil --no-warn-script-location
    if ($LASTEXITCODE -ne 0) {
        & $pythonExe -m pip install --user --upgrade psutil --no-warn-script-location
    }
    & $pythonExe -c "import psutil" 2>$null
    if ($LASTEXITCODE -ne 0) {
        Write-Warn "Optional 'psutil' install failed; falling back to standard Win32_Process detection."
    }
}
$ErrorActionPreference = $prev
Write-Ok "Python dependencies ready."

# 3b. Verify system UTC clock (prevents dual-boot Linux/Windows HMAC timestamp errors)
Write-Step "Checking Windows system clock against real UTC..."
try {
    $utcNow = (Get-Date).ToUniversalTime()
    $netDate = $null
    try {
        $resp = Invoke-WebRequest -Uri "https://www.cloudflare.com" -Method HEAD -UseBasicParsing -TimeoutSec 6
        $dateStr = $resp.Headers["Date"]
        if ($dateStr) { $netDate = [DateTimeOffset]::Parse($dateStr).UtcDateTime }
    } catch {}
    if ($netDate) {
        $skewSec = [math]::Abs(($netDate - $utcNow).TotalSeconds)
        if ($skewSec -gt 90) {
            $skewMin = [math]::Round($skewSec / 60, 1)
            Write-Warn "System clock differs from real UTC by ${skewMin} min (common after dual-booting Linux)."
            if ($isCurrentlyAdmin) {
                Write-Step "Auto-syncing Windows clock via w32tm..."
                Start-Service -Name "w32time" -ErrorAction SilentlyContinue
                w32tm /resync /force | Out-Null
                Write-Ok "Windows clock resynchronized."
            } else {
                Write-Warn "Fix in Settings -> Time & language -> Date & time -> 'Sync now' (or run 'w32tm /resync /force' as Admin)."
            }
        } else {
            Write-Ok "System clock is synchronized with UTC (skew: $([math]::Round($skewSec, 1))s)."
        }
    }
} catch {
    Write-Warn "Could not verify UTC clock online (continuing)."
}

# 4. Check / Install Java 21+ (works for modern Minecraft 1.20.5 - 26.x)
Write-Step "Checking Java 21+..."
function Get-JavaMajor {
    $javaCmd = Get-Command java -ErrorAction SilentlyContinue
    if (-not $javaCmd) { return 0 }
    $prev = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    try {
        $verOut = (& $javaCmd.Source -version 2>&1) -join "`n"
        if ($verOut -match 'version "(\d+)') {
            return [int]$Matches[1]
        }
        return 0
    } catch {
        return 0
    } finally {
        $ErrorActionPreference = $prev
    }
}
$javaMajor = Get-JavaMajor
if ($javaMajor -lt 21) {
    $winget = Get-Command winget -ErrorAction SilentlyContinue
    if ($winget) {
        Write-Warn "Java $javaMajor detected. Installing Eclipse Temurin JDK 21/25 via winget..."
        $prev = $ErrorActionPreference
        $ErrorActionPreference = "Continue"
        & $winget.Source install --id EclipseAdoptium.Temurin.25.JDK -e --source winget --accept-package-agreements --accept-source-agreements
        $ErrorActionPreference = $prev
        $env:Path = [System.Environment]::GetEnvironmentVariable("Path", "Machine") + ";" + [System.Environment]::GetEnvironmentVariable("Path", "User")
        $javaMajor = Get-JavaMajor
    }
}
if ($javaMajor -lt 21) {
    Write-Warn "Java 21+ not confirmed on PATH (current major: $javaMajor). Install Eclipse Temurin from https://adoptium.net/ if needed."
} elseif ($javaMajor -lt 25) {
    Write-Ok "Java $javaMajor verified (great for Minecraft 1.20.5-1.21.x)."
    Write-Warn "Minecraft 26.1+ requires Java 25. To run 26.1+, install EclipseAdoptium.Temurin.25.JDK and set java_bin if needed."
} else {
    Write-Ok "Java $javaMajor verified."
}

# 5. Check / Auto-Install & Setup Tailscale + Playit.gg
Write-Step "Checking Tailscale & Playit.gg..."
function Find-TailscaleExe {
    $cmd = Get-Command tailscale -ErrorAction SilentlyContinue
    if ($cmd) { return $cmd.Source }
    foreach ($cand in @(
        "$env:ProgramFiles\Tailscale\tailscale.exe",
        "${env:ProgramFiles(x86)}\Tailscale\tailscale.exe"
    )) {
        if ($cand -and (Test-Path -LiteralPath $cand)) { return $cand }
    }
    return $null
}

$tsExe = Find-TailscaleExe
if (-not $tsExe -and -not $SkipTailscale) {
    Write-Warn "Tailscale not found. Attempting automatic installation..."
    $winget = Get-Command winget -ErrorAction SilentlyContinue
    if ($winget) {
        $prev = $ErrorActionPreference
        $ErrorActionPreference = "Continue"
        & $winget.Source install --id Tailscale.Tailscale -e --source winget --accept-package-agreements --accept-source-agreements
        $ErrorActionPreference = $prev
        $env:Path = [System.Environment]::GetEnvironmentVariable("Path", "Machine") + ";" + [System.Environment]::GetEnvironmentVariable("Path", "User")
        $tsExe = Find-TailscaleExe
    }
    if (-not $tsExe) {
        try {
            Write-Step "Downloading official Tailscale Windows MSI installer..."
            [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
            $ProgressPreference = "SilentlyContinue"
            $tsMsi = Join-Path $env:TEMP "tailscale-setup-latest-amd64.msi"
            Invoke-WebRequest -Uri "https://pkgs.tailscale.com/stable/tailscale-setup-latest-amd64.msi" -OutFile $tsMsi -UseBasicParsing
            if ($isCurrentlyAdmin) {
                $msiProc = Start-Process -FilePath "msiexec.exe" -ArgumentList "/i", "`"$tsMsi`"", "/qn", "/norestart" -Wait -PassThru
            } elseif (-not $NonInteractive) {
                $msiProc = Start-Process -FilePath "msiexec.exe" -ArgumentList "/i", "`"$tsMsi`"", "/qb", "/norestart" -Wait -PassThru
            } else {
                $msiProc = $null
                Write-Warn "Tailscale MSI requires Administrator rights; re-run setup.bat normally to install Tailscale automatically."
            }
            Remove-Item -Force -LiteralPath $tsMsi -ErrorAction SilentlyContinue
            if ($msiProc -and $msiProc.ExitCode -eq 0) {
                $env:Path = [System.Environment]::GetEnvironmentVariable("Path", "Machine") + ";" + [System.Environment]::GetEnvironmentVariable("Path", "User")
                $tsExe = Find-TailscaleExe
            }
        } catch {
            Write-Warn "Automatic Tailscale installer failed: $($_.Exception.Message)"
        }
    }
}

if ($tsExe) {
    try {
        $svc = Get-Service -Name "Tailscale" -ErrorAction SilentlyContinue
        if ($svc -and $svc.Status -ne "Running") {
            Start-Service -Name "Tailscale" -ErrorAction SilentlyContinue
            Start-Sleep -Seconds 2
        }
    } catch {}

    $tsConnected = $false
    $tsIp = ""
    $tsState = "Unknown"
    $prev = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    try {
        $tsRaw = (& $tsExe status --json 2>$null) -join "`n"
        if ($tsRaw) {
            $tsObj = $tsRaw | ConvertFrom-Json
            $tsState = [string]$tsObj.BackendState
            $ips = @($tsObj.TailscaleIPs) + @($tsObj.Self.TailscaleIPs)
            $tsIp = ($ips | Where-Object { $_ -and $_ -match '^\d+\.\d+\.\d+\.\d+$' } | Select-Object -First 1)
            $tsConnected = ($tsState -eq "Running" -and [bool]$tsIp)
        }
    } catch {}
    $ErrorActionPreference = $prev

    if ($tsConnected) {
        Write-Ok "Tailscale connected ($tsIp)."
    } else {
        Write-Warn "Tailscale installed (state=$tsState) but not connected yet."
        if (-not $SkipTailscale) {
            $tsUrl = ""
            try {
                $tmpOut = Join-Path $env:TEMP ("ts-up-" + [Guid]::NewGuid().ToString("N") + ".txt")
                $pUp = Start-Process -FilePath $tsExe -ArgumentList "up", "--unattended" -RedirectStandardOutput $tmpOut -RedirectStandardError ($tmpOut + ".err") -PassThru -WindowStyle Hidden
                $deadline = (Get-Date).AddSeconds($(if ($NonInteractive) { 6 } else { 20 }))
                while (-not $pUp.HasExited -and (Get-Date) -lt $deadline) {
                    Start-Sleep -Milliseconds 500
                    $txt = ((Get-Content -Raw -LiteralPath $tmpOut -ErrorAction SilentlyContinue) + "`n" + (Get-Content -Raw -LiteralPath ($tmpOut + ".err") -ErrorAction SilentlyContinue))
                    if ($txt -match '(https://login\.tailscale\.com/\S+)') {
                        $tsUrl = $Matches[1]
                        break
                    }
                }
                if (-not $pUp.HasExited -and $NonInteractive) {
                    Stop-Process -Id $pUp.Id -Force -ErrorAction SilentlyContinue
                }
                Remove-Item -Force -LiteralPath $tmpOut, ($tmpOut + ".err") -ErrorAction SilentlyContinue
            } catch {}
            if ($tsUrl) {
                Write-Warn "TAILSCALE_LOGIN_REQUIRED: Open this URL once in browser to sign in & accept tailnet share: $tsUrl"
            } else {
                Write-Warn "Run 'tailscale up' (or open Tailscale system tray app) once to sign in and connect."
            }
        }
    }
} else {
    Write-Warn "Tailscale not found. Install Tailscale from https://tailscale.com/download/windows for live peer handover and Voice Chat."
}

$localPlayit = Join-Path $binDir "playit.exe"
$playitFound = (Get-Command playit -ErrorAction SilentlyContinue) -or (Test-Path $localPlayit) -or (Test-Path "$env:ProgramFiles\playit_gg\playit.exe")
if (-not $playitFound -and -not $SkipPlayit) {
    Write-Step "Downloading portable Playit.gg CLI (signed, no Admin required)..."
    try {
        [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
        $ProgressPreference = "SilentlyContinue"
        $playitUrl = "https://github.com/playit-cloud/playit-agent/releases/latest/download/playit-windows-x86_64-signed.exe"
        $localPlayitTmp = "$localPlayit.tmp"
        Remove-Item -LiteralPath $localPlayitTmp -Force -ErrorAction SilentlyContinue
        Invoke-WebRequest -Uri $playitUrl -OutFile $localPlayitTmp -UseBasicParsing -TimeoutSec 60
        if ((Test-Path -LiteralPath $localPlayitTmp) -and ((Get-Item -LiteralPath $localPlayitTmp).Length -gt 0)) {
            Move-Item -LiteralPath $localPlayitTmp -Destination $localPlayit -Force
        } else {
            Remove-Item -LiteralPath $localPlayitTmp -Force -ErrorAction SilentlyContinue
        }
        if (Test-Path -LiteralPath $localPlayit) {
            $playitFound = $true
            Write-Ok "Installed Playit.gg CLI to '$localPlayit'."
        }
    } catch {
        Write-Warn "Portable Playit.gg download failed ($($_.Exception.Message))."
        $winget = Get-Command winget -ErrorAction SilentlyContinue
        if ($winget) {
            $prev = $ErrorActionPreference
            $ErrorActionPreference = "Continue"
            & $winget.Source install --id DevelopedMethods.playit -e --source winget --accept-package-agreements --accept-source-agreements
            $ErrorActionPreference = $prev
            $env:Path = [System.Environment]::GetEnvironmentVariable("Path", "Machine") + ";" + [System.Environment]::GetEnvironmentVariable("Path", "User")
            $playitFound = [bool](Get-Command playit -ErrorAction SilentlyContinue)
        }
    }
}
if ($playitFound) {
    Write-Ok "Playit.gg executable ready."
} else {
    Write-Warn "Playit.gg (playit.exe) not found yet. If using 'mcserver on crossplay playit', install Playit.gg from https://playit.gg/download/windows."
}

# 6. Prepare default server directory (Wizard will customize if creating new/existing cluster)
Write-Step "Preparing default workspace at '$SmpRoot'..."
$serverDir = Join-Path $SmpRoot "server"
$backupsDir = Join-Path $SmpRoot "backups"
New-Item -ItemType Directory -Force -Path $SmpRoot, $serverDir, $backupsDir | Out-Null

# 7. Install mcserver CLI + repo copy + User PATH
Write-Step "Installing mcserver CLI to '$binDir'..."
# Stop any existing mc_agent.py process before refreshing repo files
try {
    $scopedRepo = [System.IO.Path]::GetFullPath($repoLink).TrimEnd('\')
    Get-CimInstance Win32_Process -Filter "Name LIKE 'python%'" -ErrorAction SilentlyContinue |
        Where-Object { $_.CommandLine -and ($_.CommandLine.IndexOf('mc_agent.py', [System.StringComparison]::OrdinalIgnoreCase) -ge 0) -and ($_.CommandLine.IndexOf($scopedRepo, [System.StringComparison]::OrdinalIgnoreCase) -ge 0) } |
        ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }
    Start-Sleep -Seconds 1
} catch {}

$resolvedRepoRoot = [System.IO.Path]::GetFullPath($repoRoot).TrimEnd('\')
$resolvedRepoLink = [System.IO.Path]::GetFullPath($repoLink).TrimEnd('\')
if ($resolvedRepoRoot -ieq $resolvedRepoLink) {
    Write-Warn "Running installer directly from installed location ($repoLink); preserving repo files."
} else {
    $repoNew = "$repoLink.new"
    $repoBak = "$repoLink.bak"
    if (Test-Path -LiteralPath $repoNew) { Remove-Item -LiteralPath $repoNew -Force -Recurse -ErrorAction SilentlyContinue }
    if (Test-Path -LiteralPath $repoBak) { Remove-Item -LiteralPath $repoBak -Force -Recurse -ErrorAction SilentlyContinue }
    New-Item -ItemType Directory -Force -Path $repoNew | Out-Null
    Get-ChildItem -LiteralPath $repoRoot -Force | Where-Object { $_.Name -ne '.git' } | ForEach-Object {
        Copy-Item -LiteralPath $_.FullName -Destination (Join-Path $repoNew $_.Name) -Recurse -Force
    }
    if (-not (Test-Path -LiteralPath (Join-Path $repoNew 'mc_cli.py'))) {
        Remove-Item -LiteralPath $repoNew -Force -Recurse -ErrorAction SilentlyContinue
        throw "Failed to stage mc_cli.py into '$repoNew'; existing installation untouched."
    }
    if (Test-Path -LiteralPath $repoLink) {
        Move-Item -LiteralPath $repoLink -Destination $repoBak -Force
    }
    try {
        Move-Item -LiteralPath $repoNew -Destination $repoLink -Force
    } catch {
        if ((Test-Path -LiteralPath $repoBak) -and -not (Test-Path -LiteralPath $repoLink)) {
            Move-Item -LiteralPath $repoBak -Destination $repoLink -Force -ErrorAction SilentlyContinue
        }
        throw
    }
    if (Test-Path -LiteralPath $repoBak) {
        Remove-Item -LiteralPath $repoBak -Force -Recurse -ErrorAction SilentlyContinue
    }
}
if (-not (Test-Path (Join-Path $repoLink "mc_cli.py"))) {
    throw "Failed to copy mc_cli.py into '$repoLink'."
}
Copy-Item -Path (Join-Path $repoRoot "windows\mcserver.ps1") -Destination (Join-Path $scriptsDir "mcserver.ps1") -Force
Copy-Item -Path (Join-Path $repoRoot "windows\mcserver.cmd") -Destination (Join-Path $binDir "mcserver.cmd") -Force
if (Test-Path -LiteralPath (Join-Path $repoRoot "windows\passmyworld-launch.cmd")) {
    Copy-Item -Path (Join-Path $repoRoot "windows\passmyworld-launch.cmd") -Destination (Join-Path $binDir "passmyworld-launch.cmd") -Force
}
Remove-Item -Force (Join-Path $binDir "mcserver.ps1") -ErrorAction SilentlyContinue
$iconFile = Join-Path $repoLink "assets\icon.ico"
if (Test-Path -LiteralPath $iconFile) {
    try {
        $progDir = [Environment]::GetFolderPath('Programs')
        if ($progDir) {
            New-Item -ItemType Directory -Force -Path $progDir | Out-Null
            $wsh = New-Object -ComObject WScript.Shell
            $lnk = $wsh.CreateShortcut((Join-Path $progDir "PassMyWorld.lnk"))
            $launchCmd = Join-Path $binDir 'passmyworld-launch.cmd'
            if (Test-Path -LiteralPath $launchCmd) {
                $lnk.TargetPath = "cmd.exe"
                $lnk.Arguments = "/c `"$launchCmd`""
            } else {
                $lnk.TargetPath = "cmd.exe"
                $lnk.Arguments = "/k `"`"$(Join-Path $binDir 'mcserver.cmd')`" status`""
            }
            $lnk.WorkingDirectory = $installBase
            $lnk.IconLocation = "$iconFile,0"
            $lnk.Description = "PassMyWorld - Shared Multi-Host Minecraft Server Manager"
            $lnk.Save()
        }
    } catch {}
}
[System.IO.File]::WriteAllText((Join-Path $installBase "python_path.txt"), $pythonExe, (New-Object System.Text.UTF8Encoding($false)))

$envKey = Get-Item 'HKCU:\Environment'
$userPath = $envKey.GetValue('Path', '', 'DoNotExpandEnvironmentNames')
if (-not $userPath) { $userPath = "" }
$parts = @($userPath -split ";" | Where-Object { $_ -and ($_.Trim() -ne "") })
$hasBin = $false
foreach ($p in $parts) {
    if ([Environment]::ExpandEnvironmentVariables($p).TrimEnd('\') -ieq $binDir.TrimEnd('\')) {
        $hasBin = $true
        break
    }
}
if (-not $hasBin) {
    $newPath = ($parts + $binDir) -join ";"
    Set-ItemProperty -Path 'HKCU:\Environment' -Name Path -Value $newPath -Type ExpandString
    $env:Path = "$env:Path;$binDir"
    Write-Ok "Added '$binDir' to User PATH."
} else {
    Write-Ok "'$binDir' already on User PATH."
}

# 8. Write initial local cluster_config.json (if not already paired)
$cfgPath = Join-Path $installBase "cluster_config.json"
if (-not (Test-Path $cfgPath)) {
    $initCfg = @{
        enabled = $false
        cluster_id = "my-smp"
        node_id = $NodeId
        node_name = $NodeName
        smp_root = $SmpRoot
        server_dir = $serverDir
        backups_dir = $backupsDir
        server_jar = "server.jar"
        mc_port = 25565
        voicechat_port = 24454
        agent_port = $AgentPort
        min_ram = "2G"
        max_ram = "4G"
        backup_retention = 10
        portable_cli = $true
        peers = @{}
        providers = @{}
    } | ConvertTo-Json -Depth 5
    [System.IO.File]::WriteAllText($cfgPath, $initCfg, (New-Object System.Text.UTF8Encoding($false)))
    Write-Ok "Initialized cluster_config.json."
}

# 9. Configure Windows Defender Firewall rules (if elevated)
if (-not $SkipFirewall) {
    $isAdmin = ([Security.Principal.WindowsPrincipal] [Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    if ($isAdmin) {
        Write-Step "Configuring Windows Firewall rules (TCP 25565, UDP 24454, TCP $AgentPort)..."
        $rules = @(
            @{ Name = "MC-Host-Manager-Java-TCP"; Protocol = "TCP"; Port = 25565; RemoteAddress = "Any" },
            @{ Name = "MC-Host-Manager-VoiceChat-UDP"; Protocol = "UDP"; Port = 24454; RemoteAddress = "Any" },
            @{ Name = "MC-Host-Manager-Agent-TCP"; Protocol = "TCP"; Port = $AgentPort; RemoteAddress = "100.64.0.0/10" }
        )
        foreach ($r in $rules) {
            Remove-NetFirewallRule -DisplayName $r.Name -ErrorAction SilentlyContinue
            New-NetFirewallRule -DisplayName $r.Name -Direction Inbound -Action Allow -Protocol $r.Protocol -LocalPort $r.Port -RemoteAddress $r.RemoteAddress -Profile Private,Public | Out-Null
        }
        Write-Ok "Firewall rules configured."
    } else {
        Write-Warn "Not running as Administrator; skipping automatic firewall rules."
        Write-Host "  Run these in an elevated PowerShell window to allow Minecraft + VoiceChat + Peer Sync:" -ForegroundColor Gray
        Write-Host "    New-NetFirewallRule -DisplayName 'MC-Host-Manager-Java-TCP' -Direction Inbound -Action Allow -Protocol TCP -LocalPort 25565" -ForegroundColor Gray
        Write-Host "    New-NetFirewallRule -DisplayName 'MC-Host-Manager-VoiceChat-UDP' -Direction Inbound -Action Allow -Protocol UDP -LocalPort 24454" -ForegroundColor Gray
        Write-Host "    New-NetFirewallRule -DisplayName 'MC-Host-Manager-Agent-TCP' -Direction Inbound -Action Allow -Protocol TCP -LocalPort $AgentPort -RemoteAddress 100.64.0.0/10" -ForegroundColor Gray
    }
}

# 10. Register background MC-Host-Agent Scheduled Task
if (-not $SkipScheduledTask) {
    Write-Step "Registering MC-Host-Agent background task..."
    try {
        $pyw = Join-Path (Split-Path -Parent $pythonExe) "pythonw.exe"
        if (-not (Test-Path $pyw)) { $pyw = $pythonExe }
        $agentPy = Join-Path $repoLink "mc_agent.py"
        $action = New-ScheduledTaskAction -Execute $pyw -Argument "`"$agentPy`"" -WorkingDirectory $repoLink
        $trigger = New-ScheduledTaskTrigger -AtLogOn
        $settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit (New-TimeSpan -Days 3650)
        Register-ScheduledTask -TaskName "MC-Host-Agent" -Action $action -Trigger $trigger -Settings $settings -Force | Out-Null
        Write-Ok "Registered Scheduled Task 'MC-Host-Agent'."
    } catch {
        Write-Warn "Could not register Scheduled Task ($($_.Exception.Message)); mcserver will still auto-start the agent when run."
    }
}

# Start agent immediately
$prev = $ErrorActionPreference
$ErrorActionPreference = "Continue"
& $pythonExe (Join-Path $repoLink "mc_cli.py") agent start
if (-not $NonInteractive) {
    try { & $pythonExe (Join-Path $repoLink "mc_cli.py") launch-check --record-current 2>$null | Out-Null } catch {}
}
$ErrorActionPreference = $prev

# 11. Pairing or Friendly Setup Wizard
if ($PairToken) {
    Write-Step "Joining cluster..."
    $prev = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    # Invoke Python directly so cmd.exe never splits base64 '=' padding in $PairToken.
    $env:PYTHONIOENCODING = "utf-8"
    & $pythonExe (Join-Path $repoLink "mc_cli.py") pair-join $PairToken --my-id $NodeId --my-name $NodeName --smp-root $SmpRoot
    $pjExit = $LASTEXITCODE
    $ErrorActionPreference = $prev
    if ($pjExit -ne 0) {
        Write-Err "Pairing failed (exit $pjExit). Re-run 'mcserver pair-join' with a valid invite token."
        exit $pjExit
    }
} elseif (-not $NonInteractive -and -not $SkipWizard) {
    $prev = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    $env:PYTHONIOENCODING = "utf-8"
    & $pythonExe (Join-Path $repoLink "mc_cli.py") wizard
    $wizExit = $LASTEXITCODE
    $ErrorActionPreference = $prev
    if ($wizExit -ne 0) {
        Write-Warn "Setup wizard exited with code $wizExit. You can re-run 'mcserver wizard' anytime."
    }
}

Write-Host ""
Write-Host "==========================================================" -ForegroundColor Green
Write-Host "  Setup Complete! Open CMD or PowerShell and run:" -ForegroundColor White
Write-Host "    mcserver status" -ForegroundColor Cyan
Write-Host "    mcserver wizard     (re-run setup wizard anytime)" -ForegroundColor Cyan
Write-Host "    mcserver on crossplay" -ForegroundColor Cyan
Write-Host "==========================================================" -ForegroundColor Green
Write-Host ""
