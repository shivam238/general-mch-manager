#Requires -Version 5.1
<#
.SYNOPSIS
    passmyworld-cli (MCServer CLI for Windows) - Multi-Host Minecraft Manager
.DESCRIPTION
    Native PowerShell entrypoint for managing shared Minecraft servers on Windows 10/11.
#>

[CmdletBinding()]
param(
    [Parameter(ValueFromRemainingArguments = $true)]
    [string[]]$CliArgs
)

$ErrorActionPreference = "Stop"

function Resolve-RepoRoot {
    $candidates = @(
        $env:MC_HOST_MANAGER_DIR,
        (Join-Path $env:LOCALAPPDATA "mc-host-manager\repo"),
        (Join-Path (Split-Path -Parent $PSScriptRoot) "repo"),
        (Split-Path -Parent $PSScriptRoot)
    )
    foreach ($dir in $candidates) {
        if ($dir -and (Test-Path (Join-Path $dir "mc_cli.py"))) {
            return (Resolve-Path $dir).Path
        }
    }
    throw "passmyworld-cli repository not found. Re-run setup.bat."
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

function Resolve-Python {
    $embedded = Join-Path $env:LOCALAPPDATA "mc-host-manager\python\python.exe"
    if (Test-RealPython $embedded) {
        return @{ Exe = $embedded; Args = @() }
    }

    $cmds = Get-Command python -All -ErrorAction SilentlyContinue
    foreach ($c in $cmds) {
        if (Test-RealPython $c.Source) {
            return @{ Exe = $c.Source; Args = @() }
        }
    }

    $pyLauncher = Get-Command py -ErrorAction SilentlyContinue
    if ($pyLauncher -and (Test-RealPython $pyLauncher.Source @("-3"))) {
        return @{ Exe = $pyLauncher.Source; Args = @("-3") }
    }

    $searchRoots = @(
        (Join-Path $env:LOCALAPPDATA "Programs\Python"),
        (Join-Path $env:ProgramFiles "Python*")
    )
    foreach ($root in $searchRoots) {
        $found = Get-ChildItem -Path $root -Filter "python.exe" -Recurse -Depth 2 -ErrorAction SilentlyContinue
        foreach ($f in $found) {
            if (Test-RealPython $f.FullName) {
                return @{ Exe = $f.FullName; Args = @() }
            }
        }
    }

    throw "Python 3.10+ not found. Re-run windows\setup.bat to install Python automatically."
}

$repoRoot = Resolve-RepoRoot
if ($CliArgs -and $CliArgs.Count -ge 1) {
    $subCmd = $CliArgs[0].ToLowerInvariant()
    if ($subCmd -eq "update" -or $subCmd -eq "uninstall") {
        $srcBat = if ($subCmd -eq "update") { Join-Path $repoRoot "update.bat" } else { Join-Path $repoRoot "windows\uninstall-mch-manager.bat" }
        if (Test-Path -LiteralPath $srcBat) {
            $tmpBat = Join-Path $env:TEMP ("pmw-cli-$subCmd-" + [guid]::NewGuid().ToString("N").Substring(0, 8) + ".bat")
            Copy-Item -LiteralPath $srcBat -Destination $tmpBat -Force
            $tail = if ($CliArgs.Count -gt 1) { $CliArgs[1..($CliArgs.Count - 1)] } else { @() }
            $quotedTail = ($tail | ForEach-Object {
                $argStr = [string]$_
                if ($argStr -match '[\s"&|<>^()]') {
                    '"' + ($argStr -replace '"', '\"') + '"'
                } else {
                    $argStr
                }
            }) -join ' '
            try {
                $innerCmd = if ($quotedTail) { "`"$tmpBat`" --no-pause $quotedTail" } else { "`"$tmpBat`" --no-pause" }
                & cmd.exe /c "`"$innerCmd`""
                exit $LASTEXITCODE
            } finally {
                Remove-Item -LiteralPath $tmpBat -Force -ErrorAction SilentlyContinue
            }
        }
    }
}
$pyInfo = Resolve-Python
$cliScript = Join-Path $repoRoot "mc_cli.py"

$env:PYTHONPATH = if ($env:PYTHONPATH) { "$repoRoot;$env:PYTHONPATH" } else { $repoRoot }
$env:PYTHONIOENCODING = "utf-8"

if (-not $CliArgs -or $CliArgs.Count -eq 0) {
    $CliArgs = @("help")
}

$pyExe = $pyInfo.Exe
$allArgs = @()
if ($pyInfo.Args -and $pyInfo.Args.Count -gt 0) {
    $allArgs += $pyInfo.Args
}
$allArgs += $cliScript
$allArgs += $CliArgs

$ErrorActionPreference = "Continue"
& $pyExe @allArgs
exit $LASTEXITCODE
