#Requires -Version 5.1
<#
.SYNOPSIS
    mcjehm-cli (MCServer CLI for Windows) - Minecraft Java Edition Hosting Manager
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
    throw "mcjehm-cli repository not found. Re-run setup.bat."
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
