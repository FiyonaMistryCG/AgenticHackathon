<#
.SYNOPSIS
  APM_Installer for the Incident-to-Fix kit: runs `apm install`, then the post-install
  verification `i2f verify-install` (Requirements 1.7-1.10).

.DESCRIPTION
  1. Installs the package into the workspace with `apm install`. If the workspace is this
     kit checkout itself, a bare `apm install` deploys the package's own .apm/ content;
     otherwise the package (default: this checkout, as a local path) is added with
     `apm install <package>`.
  2. Runs `apm compile` when Claude Code is a target, so always-on instructions reach
     AGENTS.md.
  3. Runs `i2f verify-install`, which prints SUCCESS, or FAILED with the name and path of
     every declared artifact that is not available. The script exits with its exit code.

  No credentials are read, written or passed here. The MCP server registration uses
  ${I2F_HOME} / ${I2F_CONFIG} references that the harness resolves at runtime.

.EXAMPLE
  ./install.ps1 -Workspace "C:\src\my-service" -Target copilot,claude
#>
[CmdletBinding()]
param(
    # Workspace that receives the deployed primitives (default: current directory).
    [string]$Workspace = (Get-Location).Path,
    # APM package reference (local path, owner/repo, git URL). Default: this checkout.
    [string]$Package = "",
    # Harness targets (copilot, claude, kiro). Default: APM auto-detection.
    [string[]]$Target = @(),
    # Only run the verification step (files already deployed).
    [switch]$VerifyOnly
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$KitHome = $PSScriptRoot
$Manifest = Join-Path $KitHome "apm.yml"
$Catalog = Join-Path $KitHome "catalog.yml"

function Fail([string]$Message, [int]$Code = 1) {
    Write-Output "FAILED: $Message"
    exit $Code
}

function Require-Command([string]$Name) {
    if (-not (Get-Command $Name -ErrorAction SilentlyContinue)) {
        Fail "required command '$Name' was not found on PATH (see README prerequisites)" 2
    }
}

if (-not (Test-Path -LiteralPath $Manifest -PathType Leaf)) {
    Fail "package manifest not found: '$Manifest'" 2
}
# verify-install reads the artifact list from catalog.yml next to apm.yml.
if (-not (Test-Path -LiteralPath $Catalog -PathType Leaf)) {
    Fail "package catalog not found: '$Catalog'" 2
}
if (-not (Test-Path -LiteralPath $Workspace -PathType Container)) {
    Fail "workspace directory not found: '$Workspace'" 2
}
$Workspace = (Resolve-Path -LiteralPath $Workspace).Path
$Targets = @($Target | ForEach-Object { $_ -split "," } | Where-Object { $_ } | ForEach-Object { $_.Trim().ToLowerInvariant() })

Require-Command "uv"

Push-Location -LiteralPath $Workspace
try {
    if (-not $VerifyOnly) {
        Require-Command "apm"
        $apmArgs = @("install")
        $isSelf = ((Resolve-Path -LiteralPath $KitHome).Path -eq $Workspace)
        if ($Package) {
            $apmArgs += $Package
        } elseif (-not $isSelf) {
            $apmArgs += $KitHome
        }
        if ($Targets.Count -gt 0) {
            $apmArgs += @("--target", ($Targets -join ","))
        }
        Write-Output "> apm $($apmArgs -join ' ')"
        & apm @apmArgs
        if ($LASTEXITCODE -ne 0) {
            Fail "apm install exited with code $LASTEXITCODE; no verification was run" $LASTEXITCODE
        }

        $claude = ($Targets -contains "claude") -or (($Targets.Count -eq 0) -and
            ((Test-Path -LiteralPath (Join-Path $Workspace ".claude")) -or
             (Test-Path -LiteralPath (Join-Path $Workspace "CLAUDE.md"))))
        if ($claude) {
            Write-Output "> apm compile"
            & apm compile
            if ($LASTEXITCODE -ne 0) {
                Fail "apm compile exited with code $LASTEXITCODE" $LASTEXITCODE
            }
        }
    }

    $verifyArgs = @("run", "--project", $KitHome, "i2f", "verify-install",
                    "--manifest", $Manifest, "--workspace", $Workspace)
    foreach ($t in $Targets) { $verifyArgs += @("--target", $t) }
    Write-Output "> uv $($verifyArgs -join ' ')"
    & uv @verifyArgs
    exit $LASTEXITCODE
}
finally {
    Pop-Location
}
