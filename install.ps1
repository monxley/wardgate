# Install the Wardgate agent-security bundle: wardgate, wardmem, and skill-gate.
# Usage:
#   irm https://raw.githubusercontent.com/monxley/wardgate/main/install.ps1 | iex
#   powershell -File install.ps1 [-DryRun]
#
# Environment:
#   PREFIX              Directory that receives the binaries (default: $HOME\.local\bin)
#   WARDGATE_VERSION    Pin wardgate (example: v0.6.1). Default: latest GitHub release.
#   WARDMEM_VERSION     Pin wardmem (example: v0.6.1). Default: latest GitHub release.
#   SKILL_GATE_VERSION  Pin skill-gate git fallback tag (default: v0.5.0)
[CmdletBinding()]
param(
    [switch]$DryRun
)

$ErrorActionPreference = "Stop"
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

$WardgateRepo = "monxley/wardgate"
$WardmemRepo = "monxley/wardmem"
$SkillGatePypi = "monxley-skill-gate"
$SkillGateGit = "git+https://github.com/monxley/skill-gate"
$SkillGateVersion = if ($env:SKILL_GATE_VERSION) { $env:SKILL_GATE_VERSION } else { "v0.5.0" }

function Normalize-Tag([string]$Value) {
    if ([string]::IsNullOrWhiteSpace($Value)) { return "" }
    if ($Value.StartsWith("v")) { return $Value }
    return "v$Value"
}

function Get-PrefixDir {
    if ($env:PREFIX) { return $env:PREFIX }
    return (Join-Path $HOME ".local\bin")
}

function Get-Arch {
    $arch = [System.Runtime.InteropServices.RuntimeInformation]::OSArchitecture.ToString().ToLowerInvariant()
    switch ($arch) {
        "x64" { return "x86_64" }
        "arm64" { return "aarch64" }
        default { throw "install.ps1: unsupported architecture: $arch" }
    }
}

function Invoke-Https([string]$Url, [string]$OutFile) {
    if (-not $Url.StartsWith("https://")) {
        throw "install.ps1: HTTPS only, refused $Url"
    }
    Invoke-WebRequest -Uri $Url -OutFile $OutFile -UseBasicParsing -MaximumRedirection 5
}

function Get-LatestTag([string]$Repo) {
    $resp = Invoke-WebRequest -Uri "https://github.com/$Repo/releases/latest" -UseBasicParsing -MaximumRedirection 5
    $final = $resp.BaseResponse.ResponseUri.AbsoluteUri
    $tag = ($final.TrimEnd("/") -split "/")[-1]
    if ($tag -notmatch "^v[0-9]") {
        throw "install.ps1: could not resolve latest release tag for $Repo (got $final)"
    }
    return $tag
}

function Get-Sha256SumsMap([string]$Path) {
    $map = @{}
    Get-Content -Path $Path | ForEach-Object {
        $line = $_.Trim()
        if (-not $line) { return }
        $parts = $line -split "\s+"
        if ($parts.Count -ge 2) {
            $name = $parts[1].TrimStart("*")
            $map[$name] = $parts[0].ToLowerInvariant()
        }
    }
    return $map
}

function Select-Asset($Map, [string[]]$Candidates) {
    foreach ($name in $Candidates) {
        if ($Map.ContainsKey($name)) { return $name }
    }
    throw "install.ps1: no matching asset in SHA256SUMS. Looked for: $($Candidates -join ', '). Release assets may still be uploading."
}

function Assert-Sha256([string]$File, [string]$Expected, [string]$Asset) {
    $actual = (Get-FileHash -Algorithm SHA256 -Path $File).Hash.ToLowerInvariant()
    if ($actual -ne $Expected.ToLowerInvariant()) {
        throw "install.ps1: SHA-256 mismatch for $Asset`n  expected $Expected`n  actual   $actual"
    }
}

function Test-PypiSkillGate {
    try {
        $resp = Invoke-WebRequest -Uri "https://pypi.org/pypi/$SkillGatePypi/json" -UseBasicParsing
        return ($resp.StatusCode -eq 200)
    } catch {
        return $false
    }
}

$prefix = Get-PrefixDir
$arch = Get-Arch
$wardgateTag = Normalize-Tag $env:WARDGATE_VERSION
$wardmemTag = Normalize-Tag $env:WARDMEM_VERSION
$skillGateTag = Normalize-Tag $SkillGateVersion

Write-Output "Bundle install plan"
Write-Output "  os/arch:     windows/$arch"
Write-Output "  prefix:      $prefix"
Write-Output "  wardgate:    $(if ($wardgateTag) { $wardgateTag } else { 'latest' }) ($WardgateRepo)"
Write-Output "  wardmem:     $(if ($wardmemTag) { $wardmemTag } else { 'latest' }) ($WardmemRepo)"
Write-Output "  skill-gate:  PyPI $SkillGatePypi, fallback $SkillGateGit@$skillGateTag"

if ($DryRun) {
    Write-Output "dry-run: no downloads, no writes"
    exit 0
}

if (-not $wardgateTag) { $wardgateTag = Get-LatestTag $WardgateRepo }
if (-not $wardmemTag) { $wardmemTag = Get-LatestTag $WardmemRepo }

if ($arch -eq "x86_64") {
    $wgCandidates = @("wardgate-windows-x86_64.exe")
    $wmCandidates = @("wardmem-windows-x86_64.exe")
} else {
    throw "install.ps1: Windows release binaries are published for x86_64 only"
}

$tmp = Join-Path ([IO.Path]::GetTempPath()) ("wardgate-install-" + [guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Path $tmp | Out-Null
try {
    function Install-ReleaseBinary([string]$Repo, [string]$Tag, [string[]]$Candidates, [string]$DestName) {
        $sumsPath = Join-Path $tmp "$DestName.SHA256SUMS"
        Invoke-Https "https://github.com/$Repo/releases/download/$Tag/SHA256SUMS" $sumsPath
        $map = Get-Sha256SumsMap $sumsPath
        $asset = Select-Asset $map $Candidates
        $file = Join-Path $tmp $asset
        Invoke-Https "https://github.com/$Repo/releases/download/$Tag/$asset" $file
        if (-not $map.ContainsKey($asset)) {
            throw "install.ps1: SHA256SUMS has no entry for $asset"
        }
        Assert-Sha256 $file $map[$asset] $asset
        Write-Output "verified $DestName $Tag $asset"
        New-Item -ItemType Directory -Path $prefix -Force | Out-Null
        Copy-Item -Path $file -Destination (Join-Path $prefix $DestName) -Force
    }

    Install-ReleaseBinary $WardgateRepo $wardgateTag $wgCandidates "wardgate.exe"
    Install-ReleaseBinary $WardmemRepo $wardmemTag $wmCandidates "wardmem.exe"

    $pipx = Get-Command pipx -ErrorAction SilentlyContinue
    if (-not $pipx) {
        throw "install.ps1: pipx is required to install skill-gate. Install pipx first, then re-run."
    }
    $env:PIPX_BIN_DIR = $prefix
    if (Test-PypiSkillGate) {
        Write-Output "installing skill-gate from PyPI ($SkillGatePypi)"
        & pipx install --force $SkillGatePypi
    } else {
        Write-Output "PyPI package $SkillGatePypi is absent; installing $SkillGateGit@$skillGateTag"
        & pipx install --force "$SkillGateGit@$skillGateTag"
    }

    Write-Output ""
    Write-Output "Installed versions"
    & (Join-Path $prefix "wardgate.exe") --version
    & (Join-Path $prefix "wardmem.exe") --version
    $skillGateBin = Join-Path $prefix "skill-gate.exe"
    if (-not (Test-Path $skillGateBin)) {
        $skillGateBin = Join-Path $prefix "skill-gate"
    }
    if (Test-Path $skillGateBin) {
        & $skillGateBin --version
    } elseif (Get-Command skill-gate -ErrorAction SilentlyContinue) {
        skill-gate --version
    } else {
        throw "install.ps1: skill-gate was installed but is not on PATH"
    }
} finally {
    if (Test-Path $tmp) {
        Remove-Item -Recurse -Force $tmp
    }
}
