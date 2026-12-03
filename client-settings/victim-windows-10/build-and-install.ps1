$ErrorActionPreference = "Stop"

$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$SrcDir = Join-Path $ScriptDir "active-response"
$WazuhBin = "C:\Program Files (x86)\ossec-agent\active-response\bin"
$QuarantineDir = "C:\Program Files (x86)\ossec-agent\quarantine"

$CscCandidates = @(
    "C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe",
    "C:\Windows\Microsoft.NET\Framework\v4.0.30319\csc.exe"
)
$Csc = $CscCandidates | Where-Object { Test-Path $_ } | Select-Object -First 1
if (-not $Csc) {
    throw "csc.exe (.NET Framework 4.x) not found on this host."
}
Write-Host "Using compiler: $Csc"

if (-not (Test-Path $WazuhBin)) {
    throw "Wazuh active-response\bin directory not found: $WazuhBin"
}

$Targets = @(
    "quarantine-file",
    "restore-file",
    "kill-process",
    "isolate-endpoint",
    "unisolate-endpoint"
)

foreach ($name in $Targets) {
    $src = Join-Path $SrcDir "$name.cs"
    if (-not (Test-Path $src)) {
        throw "Missing source file: $src"
    }
    $outExe = Join-Path $WazuhBin "$name.exe"
    & $Csc /nologo /optimize+ /r:System.Web.Extensions.dll "/out:$outExe" $src
    if ($LASTEXITCODE -ne 0) {
        throw "Compilation failed for $src (exit code $LASTEXITCODE)"
    }
    Write-Host "Built & installed: $outExe"
}

if (-not (Test-Path $QuarantineDir)) {
    New-Item -ItemType Directory -Path $QuarantineDir -Force | Out-Null
}
& icacls.exe "$QuarantineDir" /inheritance:r /grant:r "*S-1-5-18:(OI)(CI)F" "*S-1-5-32-544:(OI)(CI)F" | Out-Null

Get-ChildItem $WazuhBin -Filter "*.exe" | Select-Object Name, Length, LastWriteTime
