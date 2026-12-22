<#
.SYNOPSIS
    Chạy bộ kiểm thử chuẩn hóa Familio trên đúng 3 môi trường Python tách biệt.

.DESCRIPTION
    Hỗ trợ chạy toàn bộ hoặc từng nhóm kiểm thử:
      - all         : Chạy đầy đủ Agent Unit + Server Unit + UI Unit + Integration (5 kịch bản)
      - agent       : Unit test phân hệ Agent (Miniconda base)
      - server      : Unit test phân hệ Server (.server-venv)
      - ui          : Unit test Child Tray UI & Parentio (.venv Python 3.11, QT_QPA_PLATFORM=offscreen)
      - integration : 5 kịch bản tích hợp live HTTPS/WSS + Agent --safe-mode

.EXAMPLE
    .\tests\run_tests.ps1
    .\tests\run_tests.ps1 -Suite server
#>

[CmdletBinding()]
param(
    [ValidateSet("all", "agent", "server", "ui", "integration")]
    [string]$Suite = "all"
)

$ErrorActionPreference = "Continue"
$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path

function Resolve-AgentPython {
    $condaBase = Join-Path $env:USERPROFILE "miniconda3\python.exe"
    if (Test-Path $condaBase) { return $condaBase }
    $cmd = Get-Command python -ErrorAction SilentlyContinue
    if ($cmd) { return $cmd.Source }
    throw "Không tìm thấy Python cho Agent (Miniconda base hoặc python trên PATH)."
}

$AgentPython  = if ($Suite -in @("all", "agent", "integration")) { Resolve-AgentPython } else { $null }
$ServerPython = Join-Path $RepoRoot ".server-venv\Scripts\python.exe"
$UiPython     = Join-Path $RepoRoot ".venv\Scripts\python.exe"

if ($Suite -in @("all", "server", "integration") -and -not (Test-Path $ServerPython)) { throw "Thiếu môi trường Server tại: $ServerPython" }
if ($Suite -in @("all", "ui") -and -not (Test-Path $UiPython)) { throw "Thiếu môi trường UI tại: $UiPython" }

$TmpTestDir = Join-Path $RepoRoot ".tmp_test\pytest_run"
New-Item -ItemType Directory -Force -Path $TmpTestDir | Out-Null

$SuitesToRun = @()
if ($Suite -eq "all" -or $Suite -eq "agent") {
    $SuitesToRun += [pscustomobject]@{
        Name   = "Unit: Agent (F1-F5)"
        Python = $AgentPython
        Env    = @{}
        Args   = @("-m", "pytest", "tests/unit/test_agent_enforcers.py", "tests/unit/test_agent_ipc_and_security.py", "-v", "--basetemp", (Join-Path $TmpTestDir "agent"))
    }
}
if ($Suite -eq "all" -or $Suite -eq "server") {
    $SuitesToRun += [pscustomobject]@{
        Name   = "Unit: Server (Auth/RBAC/WS)"
        Python = $ServerPython
        Env    = @{}
        Args   = @("-m", "pytest", "tests/unit/test_server_api_and_security.py", "-v", "--basetemp", (Join-Path $TmpTestDir "server"))
    }
}
if ($Suite -eq "all" -or $Suite -eq "ui") {
    $SuitesToRun += [pscustomobject]@{
        Name   = "Unit: UI (Child Tray & Parentio)"
        Python = $UiPython
        Env    = @{ QT_QPA_PLATFORM = "offscreen" }
        Args   = @("-m", "pytest", "tests/unit/test_ui_child_and_parent.py", "-v", "--basetemp", (Join-Path $TmpTestDir "ui"))
    }
}
if ($Suite -eq "all" -or $Suite -eq "integration") {
    $SuitesToRun += [pscustomobject]@{
        Name   = "Integration: E2E Live (5 scenarios)"
        Python = $AgentPython
        Env    = @{}
        Args   = @("-m", "pytest", "tests/integration/test_e2e_integration.py", "-v", "--basetemp", (Join-Path $TmpTestDir "integration"))
    }
}

$Results = @()
$HasFailure = $false

Push-Location $RepoRoot
try {
    foreach ($item in $SuitesToRun) {
        Write-Host ""
        Write-Host ("=" * 78) -ForegroundColor Cyan
        Write-Host ("  CHẠY: {0}" -f $item.Name) -ForegroundColor Cyan
        Write-Host ("  Python: {0}" -f $item.Python) -ForegroundColor DarkGray
        Write-Host ("=" * 78) -ForegroundColor Cyan

        $savedEnv = @{}
        foreach ($k in $item.Env.Keys) {
            $savedEnv[$k] = [Environment]::GetEnvironmentVariable($k, "Process")
            [Environment]::SetEnvironmentVariable($k, $item.Env[$k], "Process")
        }

        $sw = [System.Diagnostics.Stopwatch]::StartNew()
        $output = & $item.Python @($item.Args) 2>&1
        $exitCode = $LASTEXITCODE
        $sw.Stop()

        foreach ($k in $item.Env.Keys) {
            [Environment]::SetEnvironmentVariable($k, $savedEnv[$k], "Process")
        }

        $output | ForEach-Object { Write-Host $_ }

        $summaryLine = ($output | ForEach-Object { $_.ToString() } | Where-Object { $_ -match "\d+\s+passed|\d+\s+failed|\d+\s+error" } | Select-Object -Last 1)
        if (-not $summaryLine) { $summaryLine = if ($exitCode -eq 0) { "OK" } else { "FAILED (exit $exitCode)" } }
        $statusText = if ($exitCode -eq 0) { "PASS" } else { "FAIL" }
        if ($exitCode -ne 0) { $HasFailure = $true }

        $Results += [pscustomobject]@{
            Suite    = $item.Name
            Status   = $statusText
            Duration = ("{0:N2}s" -f $sw.Elapsed.TotalSeconds)
            Summary  = $summaryLine.Trim("= ")
        }
    }
}
finally {
    Pop-Location
    if (Test-Path (Join-Path $RepoRoot ".tmp_test")) {
        Remove-Item -Recurse -Force (Join-Path $RepoRoot ".tmp_test") -ErrorAction SilentlyContinue
    }
}

Write-Host ""
Write-Host ("=" * 78) -ForegroundColor Yellow
Write-Host "  TỔNG HỢP KẾT QUẢ KIỂM THỬ FAMILIO" -ForegroundColor Yellow
Write-Host ("=" * 78) -ForegroundColor Yellow
$Results | Format-Table -AutoSize

if ($HasFailure) {
    Write-Host "KẾT LUẬN: CÓ BÀI KIỂM THỬ THẤT BẠI." -ForegroundColor Red
    exit 1
} else {
    Write-Host "KẾT LUẬN: 100% PASS — TẤT CẢ BỘ KIỂM THỬ ĐẠT." -ForegroundColor Green
    exit 0
}
