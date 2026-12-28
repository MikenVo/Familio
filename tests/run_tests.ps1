<#
.SYNOPSIS
    Chạy bộ kiểm thử chuẩn hóa Familio bằng duy nhất môi trường Python 3.11 (.venv).

.DESCRIPTION
    Hỗ trợ chạy toàn bộ hoặc từng nhóm kiểm thử:
      - all         : Chạy đầy đủ Agent Unit + Server Unit + UI Unit + Integration live
      - agent       : Unit test phân hệ Agent (F1-F5)
      - server      : Unit test phân hệ Server (Auth/RBAC/WS/First-Run Setup)
      - ui          : Unit test Child Tray UI & Parentio (QT_QPA_PLATFORM=offscreen)
      - integration : Kịch bản tích hợp live HTTPS/WSS + Agent --safe-mode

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
try { [Console]::OutputEncoding = [System.Text.Encoding]::UTF8 } catch {}
$env:PYTHONUTF8 = "1"
$env:PYTHONIOENCODING = "utf-8"
$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
Set-Location $RepoRoot

$VenvPython = Join-Path $RepoRoot ".venv\Scripts\python.exe"
if (-not (Test-Path $VenvPython)) {
    throw "Thiếu môi trường .venv tại: $VenvPython. Hãy chạy trước: .\setup.ps1 -WithTests"
}

$TmpTestDir = Join-Path $RepoRoot ".tmp_test\pytest_run"
New-Item -ItemType Directory -Force -Path $TmpTestDir | Out-Null

$SuitesToRun = @()
if ($Suite -eq "all" -or $Suite -eq "agent") {
    $SuitesToRun += [pscustomobject]@{
        Name   = "Unit: Agent (F1-F5)"
        Python = $VenvPython
        Env    = @{ PYTHONUTF8 = "1"; PYTHONIOENCODING = "utf-8" }
        Args   = @("-m", "pytest", "tests/unit/test_agent_enforcers.py", "tests/unit/test_agent_ipc_and_security.py", "-v", "--basetemp", (Join-Path $TmpTestDir "agent"))
    }
}
if ($Suite -eq "all" -or $Suite -eq "server") {
    $SuitesToRun += [pscustomobject]@{
        Name   = "Unit: Server (Auth/RBAC/WS)"
        Python = $VenvPython
        Env    = @{ PYTHONUTF8 = "1"; PYTHONIOENCODING = "utf-8" }
        Args   = @("-m", "pytest", "tests/unit/test_server_api_and_security.py", "-v", "--basetemp", (Join-Path $TmpTestDir "server"))
    }
}
if ($Suite -eq "all" -or $Suite -eq "ui") {
    $SuitesToRun += [pscustomobject]@{
        Name   = "Unit: UI (Child Tray & Parentio)"
        Python = $VenvPython
        Env    = @{ QT_QPA_PLATFORM = "offscreen"; PYTHONUTF8 = "1"; PYTHONIOENCODING = "utf-8" }
        Args   = @("-m", "pytest", "tests/unit/test_ui_child_and_parent.py", "-v", "--basetemp", (Join-Path $TmpTestDir "ui"))
    }
}
if ($Suite -eq "all" -or $Suite -eq "integration") {
    $SuitesToRun += [pscustomobject]@{
        Name   = "Integration: E2E Live"
        Python = $VenvPython
        Env    = @{ PYTHONUTF8 = "1"; PYTHONIOENCODING = "utf-8" }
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
