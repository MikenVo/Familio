<#
.SYNOPSIS
    Thiết lập môi trường Python 3.11 duy nhất (.venv) cho toàn bộ hệ thống Familio.

.DESCRIPTION
    - Tự động chuyển thư mục làm việc về gốc repo ($PSScriptRoot).
    - Kiểm tra và chỉ chấp nhận Python 3.11 (không âm thầm dùng phiên bản khác gây lỗi PySide6/pydantic-core).
    - Tạo .venv (hỗ trợ -Force để xóa tạo lại sạch), nâng cấp pip, cài requirements.txt
      (và tests/requirements-test.txt khi truyền -WithTests).
    - Chạy kiểm tra smoke-import toàn bộ thư viện cốt lõi để đảm bảo 0 lỗi trước khi kết thúc.

.EXAMPLE
    .\setup.ps1
    .\setup.ps1 -Force -WithTests
#>
[CmdletBinding()]
param(
    [switch]$Force,
    [switch]$WithTests,
    [string]$PythonPath = ""
)

Set-Location $PSScriptRoot
$ErrorActionPreference = "Stop"
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$env:PYTHONUTF8 = "1"
$env:PYTHONIOENCODING = "utf-8"

function Test-IsPython311 {
    param([string]$ExePath, [string[]]$PrefixArgs = @())
    if (-not $ExePath) { return $null }
    try {
        $probe = & $ExePath @PrefixArgs -c "import sys; print(f'{sys.version_info.major}.{sys.version_info.minor}|{sys.executable}')" 2>$null
        if ($LASTEXITCODE -eq 0 -and $probe) {
            $line = ($probe | Select-Object -Last 1).ToString().Trim()
            $parts = $line.Split("|", 2)
            if ($parts.Length -eq 2 -and $parts[0] -eq "3.11" -and (Test-Path $parts[1])) {
                return $parts[1]
            }
        }
    } catch {}
    return $null
}

function Resolve-Python311 {
    param([string]$ExplicitPath)

    if ($ExplicitPath -and $ExplicitPath.Trim()) {
        $resolved = Test-IsPython311 -ExePath $ExplicitPath.Trim()
        if ($resolved) { return $resolved }
        throw "Đường dẫn -PythonPath không phải Python 3.11 hợp lệ: $ExplicitPath"
    }

    if ($env:FAMILIO_PYTHON311 -and $env:FAMILIO_PYTHON311.Trim()) {
        $resolved = Test-IsPython311 -ExePath $env:FAMILIO_PYTHON311.Trim()
        if ($resolved) { return $resolved }
    }

    # 1. Windows Python Launcher (py -3.11)
    $pyLauncher = Get-Command py -ErrorAction SilentlyContinue
    if ($pyLauncher) {
        $resolved = Test-IsPython311 -ExePath $pyLauncher.Source -PrefixArgs @("-3.11")
        if ($resolved) { return $resolved }
    }

    # 2. Lệnh python3.11 / python / python3 trên PATH
    foreach ($cmdName in @("python3.11", "python", "python3")) {
        $cmd = Get-Command $cmdName -ErrorAction SilentlyContinue
        if ($cmd) {
            $resolved = Test-IsPython311 -ExePath $cmd.Source
            if ($resolved) { return $resolved }
        }
    }

    # 3. Các vị trí cài đặt Python 3.11 tiêu chuẩn & Conda env Python 3.11 trên Windows
    $candidates = @(
        (Join-Path $env:LOCALAPPDATA "Programs\Python\Python311\python.exe"),
        "C:\Python311\python.exe",
        "C:\Program Files\Python311\python.exe"
    )
    foreach ($condaRoot in @(
        (Join-Path $env:USERPROFILE "miniconda3\envs"),
        (Join-Path $env:USERPROFILE "anaconda3\envs"),
        "C:\ProgramData\miniconda3\envs"
    )) {
        if (Test-Path $condaRoot) {
            Get-ChildItem -Path $condaRoot -Directory -ErrorAction SilentlyContinue | ForEach-Object {
                $candidates += (Join-Path $_.FullName "python.exe")
            }
        }
    }

    foreach ($cand in $candidates) {
        if ($cand -and (Test-Path $cand)) {
            $resolved = Test-IsPython311 -ExePath $cand
            if ($resolved) { return $resolved }
        }
    }

    return $null
}

Write-Host "========================================================================" -ForegroundColor Cyan
Write-Host "  FAMILIO — THIẾT LẬP MÔI TRƯỜNG PYTHON 3.11 DUY NHẤT (.venv)" -ForegroundColor Cyan
Write-Host "========================================================================" -ForegroundColor Cyan

$Py311 = Resolve-Python311 -ExplicitPath $PythonPath
if (-not $Py311) {
    Write-Host ""
    Write-Host "[LỖI] Không tìm thấy Python 3.11 trên máy!" -ForegroundColor Red
    Write-Host "Familio yêu cầu đúng Python 3.11 để tương thích đồng thời PySide6, FastAPI và Pydantic v2." -ForegroundColor Yellow
    Write-Host ""
    Write-Host "Hướng dẫn cài nhanh Python 3.11 trên Windows:" -ForegroundColor White
    Write-Host "  Cách 1 (winget):  winget install --id Python.Python.3.11 -e" -ForegroundColor Cyan
    Write-Host "  Cách 2 (tải trực tiếp): https://www.python.org/downloads/release/python-3119/" -ForegroundColor Cyan
    Write-Host "    -> Nhớ tích chọn 'Add python.exe to PATH', sau đó mở lại PowerShell và chạy lại .\setup.ps1" -ForegroundColor Gray
    Write-Host "  Cách 3 (nếu đã có sẵn Python 3.11 ở đường dẫn riêng):" -ForegroundColor White
    Write-Host "    .\setup.ps1 -PythonPath C:\duong-dan\toi\python311\python.exe" -ForegroundColor Cyan
    exit 1
}

$pyVer = (& $Py311 --version 2>&1).ToString().Trim()
Write-Host "[1/4] Đã tìm thấy $pyVer tại: $Py311" -ForegroundColor Green

$VenvDir = Join-Path $PSScriptRoot ".venv"
$VenvPython = Join-Path $VenvDir "Scripts\python.exe"

if ($Force -and (Test-Path $VenvDir)) {
    Write-Host "[2/4] Xóa .venv cũ (-Force)..." -ForegroundColor Yellow
    try {
        $venvEsc = [regex]::Escape($VenvDir)
        Get-CimInstance Win32_Process -ErrorAction SilentlyContinue | Where-Object {
            $_.ExecutablePath -and $_.ExecutablePath -match $venvEsc
        } | ForEach-Object {
            Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue
        }
        Start-Sleep -Milliseconds 300
    } catch {}
    Remove-Item -Recurse -Force $VenvDir
}

if (-not (Test-Path $VenvPython)) {
    Write-Host "[2/4] Đang tạo môi trường ảo .venv..." -ForegroundColor Cyan
    & "$Py311" -m venv "$VenvDir"
    if ($LASTEXITCODE -ne 0) { throw "Tạo .venv thất bại (exit $LASTEXITCODE)." }
} else {
    $existingVer = (& "$VenvPython" -c "import sys; print(f'{sys.version_info.major}.{sys.version_info.minor}')" 2>$null)
    if ($LASTEXITCODE -ne 0 -or -not $existingVer -or $existingVer.Trim() -ne "3.11") {
        $verDisplay = if ($existingVer) { $existingVer.Trim() } else { "không xác định / .venv hỏng" }
        Write-Host "[LỖI] .venv hiện tại không phải Python 3.11 ($verDisplay). Chạy lại với cờ: .\setup.ps1 -Force" -ForegroundColor Red
        exit 1
    }
    Write-Host "[2/4] Sử dụng lại .venv Python 3.11 hiện có (truyền -Force để dựng lại mới)." -ForegroundColor DarkGray
}

Write-Host "[3/4] Đang nâng cấp pip và cài đặt gói từ requirements.txt..." -ForegroundColor Cyan
& "$VenvPython" -m pip install --upgrade pip
if ($LASTEXITCODE -ne 0) { throw "Nâng cấp pip thất bại." }

$ReqFile = Join-Path $PSScriptRoot "requirements.txt"
& "$VenvPython" -m pip install -r "$ReqFile"
if ($LASTEXITCODE -ne 0) { throw "Cài đặt requirements.txt thất bại." }

if ($WithTests) {
    Write-Host "      Đang cài thêm gói kiểm thử từ tests\requirements-test.txt..." -ForegroundColor Cyan
    $TestReqFile = Join-Path $PSScriptRoot "tests\requirements-test.txt"
    & "$VenvPython" -m pip install -r "$TestReqFile"
    if ($LASTEXITCODE -ne 0) { throw "Cài đặt tests\requirements-test.txt thất bại." }
}

# Chuẩn bị binary & DLL cho Windows Service (tránh lỗi 1053 khi dùng Python 3.11 cài theo user ở AppData)
$VenvScriptsDir = Join-Path $VenvDir "Scripts"
$BasePyDir = Split-Path -Parent $Py311
$Win32Dir = Join-Path $VenvDir "Lib\site-packages\win32"
$PyWin32Sys32Dir = Join-Path $VenvDir "Lib\site-packages\pywin32_system32"
$SvcCopyMap = @(
    @{ Name = "pythonservice.exe"; Sources = @((Join-Path $Win32Dir "pythonservice.exe"), (Join-Path $VenvDir "pythonservice.exe")) },
    @{ Name = "python311.dll";     Sources = @((Join-Path $BasePyDir "python311.dll"), (Join-Path $env:SystemRoot "System32\python311.dll")) },
    @{ Name = "pywintypes311.dll"; Sources = @((Join-Path $PyWin32Sys32Dir "pywintypes311.dll"), (Join-Path $BasePyDir "pywintypes311.dll"), (Join-Path $env:SystemRoot "System32\pywintypes311.dll")) },
    @{ Name = "pythoncom311.dll";  Sources = @((Join-Path $PyWin32Sys32Dir "pythoncom311.dll"), (Join-Path $BasePyDir "pythoncom311.dll"), (Join-Path $env:SystemRoot "System32\pythoncom311.dll")) }
)
$CopiedSvcBins = @()
foreach ($entry in $SvcCopyMap) {
    $dstFile = Join-Path $VenvScriptsDir $entry.Name
    if (-not (Test-Path $dstFile)) {
        $srcFile = $entry.Sources | Where-Object { $_ -and (Test-Path $_) } | Select-Object -First 1
        if ($srcFile) {
            Copy-Item -LiteralPath $srcFile -Destination $dstFile -Force
            $CopiedSvcBins += $entry.Name
        }
    }
}
if ($CopiedSvcBins.Count -gt 0) {
    Write-Host ("      Đã sao chép binary Windows Service vào .venv\Scripts\: {0}" -f ($CopiedSvcBins -join ", ")) -ForegroundColor Green
}

Write-Host "[4/4] Chạy smoke-import kiểm chứng toàn bộ thư viện cốt lõi..." -ForegroundColor Cyan
$smokeCode = @"
import importlib, sys
modules = [
    'fastapi', 'starlette', 'uvicorn', 'websockets', 'wsproto',
    'pydantic', 'pydantic_core', 'typing_extensions', 'anyio',
    'cryptography', 'jwt', 'httpx', 'dnslib', 'psutil',
    'PySide6', 'PySide6.QtWidgets', 'PySide6.QtCore',
]
if sys.platform == 'win32':
    modules += ['win32security', 'win32file', 'win32pipe', 'pycaw', 'comtypes']
for m in modules:
    importlib.import_module(m)
import fastapi, uvicorn, websockets, wsproto, pydantic, pydantic_core, PySide6, cryptography
print(f'Python       : {sys.version.split()[0]}')
print(f'fastapi      : {fastapi.__version__}')
print(f'uvicorn      : {uvicorn.__version__}')
print(f'websockets   : {websockets.__version__}')
print(f'wsproto      : {wsproto.__version__}')
print(f'pydantic     : {pydantic.__version__} (core {pydantic_core.__version__})')
print(f'cryptography : {cryptography.__version__}')
print(f'PySide6      : {PySide6.__version__}')
"@
if ($WithTests) {
    $smokeCode += "`nimport pytest; print(f'pytest       : {pytest.__version__}')"
}

& $VenvPython -c $smokeCode
if ($LASTEXITCODE -ne 0) {
    Write-Host "[LỖI] Smoke-import thất bại!" -ForegroundColor Red
    exit 1
}

Write-Host ""
Write-Host "========================================================================" -ForegroundColor Green
Write-Host "  HOÀN TẤT! Môi trường .venv (Python 3.11) đã sẵn sàng 100%." -ForegroundColor Green
Write-Host "  - Chế độ thật (DB trống): .\run_familio.ps1" -ForegroundColor White
Write-Host "  - Chế độ Demo (SafeMode): .\run_familio.ps1 -SafeMode -Lan" -ForegroundColor White
Write-Host "========================================================================" -ForegroundColor Green
exit 0
