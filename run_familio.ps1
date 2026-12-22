<#
.SYNOPSIS
    Khởi chạy đồng bộ toàn bộ 4 phân hệ Familio (Server HTTPS, Agent, Child Tray UI, Parentio) chỉ bằng 1 lệnh.

.DESCRIPTION
    - Chế độ thật (yêu cầu Run as Administrator):
        .\run_familio.ps1
      Chạy khóa máy thật (LockWorkStation), chặn ứng dụng thật, DNS Proxy thật tại 127.0.0.1:53
      (tự động khôi phục DNS gốc của Windows khi nhấn Ctrl+C hoặc thoát).

    - Chế độ an toàn (Demo, không cần quyền Admin):
        .\run_familio.ps1 -SafeMode
      Chạy đồng hồ thật, đồng bộ thật, thông báo 2 chiều thật; không khóa máy thật, không sửa DNS Windows,
      không đóng tiến trình thật (DNS cổng an toàn 15353).

    - Chế độ LAN Wi-Fi cho điện thoại (OPPO Reno 12, iPhone 14, OPPO Reno 14 Pro):
        .\run_familio.ps1 -SafeMode -Lan
        .\run_familio.ps1 -SafeMode -Lan -LanIp 192.168.1.50
      Giữ nguyên Root CA sẵn có, ký lại server.crt có SAN chứa cả 127.0.0.1 và IP LAN,
      mở Web Dashboard tại https://<LAN_IP>:8443/dashboard và tải chứng chỉ công khai tại /ca.crt.

    - Làm sạch dữ liệu runtime (tạo lại DB & trạng thái Agent sạch):
        .\run_familio.ps1 -SafeMode -Fresh
#>
[CmdletBinding()]
param(
    [switch]$SafeMode,
    [switch]$Fresh,
    [switch]$Lan,
    [string]$LanIp = "",
    [int]$ServerPort = 8443,
    [int]$IpcPort = 47890,
    [int]$SafeDnsPort = 15353
)

$ErrorActionPreference = "Stop"
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8

$RootDir = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $RootDir

function Test-IsAdministrator {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($identity)
    return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Resolve-AgentPython {
    if ($env:FAMILIO_AGENT_PYTHON -and (Test-Path $env:FAMILIO_AGENT_PYTHON)) {
        return $env:FAMILIO_AGENT_PYTHON
    }
    $candidates = @(
        (Join-Path $env:USERPROFILE "miniconda3\python.exe"),
        (Join-Path $env:USERPROFILE "anaconda3\python.exe"),
        "C:\ProgramData\miniconda3\python.exe"
    )
    foreach ($cand in $candidates) {
        if ($cand -and (Test-Path $cand)) {
            return $cand
        }
    }
    $cmd = Get-Command python -ErrorAction SilentlyContinue
    if ($cmd) {
        return $cmd.Source
    }
    throw "Không tìm thấy Python cho Agent (Miniconda base). Hãy cài đặt Miniconda hoặc đặt biến môi trường FAMILIO_AGENT_PYTHON."
}

function Resolve-LanIpv4 {
    param([string]$RequestedIp, [string]$PythonExe)
    if ($RequestedIp -and $RequestedIp.Trim()) {
        $ip = $RequestedIp.Trim()
        $parsed = $null
        if (-not [System.Net.IPAddress]::TryParse($ip, [ref]$parsed) -or $parsed.AddressFamily -ne [System.Net.Sockets.AddressFamily]::InterNetwork) {
            throw "Tham số -LanIp không phải địa chỉ IPv4 hợp lệ: $ip"
        }
        return $ip
    }
    try {
        $addrs = Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue | Where-Object {
            $_.IPAddress -ne "127.0.0.1" -and
            $_.IPAddress -notlike "169.254.*" -and
            $_.PrefixOrigin -in @("Dhcp", "Manual") -and
            $_.InterfaceAlias -notmatch "Loopback|vEthernet|WSL|Docker|VirtualBox|VMware|Tailscale"
        } | Sort-Object -Property @{ Expression = { if ($_.InterfaceAlias -match "Wi-?Fi|WLAN") { 0 } else { 1 } } }, InterfaceMetric
        if ($addrs -and $addrs.Count -gt 0) {
            return $addrs[0].IPAddress
        }
    } catch {}
    $fallback = (& $PythonExe -c "import sys; sys.path.insert(0, 'server'); from gen_certs import get_lan_ip; print(get_lan_ip())" 2>$null)
    if ($fallback -and $fallback.Trim() -and $fallback.Trim() -ne "127.0.0.1") {
        return $fallback.Trim()
    }
    return "127.0.0.1"
}

function Test-FirewallRuleForPort {
    param([int]$Port)
    try {
        $filters = Get-NetFirewallPortFilter -Protocol TCP -ErrorAction SilentlyContinue | Where-Object { $_.LocalPort -eq "$Port" }
        foreach ($f in $filters) {
            $rule = Get-NetFirewallRule -AssociatedNetFirewallPortFilter $f -ErrorAction SilentlyContinue | Where-Object {
                $_.Enabled -eq "True" -and $_.Direction -eq "Inbound" -and $_.Action -eq "Allow"
            }
            if ($rule) { return $true }
        }
    } catch {}
    return $false
}

function Stop-ProcessTree {
    param([System.Diagnostics.Process]$Proc, [string]$Label)
    if ($null -eq $Proc) { return }
    try {
        if (-not $Proc.HasExited) {
            Write-Host "  - Đang dừng $Label (PID $($Proc.Id))..." -ForegroundColor DarkGray
            & taskkill /PID $Proc.Id /T /F 2>$null | Out-Null
            $Proc.WaitForExit(3000) | Out-Null
        }
    } catch {
        try { Stop-Process -Id $Proc.Id -Force -ErrorAction SilentlyContinue } catch {}
    }
}

$IsAdmin = Test-IsAdministrator

if (-not $SafeMode -and -not $IsAdmin) {
    Write-Host ""
    Write-Host "[YÊU CẦU QUYỀN ADMINISTRATOR]" -ForegroundColor Red
    Write-Host "Chế độ chạy thật (.\run_familio.ps1) cần quyền Administrator để:" -ForegroundColor Yellow
    Write-Host "  1. Tạo Windows Named Pipe chuẩn bảo mật (\\.\pipe\FamilioAgent)."
    Write-Host "  2. Lắng nghe DNS Proxy thật tại 127.0.0.1:53 và khôi phục DNS Windows khi thoát."
    Write-Host "  3. Khóa màn hình và kiểm soát tiến trình thật trên hệ thống."
    Write-Host ""
    Write-Host "Hướng dẫn: Mở PowerShell bằng 'Run as Administrator', sau đó chạy lại .\run_familio.ps1" -ForegroundColor Cyan
    Write-Host "Hoặc chạy chế độ an toàn không cần Admin: .\run_familio.ps1 -SafeMode" -ForegroundColor Green
    Write-Host ""
    exit 1
}

$ServerPython = Join-Path $RootDir ".server-venv\Scripts\python.exe"
$UiPython = Join-Path $RootDir ".venv\Scripts\python.exe"
$AgentPython = Resolve-AgentPython

if (-not (Test-Path $ServerPython)) {
    throw "Thiếu môi trường Server (.server-venv). Hãy tạo .server-venv và cài server\requirements.txt."
}
if (-not (Test-Path $UiPython)) {
    throw "Thiếu môi trường UI (.venv Python 3.11). Hãy tạo .venv và cài agent\tray_ui\requirements.txt + parent_ui\requirements.txt."
}

$RuntimeDir = Join-Path $RootDir ".runtime"
$CertsDir = Join-Path $RuntimeDir "certs"
$AgentDir = Join-Path $RuntimeDir "agent"
$LogsDir = Join-Path $RuntimeDir "logs"

if ($Fresh -and (Test-Path $RuntimeDir)) {
    Write-Host "[FRESH] Đang dọn dữ liệu runtime cũ tại .runtime\..." -ForegroundColor Yellow
    Remove-Item -Recurse -Force $RuntimeDir
}

New-Item -ItemType Directory -Force -Path $RuntimeDir, $CertsDir, $AgentDir, $LogsDir | Out-Null

$ServerCert = Join-Path $CertsDir "server.crt"
$ServerKey = Join-Path $CertsDir "server.key"
$RootCaCert = Join-Path $CertsDir "root_ca.crt"
$RootCaPin = Join-Path $CertsDir "root_ca_sha256.txt"
$ServerDb = Join-Path $RuntimeDir "server.db"
$AgentDb = Join-Path $AgentDir "agent.db"
$DpapiPath = Join-Path $AgentDir "creds.dpapi"
$DnsBackupPath = Join-Path $AgentDir "dns_backup.json"
$ServerUrl = "https://127.0.0.1:$ServerPort"

$ResolvedLanIp = ""
$BindHost = "127.0.0.1"
$CertTargetIp = "127.0.0.1"

if ($Lan) {
    $ResolvedLanIp = Resolve-LanIpv4 -RequestedIp $LanIp -PythonExe $ServerPython
    $BindHost = "0.0.0.0"
    $CertTargetIp = $ResolvedLanIp
}

$needCertGen = -not ((Test-Path $ServerCert) -and (Test-Path $ServerKey) -and (Test-Path $RootCaCert) -and (Test-Path $RootCaPin))
if (-not $needCertGen -and $Lan) {
    & $ServerPython -c "from pathlib import Path; import sys; sys.path.insert(0, 'server'); from gen_certs import cert_has_ip; sys.exit(0 if (cert_has_ip(Path(r'$ServerCert'), '127.0.0.1') and cert_has_ip(Path(r'$ServerCert'), '$CertTargetIp')) else 1)"
    if ($LASTEXITCODE -ne 0) {
        $needCertGen = $true
    }
}

if ($needCertGen) {
    $keepFlag = if ((Test-Path $RootCaCert) -and (Test-Path (Join-Path $CertsDir "root_ca.key"))) { "True" } else { "False" }
    Write-Host "[1/5] Đang sinh/cập nhật chứng chỉ TLS 1.2+ (SAN: 127.0.0.1$(if ($Lan -and $CertTargetIp -ne '127.0.0.1') { ", $CertTargetIp" }))..." -ForegroundColor Cyan
    & $ServerPython -c "from pathlib import Path; import sys; sys.path.insert(0, 'server'); from gen_certs import generate_certs; generate_certs('$CertTargetIp', Path(r'$CertsDir'), keep_existing_ca=$keepFlag)"
    if ($LASTEXITCODE -ne 0) {
        throw "Không thể sinh chứng chỉ TLS tại $CertsDir."
    }
}

$env:OGK_DB_PATH = $ServerDb
if (-not $env:OGK_JWT_SECRET) {
    $env:OGK_JWT_SECRET = "familio_runtime_jwt_secret_key_min_32_bytes_2026"
}
$env:OGK_COOKIE_SECURE = "true"
if ($Lan) {
    $env:OGK_CORS_ORIGINS = "https://127.0.0.1:$ServerPort,https://localhost:$ServerPort,https://${ResolvedLanIp}:$ServerPort"
    $env:OGK_ALLOW_CA_DOWNLOAD = "1"
    $env:OGK_ROOT_CA_PATH = $RootCaCert
} else {
    $env:OGK_ALLOW_CA_DOWNLOAD = "0"
    $env:OGK_ROOT_CA_PATH = ""
}

if (-not (Test-Path $ServerDb)) {
    Write-Host "[2/5] Đang khởi tạo cơ sở dữ liệu mẫu tại .runtime\server.db..." -ForegroundColor Cyan
    & $ServerPython (Join-Path $RootDir "server\seed.py")
    if ($LASTEXITCODE -ne 0) {
        throw "Khởi tạo dữ liệu mẫu (server\seed.py) thất bại."
    }
}

$IpcMode = if ($SafeMode -and -not $IsAdmin) { "tcp" } else { "pipe" }
$ModeLabel = if ($SafeMode) { "SAFE MODE (Demo an toàn)" } else { "REAL MODE (Thực thi thật)" }
if ($Lan) { $ModeLabel = "$ModeLabel + LAN ($ResolvedLanIp)" }

$ServerProc = $null
$AgentProc = $null
$ChildUiProc = $null
$ParentUiProc = $null

try {
    Write-Host "[3/5] Đang khởi động OGK-Server HTTPS tại https://${BindHost}:$ServerPort..." -ForegroundColor Cyan
    $serverOutLog = Join-Path $LogsDir "server.out.log"
    $serverErrLog = Join-Path $LogsDir "server.err.log"
    $serverArgs = @(
        "-m", "uvicorn", "main:app",
        "--app-dir", "server",
        "--host", $BindHost,
        "--port", "$ServerPort",
        "--ssl-certfile", $ServerCert,
        "--ssl-keyfile", $ServerKey,
        "--ws-ping-interval", "30",
        "--ws-ping-timeout", "10"
    )
    $ServerProc = Start-Process -FilePath $ServerPython -ArgumentList $serverArgs `
        -WorkingDirectory $RootDir -NoNewWindow -PassThru `
        -RedirectStandardOutput $serverOutLog -RedirectStandardError $serverErrLog

    # Chờ GET /health trả HTTP 200 trước khi bật Agent
    $healthy = $false
    $healthProbe = @'
import ssl, sys, urllib.request
try:
    ctx = ssl.create_default_context(cafile=sys.argv[2])
    with urllib.request.urlopen(sys.argv[1], context=ctx, timeout=1.5) as resp:
        sys.exit(0 if resp.status == 200 else 1)
except Exception:
    sys.exit(1)
'@
    for ($i = 0; $i -lt 40; $i++) {
        if ($ServerProc.HasExited) {
            $errText = if (Test-Path $serverErrLog) { Get-Content $serverErrLog -Raw } else { "" }
            throw "OGK-Server dừng sớm (exit $($ServerProc.ExitCode)). Chi tiết:`n$errText"
        }
        $healthProbe | & $ServerPython - "$ServerUrl/health" "$RootCaCert"
        if ($LASTEXITCODE -eq 0) {
            $healthy = $true
            break
        }
        Start-Sleep -Milliseconds 300
    }
    if (-not $healthy) {
        throw "OGK-Server không phản hồi /health sau 12 giây. Kiểm tra log tại $serverErrLog."
    }
    Write-Host "      -> OGK-Server sẵn sàng (/health = 200 OK, PID $($ServerProc.Id))." -ForegroundColor Green

    Write-Host "[4/5] Đang khởi động Familio Agent ($ModeLabel | IPC=$IpcMode)..." -ForegroundColor Cyan
    $agentOutLog = Join-Path $LogsDir "agent.out.log"
    $agentErrLog = Join-Path $LogsDir "agent.err.log"
    $agentArgs = @(
        "-m", "agent.main",
        "--server", $ServerUrl,
        "--ipc-mode", $IpcMode,
        "--ipc-port", "$IpcPort",
        "--interval", "15",
        "--db-path", $AgentDb,
        "--dpapi-path", $DpapiPath,
        "--cert-path", $RootCaCert,
        "--pin-path", $RootCaPin,
        "--dns-backup-path", $DnsBackupPath
    )
    if ($SafeMode) {
        $agentArgs += @("--safe-mode", "--dns-port", "$SafeDnsPort")
    } else {
        $agentArgs += @("--dns-port", "53")
    }

    $AgentProc = Start-Process -FilePath $AgentPython -ArgumentList $agentArgs `
        -WorkingDirectory $RootDir -NoNewWindow -PassThru `
        -RedirectStandardOutput $agentOutLog -RedirectStandardError $agentErrLog

    Start-Sleep -Seconds 2
    if ($AgentProc.HasExited) {
        $aErr = if (Test-Path $agentErrLog) { Get-Content $agentErrLog -Raw } else { "" }
        throw "Familio Agent dừng sớm (exit $($AgentProc.ExitCode)). Chi tiết:`n$aErr"
    }
    Write-Host "      -> Familio Agent sẵn sàng (PID $($AgentProc.Id))." -ForegroundColor Green

    Write-Host "[5/5] Đang khởi động Child Tray UI và Parentio..." -ForegroundColor Cyan
    $env:FAMILIO_IPC_MODE = $IpcMode
    $env:FAMILIO_IPC_PORT = "$IpcPort"
    $env:FAMILIO_SERVER_URL = $ServerUrl
    $env:FAMILIO_CA_CERT = $RootCaCert

    $childOutLog = Join-Path $LogsDir "child_ui.out.log"
    $childErrLog = Join-Path $LogsDir "child_ui.err.log"
    $ChildUiProc = Start-Process -FilePath $UiPython -ArgumentList @("-m", "agent.tray_ui", "--agent") `
        -WorkingDirectory $RootDir -PassThru `
        -RedirectStandardOutput $childOutLog -RedirectStandardError $childErrLog

    $parentOutLog = Join-Path $LogsDir "parent_ui.out.log"
    $parentErrLog = Join-Path $LogsDir "parent_ui.err.log"
    $ParentUiProc = Start-Process -FilePath $UiPython -ArgumentList @(
        "-m", "parent_ui",
        "--server", $ServerUrl,
        "--ca-cert", $RootCaCert
    ) -WorkingDirectory $RootDir -PassThru `
        -RedirectStandardOutput $parentOutLog -RedirectStandardError $parentErrLog

    Write-Host ""
    Write-Host "========================================================================" -ForegroundColor Green
    Write-Host "  FAMILIO ĐÃ KHỞI CHẠY THÀNH CÔNG (4/4 PHÂN HỆ + WEB DASHBOARD)" -ForegroundColor Green
    Write-Host "========================================================================" -ForegroundColor Green
    Write-Host "  Chế độ        : $ModeLabel"
    Write-Host "  Kênh IPC      : $IpcMode $(if ($IpcMode -eq 'tcp') { "(127.0.0.1:$IpcPort)" } else { "(\\.\pipe\FamilioAgent)" })"
    Write-Host "  DNS Proxy     : 127.0.0.1:$(if ($SafeMode) { $SafeDnsPort } else { 53 })"
    Write-Host "  Server cục bộ : $ServerUrl/dashboard"
    if ($Lan) {
        Write-Host "  Web điện thoại: https://${ResolvedLanIp}:$ServerPort/dashboard" -ForegroundColor Cyan
        Write-Host "  Tải Root CA   : https://${ResolvedLanIp}:$ServerPort/ca.crt" -ForegroundColor Cyan
        if (-not (Test-FirewallRuleForPort -Port $ServerPort)) {
            Write-Host "  [FIREWALL] Chưa thấy rule mở cổng TCP $ServerPort. Nếu điện thoại không truy cập được," -ForegroundColor Yellow
            Write-Host "             mở PowerShell Run as Administrator và chạy 1 lần:" -ForegroundColor Yellow
            Write-Host "             New-NetFirewallRule -DisplayName 'Familio Server $ServerPort' -Direction Inbound -Protocol TCP -LocalPort $ServerPort -Action Allow" -ForegroundColor White
        }
    }
    Write-Host "  PIDs          : Server=$($ServerProc.Id) | Agent=$($AgentProc.Id) | ChildUI=$($ChildUiProc.Id) | Parentio=$($ParentUiProc.Id)"
    Write-Host "  Log runtime   : .runtime\logs\"
    Write-Host "------------------------------------------------------------------------" -ForegroundColor DarkGray
    Write-Host "  Tài khoản đăng nhập mặc định (Web Dashboard & Parentio):" -ForegroundColor Cyan
    Write-Host "    - Phụ huynh  : parent@familio.local / Familio@2026!"
    Write-Host "    - Trẻ (xem)  : child@familio.local  / FamilioChild@2026!"
    Write-Host "    - Quản trị   : admin@familio.local  / FamilioAdmin@2026!"
    Write-Host "========================================================================" -ForegroundColor Green
    Write-Host "  Nhấn Ctrl+C tại cửa sổ này để dừng sạch toàn bộ 4 tiến trình" -ForegroundColor Yellow
    if (-not $SafeMode) {
        Write-Host "  và tự động khôi phục nguyên trạng DNS Windows." -ForegroundColor Yellow
    }
    Write-Host ""

    while ($true) {
        Start-Sleep -Milliseconds 500
        if ($ServerProc.HasExited) {
            Write-Host "[CẢNH BÁO] OGK-Server đã thoát (exit $($ServerProc.ExitCode)). Đang dừng toàn bộ hệ thống..." -ForegroundColor Yellow
            break
        }
        if ($AgentProc.HasExited) {
            Write-Host "[CẢNH BÁO] Familio Agent đã thoát (exit $($AgentProc.ExitCode)). Đang dừng toàn bộ hệ thống..." -ForegroundColor Yellow
            break
        }
    }
}
finally {
    Write-Host ""
    Write-Host "[SHUTDOWN] Đang dừng sạch các tiến trình Familio..." -ForegroundColor Cyan
    Stop-ProcessTree -Proc $ParentUiProc -Label "Parentio"
    Stop-ProcessTree -Proc $ChildUiProc -Label "Child Tray UI"
    Stop-ProcessTree -Proc $AgentProc -Label "Familio Agent"
    Stop-ProcessTree -Proc $ServerProc -Label "OGK-Server"

    if (-not $SafeMode) {
        if (Test-Path $DnsBackupPath) {
            Write-Host "[DNS SAFETY] Đang khôi phục nguyên trạng DNS Windows từ $DnsBackupPath..." -ForegroundColor Yellow
            try {
                & $AgentPython -m agent.enforcer.dns_proxy --restore-dns --backup-path $DnsBackupPath
            } catch {
                Write-Host "[CẢNH BÁO] Không thể tự động gọi --restore-dns: $_" -ForegroundColor Red
            }
        } else {
            Write-Host "[DNS SAFETY] Không còn tệp sao lưu DNS chưa khôi phục." -ForegroundColor Green
        }
    }
    Write-Host "[HOÀN TẤT] Đã dừng sạch toàn bộ tiến trình Familio." -ForegroundColor Green
}
