<#
.SYNOPSIS
    Khởi chạy hệ thống Familio theo vai trò (-Role All | Server | Child) bằng duy nhất môi trường .venv (Python 3.11).

.DESCRIPTION
    - Chế độ thật (mặc định, DB trống 100% — tự thiết lập tài khoản phụ huynh lần đầu):
        .\run_familio.ps1                     # Chạy cả 4 phân hệ (cần Run as Administrator)
        .\run_familio.ps1 -Role Server -Lan   # Chỉ chạy máy chủ + Web Dashboard (không cần Admin)
        .\run_familio.ps1 -Role Child -ServerUrl https://192.168.1.50:8443 -CertPath .\root_ca.crt -PinPath .\root_ca_sha256.txt

    - Chế độ Safe Mode (Demo an toàn, có sẵn tài khoản mẫu & hồ sơ Bé Minh, không cần Admin):
        .\run_familio.ps1 -SafeMode
        .\run_familio.ps1 -SafeMode -Lan -Fresh
        .\run_familio.ps1 -SafeMode -Lan -CloudflareUrl "https://abc.trycloudflare.com"

    - Làm sạch dữ liệu phiên chạy (-Fresh):
        Xóa dữ liệu runtime của vai trò đang chạy trong .runtime\ nhưng giữ nguyên Root CA
        (truyền thêm -RegenCa nếu muốn tạo lại Root CA mới hoàn toàn).
#>
[CmdletBinding()]
param(
    [ValidateSet("All", "Server", "Child")]
    [string]$Role = "All",
    [switch]$SafeMode,
    [switch]$Fresh,
    [switch]$RegenCa,
    [switch]$Lan,
    [string]$LanIp = "",
    [string]$CloudflareUrl = "",
    [string]$ServerUrl = "",
    [string]$CertPath = "",
    [string]$PinPath = "",
    [int]$ServerPort = 8443,
    [int]$IpcPort = 47890,
    [int]$SafeDnsPort = 15353
)

Set-Location $PSScriptRoot
$ErrorActionPreference = "Stop"
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$env:PYTHONUTF8 = "1"
$env:PYTHONIOENCODING = "utf-8"

$RootDir = $PSScriptRoot

function Format-ProcessArg {
    param([string]$Value)
    if ($null -eq $Value -or $Value -eq "") { return '""' }
    if ($Value -notmatch '[\s"]') { return $Value }
    $escaped = $Value -replace '(\\*)"', '$1$1\"'
    $escaped = $escaped -replace '(\\+)$', '$1$1'
    return '"' + $escaped + '"'
}

function Test-IsAdministrator {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($identity)
    return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Normalize-OriginUrl {
    param([string]$RawUrl)
    if (-not $RawUrl -or -not $RawUrl.Trim()) { return "" }
    $clean = $RawUrl.Trim()
    # Cắt bỏ query string (?fbclid=...) và fragment (#...) trước khi parse URI
    $qIdx = $clean.IndexOf("?")
    if ($qIdx -ge 0) { $clean = $clean.Substring(0, $qIdx) }
    $hIdx = $clean.IndexOf("#")
    if ($hIdx -ge 0) { $clean = $clean.Substring(0, $hIdx) }
    $clean = $clean.TrimEnd("/")
    try {
        $uri = [System.Uri]$clean
        if ($uri.Scheme -in @("http", "https") -and $uri.Host) {
            if ($uri.IsDefaultPort) {
                return "$($uri.Scheme)://$($uri.Host)"
            }
            return "$($uri.Scheme)://$($uri.Host):$($uri.Port)"
        }
    } catch {}
    return $clean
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

function Test-TcpPortInUse {
    param([int]$Port)
    try {
        $conns = Get-NetTCPConnection -LocalPort $Port -State Listen -ErrorAction SilentlyContinue
        if ($conns) { return $true }
    } catch {}
    return $false
}

function Test-UdpPortInUse {
    param([int]$Port)
    try {
        $eps = Get-NetUDPEndpoint -LocalPort $Port -ErrorAction SilentlyContinue | Where-Object {
            $_.LocalAddress -in @("0.0.0.0", "127.0.0.1", "::", "::1")
        }
        if ($eps) { return $true }
    } catch {}
    return $false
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

function Rotate-RuntimeLog {
    param([string]$LogPath)
    if (-not $LogPath -or -not (Test-Path $LogPath)) { return }
    try {
        $info = Get-Item -Path $LogPath -ErrorAction SilentlyContinue
        if ($null -ne $info -and $info.Length -gt 0) {
            $prevPath = $LogPath -replace '\.log$', '.prev.log'
            if ($prevPath -eq $LogPath) { $prevPath = "$LogPath.prev" }
            Move-Item -Path $LogPath -Destination $prevPath -Force -ErrorAction SilentlyContinue
        }
    } catch {}
}

function Stop-ProcessTree {
    param([System.Diagnostics.Process]$Proc, [string]$Label)
    if ($null -eq $Proc) { return }
    try {
        if (-not $Proc.HasExited) {
            Write-Host "  - Đang dừng nhẹ nhàng $Label (PID $($Proc.Id))..." -ForegroundColor DarkGray
            try { $Proc.CloseMainWindow() | Out-Null } catch {}
            & taskkill /PID $Proc.Id /T 2>$null | Out-Null
            if (-not $Proc.WaitForExit(3500)) {
                Write-Host "  - $Label chưa thoát sau 3.5s -> dừng cưỡng bức (PID $($Proc.Id))..." -ForegroundColor DarkGray
                & taskkill /PID $Proc.Id /T /F 2>$null | Out-Null
                $Proc.WaitForExit(3000) | Out-Null
            }
        }
    } catch {
        try { Stop-Process -Id $Proc.Id -Force -ErrorAction SilentlyContinue } catch {}
    }
}

$RunServer = $Role -in @("All", "Server")
$RunChild  = $Role -in @("All", "Child")
$RunParentUi = $Role -eq "All"
$IsAdmin = Test-IsAdministrator

if ($RunChild -and -not $SafeMode -and -not $IsAdmin) {
    Write-Host ""
    Write-Host "[YÊU CẦU QUYỀN ADMINISTRATOR]" -ForegroundColor Red
    Write-Host "Chế độ chạy thật cho máy trẻ (-Role $Role) cần quyền Administrator để:" -ForegroundColor Yellow
    Write-Host "  1. Tạo Windows Named Pipe chuẩn bảo mật (\\.\pipe\FamilioAgent)."
    Write-Host "  2. Lắng nghe DNS Proxy thật tại 127.0.0.1:53 và khôi phục DNS Windows khi thoát."
    Write-Host "  3. Khóa màn hình và kiểm soát tiến trình thật trên hệ thống."
    Write-Host ""
    Write-Host "Hướng dẫn: Mở PowerShell bằng 'Run as Administrator', sau đó chạy lại lệnh." -ForegroundColor Cyan
    Write-Host "Hoặc chạy chế độ demo an toàn không cần Admin: .\run_familio.ps1 -Role $Role -SafeMode" -ForegroundColor Green
    Write-Host ""
    exit 1
}

$VenvPython = Join-Path $RootDir ".venv\Scripts\python.exe"
if (-not (Test-Path $VenvPython)) {
    Write-Host "[LỖI] Chưa tìm thấy môi trường .venv tại: $VenvPython" -ForegroundColor Red
    Write-Host "Hãy chạy 1 lệnh cài đặt trước: .\setup.ps1" -ForegroundColor Cyan
    exit 1
}

$venvPyVer = (& "$VenvPython" -c "import sys; print(f'{sys.version_info.major}.{sys.version_info.minor}')" 2>$null)
if (-not $venvPyVer -or $venvPyVer.Trim() -ne "3.11") {
    Write-Host "[LỖI] Môi trường .venv hiện tại không phải Python 3.11 (phát hiện: '$venvPyVer')." -ForegroundColor Red
    Write-Host "Hãy dựng lại môi trường chuẩn Python 3.11 bằng lệnh: .\setup.ps1 -Force" -ForegroundColor Cyan
    exit 1
}

if ($RunServer -and (Test-TcpPortInUse -Port $ServerPort)) {
    Write-Host ""
    Write-Host "[LỖI TRÙNG CỔNG TCP $ServerPort]" -ForegroundColor Red
    Write-Host "Cổng TCP $ServerPort đang được một tiến trình khác sử dụng." -ForegroundColor Yellow
    Write-Host "Hãy tắt phiên Familio cũ đang chạy (hoặc chọn cổng khác bằng -ServerPort) rồi thử lại." -ForegroundColor Cyan
    Write-Host ""
    exit 1
}

if ($RunChild -and -not $SafeMode -and (Test-UdpPortInUse -Port 53)) {
    Write-Host ""
    Write-Host "[LỖI TRÙNG CỔNG UDP 53]" -ForegroundColor Red
    Write-Host "Cổng UDP 53 đang bị một tiến trình khác chiếm dụng (VPN, Hyper-V/ICS, hoặc phiên Familio cũ)." -ForegroundColor Yellow
    Write-Host "Hãy tắt dịch vụ đang chiếm cổng 53, hoặc chạy chế độ an toàn: .\run_familio.ps1 -Role $Role -SafeMode" -ForegroundColor Cyan
    Write-Host ""
    exit 1
}

if ($CloudflareUrl -and -not (Get-Command cloudflared -ErrorAction SilentlyContinue)) {
    Write-Host "[LƯU Ý] Không tìm thấy lệnh 'cloudflared' trên PATH. Đảm bảo Cloudflare Tunnel đang chạy nếu bạn truy cập từ bên ngoài." -ForegroundColor Yellow
}

$RuntimeDir = Join-Path $RootDir ".runtime"
$CertsDir   = Join-Path $RuntimeDir "certs"
$ServerDir  = Join-Path $RuntimeDir "server"
$AgentDir   = Join-Path $RuntimeDir "agent"
$TrayDir    = Join-Path $RuntimeDir "tray"
$LogsDir    = Join-Path $RuntimeDir "logs"

if ($Fresh -and (Test-Path $RuntimeDir)) {
    Write-Host "[FRESH] Đang dọn dữ liệu runtime cũ cho vai trò '$Role'..." -ForegroundColor Yellow
    if ($RunServer) {
        if (Test-Path $ServerDir) { Remove-Item -Recurse -Force $ServerDir }
        Get-ChildItem -Path $RuntimeDir -Filter "server.db*" -ErrorAction SilentlyContinue | Remove-Item -Force -ErrorAction SilentlyContinue
    }
    if ($RunChild) {
        if (Test-Path $AgentDir) { Remove-Item -Recurse -Force $AgentDir }
        if (Test-Path $TrayDir)  { Remove-Item -Recurse -Force $TrayDir }
    }
    if (Test-Path $LogsDir) {
        $logsGlob = Join-Path $LogsDir "*"
        if ($RunServer) {
            Get-ChildItem -Path $logsGlob -Include "server.*.log", "parent_ui.*.log" -File -ErrorAction SilentlyContinue | Remove-Item -Force -ErrorAction SilentlyContinue
        }
        if ($RunChild) {
            Get-ChildItem -Path $logsGlob -Include "agent.*.log", "child_ui.*.log" -File -ErrorAction SilentlyContinue | Remove-Item -Force -ErrorAction SilentlyContinue
        }
    }
}

if ($RegenCa -and $RunServer -and (Test-Path $CertsDir)) {
    Write-Host "[REGEN-CA] Đang xóa Root CA & chứng chỉ TLS cũ để tạo mới..." -ForegroundColor Yellow
    foreach ($certFile in @("root_ca.crt", "root_ca.key", "root_ca_sha256.txt", "server.crt", "server.key")) {
        $fp = Join-Path $CertsDir $certFile
        if (Test-Path $fp) {
            Remove-Item -LiteralPath $fp -Force -ErrorAction SilentlyContinue
        }
    }
}

New-Item -ItemType Directory -Force -Path $RuntimeDir, $CertsDir, $ServerDir, $AgentDir, $TrayDir, $LogsDir | Out-Null

$ServerCert    = Join-Path $CertsDir "server.crt"
$ServerKey     = Join-Path $CertsDir "server.key"
$RootCaCert    = Join-Path $CertsDir "root_ca.crt"
$RootCaPin     = Join-Path $CertsDir "root_ca_sha256.txt"
$ServerDb      = Join-Path $ServerDir "ogk_server.db"
$AgentDb       = Join-Path $AgentDir "ogk_agent.db"
$DpapiPath     = Join-Path $AgentDir "auth_credentials.dpapi"
$DnsBackupPath = Join-Path $AgentDir "dns_backup.json"

if ($ServerUrl -and ($ServerUrl -match '[<>]')) {
    Write-Host ""
    Write-Host "[LỖI THAM SỐ -ServerUrl]" -ForegroundColor Red
    Write-Host "Giá trị -ServerUrl đang chứa ký tự giữ chỗ '<' hoặc '>': $ServerUrl" -ForegroundColor Yellow
    Write-Host "Vui lòng thay bằng địa chỉ IP/tên miền thật của máy chạy OGK-Server, ví dụ:" -ForegroundColor Cyan
    Write-Host "  .\run_familio.ps1 -Role Child -ServerUrl https://192.168.1.10:8443" -ForegroundColor White
    Write-Host ""
    exit 1
}

if ($CloudflareUrl -and ($CloudflareUrl -match '[<>]')) {
    Write-Host "[LỖI THAM SỐ -CloudflareUrl] Giá trị đang chứa ký tự giữ chỗ '<' hoặc '>': $CloudflareUrl" -ForegroundColor Red
    exit 1
}

$NormalizedCfUrl = Normalize-OriginUrl -RawUrl $CloudflareUrl
$LocalServerUrl  = "https://127.0.0.1:$ServerPort"
$TargetServerUrl = if ($ServerUrl -and $ServerUrl.Trim()) { Normalize-OriginUrl -RawUrl $ServerUrl } else { $LocalServerUrl }
$TargetCertPath  = if ($CertPath -and $CertPath.Trim()) { (Resolve-Path $CertPath).Path } else { $RootCaCert }
$TargetPinPath   = if ($PinPath -and $PinPath.Trim()) { (Resolve-Path $PinPath).Path } else { $RootCaPin }

$ResolvedLanIp = ""
$BindHost = "127.0.0.1"
$CertTargetIp = "127.0.0.1"

if ($RunServer) {
    if ($Lan) {
        $ResolvedLanIp = Resolve-LanIpv4 -RequestedIp $LanIp -PythonExe $VenvPython
        $BindHost = "0.0.0.0"
        $CertTargetIp = $ResolvedLanIp
    }

    $needCertGen = -not ((Test-Path $ServerCert) -and (Test-Path $ServerKey) -and (Test-Path $RootCaCert) -and (Test-Path $RootCaPin))
    if (-not $needCertGen -and $Lan) {
        & "$VenvPython" -c "from pathlib import Path; import sys; sys.path.insert(0, 'server'); from gen_certs import cert_has_ip; sys.exit(0 if (cert_has_ip(Path(sys.argv[1]), '127.0.0.1') and cert_has_ip(Path(sys.argv[1]), sys.argv[2])) else 1)" "$ServerCert" "$CertTargetIp"
        if ($LASTEXITCODE -ne 0) {
            $needCertGen = $true
        }
    }

    if ($needCertGen) {
        $keepFlag = if ((-not $RegenCa) -and (Test-Path $RootCaCert) -and (Test-Path (Join-Path $CertsDir "root_ca.key"))) { "1" } else { "0" }
        Write-Host "[CERT] Đang sinh/cập nhật chứng chỉ TLS 1.2+ (SAN: 127.0.0.1$(if ($Lan -and $CertTargetIp -ne '127.0.0.1') { ", $CertTargetIp" }))..." -ForegroundColor Cyan
        & "$VenvPython" -c "from pathlib import Path; import sys; sys.path.insert(0, 'server'); from gen_certs import generate_certs; generate_certs(sys.argv[1], Path(sys.argv[2]), keep_existing_ca=(sys.argv[3] == '1'))" "$CertTargetIp" "$CertsDir" "$keepFlag"
        if ($LASTEXITCODE -ne 0) {
            throw "Không thể sinh chứng chỉ TLS tại $CertsDir."
        }
    }

    $env:OGK_DB_PATH = $ServerDb
    $env:OGK_CERTS_DIR = $CertsDir
    $env:OGK_COOKIE_SECURE = "true"

    $corsList = @(
        "https://127.0.0.1:$ServerPort",
        "https://localhost:$ServerPort"
    )
    if ($Lan -and $ResolvedLanIp) {
        $corsList += "https://${ResolvedLanIp}:$ServerPort"
    }
    if ($NormalizedCfUrl) {
        $corsList += $NormalizedCfUrl
    }
    $env:OGK_CORS_ORIGINS = ($corsList | Select-Object -Unique) -join ","

    if ($Lan -or $NormalizedCfUrl) {
        $env:OGK_ALLOW_CA_DOWNLOAD = "1"
        $env:OGK_ROOT_CA_PATH = $RootCaCert
    } else {
        $env:OGK_ALLOW_CA_DOWNLOAD = "0"
        $env:OGK_ROOT_CA_PATH = ""
    }

    if (-not (Test-Path $ServerDb)) {
        if ($SafeMode) {
            Write-Host "[DB] Đang khởi tạo cơ sở dữ liệu DEMO (--demo, có hồ sơ Bé Minh) tại .runtime\server\ogk_server.db..." -ForegroundColor Cyan
            & $VenvPython (Join-Path $RootDir "server\seed.py") "--demo"
        } else {
            Write-Host "[DB] Đang khởi tạo cơ sở dữ liệu TRỐNG (chế độ thật — 0 tài khoản, 0 hồ sơ) tại .runtime\server\ogk_server.db..." -ForegroundColor Cyan
            & $VenvPython (Join-Path $RootDir "server\seed.py")
        }
        if ($LASTEXITCODE -ne 0) {
            throw "Khởi tạo cơ sở dữ liệu (server\seed.py) thất bại."
        }
    }
}

$env:FAMILIO_RUNTIME_DIR = $RuntimeDir
$env:FAMILIO_DATA_DIR    = $AgentDir

$IpcMode = if ($SafeMode -and -not $IsAdmin) { "tcp" } else { "pipe" }
$ModeLabel = if ($SafeMode) { "SAFE MODE (Demo an toàn — có Bé Minh)" } else { "REAL MODE (Chế độ thật — DB trống)" }
if ($Lan -and $ResolvedLanIp) { $ModeLabel = "$ModeLabel + LAN ($ResolvedLanIp)" }
if ($NormalizedCfUrl) { $ModeLabel = "$ModeLabel + Cloudflare" }

$ServerProc   = $null
$AgentProc    = $null
$ChildUiProc  = $null
$ParentUiProc = $null

try {
    if ($RunServer) {
        Write-Host "[SERVER] Đang khởi động OGK-Server HTTPS tại https://${BindHost}:$ServerPort..." -ForegroundColor Cyan
        $serverOutLog = Join-Path $LogsDir "server.out.log"
        $serverErrLog = Join-Path $LogsDir "server.err.log"
        $serverArgs = @(
            "-m", "uvicorn", "main:app",
            "--app-dir", "server",
            "--host", $BindHost,
            "--port", "$ServerPort",
            "--ssl-certfile", (Format-ProcessArg $ServerCert),
            "--ssl-keyfile", (Format-ProcessArg $ServerKey),
            "--ws-ping-interval", "30",
            "--ws-ping-timeout", "10"
        )
        $ServerProc = Start-Process -FilePath $VenvPython -ArgumentList $serverArgs `
            -WorkingDirectory $RootDir -NoNewWindow -PassThru `
            -RedirectStandardOutput $serverOutLog -RedirectStandardError $serverErrLog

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
                $errText = if (Test-Path $serverErrLog) { Get-Content -LiteralPath $serverErrLog -Raw -Encoding UTF8 } else { "" }
                throw "OGK-Server dừng sớm (exit $($ServerProc.ExitCode)). Chi tiết:`n$errText"
            }
            $healthProbe | & $VenvPython - "$LocalServerUrl/health" "$RootCaCert"
            if ($LASTEXITCODE -eq 0) {
                $healthy = $true
                break
            }
            Start-Sleep -Milliseconds 300
        }
        if (-not $healthy) {
            throw "OGK-Server không phản hồi /health sau 12 giây. Kiểm tra log tại $serverErrLog."
        }
        Write-Host "         -> OGK-Server sẵn sàng (/health = 200 OK, PID $($ServerProc.Id))." -ForegroundColor Green
    }

    if ($RunChild) {
        Write-Host "[AGENT] Đang khởi động Familio Agent (Server=$TargetServerUrl | IPC=$IpcMode)..." -ForegroundColor Cyan
        $agentOutLog = Join-Path $LogsDir "agent.out.log"
        $agentErrLog = Join-Path $LogsDir "agent.err.log"
        if (-not $Fresh) {
            Rotate-RuntimeLog -LogPath $agentOutLog
            Rotate-RuntimeLog -LogPath $agentErrLog
        }
        $agentArgs = @(
            "-m", "agent.main",
            "--server", (Format-ProcessArg $TargetServerUrl),
            "--ipc-mode", $IpcMode,
            "--ipc-port", "$IpcPort",
            "--interval", "15",
            "--db-path", (Format-ProcessArg $AgentDb),
            "--dpapi-path", (Format-ProcessArg $DpapiPath),
            "--cert-path", (Format-ProcessArg $TargetCertPath),
            "--pin-path", (Format-ProcessArg $TargetPinPath),
            "--dns-backup-path", (Format-ProcessArg $DnsBackupPath)
        )
        if ($SafeMode) {
            $agentArgs += @("--safe-mode", "--dns-port", "$SafeDnsPort")
        } else {
            $agentArgs += @("--dns-port", "53")
        }

        $AgentProc = Start-Process -FilePath $VenvPython -ArgumentList $agentArgs `
            -WorkingDirectory $RootDir -NoNewWindow -PassThru `
            -RedirectStandardOutput $agentOutLog -RedirectStandardError $agentErrLog

        Start-Sleep -Seconds 2
        if ($AgentProc.HasExited) {
            $aErr = if (Test-Path $agentErrLog) { Get-Content -LiteralPath $agentErrLog -Raw -Encoding UTF8 } else { "" }
            throw "Familio Agent dừng sớm (exit $($AgentProc.ExitCode)). Chi tiết:`n$aErr"
        }
        Write-Host "         -> Familio Agent sẵn sàng (PID $($AgentProc.Id))." -ForegroundColor Green

        $env:FAMILIO_IPC_MODE   = $IpcMode
        $env:FAMILIO_IPC_PORT   = "$IpcPort"
        $env:FAMILIO_SERVER_URL = $TargetServerUrl
        $env:FAMILIO_CA_CERT    = $TargetCertPath
        $env:FAMILIO_SAFE_MODE  = if ($SafeMode) { "1" } else { "0" }

        Write-Host "[UI] Đang khởi động Child Tray UI..." -ForegroundColor Cyan
        $childOutLog = Join-Path $LogsDir "child_ui.out.log"
        $childErrLog = Join-Path $LogsDir "child_ui.err.log"
        $ChildUiProc = Start-Process -FilePath $VenvPython -ArgumentList @("-m", "agent.tray_ui", "--agent") `
            -WorkingDirectory $RootDir -PassThru `
            -RedirectStandardOutput $childOutLog -RedirectStandardError $childErrLog
        Start-Sleep -Milliseconds 1200
        if ($ChildUiProc.HasExited -and $ChildUiProc.ExitCode -ne 0) {
            $cErr = if (Test-Path $childErrLog) { Get-Content -LiteralPath $childErrLog -Raw -Encoding UTF8 } else { "" }
            throw "Child Tray UI dừng sớm (exit $($ChildUiProc.ExitCode)). Chi tiết:`n$cErr"
        }
    }

    if ($RunParentUi) {
        $env:FAMILIO_SERVER_URL = $LocalServerUrl
        $env:FAMILIO_CA_CERT    = $RootCaCert
        Write-Host "[UI] Đang khởi động Parentio Desktop..." -ForegroundColor Cyan
        $parentOutLog = Join-Path $LogsDir "parent_ui.out.log"
        $parentErrLog = Join-Path $LogsDir "parent_ui.err.log"
        $ParentUiProc = Start-Process -FilePath $VenvPython -ArgumentList @(
            "-m", "parent_ui",
            "--server", (Format-ProcessArg $LocalServerUrl),
            "--ca-cert", (Format-ProcessArg $RootCaCert)
        ) -WorkingDirectory $RootDir -PassThru `
            -RedirectStandardOutput $parentOutLog -RedirectStandardError $parentErrLog
        Start-Sleep -Milliseconds 1200
        if ($ParentUiProc.HasExited -and $ParentUiProc.ExitCode -ne 0) {
            $pErr = if (Test-Path $parentErrLog) { Get-Content -LiteralPath $parentErrLog -Raw -Encoding UTF8 } else { "" }
            throw "Parentio Desktop dừng sớm (exit $($ParentUiProc.ExitCode)). Chi tiết:`n$pErr"
        }
    }

    Write-Host ""
    Write-Host "========================================================================" -ForegroundColor Green
    Write-Host "  FAMILIO ĐÃ KHỞI CHẠY THÀNH CÔNG (Vai trò: $Role)" -ForegroundColor Green
    Write-Host "========================================================================" -ForegroundColor Green
    Write-Host "  Chế độ        : $ModeLabel"
    Write-Host "  Python (.venv): $VenvPython"
    if ($RunChild) {
        Write-Host "  Kênh IPC      : $IpcMode $(if ($IpcMode -eq 'tcp') { "(127.0.0.1:$IpcPort)" } else { "(\\.\pipe\FamilioAgent)" })"
        Write-Host "  DNS Proxy     : 127.0.0.1:$(if ($SafeMode) { $SafeDnsPort } else { 53 })"
        Write-Host "  Máy chủ đích  : $TargetServerUrl"
    }
    if ($RunServer) {
        Write-Host "  Web cục bộ    : $LocalServerUrl/dashboard"
        if ($Lan -and $ResolvedLanIp) {
            Write-Host "  Web điện thoại: https://${ResolvedLanIp}:$ServerPort/dashboard" -ForegroundColor Cyan
            Write-Host "  Tải Root CA   : https://${ResolvedLanIp}:$ServerPort/ca.crt" -ForegroundColor Cyan
            if (-not (Test-FirewallRuleForPort -Port $ServerPort)) {
                Write-Host "  [FIREWALL] Chưa thấy rule mở cổng TCP $ServerPort. Nếu thiết bị khác không truy cập được," -ForegroundColor Yellow
                Write-Host "             mở PowerShell Run as Administrator và chạy 1 lần:" -ForegroundColor Yellow
                Write-Host "             New-NetFirewallRule -DisplayName 'Familio Server $ServerPort' -Direction Inbound -Protocol TCP -LocalPort $ServerPort -Action Allow" -ForegroundColor White
            }
        }
        if ($NormalizedCfUrl) {
            Write-Host "  Cloudflare URL: $NormalizedCfUrl/dashboard" -ForegroundColor Cyan
        }
    }
    Write-Host "  Log runtime   : .runtime\logs\"
    Write-Host "------------------------------------------------------------------------" -ForegroundColor DarkGray
    if ($RunServer) {
        if ($SafeMode) {
            Write-Host "  Tài khoản DEMO (-SafeMode, có sẵn hồ sơ Bé Minh):" -ForegroundColor Cyan
            Write-Host "    - Phụ huynh  : parent@familio.local / Familio@2026!"
            Write-Host "    - Trẻ (xem)  : child@familio.local  / FamilioChild@2026!"
            Write-Host "    - Quản trị   : admin@familio.local  / FamilioAdmin@2026!"
        } else {
            Write-Host "  CHẾ ĐỘ THẬT (0 tài khoản mẫu):" -ForegroundColor Cyan
            Write-Host "    -> Mở Web Dashboard hoặc Parentio để thiết lập tài khoản phụ huynh lần đầu."
        }
    }
    Write-Host "========================================================================" -ForegroundColor Green
    Write-Host "  Nhấn Ctrl+C tại cửa sổ này để dừng sạch toàn bộ tiến trình con" -ForegroundColor Yellow
    if ($RunChild -and -not $SafeMode) {
        Write-Host "  và tự động khôi phục nguyên trạng DNS Windows." -ForegroundColor Yellow
    }
    Write-Host ""

    $childUiWarned = $false
    $parentUiWarned = $false
    while ($true) {
        Start-Sleep -Milliseconds 500
        if ($ServerProc -and $ServerProc.HasExited) {
            Write-Host "[CẢNH BÁO] OGK-Server đã thoát (exit $($ServerProc.ExitCode)). Đang dừng toàn bộ..." -ForegroundColor Yellow
            break
        }
        if ($AgentProc -and $AgentProc.HasExited) {
            Write-Host "[CẢNH BÁO] Familio Agent đã thoát (exit $($AgentProc.ExitCode)). Đang dừng toàn bộ..." -ForegroundColor Yellow
            break
        }
        if ($ChildUiProc -and $ChildUiProc.HasExited -and -not $childUiWarned) {
            $childUiWarned = $true
            Write-Host "[CẢNH BÁO] Child Tray UI đã thoát sớm (exit $($ChildUiProc.ExitCode)). Xem log tại .runtime\logs\child_ui.err.log." -ForegroundColor Yellow
        }
        if ($ParentUiProc -and $ParentUiProc.HasExited -and -not $parentUiWarned) {
            $parentUiWarned = $true
            Write-Host "[CẢNH BÁO] Parentio Desktop đã thoát sớm (exit $($ParentUiProc.ExitCode)). Xem log tại .runtime\logs\parent_ui.err.log." -ForegroundColor Yellow
        }
    }
}
finally {
    Write-Host ""
    Write-Host "[SHUTDOWN] Đang dừng sạch các tiến trình Familio..." -ForegroundColor Cyan
    Stop-ProcessTree -Proc $ParentUiProc -Label "Parentio"
    Stop-ProcessTree -Proc $ChildUiProc  -Label "Child Tray UI"
    Stop-ProcessTree -Proc $AgentProc    -Label "Familio Agent"
    Stop-ProcessTree -Proc $ServerProc   -Label "OGK-Server"

    $dnsRestoreOk = $true
    if ($RunChild -and -not $SafeMode) {
        if (Test-Path $DnsBackupPath) {
            Write-Host "[DNS SAFETY] Đang khôi phục nguyên trạng DNS Windows từ $DnsBackupPath..." -ForegroundColor Yellow
            try {
                & $VenvPython -m agent.enforcer.dns_proxy --restore-dns --backup-path $DnsBackupPath
                if ($LASTEXITCODE -ne 0) {
                    $dnsRestoreOk = $false
                    Write-Host "[CẢNH BÁO] Khôi phục DNS thất bại (exit $LASTEXITCODE). Vui lòng kiểm tra cấu hình DNS của máy." -ForegroundColor Red
                }
            } catch {
                $dnsRestoreOk = $false
                Write-Host "[CẢNH BÁO] Không thể tự động gọi --restore-dns: $_" -ForegroundColor Red
            }
        } else {
            Write-Host "[DNS SAFETY] Không còn tệp sao lưu DNS chưa khôi phục." -ForegroundColor Green
        }
    }
    if ($dnsRestoreOk) {
        Write-Host "[HOÀN TẤT] Đã dừng sạch toàn bộ tiến trình Familio." -ForegroundColor Green
    } else {
        Write-Host "[CẢNH BÁO] Đã dừng các tiến trình Familio nhưng khôi phục DNS gặp lỗi." -ForegroundColor Yellow
    }
}
