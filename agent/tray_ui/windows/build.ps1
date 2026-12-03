param([string]$Python = "python")
$ErrorActionPreference = "Stop"

Push-Location (Join-Path $PSScriptRoot "..\..\..")
try {
    & $Python -c "import platform, struct, sys; sys.exit(0 if sys.platform == 'win32' and sys.version_info >= (3, 11) and struct.calcsize('P') == 8 and platform.machine().upper() == 'AMD64' else 'Use Windows x64 Python 3.11+')"
    if ($LASTEXITCODE -ne 0) { throw "Unsupported build environment" }
    & $Python -m pip install -r agent/tray_ui/requirements-build.txt
    if ($LASTEXITCODE -ne 0) { throw "Dependency installation failed" }

    & $Python -m PyInstaller --noconfirm --clean --onefile --windowed --name FamilioTray `
        --icon agent/tray_ui/assets/familio.ico `
        --add-data "agent/tray_ui/assets/familio.png:agent/tray_ui/assets" `
        --add-data "agent/tray_ui/styles/theme.qss:agent/tray_ui/styles" `
        --collect-submodules pycaw --hidden-import comtypes.stream `
        --specpath build --paths . agent/tray_ui/windows/entry.py
    if ($LASTEXITCODE -ne 0) { throw "Tray bundle build failed" }
    Write-Output (Join-Path (Get-Location) "dist\FamilioTray.exe")
}
finally {
    Pop-Location
}
