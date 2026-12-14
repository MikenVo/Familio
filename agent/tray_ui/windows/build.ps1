param([string]$Python = "python")
$ErrorActionPreference = "Stop"

$icon = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot "..\assets\familio.ico")).ProviderPath
$assets = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot "..\assets")).ProviderPath
$styles = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot "..\styles")).ProviderPath
$entry = (Join-Path $PSScriptRoot "entry.py")

Push-Location (Join-Path $PSScriptRoot "..\..\..")
try {
    & $Python -c "import platform, struct, sys; sys.exit(0 if sys.platform == 'win32' and sys.version_info >= (3, 11) and struct.calcsize('P') == 8 and platform.machine().upper() == 'AMD64' else 'Use Windows x64 Python 3.11+')"
    if ($LASTEXITCODE -ne 0) { throw "Unsupported build environment" }
    & $Python -m pip install -r agent/tray_ui/requirements-build.txt
    if ($LASTEXITCODE -ne 0) { throw "Dependency installation failed" }

    & $Python -m PyInstaller --noconfirm --clean --onefile --windowed --name FamilioTray `
        --icon $icon `
        --add-data "${assets}:agent/tray_ui/assets" `
        --add-data "${styles}:agent/tray_ui/styles" `
        --collect-submodules pycaw --hidden-import comtypes.stream `
        --specpath build --paths (Get-Location).Path $entry
    if ($LASTEXITCODE -ne 0) { throw "Tray bundle build failed" }
    Write-Output (Join-Path (Get-Location) "dist\FamilioTray.exe")
}
finally {
    Pop-Location
}
