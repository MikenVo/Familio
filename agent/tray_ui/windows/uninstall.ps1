$ErrorActionPreference = "Stop"

$directory = Join-Path $env:LOCALAPPDATA "FamilioTray"
$target = Join-Path $directory "FamilioTray.exe"
$runKey = "HKCU:\Software\Microsoft\Windows\CurrentVersion\Run"

if (Get-ItemProperty -LiteralPath $runKey -Name "FamilioTray" -ErrorAction SilentlyContinue) {
    Remove-ItemProperty -LiteralPath $runKey -Name "FamilioTray"
}
Get-Process -Name FamilioTray -ErrorAction SilentlyContinue |
    Where-Object { $_.Path -eq $target } |
    ForEach-Object { Stop-Process -InputObject $_ -Force; $_.WaitForExit() }
if (Test-Path -LiteralPath $target) {
    Remove-Item -LiteralPath $target -Force
}
if ((Test-Path -LiteralPath $directory) -and -not (Get-ChildItem -LiteralPath $directory -Force)) {
    Remove-Item -LiteralPath $directory
}
