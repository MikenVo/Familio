param([Parameter(Mandatory = $true)][string]$Exe)
$ErrorActionPreference = "Stop"

$source = (Resolve-Path -LiteralPath $Exe).ProviderPath
$directory = Join-Path $env:LOCALAPPDATA "FamilioTray"
$target = Join-Path $directory "FamilioTray.exe"
$runKey = "HKCU:\Software\Microsoft\Windows\CurrentVersion\Run"

Get-Process -Name FamilioTray -ErrorAction SilentlyContinue |
    Where-Object { $_.Path -eq $target } |
    ForEach-Object { Stop-Process -InputObject $_ -Force; $_.WaitForExit() }

New-Item -Path $directory -ItemType Directory -Force | Out-Null
Copy-Item -LiteralPath $source -Destination $target -Force
New-Item -Path $runKey -Force | Out-Null
New-ItemProperty -LiteralPath $runKey -Name "FamilioTray" -PropertyType String `
    -Value ('"' + $target + '" --background') -Force | Out-Null
Start-Process -FilePath $target -ArgumentList "--background"
