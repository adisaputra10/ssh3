# Menyusun installer Windows: dist\ssh3-setup-<versi>-windows-amd64.exe
# Pemakaian: powershell -File installer\build-windows.ps1 [-Version 0.1.0]
param([string]$Version = "0.1.0")
$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
Set-Location $root
New-Item -ItemType Directory -Force dist | Out-Null
$env:CGO_ENABLED = "0"; $env:GOOS = "windows"; $env:GOARCH = "amd64"
go build -trimpath -ldflags "-s -w -X github.com/adisaputra10/ssh3/internal/cli.Version=$Version" -o cmd\ssh3-setup\payload\ssh3.exe .\cmd\ssh3
go build -trimpath -ldflags "-s -w -X main.version=$Version" -o "dist\ssh3-setup-$Version-windows-amd64.exe" .\cmd\ssh3-setup
Remove-Item cmd\ssh3-setup\payload\ssh3.exe
Get-FileHash "dist\ssh3-setup-$Version-windows-amd64.exe" -Algorithm SHA256 | ForEach-Object { "$($_.Hash.ToLower())  ssh3-setup-$Version-windows-amd64.exe" } | Set-Content "dist\ssh3-setup-$Version-windows-amd64.exe.sha256"
Get-Item "dist\ssh3-setup-$Version-windows-amd64.exe" | Select-Object Name, Length
