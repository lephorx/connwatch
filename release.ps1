# Builds ConnWatch and publishes a GitHub release that the in-app updater picks up.
# Bump Program.Version in src\App.cs first, commit, then run:  .\release.ps1 -Notes "What changed"
param([string]$Notes = '')
$ErrorActionPreference = 'Stop'
$root = $PSScriptRoot
$version = [regex]::Match((Get-Content "$root\src\App.cs" -Raw), 'const string Version = "([0-9.]+)"').Groups[1].Value
if (-not $version) { throw 'Version not found in src\App.cs' }
$tag = "v$version"

& "$root\build.ps1"
$exe = "$root\dist\ConnWatch.exe"
$hash = (Get-FileHash $exe -Algorithm SHA256).Hash
Set-Content "$exe.sha256" "$hash  ConnWatch.exe" -Encoding ASCII -NoNewline

if (-not $Notes) { $Notes = "ConnWatch $version" }
$body = "$Notes`n`nSHA-256 of ConnWatch.exe: ``$hash``"
gh release create $tag $exe "$exe.sha256" --title "ConnWatch $version" --notes $body
if ($LASTEXITCODE -ne 0) { throw 'gh release create failed' }
Write-Host "Released $tag" -ForegroundColor Green
