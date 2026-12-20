# Builds ConnWatch (if needed) and installs it for the current user:
#   %LOCALAPPDATA%\Programs\ConnWatch\ConnWatch.exe  +  Start menu shortcut  (+ desktop shortcut with -Desktop)
param([switch]$Desktop, [switch]$NoLaunch)
$ErrorActionPreference = 'Stop'
$root = $PSScriptRoot
if (-not (Test-Path "$root\dist\ConnWatch.exe")) { & "$root\build.ps1" }

$dest = Join-Path $env:LOCALAPPDATA 'Programs\ConnWatch'
New-Item -ItemType Directory -Force $dest | Out-Null
$target = Join-Path $dest 'ConnWatch.exe'
if (Test-Path $target) { Rename-Item $target "ConnWatch.old-$(Get-Random).exe" }   # works even while it is running
Get-ChildItem $dest -Filter 'ConnWatch.old-*.exe' | Remove-Item -ErrorAction SilentlyContinue
Copy-Item "$root\dist\ConnWatch.exe" $target

$shell = New-Object -ComObject WScript.Shell
$links = @(Join-Path ([Environment]::GetFolderPath('Programs')) 'ConnWatch.lnk')
if ($Desktop) { $links += Join-Path ([Environment]::GetFolderPath('Desktop')) 'ConnWatch.lnk' }
foreach ($l in $links) {
    $s = $shell.CreateShortcut($l)
    $s.TargetPath = $target; $s.WorkingDirectory = $dest; $s.IconLocation = "$target,0"
    $s.Description = 'Watch outgoing connections and startup items for malware'
    $s.Save()
}
Write-Host "Installed to $target" -ForegroundColor Green
if (-not $NoLaunch) { Start-Process $target }
