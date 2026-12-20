# Builds dist\ConnWatch.exe with the C# compiler that ships with Windows (.NET Framework 4.8).
# No Visual Studio or .NET SDK needed.
$ErrorActionPreference = 'Stop'
$root = $PSScriptRoot
$fw = "$env:windir\Microsoft.NET\Framework64\v4.0.30319"
$wpf = "$fw\WPF"
$sma = (Get-ChildItem "$env:windir\Microsoft.NET\assembly\GAC_MSIL\System.Management.Automation" -Recurse -Filter System.Management.Automation.dll | Select-Object -First 1).FullName
if (-not $sma) { throw 'System.Management.Automation.dll not found (Windows PowerShell 5.1 required).' }

if (-not (Test-Path "$root\assets\icon.ico")) { & "$root\tools\make-icon.ps1" }
$out = Join-Path $root 'dist'
New-Item -ItemType Directory -Force $out | Out-Null

$refs = @(
    "$wpf\PresentationFramework.dll", "$wpf\PresentationCore.dll", "$wpf\WindowsBase.dll",
    "$fw\System.Xaml.dll", "$fw\System.Windows.Forms.dll", "$fw\System.Drawing.dll", "$fw\System.Management.dll",
    "$fw\System.Web.Extensions.dll", "$fw\System.Core.dll", "$fw\System.dll", $sma
) | ForEach-Object { "/r:$_" }

$cscArgs = @('/nologo', '/target:winexe', '/optimize+', '/platform:anycpu', '/nowarn:1607', '/codepage:65001',
    "/out:$out\ConnWatch.exe",
    "/win32icon:$root\assets\icon.ico",
    "/win32manifest:$root\src\app.manifest",
    "/resource:$root\src\MainWindow.xaml,MainWindow.xaml",
    "/resource:$root\src\Theme.xaml,Theme.xaml",
    "/resource:$root\src\Prompt.xaml,Prompt.xaml",
    "/resource:$root\src\scripts.ps1,scripts.ps1",
    "/resource:$root\assets\icon.ico,icon.ico") + $refs + (Get-ChildItem "$root\src\*.cs" | ForEach-Object FullName)

& "$fw\csc.exe" @cscArgs
if ($LASTEXITCODE -ne 0) { throw "Build failed ($LASTEXITCODE)" }
Write-Host "Built $out\ConnWatch.exe" -ForegroundColor Green

