# PowerShell helpers hosted inside ConnWatch.exe (loaded into an in-process runspace).

function Get-CwSignatures([string[]]$Paths) {
    foreach ($p in $Paths) {
        try {
            $s = Get-AuthenticodeSignature -LiteralPath $p -ErrorAction Stop
            $cn = ''
            if ($s.SignerCertificate) { $cn = $s.SignerCertificate.GetNameInfo('SimpleName', $false) }
            [pscustomobject]@{ P = $p; S = [string]$s.Status; C = [string]$cn }
        } catch {
            [pscustomobject]@{ P = $p; S = 'Unreadable'; C = '' }
        }
    }
}

function Get-CwDns {
    try {
        Get-DnsClientCache -ErrorAction Stop | Where-Object { $_.Data -and ("$($_.Type)" -in @('1', '28', 'A', 'AAAA')) } |
            ForEach-Object { [pscustomobject]@{ N = [string]$_.Entry; D = [string]$_.Data } }
    } catch {}
}

function Get-CwPersistence {
    $out = New-Object System.Collections.Generic.List[object]
    function Add-E($k, $v) { $out.Add([pscustomobject]@{ K = [string]$k; V = [string]$v }) }

    $skip = @('PSPath', 'PSParentPath', 'PSChildName', 'PSDrive', 'PSProvider')
    $runKeys = @(
        'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run', 'HKCU:\Software\Microsoft\Windows\CurrentVersion\RunOnce',
        'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run', 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce',
        'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run',
        'HKCU:\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run',
        'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run')
    foreach ($k in $runKeys) {
        $p = Get-ItemProperty -Path $k -ErrorAction SilentlyContinue
        if ($p) { $p.PSObject.Properties | Where-Object { $_.Name -notin $skip } | ForEach-Object { Add-E "Run key | $k | $($_.Name)" $_.Value } }
    }
    $wl = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon' -ErrorAction SilentlyContinue
    if ($wl) { Add-E 'Winlogon | Shell' $wl.Shell; Add-E 'Winlogon | Userinit' $wl.Userinit }
    Get-ChildItem 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options' -ErrorAction SilentlyContinue | ForEach-Object {
        $d = (Get-ItemProperty -LiteralPath $_.PSPath -Name Debugger -ErrorAction SilentlyContinue).Debugger
        if ($d) { Add-E "IFEO debugger hijack | $($_.PSChildName)" $d }
    }
    foreach ($dir in @([Environment]::GetFolderPath('Startup'), [Environment]::GetFolderPath('CommonStartup'))) {
        Get-ChildItem -LiteralPath $dir -File -ErrorAction SilentlyContinue | Where-Object { $_.Name -ne 'desktop.ini' } |
            ForEach-Object { Add-E "Startup folder | $($_.FullName)" "$($_.Length) bytes, modified $($_.LastWriteTime)" }
    }
    Get-CimInstance Win32_Service -ErrorAction SilentlyContinue | ForEach-Object { Add-E "Service | $($_.Name)" $_.PathName }
    Get-ScheduledTask -ErrorAction SilentlyContinue | ForEach-Object {
        $acts = @($_.Actions | ForEach-Object { if ($_.Execute) { "$($_.Execute) $($_.Arguments)".Trim() } else { 'COM handler' } }) -join ' ; '
        Add-E "Scheduled task | $($_.TaskPath)$($_.TaskName)" $acts
    }
    $out
}
