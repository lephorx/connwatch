<#
.SYNOPSIS
  ConnWatch - watches outgoing network connections and autostart (persistence) locations
  for signs of malware. Read-only: it never kills or changes anything unless you pass -BlockProgram.

.EXAMPLE
  .\ConnWatch.ps1                 # live watch, checks every 5 s (Ctrl+C to stop)
  .\ConnWatch.ps1 -Once           # one-time scan of everything connected right now
  .\ConnWatch.ps1 -Notify         # also pop a Windows notification on alerts
  .\ConnWatch.ps1 -ShowAll        # print every new connection, not just suspicious ones
  .\ConnWatch.ps1 -WatchPath 'C:\Games','D:\Sketchy'
  .\ConnWatch.ps1 -BlockProgram 'C:\path\bad.exe'   # add an outbound firewall block (admin)

  Run from an elevated (Administrator) PowerShell for full visibility: without admin,
  paths and command lines of other users' / system processes are hidden.
#>
[CmdletBinding()]
param(
    [int]$Interval = 5,
    [switch]$Once,
    [int]$AlertScore = 5,
    [string[]]$WatchPath = @('C:\Games'),
    [switch]$ShowAll,
    [switch]$Notify,
    [switch]$NoPersistence,
    [int]$PersistenceEvery = 30,
    [switch]$NoReverseDns,
    [string]$LogDir,
    [string]$AllowListFile,
    [string]$BlockProgram
)

$ErrorActionPreference = 'Continue'
$ScriptDir = if ($PSScriptRoot) { $PSScriptRoot } else { Split-Path -Parent $MyInvocation.MyCommand.Path }
if (-not $LogDir) { $LogDir = Join-Path $ScriptDir 'logs' }
if (-not $AllowListFile) { $AllowListFile = Join-Path $ScriptDir 'allowlist.json' }
$IsAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator)

# ---------------------------------------------------------------- block helper
if ($BlockProgram) {
    if (-not $IsAdmin) { Write-Host 'Blocking needs an elevated (Administrator) PowerShell.' -ForegroundColor Red; exit 1 }
    if (-not (Test-Path -LiteralPath $BlockProgram)) { Write-Host "File not found: $BlockProgram" -ForegroundColor Red; exit 1 }
    $full = (Resolve-Path -LiteralPath $BlockProgram).Path
    $name = "ConnWatch block: $(Split-Path $full -Leaf)"
    New-NetFirewallRule -DisplayName $name -Direction Outbound -Program $full -Action Block -Profile Any | Out-Null
    New-NetFirewallRule -DisplayName "$name (in)" -Direction Inbound -Program $full -Action Block -Profile Any | Out-Null
    Write-Host "Blocked all network traffic for $full" -ForegroundColor Green
    Write-Host "Undo with:  Remove-NetFirewallRule -DisplayName '$name','$name (in)'"
    exit 0
}

New-Item -ItemType Directory -Force -Path $LogDir | Out-Null
$ConnLog  = Join-Path $LogDir 'connections.csv'
$AlertLog = Join-Path $LogDir 'alerts.log'
$PersistBaselineFile = Join-Path $LogDir 'persistence-baseline.json'

# ---------------------------------------------------------------- knowledge tables
$LolBins = @('powershell.exe','pwsh.exe','powershell_ise.exe','cmd.exe','rundll32.exe','regsvr32.exe','mshta.exe',
    'wscript.exe','cscript.exe','certutil.exe','bitsadmin.exe','msbuild.exe','installutil.exe','regasm.exe',
    'regsvcs.exe','wmic.exe','hh.exe','forfiles.exe','cmstp.exe','odbcconf.exe','mavinject.exe','msxsl.exe',
    'ieexec.exe','presentationhost.exe','csc.exe','vbc.exe','jsc.exe','finger.exe','ftp.exe','tftp.exe',
    'nc.exe','nc64.exe','ncat.exe','netcat.exe','socat.exe','plink.exe')

# Windows process names malware likes to imitate -> must live under C:\Windows
$SystemNames = @('svchost.exe','lsass.exe','csrss.exe','services.exe','smss.exe','winlogon.exe','wininit.exe',
    'explorer.exe','spoolsv.exe','taskhostw.exe','dllhost.exe','conhost.exe','rundll32.exe','lsm.exe',
    'sihost.exe','dwm.exe','ctfmon.exe','searchindexer.exe','runtimebroker.exe','audiodg.exe','wuauclt.exe')
$Typosquats = @('scvhost.exe','svch0st.exe','svhost.exe','svchosts.exe','lsas.exe','lsasss.exe','isass.exe',
    'csrs.exe','expl0rer.exe','explorer32.exe','winlogin.exe','smss32.exe','taskhost32.exe','rundl32.exe',
    'spoolsvc.exe','servics.exe','dllhst.exe','conhost32.exe')

$BadPorts = @{
    4444='Metasploit default'; 4445='Metasploit alt'; 1337='common backdoor'; 31337='Back Orifice / backdoor'
    6666='IRC botnet C2'; 6667='IRC botnet C2'; 6668='IRC botnet C2'; 6669='IRC botnet C2'
    9001='Tor relay'; 9030='Tor directory'; 9050='Tor SOCKS'; 9051='Tor control'; 9150='Tor Browser SOCKS'
    3333='crypto-mining pool (stratum)'; 5555='crypto-mining pool / ADB'; 7777='crypto-mining pool'
    14433='Monero mining pool'; 14444='Monero mining pool'; 45560='Monero mining pool'; 45700='Monero mining pool'
    1604='DarkComet RAT'; 5552='njRAT'; 1177='njRAT'; 2404='Remcos RAT'; 4782='Quasar RAT'
    6606='AsyncRAT'; 7707='AsyncRAT'; 8808='AsyncRAT'; 1080='SOCKS proxy'; 3389='outgoing RDP'; 5900='outgoing VNC'
    23='Telnet'
}
$CommonPorts = @(80,443,53,853,123,22,21,25,110,143,465,587,993,995,5222,5223,5228,3478,3479,3480,3481,
    8080,8443,1935,5938,7680,1900,5353)

$PathRules = @(
    @{ Pattern = '*\$Recycle.Bin\*';                          Weight = 5; Why = 'runs from the Recycle Bin' }
    @{ Pattern = "$env:TEMP\*";                               Weight = 4; Why = 'runs from the Temp folder' }
    @{ Pattern = "$env:windir\Temp\*";                        Weight = 4; Why = 'runs from Windows\Temp' }
    @{ Pattern = "$env:APPDATA\*";                            Weight = 3; Why = 'runs from AppData\Roaming' }
    @{ Pattern = "$env:PUBLIC\*";                             Weight = 3; Why = 'runs from C:\Users\Public' }
    @{ Pattern = "$env:USERPROFILE\Downloads\*";              Weight = 2; Why = 'runs from Downloads' }
    @{ Pattern = "$env:ProgramData\*";                        Weight = 1; Why = 'runs from ProgramData' }
    @{ Pattern = "$env:LOCALAPPDATA\*";                       Weight = 1; Why = 'runs from AppData\Local' }
)
$SuspiciousCmd = '(?i)(\s-e(nc|ncodedcommand)?\s+[A-Za-z0-9+/=]{20,}|frombase64string|downloadstring|downloadfile|\biex\b|invoke-expression|invoke-webrequest|\s-w(indowstyle)?\s+h(idden)?\b|-ex(ecutionpolicy)?\s+bypass|net\.webclient|start-bitstransfer|\\\\[0-9.]+\\|https?://[0-9.]+[:/])'

# ---------------------------------------------------------------- allow list
$Allow = @{ paths = @(); remotes = @() }
if (Test-Path $AllowListFile) {
    try {
        $j = Get-Content $AllowListFile -Raw | ConvertFrom-Json
        if ($j.paths)   { $Allow.paths   = @($j.paths) }
        if ($j.remotes) { $Allow.remotes = @($j.remotes) }
    } catch { Write-Host "Could not read allow list $AllowListFile : $_" -ForegroundColor Yellow }
}

# ---------------------------------------------------------------- helpers
function Test-LocalAddress([string]$ip) {
    if ($ip -like '::ffff:*') { $ip = $ip.Substring(7) }
    $a = $null
    if (-not [System.Net.IPAddress]::TryParse($ip, [ref]$a)) { return $false }
    if ([System.Net.IPAddress]::IsLoopback($a)) { return $true }
    $b = $a.GetAddressBytes()
    if ($a.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetworkV6) {
        if ($ip -eq '::' -or $a.IsIPv6LinkLocal -or $a.IsIPv6SiteLocal -or $a.IsIPv6Multicast) { return $true }
        if (($b[0] -band 0xfe) -eq 0xfc) { return $true }
        return $false
    }
    if ($b[0] -eq 10 -or $b[0] -eq 127 -or $b[0] -eq 0) { return $true }
    if ($b[0] -eq 172 -and $b[1] -ge 16 -and $b[1] -le 31) { return $true }
    if ($b[0] -eq 192 -and $b[1] -eq 168) { return $true }
    if ($b[0] -eq 169 -and $b[1] -eq 254) { return $true }
    if ($b[0] -eq 100 -and $b[1] -ge 64 -and $b[1] -le 127) { return $true }
    if ($b[0] -ge 224) { return $true }
    return $false
}

$SigCache = @{}; $HashCache = @{}; $RdnsCache = @{}; $DnsMap = @{}

function Get-Sig([string]$path) {
    if (-not $path) { return $null }
    if ($SigCache.ContainsKey($path)) { return $SigCache[$path] }
    $r = [pscustomobject]@{ Status = 'Unknown'; Signer = '' }
    try {
        $s = Get-AuthenticodeSignature -LiteralPath $path -ErrorAction Stop
        $r.Status = [string]$s.Status
        if ($s.SignerCertificate) {
            $cn = $s.SignerCertificate.Subject -replace '^.*?CN=("?)([^,"]+)\1.*$', '$2'
            $r.Signer = $cn
        }
    } catch { $r.Status = 'Unreadable' }
    $SigCache[$path] = $r
    return $r
}

function Get-Sha256([string]$path) {
    if (-not $path) { return '' }
    if (-not $HashCache.ContainsKey($path)) {
        try { $HashCache[$path] = (Get-FileHash -LiteralPath $path -Algorithm SHA256 -ErrorAction Stop).Hash }
        catch { $HashCache[$path] = '' }
    }
    return $HashCache[$path]
}

function Update-DnsMap {
    try {
        Get-DnsClientCache -ErrorAction Stop | ForEach-Object {
            if ($_.Data -and ([string]$_.Type -in @('1','28','A','AAAA'))) { $DnsMap[[string]$_.Data] = $_.Entry }
        }
    } catch {}
}

function Get-HostName([string]$ip) {
    if ($DnsMap.ContainsKey($ip)) { return $DnsMap[$ip] }
    if ($NoReverseDns) { return '' }
    if ($RdnsCache.ContainsKey($ip)) { return $RdnsCache[$ip] }
    $name = ''
    try {
        $t = [System.Net.Dns]::GetHostEntryAsync($ip)
        if ($t.Wait(1500) -and $t.Result.HostName -ne $ip) { $name = '(rDNS) ' + $t.Result.HostName }
    } catch {}
    $RdnsCache[$ip] = $name
    return $name
}

function Test-Allowed($path, $ip) {
    foreach ($p in $Allow.paths)   { if ($path -and $path -like $p) { return $true } }
    foreach ($r in $Allow.remotes) { if ($ip -like $r) { return $true } }
    return $false
}

# beacon tracking: "path|ip|port" -> list of times a NEW local port (= new connection) appeared
$Beacon = @{}; $BeaconPorts = @{}

function Get-Verdict($proc, [string]$kind, [string]$ip, [int]$port, [int]$synCount) {
    $score = 0; $why = New-Object System.Collections.Generic.List[string]
    $name = if ($proc) { [string]$proc.Name } else { '?' }
    $lname = $name.ToLower()
    $path = if ($proc) { [string]$proc.ExecutablePath } else { '' }
    $cmd  = if ($proc) { [string]$proc.CommandLine } else { '' }
    $sig  = Get-Sig $path

    if (Test-Allowed $path $ip) { return [pscustomobject]@{ Score = 0; Reasons = 'allow-listed'; Sig = $sig; Watched = $false } }

    $watched = $false
    foreach ($w in $WatchPath) { if ($path -and $path -like "$($w.TrimEnd('\'))\*") { $watched = $true } }
    if ($watched) { $score += 2; $why.Add('inside watched folder') }

    if ($sig) {
        switch ($sig.Status) {
            'Valid'       { }
            'NotSigned'   { $score += 3; $why.Add('unsigned') }
            'HashMismatch'{ $score += 6; $why.Add('signature BROKEN (file modified after signing)') }
            'NotTrusted'  { $score += 4; $why.Add('signed by untrusted certificate') }
            default       { $score += 2; $why.Add("signature $($sig.Status)") }
        }
        if ($sig.Status -ne 'Valid') {
            foreach ($r in $PathRules) { if ($path -like $r.Pattern) { $score += $r.Weight; $why.Add($r.Why); break } }
        }
    } elseif ($proc -and $proc.ProcessId -gt 4) {
        $why.Add('path hidden (run as admin)')
    }

    if ($lname -in $SystemNames -and $path -and $path -notlike "$env:windir\*") {
        $score += 6; $why.Add("FAKE system process name (real $name lives in C:\Windows)")
    }
    if ($lname -in $Typosquats) { $score += 6; $why.Add("look-alike of a Windows process name") }
    if ($lname -in $LolBins -and $kind -ne 'LISTEN') { $score += 4; $why.Add("$name is a script/LOLBin tool talking to the internet") }
    $scriptHost = $lname -in $LolBins -or ($sig -and $sig.Status -ne 'Valid')
    if ($scriptHost -and $cmd -and $cmd -match $SuspiciousCmd) { $score += 4; $why.Add('suspicious command line (encoded/download/hidden)') }

    if ($kind -eq 'LISTEN') {
        if ($sig -and $sig.Status -ne 'Valid') { $score += 2; $why.Add("listening for incoming connections on port $port") }
    } else {
        if ($BadPorts.ContainsKey($port)) { $score += 3; $why.Add("port $port = $($BadPorts[$port])") }
        elseif ($port -notin $CommonPorts -and $sig -and $sig.Status -ne 'Valid') { $score += 1; $why.Add("unusual port $port") }
        if ($synCount -ge 5) { $score += 2; $why.Add("$synCount connection attempts failing/pending at once (scanning or dead C2)") }
        $bk = "$path|$ip|$port"
        if ($Beacon.ContainsKey($bk) -and $Beacon[$bk].Count -ge 5) {
            $t = $Beacon[$bk]; $gaps = @()
            for ($i = 1; $i -lt $t.Count; $i++) { $gaps += ($t[$i] - $t[$i-1]).TotalSeconds }
            $sorted = @($gaps | Sort-Object); $med = $sorted[[int][math]::Floor($sorted.Count / 2)]
            if ($med -ge 4) {
                # a gap is "on rhythm" if it is ~1x or ~2x the median (one missed poll), within poll jitter
                $tol = [math]::Max($med * 0.25, $Interval + 1.5)
                $onBeat = @($gaps | Where-Object { [math]::Abs($_ - $med) -le $tol -or [math]::Abs($_ - 2 * $med) -le $tol }).Count
                if ($onBeat / $gaps.Count -ge 0.8) { $score += 3; $why.Add(("reconnects every ~{0:N0}s like clockwork (beaconing)" -f $med)) }
            }
        }
    }
    return [pscustomobject]@{ Score = $score; Reasons = ($why -join '; '); Sig = $sig; Watched = $watched }
}

# ---------------------------------------------------------------- notifications
$Tray = $null
if ($Notify) {
    try {
        Add-Type -AssemblyName System.Windows.Forms, System.Drawing
        $Tray = New-Object System.Windows.Forms.NotifyIcon
        $Tray.Icon = [System.Drawing.SystemIcons]::Warning
        $Tray.Text = 'ConnWatch'
        $Tray.Visible = $true
    } catch { Write-Host 'Notifications unavailable.' -ForegroundColor Yellow }
}
function Send-Alert([string]$title, [string]$text) {
    Add-Content -Path $AlertLog -Value ("[{0}] {1}`r`n    {2}" -f (Get-Date -Format s), $title, ($text -replace "`n", "`r`n    "))
    if ($Tray) { $Tray.ShowBalloonTip(10000, $title, $text.Substring(0, [math]::Min(250, $text.Length)), 'Warning') }
}

# ---------------------------------------------------------------- persistence watcher
function Get-PersistenceSnapshot {
    $s = @{}
    $skip = @('PSPath','PSParentPath','PSChildName','PSDrive','PSProvider')
    $runKeys = @(
        'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run', 'HKCU:\Software\Microsoft\Windows\CurrentVersion\RunOnce',
        'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run', 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce',
        'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run',
        'HKCU:\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run',
        'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run')
    foreach ($k in $runKeys) {
        $p = Get-ItemProperty -Path $k -ErrorAction SilentlyContinue
        if ($p) { $p.PSObject.Properties | Where-Object { $_.Name -notin $skip } | ForEach-Object { $s["Run key | $k | $($_.Name)"] = [string]$_.Value } }
    }
    $wl = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon' -ErrorAction SilentlyContinue
    if ($wl) { $s['Winlogon | Shell'] = [string]$wl.Shell; $s['Winlogon | Userinit'] = [string]$wl.Userinit }
    Get-ChildItem 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options' -ErrorAction SilentlyContinue | ForEach-Object {
        $d = (Get-ItemProperty -LiteralPath $_.PSPath -Name Debugger -ErrorAction SilentlyContinue).Debugger
        if ($d) { $s["IFEO debugger hijack | $($_.PSChildName)"] = [string]$d }
    }
    foreach ($dir in @([Environment]::GetFolderPath('Startup'), [Environment]::GetFolderPath('CommonStartup'))) {
        Get-ChildItem -LiteralPath $dir -File -ErrorAction SilentlyContinue | Where-Object { $_.Name -ne 'desktop.ini' } |
            ForEach-Object { $s["Startup folder | $($_.FullName)"] = "$($_.Length) bytes, modified $($_.LastWriteTime)" }
    }
    Get-CimInstance Win32_Service -ErrorAction SilentlyContinue | ForEach-Object { $s["Service | $($_.Name)"] = [string]$_.PathName }
    Get-ScheduledTask -ErrorAction SilentlyContinue | ForEach-Object {
        $acts = @($_.Actions | ForEach-Object { if ($_.Execute) { "$($_.Execute) $($_.Arguments)".Trim() } else { 'COM handler' } }) -join ' ; '
        $s["Scheduled task | $($_.TaskPath)$($_.TaskName)"] = $acts
    }
    return $s
}

function Compare-Persistence($old, $new, [string]$label) {
    $found = 0
    foreach ($k in $new.Keys) {
        $kind = $null
        if (-not $old.ContainsKey($k)) { $kind = 'NEW' } elseif ($old[$k] -ne $new[$k]) { $kind = 'CHANGED' }
        if ($kind) {
            $found++
            $msg = "$kind autostart entry ($label): $k`n    -> $($new[$k])"
            if ($kind -eq 'CHANGED') { $msg += "`n    (was: $($old[$k]))" }
            Write-Host ("[{0}] PERSISTENCE {1}" -f (Get-Date -Format HH:mm:ss), $msg) -ForegroundColor Magenta
            Send-Alert "ConnWatch: $kind autostart entry" "$k`n$($new[$k])"
        }
    }
    foreach ($k in $old.Keys) {
        if (-not $new.ContainsKey($k)) { Write-Host ("[{0}] persistence removed ({1}): {2}" -f (Get-Date -Format HH:mm:ss), $label, $k) -ForegroundColor DarkGray }
    }
    return $found
}

function Save-Persistence($snap) { $snap | ConvertTo-Json -Depth 3 | Set-Content -Path $PersistBaselineFile -Encoding UTF8 }
function Read-Persistence {
    $h = @{}
    if (Test-Path $PersistBaselineFile) {
        try { (Get-Content $PersistBaselineFile -Raw | ConvertFrom-Json).PSObject.Properties | ForEach-Object { $h[$_.Name] = [string]$_.Value } } catch {}
    }
    return $h
}

# ---------------------------------------------------------------- scan one cycle
$Seen = @{}; $Alerted = @{}; $MyPid = $PID

function Invoke-Scan([bool]$firstPass) {
    Update-DnsMap
    $procMap = @{}
    Get-CimInstance Win32_Process -ErrorAction SilentlyContinue | ForEach-Object { $procMap[[int]$_.ProcessId] = $_ }

    $tcp = @(Get-NetTCPConnection -State Established, SynSent -ErrorAction SilentlyContinue |
             Where-Object { $_.OwningProcess -ne $MyPid -and -not (Test-LocalAddress $_.RemoteAddress) })
    $listen = @(Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue |
             Where-Object { $_.LocalAddress -in @('0.0.0.0', '::') -and $_.OwningProcess -gt 4 })

    $synByPid = @{}
    foreach ($c in $tcp) { if ($c.State -eq 'SynSent') { $synByPid[$c.OwningProcess] = 1 + [int]$synByPid[$c.OwningProcess] } }

    $now = Get-Date
    $rows = New-Object System.Collections.Generic.List[object]
    $items = @()
    foreach ($c in $tcp)    { $items += ,@('OUT',    $c, [string]$c.RemoteAddress, [int]$c.RemotePort) }
    foreach ($c in $listen) { $items += ,@('LISTEN', $c, '*',                      [int]$c.LocalPort) }

    foreach ($it in $items) {
        $kind = $it[0]; $c = $it[1]; $ip = $it[2]; $port = $it[3]
        $procId = [int]$c.OwningProcess
        $proc = $procMap[$procId]
        $path = if ($proc) { [string]$proc.ExecutablePath } else { '' }

        if ($kind -eq 'OUT') {
            $bk = "$path|$ip|$port"; $lp = "$bk|$($c.LocalPort)"
            if (-not $BeaconPorts.ContainsKey($lp)) {
                $BeaconPorts[$lp] = $now
                if (-not $Beacon.ContainsKey($bk)) { $Beacon[$bk] = New-Object System.Collections.Generic.List[datetime] }
                $Beacon[$bk].Add($now)
                if ($Beacon[$bk].Count -gt 12) { $Beacon[$bk].RemoveAt(0) }
            }
        }

        $key = "$kind|$procId|$ip|$port"
        $isNew = -not $Seen.ContainsKey($key)
        if ($isNew) { $Seen[$key] = $now }

        $v = Get-Verdict $proc $kind $ip $port ([int]$synByPid[$c.OwningProcess])
        $hostName = if ($kind -eq 'OUT') { Get-HostName $ip } else { '' }
        $row = [pscustomobject]@{
            Time     = $now.ToString('s')
            Score    = $v.Score
            Kind     = $kind
            State    = [string]$c.State
            Process  = if ($proc) { $proc.Name } else { '?' }
            PID      = $procId
            Remote   = if ($kind -eq 'OUT') { "${ip}:$port" } else { "listening :$port" }
            Host     = $hostName
            Signed   = if ($v.Sig) { $v.Sig.Status } else { 'n/a' }
            Signer   = if ($v.Sig) { $v.Sig.Signer } else { '' }
            Path     = $path
            Reasons  = $v.Reasons
            Watched  = $v.Watched
            CmdLine  = if ($proc) { [string]$proc.CommandLine } else { '' }
            IsNew    = $isNew
        }
        $rows.Add($row)

        if ($isNew) {
            $row | Select-Object Time, Score, Kind, State, Process, PID, Remote, Host, Signed, Signer, Path, Reasons |
                Export-Csv -Path $ConnLog -Append -NoTypeInformation -Encoding UTF8
        }

        $alertKey = "$path|$ip|$port|$kind"
        if ($v.Score -ge $AlertScore -and -not $Alerted.ContainsKey($alertKey)) {
            $Alerted[$alertKey] = $now
            $sha = Get-Sha256 $path
            $text = "$($row.Process) (PID $procId) -> $($row.Remote) $hostName`nScore $($v.Score): $($v.Reasons)`nPath: $path`nSHA256: $sha`nCmd: $($row.CmdLine)"
            Send-Alert "ConnWatch: suspicious connection ($($row.Process))" $text
            if (-not $Once) {
                Write-Host ''
                Write-Host ("[{0}] ALERT score {1}: {2} (PID {3}) -> {4} {5}" -f $now.ToString('HH:mm:ss'), $v.Score, $row.Process, $procId, $row.Remote, $hostName) -ForegroundColor Red
                Write-Host "           why : $($v.Reasons)" -ForegroundColor Red
                Write-Host "           path: $path" -ForegroundColor DarkRed
                if ($sha) { Write-Host "           sha256: $sha  (check at virustotal.com)" -ForegroundColor DarkRed }
                if ($row.CmdLine) { Write-Host "           cmd : $($row.CmdLine)" -ForegroundColor DarkRed }
            }
        } elseif ($isNew -and -not $Once -and -not $firstPass -and ($ShowAll -or $v.Score -gt 0 -or $v.Watched)) {
            $color = if ($v.Score -ge 3) { 'Yellow' } elseif ($v.Score -gt 0 -or $v.Watched) { 'DarkYellow' } else { 'Gray' }
            $tail = if ($v.Reasons) { "  [$($v.Reasons)]" } else { '' }
            Write-Host ("[{0}] new  score {1,2}  {2} ({3}) -> {4} {5}{6}" -f $now.ToString('HH:mm:ss'), $v.Score, $row.Process, $procId, $row.Remote, $hostName, $tail) -ForegroundColor $color
        }
    }
    return $rows
}

function Show-Table($rows) {
    # collapse duplicate sockets (same process -> same endpoint) into one line with a count
    $grouped = @($rows | Group-Object Kind, PID, Remote | ForEach-Object {
        $r = $_.Group[0] | Select-Object *; $r | Add-Member -NotePropertyName Conns -NotePropertyValue $_.Count -PassThru })
    $show = @($grouped | Where-Object { $ShowAll -or $_.Score -gt 0 -or $_.Watched } | Sort-Object Score -Descending)
    $clean = $grouped.Count - $show.Count
    if ($show.Count) {
        $show | Format-Table @{n='Score';e={$_.Score}}, Kind, Process, PID, Remote, Conns,
            @{n='Host';e={ if ($_.Host.Length -gt 38) { $_.Host.Substring(0,38) } else { $_.Host } }}, Signed, Reasons -AutoSize -Wrap | Out-Host
    }
    Write-Host ("{0} endpoint(s) look normal (signed, ordinary ports){1}." -f $clean, $(if ($ShowAll) { '' } else { ' - hidden, use -ShowAll to list them' })) -ForegroundColor DarkGray
}

# ---------------------------------------------------------------- main
Write-Host '=== ConnWatch: outgoing-connection & persistence watcher ===' -ForegroundColor Cyan
if (-not $IsAdmin) { Write-Host 'Not running as Administrator: some process paths/command lines will be hidden. Re-run elevated for full coverage.' -ForegroundColor Yellow }
Write-Host "Watched folders: $($WatchPath -join ', ')   Alert threshold: score >= $AlertScore   Logs: $LogDir" -ForegroundColor DarkGray

try {
    $rows = Invoke-Scan $true
    $flagged = @($rows | Where-Object { $_.Score -ge $AlertScore })
    Write-Host ''
    Write-Host ("Current connections ({0} external, {1} flagged):" -f @($rows).Count, $flagged.Count) -ForegroundColor Cyan
    Show-Table $rows
    foreach ($f in $flagged) {
        Write-Host ''
        Write-Host ("!! {0} (PID {1}) -> {2} {3}" -f $f.Process, $f.PID, $f.Remote, $f.Host) -ForegroundColor Red
        Write-Host "   why : $($f.Reasons)" -ForegroundColor Red
        Write-Host "   path: $($f.Path)"
        $sha = Get-Sha256 $f.Path; if ($sha) { Write-Host "   sha256: $sha" }
        if ($f.CmdLine) { Write-Host "   cmd : $($f.CmdLine)" }
    }

    if (-not $NoPersistence) {
        Write-Host ''
        Write-Host 'Checking autostart locations (Run keys, startup folders, services, scheduled tasks, IFEO, Winlogon)...' -ForegroundColor Cyan
        $persist = Get-PersistenceSnapshot
        $base = Read-Persistence
        if ($base.Count -eq 0) {
            Write-Host ("First run: saved a baseline of {0} autostart entries. Future runs report anything added or changed." -f $persist.Count) -ForegroundColor DarkGray
            $persist.GetEnumerator() | Where-Object { $_.Key -notlike 'Service |*' -and $_.Key -notlike 'Scheduled task | \Microsoft\*' } |
                Sort-Object Key | ForEach-Object {
                    $flag = ''
                    foreach ($r in $PathRules) { if ($_.Value -like "*$($r.Pattern.TrimEnd('*').TrimEnd('\'))*") { $flag = "  <-- $($r.Why)"; break } }
                    $c = if ($flag) { 'Yellow' } else { 'Gray' }
                    Write-Host ("  {0}`n      {1}{2}" -f $_.Key, $_.Value, $flag) -ForegroundColor $c
                }
            Write-Host '  (Windows services and built-in \Microsoft\ tasks hidden from this list but included in the baseline.)' -ForegroundColor DarkGray
        } else {
            $n = Compare-Persistence $base $persist 'since last run'
            if ($n -eq 0) { Write-Host 'No new or changed autostart entries since last run.' -ForegroundColor Green }
        }
        Save-Persistence $persist
    }

    if ($Once) { return }

    Write-Host ''
    Write-Host "Watching live every $Interval s. Only NEW suspicious activity is printed. Ctrl+C to stop." -ForegroundColor Cyan
    $lastPersist = Get-Date
    while ($true) {
        Start-Sleep -Seconds $Interval
        [void](Invoke-Scan $false)
        if (-not $NoPersistence -and ((Get-Date) - $lastPersist).TotalSeconds -ge $PersistenceEvery) {
            $new = Get-PersistenceSnapshot
            [void](Compare-Persistence $persist $new 'live')
            $persist = $new; Save-Persistence $persist
            $lastPersist = Get-Date
        }
        if ($Seen.Count -gt 50000) { $Seen.Clear(); $BeaconPorts.Clear() }
    }
} finally {
    if ($Tray) { $Tray.Visible = $false; $Tray.Dispose() }
}
