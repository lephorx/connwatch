<p align="center"><img src="assets/logo.png" width="96" alt="ConnWatch logo"></p>
<h1 align="center">ConnWatch</h1>
<p align="center">A native Windows app that watches every outgoing connection and autostart entry on your PC and tells you when something behaves like malware.</p>

![Overview](docs/overview.png)

## What it does

- **Live connections.** Every program talking to the internet, with its icon, publisher signature, destination hostname and a risk rating. Click one to see exactly why it was flagged.
- **Risk scoring.** Each connection is scored on:
  - unsigned, tampered or untrusted binaries
  - programs running from Temp, AppData, Downloads, Public or the Recycle Bin
  - fake system process names (e.g. `svchost.exe` outside `C:\Windows`) and look-alikes (`scvhost.exe`)
  - Windows script tools reaching the internet (PowerShell, `rundll32`, `mshta`, `certutil`, …) and encoded/hidden/download command lines
  - known-bad ports (Metasploit, njRAT, AsyncRAT, Remcos, Quasar, Tor, mining pools, IRC botnets)
  - **beaconing**: reconnecting on a fixed timer, like malware checking in with its server
  - floods of hanging connection attempts (scanning / dead C2)
  - unsigned programs listening for incoming connections
  - programs inside your **watched folders** (default `C:\Games`)
- **Startup watch.** Run keys, startup folders, services, scheduled tasks, Winlogon and IFEO debugger hijacks are compared with a baseline; anything new or changed is flagged until you mark it reviewed.
- **Actions.** Show the file, look it up on VirusTotal (by SHA-256), trust it, block it in Windows Firewall (and unblock later), or end the process.
- **Tray and notifications.** Keeps watching in the background and shows a Windows notification when something is flagged. Can start with Windows.

## Install

No Visual Studio or .NET SDK needed. It compiles with the C# compiler that ships with Windows (.NET Framework 4.8).

```powershell
powershell -ExecutionPolicy Bypass -File .\install.ps1            # build + install + Start menu shortcut
powershell -ExecutionPolicy Bypass -File .\install.ps1 -Desktop   # also add a desktop shortcut
```

Or just build: `powershell -ExecutionPolicy Bypass -File .\build.ps1` → `dist\ConnWatch.exe`.

Run it as administrator (or use **Restart as admin** in the sidebar) to see the paths, signatures and command lines of system processes.

## Data

Settings, alerts, the startup baseline and logs live in `%APPDATA%\ConnWatch`:
`settings.json`, `alerts.json`, `alerts.log`, `connections.csv`, `persistence-baseline.json`.

## Command-line version

`cli\ConnWatch.ps1` is a standalone PowerShell version with the same checks (`-Once` for a single scan, `-ShowAll`, `-WatchPath`, `-Notify`, `-BlockProgram`).

## Limits

ConnWatch polls every few seconds, so a connection that opens and closes between scans can be missed, and it doesn't inspect UDP. It flags suspicious behaviour; it is not a replacement for an antivirus. Keep Microsoft Defender on.

## Project layout

| Path | What |
|---|---|
| `src/Engine.cs` | detection engine: connection table, scoring, beaconing, startup baseline, firewall |
| `src/Native.cs` | Win32 calls (TCP table, process paths, DWM) |
| `src/App.cs` | app shell: window, pages, tray, actions |
| `src/Models.cs` | view models |
| `src/MainWindow.xaml` | the UI |
| `src/scripts.ps1` | PowerShell helpers hosted in-process (signatures, DNS cache, autostart snapshot) |
| `tools/make-icon.ps1` | renders the logo/icon |
