<p align="center"><img src="assets/logo.png" width="96" alt="ConnWatch logo"></p>
<h1 align="center">ConnWatch</h1>
<p align="center">A native Windows app that watches every outgoing connection and autostart entry on your PC, asks you before suspicious apps get online, and blocks apps with one click.</p>

![Overview](docs/overview.png)

## Features

- **Live connections.** Every program talking to the internet, with its icon, publisher signature, destination hostname and a risk rating. Click one to see exactly why it was flagged.
- **Permission popups.** When an app looks suspicious, ConnWatch cuts its internet (Windows Firewall + dropping its live connections) and shows a popup with the app, publisher, destination, file path and the reasons. You choose **Block**, **Allow once** or **Always allow**.
  - **Always allow** covers only that program going to that exact server and port, such as `updater.exe → api.github.com:443`. If the same program later tries a different server or port, it is judged again and asks again. The server is matched by the hostname the program actually looked up (from the Windows DNS cache), or by its exact IP when no name is known. It is never matched by reverse DNS, which a server owner can set to anything.
  - **Allow once** does the same until ConnWatch restarts. **Block** blocks the whole program.
  - Rules are listed in Settings › *Allowed destinations*, where you can remove them. To trust a program everywhere, use **Trust app** on the connection instead.
- **One-click block.** Every connection row has a block button; blocked apps are listed in Settings and can be unblocked (or undone straight away from the notification bar).
- **Startup watch.** Run keys, startup folders, services, scheduled tasks, Winlogon and IFEO debugger hijacks are compared with a baseline; anything new or changed is flagged until you mark it reviewed.
- **Alerts and notifications.** A history of everything flagged, plus Windows notifications from the tray.
- **Auto-update.** Checks GitHub releases every 6 hours (or on demand), verifies the SHA-256 fingerprint of the download, swaps itself and restarts.
- **Other actions.** Show the file, look it up on VirusTotal, trust it, end the process.

## How it decides what is suspicious

Every few seconds ConnWatch reads the Windows TCP table, which lists each connection and the process that owns it. For each process it looks up the file path, command line and Authenticode signature, then adds up a risk score:

| Check | Points |
|---|---|
| Signature broken (file modified after signing) | +6 |
| Pretends to be a Windows process (e.g. `svchost.exe` outside `C:\Windows`) or uses a look-alike name (`scvhost.exe`) | +6 |
| Signed with an untrusted certificate | +4 |
| A Windows script tool talking to the internet (PowerShell, `cmd`, `rundll32`, `regsvr32`, `mshta`, `wscript`, `certutil`, `bitsadmin`, `msbuild`, …) | +4 |
| Command line that is encoded, hidden or downloads code (`-enc`, `IEX`, `DownloadString`, `-w hidden`, raw-IP URLs, …) | +4 |
| Unsigned **and** running from Temp / Recycle Bin | +4 / +5 |
| Unsigned **and** running from AppData\Roaming or C:\Users\Public | +3 |
| Not signed at all | +3 |
| Destination port used by known malware: Metasploit 4444, njRAT 5552/1177, AsyncRAT 6606/7707/8808, Remcos 2404, Quasar 4782, DarkComet 1604, Tor 9001/9050/9150, mining pools 3333/5555/7777/14444/45700, IRC botnets 6666–6669, … | +3 |
| **Beaconing**: reconnects to the same server on a regular timer (how malware checks in with its control server) | +3 |
| Runs from a folder you watch (default `C:\Games`) | +2 |
| Unsigned **and** running from Downloads | +2 |
| 5+ connection attempts hanging at once (scanning, or a dead control server) | +2 |
| Unsigned program listening for incoming connections | +2 |
| Unsigned program using an unusual port | +1 |

A total of **5 or more** (adjustable in Settings) counts as suspicious: you get an alert and, with permission popups on, the app is paused until you decide. Scores of 3–4 are shown as *Review*. Programs you mark as trusted always score 0.

**Who started it matters.** For script tools, ConnWatch follows the parent chain past shell layers (`cmd`, `powershell`, `conhost`, …) to the program that actually launched it. If that is a signed developer tool (Claude Code, VS Code, Cursor, Windows Terminal, Visual Studio, JetBrains IDEs, GitHub Desktop, …) or a program you trust, the two script-tool rules above are skipped. Your own terminals and coding agents don't raise alarms, but the same command started by Word, a browser, WMI or a dropped `.exe` still scores. Each parent must be older than its child, so a recycled process ID can't pose as a trusted launcher.

When the flagged program is a Windows tool (anything in `C:\Windows`), ConnWatch never firewalls it as a whole while you decide, since that would cut off every PowerShell on the PC. It only drops the flagged process's connections.

It also looks up hostnames from the Windows DNS cache (what the app itself asked for) and reverse DNS.

## Install

No Visual Studio or .NET SDK needed. It compiles with the C# compiler that ships with Windows (.NET Framework 4.8).

```powershell
powershell -ExecutionPolicy Bypass -File .\install.ps1            # build + install + Start menu shortcut
powershell -ExecutionPolicy Bypass -File .\install.ps1 -Desktop   # also add a desktop shortcut
```

Or download `ConnWatch.exe` from [Releases](../../releases/latest).

Run it as administrator (or use **Restart as admin** in the sidebar) to see system processes and to let it pause suspicious apps automatically.

## Releasing

Bump `Program.Version` in `src/App.cs`, commit, then run `.\release.ps1 -Notes "what changed"`. It builds the exe, writes `ConnWatch.exe.sha256` and publishes a GitHub release that installed copies pick up automatically.

## Data

Settings, alerts, the startup baseline and logs live in `%APPDATA%\ConnWatch`.

## Command-line version

`cli\ConnWatch.ps1` is a standalone PowerShell version with the same checks (`-Once` for a single scan, `-ShowAll`, `-WatchPath`, `-Notify`, `-BlockProgram`).

## Limits

- Windows has no user-mode way to hold a connection *before* it opens, so ConnWatch catches a suspicious connection within one scan (2–30 s, default 5 s), then blocks the app in the firewall and drops its live IPv4 connections. Something that connects and disconnects between scans can be missed.
- UDP traffic isn't inspected.
- It flags suspicious behaviour; it is not a replacement for an antivirus. Keep Microsoft Defender on.
