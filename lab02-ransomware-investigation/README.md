# Lab 02: Ransomware Investigation in Splunk (BOTS v1)

**Status:** 🟡 In progress (Q2 of 5 complete)
**Tools:** Splunk Enterprise · Sysmon · Windows Event Logs · MITRE ATT&CK
**Data:** Splunk *Boss of the SOC* (BOTS) v1, the same lab environment as [Lab 01](../lab01-splunk-bots-investigation/)

## Summary
On 2016-08-24, a Windows workstation at Wayne Enterprises (`we8105desk`) was hit by ransomware. I'm investigating the infection end to end using endpoint logs (Sysmon, Windows Event Logs and Registry) to find how it started, what it did, and how to detect it.

## Lab setup
Same SIEM as Lab 01: Splunk in Docker on a Mac mini M4, reached from my MacBook Air over Tailscale. No extra setup was needed, because the BOTS v1 dataset already contains this attack.

## Investigation

### Q1. Which computer was infected, and what's its IP? ✅
**Step 1: scope the host.** `we8105desk` logged **244,009 events** across three log types:

| Sourcetype | What it records | Events |
|---|---|---|
| Sysmon | Process starts, network connections | 130,353 |
| WinRegistry | Changes to Windows settings | 64,807 |
| WinEventLog | Logins, security and system events | 48,849 |

![Host log sources](screenshots/01-host-sourcetypes.png)

**Step 2: extract the IP.** Splunk didn't auto-extract the Sysmon fields (the 2016 data format doesn't match the current Sysmon add-on), so I pulled the IP out of the raw XML with `rex`:

![Raw Sysmon XML](screenshots/02-sysmon-raw-xml.png)

```spl
index=botsv1 host=we8105desk sourcetype="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational"
| rex "Name=.SourceIp.>(?<SourceIp>[^<]+)<"
| stats count by SourceIp
| sort - count
```

**Finding:** the infected workstation is **192.168.250.100** (53,106 connections). The other results were noise: localhost (127.0.0.1), broadcast (.255), multicast (224.0.0.252, 239.255.255.250) and IPv6 versions of the same machine.

![Infected host IP](screenshots/03-infected-ip.png)

### Q2. What launched the ransomware? ✅
**Step 1: find rare programs.** Malware runs rarely, so I listed every program that started (Sysmon Event ID 1) on the PC, rarest first. `WINWORD.EXE`, `wscript.exe`, `taskkill.exe` and `PING.EXE` each ran only once.

```spl
index=botsv1 host=we8105desk sourcetype="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational"
| rex "<EventID>(?<EventCode>\d+)</EventID>"
| rex "Name=.Image.>(?<Image>[^<]+)<"
| search EventCode=1
| stats count by Image
| sort + count
```

![Rare programs](screenshots/04-rare-processes.png)

**Step 2: walk up the process tree.** I extracted each program's parent (`ParentImage`) and command (`CommandLine`) to see who launched what.

```spl
index=botsv1 host=we8105desk sourcetype="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational"
| rex "<EventID>(?<EventCode>\d+)</EventID>"
| rex "Name=.Image.>(?<Image>[^<]+)<"
| rex "Name=.ParentImage.>(?<ParentImage>[^<]+)<"
| rex "Name=.CommandLine.>(?<CommandLine>[^<]+)<"
| search EventCode=1 Image="*cmd.exe"
| table _time ParentImage Image CommandLine
```

![Word launched cmd](screenshots/05-word-launched-cmd.png)

**Finding:** **Microsoft Word started the attack.** At 16:43:21, `WINWORD.EXE` launched `cmd.exe`, which wrote a heavily obfuscated VBScript to `AppData\Roaming\20429.vbs` and ran it. That pattern means a Word document with a malicious macro. The script downloaded and ran the ransomware, which disguised itself as `osk.exe` (the Windows On-Screen Keyboard name, in the wrong folder).

**Attack chain on 2016-08-24:**

| Time | Parent | What happened |
|---|---|---|
| 16:43:21 | WINWORD.EXE | Word launched cmd.exe, which wrote and ran the obfuscated script 20429.vbs |
| 16:48:21 | wscript.exe | The script launched the downloaded payload `121214.tmp` |
| 16:48:41 | 121214.tmp | The payload deleted itself (taskkill, then a 1-second `ping` delay, then del) |
| 17:15:12 | osk.exe | The ransomware launched the ransom note `# DECRYPT MY FILES #.vbs` |
| 17:15:29 | osk.exe | The ransomware deleted itself to cover its tracks |

![Ransom note](screenshots/06-ransom-note.png)

**Separating noise from the attack:** other `cmd.exe` activity in the same window was legitimate: a **Nessus vulnerability scan** by IT (`tenable_mw_scan…`, `WmiPrvSE.exe` running netsh, netstat and tasklist), the **Splunk Universal Forwarder** running its own checks, and the Intel hotkey helper `hkcmd.exe`.

**MITRE ATT&CK:** User Execution: Malicious File (T1204.002) · Command and Scripting Interpreter: Visual Basic (T1059.005) · Obfuscated Files (T1027) · Ingress Tool Transfer (T1105) · Masquerading (T1036) · Indicator Removal: File Deletion (T1070.004)

### Q3. What did the ransomware do on the PC? 🟡
<!-- next session -->

### Q4. Did it spread or contact an outside server? 🟡
<!-- next session -->

### Q5. Detection and response 🟡
<!-- next session -->

## Indicators of compromise

| Type | Value |
|---|---|
| Host | we8105desk (192.168.250.100) |
| User | bob.smith |
| Date | 2016-08-24 |
| Script | %APPDATA%\20429.vbs |
| Payload | %APPDATA%\121214.tmp |
| Ransomware | %APPDATA%\{35ACA89F-933F-6A5D-2776-A3589FB99832}\osk.exe |
| Ransom note | Desktop\# DECRYPT MY FILES #.vbs |

## Challenges solved
- **Sysmon fields weren't parsed:** the data uses an older format than the installed add-on, so I extracted the fields from the raw XML with `rex`.
- **Separating noise from the real IP:** recognised localhost, broadcast, multicast and IPv6 addresses.

## Skills demonstrated
Splunk SPL (`stats`, `rex`) · endpoint log analysis · Sysmon · Windows Event Logs · raw XML field extraction
