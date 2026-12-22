
# Lab 02: Ransomware Investigation in Splunk (BOTS v1)

**Status:** 🟡 In progress (Q1 of 5 complete)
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

### Q2. What launched the ransomware? 🟡
<!-- next session -->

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
| Date | 2016-08-24 |

## Challenges solved
- **Sysmon fields weren't parsed:** the data uses an older format than the installed add-on, so I extracted the fields from the raw XML with `rex`.
- **Separating noise from the real IP:** recognised localhost, broadcast, multicast and IPv6 addresses.

## Skills demonstrated
Splunk SPL (`stats`, `rex`) · endpoint log analysis · Sysmon · Windows Event Logs · raw XML field extraction
