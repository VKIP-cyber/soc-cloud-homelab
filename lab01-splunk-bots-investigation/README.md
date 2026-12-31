 Lab 01: Splunk SIEM + Website Attack Investigation

**Tools:** Splunk Enterprise · Docker · Suricata IDS · MITRE ATT&CK
**Data:** Splunk *Boss of the SOC* (BOTS) v1, 955,807 real security events

## Summary
I built a Splunk SIEM on my Mac mini and investigated a recorded attack on a company website. An attacker scanned the site, **cracked the admin password in 72 seconds**, logged in, and defaced the homepage. I traced the full attack, identified the attacker's infrastructure, and built an alert to catch it automatically.

## Lab setup
- **Mac mini M4 (lab server):** runs Splunk in Docker. The x86 image runs through Rosetta, since Splunk has no free Apple Silicon version.
- **MacBook Air M5 (workstation):** connects to the lab remotely over Tailscale.

![BOTS v1 data sources](01-botsv1-sourcetypes.png)

## What happened (2016-08-10)

| Time | Stage | Event | ATT&CK |
|---|---|---|---|
| Before 21:45 | Recon | Attacker scans the website with the Acunetix vulnerability scanner | T1595 |
| 21:45:21 | Brute force | Automated password guessing against the `admin` account (412 attempts) | T1110.001 |
| 21:46:33 | Password cracked | Weak password found after 72 seconds | T1110.001 |
| 21:48:05 | Login | Attacker logs in as admin from the scanning IP | T1078 |
| 22:06:21 | Defacement | Web server downloads the attacker's image and the site is defaced | T1491.002 |

## Key findings
- **Two attacker IPs, one attacker.** One IP scanned and logged in; the other cracked the password and hosted the defacement image. A shared password and the image host linked them.
- **Weak defaults made it easy.** A default `admin` username, a common password and no lockout let the brute force succeed in about a minute.
- **Separated real threats from normal traffic.** Joomla's automatic update checks were identified as legitimate and excluded.

![Acunetix scan detected by Suricata](02-acunetix-scan.png)
![Password reused from two IPs](03-password-two-ips.png)
![Defacement image download](04-defacement-download.png)

## Indicators of compromise

| Type | Value |
|---|---|
| IP | 40.80.148.42 (scanning, admin login) |
| IP | 23.22.63.114 (brute force, image host) |
| Domain | prankglassinebracket.jumpingcrab.com |
| File | poisonivy-is-coming-for-you-batman.jpeg |

## Detection: brute-force alert
Flags more than 20 login attempts to an admin page from one IP within 5 minutes.

```spl
index=botsv1 sourcetype=stream:http http_method=POST uri="*admin*"
| bin _time span=5m
| stats count by _time src_ip dest_ip uri
| where count > 20
```

**Result:** caught the attacker (412 attempts in one 5-minute window) with no false positives. The scanner's 13 attempts stayed below the threshold. Saved as a scheduled Splunk alert that runs every 5 minutes, severity High.

![Detection result](05-detection1-results.png)

## Recommendations
- Block the attacker IPs and domain, reset the admin password, and restore the site from backup.
- Rename the default `admin` account, enforce strong passwords, and add MFA.
- Lock accounts or rate-limit after repeated failed logins.
- Alert when a web server downloads files from unknown sites.

## Challenges solved
- Ran x86-only Splunk on an ARM Mac using Docker and Rosetta.
- Fixed remote access by putting both Macs on the same Tailscale network.
- Switched from a laggy Windows VM to real attack data to keep making progress.

## Skills demonstrated
Splunk SPL · incident investigation · timeline reconstruction · IOC extraction · MITRE ATT&CK mapping · detection engineering · Docker

