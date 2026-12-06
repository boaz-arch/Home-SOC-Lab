# Wazuh Home SOC Lab

## Overview

This project demonstrates the creation of a Home Security Operations Center (SOC) built using Wazuh, Sysmon, Docker, Python automation, and automated email alerting.

The objective of this project was to simulate real-world SOC operations by collecting endpoint telemetry, detecting suspicious activity, creating custom detection rules, mapping detections to MITRE ATT&CK techniques, and generating automated alerts.

The final solution provides an end-to-end security monitoring pipeline capable of detecting suspicious PowerShell activity and generating automated notifications for security-relevant events.

---

# Architecture

```text
+-------------------------+
| Windows 11 Endpoint     |
| (REXY)                  |
+------------+------------+
             |
             v
+-------------------------+
| Sysmon                  |
| Process & Event Logging |
+------------+------------+
             |
             v
+-------------------------+
| Wazuh Agent             |
+------------+------------+
             |
             v
+-------------------------+
| Wazuh Manager           |
| Docker Deployment       |
+------------+------------+
             |
             v
+-------------------------+
| Custom Detection Rules  |
+------------+------------+
             |
             v
+-------------------------+
| Python Alert Automation |
+------------+------------+
             |
             v
+-------------------------+
| Gmail Notifications     |
+-------------------------+
```

---

# Environment

## Analyst Workstation

- Ubuntu Linux
- Docker
- Python 3.14

## Monitored Endpoint

- Windows 11 Home
- Sysmon
- Wazuh Agent

## Security Platform

- Wazuh 4.9.2
- Wazuh Dashboard
- Wazuh Manager

---

# Lab Objectives

- Build a functioning SIEM environment
- Monitor endpoint activity with Sysmon
- Forward logs into Wazuh
- Create custom detection rules
- Detect PowerShell abuse
- Detect encoded PowerShell commands
- Generate automated email alerts
- Apply MITRE ATT&CK mappings
- Practice SOC analyst workflows

---

# Sysmon Integration

Sysmon was deployed on the Windows endpoint to provide enhanced telemetry including:

- Process Creation
- Process Termination
- Network Connections
- File Creation
- Driver Loading
- Registry Activity
- Image Loading

Sysmon events were forwarded to Wazuh through the installed Wazuh Agent.

---

# Custom Detection Rules

All custom rules live in [`wazuh/rules/local_rules.xml`](wazuh/rules/local_rules.xml)
(IDs 100500-100599). They were checked against the Wazuh 4.9.2 built-in ruleset
and add to it instead of duplicating it. Level 10 and above emails immediately.

| Rule | Level | Detects | MITRE |
|---|---|---|---|
| 100500 | 3 | Any PowerShell launch (no email, goes in the daily digest; 100506 is the same for launches via cmd /c or PowerShell) | T1059.001 |
| 100506 | 3 | PowerShell launches that built-in rules (cmd /c 92032, scripts 92028, PS-from-PS 92027) claim first; feeds 100501-100504 and the digest | T1059.001 |
| 100501 | 12 | Encoded PowerShell (`-enc` and all its abbreviations) | T1059.001, T1027 |
| 100502 | 12 | PowerShell downloading content (WebClient, iwr, BITS) | T1105 |
| 100503 | 12 | PowerShell started by Office, mshta, wscript, rundll32, WMI | T1204.002 |
| 100504 | 10 | PowerShell with `-w hidden`, `-ep bypass`, `iex` | T1564.003 |
| 100510 | 14 | Script block (4104) with Mimikatz, AMSI bypass, PowerSploit, Kerberoast | T1003, T1562.001 |
| 100511 | 12 | Script block (4104) download-and-execute cradle | T1105 |
| 100520 | 12 | LSASS opened with dump-level access by an unknown process | T1003.001 |
| 100521 | 14 | LSASS dump commands (comsvcs MiniDump, procdump -ma) | T1003.001 |
| 100530 | 12 | Defender real-time protection turned off (event 5001) | T1562.001 |
| 100531 | 12 | Defender exclusion added (event 5007) | T1562.001 |
| 100532, 100534 | 12 | Commands that add exclusions, disable protection or stop WinDefend | T1562.001 |
| 100533 | 12 | Registry values that disable Defender | T1562.001 |
| 100540 | 12 | Run key pointing to AppData, Temp, PowerShell, scripts | T1547.001 |
| 100541 | 6 | Any new Run key value | T1547.001 |
| 100542 | 8 | Scheduled task created | T1053.005 |
| 100543 | 12 | Scheduled task running PowerShell or from a user folder | T1053.005 |
| 100544 | 12 | Service installed from a suspicious path | T1543.003 |
| 100545 | 12 | WMI event subscription (fileless persistence) | T1546.003 |

How to trigger each one safely, and which Atomic Red Team tests to run:
[docs/testing.md](docs/testing.md).

---

# Alerting Workflow

```text
Sysmon / PowerShell 4104 / Defender events
          |
          v
    Wazuh Agent  (channels pushed from wazuh/shared/default/agent.conf)
          |
          v
    Wazuh Manager  -- local_rules.xml
          |
          v
    wazuh-integratord
       |                         |
  level >= 10           rules 100500, 100506
       |                         |
  custom-email             custom-email-digest
  (one email now)          (queued, one email a day)
       \_________________________/
                   |
              Gmail SMTP (TLS verified)
```

The email is sent by a native Wazuh integration
([`wazuh/integrations/custom-email.py`](wazuh/integrations/custom-email.py))
that runs inside the manager for every matching alert. That replaces the old
scripts:

* `wazuh_file_email.py` polled the last 100 lines of `alerts.json` every 30
  seconds through `docker exec`. It missed alerts in bursts, re-sent everything
  after a restart and needed Docker access.
* `wazuh_alert_email.py` called `/alerts` on the Wazuh API. That endpoint does
  not exist in Wazuh 4.x (alerts are in the indexer), and it turned TLS
  verification off. [`tools/recent_alerts.py`](tools/recent_alerts.py) now
  queries the indexer, with TLS verified.

### The email

Each alert email has a colour-coded severity banner, the machine, local time,
rule, MITRE techniques (linked), the command line and parent process, the
decoded text of `-enc` commands, and a short "what to do" step. It is sent as
HTML with a plain-text version. A repeat of the same rule on the same machine
within 5 minutes is not emailed again but listed in the digest.

**Claude tooling toggle.** When Claude Code works on the lab, its PowerShell
tool trips rules such as 91809 (Base64) and 100504 (bypass). With the
toggle on, those alerts skip email and are listed in the digest. The match is
narrow: only rules 91809, 100500, 100504 and 100506 at level 10 or below, only
Claude Code's exact launcher command line or wrapper script block, and never
anything more severe. Switch it live on the Docker host with
`./scripts/claude-quiet.sh on 4` (on for 4 hours, then off by itself),
`off` or `status`.

Open [docs/email-preview-alert.html](docs/email-preview-alert.html) and
[docs/email-preview-digest.html](docs/email-preview-digest.html) in a browser
to see the layout; `python tests/render_email_preview.py` rebuilds them.

---

# Repository layout

```text
wazuh/rules/local_rules.xml          custom detection rules (manager)
wazuh/integrations/custom-email*     email integration + digest (manager)
wazuh/manager/ossec-integrations.xml <integration> blocks for ossec.conf
wazuh/shared/default/agent.conf      pushes PowerShell 4104 + Defender channels to agents
endpoint/sysmon/sysmonconfig.xml     Sysmon config the rules rely on
endpoint/wazuh-agent/ossec.conf      agent config exported from REXY (manager IP removed)
endpoint/Enable-ScriptBlockLogging.ps1  turns on PowerShell event 4104
scripts/deploy_to_manager.sh         backup, install, config test, restart (dry run by default)
scripts/export_from_lab.sh           snapshot the running lab's config, passwords redacted
scripts/homesoc-digest.cron          sends the daily digest at 07:00
tools/recent_alerts.py               list recent alerts from the indexer
tests/check_repo.py                  offline checks: XML, rule regexes, email + digest logic
docs/testing.md                      how to test every rule, Atomic Red Team mapping
docs/upgrade-4.14.md                 upgrade path 4.9.2 -> 4.14.11
```

---

# Skills Demonstrated

## SIEM Engineering

- Wazuh Deployment
- Agent Management
- Event Collection
- Alert Analysis

## Detection Engineering

- Custom Rule Development
- PowerShell Detection
- Log Analysis
- Threat Detection

## Security Monitoring

- Endpoint Monitoring
- Alert Triage
- Event Investigation

## Automation

- Python Scripting
- Email Notifications
- Alert Processing

## Threat Hunting

- Windows Event Analysis
- Process Monitoring
- Suspicious Execution Detection

---

# Setup

### 1. Passwords

All passwords go in a `.env` file, made from the template. Git never commits it.

```bash
cp .env.example .env      # then edit .env
```

The `.env` that matters for email is the one **on the Docker host** (the Ubuntu
machine running the Wazuh manager), next to this repo's checkout there. Fill in
`EMAIL_USER`, `EMAIL_PASS` (a Gmail App Password), and optionally `EMAIL_TO`,
`ALERT_TIMEZONE`, `DASHBOARD_URL` and `WAZUH_DOCKER_DIR`. The deploy script
copies only the mail settings into the container
(`/var/ossec/etc/custom-email.env`, readable by root and the wazuh group only).

A `.env` on Windows is only needed for `tools/recent_alerts.py`
(`INDEXER_*`, `WAZUH_CA_CERT`).

### 2. Manager (Docker host)

```bash
git clone https://github.com/boaz-arch/home-soc-lab.git && cd home-soc-lab
cp .env.example .env && nano .env
./scripts/export_from_lab.sh            # keep a copy of what is there now (uses WAZUH_DOCKER_DIR)
./scripts/deploy_to_manager.sh                     # dry run: shows what changes
./scripts/deploy_to_manager.sh --apply             # backup, install, analysisd -t, restart
docker exec -u wazuh single-node-wazuh.manager-1 \
  /var/ossec/framework/python/bin/python3 /var/ossec/integrations/custom-email.py --test
sudo cp scripts/homesoc-digest.cron /etc/cron.d/homesoc-digest
```

Then stop the old `wazuh_file_email.py` loop if it is still running, or every
alert arrives twice.

### 3. Windows endpoint (elevated PowerShell)

`sysmon64 -c <file>` replaces the running Sysmon config, so save and compare the current one first:

```powershell
.\endpoint\Enable-ScriptBlockLogging.ps1
sysmon64.exe -c > $env:USERPROFILE\sysmon-current.txt     # what runs today
sysmon64.exe -c .\endpoint\sysmon\sysmonconfig.xml
```

### 4. Check

```bash
python3 tests/check_repo.py
```

Then work through [docs/testing.md](docs/testing.md).

---

# Upgrading Wazuh

The lab runs 4.9.2. The path to 4.14.11 (manager first, then agents) is in
[docs/upgrade-4.14.md](docs/upgrade-4.14.md).

---

# Future Improvements

- Microsoft Teams or Slack notifications (a second integration block)
- VirusTotal enrichment (built-in Wazuh integration)
- Active Response: isolate the host on LSASS dump alerts
- Custom dashboard visualizations
- Lateral movement detection
