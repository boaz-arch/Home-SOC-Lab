# Wazuh Home SOC Lab

A home Security Operations Center built on **Wazuh 4.14**, **Sysmon** and
**Docker**. It watches a Windows 11 PC, detects attacker techniques with custom
rules mapped to MITRE ATT&CK, and emails a clear, readable alert when something
suspicious happens. Low-priority activity is collected into one email a day.

[![CI](https://github.com/boaz-arch/Home-SOC-Lab/actions/workflows/ci.yml/badge.svg)](https://github.com/boaz-arch/Home-SOC-Lab/actions/workflows/ci.yml) ![Wazuh](https://img.shields.io/badge/Wazuh-4.14.11-blue) ![Sysmon](https://img.shields.io/badge/Sysmon-15.x-informational) ![Rules](https://img.shields.io/badge/custom%20rules-36-success) ![MITRE](https://img.shields.io/badge/MITRE%20ATT%26CK-mapped-red)

---

## Contents

1. [What it does](#what-it-does)
2. [Architecture](#architecture)
3. [Detection rules](#detection-rules)
4. [Email alerts](#email-alerts)
5. [Setup](#setup)
6. [Day-to-day use](#day-to-day-use)
7. [Testing the detections](#testing-the-detections)
8. [Upgrading Wazuh](#upgrading-wazuh)
9. [Repository layout](#repository-layout)
10. [Troubleshooting](#troubleshooting)
11. [Lessons learned](#lessons-learned)
12. [Skills demonstrated](#skills-demonstrated)
13. [Roadmap](#roadmap)

---

## What it does

- **Collects telemetry** from a Windows 11 endpoint: Sysmon (processes, registry,
  LSASS access, WMI, file drops), PowerShell Script Block Logging (event 4104),
  Microsoft Defender and Sophos antivirus events.
- **Detects** suspicious PowerShell, credential dumping, antivirus tampering,
  persistence, and malware caught by the antivirus. The rules sit on top of
  Wazuh's built-in ruleset.
- **Emails immediately** for anything of level 10 or higher. Each email has the
  severity, the machine, the local time, the command, the decoded `-enc`
  payload and a "what to do" step.
- **Batches the noise**: plain PowerShell launches and repeat alerts go into one
  daily digest instead of filling the inbox.
- **Deploys safely**: one script backs up the manager, installs everything,
  tests the config and rolls back if it does not load.

---

## Architecture

```text
 Windows 11 endpoint (REXY)                       Ubuntu host (Docker)
 ┌──────────────────────────────┐                ┌──────────────────────────────────────┐
 │ Sysmon            ─┐         │                │ wazuh.manager                        │
 │ PowerShell 4104   ─┼─► Wazuh │── 1514/tcp ───►│   analysisd + local_rules.xml        │
 │ Defender / Sophos ─┘   agent │                │   integratord ─► custom-email ──────►│──► Gmail (TLS)
 └──────────────────────────────┘                │               └► custom-email-digest │      │
                                                 │                    (daily, via cron) │      ▼
                                                 │ wazuh.indexer   (alert storage)      │   Your inbox
                                                 │ wazuh.dashboard (127.0.0.1:5601)     │
                                                 └──────────────────────────────────────┘
```

| Component | Version | Notes |
|---|---|---|
| Wazuh manager, indexer, dashboard | 4.14.11 | `wazuh-docker` single-node |
| Wazuh agent (Windows) | 4.14.11 | upgraded remotely (WPK) |
| Sysmon | 15.21 | config in `endpoint/sysmon/` |
| Email | Gmail SMTP, STARTTLS | App Password, certificate verified |

The extra event channels (PowerShell/Operational, Defender) are pushed to the
agent from the manager with `wazuh/shared/default/agent.conf`. Nothing has to be
edited on the PC for them.

---

## Detection rules

All custom rules are in [`wazuh/rules/local_rules.xml`](wazuh/rules/local_rules.xml)
(IDs 100500-100599). **Level 10 and above sends an email right away.**

ATT&CK coverage: [`docs/attack-coverage.json`](docs/attack-coverage.json) is a
[MITRE ATT&CK Navigator](https://mitre-attack.github.io/attack-navigator/) layer
built from the `<mitre>` tags (open it with *Open Existing Layer > Upload from
local*). Each technique is coloured by the highest level of the rules that
cover it. `python tools/attack_coverage.py` rebuilds it, and `check_repo.py`
fails if the layer is out of date.

### PowerShell
| Rule | Level | Detects | MITRE |
|---|---|---|---|
| 100500 | 3 | Any PowerShell launch (daily digest only) | T1059.001 |
| 100506 | 3 | Same, for launches that built-in rules claim first (`cmd /c`, scripts, PowerShell-from-PowerShell, `Set-MpPreference`, `Remove-Item`) | T1059.001 |
| 100501 | 12 | Encoded command (`-e` ... `-EncodedCommand`, any prefix, with `-`, `/` or the Unicode dashes `–` `—` `―`, payload quoted or not) | T1059.001, T1027 |
| 100502 | 12 | Downloads content (WebClient, `iwr`, BITS, `irm`) | T1105 |
| 100503 | 12 | Started by Office, mshta, wscript, rundll32 or WMI | T1204.002 |
| 100504 | 10 | Hidden window, `-ep bypass`, `iex` | T1564.003 |
| 100510 | 14 | Script block with Mimikatz, AMSI bypass, PowerSploit, Kerberoast | T1003, T1562.001 |
| 100511 | 12 | Script block that downloads and runs code | T1105 |

### Credential access
| Rule | Level | Detects | MITRE |
|---|---|---|---|
| 100520 | 12 | LSASS opened with dump-level access by anything except a few system programs at their real full path (a copied `svchost.exe` elsewhere is flagged; so is Task Manager's dump) | T1003.001 |
| 100521 | 14 | LSASS dump commands (comsvcs MiniDump, procdump `-ma`) | T1003.001 |

### Defense evasion
| Rule | Level | Detects | MITRE |
|---|---|---|---|
| 100530 | 12 | Defender real-time protection turned off (event 5001) | T1562.001 |
| 100531 | 12 | Defender exclusion added (event 5007, new value only; removing one does not alert) | T1562.001 |
| 100532, 100534 | 12 | Commands that add exclusions, disable protection or stop WinDefend | T1562.001 |
| 100533 | 12 | Registry values that disable Defender | T1562.001 |

### Persistence
| Rule | Level | Detects | MITRE |
|---|---|---|---|
| 100540 | 12 | Run key pointing to AppData, Temp, PowerShell or a script host | T1547.001 |
| 100541 | 6 | Any new Run key value | T1547.001 |
| 100542 | 8 | Scheduled task created | T1053.005 |
| 100543 | 12 | Scheduled task running PowerShell or from a user folder | T1053.005 |
| 100544 | 12 | Service installed from a suspicious path | T1543.003 |
| 100545 | 12 | WMI event subscription (fileless persistence) | T1546.003 |

### Sensor tampering
| Rule | Level | Detects | MITRE |
|---|---|---|---|
| 100570 | 13 | `sc stop/delete/config`, `net stop`, `Stop-Service` against Sysmon or the Wazuh agent, `fltmc unload SysmonDrv`, `sysmon -u` | T1562.001, T1562.006 |
| 100571 | 12 | Sysmon service stopped (Sysmon event 4) | T1562.001 |
| 100572 | 12 | Sysmon configuration changed (Sysmon event 16; also fires after your own `sysmon64 -c`) | T1562.006 |
| 100573 | 12 | Wazuh agent disconnected (built-in 504; also on sleep or shutdown) | T1562.001 |
| 100574 | 12 | Wazuh agent stopped (built-in 506; also on a normal shutdown) | T1562.001 |

### Impact and anti-forensics
| Rule | Level | Detects | MITRE |
|---|---|---|---|
| 100575 | 14 | Shadow copies, backups or recovery deleted: `vssadmin delete shadows`, `wmic shadowcopy delete`, `wbadmin delete catalog`, `bcdedit ... recoveryenabled no` | T1490 |
| 100576 | 12 | `wevtutil cl`, `Clear-EventLog` on a command line | T1070.001 |
| 100577 | 12 | `Clear-EventLog` / `wevtutil cl` inside a PowerShell script block (4104) | T1070.001 |
| 100578 | 12 | Security log cleared (event 1102, built-in 63103/60117) | T1070.001 |
| 100579 | 12 | Any other event log cleared (System event 104, built-in 63104) | T1070.001 |

### Downloads with built-in Windows programs
| Rule | Level | Detects | MITRE |
|---|---|---|---|
| 100580 | 12 | `certutil -urlcache`/`-split -f http`, `mshta http`/`javascript:`, `regsvr32 /i:http` or `scrobj.dll`, `rundll32 javascript:`, `bitsadmin /transfer` | T1105, T1218, T1197 |

### Accounts
| Rule | Level | Detects | MITRE |
|---|---|---|---|
| 100581 | 10 | New local user account (Security 4720, built-in 60109 is level 8) | T1136.001 |
| *built-in 60154* | 12 | Member added to Administrators (4732, SID S-1-5-32-544). Already emails, so there is no custom rule | T1098 |

### Antivirus
| Rule | Level | Detects |
|---|---|---|
| 100560 | 12 | Sophos blocked or quarantined malware (event 42) |
| 100561 | 10 | Other Sophos events about threats, blocks or clean-ups |

### Noise reduction
| Rule | Level | What it silences |
|---|---|---|
| 100550 | 0 | PowerShell's own `__PSScriptPolicyTest_*.ps1` temp file, which the built-in rule 92213 rates level 15 |

**How the rules fit the built-in ruleset.** In Wazuh, rules that share a parent
are tried **highest level first**, and in file order only when levels are
equal. The first match wins. The built-in rules load before `local_rules.xml`,
so an equal-level built-in sibling claims an event before a custom rule sees it.
The custom rules therefore also hang off those built-ins:

- 92032 (`cmd /c`), 92027, 92028, 92065, 92007 (`Set-MpPreference`) and 92021
  (`Remove-Item`) claim PowerShell launches ahead of the level-3 rule 100500.
  Rule 100506 picks them back up.
- 92302 claims Run keys written with `reg.exe`.
- 60601 claims every Application-log warning.

A level-12 custom rule such as 100532 is tried before the level-3 92032 anyway.

Live testing or the engine test suite found each of these cases, and the
comments in the rule file explain each one. Every built-in parent (31 of them)
was checked against the 4.14.11 ruleset with `scripts/check_parents.sh`, which
the deploy script runs again on every deploy.

---

## Email alerts

The email is sent by a native Wazuh integration,
[`wazuh/integrations/custom-email.py`](wazuh/integrations/custom-email.py),
which runs inside the manager for every matching alert. It uses only the
Python standard library and verifies TLS.

Each alert email contains:

- a colour-coded severity banner (Critical, High, Medium or Low) and a clear subject, e.g. `[High] Encoded PowerShell command on REXY`
- the machine, the time in your time zone, the rule, and MITRE techniques linked to attack.mitre.org
- **What happened**: the process, command line, **decoded `-enc` payload**, parent process, user, registry key, script block or antivirus finding
- **What to do**: a short, practical next step
- an HTML version with a plain-text fallback

| Alert email | Daily digest (with a failed send at the top) |
|---|---|
| ![Alert email preview](docs/email-preview-alert.png) | ![Daily digest preview](docs/email-preview-digest.png) |

`python tests/render_email_preview.py` rebuilds the HTML previews
([alert](docs/email-preview-alert.html), [digest](docs/email-preview-digest.html))
and these PNGs. It renders them with Playwright, or with a local Chrome, Chromium
or Edge running headless.

| Sent as | When |
|---|---|
| Immediate email | Any alert of level 10 or higher |
| Daily digest (05:00 UTC = 07:00 Israel time in winter, 08:00 in summer) | Plain PowerShell launches (100500 / 100506), plus repeats held back by the throttle |
| Not emailed | The same rule, machine **and command line / script block** within 5 minutes (`THROTTLE_SECONDS`). It goes to the digest instead. Level 13+ is never held back. |
| At the top of the next digest | An alert whose own email failed (SMTP down, wrong password). The throttle is only armed after a successful send, so the next repeat is emailed again. |

---

## Setup

### 1. Passwords and settings

Everything secret lives in `.env`, which git never commits. Create it from the template:

```bash
cp .env.example .env
```

The `.env` that matters for email is the one **on the Docker host**, in this
repo's checkout there. The deploy script copies only the mail settings into the
container (`/var/ossec/etc/custom-email.env`, readable only by root and the
wazuh group).

| Setting | Purpose |
|---|---|
| `EMAIL_USER`, `EMAIL_PASS` | Gmail address and **App Password** |
| `EMAIL_TO` | Where alerts go (defaults to `EMAIL_USER`) |
| `ALERT_TIMEZONE` | e.g. `Asia/Jerusalem` |
| `THROTTLE_SECONDS` | Repeat window, default 300 |
| `QUIET_CLAUDE_TOOLING` | See [Day-to-day use](#day-to-day-use) |
| `WAZUH_CONTAINER`, `WAZUH_DOCKER_DIR` | Manager container name and the `wazuh-docker/single-node` path |
| `INDEXER_*`, `WAZUH_CA_CERT` | Only for `tools/recent_alerts.py` |

### 2. Manager (Docker host)

Prerequisite: [wazuh-docker](https://github.com/wazuh/wazuh-docker) single-node, running.

```bash
git clone https://github.com/boaz-arch/Home-SOC-Lab.git home-soc-lab && cd home-soc-lab
cp .env.example .env && nano .env
./scripts/export_from_lab.sh          # snapshot of the current manager config (passwords redacted)
./scripts/deploy_to_manager.sh        # dry run: shows what will change
./scripts/deploy_to_manager.sh --apply
docker exec -u wazuh single-node-wazuh.manager-1 \
  /var/ossec/framework/python/bin/python3 /var/ossec/integrations/custom-email.py --test
```

Here is what `deploy_to_manager.sh --apply` does, in order:

1. Backs up the current rules and config to `backups/<time>/`.
2. Refuses to drop a rule ID that exists only on the manager.
3. Checks that every built-in parent (`if_sid` / `if_group`) of the custom rules
   exists in the manager's ruleset (`scripts/check_parents.sh`). The dry run does this too, and both stop if one is missing.
4. Installs the rules, the integration and the agent config.
5. Adds the `<integration>` blocks to both `ossec.conf` and `wazuh_manager.conf`.
6. Runs `verify-agent-conf` on the new `agent.conf` and `wazuh-analysisd -t`, and rolls back if either fails.
7. Restarts the manager and waits up to 60 s for `wazuh-analysisd` and
   `wazuh-integratord` to run. If they don't, it prints a warning.

Daily digest (pick one). Both run at 05:00 in the Docker host's clock, which on
the lab host is UTC (`timedatectl`). That is 07:00 Israel time in winter and
08:00 in summer. On a host set to Asia/Jerusalem, use `0 7` instead:

```bash
sudo cp scripts/homesoc-digest.cron /etc/cron.d/homesoc-digest      # system cron
# or as your own user (needs the docker group):
( crontab -l; echo '0 5 * * * docker exec -u wazuh single-node-wazuh.manager-1 /var/ossec/framework/python/bin/python3 /var/ossec/integrations/custom-email.py --flush-digest' ) | crontab -
```

### 3. Windows endpoint (Administrator PowerShell)

```powershell
cd C:\Projects\Home_SOC_Lab
.\endpoint\Enable-ScriptBlockLogging.ps1                 # PowerShell event 4104
sysmon64 -c > $env:USERPROFILE\sysmon-backup.txt          # save the current config first
sysmon64 -c .\endpoint\sysmon\sysmonconfig.xml
```

### 4. Check

```bash
python3 tests/check_repo.py      # offline: XML, rule regexes, email, throttle, digest, toggle
bash tests/logtest.sh            # engine test in a throwaway 4.14.11 container (needs Docker)
```

---

## Day-to-day use

| Task | Command (on the Docker host, in `~/home-soc-lab`) |
|---|---|
| Send a test email | `docker exec -u wazuh single-node-wazuh.manager-1 /var/ossec/framework/python/bin/python3 /var/ossec/integrations/custom-email.py --test` |
| Send the digest now | `... custom-email.py --flush-digest --all` |
| Deploy rule changes | `git pull && ./scripts/deploy_to_manager.sh --apply` |
| See what the integration did | `docker exec single-node-wazuh.manager-1 tail /var/ossec/logs/integrations.log` |
| List recent alerts (from Windows or Linux) | `python tools/recent_alerts.py --hours 2 --min-level 10` |

### Claude tooling toggle

When Claude Code works on the lab, its own PowerShell tool trips rules 91809
(Base64) and 100504 (bypass). The toggle sends **only those** alerts to the
digest instead of email:

```bash
./scripts/claude-quiet.sh on 4     # on for 4 hours, then off by itself
./scripts/claude-quiet.sh off
./scripts/claude-quiet.sh status
```

The match is deliberately narrow, so a real attack still emails:

- only rules 91809, 100500, 100504 and 100506, at level 10 or below
- only Claude Code's exact launcher command line, or its exact wrapper script block
- never anything more severe

---

## Testing the detections

[docs/testing.md](docs/testing.md) has a safe manual test for each rule (run
from `cmd.exe`) and the matching Atomic Red Team tests.

**Engine test (CI).** [`tests/events/`](tests/events/) holds one sample event
per custom rule, in the JSON shape the Windows eventchannel decoder produces,
including the known sibling-rule traps. [`tests/logtest.sh`](tests/logtest.sh)
starts a throwaway `wazuh/wazuh-manager:4.14.11` container, loads
`local_rules.xml`, sends every sample through `wazuh-logtest`, and fails if an
event ends on a different rule than expected. CI runs it on every push and pull
request, together with `check_repo.py`, shellcheck and PSScriptAnalyzer.

These ran on the live lab on 2026-12-06:

| Test | Rule | Emailed |
|---|---|---|
| `powershell -enc ...` | 100501 | ✅ |
| `powershell -c "(New-Object Net.WebClient).DownloadString(...)"` | 100502 | ✅ |
| Download-and-`IEX` inside a script block | 100511 | ✅ |
| `powershell -w hidden -ep bypass` | 100504 | ✅ |
| Run key to `%TEMP%\x.exe` | 100540 | ✅ |
| `schtasks /create ... powershell` | 100543 | ✅ |
| EICAR antivirus test file (caught by Sophos) | 100560 | ✅ |

Sophos on the endpoint quarantines the Atomic Red Team download as
`ATK/AtomicRed-A`. Run Atomic tests in a VM, or with a Sophos exclusion you add
on purpose.

---

## Upgrading Wazuh

The lab was upgraded from 4.9.2 to 4.14.11 on 2026-12-06 with these steps:

1. Pre-checked that the custom rules still chain correctly in 4.14.11.
2. Pre-pulled the new images.
3. Stopped the stack and took a full volume and certificate backup.
4. Checked out the `v4.14.11` tag and regenerated the certificates.
5. Started the stack and redeployed the lab content.
6. Upgraded the agent remotely with `agent_upgrade -a 001`.

Full guide and rollback: [docs/upgrade-4.14.md](docs/upgrade-4.14.md).

---

## Repository layout

```text
wazuh/rules/local_rules.xml            custom detection rules
wazuh/integrations/custom-email*       email integration, digest wrapper
wazuh/manager/ossec-integrations.xml   <integration> blocks for ossec.conf
wazuh/shared/default/agent.conf        pushes PowerShell 4104 + Defender channels to agents
endpoint/sysmon/sysmonconfig.xml       Sysmon config the rules rely on
endpoint/wazuh-agent/ossec.conf        agent config exported from REXY (manager IP removed)
endpoint/Enable-ScriptBlockLogging.ps1 turns on PowerShell event 4104
scripts/deploy_to_manager.sh           backup, install, config test, restart (dry run by default)
scripts/check_parents.sh               checks every built-in parent rule/group still exists
scripts/export_from_lab.sh             snapshot the running lab, passwords redacted
scripts/claude-quiet.sh                toggle for alerts caused by Claude's tooling
scripts/homesoc-digest.cron            daily digest schedule
tools/recent_alerts.py                 list recent alerts from the indexer (TLS verified)
tools/attack_coverage.py               builds docs/attack-coverage.json (ATT&CK Navigator layer)
tests/check_repo.py                    offline checks (XML, regexes, email, digest, toggle)
tests/events/                          one sample event per rule, with its expected rule ID
tests/logtest.sh                       runs the samples through wazuh-logtest 4.14.11 in Docker
tests/logtest_runner.py                the logtest client used inside that container
.github/workflows/ci.yml               CI: checks, shellcheck, PSScriptAnalyzer, logtest
tests/render_email_preview.py          rebuilds the email previews (HTML + PNG) in docs/
docs/testing.md                        how to test every rule
docs/upgrade-4.14.md                   upgrade guide and rollback
```

---

## Troubleshooting

| Symptom | Fix |
|---|---|
| No email arrives | Check `integrations.log` in the manager. `CERTIFICATE_VERIFY_FAILED` means an old copy of `custom-email.py` is installed, so redeploy. `missing settings` means `.env` was not copied, so rerun the deploy. |
| A rule never fires | A built-in sibling rule probably claims the event first. Find which rule the event hit in `alerts.json`, then add that rule as an extra parent (see the comments in `local_rules.xml`). |
| Every alert arrives twice | The old `wazuh_file_email.py` service is still running. Run `sudo systemctl disable --now wazuh-alerts.service`. |
| Too many emails while Claude is working | `./scripts/claude-quiet.sh on 4` |
| Manager will not start after a rule change | The deploy script rolls back automatically. To check by hand, run `docker exec single-node-wazuh.manager-1 /var/ossec/bin/wazuh-analysisd -t`. |

---

## Lessons learned

**A rule that is never reached looks exactly like a rule that works.** Wazuh
raises no error when a custom rule loses to a built-in sibling. The alert just
never comes. Each of these was found in live testing or by the engine test suite:

| Built-in | What it did | Fix |
|---|---|---|
| 92032 (`cmd /c`, level 3) | `cmd /c powershell -enc ...` matched 92032 before 100500 (also level 3, but loaded later), so 100501 never ran | 100506 hangs PowerShell back off 92032 and the other low-level built-ins (92027, 92028, 92065, 92007, 92021) |
| 92302 (Run key via `reg.exe`) | `reg add ...\Run` matched 92302, a child of 92300, so 100540 (child of 92300 only) never saw it | 100540 has both 92300 and 92302 as parents |
| 60601 (Application warning) | Sophos event 42 is a warning, so 60601 claimed it before anything hanging off 60003 | 100560/100561 hang off 60003 and 60600-60602 |
| 92213 (file in `AppData\Local\Temp`, level 15) | Every PowerShell start writes `__PSScriptPolicyTest_*.ps1`, so every launch emailed as critical | 100550 (level 0) silences only that exact file from `powershell.exe` |

What the engine tests taught on top of that:

- **Siblings are tried highest level first**, and in file order only among
  equal levels (`_OS_AddRule` in `rules_list.c`). A level-12 rule beats the
  level-3 92032, but a level-3 rule loses to every level-3 built-in that loads
  before it.
- **A child replaces its parent's alert, level included.** Making the level-3
  100506 a child of `sysmon_eid1_detections` would have turned the level-13
  Defender tampering alerts (92009-92015) into digest entries.
- **Wazuh's PCRE2 is not in UTF mode.** `[–—―]` would match single bytes, so
  100501 lists the Unicode dashes as separate alternatives.
- **`wazuh-logtest` does not run Windows events through the eventchannel
  decoder.** The test container switches rule 60000 to `decoded_as json`, as
  Wazuh's own ruleset tests do.

The guard: [`tests/logtest.sh`](tests/logtest.sh) runs one sample per rule,
plus every trap above, through the real 4.14.11 engine in CI. A rule change
that lets a built-in claim the event first now fails the build before it
reaches the manager.

---

## Skills demonstrated

- **SIEM engineering**: Wazuh deployment in Docker, agent management, centralized agent config, a version upgrade with backup and rollback
- **Detection engineering**: custom rules mapped to MITRE ATT&CK, rule chaining around the built-in ruleset, tuning false positives
- **Endpoint telemetry**: Sysmon configuration, PowerShell Script Block Logging, Defender and Sophos events
- **Automation**: a native Wazuh integration in Python, a deploy script with a config test and rollback, offline tests
- **Security operations**: alert triage design, throttling and digests, adversary emulation planning with Atomic Red Team

---

## Roadmap

- Slack or Teams notifications (a second `<integration>` block)
- VirusTotal enrichment (built-in Wazuh integration)
- Active Response: isolate the host on an LSASS dump alert
- Lateral movement detections
- Custom dashboard visualizations
