# Testing the detections

Two ways to check each rule: a **harmless manual command** you can type on the
Windows PC, and the matching **Atomic Red Team** test for a more realistic run.

Before testing:

1. Deploy the rules (`scripts/deploy_to_manager.sh --apply`) and wait a few
   minutes for the agent to pick up `agent.conf`.
2. Turn on Script Block Logging (`endpoint/Enable-ScriptBlockLogging.ps1`, elevated).
3. Load the Sysmon config (`sysmon64 -c endpoint\sysmon\sysmonconfig.xml`, elevated),
   or check that your current config covers the sections marked REQUIRED.

Check a rule without touching the PC or the manager: `bash tests/logtest.sh`
runs every sample in `tests/events/` through a throwaway Wazuh 4.14.11
container and prints a pass/fail table (CI does this on every push). To add a
case, copy a sample, change the fields and `expected_rule`, and rerun it.
`python3 tests/check_repo.py` also checks offline that each sample satisfies
its rule's own field patterns.

Pasting a sample's `event` into `wazuh-logtest` on the live manager does not
reach the Windows rules. Logtest decodes it as plain `json`, but rule 60000
expects the agent's `windows_eventchannel` decoder. `logtest.sh` switches rule
60000 to `json`, only inside its throwaway container, the same way Wazuh's own
ruleset tests do.

## Manual tests (safe)

Run these from **cmd.exe** (or Win+R) unless it says otherwise, so each test starts a fresh process with a clean parent; undo steps are included. To see which rule an event hit, look the alert up in the dashboard or paste the event into `wazuh-logtest` on the manager.

| Rule | What to run | Expected |
|---|---|---|
| 100500 | `powershell -NoProfile -Command Get-Date` | No email. Shows in the next daily digest. |
| 100501 | `powershell -enc ZQBjAGgAbwAgAHQAZQBzAHQA` (prints "echo test") | Email with the decoded command. |
| 100502 | `powershell -c "(New-Object Net.WebClient).DownloadString('https://example.com') > $null"` | Email: PowerShell downloading content. |
| 100504 | `powershell -w hidden -ep bypass -c Get-Date` | Email: stealth or bypass options. |
| 100511 | `powershell -c "IEX ((New-Object Net.WebClient).DownloadString('https://example.com'))"` (fails harmlessly, the page is not PowerShell) | Email: download cradle, from event 4104. |
| 100542/100543 | `schtasks /create /tn HomeSocTest /tr "powershell -c Get-Date" /sc once /st 23:59` then `schtasks /delete /tn HomeSocTest /f` | Email: suspicious scheduled task. |
| 100540 | In cmd.exe: `reg add HKCU\Software\Microsoft\Windows\CurrentVersion\Run /v HomeSocTest /d "%TEMP%\x.exe" /f` then `reg delete HKCU\Software\Microsoft\Windows\CurrentVersion\Run /v HomeSocTest /f` (cmd expands `%TEMP%`; PowerShell does not) | Email: autorun to a suspicious location (via built-in 92302, reg.exe). |
| 100532 | Elevated cmd.exe: `powershell -c "Add-MpPreference -ExclusionPath C:\HomeSocTest"` then `powershell -c "Remove-MpPreference -ExclusionPath C:\HomeSocTest"` | Email from Sysmon (100532) and from Defender event 5007 (100531). Typed straight into an open PowerShell window it starts no new process, so only 100531 fires. |

## Atomic Red Team

[Atomic Red Team](https://github.com/redcanaryco/atomic-red-team) runs real
attacker techniques. Some of them turn off protection or dump credentials, so:

* use a test VM or a snapshot if you can, and never on a work machine;
* always read a test first with `Invoke-AtomicTest <ID> -ShowDetailsBrief`;
* run `-GetPrereqs` before and `-Cleanup` after every test;
* Defender will block several of these; that is a valid result too (alert 1116 / 62123).

Install the runner (elevated PowerShell, downloads from GitHub):

```powershell
IEX (IWR 'https://raw.githubusercontent.com/redcanaryco/invoke-atomicredteam/master/install-atomicredteam.ps1' -UseBasicParsing); Install-AtomicRedTeam -getAtomics
```

| Technique | Atomic test to pick (by name, test numbers change) | Rules that should fire |
|---|---|---|
| T1059.001 PowerShell | "Mimikatz" / "Run Bloodhound from Memory using Download Cradle" / "PowerShell Command Execution" (uses -enc) | 100501, 100502, 100510, 100511 |
| T1027 Obfuscation | "Execute base64-encoded PowerShell" | 100501 |
| T1003.001 LSASS | "Dump LSASS.exe Memory using comsvcs.dll" / "Dump LSASS.exe Memory using ProcDump" | 100521, 100520 or 92900 |
| T1562.001 Defender | "Tamper with Windows Defender ATP PowerShell" / "Tamper with Windows Defender Registry" | 100530-100533, 92008 |
| T1547.001 Run keys | "Reg Key Run" / "Suspicious bat file run from startup Folder" | 100540, 100541 |
| T1053.005 Scheduled task | "Scheduled Task Startup Script" / "Scheduled task Local" | 100542, 100543 |
| T1543.003 Service | "Modify Fax service to run PowerShell" / "Service Installation CMD" | 100544 |
| T1546.003 WMI | "Persistence via WMI Event Subscription - CommandLineEventConsumer" | 100545 |

Example run, showing details first and cleaning up after:

```powershell
Invoke-AtomicTest T1547.001 -ShowDetailsBrief
Invoke-AtomicTest T1547.001 -TestNames "Reg Key Run" -GetPrereqs
Invoke-AtomicTest T1547.001 -TestNames "Reg Key Run"
Invoke-AtomicTest T1547.001 -TestNames "Reg Key Run" -Cleanup
```

Write down for each test: did the alert fire, which rule ID, how long until the
email arrived. Gaps are the next rules to write.
