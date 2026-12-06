#!/usr/bin/env python3
"""Home SOC Lab - Wazuh email integration.

Runs inside the Wazuh manager, called by wazuh-integratord for every alert
that matches an <integration> block in ossec.conf. No polling, no Docker
access, no re-sends after a restart.

Modes
  custom-email.py <alert_file> [api_key] [hook_url]
      Send one formatted email for this alert right away.
  custom-email.py <alert_file> [api_key] [hook_url] --digest
      Do not email; queue the alert for the daily digest.
  custom-email.py --flush-digest [--all]
      Email the digest for every finished day (or every queued day with
      --all). Run once a day from cron on the Docker host.
  custom-email.py --test
      Send a sample alert email to check the SMTP settings.

Settings are read from an env file (KEY=VALUE lines), by default
/var/ossec/etc/custom-email.env. Only the Python standard library is used,
because this runs under Wazuh's bundled framework Python.
"""

import base64
import datetime as dt
import hashlib
import html
import json
import os
import re
import smtplib
import ssl
import sys
import time
from email.message import EmailMessage
from email.utils import formatdate, make_msgid

try:
    import fcntl
except ImportError:  # Windows, only when running the tests locally
    fcntl = None

try:
    from zoneinfo import ZoneInfo
except ImportError:  # pragma: no cover
    ZoneInfo = None

WAZUH_HOME = os.environ.get(
    "WAZUH_HOME",
    os.path.dirname(os.path.dirname(os.path.realpath(__file__))),
)
ENV_FILE = os.environ.get("HOMESOC_EMAIL_ENV", f"{WAZUH_HOME}/etc/custom-email.env")
STATE_DIR = os.environ.get("HOMESOC_STATE_DIR", f"{WAZUH_HOME}/logs/homesoc")
LOG_FILE = f"{WAZUH_HOME}/logs/integrations.log"

ERR_BAD_ARGUMENTS = 2
ERR_CONFIG = 3
ERR_FILE_NOT_FOUND = 6
ERR_INVALID_JSON = 7

SEVERITIES = [  # (min level, label, colour)
    (13, "Critical", "#b42318"),
    (10, "High", "#d9480f"),
    (7, "Medium", "#b7791f"),
    (0, "Low", "#2f6f4f"),
]

# Short, practical next steps keyed by MITRE technique prefix.
NEXT_STEPS = {
    "T1490": "Possible ransomware about to encrypt files. Disconnect the machine from the network now, do not reboot, and check which process ran the command (parent process below).",
    "T1070": "Someone cleared event logs, which hides their tracks. Find who did it (user, parent process) and review what happened just before in the Wazuh dashboard: the manager kept a copy.",
    "T1136": "Run 'net user' and check the new account. If you did not create it, disable it ('net user <name> /active:no') and look for how it was created.",
    "T1098": "Check the group membership ('net localgroup Administrators'). Remove accounts you did not add.",
    "T1218": "A built-in Windows program was used to fetch or run remote code. Check the URL and the parent process; block the URL if it is unknown.",
    "T1197": "Run 'bitsadmin /list /allusers /verbose' and cancel unknown jobs ('bitsadmin /cancel <job>').",
    "T1003": "Find out which process touched LSASS. If you did not run it, disconnect the machine from the network and change the passwords used on it.",
    "T1562": "Check Windows Security right away: is real-time protection on, and are there exclusions you did not add? Turn protection back on and remove unknown exclusions.",
    "T1547": "Open the Run key named in the alert and check the program it points to. Remove it if you do not recognise it, and scan the file.",
    "T1053": "Run 'schtasks /query /v /fo list' and review the new task. Delete it if you did not create it.",
    "T1543": "Review the new service ('sc qc <name>'). Stop and delete it if you do not recognise it.",
    "T1546": "List WMI subscriptions with Get-WmiObject -Namespace root\\subscription -Class __EventFilter and remove unknown ones.",
    "T1105": "Check what was downloaded and from where. Block the URL if it is unknown and scan the downloaded file.",
    "T1027": "Read the decoded command below. If you did not run it, look at the parent process to find what launched it.",
    "T1059": "Read the command line. If you did not run it, look at the parent process and the user to find the source.",
}

EVENT_FIELDS = [  # (win.eventdata key, label)
    ("image", "Process"),
    ("commandLine", "Command line"),
    ("parentImage", "Parent process"),
    ("parentCommandLine", "Parent command line"),
    ("user", "User"),
    ("sourceImage", "Source process"),
    ("targetImage", "Target process"),
    ("grantedAccess", "Access mask"),
    ("targetObject", "Registry key"),
    ("details", "Registry value"),
    ("newValue", "New value"),
    ("scriptBlockText", "Script block"),
]
CODE_FIELDS = {"commandLine", "parentCommandLine", "scriptBlockText", "details", "newValue", "targetObject"}
MAX_FIELD = 1500


# --------------------------------------------------------------------------- utils

def log(msg):
    try:
        with open(LOG_FILE, "a") as f:
            f.write(f"{dt.datetime.now().isoformat(timespec='seconds')} custom-email: {msg}\n")
    except OSError:
        print(msg, file=sys.stderr)


def load_env(path=ENV_FILE):
    cfg = {}
    try:
        with open(path, encoding="utf-8") as f:
            for raw in f:
                line = raw.strip()
                if not line or line.startswith("#") or "=" not in line:
                    continue
                key, _, value = line.partition("=")
                value = value.strip()
                if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
                    value = value[1:-1]
                cfg[key.strip()] = value
    except FileNotFoundError:
        pass
    # Real environment variables win (handy for testing).
    for key in ("EMAIL_USER", "EMAIL_PASS", "EMAIL_TO", "SMTP_HOST", "SMTP_PORT",
                "ALERT_TIMEZONE", "DASHBOARD_URL", "THROTTLE_SECONDS", "QUIET_CLAUDE_TOOLING"):
        if os.environ.get(key):
            cfg[key] = os.environ[key]
    cfg.setdefault("SMTP_HOST", "smtp.gmail.com")
    cfg.setdefault("SMTP_PORT", "587")
    cfg.setdefault("ALERT_TIMEZONE", "UTC")
    cfg.setdefault("THROTTLE_SECONDS", "300")
    if not cfg.get("EMAIL_TO"):
        cfg["EMAIL_TO"] = cfg.get("EMAIL_USER", "")
    return cfg


class MailSettingsError(Exception):
    """EMAIL_USER / EMAIL_PASS missing. An ordinary exception (not sys.exit) so a
    caller that catches send failures also catches this and keeps the alert."""


def require_mail_settings(cfg):
    missing = [k for k in ("EMAIL_USER", "EMAIL_PASS") if not cfg.get(k)]
    if missing:
        raise MailSettingsError(f"missing settings {missing} in {ENV_FILE}")


def tz(cfg):
    if ZoneInfo:
        try:
            return ZoneInfo(cfg.get("ALERT_TIMEZONE") or "UTC")
        except Exception:
            pass
    return dt.timezone.utc


def parse_ts(value):
    if not value:
        return None
    value = re.sub(r"([+-]\d{2})(\d{2})$", r"\1:\2", value)  # +0000 -> +00:00
    try:
        return dt.datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None


def local_time(alert, cfg):
    ts = parse_ts(alert.get("timestamp")) or dt.datetime.now(dt.timezone.utc)
    return ts.astimezone(tz(cfg))


def severity(level):
    for minimum, label, colour in SEVERITIES:
        if level >= minimum:
            return label, colour
    return SEVERITIES[-1][1:]


def truncate(text, limit=MAX_FIELD):
    text = str(text)
    return text if len(text) <= limit else text[:limit] + f" ... [{len(text) - limit} more characters]"


# -EncodedCommand and every prefix PowerShell accepts (-e, -ec, -en ... -EncodedComman),
# with "-", "/" or the Unicode dashes U+2013/2014/2015 PowerShell also takes as a
# parameter prefix, and an optionally quoted payload (Wazuh keeps a quote as \").
# The dashes are alternatives, not a [class], because Wazuh compiles pcre2 without
# UTF mode. Rule 100501 uses this exact string (tests/check_repo.py checks it).
ENCODED_COMMAND_PATTERN = (
    r"(?i)\s(?:[-/]|" "–|—|―"
    r")e(?:c|n(?:c(?:o(?:d(?:e(?:d(?:c(?:o(?:m(?:m(?:a(?:n(?:d)?)?)?)?)?)?)?)?)?)?)?)?)?"
    r'''\s+\\*["']?([A-Za-z0-9+/=]{16,})'''
)
ENCODED_COMMAND_RE = re.compile(ENCODED_COMMAND_PATTERN)


def decode_encoded_command(cmdline):
    """Decode the Base64 (UTF-16LE) payload of powershell -enc."""
    if not cmdline:
        return None
    m = ENCODED_COMMAND_RE.search(cmdline)
    if not m:
        return None
    blob = m.group(1)
    try:
        return base64.b64decode(blob + "=" * (-len(blob) % 4)).decode("utf-16-le")
    except Exception:
        return None


def alert_facts(alert):
    rule = alert.get("rule", {})
    agent = alert.get("agent", {})
    mitre = rule.get("mitre", {}) or {}
    return {
        "rule_id": str(rule.get("id", "?")),
        "level": int(rule.get("level", 0) or 0),
        "description": rule.get("description", "Wazuh alert"),
        "agent": agent.get("name", "manager"),
        "agent_ip": agent.get("ip", ""),
        "agent_id": agent.get("id", ""),
        "mitre_ids": list(mitre.get("id", []) or []),
        "mitre_techniques": list(mitre.get("technique", []) or []),
        "mitre_tactics": list(mitre.get("tactic", []) or []),
        "groups": [g for g in rule.get("groups", []) if g],
        "fired": rule.get("firedtimes"),
        "alert_id": alert.get("id", ""),
    }


def event_details(alert):
    data = (alert.get("data") or {}).get("win", {}).get("eventdata", {}) or {}
    rows = [(label, key, truncate(data[key])) for key, label in EVENT_FIELDS if data.get(key)]
    decoded = decode_encoded_command(data.get("commandLine"))
    if decoded:
        rows.insert(2, ("Decoded command", "commandLine", truncate(decoded)))
    if not rows:
        system = (alert.get("data") or {}).get("win", {}).get("system", {}) or {}
        if system.get("message"):
            # Events without named fields (e.g. antivirus detections): use the event text.
            msg = str(system["message"]).strip().strip('"').replace("\\r\\n", "\n").replace("\\n", "\n")
            rows.append(("Event", "commandLine", truncate(msg)))
        elif alert.get("full_log"):
            rows.append(("Log", "commandLine", truncate(alert["full_log"])))
    return rows


ANTIVIRUS_STEP = ("Your antivirus caught this file. Check in the antivirus console that it was quarantined or "
                  "deleted, and think about where it came from (download, email attachment, USB stick).")


SENSOR_STEP = ("A security sensor (Sysmon or the Wazuh agent) was stopped or changed, so this machine may now be "
               "unwatched. If it was not you (a reboot, an upgrade, a sysmon64 -c), check 'sc query Sysmon64' and "
               "'sc query WazuhSvc' on the PC and start them again.")


def next_step(mitre_ids, groups=()):
    if "antivirus" in groups:
        return ANTIVIRUS_STEP
    if "sensor_tampering" in groups:
        return SENSOR_STEP
    # NEXT_STEPS is ordered most specific first, so walk it, not the alert's IDs.
    for prefix, text in NEXT_STEPS.items():
        if any(tid.startswith(prefix) for tid in mitre_ids):
            return text
    return None


def mitre_url(tid):
    return "https://attack.mitre.org/techniques/" + tid.replace(".", "/") + "/"


# ---------------------------------------------------------------- email builders

def subject_for(f):
    label, _ = severity(f["level"])
    desc = re.sub(r"\s+", " ", f["description"]).strip()
    if len(desc) > 90:
        desc = desc[:87] + "..."
    return f"[{label}] {desc} on {f['agent']}"


def build_alert_email(alert, cfg):
    f = alert_facts(alert)
    label, colour = severity(f["level"])
    when = local_time(alert, cfg)
    when_txt = when.strftime("%a %d %b %Y, %H:%M:%S %Z")
    details = event_details(alert)
    step = next_step(f["mitre_ids"], f["groups"])
    mitre_pairs = list(zip(f["mitre_ids"], f["mitre_techniques"] + [""] * len(f["mitre_ids"])))
    dashboard = (cfg.get("DASHBOARD_URL") or "").rstrip("/")

    # ---- plain text
    lines = [
        f"{label.upper()} ALERT  |  level {f['level']}  |  rule {f['rule_id']}",
        "",
        f["description"],
        "",
        f"Machine:   {f['agent']}" + (f" ({f['agent_ip']})" if f["agent_ip"] else ""),
        f"Time:      {when_txt}",
    ]
    if mitre_pairs:
        lines.append("MITRE:     " + ", ".join(f"{i} {t}".strip() for i, t in mitre_pairs))
    if f["mitre_tactics"]:
        lines.append("Tactic:    " + ", ".join(f["mitre_tactics"]))
    if details:
        lines += ["", "WHAT HAPPENED", "-------------"]
        for lbl, _, value in details:
            lines.append(f"{lbl}:")
            lines.append(f"    {value}")
    if step:
        lines += ["", "WHAT TO DO", "----------", step]
    if dashboard:
        lines += ["", f"Dashboard: {dashboard}  (search rule.id:{f['rule_id']})"]
    lines += ["", f"Alert ID {f['alert_id']}  |  Home SOC Lab"]
    text = "\n".join(lines)

    # ---- HTML (inline styles, table layout: renders well in Gmail and Outlook)
    e = html.escape
    rows_html = "".join(
        f'<tr><td style="padding:6px 12px 6px 0;color:#667085;white-space:nowrap;vertical-align:top;">{e(k)}</td>'
        f'<td style="padding:6px 0;color:#101828;">{v}</td></tr>'
        for k, v in [
            ("Machine", e(f["agent"]) + (f' <span style="color:#667085;">({e(f["agent_ip"])})</span>' if f["agent_ip"] else "")),
            ("Time", e(when_txt)),
            ("Rule", f'{e(f["rule_id"])} &middot; level {f["level"]}'),
            ("MITRE ATT&CK", ", ".join(
                f'<a href="{mitre_url(i)}" style="color:#175cd3;text-decoration:none;">{e(i)}</a>'
                + (f" {e(t)}" if t else "") for i, t in mitre_pairs) or "&ndash;"),
            ("Tactic", e(", ".join(f["mitre_tactics"])) or "&ndash;"),
        ]
    )
    detail_html = ""
    for lbl, key, value in details:
        if key in CODE_FIELDS or lbl == "Decoded command":
            val = (f'<div style="font-family:Consolas,Menlo,monospace;font-size:12px;background:#f2f4f7;'
                   f'border-radius:6px;padding:8px 10px;white-space:pre-wrap;word-break:break-all;color:#101828;">{e(value)}</div>')
        else:
            val = f'<div style="color:#101828;word-break:break-all;">{e(value)}</div>'
        detail_html += (f'<div style="margin:0 0 12px;"><div style="font-size:12px;color:#667085;margin-bottom:4px;">'
                        f'{e(lbl)}</div>{val}</div>')

    step_html = (f'<div style="margin-top:20px;padding:12px 14px;border-left:4px solid {colour};background:#fffaf5;">'
                 f'<div style="font-weight:600;margin-bottom:4px;color:#101828;">What to do</div>'
                 f'<div style="color:#344054;">{e(step)}</div></div>') if step else ""
    dash_html = (f'<p style="margin:20px 0 0;"><a href="{e(dashboard)}" style="display:inline-block;background:#101828;'
                 f'color:#ffffff;text-decoration:none;padding:9px 16px;border-radius:6px;font-size:14px;">Open Wazuh dashboard</a>'
                 f'<span style="color:#667085;font-size:12px;margin-left:8px;">search rule.id:{e(f["rule_id"])}</span></p>') if dashboard else ""

    html_body = f"""<!DOCTYPE html>
<html><body style="margin:0;padding:0;background:#f5f6f8;">
<table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="background:#f5f6f8;padding:24px 0;">
<tr><td align="center">
<table role="presentation" width="640" cellpadding="0" cellspacing="0" style="max-width:640px;width:100%;background:#ffffff;border-radius:10px;overflow:hidden;font-family:-apple-system,Segoe UI,Roboto,Helvetica,Arial,sans-serif;font-size:14px;line-height:1.5;">
<tr><td style="background:{colour};padding:14px 24px;color:#ffffff;">
  <span style="font-size:12px;letter-spacing:.08em;text-transform:uppercase;font-weight:700;">{e(label)} alert</span>
  <span style="float:right;font-size:12px;opacity:.9;">Home SOC Lab</span>
</td></tr>
<tr><td style="padding:22px 24px 8px;">
  <div style="font-size:19px;font-weight:600;color:#101828;line-height:1.35;">{e(f["description"])}</div>
</td></tr>
<tr><td style="padding:8px 24px 4px;"><table role="presentation" cellpadding="0" cellspacing="0" style="font-size:14px;">{rows_html}</table></td></tr>
{f'<tr><td style="padding:16px 24px 0;"><div style="font-size:13px;font-weight:600;text-transform:uppercase;letter-spacing:.06em;color:#344054;border-top:1px solid #eaecf0;padding-top:16px;margin-bottom:12px;">What happened</div>{detail_html}</td></tr>' if detail_html else ""}
<tr><td style="padding:0 24px 24px;">{step_html}{dash_html}</td></tr>
<tr><td style="padding:12px 24px;background:#f9fafb;color:#98a2b3;font-size:11px;">Alert ID {e(str(f["alert_id"]))} &middot; sent by the Wazuh email integration</td></tr>
</table>
</td></tr></table>
</body></html>"""

    return make_message(cfg, subject_for(f), text, html_body,
                        high_priority=f["level"] >= 12)


def build_digest_email(day, entries, cfg):
    """entries: list of dicts saved by spool()."""
    by_agent = {}
    for item in entries:
        by_agent.setdefault(item.get("agent", "?"), []).append(item)

    groups = {}
    for item in entries:
        key = (item.get("agent", "?"), item.get("rule_id"), item.get("command") or item.get("description"))
        g = groups.setdefault(key, {"count": 0, "first": item["time"], "last": item["time"],
                                    "parent": item.get("parent", ""), "user": item.get("user", "")})
        g["count"] += 1
        g["first"] = min(g["first"], item["time"])
        g["last"] = max(g["last"], item["time"])
    ordered = sorted(groups.items(), key=lambda kv: -kv[1]["count"])
    suppressed = sum(1 for i in entries if i.get("throttled"))
    tooling = sum(1 for i in entries if i.get("tooling"))
    # Alerts whose own email could not be sent. They were meant to be seen at once,
    # so they lead the digest instead of hiding among the PowerShell launches.
    failed = [i for i in entries if i.get("send_failed")]

    subject = f"[Digest] {len(entries)} low-priority events on {day}"
    if failed:
        subject += f" - {len(failed)} alert email(s) FAILED"
    lines = [f"Daily digest for {day}", ""]
    if failed:
        lines += [f"!! {len(failed)} alert(s) could not be emailed when they fired. Review them first:", ""]
        for i in failed:
            lines.append(f"   {i.get('time', '')[:16].replace('T', ' ')}  {i.get('agent', '?')}  rule {i.get('rule_id')}"
                         f"  level {i.get('level', '?')}  {i.get('description', '')}")
            if i.get("command"):
                lines.append(f"       {truncate(i['command'], 300)}")
        lines.append("")
    lines.append(f"{len(entries)} events on {len(by_agent)} machine(s), {len(ordered)} distinct commands.")
    if suppressed:
        lines.append(f"{suppressed} repeat high alerts were held back by the throttle and are listed here.")
    if tooling:
        lines.append(f"{tooling} events came from Claude Code's own PowerShell tool (QUIET_CLAUDE_TOOLING is on) and were not emailed.")
    lines.append("")
    for (agent, rule_id, cmd), g in ordered:
        span = g["first"][11:16] + ("-" + g["last"][11:16] if g["count"] > 1 else "")
        lines.append(f"{g['count']:>4}x  {agent}  rule {rule_id}  {span}")
        lines.append(f"       {truncate(cmd, 300)}")
        if g["parent"]:
            lines.append(f"       parent: {g['parent']}")
    text = "\n".join(lines)

    e = html.escape
    rows = "".join(
        f'<tr style="border-top:1px solid #eaecf0;">'
        f'<td style="padding:8px 10px 8px 0;font-weight:600;color:#101828;vertical-align:top;text-align:right;">{g["count"]}&times;</td>'
        f'<td style="padding:8px 0;vertical-align:top;">'
        f'<div style="font-family:Consolas,Menlo,monospace;font-size:12px;color:#101828;white-space:pre-wrap;word-break:break-all;">{e(truncate(cmd, 300))}</div>'
        f'<div style="font-size:12px;color:#667085;margin-top:2px;">{e(agent)} &middot; rule {e(str(rule_id))} &middot; '
        f'{e(g["first"][11:16])}{(" &ndash; " + e(g["last"][11:16])) if g["count"] > 1 else ""}'
        f'{(" &middot; parent " + e(os.path.basename(g["parent"].replace(chr(92), "/")))) if g["parent"] else ""}</div>'
        f'</td></tr>'
        for (agent, rule_id, cmd), g in ordered[:200]
    )
    more = f'<p style="color:#667085;">...and {len(ordered) - 200} more.</p>' if len(ordered) > 200 else ""
    throttle_note = (f'<p style="color:#b54708;">{suppressed} repeat high alerts were held back by the throttle and are included below.</p>'
                     if suppressed else "")
    if tooling:
        throttle_note += (f'<p style="color:#475467;">{tooling} events came from Claude Code&#39;s own PowerShell tool '
                          f'and were not emailed (QUIET_CLAUDE_TOOLING is on).</p>')
    if failed:
        items = "".join(
            f'<li style="margin:4px 0;"><b>{e(i.get("description", ""))}</b> &middot; {e(i.get("agent", "?"))} &middot; '
            f'rule {e(str(i.get("rule_id")))} &middot; level {e(str(i.get("level", "?")))} &middot; '
            f'{e(i.get("time", "")[:16].replace("T", " "))}'
            + (f'<div style="font-family:Consolas,Menlo,monospace;font-size:12px;word-break:break-all;">'
               f'{e(truncate(i["command"], 300))}</div>' if i.get("command") else "")
            + '</li>' for i in failed)
        throttle_note = (f'<div style="margin:12px 0;padding:12px 14px;border-left:4px solid #b42318;background:#fef3f2;'
                         f'color:#7a271a;"><div style="font-weight:700;">{len(failed)} alert(s) could not be emailed '
                         f'when they fired. Review them first.</div><ul style="margin:6px 0 0;padding-left:18px;">'
                         f'{items}</ul></div>') + throttle_note
    html_body = f"""<!DOCTYPE html>
<html><body style="margin:0;padding:0;background:#f5f6f8;">
<table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="background:#f5f6f8;padding:24px 0;"><tr><td align="center">
<table role="presentation" width="640" cellpadding="0" cellspacing="0" style="max-width:640px;width:100%;background:#ffffff;border-radius:10px;font-family:-apple-system,Segoe UI,Roboto,Helvetica,Arial,sans-serif;font-size:14px;line-height:1.5;">
<tr><td style="background:#344054;padding:14px 24px;color:#ffffff;border-radius:10px 10px 0 0;">
  <span style="font-size:12px;letter-spacing:.08em;text-transform:uppercase;font-weight:700;">Daily digest</span>
  <span style="float:right;font-size:12px;opacity:.9;">Home SOC Lab</span></td></tr>
<tr><td style="padding:20px 24px 4px;">
  <div style="font-size:19px;font-weight:600;color:#101828;">{len(entries)} low-priority events on {e(day)}</div>
  <div style="color:#667085;">{len(by_agent)} machine(s) &middot; {len(ordered)} distinct commands &middot; most frequent first</div>
  {throttle_note}
</td></tr>
<tr><td style="padding:8px 24px 24px;"><table role="presentation" width="100%" cellpadding="0" cellspacing="0">{rows}</table>{more}</td></tr>
<tr><td style="padding:12px 24px;background:#f9fafb;color:#98a2b3;font-size:11px;border-radius:0 0 10px 10px;">Plain PowerShell launches are batched here instead of emailed one by one. Suspicious ones still alert immediately.</td></tr>
</table></td></tr></table></body></html>"""
    return make_message(cfg, subject, text, html_body)


def make_message(cfg, subject, text, html_body, high_priority=False):
    msg = EmailMessage()
    msg["Subject"] = subject
    msg["From"] = f"Home SOC Lab <{cfg.get('EMAIL_USER', '')}>"
    msg["To"] = cfg.get("EMAIL_TO", "")
    msg["Date"] = formatdate(localtime=True)
    msg["Message-ID"] = make_msgid(domain="homesoc.local")
    if high_priority:
        msg["X-Priority"] = "1"
        msg["Importance"] = "high"
    msg.set_content(text)
    msg.add_alternative(html_body, subtype="html")
    return msg


CA_BUNDLES = [  # Wazuh's bundled Python looks in /usr/local/ssl, which is empty
    "/etc/pki/tls/certs/ca-bundle.crt",      # wazuh-manager image (Amazon Linux)
    "/etc/ssl/certs/ca-certificates.crt",    # Debian / Ubuntu
    "/etc/ssl/cert.pem",
]


def tls_context(cfg):
    cafile = cfg.get("SMTP_CA_FILE") or next((p for p in CA_BUNDLES if os.path.exists(p)), None)
    return ssl.create_default_context(cafile=cafile)


def send(msg, cfg):
    require_mail_settings(cfg)
    host, port = cfg["SMTP_HOST"], int(cfg["SMTP_PORT"])
    context = tls_context(cfg)
    if port == 465:
        with smtplib.SMTP_SSL(host, port, context=context, timeout=30) as s:
            s.login(cfg["EMAIL_USER"], cfg["EMAIL_PASS"])
            s.send_message(msg)
    else:
        with smtplib.SMTP(host, port, timeout=30) as s:
            s.starttls(context=context)
            s.login(cfg["EMAIL_USER"], cfg["EMAIL_PASS"])
            s.send_message(msg)


# ------------------------------------------------------------- state & digest

class Lock:
    def __init__(self, name):
        os.makedirs(STATE_DIR, exist_ok=True)
        self.path = os.path.join(STATE_DIR, name)

    def __enter__(self):
        self.fh = open(self.path, "a")
        if fcntl:
            fcntl.flock(self.fh, fcntl.LOCK_EX)
        return self

    def __exit__(self, *exc):
        if fcntl:
            fcntl.flock(self.fh, fcntl.LOCK_UN)
        self.fh.close()


def spool_path(day):
    return os.path.join(STATE_DIR, f"digest-{day}.jsonl")


def spool(alert, cfg, throttled=False, tooling=False, send_failed=False):
    f = alert_facts(alert)
    when = local_time(alert, cfg)
    data = (alert.get("data") or {}).get("win", {}).get("eventdata", {}) or {}
    entry = {
        "time": when.isoformat(timespec="seconds"),
        "agent": f["agent"],
        "rule_id": f["rule_id"],
        "level": f["level"],
        "description": f["description"],
        "command": data.get("commandLine") or data.get("scriptBlockText", "")[:300],
        "parent": data.get("parentImage", ""),
        "user": data.get("user", ""),
        "throttled": throttled,
        "tooling": tooling,
        "send_failed": send_failed,
    }
    with Lock(".spool.lock"):
        # File by the day the alert was received, so a late alert never re-opens a
        # day whose digest has already gone out.
        day = dt.datetime.now(tz(cfg)).date().isoformat()
        with open(spool_path(day), "a", encoding="utf-8") as fh:
            fh.write(json.dumps(entry) + "\n")


def flush_digest(cfg, include_today=False):
    if not (cfg.get("EMAIL_USER") and cfg.get("EMAIL_PASS")):
        log("digest not sent: EMAIL_USER / EMAIL_PASS missing")
        return 0
    today = dt.datetime.now(tz(cfg)).date().isoformat()
    sent = 0
    with Lock(".flush.lock"):
        if not os.path.isdir(STATE_DIR):
            return 0
        # A flush that crashed (killed, container stopped) mid-send leaves its batch
        # as digest-<day>.jsonl.sending. We hold the flush lock, so no other flush is
        # using it: merge it back into the day's spool, or it would never be retried
        # and the next flush of that day would overwrite it.
        for name in sorted(os.listdir(STATE_DIR)):
            if re.fullmatch(r"digest-\d{4}-\d{2}-\d{2}\.jsonl\.sending", name):
                leftover = os.path.join(STATE_DIR, name)
                with Lock(".spool.lock"):
                    with open(leftover[:-len(".sending")], "a", encoding="utf-8") as out, \
                            open(leftover, encoding="utf-8") as src:
                        out.write(src.read())
                    os.remove(leftover)
                log(f"re-queued unsent digest batch {name}")
        for name in sorted(os.listdir(STATE_DIR)):
            m = re.fullmatch(r"digest-(\d{4}-\d{2}-\d{2})\.jsonl", name)
            if not m or (m.group(1) >= today and not include_today):
                continue
            day = m.group(1)
            path = os.path.join(STATE_DIR, name)
            with Lock(".spool.lock"):
                sending = path + ".sending"
                os.replace(path, sending)
            entries = []
            with open(sending, encoding="utf-8") as fh:
                for line in fh:
                    try:
                        entries.append(json.loads(line))
                    except ValueError:
                        continue
            if entries:
                try:
                    send(build_digest_email(day, entries, cfg), cfg)
                except Exception:
                    # put it back so the next run retries
                    with Lock(".spool.lock"), open(path, "a", encoding="utf-8") as out, \
                            open(sending, encoding="utf-8") as src:
                        out.write(src.read())
                    os.remove(sending)
                    raise
                sent += 1
                log(f"digest for {day} sent ({len(entries)} events)")
            os.remove(sending)
    return sent


# Critical alerts (level >= 13: LSASS dumps, offensive tooling, ransomware prep)
# always email at once, however often they repeat.
NEVER_THROTTLE_LEVEL = 13


def throttle_key(alert):
    """agent|rule|sha1(payload)[:12]: the same rule with a different command or
    script block is a different event and still emails."""
    f = alert_facts(alert)
    data = (alert.get("data") or {}).get("win", {}).get("eventdata", {}) or {}
    payload = str(data.get("commandLine") or data.get("scriptBlockText") or "")
    digest = hashlib.sha1(payload.encode("utf-8", "replace")).hexdigest()[:12]
    return f"{f['agent']}|{f['rule_id']}|{digest}"


def _throttle_window(alert, cfg):
    if alert_facts(alert)["level"] >= NEVER_THROTTLE_LEVEL:
        return 0
    return int(cfg.get("THROTTLE_SECONDS") or 0)


def _read_throttle(path, now):
    try:
        with open(path, encoding="utf-8") as fh:
            state = json.load(fh)
    except (OSError, ValueError):
        state = {}
    return {k: v for k, v in state.items() if now - v < 86400}


def throttled(alert, cfg):
    """True if this exact event (see throttle_key) was emailed within THROTTLE_SECONDS.
    Only reads the state: record_sent() arms the throttle after a successful send,
    so a failed send never holds back the repeats."""
    window = _throttle_window(alert, cfg)
    if window <= 0:
        return False
    now = time.time()
    with Lock(".throttle.lock"):
        last = _read_throttle(os.path.join(STATE_DIR, "throttle.json"), now).get(throttle_key(alert))
    return bool(last and now - last < window)


def record_sent(alert, cfg):
    if _throttle_window(alert, cfg) <= 0:
        return
    path = os.path.join(STATE_DIR, "throttle.json")
    now = time.time()
    with Lock(".throttle.lock"):
        state = _read_throttle(path, now)
        state[throttle_key(alert)] = now
        with open(path + ".tmp", "w", encoding="utf-8") as fh:
            json.dump(state, fh)
        os.replace(path + ".tmp", path)


# Activity caused by Claude Code's own PowerShell tool while it works on this lab.
# With QUIET_CLAUDE_TOOLING on, these alerts are not emailed but listed in the
# daily digest, so nothing is lost. Kept deliberately narrow, because anyone who
# copies the pattern is quietened too:
#   * only these rules, and never anything above level 10
#   * process events: the image must be powershell.exe and the whole command line
#     must be exactly Claude Code's launcher command
#   * script blocks (4104): the block must start with Claude's wrapper text
#   * the setting can carry an expiry time (scripts/claude-quiet.sh on 4 = 4 hours)
QUIET_RULES = {"91809", "100500", "100504", "100506"}
QUIET_MAX_LEVEL = 10
CLAUDE_LAUNCHER_RE = re.compile(
    r'^"?C:\\+WINDOWS\\+System32\\+WindowsPowerShell\\+v1\.0\\+powershell\.exe"?\s+-NoProfile -NonInteractive '
    r'-ExecutionPolicy Bypass -Command "\$__claudeCodeScript = \$env:CLAUDE_CODE_SHELL_LAUNCHER_SCRIPT; '
    r'\$env:CLAUDE_CODE_SHELL_LAUNCHER_SCRIPT = \$null; Invoke-Expression -Command \$__claudeCodeScript"$',
    re.I)
CLAUDE_SCRIPTBLOCK_PREFIXES = (
    "trap{exit 1};$env:PSModulePath=$PSHOME+'/Modules';$env:PATH=$PSHOME;",
    "{ function Write-Result($Json) { [System.Convert]::ToBase64String(",
)


def quiet_enabled(cfg, now=None):
    """QUIET_CLAUDE_TOOLING = true/on, or a Unix time until which it is on."""
    value = str(cfg.get("QUIET_CLAUDE_TOOLING") or "").strip().lower()
    if value in ("1", "true", "yes", "on"):
        return True
    if value.isdigit() and len(value) >= 9:
        return (now or time.time()) < int(value)
    return False


def is_claude_tooling(alert):
    f = alert_facts(alert)
    if f["rule_id"] not in QUIET_RULES or f["level"] > QUIET_MAX_LEVEL:
        return False
    data = (alert.get("data") or {}).get("win", {}).get("eventdata", {}) or {}
    script = str(data.get("scriptBlockText", "")).lstrip()
    if script:
        return script.startswith(CLAUDE_SCRIPTBLOCK_PREFIXES)
    image = str(data.get("image", ""))
    cmd = str(data.get("commandLine", "")).strip().replace('\\"', '"')
    return bool(re.search(r"\\+powershell\.exe$", image, re.I) and CLAUDE_LAUNCHER_RE.match(cmd))


# ------------------------------------------------------------------------ main

SAMPLE_ALERT = {
    "timestamp": "2026-12-06T13:00:00.000+0000",
    "id": "1765026000.12345",
    "rule": {"id": "100501", "level": 12, "description": "Encoded PowerShell command",
             "mitre": {"id": ["T1059.001", "T1027"], "technique": ["PowerShell", "Obfuscated Files or Information"],
                       "tactic": ["Execution", "Defense Evasion"]}},
    "agent": {"id": "001", "name": "REXY", "ip": "10.10.0.20"},
    "data": {"win": {"eventdata": {
        "image": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
        "commandLine": "powershell.exe -enc ZQBjAGgAbwAgAHQAZQBzAHQA",
        "parentImage": "C:\\Windows\\explorer.exe",
        "user": "REXY\\analyst"}}},
}


def read_alert(path):
    try:
        with open(path, encoding="utf-8") as fh:
            return json.load(fh)
    except FileNotFoundError:
        log(f"alert file {path} not found")
        sys.exit(ERR_FILE_NOT_FOUND)
    except ValueError:
        log(f"alert file {path} is not valid JSON")
        sys.exit(ERR_INVALID_JSON)


def main(argv):
    cfg = load_env()
    flags = {a for a in argv[1:] if a.startswith("--")}
    args = [a for a in argv[1:] if not a.startswith("--")]

    if "--test" in flags:
        try:
            send(build_alert_email(SAMPLE_ALERT, cfg), cfg)
        except MailSettingsError as exc:
            log(str(exc))
            print(exc, file=sys.stderr)
            sys.exit(ERR_CONFIG)
        print(f"Test email sent to {cfg['EMAIL_TO']}")
        return
    if "--flush-digest" in flags:
        n = flush_digest(cfg, include_today="--all" in flags)
        print(f"{n} digest email(s) sent")
        return
    if not args:
        log("bad arguments: %s" % argv)
        sys.exit(ERR_BAD_ARGUMENTS)

    alert = read_alert(args[0])
    if "--digest" in flags:
        spool(alert, cfg)
        try:  # opportunistic: send yesterday's digest if cron has not
            flush_digest(cfg)
        except Exception as exc:
            log(f"digest flush failed: {exc}")
        return

    if quiet_enabled(cfg) and is_claude_tooling(alert):
        spool(alert, cfg, tooling=True)
        log(f"quiet: rule {alert_facts(alert)['rule_id']} came from Claude tooling, moved to digest")
        return
    rule_id = alert_facts(alert)["rule_id"]
    if throttled(alert, cfg):
        spool(alert, cfg, throttled=True)
        log(f"throttled rule {rule_id} on {alert_facts(alert)['agent']}")
        return
    try:
        send(build_alert_email(alert, cfg), cfg)
    except Exception as exc:
        # Keep the alert: it leads the next digest, and the throttle stays unarmed
        # so the next occurrence is emailed (and has another chance to get out).
        spool(alert, cfg, send_failed=True)
        log(f"send failed for rule {rule_id} alert {alert.get('id')}, kept for the digest: {exc!r}")
        return
    record_sent(alert, cfg)
    log(f"email sent for rule {rule_id} alert {alert.get('id')}")


if __name__ == "__main__":
    try:
        main(sys.argv)
    except SystemExit:
        raise
    except Exception as exc:
        log(f"error: {exc!r}")
        raise
