"""Write docs/email-preview-alert.html and docs/email-preview-digest.html
from the sample alert, so the email layout can be checked in a browser.
Run:  python tests/render_email_preview.py
"""
import importlib.util
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("custom_email", ROOT / "wazuh/integrations/custom-email.py")
ce = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ce)

cfg = {"EMAIL_USER": "lab@example.com", "EMAIL_TO": "me@example.com",
       "ALERT_TIMEZONE": "Asia/Jerusalem", "DASHBOARD_URL": "https://wazuh.local"}

alert = ce.build_alert_email(ce.SAMPLE_ALERT, cfg)
entries = (
    [{"time": "2026-12-05T09:%02d:00+02:00" % m, "agent": "REXY", "rule_id": "100500",
      "command": "powershell.exe -NoProfile -Command Get-Date", "parent": r"C:\Windows\explorer.exe"} for m in range(12)]
    + [{"time": "2026-12-05T14:10:00+02:00", "agent": "REXY", "rule_id": "100500",
        "command": r"powershell.exe -File C:\Scripts\backup.ps1", "parent": r"C:\Windows\System32\svchost.exe"}] * 2
    + [{"time": "2026-12-05T21:30:00+02:00", "agent": "REXY", "rule_id": "100501", "throttled": True,
        "command": "powershell.exe -enc ZQBjAGgAbwAgAHQAZQBzAHQA", "parent": r"C:\Windows\explorer.exe"}]
)
digest = ce.build_digest_email("2026-12-05", entries, cfg)

for name, msg in (("alert", alert), ("digest", digest)):
    out = ROOT / "docs" / f"email-preview-{name}.html"
    out.write_text(msg.get_body(("html",)).get_content(), encoding="utf-8")
    print(f"{msg['Subject']}  ->  {out.relative_to(ROOT)}")
