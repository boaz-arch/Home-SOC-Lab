"""Write docs/email-preview-alert.html and docs/email-preview-digest.html from
sample alerts, and render each to a PNG for the README (GitHub shows .html
files as source, not as a page).

Run:  python tests/render_email_preview.py            # HTML + PNG
      python tests/render_email_preview.py --no-png   # HTML only

The PNG step is optional. It uses Playwright if installed
(pip install playwright && playwright install chromium), or else a local
Chromium, Chrome or Edge in headless mode. If neither is found, it prints a
note and writes only the HTML.
"""
import importlib.util
import os
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("custom_email", ROOT / "wazuh/integrations/custom-email.py")
ce = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ce)

cfg = {"EMAIL_USER": "lab@example.com", "EMAIL_TO": "me@example.com",
       "ALERT_TIMEZONE": "Asia/Jerusalem", "DASHBOARD_URL": "https://wazuh.local"}
WIDTH = 720
SIZES = {"alert": 930, "digest": 640}  # viewport height per preview (px)


def build():
    alert = ce.build_alert_email(ce.SAMPLE_ALERT, cfg)
    entries = (
        [{"time": "2026-12-05T09:%02d:00+02:00" % m, "agent": "REXY", "rule_id": "100500",
          "command": "powershell.exe -NoProfile -Command Get-Date", "parent": r"C:\Windows\explorer.exe"} for m in range(12)]
        + [{"time": "2026-12-05T14:10:00+02:00", "agent": "REXY", "rule_id": "100500",
            "command": r"powershell.exe -File C:\Scripts\backup.ps1", "parent": r"C:\Windows\System32\svchost.exe"}] * 2
        + [{"time": "2026-12-05T21:30:00+02:00", "agent": "REXY", "rule_id": "100501", "throttled": True,
            "command": "powershell.exe -enc ZQBjAGgAbwAgAHQAZQBzAHQA", "parent": r"C:\Windows\explorer.exe"}]
        + [{"time": "2026-12-05T22:05:00+02:00", "agent": "REXY", "rule_id": "100570", "level": 13,
            "send_failed": True, "description": "Command to stop or remove a security sensor (Sysmon / Wazuh agent)",
            "command": "sc stop Sysmon64", "parent": r"C:\Windows\System32\cmd.exe"}]
    )
    digest = ce.build_digest_email("2026-12-05", entries, cfg)
    out = {}
    for name, msg in (("alert", alert), ("digest", digest)):
        path = ROOT / "docs" / f"email-preview-{name}.html"
        path.write_text(msg.get_body(("html",)).get_content(), encoding="utf-8", newline="\n")
        print(f"{msg['Subject']}  ->  {path.relative_to(ROOT)}")
        out[name] = path
    return out


def find_browser():
    for name in ("chromium", "chromium-browser", "google-chrome", "chrome", "msedge"):
        if shutil.which(name):
            return shutil.which(name)
    for path in (r"C:\Program Files\Google\Chrome\Application\chrome.exe",
                 r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
                 r"C:\Program Files\Microsoft\Edge\Application\msedge.exe",
                 "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"):
        if os.path.exists(path):
            return path
    return None


def render_png(pages):
    try:
        from playwright.sync_api import sync_playwright  # optional dependency
    except ImportError:
        sync_playwright = None
    if sync_playwright:
        with sync_playwright() as p:
            browser = p.chromium.launch()
            for name, html_path in pages.items():
                page = browser.new_page(viewport={"width": WIDTH, "height": SIZES[name]})
                page.goto(html_path.as_uri())
                page.screenshot(path=str(html_path.with_suffix(".png")), full_page=True)
                print(f"  rendered {html_path.with_suffix('.png').relative_to(ROOT)} (Playwright)")
            browser.close()
        return True
    browser = find_browser()
    if not browser:
        print("  PNG skipped: install Playwright, or Chromium / Chrome / Edge, to render previews")
        return False
    for name, html_path in pages.items():
        png = html_path.with_suffix(".png")
        subprocess.run([browser, "--headless=new", "--disable-gpu", "--hide-scrollbars",
                        "--force-device-scale-factor=1", f"--window-size={WIDTH},{SIZES[name]}",
                        f"--screenshot={png}", html_path.as_uri()],
                       check=True, capture_output=True, timeout=120)
        print(f"  rendered {png.relative_to(ROOT)} ({Path(browser).name})")
    return True


if __name__ == "__main__":
    pages = build()
    if "--no-png" not in sys.argv:
        render_png(pages)
