import json
import os
import time
import smtplib
from dotenv import load_dotenv
from email.mime.text import MIMEText
from subprocess import check_output

load_dotenv()


def require(name):
    value = os.getenv(name)
    if not value:
        raise SystemExit(f"Missing required setting {name} in .env")
    return value


EMAIL_USER = require("EMAIL_USER")
EMAIL_PASS = require("EMAIL_PASS")
EMAIL_TO = os.getenv("EMAIL_TO") or EMAIL_USER
SMTP_HOST = os.getenv("SMTP_HOST", "smtp.gmail.com")
SMTP_PORT = int(os.getenv("SMTP_PORT", "587"))
WAZUH_CONTAINER = os.getenv("WAZUH_CONTAINER", "single-node-wazuh.manager-1")
ALREADY_SENT = set()

while True:
    try:
        lines = check_output(
            [
                "docker",
                "exec",
                WAZUH_CONTAINER,
                "tail",
                "-100",
                "/var/ossec/logs/alerts/alerts.json",
            ]
        ).decode()

        for line in lines.splitlines():

            try:
                alert = json.loads(line)
            except:
                continue

            alert_id = alert.get("id")

            if alert_id in ALREADY_SENT:
                continue

            rule = alert.get("rule", {})
            level = rule.get("level", 0)
            rule_id = str(rule.get("id", ""))

            if (
                level >= 10
                or rule_id == "100500"
                or rule_id == "100501"
            ):

                agent = alert.get("agent", {}).get(
                    "name", "Unknown"
                )

                description = rule.get(
                    "description", "No description"
                )

                body = f"""
WAZUH ALERT

Agent: {agent}
Rule ID: {rule_id}
Description: {description}
Level: {level}
Timestamp: {alert.get('timestamp')}
"""

                msg = MIMEText(body)

                msg["Subject"] = (
                    f"Wazuh Alert {rule_id}"
                )

                msg["From"] = EMAIL_USER
                msg["To"] = EMAIL_TO

                server = smtplib.SMTP(SMTP_HOST, SMTP_PORT)

                server.starttls()

                server.login(
                    EMAIL_USER,
                    EMAIL_PASS
                )

                server.send_message(msg)

                server.quit()

                print(
                    f"Email sent for rule {rule_id}"
                )

                ALREADY_SENT.add(alert_id)

        time.sleep(30)

    except Exception as e:
        print("Error:", e)
        time.sleep(30)
