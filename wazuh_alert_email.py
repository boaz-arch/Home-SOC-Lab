import os
import requests
import smtplib
import urllib3
from dotenv import load_dotenv
from email.mime.text import MIMEText

urllib3.disable_warnings()  # only matters when WAZUH_CA_CERT is empty

load_dotenv()


def require(name):
    value = os.getenv(name)
    if not value:
        raise SystemExit(f"Missing required setting {name} in .env")
    return value


# Load credentials and settings from .env
EMAIL_USER = require("EMAIL_USER")
EMAIL_PASS = require("EMAIL_PASS")
EMAIL_TO = os.getenv("EMAIL_TO") or EMAIL_USER
SMTP_HOST = os.getenv("SMTP_HOST", "smtp.gmail.com")
SMTP_PORT = int(os.getenv("SMTP_PORT", "587"))

WAZUH_API_URL = os.getenv("WAZUH_API_URL", "https://localhost:55000").rstrip("/")
WAZUH_USER = require("WAZUH_USER")
WAZUH_PASS = require("WAZUH_PASS")
VERIFY_TLS = os.getenv("WAZUH_CA_CERT") or False

# Get JWT token from Wazuh API
token = requests.get(
    f"{WAZUH_API_URL}/security/user/authenticate?raw=true",
    auth=(WAZUH_USER, WAZUH_PASS),
    verify=VERIFY_TLS
).text

headers = {
    "Authorization": f"Bearer {token}"
}

# Attempt to get alerts
response = requests.get(
    f"{WAZUH_API_URL}/alerts?limit=10",
    headers=headers,
    verify=VERIFY_TLS
)

print("API Status:", response.status_code)

if response.status_code != 200:
    print(response.text)
    exit()

alerts = response.json()["data"]["affected_items"]

for alert in alerts:

    level = alert["rule"]["level"]

    if level >= 10:

        agent = alert.get("agent", {}).get("name", "Unknown")
        rule_id = alert["rule"]["id"]
        description = alert["rule"]["description"]

        body = f"""
WAZUH ALERT

Agent: {agent}
Rule ID: {rule_id}
Description: {description}
Level: {level}
"""

        msg = MIMEText(body)

        msg["Subject"] = f"Wazuh Alert - Rule {rule_id} - Level {level}"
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

        print(f"Sent alert {rule_id}")
