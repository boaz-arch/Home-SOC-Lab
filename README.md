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

## Rule 100500

### PowerShell Execution Detection

Detects PowerShell execution through Sysmon Process Create events.

### Use Case

Attackers commonly use PowerShell for:

- Command execution
- Credential access
- Persistence
- Lateral movement
- Malware delivery

### MITRE ATT&CK

```text
T1059.001 - PowerShell
```

---

## Rule 100501

### Encoded PowerShell Detection

Detects execution of Base64-encoded PowerShell commands.

### Example

```powershell
powershell.exe -enc ZQBjAGgAbwAgAHQAZQBzAHQA
```

### MITRE ATT&CK

```text
T1059.001 - PowerShell
T1027 - Obfuscated Files or Information
```

---

# Alerting Workflow

The automated notification workflow operates as follows:

```text
PowerShell Activity
          |
          v
      Sysmon
          |
          v
    Wazuh Agent
          |
          v
    Wazuh Manager
          |
          v
   alerts.json
          |
          v
 Python Monitoring Script
          |
          v
     Gmail SMTP
          |
          v
 Email Notification
```

---

# Automated Email Alerting

A custom Python script continuously monitors:

```text
/var/ossec/logs/alerts/alerts.json
```

Email notifications are generated for:

- Rule 100500
- Rule 100501
- High severity alerts (Level 10+)

### Alert Information Included

- Rule ID
- Alert Description
- Agent Name
- Severity Level
- Timestamp

---

# Example Alert

Subject:

```text
Wazuh Alert 100501
```

Email Body:

```text
WAZUH ALERT

Agent: REXY

Rule ID: 100501

Description:
Custom Detection: Encoded PowerShell Command

Level: 12
```

---

# Detection Validation

Tested using:

```powershell
powershell.exe -enc ZQBjAGgAbwAgAHQAZQBzAHQA
```

Expected Outcome:

```text
Sysmon Event Generated
        +
Wazuh Alert Created
        +
Email Notification Sent
```

Result:

✅ Detection Successful

✅ Alert Generated

✅ Email Delivered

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

Credentials and settings live in a local `.env` file that is never committed (`.gitignore` excludes it).

```bash
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
cp .env.example .env    # then edit .env with your real values
python wazuh_file_email.py
```

Use a Gmail App Password for `EMAIL_PASS`, and change the Wazuh default passwords before setting `WAZUH_PASS`.

---

# Future Improvements

- Microsoft Teams Notifications
- Slack Integration
- VirusTotal Enrichment
- Threat Intelligence Integration
- Active Response Automation
- Custom Dashboard Visualizations
- Additional MITRE ATT&CK Detections
- IOC Detection Rules
- Persistence Detection
- Lateral Movement Detection

---



