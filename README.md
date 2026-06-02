# CyberSOC Simulator with Splunk SIEM

## Overview

CyberSOC Simulator is a Python-based Security Operations Center (SOC) simulation project that generates realistic cybersecurity events and performs automated threat detection.

The simulator creates structured JSON logs representing:

- Successful Logins
- Failed Logins
- Brute Force Attacks
- Suspicious IP Activity
- Privilege Escalation Attempts
- Account Lockouts

Generated logs are ingested into Splunk SIEM for monitoring, investigation, and dashboard visualization.

---

## Features

- Real-time security event generation
- Structured JSON logging
- Automated brute-force attack detection
- Alert generation
- Splunk SIEM integration
- Security monitoring dashboards
- Incident investigation using SPL queries

---

## Technologies Used

- Python
- Splunk
- JSON
- SIEM
- Security Monitoring
- Threat Detection

---

## Project Architecture

Event Generator
↓
Threat Detector
↓
Log Writer
↓
JSON Security Logs
↓
Splunk SIEM
↓
Security Dashboards & Analysis

---

## Screenshots

### Event Distribution

![Event Distribution](screenshots/event_distribution.png)

### Top Attacking IPs

![Top Attacking IPs](screenshots/top_attacking_ips.png)

### Brute Force Alerts

![Brute Force Alerts](screenshots/brute_force_alerts.png)

### Privilege Escalation Activity

![Privilege Escalation](screenshots/privilege_escalation.png)

### Security Timeline

![Security Timeline](screenshots/security_timeline.png)

---

## Results

Generated over 5,000 realistic security events and successfully ingested them into Splunk for monitoring and analysis.

Detected:
- Brute Force Attacks
- Suspicious Login Activity
- Privilege Escalation Attempts
- Account Lockouts

---

## Author

Muskan Varshney