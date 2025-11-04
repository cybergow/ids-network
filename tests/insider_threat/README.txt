INSIDER THREAT SIMULATION
=========================

DESCRIPTION:
Simulates insider attacks including lateral movement across internal
networks and privilege escalation attempts.

DETECTION:
- Lateral Movement: 3+ admin port connections to different internal hosts
- Privilege Escalation: Keywords like sudo, whoami, net user in payloads
- Internal IP detection (10.x.x.x, 192.168.x.x, 172.16-31.x.x)

HOW TO RUN:
python tests/insider_threat/run_insider_attack.py

EXPECTED ALERT:
Alert Type: INSIDER_THREAT
Details: {'type': 'Lateral Movement', 'targets': 5, 'ports': [445, 3389]}
