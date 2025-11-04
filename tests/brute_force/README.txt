BRUTE FORCE ATTACK SIMULATION
==============================

DESCRIPTION:
Simulates brute force login attempts against authentication services
(SSH, RDP, FTP, databases).

DETECTION:
- Monitors authentication ports: 21, 22, 23, 3389, 3306, 5432, 1433
- Threshold: 10+ connection attempts within 60 seconds
- Tracks per (source, destination, port) tuple

HOW TO RUN:
python tests/brute_force/run_brute_force.py

EXPECTED ALERT:
Alert Type: BRUTE_FORCE
Details: {'target': '127.0.0.1', 'port': 22, 'attempts': 15, 'service': 'SSH'}
