NETWORK RECONNAISSANCE SIMULATION
==================================

DESCRIPTION:
Simulates reconnaissance activities including ICMP sweeps (ping sweeps)
and OS fingerprinting attempts.

DETECTION:
- ICMP Sweep: 10+ unique hosts pinged within 30 seconds
- OS Fingerprinting: Unusual TCP flags/window sizes

HOW TO RUN:
python tests/reconnaissance/run_reconnaissance.py

EXPECTED ALERT:
Alert Type: RECONNAISSANCE
Details: {'type': 'ICMP Sweep', 'hosts_scanned': 15, 'window': 30}
