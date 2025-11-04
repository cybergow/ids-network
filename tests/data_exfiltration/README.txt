DATA EXFILTRATION SIMULATION
=============================

DESCRIPTION:
Simulates large data transfers that may indicate data theft or exfiltration.

DETECTION:
- Tracks bytes transferred per (source, destination) pair
- Threshold: 1MB within 10 seconds
- Calculates transfer rate in Mbps

HOW TO RUN:
python tests/data_exfiltration/run_exfiltration.py

EXPECTED ALERT:
Alert Type: DATA_EXFILTRATION
Details: {'bytes_transferred': 1400000, 'rate_mbps': 1.12}
