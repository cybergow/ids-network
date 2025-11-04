UNUSUAL PROTOCOL USAGE SIMULATION
==================================

DESCRIPTION:
Simulates communication on non-standard ports and protocols that may
indicate command-and-control (C2) channels or botnet activity.

DETECTION:
- Persistent connections to high ports (49152-65535)
- Threshold: 10+ connections to same unusual port
- IRC protocol detection (PRIVMSG, JOIN keywords)

HOW TO RUN:
python tests/unusual_protocol/run_unusual_protocol.py

EXPECTED ALERT:
Alert Type: UNUSUAL_PROTOCOL
Details: {'port': 54321, 'connections': 15, 'pattern': 'Unusual high port usage (possible C2)'}
