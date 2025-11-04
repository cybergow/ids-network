PORT SCANNING ATTACK SIMULATION
================================

DESCRIPTION:
This test simulates port scanning attacks, which are reconnaissance activities
where an attacker probes a target system to identify open ports and services.

ATTACK TYPES SIMULATED:
1. TCP SYN Scan - Half-open scanning technique
2. UDP Scan - Connectionless port probing

DETECTION MECHANISM:
The IDS detects port scanning by monitoring:
- Number of unique destination ports accessed from a single source
- Time window: 10 seconds
- Threshold: 20+ unique ports triggers alert
- Separate tracking for TCP and UDP scans

DETECTION LOGIC (in attack_detectors.py - PortScanDetector):
- Maintains history of (timestamp, port) tuples per source IP
- Removes entries older than PORT_SCAN_WINDOW (10 seconds)
- Counts unique ports in the window
- Triggers alert when threshold exceeded
- Clears history after alert to prevent duplicate alerts

HOW TO RUN:
1. Start the IDS in another terminal:
   python src/main.py
   
2. Select the loopback interface (option 9)

3. Run this simulation:
   python tests/port_scan/run_port_scan.py
   
4. Choose scan type (TCP SYN, UDP, or both)

EXPECTED ALERT:
================================================================================
🚨 SECURITY ALERT DETECTED 🚨
================================================================================
Alert Type: PORT_SCAN
Source IP: 127.0.0.1
Details: {'scan_type': 'TCP SYN', 'unique_ports': 25, 'window': 10}
================================================================================

REAL-WORLD CONTEXT:
Port scanning is typically the first step in a cyber attack. Attackers use
tools like Nmap to discover:
- Open ports and services
- Operating system fingerprints
- Potential vulnerabilities
- Network topology

MITIGATION:
- Firewall rules to block scanning attempts
- Rate limiting on connection attempts
- Honeypots to detect and track scanners
- Network segmentation
