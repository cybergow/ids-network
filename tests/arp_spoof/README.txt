ARP SPOOFING / MITM ATTACK SIMULATION
======================================

DESCRIPTION:
Simulates ARP cache poisoning attacks where an attacker sends forged ARP
messages to associate their MAC address with another host's IP address,
enabling man-in-the-middle (MITM) attacks.

ATTACK MECHANISM:
1. Attacker sends malicious ARP replies
2. Claims to be the gateway/router
3. Victim's ARP cache is poisoned
4. Traffic flows through attacker
5. Attacker can intercept, modify, or block traffic

DETECTION MECHANISM:
- Monitors ARP reply packets (op=2)
- Tracks IP-to-MAC address mappings
- Detects when MAC address changes for an IP
- Threshold: 2+ MAC changes within 5 minutes triggers alert

DETECTION LOGIC (ARPSpoofDetector):
- Maintains ARP table: {ip: mac}
- On ARP reply, checks if IP already has different MAC
- Tracks changes in deque with timestamps
- Alerts on multiple MAC changes for same IP

HOW TO RUN:
python tests/arp_spoof/run_arp_spoof.py

EXPECTED ALERT:
Alert Type: ARP_SPOOFING
Details: {
  'ip': '192.168.1.1',
  'old_mac': '00:11:22:33:44:55',
  'new_mac': 'AA:BB:CC:DD:EE:FF',
  'changes': 2,
  'attack_type': 'ARP Spoofing / MITM'
}

REAL-WORLD IMPACT:
- Session hijacking
- Credential theft
- Traffic interception
- Data manipulation
- Denial of service

MITIGATION:
- Static ARP entries for critical hosts
- Dynamic ARP Inspection (DAI) on switches
- Port security
- Encrypted protocols (HTTPS, SSH, VPN)
- ARP monitoring tools

NOTE:
This simulation works best on local network segments.
For localhost testing, it demonstrates the detection logic.
