DNS TUNNELING SIMULATION
=========================

DESCRIPTION:
Simulates DNS tunneling - a covert channel technique where data is
exfiltrated or commands are received via DNS queries.

DETECTION PATTERNS:
- Very long domain names (>50 characters)
- High entropy in subdomain (random-looking)
- Suspicious TLDs (.tk, .ml, .ga, .cf, .gq)
- High volume: 50+ suspicious queries within 60 seconds

HOW TO RUN:
python tests/dns_tunneling/run_dns_tunnel.py

EXPECTED ALERT:
Alert Type: DNS_TUNNELING
Details: {'queries': 60, 'reason': 'High entropy in DNS query'}
