# IDS Quick Start Guide

## 30-Second Setup

```bash
# 1. Install dependencies
pip install -r requirements.txt

# 2. Start IDS (Terminal 1)
python src/main.py
# Select: Interface 9 (Loopback)
# Popup alerts: Y
# Packet summaries: N

# 3. Run attacks (Terminal 2)
python tests/master_attack_simulator.py
# Choose attack type or 99 for all
```

## Attack Simulations

| # | Attack Type | Command | Detection Time |
|---|------------|---------|----------------|
| 1 | Port Scanning | `python tests/port_scan/run_port_scan.py` | ~5 seconds |
| 2 | Malware Propagation | `python tests/malware_propagation/run_malware_propagation.py` | ~10 seconds |
| 3 | SQL Injection | `python tests/sql_injection/run_sql_injection.py` | Immediate |
| 4 | ARP Spoofing | `python tests/arp_spoof/run_arp_spoof.py` | ~10 seconds |
| 5 | Reconnaissance | `python tests/reconnaissance/run_reconnaissance.py` | ~5 seconds |
| 6 | Exploit Attempts | `python tests/exploit_attempts/run_exploits.py` | Immediate |
| 7 | Brute Force | `python tests/brute_force/run_brute_force.py` | ~15 seconds |
| 8 | Data Exfiltration | `python tests/data_exfiltration/run_exfiltration.py` | ~10 seconds |
| 9 | DNS Tunneling | `python tests/dns_tunneling/run_dns_tunnel.py` | ~30 seconds |
| 10 | Insider Threat | `python tests/insider_threat/run_insider_attack.py` | ~10 seconds |
| 11 | Unusual Protocol | `python tests/unusual_protocol/run_unusual_protocol.py` | ~5 seconds |
| 12 | DDoS Attack | `python tests/ddos_mixed_attack.py` | ~2 seconds |

## Alert Colors

- 🟠 **Orange** - Port scans, reconnaissance
- 🔴 **Red** - DoS, brute force, exploits
- 🟣 **Purple** - Malware, SQL injection, data theft

## Quick Troubleshooting

**No alerts?**
- Check IDS is running on correct interface
- Lower thresholds in `src/attack_detectors.py`
- Run as administrator

**Popups not showing?**
- Verify tkinter: `python -m tkinter`
- Use console-only mode

**Too many false positives?**
- Increase thresholds
- Whitelist legitimate traffic

## View Alerts

```python
# Query database
from src.db import AlertDB
db = AlertDB("alerts.db")
for alert in db.get_recent(20):
    print(alert)
```

```bash
# Or use SQL directly
sqlite3 alerts.db "SELECT * FROM alerts ORDER BY ts DESC LIMIT 10;"
```

## Key Files

- `src/attack_detectors.py` - Detection logic
- `src/detector.py` - Main orchestrator
- `tests/master_attack_simulator.py` - Test all attacks
- `alerts.db` - Alert database
- `captured.pcap` - Packet capture

## Documentation

- `COMPREHENSIVE_IDS_GUIDE.md` - Full documentation
- `PROJECT_SUMMARY.md` - Implementation details
- `tests/*/README.txt` - Individual attack details

## Support

Read the README.txt in each test folder for:
- Attack description
- Detection mechanism
- Expected alerts
- Mitigation strategies
