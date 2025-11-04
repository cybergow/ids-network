"""
Network Reconnaissance Attack Simulation
ICMP sweeps and OS fingerprinting
"""
from scapy.all import IP, ICMP, TCP, send, RandShort
import time

def icmp_sweep(base_ip="127.0.0.", start=1, end=20):
    """Simulate ICMP ping sweep"""
    print(f"[*] ICMP Sweep: {base_ip}{start}-{end}")
    for i in range(start, end + 1):
        pkt = IP(dst=f"{base_ip}{i}")/ICMP()
        send(pkt, verbose=0)
        time.sleep(0.05)
    print(f"[✓] Swept {end-start+1} hosts")

def os_fingerprint(target="127.0.0.1"):
    """Simulate OS fingerprinting with unusual TCP flags"""
    print(f"\n[*] OS Fingerprinting: {target}")
    unusual_flags = ['FPU', 'S', 'F', 'SF']
    for flags in unusual_flags:
        for port in [80, 443, 22]:
            pkt = IP(dst=target)/TCP(dport=port, flags=flags, window=1024)
            send(pkt, verbose=0)
            time.sleep(0.1)
    print(f"[✓] Fingerprinting complete")

if __name__ == "__main__":
    print("="*60)
    print("NETWORK RECONNAISSANCE SIMULATION")
    print("="*60)
    icmp_sweep()
    os_fingerprint()
    print("\n[✓] Reconnaissance complete - Check IDS")
