"""
Brute Force Attack Simulation
Login attempts on authentication services
"""
from scapy.all import IP, TCP, Raw, send
import time

def brute_force_ssh(target="127.0.0.1", attempts=15):
    """Simulate SSH brute force"""
    print(f"[*] SSH Brute Force: {target}:22")
    for i in range(attempts):
        pkt = IP(dst=target)/TCP(dport=22, flags="S")
        send(pkt, verbose=0)
        time.sleep(0.5)
    print(f"[✓] Sent {attempts} SSH connection attempts")

def brute_force_rdp(target="127.0.0.1", attempts=12):
    """Simulate RDP brute force"""
    print(f"\n[*] RDP Brute Force: {target}:3389")
    for i in range(attempts):
        pkt = IP(dst=target)/TCP(dport=3389, flags="S")
        send(pkt, verbose=0)
        time.sleep(0.5)
    print(f"[✓] Sent {attempts} RDP connection attempts")

def brute_force_ftp(target="127.0.0.1", attempts=15):
    """Simulate FTP brute force"""
    print(f"\n[*] FTP Brute Force: {target}:21")
    for i in range(attempts):
        pkt = IP(dst=target)/TCP(dport=21, flags="S")
        send(pkt, verbose=0)
        time.sleep(0.5)
    print(f"[✓] Sent {attempts} FTP connection attempts")

if __name__ == "__main__":
    print("="*60)
    print("BRUTE FORCE ATTACK SIMULATION")
    print("="*60)
    brute_force_ssh()
    brute_force_rdp()
    brute_force_ftp()
    print("\n[✓] Brute force simulation complete - Check IDS")
