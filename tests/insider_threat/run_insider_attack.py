"""
Insider Threat Simulation
Lateral movement and privilege escalation
"""
from scapy.all import IP, TCP, Raw, send
import time

def lateral_movement(base_ip="192.168.1.", start=10, end=15):
    """Simulate lateral movement across internal network"""
    print(f"[*] Lateral Movement Simulation")
    print(f"[*] Scanning internal hosts: {base_ip}{start}-{end}")
    
    admin_ports = [135, 139, 445, 3389, 5985]  # Windows admin ports
    
    for host in range(start, end + 1):
        target = f"{base_ip}{host}"
        for port in admin_ports:
            pkt = IP(dst=target)/TCP(dport=port, flags="S")
            send(pkt, verbose=0)
            time.sleep(0.1)
    
    print(f"[✓] Scanned {end-start+1} internal hosts")

def privilege_escalation(target="192.168.1.10"):
    """Simulate privilege escalation attempts"""
    print(f"\n[*] Privilege Escalation Attempt: {target}")
    
    commands = [b'whoami', b'net user', b'net localgroup administrators']
    
    for cmd in commands:
        pkt = IP(dst=target)/TCP(dport=445, flags="PA")/Raw(load=cmd)
        send(pkt, verbose=0)
        time.sleep(0.5)
    
    print(f"[✓] Privilege escalation commands sent")

if __name__ == "__main__":
    print("="*60)
    print("INSIDER THREAT SIMULATION")
    print("="*60)
    lateral_movement()
    privilege_escalation()
    print("\n[✓] Insider threat simulation complete - Check IDS")
