"""
DNS Tunneling Simulation
Covert channel communication via DNS queries
"""
from scapy.all import IP, UDP, DNS, DNSQR, send
import time
import random
import string

def generate_suspicious_domain():
    """Generate high-entropy domain name"""
    random_str = ''.join(random.choices(string.ascii_lowercase + string.digits, k=50))
    return f"{random_str}.suspicious-domain.tk"

def dns_tunnel_attack(dns_server="8.8.8.8", queries=60):
    """Simulate DNS tunneling with suspicious queries"""
    print(f"[*] DNS Tunneling Simulation")
    print(f"[*] DNS Server: {dns_server}")
    print(f"[*] Queries: {queries}")
    
    for i in range(queries):
        domain = generate_suspicious_domain()
        
        dns_query = IP(dst=dns_server)/UDP(dport=53)/DNS(rd=1, qd=DNSQR(qname=domain))
        send(dns_query, verbose=0)
        
        if i % 10 == 0:
            print(f"  Sent {i}/{queries} queries")
        
        time.sleep(0.1)
    
    print(f"[✓] DNS tunneling simulation complete")

if __name__ == "__main__":
    print("="*60)
    print("DNS TUNNELING SIMULATION")
    print("="*60)
    dns_tunnel_attack()
    print("\n[✓] Check IDS for DNS tunneling alerts")
