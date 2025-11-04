"""
Data Exfiltration Simulation
Large data transfers simulating data theft
"""
from scapy.all import IP, TCP, Raw, send
import time

def exfiltrate_data(target="8.8.8.8", port=443, size_mb=2):
    """Simulate large data transfer"""
    print(f"[*] Data Exfiltration Simulation")
    print(f"[*] Target: {target}:{port}")
    print(f"[*] Size: {size_mb}MB")
    
    chunk_size = 1400  # bytes per packet
    total_bytes = size_mb * 1024 * 1024
    packets = total_bytes // chunk_size
    
    print(f"[*] Sending {packets} packets...")
    
    for i in range(min(packets, 1000)):  # Limit for simulation
        payload = b'X' * chunk_size
        pkt = IP(dst=target)/TCP(dport=port, flags="PA")/Raw(load=payload)
        send(pkt, verbose=0)
        
        if i % 100 == 0:
            print(f"  Progress: {i}/{min(packets, 1000)} packets")
        
        time.sleep(0.001)  # Very fast transfer
    
    print(f"[✓] Exfiltration simulation complete")

if __name__ == "__main__":
    print("="*60)
    print("DATA EXFILTRATION SIMULATION")
    print("="*60)
    exfiltrate_data()
    print("\n[✓] Check IDS for data exfiltration alerts")
