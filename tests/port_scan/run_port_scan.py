"""
Port Scanning Attack Simulation
Simulates TCP SYN and UDP port scanning attacks
"""
from scapy.all import IP, TCP, UDP, send, RandShort
import time
import sys

def tcp_syn_scan(target="127.0.0.1", start_port=1, end_port=100, delay=0.05):
    """
    Simulate TCP SYN port scan
    
    Args:
        target: Target IP address
        start_port: Starting port number
        end_port: Ending port number
        delay: Delay between packets
    """
    print(f"[*] Starting TCP SYN Scan")
    print(f"[*] Target: {target}")
    print(f"[*] Port Range: {start_port}-{end_port}")
    
    start_time = time.time()
    
    for port in range(start_port, end_port + 1):
        pkt = IP(dst=target)/TCP(sport=RandShort(), dport=port, flags="S")
        send(pkt, verbose=0)
        time.sleep(delay)
    
    elapsed = time.time() - start_time
    print(f"[✓] TCP SYN Scan completed in {elapsed:.2f} seconds")
    print(f"[✓] Scanned {end_port - start_port + 1} ports")


def udp_scan(target="127.0.0.1", start_port=1, end_port=50, delay=0.05):
    """
    Simulate UDP port scan
    
    Args:
        target: Target IP address
        start_port: Starting port number
        end_port: Ending port number
        delay: Delay between packets
    """
    print(f"\n[*] Starting UDP Scan")
    print(f"[*] Target: {target}")
    print(f"[*] Port Range: {start_port}-{end_port}")
    
    start_time = time.time()
    
    for port in range(start_port, end_port + 1):
        pkt = IP(dst=target)/UDP(sport=RandShort(), dport=port)
        send(pkt, verbose=0)
        time.sleep(delay)
    
    elapsed = time.time() - start_time
    print(f"[✓] UDP Scan completed in {elapsed:.2f} seconds")
    print(f"[✓] Scanned {end_port - start_port + 1} ports")


def main():
    print("="*60)
    print("PORT SCANNING ATTACK SIMULATION")
    print("="*60)
    
    target = input("\nEnter target IP [127.0.0.1]: ").strip() or "127.0.0.1"
    
    print("\nSelect scan type:")
    print("  [1] TCP SYN Scan")
    print("  [2] UDP Scan")
    print("  [3] Both")
    
    choice = input("Choice [1-3]: ").strip() or "1"
    
    if choice in ["1", "3"]:
        tcp_syn_scan(target)
    
    if choice in ["2", "3"]:
        udp_scan(target)
    
    print("\n" + "="*60)
    print("SCAN COMPLETED - Check IDS for alerts")
    print("="*60)


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\n\n[*] Scan interrupted by user")
    except Exception as e:
        print(f"\n[!] Error: {e}")
