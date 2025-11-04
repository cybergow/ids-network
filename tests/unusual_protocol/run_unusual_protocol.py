"""
Unusual Protocol Usage Simulation
Non-standard ports and protocols (potential C2 communication)
"""
from scapy.all import IP, TCP, Raw, send
import time

def high_port_communication(target="127.0.0.1"):
    """Simulate persistent communication on unusual high ports"""
    print(f"[*] Unusual High Port Communication: {target}")
    
    suspicious_ports = [54321, 60000, 61234, 62000, 63000]
    
    for port in suspicious_ports:
        for i in range(15):
            pkt = IP(dst=target)/TCP(dport=port, flags="PA")/Raw(load=b"C2_BEACON")
            send(pkt, verbose=0)
            time.sleep(0.05)
    
    print(f"[✓] Sent traffic to {len(suspicious_ports)} unusual ports")

def irc_botnet_simulation(target="127.0.0.1", port=6667):
    """Simulate IRC protocol (common in botnets)"""
    print(f"\n[*] IRC Botnet Communication: {target}:{port}")
    
    irc_commands = [
        b"JOIN #botnet\r\n",
        b"PRIVMSG #botnet :Ready for commands\r\n",
        b"PRIVMSG #botnet :Awaiting instructions\r\n"
    ]
    
    for cmd in irc_commands:
        pkt = IP(dst=target)/TCP(dport=port, flags="PA")/Raw(load=cmd)
        send(pkt, verbose=0)
        time.sleep(0.5)
    
    print(f"[✓] IRC botnet simulation complete")

if __name__ == "__main__":
    print("="*60)
    print("UNUSUAL PROTOCOL USAGE SIMULATION")
    print("="*60)
    high_port_communication()
    irc_botnet_simulation()
    print("\n[✓] Unusual protocol simulation complete - Check IDS")
