"""
Master Attack Simulator
Comprehensive testing tool for all IDS attack detection capabilities
"""
import subprocess
import sys
import os
import time

ATTACK_TESTS = {
    "1": {
        "name": "Port Scanning",
        "script": "port_scan/run_port_scan.py",
        "description": "TCP SYN and UDP port scanning"
    },
    "2": {
        "name": "Malware Propagation",
        "script": "malware_propagation/run_malware_propagation.py",
        "description": "Worm-like behavior on exploit ports"
    },
    "3": {
        "name": "SQL Injection",
        "script": "sql_injection/run_sql_injection.py",
        "description": "Database injection attacks"
    },
    "4": {
        "name": "ARP Spoofing/MITM",
        "script": "arp_spoof/run_arp_spoof.py",
        "description": "ARP cache poisoning"
    },
    "5": {
        "name": "Network Reconnaissance",
        "script": "reconnaissance/run_reconnaissance.py",
        "description": "ICMP sweeps and OS fingerprinting"
    },
    "6": {
        "name": "Exploit Attempts",
        "script": "exploit_attempts/run_exploits.py",
        "description": "Buffer overflows and shellcode"
    },
    "7": {
        "name": "Brute Force Attacks",
        "script": "brute_force/run_brute_force.py",
        "description": "Login credential attacks"
    },
    "8": {
        "name": "Data Exfiltration",
        "script": "data_exfiltration/run_exfiltration.py",
        "description": "Large data transfers"
    },
    "9": {
        "name": "DNS Tunneling",
        "script": "dns_tunneling/run_dns_tunnel.py",
        "description": "Covert channel via DNS"
    },
    "10": {
        "name": "Insider Threats",
        "script": "insider_threat/run_insider_attack.py",
        "description": "Lateral movement and privilege escalation"
    },
    "11": {
        "name": "Unusual Protocol Usage",
        "script": "unusual_protocol/run_unusual_protocol.py",
        "description": "Non-standard ports and protocols"
    },
    "12": {
        "name": "DDoS Attacks",
        "script": "ddos_mixed_attack.py",
        "description": "Volumetric denial of service"
    }
}


def print_banner():
    print("\n" + "="*70)
    print(" "*15 + "COMPREHENSIVE IDS ATTACK SIMULATOR")
    print("="*70)
    print("\nThis tool simulates various network attacks to test IDS detection")
    print("capabilities. Ensure the IDS is running before starting tests.")
    print("="*70 + "\n")


def print_menu():
    print("\nAvailable Attack Simulations:")
    print("-" * 70)
    for key, attack in sorted(ATTACK_TESTS.items()):
        print(f"  [{key:>2}] {attack['name']:<30} - {attack['description']}")
    print(f"  [99] Run All Tests Sequentially")
    print(f"  [ 0] Exit")
    print("-" * 70)


def run_attack(script_path):
    """Execute an attack simulation script"""
    full_path = os.path.join(os.path.dirname(__file__), script_path)
    
    if not os.path.exists(full_path):
        print(f"[!] Script not found: {full_path}")
        print(f"[!] This attack simulation may not be implemented yet.")
        return False
    
    try:
        print(f"\n[*] Launching: {script_path}")
        print("-" * 70)
        
        result = subprocess.run(
            [sys.executable, full_path],
            timeout=120,
            capture_output=False
        )
        
        print("-" * 70)
        if result.returncode == 0:
            print(f"[✓] Attack simulation completed successfully")
        else:
            print(f"[!] Attack simulation exited with code {result.returncode}")
        
        return True
        
    except subprocess.TimeoutExpired:
        print(f"\n[!] Attack simulation timed out after 120 seconds")
        return False
    except Exception as e:
        print(f"\n[!] Error running attack: {e}")
        return False


def run_all_tests():
    """Run all attack simulations sequentially"""
    print("\n" + "="*70)
    print("RUNNING ALL ATTACK SIMULATIONS")
    print("="*70)
    print("\nThis will take several minutes. Press Ctrl+C to abort.")
    
    input("\nPress Enter to continue...")
    
    results = {}
    
    for key in sorted(ATTACK_TESTS.keys()):
        attack = ATTACK_TESTS[key]
        print(f"\n\n{'='*70}")
        print(f"TEST {key}/{len(ATTACK_TESTS)}: {attack['name']}")
        print(f"{'='*70}")
        
        success = run_attack(attack['script'])
        results[attack['name']] = success
        
        if key != max(ATTACK_TESTS.keys()):
            print(f"\n[*] Waiting 3 seconds before next test...")
            time.sleep(3)
    
    # Print summary
    print("\n\n" + "="*70)
    print("TEST SUMMARY")
    print("="*70)
    for name, success in results.items():
        status = "✓ PASS" if success else "✗ FAIL"
        print(f"  {status} - {name}")
    print("="*70)


def check_ids_running():
    """Remind user to start IDS"""
    print("\n⚠️  IMPORTANT: Ensure the IDS is running before starting tests!")
    print("\nTo start the IDS:")
    print("  1. Open another terminal")
    print("  2. Run: python src/main.py")
    print("  3. Select the appropriate network interface")
    print("  4. Enable popup alerts (recommended)")
    print("  5. Disable packet summaries for cleaner output")
    
    response = input("\nIs the IDS running? [y/N]: ").strip().lower()
    if response != 'y':
        print("\n[*] Please start the IDS first, then run this script again.")
        return False
    return True


def main():
    print_banner()
    
    if not check_ids_running():
        return
    
    while True:
        print_menu()
        choice = input("\nSelect attack to simulate [0-99]: ").strip()
        
        if choice == '0':
            print("\n[*] Exiting...")
            break
        
        elif choice == '99':
            run_all_tests()
            break
        
        elif choice in ATTACK_TESTS:
            attack = ATTACK_TESTS[choice]
            print(f"\n[*] Selected: {attack['name']}")
            print(f"[*] Description: {attack['description']}")
            
            confirm = input("\nProceed with this attack simulation? [Y/n]: ").strip().lower()
            if confirm != 'n':
                run_attack(attack['script'])
                
                another = input("\n\nRun another test? [Y/n]: ").strip().lower()
                if another == 'n':
                    break
        else:
            print(f"\n[!] Invalid choice: {choice}")
    
    print("\n" + "="*70)
    print("Thank you for using the IDS Attack Simulator")
    print("="*70 + "\n")


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\n\n[*] Simulator interrupted by user")
    except Exception as e:
        print(f"\n[!] Error: {e}")
