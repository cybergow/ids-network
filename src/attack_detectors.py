"""
Modular Attack Detection Engine
Contains specialized detectors for various network attacks
"""
import time
import re
import math
import logging
from collections import defaultdict, deque
from scapy.layers.inet import IP, TCP, UDP, ICMP
from scapy.layers.l2 import ARP, Ether
from scapy.layers.dns import DNS, DNSQR, DNSRR
from scapy.packet import Raw

# Configure logging
logger = logging.getLogger(__name__)

# Detection thresholds and windows
PORT_SCAN_WINDOW = 10
PORT_SCAN_UNIQUE_PORTS = 20
DOS_WINDOW = 1
DOS_PKT_THRESHOLD = 500
BRUTE_FORCE_WINDOW = 60
BRUTE_FORCE_ATTEMPTS = 10
RECON_WINDOW = 30
RECON_HOSTS_THRESHOLD = 10
DNS_TUNNEL_WINDOW = 60
DNS_TUNNEL_QUERIES = 50
DATA_EXFIL_WINDOW = 10
DATA_EXFIL_BYTES = 1000000  # 1MB in 10 seconds


class PortScanDetector:
    """Detects TCP SYN and UDP port scanning"""
    
    def __init__(self):
        self.port_history = defaultdict(lambda: deque())
        self.udp_port_history = defaultdict(lambda: deque())
    
    def check(self, pkt):
        """
        Detect port scanning behavior
        Returns: (is_attack, alert_data) tuple
        """
        if IP not in pkt:
            return False, None
        
        src = pkt[IP].src
        now = time.time()
        
        # TCP SYN scan detection
        if pkt.haslayer(TCP) and pkt[TCP].flags == 'S':
            dport = pkt[TCP].dport
            q = self.port_history[src]
            q.append((now, dport))
            
            # Remove old entries
            while q and now - q[0][0] > PORT_SCAN_WINDOW:
                q.popleft()
            
            unique_ports = len({p for _, p in q})
            if unique_ports >= PORT_SCAN_UNIQUE_PORTS:
                alert_data = {
                    'scan_type': 'TCP SYN',
                    'unique_ports': unique_ports,
                    'window': PORT_SCAN_WINDOW
                }
                q.clear()
                return True, alert_data
        
        # UDP scan detection
        elif pkt.haslayer(UDP):
            dport = pkt[UDP].dport
            q = self.udp_port_history[src]
            q.append((now, dport))
            
            while q and now - q[0][0] > PORT_SCAN_WINDOW:
                q.popleft()
            
            unique_ports = len({p for _, p in q})
            if unique_ports >= PORT_SCAN_UNIQUE_PORTS:
                alert_data = {
                    'scan_type': 'UDP',
                    'unique_ports': unique_ports,
                    'window': PORT_SCAN_WINDOW
                }
                q.clear()
                return True, alert_data
        
        return False, None


class MalwarePropagationDetector:
    """Detects malware propagation patterns"""
    
    def __init__(self):
        self.connection_attempts = defaultdict(lambda: deque())
        self.malware_ports = {445, 139, 135, 3389, 1433, 3306}  # Common exploit ports
        self.malware_signatures = [
            b'\\x00\\x00\\x00\\xa4\\xff\\x53\\x4d\\x42',  # SMB
            b'\\x05\\x00\\x0b\\x03\\x10\\x00\\x00\\x00',  # MSRPC
            b'EICAR',  # EICAR test string
        ]
    
    def check(self, pkt):
        """Detect malware propagation attempts"""
        if IP not in pkt or TCP not in pkt:
            return False, None
        
        src = pkt[IP].src
        dst = pkt[IP].dst
        dport = pkt[TCP].dport
        now = time.time()
        
        # Check for connections to known malware ports
        if dport in self.malware_ports:
            key = src
            q = self.connection_attempts[key]
            q.append((now, dst, dport))
            
            # Remove old entries
            while q and now - q[0][0] > 60:
                q.popleft()
            
            # Multiple targets on malware ports
            unique_targets = len({(d, p) for _, d, p in q})
            if unique_targets >= 5:
                alert_data = {
                    'targets': unique_targets,
                    'ports': list({p for _, _, p in q}),
                    'pattern': 'Mass scanning on exploit ports'
                }
                q.clear()
                return True, alert_data
        
        # Check payload for malware signatures
        if pkt.haslayer(Raw):
            payload = bytes(pkt[Raw].load)
            for sig in self.malware_signatures:
                if sig in payload:
                    alert_data = {
                        'signature': 'Malware payload detected',
                        'port': dport,
                        'target': dst
                    }
                    return True, alert_data
        
        return False, None


class SQLInjectionDetector:
    """Detects SQL injection attempts in HTTP traffic"""
    
    def __init__(self):
        # Pre-compile regex patterns for performance
        self.sql_patterns = [
            re.compile(rb"(\%27)|(\')|(\-\-)|(\%23)|(#)", re.IGNORECASE),
            re.compile(rb"((\%3D)|(=))[^\n]*((\%27)|(\')|(\-\-)|(\%3B)|(;))", re.IGNORECASE),
            re.compile(rb"\w*((\%27)|(\'))((\%6F)|o|(\%4F))((\%72)|r|(\%52))", re.IGNORECASE),
            re.compile(rb"((\%27)|(\'))union", re.IGNORECASE),
            re.compile(rb"exec(\s|\+)+(s|x)p\w+", re.IGNORECASE),
            re.compile(rb"select.*from.*where", re.IGNORECASE),
            re.compile(rb"insert\s+into", re.IGNORECASE),
            re.compile(rb"delete\s+from", re.IGNORECASE),
            re.compile(rb"drop\s+table", re.IGNORECASE),
            re.compile(rb"update.*set", re.IGNORECASE),
        ]
    
    def check(self, pkt):
        """Detect SQL injection patterns"""
        if not pkt.haslayer(Raw):
            return False, None
        
        if IP not in pkt or TCP not in pkt:
            return False, None
        
        # Focus on HTTP ports
        dport = pkt[TCP].dport
        if dport not in {80, 8080, 443, 8443}:
            return False, None
        
        try:
            payload = bytes(pkt[Raw].load).lower()
            
            for pattern in self.sql_patterns:
                if pattern.search(payload):
                    alert_data = {
                        'target': pkt[IP].dst,
                        'port': dport,
                        'pattern': 'SQL injection attempt detected',
                        'payload_sample': payload[:100].decode('utf-8', errors='ignore')
                    }
                    return True, alert_data
        except Exception:
            pass
        
        return False, None


class ARPSpoofDetector:
    """Detects ARP spoofing and MITM attacks"""
    
    def __init__(self):
        self.arp_table = {}  # ip -> mac mapping
        self.arp_changes = defaultdict(lambda: deque())
    
    def check(self, pkt):
        """Detect ARP spoofing"""
        if not pkt.haslayer(ARP):
            return False, None
        
        arp = pkt[ARP]
        
        # Only check ARP replies
        if arp.op != 2:  # is-at (reply)
            return False, None
        
        ip = arp.psrc
        mac = arp.hwsrc
        now = time.time()
        
        # Check if IP-MAC mapping changed
        if ip in self.arp_table:
            old_mac = self.arp_table[ip]
            if old_mac != mac:
                # MAC address changed for this IP
                q = self.arp_changes[ip]
                q.append((now, old_mac, mac))
                
                # Remove old entries
                while q and now - q[0][0] > 300:  # 5 minute window
                    q.popleft()
                
                # Multiple changes indicate spoofing
                if len(q) >= 2:
                    alert_data = {
                        'ip': ip,
                        'old_mac': old_mac,
                        'new_mac': mac,
                        'changes': len(q),
                        'attack_type': 'ARP Spoofing / MITM'
                    }
                    return True, alert_data
        
        # Update ARP table
        self.arp_table[ip] = mac
        return False, None


class ReconnaissanceDetector:
    """Detects network reconnaissance activities"""
    
    def __init__(self):
        self.icmp_sweeps = defaultdict(lambda: deque())
        self.os_fingerprint_attempts = defaultdict(lambda: deque())
    
    def check(self, pkt):
        """Detect reconnaissance activities"""
        if IP not in pkt:
            return False, None
        
        src = pkt[IP].src
        dst = pkt[IP].dst
        now = time.time()
        
        # ICMP sweep detection (ping sweep)
        if pkt.haslayer(ICMP) and pkt[ICMP].type == 8:  # Echo request
            q = self.icmp_sweeps[src]
            q.append((now, dst))
            
            # Remove old entries
            while q and now - q[0][0] > RECON_WINDOW:
                q.popleft()
            
            unique_hosts = len({d for _, d in q})
            if unique_hosts >= RECON_HOSTS_THRESHOLD:
                alert_data = {
                    'type': 'ICMP Sweep',
                    'hosts_scanned': unique_hosts,
                    'window': RECON_WINDOW
                }
                q.clear()
                return True, alert_data
        
        # OS fingerprinting detection (unusual TCP options/flags)
        if pkt.haslayer(TCP):
            tcp = pkt[TCP]
            # Detect unusual flag combinations
            unusual_flags = ['FPU', 'FSRPAU', 'SF', 'FSRPA']
            if tcp.flags in unusual_flags or (tcp.flags == 'S' and tcp.window in [1024, 2048, 3072, 4096]):
                q = self.os_fingerprint_attempts[src]
                q.append((now, dst, tcp.flags))
                
                while q and now - q[0][0] > 60:
                    q.popleft()
                
                if len(q) >= 5:
                    alert_data = {
                        'type': 'OS Fingerprinting',
                        'attempts': len(q),
                        'pattern': 'Unusual TCP flags/options'
                    }
                    q.clear()
                    return True, alert_data
        
        return False, None


class ExploitDetector:
    """Detects exploit attempts via crafted packets"""
    
    def __init__(self):
        self.exploit_patterns = [
            (rb'\\x90{10,}', 'NOP sled detected'),  # NOP sled
            (rb'\\x31\\xc0\\x50\\x68', 'Shellcode pattern'),  # Common shellcode
            (rb'%u[0-9a-fA-F]{4}', 'Unicode exploit'),  # Unicode exploits
            (rb'\\.\\./', 'Directory traversal'),  # Path traversal
            (rb'<script', 'XSS attempt'),  # Cross-site scripting
            (rb'\\x00', 'Null byte injection'),  # Null byte
        ]
        self.buffer_overflow_size = 1000  # Suspiciously large payloads
    
    def check(self, pkt):
        """Detect exploit attempts"""
        if not pkt.haslayer(Raw):
            return False, None
        
        if IP not in pkt:
            return False, None
        
        try:
            payload = bytes(pkt[Raw].load)
            
            # Check for exploit patterns
            for pattern, description in self.exploit_patterns:
                if re.search(pattern, payload, re.IGNORECASE):
                    alert_data = {
                        'exploit_type': description,
                        'target': pkt[IP].dst,
                        'payload_size': len(payload)
                    }
                    return True, alert_data
            
            # Check for buffer overflow attempts (very large payloads)
            if len(payload) > self.buffer_overflow_size:
                # Check if it's repetitive (common in buffer overflows)
                if payload.count(payload[0:1]) > len(payload) * 0.7:
                    alert_data = {
                        'exploit_type': 'Potential buffer overflow',
                        'payload_size': len(payload),
                        'target': pkt[IP].dst
                    }
                    return True, alert_data
        except Exception:
            pass
        
        return False, None


class BruteForceDetector:
    """Detects brute force login attempts"""
    
    def __init__(self):
        self.login_attempts = defaultdict(lambda: deque())
        self.auth_ports = {21, 22, 23, 25, 110, 143, 3389, 3306, 5432, 1433}
    
    def check(self, pkt):
        """Detect brute force attacks"""
        if IP not in pkt or TCP not in pkt:
            return False, None
        
        src = pkt[IP].src
        dst = pkt[IP].dst
        dport = pkt[TCP].dport
        now = time.time()
        
        # Monitor authentication ports
        if dport in self.auth_ports:
            key = (src, dst, dport)
            q = self.login_attempts[key]
            q.append(now)
            
            # Remove old entries
            while q and now - q[0] > BRUTE_FORCE_WINDOW:
                q.popleft()
            
            # Multiple attempts in window
            if len(q) >= BRUTE_FORCE_ATTEMPTS:
                alert_data = {
                    'target': dst,
                    'port': dport,
                    'attempts': len(q),
                    'window': BRUTE_FORCE_WINDOW,
                    'service': self._get_service_name(dport)
                }
                q.clear()
                return True, alert_data
        
        return False, None
    
    def _get_service_name(self, port):
        """Map port to service name"""
        services = {
            21: 'FTP', 22: 'SSH', 23: 'Telnet', 25: 'SMTP',
            110: 'POP3', 143: 'IMAP', 3389: 'RDP',
            3306: 'MySQL', 5432: 'PostgreSQL', 1433: 'MSSQL'
        }
        return services.get(port, f'Port {port}')


class DataExfiltrationDetector:
    """Detects suspicious data exfiltration"""
    
    def __init__(self):
        self.data_transfers = defaultdict(lambda: {'bytes': 0, 'start': None})
    
    def check(self, pkt):
        """Detect large data transfers"""
        if IP not in pkt or TCP not in pkt:
            return False, None
        
        if not pkt.haslayer(Raw):
            return False, None
        
        src = pkt[IP].src
        dst = pkt[IP].dst
        now = time.time()
        payload_size = len(pkt[Raw].load)
        
        key = (src, dst)
        transfer = self.data_transfers[key]
        
        # Initialize or reset if window expired
        if transfer['start'] is None or now - transfer['start'] > DATA_EXFIL_WINDOW:
            transfer['start'] = now
            transfer['bytes'] = 0
        
        transfer['bytes'] += payload_size
        
        # Check if threshold exceeded
        if transfer['bytes'] >= DATA_EXFIL_BYTES:
            alert_data = {
                'bytes_transferred': transfer['bytes'],
                'destination': dst,
                'window': DATA_EXFIL_WINDOW,
                'rate_mbps': (transfer['bytes'] * 8) / (DATA_EXFIL_WINDOW * 1000000)
            }
            transfer['bytes'] = 0
            transfer['start'] = now
            return True, alert_data
        
        return False, None


class DNSTunnelingDetector:
    """Detects DNS tunneling attempts"""
    
    def __init__(self):
        self.dns_queries = defaultdict(lambda: deque())
        self.suspicious_tlds = {'.tk', '.ml', '.ga', '.cf', '.gq'}  # Free TLDs often abused
    
    def check(self, pkt):
        """Detect DNS tunneling"""
        if not pkt.haslayer(DNS) or not pkt.haslayer(DNSQR):
            return False, None
        
        if IP not in pkt:
            return False, None
        
        src = pkt[IP].src
        now = time.time()
        
        try:
            query = pkt[DNSQR].qname.decode('utf-8', errors='ignore')
            
            # Check for suspicious patterns
            suspicious = False
            reason = None
            
            # Very long subdomain (common in tunneling)
            if len(query) > 50:
                suspicious = True
                reason = 'Unusually long DNS query'
            
            # High entropy (random-looking subdomain)
            elif self._calculate_entropy(query) > 4.5:
                suspicious = True
                reason = 'High entropy in DNS query'
            
            # Suspicious TLD
            elif any(query.endswith(tld) for tld in self.suspicious_tlds):
                suspicious = True
                reason = 'Suspicious TLD'
            
            if suspicious:
                q = self.dns_queries[src]
                q.append((now, query))
                
                # Remove old entries
                while q and now - q[0][0] > DNS_TUNNEL_WINDOW:
                    q.popleft()
                
                # High volume of suspicious queries
                if len(q) >= DNS_TUNNEL_QUERIES:
                    alert_data = {
                        'queries': len(q),
                        'window': DNS_TUNNEL_WINDOW,
                        'reason': reason,
                        'sample_query': query[:100]
                    }
                    q.clear()
                    return True, alert_data
        except Exception:
            pass
        
        return False, None
    
    def _calculate_entropy(self, string):
        """Calculate Shannon entropy"""
        if not string:
            return 0
        entropy = 0
        for x in range(256):
            p_x = float(string.count(chr(x))) / len(string)
            if p_x > 0:
                entropy += - p_x * math.log2(p_x)
        return entropy


class InsiderThreatDetector:
    """Detects insider attacks and privilege escalation"""
    
    def __init__(self):
        self.privilege_attempts = defaultdict(lambda: deque())
        self.admin_ports = {135, 139, 445, 3389, 5985, 5986}  # Windows admin ports
    
    def check(self, pkt):
        """Detect insider threat patterns"""
        if IP not in pkt or TCP not in pkt:
            return False, None
        
        src = pkt[IP].src
        dst = pkt[IP].dst
        dport = pkt[TCP].dport
        now = time.time()
        
        # Detect lateral movement (internal to internal on admin ports)
        if dport in self.admin_ports and self._is_internal_ip(src) and self._is_internal_ip(dst):
            key = src
            q = self.privilege_attempts[key]
            q.append((now, dst, dport))
            
            # Remove old entries
            while q and now - q[0][0] > 300:  # 5 minute window
                q.popleft()
            
            # Multiple admin port connections to different hosts
            unique_targets = len({d for _, d, _ in q})
            if unique_targets >= 3:
                alert_data = {
                    'type': 'Lateral Movement',
                    'targets': unique_targets,
                    'ports': list({p for _, _, p in q}),
                    'pattern': 'Multiple admin port connections'
                }
                q.clear()
                return True, alert_data
        
        # Check for privilege escalation payloads
        if pkt.haslayer(Raw):
            payload = bytes(pkt[Raw].load)
            escalation_keywords = [b'sudo', b'runas', b'psexec', b'whoami', b'net user', b'net localgroup']
            for keyword in escalation_keywords:
                if keyword in payload.lower():
                    alert_data = {
                        'type': 'Privilege Escalation Attempt',
                        'keyword': keyword.decode(),
                        'target': dst
                    }
                    return True, alert_data
        
        return False, None
    
    def _is_internal_ip(self, ip):
        """Check if IP is in private range"""
        parts = ip.split('.')
        if len(parts) != 4:
            return False
        try:
            first = int(parts[0])
            second = int(parts[1])
            return (first == 10 or 
                   (first == 172 and 16 <= second <= 31) or
                   (first == 192 and second == 168) or
                   first == 127)
        except:
            return False


class UnusualProtocolDetector:
    """Detects unusual protocol usage"""
    
    def __init__(self):
        self.protocol_usage = defaultdict(lambda: deque())
        # Common legitimate ports
        self.common_ports = {20, 21, 22, 23, 25, 53, 80, 110, 143, 443, 445, 3389, 8080, 8443}
        # Suspicious high ports often used for C2
        self.suspicious_ports = range(49152, 65535)
    
    def check(self, pkt):
        """Detect unusual protocol/port usage"""
        if IP not in pkt:
            return False, None
        
        src = pkt[IP].src
        now = time.time()
        
        # Check TCP
        if pkt.haslayer(TCP):
            dport = pkt[TCP].dport
            sport = pkt[TCP].sport
            
            # Unusual port usage
            if dport not in self.common_ports and dport in self.suspicious_ports:
                key = (src, dport)
                q = self.protocol_usage[key]
                q.append(now)
                
                # Remove old entries
                while q and now - q[0] > 60:
                    q.popleft()
                
                # Persistent connection to unusual port
                if len(q) >= 10:
                    alert_data = {
                        'port': dport,
                        'connections': len(q),
                        'pattern': 'Unusual high port usage (possible C2)'
                    }
                    q.clear()
                    return True, alert_data
        
        # Check for non-standard protocols
        if pkt.haslayer(Raw):
            payload = bytes(pkt[Raw].load)
            # Check for IRC (common in botnets)
            if b'PRIVMSG' in payload or b'JOIN #' in payload:
                alert_data = {
                    'protocol': 'IRC',
                    'pattern': 'IRC protocol detected (possible botnet C2)'
                }
                return True, alert_data
        
        return False, None
