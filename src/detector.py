import time
import os
import sys
from collections import defaultdict, deque
from scapy.layers.inet import IP, TCP, UDP
from scapy.packet import Raw
import logging

# Add parent directory to path for config import
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import config

try:
    from alert_popup import get_alert_popup
    POPUP_AVAILABLE = True
except ImportError:
    POPUP_AVAILABLE = False

# Import signature loader
from signature_loader import load_signatures

# Configure logging
logger = logging.getLogger(__name__)

# Import specialized attack detectors
from attack_detectors import (
    PortScanDetector,
    MalwarePropagationDetector,
    SQLInjectionDetector,
    ARPSpoofDetector,
    ReconnaissanceDetector,
    ExploitDetector,
    BruteForceDetector,
    DataExfiltrationDetector,
    DNSTunnelingDetector,
    InsiderThreatDetector,
    UnusualProtocolDetector
)

PORT_SCAN_WINDOW = 10
PORT_SCAN_UNIQUE_PORTS = 20
DOS_WINDOW = 1
DOS_PKT_THRESHOLD = 500  # Lowered for realistic testing

class Detector:
    def __init__(self, db=None, use_popup=True, verbose=False):
        self.db = db
        self.use_popup = use_popup and POPUP_AVAILABLE
        self.verbose = verbose  # If False, suppress packet summaries
        self.port_history = defaultdict(lambda: deque())
        self.pkt_times = defaultdict(lambda: deque())
        self.alert_popup = get_alert_popup() if self.use_popup else None
        
        # Initialize specialized attack detectors
        self.port_scan_detector = PortScanDetector()
        self.malware_detector = MalwarePropagationDetector()
        self.sqli_detector = SQLInjectionDetector()
        self.arp_spoof_detector = ARPSpoofDetector()
        self.recon_detector = ReconnaissanceDetector()
        self.exploit_detector = ExploitDetector()
        self.brute_force_detector = BruteForceDetector()
        self.data_exfil_detector = DataExfiltrationDetector()
        self.dns_tunnel_detector = DNSTunnelingDetector()
        self.insider_detector = InsiderThreatDetector()
        self.protocol_detector = UnusualProtocolDetector()
        
        # Load threat signatures from YAML file
        try:
            self.threat_signatures = load_signatures()
            logger.info(f"Loaded {len(self.threat_signatures)} threat signatures")
        except Exception as e:
            logger.error(f"Error loading threat signatures: {e}")
            self.threat_signatures = []

    def alert(self, alert_type, src, dst=None, meta=None):
        ts = time.time()
        data = {"ts": ts, "type": alert_type, "src": src, "dst": dst, "meta": meta}
        
        # Show popup alert if enabled
        if self.use_popup and self.alert_popup:
            try:
                self.alert_popup.show_alert(alert_type, src, dst, meta, ts)
            except Exception as e:
                print(f"[!] Popup alert error: {e}")
        
        # Console alert (always shown but compact)
        print("\n" + "="*80)
        print("🚨 SECURITY ALERT DETECTED 🚨")
        print("="*80)
        print(f"Timestamp: {time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(ts))}")
        print(f"Alert Type: {alert_type.upper()}")
        print(f"Source IP: {src}")
        if dst:
            print(f"Destination IP: {dst}")
        if meta:
            print(f"Details: {meta}")
        print("="*80 + "\n")
        
        if self.db:
            self.db.insert_alert(ts, alert_type, src, dst, json.dumps(meta))

    # --- Signature helpers ---
    def _parse_port_spec(self, spec):
        # spec like "any", "80", "12345:12346"
        if spec is None or spec == "any":
            return None  # match any
        if isinstance(spec, int):
            return (spec, spec)
        s = str(spec)
        if ":" in s:
            a, b = s.split(":", 1)
            lo = int(a) if a else 0
            hi = int(b) if b else 65535
            return (lo, hi)
        return (int(s), int(s))

    def _bytes_from_content_token(self, token):
        # token may contain hex regions like "...|0D 0A|..."
        out = bytearray()
        i = 0
        while i < len(token):
            if token[i] == '|' and '|' in token[i+1:]:
                j = token.find('|', i+1)
                hex_part = token[i+1:j].strip()
                if hex_part:
                    for h in hex_part.split():
                        out.append(int(h, 16))
                i = j + 1
            else:
                out.append(ord(token[i]))
                i += 1
        return bytes(out)

    def _get_payload_bytes(self, pkt):
        try:
            if pkt.haslayer(Raw):
                return bytes(pkt[Raw].load)
        except Exception:
            return None
        return None

    def _match_signature(self, pkt, sig):
        # protocol match
        proto = (sig.get("protocol") or "").lower()
        if proto == "tcp" and not pkt.haslayer(TCP):
            return False
        if proto == "udp" and not pkt.haslayer(UDP):
            return False
        if proto not in ("tcp", "udp", ""):
            return False

        # port match (source/dest)
        sport_spec = self._parse_port_spec(sig.get("sport"))
        dport_spec = self._parse_port_spec(sig.get("dport"))

        sport = None
        dport = None
        if pkt.haslayer(TCP):
            sport = pkt[TCP].sport
            dport = pkt[TCP].dport
        elif pkt.haslayer(UDP):
            sport = pkt[UDP].sport
            dport = pkt[UDP].dport

        if sport_spec is not None:
            if not (sport_spec[0] <= sport <= sport_spec[1]):
                return False
        if dport_spec is not None:
            if not (dport_spec[0] <= dport <= dport_spec[1]):
                return False

        # content matching
        contents = sig.get("content") or []
        if contents:
            payload = self._get_payload_bytes(pkt)
            if not payload:
                return False

            nocase = bool(sig.get("nocase"))
            # depth may be int or list; if list, first element applies to first pattern
            depth = sig.get("depth")
            if isinstance(depth, list) and depth:
                first_depth = depth[0]
            else:
                first_depth = depth if isinstance(depth, int) else None

            haystack = payload
            if first_depth is not None:
                haystack = haystack[:first_depth]

            # require all content tokens to appear in order
            pos = 0
            for token in contents:
                needle = self._bytes_from_content_token(token)
                if nocase:
                    # case-insensitive means compare on lowercase ascii for letters
                    hay_l = haystack.lower()
                    ned_l = needle.lower()
                    idx = hay_l.find(ned_l, pos)
                else:
                    idx = haystack.find(needle, pos)
                if idx == -1:
                    return False
                pos = idx + len(needle)

        return True

    def check_port_scan(self, src, dport):
        now = time.time()
        q = self.port_history[src]
        q.append((now, dport))
        while q and now - q[0][0] > PORT_SCAN_WINDOW:
            q.popleft()
        unique_ports = len({p for _, p in q})
        if unique_ports >= PORT_SCAN_UNIQUE_PORTS:
            self.alert("port_scan", src, meta={"unique_ports": unique_ports})
            q.clear()

    def check_dos(self, src):
        now = time.time()
        q = self.pkt_times[src]
        q.append(now)
        while q and now - q[0] > DOS_WINDOW:
            q.popleft()
        if len(q) >= DOS_PKT_THRESHOLD:
            self.alert("possible_dos", src, meta={"pkts_in_window": len(q)})
            q.clear()

    def check_threat_signatures(self, pkt):
        """Check packet against threat signature database"""
        for sig in self.threat_signatures:
            try:
                if self._match_signature(pkt, sig):
                    threat_name = sig.get("msg") or sig.get("id") or "threat_detected"
                    severity = sig.get("severity", "medium")
                    category = sig.get("category", "unknown")
                    
                    meta = {
                        "threat": threat_name,
                        "severity": severity,
                        "category": category,
                        "signature_id": sig.get("id")
                    }
                    
                    self.alert("threat_signature", 
                              pkt[IP].src if IP in pkt else None, 
                              pkt[IP].dst if IP in pkt else None, 
                              meta=meta)
            except Exception as e:
                logger.debug(f"Signature matching error: {e}")
                continue

    def process_packet(self, pkt):
        # Only print packet summary if verbose mode is enabled
        if self.verbose:
            print(pkt.summary())
        
        # Run all detection modules
        self._run_all_detectors(pkt)
    
    def _run_all_detectors(self, pkt):
        """Run all attack detection modules"""
        
        # Legacy DoS detection (keep for backwards compatibility)
        if IP in pkt:
            src = pkt[IP].src
            self.check_dos(src)
        
        # Port Scanning
        is_attack, data = self.port_scan_detector.check(pkt)
        if is_attack:
            self.alert('port_scan', pkt[IP].src if IP in pkt else None, 
                      pkt[IP].dst if IP in pkt else None, data)
        
        # Malware Propagation
        is_attack, data = self.malware_detector.check(pkt)
        if is_attack:
            self.alert('malware_propagation', pkt[IP].src if IP in pkt else None,
                      pkt[IP].dst if IP in pkt else None, data)
        
        # SQL Injection
        is_attack, data = self.sqli_detector.check(pkt)
        if is_attack:
            self.alert('sql_injection', pkt[IP].src if IP in pkt else None,
                      pkt[IP].dst if IP in pkt else None, data)
        
        # ARP Spoofing
        is_attack, data = self.arp_spoof_detector.check(pkt)
        if is_attack:
            self.alert('arp_spoofing', data.get('ip'), None, data)
        
        # Network Reconnaissance
        is_attack, data = self.recon_detector.check(pkt)
        if is_attack:
            self.alert('reconnaissance', pkt[IP].src if IP in pkt else None,
                      None, data)
        
        # Exploit Attempts
        is_attack, data = self.exploit_detector.check(pkt)
        if is_attack:
            self.alert('exploit_attempt', pkt[IP].src if IP in pkt else None,
                      pkt[IP].dst if IP in pkt else None, data)
        
        # Brute Force
        is_attack, data = self.brute_force_detector.check(pkt)
        if is_attack:
            self.alert('brute_force', pkt[IP].src if IP in pkt else None,
                      pkt[IP].dst if IP in pkt else None, data)
        
        # Data Exfiltration
        is_attack, data = self.data_exfil_detector.check(pkt)
        if is_attack:
            self.alert('data_exfiltration', pkt[IP].src if IP in pkt else None,
                      pkt[IP].dst if IP in pkt else None, data)
        
        # DNS Tunneling
        is_attack, data = self.dns_tunnel_detector.check(pkt)
        if is_attack:
            self.alert('dns_tunneling', pkt[IP].src if IP in pkt else None,
                      None, data)
        
        # Insider Threats
        is_attack, data = self.insider_detector.check(pkt)
        if is_attack:
            self.alert('insider_threat', pkt[IP].src if IP in pkt else None,
                      pkt[IP].dst if IP in pkt else None, data)
        
        # Unusual Protocol Usage
        is_attack, data = self.protocol_detector.check(pkt)
        if is_attack:
            self.alert('unusual_protocol', pkt[IP].src if IP in pkt else None,
                      pkt[IP].dst if IP in pkt else None, data)
        
        # Threat signature-based detection
        self.check_threat_signatures(pkt)
