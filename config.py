"""
IDS Configuration File
Centralized configuration for all detection thresholds and system settings
"""
import os

# ============================================================================
# SYSTEM CONFIGURATION
# ============================================================================

# Base directory
BASE_DIR = os.path.dirname(os.path.abspath(__file__))

# File paths
THREAT_SIGNATURES_FILE = os.path.join(BASE_DIR, "src", "threat_signatures.yaml")
ALERTS_DB = os.path.join(BASE_DIR, "alerts.db")
PCAP_FILE = os.path.join(BASE_DIR, "captured.pcap")

# Logging configuration
LOG_LEVEL = "INFO"  # DEBUG, INFO, WARNING, ERROR, CRITICAL
LOG_FILE = os.path.join(BASE_DIR, "ids.log")
LOG_FORMAT = "%(asctime)s - %(name)s - %(levelname)s - %(message)s"

# ============================================================================
# DETECTION THRESHOLDS
# ============================================================================

# Port Scanning Detection
PORT_SCAN_WINDOW = 10  # seconds
PORT_SCAN_UNIQUE_PORTS = 20  # unique ports to trigger alert

# DoS/DDoS Detection
DOS_WINDOW = 1  # seconds
DOS_PKT_THRESHOLD = 500  # packets per second

# Brute Force Detection
BRUTE_FORCE_WINDOW = 60  # seconds
BRUTE_FORCE_ATTEMPTS = 10  # connection attempts

# Network Reconnaissance
RECON_WINDOW = 30  # seconds
RECON_HOSTS_THRESHOLD = 10  # unique hosts scanned

# DNS Tunneling Detection
DNS_TUNNEL_WINDOW = 60  # seconds
DNS_TUNNEL_QUERIES = 50  # suspicious queries
DNS_ENTROPY_THRESHOLD = 4.5  # Shannon entropy threshold
DNS_LENGTH_THRESHOLD = 50  # characters

# Data Exfiltration Detection
DATA_EXFIL_WINDOW = 10  # seconds
DATA_EXFIL_BYTES = 1000000  # bytes (1MB)

# ARP Spoofing Detection
ARP_CHANGE_WINDOW = 300  # seconds (5 minutes)
ARP_CHANGE_THRESHOLD = 2  # MAC changes to trigger alert

# Insider Threat Detection
LATERAL_MOVEMENT_WINDOW = 300  # seconds
LATERAL_MOVEMENT_TARGETS = 3  # unique targets

# Unusual Protocol Detection
UNUSUAL_PORT_WINDOW = 60  # seconds
UNUSUAL_PORT_CONNECTIONS = 10  # connections to same high port

# ============================================================================
# ALERT CONFIGURATION
# ============================================================================

# Popup Alerts
ENABLE_POPUP_ALERTS = True
POPUP_AUTO_DISMISS_SECONDS = 30

# Console Alerts
ENABLE_CONSOLE_ALERTS = True
VERBOSE_PACKET_LOGGING = False

# Database Alerts
ENABLE_DATABASE_LOGGING = True

# Alert Deduplication
ALERT_COOLDOWN_SECONDS = 60  # Minimum time between same alert type from same source

# ============================================================================
# NETWORK CONFIGURATION
# ============================================================================

# Default interface (None = prompt user)
DEFAULT_INTERFACE = None

# Packet capture settings
CAPTURE_BUFFER_SIZE = 1000  # packets
CAPTURE_TIMEOUT = 1  # seconds

# ============================================================================
# WHITELIST / BLACKLIST
# ============================================================================

# IP Whitelist (never trigger alerts)
IP_WHITELIST = [
    # "192.168.1.1",  # Example: your router
    # "10.0.0.1",     # Example: trusted server
]

# IP Blacklist (always suspicious)
IP_BLACKLIST = [
    # "203.0.113.0",  # Example: known malicious IP
]

# Port Whitelist (exclude from port scan detection)
PORT_WHITELIST = [
    # 8080,  # Example: development server
]

# ============================================================================
# MALWARE DETECTION
# ============================================================================

# Known exploit ports
MALWARE_PORTS = {445, 139, 135, 3389, 1433, 3306, 5432, 1521}

# Authentication service ports
AUTH_PORTS = {21, 22, 23, 25, 110, 143, 3389, 3306, 5432, 1433}

# Admin/privileged ports
ADMIN_PORTS = {135, 139, 445, 3389, 5985, 5986}

# Common legitimate ports (exclude from unusual protocol detection)
COMMON_PORTS = {20, 21, 22, 23, 25, 53, 80, 110, 143, 443, 445, 3389, 8080, 8443}

# HTTP ports for SQL injection detection
HTTP_PORTS = {80, 8080, 443, 8443}

# Suspicious TLDs for DNS tunneling
SUSPICIOUS_TLDS = {'.tk', '.ml', '.ga', '.cf', '.gq'}

# ============================================================================
# PERFORMANCE TUNING
# ============================================================================

# Maximum deque sizes (prevent memory leaks)
MAX_HISTORY_SIZE = 10000

# Thread pool size for packet processing
WORKER_THREADS = 4

# Database batch write size
DB_BATCH_SIZE = 100

# ============================================================================
# ADVANCED SETTINGS
# ============================================================================

# Enable experimental features
ENABLE_ML_DETECTION = False  # Machine learning (future)
ENABLE_DISTRIBUTED_MODE = False  # Multi-sensor deployment (future)

# Debug mode
DEBUG_MODE = False

# Statistics collection
COLLECT_STATISTICS = True
STATS_INTERVAL = 60  # seconds

# ============================================================================
# HELPER FUNCTIONS
# ============================================================================

def is_whitelisted_ip(ip):
    """Check if IP is in whitelist"""
    return ip in IP_WHITELIST

def is_blacklisted_ip(ip):
    """Check if IP is in blacklist"""
    return ip in IP_BLACKLIST

def is_internal_ip(ip):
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

def get_config_summary():
    """Return configuration summary for logging"""
    return {
        'port_scan_threshold': PORT_SCAN_UNIQUE_PORTS,
        'dos_threshold': DOS_PKT_THRESHOLD,
        'brute_force_threshold': BRUTE_FORCE_ATTEMPTS,
        'data_exfil_threshold_mb': DATA_EXFIL_BYTES / 1000000,
        'popup_alerts': ENABLE_POPUP_ALERTS,
        'database_logging': ENABLE_DATABASE_LOGGING,
        'whitelisted_ips': len(IP_WHITELIST),
        'blacklisted_ips': len(IP_BLACKLIST),
    }

# ============================================================================
# CONFIGURATION VALIDATION
# ============================================================================

def validate_config():
    """Validate configuration settings"""
    errors = []
    
    if PORT_SCAN_UNIQUE_PORTS < 1:
        errors.append("PORT_SCAN_UNIQUE_PORTS must be >= 1")
    
    if DOS_PKT_THRESHOLD < 1:
        errors.append("DOS_PKT_THRESHOLD must be >= 1")
    
    if not os.path.exists(os.path.dirname(THREAT_SIGNATURES_FILE)):
        errors.append(f"Signatures directory does not exist: {os.path.dirname(THREAT_SIGNATURES_FILE)}")
    
    if ALERT_COOLDOWN_SECONDS < 0:
        errors.append("ALERT_COOLDOWN_SECONDS must be >= 0")
    
    return errors

# Validate on import
_errors = validate_config()
if _errors:
    print("⚠️  Configuration Warnings:")
    for error in _errors:
        print(f"  - {error}")
