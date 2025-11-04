import sys
import os
import signal

# Add parent directory to path for config import
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import config

from capture import PacketCapture
from detector import Detector
from db import AlertDB
from logging_config import setup_logging
from scapy.all import get_if_list
import logging

# Setup logging
setup_logging()
logger = logging.getLogger(__name__)

def signal_handler(sig, frame):
    """Handle Ctrl+C gracefully"""
    logger.info("\n\n[*] Shutting down IDS...")
    logger.info("[*] Saving data and cleaning up...")
    sys.exit(0)

def main():
    # Register signal handler
    signal.signal(signal.SIGINT, signal_handler)
    
    logger.info("="*60)
    logger.info("Network Intrusion Detection System v2.0")
    logger.info("="*60)
    
    # Display configuration summary
    config_summary = config.get_config_summary()
    logger.info(f"Configuration: {config_summary}")
    
    interfaces = get_if_list()
    print("\n[INFO] Available interfaces:")
    for idx, iface in enumerate(interfaces):
        print(f"  [{idx}] {iface}")

    INTERFACE = config.DEFAULT_INTERFACE
    if not INTERFACE:
        try:
            choice = input("\nSelect interface by number (Enter for [0], or type full name): ").strip()
            if choice == "":
                INTERFACE = interfaces[0] if interfaces else None
            elif choice.isdigit() and int(choice) < len(interfaces):
                INTERFACE = interfaces[int(choice)]
            else:
                INTERFACE = choice
        except Exception as e:
            logger.error(f"Interface selection error: {e}")
            INTERFACE = interfaces[0] if interfaces else None

    if not INTERFACE:
        logger.error("No network interfaces found. Install Npcap (Windows) and try again.")
        return

    # Ask about display preferences
    print("\n[INFO] Display Options:")
    print("  Popup alerts: Visual popup windows for each alert (recommended)")
    print("  Packet summaries: Show every packet in console (verbose)")
    
    use_popup = config.ENABLE_POPUP_ALERTS
    if use_popup:
        response = input("Enable popup alerts? [Y/n]: ").strip().lower()
        use_popup = response != 'n'
    
    verbose = config.VERBOSE_PACKET_LOGGING
    if not verbose:
        response = input("Show packet summaries in console? [y/N]: ").strip().lower()
        verbose = response == 'y'
    
    logger.info(f"\nStarting IDS on {INTERFACE}")
    logger.info(f"Popup alerts: {'Enabled' if use_popup else 'Disabled'}")
    logger.info(f"Packet summaries: {'Enabled' if verbose else 'Disabled (cleaner output)'}")
    logger.info(f"Database: {config.ALERTS_DB}")
    logger.info(f"PCAP file: {config.PCAP_FILE}")
    logger.info("Press Ctrl+C to stop\n")

    try:
        db = AlertDB(config.ALERTS_DB)
        detector = Detector(db, use_popup=use_popup, verbose=verbose)
        capture = PacketCapture(
            interface=INTERFACE, 
            callback=detector.process_packet,
            pcap_file=config.PCAP_FILE
        )
        capture.start()
    except Exception as e:
        logger.error(f"Fatal error: {e}", exc_info=True)
        sys.exit(1)

if __name__ == "__main__":
    main()
