"""
IDS Source Package
Network Intrusion Detection System core modules
"""
__version__ = "2.0.0"
__author__ = "IDS Project"

from .detector import Detector
from .capture import PacketCapture
from .db import AlertDB

__all__ = ['Detector', 'PacketCapture', 'AlertDB']
