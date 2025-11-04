"""
Threat Signature Loader
Loads and parses YAML-based threat signatures
"""
import os
import sys
import logging
import re

# Add parent directory to path
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import config

logger = logging.getLogger(__name__)

def load_signatures():
    """
    Load threat signatures from YAML file
    Returns list of signature dictionaries compatible with detector
    """
    signatures_path = config.THREAT_SIGNATURES_FILE
    
    if not os.path.exists(signatures_path):
        logger.warning(f"Threat signatures file not found: {signatures_path}")
        return []
    
    try:
        # Try to import PyYAML
        try:
            import yaml
            with open(signatures_path, 'r') as f:
                data = yaml.safe_load(f)
            signatures = data.get('signatures', [])
            logger.info(f"Loaded {len(signatures)} threat signatures from YAML")
            return _convert_yaml_to_detector_format(signatures)
        except ImportError:
            # Fallback: simple YAML parser (no external dependency)
            logger.info("PyYAML not available, using built-in parser")
            return _parse_yaml_simple(signatures_path)
    except Exception as e:
        logger.error(f"Error loading threat signatures: {e}")
        return []

def _convert_yaml_to_detector_format(yaml_signatures):
    """Convert YAML signature format to detector-compatible format"""
    converted = []
    
    for sig in yaml_signatures:
        # Convert YAML format to detector format
        rule = {
            'id': sig.get('id'),
            'msg': sig.get('name'),
            'protocol': sig.get('protocol', 'tcp'),
            'sport': sig.get('source_port', 'any'),
            'dport': sig.get('destination_port', 'any'),
            'content': sig.get('patterns', []),
            'depth': sig.get('match_depth'),
            'offset': sig.get('match_offset'),
            'nocase': not sig.get('case_sensitive', True),
            'severity': sig.get('severity', 'medium'),
            'category': sig.get('category', 'unknown'),
            'description': sig.get('description', '')
        }
        converted.append(rule)
    
    return converted

def _parse_yaml_simple(filepath):
    """
    Simple YAML parser for threat signatures (no external dependencies)
    Parses basic YAML structure for our specific format
    """
    signatures = []
    current_sig = None
    in_patterns = False
    
    try:
        with open(filepath, 'r', encoding='utf-8') as f:
            for line in f:
                line = line.rstrip()
                
                # Skip comments and empty lines
                if not line or line.strip().startswith('#'):
                    continue
                
                # Detect new signature
                if line.strip() == '- id:' or (line.strip().startswith('- id:') and '"' in line):
                    if current_sig:
                        signatures.append(_convert_simple_sig(current_sig))
                    current_sig = {}
                    in_patterns = False
                    
                    # Extract ID if on same line
                    if '"' in line:
                        current_sig['id'] = line.split('"')[1]
                    continue
                
                if current_sig is None:
                    continue
                
                # Parse key-value pairs
                if ':' in line and not line.strip().startswith('-'):
                    key, _, value = line.partition(':')
                    key = key.strip()
                    value = value.strip().strip('"')
                    
                    if key == 'id' and not value:
                        continue
                    elif key == 'patterns':
                        in_patterns = True
                        current_sig['patterns'] = []
                    elif key in ['name', 'severity', 'category', 'protocol', 
                                'source_port', 'destination_port', 'description',
                                'match_depth', 'match_offset', 'case_sensitive']:
                        if key == 'id':
                            current_sig['id'] = value
                        elif key == 'name':
                            current_sig['name'] = value
                        elif key == 'severity':
                            current_sig['severity'] = value
                        elif key == 'category':
                            current_sig['category'] = value
                        elif key == 'protocol':
                            current_sig['protocol'] = value
                        elif key == 'source_port':
                            current_sig['source_port'] = value
                        elif key == 'destination_port':
                            current_sig['destination_port'] = value
                        elif key == 'description':
                            current_sig['description'] = value
                        elif key == 'match_depth':
                            current_sig['match_depth'] = value
                        elif key == 'case_sensitive':
                            current_sig['case_sensitive'] = value.lower() == 'true'
                        in_patterns = False
                
                # Parse pattern list items
                elif in_patterns and line.strip().startswith('-'):
                    pattern = line.strip()[1:].strip().strip('"')
                    if pattern:
                        current_sig.setdefault('patterns', []).append(pattern)
            
            # Add last signature
            if current_sig:
                signatures.append(_convert_simple_sig(current_sig))
        
        logger.info(f"Parsed {len(signatures)} threat signatures")
        return signatures
        
    except Exception as e:
        logger.error(f"Error parsing YAML file: {e}")
        return []

def _convert_simple_sig(sig):
    """Convert simple parsed signature to detector format"""
    return {
        'id': sig.get('id'),
        'msg': sig.get('name'),
        'protocol': sig.get('protocol', 'tcp'),
        'sport': sig.get('source_port', 'any'),
        'dport': sig.get('destination_port', 'any'),
        'content': sig.get('patterns', []),
        'depth': sig.get('match_depth'),
        'nocase': not sig.get('case_sensitive', True),
        'severity': sig.get('severity', 'medium'),
        'category': sig.get('category', 'unknown'),
        'description': sig.get('description', '')
    }

def get_signature_stats():
    """Get statistics about loaded signatures"""
    sigs = load_signatures()
    stats = {
        'total': len(sigs),
        'by_severity': {},
        'by_category': {},
        'by_protocol': {}
    }
    
    for sig in sigs:
        # Count by severity
        severity = sig.get('severity', 'unknown')
        stats['by_severity'][severity] = stats['by_severity'].get(severity, 0) + 1
        
        # Count by category
        category = sig.get('category', 'unknown')
        stats['by_category'][category] = stats['by_category'].get(category, 0) + 1
        
        # Count by protocol
        protocol = sig.get('protocol', 'unknown')
        stats['by_protocol'][protocol] = stats['by_protocol'].get(protocol, 0) + 1
    
    return stats

if __name__ == "__main__":
    # Test the loader
    logging.basicConfig(level=logging.INFO)
    sigs = load_signatures()
    print(f"\nLoaded {len(sigs)} signatures")
    
    stats = get_signature_stats()
    print(f"\nStatistics:")
    print(f"  Total: {stats['total']}")
    print(f"  By Severity: {stats['by_severity']}")
    print(f"  By Category: {stats['by_category']}")
    print(f"  By Protocol: {stats['by_protocol']}")
