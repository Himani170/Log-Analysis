# src/parser/file_reader.py
import os
import gzip
from typing import List, Dict, Any, Optional

# Try to import scapy for PCAP support
try:
    from scapy.all import rdpcap, IP, TCP, UDP, Raw
    SCAPY_AVAILABLE = True
except ImportError:
    SCAPY_AVAILABLE = False

def read_text_log_file(filepath: str) -> List[str]:
    """Read text log file (.txt, .log, .gz)"""
    lines = []
    
    if not os.path.exists(filepath):
        raise FileNotFoundError(f"File not found: {filepath}")
    
    try:
        if filepath.endswith('.gz'):
            with gzip.open(filepath, 'rt', errors='ignore') as f:
                lines = f.readlines()
        else:
            with open(filepath, 'r', errors='ignore') as f:
                lines = f.readlines()
    except Exception as e:
        print(f"Error reading file {filepath}: {e}")
        return []
    
    return [line.strip() for line in lines if line.strip()]

def read_pcap_file(filepath: str) -> List[Dict[str, Any]]:
    """Parse PCAP file into log entries compatible with your pipeline"""
    if not SCAPY_AVAILABLE:
        print(f"Warning: scapy not installed. Cannot parse {filepath}")
        print("Install with: pip install scapy")
        return []
    
    if not os.path.exists(filepath):
        raise FileNotFoundError(f"PCAP file not found: {filepath}")
    
    entries = []
    
    try:
        packets = rdpcap(filepath)
        
        for pkt in packets:
            if IP not in pkt:
                continue
            
            # Create entry compatible with Apache log format
            entry = {
                "format": "apache",  # This will use your apache parser
                "ip": pkt[IP].src,
                "method": "-",
                "path": "-",
                "status": 200,
                "size": 0,
                "referer": "-",
                "agent": "-",
            }
            
            # Extract timestamp
            if hasattr(pkt, 'time'):
                from datetime import datetime
                dt = datetime.fromtimestamp(pkt.time)
                entry["time"] = dt.strftime("%d/%b/%Y:%H:%M:%S +0000")
            
            # Try to extract HTTP request from TCP payload
            if TCP in pkt and Raw in pkt:
                try:
                    payload = pkt[Raw].load.decode('utf-8', errors='ignore')
                    if payload.startswith(('GET', 'POST', 'PUT', 'DELETE', 'HEAD')):
                        lines = payload.split('\r\n')
                        request_line = lines[0].split(' ')
                        if len(request_line) >= 2:
                            entry["method"] = request_line[0]
                            entry["path"] = request_line[1]
                except:
                    pass
            
            entries.append(entry)
            
    except Exception as e:
        print(f"Error parsing PCAP {filepath}: {e}")
        return []
    
    return entries

def read_multiple_files(file_paths: List[str]) -> List[Dict[str, Any]]:
    """
    Read and parse multiple files (text logs and PCAP)
    Returns list of parsed entries ready for your pipeline
    """
    from src.parser.log_parser import parse_line
    
    all_entries = []
    
    for filepath in file_paths:
        if not os.path.exists(filepath):
            print(f"File not found: {filepath}")
            continue
        
        # Check if it's a PCAP file
        if filepath.lower().endswith(('.pcap', '.pcapng')):
            print(f"Parsing PCAP: {filepath}")
            pcap_entries = read_pcap_file(filepath)
            
            # Parse each PCAP entry through your log_parser
            for entry in pcap_entries:
                # Convert dict to string line for parsing
                if entry.get("method") != "-":
                    line = f'{entry["ip"]} - - [{entry["time"]}] "{entry["method"]} {entry["path"]} HTTP/1.1" {entry["status"]} {entry["size"]}'
                else:
                    line = f'{entry["ip"]} - - [{entry["time"]}] "-" {entry["status"]} {entry["size"]}'
                
                parsed = parse_line(line, "apache")
                if parsed:
                    all_entries.append(parsed)
            
            print(f"  -> {len(pcap_entries)} packets converted")
        
        # Text log files
        elif filepath.lower().endswith(('.txt', '.log', '.gz')):
            print(f"Parsing log file: {filepath}")
            from src.parser.log_parser import parse_file
            entries = parse_file(filepath, fmt="auto")
            all_entries.extend(entries)
            print(f"  -> {len(entries)} log entries")
        
        else:
            print(f"Skipping unsupported file: {filepath}")
    
    return all_entries