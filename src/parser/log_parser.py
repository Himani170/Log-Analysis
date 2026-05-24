"""
log_parser.py — Parse any log file into structured dicts.

Supported formats (auto-detected):
  apache, apache_error, nginx, syslog, auth/linux, firewall,
  json, json_lines, csv, windows_cbs, xml, plaintext, pcap, gzip
"""

import re
import json
import os
import gzip
import csv
import io
from datetime import datetime
from typing import Optional, List


# ── Regex patterns ────────────────────────────────────────────────────────────

_RE_APACHE = re.compile(
    r'(?P<ip>\S+)\s+\S+\s+\S+\s+\[(?P<time>[^\]]+)\]\s+'
    r'"(?P<method>\S+)\s+(?P<path>\S+)\s+\S+"\s+'
    r'(?P<status>\d{3})\s+(?P<size>\S+)'
    r'(?:\s+"(?P<referer>[^"]*)"\s+"(?P<ua>[^"]*)")?'
)

_RE_APACHE_ERR = re.compile(
    r'\[(?P<time>[^\]]+)\]\s+\[(?P<level>\w+)\]\s+'
    r'(?:\[pid \d+\]\s+)?'
    r'(?:\[client\s+(?P<ip>[^\]]+)\]\s+)?'
    r'(?P<msg>.+)'
)
_APACHE_ERR_TS_FMT = "%a %b %d %H:%M:%S %Y"

_RE_SYSLOG = re.compile(
    r'^(?P<month>\w{3})\s+(?P<day>\d{1,2})\s+(?P<time>\d{2}:\d{2}:\d{2})\s+'
    r'(?P<host>\S+)\s+(?P<proc>[^\[:\s]+)(?:\[(?P<pid>\d+)\])?:\s*(?P<msg>.+)$'
)

_RE_AUTH_FAIL = re.compile(
    r'(?:Failed|Invalid)\s+\w+\s+for\s+(?:invalid user\s+)?(?P<user>\S+)\s+'
    r'from\s+(?P<ip>\S+)\s+port\s+(?P<port>\d+)'
)
_RE_AUTH_OK   = re.compile(r'Accepted\s+\w+\s+for\s+(?P<user>\S+)\s+from\s+(?P<ip>\S+)')
_RE_RHOST     = re.compile(r'rhost=(\S+)')
_RE_USER      = re.compile(r'\buser=(\S+)')

_RE_FW        = re.compile(r'SRC=(?P<src>\S+)\s+DST=(?P<dst>\S+).*?PROTO=(?P<proto>\S+)')
_RE_WIN_CBS   = re.compile(
    r'^(?P<date>\d{4}-\d{2}-\d{2})\s+(?P<time>\d{2}:\d{2}:\d{2}),\s*'
    r'(?P<level>\w+)\s+(?P<comp>\w+)\s+(?P<msg>.+)$'
)
_RE_ISO_TS    = re.compile(r'\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}')
_RE_IP        = re.compile(r'\b(\d{1,3}(?:\.\d{1,3}){3})\b')


# ── Timestamp helpers ─────────────────────────────────────────────────────────

_MONTHS = {
    "jan":1,"feb":2,"mar":3,"apr":4,"may":5,"jun":6,
    "jul":7,"aug":8,"sep":9,"oct":10,"nov":11,"dec":12
}

def _parse_syslog_ts(month_str, day_str, time_str):
    try:
        m = _MONTHS.get(month_str.lower(), 0)
        d = int(day_str)
        h, mi, s = map(int, time_str.split(":"))
        return datetime(datetime.now().year, m, d, h, mi, s)
    except Exception:
        return None

def _parse_apache_ts(ts):
    try:
        return datetime.strptime(ts.split()[0], "%d/%b/%Y:%H:%M:%S")
    except Exception:
        return None

def _parse_apache_err_ts(ts):
    try:
        return datetime.strptime(ts.strip(), _APACHE_ERR_TS_FMT)
    except Exception:
        return None

def _parse_iso_ts(ts):
    for fmt in ("%Y-%m-%dT%H:%M:%S", "%Y-%m-%d %H:%M:%S",
                "%Y-%m-%dT%H:%M:%S.%f", "%Y/%m/%d %H:%M:%S"):
        try:
            return datetime.strptime(ts[:26], fmt)
        except Exception:
            continue
    return None

def _extract_ip(text):
    m = _RE_IP.search(text)
    return m.group(1) if m else "unknown"


# ── Per-format parsers ────────────────────────────────────────────────────────

def parse_apache(line):
    m = _RE_APACHE.match(line.strip())
    if not m:
        return None
    ts     = _parse_apache_ts(m.group("time"))
    status = int(m.group("status"))
    return {
        "format":     "apache",
        "ip_str":     m.group("ip"),
        "timestamp":  ts,
        "hour":       ts.hour if ts else -1,
        "method":     m.group("method"),
        "path":       m.group("path"),
        "status":     status,
        "size":       m.group("size"),
        "user_agent": m.group("ua") or "",
        "event_type": "http_error" if status >= 400 else "http_ok",
        "message":    line.strip(),
    }


def parse_apache_error(line):
    m = _RE_APACHE_ERR.match(line.strip())
    if not m:
        return None
    ts = _parse_apache_err_ts(m.group("time"))
    raw_ip = (m.group("ip") or "").strip()
    if raw_ip and ":" in raw_ip:
        raw_ip = raw_ip.rsplit(":", 1)[0]
    if not raw_ip:
        raw_ip = _extract_ip(m.group("msg") or "")
    level = (m.group("level") or "").lower()
    msg   = (m.group("msg") or "").strip()
    etype = "apache_error" if level == "error" else \
            "apache_warn"  if level in ("warn", "warning") else "apache_notice"
    return {
        "format":     "apache_error",
        "ip_str":     raw_ip or "unknown",
        "timestamp":  ts,
        "hour":       ts.hour if ts else -1,
        "event_type": etype,
        "level":      level,
        "message":    msg,
    }


def parse_syslog(line):
    m = _RE_SYSLOG.match(line.strip())
    if not m:
        return None
    ts  = _parse_syslog_ts(m.group("month"), m.group("day"), m.group("time"))
    msg = m.group("msg")
    ip_str, src_ip = "unknown", None

    rhost_m = _RE_RHOST.search(msg)
    if rhost_m:
        ip_str = src_ip = rhost_m.group(1).strip()

    if ip_str == "unknown":
        af = _RE_AUTH_FAIL.search(msg)
        if af:
            ip_str = src_ip = af.group("ip")

    if ip_str == "unknown":
        ao = _RE_AUTH_OK.search(msg)
        if ao:
            ip_str = src_ip = ao.group("ip")

    if ip_str == "unknown":
        ip_str = _extract_ip(line)

    msg_lower = msg.lower()
    if any(k in msg_lower for k in ("authentication failure","failed password","invalid user","failed login")):
        etype = "failed_login"
    elif any(k in msg_lower for k in ("accepted password","accepted publickey","session opened")):
        etype = "successful_login"
    elif "error" in msg_lower or "fail" in msg_lower:
        etype = "error"
    else:
        etype = "syslog"

    user = None
    um = _RE_USER.search(msg)
    if um:
        user = um.group(1)
    if not user:
        af = _RE_AUTH_FAIL.search(msg)
        if af:
            user = af.group("user")

    return {
        "format":     "auth",
        "ip_str":     ip_str,
        "src_ip":     src_ip,
        "timestamp":  ts,
        "hour":       ts.hour if ts else -1,
        "host":       m.group("host"),
        "process":    m.group("proc"),
        "user":       user,
        "event_type": etype,
        "message":    msg,
    }


def parse_json_log(line):
    line = line.strip()
    if not line.startswith("{"):
        return None
    try:
        obj = json.loads(line)
    except json.JSONDecodeError:
        return None

    ts_raw = (obj.get("timestamp") or obj.get("time") or
              obj.get("@timestamp") or obj.get("datetime") or "")
    ts     = _parse_iso_ts(str(ts_raw)) if ts_raw else None

    ip = (obj.get("ip") or obj.get("src_ip") or obj.get("client_ip") or
          obj.get("remote_addr") or obj.get("clientip") or
          obj.get("source") or "unknown")

    msg = (obj.get("message") or obj.get("msg") or
           obj.get("event") or obj.get("log") or str(obj))

    status = int(obj.get("status") or obj.get("http_status") or 0)
    path   = str(obj.get("path") or obj.get("url") or obj.get("uri") or "")
    method = str(obj.get("method") or obj.get("http_method") or "")
    ua     = str(obj.get("user_agent") or obj.get("useragent") or obj.get("agent") or "")
    lvl    = str(obj.get("level") or obj.get("severity") or obj.get("loglevel") or "").upper()

    etype = "http_error"   if status >= 400 else \
            "http_ok"      if status >= 200 else \
            "error"        if lvl in ("ERROR","CRITICAL","FATAL") else \
            "failed_login" if "fail" in str(msg).lower() else "json"

    return {
        "format":     "json",
        "ip_str":     str(ip),
        "timestamp":  ts,
        "hour":       ts.hour if ts else -1,
        "event_type": etype,
        "level":      lvl,
        "status":     status,
        "path":       path,
        "method":     method,
        "user_agent": ua,
        "message":    str(msg),
    }


def parse_csv_log(lines):
    """
    Parse CSV log files. Handles header row and maps common column names.
    Returns a list of entries (not a single entry).
    """
    entries = []
    text = "\n".join(l.rstrip("\n") for l in lines)
    try:
        reader = csv.DictReader(io.StringIO(text))
    except Exception:
        return entries

    # Normalize column names: lowercase, strip spaces
    def _norm_cols(row):
        return {k.strip().lower(): v for k, v in row.items()}

    # Common field name aliases
    IP_KEYS  = ("ip", "src_ip", "source_ip", "client_ip", "remote_addr",
                "host", "srcip", "clientip", "source", "ipaddress")
    TS_KEYS  = ("timestamp", "time", "datetime", "@timestamp", "date",
                "event_time", "created_at", "log_time")
    MSG_KEYS = ("message", "msg", "description", "event", "log", "details")
    LVL_KEYS = ("level", "severity", "loglevel", "log_level", "priority")
    ST_KEYS  = ("status", "http_status", "status_code", "response_code")
    PATH_KEYS= ("path", "url", "uri", "request", "endpoint")
    UA_KEYS  = ("user_agent", "useragent", "agent", "http_user_agent")

    def _get(row, keys, default=""):
        for k in keys:
            if k in row and row[k]:
                return row[k]
        return default

    for raw_row in reader:
        try:
            row = _norm_cols(raw_row)
            if not row:
                continue

            ip  = _get(row, IP_KEYS) or _extract_ip(" ".join(row.values()))
            ts_raw = _get(row, TS_KEYS)
            ts  = _parse_iso_ts(ts_raw) if ts_raw else None
            msg = _get(row, MSG_KEYS) or " ".join(str(v) for v in row.values())
            lvl = _get(row, LVL_KEYS, "").upper()
            try:
                status = int(_get(row, ST_KEYS, 0) or 0)
            except Exception:
                status = 0
            path = _get(row, PATH_KEYS)
            ua   = _get(row, UA_KEYS)

            msg_lower = msg.lower()
            if status >= 400:
                etype = "http_error"
            elif status >= 200:
                etype = "http_ok"
            elif lvl in ("ERROR", "CRITICAL", "FATAL"):
                etype = "error"
            elif any(k in msg_lower for k in ("fail", "denied", "unauthorized", "invalid")):
                etype = "failed_login"
            elif any(k in msg_lower for k in ("success", "accepted", "login ok")):
                etype = "successful_login"
            else:
                etype = "csv"

            entries.append({
                "format":     "csv",
                "ip_str":     str(ip) if ip else "unknown",
                "timestamp":  ts,
                "hour":       ts.hour if ts else -1,
                "event_type": etype,
                "level":      lvl,
                "status":     status,
                "path":       path,
                "user_agent": ua,
                "message":    msg,
            })
        except Exception:
            continue

    return entries


def parse_firewall(line):
    m = _RE_FW.search(line)
    if not m:
        return None
    ts_m = _RE_ISO_TS.search(line)
    ts   = _parse_iso_ts(ts_m.group()) if ts_m else None
    return {
        "format":     "firewall",
        "ip_str":     m.group("src"),
        "dst_ip":     m.group("dst"),
        "proto":      m.group("proto"),
        "timestamp":  ts,
        "hour":       ts.hour if ts else -1,
        "event_type": "firewall",
        "message":    line.strip(),
    }


def parse_windows_cbs(line):
    m = _RE_WIN_CBS.match(line.strip())
    if not m:
        return None
    ts    = _parse_iso_ts(f"{m.group('date')} {m.group('time')}")
    level = m.group("level").upper()
    return {
        "format":     "windows",
        "ip_str":     "unknown",
        "timestamp":  ts,
        "hour":       ts.hour if ts else -1,
        "event_type": "error" if level in ("ERROR","FAIL") else "windows_event",
        "level":      level,
        "component":  m.group("comp"),
        "message":    m.group("msg").strip(),
    }


def parse_xml_log(lines):
    """Parse XML log files (Windows Event Log XML export, etc.)."""
    entries = []
    text = "\n".join(lines)
    try:
        import xml.etree.ElementTree as ET
        root = ET.fromstring(text)
    except Exception:
        # Try wrapping in a root element
        try:
            import xml.etree.ElementTree as ET
            root = ET.fromstring(f"<root>{text}</root>")
        except Exception:
            return entries

    def _find_text(el, *tags):
        for tag in tags:
            for child in el.iter():
                if child.tag.lower().endswith(tag.lower()):
                    if child.text and child.text.strip():
                        return child.text.strip()
        return ""

    # Handle Windows Event Log format
    for event in root.iter():
        tag = event.tag.lower()
        if "event" not in tag and tag != "record":
            continue
        if len(list(event)) == 0:
            continue

        msg   = _find_text(event, "Message", "Description", "Data")
        ts_s  = _find_text(event, "TimeCreated", "TimeGenerated", "Date", "Time")
        ip    = _find_text(event, "IpAddress", "ClientIP", "SourceIP", "WorkstationName")
        level = _find_text(event, "Level", "Type", "Keywords").upper()
        eid   = _find_text(event, "EventID", "Id")

        if not msg and not ip:
            continue

        ts  = _parse_iso_ts(ts_s) if ts_s else None
        ip  = ip or _extract_ip(msg)

        etype = "error"   if level in ("ERROR","CRITICAL","2") else \
                "warning" if level in ("WARNING","3") else \
                "failed_login" if "logon failure" in msg.lower() else \
                "successful_login" if "logon" in msg.lower() else "xml_event"

        entries.append({
            "format":     "xml",
            "ip_str":     ip if ip else "unknown",
            "timestamp":  ts,
            "hour":       ts.hour if ts else -1,
            "event_type": etype,
            "level":      level,
            "event_id":   eid,
            "message":    msg[:500] if msg else f"EventID:{eid}",
        })

    return entries


def parse_plaintext(line):
    """Last-resort parser — handles any non-empty line."""
    line = line.strip()
    if not line:
        return None
    ip     = _extract_ip(line)
    ts_m   = _RE_ISO_TS.search(line)
    ts     = _parse_iso_ts(ts_m.group()) if ts_m else None
    msg_l  = line.lower()
    etype  = "error"        if any(k in msg_l for k in ("fail","error","denied","unauthorized")) else \
             "failed_login" if any(k in msg_l for k in ("login","auth","password")) else "other"
    return {
        "format":     "plaintext",
        "ip_str":     ip,
        "timestamp":  ts,
        "hour":       ts.hour if ts else -1,
        "event_type": etype,
        "message":    line,
    }


def parse_pcap(filepath):
    entries = []
    try:
        from scapy.all import rdpcap, IP, TCP, UDP
        pkts = rdpcap(filepath)
        for pkt in pkts:
            if IP in pkt:
                layer = pkt[IP]
                proto = "TCP" if TCP in pkt else ("UDP" if UDP in pkt else "OTHER")
                dport = pkt[TCP].dport if TCP in pkt else \
                        (pkt[UDP].dport if UDP in pkt else 0)
                entries.append({
                    "format":     "pcap",
                    "ip_str":     layer.src,
                    "dst_ip":     layer.dst,
                    "proto":      proto,
                    "dst_port":   dport,
                    "timestamp":  None,
                    "hour":       -1,
                    "event_type": "network",
                    "message":    f"{layer.src} → {layer.dst}:{dport} [{proto}]",
                })
    except Exception:
        pass
    return entries


# ── Format detection ──────────────────────────────────────────────────────────

def detect_format(lines):
    """Detect log format from first non-empty lines."""
    sample = [l for l in lines if l.strip()][:30]
    if not sample:
        return "plaintext"
    first = sample[0].strip()
    text  = "\n".join(sample)

    # JSON lines
    if first.startswith("{"):
        return "json"
    # CSV: has header with commas and no log-specific patterns
    if "," in first and not first.startswith("[") and not _RE_SYSLOG.match(first):
        parts = first.split(",")
        if len(parts) >= 3:
            # Check if it looks like a header row (non-numeric first token)
            first_tok = parts[0].strip().lower()
            if any(k in first_tok for k in ("time","date","ip","src","level","event","log")):
                return "csv"
            # Or all values are non-empty short tokens
            if all(len(p.strip()) < 30 for p in parts[:4]):
                return "csv"
    # Apache access log
    if _RE_APACHE.match(first):
        return "apache"
    # Apache error log
    if first.startswith("[") and _RE_APACHE_ERR.match(first):
        return "apache_error"
    # Firewall
    if "SRC=" in text and "DST=" in text:
        return "firewall"
    # Windows CBS
    if _RE_WIN_CBS.match(first):
        return "windows"
    # Syslog/auth
    if _RE_SYSLOG.match(first):
        return "syslog"
    # ISO timestamp lines (windows or generic)
    if _RE_ISO_TS.search(first):
        return "windows"
    # XML
    if first.startswith("<"):
        return "xml"
    return "plaintext"


# ── Mixed-format line dispatcher ──────────────────────────────────────────────

def parse_line(line, fmt="auto"):
    """Parse a single line, always returns a dict or None."""
    line = line.rstrip("\n")
    if not line.strip():
        return None

    if fmt == "apache":
        return parse_apache(line) or parse_plaintext(line)
    if fmt == "apache_error":
        return parse_apache_error(line) or parse_plaintext(line)
    if fmt in ("syslog", "auth", "linux"):
        return parse_syslog(line) or parse_plaintext(line)
    if fmt == "json":
        return parse_json_log(line) or parse_plaintext(line)
    if fmt == "firewall":
        return parse_firewall(line) or parse_plaintext(line)
    if fmt == "windows":
        return parse_windows_cbs(line) or parse_plaintext(line)
    if fmt == "nginx":
        return parse_apache(line) or parse_plaintext(line)

    # AUTO: try every parser — this handles MIXED format files
    for parser in [parse_json_log, parse_apache, parse_apache_error,
                   parse_firewall, parse_syslog, parse_windows_cbs,
                   parse_plaintext]:
        result = parser(line)
        if result:
            return result
    return None


# ── File reading helpers ──────────────────────────────────────────────────────

def _read_lines(filepath):
    """Read lines from any text file including .gz compressed files."""
    ext = os.path.splitext(filepath)[1].lower()
    try:
        if ext == ".gz":
            with gzip.open(filepath, "rt", encoding="utf-8", errors="replace") as fh:
                return fh.readlines()
        else:
            with open(filepath, "r", encoding="utf-8", errors="replace") as fh:
                return fh.readlines()
    except Exception:
        try:
            # Fallback: try opening as gzip regardless of extension
            with gzip.open(filepath, "rt", encoding="utf-8", errors="replace") as fh:
                return fh.readlines()
        except Exception:
            return []


# ── File-level entry point ────────────────────────────────────────────────────

def parse_file(filepath, fmt="auto"):
    """
    Parse any log file into a list of normalized dicts.
    Handles: .log, .txt, .json, .csv, .xml, .gz, .pcap, .pcapng
    """
    ext = os.path.splitext(filepath)[1].lower()

    # Binary formats
    if ext in (".pcap", ".pcapng", ".cap"):
        return parse_pcap(filepath)

    # Read all lines (handles .gz transparently)
    lines = _read_lines(filepath)
    if not lines:
        return []

    # Format detection
    if fmt == "auto":
        fmt = detect_format(lines)

    # Whole-file parsers (CSV, XML need all lines at once)
    if fmt == "csv" or ext == ".csv":
        result = parse_csv_log(lines)
        if result:
            return result
        # Fallback: parse line by line
        fmt = "auto"

    if fmt == "xml" or ext == ".xml":
        result = parse_xml_log(lines)
        if result:
            return result
        fmt = "plaintext"

    # Line-by-line parsing with per-line format sniffing
    # For "auto" mode: try to detect format per-line for mixed files
    entries = []
    if fmt == "auto":
        # Mixed format: sniff each line independently
        for line in lines:
            entry = parse_line(line, "auto")
            if entry:
                entries.append(entry)
    else:
        for line in lines:
            entry = parse_line(line, fmt)
            if entry:
                entries.append(entry)

    return entries
