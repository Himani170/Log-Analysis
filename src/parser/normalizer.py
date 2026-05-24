"""
normalizer.py — Convert raw parsed entries into a uniform schema.

Every entry out of this module is guaranteed to have these keys:
  ip_str, timestamp, hour, format, event_type, message,
  status (int), method, path, user_agent, src_ip, dst_ip,
  proto, dst_port, user, level
"""

import re
from typing import Optional

_RE_IP = re.compile(r'^\d{1,3}(?:\.\d{1,3}){3}$')


def _is_ip(val):
    return bool(_RE_IP.match(str(val or "")))


def _resolve_ip(entry):
    """Return the best IP for this entry."""
    for key in ("ip_str", "src_ip", "ip", "rhost"):
        val = str(entry.get(key) or "").strip()
        if val and val not in ("", "-", "unknown"):
            return val
    return "unknown"


def _safe_int(val, default=0):
    try:
        return int(val)
    except (TypeError, ValueError):
        return default


def _base(entry):
    """Common fields guaranteed in every normalized entry."""
    ts   = entry.get("timestamp")
    hour = entry.get("hour", -1)
    if ts and hasattr(ts, "hour") and hour == -1:
        hour = ts.hour
    return {
        "format":     entry.get("format", "unknown"),
        "timestamp":  ts,
        "hour":       hour if isinstance(hour, int) else -1,
        "event_type": entry.get("event_type", "other"),
        "message":    entry.get("message", ""),
        "src_ip":     entry.get("src_ip", ""),
        "dst_ip":     entry.get("dst_ip", ""),
        "proto":      entry.get("proto", ""),
        "dst_port":   _safe_int(entry.get("dst_port"), 0),
        "user":       entry.get("user", ""),
        "level":      entry.get("level", ""),
        "host":       entry.get("host", ""),
        "process":    entry.get("process", ""),
        "component":  entry.get("component", ""),
    }


def _normalize_apache(entry):
    return {
        **_base(entry),
        "ip_str":     entry.get("ip_str", "unknown"),
        "status":     _safe_int(entry.get("status"), 0),
        "method":     entry.get("method", ""),
        "path":       entry.get("path", ""),
        "user_agent": entry.get("user_agent", ""),
    }


def _normalize_apache_error(entry):
    """
    Apache error log normalizer.
    ip_str comes from [client X.X.X.X] — now extracted in parser.
    """
    ip = entry.get("ip_str", "unknown")
    if not ip or ip in ("-", ""):
        ip = "unknown"
    return {
        **_base(entry),
        "ip_str":     ip,
        "status":     0,
        "method":     "",
        "path":       entry.get("path", ""),
        "user_agent": "",
    }


def _normalize_syslog(entry):
    resolved = _resolve_ip(entry)
    return {
        **_base(entry),
        "ip_str":     resolved,
        "src_ip":     entry.get("src_ip", ""),
        "status":     0,
        "method":     "",
        "path":       "",
        "user_agent": "",
        "user":       entry.get("user", ""),
        "host":       entry.get("host", ""),
        "process":    entry.get("process", ""),
    }


def _normalize_firewall(entry):
    return {
        **_base(entry),
        "ip_str":     entry.get("ip_str", "unknown"),
        "dst_ip":     entry.get("dst_ip", ""),
        "proto":      entry.get("proto", ""),
        "dst_port":   _safe_int(entry.get("dst_port"), 0),
        "status":     0,
        "method":     "",
        "path":       "",
        "user_agent": "",
    }


def _normalize_json(entry):
    return {
        **_base(entry),
        "ip_str":     entry.get("ip_str", "unknown"),
        "level":      entry.get("level", ""),
        "status":     _safe_int(entry.get("status"), 0),
        "method":     entry.get("method", ""),
        "path":       entry.get("path", ""),
        "user_agent": entry.get("user_agent", ""),
    }


def _normalize_windows(entry):
    return {
        **_base(entry),
        "ip_str":     _resolve_ip(entry),
        "level":      entry.get("level", ""),
        "component":  entry.get("component", ""),
        "status":     0,
        "method":     "",
        "path":       "",
        "user_agent": "",
    }


def _normalize_pcap(entry):
    return {
        **_base(entry),
        "ip_str":   entry.get("ip_str", "unknown"),
        "dst_ip":   entry.get("dst_ip", ""),
        "proto":    entry.get("proto", ""),
        "dst_port": _safe_int(entry.get("dst_port"), 0),
        "status":   0,
        "method":   "",
        "path":     "",
        "user_agent": "",
    }


def _normalize_plaintext(entry):
    return {
        **_base(entry),
        "ip_str":     _resolve_ip(entry),
        "status":     0,
        "method":     "",
        "path":       "",
        "user_agent": "",
    }



def _normalize_csv(entry):
    return {
        **_base(entry),
        "ip_str":     _resolve_ip(entry),
        "status":     _safe_int(entry.get("status"), 0),
        "method":     entry.get("method", ""),
        "path":       entry.get("path", ""),
        "user_agent": entry.get("user_agent", ""),
        "level":      entry.get("level", ""),
    }


def _normalize_xml(entry):
    return {
        **_base(entry),
        "ip_str":    _resolve_ip(entry),
        "level":     entry.get("level", ""),
        "status":    0,
        "method":    "",
        "path":      "",
        "user_agent": "",
    }


_NORMALIZERS = {
    "apache":       _normalize_apache,
    "apache_error": _normalize_apache_error,
    "nginx":        _normalize_apache,
    "syslog":       _normalize_syslog,
    "auth":         _normalize_syslog,
    "linux":        _normalize_syslog,
    "firewall":     _normalize_firewall,
    "json":         _normalize_json,
    "windows":      _normalize_windows,
    "pcap":         _normalize_pcap,
    "plaintext":    _normalize_plaintext,
    "csv":         _normalize_csv,
    "xml":         _normalize_xml,
}


def normalize_entry(entry):
    if not entry:
        return None
    fmt = entry.get("format", "plaintext")
    fn  = _NORMALIZERS.get(fmt, _normalize_plaintext)
    try:
        return fn(entry)
    except Exception:
        return _normalize_plaintext(entry)


def normalize_batch(entries):
    result = []
    for e in entries:
        n = normalize_entry(e)
        if n:
            result.append(n)
    return result

