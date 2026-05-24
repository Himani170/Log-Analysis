"""
engineer.py — Build per-IP feature matrix for ML models.

Fixes:
- Counts apache_error event_type as error signal (not just status codes)
- Groups by correct IP (src_ip priority for auth logs)
- Brute-force score includes apache_error events
"""

import pandas as pd
import numpy as np
from collections import defaultdict
from typing import Tuple


def _best_ip(entry):
    """Return best IP: src_ip (attacker) → ip_str → 'unknown'."""
    for key in ("src_ip", "ip_str"):
        val = str(entry.get(key) or "").strip()
        if val and val not in ("", "-", "unknown"):
            return val
    ip_str = str(entry.get("ip_str") or "").strip()
    return ip_str if ip_str else "unknown"


def build_feature_matrix(normalized) -> Tuple[pd.DataFrame, list]:
    """
    Aggregate per-IP statistics into a feature DataFrame.
    Returns: (feature_df, ip_keys)
    """
    groups = defaultdict(list)
    for entry in normalized:
        ip = _best_ip(entry)
        groups[ip].append(entry)

    if not groups:
        return pd.DataFrame(), []

    rows    = []
    ip_keys = []

    for ip, entries in groups.items():
        ip_keys.append(ip)

        total    = len(entries)
        hours    = [e.get("hour", -1) for e in entries if e.get("hour", -1) >= 0]
        statuses = [e.get("status", 0) for e in entries]
        events   = [e.get("event_type", "") for e in entries]
        paths    = [e.get("path", "") for e in entries]
        uas      = [e.get("user_agent", "") for e in entries]
        msgs     = [e.get("message", "").lower() for e in entries]
        levels   = [e.get("level", "").lower() for e in entries]

        # HTTP error counts
        error_4xx = sum(1 for s in statuses if 400 <= s < 500)
        error_5xx = sum(1 for s in statuses if s >= 500)

        # Failed logins: event_type OR status 401/403 OR error keywords OR apache_error level
        failed_login = sum(1 for i, e in enumerate(events) if
            e in ("failed_login", "apache_error") or
            statuses[i] in (401, 403) or
            levels[i] in ("error",) and any(kw in msgs[i] for kw in
                ("forbidden", "denied", "unauthorized", "invalid", "fail")) or
            any(kw in msgs[i] for kw in (
                "authentication failure", "failed password",
                "invalid user", "failed login", "auth fail",
                "directory index forbidden"
            ))
        )

        success_login = sum(1 for e in events if
            "success" in e or "accept" in e or e == "successful_login")

        brute_force_score = min(failed_login / max(total, 1), 1.0)

        off_hours       = sum(1 for h in hours if 0 <= h < 6)
        off_hours_ratio = off_hours / max(len(hours), 1)

        unique_paths = len(set(p for p in paths if p))
        hour_spread  = len(set(h for h in hours if h >= 0))

        susp_paths = sum(1 for p in paths if any(
            kw in p.lower() for kw in
            ["..", "passwd", "etc", "admin", "shell", "cmd",
             "union", "select", "script", "exec", ".php",
             ".env", "config", "wp-admin", "xmlrpc", "setup",
             "install", "backup", "db", "sql"]
        ))

        # Also check messages for suspicious patterns (for apache_error logs)
        susp_msgs = sum(1 for msg in msgs if any(
            kw in msg for kw in
            ["directory index forbidden", "script not found",
             "permission denied", "file does not exist"]
        ))

        scanner_ua = sum(1 for ua in uas if any(
            kw in ua.lower() for kw in
            ["nikto", "sqlmap", "nmap", "masscan", "zgrab",
             "dirbuster", "hydra", "curl", "python", "bot",
             "scan", "nessus", "burp", "acunetix", "nuclei"]
        ))

        error_events = sum(1 for e in events if "error" in e or e == "apache_error")
        req_rate     = total / max(hour_spread, 1)

        rows.append({
            "total_requests":    total,
            "error_4xx":         error_4xx,
            "error_5xx":         error_5xx,
            "error_events":      error_events,
            "failed_logins":     failed_login,
            "success_logins":    success_login,
            "brute_force_score": brute_force_score,
            "off_hours_count":   off_hours,
            "off_hours_ratio":   off_hours_ratio,
            "unique_paths":      unique_paths,
            "hour_spread":       hour_spread,
            "suspicious_paths":  susp_paths + susp_msgs,
            "scanner_ua":        scanner_ua,
            "req_rate":          req_rate,
            "error_ratio":       (error_4xx + error_5xx + error_events) / max(total, 1),
            "fail_ratio":        failed_login / max(total, 1),
        })

    df = pd.DataFrame(rows, index=ip_keys).fillna(0)
    return df, ip_keys
