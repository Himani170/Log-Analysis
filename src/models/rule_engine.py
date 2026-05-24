"""
rule_engine.py — Signature-based threat detection.

Fixes:
1. http_errors rule: also counts apache_error event_type (not just status>=400)
2. brute_force: counts apache_error events as failures
3. All rules use _best_ip() for correct IP attribution
"""

import re
import os
from collections import defaultdict
from typing import List, Dict

_ABUSEIPDB_KEY   = os.environ.get("ABUSEIPDB_KEY", "")
_ABUSEIPDB_CACHE: Dict[str, dict] = {}
_RE_IP = re.compile(r'^\d{1,3}(?:\.\d{1,3}){3}$')


def _is_public_ip(ip):
    if not ip or not _RE_IP.match(ip):
        return False
    p = list(map(int, ip.split(".")))
    if p[0] in (10, 127): return False
    if p[0] == 172 and 16 <= p[1] <= 31: return False
    if p[0] == 192 and p[1] == 168: return False
    return True


def _check_abuseipdb(ip):
    if not _ABUSEIPDB_KEY or not _is_public_ip(ip):
        return {}
    if ip in _ABUSEIPDB_CACHE:
        return _ABUSEIPDB_CACHE[ip]
    try:
        import urllib.request, json
        url = f"https://api.abuseipdb.com/api/v2/check?ipAddress={ip}&maxAgeInDays=90"
        req = urllib.request.Request(url,
            headers={"Key": _ABUSEIPDB_KEY, "Accept": "application/json"})
        with urllib.request.urlopen(req, timeout=3) as r:
            data = json.loads(r.read())["data"]
            result = {
                "abuse_score":   data.get("abuseConfidenceScore", 0),
                "abuse_reports": data.get("totalReports", 0),
                "country":       data.get("countryCode", ""),
                "is_tor":        data.get("isTor", False),
            }
            _ABUSEIPDB_CACHE[ip] = result
            return result
    except Exception:
        return {}


def _best_ip(entry):
    for key in ("src_ip", "ip_str"):
        val = str(entry.get(key) or "").strip()
        if val and val not in ("", "-", "unknown"):
            return val
    return str(entry.get("ip_str") or "unknown")


def _is_failure(entry):
    """
    True if this entry represents a login/auth or access failure.
    Covers: Linux auth, Apache 401/403, apache_error events, JSON errors.
    """
    etype  = entry.get("event_type", "")
    status = entry.get("status", 0)
    msg    = entry.get("message", "").lower()
    level  = entry.get("level", "").lower()

    if etype == "failed_login":
        return True
    if status in (401, 403):
        return True
    # Apache error log entries with access denials count as failures
    if etype in ("apache_error",) and level == "error":
        if any(kw in msg for kw in ("forbidden", "denied", "unauthorized",
                "invalid", "directory index forbidden")):
            return True
    if any(kw in msg for kw in (
        "authentication failure", "failed password", "invalid user",
        "failed login", "auth fail", "login failed", "bad password",
        "unauthorized", "access denied"
    )):
        return True
    return False


def _alert(rule, ip, severity, desc, entry=None):
    return {
        "rule":        rule,
        "ip":          ip,
        "severity":    severity,
        "description": desc,
        "timestamp":   entry.get("timestamp") if entry else None,
        "message":     entry.get("message", "") if entry else "",
    }


# ── Rules ─────────────────────────────────────────────────────────────────────

def rule_brute_force(entries):
    """Detect brute force for ALL log types including Apache error and Linux auth."""
    THRESHOLD = 5
    by_ip = defaultdict(list)
    for e in entries:
        if _is_failure(e):
            by_ip[_best_ip(e)].append(e)

    alerts = []
    for ip, fails in by_ip.items():
        if ip == "unknown" or len(fails) < THRESHOLD:
            continue
        alerts.append(_alert(
            "brute_force", ip, "HIGH",
            f"Brute-force: {len(fails)} failed auth/access attempts", fails[0]
        ))
    return alerts


def rule_port_scan(entries):
    THRESHOLD = 10
    by_ip = defaultdict(set)
    for e in entries:
        p = e.get("dst_port", 0)
        if p:
            by_ip[_best_ip(e)].add(p)
    return [
        _alert("port_scan", ip, "HIGH", f"Port scan: {len(ports)} distinct ports")
        for ip, ports in by_ip.items()
        if ip != "unknown" and len(ports) >= THRESHOLD
    ]


def rule_sql_injection(entries):
    SQL = ["union select", "' or '1'='1", "drop table", "'; exec",
           "xp_cmdshell", "benchmark(", "sleep(", "1=1--",
           "or 1=1", "' or '", "load_file(", "into outfile"]
    alerts, seen = [], set()
    for e in entries:
        msg = (e.get("path", "") + " " + e.get("message", "")).lower()
        ip  = _best_ip(e)
        if (ip, "sqli") not in seen and any(p in msg for p in SQL):
            alerts.append(_alert("sql_injection", ip, "CRITICAL",
                                  "SQL injection pattern detected", e))
            seen.add((ip, "sqli"))
    return alerts


def rule_xss(entries):
    XSS = ["<script", "javascript:", "onerror=", "onload=",
           "alert(", "document.cookie", "eval(", "%3cscript"]
    alerts, seen = [], set()
    for e in entries:
        msg = (e.get("path", "") + " " + e.get("message", "")).lower()
        ip  = _best_ip(e)
        if (ip, "xss") not in seen and any(p in msg for p in XSS):
            alerts.append(_alert("xss", ip, "HIGH", "XSS attempt", e))
            seen.add((ip, "xss"))
    return alerts


def rule_directory_traversal(entries):
    TRAV = ["../", ".." + "\\", "%2e%2e", "etc/passwd",
            "etc/shadow", "windows/system32", "%252e"]
    alerts, seen = [], set()
    for e in entries:
        path = (e.get("path", "") + " " + e.get("message", "")).lower()
        ip   = _best_ip(e)
        if (ip, "trav") not in seen and any(p in path for p in TRAV):
            alerts.append(_alert("directory_traversal", ip, "HIGH",
                                  "Directory traversal attempt", e))
            seen.add((ip, "trav"))
    return alerts


def rule_scanner_tool(entries):
    SCAN = ["nikto", "nmap", "masscan", "dirbuster", "sqlmap", "zgrab",
            "nuclei", "gobuster", "wfuzz", "burp", "hydra", "acunetix",
            "nessus", "openvas", "metasploit"]
    alerts, seen = [], set()
    for e in entries:
        ua = e.get("user_agent", "").lower()
        ip = _best_ip(e)
        if (ip, "scan") not in seen and any(s in ua for s in SCAN):
            alerts.append(_alert("scanner_tool", ip, "HIGH",
                                  f"Scanner UA: {ua[:50]}", e))
            seen.add((ip, "scan"))
    return alerts


def rule_off_hours_admin(entries):
    ADMIN = ["/admin", "/wp-admin", "/phpmyadmin", "/manager",
             "/console", "/.env", "/config", "/backup", "/setup"]
    alerts, seen = [], set()
    for e in entries:
        h    = e.get("hour", -1)
        path = e.get("path", "").lower()
        ip   = _best_ip(e)
        if (ip, "offhours") not in seen and 0 <= h < 6 and \
                any(p in path for p in ADMIN):
            alerts.append(_alert("off_hours_admin", ip, "MEDIUM",
                                  f"Admin path at {h}:xx — {path}", e))
            seen.add((ip, "offhours"))
    return alerts


def rule_http_errors(entries):
    """
    Count HTTP errors — includes apache_error event_type entries
    even when status code is 0 (apache error log format).
    """
    THRESHOLD = 20
    by_ip = defaultdict(int)
    for e in entries:
        status = e.get("status", 0)
        etype  = e.get("event_type", "")
        # Count: explicit 4xx/5xx status OR apache_error event type
        if status >= 400 or etype in ("apache_error", "apache_warn", "error"):
            by_ip[_best_ip(e)] += 1
    return [
        _alert("http_errors", ip, "MEDIUM", f"High error rate: {cnt} errors")
        for ip, cnt in by_ip.items()
        if ip != "unknown" and cnt >= THRESHOLD
    ]


def rule_log4shell(entries):
    L4J = ["${jndi:", "${${lower:j}ndi", "jndi:ldap",
           "jndi:rmi", "jndi:dns", "${${::-j}"]
    alerts, seen = [], set()
    for e in entries:
        msg = (e.get("path", "") + " " + e.get("message", "") +
               " " + e.get("user_agent", "")).lower()
        ip  = _best_ip(e)
        if (ip, "l4j") not in seen and any(p in msg for p in L4J):
            alerts.append(_alert("log4shell", ip, "CRITICAL",
                                  "Log4Shell exploit attempt (CVE-2021-44228)", e))
            seen.add((ip, "l4j"))
    return alerts


def rule_credential_stuffing(entries):
    fail_by_ip = defaultdict(int)
    for e in entries:
        if _is_failure(e):
            fail_by_ip[_best_ip(e)] += 1

    total      = sum(fail_by_ip.values())
    spread_ips = [ip for ip, c in fail_by_ip.items()
                  if 2 <= c <= 10 and ip != "unknown"]

    if total >= 50 and len(spread_ips) >= 5:
        return [{
            "rule": "credential_stuffing", "ip": "multiple",
            "severity": "HIGH",
            "description": f"Credential stuffing: {total} failures "
                           f"across {len(spread_ips)} IPs",
            "timestamp": None, "message": "",
        }]
    return []


def rule_c2_ports(entries):
    C2 = {4444, 4445, 1234, 5555, 6666, 7777, 8888,
          9999, 31337, 12345, 54321, 2222, 1337}
    alerts, seen = [], set()
    for e in entries:
        port = e.get("dst_port", 0)
        ip   = _best_ip(e)
        if port in C2 and (ip, port) not in seen:
            alerts.append(_alert("suspicious_port", ip, "HIGH",
                                  f"Known C2/malware port {port}", e))
            seen.add((ip, port))
    return alerts


def rule_json_threats(entries):
    ERR_LEVELS = ("ERROR", "CRITICAL", "FATAL", "ALERT")
    alerts, seen = [], set()
    for e in entries:
        if e.get("format") != "json":
            continue
        ip    = _best_ip(e)
        level = e.get("level", "").upper()
        msg   = e.get("message", "").lower()
        if level in ERR_LEVELS and (ip, "json_err") not in seen:
            if any(kw in msg for kw in ("attack", "inject", "exploit",
                                         "overflow", "fail", "deny", "block")):
                alerts.append(_alert("json_threat", ip, "HIGH",
                                      f"JSON log threat event: {level}", e))
                seen.add((ip, "json_err"))
    return alerts


def rule_abuseipdb(entries):
    if not _ABUSEIPDB_KEY:
        return []
    checked, alerts = set(), []
    for e in entries:
        ip = _best_ip(e)
        if ip in checked or ip == "unknown":
            continue
        checked.add(ip)
        data = _check_abuseipdb(ip)
        if data.get("abuse_score", 0) >= 50:
            sev = "CRITICAL" if data["abuse_score"] >= 80 else "HIGH"
            alerts.append(_alert("known_bad_ip", ip, sev,
                f"AbuseIPDB score {data['abuse_score']}%, "
                f"{data['abuse_reports']} reports, country={data.get('country','?')}", e))
    return alerts


_ALL_RULES = [
    rule_brute_force,
    rule_port_scan,
    rule_sql_injection,
    rule_xss,
    rule_directory_traversal,
    rule_scanner_tool,
    rule_off_hours_admin,
    rule_http_errors,
    rule_log4shell,
    rule_credential_stuffing,
    rule_c2_ports,
    rule_json_threats,
    rule_abuseipdb,
]


def run_rule_engine(normalized):
    all_alerts = []
    for fn in _ALL_RULES:
        try:
            all_alerts.extend(fn(normalized))
        except Exception as ex:
            print(f"[rule_engine] {fn.__name__} error: {ex}")
    return all_alerts
