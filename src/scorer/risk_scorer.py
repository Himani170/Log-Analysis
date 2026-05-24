from typing import List, Dict, Any, Optional
from collections import defaultdict

RULE_WEIGHTS = {
    "CRITICAL": 40,
    "HIGH":     30,
    "MEDIUM":   20,
    "LOW":      10,
}

# Points awarded per ML model severity
ML_WEIGHTS = {
    "CRITICAL": 25,
    "HIGH":     20,
    "MEDIUM":   10,
    "LOW":       0,
}

# Final score → severity thresholds
SCORE_THRESHOLDS = {
    "CRITICAL": 76,
    "HIGH":     51,
    "MEDIUM":   26,
    "LOW":       0,
}


# =============================================================
# SECTION 2 — HELPER FUNCTIONS
# =============================================================

def score_to_severity(total_score: int) -> str:
    
    if total_score >= SCORE_THRESHOLDS["CRITICAL"]:
        return "CRITICAL"
    elif total_score >= SCORE_THRESHOLDS["HIGH"]:
        return "HIGH"
    elif total_score >= SCORE_THRESHOLDS["MEDIUM"]:
        return "MEDIUM"
    else:
        return "LOW"


def severity_to_emoji(severity: str) -> str:
    """Map severity string to a display emoji."""
    return {
        "CRITICAL": "🔴",
        "HIGH":     "🟠",
        "MEDIUM":   "🟡",
        "LOW":      "🟢",
    }.get(severity, "⚪")


def compute_risk_scores(
    ip_keys:    List[str],
    if_results: List[Dict[str, Any]],
    lof_results: List[Dict[str, Any]],
    rule_alerts: List[Dict[str, Any]],
) -> List[Dict[str, Any]]:
    

    
    if_map  = {r["ip"]: r for r in if_results}
    lof_map = {r["ip"]: r for r in lof_results}

    # Group rule alerts by IP: ip → list of alerts
    rule_map = defaultdict(list)
    for alert in rule_alerts:
        rule_map[alert["ip"]].append(alert)

    # ── Score each IP ─────────────────────────────────────────────
    scored_results = []

    for ip in ip_keys:
        total_score = 0
        contributing_factors = []   # human-readable explanation

        # ── Add Isolation Forest score ────────────────────────────
        if_result   = if_map.get(ip, {})
        if_severity = if_result.get("if_severity", "LOW")
        if_score    = if_result.get("if_score", 0.0)
        if_points   = ML_WEIGHTS.get(if_severity, 0)

        total_score += if_points
        if if_points > 0:
            contributing_factors.append(
                f"IsolationForest({if_severity})+{if_points}pts"
            )

        # ── Add LOF score ─────────────────────────────────────────
        lof_result   = lof_map.get(ip, {})
        lof_severity = lof_result.get("lof_severity", "LOW")
        lof_score    = lof_result.get("lof_score", 1.0)
        lof_points   = ML_WEIGHTS.get(lof_severity, 0)

        total_score += lof_points
        if lof_points > 0:
            contributing_factors.append(
                f"LOF({lof_severity})+{lof_points}pts"
            )

        # ── Add Rule Engine hits ──────────────────────────────────
        ip_alerts  = rule_map.get(ip, [])
        rule_names = []
        rule_total_points = 0

        for alert in ip_alerts:
            rule_sev    = alert.get("severity", "LOW")
            rule_pts    = RULE_WEIGHTS.get(rule_sev, 0)
            total_score += rule_pts
            rule_total_points += rule_pts
            rule_names.append(alert["rule"])
            contributing_factors.append(
                f"{alert['rule']}({rule_sev})+{rule_pts}pts"
            )

        # ── Compute final severity ────────────────────────────────
        final_severity = score_to_severity(total_score)

        # ── Generate human-readable description ───────────────────
        if rule_names:
            description = f"Rules fired: {', '.join(rule_names)}"
            if if_severity not in ("LOW",) or lof_severity not in ("LOW",):
                description += f" + ML anomaly detected"
        elif if_severity != "LOW" or lof_severity != "LOW":
            description = f"ML anomaly: IF={if_severity}, LOF={lof_severity}"
        else:
            description = "No significant threats detected"

        # ── Generate recommendation ───────────────────────────────
        recommendation = _get_recommendation(
            final_severity, rule_names, if_severity, lof_severity
        )

        scored_results.append({
            "ip":               ip,
            "total_score":      total_score,
            "severity":         final_severity,
            "emoji":            severity_to_emoji(final_severity),
            "if_severity":      if_severity,
            "if_score":         round(float(if_score), 4),
            "lof_severity":     lof_severity,
            "lof_score":        round(float(lof_score), 4),
            "rule_hits":        rule_names,
            "rule_count":       len(rule_names),
            "rule_alerts":      ip_alerts,
            "contributing":     contributing_factors,
            "description":      description,
            "recommendation":   recommendation,
        })

    # Sort by total score descending (most dangerous first)
    scored_results.sort(key=lambda x: x["total_score"], reverse=True)

    return scored_results


def _get_recommendation(severity:     str,
                         rule_names:   List[str],
                         if_severity:  str,
                         lof_severity: str) -> str:
    """
    Generate a human-readable action recommendation.

    Based on severity and what rules fired, we suggest
    what the security team should do next.
    """
    # Rule-specific recommendations take priority
    if "brute_force" in rule_names or "root_login_attempt" in rule_names:
        return "Block IP immediately. Check for successful logins from this IP."

    if "sql_injection" in rule_names:
        return "Block IP. Review database logs for successful injection. Patch vulnerable endpoints."

    if "directory_traversal" in rule_names:
        return "Block IP. Audit web server configuration and file permissions."

    if "port_scan" in rule_names:
        return "Block IP at firewall. Review which services are exposed to internet."

    if "scanner_tool" in rule_names:
        return "Block IP. Review server for any vulnerabilities found by the scanner."

    if "firewall_storm" in rule_names:
        return "Implement rate limiting. Consider IP reputation block list."

    # Severity-based fallback recommendations
    if severity == "CRITICAL":
        return "Immediate investigation required. Consider blocking this IP."
    elif severity == "HIGH":
        return "Investigate this IP. Review associated log entries carefully."
    elif severity == "MEDIUM":
        return "Monitor this IP. Flag for review if activity continues."
    else:
        return "No action required. Continue monitoring."


# =============================================================
# SECTION 4 — SUMMARY STATS
# Produces summary numbers for the dashboard and PDF report.
# =============================================================

def compute_summary(scored_results: List[Dict[str, Any]]) -> Dict[str, Any]:
    """
    Compute summary statistics from scored results.

    Used by:
        - app.py (dashboard header metrics)
        - pdf_export.py (report executive summary)

    Returns:
        {
            "total_ips":      25,
            "critical_count": 2,
            "high_count":     5,
            "medium_count":   8,
            "low_count":      10,
            "top_threats":    [list of highest-scored IPs],
            "rules_fired":    {"brute_force": 3, "sql_injection": 1, ...}
        }
    """
    counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
    rules_fired = defaultdict(int)

    for r in scored_results:
        sev = r.get("severity", "LOW")
        counts[sev] = counts.get(sev, 0) + 1
        for rule in r.get("rule_hits", []):
            rules_fired[rule] += 1

    return {
        "total_ips":      len(scored_results),
        "critical_count": counts["CRITICAL"],
        "high_count":     counts["HIGH"],
        "medium_count":   counts["MEDIUM"],
        "low_count":      counts["LOW"],
        "top_threats":    scored_results[:5],   # top 5 most dangerous
        "rules_fired":    dict(rules_fired),
    }


# =============================================================
# SECTION 5 — QUICK TEST
# =============================================================

if __name__ == "__main__":
    # Simulate results from all three detectors
    ip_keys = ["45.33.32.156", "192.168.1.5", "203.0.113.99"]

    # Simulated IF results
    if_results = [
        {"ip": "45.33.32.156", "if_severity": "HIGH",   "if_score": -0.45},
        {"ip": "192.168.1.5",  "if_severity": "LOW",    "if_score": -0.05},
        {"ip": "203.0.113.99", "if_severity": "MEDIUM", "if_score": -0.22},
    ]

    # Simulated LOF results
    lof_results = [
        {"ip": "45.33.32.156", "lof_severity": "CRITICAL", "lof_score": 3.5},
        {"ip": "192.168.1.5",  "lof_severity": "LOW",      "lof_score": 1.1},
        {"ip": "203.0.113.99", "lof_severity": "MEDIUM",   "lof_score": 1.7},
    ]

    # Simulated rule alerts
    rule_alerts = [
        {"ip": "45.33.32.156", "rule": "brute_force",        "severity": "CRITICAL"},
        {"ip": "45.33.32.156", "rule": "root_login_attempt",  "severity": "HIGH"},
        {"ip": "203.0.113.99", "rule": "off_hours_admin",     "severity": "MEDIUM"},
    ]

    results = compute_risk_scores(ip_keys, if_results, lof_results, rule_alerts)
    summary = compute_summary(results)

    print("=" * 65)
    print("  risk_scorer.py - Test Run")
    print("=" * 65)
    print()
    for r in results:
        print(f"  {r['emoji']} {r['ip']:<18} Score: {r['total_score']:>4} pts "
              f"→ {r['severity']:<8}")
        print(f"     Contributing: {' | '.join(r['contributing'])}")
        print(f"     Action: {r['recommendation']}")
        print()

    print(f"  Summary: CRITICAL={summary['critical_count']} "
          f"HIGH={summary['high_count']} "
          f"MEDIUM={summary['medium_count']} "
          f"LOW={summary['low_count']}")
    print("=" * 65)
