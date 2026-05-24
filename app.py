import streamlit as st
import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
import tempfile
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

# Make sure these imports are correct
from src.parser.log_parser import parse_file, parse_line
from src.parser.normalizer import normalize_batch
from src.features.engineer import build_feature_matrix
from src.models.isolation_forest import IsolationForestDetector
from src.models.lof import LOFDetector
from src.models.rule_engine import run_rule_engine
from src.scorer.risk_scorer import compute_risk_scores, compute_summary
from src.report.pdf_export import generate_pdf


st.set_page_config(
    page_title = "Log Anomaly Detector",
    page_icon  = "🛡️",
    layout     = "wide",           # use full screen width
    initial_sidebar_state = "expanded",
)


st.markdown("""
<style>
    /* Main header styling */
    .main-header {
        background: linear-gradient(135deg, #1A3C5E 0%, #2E6DA4 100%);
        padding: 20px 30px;
        border-radius: 10px;
        margin-bottom: 20px;
        color: white;
    }
    .main-header h1 { color: white; margin: 0; font-size: 2rem; }
    .main-header p  { color: #B0C4DE; margin: 5px 0 0 0; }

    /* Severity badge colors */
    .badge-critical { background:#D32F2F; color:white; padding:2px 10px;
                      border-radius:12px; font-weight:bold; font-size:12px; }
    .badge-high     { background:#F57C00; color:white; padding:2px 10px;
                      border-radius:12px; font-weight:bold; font-size:12px; }
    .badge-medium   { background:#F9A825; color:white; padding:2px 10px;
                      border-radius:12px; font-weight:bold; font-size:12px; }
    .badge-low      { background:#388E3C; color:white; padding:2px 10px;
                      border-radius:12px; font-weight:bold; font-size:12px; }

    /* Metric card styling */
    div[data-testid="metric-container"] {
        background: #F8FAFC;
        border: 1px solid #E2E8F0;
        border-radius: 8px;
        padding: 10px;
    }

    /* Table styling */
    .dataframe { font-size: 12px !important; }
</style>
""", unsafe_allow_html=True)



def generate_demo_logs() -> str:
    
    lines = []

    # Apache logs — normal traffic
    for i in range(50):
        lines.append(
            f'192.168.1.{i % 20 + 1} - - [12/Mar/2026:10:{i:02d}:00 +0000] '
            f'"GET /index.html HTTP/1.1" 200 {500 + i * 10}'
        )

    # Apache — brute force attacker hitting /login
    for i in range(30):
        lines.append(
            f'45.33.32.156 - - [12/Mar/2026:03:15:{i:02d} +0000] '
            f'"POST /login HTTP/1.1" 401 128'
        )

    # Apache — SQL injection attempt
    lines.append(
        '203.0.113.99 - - [12/Mar/2026:14:00:00 +0000] '
        '"GET /search?q=1+UNION+SELECT+password+FROM+users HTTP/1.1" 500 0'
    )

    # Apache — scanner tool
    lines.append(
        '198.51.100.5 - - [12/Mar/2026:09:00:00 +0000] '
        '"GET / HTTP/1.1" 200 1024 "-" "Nikto/2.1.6"'
    )

    # Apache — directory traversal
    lines.append(
        '10.0.0.55 - - [12/Mar/2026:02:00:00 +0000] '
        '"GET /images/../../../etc/passwd HTTP/1.1" 404 0'
    )

    # Apache — sensitive path at 3AM
    lines.append(
        '172.16.0.77 - - [12/Mar/2026:03:30:00 +0000] '
        '"GET /admin HTTP/1.1" 401 0'
    )

    # Auth.log — SSH brute force
    for i in range(20):
        lines.append(
            f'Mar 12 03:15:{i:02d} server sshd[1234]: '
            f'Failed password for root from 45.33.32.156 port 22'
        )

    # Auth.log — normal login
    lines.append(
        'Mar 12 09:00:00 server sshd[5678]: '
        'Accepted password for john from 192.168.1.5 port 22'
    )

    # Syslog
    lines.append('Mar 12 10:00:00 myserver cron[1234]: Job completed OK')
    lines.append('Mar 12 10:01:00 myserver kernel[0]: Out of memory condition')

    # JSON logs
    import json
    lines.append(json.dumps({
        "timestamp": "2026-03-12T14:30:00",
        "level": "ERROR", "ip": "5.5.5.5",
        "message": "Authentication failed"
    }))

    # Write to temp file
    tmp = tempfile.NamedTemporaryFile(
        mode="w", suffix=".log", delete=False
    )
    tmp.write("\n".join(lines))
    tmp.close()
    return tmp.name


@st.cache_data
def run_analysis(filepath: str, fmt: str = "auto"):
    raw_entries = parse_file(filepath, fmt)
    if not raw_entries:
        return None

    # ── Step 2: Normalize ─────────────────────────────────────────
    normalized = normalize_batch(raw_entries)
    if not normalized:
        return None

    # ── Step 3: Feature Engineering ───────────────────────────────
    feature_df, ip_keys = build_feature_matrix(normalized)
    if feature_df.empty:
        return None

    # ── Step 4: ML Models ─────────────────────────────────────────
    if_detector  = IsolationForestDetector(contamination=0.1)
    lof_detector = LOFDetector(n_neighbors=min(10, len(ip_keys) - 1))

    if_results  = if_detector.fit_predict(feature_df, ip_keys)
    lof_results = lof_detector.fit_predict(feature_df, ip_keys)

    # ── Step 5: Rule Engine ───────────────────────────────────────
    rule_alerts = run_rule_engine(normalized)

    # ── Step 6: Risk Scoring ──────────────────────────────────────
    scored = compute_risk_scores(ip_keys, if_results, lof_results, rule_alerts)
    summary = compute_summary(scored)

    return {
        "total_entries":  len(raw_entries),
        "normalized":     normalized,
        "feature_df":     feature_df,
        "ip_keys":        ip_keys,
        "if_results":     if_results,
        "lof_results":    lof_results,
        "rule_alerts":    rule_alerts,
        "scored":         scored,
        "summary":        summary,
    }


def chart_severity_donut(summary: dict):
    
    labels = ["CRITICAL", "HIGH", "MEDIUM", "LOW"]
    values = [
        summary.get("critical_count", 0),
        summary.get("high_count",     0),
        summary.get("medium_count",   0),
        summary.get("low_count",      0),
    ]
    color_map = {
        "CRITICAL": "#D32F2F",
        "HIGH":     "#F57C00",
        "MEDIUM":   "#F9A825",
        "LOW":      "#388E3C",
    }

    fig = go.Figure(go.Pie(
        labels = labels,
        values = values,
        hole   = 0.5,             # donut hole size
        marker_colors = [color_map[l] for l in labels],
    ))
    fig.update_layout(
        title = "Threat Severity Distribution",
        height = 300,
        margin = dict(t=40, b=0, l=0, r=0),
        showlegend = True,
        legend = dict(orientation="h", y=-0.1),
    )
    return fig


def chart_top_ips(scored: list):
    
    top = sorted(scored, key=lambda x: x["total_score"], reverse=True)[:10]

    ips    = [r["ip"] for r in top]
    scores = [r["total_score"] for r in top]
    sevs   = [r["severity"] for r in top]

    color_map = {
        "CRITICAL": "#D32F2F",
        "HIGH":     "#F57C00",
        "MEDIUM":   "#F9A825",
        "LOW":      "#388E3C",
    }

    fig = px.bar(
        x          = scores,
        y          = ips,
        orientation = "h",
        color      = sevs,
        color_discrete_map = color_map,
        title      = "Top 10 IPs by Risk Score",
        labels     = {"x": "Risk Score", "y": "IP Address", "color": "Severity"},
    )
    fig.update_layout(
        height    = 350,
        yaxis     = dict(autorange="reversed"),  # highest score at top
        margin    = dict(t=40, b=20, l=0, r=0),
        showlegend = True,
    )
    return fig


def chart_rules_fired(summary: dict):
    
    rules_fired = summary.get("rules_fired", {})
    if not rules_fired:
        return None

    rules  = [r.replace("_", " ").title() for r in rules_fired.keys()]
    counts = list(rules_fired.values())

    fig = px.bar(
        x     = rules,
        y     = counts,
        title = "Security Rules Triggered",
        labels = {"x": "Rule", "y": "Count"},
        color  = counts,
        color_continuous_scale = "Reds",
    )
    fig.update_layout(
        height    = 300,
        margin    = dict(t=40, b=80, l=0, r=0),
        showlegend = False,
        xaxis_tickangle = -30,
    )
    return fig


def chart_hourly_activity(normalized: list):
    
    hours = [e.get("hour", -1) for e in normalized if e.get("hour", -1) >= 0]
    if not hours:
        return None

    hour_counts = pd.Series(hours).value_counts().sort_index()

    fig = px.bar(
        x     = hour_counts.index,
        y     = hour_counts.values,
        title = "Log Activity by Hour of Day",
        labels = {"x": "Hour (0-23)", "y": "Log Entries"},
    )

    # Highlight off-hours (0-6AM) in red
    fig.add_vrect(
        x0=0, x1=6,
        fillcolor="red", opacity=0.1,
        annotation_text="Off-Hours", annotation_position="top left"
    )
    fig.update_layout(
        height = 280,
        margin = dict(t=40, b=20, l=0, r=0),
    )
    return fig

def render_sidebar():
    
    st.sidebar.image("https://img.icons8.com/color/96/shield.png", width=60)
    st.sidebar.title("🛡️ Log Anomaly Detector")
    st.sidebar.markdown("---")

    mode = st.sidebar.radio(
        "Choose Mode",
        ["📂 Upload Log File", "🎯 Use Demo Logs"],
        help="Upload your own log file or try with sample data"
    )

    filepath = None
    fmt      = "auto"

    if mode == "📂 Upload Log File":
        uploaded = st.sidebar.file_uploader(
            "Upload a log file",
            type=["log", "txt", "json", "csv", "xml", "gz"],
            help="Supports Apache, Nginx, Syslog, Auth.log, Firewall, JSON, CSV, XML, Windows, .gz compressed"
        )
        if uploaded:
            tmp = tempfile.NamedTemporaryFile(
                mode="wb", suffix=".log", delete=False
            )
            tmp.write(uploaded.read())
            tmp.close()
            filepath = tmp.name

            fmt = st.sidebar.selectbox(
                "Log Format",
                ["auto", "apache", "apache_error", "nginx", "syslog", "auth", "firewall", "json", "csv", "xml", "windows", "plaintext"],
                help="Leave as 'auto' to let the tool detect the format"
            )

    else:  # Demo mode
        st.sidebar.info("Using built-in demo logs with simulated attacks.")
        if st.sidebar.button("🚀 Generate & Analyze Demo Logs"):
            filepath = generate_demo_logs()
            st.session_state["demo_path"] = filepath

        if "demo_path" in st.session_state:
            filepath = st.session_state["demo_path"]

    st.sidebar.markdown("---")
    st.sidebar.markdown("**About**")
    st.sidebar.markdown(
        "Detects anomalies using:\n"
        "- 🤖 Isolation Forest ML\n"
        "- 📊 Local Outlier Factor ML\n"
        "- 📋 10 Security Rules"
    )

    return filepath, fmt


def render_dashboard(results: dict, log_filename: str):
    
    summary = results["summary"]
    scored  = results["scored"]

    # ── Header ────────────────────────────────────────────────────
    st.markdown(f"""
    <div class="main-header">
        <h1>🛡️ Log Anomaly Detector</h1>
        <p>Analysis complete for: <b>{log_filename}</b> —
           {results['total_entries']:,} log entries processed</p>
    </div>
    """, unsafe_allow_html=True)

    # ── KPI Metrics Row ───────────────────────────────────────────
    # st.columns creates a row of N equal-width columns
    col1, col2, col3, col4, col5 = st.columns(5)
    col1.metric("📋 Total Entries",  f"{results['total_entries']:,}")
    col2.metric("🌐 Unique IPs",      f"{summary['total_ips']}")
    col3.metric("🔴 Critical",        f"{summary['critical_count']}",
                delta=None if summary['critical_count'] == 0 else "⚠️")
    col4.metric("🟠 High",            f"{summary['high_count']}")
    col5.metric("🚨 Rules Fired",
                f"{sum(summary['rules_fired'].values())}")

    st.markdown("---")

    # ── Tabs ──────────────────────────────────────────────────────
    tab1, tab2, tab3, tab4 = st.tabs([
        "📊 Overview", "🚨 Threats", "📋 Raw Data", "📄 Download Report"
    ])

    # ── TAB 1: OVERVIEW ───────────────────────────────────────────
    with tab1:
        col_left, col_right = st.columns(2)

        with col_left:
            # Severity donut chart
            st.plotly_chart(
                chart_severity_donut(summary),
                use_container_width=True
            )

        with col_right:
            # Rules fired bar chart
            fig_rules = chart_rules_fired(summary)
            if fig_rules:
                st.plotly_chart(fig_rules, use_container_width=True)
            else:
                st.info("No security rules were triggered.")

        # Hourly activity chart (full width)
        fig_hours = chart_hourly_activity(results["normalized"])
        if fig_hours:
            st.plotly_chart(fig_hours, use_container_width=True)

        # Top IPs chart (full width)
        if scored:
            st.plotly_chart(
                chart_top_ips(scored),
                use_container_width=True
            )

    # ── TAB 2: THREATS ────────────────────────────────────────────
    with tab2:
        # Filter controls
        sev_filter = st.multiselect(
            "Filter by Severity",
            ["CRITICAL", "HIGH", "MEDIUM", "LOW"],
            default=["CRITICAL", "HIGH", "MEDIUM"],
        )

        # Filter scored results
        filtered = [r for r in scored if r["severity"] in sev_filter]

        if not filtered:
            st.info("No threats match the selected severity filters.")
        else:
            st.markdown(f"**Showing {len(filtered)} IP(s)**")

            # Build display DataFrame
            rows = []
            for r in filtered:
                rows.append({
                    "Severity":    r["severity"],
                    "IP Address":  r["ip"],
                    "Risk Score":  r["total_score"],
                    "Rules Fired": ", ".join(r["rule_hits"]) or "None",
                    "IF Result":   r["if_severity"],
                    "LOF Result":  r["lof_severity"],
                    "Action":      r["recommendation"][:60],
                })

            df_threats = pd.DataFrame(rows)

            # Color-code rows by severity using pandas Styler
            def color_severity(val):
                colors_map = {
                    "CRITICAL": "background-color: #FFEBEE; color: #D32F2F; font-weight: bold",
                    "HIGH":     "background-color: #FFF3E0; color: #F57C00; font-weight: bold",
                    "MEDIUM":   "background-color: #FFFDE7; color: #F9A825",
                    "LOW":      "background-color: #E8F5E9; color: #388E3C",
                }
                return colors_map.get(val, "")

            styled = df_threats.style.map(
                color_severity, subset=["Severity"]
            )
            st.dataframe(styled, use_container_width=True, height=400)

            # Detail expander for each threat
            st.markdown("### Detailed Findings")
            for r in filtered[:10]:
                sev_emoji = {"CRITICAL":"🔴","HIGH":"🟠","MEDIUM":"🟡","LOW":"🟢"}
                with st.expander(
                    f"{sev_emoji.get(r['severity'],'⚪')} "
                    f"{r['ip']}  —  {r['severity']}  "
                    f"(Score: {r['total_score']})"
                ):
                    col_a, col_b = st.columns(2)
                    with col_a:
                        st.markdown(f"**Risk Score:** {r['total_score']}")
                        st.markdown(f"**IF Severity:** {r['if_severity']}")
                        st.markdown(f"**LOF Severity:** {r['lof_severity']}")
                    with col_b:
                        st.markdown(f"**Rules:** {', '.join(r['rule_hits']) or 'None'}")
                        st.markdown(f"**Description:** {r['description']}")

                    st.warning(f"🔧 **Recommended Action:** {r['recommendation']}")

                    # Show rule alerts
                    if r.get("rule_alerts"):
                        st.markdown("**Rule Evidence:**")
                        for alert in r["rule_alerts"]:
                            st.markdown(
                                f"- `{alert['rule']}` ({alert['severity']}): "
                                f"{alert['description']}"
                            )

    # ── TAB 3: RAW DATA ───────────────────────────────────────────
    with tab3:
        st.markdown("### All Log Entries (Normalized)")

        # Build a displayable DataFrame from normalized entries
        display_cols = ["format", "ip_str", "timestamp",
                        "hour", "status", "path", "event_type", "message"]
        rows = []
        for e in results["normalized"][:500]:   # show max 500 rows
            row = {col: e.get(col, "-") for col in display_cols}
            rows.append(row)

        df_raw = pd.DataFrame(rows)
        # Drop columns that are all "-"
        df_raw = df_raw.loc[:, (df_raw != "-").any(axis=0)]

        st.dataframe(df_raw, use_container_width=True, height=400)
        st.caption(f"Showing first 500 of {results['total_entries']} entries")

    # ── TAB 4: DOWNLOAD REPORT ────────────────────────────────────
    with tab4:
        st.markdown("### 📄 Download Security Report")
        st.markdown(
            "Generate a professional PDF report with all findings, "
            "threat details, and recommendations."
        )

        if st.button("🔄 Generate PDF Report", type="primary"):
            with st.spinner("Generating PDF report..."):
                pdf_bytes = generate_pdf(
                    scored_results = scored,
                    summary        = summary,
                    log_file       = log_filename,
                    total_entries  = results["total_entries"],
                )

            st.success("✅ PDF report ready!")
            st.download_button(
                label     = "📥 Download PDF Report",
                data      = pdf_bytes,
                file_name = "log_anomaly_report.pdf",
                mime      = "application/pdf",
            )

        # Also show summary stats
        st.markdown("---")
        st.markdown("### Report Preview")

        col1, col2 = st.columns(2)
        with col1:
            st.markdown("**Threat Summary**")
            summary_data = {
                "Severity": ["CRITICAL", "HIGH", "MEDIUM", "LOW"],
                "Count": [
                    summary["critical_count"],
                    summary["high_count"],
                    summary["medium_count"],
                    summary["low_count"],
                ]
            }
            st.dataframe(pd.DataFrame(summary_data), hide_index=True)

        with col2:
            if summary["rules_fired"]:
                st.markdown("**Rules Triggered**")
                rules_df = pd.DataFrame([
                    {"Rule": k.replace("_"," ").title(), "Count": v}
                    for k, v in summary["rules_fired"].items()
                ])
                st.dataframe(rules_df, hide_index=True)


# =============================================================
# SECTION 8 — MAIN APP ENTRY POINT
# =============================================================

def main():
    """
    Main app function — Streamlit runs this from top to bottom
    every time the user interacts with any widget.
    """

    # Render sidebar and get file path
    filepath, fmt = render_sidebar()

    # If no file selected yet — show welcome screen
    if filepath is None:
        st.markdown("""
        <div class="main-header">
            <h1>🛡️ Log Anomaly Detector</h1>
            <p>Cybersecurity Log Analysis — Powered by ML + Rule Engine</p>
        </div>
        """, unsafe_allow_html=True)

        st.info(
            "👈 **Get started:** Upload a log file or click "
            "**'Generate & Analyze Demo Logs'** in the sidebar."
        )

        # Show feature cards
        col1, col2, col3 = st.columns(3)
        with col1:
            st.markdown("""
            **🔍 Supported Formats**
            - Apache access & error logs
            - Nginx access logs
            - Syslog / Auth.log / SSH
            - Firewall / iptables
            - JSON / JSON Lines
            - CSV log exports
            - Windows Event XML
            - .gz compressed files
            - Mixed format files
            """)
        with col2:
            st.markdown("""
            **🤖 Detection Methods**
            - Isolation Forest ML
            - Local Outlier Factor ML
            - 10 Security Rules
            - Risk Score Combiner
            """)
        with col3:
            st.markdown("""
            **🚨 Threats Detected**
            - Brute Force Login
            - Port Scanning
            - SQL Injection
            - Directory Traversal
            - Scanner Tools
            - Off-Hours Access
            - And 4 more...
            """)
        return

    # Run analysis with loading spinner
    log_filename = os.path.basename(filepath)
    with st.spinner(f"Analyzing {log_filename}..."):
        results = run_analysis(filepath, fmt)

    if results is None:
        st.error(
            "❌ Could not parse the log file. "
            "Please check the format and try again."
        )
        return

    # Render the full dashboard
    render_dashboard(results, log_filename)


# Entry point
if __name__ == "__main__":
    main()
