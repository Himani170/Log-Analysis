import numpy as np
import pandas as pd
from sklearn.neighbors import LocalOutlierFactor
from sklearn.preprocessing import StandardScaler
from typing import List, Dict, Any, Optional

DEFAULT_N_NEIGHBORS = 10


LOF_THRESHOLD = 1.5


MIN_SAMPLES = 5


SELECTED_FEATURES = [
    "total_requests",
    "error_rate",
    "auth_failure_rate",
    "auth_failure_count",
    "failed_logins",
    "login_failure_rate",
    "path_diversity",
    "unique_paths",
    "unique_dst_ports",
    "mean_hour",
    "off_hours_ratio",
    "mean_response_size",
    "max_response_size",
    "dropped_packets",
    "drop_rate",
    "hits_sensitive_path",
    "has_sqli_pattern",
    "is_scanner_agent",
    "is_root_attempt",
    "is_off_hours",
]


def lof_score_to_severity(lof_score: float) -> str:
    
    if lof_score >= 3.0:
        return "CRITICAL"
    elif lof_score >= 2.0:
        return "HIGH"
    elif lof_score >= 1.5:
        return "MEDIUM"
    else:
        return "LOW"


class LOFDetector:
   

    def __init__(self,
                 n_neighbors: int   = DEFAULT_N_NEIGHBORS,
                 threshold:   float = LOF_THRESHOLD):
       
        self.n_neighbors = n_neighbors
        self.threshold   = threshold

        
        self.model = LocalOutlierFactor(
            n_neighbors    = n_neighbors,
            contamination  = "auto",   # let the algorithm decide threshold
            novelty        = False,    # outlier detection mode
        )

       
        self.scaler = StandardScaler()

        # Will store which feature columns were used
        self.feature_columns: List[str] = []


    def _prepare_features(self, df: pd.DataFrame) -> np.ndarray:
        
        
        X = pd.DataFrame()

        for feat in SELECTED_FEATURES:
            if feat in df.columns:
                X[feat] = df[feat].values
            else:
               
                X[feat] = 0.0

       
        X = X.replace([np.inf, -np.inf], 0).fillna(0)

        # Store column names for reference
        self.feature_columns = list(X.columns)

        return X.values


    def fit_predict(self,
                    df: pd.DataFrame,
                    ip_keys: List[str]) -> List[Dict[str, Any]]:
        
        if df.empty:
            return []

        n_samples = len(df)

       
        if n_samples < MIN_SAMPLES:
            print(f"  [LOF] Warning: only {n_samples} samples "
                  f"(need at least {MIN_SAMPLES}). "
                  f"Returning LOW severity for all entries.")
            return [
                {
                    "ip":           ip,
                    "lof_score":    1.0,
                    "lof_label":    1,
                    "lof_anomaly":  False,
                    "lof_severity": "LOW",
                }
                for ip in ip_keys
            ]

        # ── Adjust n_neighbors if dataset is small ─────────────────
        # n_neighbors must be less than n_samples.
        # Example: if we only have 8 IPs, use n_neighbors=7
        effective_k = min(self.n_neighbors, n_samples - 1)
        if effective_k != self.n_neighbors:
            print(f"  [LOF] Adjusting n_neighbors from "
                  f"{self.n_neighbors} to {effective_k} "
                  f"(only {n_samples} samples)")
            # Create a new model with adjusted k
            self.model = LocalOutlierFactor(
                n_neighbors   = effective_k,
                contamination = "auto",
                novelty       = False,
            )

        # ── Prepare and scale features ─────────────────────────────
        X = self._prepare_features(df)

        # Fit scaler on this data and transform it
        # (LOF always sees all data at once, so fit+transform together)
        X_scaled = self.scaler.fit_transform(X)

        # ── Run LOF ────────────────────────────────────────────────
        # fit_predict() trains the model AND returns labels in one call
        # Returns array of: +1 (normal) or -1 (anomaly)
        labels = self.model.fit_predict(X_scaled)

       
        raw_scores    = self.model.negative_outlier_factor_
        flipped_scores = -raw_scores   # flip sign: more positive = more anomalous

        print(f"  [LOF] Scored {n_samples} samples "
              f"with k={effective_k} neighbors")

        # ── Build result list ──────────────────────────────────────
        results = []
        for ip, score, label in zip(ip_keys, flipped_scores, labels):

            # Check against our threshold
            is_anomaly = bool(score > self.threshold)

            # Get severity based on LOF score magnitude
            severity = lof_score_to_severity(score) if is_anomaly else "LOW"

            results.append({
                "ip":           ip,
                "lof_score":    float(round(score, 4)),
                "lof_label":    int(label),
                "lof_anomaly":  is_anomaly,
                "lof_severity": severity,
            })

        return results


def run_lof(df: pd.DataFrame,
            ip_keys: List[str],
            n_neighbors: int = DEFAULT_N_NEIGHBORS) -> List[Dict[str, Any]]:
   
    detector = LOFDetector(n_neighbors=n_neighbors)
    return detector.fit_predict(df, ip_keys)


if __name__ == "__main__":
    import sys, os
    sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", ".."))

    from src.parser.log_parser       import parse_line
    from src.parser.normalizer       import normalize_entry as normalize
    from src.features.engineer       import build_feature_matrix
    from src.models.isolation_forest import IsolationForestDetector

    print("=" * 65)
    print("  lof.py - LOF vs Isolation Forest Comparison Test")
    print("=" * 65)
    print()
    print("  Scenario:")
    print("  - 45.33.32.156  : ATTACKER  (20 failed SSH logins at 3AM)")
    print("  - 192.168.1.5   : NORMAL    (3 successful logins at 10AM)")
    print("  - 10.0.0.10     : NORMAL    (5 successful logins at 9AM)")
    print("  - 172.16.0.50   : NORMAL    (2 successful logins at 11AM)")
    print("  - 203.0.113.99  : SUBTLE    (8 failed logins at 2AM)")
    print("    ^ LOF should catch this, IF might miss it")
    print()

    raw_lines = []

    # Obvious attacker (should be caught by both)
    for i in range(20):
        raw_lines.append((
            f'Mar 12 03:15:{i:02d} server sshd[1]: '
            f'Failed password for root from 45.33.32.156 port 22',
            "auth"
        ))

    # Normal users
    for i in range(3):
        raw_lines.append((
            f'Mar 12 10:30:{i:02d} server sshd[2]: '
            f'Accepted password for john from 192.168.1.5 port 22',
            "auth"
        ))
    for i in range(5):
        raw_lines.append((
            f'Mar 12 09:15:{i:02d} server sshd[3]: '
            f'Accepted password for alice from 10.0.0.10 port 22',
            "auth"
        ))
    for i in range(2):
        raw_lines.append((
            f'Mar 12 11:00:{i:02d} server sshd[4]: '
            f'Accepted password for bob from 172.16.0.50 port 22',
            "auth"
        ))

    # Subtle attacker — fewer attempts, but still suspicious at 2AM
    for i in range(8):
        raw_lines.append((
            f'Mar 12 02:45:{i:02d} server sshd[5]: '
            f'Failed password for admin from 203.0.113.99 port 22',
            "auth"
        ))

    # Parse, normalize, and build features
    entries = []
    for raw, fmt in raw_lines:
        parsed = parse_line(raw, fmt)
        if parsed:
            norm = normalize(parsed)
            if norm:
                entries.append(norm)

    df, ip_keys = build_feature_matrix(entries)

    # Run both models
    lof_results = run_lof(df, ip_keys)
    if_detector = IsolationForestDetector(contamination=0.3)
    if_results  = if_detector.fit_predict(df, ip_keys)

    # Build comparison table
    if_map = {r["ip"]: r for r in if_results}

    print(f"  {'IP':<18} {'LOF Score':>10} {'LOF':>8}  "
          f"{'IF Score':>10} {'IF':>8}")
    print(f"  {'-'*18} {'-'*10} {'-'*8}  {'-'*10} {'-'*8}")

    for r in lof_results:
        ip       = r["ip"]
        if_r     = if_map.get(ip, {})
        lof_flag = "*** ALERT" if r["lof_anomaly"]  else "normal"
        if_flag  = "*** ALERT" if if_r.get("if_anomaly") else "normal"
        print(f"  {ip:<18} {r['lof_score']:>10.4f} {lof_flag:>8}  "
              f"{if_r.get('if_score', 0):>10.4f} {if_flag:>8}")

    print()
    print("  KEY INSIGHT:")
    print("  LOF compares each IP to its local peers.")
    print("  The subtle attacker (203.0.113.99) may be caught")
    print("  by LOF even if Isolation Forest misses it,")
    print("  because 8 failures at 2AM is very different from")
    print("  its neighbors who all succeed during business hours.")
    print("=" * 65)
