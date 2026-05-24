"""
isolation_forest.py — Isolation Forest anomaly detector.

FIX: Returns dicts with keys 'if_severity' and 'if_score'
     to match what risk_scorer.py expects.
"""

import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import StandardScaler


class IsolationForestDetector:

    def __init__(self, contamination=0.1, random_state=42):
        self.contamination = contamination
        self.random_state  = 42

    def _dynamic_contamination(self, n):
        if n < 5:   return 0.5
        if n < 15:  return 0.4
        if n < 50:  return 0.3
        if n < 200: return 0.2
        return max(self.contamination, 0.05)

    def fit_predict(self, feature_df, ip_keys):
        """
        Returns list of dicts:
          {ip, label, if_score, if_severity}
        Keys match risk_scorer.py expectations.
        """
        results = []
        if feature_df.empty or not ip_keys:
            return results

        X = feature_df.values.astype(float)

        # All identical rows → all NORMAL
        if np.all(X == X[0]):
            return [{"ip": ip, "label": "NORMAL",
                     "if_score": 0.0, "if_severity": "LOW"} for ip in ip_keys]

        cont = self._dynamic_contamination(len(ip_keys))

        try:
            Xs = StandardScaler().fit_transform(X)
        except Exception:
            Xs = X

        model = IsolationForest(
            contamination=cont,
            n_estimators=100,
            random_state=42,
            n_jobs=-1,
        )
        try:
            labels = model.fit_predict(Xs)
            scores = model.score_samples(Xs)
        except Exception:
            return [{"ip": ip, "label": "NORMAL",
                     "if_score": 0.0, "if_severity": "LOW"} for ip in ip_keys]

        s_min, s_max = scores.min(), scores.max()
        span = (s_max - s_min) if s_max != s_min else 1.0
        norm = (s_max - scores) / span * 100   # 100 = most anomalous

        for i, ip in enumerate(ip_keys):
            is_anom = labels[i] == -1
            ns = float(norm[i])
            if is_anom:
                sev = "CRITICAL" if ns >= 80 else "HIGH" if ns >= 60 else "MEDIUM"
            else:
                sev = "LOW"
            results.append({
                "ip":          ip,
                "label":       "ANOMALY" if is_anom else "NORMAL",
                "if_score":    round(ns, 2),   # ← key is if_score
                "if_severity": sev,             # ← key is if_severity
            })

        return results
