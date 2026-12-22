import numpy as np
from sklearn.ensemble import IsolationForest
from typing import Dict, Any, List


class ThreatAnomalyDetector:
    """IsolationForest-based network anomaly detector with feature attribution."""

    HIGH_RISK_PORTS = {22, 23, 3389, 445, 1433, 3306, 5432, 6379}

    def __init__(self, seed: int = 42):
        rng = np.random.default_rng(seed)
        # Synthetic normal traffic: [packet_size, duration_ms, failed_logins, port_risk]
        n_normal = 500
        packet_size = rng.normal(520, 180, n_normal).clip(64, 1200)
        duration_ms = rng.normal(280, 140, n_normal).clip(10, 1000)
        failed_logins = rng.poisson(0.3, n_normal)
        port_risk = rng.choice([0.1, 0.2, 0.3], n_normal, p=[0.6, 0.3, 0.1])

        X_train = np.column_stack([packet_size, duration_ms, failed_logins, port_risk])
        self.means = X_train.mean(axis=0)
        self.stds = X_train.std(axis=0) + 1e-6

        self.model = IsolationForest(
            n_estimators=120,
            contamination=0.06,
            random_state=seed,
        )
        self.model.fit(X_train)

    def _port_risk(self, port: int) -> float:
        if port in self.HIGH_RISK_PORTS:
            return 0.95
        if port < 1024:
            return 0.55
        return 0.2

    def predict(
        self,
        src_ip: str,
        dst_port: int,
        packet_size: float,
        duration_ms: float,
        failed_logins: int,
        protocol: str = "TCP",
    ) -> Dict[str, Any]:
        port_risk = self._port_risk(dst_port)
        features = np.array([[packet_size, duration_ms, failed_logins, port_risk]])

        raw_score = float(self.model.decision_function(features)[0])
        is_anomaly = int(self.model.predict(features)[0]) == -1

        # Map IsolationForest decision score to 0-100 risk score
        risk_score = int(np.clip((0.25 - raw_score) * 210, 5, 99))
        if failed_logins >= 10:
            risk_score = max(risk_score, 88)
        elif failed_logins >= 4:
            risk_score = max(risk_score, 62)

        if risk_score >= 80:
            severity = "Critical"
            verdict = "Block & Quarantine"
        elif risk_score >= 55:
            severity = "High"
            verdict = "Escalate to SOC"
        elif risk_score >= 35:
            severity = "Medium"
            verdict = "Monitor Flow"
        else:
            severity = "Low"
            verdict = "Allow"

        # SHAP-style relative feature attribution
        z_scores = np.abs((features[0] - self.means) / self.stds)
        total_z = float(z_scores.sum()) + 1e-6
        names = ["Packet Size", "Duration (ms)", "Failed Logins", "Port Risk"]
        contributions: List[Dict[str, Any]] = [
            {
                "feature": name,
                "value": round(float(val), 2),
                "impact_pct": round(float((z / total_z) * 100), 1),
            }
            for name, val, z in zip(names, features[0], z_scores)
        ]
        contributions.sort(key=lambda x: x["impact_pct"], reverse=True)

        return {
            "src_ip": src_ip,
            "dst_port": dst_port,
            "protocol": protocol.upper(),
            "risk_score": risk_score,
            "is_anomaly": is_anomaly or risk_score >= 60,
            "severity": severity,
            "recommended_action": verdict,
            "model": "IsolationForest-v1.0",
            "feature_contributions": contributions,
        }
