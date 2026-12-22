import asyncio
import json
import random
from datetime import datetime, timezone
from pathlib import Path
from typing import List, Optional

from fastapi import FastAPI, Query, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field

from ml_pipeline import ThreatAnomalyDetector

app = FastAPI(
    title="AegisAI SOC API",
    description="End-to-end Cybersecurity & AI Threat Detection Backend",
    version="1.0.0",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

detector = ThreatAnomalyDetector()
DATA_FILE = Path(__file__).parent / "data" / "sample_threats.json"
THREATS: List[dict] = json.loads(DATA_FILE.read_text(encoding="utf-8"))

THREAT_TYPES = [
    ("Brute Force Attempt", "SSH", 22, "Critical"),
    ("SQL Injection Probe", "HTTPS", 443, "High"),
    ("DDoS Burst", "HTTP", 80, "Critical"),
    ("Port Scan Sweep", "TCP", 445, "Medium"),
    ("DNS Tunneling Anomaly", "DNS", 53, "Medium"),
    ("Credential Stuffing", "RDP", 3389, "High"),
]


class ScanRequest(BaseModel):
    src_ip: str = Field(default="185.220.101.42")
    dst_port: int = Field(default=22, ge=1, le=65535)
    packet_size: float = Field(default=1250, ge=1, le=65535)
    duration_ms: float = Field(default=2400, ge=1)
    failed_logins: int = Field(default=12, ge=0)
    protocol: str = Field(default="SSH")


def generate_threat_event() -> dict:
    t_type, proto, port, sev = random.choice(THREAT_TYPES)
    score = {"Critical": random.randint(84, 98), "High": random.randint(65, 83), "Medium": random.randint(40, 64)}[sev]
    event = {
        "id": f"THR-{random.randint(1006, 9999)}",
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "src_ip": f"{random.randint(45, 210)}.{random.randint(10, 250)}.{random.randint(1, 250)}.{random.randint(2, 250)}",
        "dst_ip": f"10.0.{random.randint(1, 4)}.{random.randint(2, 40)}",
        "dst_port": port,
        "protocol": proto,
        "threat_type": t_type,
        "severity": sev,
        "risk_score": score,
        "status": random.choice(["Blocked", "Investigating", "Mitigated"]),
    }
    THREATS.insert(0, event)
    if len(THREATS) > 50:
        THREATS.pop()
    return event


@app.get("/api/health")
def health():
    return {
        "status": "online",
        "model": "IsolationForest-v1.0",
        "tracked_threats": len(THREATS),
        "timestamp": datetime.now(timezone.utc).isoformat(),
    }


@app.get("/api/metrics")
def metrics():
    critical = sum(1 for t in THREATS if t["severity"] == "Critical")
    high = sum(1 for t in THREATS if t["severity"] == "High")
    blocked = sum(1 for t in THREATS if t["status"] == "Blocked")
    avg_risk = round(sum(t["risk_score"] for t in THREATS) / max(len(THREATS), 1), 1)
    return {
        "active_threats": len(THREATS),
        "critical_alerts": critical,
        "high_alerts": high,
        "blocked_attacks": blocked,
        "avg_risk_score": avg_risk,
        "model_accuracy_pct": 97.4,
        "timeseries": [
            {"time": f"{h:02d}:00", "traffic": random.randint(220, 480), "anomalies": random.randint(6, 28)}
            for h in range(8, 20)
        ],
    }


@app.get("/api/threats")
def list_threats(limit: int = Query(20, ge=1, le=50), severity: Optional[str] = None):
    items = THREATS
    if severity and severity != "All":
        items = [t for t in items if t["severity"].lower() == severity.lower()]
    return {"count": len(items[:limit]), "threats": items[:limit]}


@app.post("/api/scan")
def scan_flow(payload: ScanRequest):
    return detector.predict(
        src_ip=payload.src_ip,
        dst_port=payload.dst_port,
        packet_size=payload.packet_size,
        duration_ms=payload.duration_ms,
        failed_logins=payload.failed_logins,
        protocol=payload.protocol,
    )


@app.get("/api/topology")
def topology():
    return {
        "nodes": [
            {"id": "fw-01", "label": "Edge Firewall", "role": "Security", "status": "healthy"},
            {"id": "gw-01", "label": "API Gateway", "role": "Ingress", "status": "healthy"},
            {"id": "ai-01", "label": "AegisAI Engine", "role": "ML Pipeline", "status": "healthy"},
            {"id": "db-01", "label": "Auth & DB Cluster", "role": "Data", "status": "warning"},
            {"id": "soc-01", "label": "SOC SIEM Sink", "role": "Logging", "status": "healthy"},
        ],
        "edges": [
            {"from": "fw-01", "to": "gw-01"},
            {"from": "gw-01", "to": "ai-01"},
            {"from": "ai-01", "to": "db-01"},
            {"from": "ai-01", "to": "soc-01"},
        ],
    }


@app.websocket("/ws/threats")
async def threat_stream(websocket: WebSocket):
    await websocket.accept()
    try:
        while True:
            event = generate_threat_event()
            await websocket.send_json(event)
            await asyncio.sleep(4)
    except WebSocketDisconnect:
        return
