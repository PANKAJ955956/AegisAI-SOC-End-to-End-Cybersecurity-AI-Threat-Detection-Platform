# AegisAI SOC — End-to-End Cybersecurity & AI Threat Detection Platform

A production-style, full-stack Security Operations Center (SOC) platform combining a **FastAPI + Scikit-Learn IsolationForest AI Pipeline** backend with a **React + Vite + Recharts** interactive responsive dashboard.

## Project Structure

```text
aegisai-soc-platform/
├── docker-compose.yml          # One-command full-stack deployment
├── .env.example                # Environment variables template
├── README.md                   # Documentation & setup guide
├── backend/
│   ├── Dockerfile
│   ├── requirements.txt
│   ├── main.py                 # FastAPI REST + WebSocket server
│   ├── ml_pipeline.py          # IsolationForest anomaly detection + feature attribution
│   └── data/
│       └── sample_threats.json # Seed threat telemetry dataset
└── frontend/
    ├── Dockerfile
    ├── package.json
    ├── vite.config.js
    ├── index.html
    └── src/
        ├── main.jsx
        ├── index.css
        └── App.jsx             # Interactive SOC dashboard (live feed, scanner, topology)
```

## Quick Start (Docker)

```bash
docker-compose up --build
```
- **Frontend Dashboard:** `http://localhost:5173`
- **Backend API & Docs:** `http://localhost:8000/docs`
- **WebSocket Live Feed:** `ws://localhost:8000/ws/threats`

## Local Development Setup

### 1. Backend (FastAPI + AI Pipeline)
```bash
cd backend
python -m venv venv
# Windows: venv\Scripts\activate | Linux/Mac: source venv/bin/activate
pip install -r requirements.txt
uvicorn main:app --reload --port 8000
```

### 2. Frontend (React + Vite)
```bash
cd frontend
npm install
npm run dev
```

## API Endpoints

| Method | Endpoint | Description |
|--------|----------|-------------|
| GET | `/api/health` | Service health & ML model status |
| GET | `/api/metrics` | Real-time SOC KPI metrics & time-series data |
| GET | `/api/threats` | Recent threat alerts (`?limit=20&severity=Critical`) |
| POST | `/api/scan` | Run AI anomaly detection on a network flow payload |
| GET | `/api/topology` | Network nodes & active edge status |
| WS | `/ws/threats` | Live streaming threat telemetry WebSocket |

### Example `/api/scan` Request
```bash
curl -X POST http://localhost:8000/api/scan \
  -H "Content-Type: application/json" \
  -d '{
    "src_ip": "185.220.101.42",
    "dst_port": 22,
    "packet_size": 1480,
    "duration_ms": 4200,
    "failed_logins": 19,
    "protocol": "SSH"
  }'
```

## AI Pipeline Architecture
- **Model:** `sklearn.ensemble.IsolationForest` trained on synthetic baseline enterprise network telemetry (packet size, duration, failed logins, destination port risk).
- **Explainability:** Feature-level deviation scoring (SHAP-style attribution) explaining *why* a flow was flagged.
- **Fallback Mode:** If the frontend cannot reach the FastAPI backend, it gracefully runs client-side heuristic simulation so the UI always remains interactive.
