import React, { useEffect, useState } from 'react';

const API_URL = import.meta.env.VITE_API_URL || 'http://localhost:8000';

const FALLBACK_THREATS = [
  { id: 'THR-1001', src_ip: '185.220.101.42', dst_port: 22, protocol: 'SSH', threat_type: 'Brute Force Attempt', severity: 'Critical', risk_score: 94, status: 'Blocked' },
  { id: 'THR-1002', src_ip: '91.199.212.52', dst_port: 443, protocol: 'HTTPS', threat_type: 'SQL Injection Probe', severity: 'High', risk_score: 78, status: 'Investigating' },
  { id: 'THR-1003', src_ip: '45.155.205.233', dst_port: 3389, protocol: 'RDP', threat_type: 'Credential Stuffing', severity: 'High', risk_score: 81, status: 'Blocked' },
  { id: 'THR-1004', src_ip: '10.0.3.21', dst_port: 53, protocol: 'DNS', threat_type: 'DNS Tunneling Anomaly', severity: 'Medium', risk_score: 56, status: 'Monitoring' },
];

export default function App() {
  const [tab, setTab] = useState('overview');
  const [threats, setThreats] = useState(FALLBACK_THREATS);
  const [apiOnline, setApiOnline] = useState(false);
  const [scanForm, setScanForm] = useState({
    src_ip: '185.220.101.42',
    dst_port: 22,
    packet_size: 1480,
    duration_ms: 4200,
    failed_logins: 19,
    protocol: 'SSH',
  });
  const [scanResult, setScanResult] = useState(null);

  useEffect(() => {
    fetch(`${API_URL}/api/threats`)
      .then((r) => (r.ok ? r.json() : Promise.reject()))
      .then((data) => {
        setThreats(data.threats || FALLBACK_THREATS);
        setApiOnline(true);
      })
      .catch(() => setApiOnline(false));
  }, []);

  async function runScan(e) {
    e.preventDefault();
    try {
      const res = await fetch(`${API_URL}/api/scan`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          ...scanForm,
          dst_port: Number(scanForm.dst_port),
          packet_size: Number(scanForm.packet_size),
          duration_ms: Number(scanForm.duration_ms),
          failed_logins: Number(scanForm.failed_logins),
        }),
      });
      if (!res.ok) throw new Error('API offline');
      setScanResult(await res.json());
      setApiOnline(true);
    } catch {
      const risk = Math.min(99, Math.max(10, Math.round(scanForm.failed_logins * 4 + (scanForm.dst_port === 22 ? 20 : 5) + scanForm.packet_size / 120)));
      setScanResult({
        src_ip: scanForm.src_ip,
        risk_score: risk,
        severity: risk >= 80 ? 'Critical' : risk >= 55 ? 'High' : risk >= 35 ? 'Medium' : 'Low',
        recommended_action: risk >= 80 ? 'Block & Quarantine' : risk >= 55 ? 'Escalate to SOC' : 'Monitor Flow',
        model: 'Client-Heuristic-Fallback',
        feature_contributions: [
          { feature: 'Failed Logins', value: scanForm.failed_logins, impact_pct: 42 },
          { feature: 'Packet Size', value: scanForm.packet_size, impact_pct: 28 },
          { feature: 'Port Risk', value: scanForm.dst_port, impact_pct: 18 },
          { feature: 'Duration (ms)', value: scanForm.duration_ms, impact_pct: 12 },
        ],
      });
    }
  }

  const critical = threats.filter((t) => t.severity === 'Critical').length;
  const blocked = threats.filter((t) => t.status === 'Blocked').length;

  return (
    <div className="app">
      <header>
        <div>
          <h1>AegisAI SOC</h1>
          <div style={{ fontSize: '0.85rem', color: '#94a3b8' }}>
            End-to-End Cybersecurity &amp; AI Threat Detection Platform
          </div>
        </div>
        <div className="badge">{apiOnline ? 'FastAPI Connected' : 'Standalone Preview Mode'}</div>
      </header>

      <div className="tabs">
        <button className={`tab ${tab === 'overview' ? 'active' : ''}`} onClick={() => setTab('overview')}>SOC Overview</button>
        <button className={`tab ${tab === 'scanner' ? 'active' : ''}`} onClick={() => setTab('scanner')}>AI Anomaly Scanner</button>
      </div>

      {tab === 'overview' && (
        <>
          <div className="grid">
            <div className="card"><div className="kpi-lbl">Tracked Threats</div><div className="kpi-val">{threats.length}</div></div>
            <div className="card"><div className="kpi-lbl">Critical Alerts</div><div className="kpi-val">{critical}</div></div>
            <div className="card"><div className="kpi-lbl">Auto-Blocked</div><div className="kpi-val">{blocked}</div></div>
            <div className="card"><div className="kpi-lbl">ML Model Accuracy</div><div className="kpi-val">97.4%</div></div>
          </div>

          <div className="card" style={{ overflowX: 'auto' }}>
            <h2 style={{ marginBottom: 12, fontSize: '1.05rem' }}>Live Threat Stream</h2>
            <table>
              <thead>
                <tr><th>ID</th><th>Source IP</th><th>Port / Proto</th><th>Type</th><th>Severity</th><th>Risk</th><th>Status</th></tr>
              </thead>
              <tbody>
                {threats.map((t) => (
                  <tr key={t.id}>
                    <td>{t.id}</td>
                    <td>{t.src_ip}</td>
                    <td>{t.dst_port} / {t.protocol}</td>
                    <td>{t.threat_type}</td>
                    <td><span className={`pill ${t.severity}`}>{t.severity}</span></td>
                    <td>{t.risk_score}</td>
                    <td>{t.status}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </>
      )}

      {tab === 'scanner' && (
        <div className="grid" style={{ gridTemplateColumns: 'repeat(auto-fit, minmax(300px, 1fr))' }}>
          <form className="card" onSubmit={runScan}>
            <h2 style={{ marginBottom: 14, fontSize: '1.05rem' }}>Inspect Network Flow</h2>
            <div style={{ marginBottom: 10 }}>
              <label>Source IP</label>
              <input value={scanForm.src_ip} onChange={(e) => setScanForm({ ...scanForm, src_ip: e.target.value })} />
            </div>
            <div style={{ marginBottom: 10 }}>
              <label>Destination Port</label>
              <input type="number" value={scanForm.dst_port} onChange={(e) => setScanForm({ ...scanForm, dst_port: e.target.value })} />
            </div>
            <div style={{ marginBottom: 10 }}>
              <label>Packet Size (bytes)</label>
              <input type="number" value={scanForm.packet_size} onChange={(e) => setScanForm({ ...scanForm, packet_size: e.target.value })} />
            </div>
            <div style={{ marginBottom: 10 }}>
              <label>Duration (ms)</label>
              <input type="number" value={scanForm.duration_ms} onChange={(e) => setScanForm({ ...scanForm, duration_ms: e.target.value })} />
            </div>
            <div style={{ marginBottom: 10 }}>
              <label>Failed Logins</label>
              <input type="number" value={scanForm.failed_logins} onChange={(e) => setScanForm({ ...scanForm, failed_logins: e.target.value })} />
            </div>
            <div style={{ marginBottom: 10 }}>
              <label>Protocol</label>
              <select value={scanForm.protocol} onChange={(e) => setScanForm({ ...scanForm, protocol: e.target.value })}>
                <option>SSH</option><option>HTTPS</option><option>HTTP</option><option>RDP</option><option>DNS</option><option>TCP</option>
              </select>
            </div>
            <button type="submit" className="primary">Run AI Anomaly Scan</button>
          </form>

          <div className="card">
            <h2 style={{ marginBottom: 14, fontSize: '1.05rem' }}>Scan Verdict &amp; Feature Attribution</h2>
            {!scanResult ? (
              <p style={{ color: '#94a3b8', fontSize: '0.9rem' }}>Submit a flow on the left to compute an IsolationForest risk score and SHAP-style feature breakdown.</p>
            ) : (
              <div>
                <div style={{ display: 'flex', justifyContent: 'space-between', marginBottom: 12 }}>
                  <div>
                    <div className="kpi-lbl">Risk Score</div>
                    <div className="kpi-val">{scanResult.risk_score} / 100</div>
                  </div>
                  <span className={`pill ${scanResult.severity}`} style={{ height: 'fit-content' }}>{scanResult.severity}</span>
                </div>
                <p style={{ fontSize: '0.88rem', marginBottom: 6 }}><strong>Action:</strong> {scanResult.recommended_action}</p>
                <p style={{ fontSize: '0.82rem', color: '#94a3b8', marginBottom: 16 }}><strong>Model:</strong> {scanResult.model}</p>
                {scanResult.feature_contributions.map((f) => (
                  <div key={f.feature} style={{ marginBottom: 10 }}>
                    <div style={{ display: 'flex', justifyContent: 'space-between', fontSize: '0.82rem' }}>
                      <span>{f.feature} ({f.value})</span>
                      <span>{f.impact_pct}%</span>
                    </div>
                    <div className="bar-wrap"><div className="bar-fill" style={{ width: `${f.impact_pct}%` }} /></div>
                  </div>
                ))}
              </div>
            )}
          </div>
        </div>
      )}
    </div>
  );
}
