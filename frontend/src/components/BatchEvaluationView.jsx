import React, { useEffect, useState } from "react";
import { api } from "../api";

export function BatchEvaluationView() {
  const [batches, setBatches] = useState([]);
  const [activeBatch, setActiveBatch] = useState(null);
  const [batchName, setBatchName] = useState("compliance-batch-run");
  const [file, setFile] = useState(null);
  const [error, setError] = useState("");
  const [submitting, setSubmitting] = useState(false);

  async function refreshBatches() {
    try {
      const res = await api.listBatches();
      setBatches(res.items || []);
    } catch (e) {
      setError(e.message);
    }
  }

  useEffect(() => {
    refreshBatches();
  }, []);

  useEffect(() => {
    if (!activeBatch || activeBatch.pending_items === 0) return;
    const timer = setInterval(async () => {
      try {
        const updated = await api.getBatch(activeBatch.batch_id);
        setActiveBatch(updated);
        if (updated.pending_items === 0) {
          refreshBatches();
        }
      } catch {
        // ignore transient poll error
      }
    }, 500);
    return () => clearInterval(timer);
  }, [activeBatch]);

  async function handleUpload(e) {
    e.preventDefault();
    if (!file) {
      setError("Please select a .csv or .json dataset file.");
      return;
    }
    setError("");
    setSubmitting(true);
    try {
      const created = await api.uploadBatchFile(file, batchName);
      setActiveBatch(created);
      refreshBatches();
    } catch (err) {
      setError(err.message);
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <div>
      <div className="grid-2">
        <div className="card">
          <div className="card-title">Upload CSV or JSON Batch Dataset</div>
          {error && <div className="alert-error">{error}</div>}
          <form onSubmit={handleUpload}>
            <div style={{ marginBottom: 12 }}>
              <label className="field-label">Batch Name</label>
              <input
                className="input"
                value={batchName}
                onChange={(e) => setBatchName(e.target.value)}
              />
            </div>
            <div style={{ marginBottom: 12 }}>
              <label className="field-label">Dataset File (.csv with call_id,speaker,text or .json array)</label>
              <input
                className="input"
                type="file"
                accept=".csv,.json,text/csv,application/json"
                onChange={(e) => setFile(e.target.files?.[0] || null)}
              />
            </div>
            <button type="submit" className="btn btn-primary" disabled={submitting}>
              {submitting ? "Submitting..." : "Start Batch Audit"}
            </button>
          </form>
        </div>

        <div className="card">
          <div className="card-title">Active Batch Summary</div>
          {!activeBatch ? (
            <div style={{ color: "var(--text-subtle)", fontSize: 13 }}>
              Upload a batch file or select a batch below to monitor progress and summary metrics.
            </div>
          ) : (
            <div>
              <div style={{ display: "flex", justifyContent: "space-between", marginBottom: 10 }}>
                <strong>{activeBatch.name}</strong>
                <span className={`badge ${activeBatch.status === "COMPLETED" ? "badge-PASS" : "badge-MEDIUM"}`}>
                  {activeBatch.status}
                </span>
              </div>
              <div className="bar-track" style={{ height: 12, marginBottom: 12 }}>
                <div
                  className="bar-fill"
                  style={{
                    width: `${activeBatch.total_items ? ((activeBatch.completed_items + activeBatch.failed_items) / activeBatch.total_items) * 100 : 0}%`,
                  }}
                />
              </div>
              <div className="grid-4" style={{ gridTemplateColumns: "repeat(4, 1fr)", gap: 10 }}>
                <div className="card" style={{ padding: 10 }}>
                  <div className="kpi-label">Completed</div>
                  <div className="kpi-value" style={{ fontSize: 20 }}>
                    {activeBatch.completed_items} / {activeBatch.total_items}
                  </div>
                </div>
                <div className="card" style={{ padding: 10 }}>
                  <div className="kpi-label">Failed</div>
                  <div className="kpi-value" style={{ fontSize: 20 }}>{activeBatch.failed_items}</div>
                </div>
                <div className="card" style={{ padding: 10 }}>
                  <div className="kpi-label">Avg Risk</div>
                  <div className="kpi-value" style={{ fontSize: 20 }}>{activeBatch.average_risk_score}</div>
                </div>
                <div className="card" style={{ padding: 10 }}>
                  <div className="kpi-label">Critical</div>
                  <div className="kpi-value" style={{ fontSize: 20, color: "var(--red)" }}>
                    {activeBatch.critical_audits}
                  </div>
                </div>
              </div>
            </div>
          )}
        </div>
      </div>

      <div className="card">
        <div className="card-title">
          <span>Batch Execution History</span>
          <button className="btn btn-secondary" onClick={refreshBatches}>Refresh</button>
        </div>
        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>Batch ID</th>
                <th>Name</th>
                <th>Status</th>
                <th>Progress</th>
                <th>Avg Risk</th>
                <th>Confirmed Violations</th>
                <th>Critical</th>
              </tr>
            </thead>
            <tbody>
              {batches.map((b) => (
                <tr key={b.batch_id} className="clickable" onClick={() => setActiveBatch(b)}>
                  <td className="mono">{b.batch_id}</td>
                  <td>{b.name}</td>
                  <td><span className={`badge ${b.status === "COMPLETED" ? "badge-PASS" : "badge-MEDIUM"}`}>{b.status}</span></td>
                  <td className="mono">{b.completed_items} / {b.total_items}</td>
                  <td className="mono">{b.average_risk_score}</td>
                  <td className="mono">{b.total_confirmed_violations}</td>
                  <td className="mono">{b.critical_audits}</td>
                </tr>
              ))}
              {batches.length === 0 && (
                <tr>
                  <td colSpan={7} style={{ color: "var(--text-subtle)" }}>No batch jobs submitted yet.</td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
