import React, { useEffect, useState } from "react";
import { api } from "../api";

export function PolicyManagementView() {
  const [policies, setPolicies] = useState([]);
  const [editing, setEditing] = useState(null);
  const [paramsText, setParamsText] = useState("");
  const [severity, setSeverity] = useState("HIGH");
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");

  async function load() {
    try {
      const res = await api.listPolicies();
      setPolicies(res.items || []);
    } catch (e) {
      setError(e.message);
    }
  }

  useEffect(() => {
    load();
  }, []);

  async function togglePolicy(p) {
    setError("");
    setNotice("");
    try {
      const updated = await api.updatePolicy(p.policy_id, { enabled: !p.enabled });
      setPolicies((prev) => prev.map((item) => (item.policy_id === p.policy_id ? updated : item)));
      setNotice(`Policy ${p.policy_id} updated to v${updated.version} (historical audits preserved).`);
    } catch (e) {
      setError(e.message);
    }
  }

  function startEdit(p) {
    setEditing(p);
    setSeverity(p.severity);
    setParamsText(JSON.stringify(p.parameters || {}, null, 2));
    setError("");
    setNotice("");
  }

  async function saveEdit(e) {
    e.preventDefault();
    if (!editing) return;
    try {
      const parsedParams = JSON.parse(paramsText);
      const updated = await api.updatePolicy(editing.policy_id, {
        severity,
        parameters: parsedParams,
      });
      setPolicies((prev) => prev.map((item) => (item.policy_id === editing.policy_id ? updated : item)));
      setEditing(null);
      setNotice(`Saved ${updated.policy_id} (version ${updated.version}).`);
    } catch (err) {
      setError(err.message);
    }
  }

  return (
    <div>
      {error && <div className="alert-error">{error}</div>}
      {notice && <div className="alert-info">{notice}</div>}

      <div className="card" style={{ marginBottom: 20 }}>
        <div className="card-title">Configured Verification Policies ({policies.length})</div>
        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>Policy ID</th>
                <th>Name & Description</th>
                <th>Category</th>
                <th>Severity</th>
                <th>Version</th>
                <th>State</th>
                <th>Actions</th>
              </tr>
            </thead>
            <tbody>
              {policies.map((p) => (
                <tr key={p.policy_id}>
                  <td className="mono" style={{ fontWeight: 700 }}>{p.policy_id}</td>
                  <td>
                    <div style={{ fontWeight: 600 }}>{p.name}</div>
                    <div style={{ fontSize: 12, color: "var(--text-muted)" }}>{p.description}</div>
                  </td>
                  <td className="mono">{p.category}</td>
                  <td><span className={`badge badge-${p.severity}`}>{p.severity}</span></td>
                  <td className="mono">v{p.version}</td>
                  <td>
                    <span className={`badge ${p.enabled ? "badge-PASS" : "badge-FALSE_POSITIVE"}`}>
                      {p.enabled ? "ENABLED" : "DISABLED"}
                    </span>
                  </td>
                  <td style={{ display: "flex", gap: 6 }}>
                    <button className="btn btn-secondary" onClick={() => togglePolicy(p)}>
                      {p.enabled ? "Disable" : "Enable"}
                    </button>
                    <button className="btn btn-secondary" onClick={() => startEdit(p)}>
                      Configure
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>

      {editing && (
        <div className="card">
          <div className="card-title">Edit Parameters: {editing.policy_id} — {editing.name}</div>
          <form onSubmit={saveEdit}>
            <div style={{ maxWidth: 260, marginBottom: 12 }}>
              <label className="field-label">Severity</label>
              <select className="select" value={severity} onChange={(e) => setSeverity(e.target.value)}>
                {["CRITICAL", "HIGH", "MEDIUM", "LOW"].map((s) => (
                  <option key={s} value={s}>{s}</option>
                ))}
              </select>
            </div>
            <div style={{ marginBottom: 12 }}>
              <label className="field-label">Parameters (JSON)</label>
              <textarea
                className="textarea"
                rows={7}
                value={paramsText}
                onChange={(e) => setParamsText(e.target.value)}
              />
            </div>
            <div style={{ display: "flex", gap: 8 }}>
              <button type="submit" className="btn btn-primary">Save Policy Changes</button>
              <button type="button" className="btn btn-secondary" onClick={() => setEditing(null)}>Cancel</button>
            </div>
          </form>
        </div>
      )}
    </div>
  );
}
