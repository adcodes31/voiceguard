import React, { useEffect, useState } from "react";
import { api } from "../api";

export function AuditHistoryView({ onOpenAudit }) {
  const [search, setSearch] = useState("");
  const [severity, setSeverity] = useState("");
  const [industry, setIndustry] = useState("");
  const [items, setItems] = useState([]);
  const [total, setTotal] = useState(0);
  const [error, setError] = useState("");

  async function load() {
    try {
      const res = await api.listAudits({ search, severity, industry, limit: 100 });
      setItems(res.items || []);
      setTotal(res.total || 0);
      setError("");
    } catch (e) {
      setError(e.message);
    }
  }

  useEffect(() => {
    load();
  }, [severity, industry]);

  return (
    <div className="card">
      <div className="card-title">Audit History ({total} total records)</div>
      {error && <div className="alert-error">{error}</div>}

      <div style={{ display: "flex", gap: 10, marginBottom: 14, flexWrap: "wrap" }}>
        <input
          className="input mono"
          style={{ maxWidth: 320 }}
          placeholder="Search Audit ID, Transcript ID, or Job ID..."
          value={search}
          onChange={(e) => setSearch(e.target.value)}
          onKeyDown={(e) => e.key === "Enter" && load()}
        />
        <select className="select" style={{ maxWidth: 180 }} value={severity} onChange={(e) => setSeverity(e.target.value)}>
          <option value="">All Severities</option>
          <option value="CRITICAL">CRITICAL</option>
          <option value="HIGH">HIGH</option>
          <option value="MEDIUM">MEDIUM</option>
          <option value="LOW">LOW</option>
        </select>
        <select className="select" style={{ maxWidth: 200 }} value={industry} onChange={(e) => setIndustry(e.target.value)}>
          <option value="">All Industries</option>
          <option value="banking">banking</option>
          <option value="lending">lending</option>
          <option value="collections">collections</option>
          <option value="wealth">wealth</option>
          <option value="insurance">insurance</option>
          <option value="healthcare_billing">healthcare_billing</option>
        </select>
        <button className="btn btn-primary" onClick={load}>Search</button>
      </div>

      <div className="table-wrap">
        <table>
          <thead>
            <tr>
              <th>Audit ID</th>
              <th>External Call</th>
              <th>Industry</th>
              <th>Risk Score</th>
              <th>Tier</th>
              <th>Status</th>
              <th>Confirmed / Pot / FP / Inc</th>
              <th>Result Hash</th>
            </tr>
          </thead>
          <tbody>
            {items.map((row) => (
              <tr key={row.audit_id} className="clickable" onClick={() => onOpenAudit(row.audit_id)}>
                <td className="mono">{row.audit_id}</td>
                <td className="mono">{row.external_call_id || "-"}</td>
                <td>{row.industry}</td>
                <td className="mono">{row.risk_score}</td>
                <td><span className={`badge badge-${row.risk_tier}`}>{row.risk_tier}</span></td>
                <td>
                  <span className={`badge ${row.compliance_passed ? "badge-PASS" : "badge-FAIL"}`}>
                    {row.compliance_passed ? "PASS" : "FAIL"}
                  </span>
                </td>
                <td className="mono">
                  {row.confirmed_count} / {row.potential_count} / {row.false_positive_count} / {row.inconclusive_count}
                </td>
                <td className="mono">{row.result_hash.slice(0, 12)}...</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}
