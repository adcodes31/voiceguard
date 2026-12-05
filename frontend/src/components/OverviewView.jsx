import React, { useEffect, useState } from "react";
import { api } from "../api";

export function OverviewView({ onOpenAudit }) {
  const [overview, setOverview] = useState(null);
  const [recent, setRecent] = useState([]);
  const [error, setError] = useState("");

  async function load() {
    try {
      const [ov, list] = await Promise.all([api.overview(), api.listAudits({ limit: 8 })]);
      setOverview(ov);
      setRecent(list.items || []);
      setError("");
    } catch (e) {
      setError(e.message);
    }
  }

  useEffect(() => {
    load();
  }, []);

  if (error) return <div className="alert-error">{error}</div>;
  if (!overview) return <div className="card">Loading overview metrics...</div>;

  const jobs = overview.job_status_counts || {};
  const categories = Object.entries(overview.violations_by_category || {});
  const maxCat = Math.max(1, ...categories.map(([, c]) => c));

  return (
    <div>
      <div className="grid-4">
        <div className="card">
          <div className="kpi-label">Conversations Audited</div>
          <div className="kpi-value">{overview.total_conversations_audited}</div>
          <div className="kpi-sub">Avg risk score: {overview.average_risk_score} / 100</div>
        </div>
        <div className="card">
          <div className="kpi-label">Confirmed Violations</div>
          <div className="kpi-value">{overview.total_confirmed_violations}</div>
          <div className="kpi-sub">Evidence-verified breaches</div>
        </div>
        <div className="card">
          <div className="kpi-label">Critical Violations</div>
          <div className="kpi-value" style={{ color: "var(--red)" }}>
            {overview.critical_violations}
          </div>
          <div className="kpi-sub">Immediate escalation required</div>
        </div>
        <div className="card">
          <div className="kpi-label">Compliance Rate</div>
          <div className="kpi-value" style={{ color: "var(--emerald)" }}>
            {overview.compliance_rate_pct}%
          </div>
          <div className="kpi-sub">
            {overview.compliant_conversations} compliant calls
          </div>
        </div>
      </div>

      <div className="grid-2">
        <div className="card">
          <div className="card-title">
            <span>Processing Status & Queue Health</span>
            <button className="btn btn-secondary" onClick={load}>Refresh</button>
          </div>
          <table>
            <thead>
              <tr>
                <th>Worker Job State</th>
                <th>Count</th>
              </tr>
            </thead>
            <tbody>
              {["COMPLETED", "PENDING", "PROCESSING", "FAILED", "DEAD_LETTER"].map((st) => (
                <tr key={st}>
                  <td className="mono">{st}</td>
                  <td className="mono">{jobs[st] || 0}</td>
                </tr>
              ))}
              <tr>
                <td className="mono">Queue Depth / Capacity</td>
                <td className="mono">
                  {overview.runtime_metrics?.queue_depth ?? 0} / {overview.runtime_metrics?.queue_capacity ?? 0}
                </td>
              </tr>
            </tbody>
          </table>
        </div>

        <div className="card">
          <div className="card-title">Confirmed Violations by Policy Category</div>
          {categories.length === 0 ? (
            <div style={{ color: "var(--text-subtle)", fontSize: 13 }}>No confirmed violations yet.</div>
          ) : (
            categories.map(([cat, count]) => (
              <div className="bar-row" key={cat}>
                <div className="bar-label">{cat}</div>
                <div className="bar-track">
                  <div className="bar-fill" style={{ width: `${(count / maxCat) * 100}%` }} />
                </div>
                <div className="bar-count">{count}</div>
              </div>
            ))
          )}
        </div>
      </div>

      <div className="card">
        <div className="card-title">Recent Audit Activity (Click row for full evidence report)</div>
        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>Audit ID</th>
                <th>Call ID</th>
                <th>Industry</th>
                <th>Risk Score</th>
                <th>Tier</th>
                <th>Compliance</th>
                <th>Confirmed / FP</th>
                <th>Latency</th>
              </tr>
            </thead>
            <tbody>
              {recent.map((row) => (
                <tr key={row.audit_id} className="clickable" onClick={() => onOpenAudit(row.audit_id)}>
                  <td className="mono">{row.audit_id.slice(0, 18)}...</td>
                  <td className="mono">{row.external_call_id || "-"}</td>
                  <td>{row.industry}</td>
                  <td className="mono">{row.risk_score}</td>
                  <td><span className={`badge badge-${row.risk_tier}`}>{row.risk_tier}</span></td>
                  <td>
                    <span className={`badge ${row.compliance_passed ? "badge-PASS" : "badge-FAIL"}`}>
                      {row.compliance_passed ? "PASS" : "FAIL"}
                    </span>
                  </td>
                  <td className="mono">{row.confirmed_count} / {row.false_positive_count}</td>
                  <td className="mono">{row.processing_ms} ms</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
