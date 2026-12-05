import React from "react";

export function AuditReportDrawer({ report, onClose }) {
  if (!report) return null;

  const flaggedTurns = new Set(
    (report.findings || [])
      .filter((f) => f.status === "CONFIRMED" || f.status === "POTENTIAL")
      .map((f) => f.evidence?.turn_index)
  );

  return (
    <div className="modal-backdrop" onClick={onClose}>
      <div className="modal-drawer" onClick={(e) => e.stopPropagation()}>
        <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: 16 }}>
          <div>
            <h2 style={{ margin: 0, fontSize: 18 }}>Audit Report</h2>
            <div className="mono" style={{ color: "var(--text-subtle)", marginTop: 2 }}>
              {report.audit_id}
            </div>
          </div>
          <button className="btn btn-secondary" onClick={onClose}>
            Close
          </button>
        </div>

        <div className="grid-4" style={{ gridTemplateColumns: "repeat(4, 1fr)", gap: 10 }}>
          <div className="card" style={{ padding: 12 }}>
            <div className="kpi-label">Risk Score</div>
            <div className="kpi-value" style={{ fontSize: 22 }}>{report.risk_score}</div>
            <span className={`badge badge-${report.risk_tier}`}>{report.risk_tier}</span>
          </div>
          <div className="card" style={{ padding: 12 }}>
            <div className="kpi-label">Compliance</div>
            <div style={{ marginTop: 8 }}>
              <span className={`badge ${report.compliance_passed ? "badge-PASS" : "badge-FAIL"}`}>
                {report.compliance_passed ? "PASSED" : "FAILED"}
              </span>
            </div>
          </div>
          <div className="card" style={{ padding: 12 }}>
            <div className="kpi-label">Confirmed</div>
            <div className="kpi-value" style={{ fontSize: 22 }}>{report.confirmed_count}</div>
            <div className="kpi-sub">FP suppressed: {report.false_positive_count}</div>
          </div>
          <div className="card" style={{ padding: 12 }}>
            <div className="kpi-label">Latency</div>
            <div className="kpi-value" style={{ fontSize: 22 }}>{report.processing_ms} ms</div>
            <div className="kpi-sub">{report.industry}</div>
          </div>
        </div>

        <div className="card" style={{ marginBottom: 16 }}>
          <div className="card-title">Reproducibility & Verification Metadata</div>
          <div className="mono" style={{ fontSize: 11.5, lineHeight: 1.6, color: "var(--text-muted)" }}>
            <div><strong>Transcript ID:</strong> {report.transcript_id}</div>
            <div><strong>Result Hash:</strong> {report.result_hash}</div>
            <div><strong>Policy Snapshot Hash:</strong> {report.policy_snapshot_hash}</div>
            <div><strong>Evaluated Policies:</strong> {(report.evaluated_policies || []).join(", ")}</div>
          </div>
        </div>

        <h3 style={{ fontSize: 14, marginBottom: 10 }}>
          Findings & Evidence ({(report.findings || []).length})
        </h3>
        {(report.findings || []).length === 0 ? (
          <div className="alert-info">No policy triggers or violations detected in this conversation.</div>
        ) : (
          report.findings.map((f) => (
            <div key={f.id || f.finding_id} className={`finding-card status-${f.status}`}>
              <div style={{ display: "flex", justifyContent: "space-between", gap: 8, marginBottom: 6 }}>
                <div style={{ display: "flex", gap: 6, flexWrap: "wrap", alignItems: "center" }}>
                  <span className="mono" style={{ fontWeight: 700 }}>{f.policy_id}</span>
                  <span className={`badge badge-${f.status}`}>{f.status}</span>
                  <span className={`badge badge-${f.severity}`}>{f.severity}</span>
                </div>
                <span style={{ fontSize: 12, color: "var(--text-subtle)" }}>
                  Confidence: {(f.confidence * 100).toFixed(0)}%
                </span>
              </div>
              <div style={{ fontSize: 13, marginBottom: 6 }}>
                <strong>Rationale:</strong> {f.evidence?.rationale}
              </div>
              <div className="mono" style={{ background: "var(--slate-bg)", padding: 8, borderRadius: 4, marginBottom: 6 }}>
                Turn #{f.evidence?.turn_index} ({f.evidence?.speaker}): "{f.evidence?.excerpt}"
              </div>
              <div style={{ fontSize: 12.5, color: "var(--text-muted)" }}>
                <strong>Remediation:</strong> {f.remediation}
              </div>
            </div>
          ))
        )}

        <h3 style={{ fontSize: 14, marginTop: 18, marginBottom: 10 }}>Transcript Turns</h3>
        {(report.transcript?.turns || []).map((t) => (
          <div key={t.turn_index} className={`turn-box ${flaggedTurns.has(t.turn_index) ? "flagged" : ""}`}>
            <div style={{ display: "flex", justifyContent: "space-between", fontSize: 11.5, marginBottom: 4 }}>
              <strong>#{t.turn_index} · {t.speaker.toUpperCase()}</strong>
              {t.had_obfuscation && <span className="badge badge-MEDIUM">Obfuscation Normalized</span>}
            </div>
            <div style={{ fontSize: 13 }}>{t.normalized_text}</div>
          </div>
        ))}

        {report.audit_trail && report.audit_trail.length > 0 && (
          <>
            <h3 style={{ fontSize: 14, marginTop: 18, marginBottom: 10 }}>Immutable Audit Trail</h3>
            <div className="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th>Event</th>
                    <th>Timestamp</th>
                    <th>Details</th>
                  </tr>
                </thead>
                <tbody>
                  {report.audit_trail.map((ev) => (
                    <tr key={ev.id}>
                      <td className="mono">{ev.event_type}</td>
                      <td className="mono">{ev.created_at}</td>
                      <td className="mono">{JSON.stringify(ev.details)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </>
        )}
      </div>
    </div>
  );
}
