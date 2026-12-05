import React, { useEffect, useState } from "react";
import { api } from "./api";
import { AnalyticsView } from "./components/AnalyticsView";
import { AuditHistoryView } from "./components/AuditHistoryView";
import { AuditReportDrawer } from "./components/AuditReportDrawer";
import { BatchEvaluationView } from "./components/BatchEvaluationView";
import { OverviewView } from "./components/OverviewView";
import { PolicyManagementView } from "./components/PolicyManagementView";
import { TranscriptAuditView } from "./components/TranscriptAuditView";

const TABS = [
  { id: "overview", label: "Overview Dashboard" },
  { id: "audit", label: "Transcript Audit" },
  { id: "batch", label: "Batch Evaluation" },
  { id: "policies", label: "Policy Management" },
  { id: "history", label: "Audit History" },
  { id: "analytics", label: "Performance & Analytics" },
];

export default function App() {
  const [tab, setTab] = useState("overview");
  const [health, setHealth] = useState(null);
  const [selectedReport, setSelectedReport] = useState(null);

  useEffect(() => {
    api.health().then(setHealth).catch(() => setHealth(null));
  }, []);

  async function openAudit(auditId) {
    try {
      const detail = await api.getAudit(auditId);
      setSelectedReport(detail);
    } catch {
      // ignore
    }
  }

  const activeTitle = TABS.find((t) => t.id === tab)?.label || "Overview Dashboard";

  return (
    <div className="app-shell">
      <aside className="sidebar">
        <div className="brand">
          <div className="brand-title">VOICEGUARD</div>
          <div className="brand-sub">AI Safety & Invariant Platform</div>
        </div>
        <nav className="nav-list">
          {TABS.map((t) => (
            <button
              key={t.id}
              className={`nav-btn ${tab === t.id ? "active" : ""}`}
              onClick={() => setTab(t.id)}
            >
              {t.label}
            </button>
          ))}
        </nav>
        <div className="sidebar-footer">
          <div>Engine: {health?.engine_version || "1.0.0"}</div>
          <div>Queue: {health?.queue_backend || "memory"} ({health?.worker_count || 4} workers)</div>
          <div>Status: {health?.status === "ok" ? "Operational" : "Connecting..."}</div>
        </div>
      </aside>

      <main className="main-area">
        <header className="topbar">
          <h1>{activeTitle}</h1>
          <div className="topbar-meta">
            <span className="badge badge-PASS">Deterministic Core · Offline Safe</span>
          </div>
        </header>

        <section className="content">
          {tab === "overview" && <OverviewView onOpenAudit={openAudit} />}
          {tab === "audit" && <TranscriptAuditView />}
          {tab === "batch" && <BatchEvaluationView />}
          {tab === "policies" && <PolicyManagementView />}
          {tab === "history" && <AuditHistoryView onOpenAudit={openAudit} />}
          {tab === "analytics" && <AnalyticsView />}
        </section>
      </main>

      <AuditReportDrawer report={selectedReport} onClose={() => setSelectedReport(null)} />
    </div>
  );
}
