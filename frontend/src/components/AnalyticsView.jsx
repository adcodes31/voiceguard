import React, { useEffect, useState } from "react";
import { api } from "../api";

export function AnalyticsView() {
  const [overview, setOverview] = useState(null);
  const [accuracy, setAccuracy] = useState(null);
  const [benchmark, setBenchmark] = useState(null);
  const [runningBench, setRunningBench] = useState(false);
  const [error, setError] = useState("");

  async function loadAll() {
    try {
      const [ov, acc, bm] = await Promise.all([
        api.overview(),
        api.accuracy(),
        api.latestBenchmark(),
      ]);
      setOverview(ov);
      setAccuracy(acc);
      setBenchmark(bm);
      setError("");
    } catch (e) {
      setError(e.message);
    }
  }

  useEffect(() => {
    loadAll();
  }, []);

  async function handleRunBenchmark() {
    setRunningBench(true);
    try {
      const bm = await api.runBenchmark();
      setBenchmark(bm);
    } catch (e) {
      setError(e.message);
    } finally {
      setRunningBench(false);
    }
  }

  if (error) return <div className="alert-error">{error}</div>;
  if (!overview || !accuracy || !benchmark) return <div className="card">Loading performance & analytics...</div>;

  const latency = overview.runtime_metrics?.latency_ms || {};
  const measured = benchmark.measured_benchmarks || {};
  const proj = benchmark.capacity_projections_100k_daily || {};
  const perPolicy = Object.entries(accuracy.per_policy || {});
  const severities = Object.entries(overview.violations_by_severity || {});
  const maxSev = Math.max(1, ...severities.map(([, v]) => v));

  return (
    <div>
      <div className="grid-4">
        <div className="card">
          <div className="kpi-label">P50 / P95 / P99 Latency</div>
          <div className="kpi-value" style={{ fontSize: 22 }}>
            {latency.p50 ?? 0} / {latency.p95 ?? 0} / {latency.p99 ?? 0} ms
          </div>
          <div className="kpi-sub">Avg: {latency.avg ?? 0} ms ({latency.sample_size ?? 0} samples)</div>
        </div>
        <div className="card">
          <div className="kpi-label">Measured Engine Throughput</div>
          <div className="kpi-value" style={{ fontSize: 22 }}>
            {measured.engine_1000_4_workers?.throughput_conv_per_sec ?? 0} conv/s
          </div>
          <div className="kpi-sub">1,000 conversations · 4 workers</div>
        </div>
        <div className="card">
          <div className="kpi-label">E2E SQLite Throughput</div>
          <div className="kpi-value" style={{ fontSize: 22 }}>
            {measured.end_to_end_sqlite_250_4_workers?.throughput_conv_per_sec ?? 0} conv/s
          </div>
          <div className="kpi-sub">Full DB + WorkerPool (250 batch)</div>
        </div>
        <div className="card">
          <div className="kpi-label">Labelled Precision / Recall</div>
          <div className="kpi-value" style={{ fontSize: 22, color: "var(--emerald)" }}>
            {(accuracy.policy_level_precision * 100).toFixed(1)}% / {(accuracy.policy_level_recall * 100).toFixed(1)}%
          </div>
          <div className="kpi-sub">F1: {(accuracy.policy_level_f1 * 100).toFixed(1)}% ({accuracy.corpus_size} cases)</div>
        </div>
      </div>

      <div className="grid-2">
        <div className="card">
          <div className="card-title">Violation Distribution by Severity</div>
          {severities.length === 0 ? (
            <div style={{ color: "var(--text-subtle)", fontSize: 13 }}>No confirmed violations recorded.</div>
          ) : (
            severities.map(([sev, count]) => (
              <div className="bar-row" key={sev}>
                <div className="bar-label">{sev}</div>
                <div className="bar-track">
                  <div className="bar-fill" style={{ width: `${(count / maxSev) * 100}%` }} />
                </div>
                <div className="bar-count">{count}</div>
              </div>
            ))
          )}
        </div>

        <div className="card">
          <div className="card-title">
            <span>100,000 Calls/Day Capacity Analysis (Projection vs Measured)</span>
            <button className="btn btn-primary" onClick={handleRunBenchmark} disabled={runningBench}>
              {runningBench ? "Running Benchmark..." : "Re-run Benchmarks"}
            </button>
          </div>
          <div className="alert-info" style={{ marginBottom: 10 }}>
            {proj.note}
          </div>
          <table>
            <tbody>
              <tr>
                <td>Required Sustained Rate (100k / 86,400s)</td>
                <td className="mono">{proj.required_sustained_conv_per_sec} conv/s</td>
              </tr>
              <tr>
                <td>Assumed 10x Peak Burst Rate</td>
                <td className="mono">{proj.assumed_10x_peak_burst_conv_per_sec} conv/s</td>
              </tr>
              <tr>
                <td>Measured E2E SQLite Headroom (vs Sustained)</td>
                <td className="mono">{proj.measured_e2e_sqlite_headroom_vs_sustained}x</td>
              </tr>
              <tr>
                <td>Measured E2E SQLite Headroom (vs 10x Peak)</td>
                <td className="mono">{proj.measured_e2e_sqlite_headroom_vs_10x_peak}x</td>
              </tr>
            </tbody>
          </table>
        </div>
      </div>

      <div className="card">
        <div className="card-title">Per-Policy Detection Precision & Recall (Labelled Corpus)</div>
        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>Policy ID</th>
                <th>TP</th>
                <th>FP</th>
                <th>FN</th>
                <th>Precision</th>
                <th>Recall</th>
              </tr>
            </thead>
            <tbody>
              {perPolicy.map(([pid, stats]) => (
                <tr key={pid}>
                  <td className="mono" style={{ fontWeight: 700 }}>{pid}</td>
                  <td className="mono">{stats.tp}</td>
                  <td className="mono">{stats.fp}</td>
                  <td className="mono">{stats.fn}</td>
                  <td className="mono">{(stats.precision * 100).toFixed(1)}%</td>
                  <td className="mono">{(stats.recall * 100).toFixed(1)}%</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
