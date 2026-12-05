const BASE = "";

async function request(path, options = {}) {
  const res = await fetch(`${BASE}${path}`, options);
  const text = await res.text();
  let data = null;
  try {
    data = text ? JSON.parse(text) : null;
  } catch {
    data = { message: text };
  }
  if (!res.ok) {
    const msg = data?.message || data?.detail || `Request failed (${res.status})`;
    const err = new Error(msg);
    err.status = res.status;
    err.code = data?.error_code;
    err.details = data?.details;
    throw err;
  }
  return data;
}

export const api = {
  health: () => request("/api/v1/health"),
  overview: () => request("/api/v1/analytics/overview"),
  accuracy: () => request("/api/v1/analytics/accuracy"),
  latestBenchmark: () => request("/api/v1/benchmarks/latest"),
  runBenchmark: () => request("/api/v1/benchmarks/run", { method: "POST" }),

  submitAudit: (payload, { sync = true, idempotencyKey = "" } = {}) => {
    const headers = { "Content-Type": "application/json" };
    if (idempotencyKey.trim()) {
      headers["Idempotency-Key"] = idempotencyKey.trim();
    }
    return request(`/api/v1/audits?sync=${sync ? "true" : "false"}`, {
      method: "POST",
      headers,
      body: JSON.stringify(payload),
    });
  },

  listAudits: (params = {}) => {
    const qs = new URLSearchParams();
    Object.entries(params).forEach(([k, v]) => {
      if (v !== undefined && v !== null && String(v).trim() !== "") {
        qs.set(k, String(v));
      }
    });
    return request(`/api/v1/audits?${qs.toString()}`);
  },

  getAudit: (auditId) => request(`/api/v1/audits/${encodeURIComponent(auditId)}`),

  listBatches: () => request("/api/v1/batches"),
  getBatch: (batchId) => request(`/api/v1/batches/${encodeURIComponent(batchId)}`),
  uploadBatchFile: (file, batchName) => {
    const form = new FormData();
    form.append("file", file);
    form.append("batch_name", batchName || file.name);
    return request("/api/v1/batches/upload?sync=false", {
      method: "POST",
      body: form,
    });
  },
  submitBatchJson: (batchName, transcripts) =>
    request("/api/v1/batches", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ batch_name: batchName, sync: false, transcripts }),
    }),

  listPolicies: () => request("/api/v1/policies"),
  updatePolicy: (policyId, patch) =>
    request(`/api/v1/policies/${encodeURIComponent(policyId)}`, {
      method: "PATCH",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(patch),
    }),
};
