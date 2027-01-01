/**
 * Thin fetch wrapper talking to PacketScope's local Django REST API (/api/v1).
 * Normalizes backend error payloads into { code, message, hint, status }.
 */

const API_BASE = "/api/v1";

export async function apiFetch(path, options = {}) {
  const isFormData = options.body instanceof FormData;
  const headers = {
    ...(isFormData ? {} : { "Content-Type": "application/json" }),
    ...(options.headers || {}),
  };

  let response;
  try {
    response = await fetch(`${API_BASE}${path}`, {
      ...options,
      headers,
    });
  } catch {
    const err = new Error("Cannot reach the PacketScope backend at 127.0.0.1:8000.");
    err.code = "network_error";
    err.hint = "Make sure Daphne is running: daphne -b 127.0.0.1 -p 8000 packetscope.asgi:application";
    throw err;
  }

  if (response.status === 204) return null;

  const contentType = response.headers.get("content-type") || "";
  const data = contentType.includes("application/json")
    ? await response.json()
    : await response.text();

  if (!response.ok) {
    const payload = typeof data === "object" && data?.error ? data.error : null;
    const err = new Error(payload?.message || `Request failed (${response.status})`);
    err.code = payload?.code || "api_error";
    err.hint = payload?.hint || "";
    err.status = response.status;
    throw err;
  }

  return data;
}

export const api = {
  health: () => apiFetch("/health/"),
  listInterfaces: () => apiFetch("/interfaces/"),
  captureStatus: () => apiFetch("/capture/status/"),
  startCapture: (iface, name) =>
    apiFetch("/capture/start/", {
      method: "POST",
      body: JSON.stringify({ interface: iface, ...(name ? { name } : {}) }),
    }),
  pauseCapture: () => apiFetch("/capture/pause/", { method: "POST" }),
  resumeCapture: () => apiFetch("/capture/resume/", { method: "POST" }),
  stopCapture: () => apiFetch("/capture/stop/", { method: "POST" }),
  clearCapture: (sessionId) =>
    apiFetch("/capture/clear/", {
      method: "POST",
      body: JSON.stringify(sessionId ? { session_id: sessionId } : {}),
    }),
  listSessions: () => apiFetch("/sessions/"),
  getSession: (id) => apiFetch(`/sessions/${id}/`),
  deleteSession: (id) => apiFetch(`/sessions/${id}/`, { method: "DELETE" }),
  uploadPcap: (file, name) => {
    const form = new FormData();
    form.append("file", file);
    if (name) form.append("name", name);
    return apiFetch("/pcaps/upload/", { method: "POST", body: form });
  },
  listSamples: () => apiFetch("/samples/"),
  loadSample: (filename) =>
    apiFetch(`/samples/${encodeURIComponent(filename)}/load/`, { method: "POST" }),
  listPackets: (sessionId, params = {}) => {
    const query = new URLSearchParams();
    Object.entries(params).forEach(([k, v]) => {
      if (v !== undefined && v !== null && String(v).trim() !== "") {
        query.set(k, String(v));
      }
    });
    const qs = query.toString();
    return apiFetch(`/sessions/${sessionId}/packets/${qs ? `?${qs}` : ""}`);
  },
  packetDetail: (sessionId, number) =>
    apiFetch(`/sessions/${sessionId}/packets/${number}/`),
  sessionMetrics: (sessionId, params = {}) => {
    const query = new URLSearchParams();
    Object.entries(params).forEach(([k, v]) => {
      if (v !== undefined && v !== null && String(v).trim() !== "" && v !== "ALL") {
        query.set(k, String(v));
      }
    });
    const qs = query.toString();
    return apiFetch(`/sessions/${sessionId}/metrics/${qs ? `?${qs}` : ""}`);
  },
  listAlerts: (sessionId, params = {}) => {
    const query = new URLSearchParams();
    Object.entries(params).forEach(([k, v]) => {
      if (v !== undefined && v !== null && String(v).trim() !== "") {
        query.set(k, String(v));
      }
    });
    const qs = query.toString();
    return apiFetch(`/sessions/${sessionId}/alerts/${qs ? `?${qs}` : ""}`);
  },
  analyzeSession: (sessionId) =>
    apiFetch(`/sessions/${sessionId}/analyze/`, { method: "POST" }),
  updateAlert: (alertId, acknowledged) =>
    apiFetch(`/alerts/${alertId}/`, {
      method: "PATCH",
      body: JSON.stringify({ acknowledged }),
    }),
  listAlertRules: () => apiFetch("/alert-rules/"),
  updateAlertRule: (ruleKey, payload) =>
    apiFetch(`/alert-rules/${encodeURIComponent(ruleKey)}/`, {
      method: "PATCH",
      body: JSON.stringify(payload),
    }),
  exportPcapUrl: (sessionId) => `${API_BASE}/sessions/${sessionId}/export/pcap/`,
  exportCsvUrl: (sessionId, filters = {}) => {
    const query = new URLSearchParams();
    Object.entries(filters).forEach(([k, v]) => {
      if (v !== undefined && v !== null && String(v).trim() !== "" && v !== "ALL") {
        query.set(k, String(v));
      }
    });
    const qs = query.toString();
    return `${API_BASE}/sessions/${sessionId}/export/csv/${qs ? `?${qs}` : ""}`;
  },
};
