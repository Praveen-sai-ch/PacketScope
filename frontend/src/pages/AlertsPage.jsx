import { useCallback, useEffect, useState } from "react";
import { useNavigate } from "react-router-dom";
import {
  AlertTriangle,
  Bell,
  CheckCircle2,
  FileUp,
  Radar,
  RefreshCw,
  RotateCcw,
  TrendingUp,
} from "lucide-react";
import { api } from "../api/client";
import { useCapture } from "../context/CaptureContext";
import { EmptyState, ErrorBanner, LoadingState } from "../components/Common/StateViews";
import TermTooltip from "../components/Common/TermTooltip";

const SEVERITY_BADGE = {
  high: "bg-red-500/15 text-red-700 border-red-500/30 dark:text-red-300",
  medium: "bg-amber-500/15 text-amber-800 border-amber-500/30 dark:text-amber-300",
  low: "bg-sky-500/15 text-sky-700 border-sky-500/30 dark:text-sky-300",
};

export default function AlertsPage() {
  const navigate = useNavigate();
  const {
    sessions,
    activeSessionId,
    setActiveSessionId,
    refreshSessions,
    setLiveAlertsCount,
  } = useCapture();

  const [alerts, setAlerts] = useState([]);
  const [filterMode, setFilterMode] = useState("all");
  const [loading, setLoading] = useState(false);
  const [analyzing, setAnalyzing] = useState(false);
  const [error, setError] = useState(null);

  const loadAlerts = useCallback(async () => {
    if (!activeSessionId) {
      setAlerts([]);
      return;
    }
    setLoading(true);
    setError(null);
    try {
      const data = await api.listAlerts(activeSessionId);
      setAlerts(data);
      setLiveAlertsCount(data.filter((a) => !a.acknowledged).length);
    } catch (err) {
      setError(err);
    } finally {
      setLoading(false);
    }
  }, [activeSessionId, setLiveAlertsCount]);

  useEffect(() => {
    refreshSessions();
  }, [refreshSessions]);

  useEffect(() => {
    loadAlerts();
  }, [loadAlerts]);

  const handleReanalyze = async () => {
    if (!activeSessionId) return;
    setAnalyzing(true);
    setError(null);
    try {
      const res = await api.analyzeSession(activeSessionId);
      setAlerts(res.alerts);
      setLiveAlertsCount(res.alerts.filter((a) => !a.acknowledged).length);
    } catch (err) {
      setError(err);
    } finally {
      setAnalyzing(false);
    }
  };

  const handleToggleAck = async (alert) => {
    try {
      const updated = await api.updateAlert(alert.id, !alert.acknowledged);
      setAlerts((prev) => {
        const next = prev.map((item) => (item.id === updated.id ? updated : item));
        setLiveAlertsCount(next.filter((a) => !a.acknowledged).length);
        return next;
      });
    } catch (err) {
      setError(err);
    }
  };

  const visibleAlerts = alerts.filter((a) => {
    if (filterMode === "open") return !a.acknowledged;
    if (filterMode === "port_scan") return a.rule_key === "port_scan";
    if (filterMode === "traffic_spike") return a.rule_key === "traffic_spike";
    return true;
  });

  return (
    <div className="mx-auto max-w-5xl space-y-5">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h1 className="text-2xl font-bold tracking-tight text-slate-900 dark:text-white">
            Alerts
          </h1>
          <p className="mt-1 text-sm text-slate-500 dark:text-slate-400">
            Plain-language warnings for possible <TermTooltip term="Port Scan" /> and{" "}
            <TermTooltip term="Traffic Spike" /> patterns. Adjust thresholds in Settings.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <select
            aria-label="Alert session"
            value={activeSessionId || ""}
            onChange={(e) => setActiveSessionId(e.target.value)}
            className="rounded-lg border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 px-3 py-1.5 text-xs max-w-xs"
          >
            {sessions.length === 0 && <option value="">No sessions</option>}
            {sessions.map((s) => (
              <option key={s.id} value={s.id}>
                {s.name} ({s.packet_count.toLocaleString()} pkts)
              </option>
            ))}
          </select>
          <button
            type="button"
            disabled={!activeSessionId || analyzing}
            onClick={handleReanalyze}
            className="inline-flex items-center gap-1.5 rounded-lg bg-sky-600 hover:bg-sky-700 disabled:opacity-50 px-3 py-1.5 text-xs font-medium text-white transition-colors"
          >
            <RefreshCw className={`h-3.5 w-3.5 ${analyzing ? "animate-spin" : ""}`} />
            {analyzing ? "Scanning..." : "Re-run Detection"}
          </button>
        </div>
      </div>

      {error && <ErrorBanner error={error} onRetry={loadAlerts} />}

      {!activeSessionId ? (
        <EmptyState
          icon={Bell}
          title="No capture session selected"
          description="Load port_scan_demo.pcap or traffic_spike_demo.pcap from PCAP Files to see alerts in action."
          action={
            <button
              type="button"
              onClick={() => navigate("/files")}
              className="inline-flex items-center gap-1.5 rounded-lg bg-sky-600 hover:bg-sky-700 px-4 py-2 text-xs font-medium text-white"
            >
              <FileUp className="h-3.5 w-3.5" />
              Open PCAP Files
            </button>
          }
        />
      ) : (
        <>
          <div className="flex flex-wrap items-center gap-2">
            {[
              { id: "all", label: `All (${alerts.length})` },
              {
                id: "open",
                label: `Unacknowledged (${alerts.filter((a) => !a.acknowledged).length})`,
              },
              {
                id: "port_scan",
                label: `Port Scans (${alerts.filter((a) => a.rule_key === "port_scan").length})`,
              },
              {
                id: "traffic_spike",
                label: `Traffic Spikes (${alerts.filter((a) => a.rule_key === "traffic_spike").length})`,
              },
            ].map((tab) => (
              <button
                key={tab.id}
                type="button"
                onClick={() => setFilterMode(tab.id)}
                className={`rounded-full px-3 py-1 text-xs font-medium transition-colors ${
                  filterMode === tab.id
                    ? "bg-sky-600 text-white"
                    : "border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800"
                }`}
              >
                {tab.label}
              </button>
            ))}
          </div>

          {loading ? (
            <LoadingState label="Loading alerts..." />
          ) : visibleAlerts.length === 0 ? (
            <EmptyState
              icon={CheckCircle2}
              title="No matching alerts"
              description="Either traffic stayed within your configured thresholds, or try adjusting thresholds in Settings and clicking Re-run Detection."
            />
          ) : (
            <div className="space-y-3">
              {visibleAlerts.map((alert) => {
                const isScan = alert.rule_key === "port_scan";
                const Icon = isScan ? Radar : TrendingUp;
                const badge = SEVERITY_BADGE[alert.severity] || SEVERITY_BADGE.medium;

                return (
                  <div
                    key={alert.id}
                    className={`rounded-xl border p-4 transition-opacity ${
                      alert.acknowledged
                        ? "border-slate-200 dark:border-slate-800 bg-slate-50/70 dark:bg-slate-900/40 opacity-75"
                        : "border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900/80 shadow-sm"
                    }`}
                  >
                    <div className="flex flex-wrap items-start justify-between gap-3">
                      <div className="flex items-start gap-3 min-w-0 flex-1">
                        <div
                          className={`mt-0.5 rounded-lg p-2 shrink-0 ${
                            isScan
                              ? "bg-violet-500/15 text-violet-600 dark:text-violet-400"
                              : "bg-amber-500/15 text-amber-600 dark:text-amber-400"
                          }`}
                        >
                          <Icon className="h-4 w-4" />
                        </div>
                        <div className="min-w-0 flex-1">
                          <div className="flex flex-wrap items-center gap-2">
                            <span
                              className={`rounded border px-1.5 py-0.5 text-[10px] font-semibold uppercase ${badge}`}
                            >
                              {alert.severity}
                            </span>
                            <h3 className="text-sm font-semibold text-slate-900 dark:text-white">
                              {alert.title}
                            </h3>
                            {alert.acknowledged && (
                              <span className="inline-flex items-center gap-1 rounded bg-emerald-500/15 px-1.5 py-0.5 text-[10px] font-medium text-emerald-700 dark:text-emerald-300">
                                <CheckCircle2 className="h-3 w-3" />
                                Acknowledged
                              </span>
                            )}
                          </div>
                          <p className="mt-2 text-xs leading-relaxed text-slate-600 dark:text-slate-300">
                            {alert.explanation}
                          </p>

                          {/* Evidence chips */}
                          <div className="mt-3 flex flex-wrap gap-2 text-[11px] font-mono">
                            {alert.source_ip && (
                              <button
                                type="button"
                                onClick={() =>
                                  navigate(
                                    `/packets?session=${activeSessionId}&ip=${encodeURIComponent(
                                      alert.source_ip
                                    )}`
                                  )
                                }
                                className="rounded bg-slate-100 dark:bg-slate-800 px-2 py-0.5 text-slate-700 dark:text-slate-200 hover:bg-sky-500/20"
                              >
                                src: {alert.source_ip}
                              </button>
                            )}
                            {alert.target_ip && (
                              <span className="rounded bg-slate-100 dark:bg-slate-800 px-2 py-0.5 text-slate-700 dark:text-slate-200">
                                dst: {alert.target_ip}
                              </span>
                            )}
                            <span className="rounded bg-slate-100 dark:bg-slate-800 px-2 py-0.5 text-slate-500 dark:text-slate-400">
                              observed: {alert.observed_value} / threshold: {alert.threshold_value}
                            </span>
                          </div>
                        </div>
                      </div>

                      <button
                        type="button"
                        onClick={() => handleToggleAck(alert)}
                        className="inline-flex items-center gap-1 rounded-lg border border-slate-200 dark:border-slate-700 px-2.5 py-1.5 text-xs font-medium hover:bg-slate-100 dark:hover:bg-slate-800 shrink-0"
                      >
                        {alert.acknowledged ? (
                          <>
                            <RotateCcw className="h-3 w-3" />
                            Restore
                          </>
                        ) : (
                          <>
                            <AlertTriangle className="h-3 w-3 text-amber-500" />
                            Acknowledge
                          </>
                        )}
                      </button>
                    </div>
                  </div>
                );
              })}
            </div>
          )}
        </>
      )}
    </div>
  );
}
