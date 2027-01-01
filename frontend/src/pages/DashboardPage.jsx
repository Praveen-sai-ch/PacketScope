import { useCallback, useEffect, useState } from "react";
import { useNavigate } from "react-router-dom";
import {
  Activity,
  BarChart3,
  CheckCircle2,
  Database,
  FileUp,
  Gauge,
  HardDrive,
  Lock,
  Network,
  RefreshCw,
} from "lucide-react";
import {
  Area,
  AreaChart,
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  Pie,
  PieChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import { api } from "../api/client";
import { useCapture } from "../context/CaptureContext";
import { useTheme } from "../context/ThemeContext";
import { EmptyState, ErrorBanner, LoadingState } from "../components/Common/StateViews";
import TermTooltip from "../components/Common/TermTooltip";
import PacketFilters from "../components/Packets/PacketFilters";
import { DEFAULT_FILTERS } from "../utils/filters";
import { formatBytes } from "../utils/format";
import { getProtocolStyle } from "../utils/protocols";

export default function DashboardPage() {
  const navigate = useNavigate();
  const { theme } = useTheme();
  const {
    sessions,
    activeSessionId,
    setActiveSessionId,
    refreshSessions,
    liveState,
  } = useCapture();

  const [health, setHealth] = useState(null);
  const [filters, setFilters] = useState({ ...DEFAULT_FILTERS });
  const [debouncedFilters, setDebouncedFilters] = useState({ ...DEFAULT_FILTERS });
  const [metrics, setMetrics] = useState(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState(null);

  // Debounce text filters slightly so typing doesn't spam the API
  useEffect(() => {
    const t = setTimeout(() => setDebouncedFilters(filters), 250);
    return () => clearTimeout(t);
  }, [filters]);

  useEffect(() => {
    api.health().then(setHealth).catch(() => {});
    refreshSessions();
  }, [refreshSessions]);

  const loadMetrics = useCallback(async () => {
    if (!activeSessionId) {
      setMetrics(null);
      return;
    }
    setLoading(true);
    setError(null);
    try {
      const data = await api.sessionMetrics(activeSessionId, debouncedFilters);
      setMetrics(data);
    } catch (err) {
      setError(err);
    } finally {
      setLoading(false);
    }
  }, [activeSessionId, debouncedFilters]);

  useEffect(() => {
    loadMetrics();
  }, [loadMetrics]);

  // Periodically refresh charts while viewing an actively capturing session
  useEffect(() => {
    if (liveState.status !== "running" || liveState.session_id !== activeSessionId) return;
    const id = setInterval(loadMetrics, 2500);
    return () => clearInterval(id);
  }, [liveState.status, liveState.session_id, activeSessionId, loadMetrics]);

  const isDark = theme === "dark";
  const gridColor = isDark ? "#1e293b" : "#e2e8f0";
  const axisColor = isDark ? "#94a3b8" : "#475569";
  const tooltipStyle = {
    backgroundColor: isDark ? "#0f172a" : "#ffffff",
    borderColor: isDark ? "#334155" : "#cbd5e1",
    borderRadius: "8px",
    fontSize: "12px",
    color: isDark ? "#f1f5f9" : "#0f172a",
  };

  const drillToPackets = (extra) => {
    if (!activeSessionId) return;
    const q = new URLSearchParams({ session: activeSessionId, ...extra });
    navigate(`/packets?${q.toString()}`);
  };

  return (
    <div className="mx-auto max-w-7xl space-y-5">
      {/* Header & Session Picker */}
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h1 className="text-2xl font-bold tracking-tight text-slate-900 dark:text-white">
            Dashboard
          </h1>
          <p className="mt-1 text-sm text-slate-500 dark:text-slate-400">
            Protocol distribution, <TermTooltip term="PPS" />, <TermTooltip term="BPS" />, and top
            talkers. Click any protocol or IP to filter packets.
          </p>
        </div>

        <div className="flex items-center gap-2">
          <select
            aria-label="Dashboard session"
            value={activeSessionId || ""}
            onChange={(e) => setActiveSessionId(e.target.value)}
            className="rounded-lg border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 px-3 py-1.5 text-xs text-slate-800 dark:text-slate-100 max-w-xs"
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
            onClick={loadMetrics}
            aria-label="Refresh dashboard"
            className="rounded-lg border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 p-1.5 text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800"
          >
            <RefreshCw className={`h-4 w-4 ${loading ? "animate-spin" : ""}`} />
          </button>
        </div>
      </div>

      {/* Compact System Status Strip */}
      {health && (
        <div className="flex flex-wrap items-center gap-x-5 gap-y-2 rounded-xl border border-slate-200 dark:border-slate-800 bg-white/70 dark:bg-slate-900/50 px-4 py-2 text-xs text-slate-600 dark:text-slate-300">
          <span className="inline-flex items-center gap-1.5">
            <CheckCircle2 className="h-3.5 w-3.5 text-emerald-500" />
            API: <strong>127.0.0.1</strong>
          </span>
          <span className="inline-flex items-center gap-1.5">
            <Database className="h-3.5 w-3.5 text-violet-500" />
            SQLite <TermTooltip term="WAL" />
          </span>
          <span className="inline-flex items-center gap-1.5">
            <HardDrive
              className={`h-3.5 w-3.5 ${
                health.capture_driver?.installed ? "text-emerald-500" : "text-amber-500"
              }`}
            />
            {health.capture_driver?.driver}:{" "}
            <strong>{health.capture_driver?.installed ? "Ready" : "Missing"}</strong>
          </span>
          <span className="inline-flex items-center gap-1.5">
            <Lock className="h-3.5 w-3.5 text-amber-500" />
            Credential masking active
          </span>
        </div>
      )}

      {error && <ErrorBanner error={error} onRetry={loadMetrics} />}

      {!activeSessionId && !loading && (
        <EmptyState
          icon={BarChart3}
          title="No session selected for analytics"
          description="Upload a PCAP file, load a sample capture, or start a live capture to visualize traffic trends."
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
      )}

      {activeSessionId && (
        <PacketFilters filters={filters} onChange={setFilters} />
      )}

      {loading && !metrics && <LoadingState label="Aggregating traffic metrics..." />}

      {metrics && (
        <>
          {/* KPI Cards */}
          <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
            <KpiCard
              icon={Activity}
              label="Total Packets"
              value={metrics.summary.total_packets.toLocaleString()}
              sub={`${metrics.summary.masked_packets} with masked fields`}
            />
            <KpiCard
              icon={HardDrive}
              label="Total Traffic"
              value={formatBytes(metrics.summary.total_bytes)}
              sub={`Duration: ${metrics.summary.duration_seconds}s`}
            />
            <KpiCard
              icon={Gauge}
              label={<span>Avg <TermTooltip term="PPS" /></span>}
              value={`${metrics.summary.avg_pps} pkt/s`}
              sub={`Avg rate: ${formatBytes(metrics.summary.avg_bps)}/s`}
            />
            <KpiCard
              icon={Network}
              label="Unique Hosts"
              value={`${metrics.summary.unique_src_ips} / ${metrics.summary.unique_dst_ips}`}
              sub="Source / Destination IPs"
            />
          </div>

          {metrics.summary.total_packets === 0 ? (
            <EmptyState
              icon={BarChart3}
              title="No packets match your current filters"
              description="Try clearing or broadening the protocol, IP, port, or search filter."
            />
          ) : (
            <div className="grid gap-4 lg:grid-cols-2">
              {/* Protocol Distribution */}
              <ChartCard
                title="Protocol Distribution"
                subtitle="Click a slice to inspect packets of that protocol"
              >
                <div className="flex flex-col sm:flex-row items-center gap-4 h-64">
                  <div className="flex-1 h-full w-full min-w-[180px]">
                    <ResponsiveContainer width="100%" height="100%">
                      <PieChart>
                        <Pie
                          data={metrics.protocol_distribution}
                          dataKey="count"
                          nameKey="protocol"
                          innerRadius={52}
                          outerRadius={88}
                          paddingAngle={2}
                          onClick={(entry) =>
                            entry?.protocol && drillToPackets({ protocol: entry.protocol })
                          }
                          className="cursor-pointer"
                        >
                          {metrics.protocol_distribution.map((entry) => (
                            <Cell
                              key={entry.protocol}
                              fill={getProtocolStyle(entry.protocol).color}
                            />
                          ))}
                        </Pie>
                        <Tooltip contentStyle={tooltipStyle} />
                      </PieChart>
                    </ResponsiveContainer>
                  </div>
                  <div className="w-full sm:w-44 space-y-1.5 text-xs overflow-y-auto max-h-56 pr-1">
                    {metrics.protocol_distribution.map((row) => {
                      const st = getProtocolStyle(row.protocol);
                      const pct = (
                        (row.count / metrics.summary.total_packets) *
                        100
                      ).toFixed(1);
                      return (
                        <button
                          key={row.protocol}
                          type="button"
                          onClick={() => drillToPackets({ protocol: row.protocol })}
                          className="flex w-full items-center justify-between rounded px-2 py-1 hover:bg-slate-100 dark:hover:bg-slate-800/70 transition-colors"
                        >
                          <span className="flex items-center gap-2">
                            <span
                              className="h-2.5 w-2.5 rounded-full"
                              style={{ backgroundColor: st.color }}
                            />
                            <span className="font-medium">{row.protocol}</span>
                          </span>
                          <span className="font-mono text-slate-500 dark:text-slate-400">
                            {row.count} ({pct}%)
                          </span>
                        </button>
                      );
                    })}
                  </div>
                </div>
              </ChartCard>

              {/* Packets Per Second */}
              <ChartCard
                title="Packets Per Second (PPS)"
                subtitle={`Bucket width: ${metrics.bucket_seconds}s`}
              >
                <div className="h-64">
                  <ResponsiveContainer width="100%" height="100%">
                    <AreaChart data={metrics.timeline}>
                      <CartesianGrid strokeDasharray="3 3" stroke={gridColor} />
                      <XAxis dataKey="label" tick={{ fill: axisColor, fontSize: 10 }} />
                      <YAxis tick={{ fill: axisColor, fontSize: 10 }} />
                      <Tooltip contentStyle={tooltipStyle} />
                      <Area
                        type="monotone"
                        dataKey="pps"
                        name="PPS"
                        stroke="#3b82f6"
                        fill="#3b82f6"
                        fillOpacity={0.2}
                        strokeWidth={2}
                      />
                    </AreaChart>
                  </ResponsiveContainer>
                </div>
              </ChartCard>

              {/* Bandwidth Over Time */}
              <ChartCard
                title="Bandwidth Over Time (Bytes/sec)"
                subtitle={`Bucket width: ${metrics.bucket_seconds}s`}
              >
                <div className="h-64">
                  <ResponsiveContainer width="100%" height="100%">
                    <AreaChart data={metrics.timeline}>
                      <CartesianGrid strokeDasharray="3 3" stroke={gridColor} />
                      <XAxis dataKey="label" tick={{ fill: axisColor, fontSize: 10 }} />
                      <YAxis
                        tick={{ fill: axisColor, fontSize: 10 }}
                        tickFormatter={(v) => formatBytes(v)}
                        width={68}
                      />
                      <Tooltip
                        contentStyle={tooltipStyle}
                        formatter={(val) => [`${formatBytes(val)}/s`, "Bandwidth"]}
                      />
                      <Area
                        type="monotone"
                        dataKey="bps"
                        name="Bandwidth"
                        stroke="#10b981"
                        fill="#10b981"
                        fillOpacity={0.2}
                        strokeWidth={2}
                      />
                    </AreaChart>
                  </ResponsiveContainer>
                </div>
              </ChartCard>

              {/* Top Talkers (Source & Destination) */}
              <ChartCard
                title="Top Source & Destination IPs"
                subtitle="Click a bar to filter packets by that host"
              >
                <div className="grid grid-cols-1 sm:grid-cols-2 gap-4 h-64">
                  <div className="flex flex-col min-h-0">
                    <p className="text-[11px] font-semibold uppercase tracking-wide text-slate-500 mb-1">
                      Top Sources
                    </p>
                    <div className="flex-1 min-h-0">
                      <ResponsiveContainer width="100%" height="100%">
                        <BarChart
                          data={metrics.top_src_ips}
                          layout="vertical"
                          margin={{ left: 0, right: 12 }}
                        >
                          <CartesianGrid strokeDasharray="3 3" stroke={gridColor} horizontal={false} />
                          <XAxis type="number" tick={{ fill: axisColor, fontSize: 10 }} />
                          <YAxis
                            type="category"
                            dataKey="ip"
                            tick={{ fill: axisColor, fontSize: 10 }}
                            width={102}
                          />
                          <Tooltip contentStyle={tooltipStyle} />
                          <Bar
                            dataKey="count"
                            name="Packets"
                            fill="#8b5cf6"
                            radius={[0, 4, 4, 0]}
                            className="cursor-pointer"
                            onClick={(entry) =>
                              entry?.ip && drillToPackets({ ip: entry.ip })
                            }
                          />
                        </BarChart>
                      </ResponsiveContainer>
                    </div>
                  </div>
                  <div className="flex flex-col min-h-0">
                    <p className="text-[11px] font-semibold uppercase tracking-wide text-slate-500 mb-1">
                      Top Destinations
                    </p>
                    <div className="flex-1 min-h-0">
                      <ResponsiveContainer width="100%" height="100%">
                        <BarChart
                          data={metrics.top_dst_ips}
                          layout="vertical"
                          margin={{ left: 0, right: 12 }}
                        >
                          <CartesianGrid strokeDasharray="3 3" stroke={gridColor} horizontal={false} />
                          <XAxis type="number" tick={{ fill: axisColor, fontSize: 10 }} />
                          <YAxis
                            type="category"
                            dataKey="ip"
                            tick={{ fill: axisColor, fontSize: 10 }}
                            width={102}
                          />
                          <Tooltip contentStyle={tooltipStyle} />
                          <Bar
                            dataKey="count"
                            name="Packets"
                            fill="#f59e0b"
                            radius={[0, 4, 4, 0]}
                            className="cursor-pointer"
                            onClick={(entry) =>
                              entry?.ip && drillToPackets({ ip: entry.ip })
                            }
                          />
                        </BarChart>
                      </ResponsiveContainer>
                    </div>
                  </div>
                </div>
              </ChartCard>
            </div>
          )}
        </>
      )}
    </div>
  );
}

function KpiCard({ icon: Icon, label, value, sub }) {
  return (
    <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900/70 p-4">
      <div className="flex items-center justify-between text-xs text-slate-500 dark:text-slate-400">
        <span>{label}</span>
        <Icon className="h-4 w-4 text-sky-500" />
      </div>
      <div className="mt-1.5 font-mono text-xl font-bold text-slate-900 dark:text-white">
        {value}
      </div>
      <p className="mt-0.5 text-[11px] text-slate-500 dark:text-slate-400">{sub}</p>
    </div>
  );
}

function ChartCard({ title, subtitle, children }) {
  return (
    <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900/70 p-4">
      <div className="mb-3">
        <h2 className="text-sm font-semibold text-slate-900 dark:text-white">{title}</h2>
        {subtitle && (
          <p className="text-[11px] text-slate-500 dark:text-slate-400">{subtitle}</p>
        )}
      </div>
      {children}
    </div>
  );
}
