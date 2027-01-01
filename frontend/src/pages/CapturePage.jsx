import { useCallback, useEffect, useMemo, useState } from "react";
import {
  Pause,
  Play,
  Radio,
  RefreshCw,
  Square,
  Trash2,
  Wifi,
  WifiOff,
  X,
} from "lucide-react";
import { api } from "../api/client";
import { useCapture } from "../context/CaptureContext";
import { EmptyState, ErrorBanner, LoadingState } from "../components/Common/StateViews";
import TermTooltip from "../components/Common/TermTooltip";
import VirtualPacketTable from "../components/Packets/VirtualPacketTable";
import PacketFilters from "../components/Packets/PacketFilters";
import LayerTree from "../components/Packets/LayerTree";
import HexAsciiView from "../components/Packets/HexAsciiView";
import { DEFAULT_FILTERS, filterPacketsClientSide } from "../utils/filters";
import { formatBytes } from "../utils/format";

export default function CapturePage() {
  const {
    wsStatus,
    liveState,
    setLiveState,
    livePackets,
    setLivePackets,
    liveError,
    setLiveError,
    refreshSessions,
    setActiveSessionId,
  } = useCapture();

  const [interfaces, setInterfaces] = useState([]);
  const [selectedIface, setSelectedIface] = useState("");
  const [loadingIfaces, setLoadingIfaces] = useState(true);
  const [busyAction, setBusyAction] = useState(false);

  const [selectedNumber, setSelectedNumber] = useState(null);
  const [detail, setDetail] = useState(null);
  const [detailLoading, setDetailLoading] = useState(false);
  const [activeLayer, setActiveLayer] = useState({ index: null, layer: null });
  const [filters, setFilters] = useState({ ...DEFAULT_FILTERS });

  const filteredLivePackets = useMemo(
    () => filterPacketsClientSide(livePackets, filters),
    [livePackets, filters]
  );

  const loadInterfaces = useCallback(async () => {
    setLoadingIfaces(true);
    setLiveError(null);
    try {
      const list = await api.listInterfaces();
      setInterfaces(list);
      setSelectedIface((prev) => {
        if (prev && list.some((i) => i.name === prev)) return prev;
        return list[0]?.name || "";
      });
    } catch (err) {
      setLiveError(err);
      setInterfaces([]);
    } finally {
      setLoadingIfaces(false);
    }
  }, [setLiveError]);

  useEffect(() => {
    loadInterfaces();
  }, [loadInterfaces]);

  const runAction = async (fn, onDone) => {
    setBusyAction(true);
    setLiveError(null);
    try {
      const result = await fn();
      if (result) setLiveState(result);
      onDone?.(result);
    } catch (err) {
      setLiveError(err);
    } finally {
      setBusyAction(false);
    }
  };

  const handleStart = () =>
    runAction(
      () => api.startCapture(selectedIface),
      (state) => {
        setLivePackets([]);
        setSelectedNumber(null);
        setDetail(null);
        if (state?.session_id) setActiveSessionId(state.session_id);
        refreshSessions();
      }
    );

  const handlePause = () => runAction(() => api.pauseCapture());
  const handleResume = () => runAction(() => api.resumeCapture());
  const handleStop = () =>
    runAction(
      () => api.stopCapture(),
      () => refreshSessions()
    );
  const handleClear = () =>
    runAction(
      () => api.clearCapture(liveState.session_id),
      () => {
        setLivePackets([]);
        setSelectedNumber(null);
        setDetail(null);
        refreshSessions();
      }
    );

  const handleSelectPacket = useCallback(
    async (pkt) => {
      if (!liveState.session_id) return;
      setSelectedNumber(pkt.number);
      setDetailLoading(true);
      setActiveLayer({ index: null, layer: null });
      try {
        const full = await api.packetDetail(liveState.session_id, pkt.number);
        setDetail(full);
        if (full.layers?.length > 0) {
          setActiveLayer({ index: 0, layer: full.layers[0] });
        }
      } catch (err) {
        setLiveError(err);
      } finally {
        setDetailLoading(false);
      }
    },
    [liveState.session_id, setLiveError]
  );

  const isRunning = liveState.status === "running";
  const isPaused = liveState.status === "paused";
  const isActive = isRunning || isPaused;

  return (
    <div className="flex h-full min-h-0 flex-col gap-4">
      {/* Header & Controls */}
      <div className="flex flex-wrap items-start justify-between gap-3 shrink-0">
        <div>
          <h1 className="text-xl font-bold tracking-tight text-slate-900 dark:text-white">
            Live Capture
          </h1>
          <p className="text-xs text-slate-500 dark:text-slate-400">
            Select a <TermTooltip term="NIC" /> and stream packets in batches over WebSocket from a
            bounded background queue.
          </p>
        </div>

        <span
          className={`inline-flex items-center gap-1.5 rounded-full border px-2.5 py-1 text-[11px] font-medium ${
            wsStatus === "open"
              ? "border-emerald-300 dark:border-emerald-500/30 bg-emerald-50 dark:bg-emerald-950/40 text-emerald-700 dark:text-emerald-300"
              : "border-slate-300 dark:border-slate-700 bg-slate-100 dark:bg-slate-800 text-slate-500"
          }`}
        >
          {wsStatus === "open" ? (
            <Wifi className="h-3 w-3" />
          ) : (
            <WifiOff className="h-3 w-3" />
          )}
          WS: {wsStatus}
        </span>
      </div>

      {liveError && <ErrorBanner error={liveError} onRetry={loadInterfaces} />}

      {/* Interface selector + action buttons */}
      <div className="flex flex-wrap items-center gap-2.5 rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900/70 p-3 shrink-0">
        <div className="flex flex-1 min-w-[240px] items-center gap-2">
          <select
            aria-label="Network interface"
            value={selectedIface}
            disabled={isActive || loadingIfaces || interfaces.length === 0}
            onChange={(e) => setSelectedIface(e.target.value)}
            className="flex-1 rounded-lg border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-2 text-xs text-slate-900 dark:text-slate-100 focus:outline-none focus:ring-2 focus:ring-sky-500/40 disabled:opacity-60"
          >
            {interfaces.length === 0 && (
              <option value="">
                {loadingIfaces ? "Scanning interfaces..." : "No capture interfaces available"}
              </option>
            )}
            {interfaces.map((iface) => (
              <option key={iface.name} value={iface.name}>
                {iface.friendly_name}
                {iface.ip ? ` — ${iface.ip}` : ""}
                {iface.is_loopback ? " (Loopback)" : ""}
              </option>
            ))}
          </select>
          <button
            type="button"
            disabled={isActive || loadingIfaces}
            onClick={loadInterfaces}
            aria-label="Refresh interfaces"
            className="rounded-lg border border-slate-200 dark:border-slate-700 p-2 text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800 disabled:opacity-50"
          >
            <RefreshCw className={`h-4 w-4 ${loadingIfaces ? "animate-spin" : ""}`} />
          </button>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          {!isActive ? (
            <button
              type="button"
              disabled={busyAction || !selectedIface}
              onClick={handleStart}
              className="inline-flex items-center gap-1.5 rounded-lg bg-emerald-600 hover:bg-emerald-700 disabled:opacity-50 px-3.5 py-2 text-xs font-semibold text-white transition-colors"
            >
              <Play className="h-3.5 w-3.5" />
              Start
            </button>
          ) : isRunning ? (
            <button
              type="button"
              disabled={busyAction}
              onClick={handlePause}
              className="inline-flex items-center gap-1.5 rounded-lg bg-amber-500 hover:bg-amber-600 disabled:opacity-50 px-3.5 py-2 text-xs font-semibold text-white transition-colors"
            >
              <Pause className="h-3.5 w-3.5" />
              Pause
            </button>
          ) : (
            <button
              type="button"
              disabled={busyAction}
              onClick={handleResume}
              className="inline-flex items-center gap-1.5 rounded-lg bg-emerald-600 hover:bg-emerald-700 disabled:opacity-50 px-3.5 py-2 text-xs font-semibold text-white transition-colors"
            >
              <Play className="h-3.5 w-3.5" />
              Resume
            </button>
          )}

          <button
            type="button"
            disabled={busyAction || !isActive}
            onClick={handleStop}
            className="inline-flex items-center gap-1.5 rounded-lg bg-red-600 hover:bg-red-700 disabled:opacity-40 px-3.5 py-2 text-xs font-semibold text-white transition-colors"
          >
            <Square className="h-3.5 w-3.5" />
            Stop
          </button>

          <button
            type="button"
            disabled={busyAction || (livePackets.length === 0 && liveState.packet_count === 0)}
            onClick={handleClear}
            className="inline-flex items-center gap-1.5 rounded-lg border border-slate-200 dark:border-slate-700 hover:bg-slate-100 dark:hover:bg-slate-800 disabled:opacity-40 px-3 py-2 text-xs font-medium transition-colors"
          >
            <Trash2 className="h-3.5 w-3.5" />
            Clear
          </button>
        </div>
      </div>

      {/* Live Counters */}
      <div className="grid grid-cols-2 sm:grid-cols-4 gap-3 shrink-0">
        <Counter label="Status" value={liveState.status.toUpperCase()} />
        <Counter label="Captured" value={`${liveState.packet_count.toLocaleString()} pkts`} />
        <Counter label="Traffic" value={formatBytes(liveState.total_bytes)} />
        <Counter
          label="Dropped (Queue Full)"
          value={liveState.dropped_count.toLocaleString()}
          warn={liveState.dropped_count > 0}
        />
      </div>

      {/* Live Packet Table & Inline Detail View */}
      {livePackets.length === 0 ? (
        <EmptyState
          icon={Radio}
          title={
            isRunning
              ? "Listening for packets..."
              : isPaused
              ? "Capture is paused"
              : "Ready to capture"
          }
          description={
            isRunning
              ? "Packets arriving on the selected interface will appear here in batched real-time updates."
              : "Choose a network interface above and click Start. On Windows, make sure the backend runs as Administrator with Npcap installed."
          }
        />
      ) : (
        <div className="flex flex-1 min-h-0 flex-col gap-3">
          <PacketFilters filters={filters} onChange={setFilters} className="shrink-0" />
          <VirtualPacketTable
            packets={filteredLivePackets}
            selectedNumber={selectedNumber}
            onSelect={handleSelectPacket}
            totalCount={livePackets.length}
            className={selectedNumber != null ? "flex-[1.15] min-h-[200px]" : "flex-1 min-h-[300px]"}
          />

          {selectedNumber != null && (
            <div className="flex flex-1 min-h-[220px] flex-col overflow-hidden rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900/80">
              <div className="flex shrink-0 items-center justify-between border-b border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-900 px-3 py-1.5 text-xs">
                <span className="font-mono font-semibold">Packet #{selectedNumber}</span>
                <button
                  type="button"
                  onClick={() => {
                    setSelectedNumber(null);
                    setDetail(null);
                  }}
                  className="rounded p-1 text-slate-400 hover:bg-slate-200 dark:hover:bg-slate-800"
                >
                  <X className="h-4 w-4" />
                </button>
              </div>
              {detailLoading ? (
                <LoadingState label="Dissecting packet..." />
              ) : detail ? (
                <div className="grid flex-1 min-h-0 grid-cols-1 lg:grid-cols-2 divide-y lg:divide-y-0 lg:divide-x divide-slate-200 dark:divide-slate-800 overflow-hidden">
                  <div className="overflow-y-auto min-h-0">
                    <LayerTree
                      key={detail.number}
                      layers={detail.layers}
                      activeLayerIndex={activeLayer.index}
                      onSelectLayer={(index, layer) => setActiveLayer({ index, layer })}
                    />
                  </div>
                  <div className="overflow-hidden min-h-0">
                    <HexAsciiView
                      rawHex={detail.raw_hex}
                      highlightOffset={activeLayer.layer?.offset ?? null}
                      highlightLength={activeLayer.layer?.length ?? 0}
                      highlightLabel={activeLayer.layer?.name ?? ""}
                    />
                  </div>
                </div>
              ) : null}
            </div>
          )}
        </div>
      )}
    </div>
  );
}

function Counter({ label, value, warn = false }) {
  return (
    <div
      className={`rounded-xl border px-3 py-2 ${
        warn
          ? "border-amber-300 dark:border-amber-500/40 bg-amber-50 dark:bg-amber-950/30"
          : "border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900/70"
      }`}
    >
      <p className="text-[10px] font-medium uppercase tracking-wide text-slate-500 dark:text-slate-400">
        {label}
      </p>
      <p
        className={`mt-0.5 font-mono text-sm font-bold ${
          warn ? "text-amber-700 dark:text-amber-300" : "text-slate-900 dark:text-white"
        }`}
      >
        {value}
      </p>
    </div>
  );
}
