import { useCallback, useEffect, useState } from "react";
import { useNavigate, useSearchParams } from "react-router-dom";
import { Download, FileUp, ListFilter, Lock, X } from "lucide-react";
import { api } from "../api/client";
import { useCapture } from "../context/CaptureContext";
import { EmptyState, ErrorBanner, LoadingState } from "../components/Common/StateViews";
import VirtualPacketTable from "../components/Packets/VirtualPacketTable";
import PacketFilters from "../components/Packets/PacketFilters";
import LayerTree from "../components/Packets/LayerTree";
import HexAsciiView from "../components/Packets/HexAsciiView";
import { DEFAULT_FILTERS } from "../utils/filters";
import { getProtocolStyle } from "../utils/protocols";
import { formatTimestamp } from "../utils/format";

const PAGE_SIZE = 5000;

export default function PacketsPage() {
  const navigate = useNavigate();
  const [searchParams, setSearchParams] = useSearchParams();
  const { sessions, activeSessionId, setActiveSessionId, refreshSessions } = useCapture();

  const [packets, setPackets] = useState([]);
  const [totalCount, setTotalCount] = useState(0);
  const [loading, setLoading] = useState(false);
  const [loadingMore, setLoadingMore] = useState(false);
  const [error, setError] = useState(null);

  const [selectedNumber, setSelectedNumber] = useState(null);
  const [detail, setDetail] = useState(null);
  const [detailLoading, setDetailLoading] = useState(false);
  const [activeLayer, setActiveLayer] = useState({ index: null, layer: null });

  const [filters, setFilters] = useState(() => ({
    protocol: searchParams.get("protocol") || DEFAULT_FILTERS.protocol,
    ip: searchParams.get("ip") || DEFAULT_FILTERS.ip,
    port: searchParams.get("port") || DEFAULT_FILTERS.port,
    search: searchParams.get("search") || DEFAULT_FILTERS.search,
  }));
  const [debouncedFilters, setDebouncedFilters] = useState(filters);

  useEffect(() => {
    const t = setTimeout(() => setDebouncedFilters(filters), 200);
    return () => clearTimeout(t);
  }, [filters]);

  // Sync URL ?session= param with shared context
  const urlSession = searchParams.get("session");
  useEffect(() => {
    if (urlSession && urlSession !== activeSessionId) {
      setActiveSessionId(urlSession);
    }
  }, [urlSession, activeSessionId, setActiveSessionId]);

  const effectiveSessionId = urlSession || activeSessionId;

  const loadPackets = useCallback(async (sessionId, activeFilters) => {
    if (!sessionId) {
      setPackets([]);
      setTotalCount(0);
      return;
    }
    setLoading(true);
    setError(null);
    setSelectedNumber(null);
    setDetail(null);
    setActiveLayer({ index: null, layer: null });
    try {
      const apiParams = { offset: 0, limit: PAGE_SIZE };
      if (activeFilters.protocol && activeFilters.protocol !== "ALL") {
        apiParams.protocol = activeFilters.protocol;
      }
      if (activeFilters.ip?.trim()) apiParams.ip = activeFilters.ip.trim();
      if (activeFilters.port?.trim()) apiParams.port = activeFilters.port.trim();
      if (activeFilters.search?.trim()) apiParams.search = activeFilters.search.trim();

      const data = await api.listPackets(sessionId, apiParams);
      setPackets(data.packets);
      setTotalCount(data.total);
    } catch (err) {
      setError(err);
      setPackets([]);
      setTotalCount(0);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    refreshSessions();
  }, [refreshSessions]);

  useEffect(() => {
    loadPackets(effectiveSessionId, debouncedFilters);
  }, [effectiveSessionId, debouncedFilters, loadPackets]);

  const handleLoadMore = async () => {
    if (!effectiveSessionId || loadingMore) return;
    setLoadingMore(true);
    try {
      const apiParams = { offset: packets.length, limit: PAGE_SIZE };
      if (debouncedFilters.protocol && debouncedFilters.protocol !== "ALL") {
        apiParams.protocol = debouncedFilters.protocol;
      }
      if (debouncedFilters.ip?.trim()) apiParams.ip = debouncedFilters.ip.trim();
      if (debouncedFilters.port?.trim()) apiParams.port = debouncedFilters.port.trim();
      if (debouncedFilters.search?.trim()) apiParams.search = debouncedFilters.search.trim();

      const data = await api.listPackets(effectiveSessionId, apiParams);
      setPackets((prev) => [...prev, ...data.packets]);
      setTotalCount(data.total);
    } catch (err) {
      setError(err);
    } finally {
      setLoadingMore(false);
    }
  };

  const handleSelectPacket = useCallback(
    async (pkt) => {
      if (!effectiveSessionId) return;
      setSelectedNumber(pkt.number);
      setDetailLoading(true);
      setActiveLayer({ index: null, layer: null });
      try {
        const full = await api.packetDetail(effectiveSessionId, pkt.number);
        setDetail(full);
        // Highlight first layer (Ethernet II) automatically for instant feedback
        if (full.layers?.length > 0) {
          setActiveLayer({ index: 0, layer: full.layers[0] });
        }
      } catch (err) {
        setError(err);
      } finally {
        setDetailLoading(false);
      }
    },
    [effectiveSessionId]
  );

  const handleSessionChange = (e) => {
    const id = e.target.value;
    setActiveSessionId(id);
    setSearchParams(id ? { session: id } : {});
  };

  const detailStyle = detail ? getProtocolStyle(detail.protocol) : null;

  return (
    <div className="flex h-full min-h-0 flex-col gap-3">
      {/* Top Toolbar */}
      <div className="flex flex-wrap items-center justify-between gap-3 shrink-0">
        <div>
          <h1 className="text-xl font-bold tracking-tight text-slate-900 dark:text-white">
            Packet Inspector
          </h1>
          <p className="text-xs text-slate-500 dark:text-slate-400">
            Click any packet to inspect its expandable layer tree and synchronized hex/ASCII dump.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <label htmlFor="session-select" className="text-xs text-slate-500 dark:text-slate-400">
            Session:
          </label>
          <select
            id="session-select"
            value={effectiveSessionId || ""}
            onChange={handleSessionChange}
            className="rounded-lg border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 px-3 py-1.5 text-xs text-slate-800 dark:text-slate-100 focus:outline-none focus:ring-2 focus:ring-sky-500/40 max-w-xs"
          >
            {sessions.length === 0 && <option value="">No sessions available</option>}
            {sessions.map((s) => (
              <option key={s.id} value={s.id}>
                {s.name} ({s.packet_count.toLocaleString()} pkts)
              </option>
            ))}
          </select>

          {effectiveSessionId && (
            <>
              <a
                href={api.exportCsvUrl(effectiveSessionId, debouncedFilters)}
                download
                title="Export filtered packets as formula-safe CSV"
                className="inline-flex items-center gap-1 rounded-lg border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 hover:bg-slate-100 dark:hover:bg-slate-800 px-2.5 py-1.5 text-xs font-medium transition-colors"
              >
                <Download className="h-3.5 w-3.5" />
                CSV
              </a>
              <a
                href={api.exportPcapUrl(effectiveSessionId)}
                download
                title="Export session as credential-masked PCAP"
                className="inline-flex items-center gap-1 rounded-lg border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 hover:bg-slate-100 dark:hover:bg-slate-800 px-2.5 py-1.5 text-xs font-medium transition-colors"
              >
                <Download className="h-3.5 w-3.5" />
                PCAP
              </a>
            </>
          )}

          {packets.length < totalCount && (
            <button
              type="button"
              disabled={loadingMore}
              onClick={handleLoadMore}
              className="inline-flex items-center gap-1 rounded-lg bg-sky-600 hover:bg-sky-700 disabled:opacity-50 px-3 py-1.5 text-xs font-medium text-white transition-colors"
            >
              <Download className="h-3.5 w-3.5" />
              {loadingMore
                ? "Loading..."
                : `Load next ${Math.min(PAGE_SIZE, totalCount - packets.length).toLocaleString()}`}
            </button>
          )}
        </div>
      </div>

      {effectiveSessionId && (
        <PacketFilters filters={filters} onChange={setFilters} className="shrink-0" />
      )}

      {error && <ErrorBanner error={error} />}

      {!effectiveSessionId && !loading && (
        <EmptyState
          icon={ListFilter}
          title="No capture session selected"
          description="Upload a PCAP file or load a synthetic sample capture first to inspect packets."
          action={
            <button
              type="button"
              onClick={() => navigate("/files")}
              className="inline-flex items-center gap-1.5 rounded-lg bg-sky-600 hover:bg-sky-700 px-4 py-2 text-xs font-medium text-white"
            >
              <FileUp className="h-3.5 w-3.5" />
              Go to PCAP Files
            </button>
          }
        />
      )}

      {loading && <LoadingState label="Loading packets..." />}

      {!loading && effectiveSessionId && packets.length === 0 && !error && (
        <EmptyState
          icon={ListFilter}
          title="This session has 0 packets"
          description="Try loading another session or uploading a capture containing packets."
        />
      )}

      {/* Split Pane: Virtualized Table + Detail Tree / Hex View */}
      {!loading && packets.length > 0 && (
        <div className="flex flex-1 min-h-0 flex-col gap-3">
          <VirtualPacketTable
            packets={packets}
            selectedNumber={selectedNumber}
            onSelect={handleSelectPacket}
            totalCount={totalCount}
            className={selectedNumber != null ? "flex-[1.15] min-h-[220px]" : "flex-1 min-h-[360px]"}
          />

          {selectedNumber != null && (
            <div className="flex flex-1 min-h-[240px] flex-col overflow-hidden rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900/80">
              {/* Detail Header */}
              <div className="flex shrink-0 items-center justify-between gap-3 border-b border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-900 px-3 py-2">
                <div className="flex items-center gap-2 min-w-0 text-xs">
                  <span className="font-mono font-bold text-slate-900 dark:text-white">
                    Packet #{selectedNumber}
                  </span>
                  {detail && (
                    <>
                      <span
                        className={`rounded border px-1.5 py-0.5 text-[10px] font-semibold ${detailStyle.badge}`}
                      >
                        {detail.protocol}
                      </span>
                      <span className="font-mono text-slate-500 dark:text-slate-400">
                        {formatTimestamp(detail.timestamp)} &middot; {detail.length} bytes
                      </span>
                      {detail.has_masked_data && (
                        <span className="inline-flex items-center gap-1 rounded bg-amber-500/15 px-1.5 py-0.5 text-[10px] font-medium text-amber-700 dark:text-amber-300">
                          <Lock className="h-2.5 w-2.5" />
                          Sensitive fields masked
                        </span>
                      )}
                    </>
                  )}
                </div>
                <button
                  type="button"
                  onClick={() => {
                    setSelectedNumber(null);
                    setDetail(null);
                  }}
                  aria-label="Close packet details"
                  className="rounded p-1 text-slate-400 hover:bg-slate-200 dark:hover:bg-slate-800 hover:text-slate-700 dark:hover:text-slate-200"
                >
                  <X className="h-4 w-4" />
                </button>
              </div>

              {/* Side-by-side Layer Tree & Hex/ASCII */}
              {detailLoading ? (
                <LoadingState label="Dissecting packet layers..." />
              ) : detail ? (
                <div className="grid flex-1 min-h-0 grid-cols-1 lg:grid-cols-2 divide-y lg:divide-y-0 lg:divide-x divide-slate-200 dark:divide-slate-800 overflow-hidden">
                  <div className="overflow-y-auto min-h-0">
                    <div className="sticky top-0 z-10 border-b border-slate-100 dark:border-slate-800 bg-slate-50/90 dark:bg-slate-900/90 px-3 py-1.5 text-[11px] font-semibold uppercase tracking-wide text-slate-500 dark:text-slate-400">
                      Protocol Layers (click to highlight bytes)
                    </div>
                    <LayerTree
                      key={detail.number}
                      layers={detail.layers}
                      activeLayerIndex={activeLayer.index}
                      onSelectLayer={(index, layer) => setActiveLayer({ index, layer })}
                    />
                  </div>
                  <div className="overflow-hidden min-h-0 flex flex-col">
                    <div className="border-b border-slate-100 dark:border-slate-800 bg-slate-50/90 dark:bg-slate-900/90 px-3 py-1.5 text-[11px] font-semibold uppercase tracking-wide text-slate-500 dark:text-slate-400">
                      Hex / ASCII View
                    </div>
                    <div className="flex-1 min-h-0 overflow-hidden">
                      <HexAsciiView
                        rawHex={detail.raw_hex}
                        highlightOffset={activeLayer.layer?.offset ?? null}
                        highlightLength={activeLayer.layer?.length ?? 0}
                        highlightLabel={activeLayer.layer?.name ?? ""}
                      />
                    </div>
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
