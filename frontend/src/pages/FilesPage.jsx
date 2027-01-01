import { useEffect, useRef, useState } from "react";
import { useNavigate } from "react-router-dom";
import {
  CheckCircle2,
  Download,
  Eye,
  FileArchive,
  FileUp,
  Lock,
  Sparkles,
  Trash2,
} from "lucide-react";
import { api } from "../api/client";
import { useCapture } from "../context/CaptureContext";
import { EmptyState, ErrorBanner, LoadingState } from "../components/Common/StateViews";
import TermTooltip from "../components/Common/TermTooltip";
import { formatBytes, formatTimestamp } from "../utils/format";
import { getProtocolStyle } from "../utils/protocols";

export default function FilesPage() {
  const navigate = useNavigate();
  const fileInputRef = useRef(null);
  const { sessions, activeSessionId, setActiveSessionId, refreshSessions } = useCapture();

  const [samples, setSamples] = useState([]);
  const [dragging, setDragging] = useState(false);
  const [uploading, setUploading] = useState(false);
  const [loadingSample, setLoadingSample] = useState(null);
  const [error, setError] = useState(null);
  const [successMsg, setSuccessMsg] = useState("");
  const [preview, setPreview] = useState(null);
  const [previewLoading, setPreviewLoading] = useState(false);

  useEffect(() => {
    api.listSamples().then(setSamples).catch(() => {});
  }, []);

  const handleUpload = async (file) => {
    if (!file) return;
    setUploading(true);
    setError(null);
    setSuccessMsg("");
    try {
      const created = await api.uploadPcap(file);
      await refreshSessions();
      setActiveSessionId(created.id);
      setSuccessMsg(
        `Parsed ${created.packet_count.toLocaleString()} packets from ${created.source_filename}.`
      );
      await openPreview(created.id, created.name);
    } catch (err) {
      setError(err);
    } finally {
      setUploading(false);
      if (fileInputRef.current) fileInputRef.current.value = "";
    }
  };

  const handleLoadSample = async (filename) => {
    setLoadingSample(filename);
    setError(null);
    setSuccessMsg("");
    try {
      const created = await api.loadSample(filename);
      await refreshSessions();
      setActiveSessionId(created.id);
      setSuccessMsg(
        `Loaded sample ${filename} (${created.packet_count.toLocaleString()} packets).`
      );
      await openPreview(created.id, created.name);
    } catch (err) {
      setError(err);
    } finally {
      setLoadingSample(null);
    }
  };

  const handleDelete = async (session) => {
    setError(null);
    try {
      await api.deleteSession(session.id);
      if (preview?.sessionId === session.id) setPreview(null);
      await refreshSessions();
    } catch (err) {
      setError(err);
    }
  };

  const openPreview = async (sessionId, name) => {
    setPreviewLoading(true);
    setActiveSessionId(sessionId);
    try {
      const data = await api.listPackets(sessionId, { limit: 15 });
      setPreview({ sessionId, name, total: data.total, packets: data.packets });
    } catch (err) {
      setError(err);
    } finally {
      setPreviewLoading(false);
    }
  };

  return (
    <div className="mx-auto max-w-6xl space-y-6">
      <div>
        <h1 className="text-2xl font-bold tracking-tight text-slate-900 dark:text-white">
          PCAP Files
        </h1>
        <p className="mt-1 text-sm text-slate-500 dark:text-slate-400">
          Upload and analyze <TermTooltip term="PCAP" /> files (<code>.pcap</code> /{" "}
          <code>.pcapng</code>, max 50 MB). Files are validated by extension, size, and magic bytes.
        </p>
      </div>

      {error && <ErrorBanner error={error} />}

      {successMsg && (
        <div className="flex items-center gap-2 rounded-xl border border-emerald-300 dark:border-emerald-500/30 bg-emerald-50 dark:bg-emerald-950/30 px-4 py-2.5 text-xs text-emerald-900 dark:text-emerald-200">
          <CheckCircle2 className="h-4 w-4 text-emerald-600 dark:text-emerald-400 shrink-0" />
          <span>{successMsg}</span>
        </div>
      )}

      {/* Upload Dropzone */}
      <div
        onDragOver={(e) => {
          e.preventDefault();
          setDragging(true);
        }}
        onDragLeave={() => setDragging(false)}
        onDrop={(e) => {
          e.preventDefault();
          setDragging(false);
          const dropped = e.dataTransfer.files?.[0];
          handleUpload(dropped);
        }}
        className={`flex flex-col items-center justify-center rounded-2xl border-2 border-dashed p-8 text-center transition-colors ${
          dragging
            ? "border-sky-500 bg-sky-500/10"
            : "border-slate-300 dark:border-slate-700 bg-white/70 dark:bg-slate-900/50 hover:border-sky-400"
        }`}
      >
        <div className="mb-3 rounded-full bg-sky-500/15 p-3 text-sky-600 dark:text-sky-400">
          <FileUp className="h-6 w-6" />
        </div>
        <h2 className="text-sm font-semibold text-slate-900 dark:text-white">
          {uploading ? "Validating & parsing packets..." : "Drop a .pcap or .pcapng file here"}
        </h2>
        <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">
          Credentials &amp; auth headers are masked automatically before saving.
        </p>
        <input
          ref={fileInputRef}
          type="file"
          accept=".pcap,.pcapng"
          className="hidden"
          onChange={(e) => handleUpload(e.target.files?.[0])}
        />
        <button
          type="button"
          disabled={uploading}
          onClick={() => fileInputRef.current?.click()}
          className="mt-4 rounded-lg bg-sky-600 hover:bg-sky-700 disabled:opacity-50 px-4 py-2 text-xs font-medium text-white transition-colors"
        >
          {uploading ? "Processing..." : "Choose File"}
        </button>
      </div>

      {/* Bundled Sample Captures */}
      {samples.length > 0 && (
        <div className="space-y-3">
          <div className="flex items-center gap-2 text-sm font-semibold text-slate-900 dark:text-white">
            <Sparkles className="h-4 w-4 text-violet-500" />
            <span>Synthetic Sample Captures (safe demo data)</span>
          </div>
          <div className="grid gap-3 md:grid-cols-3">
            {samples.map((s) => (
              <div
                key={s.filename}
                className="flex flex-col justify-between rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900/70 p-4"
              >
                <div>
                  <p className="font-mono text-xs font-semibold text-slate-900 dark:text-white">
                    {s.filename}
                  </p>
                  <p className="mt-1 text-xs leading-relaxed text-slate-500 dark:text-slate-400">
                    {s.description}
                  </p>
                </div>
                <div className="mt-3 flex items-center justify-between pt-2 border-t border-slate-100 dark:border-slate-800">
                  <span className="text-[11px] font-mono text-slate-400">
                    {formatBytes(s.size_bytes)}
                  </span>
                  <button
                    type="button"
                    disabled={loadingSample === s.filename}
                    onClick={() => handleLoadSample(s.filename)}
                    className="rounded-md bg-slate-900 dark:bg-slate-100 text-white dark:text-slate-900 hover:opacity-90 disabled:opacity-50 px-2.5 py-1 text-[11px] font-medium transition-opacity"
                  >
                    {loadingSample === s.filename ? "Loading..." : "Load Sample"}
                  </button>
                </div>
              </div>
            ))}
          </div>
        </div>
      )}

      {/* Sessions Table */}
      <div className="space-y-3">
        <h2 className="text-sm font-semibold text-slate-900 dark:text-white">
          Saved Sessions ({sessions.length})
        </h2>
        {sessions.length === 0 ? (
          <EmptyState
            icon={FileArchive}
            title="No capture sessions yet"
            description="Upload a .pcap/.pcapng file or load one of the safe sample captures above."
          />
        ) : (
          <div className="overflow-x-auto rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900/70">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-900 text-slate-500 dark:text-slate-400">
                <tr>
                  <th className="px-4 py-2.5 font-medium">Session</th>
                  <th className="px-4 py-2.5 font-medium">Source</th>
                  <th className="px-4 py-2.5 font-medium">Packets</th>
                  <th className="px-4 py-2.5 font-medium">Size</th>
                  <th className="px-4 py-2.5 font-medium">Status</th>
                  <th className="px-4 py-2.5 font-medium text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100 dark:divide-slate-800">
                {sessions.map((s) => (
                  <tr
                    key={s.id}
                    className={
                      s.id === activeSessionId
                        ? "bg-sky-500/5"
                        : "hover:bg-slate-50 dark:hover:bg-slate-800/40"
                    }
                  >
                    <td className="px-4 py-2.5 font-medium text-slate-900 dark:text-white">
                      {s.name}
                    </td>
                    <td className="px-4 py-2.5 uppercase text-[11px] text-slate-500">
                      {s.source_type}
                    </td>
                    <td className="px-4 py-2.5 font-mono">
                      {s.packet_count.toLocaleString()}
                    </td>
                    <td className="px-4 py-2.5 font-mono">{formatBytes(s.total_bytes)}</td>
                    <td className="px-4 py-2.5">
                      <span className="rounded-full bg-emerald-500/15 px-2 py-0.5 text-[11px] font-medium text-emerald-700 dark:text-emerald-300">
                        {s.status}
                      </span>
                    </td>
                    <td className="px-4 py-2.5 text-right">
                      <div className="inline-flex items-center gap-1.5">
                        <button
                          type="button"
                          onClick={() => openPreview(s.id, s.name)}
                          className="inline-flex items-center gap-1 rounded-md border border-slate-200 dark:border-slate-700 px-2 py-1 text-[11px] font-medium hover:bg-slate-100 dark:hover:bg-slate-800"
                        >
                          <Eye className="h-3 w-3" />
                          Preview
                        </button>
                        <button
                          type="button"
                          onClick={() => {
                            setActiveSessionId(s.id);
                            navigate(`/packets?session=${s.id}`);
                          }}
                          className="rounded-md bg-sky-600/15 text-sky-700 dark:text-sky-300 hover:bg-sky-600/25 px-2 py-1 text-[11px] font-medium"
                        >
                          Open
                        </button>
                        <a
                          href={api.exportCsvUrl(s.id)}
                          download
                          title="Download CSV"
                          className="inline-flex items-center gap-0.5 rounded-md border border-slate-200 dark:border-slate-700 px-1.5 py-1 text-[11px] hover:bg-slate-100 dark:hover:bg-slate-800"
                        >
                          <Download className="h-3 w-3" />
                          CSV
                        </a>
                        <a
                          href={api.exportPcapUrl(s.id)}
                          download
                          title="Download masked PCAP"
                          className="inline-flex items-center gap-0.5 rounded-md border border-slate-200 dark:border-slate-700 px-1.5 py-1 text-[11px] hover:bg-slate-100 dark:hover:bg-slate-800"
                        >
                          <Download className="h-3 w-3" />
                          PCAP
                        </a>
                        <button
                          type="button"
                          onClick={() => handleDelete(s)}
                          aria-label={`Delete ${s.name}`}
                          className="rounded-md p-1 text-slate-400 hover:bg-red-500/15 hover:text-red-500"
                        >
                          <Trash2 className="h-3.5 w-3.5" />
                        </button>
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {/* Quick Packet Preview (Phase 2 verification; full virtualized table & detail tree in Phase 3) */}
      {previewLoading && <LoadingState label="Loading packet preview..." />}
      {!previewLoading && preview && (
        <div className="space-y-2">
          <div className="flex items-center justify-between">
            <h3 className="text-sm font-semibold text-slate-900 dark:text-white">
              Preview: {preview.name} (first {preview.packets.length} of{" "}
              {preview.total.toLocaleString()} packets)
            </h3>
          </div>
          <div className="overflow-x-auto rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900/70">
            <table className="w-full text-left text-xs font-mono">
              <thead className="border-b border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-900 font-sans text-slate-500 dark:text-slate-400">
                <tr>
                  <th className="px-3 py-2">#</th>
                  <th className="px-3 py-2">Time</th>
                  <th className="px-3 py-2">Source</th>
                  <th className="px-3 py-2">Destination</th>
                  <th className="px-3 py-2">Protocol</th>
                  <th className="px-3 py-2">Ports</th>
                  <th className="px-3 py-2">Len</th>
                  <th className="px-3 py-2">Info</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100 dark:divide-slate-800">
                {preview.packets.map((p) => {
                  const style = getProtocolStyle(p.protocol);
                  const ports =
                    p.src_port != null && p.dst_port != null
                      ? `${p.src_port} → ${p.dst_port}`
                      : "—";
                  return (
                    <tr key={p.number} className="hover:bg-slate-50 dark:hover:bg-slate-800/40">
                      <td className="px-3 py-1.5 text-slate-500">{p.number}</td>
                      <td className="px-3 py-1.5 whitespace-nowrap">
                        {formatTimestamp(p.timestamp)}
                      </td>
                      <td className="px-3 py-1.5">{p.src_ip}</td>
                      <td className="px-3 py-1.5">{p.dst_ip}</td>
                      <td className="px-3 py-1.5">
                        <span
                          className={`inline-block rounded border px-1.5 py-0.5 text-[10px] font-sans font-semibold ${style.badge}`}
                        >
                          {p.protocol}
                        </span>
                      </td>
                      <td className="px-3 py-1.5 whitespace-nowrap">{ports}</td>
                      <td className="px-3 py-1.5">{p.length}</td>
                      <td className="px-3 py-1.5 max-w-xs truncate">
                        {p.has_masked_data && (
                          <Lock
                            className="inline h-3 w-3 mr-1 text-amber-500"
                            title="Sensitive fields masked"
                          />
                        )}
                        {p.info}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        </div>
      )}
    </div>
  );
}
