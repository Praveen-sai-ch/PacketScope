import { RotateCcw, Search } from "lucide-react";
import {
  DEFAULT_FILTERS,
  hasActiveFilters,
  PROTOCOL_OPTIONS,
} from "../../utils/filters";

/**
 * Reusable filter toolbar for PacketsPage, CapturePage, and DashboardPage.
 * Supports protocol, IP, port, and free-text search.
 */
export default function PacketFilters({ filters, onChange, onReset, className = "" }) {
  const active = hasActiveFilters(filters);

  const update = (key, value) => {
    onChange({ ...filters, [key]: value });
  };

  return (
    <div
      className={`flex flex-wrap items-center gap-2 rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900/70 p-2.5 ${className}`}
    >
      <select
        aria-label="Filter by protocol"
        value={filters.protocol || "ALL"}
        onChange={(e) => update("protocol", e.target.value)}
        className="rounded-lg border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 px-2.5 py-1.5 text-xs font-medium text-slate-800 dark:text-slate-100 focus:outline-none focus:ring-2 focus:ring-sky-500/40"
      >
        {PROTOCOL_OPTIONS.map((proto) => (
          <option key={proto} value={proto}>
            {proto === "ALL" ? "All Protocols" : proto}
          </option>
        ))}
      </select>

      <input
        type="text"
        aria-label="Filter by IP address"
        placeholder="IP (src or dst)"
        value={filters.ip || ""}
        onChange={(e) => update("ip", e.target.value)}
        className="w-36 rounded-lg border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 px-2.5 py-1.5 text-xs font-mono text-slate-800 dark:text-slate-100 placeholder:text-slate-400 focus:outline-none focus:ring-2 focus:ring-sky-500/40"
      />

      <input
        type="text"
        inputMode="numeric"
        aria-label="Filter by port"
        placeholder="Port"
        value={filters.port || ""}
        onChange={(e) => update("port", e.target.value.replace(/[^\d]/g, "").slice(0, 5))}
        className="w-24 rounded-lg border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 px-2.5 py-1.5 text-xs font-mono text-slate-800 dark:text-slate-100 placeholder:text-slate-400 focus:outline-none focus:ring-2 focus:ring-sky-500/40"
      />

      <div className="relative flex-1 min-w-[180px]">
        <Search className="pointer-events-none absolute left-2.5 top-1/2 -translate-y-1/2 h-3.5 w-3.5 text-slate-400" />
        <input
          type="text"
          aria-label="Search packets"
          placeholder="Search info, host, protocol, #..."
          value={filters.search || ""}
          onChange={(e) => update("search", e.target.value)}
          className="w-full rounded-lg border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 pl-8 pr-3 py-1.5 text-xs text-slate-800 dark:text-slate-100 placeholder:text-slate-400 focus:outline-none focus:ring-2 focus:ring-sky-500/40"
        />
      </div>

      {active && (
        <button
          type="button"
          onClick={() => (onReset ? onReset() : onChange({ ...DEFAULT_FILTERS }))}
          className="inline-flex items-center gap-1 rounded-lg border border-slate-200 dark:border-slate-700 px-2.5 py-1.5 text-xs font-medium text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800 transition-colors"
        >
          <RotateCcw className="h-3 w-3" />
          Clear
        </button>
      )}
    </div>
  );
}
