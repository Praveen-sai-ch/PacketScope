import { useEffect, useRef } from "react";
import { useVirtualizer } from "@tanstack/react-virtual";
import { Lock } from "lucide-react";
import { formatTimestamp } from "../../utils/format";
import { getProtocolStyle } from "../../utils/protocols";
import TermTooltip from "../Common/TermTooltip";

const ROW_HEIGHT = 32;

// Shared grid template keeps sticky header and virtualized rows perfectly aligned.
const GRID_COLS =
  "grid-cols-[64px_108px_minmax(120px,1.1fr)_minmax(120px,1.1fr)_88px_108px_64px_minmax(220px,2fr)]";

/**
 * Virtualized packet list powered by @tanstack/react-virtual.
 * Only rows inside the scroll viewport (+ overscan) are mounted in the DOM,
 * so 10,000+ packets stay silky smooth at 60 FPS.
 */
export default function VirtualPacketTable({
  packets,
  selectedNumber,
  onSelect,
  totalCount,
  className = "",
}) {
  const scrollRef = useRef(null);

  const virtualizer = useVirtualizer({
    count: packets.length,
    getScrollElement: () => scrollRef.current,
    estimateSize: () => ROW_HEIGHT,
    overscan: 12,
  });

  // Keyboard navigation (ArrowUp / ArrowDown) inside the table
  useEffect(() => {
    const el = scrollRef.current;
    if (!el) return;

    const handleKey = (e) => {
      if (e.key !== "ArrowDown" && e.key !== "ArrowUp") return;
      if (packets.length === 0) return;
      e.preventDefault();
      const idx = packets.findIndex((p) => p.number === selectedNumber);
      let nextIdx;
      if (e.key === "ArrowDown") {
        nextIdx = idx < 0 ? 0 : Math.min(idx + 1, packets.length - 1);
      } else {
        nextIdx = idx < 0 ? 0 : Math.max(idx - 1, 0);
      }
      const nextPkt = packets[nextIdx];
      if (nextPkt) {
        onSelect(nextPkt);
        virtualizer.scrollToIndex(nextIdx, { align: "auto" });
      }
    };

    el.addEventListener("keydown", handleKey);
    return () => el.removeEventListener("keydown", handleKey);
  }, [packets, selectedNumber, onSelect, virtualizer]);

  const virtualItems = virtualizer.getVirtualItems();

  return (
    <div
      className={`flex flex-col overflow-hidden rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900/70 ${className}`}
    >
      {/* Scroll container */}
      <div
        ref={scrollRef}
        tabIndex={0}
        aria-label="Captured packets table"
        className="flex-1 overflow-auto focus:outline-none focus:ring-2 focus:ring-sky-500/40"
      >
        <div className="min-w-[940px]">
          {/* Sticky Header */}
          <div
            className={`sticky top-0 z-10 grid ${GRID_COLS} items-center border-b border-slate-200 dark:border-slate-800 bg-slate-100/95 dark:bg-slate-900/95 px-2 py-2 text-[11px] font-semibold uppercase tracking-wide text-slate-600 dark:text-slate-400 backdrop-blur`}
          >
            <div className="px-2">#</div>
            <div className="px-2">Time</div>
            <div className="px-2">
              <TermTooltip term="IP">Source IP</TermTooltip>
            </div>
            <div className="px-2">Destination IP</div>
            <div className="px-2">
              <TermTooltip term="Protocol">Protocol</TermTooltip>
            </div>
            <div className="px-2">
              <TermTooltip term="Port">Ports</TermTooltip>
            </div>
            <div className="px-2 text-right">Len</div>
            <div className="px-2">Info</div>
          </div>

          {/* Virtualized Spacer */}
          <div
            className="relative w-full"
            style={{ height: `${virtualizer.getTotalSize()}px` }}
          >
            {virtualItems.map((vRow) => {
              const pkt = packets[vRow.index];
              const isSelected = pkt.number === selectedNumber;
              const style = getProtocolStyle(pkt.protocol);
              const ports =
                pkt.src_port != null && pkt.dst_port != null
                  ? `${pkt.src_port} → ${pkt.dst_port}`
                  : "—";

              return (
                <button
                  key={pkt.number}
                  type="button"
                  onClick={() => onSelect(pkt)}
                  style={{
                    height: `${vRow.size}px`,
                    transform: `translateY(${vRow.start}px)`,
                  }}
                  className={`absolute left-0 top-0 grid w-full ${GRID_COLS} items-center border-b border-slate-100 dark:border-slate-800/70 px-2 text-left text-xs font-mono transition-colors ${
                    isSelected
                      ? "bg-sky-500/20 text-slate-950 dark:text-white"
                      : vRow.index % 2 === 0
                      ? "bg-transparent hover:bg-slate-100/80 dark:hover:bg-slate-800/50"
                      : "bg-slate-50/60 dark:bg-slate-950/30 hover:bg-slate-100/80 dark:hover:bg-slate-800/50"
                  }`}
                >
                  <div className="px-2 text-slate-500 dark:text-slate-400 truncate">
                    {pkt.number}
                  </div>
                  <div className="px-2 text-slate-600 dark:text-slate-300 truncate">
                    {formatTimestamp(pkt.timestamp)}
                  </div>
                  <div className="px-2 truncate">{pkt.src_ip || "—"}</div>
                  <div className="px-2 truncate">{pkt.dst_ip || "—"}</div>
                  <div className="px-2">
                    <span
                      className={`inline-block rounded border px-1.5 py-0.5 text-[10px] font-sans font-semibold leading-none ${style.badge}`}
                    >
                      {pkt.protocol}
                    </span>
                  </div>
                  <div className="px-2 text-slate-600 dark:text-slate-300 truncate">
                    {ports}
                  </div>
                  <div className="px-2 text-right text-slate-500 dark:text-slate-400">
                    {pkt.length}
                  </div>
                  <div className="px-2 flex items-center gap-1 min-w-0">
                    {pkt.has_masked_data && (
                      <Lock
                        className="h-3 w-3 shrink-0 text-amber-500"
                        title="Credentials or authorization headers masked"
                      />
                    )}
                    <span className="truncate text-slate-700 dark:text-slate-200">
                      {pkt.info}
                    </span>
                  </div>
                </button>
              );
            })}
          </div>
        </div>
      </div>

      {/* Footer stats showing virtualization efficiency */}
      <div className="flex shrink-0 items-center justify-between border-t border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-900 px-3 py-1.5 text-[11px] text-slate-500 dark:text-slate-400">
        <span>
          Showing <strong className="font-mono">{packets.length.toLocaleString()}</strong>
          {totalCount != null && totalCount > packets.length
            ? ` of ${totalCount.toLocaleString()}`
            : ""}{" "}
          packets
        </span>
        <span className="font-mono">
          {virtualItems.length} DOM rows rendered (virtualized) &middot; ↑/↓ to navigate
        </span>
      </div>
    </div>
  );
}
