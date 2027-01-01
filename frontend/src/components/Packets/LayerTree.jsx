import { useState } from "react";
import { ChevronDown, ChevronRight, Lock } from "lucide-react";
import TermTooltip from "../Common/TermTooltip";

// Map a few common field names to glossary tooltips for learners
const FIELD_TOOLTIPS = {
  TTL: "TTL",
  "Source Port": "Port",
  "Destination Port": "Port",
  "Source IP": "IP",
  "Destination IP": "IP",
};

/**
 * Expandable protocol layer tree (Ethernet -> IP -> TCP/UDP/ICMP -> DNS/HTTP/TLS).
 * Clicking any layer highlights its exact byte range inside HexAsciiView.
 */
export default function LayerTree({ layers = [], activeLayerIndex, onSelectLayer }) {
  // Expand all layers by default on small packets for immediate readability
  const [expanded, setExpanded] = useState(() => new Set(layers.map((_, i) => i)));

  const toggleExpand = (idx) => {
    setExpanded((prev) => {
      const next = new Set(prev);
      if (next.has(idx)) next.delete(idx);
      else next.add(idx);
      return next;
    });
  };

  if (!layers.length) {
    return (
      <div className="p-4 text-xs text-slate-500 dark:text-slate-400">
        No dissected layers available for this packet.
      </div>
    );
  }

  return (
    <div className="divide-y divide-slate-100 dark:divide-slate-800/80 text-xs">
      {layers.map((layer, idx) => {
        const isOpen = expanded.has(idx);
        const isActive = activeLayerIndex === idx;
        const rangeLabel =
          layer.length > 0
            ? `${layer.length} B @ 0x${layer.offset.toString(16).padStart(4, "0")}`
            : "0 B";

        return (
          <div key={`${layer.name}-${idx}`}>
            <button
              type="button"
              onClick={() => {
                toggleExpand(idx);
                onSelectLayer?.(idx, layer);
              }}
              className={`flex w-full items-center justify-between gap-2 px-3 py-2 text-left transition-colors ${
                isActive
                  ? "bg-sky-500/15 text-sky-800 dark:text-sky-200"
                  : "hover:bg-slate-100 dark:hover:bg-slate-800/60 text-slate-800 dark:text-slate-200"
              }`}
            >
              <span className="flex items-center gap-1.5 font-semibold min-w-0">
                {isOpen ? (
                  <ChevronDown className="h-3.5 w-3.5 shrink-0 text-slate-400" />
                ) : (
                  <ChevronRight className="h-3.5 w-3.5 shrink-0 text-slate-400" />
                )}
                <span className="truncate">{layer.name}</span>
                {layer.masked && (
                  <span className="inline-flex items-center gap-0.5 rounded bg-amber-500/15 px-1.5 py-0.5 text-[10px] font-medium text-amber-700 dark:text-amber-300">
                    <Lock className="h-2.5 w-2.5" />
                    Masked
                  </span>
                )}
              </span>
              <span className="font-mono text-[10px] text-slate-500 dark:text-slate-400 shrink-0">
                {rangeLabel}
              </span>
            </button>

            {isOpen && layer.fields?.length > 0 && (
              <dl className="bg-slate-50/70 dark:bg-slate-950/40 px-7 py-2 space-y-1">
                {layer.fields.map((f, fIdx) => {
                  const tooltipKey = FIELD_TOOLTIPS[f.name];
                  return (
                    <div
                      key={`${f.name}-${fIdx}`}
                      className="grid grid-cols-[140px_1fr] gap-2 items-start"
                    >
                      <dt className="text-slate-500 dark:text-slate-400 truncate">
                        {tooltipKey ? (
                          <TermTooltip term={tooltipKey}>{f.name}</TermTooltip>
                        ) : (
                          f.name
                        )}
                      </dt>
                      <dd className="font-mono text-slate-800 dark:text-slate-200 break-all whitespace-pre-wrap">
                        {f.value}
                      </dd>
                    </div>
                  );
                })}
              </dl>
            )}
          </div>
        );
      })}
    </div>
  );
}
