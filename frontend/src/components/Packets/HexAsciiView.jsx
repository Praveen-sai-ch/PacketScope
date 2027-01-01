import { useMemo, useState } from "react";
import { Check, Copy } from "lucide-react";

const BYTES_PER_ROW = 16;

function hexToBytes(hex) {
  if (!hex) return [];
  const bytes = [];
  for (let i = 0; i + 1 < hex.length; i += 2) {
    bytes.push(parseInt(hex.slice(i, i + 2), 16));
  }
  return bytes;
}

/**
 * Synchronized hex + ASCII viewer.
 * Highlights the byte slice [highlightOffset, highlightOffset + highlightLength)
 * when a user selects a layer in the expandable LayerTree.
 */
export default function HexAsciiView({
  rawHex = "",
  highlightOffset = null,
  highlightLength = 0,
  highlightLabel = "",
}) {
  const [copied, setCopied] = useState(false);

  const rows = useMemo(() => {
    const bytes = hexToBytes(rawHex);
    const grouped = [];
    for (let i = 0; i < bytes.length; i += BYTES_PER_ROW) {
      grouped.push({
        offset: i,
        bytes: bytes.slice(i, i + BYTES_PER_ROW),
      });
    }
    return { grouped, total: bytes.length };
  }, [rawHex]);

  const inHighlight = (absIndex) =>
    highlightOffset !== null &&
    highlightLength > 0 &&
    absIndex >= highlightOffset &&
    absIndex < highlightOffset + highlightLength;

  const handleCopy = async () => {
    try {
      await navigator.clipboard.writeText(rawHex);
      setCopied(true);
      setTimeout(() => setCopied(false), 1500);
    } catch {
      // Clipboard unavailable in restricted contexts
    }
  };

  if (rows.total === 0) {
    return (
      <div className="p-4 text-xs text-slate-500 dark:text-slate-400">
        No raw bytes available for this packet.
      </div>
    );
  }

  return (
    <div className="flex flex-col h-full">
      <div className="flex items-center justify-between border-b border-slate-100 dark:border-slate-800 px-3 py-1.5 text-[11px] text-slate-500 dark:text-slate-400">
        <span>
          {rows.total} bytes
          {highlightLabel && highlightLength > 0 && (
            <span className="ml-2 rounded bg-sky-500/15 px-1.5 py-0.5 text-sky-700 dark:text-sky-300 font-medium">
              Highlighting: {highlightLabel} ({highlightOffset}..
              {highlightOffset + highlightLength - 1})
            </span>
          )}
        </span>
        <button
          type="button"
          onClick={handleCopy}
          className="inline-flex items-center gap-1 rounded px-1.5 py-0.5 hover:bg-slate-100 dark:hover:bg-slate-800 transition-colors"
        >
          {copied ? (
            <>
              <Check className="h-3 w-3 text-emerald-500" />
              <span>Copied</span>
            </>
          ) : (
            <>
              <Copy className="h-3 w-3" />
              <span>Copy Hex</span>
            </>
          )}
        </button>
      </div>

      <div className="overflow-auto p-3 font-mono text-[11px] leading-5 select-text">
        {rows.grouped.map((row) => (
          <div key={row.offset} className="flex items-center gap-4 whitespace-nowrap">
            {/* Offset column */}
            <span className="text-slate-400 dark:text-slate-500 select-none w-12 shrink-0">
              {row.offset.toString(16).padStart(4, "0")}
            </span>

            {/* Hex columns (split 8 + 8) */}
            <div className="flex items-center gap-1 shrink-0">
              {Array.from({ length: BYTES_PER_ROW }).map((_, i) => {
                const absIdx = row.offset + i;
                const val = row.bytes[i];
                const extraGap = i === 8 ? "ml-2" : "";
                if (val === undefined) {
                  return (
                    <span key={i} className={`w-[1.25rem] inline-block ${extraGap}`} />
                  );
                }
                const hi = inHighlight(absIdx);
                return (
                  <span
                    key={i}
                    className={`w-[1.25rem] text-center rounded-sm ${extraGap} ${
                      hi
                        ? "bg-sky-500/30 text-sky-900 dark:text-sky-100 font-semibold"
                        : "text-slate-700 dark:text-slate-300"
                    }`}
                  >
                    {val.toString(16).padStart(2, "0")}
                  </span>
                );
              })}
            </div>

            {/* ASCII preview */}
            <div className="border-l border-slate-200 dark:border-slate-800 pl-3 text-slate-600 dark:text-slate-400 shrink-0">
              {row.bytes.map((val, i) => {
                const absIdx = row.offset + i;
                const ch = val >= 32 && val <= 126 ? String.fromCharCode(val) : ".";
                const hi = inHighlight(absIdx);
                const isMaskedStar = ch === "*";
                return (
                  <span
                    key={i}
                    className={`rounded-sm ${
                      hi
                        ? "bg-sky-500/30 text-sky-950 dark:text-white font-semibold"
                        : isMaskedStar
                        ? "text-amber-600 dark:text-amber-400 font-bold"
                        : ""
                    }`}
                  >
                    {ch}
                  </span>
                );
              })}
            </div>
          </div>
        ))}
      </div>
    </div>
  );
}
