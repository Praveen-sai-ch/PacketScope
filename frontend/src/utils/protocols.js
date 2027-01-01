/**
 * Protocol display metadata and consistent color badges used across
 * packet tables, charts, filters, and detail views.
 */

export const PROTOCOL_STYLES = {
  TCP: {
    label: "TCP",
    color: "#3b82f6",
    badge:
      "bg-blue-500/15 text-blue-700 border-blue-500/30 dark:bg-blue-500/20 dark:text-blue-300 dark:border-blue-400/30",
  },
  UDP: {
    label: "UDP",
    color: "#10b981",
    badge:
      "bg-emerald-500/15 text-emerald-700 border-emerald-500/30 dark:bg-emerald-500/20 dark:text-emerald-300 dark:border-emerald-400/30",
  },
  DNS: {
    label: "DNS",
    color: "#8b5cf6",
    badge:
      "bg-violet-500/15 text-violet-700 border-violet-500/30 dark:bg-violet-500/20 dark:text-violet-300 dark:border-violet-400/30",
  },
  HTTP: {
    label: "HTTP",
    color: "#f59e0b",
    badge:
      "bg-amber-500/15 text-amber-800 border-amber-500/30 dark:bg-amber-500/20 dark:text-amber-300 dark:border-amber-400/30",
  },
  TLS: {
    label: "TLS/HTTPS",
    color: "#06b6d4",
    badge:
      "bg-cyan-500/15 text-cyan-800 border-cyan-500/30 dark:bg-cyan-500/20 dark:text-cyan-300 dark:border-cyan-400/30",
  },
  ICMP: {
    label: "ICMP",
    color: "#ec4899",
    badge:
      "bg-pink-500/15 text-pink-700 border-pink-500/30 dark:bg-pink-500/20 dark:text-pink-300 dark:border-pink-400/30",
  },
  ICMPv6: {
    label: "ICMPv6",
    color: "#f43f5e",
    badge:
      "bg-rose-500/15 text-rose-700 border-rose-500/30 dark:bg-rose-500/20 dark:text-rose-300 dark:border-rose-400/30",
  },
  ARP: {
    label: "ARP",
    color: "#eab308",
    badge:
      "bg-yellow-500/15 text-yellow-800 border-yellow-500/30 dark:bg-yellow-500/20 dark:text-yellow-300 dark:border-yellow-400/30",
  },
  OTHER: {
    label: "OTHER",
    color: "#64748b",
    badge:
      "bg-slate-500/15 text-slate-700 border-slate-500/30 dark:bg-slate-500/20 dark:text-slate-300 dark:border-slate-400/30",
  },
};

export function getProtocolStyle(protocol) {
  return PROTOCOL_STYLES[protocol] || PROTOCOL_STYLES.OTHER;
}
