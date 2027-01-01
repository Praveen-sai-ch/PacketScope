/**
 * Shared filter defaults and client-side matching helper used for instant
 * filtering of the live WebSocket packet buffer.
 */

export const DEFAULT_FILTERS = {
  protocol: "ALL",
  ip: "",
  port: "",
  search: "",
};

export const PROTOCOL_OPTIONS = [
  "ALL",
  "TCP",
  "UDP",
  "DNS",
  "HTTP",
  "TLS",
  "ICMP",
  "ICMPv6",
  "ARP",
  "OTHER",
];

export function hasActiveFilters(filters) {
  return (
    (filters.protocol && filters.protocol !== "ALL") ||
    Boolean(filters.ip?.trim()) ||
    Boolean(filters.port?.trim()) ||
    Boolean(filters.search?.trim())
  );
}

export function filterPacketsClientSide(packets, filters) {
  if (!hasActiveFilters(filters)) return packets;
  const proto = (filters.protocol || "ALL").toUpperCase();
  const ip = (filters.ip || "").trim().toLowerCase();
  const portRaw = (filters.port || "").trim();
  const portNum = /^\d+$/.test(portRaw) ? Number(portRaw) : null;
  const search = (filters.search || "").trim().toLowerCase();

  return packets.filter((p) => {
    if (proto !== "ALL" && p.protocol !== proto) return false;
    if (ip) {
      const s = (p.src_ip || "").toLowerCase();
      const d = (p.dst_ip || "").toLowerCase();
      if (!s.includes(ip) && !d.includes(ip)) return false;
    }
    if (portNum !== null) {
      if (p.src_port !== portNum && p.dst_port !== portNum) return false;
    }
    if (search) {
      const haystack = `${p.number} ${p.protocol} ${p.src_ip} ${p.dst_ip} ${p.src_port ?? ""} ${p.dst_port ?? ""} ${p.info}`.toLowerCase();
      if (!haystack.includes(search)) return false;
    }
    return true;
  });
}
