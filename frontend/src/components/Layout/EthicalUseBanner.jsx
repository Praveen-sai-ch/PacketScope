import { ShieldCheck } from "lucide-react";

/**
 * Persistent reminder shown inside the app workspace that packet capture
 * must only be performed on authorized networks.
 */
export default function EthicalUseBanner() {
  return (
    <div className="flex items-center gap-2 border-b border-amber-200 dark:border-amber-500/20 bg-amber-50 dark:bg-amber-950/30 px-4 py-1.5 text-xs text-amber-900 dark:text-amber-200">
      <ShieldCheck className="h-3.5 w-3.5 shrink-0 text-amber-600 dark:text-amber-400" />
      <span>
        <strong>Authorized use only:</strong> Capture traffic exclusively on networks and devices
        you own or have explicit permission to monitor. Credentials &amp; auth headers are masked
        automatically.
      </span>
    </div>
  );
}
