import { AlertTriangle, Inbox, Loader2, ShieldAlert, Wrench } from "lucide-react";

export function LoadingState({ label = "Loading..." }) {
  return (
    <div className="flex flex-col items-center justify-center gap-3 py-14 text-slate-500 dark:text-slate-400">
      <Loader2 className="h-6 w-6 animate-spin text-sky-500" />
      <p className="text-sm">{label}</p>
    </div>
  );
}

export function EmptyState({ icon: Icon = Inbox, title, description, action }) {
  return (
    <div className="flex flex-col items-center justify-center rounded-xl border border-dashed border-slate-300 dark:border-slate-700 bg-white/50 dark:bg-slate-900/40 px-6 py-12 text-center">
      <div className="mb-3 rounded-full bg-slate-100 dark:bg-slate-800 p-3 text-slate-500 dark:text-slate-400">
        <Icon className="h-6 w-6" />
      </div>
      <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">{title}</h3>
      {description && (
        <p className="mt-1 max-w-md text-xs leading-relaxed text-slate-500 dark:text-slate-400">
          {description}
        </p>
      )}
      {action && <div className="mt-4">{action}</div>}
    </div>
  );
}

/**
 * Displays rich, actionable errors including dedicated guidance for
 * "permission_denied" and "npcap_missing".
 */
export function ErrorBanner({ error, onRetry }) {
  if (!error) return null;

  const code = error.code || "";
  let Icon = AlertTriangle;
  let heading = "Something went wrong";
  let extraSteps = null;

  if (code === "permission_denied") {
    Icon = ShieldAlert;
    heading = "Capture Permission Denied";
    extraSteps = (
      <ul className="mt-2 list-disc pl-5 space-y-1 text-xs">
        <li>
          <strong>Windows:</strong> Close the backend terminal, right-click it, and choose{" "}
          <em>Run as Administrator</em>.
        </li>
        <li>
          <strong>Linux:</strong> Grant capture capabilities with{" "}
          <code className="rounded bg-black/10 dark:bg-white/10 px-1 py-0.5 font-mono">
            sudo setcap cap_net_raw,cap_net_admin=eip $(readlink -f $(which python3))
          </code>{" "}
          or run with <code className="font-mono">sudo</code>.
        </li>
      </ul>
    );
  } else if (code === "npcap_missing") {
    Icon = Wrench;
    heading = "Npcap Driver Not Installed";
    extraSteps = (
      <ul className="mt-2 list-disc pl-5 space-y-1 text-xs">
        <li>
          Install Npcap from <strong>npcap.com</strong> on Windows.
        </li>
        <li>
          During installation, enable <em>Install Npcap in WinPcap API-compatible Mode</em>.
        </li>
        <li>
          You can still upload and analyze <strong>.pcap / .pcapng</strong> files without Npcap.
        </li>
      </ul>
    );
  }

  return (
    <div
      role="alert"
      className="rounded-xl border border-red-300 dark:border-red-500/40 bg-red-50 dark:bg-red-950/40 p-4 text-red-900 dark:text-red-100"
    >
      <div className="flex items-start gap-3">
        <Icon className="h-5 w-5 shrink-0 text-red-600 dark:text-red-400 mt-0.5" />
        <div className="flex-1 min-w-0">
          <h4 className="text-sm font-semibold">{heading}</h4>
          <p className="mt-1 text-xs leading-relaxed text-red-800 dark:text-red-200">
            {error.message}
          </p>
          {error.hint && (
            <p className="mt-1 text-xs text-red-700/90 dark:text-red-300/90">{error.hint}</p>
          )}
          {extraSteps}
          {onRetry && (
            <button
              type="button"
              onClick={onRetry}
              className="mt-3 rounded-lg bg-red-600 hover:bg-red-700 px-3 py-1.5 text-xs font-medium text-white transition-colors"
            >
              Retry
            </button>
          )}
        </div>
      </div>
    </div>
  );
}
