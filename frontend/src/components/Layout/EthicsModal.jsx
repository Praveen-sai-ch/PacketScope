import { useEffect, useState } from "react";
import { ShieldCheck } from "lucide-react";

const ACK_KEY = "packetscope-ethics-ack";

/**
 * First-run acknowledgment modal ensuring the operator confirms authorized use.
 */
export default function EthicsModal() {
  const [open, setOpen] = useState(false);

  useEffect(() => {
    try {
      if (!localStorage.getItem(ACK_KEY)) {
        setOpen(true);
      }
    } catch {
      setOpen(true);
    }
  }, []);

  const handleAccept = () => {
    try {
      localStorage.setItem(ACK_KEY, "accepted");
    } catch {
      // Ignore storage failures
    }
    setOpen(false);
  };

  if (!open) return null;

  return (
    <div
      role="dialog"
      aria-modal="true"
      aria-labelledby="ethics-modal-title"
      className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/70 p-4 backdrop-blur-sm"
    >
      <div className="w-full max-w-md rounded-2xl border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 p-6 shadow-2xl">
        <div className="mb-3 inline-flex h-10 w-10 items-center justify-center rounded-xl bg-sky-500/15 text-sky-600 dark:text-sky-400">
          <ShieldCheck className="h-5 w-5" />
        </div>
        <h2
          id="ethics-modal-title"
          className="text-lg font-semibold text-slate-900 dark:text-white"
        >
          Responsible Network Monitoring
        </h2>
        <p className="mt-2 text-sm leading-relaxed text-slate-600 dark:text-slate-300">
          PacketScope is a local diagnostic and learning tool bound strictly to{" "}
          <code className="rounded bg-slate-100 dark:bg-slate-800 px-1 py-0.5 font-mono text-xs">
            127.0.0.1
          </code>
          . Please confirm that you will:
        </p>
        <ul className="mt-3 space-y-1.5 text-xs text-slate-600 dark:text-slate-300 list-disc pl-5">
          <li>Capture traffic only on networks you own or are explicitly authorized to monitor.</li>
          <li>Respect privacy laws and institutional policies when inspecting packet captures.</li>
          <li>Keep sensitive captures local and verify masking before sharing any exports.</li>
        </ul>
        <button
          type="button"
          onClick={handleAccept}
          className="mt-5 w-full rounded-lg bg-sky-600 hover:bg-sky-700 px-4 py-2 text-sm font-medium text-white transition-colors"
        >
          I Understand &amp; Agree
        </button>
      </div>
    </div>
  );
}
