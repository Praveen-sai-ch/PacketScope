import { useEffect, useState } from "react";
import { CheckCircle2, Lock, Save, ShieldCheck, SlidersHorizontal } from "lucide-react";
import { api } from "../api/client";
import { ErrorBanner, LoadingState } from "../components/Common/StateViews";

export default function SettingsPage() {
  const [rules, setRules] = useState([]);
  const [drafts, setDrafts] = useState({});
  const [loading, setLoading] = useState(true);
  const [savingKey, setSavingKey] = useState(null);
  const [savedKey, setSavedKey] = useState(null);
  const [error, setError] = useState(null);

  useEffect(() => {
    const load = async () => {
      setLoading(true);
      try {
        const data = await api.listAlertRules();
        setRules(data);
        const init = {};
        data.forEach((r) => {
          init[r.rule_key] = {
            enabled: r.enabled,
            threshold: r.threshold,
            window_seconds: r.window_seconds,
            min_baseline_pps: r.min_baseline_pps,
          };
        });
        setDrafts(init);
      } catch (err) {
        setError(err);
      } finally {
        setLoading(false);
      }
    };
    load();
  }, []);

  const updateDraft = (ruleKey, field, value) => {
    setDrafts((prev) => ({
      ...prev,
      [ruleKey]: { ...prev[ruleKey], [field]: value },
    }));
  };

  const handleSave = async (ruleKey) => {
    setSavingKey(ruleKey);
    setSavedKey(null);
    setError(null);
    try {
      const d = drafts[ruleKey];
      const updated = await api.updateAlertRule(ruleKey, {
        enabled: Boolean(d.enabled),
        threshold: Number(d.threshold),
        window_seconds: Number(d.window_seconds),
        min_baseline_pps: Number(d.min_baseline_pps),
      });
      setRules((prev) => prev.map((r) => (r.rule_key === ruleKey ? updated : r)));
      setSavedKey(ruleKey);
      setTimeout(() => setSavedKey(null), 2500);
    } catch (err) {
      setError(err);
    } finally {
      setSavingKey(null);
    }
  };

  return (
    <div className="mx-auto max-w-4xl space-y-6">
      <div>
        <h1 className="text-2xl font-bold tracking-tight text-slate-900 dark:text-white">
          Settings
        </h1>
        <p className="mt-1 text-sm text-slate-500 dark:text-slate-400">
          Tune alert thresholds and review PacketScope&apos;s security &amp; privacy safeguards.
        </p>
      </div>

      {error && <ErrorBanner error={error} />}

      {loading ? (
        <LoadingState label="Loading alert rules..." />
      ) : (
        <div className="space-y-4">
          <div className="flex items-center gap-2 text-sm font-semibold text-slate-900 dark:text-white">
            <SlidersHorizontal className="h-4 w-4 text-sky-500" />
            <span>Detection Rules</span>
          </div>

          {rules.map((rule) => {
            const d = drafts[rule.rule_key] || rule;
            const isSpike = rule.rule_key === "traffic_spike";
            return (
              <div
                key={rule.rule_key}
                className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900/70 p-5 space-y-4"
              >
                <div className="flex flex-wrap items-start justify-between gap-3">
                  <div>
                    <h2 className="text-sm font-semibold text-slate-900 dark:text-white">
                      {rule.name}
                    </h2>
                    <p className="mt-1 text-xs leading-relaxed text-slate-500 dark:text-slate-400 max-w-xl">
                      {rule.description}
                    </p>
                  </div>
                  <label className="inline-flex items-center gap-2 text-xs font-medium cursor-pointer">
                    <input
                      type="checkbox"
                      checked={Boolean(d.enabled)}
                      onChange={(e) => updateDraft(rule.rule_key, "enabled", e.target.checked)}
                      className="h-4 w-4 rounded border-slate-300 text-sky-600 focus:ring-sky-500"
                    />
                    <span>Enabled</span>
                  </label>
                </div>

                <div className="grid gap-4 sm:grid-cols-3">
                  <label className="block text-xs">
                    <span className="text-slate-500 dark:text-slate-400">
                      {isSpike ? "Baseline Multiplier (×)" : "Distinct Ports Threshold"}
                    </span>
                    <input
                      type="number"
                      min="1"
                      step={isSpike ? "0.5" : "1"}
                      value={d.threshold}
                      onChange={(e) => updateDraft(rule.rule_key, "threshold", e.target.value)}
                      className="mt-1 w-full rounded-lg border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 px-3 py-1.5 font-mono text-xs"
                    />
                  </label>

                  <label className="block text-xs">
                    <span className="text-slate-500 dark:text-slate-400">
                      {isSpike ? "Alert Cooldown (sec)" : "Sliding Window (sec)"}
                    </span>
                    <input
                      type="number"
                      min="1"
                      step="1"
                      value={d.window_seconds}
                      onChange={(e) =>
                        updateDraft(rule.rule_key, "window_seconds", e.target.value)
                      }
                      className="mt-1 w-full rounded-lg border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 px-3 py-1.5 font-mono text-xs"
                    />
                  </label>

                  {isSpike && (
                    <label className="block text-xs">
                      <span className="text-slate-500 dark:text-slate-400">
                        Minimum Floor (pkt/s)
                      </span>
                      <input
                        type="number"
                        min="0"
                        step="5"
                        value={d.min_baseline_pps}
                        onChange={(e) =>
                          updateDraft(rule.rule_key, "min_baseline_pps", e.target.value)
                        }
                        className="mt-1 w-full rounded-lg border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 px-3 py-1.5 font-mono text-xs"
                      />
                    </label>
                  )}
                </div>

                <div className="flex items-center gap-3 pt-1">
                  <button
                    type="button"
                    disabled={savingKey === rule.rule_key}
                    onClick={() => handleSave(rule.rule_key)}
                    className="inline-flex items-center gap-1.5 rounded-lg bg-sky-600 hover:bg-sky-700 disabled:opacity-50 px-3.5 py-1.5 text-xs font-medium text-white transition-colors"
                  >
                    <Save className="h-3.5 w-3.5" />
                    {savingKey === rule.rule_key ? "Saving..." : "Save Rule"}
                  </button>
                  {savedKey === rule.rule_key && (
                    <span className="inline-flex items-center gap-1 text-xs text-emerald-600 dark:text-emerald-400">
                      <CheckCircle2 className="h-3.5 w-3.5" />
                      Saved — click &ldquo;Re-run Detection&rdquo; on Alerts to rescan existing captures.
                    </span>
                  )}
                </div>
              </div>
            );
          })}
        </div>
      )}

      {/* Security & Ethics Summary */}
      <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900/70 p-5 space-y-3">
        <div className="flex items-center gap-2 text-sm font-semibold text-slate-900 dark:text-white">
          <ShieldCheck className="h-4 w-4 text-emerald-500" />
          <span>Built-in Security &amp; Privacy Safeguards</span>
        </div>
        <ul className="space-y-2 text-xs text-slate-600 dark:text-slate-300 list-disc pl-5">
          <li>
            <strong>Localhost-only server:</strong> Daphne binds strictly to <code>127.0.0.1</code>{" "}
            and rejects cross-origin HTTP and WebSocket connections.
          </li>
          <li className="flex items-start gap-1.5 -ml-5 list-none">
            <Lock className="h-3.5 w-3.5 text-amber-500 mt-0.5 shrink-0" />
            <span>
              <strong>Equal-length credential masking:</strong> HTTP <code>Authorization</code>,{" "}
              <code>Cookie</code>, <code>Set-Cookie</code>, <code>X-API-Key</code>, form{" "}
              <code>password</code>/<code>token</code>/<code>secret</code> fields, and FTP{" "}
              <code>PASS</code> values are masked with <code>*</code> before DB storage, WebSocket
              streaming, hex/ASCII display, and exports.
            </span>
          </li>
          <li>
            <strong>Strict upload &amp; export hardening:</strong> Only genuine{" "}
            <code>.pcap</code> / <code>.pcapng</code> files (verified by magic bytes, ≤ 50 MB) are
            accepted. CSV exports neutralize spreadsheet formulas (<code>= + - @</code>).
          </li>
        </ul>
      </div>
    </div>
  );
}
