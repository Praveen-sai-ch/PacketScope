import { useState } from "react";
import { NavLink, Outlet } from "react-router-dom";
import {
  Activity,
  Bell,
  FileUp,
  LayoutDashboard,
  ListFilter,
  Menu,
  Radio,
  Settings,
  X,
} from "lucide-react";
import ThemeToggle from "../Common/ThemeToggle";
import EthicalUseBanner from "./EthicalUseBanner";
import EthicsModal from "./EthicsModal";
import { useCapture } from "../../context/CaptureContext";

const NAV_ITEMS = [
  { to: "/", label: "Dashboard", icon: LayoutDashboard, end: true },
  { to: "/capture", label: "Live Capture", icon: Radio },
  { to: "/packets", label: "Packets", icon: ListFilter },
  { to: "/alerts", label: "Alerts", icon: Bell },
  { to: "/files", label: "PCAP Files", icon: FileUp },
  { to: "/settings", label: "Settings", icon: Settings },
];

export default function AppLayout() {
  const [sidebarOpen, setSidebarOpen] = useState(false);
  const { liveState, liveAlertsCount } = useCapture();

  const statusMeta = {
    running: {
      dot: "bg-emerald-500 animate-pulse",
      text: `Capturing (${liveState.packet_count.toLocaleString()})`,
      wrap: "border-emerald-300 dark:border-emerald-500/30 bg-emerald-50 dark:bg-emerald-950/40 text-emerald-800 dark:text-emerald-300",
    },
    paused: {
      dot: "bg-amber-500",
      text: `Paused (${liveState.packet_count.toLocaleString()})`,
      wrap: "border-amber-300 dark:border-amber-500/30 bg-amber-50 dark:bg-amber-950/40 text-amber-800 dark:text-amber-300",
    },
    error: {
      dot: "bg-red-500",
      text: "Capture Error",
      wrap: "border-red-300 dark:border-red-500/30 bg-red-50 dark:bg-red-950/40 text-red-800 dark:text-red-300",
    },
  }[liveState.status] || {
    dot: "bg-slate-400",
    text: "Idle",
    wrap: "border-slate-200 dark:border-slate-700 bg-slate-100 dark:bg-slate-800/80 text-slate-600 dark:text-slate-300",
  };

  const navContent = (
    <div className="flex h-full flex-col">
      <div className="flex items-center justify-between px-4 py-4 border-b border-slate-200 dark:border-slate-800">
        <div className="flex items-center gap-2.5">
          <div className="flex h-8 w-8 items-center justify-center rounded-lg bg-sky-600 text-white shadow-sm">
            <Activity className="h-4 w-4" />
          </div>
          <div>
            <p className="text-sm font-bold leading-none text-slate-900 dark:text-white">
              PacketScope
            </p>
            <p className="text-[11px] text-slate-500 dark:text-slate-400 mt-0.5">
              127.0.0.1 Local Lab
            </p>
          </div>
        </div>
        <button
          type="button"
          onClick={() => setSidebarOpen(false)}
          className="lg:hidden rounded-lg p-1 text-slate-500 hover:bg-slate-100 dark:hover:bg-slate-800"
          aria-label="Close navigation"
        >
          <X className="h-5 w-5" />
        </button>
      </div>

      <nav className="flex-1 space-y-1 p-3">
        {NAV_ITEMS.map(({ to, label, icon: Icon, end }) => (
          <NavLink
            key={to}
            to={to}
            end={end}
            onClick={() => setSidebarOpen(false)}
            className={({ isActive }) =>
              `flex items-center gap-2.5 rounded-lg px-3 py-2 text-sm font-medium transition-colors ${
                isActive
                  ? "bg-sky-500/15 text-sky-700 dark:text-sky-300"
                  : "text-slate-600 dark:text-slate-400 hover:bg-slate-100 dark:hover:bg-slate-800/70 hover:text-slate-900 dark:hover:text-slate-100"
              }`
            }
          >
            <Icon className="h-4 w-4 shrink-0" />
            <span className="flex-1">{label}</span>
            {to === "/alerts" && liveAlertsCount > 0 && (
              <span className="rounded-full bg-red-500 px-1.5 py-0.5 text-[10px] font-bold leading-none text-white">
                {liveAlertsCount}
              </span>
            )}
          </NavLink>
        ))}
      </nav>

      <div className="border-t border-slate-200 dark:border-slate-800 p-3 text-[11px] text-slate-500 dark:text-slate-400">
        Single-process ASGI &middot; SQLite WAL
      </div>
    </div>
  );

  return (
    <div className="flex h-screen overflow-hidden bg-slate-50 text-slate-900 dark:bg-slate-950 dark:text-slate-100">
      <EthicsModal />

      {/* Desktop Sidebar */}
      <aside className="hidden lg:block w-56 shrink-0 border-r border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900/80">
        {navContent}
      </aside>

      {/* Mobile Drawer */}
      {sidebarOpen && (
        <div className="fixed inset-0 z-40 lg:hidden">
          <div
            className="absolute inset-0 bg-slate-950/60"
            onClick={() => setSidebarOpen(false)}
          />
          <aside className="relative z-10 h-full w-64 border-r border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900">
            {navContent}
          </aside>
        </div>
      )}

      {/* Main Content */}
      <div className="flex flex-1 flex-col min-w-0 overflow-hidden">
        <header className="flex h-14 shrink-0 items-center justify-between border-b border-slate-200 dark:border-slate-800 bg-white/90 dark:bg-slate-900/70 px-4 backdrop-blur">
          <div className="flex items-center gap-3">
            <button
              type="button"
              onClick={() => setSidebarOpen(true)}
              className="lg:hidden rounded-lg p-1.5 text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800"
              aria-label="Open navigation"
            >
              <Menu className="h-5 w-5" />
            </button>
            <span
              className={`inline-flex items-center gap-2 rounded-full border px-2.5 py-0.5 text-xs font-medium ${statusMeta.wrap}`}
            >
              <span className={`h-2 w-2 rounded-full ${statusMeta.dot}`} />
              {statusMeta.text}
            </span>
          </div>
          <div className="flex items-center gap-3">
            <ThemeToggle />
          </div>
        </header>

        <EthicalUseBanner />

        <main className="flex-1 overflow-y-auto p-4 sm:p-6">
          <Outlet />
        </main>
      </div>
    </div>
  );
}
