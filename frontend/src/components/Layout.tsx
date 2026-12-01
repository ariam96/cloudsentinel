import { useMutation, useQueryClient } from "@tanstack/react-query";
import {
  Activity,
  GitFork,
  Layers,
  LayoutDashboard,
  LogOut,
  Play,
  ShieldAlert,
  ShieldCheck,
} from "lucide-react";
import { NavLink, Outlet } from "react-router-dom";
import { api } from "../api/client";
import { useAuth } from "../context/AuthContext";
import { useActiveScan } from "../context/ScanContext";

const NAV_ITEMS = [
  { to: "/", label: "Overview", icon: LayoutDashboard, end: true },
  { to: "/attack-paths", label: "Attack Paths", icon: GitFork, end: false },
  { to: "/findings", label: "Findings", icon: ShieldAlert, end: false },
  { to: "/inventory", label: "Inventory", icon: Layers, end: false },
  { to: "/scans", label: "Scans & Compare", icon: Activity, end: false },
];

export function Layout() {
  const { user, logout } = useAuth();
  const { activeScanId, setActiveScanId, scans, environments } = useActiveScan();
  const queryClient = useQueryClient();

  const envNameById = new Map(environments.map((e) => [e.id, e.name]));

  const runDemoScan = useMutation({
    mutationFn: async () => {
      const demoEnv =
        environments.find((e) => e.demo_scenario === "vulnerable_enterprise") || environments[0];
      if (!demoEnv) throw new Error("No environment configured");
      return api.triggerScan(demoEnv.id);
    },
    onSuccess: (scan) => {
      setActiveScanId(scan.id);
      void queryClient.invalidateQueries({ queryKey: ["scans"] });
      void queryClient.invalidateQueries({ queryKey: ["dashboard"] });
      void queryClient.invalidateQueries({ queryKey: ["trends"] });
    },
  });

  const canTriggerScan = user?.role === "admin" || user?.role === "analyst";

  return (
    <div className="flex min-h-screen bg-slate-950 text-slate-100">
      <aside className="flex w-60 shrink-0 flex-col border-r border-slate-800 bg-slate-900/70">
        <div className="flex items-center gap-2.5 border-b border-slate-800 px-5 py-4">
          <div className="flex h-8 w-8 items-center justify-center rounded-md bg-sky-500/15 text-sky-400">
            <ShieldCheck className="h-5 w-5" />
          </div>
          <div>
            <div className="text-sm font-bold tracking-tight text-slate-100">CloudSentinel</div>
            <div className="text-[11px] text-slate-400">AWS Posture & Paths</div>
          </div>
        </div>

        <nav className="flex-1 space-y-1 px-3 py-4">
          {NAV_ITEMS.map(({ to, label, icon: Icon, end }) => (
            <NavLink
              key={to}
              to={to}
              end={end}
              className={({ isActive }) =>
                `flex items-center gap-2.5 rounded-md px-3 py-2 text-sm font-medium transition-colors ${
                  isActive
                    ? "bg-sky-500/15 text-sky-300"
                    : "text-slate-400 hover:bg-slate-800/70 hover:text-slate-100"
                }`
              }
            >
              <Icon className="h-4 w-4" />
              {label}
            </NavLink>
          ))}
        </nav>

        <div className="border-t border-slate-800 p-4">
          <div className="mb-2 text-xs">
            <div className="truncate font-medium text-slate-200">{user?.full_name}</div>
            <div className="flex items-center justify-between text-slate-400">
              <span className="truncate">{user?.email}</span>
              <span className="ml-2 rounded bg-slate-800 px-1.5 py-0.5 text-[10px] uppercase text-slate-300">
                {user?.role}
              </span>
            </div>
          </div>
          <button
            type="button"
            onClick={() => void logout()}
            className="flex w-full items-center justify-center gap-1.5 rounded-md border border-slate-700 px-3 py-1.5 text-xs font-medium text-slate-300 hover:bg-slate-800"
          >
            <LogOut className="h-3.5 w-3.5" />
            Sign Out
          </button>
        </div>
      </aside>

      <div className="flex min-w-0 flex-1 flex-col">
        <header className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-800 bg-slate-900/40 px-6 py-3">
          <div className="flex items-center gap-3">
            <label htmlFor="active-scan-select" className="text-xs font-medium text-slate-400">
              Active Scan
            </label>
            <select
              id="active-scan-select"
              value={activeScanId || ""}
              onChange={(e) => setActiveScanId(e.target.value)}
              className="rounded-md border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs text-slate-100 focus:border-sky-500 focus:outline-none"
            >
              {scans.length === 0 ? (
                <option value="">No scans yet</option>
              ) : (
                scans.map((s) => (
                  <option key={s.id} value={s.id}>
                    {envNameById.get(s.environment_id) || "Environment"} -{" "}
                    {new Date(s.started_at).toLocaleString()} (Score:{" "}
                    {s.posture_score ?? "N/A"})
                  </option>
                ))
              )}
            </select>
          </div>

          {canTriggerScan && (
            <button
              type="button"
              disabled={runDemoScan.isPending || environments.length === 0}
              onClick={() => runDemoScan.mutate()}
              className="inline-flex items-center gap-1.5 rounded-md bg-sky-600 px-3 py-1.5 text-xs font-semibold text-white hover:bg-sky-500 disabled:opacity-50"
            >
              <Play className="h-3.5 w-3.5" />
              {runDemoScan.isPending ? "Scanning..." : "Run Demo Scan"}
            </button>
          )}
        </header>

        <main className="flex-1 overflow-auto p-6">
          <Outlet />
        </main>
      </div>
    </div>
  );
}
