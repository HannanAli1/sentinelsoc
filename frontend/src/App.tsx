import { Suspense, lazy, useCallback, useEffect, useState } from "react";
import {
  Activity,
  AlertTriangle,
  CheckCircle2,
  Download,
  Play,
  Radio,
  ShieldAlert,
  ShieldCheck,
  SlidersHorizontal,
} from "lucide-react";
import {
  fetchAlerts,
  fetchStats,
  getAlertsWebSocketUrl,
  getExportAlertsUrl,
  triggerSimulation,
  updateAlertStatus,
} from "./api";
import ModelSettingsModal from "./ModelSettingsModal";

const AnalyticsCharts = lazy(() => import("./AnalyticsCharts"));
import LogExplorer from "./LogExplorer";
import type {
  Alert,
  AlertStatus,
  AttackScenario,
  DashboardStats,
  Severity,
  WsAlertMessage,
} from "./types";

const SEVERITY_STYLES: Record<Severity, string> = {
  critical: "bg-rose-500/15 text-rose-300 border-rose-500/40",
  high: "bg-orange-500/15 text-orange-300 border-orange-500/40",
  medium: "bg-amber-500/15 text-amber-300 border-amber-500/40",
  low: "bg-sky-500/15 text-sky-300 border-sky-500/40",
};

const STATUS_STYLES: Record<AlertStatus, string> = {
  open: "bg-rose-500/15 text-rose-300",
  acknowledged: "bg-amber-500/15 text-amber-300",
  resolved: "bg-emerald-500/15 text-emerald-300",
  false_positive: "bg-slate-700 text-slate-300",
};

export default function App() {
  const [stats, setStats] = useState<DashboardStats | null>(null);
  const [alerts, setAlerts] = useState<Alert[]>([]);
  const [selected, setSelected] = useState<Alert | null>(null);
  const [severityFilter, setSeverityFilter] = useState<Severity | "">("");
  const [statusFilter, setStatusFilter] = useState<AlertStatus | "">("");
  const [wsConnected, setWsConnected] = useState(false);
  const [simulating, setSimulating] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [refreshKey, setRefreshKey] = useState(0);
  const [view, setView] = useState<"overview" | "logs">("overview");
  const [logVisit, setLogVisit] = useState({ opened: false, key: 0, ip: "" });
  const [modelOpen, setModelOpen] = useState(false);

  const openView = (next: "overview" | "logs") => {
    setView(next);
    if (next === "logs") setLogVisit((prev) => (prev.opened ? prev : { ...prev, opened: true }));
    document.getElementById("tab-" + next)?.focus();
  };

  const loadData = useCallback(async () => {
    try {
      const [nextStats, nextAlerts] = await Promise.all([
        fetchStats(),
        fetchAlerts({ severity: severityFilter, status: statusFilter, limit: 100 }),
      ]);
      setStats(nextStats);
      setAlerts(nextAlerts);
      setRefreshKey((key) => key + 1);
      setError(null);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Unable to reach SentinelSOC API");
    }
  }, [severityFilter, statusFilter]);

  useEffect(() => {
    void loadData();
  }, [loadData]);

  useEffect(() => {
    let ws: WebSocket | null = null;
    let reconnectTimer: number | undefined;
    let active = true;

    const connect = () => {
      ws = new WebSocket(getAlertsWebSocketUrl());
      ws.onopen = () => {
        if (active) setWsConnected(true);
      };
      ws.onclose = () => {
        if (!active) return;
        setWsConnected(false);
        reconnectTimer = window.setTimeout(connect, 2500);
      };
      ws.onmessage = (event) => {
        try {
          const payload = JSON.parse(event.data) as WsAlertMessage;
          if (payload.type === "alert.created" || payload.type === "alert.updated") {
            void loadData();
          }
        } catch {
          // Ignore non-JSON frames
        }
      };
    };

    connect();
    return () => {
      active = false;
      if (reconnectTimer) window.clearTimeout(reconnectTimer);
      ws?.close();
    };
  }, [loadData]);

  const handleSimulate = async (scenario: AttackScenario, attackRatio: number) => {
    setSimulating(true);
    try {
      await triggerSimulation({ count: 20, attack_ratio: attackRatio, scenario });
      await loadData();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Simulation failed");
    } finally {
      setSimulating(false);
    }
  };

  const handleStatusChange = async (alertId: number, status: AlertStatus) => {
    try {
      const updated = await updateAlertStatus(alertId, status);
      setAlerts((prev) => prev.map((a) => (a.id === updated.id ? updated : a)));
      if (selected?.id === updated.id) setSelected(updated);
      const nextStats = await fetchStats();
      setStats(nextStats);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to update alert");
    }
  };

  return (
    <div className="min-h-screen bg-slate-950 text-slate-100">
      <header className="border-b border-slate-800 bg-slate-900/70 backdrop-blur">
        <div className="mx-auto flex max-w-7xl flex-wrap items-center justify-between gap-4 px-6 py-4">
          <div className="flex items-center gap-3">
            <div className="flex h-10 w-10 items-center justify-center rounded-lg bg-emerald-500/15 text-emerald-400 ring-1 ring-emerald-500/30">
              <ShieldAlert className="h-5 w-5" />
            </div>
            <div>
              <h1 className="text-lg font-semibold tracking-tight">SentinelSOC</h1>
              <p className="text-xs text-slate-400">
                Isolation Forest Anomaly Detection &amp; Live Alert Stream
              </p>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <span
              className={`inline-flex items-center gap-1.5 rounded-full border px-3 py-1 text-xs font-medium ${
                wsConnected
                  ? "border-emerald-500/30 bg-emerald-500/10 text-emerald-300"
                  : "border-amber-500/30 bg-amber-500/10 text-amber-300"
              }`}
            >
              <Radio className="h-3.5 w-3.5" />
              {wsConnected ? "Stream Live" : "Reconnecting"}
            </span>

            <button
              type="button"
              disabled={simulating}
              onClick={() => handleSimulate("mixed", 0.25)}
              className="inline-flex items-center gap-1.5 rounded-lg bg-emerald-600 px-3 py-1.5 text-xs font-medium text-white hover:bg-emerald-500 disabled:opacity-50"
            >
              <Play className="h-3.5 w-3.5" />
              Simulate Mixed Traffic
            </button>
            <button
              type="button"
              disabled={simulating}
              onClick={() => handleSimulate("ssh_brute_force", 0.6)}
              className="rounded-lg border border-slate-700 bg-slate-800 px-3 py-1.5 text-xs font-medium text-slate-200 hover:bg-slate-700 disabled:opacity-50"
            >
              SSH Brute Force
            </button>
            <button
              type="button"
              disabled={simulating}
              onClick={() => handleSimulate("port_scan", 0.6)}
              className="rounded-lg border border-slate-700 bg-slate-800 px-3 py-1.5 text-xs font-medium text-slate-200 hover:bg-slate-700 disabled:opacity-50"
            >
              Port Scan
            </button>
            <button
              type="button"
              onClick={() => setModelOpen(true)}
              className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-800 px-3 py-1.5 text-xs font-medium text-slate-200 hover:bg-slate-700"
            >
              <SlidersHorizontal className="h-3.5 w-3.5 text-emerald-400" />
              Model
            </button>
            <button
              type="button"
              disabled={simulating}
              onClick={() => handleSimulate("data_exfiltration", 0.5)}
              className="rounded-lg border border-rose-500/30 bg-rose-500/10 px-3 py-1.5 text-xs font-medium text-rose-200 hover:bg-rose-500/20 disabled:opacity-50"
            >
              Data Exfil
            </button>
          </div>
        </div>
      </header>

      <main className="mx-auto max-w-7xl space-y-6 px-6 py-6">
        {error && (
          <div className="rounded-lg border border-rose-500/40 bg-rose-500/10 px-4 py-3 text-sm text-rose-200">
            {error}
          </div>
        )}

        <section className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-4">
          <StatCard
            label="Events Ingested"
            value={stats?.total_logs ?? 0}
            icon={<Activity className="h-4 w-4 text-sky-400" />}
          />
          <StatCard
            label="Total Alerts"
            value={stats?.total_alerts ?? 0}
            icon={<AlertTriangle className="h-4 w-4 text-amber-400" />}
          />
          <StatCard
            label="Open Alerts"
            value={stats?.open_alerts ?? 0}
            icon={<ShieldAlert className="h-4 w-4 text-rose-400" />}
          />
          <StatCard
            label="Anomaly Rate"
            value={`${stats?.anomaly_rate ?? 0}%`}
            icon={<ShieldCheck className="h-4 w-4 text-emerald-400" />}
          />
        </section>

        <div role="tablist" aria-label="Dashboard views" className="flex gap-1 border-b border-slate-800">
          {([
            { id: "overview", label: "Overview" },
            { id: "logs", label: "Log Explorer" },
          ] as const).map((tab) => (
            <button
              key={tab.id}
              id={"tab-" + tab.id}
              type="button"
              role="tab"
              aria-selected={view === tab.id}
              aria-controls={"panel-" + tab.id}
              tabIndex={view === tab.id ? 0 : -1}
              onClick={() => openView(tab.id)}
              onKeyDown={(e) => {
                if (e.key === "ArrowLeft" || e.key === "ArrowRight") {
                  e.preventDefault();
                  openView(view === "overview" ? "logs" : "overview");
                } else if (e.key === "Home" || e.key === "End") {
                  e.preventDefault();
                  openView(e.key === "Home" ? "overview" : "logs");
                }
              }}
              className={"-mb-px border-b-2 px-4 py-2 text-sm font-medium " + (view === tab.id ? "border-emerald-400 text-emerald-300" : "border-transparent text-slate-400 hover:text-slate-200")}
            >
              {tab.label}
            </button>
          ))}
        </div>

        <div id="panel-overview" role="tabpanel" aria-labelledby="tab-overview" hidden={view !== "overview"}>
          <div className="space-y-6">
        <Suspense fallback={<div className="h-64 animate-pulse rounded-xl border border-slate-800 bg-slate-900/50" />}>
          <AnalyticsCharts stats={stats} refreshKey={refreshKey} />
        </Suspense>

        <section className="grid grid-cols-1 gap-6 lg:grid-cols-3">
          <div className="rounded-xl border border-slate-800 bg-slate-900/60 lg:col-span-2">
            <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-800 px-4 py-3">
              <h2 className="text-sm font-semibold text-slate-200">Live Alert Feed</h2>
              <div className="flex items-center gap-2">
                <select
                  aria-label="Filter by severity"
                  value={severityFilter}
                  onChange={(e) => setSeverityFilter(e.target.value as Severity | "")}
                  className="rounded-md border border-slate-700 bg-slate-950 px-2.5 py-1 text-xs text-slate-200"
                >
                  <option value="">All severities</option>
                  <option value="critical">Critical</option>
                  <option value="high">High</option>
                  <option value="medium">Medium</option>
                  <option value="low">Low</option>
                </select>
                <a
                  href={getExportAlertsUrl({ format: "csv", severity: severityFilter, status: statusFilter })}
                  download="sentinelsoc-alerts.csv"
                  className="inline-flex items-center gap-1 rounded-md border border-slate-700 bg-slate-950 px-2.5 py-1 text-xs text-slate-200 hover:bg-slate-800"
                >
                  <Download className="h-3 w-3" />
                  CSV
                </a>
                <a
                  href={getExportAlertsUrl({ format: "json", severity: severityFilter, status: statusFilter })}
                  download="sentinelsoc-alerts.json"
                  className="inline-flex items-center gap-1 rounded-md border border-slate-700 bg-slate-950 px-2.5 py-1 text-xs text-slate-200 hover:bg-slate-800"
                >
                  <Download className="h-3 w-3" />
                  JSON
                </a>
                <select
                  aria-label="Filter by status"
                  value={statusFilter}
                  onChange={(e) => setStatusFilter(e.target.value as AlertStatus | "")}
                  className="rounded-md border border-slate-700 bg-slate-950 px-2.5 py-1 text-xs text-slate-200"
                >
                  <option value="">All statuses</option>
                  <option value="open">Open</option>
                  <option value="acknowledged">Acknowledged</option>
                  <option value="resolved">Resolved</option>
                  <option value="false_positive">False Positive</option>
                </select>
              </div>
            </div>

            <div className="divide-y divide-slate-800/80">
              {alerts.length === 0 ? (
                <div className="px-6 py-12 text-center text-sm text-slate-400">
                  No alerts yet. Click <strong>Simulate Mixed Traffic</strong> above to ingest synthetic logs.
                </div>
              ) : (
                alerts.map((alert) => (
                  <div
                    key={alert.id}
                    onClick={() => setSelected(alert)}
                    className={`cursor-pointer px-4 py-3 transition hover:bg-slate-800/50 ${
                      selected?.id === alert.id ? "bg-slate-800/70" : ""
                    }`}
                  >
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div className="flex items-center gap-2">
                        <span
                          className={`rounded border px-2 py-0.5 text-[11px] font-semibold uppercase ${SEVERITY_STYLES[alert.severity]}`}
                        >
                          {alert.severity}
                        </span>
                        <span className="font-mono text-xs text-slate-300">
                          {alert.source_ip} → {alert.dest_ip}:{alert.dest_port}
                        </span>
                      </div>
                      <span
                        className={`rounded px-2 py-0.5 text-[11px] font-medium ${STATUS_STYLES[alert.status]}`}
                      >
                        {alert.status.replace("_", " ")}
                      </span>
                    </div>
                    <p className="mt-1.5 text-sm text-slate-200">{alert.summary}</p>
                    <div className="mt-2 flex flex-wrap items-center gap-1.5">
                      {alert.reasons.map((r) => (
                        <span
                          key={r}
                          className="rounded bg-slate-800 px-2 py-0.5 font-mono text-[11px] text-slate-300"
                        >
                          {r}
                        </span>
                      ))}
                    </div>
                  </div>
                ))
              )}
            </div>
          </div>

          <aside className="rounded-xl border border-slate-800 bg-slate-900/60 p-4">
            <h2 className="text-sm font-semibold text-slate-200">Alert Inspector</h2>
            {!selected ? (
              <p className="mt-4 text-xs text-slate-400">
                Select an alert from the feed to inspect its Isolation Forest score, indicators, and triage actions.
              </p>
            ) : (
              <div className="mt-4 space-y-4 text-xs">
                <div>
                  <div className="text-slate-400">Summary</div>
                  <div className="mt-1 text-sm font-medium text-slate-100">{selected.summary}</div>
                </div>
                <dl className="grid grid-cols-2 gap-3 rounded-lg bg-slate-950/70 p-3">
                  <div>
                    <dt className="text-slate-400">Score</dt>
                    <dd className="font-mono text-slate-100">{selected.anomaly_score.toFixed(4)}</dd>
                  </div>
                  <div>
                    <dt className="text-slate-400">Protocol</dt>
                    <dd className="font-mono text-slate-100">{selected.protocol}</dd>
                  </div>
                  <div>
                    <dt className="text-slate-400">Source IP</dt>
                    <dd className="font-mono text-slate-100">{selected.source_ip}</dd>
                  </div>
                  <div>
                    <dt className="text-slate-400">Destination</dt>
                    <dd className="font-mono text-slate-100">
                      {selected.dest_ip}:{selected.dest_port}
                    </dd>
                  </div>
                  <div>
                    <dt className="text-slate-400">User</dt>
                    <dd className="font-mono text-slate-100">{selected.username ?? "—"}</dd>
                  </div>
                  <div>
                    <dt className="text-slate-400">Type</dt>
                    <dd className="font-mono uppercase text-slate-100">{selected.event_type}</dd>
                  </div>
                </dl>

                <div>
                  <div className="text-slate-400">Raw Message</div>
                  <p className="mt-1 rounded-lg bg-slate-950/70 p-2.5 font-mono text-[11px] text-slate-300">
                    {selected.message || "No raw message attached."}
                  </p>
                </div>

                <button
                  type="button"
                  onClick={() => {
                    setLogVisit((prev) => ({ opened: true, key: prev.key + 1, ip: selected.source_ip }));
                    setView("logs");
                  }}
                  className="w-full rounded-md border border-sky-500/40 bg-sky-500/10 px-2.5 py-1.5 font-medium text-sky-200 hover:bg-sky-500/20"
                >
                  Explore source IP logs
                </button>

                <div className="space-y-2 pt-2">
                  <div className="text-slate-400">Triage Action</div>
                  <div className="flex flex-wrap gap-2">
                    <button
                      type="button"
                      onClick={() => handleStatusChange(selected.id, "acknowledged")}
                      className="rounded-md bg-amber-500/20 px-2.5 py-1.5 font-medium text-amber-200 hover:bg-amber-500/30"
                    >
                      Acknowledge
                    </button>
                    <button
                      type="button"
                      onClick={() => handleStatusChange(selected.id, "resolved")}
                      className="inline-flex items-center gap-1 rounded-md bg-emerald-500/20 px-2.5 py-1.5 font-medium text-emerald-200 hover:bg-emerald-500/30"
                    >
                      <CheckCircle2 className="h-3.5 w-3.5" />
                      Resolve
                    </button>
                    <button
                      type="button"
                      onClick={() => handleStatusChange(selected.id, "false_positive")}
                      className="rounded-md bg-slate-800 px-2.5 py-1.5 font-medium text-slate-300 hover:bg-slate-700"
                    >
                      False Positive
                    </button>
                  </div>
                </div>
              </div>
            )}
          </aside>
        </section>
          </div>
        </div>
        {logVisit.opened && (
          <div id="panel-logs" role="tabpanel" aria-labelledby="tab-logs" hidden={view !== "logs"}>
            <LogExplorer
              key={logVisit.key}
              initialIp={logVisit.ip}
              refreshKey={view === "logs" ? refreshKey : 0}
            />
          </div>
        )}
      </main>
      <ModelSettingsModal open={modelOpen} onClose={() => setModelOpen(false)} />
    </div>
  );
}

function StatCard({
  label,
  value,
  icon,
}: {
  label: string;
  value: number | string;
  icon: React.ReactNode;
}) {
  return (
    <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-4">
      <div className="flex items-center justify-between text-xs text-slate-400">
        <span>{label}</span>
        {icon}
      </div>
      <div className="mt-2 text-2xl font-semibold tracking-tight text-slate-100">{value}</div>
    </div>
  );
}
