import { Fragment, useEffect, useState } from "react";
import { ChevronLeft, ChevronRight, Search } from "lucide-react";
import { fetchLogs } from "./api";
import type { EventType, LogEvent, LogPage, Severity } from "./types";

interface Filters {
  ip: string;
  ipScope: "all" | "source" | "destination";
  eventType: EventType | "";
  anomaly: "" | "true" | "false";
  q: string;
}

const EMPTY_FILTERS: Filters = {
  ip: "",
  ipScope: "all",
  eventType: "",
  anomaly: "",
  q: "",
};

const SEVERITY_STYLES: Record<Severity, string> = {
  critical: "bg-rose-500/15 text-rose-300",
  high: "bg-orange-500/15 text-orange-300",
  medium: "bg-amber-500/15 text-amber-300",
  low: "bg-sky-500/15 text-sky-300",
};

const inputClass =
  "rounded-md border border-slate-700 bg-slate-950 px-2.5 py-2 text-xs text-slate-200 placeholder:text-slate-500 focus:border-emerald-500 focus:outline-none";
const pageButton =
  "inline-flex items-center gap-1 rounded-md border border-slate-700 bg-slate-800 px-2.5 py-1.5 text-xs text-slate-200 hover:bg-slate-700 disabled:cursor-not-allowed disabled:opacity-40";

function initial(ip: string): Filters {
  return { ...EMPTY_FILTERS, ip, ipScope: ip ? "source" : "all" };
}

export default function LogExplorer({
  refreshKey,
  initialIp = "",
}: {
  refreshKey: number;
  initialIp?: string;
}) {
  const [filters, setFilters] = useState<Filters>(() => initial(initialIp));
  const [debounced, setDebounced] = useState<Filters>(() => initial(initialIp));
  const [page, setPage] = useState(1);
  const [pageSize, setPageSize] = useState(25);
  const [data, setData] = useState<LogPage | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [expanded, setExpanded] = useState<number | null>(null);
  const [retry, setRetry] = useState(0);

  useEffect(() => {
    const timer = window.setTimeout(() => setDebounced(filters), 300);
    return () => window.clearTimeout(timer);
  }, [filters]);

  useEffect(() => {
    const controller = new AbortController();
    setLoading(true);
    fetchLogs({ ...debounced, page, pageSize }, controller.signal)
      .then((next) => {
        if (controller.signal.aborted) return;
        setData(next);
        setError(null);
        setLoading(false);
        if (page > 1 && page > next.total_pages) {
          setPage(Math.max(1, next.total_pages));
        }
      })
      .catch((err: unknown) => {
        if (controller.signal.aborted) return;
        setError(err instanceof Error ? err.message : "Unable to load logs");
        setLoading(false);
      });
    return () => controller.abort();
  }, [debounced, page, pageSize, refreshKey, retry]);

  const update = (patch: Partial<Filters>) => {
    setFilters((prev) => ({ ...prev, ...patch }));
    setPage(1);
    setExpanded(null);
  };

  const clear = () => {
    setFilters(EMPTY_FILTERS);
    setDebounced(EMPTY_FILTERS);
    setPage(1);
    setExpanded(null);
  };

  const changePage = (next: number) => {
    setPage(next);
    setExpanded(null);
  };

  const pending = loading || filters !== debounced;
  const items = error ? [] : data?.items ?? [];
  const first = data && data.items.length > 0 ? (data.page - 1) * data.page_size + 1 : 0;
  const last = data && data.items.length > 0 ? first + data.items.length - 1 : 0;

  return (
    <section aria-label="Log Explorer" className="rounded-xl border border-slate-800 bg-slate-900/60">
      <div className="border-b border-slate-800 p-4">
        <h2 className="text-sm font-semibold text-slate-200">Log Explorer</h2>
        <p className="mt-1 text-xs text-slate-400">
          Search all stored authentication and network events, newest first.
        </p>
        <form
          className="mt-4 grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-6"
          onSubmit={(e) => {
            e.preventDefault();
            setDebounced(filters);
          }}
        >
          <label className="space-y-1 text-xs text-slate-400 lg:col-span-2">
            <span>IP address</span>
            <div className="mt-1 flex gap-2">
              <select
                aria-label="IP search scope"
                value={filters.ipScope}
                onChange={(e) => update({ ipScope: e.target.value as Filters["ipScope"] })}
                className={inputClass}
              >
                <option value="all">Any IP</option>
                <option value="source">Source</option>
                <option value="destination">Destination</option>
              </select>
              <input
                type="search"
                value={filters.ip}
                maxLength={45}
                onChange={(e) => update({ ip: e.target.value })}
                placeholder="e.g. 10.0.1"
                className={inputClass + " w-full min-w-0 font-mono"}
              />
            </div>
          </label>
          <label className="text-xs text-slate-400">
            <span>Event type</span>
            <select
              value={filters.eventType}
              onChange={(e) => update({ eventType: e.target.value as EventType | "" })}
              className={inputClass + " mt-1 block w-full"}
            >
              <option value="">All event types</option>
              <option value="auth">Authentication</option>
              <option value="network">Network</option>
            </select>
          </label>
          <label className="text-xs text-slate-400">
            <span>Detection</span>
            <select
              value={filters.anomaly}
              onChange={(e) => update({ anomaly: e.target.value as Filters["anomaly"] })}
              className={inputClass + " mt-1 block w-full"}
            >
              <option value="">All events</option>
              <option value="true">Anomalies only</option>
              <option value="false">Non-anomalous only</option>
            </select>
          </label>
          <label className="text-xs text-slate-400 lg:col-span-2">
            <span>Keyword</span>
            <div className="relative mt-1">
              <Search aria-hidden="true" className="pointer-events-none absolute left-2.5 top-2.5 h-3.5 w-3.5 text-slate-500" />
              <input
                type="search"
                value={filters.q}
                maxLength={200}
                onChange={(e) => update({ q: e.target.value })}
                placeholder="Message, username or action"
                className={inputClass + " w-full pl-8"}
              />
            </div>
          </label>
        </form>
        <div className="mt-3 flex flex-wrap items-center justify-between gap-3">
          <p aria-live="polite" className="text-xs text-slate-400">
            {pending
              ? "Loading logs…"
              : error
                ? ""
                : data
                  ? "Showing " + first + "–" + last + " of " + data.total + " events"
                  : ""}
          </p>
          <button type="button" onClick={clear} className="text-xs text-emerald-300 hover:text-emerald-200">
            Clear filters
          </button>
        </div>
      </div>

      {error ? (
        <div role="alert" className="flex items-center justify-center gap-3 px-6 py-12 text-sm text-rose-300">
          <span>{error}</span>
          <button type="button" className="underline" onClick={() => setRetry((n) => n + 1)}>Retry</button>
        </div>
      ) : (
        <div className="overflow-x-auto" aria-busy={pending}>
          <table className="w-full min-w-[800px] text-left text-xs">
            <thead className="bg-slate-950/40 text-slate-400">
              <tr>
                {["Time (UTC)", "Type", "Source IP", "Destination", "Protocol", "User", "Detection", "Details"].map((h) => (
                  <th key={h} scope="col" className="px-4 py-3 font-medium">{h}</th>
                ))}
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/80">
              {items.length === 0 ? (
                <tr>
                  <td colSpan={8} className="px-6 py-12 text-center text-sm text-slate-400">
                    {pending ? "Loading logs…" : "No logs match these filters. Try clearing them or simulate some traffic."}
                  </td>
                </tr>
              ) : (
                items.map((log) => (
                  <Fragment key={log.id}>
                    <tr className="text-slate-200 hover:bg-slate-800/40">
                      <td className="whitespace-nowrap px-4 py-3 font-mono">
                        {new Date(log.timestamp).toISOString().replace("T", " ").slice(0, 19)}
                      </td>
                      <td className="px-4 py-3 capitalize">{log.event_type}</td>
                      <td className="px-4 py-3 font-mono">
                        <button
                          type="button"
                          title="Show logs from this source IP"
                          onClick={() => update({ ip: log.source_ip, ipScope: "source" })}
                          className="text-sky-300 hover:underline"
                        >
                          {log.source_ip}
                        </button>
                      </td>
                      <td className="px-4 py-3 font-mono">{log.dest_ip}:{log.dest_port}</td>
                      <td className="px-4 py-3">{log.protocol}</td>
                      <td className="px-4 py-3">{log.username ?? "—"}</td>
                      <td className="px-4 py-3">
                        {log.is_anomaly ? (
                          <span className={"rounded px-2 py-0.5 font-medium uppercase " + (log.severity ? SEVERITY_STYLES[log.severity] : "bg-rose-500/15 text-rose-300")}>
                            {log.severity ?? "anomaly"}
                          </span>
                        ) : (
                          <span className="text-slate-400">Normal</span>
                        )}
                      </td>
                      <td className="px-4 py-3">
                        <button
                          type="button"
                          aria-expanded={expanded === log.id}
                          aria-controls={"log-details-" + log.id}
                          onClick={() => setExpanded(expanded === log.id ? null : log.id)}
                          className="text-emerald-300 hover:underline"
                        >
                          {expanded === log.id ? "Hide" : "View"}
                        </button>
                      </td>
                    </tr>
                    {expanded === log.id && (
                      <tr id={"log-details-" + log.id}>
                        <td colSpan={8} className="bg-slate-950/60 px-4 py-3">
                          <LogDetails log={log} />
                        </td>
                      </tr>
                    )}
                  </Fragment>
                ))
              )}
            </tbody>
          </table>
        </div>
      )}

      <div className="flex flex-wrap items-center justify-between gap-3 border-t border-slate-800 px-4 py-3">
        <label className="flex items-center gap-2 text-xs text-slate-400">
          Rows per page
          <select
            value={pageSize}
            onChange={(e) => {
              setPageSize(Number(e.target.value));
              changePage(1);
            }}
            className={inputClass}
          >
            {[10, 25, 50, 100].map((size) => <option key={size} value={size}>{size}</option>)}
          </select>
        </label>
        <div className="flex items-center gap-3 text-xs text-slate-300">
          <button
            type="button"
            className={pageButton}
            disabled={pending || !!error || page <= 1}
            onClick={() => changePage(page - 1)}
          >
            <ChevronLeft className="h-3.5 w-3.5" /> Previous
          </button>
          <span>Page {page} of {Math.max(1, data?.total_pages ?? 1)}</span>
          <button
            type="button"
            className={pageButton}
            disabled={pending || !!error || !data || page >= data.total_pages}
            onClick={() => changePage(page + 1)}
          >
            Next <ChevronRight className="h-3.5 w-3.5" />
          </button>
        </div>
      </div>
    </section>
  );
}

function LogDetails({ log }: { log: LogEvent }) {
  const fields: [string, string | number][] = [
    ["Event ID", log.id],
    ["Action", log.action],
    ["Status", log.status],
    ["Anomaly score", log.anomaly_score.toFixed(4)],
    ["Failed attempts", log.failed_attempts],
    ["Bytes sent", log.bytes_sent.toLocaleString("en-GB")],
    ["Bytes received", log.bytes_received.toLocaleString("en-GB")],
    ["Packets", log.packets],
    ["Duration", log.duration_ms + " ms"],
    ["Unique ports", log.unique_ports_contacted],
  ];
  return (
    <div className="space-y-3 text-xs">
      <p className="break-words font-mono text-slate-200">{log.message || "No message attached."}</p>
      <dl className="grid grid-cols-2 gap-3 sm:grid-cols-5">
        {fields.map(([label, value]) => (
          <div key={label}>
            <dt className="text-slate-400">{label}</dt>
            <dd className="mt-0.5 font-mono text-slate-200">{value}</dd>
          </div>
        ))}
      </dl>
    </div>
  );
}
