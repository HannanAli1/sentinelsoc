import { useEffect, useState } from "react";
import {
  Bar,
  CartesianGrid,
  Cell,
  Legend,
  Line,
  ComposedChart,
  Pie,
  PieChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import { fetchTimeline } from "./api";
import type { DashboardStats, EventType, Severity, TimelineStats } from "./types";

const SEVERITIES: { key: Severity; label: string; color: string }[] = [
  { key: "critical", label: "Critical", color: "#fb7185" },
  { key: "high", label: "High", color: "#fb923c" },
  { key: "medium", label: "Medium", color: "#fbbf24" },
  { key: "low", label: "Low", color: "#38bdf8" },
];

const RANGES = {
  "24h": { label: "24 hours (1h buckets)", bucketMinutes: 60, buckets: 24 },
  "1h": { label: "1 hour (5m buckets)", bucketMinutes: 5, buckets: 12 },
  "6h": { label: "6 hours (15m buckets)", bucketMinutes: 15, buckets: 24 },
  "7d": { label: "7 days (4h buckets)", bucketMinutes: 240, buckets: 42 },
} as const;

type RangeKey = keyof typeof RANGES;

const tooltipStyle = {
  backgroundColor: "#0f172a",
  border: "1px solid #334155",
  borderRadius: 8,
  fontSize: 12,
};
const tickStyle = { fill: "#94a3b8", fontSize: 11 };
const selectClass =
  "rounded-md border border-slate-700 bg-slate-950 px-2.5 py-1 text-xs text-slate-200";

function formatUTC(value: string): string {
  return new Date(value).toLocaleString("en-GB", {
    timeZone: "UTC",
    dateStyle: "medium",
    timeStyle: "short",
  });
}

export default function AnalyticsCharts({
  stats,
  refreshKey,
}: {
  stats: DashboardStats | null;
  refreshKey: number;
}) {
  const [range, setRange] = useState<RangeKey>("24h");
  const [anchor, setAnchor] = useState<"latest" | "now">("latest");
  const [eventType, setEventType] = useState<EventType | "">("");
  const [timeline, setTimeline] = useState<TimelineStats | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [retry, setRetry] = useState(0);

  useEffect(() => {
    const controller = new AbortController();
    const selected = RANGES[range];
    fetchTimeline(
      {
        bucketMinutes: selected.bucketMinutes,
        buckets: selected.buckets,
        anchor,
        eventType,
      },
      controller.signal
    )
      .then((data) => {
        if (controller.signal.aborted) return;
        setTimeline(data);
        setError(null);
      })
      .catch((err: unknown) => {
        if (!controller.signal.aborted) {
          setError(err instanceof Error ? err.message : "Unable to load timeline");
        }
      });
    return () => controller.abort();
  }, [range, anchor, eventType, refreshKey, retry]);

  const distribution = SEVERITIES.map((s) => ({
    ...s,
    value: stats?.by_severity[s.key] ?? 0,
  }));
  const totalAlerts = distribution.reduce((sum, d) => sum + d.value, 0);

  const data =
    timeline?.buckets.map((bucket) => ({
      start: bucket.start,
      events: bucket.events,
      alerts: bucket.alerts,
      ...bucket.by_severity,
    })) ?? [];

  const formatTick = (value: string) => {
    const date = new Date(value);
    const options: Intl.DateTimeFormatOptions =
      range === "7d"
        ? { month: "short", day: "numeric", hour: "2-digit", timeZone: "UTC" }
        : { hour: "2-digit", minute: "2-digit", hour12: false, timeZone: "UTC" };
    return date.toLocaleString("en-GB", options);
  };

  return (
    <section aria-label="Security analytics" className="grid grid-cols-1 gap-6 lg:grid-cols-3">
      <div className="min-w-0 rounded-xl border border-slate-800 bg-slate-900/60 p-4 lg:col-span-2">
        <div className="flex flex-wrap items-start justify-between gap-3">
          <div>
            <h2 className="text-sm font-semibold text-slate-200">Event &amp; Anomaly Timeline</h2>
            <p className="mt-1 text-xs text-slate-400">Event time in UTC. The line shows events; stacked bars show alerts.</p>
          </div>
          <div className="flex flex-wrap gap-2">
            <select
              aria-label="Timeline range"
              className={selectClass}
              value={range}
              onChange={(e) => setRange(e.target.value as RangeKey)}
            >
              {(Object.keys(RANGES) as RangeKey[]).map((key) => (
                <option key={key} value={key}>{RANGES[key].label}</option>
              ))}
            </select>
            <select
              aria-label="Timeline end"
              className={selectClass}
              value={anchor}
              onChange={(e) => setAnchor(e.target.value as "latest" | "now")}
            >
              <option value="latest">Ending at latest event</option>
              <option value="now">Ending now</option>
            </select>
            <select
              aria-label="Timeline event type"
              className={selectClass}
              value={eventType}
              onChange={(e) => setEventType(e.target.value as EventType | "")}
            >
              <option value="">All event types</option>
              <option value="auth">Authentication</option>
              <option value="network">Network</option>
            </select>
          </div>
        </div>

        {error && (
          <div role="alert" className="mt-3 flex items-center gap-3 text-xs text-rose-300">
            <span>{error}</span>
            <button type="button" className="underline" onClick={() => setRetry((n) => n + 1)}>
              Retry
            </button>
          </div>
        )}

        {!timeline && !error ? (
          <div className="flex h-64 items-center justify-center text-sm text-slate-400">Loading timeline…</div>
        ) : timeline && timeline.total_events > 0 && !error ? (
          <>
            <div className="mt-4 h-64 w-full">
              <ResponsiveContainer width="100%" height="100%">
                <ComposedChart data={data} margin={{ top: 8, right: 8, left: -20, bottom: 0 }}>
                  <CartesianGrid stroke="#1e293b" strokeDasharray="3 3" vertical={false} />
                  <XAxis dataKey="start" tickFormatter={formatTick} tick={tickStyle} stroke="#334155" minTickGap={24} />
                  <YAxis allowDecimals={false} tick={tickStyle} stroke="#334155" />
                  <Tooltip
                    contentStyle={tooltipStyle}
                    labelStyle={{ color: "#e2e8f0" }}
                    labelFormatter={(label) => formatUTC(String(label)) + " UTC"}
                    cursor={{ fill: "rgba(148, 163, 184, 0.08)" }}
                  />
                  <Legend wrapperStyle={{ fontSize: 12, color: "#cbd5e1" }} />
                  {SEVERITIES.map((s) => (
                    <Bar
                      key={s.key}
                      dataKey={s.key}
                      name={s.label + " alerts"}
                      stackId="alerts"
                      fill={s.color}
                      maxBarSize={36}
                      isAnimationActive={false}
                    />
                  ))}
                  <Line
                    type="monotone"
                    dataKey="events"
                    name="Events"
                    stroke="#34d399"
                    strokeWidth={2}
                    dot={false}
                    isAnimationActive={false}
                  />
                </ComposedChart>
              </ResponsiveContainer>
            </div>
            <p className="mt-2 text-xs text-slate-400">
              {timeline.total_events} events and {timeline.total_alerts} alerts between{" "}
              {formatUTC(timeline.start)} and {formatUTC(timeline.end)} UTC.
            </p>
          </>
        ) : (
          <div className="flex h-64 items-center justify-center text-center text-sm text-slate-400">
            {error ? "Timeline unavailable." : "No events in this time range. Simulate traffic or choose another range."}
          </div>
        )}
      </div>

      <div className="min-w-0 rounded-xl border border-slate-800 bg-slate-900/60 p-4">
        <h2 className="text-sm font-semibold text-slate-200">Alert Severity Distribution</h2>
        <p className="mt-1 text-xs text-slate-400">All stored alerts</p>
        <div className="mt-4 h-48 w-full">
          {totalAlerts > 0 ? (
            <ResponsiveContainer width="100%" height="100%">
              <PieChart>
                <Pie
                  data={distribution.filter((d) => d.value > 0)}
                  dataKey="value"
                  nameKey="label"
                  innerRadius="58%"
                  outerRadius="88%"
                  paddingAngle={2}
                  stroke="#0f172a"
                  isAnimationActive={false}
                >
                  {distribution.filter((d) => d.value > 0).map((d) => (
                    <Cell key={d.key} fill={d.color} />
                  ))}
                </Pie>
                <Tooltip contentStyle={tooltipStyle} itemStyle={{ color: "#e2e8f0" }} />
              </PieChart>
            </ResponsiveContainer>
          ) : (
            <div className="flex h-full items-center justify-center text-sm text-slate-400">
              No alerts detected yet.
            </div>
          )}
        </div>
        <ul className="mt-4 grid grid-cols-2 gap-2">
          {distribution.map((d) => (
            <li key={d.key} className="flex items-center justify-between rounded-md bg-slate-950/60 px-3 py-2 text-xs">
              <span className="flex items-center gap-2 text-slate-300">
                <span aria-hidden="true" className="h-2.5 w-2.5 rounded-full" style={{ backgroundColor: d.color }} />
                {d.label}
              </span>
              <span className="font-semibold text-slate-100">{d.value}</span>
            </li>
          ))}
        </ul>
      </div>
    </section>
  );
}
