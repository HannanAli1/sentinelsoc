import type { Alert, AlertStatus, AttackScenario, DashboardStats, EventType, Severity, TimelineStats } from "./types";

const API_URL = import.meta.env.VITE_API_URL ?? "http://localhost:8000";
const WS_URL =
  import.meta.env.VITE_WS_URL ?? API_URL.replace(/^http/, "ws");

export async function fetchStats(): Promise<DashboardStats> {
  const res = await fetch(`${API_URL}/api/stats`);
  if (!res.ok) throw new Error(`Failed to fetch stats (${res.status})`);
  return res.json();
}

export async function fetchAlerts(params?: {
  severity?: Severity | "";
  status?: AlertStatus | "";
  limit?: number;
}): Promise<Alert[]> {
  const qs = new URLSearchParams();
  if (params?.severity) qs.set("severity", params.severity);
  if (params?.status) qs.set("status", params.status);
  if (params?.limit) qs.set("limit", String(params.limit));
  const suffix = qs.toString() ? `?${qs.toString()}` : "";
  const res = await fetch(`${API_URL}/api/alerts${suffix}`);
  if (!res.ok) throw new Error(`Failed to fetch alerts (${res.status})`);
  return res.json();
}

export async function updateAlertStatus(
  alertId: number,
  status: AlertStatus
): Promise<Alert> {
  const res = await fetch(`${API_URL}/api/alerts/${alertId}`, {
    method: "PATCH",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ status }),
  });
  if (!res.ok) throw new Error(`Failed to update alert (${res.status})`);
  return res.json();
}

export async function triggerSimulation(options: {
  count: number;
  attack_ratio: number;
  scenario: AttackScenario;
}): Promise<{ ingested: number; anomalies_detected: number }> {
  const res = await fetch(`${API_URL}/api/simulate`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(options),
  });
  if (!res.ok) throw new Error(`Simulation failed (${res.status})`);
  return res.json();
}

export function getAlertsWebSocketUrl(): string {
  return `${WS_URL}/ws/alerts`;
}

export async function fetchTimeline(
  params: {
    bucketMinutes: number;
    buckets: number;
    anchor: "latest" | "now";
    eventType?: EventType | "";
  },
  signal?: AbortSignal
): Promise<TimelineStats> {
  const qs = new URLSearchParams({
    bucket_minutes: String(params.bucketMinutes),
    buckets: String(params.buckets),
    anchor: params.anchor,
  });
  if (params.eventType) qs.set("event_type", params.eventType);
  const res = await fetch(API_URL + "/api/stats/timeline?" + qs.toString(), { signal });
  if (!res.ok) throw new Error("Failed to fetch timeline (" + res.status + ")");
  return res.json();
}
