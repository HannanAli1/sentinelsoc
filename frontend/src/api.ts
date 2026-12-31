import type { Alert, AlertStatus, AttackScenario, DashboardStats, EventType, LogPage, ModelConfig, ModelRetrainResponse, Severity, TimelineStats } from "./types";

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

export async function fetchLogs(
  params: {
    page: number;
    pageSize: number;
    ip: string;
    ipScope: "all" | "source" | "destination";
    eventType: EventType | "";
    anomaly: "" | "true" | "false";
    q: string;
  },
  signal?: AbortSignal
): Promise<LogPage> {
  const qs = new URLSearchParams({
    page: String(params.page),
    page_size: String(params.pageSize),
  });
  if (params.ip.trim()) {
    const key = params.ipScope === "source" ? "source_ip" : params.ipScope === "destination" ? "dest_ip" : "ip";
    qs.set(key, params.ip.trim());
  }
  if (params.eventType) qs.set("event_type", params.eventType);
  if (params.anomaly) qs.set("is_anomaly", params.anomaly);
  if (params.q.trim()) qs.set("q", params.q.trim());
  const res = await fetch(API_URL + "/api/logs?" + qs.toString(), { signal });
  if (!res.ok) throw new Error("Failed to fetch logs (" + res.status + ")");
  return res.json();
}

export async function fetchModelConfig(): Promise<ModelConfig> {
  const res = await fetch(`${API_URL}/api/model/config`);
  if (!res.ok) throw new Error(`Failed to fetch model config (${res.status})`);
  return res.json();
}

export async function updateModelConfig(update: {
  contamination?: number;
  n_estimators?: number;
}): Promise<ModelConfig> {
  const res = await fetch(`${API_URL}/api/model/config`, {
    method: "PATCH",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(update),
  });
  if (!res.ok) throw new Error(`Failed to update model config (${res.status})`);
  return res.json();
}

export async function retrainModel(options: {
  source: "default_baseline" | "ingested_logs";
  n_samples: number;
  contamination?: number;
}): Promise<ModelRetrainResponse> {
  const res = await fetch(`${API_URL}/api/model/retrain`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(options),
  });
  if (!res.ok) throw new Error(`Failed to retrain model (${res.status})`);
  return res.json();
}

export function getExportAlertsUrl(params: {
  format: "csv" | "json";
  severity?: Severity | "";
  status?: AlertStatus | "";
}): string {
  const qs = new URLSearchParams({ format: params.format });
  if (params.severity) qs.set("severity", params.severity);
  if (params.status) qs.set("status", params.status);
  return `${API_URL}/api/alerts/export?${qs.toString()}`;
}
