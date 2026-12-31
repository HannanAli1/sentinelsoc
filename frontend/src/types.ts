export type EventType = "auth" | "network";
export type Severity = "low" | "medium" | "high" | "critical";
export type AlertStatus = "open" | "acknowledged" | "resolved" | "false_positive";
export type AttackScenario =
  | "mixed"
  | "ssh_brute_force"
  | "port_scan"
  | "data_exfiltration"
  | "credential_stuffing";

export interface Alert {
  id: number;
  event_id: number;
  created_at: string;
  event_type: EventType;
  source_ip: string;
  dest_ip: string;
  dest_port: number;
  protocol: string;
  username: string | null;
  severity: Severity;
  status: AlertStatus;
  anomaly_score: number;
  reasons: string[];
  summary: string;
  message: string;
}

export interface DashboardStats {
  total_logs: number;
  total_alerts: number;
  open_alerts: number;
  anomaly_rate: number;
  by_severity: Record<Severity, number>;
  by_status: Record<AlertStatus, number>;
}

export interface WsAlertMessage {
  type: "alert.created" | "alert.updated";
  alert: Alert;
}

export interface TimelineBucket {
  start: string;
  events: number;
  alerts: number;
  auth_events: number;
  network_events: number;
  by_severity: Record<Severity, number>;
}

export interface TimelineStats {
  bucket_minutes: number;
  start: string;
  end: string;
  total_events: number;
  total_alerts: number;
  by_severity: Record<Severity, number>;
  buckets: TimelineBucket[];
}

export interface LogEvent {
  id: number;
  timestamp: string;
  event_type: EventType;
  source_ip: string;
  dest_ip: string;
  dest_port: number;
  protocol: string;
  username: string | null;
  action: string;
  status: string;
  failed_attempts: number;
  bytes_sent: number;
  bytes_received: number;
  packets: number;
  duration_ms: number;
  unique_ports_contacted: number;
  message: string;
  anomaly_score: number;
  is_anomaly: boolean;
  alert_id: number | null;
  severity: Severity | null;
}

export interface LogPage {
  items: LogEvent[];
  total: number;
  page: number;
  page_size: number;
  total_pages: number;
}

export type TrainingSource = "untrained" | "default_baseline" | "ingested_logs";

export interface ModelConfig {
  contamination: number;
  n_estimators: number;
  is_trained: boolean;
  trained_at: string | null;
  training_samples: number;
  training_source: TrainingSource;
}

export interface ModelRetrainResponse extends ModelConfig {
  message: string;
}
