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
