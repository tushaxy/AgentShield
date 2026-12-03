export function getApiBase(): string {
  if (process.env.NEXT_PUBLIC_API_BASE_URL) {
    return process.env.NEXT_PUBLIC_API_BASE_URL;
  }
  if (typeof window !== "undefined") {
    if (window.location.port === "3000") {
      return "http://localhost:8000";
    }
    return "";
  }
  return "http://localhost:8000";
}

export async function apiFetch<T>(path: string, init?: RequestInit): Promise<T> {
  const res = await fetch(`${getApiBase()}${path}`, {
    ...init,
    headers: {
      "Content-Type": "application/json",
      ...(init?.headers || {}),
    },
    cache: "no-store",
  });
  if (!res.ok) {
    const errText = await res.text().catch(() => res.statusText);
    throw new Error(`API ${res.status}: ${errText}`);
  }
  return res.json() as Promise<T>;
}

export interface OverviewResponse {
  metrics: {
    total_intercepted_operations: number;
    total_blocked_operations: number;
    approval_required_operations: number;
    pending_approvals: number;
    security_incidents: number;
    persistent_memory_alerts: number;
    cross_session_threat_events: number;
    average_policy_evaluation_latency_ms: number;
    provenance_nodes_total: number;
    tool_execution_statistics: Record<string, Record<string, number>>;
  };
  ledger_integrity: {
    valid: boolean;
    total_entries: number;
    broken_entries: unknown[];
    head_hash: string;
  };
  active_sessions: number;
  recent_events: AuditEvent[];
}

export interface AuditEvent {
  event_id: string;
  timestamp: string;
  category: string;
  agent_id: string;
  session_id: string;
  tool_name: string;
  operation: string;
  decision: string;
  risk_classification: string;
  threat_category: string;
  provenance_ids: string[];
  origin_source: string;
  outcome: string;
  policy_latency_ms: number;
  total_latency_ms: number;
  details: Record<string, unknown>;
}

export interface ProvenanceNode {
  provenance_id: string;
  source_type: string;
  source_identifier: string;
  agent_id: string;
  session_id: string;
  timestamp: string;
  integrity: string;
  sensitivity: string;
  parent_ids: string[];
  edge_kind: string;
  stage: string;
  content_hash: string;
  storage_destination: string;
  quarantined: boolean;
  summary: string;
}

export interface LineageResponse {
  root_provenance_id: string;
  nodes: ProvenanceNode[];
  edges: { source: string; target: string; edge_kind: string }[];
  untrusted_ancestors: ProvenanceNode[];
  missing_lineage_ids: string[];
  expired_node_ids: string[];
  inconsistent_node_ids: string[];
  quarantined_node_ids: string[];
  effective_integrity: string;
  effective_sensitivity: string;
  cross_session: boolean;
}

export interface MemoryItem {
  memory_id: string;
  namespace: string;
  key: string;
  storage_kind: string;
  content: string;
  content_hash: string;
  provenance_id: string;
  parent_ids: string[];
  integrity: string;
  sensitivity: string;
  version: number;
  quarantined: boolean;
  quarantine_reason: string;
  expires_at: string | null;
  created_by_agent: string;
  created_by_session: string;
  updated_at: string;
}

export interface ApprovalItem {
  approval_id: string;
  session_id: string;
  agent_id: string;
  user_id: string;
  tool_name: string;
  operation: string;
  target_resource: string;
  parameters: Record<string, unknown>;
  canonical_args_hash: string;
  reason: string;
  untrusted_sources: ProvenanceNode[];
  provenance_ids: string[];
  risk_level: string;
  status: string;
  decided_by: string | null;
  decided_at: string | null;
  issued_capability_id: string | null;
  created_at: string;
}
