import { parseJson } from "./http";

export type AuditLogItem = {
  id: string;
  actor_user_id: string | null;
  actor_email: string | null;
  actor_role: string | null;
  action: string;
  resource_type: string;
  resource_id: string | null;
  detail: Record<string, unknown>;
  ip: string | null;
  user_agent: string | null;
  browser: string | null;
  os: string | null;
  client_id: string | null;
  created_at: string;
};

export async function fetchAuditLogs(params: {
  q?: string;
  action?: string;
  client_id?: string;
  browser?: string;
  os?: string;
  page?: number;
  page_size?: number;
  sort?: string;
  dir?: "asc" | "desc";
}) {
  const qs = new URLSearchParams();
  if (params.q) qs.set("q", params.q);
  if (params.action) qs.set("action", params.action);
  if (params.client_id) qs.set("client_id", params.client_id);
  if (params.browser) qs.set("browser", params.browser);
  if (params.os) qs.set("os", params.os);
  if (params.page) qs.set("page", String(params.page));
  if (params.page_size) qs.set("page_size", String(params.page_size));
  if (params.sort) qs.set("sort", params.sort);
  if (params.dir) qs.set("dir", params.dir);
  const res = await fetch(`/api/v1/admin/audit-logs?${qs}`, { credentials: "include" });
  return parseJson<{
    items: AuditLogItem[];
    total: number;
    page: number;
    page_size: number;
  }>(res);
}

export function auditLogsExportUrl(
  params: { q?: string; action?: string; client_id?: string; browser?: string; os?: string } = {},
) {
  const qs = new URLSearchParams();
  if (params.q) qs.set("q", params.q);
  if (params.action) qs.set("action", params.action);
  if (params.client_id) qs.set("client_id", params.client_id);
  if (params.browser) qs.set("browser", params.browser);
  if (params.os) qs.set("os", params.os);
  return `/api/v1/admin/audit-logs/export?${qs}`;
}

export type AuditLogFacets = {
  browsers: string[];
  oses: string[];
  clients: { client_id: string; enabled: boolean }[];
};

export async function fetchAuditLogFacets() {
  const res = await fetch("/api/v1/admin/audit-logs/facets", { credentials: "include" });
  return parseJson<AuditLogFacets>(res);
}

// --- My activity ---

export type ActivityItem = {
  id: string;
  action: string;
  resource_type: string;
  resource_id: string | null;
  detail: Record<string, unknown>;
  ip: string | null;
  browser: string | null;
  os: string | null;
  created_at: string;
};

export async function fetchMyActivity(params: { page?: number; page_size?: number } = {}) {
  const qs = new URLSearchParams();
  if (params.page) qs.set("page", String(params.page));
  if (params.page_size) qs.set("page_size", String(params.page_size));
  const res = await fetch(`/api/v1/me/activity?${qs}`, { credentials: "include" });
  return parseJson<{
    summary: {
      last_login: { ip: string | null; browser: string | null; os: string | null; at: string } | null;
      active_sessions: number;
      totp_enabled: boolean;
      passkey_count: number;
      consent_count: number;
    };
    items: ActivityItem[];
    total: number;
    page: number;
    page_size: number;
  }>(res);
}
