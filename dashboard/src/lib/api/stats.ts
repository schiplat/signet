import { parseJson } from "./http";

export type RecentLogin = {
  actor_email: string | null;
  ip: string | null;
  browser: string | null;
  os: string | null;
  client_id: string | null;
  created_at: string;
};

export type LoginTrendPoint = {
  day: string;
  logins_1d: number;
  logins_7d: number;
  logins_30d: number;
};

/** One hourly bucket of the last 24 hours (UTC hour start). */
export type LoginTrendHourPoint = {
  hour: string;
  logins: number;
};

export type ClientUsage = {
  /// OAuth client identifier; "(direct)" = sign-ins without app context.
  client_id: string;
  logins_24h: number;
  logins_7d: number;
  logins_30d: number;
  unique_users_30d: number;
};

export type NameCount = {
  name: string;
  count: number;
};

export type AdminStats = {
  users_total: number;
  users_active: number;
  users_disabled: number;
  users_admin: number;
  users_manager: number;
  clients_total: number;
  clients_enabled: number;
  logins_24h: number;
  logins_7d: number;
  logins_30d: number;
  unique_users_24h: number;
  unique_users_7d: number;
  unique_users_30d: number;
  login_trend: LoginTrendPoint[];
  login_trend_24h: LoginTrendHourPoint[];
  recent_logins: RecentLogin[];
  by_client: ClientUsage[];
  browsers: NameCount[];
  oses: NameCount[];
  scope: { client_id: string | null };
};

export type FailedLoginAccount = {
  actor_user_id: string | null;
  actor_email: string | null;
  attempts: number;
  distinct_ips: number;
  last_ip: string | null;
  last_seen: string;
};

/// The failed-sign-in aggregation behind the Overview card: which accounts
/// absorbed rejected passwords in the window.
export async function fetchFailedLogins(windowHours = 24) {
  const res = await fetch(
    `/api/v1/admin/stats/failed-logins?window_hours=${windowHours}`,
    { credentials: "include" },
  );
  return parseJson<{
    window_hours: number;
    total: number;
    accounts: FailedLoginAccount[];
  }>(res);
}

/// Live security counters plus the policy switches that explain them, behind
/// the Overview posture card.
export type SecuritySummary = {
  failed_logins_7d: number;
  locked_accounts: number;
  must_change_password: number;
  mfa_enabled_users: number;
  users_active: number;
  active_sessions: number;
  mfa_required_global: boolean;
  password_max_age_days: number;
  captcha_enabled: boolean;
  audit_chain_rows: number;
  audit_chain_head_seq: number | null;
};

export async function fetchSecuritySummary() {
  const res = await fetch("/api/v1/admin/stats/security", {
    credentials: "include",
  });
  return parseJson<SecuritySummary>(res);
}

/// The rows behind one posture tile, opened in the drill-down panel.
export type SecurityDetailRow = {
  user_id?: string | null;
  session_id?: string;
  email?: string | null;
  role?: string;
  attempts?: number;
  ip?: string | null;
  last_seen?: string;
  last_seen_at?: string;
  locked_until?: string;
  expires_at?: string;
};

export type SecurityDetail = {
  kind: "failed" | "locked" | "mfa" | "sessions";
  title: string;
  /** How many rows the kind really has; `rows` is capped, so this can exceed it. */
  total: number;
  rows: SecurityDetailRow[];
};

export async function fetchSecurityDetail(
  kind: SecurityDetail["kind"],
) {
  const res = await fetch(
    `/api/v1/admin/stats/security/detail?kind=${encodeURIComponent(kind)}`,
    { credentials: "include" },
  );
  return parseJson<SecurityDetail>(res);
}

export async function fetchAdminStats(clientId?: string) {
  const qs = new URLSearchParams();
  if (clientId) qs.set("client_id", clientId);
  const suffix = qs.toString() ? `?${qs}` : "";
  const res = await fetch(`/api/v1/admin/stats${suffix}`, { credentials: "include" });
  return parseJson<AdminStats>(res);
}
