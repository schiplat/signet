import { parseJson } from "./http";

// ── Security alerts ──────────────────────────────────────────────────────
//
// The event list is the server's catalogue (notify::catalog): the page renders
// whatever it returns, so a new alert event needs no change here.

export type AlertSwitch = {
  key: string;
  action: string;
  /** `account` (the affected person) or `admins` (the other administrators). */
  audience: "account" | "admins" | "actor";
  label: string;
  description: string;
  /** What the switch reads on a fresh install (no stored row). */
  default: boolean;
  /** Shown without expanding the advanced section. */
  prominent: boolean;
  /** A takeover signal: always delivered, the switch cannot turn it off. */
  mandatory: boolean;
  enabled: boolean;
};

export type AlertSettings = {
  /** The master switch over every alert (instance level). */
  enabled: boolean;
  smtp_configured: boolean;
  /** Who the administrator alerts would reach right now (empty = nobody). */
  admin_recipients?: string[];
  alerts: AlertSwitch[];
};

/** One in-app notification (the bell in the top bar). */
export type AppNotification = {
  id: string;
  alert_key: string;
  subject: string;
  body: string;
  created_at: string;
  read: boolean;
};

export async function fetchMyNotifications(
  params?: { unread?: boolean; page_size?: number; page?: number },
) {
  const q = new URLSearchParams();
  if (params?.unread) q.set("unread", "true");
  if (params?.page_size) q.set("page_size", String(params.page_size));
  if (params?.page) q.set("page", String(params.page));
  const qs = q.toString();
  const res = await fetch(`/api/v1/me/notifications${qs ? `?${qs}` : ""}`, {
    credentials: "include",
  });
  return parseJson<{ items: AppNotification[]; unread: number; total: number }>(res);
}

export async function markNotificationsRead(body: { ids?: string[]; all?: boolean }) {
  const res = await fetch("/api/v1/me/notifications", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    credentials: "include",
    body: JSON.stringify(body),
  });
  return parseJson<{ ok: boolean; unread: number }>(res);
}

/** `GET /me/alerts` — the caller's own account alert preferences. */
export async function fetchMyAlertSettings() {
  const res = await fetch("/api/v1/me/alerts", { credentials: "include" });
  return parseJson<AlertSettings>(res);
}

/** `GET /admin/settings/alerts` — instance settings and administrator alerts. */
export async function fetchAlertSettings() {
  const res = await fetch("/api/v1/admin/settings/alerts", {
    credentials: "include",
  });
  return parseJson<AlertSettings>(res);
}

/** `PATCH /me/alerts` — own account preferences only. */
export async function updateMyAlertSettings(
  body: { alerts?: { key: string; enabled: boolean }[] },
) {
  const res = await fetch("/api/v1/me/alerts", {
    method: "PATCH",
    headers: { "Content-Type": "application/json" },
    credentials: "include",
    body: JSON.stringify(body),
  });
  return parseJson<AlertSettings>(res);
}

/** `PATCH /admin/settings/alerts` — the master switch and administrator alerts. */
export async function updateAlertSettings(
  body: { enabled?: boolean; alerts?: { key: string; enabled: boolean }[] },
) {
  const res = await fetch("/api/v1/admin/settings/alerts", {
    method: "PATCH",
    headers: { "Content-Type": "application/json" },
    credentials: "include",
    body: JSON.stringify(body),
  });
  return parseJson<AlertSettings>(res);
}
