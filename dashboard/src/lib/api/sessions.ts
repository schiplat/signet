import { parseJson } from "./http";

export type SessionInfo = {
  id: string;
  ip: string | null;
  user_agent: string | null;
  created_at: string;
  last_seen_at: string;
  expires_at: string;
};

export async function fetchMySessions() {
  const res = await fetch("/api/v1/me/sessions", { credentials: "include" });
  return parseJson<{ sessions: SessionInfo[]; current_session_id: string | null }>(res);
}

export async function revokeMySession(id: string) {
  const res = await fetch(`/api/v1/me/sessions/${id}`, {
    method: "DELETE",
    credentials: "include",
  });
  return parseJson<{ ok: boolean }>(res);
}

export async function revokeOtherSessions() {
  const res = await fetch("/api/v1/me/sessions", {
    method: "POST",
    credentials: "include",
  });
  return parseJson<{ ok: boolean }>(res);
}

export async function revokeUserSessions(id: string) {
  const res = await fetch(`/api/v1/admin/users/${id}/sessions/revoke`, {
    method: "POST",
    credentials: "include",
  });
  return parseJson<{ revoked: number }>(res);
}

/** The target user's live sessions (one row per signed-in device), newest
 * activity first. `browser` / `os` are parsed server-side like the audit
 * rows, so the panel names a device identically. */
export type AdminSession = {
  id: string;
  ip: string | null;
  user_agent: string | null;
  browser: string | null;
  os: string | null;
  created_at: string;
  last_seen_at: string;
  expires_at: string;
};

export async function fetchUserSessions(userId: string) {
  const res = await fetch(`/api/v1/admin/users/${userId}/sessions`, {
    credentials: "include",
  });
  return parseJson<{ sessions: AdminSession[] }>(res);
}

/** Signs out one of the user's sessions (one device). The self-service
 * semantics: no back-channel logout — kicking a single device is not an
 * account-wide sign-out. */
export async function revokeUserSession(userId: string, sid: string) {
  const res = await fetch(
    `/api/v1/admin/users/${userId}/sessions/${encodeURIComponent(sid)}`,
    { method: "DELETE", credentials: "include" },
  );
  return parseJson<{ ok: boolean }>(res);
}
