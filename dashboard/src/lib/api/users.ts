import type { ConnectedApp } from "./clients";
import type { SsoIdentityBrief } from "./federation";
import { parseJson } from "./http";

export type UserRole = "admin" | "manager" | "member";

export type PublicUser = {
  id: string;
  sub: string;
  email: string;
  username: string | null;
  display_name: string;
  status: string;
  role: UserRole;
  is_admin: boolean;
  mfa_required: boolean;
  must_change_password: boolean;
  email_verified: boolean;
  totp_enabled: boolean;
  /** True when the account holds a local credential (SSO-only accounts have none). */
  has_password: boolean;
  groups: string[];
  phone: string | null;
  /** First-create source (`sso_jit`, …). null = local/admin/SCIM/legacy. */
  provisioned_via: string | null;
  /** The local admin's own disable intent. */
  local_disabled: boolean;
  /**
   * Every authority holding the account down: `local`, `directory`, `scim`.
   * Empty when the account is active. More than one is possible — an admin can
   * freeze an account a sync has already frozen.
   */
  disabled_by: ("local" | "directory" | "scim")[];
  /**
   * Whether Unfreeze would take effect. False when an upstream still holds the
   * account: releasing the local claim returns 200 and changes nothing.
   */
  can_enable: boolean;
  /** Groups sourced from the directory (read-only locally). */
  directory_groups: string[];
  created_at: string;
};

/** Admin Users list row (includes SSO link summary). */
export type AdminUser = PublicUser & {
  has_password: boolean;
  sso_identities: SsoIdentityBrief[];
  directory_sources?: string[];
  /** The owning link keeps the account's own username (the sync never writes it). */
  directory_username_unmanaged?: boolean;
  apps: ConnectedApp[];
  scim_managed?: boolean;
  /** Live sessions for this account (count only; the sessions belong to the person). */
  active_sessions?: number;
};

/** One page of the admin users list. */
export type AdminUserPage = {
  users: AdminUser[];
  /** Rows matching the search, not rows in this page. */
  total: number;
  limit: number;
  offset: number;
};

/** The columns the users list may be sorted by, and what the API accepts. */
export type AdminUserSortKey =
  | "created_at"
  | "email"
  | "display_name"
  | "role"
  | "status";

/** One row of POST /admin/users/import. */
export type ImportUserRow = {
  email: string;
  username?: string | null;
  display_name?: string | null;
  role?: string;
  groups?: string[] | null;
  phone?: string | null;
  password?: string | null;
};

export async function importUsers(
  users: ImportUserRow[],
  update: boolean,
  dryRun = false,
) {
  const res = await fetch("/api/v1/admin/users/import", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    credentials: "include",
    body: JSON.stringify({ users, update, dry_run: dryRun }),
  });
  return parseJson<{
    dry_run: boolean;
    created: string[];
    updated: string[];
    skipped: string[];
    errors: { row: number; email: string; error: string }[];
  }>(res);
}

/** Bulk CSV download; cookie-authenticated, so a plain link works. */
export const USERS_EXPORT_URL = "/api/v1/admin/users/export";

/**
 * One page of users, searched and sorted by the server.
 *
 * The search, the sort and the window are all server-side: with a directory
 * sync in the deployment the table does not fit in a response, and filtering a
 * single page in the browser would silently search only that page.
 */
export async function listUsers(params: {
  q?: string;
  sort?: AdminUserSortKey;
  dir?: "asc" | "desc";
  /** A group uuid, or "ungrouped". Absent means all users. */
  group_id?: string | null;
  include_descendants?: boolean;
  limit?: number;
  offset?: number;
} = {}) {
  const qs = new URLSearchParams();
  if (params.q) qs.set("q", params.q);
  if (params.sort) qs.set("sort", params.sort);
  if (params.dir) qs.set("dir", params.dir);
  if (params.group_id) qs.set("group_id", params.group_id);
  if (params.include_descendants) qs.set("include_descendants", "true");
  if (params.limit != null) qs.set("limit", String(params.limit));
  if (params.offset != null) qs.set("offset", String(params.offset));
  const query = qs.toString();
  const res = await fetch(`/api/v1/admin/users${query ? `?${query}` : ""}`, {
    credentials: "include",
  });
  return parseJson<AdminUserPage>(res);
}

export async function checkEmail(email: string) {
  const qs = new URLSearchParams({ email });
  const res = await fetch(`/api/v1/admin/users/email-check?${qs}`, {
    credentials: "include",
  });
  return parseJson<{ exists: boolean }>(res);
}

export async function checkUsername(username: string) {
  const qs = new URLSearchParams({ username });
  const res = await fetch(`/api/v1/admin/users/username-check?${qs}`, {
    credentials: "include",
  });
  return parseJson<{ exists: boolean }>(res);
}

export async function checkPhone(phone: string, excludeId?: string) {
  const qs = new URLSearchParams({ phone });
  if (excludeId) qs.set("exclude_id", excludeId);
  const res = await fetch(`/api/v1/admin/users/phone-check?${qs}`, {
    credentials: "include",
  });
  return parseJson<{ exists: boolean }>(res);
}

export async function createUser(body: {
  email: string;
  /// The first-password rule: omitted (the default) creates a passwordless
  /// account and the response carries a one-time `password_setup_link`;
  /// supplied, it is a temporary credential the user must change at first
  /// login (always enforced, the flag is not honoured).
  password?: string;
  username?: string;
  display_name?: string;
  role?: UserRole;
  groups?: string[];
  phone?: string;
}) {
  const res = await fetch("/api/v1/admin/users", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    credentials: "include",
    body: JSON.stringify(body),
  });
  return parseJson<{
    user: PublicUser;
    /// Present only when no password was supplied and no SMTP relay is
    /// configured — the acting administrator is the delivery channel.
    password_setup_link?: string;
    setup_link_notified: boolean;
  }>(res);
}

export async function updateUser(
  id: string,
  body: {
    email?: string;
    username?: string;
    display_name?: string;
    role?: UserRole;
    password?: string;
    status?: string;
    mfa_required?: boolean;
    must_change_password?: boolean;
    groups?: string[];
    phone?: string;
  },
) {
  const res = await fetch(`/api/v1/admin/users/${id}`, {
    method: "PUT",
    headers: { "Content-Type": "application/json" },
    credentials: "include",
    body: JSON.stringify(body),
  });
  return parseJson<PublicUser>(res);
}

export async function deleteUser(id: string) {
  const res = await fetch(`/api/v1/admin/users/${id}`, {
    method: "DELETE",
    credentials: "include",
  });
  return parseJson<{ ok: boolean }>(res);
}

export async function disableUser(id: string) {
  const res = await fetch(`/api/v1/admin/users/${id}/disable`, {
    method: "POST",
    credentials: "include",
  });
  return parseJson<PublicUser>(res);
}

export async function enableUser(id: string) {
  const res = await fetch(`/api/v1/admin/users/${id}/enable`, {
    method: "POST",
    credentials: "include",
  });
  return parseJson<PublicUser>(res);
}

export async function batchDisableUsers(ids: string[]) {
  const res = await fetch("/api/v1/admin/users/batch-disable", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    credentials: "include",
    body: JSON.stringify({ ids }),
  });
  return parseJson<{ disabled: number }>(res);
}
