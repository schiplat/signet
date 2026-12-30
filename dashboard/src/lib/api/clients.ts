import { parseJson } from "./http";

/** A relying party the user has granted. `enabled: false` means the platform
 * itself is off, so sign-in is refused despite the grant existing. */
export type ConnectedApp = {
  client_id: string;
  client_name: string;
  enabled: boolean;
};

/** A connected app with its grant details, for the Directory dialog. */
export type ConnectedAppDetail = ConnectedApp & {
  scopes: string[];
  granted_at: string;
};

/** The platforms a user can sign into: one row per granted consent, newest
 * first, with scopes and grant dates. */
export async function fetchUserApps(userId: string) {
  const res = await fetch(`/api/v1/admin/users/${userId}/apps`, {
    credentials: "include",
  });
  return parseJson<{ apps: ConnectedAppDetail[] }>(res);
}

/** Withdraws one platform's grant for the user (and revokes its outstanding
 * refresh tokens for them); answers with the refreshed list. */
export async function revokeUserApp(userId: string, clientId: string) {
  const res = await fetch(
    `/api/v1/admin/users/${userId}/apps/${encodeURIComponent(clientId)}`,
    { method: "DELETE", credentials: "include" },
  );
  return parseJson<{ apps: ConnectedAppDetail[] }>(res);
}

export type AdminClient = {
  id: string;
  client_id: string;
  /** Display name; '' when the client predates self-service registration. */
  client_name: string;
  redirect_uris: string[];
  post_logout_redirect_uris: string[];
  grant_types: string[];
  /** Static or $field claims merged into this client's tokens. */
  extra_claims: Record<string, unknown> | null;
  backchannel_logout_uri: string | null;
  scopes: string[];
  enabled: boolean;
  ip_allowlist_enabled: boolean;
  allowed_cidrs: string[];
  created_at: string;
  updated_at: string;
  /** User who self-registered the client; null for admin-created/unowned apps. */
  owner_id: string | null;
  /** Owner's email; null when unowned or when the owner account is gone. */
  owner_email: string | null;
};

export type ClientCreated = {
  client: AdminClient;
  client_secret: string;
};

export type SelfClient = {
  id: string;
  client_id: string;
  client_name: string;
  redirect_uris: string[];
  scopes: string[];
  enabled: boolean;
  created_at: string;
  updated_at: string;
};

export type SelfClientCreated = {
  client: SelfClient;
  client_secret: string;
};

export async function listClients() {
  const res = await fetch("/api/v1/admin/clients", { credentials: "include" });
  return parseJson<AdminClient[]>(res);
}

export async function createClient(body: {
  client_id: string;
  client_secret?: string;
  redirect_uris: string[];
  post_logout_redirect_uris?: string[];
  grant_types?: string[];
  extra_claims?: Record<string, unknown> | null;
  backchannel_logout_uri?: string | null;
  scopes?: string[];
  ip_allowlist_enabled?: boolean;
  allowed_cidrs?: string[];
}) {
  const res = await fetch("/api/v1/admin/clients", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    credentials: "include",
    body: JSON.stringify(body),
  });
  return parseJson<ClientCreated>(res);
}

export async function updateClient(
  id: string,
  body: {
    redirect_uris?: string[];
    post_logout_redirect_uris?: string[];
    grant_types?: string[];
    extra_claims?: Record<string, unknown> | null;
    backchannel_logout_uri?: string | null;
    scopes?: string[];
    ip_allowlist_enabled?: boolean;
    allowed_cidrs?: string[];
  },
) {
  const res = await fetch(`/api/v1/admin/clients/${id}`, {
    method: "PUT",
    headers: { "Content-Type": "application/json" },
    credentials: "include",
    body: JSON.stringify(body),
  });
  return parseJson<AdminClient>(res);
}

export async function deleteClient(id: string) {
  const res = await fetch(`/api/v1/admin/clients/${id}`, {
    method: "DELETE",
    credentials: "include",
  });
  return parseJson<{ ok: boolean }>(res);
}

export async function disableClient(id: string) {
  const res = await fetch(`/api/v1/admin/clients/${id}/disable`, {
    method: "POST",
    credentials: "include",
  });
  return parseJson<AdminClient>(res);
}

export async function enableClient(id: string) {
  const res = await fetch(`/api/v1/admin/clients/${id}/enable`, {
    method: "POST",
    credentials: "include",
  });
  return parseJson<AdminClient>(res);
}

export async function rotateClientSecret(id: string) {
  const res = await fetch(`/api/v1/admin/clients/${id}/rotate-secret`, {
    method: "POST",
    credentials: "include",
  });
  return parseJson<ClientCreated>(res);
}

// ── Self-service clients (any signed-in user, /api/v1/me/clients) ─────────

export async function listMyClients() {
  const res = await fetch("/api/v1/me/clients", { credentials: "include" });
  return parseJson<SelfClient[]>(res);
}

export async function createMyClient(body: {
  client_name: string;
  redirect_uris: string[];
  scopes?: string[];
}) {
  const res = await fetch("/api/v1/me/clients", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    credentials: "include",
    body: JSON.stringify(body),
  });
  return parseJson<SelfClientCreated>(res);
}

export async function updateMyClient(
  id: string,
  body: { client_name?: string; redirect_uris?: string[] },
) {
  const res = await fetch(`/api/v1/me/clients/${id}`, {
    method: "PUT",
    headers: { "Content-Type": "application/json" },
    credentials: "include",
    body: JSON.stringify(body),
  });
  return parseJson<SelfClient>(res);
}

export async function rotateMyClientSecret(id: string) {
  const res = await fetch(`/api/v1/me/clients/${id}/rotate-secret`, {
    method: "POST",
    credentials: "include",
  });
  return parseJson<SelfClientCreated>(res);
}

export async function deleteMyClient(id: string) {
  const res = await fetch(`/api/v1/me/clients/${id}`, {
    method: "DELETE",
    credentials: "include",
  });
  return parseJson<{ ok: boolean }>(res);
}

// --- OAuth consents ---

export type Consent = {
  client_id: string;
  scopes: string[];
  granted_at: string;
};

export async function listMyConsents() {
  const res = await fetch("/api/v1/me/consents", { credentials: "include" });
  return parseJson<{ consents: Consent[] }>(res);
}

export async function revokeMyConsent(clientId: string) {
  const res = await fetch(`/api/v1/me/consents/${encodeURIComponent(clientId)}`, {
    method: "DELETE",
    credentials: "include",
  });
  return parseJson<{ ok: boolean }>(res);
}

// --- Admin: Identity surfaces (devices, consents, forced identity unlink) ---

/** One row of GET /admin/devices: a live device-authorization ceremony. */
export type AdminDeviceGrant = {
  id: string;
  client_id: string;
  client_name: string;
  user_email: string | null;
  status: "pending" | "approved" | "denied";
  scope: string;
  created_at: string;
  expires_at: string;
};

export async function fetchAdminDevices(
  params: { page?: number; page_size?: number; status?: string; q?: string } = {},
) {
  const qs = new URLSearchParams();
  if (params.page) qs.set("page", String(params.page));
  if (params.page_size) qs.set("page_size", String(params.page_size));
  if (params.status) qs.set("status", params.status);
  if (params.q) qs.set("q", params.q);
  const query = qs.toString();
  const res = await fetch(`/api/v1/admin/devices${query ? `?${query}` : ""}`, {
    credentials: "include",
  });
  return parseJson<{ items: AdminDeviceGrant[]; total: number; page: number; page_size: number }>(res);
}

/** Revokes an approved device grant; its refresh tokens die with it. */
export async function revokeAdminDevice(id: string) {
  const res = await fetch(`/api/v1/admin/devices/${encodeURIComponent(id)}`, {
    method: "POST",
    credentials: "include",
  });
  return parseJson<{ ok: boolean }>(res);
}

/** One row of GET /admin/consents: a user→application grant, cross-tenant. */
export type AdminConsent = {
  user_id: string;
  user_email: string;
  client_id: string;
  client_name: string;
  scopes: string;
  granted_at: string;
};

export async function fetchAdminConsents(
  params: { page?: number; page_size?: number; client_id?: string; q?: string } = {},
) {
  const qs = new URLSearchParams();
  if (params.page) qs.set("page", String(params.page));
  if (params.page_size) qs.set("page_size", String(params.page_size));
  if (params.client_id) qs.set("client_id", params.client_id);
  if (params.q) qs.set("q", params.q);
  const query = qs.toString();
  const res = await fetch(`/api/v1/admin/consents${query ? `?${query}` : ""}`, {
    credentials: "include",
  });
  return parseJson<{ items: AdminConsent[]; total: number; page: number; page_size: number }>(res);
}
