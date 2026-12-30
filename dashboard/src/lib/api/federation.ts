import { parseJson } from "./http";

export type SsoIdentityBrief = {
  provider_code: string;
  display_name: string;
  provider_type: string;
};

// --- Federated identity (third-party sign-in) ---

export type SsoProviderType =
  | "github"
  | "google"
  | "feishu"
  | "wechat"
  | "dingtalk"
  | "wecom"
  | "oidc";

export type SsoProvider = {
  code: string;
  provider_type: SsoProviderType;
  display_name: string;
  client_id: string;
  issuer_url: string | null;
  /** WeCom only: the agent the scan login runs under. */
  agent_id: string | null;
  scopes: string | null;
  /**
   * Domains this provider may admit, on top of the global allowlist.
   * Empty means the provider adds no restriction of its own.
   */
  allowed_email_domains: string[];
  /** JIT override: follow the global toggle, force on, or force off. */
  jit_mode: "inherit" | "on" | "off";
  /** How this provider's email assertion is read for auto-link/JIT. */
  email_trust: "inherit" | "any" | "verified";
  enabled: boolean;
  bindings: number;
  /** Last row-level reachability check (the list's Test button); null until the first check. */
  checked_at: string | null;
  check_ok: boolean | null;
  check_error: string | null;
  /** Concrete redirect URI to register with this provider (server-computed). */
  callback_url: string;
  created_at: string;
  updated_at: string;
};

/** One reachability check of a saved provider: inline result, 200 either way. */
export type SsoTestResult =
  | { ok: true; detail: string }
  | { ok: false; error: string };

/**
 * Runs the reachability check for one saved provider and persists it:
 * fixed-endpoint types get their authorize URL fetched, generic OIDC runs a
 * live discovery fetch against the saved issuer. Credentials are not verified.
 */
export async function testSsoProvider(code: string) {
  const res = await fetch(`/api/v1/admin/sso/providers/${encodeURIComponent(code)}/test`, {
    method: "POST",
    credentials: "include",
  });
  return parseJson<SsoTestResult>(res);
}

export type SsoProviderBody = {
  code: string;
  provider_type: SsoProviderType;
  display_name: string;
  client_id: string;
  client_secret?: string;
  issuer_url?: string;
  scopes?: string;
  allowed_email_domains?: string[];
  jit_mode?: "inherit" | "on" | "off";
  email_trust?: "inherit" | "any" | "verified";
  enabled?: boolean;
};

export async function fetchSsoProviders() {
  const res = await fetch("/api/v1/admin/sso/providers", { credentials: "include" });
  return parseJson<{ providers: SsoProvider[] }>(res);
}

export async function createSsoProvider(body: SsoProviderBody) {
  const res = await fetch("/api/v1/admin/sso/providers", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    credentials: "include",
    body: JSON.stringify(body),
  });
  return parseJson<{ ok: boolean; code: string }>(res);
}

export async function updateSsoProvider(code: string, body: SsoProviderBody) {
  const res = await fetch(`/api/v1/admin/sso/providers/${encodeURIComponent(code)}`, {
    method: "PUT",
    headers: { "Content-Type": "application/json" },
    credentials: "include",
    body: JSON.stringify(body),
  });
  return parseJson<{ ok: boolean }>(res);
}

export async function deleteSsoProvider(code: string) {
  const res = await fetch(`/api/v1/admin/sso/providers/${encodeURIComponent(code)}`, {
    method: "DELETE",
    credentials: "include",
  });
  return parseJson<{ ok: boolean }>(res);
}

export async function setSsoProviderEnabled(code: string, enabled: boolean) {
  const res = await fetch(`/api/v1/admin/sso/providers/${encodeURIComponent(code)}/enabled`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    credentials: "include",
    body: JSON.stringify({ enabled }),
  });
  return parseJson<{ ok: boolean }>(res);
}

export async function fetchSsoCallbackUrl() {
  const res = await fetch("/api/v1/auth/sso/callback-url", { credentials: "include" });
  return parseJson<{ callback_url: string }>(res);
}

/** Live OIDC discovery probe behind the Providers dialog's Check button.
 * Every failure — shape, policy, DNS, status, parse — comes back as
 * `{ ok: false, error }` with a 200, so the dialog can show it inline. */
export async function checkSsoDiscovery(issuer: string) {
  const res = await fetch("/api/v1/admin/sso/discovery-check", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    credentials: "include",
    body: JSON.stringify({ issuer }),
  });
  return parseJson<{
    ok: boolean;
    error?: string;
    issuer_reported?: string | null;
    authorization_endpoint?: string | null;
    token_endpoint?: string | null;
    userinfo_endpoint?: string | null;
    scopes_supported?: string[];
    warnings?: { field: string; error: string }[];
  }>(res);
}

/** Public (pre-auth): enabled providers for the login page buttons. */
export async function fetchEnabledSsoProviders() {
  const res = await fetch("/api/v1/auth/sso/providers");
  return parseJson<{ providers: { code: string; type: SsoProviderType; display_name: string }[] }>(res);
}

export type LinkedIdentity = {
  provider_code: string;
  provider_type: SsoProviderType;
  provider_display_name: string;
  email: string | null;
  linked_at: string;
  last_login_at: string | null;
};

export async function fetchMyIdentities() {
  const res = await fetch("/api/v1/auth/sso/identities", { credentials: "include" });
  return parseJson<{ identities: LinkedIdentity[] }>(res);
}

/** A stashed SSO identity waiting for the user's explicit confirm/discard. */
export type PendingSsoIdentity = {
  provider: string;
  email: string | null;
  display_name: string | null;
};

/** Read after every sign-in: the banner asks "link this identity?" if present. */
export async function fetchPendingSso() {
  const res = await fetch("/api/v1/auth/sso/pending", { credentials: "include" });
  return parseJson<{ pending: PendingSsoIdentity | null }>(res);
}

export async function confirmPendingSso() {
  const res = await fetch("/api/v1/auth/sso/pending", {
    method: "POST",
    credentials: "include",
  });
  return parseJson<{ ok: boolean; already_linked?: boolean }>(res);
}

export async function discardPendingSso() {
  const res = await fetch("/api/v1/auth/sso/pending", {
    method: "DELETE",
    credentials: "include",
  });
  return parseJson<{ ok: boolean }>(res);
}

export async function unlinkIdentity(providerCode: string) {
  const res = await fetch(`/api/v1/auth/sso/identities/${encodeURIComponent(providerCode)}`, {
    method: "DELETE",
    credentials: "include",
  });
  return parseJson<{ ok: boolean }>(res);
}

/** All third-party identities linked to a user (admin detail view). */
export type AdminUserIdentity = {
  provider_code: string;
  provider_name: string;
  email: string | null;
  linked_at: string;
};

export async function fetchUserIdentities(userId: string) {
  const res = await fetch(`/api/v1/admin/users/${userId}/identities`, {
    credentials: "include",
  });
  return parseJson<{ identities: AdminUserIdentity[] }>(res);
}

/** Admin force-unlink; refuses when it would remove the last login method. */
export async function forceUnlinkIdentity(userId: string, providerCode: string) {
  const res = await fetch(
    `/api/v1/admin/users/${userId}/identities/${encodeURIComponent(providerCode)}`,
    { method: "DELETE", credentials: "include" },
  );
  return parseJson<{ ok: boolean }>(res);
}
