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

export type SsoIdentityBrief = {
  provider_code: string;
  display_name: string;
  provider_type: string;
};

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

export type LoginResult =
  | { status: "ok"; user: PublicUser }
  | { status: "mfa_required" }
  | { status: "enroll_required" }
  | { status: "password_change_required" };

async function parseJson<T>(res: Response): Promise<T> {
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    const message = (data as { error?: string }).error ?? res.statusText;
    throw new Error(message);
  }
  return data as T;
}

export async function login(
  email: string,
  password: string,
  returnTo?: string,
  captchaToken?: string,
) {  const res = await fetch("/api/v1/login", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    credentials: "include",
    body: JSON.stringify({
      email,
      password,
      return_to: returnTo || undefined,
      captcha_token: captchaToken || undefined,
    }),
  });
  return parseJson<LoginResult>(res);
}

/** The public CAPTCHA gate description for the unauthenticated forms. */
export type CaptchaChallenge = {
  enabled: boolean;
  provider?: "turnstile" | "hcaptcha";
  site_key?: string;
};

export async function fetchCaptchaChallenge() {
  const res = await fetch("/api/v1/captcha");
  return parseJson<CaptchaChallenge>(res);
}

/**
 * What the public sign-up page may show. `enabled` is the server's effective
 * answer: the operator's switch can be on while a prerequisite (SMTP or
 * CAPTCHA) was removed, and the form must stay hidden in that state.
 */
export type SignupStatus = {
  enabled: boolean;
  captcha_enabled?: boolean;
  min_password_length?: number;
  /** Empty means every domain is admitted. Subdomains match too. */
  allowed_email_domains?: string[];
};

export async function fetchSignupStatus() {
  const res = await fetch("/api/v1/signup/status");
  return parseJson<SignupStatus>(res);
}

export async function signup(body: {
  email: string;
  password: string;
  display_name?: string;
  captcha_token?: string;
}) {
  const res = await fetch("/api/v1/signup", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
  });
  return parseJson<{ status: "ok" }>(res);
}

export async function confirmSignup(token: string) {
  const res = await fetch("/api/v1/signup/confirm", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ token }),
  });
  return parseJson<{ status: "ok" }>(res);
}

export async function loginChangePassword(newPassword: string) {
  const res = await fetch("/api/v1/login/password-change", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    credentials: "include",
    body: JSON.stringify({ new_password: newPassword }),
  });
  return parseJson<LoginResult>(res);
}

export async function verifyMfa(body: {
  code: string;
  method: "totp" | "recovery";
  return_to?: string;
}) {
  const res = await fetch("/api/v1/mfa/verify", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    credentials: "include",
    body: JSON.stringify(body),
  });
  return parseJson<{ status: "ok"; user: PublicUser }>(res);
}

export async function mfaEnrollStart() {
  const res = await fetch("/api/v1/mfa/enroll/start", {
    method: "POST",
    credentials: "include",
  });
  return parseJson<{ secret: string; otpauth_uri: string }>(res);
}

export async function mfaEnrollConfirm(code: string, returnTo?: string) {
  const res = await fetch("/api/v1/mfa/enroll/confirm", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    credentials: "include",
    body: JSON.stringify({ code, return_to: returnTo || undefined }),
  });
  return parseJson<{ status: "ok"; user: PublicUser; recovery_codes: string[] }>(res);
}

export async function fetchMeMfa() {
  const res = await fetch("/api/v1/me/mfa", { credentials: "include" });
  return parseJson<{
    totp_enabled: boolean;
    mfa_required: boolean;
    policy_required: boolean;
    required_globally: boolean;
    recovery_codes_remaining: number;
  }>(res);
}

export async function meMfaEnrollStart() {
  const res = await fetch("/api/v1/me/mfa/enroll/start", {
    method: "POST",
    credentials: "include",
  });
  return parseJson<{ secret: string; otpauth_uri: string }>(res);
}

export async function meMfaEnrollConfirm(code: string) {
  const res = await fetch("/api/v1/me/mfa/enroll/confirm", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    credentials: "include",
    body: JSON.stringify({ code }),
  });
  return parseJson<{ ok: boolean; user: PublicUser; recovery_codes: string[] }>(res);
}

export async function meMfaRegenerateRecovery(code: string) {
  const res = await fetch("/api/v1/me/mfa/recovery/regenerate", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    credentials: "include",
    body: JSON.stringify({ code }),
  });
  return parseJson<{ recovery_codes: string[] }>(res);
}

export async function meMfaDisable(code: string) {
  const res = await fetch("/api/v1/me/mfa/disable", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    credentials: "include",
    body: JSON.stringify({ code }),
  });
  return parseJson<{ ok: boolean; user: PublicUser }>(res);
}

export async function meMfaRebindStart(code: string) {
  const res = await fetch("/api/v1/me/mfa/rebind/start", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    credentials: "include",
    body: JSON.stringify({ code }),
  });
  return parseJson<{ secret: string; otpauth_uri: string }>(res);
}

export async function meMfaRebindConfirm(code: string) {
  const res = await fetch("/api/v1/me/mfa/rebind/confirm", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    credentials: "include",
    body: JSON.stringify({ code }),
  });
  return parseJson<{ ok: boolean; user: PublicUser; recovery_codes: string[] }>(res);
}

export async function fetchMfaSettings() {
  const res = await fetch("/api/v1/admin/settings/mfa", { credentials: "include" });
  return parseJson<{ required_globally: boolean }>(res);
}

export async function updateMfaSettings(body: { required_globally: boolean }) {
  const res = await fetch("/api/v1/admin/settings/mfa", {
    method: "PATCH",
    headers: { "Content-Type": "application/json" },
    credentials: "include",
    body: JSON.stringify(body),
  });
  return parseJson<{ required_globally: boolean }>(res);
}

/**
 * The sign-in and provisioning allowlist.
 *
 * `origin` is where the list in force came from: `setting` (a row an admin saved
 * here), `environment` (`SIGNET_ALLOWED_EMAIL_DOMAINS`, which a save would
 * override), or `unrestricted` (nothing configured, nobody refused).
 */
export type SignInSettings = {
  allowed_email_domains: string[];
  origin: "setting" | "environment" | "unrestricted";
};

export async function fetchSignInSettings() {
  const res = await fetch("/api/v1/admin/settings/sign-in", { credentials: "include" });
  return parseJson<SignInSettings>(res);
}

/**
 * Saves the list, or clears it with `null` so the environment applies again.
 *
 * The server refuses a list that excludes the acting admin's own domain: it is
 * the one mistake nothing inside the product can undo.
 */
export async function updateSignInSettings(allowed_email_domains: string[] | null) {
  const res = await fetch("/api/v1/admin/settings/sign-in", {
    method: "PATCH",
    headers: { "Content-Type": "application/json" },
    credentials: "include",
    body: JSON.stringify({ allowed_email_domains }),
  });
  return parseJson<SignInSettings>(res);
}

/** Operational policy that can be changed here instead of redeploying. */
export type RuntimeSettings = {
  session_ttl_hours: number;
  auth_code_ttl_secs: number;
  access_token_ttl_secs: number;
  id_token_ttl_secs: number;
  refresh_token_ttl_days: number;
  max_login_attempts: number;
  lockout_minutes: number;
  password_min_length: number;
  password_history_size: number;
  password_max_age_days: number;
  audit_retention_days: number;
  rate_limit_per_minute: number;
};

export type RuntimeSettingsResponse = {
  settings: RuntimeSettings;
  /** Fields currently overridden in the database (the rest come from env). */
  overridden: (keyof RuntimeSettings)[];
  /** Empty today; the UI grows a badge here when something needs a restart. */
  restart_required: (keyof RuntimeSettings)[];
};

export async function fetchRuntimeSettings() {
  const res = await fetch("/api/v1/admin/settings/runtime", { credentials: "include" });
  return parseJson<RuntimeSettingsResponse>(res);
}

export async function updateRuntimeSettings(patch: Partial<RuntimeSettings>) {
  const res = await fetch("/api/v1/admin/settings/runtime", {
    method: "PATCH",
    headers: { "Content-Type": "application/json" },
    credentials: "include",
    body: JSON.stringify(patch),
  });
  return parseJson<{
    settings: RuntimeSettings;
    changed: (keyof RuntimeSettings)[];
    overridden: (keyof RuntimeSettings)[];
  }>(res);
}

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

/** One row of GET /admin/tokens (the plaintext is never returned again). */
export type ApiToken = {
  id: string;
  name: string;
  user_email: string;
  created_at: string;
  last_used_at: string | null;
  expires_at: string | null;
  revoked_at: string | null;
};

export async function fetchApiTokens() {
  const res = await fetch("/api/v1/admin/tokens", {
    credentials: "include",
  });
  return parseJson<{ tokens: ApiToken[] }>(res);
}

/** Creates a machine credential; `token` is shown exactly once. */
export async function createApiToken(name: string, expiresInDays: number | null) {
  const res = await fetch("/api/v1/admin/tokens", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    credentials: "include",
    body: JSON.stringify({
      name,
      ...(expiresInDays ? { expires_in_days: expiresInDays } : {}),
    }),
  });
  return parseJson<{ id: string; token: string }>(res);
}

export async function revokeApiToken(id: string) {
  const res = await fetch(`/api/v1/admin/tokens/${id}`, {
    method: "DELETE",
    credentials: "include",
  });
  return parseJson<{ ok: boolean }>(res);
}

/** The effective SMTP relay (DB > env), password never included. */
export type SmtpSettings = {
  host: string | null;
  port: number | null;
  username: string | null;
  from: string | null;
  password_set: boolean;
  configured: boolean;
  overridden: string[];
};

export async function fetchSmtpSettings() {
  const res = await fetch("/api/v1/admin/settings/smtp", {
    credentials: "include",
  });
  return parseJson<SmtpSettings>(res);
}

/**
 * PATCH semantics per field: `{ [name]: value }` sets, `{ [name]: null }`
 * clears the stored override (env applies again), omitting the field leaves
 * it untouched. The password is write-only.
 */
export async function updateSmtpSettings(patch: {
  host?: string | null;
  port?: number | null;
  username?: string | null;
  password?: string | null;
  from?: string | null;
}) {
  const res = await fetch("/api/v1/admin/settings/smtp", {
    method: "PATCH",
    headers: { "Content-Type": "application/json" },
    credentials: "include",
    body: JSON.stringify(patch),
  });
  return parseJson<SmtpSettings & { changed: string[]; cleared: string[] }>(res);
}

export async function resetSmtpSettings() {
  const res = await fetch("/api/v1/admin/settings/smtp", {
    method: "DELETE",
    credentials: "include",
  });
  return parseJson<{ configured: boolean; rows_deleted: number }>(res);
}

/** Sends one test message through the effective relay; reports the error. */
export async function testSmtp(to: string) {
  const res = await fetch("/api/v1/admin/settings/smtp/test", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    credentials: "include",
    body: JSON.stringify({ to }),
  });
  return parseJson<{ ok: boolean; error?: string }>(res);
}

/** The CAPTCHA gate view (secret never returned; `secret_set` only). */
export type CaptchaSettings = {
  enabled: boolean;
  provider: "turnstile" | "hcaptcha" | null;
  site_key: string | null;
  secret_set: boolean;
  overridden: string[];
};

export async function fetchCaptchaSettings() {
  const res = await fetch("/api/v1/admin/settings/captcha", {
    credentials: "include",
  });
  return parseJson<CaptchaSettings>(res);
}

/** Same three-state PATCH semantics as the SMTP relay settings. */
export async function updateCaptchaSettings(patch: {
  provider?: string | null;
  site_key?: string | null;
  secret_key?: string | null;
}) {
  const res = await fetch("/api/v1/admin/settings/captcha", {
    method: "PATCH",
    headers: { "Content-Type": "application/json" },
    credentials: "include",
    body: JSON.stringify(patch),
  });
  return parseJson<CaptchaSettings & { changed: string[]; cleared: string[] }>(res);
}

export async function resetCaptchaSettings() {
  const res = await fetch("/api/v1/admin/settings/captcha", {
    method: "DELETE",
    credentials: "include",
  });
  return parseJson<{ rows_deleted: number }>(res);
}

/** Public: the product name the unauthenticated pages display. */
export async function fetchBranding() {
  const res = await fetch("/api/v1/branding");
  return parseJson<{ name: string; logo_url: string | null }>(res);
}

export async function fetchBrandingSettings() {
  const res = await fetch("/api/v1/admin/settings/branding", {
    credentials: "include",
  });
  return parseJson<{
    name: string;
    env_fallback: string | null;
    logo_set: boolean;
    logo_url: string | null;
  }>(res);
}

export async function uploadBrandingLogo(dataUrl: string) {
  const res = await fetch("/api/v1/admin/settings/branding/logo", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    credentials: "include",
    body: JSON.stringify({ data_url: dataUrl }),
  });
  return parseJson<{ logo_set: boolean; logo_url: string | null }>(res);
}

export async function removeBrandingLogo() {
  const res = await fetch("/api/v1/admin/settings/branding/logo", {
    method: "DELETE",
    credentials: "include",
  });
  return parseJson<{ logo_set: boolean; logo_url: string | null }>(res);
}

// ── Groups / departments ─────────────────────────────────────────────────

export type GroupKind = "group" | "department";
export type GroupSource = "local" | "scim" | "directory";

export type AdminGroup = {
  id: string;
  display_name: string;
  parent_id: string | null;
  kind: GroupKind;
  /** Who owns the node: only `local` nodes are editable in the dashboard. */
  source: GroupSource;
  member_count: number;
  created_at: string;
  updated_at: string;
};

export type GroupMember = {
  id: string;
  email: string;
  display_name: string;
  status: string;
};

export async function listGroups() {
  const res = await fetch("/api/v1/admin/groups", { credentials: "include" });
  return parseJson<AdminGroup[]>(res);
}

export async function createGroup(body: {
  name: string;
  kind?: GroupKind;
  parent_id?: string | null;
}) {
  const res = await fetch("/api/v1/admin/groups", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    credentials: "include",
    body: JSON.stringify(body),
  });
  return parseJson<AdminGroup>(res);
}

export async function updateGroup(
  id: string,
  body: {
    name?: string;
    kind?: GroupKind;
    parent_id?: string | null;
    /** Required to move to the root; an absent `parent_id` means "keep". */
    clear_parent?: boolean;
  },
) {
  const res = await fetch(`/api/v1/admin/groups/${id}`, {
    method: "PUT",
    headers: { "Content-Type": "application/json" },
    credentials: "include",
    body: JSON.stringify(body),
  });
  return parseJson<AdminGroup>(res);
}

export async function deleteGroup(id: string) {
  const res = await fetch(`/api/v1/admin/groups/${id}`, {
    method: "DELETE",
    credentials: "include",
  });
  return parseJson<{ ok: boolean; released_members: number; children_moved_up: number }>(res);
}

export async function listGroupMembers(
  id: string,
  params: { q?: string; limit?: number; offset?: number } = {},
) {
  const qs = new URLSearchParams();
  if (params.q) qs.set("q", params.q);
  if (params.limit !== undefined) qs.set("limit", String(params.limit));
  if (params.offset !== undefined) qs.set("offset", String(params.offset));
  const suffix = qs.toString();
  const res = await fetch(
    `/api/v1/admin/groups/${id}/members${suffix ? `?${suffix}` : ""}`,
    { credentials: "include" },
  );
  return parseJson<{
    members: GroupMember[];
    total: number;
    limit: number;
    offset: number;
    source: GroupSource;
  }>(res);
}

export async function addGroupMembers(id: string, userIds: string[]) {
  const res = await fetch(`/api/v1/admin/groups/${id}/members`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    credentials: "include",
    body: JSON.stringify({ user_ids: userIds }),
  });
  return parseJson<{ ok: boolean; updated: number; total: number }>(res);
}

export async function removeGroupMember(id: string, userId: string) {
  const res = await fetch(`/api/v1/admin/groups/${id}/members/${userId}`, {
    method: "DELETE",
    credentials: "include",
  });
  return parseJson<{ ok: boolean; removed: number; total: number }>(res);
}

export type ServerSettings = {
  issuer: string;
  /** Where the effective value came from. */
  source: "environment" | "database" | "default";
  /** SIGNET_ISSUER is set: it is the fallback until a value is saved here. */
  env_fallback: boolean;
  /** Whether a saved issuer may be changed again without unlocking. */
  allow_repeat_changes: boolean;
  /** While on, an http issuer cannot be saved or fallen back to via Reset. */
  require_https: boolean;
  /** The session cookie's Domain attribute (forward-auth); empty = host-only. */
  cookie_domain: string;
  /** A value is saved and repeated changes are not allowed. */
  locked: boolean;
  /** Absolute links keep using this origin when set. */
  public_base_url: string | null;
  /** The WebAuthn relying-party identity, derived from the issuer (read-only). */
  webauthn: {
    rp_id: string;
    rp_origin: string;
  };
};

export async function fetchServerSettings() {
  const res = await fetch("/api/v1/admin/settings/server", {
    credentials: "include",
  });
  return parseJson<ServerSettings>(res);
}

export async function updateServerSettings(body: {
  issuer?: string;
  allow_repeat_changes?: boolean;
  require_https?: boolean;
  cookie_domain?: string;
}) {
  const res = await fetch("/api/v1/admin/settings/server", {
    method: "PATCH",
    headers: { "Content-Type": "application/json" },
    credentials: "include",
    body: JSON.stringify(body),
  });
  return parseJson<ServerSettings>(res);
}

export async function resetServerSettings() {
  const res = await fetch("/api/v1/admin/settings/server", {
    method: "DELETE",
    credentials: "include",
  });
  return parseJson<ServerSettings>(res);
}

export async function fetchSsoSettings() {
  const res = await fetch("/api/v1/admin/settings/sso", { credentials: "include" });
  return parseJson<{ jit_provision: boolean }>(res);
}

export async function updateSsoSettings(body: { jit_provision: boolean }) {
  const res = await fetch("/api/v1/admin/settings/sso", {
    method: "PATCH",
    headers: { "Content-Type": "application/json" },
    credentials: "include",
    body: JSON.stringify(body),
  });
  return parseJson<{ jit_provision: boolean }>(res);
}

/** Public self-registration (Settings → Public sign-up). */
export type SignupSettings = {
  enabled: boolean;
  smtp_configured: boolean;
  captcha_configured: boolean;
  /** Blocking checks: when false, the switch cannot be saved as enabled. */
  ready: boolean;
  /** One sentence per blocking problem, shown verbatim by Settings. */
  problems: string[];
  /** Operational advice; does not block enabling (e.g. localhost links). */
  warnings: string[];
};

export async function fetchSignupSettings() {
  const res = await fetch("/api/v1/admin/settings/signup", {
    credentials: "include",
  });
  return parseJson<SignupSettings>(res);
}

export async function updateSignupSettings(enabled: boolean) {
  const res = await fetch("/api/v1/admin/settings/signup", {
    method: "PATCH",
    headers: { "Content-Type": "application/json" },
    credentials: "include",
    body: JSON.stringify({ enabled }),
  });
  return parseJson<SignupSettings>(res);
}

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

/** One attribute of a live LDAP entry, spelled the way the directory spells it. */
export type ProbeRawAttribute = {
  name: string;
  values: string[];
  /** True when the values are binary (AD `objectGUID`), rendered as GUID/base64. */
  binary: boolean;
};

/**
 * The raw form of a live entry: LDAP carries the DN plus every attribute;
 * `http_json` carries the entry object exactly as it appeared under
 * `users_path` (arbitrary shape).
 */
export type ProbeRaw =
  | { dn: string; attributes: ProbeRawAttribute[] }
  | Record<string, unknown>;

/** One normalized entry fetched live from a configured directory source. */
export async function probeDirectorySource(code: string) {
  const res = await fetch(`/api/v1/admin/directory/sources/${encodeURIComponent(code)}/probe`, {
    method: "POST",
    credentials: "include",
  });
  return parseJson<{
    source: string;
    /** The normalized entry exists (what a run would write). */
    found: boolean;
    /** The directory returned an entry at all, mapped or not. */
    fetched: boolean;
    entry: Record<string, unknown> | null;
    raw: ProbeRaw | null;
  }>(res);
}

/** Device-flow verification: what the code is asking for. */
export type DevicePending = {
  client_id: string;
  client_name: string;
  scope: string;
};

export async function fetchDevicePending(userCode: string) {
  const res = await fetch(
    `/api/v1/device/pending?user_code=${encodeURIComponent(userCode)}`,
    { credentials: "include" },
  );
  return parseJson<DevicePending>(res);
}

export async function confirmDevice(userCode: string, allow: boolean) {
  const res = await fetch("/api/v1/device/confirm", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    credentials: "include",
    body: JSON.stringify({ user_code: userCode, allow }),
  });
  return parseJson<{ ok: boolean; status: string }>(res);
}

/** Checks the forward-auth bounce signature; 200 means "navigate to rd". */
export async function checkForwardRd(rd: string, exp: string, sig: string) {
  const q = new URLSearchParams({ rd, exp, sig });
  const res = await fetch(`/api/v1/verify/rd?${q}`, { credentials: "include" });
  if (!res.ok) return null;
  const body = await parseJson<{ ok: boolean; rd: string }>(res);
  return body.ok ? body.rd : null;
}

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

export async function resetUserMfa(id: string) {
  const res = await fetch(`/api/v1/admin/users/${id}/mfa/reset`, {
    method: "POST",
    credentials: "include",
  });
  return parseJson<{ ok: boolean }>(res);
}

export async function logout() {
  const res = await fetch("/api/v1/logout", {
    method: "POST",
    credentials: "include",
  });
  return parseJson<{ ok: boolean }>(res);
}

export async function me() {
  const res = await fetch("/api/v1/me", { credentials: "include" });
  return parseJson<{ user: PublicUser }>(res);
}

export async function fetchSetupStatus() {
  const res = await fetch("/api/v1/setup/status");
  return parseJson<{ needs_setup: boolean }>(res);
}

export async function setupAdmin(body: {
  email: string;
  password: string;
  display_name?: string;
}) {
  const res = await fetch("/api/v1/setup", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    credentials: "include",
    body: JSON.stringify(body),
  });
  return parseJson<{ status: "ok"; user: PublicUser }>(res);
}

export async function updateMe(body: { display_name: string; phone?: string }) {
  const res = await fetch("/api/v1/me", {
    method: "PATCH",
    headers: { "Content-Type": "application/json" },
    credentials: "include",
    body: JSON.stringify(body),
  });
  return parseJson<{ user: PublicUser }>(res);
}

export async function changePassword(body: {
  current_password: string;
  new_password: string;
}) {
  const res = await fetch("/api/v1/me/password", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    credentials: "include",
    body: JSON.stringify(body),
  });
  return parseJson<{ ok: boolean }>(res);
}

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

// --- Password reset ---

export async function requestPasswordReset(email: string, captchaToken?: string) {
  const res = await fetch("/api/v1/password-reset/request", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ email, captcha_token: captchaToken || undefined }),
  });
  return parseJson<{ ok: boolean }>(res);
}

/// Admin-triggered one-time reset link (the credential path for administrator
/// targets, whose password `PUT /admin/users/{id}` refuses to set). With SMTP
/// configured the link is mailed and `notified` is true; without it, `link`
/// carries the one-time URL for the acting administrator to hand over.
export async function sendPasswordReset(id: string) {
  const res = await fetch(`/api/v1/admin/users/${id}/password-reset`, {
    method: "POST",
    credentials: "include",
  });
  return parseJson<{ ok: boolean; notified: boolean; link?: string }>(res);
}

export async function confirmPasswordReset(token: string, new_password: string) {
  const res = await fetch("/api/v1/password-reset/confirm", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ token, new_password }),
  });
  return parseJson<{ ok: boolean }>(res);
}

// --- Passkeys (WebAuthn) ---

export type Passkey = {
  id: string;
  name: string;
  credential_id: string;
  created_at: string;
  last_used_at: string | null;
};

export async function listPasskeys() {
  const res = await fetch("/api/v1/me/passkeys", { credentials: "include" });
  return parseJson<Passkey[]>(res);
}

export async function passkeyRegisterStart(body: {
  /// Step-up: accounts with a local password must confirm it; passwordless
  /// TOTP accounts send a code instead.
  current_password?: string;
  totp_code?: string;
}) {
  const res = await fetch("/api/v1/me/passkeys/start", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    credentials: "include",
    body: JSON.stringify(body),
  });
  return parseJson<{ token: string; challenge: Record<string, unknown> }>(res);
}

export async function passkeyRegisterFinish(body: {
  token: string;
  name: string;
  credential: unknown;
}) {
  const res = await fetch("/api/v1/me/passkeys/finish", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    credentials: "include",
    body: JSON.stringify(body),
  });
  return parseJson<{ ok: boolean; id: string }>(res);
}

export async function removePasskey(id: string) {
  const res = await fetch(`/api/v1/me/passkeys/${id}`, {
    method: "DELETE",
    credentials: "include",
  });
  return parseJson<{ ok: boolean }>(res);
}

export async function passkeyLoginStart(email: string) {
  const res = await fetch("/api/v1/passkeys/start", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ email }),
  });
  return parseJson<{ token: string; challenge: Record<string, unknown> }>(res);
}

export async function passkeyLoginFinish(body: {
  token: string;
  credential: unknown;
  return_to?: string;
}) {
  const res = await fetch("/api/v1/passkeys/finish", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    credentials: "include",
    body: JSON.stringify(body),
  });
  return parseJson<{ status: "ok"; user: PublicUser }>(res);
}

// --- Webhooks ---

export type WebhookKind = "generic" | "feishu";

export type Webhook = {
  id: string;
  url: string;
  kind: WebhookKind;
  enabled: boolean;
  secret_set: boolean;
  /** Subscribed audit actions; empty = every event. */
  events: string[];
  /** Also receives operational health alerts (Alertmanager-shaped). */
  health_alerts: boolean;
};

export type WebhookDelivery = {
  id: string;
  /** The audit event delivered; null for health-alert pushes, which have no
   *  audit row behind them. */
  event_id: string | null;
  /** The audit action behind `event_id`; null when the audit row is gone. */
  action: string | null;
  actor_email: string | null;
  /** Which outbox attempt this row is (1-based); retries of one event increment it. */
  attempt: number;
  status_code: number | null;
  success: boolean;
  /** Transport-layer error (DNS, timeout, outbound policy refusal). */
  error: string | null;
  /** The receiver's own non-2xx body, truncated; null on success. */
  response_body: string | null;
  duration_ms: number | null;
  created_at: string;
};

/** One page of a webhook's delivery history. */
export type WebhookDeliveryPage = {
  items: WebhookDelivery[];
  total: number;
  /** The page width used (clamped by the server); step by this, not `items.length`. */
  limit: number;
  /** The offset used; a stale value falls back to the last page. */
  offset: number;
};

export async function listWebhooks() {
  const res = await fetch("/api/v1/admin/webhooks", { credentials: "include" });
  return parseJson<Webhook[]>(res);
}

export async function createWebhook(body: {
  url: string;
  secret?: string;
  kind?: WebhookKind;
  events?: string[];
  health_alerts?: boolean;
}) {
  const res = await fetch("/api/v1/admin/webhooks", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    credentials: "include",
    body: JSON.stringify(body),
  });
  return parseJson<Webhook>(res);
}

export async function patchWebhook(
  id: string,
  body: {
    url?: string;
    kind?: WebhookKind;
    secret?: string;
    clear_secret?: boolean;
    enabled?: boolean;
    events?: string[];
    health_alerts?: boolean;
  },
) {
  const res = await fetch(`/api/v1/admin/webhooks/${id}`, {
    method: "PATCH",
    headers: { "Content-Type": "application/json" },
    credentials: "include",
    body: JSON.stringify(body),
  });
  return parseJson<Webhook>(res);
}

export async function deleteWebhook(id: string) {
  const res = await fetch(`/api/v1/admin/webhooks/${id}`, {
    method: "DELETE",
    credentials: "include",
  });
  return parseJson<{ ok: boolean }>(res);
}

export async function listWebhookDeliveries(id: string, limit: number, offset: number) {
  const params = new URLSearchParams({
    limit: String(limit),
    offset: String(offset),
  });
  const res = await fetch(
    `/api/v1/admin/webhooks/${encodeURIComponent(id)}/deliveries?${params}`,
    { credentials: "include" },
  );
  return parseJson<WebhookDeliveryPage>(res);
}

// --- Integrations ---

export type Integrations = {
  scim: {
    enabled: boolean;
    base_url: string;
    token_configured: boolean;
  };
  webauthn: {
    rp_id: string;
    rp_origin: string;
  };
};

export async function fetchIntegrations() {
  const res = await fetch("/api/v1/admin/integrations", { credentials: "include" });
  return parseJson<Integrations>(res);
}

export async function generateScimToken() {
  const res = await fetch("/api/v1/admin/scim/token", {
    method: "POST",
    credentials: "include",
  });
  return parseJson<{ token: string }>(res);
}

export async function revokeScimToken() {
  const res = await fetch("/api/v1/admin/scim/token", {
    method: "DELETE",
    credentials: "include",
  });
  return parseJson<{ ok: boolean }>(res);
}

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

// --- Directory sync (LDAP pull) ---

export type DirectorySourceKind = "ldap" | "scim" | "http_json" | "dingtalk" | "wecom" | "feishu";

/**
 * Typed `config` for the org-platform kinds (DingTalk / WeCom / Feishu): the
 * app identity and the email fallback domain. The app secret rides in
 * `credential`, never in `config`.
 */
export type OrgSourceConfig = {
  /** Feishu app_id / DingTalk app_key / WeCom corp_id. */
  app_id: string;
  /** Members without a real address anchor at {user-id}@{email_domain}. */
  email_domain: string;
};

/** Typed `config` for a `kind = "ldap"` source (mirrors `LdapConfig`). */
export type LdapSourceConfig = {
  url: string;
  bind_dn: string;
  base_dn: string;
  user_filter: string;
  /**
   * Domains this source may own, matched on the email (§7). Empty means no
   * domain scoping. Subdomains are matched automatically.
   */
  email_domains?: string[];
  /** Attribute the scope reads the department from, e.g. `department`. */
  department_attribute?: string;
  /** Departments this source may own (§7). Empty means no department scoping. */
  department_values?: string[];
  username_attribute: string;
  email_attribute: string;
  display_name_attribute?: string;
  external_id_attribute: string;
  group_base_dn?: string;
  group_filter: string;
  group_member_attribute: string;
  group_name_attribute: string;
  page_size: number;
};

/**
 * Auth for an `http_json` source. The secret itself is the source's
 * `credential`, encrypted at rest, and never appears in `config`.
 */
export type HttpJsonAuth = "none" | "bearer" | { basic: { username: string } };

/** Pagination for an `http_json` source; matches the server's tagged enum. */
export type HttpJsonPagination =
  | { mode: "none" }
  | {
      mode: "page";
      param: string;
      start?: number;
      size_param?: string;
      size?: number;
      max_pages: number;
    }
  | { mode: "cursor"; param: string; next_path: string; max_pages: number };

export type HttpJsonSourceConfig = {
  url: string;
  /** Only "GET" is supported today. */
  method: string;
  auth: HttpJsonAuth;
  /** Dotted path to the array of user objects, e.g. `data.users`. */
  users_path: string;
  external_id_path: string;
  email_path: string;
  /** Domains this source may own, matched on the email (§7). */
  email_domains?: string[];
  /** Path the scope reads the department from, e.g. `dept`. */
  department_path?: string;
  /** Departments this source may own (§7). */
  department_values?: string[];
  username_path?: string;
  display_name_path?: string;
  groups_path?: string;
  pagination?: HttpJsonPagination;
};

export type DirectorySource = {
  id: string;
  code: string;
  name: string;
  kind: DirectorySourceKind;
  enabled: boolean;
  /** Lower wins when two sources manage the same user. */
  priority: number;
  config: LdapSourceConfig | HttpJsonSourceConfig | OrgSourceConfig;
  /** Whether a credential is stored — the value itself is never returned. */
  credential_set: boolean;
  ca_cert_set: boolean;
  sync_groups: boolean;
  /** null = manual trigger only. */
  interval_minutes: number | null;
  created_at: string;
  updated_at: string;
  /** The most recent run's status; null when the source has never run. */
  last_status: string | null;
  /** When that run started, or finished if it has. */
  last_finished_at: string | null;
  /** That run's error, when it failed. */
  last_error: string | null;
};

export type DirectoryRun = {
  id: string;
  source_id: string;
  trigger: "manual" | "schedule" | "cli" | "push";
  status: "running" | "succeeded" | "partial" | "failed";
  started_at: string;
  finished_at: string | null;
  scanned: number;
  created_count: number;
  updated_count: number;
  disabled_count: number;
  skipped_count: number;
  conflict_count: number;
  error_count: number;
  error: string | null;
  actor_user_id: string | null;
  stats: Record<string, unknown>;
};

export type DirectorySourceBody = {
  code: string;
  name: string;
  kind: DirectorySourceKind;
  enabled: boolean;
  priority: number;
  config: LdapSourceConfig | HttpJsonSourceConfig | OrgSourceConfig;
  /**
   * Tri-state on update: omit to keep the stored credential, send "" to clear
   * it, send a value to replace it. The stored secret is never sent to the
   * browser, so a UI that always echoed it would wipe it on every edit.
   */
  credential?: string;
  ca_cert_pem?: string;
  sync_groups: boolean;
  interval_minutes: number | null;
};

export async function listDirectorySources() {
  const res = await fetch("/api/v1/admin/directory/sources", { credentials: "include" });
  return parseJson<DirectorySource[]>(res);
}

export type TestConnectionResult =
  | { ok: true; matched: boolean }
  | { ok: false; error: string };

/**
 * Tests a source configuration **before it is saved**, exactly as typed.
 *
 * Mirrors the Providers dialog's discovery check: every failure is a structured
 * `{ok: false, error}` with a 200, so the form can put the reason next to the
 * fields it came from. `credential` rides in the body and is never stored.
 */
export async function testDirectoryConnection(body: {
  kind: DirectorySourceKind;
  config: Record<string, unknown>;
  credential?: string;
  ca_cert_pem?: string;
}): Promise<TestConnectionResult> {
  const res = await fetch("/api/v1/admin/directory/sources/test", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    credentials: "include",
    body: JSON.stringify(body),
  });
  return parseJson<TestConnectionResult>(res);
}

export async function createDirectorySource(body: DirectorySourceBody) {
  const res = await fetch("/api/v1/admin/directory/sources", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    credentials: "include",
    body: JSON.stringify(body),
  });
  return parseJson<DirectorySource>(res);
}

export async function updateDirectorySource(code: string, body: DirectorySourceBody) {
  const res = await fetch(`/api/v1/admin/directory/sources/${encodeURIComponent(code)}`, {
    method: "PUT",
    headers: { "Content-Type": "application/json" },
    credentials: "include",
    body: JSON.stringify(body),
  });
  return parseJson<DirectorySource>(res);
}

export async function deleteDirectorySource(code: string) {
  const res = await fetch(`/api/v1/admin/directory/sources/${encodeURIComponent(code)}`, {
    method: "DELETE",
    credentials: "include",
  });
  return parseJson<{ ok: boolean }>(res);
}

export async function setDirectorySourceEnabled(code: string, enabled: boolean) {
  const res = await fetch(`/api/v1/admin/directory/sources/${encodeURIComponent(code)}/enabled`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    credentials: "include",
    body: JSON.stringify({ enabled }),
  });
  return parseJson<DirectorySource>(res);
}

/** Starts a background run and returns its id; poll `listDirectoryRuns` for the result. */
export async function triggerDirectorySync(code: string) {
  const res = await fetch(`/api/v1/admin/directory/sources/${encodeURIComponent(code)}/sync`, {
    method: "POST",
    credentials: "include",
  });
  return parseJson<{ run_id: string; source: string }>(res);
}

export async function listDirectoryRuns(code: string, limit = 20) {
  const qs = new URLSearchParams({ limit: String(limit) });
  const res = await fetch(
    `/api/v1/admin/directory/sources/${encodeURIComponent(code)}/runs?${qs}`,
    { credentials: "include" },
  );
  return parseJson<DirectoryRun[]>(res);
}

// ── Sync conflicts: open problems and the decisions that close them ────────

/** The account already holding the colliding email or username. */
export type ConflictOwner = {
  id: string;
  email: string;
  username: string | null;
  display_name: string;
  role: UserRole;
  status: string;
  directory_sources: string[];
};

/**
 * Why a decision is closed. `null` = the server will take it; a string is the
 * reason it refuses, shown where the button would be.
 */
export type ConflictOptions = {
  link: string | null;
  separate: string | null;
  keep_username: string | null;
  ignore: string | null;
};

/** One open problem, as the review screen needs it. */
export type DirectoryConflict = {
  id: string;
  source: string;
  /** `ldap` or `http_json` — an LDAP link also changes how the account signs in. */
  source_kind: string;
  external_id: string;
  external_dn: string | null;
  kind: "new_entry" | "duplicate_in_run" | "linked_change";
  field: "email" | "username";
  value: string;
  entry_email: string;
  entry_username: string | null;
  entry_display_name: string;
  /** `open`, or `pending` while a decision waits for the next sync. */
  status: string;
  action: "link" | "separate" | "keep_username" | null;
  first_seen_at: string;
  last_seen_at: string;
  owner: ConflictOwner | null;
  options: ConflictOptions;
};

export type DirectoryConflictList = {
  conflicts: DirectoryConflict[];
  ignored_count: number;
};

export type IgnoredDirectoryEntry = {
  id: string;
  source: string;
  external_id: string;
  external_dn: string | null;
  entry_email: string;
  entry_username: string | null;
  entry_display_name: string;
  ignored_by_email: string | null;
  ignored_at: string;
};

export async function listDirectoryConflicts() {
  const res = await fetch("/api/v1/admin/directory/conflicts", { credentials: "include" });
  return parseJson<DirectoryConflictList>(res);
}

export async function listIgnoredDirectoryEntries() {
  const res = await fetch("/api/v1/admin/directory/conflicts/ignored", {
    credentials: "include",
  });
  return parseJson<IgnoredDirectoryEntry[]>(res);
}

/** Same person: link the entry to the account holding the value. */
export async function linkDirectoryConflict(id: string) {
  const res = await fetch(`/api/v1/admin/directory/conflicts/${id}/link`, {
    method: "POST",
    credentials: "include",
  });
  return parseJson<{ id: string; status: string }>(res);
}

/** Not the same person: create a separate account without the directory's username. */
export async function separateDirectoryConflict(id: string) {
  const res = await fetch(`/api/v1/admin/directory/conflicts/${id}/separate`, {
    method: "POST",
    credentials: "include",
  });
  return parseJson<{ id: string; status: string }>(res);
}

/** A linked account keeps its own username; the directory's is taken. */
export async function keepDirectoryUsername(id: string) {
  const res = await fetch(`/api/v1/admin/directory/conflicts/${id}/keep-username`, {
    method: "POST",
    credentials: "include",
  });
  return parseJson<{ id: string; status: string }>(res);
}

/** Withdraw a decision before the run that would confirm it. */
export async function undoDirectoryConflict(id: string) {
  const res = await fetch(`/api/v1/admin/directory/conflicts/${id}/undo`, {
    method: "POST",
    credentials: "include",
  });
  return parseJson<{ id: string; status: string }>(res);
}

/** The entry should not be synced at all. */
export async function ignoreDirectoryConflict(id: string) {
  const res = await fetch(`/api/v1/admin/directory/conflicts/${id}/ignore`, {
    method: "POST",
    credentials: "include",
  });
  return parseJson<{ id: string; status: string }>(res);
}

export async function unignoreDirectoryEntry(id: string) {
  const res = await fetch(`/api/v1/admin/directory/conflicts/ignored/${id}`, {
    method: "DELETE",
    credentials: "include",
  });
  return parseJson<{ ok: boolean }>(res);
}

/** The directory stops managing the account; its last written values stay. */
export async function unlinkDirectoryAccount(userId: string, code: string) {
  const res = await fetch(
    `/api/v1/admin/directory/users/${userId}/links/${encodeURIComponent(code)}`,
    { method: "DELETE", credentials: "include" },
  );
  return parseJson<{ ok: boolean }>(res);
}

/** End the username exception: the directory's username is written again. */
export async function resumeDirectoryUsername(userId: string, code: string) {
  const res = await fetch(
    `/api/v1/admin/directory/users/${userId}/links/${encodeURIComponent(code)}`,
    { method: "POST", credentials: "include" },
  );
  return parseJson<{ ok: boolean }>(res);
}

/**
 * Row ids the preview reports against. These mirror the constants in
 * `crates/signet/src/directory/mapping.rs` — changing one here without changing
 * it there silently detaches a row from its verdict.
 */
export type MappingRow =
  | "scope"
  | "external_id"
  | "email"
  | "username"
  | "display_name"
  | "groups";

export type MappingPreviewField = {
  row: MappingRow;
  ok: boolean;
  error: string | null;
  /** Sampled entries this row resolved for, when the row is per-entry. */
  resolved: number | null;
  total: number | null;
  /** True for a row that is deliberately not configurable for this kind. */
  fixed: boolean;
};

export type MappingPreviewTarget = {
  key: string;
  count: number;
  multi: boolean;
  source: "user" | "group" | "both";
  /** One real value, so the attribute list can be read by recognition. */
  sample_value: string | null;
  /** How many user entries carry it; denominator is the preview's entry_count. */
  user_entries: number;
  /** How many group entries carry it. */
  group_entries: number;
};

export type MappingPreviewRow = {
  external_id: string;
  external_dn: string | null;
  email: string;
  username: string | null;
  display_name: string;
  groups: string[];
};

export type MappingPreview = {
  fields: MappingPreviewField[];
  /** LDAP attribute names; JSON targets are rendered as a tree client-side. */
  targets: MappingPreviewTarget[];
  /** One *page* of normalized rows: what a sync would actually write. */
  rows: MappingPreviewRow[];
  warnings: string[];
  /**
   * Every entry the sample yielded — the denominator behind `fields`, and the
   * total the `rows` page is taken from. Deliberately not the page size: the
   * panel shows this next to the per-row denominators, so the two must agree.
   */
  entry_count: number;
  /** Index of the first returned row, counted in source entries. */
  offset: number;
  /**
   * How many entries one page spans — the page capacity, and the step to move by.
   * Deliberately not `rows.length`: a page returns fewer rows than it spans when
   * an entry yields none, so stepping by the row count would overlap windows.
   */
  page_size: number;
  /** True when rows exist beyond this page. */
  truncated: boolean;
};

/**
 * Checks a mapping against a pasted sample without saving anything.
 *
 * The sample is read in memory by a pure endpoint (no database, no upstream
 * request) and is never stored or logged. Omitting it still validates the
 * configuration structure, and the response says which checks were skipped.
 */
export async function previewDirectoryMapping(body: {
  kind: DirectorySourceKind;
  /**
   * Only the mapping keys are read. Connection settings (`url`, `bind_dn`, the
   * credential, pagination) are not needed, and a blank mapping key is reported
   * as "not set yet" rather than rejected — the preview never fetches anything.
   */
  config: Record<string, unknown>;
  sample?: string;
  sync_groups?: boolean;
  /**
   * Which page of rows to return, counted in source entries. Affects only the
   * `rows` array — every verdict is computed across the whole sample whatever
   * this is set to, so paging never changes what the check says.
   */
  offset?: number;
}) {
  const res = await fetch("/api/v1/admin/directory/sources/preview-mapping", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    credentials: "include",
    body: JSON.stringify(body),
  });
  return parseJson<MappingPreview>(res);
}

/** One hit of the top-bar global search. `id` is the entity's natural key
 *  (uuid, client_id, provider code); the panel maps the hit to a list-page
 *  deep link — signet has no detail routes. */
export type SearchResult = {
  type: string;
  id: string;
  label: string;
  sub: string;
};

export type GlobalSearchResponse = {
  /** The types actually searched — permission-filtered. The panel renders
   *  its scope chips from this, so a missing type reads as "no permission",
   *  never as an error. */
  searched: string[];
  results: SearchResult[];
};

/** `GET /api/v1/search` — names, IDs and emails only, minimum 2 characters
 *  enforced server-side (the panel debounces and never sends less). */
export async function globalSearch(q: string, types?: string[]) {
  const qs = new URLSearchParams({ q });
  if (types?.length) qs.set("types", types.join(","));
  const res = await fetch(`/api/v1/search?${qs.toString()}`, {
    credentials: "include",
  });
  return parseJson<GlobalSearchResponse>(res);
}
