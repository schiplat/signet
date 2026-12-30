import { parseJson } from "./http";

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
