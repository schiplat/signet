import { parseJson } from "./http";
import type { PublicUser } from "./users";

export type LoginResult =
  | { status: "ok"; user: PublicUser }
  | { status: "mfa_required" }
  | { status: "enroll_required" }
  | { status: "password_change_required" };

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
