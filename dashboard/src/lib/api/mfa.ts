import { parseJson } from "./http";
import type { PublicUser } from "./users";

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

export async function resetUserMfa(id: string) {
  const res = await fetch(`/api/v1/admin/users/${id}/mfa/reset`, {
    method: "POST",
    credentials: "include",
  });
  return parseJson<{ ok: boolean }>(res);
}
