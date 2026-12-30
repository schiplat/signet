import { parseJson } from "./http";
import type { PublicUser } from "./users";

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
