import { parseJson } from "./http";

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
