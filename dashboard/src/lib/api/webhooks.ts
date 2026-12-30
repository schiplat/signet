import { parseJson } from "./http";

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
