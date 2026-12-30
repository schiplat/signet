// The dashboard API client, one module per domain. This file stays the single
// public surface: everything is re-exported from here, so `@/lib/api` keeps
// working unchanged. Shared fetch plumbing lives in `api/http.ts` (internal
// to the domain modules, not re-exported).
export * from "./api/users";
export * from "./api/federation";
export * from "./api/clients";
export * from "./api/auth";
export * from "./api/mfa";
export * from "./api/settings";
export * from "./api/tokens";
export * from "./api/groups";
export * from "./api/alerts";
export * from "./api/directory";
export * from "./api/stats";
export * from "./api/audit";
export * from "./api/sessions";
export * from "./api/passkeys";
export * from "./api/webhooks";
export * from "./api/integrations";
export * from "./api/search";
