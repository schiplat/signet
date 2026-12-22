// The login `return_to` redirect gate.
//
// `safeOAuthReturn` feeds `window.location.href` after sign-in, and its input
// comes from `/login?return_to=...` (already query-decoded by vue-router).
// Browser URL parsing folds %2e%2e, .%2e, %2e., backslashes and stripped
// control characters just like literal `..`, so a raw prefix check can be
// escaped to any same-origin path. Keep these cases in sync with
// `crates/signet/tests/federation_return_to.rs`.
import { describe, expect, it } from "vitest";
import { safeOAuthReturn } from "@/lib/returnTo";

describe("safeOAuthReturn", () => {
  it("keeps legitimate OIDC endpoints with their query strings", () => {
    const ok = [
      "/oauth/authorize?response_type=code&client_id=demo-app&redirect_uri=http%3A%2F%2Flocalhost%2Fcb",
      "/oauth/authorize",
      "/oauth/end_session?client_id=demo-app",
    ];
    for (const value of ok) {
      expect(safeOAuthReturn(value), value).toBe(value);
    }
  });

  it("refuses absolute, protocol-relative and non-OIDC targets", () => {
    const refused = [
      "https://evil.example/steal",
      "http://evil.example/",
      "//evil.example",
      "/\\evil.example",
      "javascript:alert(1)",
      "/overview",
      "/login",
      "/oauth/authorize/",
      "/oauth/authorizer?client_id=demo-app",
      "/oauth/authorize/settings",
      "",
    ];
    for (const value of refused) {
      expect(safeOAuthReturn(value), value).toBe("");
    }
  });

  it("refuses percent-encoded dot segments and other WHATWG normalizations", () => {
    const refused = [
      "/oauth/authorize/../settings",
      "/oauth/authorize/%2e%2e/settings",
      "/oauth/authorize/%2e%2e/%2e%2e/settings",
      "/oauth/authorize/%2E%2E/%2e%2e/settings",
      "/oauth/authorize/%2e./%2e%2e/settings",
      "/oauth/authorize/.%2e/%2E./settings",
      "/oauth/end_session/%2e%2e/%2e%2e/settings",
      "/oauth/authorize/%252e%252e/%252e%252e/settings",
      "/oauth/authorize%2f..%2fsettings",
      "/oauth/authorize/%2f..%2fsettings",
      "/oauth/authorize\\..\\..\\settings",
      "/oauth/authorize/%5c..%5csettings",
      "/oauth/authorize\t/../settings",
      "/oauth/authorize\n/../settings",
    ];
    for (const value of refused) {
      expect(safeOAuthReturn(value), value).toBe("");
    }
  });

  it("refuses the decoded value of a crafted /login query", () => {
    // vue-router query-decodes once before `safeOAuthReturn` sees the value;
    // double-encoded dots become `%2e%2e`, which the browser then folds.
    const crafted = "/login?return_to=%2Foauth%2Fauthorize%2F%252e%252e%2F%252e%252e%2Fsettings";
    const decoded = new URL(crafted, "https://signet.example").searchParams.get("return_to") ?? "";
    expect(decoded).toBe("/oauth/authorize/%2e%2e/%2e%2e/settings");
    expect(safeOAuthReturn(decoded)).toBe("");
  });
});
