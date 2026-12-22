// The same rule the server applies to `return_to`: only same-origin authorize /
// end-session paths may become a redirect target.
//
// Validate the WHATWG-normalized URL, not the raw prefix. Browsers resolve
// `Location` and `window.location.href` with the same algorithm, folding
// `%2e%2e`, `.%2e`, `%2e.`, backslashes and stripped control characters just
// like literal `..`, so `/oauth/authorize/%2e%2e/%2e%2e/settings` would
// otherwise escape the prefix whitelist to `/settings`. Keep this in sync with
// `safe_return_to` in `crates/signet/src/federation/routes.rs`.
const BASE = "https://signet.invalid/";

export function safeOAuthReturn(returnTo: string): string {
  if (!returnTo || returnTo.includes("://") || returnTo.startsWith("//")) return "";
  try {
    const base = new URL(BASE);
    const target = new URL(returnTo, base);
    if (target.origin !== base.origin) return "";
    if (target.pathname !== "/oauth/authorize" && target.pathname !== "/oauth/end_session") {
      return "";
    }
    return returnTo;
  } catch {
    return "";
  }
}
