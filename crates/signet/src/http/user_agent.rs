//! Best-effort User-Agent parsing into a human-readable (browser, os) pair.
//! Intentionally lightweight: no external parser dependency, covers the common
//! browsers/OSes seen in practice. Unknown values simply return `None`.

/// Returns `(browser, os)` describing a User-Agent string, either may be `None`.
pub fn parse(ua: &str) -> (Option<String>, Option<String>) {
    (detect_browser(ua), detect_os(ua))
}

fn detect_browser(ua: &str) -> Option<String> {
    let ua = ua.to_ascii_lowercase();
    // Edge ships both "Edg/" and "Chrome/", so it must be checked first.
    if ua.contains("edg/") {
        return Some(with_major(ua.as_str(), "edge", "edg/"));
    }
    if ua.contains("opr/") || ua.contains("opera") {
        let tok = if ua.contains("opr/") {
            "opr/"
        } else {
            "version/"
        };
        return Some(with_major(ua.as_str(), "opera", tok));
    }
    if ua.contains("crios/") {
        return Some(with_major(ua.as_str(), "chrome", "crios/"));
    }
    if ua.contains("chrome/") {
        return Some(with_major(ua.as_str(), "chrome", "chrome/"));
    }
    if ua.contains("fxios/") {
        return Some(with_major(ua.as_str(), "firefox", "fxios/"));
    }
    if ua.contains("firefox/") {
        return Some(with_major(ua.as_str(), "firefox", "firefox/"));
    }
    if ua.contains("safari/") && ua.contains("version/") {
        return Some(with_major(ua.as_str(), "safari", "version/"));
    }
    None
}

fn detect_os(ua: &str) -> Option<String> {
    let ua = ua.to_ascii_lowercase();
    if ua.contains("windows nt 10") {
        return Some("Windows 10/11".into());
    }
    if ua.contains("windows nt 6.3") {
        return Some("Windows 8.1".into());
    }
    if ua.contains("windows nt 6.2") {
        return Some("Windows 8".into());
    }
    if ua.contains("windows nt 6.1") {
        return Some("Windows 7".into());
    }
    if ua.contains("windows") {
        return Some("Windows".into());
    }
    if ua.contains("android") {
        return Some("Android".into());
    }
    if ua.contains("iphone") || ua.contains("ipad") || ua.contains("ipod") {
        return Some("iOS".into());
    }
    if ua.contains("cros") {
        return Some("ChromeOS".into());
    }
    if ua.contains("mac os x") || ua.contains("macintosh") {
        return Some("macOS".into());
    }
    if ua.contains("linux") {
        return Some("Linux".into());
    }
    None
}

/// Extracts `Name <major-version>` following a token such as `chrome/`.
fn with_major(ua: &str, name: &str, token: &str) -> String {
    match major_version(ua, token) {
        Some(v) => format!("{name} {v}"),
        None => name.to_string(),
    }
}

fn major_version(ua: &str, token: &str) -> Option<String> {
    let start = ua.find(token)? + token.len();
    let rest = &ua[start..];
    let digits: String = rest
        .chars()
        .take_while(|c| c.is_ascii_digit() || *c == '.')
        .collect();
    digits
        .split('.')
        .next()
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

#[cfg(test)]
mod tests {
    use super::parse;

    /// Edge ships both an `Edg/` and a `Chrome/` token; the audit trail must
    /// not file it under Chrome, which is why Edge is matched first.
    #[test]
    fn edge_wins_over_the_chrome_token_it_also_ships() {
        let (browser, os) = parse(
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) \
             Chrome/120.0.0.0 Safari/537.36 Edg/120.0.2210.91",
        );
        assert_eq!(browser.as_deref(), Some("edge 120"));
        assert_eq!(os.as_deref(), Some("Windows 10/11"));
    }

    #[test]
    fn the_common_browsers_report_name_and_major_version() {
        let (browser, os) = parse(
            "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 \
             (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
        );
        assert_eq!(browser.as_deref(), Some("chrome 131"));
        assert_eq!(os.as_deref(), Some("macOS"));

        // Chrome on iOS is CriOS, and the OS is iOS despite the Mac-like
        // AppleWebKit prefix.
        let (browser, os) = parse(
            "Mozilla/5.0 (iPhone; CPU iPhone OS 17_5 like Mac OS X) AppleWebKit/605.1.15 \
             (KHTML, like Gecko) CriOS/126.0.6478.50 Mobile/15E148 Safari/604.1",
        );
        assert_eq!(browser.as_deref(), Some("chrome 126"));
        assert_eq!(os.as_deref(), Some("iOS"));

        // Firefox on a Windows 7 box pins the NT 6.1 mapping.
        let (browser, os) =
            parse("Mozilla/5.0 (Windows NT 6.1; rv:109.0) Gecko/20100101 Firefox/127.0");
        assert_eq!(browser.as_deref(), Some("firefox 127"));
        assert_eq!(os.as_deref(), Some("Windows 7"));

        // Safari needs its Version/ token; a bare Safari token reports
        // nothing rather than a browser with no version.
        let (browser, os) = parse(
            "Mozilla/5.0 (iPad; CPU OS 17_5 like Mac OS X) AppleWebKit/605.1.15 \
             (KHTML, like Gecko) Safari/604.1",
        );
        assert_eq!(browser.as_deref(), None);
        assert_eq!(os.as_deref(), Some("iOS"));
    }

    #[test]
    fn opera_is_recognised_on_both_its_name_formats() {
        // Modern Opera is a Chromium rebrand: `OPR/`.
        let (browser, _) = parse(
            "Mozilla/5.0 (Windows NT 10.0) AppleWebKit/537.36 (KHTML, like Gecko) \
             Chrome/126.0.0.0 Safari/537.36 OPR/112.0.0.0",
        );
        assert_eq!(browser.as_deref(), Some("opera 112"));

        // Legacy Presto Opera carried `Opera/<full>` with the display version
        // in a separate `Version/` token.
        let (browser, _) = parse("Opera/9.80 (Windows NT 6.1) Presto/2.12 Version/12.16");
        assert_eq!(browser.as_deref(), Some("opera 12"));
    }

    #[test]
    fn non_browser_clients_stay_unlabelled() {
        // A plain `curl/8.4.0` carries no browser and no OS tokens; labelling
        // it would put fake facts on the audit trail.
        assert_eq!(parse("curl/8.4.0"), (None, None));
        assert_eq!(parse(""), (None, None));
        assert_eq!(parse("garbage"), (None, None));
    }

    #[test]
    fn a_browser_token_without_a_version_reports_the_name_alone() {
        let (browser, os) = parse("chrome/");
        assert_eq!(browser.as_deref(), Some("chrome"));
        assert_eq!(os.as_deref(), None);
    }
}
