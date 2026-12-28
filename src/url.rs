//! Strict ASCII / WHATWG-compatible URL parser for HTTP(S) and WS(S) addresses.
//!
//! Normalizes hosts the same way browser and system resolvers do — folding full-width ASCII and
//! ideographic dots, percent-decoding host bytes, and resolving WHATWG 1-to-4-part decimal, octal,
//! and hexadecimal IPv4 literals — while rejecting non-ASCII hostnames, invalid ports, and
//! malformed IPv4/IPv6 addresses.

use std::fmt;
use std::net::{Ipv4Addr, Ipv6Addr};

/// A parsed URL host.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Host {
    Domain(String),
    Ipv4(Ipv4Addr),
    Ipv6(Ipv6Addr),
}

impl Host {
    /// Host formatted for `Url::host_str()` (IPv6 keeps surrounding brackets).
    pub fn to_host_str(&self) -> String {
        match self {
            Host::Domain(d) => d.clone(),
            Host::Ipv4(ip) => ip.to_string(),
            Host::Ipv6(ip) => format!("[{ip}]"),
        }
    }

    /// Host without IPv6 brackets, suitable for TCP connect and TLS SNI.
    pub fn bare(&self) -> String {
        match self {
            Host::Domain(d) => d.clone(),
            Host::Ipv4(ip) => ip.to_string(),
            Host::Ipv6(ip) => ip.to_string(),
        }
    }
}

/// Errors produced by [`Url::parse`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ParseError {
    EmptyHost,
    InvalidScheme,
    InvalidPort,
    InvalidIpv4,
    InvalidIpv6,
    InvalidDomain,
    InvalidUrl,
}

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let msg = match self {
            ParseError::EmptyHost => "empty host",
            ParseError::InvalidScheme => "invalid scheme",
            ParseError::InvalidPort => "invalid port",
            ParseError::InvalidIpv4 => "invalid IPv4 address",
            ParseError::InvalidIpv6 => "invalid IPv6 address",
            ParseError::InvalidDomain => "invalid domain name",
            ParseError::InvalidUrl => "invalid URL",
        };
        f.write_str(msg)
    }
}

impl std::error::Error for ParseError {}

/// A parsed URL.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Url {
    scheme: String,
    username: String,
    password: Option<String>,
    host: Option<Host>,
    host_str: Option<String>,
    port: Option<u16>,
    path: String,
    query: Option<String>,
    fragment: Option<String>,
    serialized: String,
}

impl Url {
    /// Parses an absolute URL.
    pub fn parse(input: &str) -> Result<Self, ParseError> {
        let s = input.trim_matches(|c: char| c <= ' ');
        // Reject any embedded ASCII control characters (CR, LF, NUL, TAB, DEL, etc.) so parsed
        // URLs can never smuggle HTTP/WebSocket request-line or header separators.
        if s.bytes().any(|b| b < 0x20 || b == 0x7F) {
            return Err(ParseError::InvalidUrl);
        }
        let Some((raw_scheme, after_colon)) = s.split_once(':') else {
            return Err(ParseError::InvalidUrl);
        };
        if raw_scheme.is_empty()
            || !raw_scheme.as_bytes()[0].is_ascii_alphabetic()
            || !raw_scheme
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
        {
            return Err(ParseError::InvalidScheme);
        }
        let scheme = raw_scheme.to_ascii_lowercase();
        let special = is_special_scheme(&scheme);

        let (rest, fragment) = match after_colon.split_once('#') {
            Some((before, frag)) => (before, Some(sanitize_component(frag))),
            None => (after_colon, None),
        };
        let (rest, query) = match rest.split_once('?') {
            Some((before, q)) => (before, Some(sanitize_component(q))),
            None => (rest, None),
        };

        let (username, password, host, port, path) =
            if let Some(after_slashes) = rest.strip_prefix("//") {
                // Special schemes treat `\` as a path separator in WHATWG URL parsing; split at the
                // first `/` or `\` so callers checking hosts never disagree with WHATWG.
                let split_at = if special {
                    after_slashes.find(['/', '\\'])
                } else {
                    after_slashes.find('/')
                };
                let (authority, raw_path) = match split_at {
                    Some(idx) => (&after_slashes[..idx], &after_slashes[idx..]),
                    None => (after_slashes, ""),
                };
                let (username, password, hostport) = split_userinfo(authority);
                let (host, port) = parse_host_port(hostport, special)?;
                let path = if raw_path.is_empty() {
                    if special {
                        "/".to_owned()
                    } else {
                        String::new()
                    }
                } else if special && raw_path.contains('\\') {
                    sanitize_component(&raw_path.replace('\\', "/"))
                } else {
                    sanitize_component(raw_path)
                };
                (username, password, host, port, path)
            } else if special {
                return Err(ParseError::InvalidUrl);
            } else {
                (String::new(), None, None, None, sanitize_component(rest))
            };

        let host_str = host.as_ref().map(Host::to_host_str);
        // Drop explicit port if it equals the scheme's known default.
        let port = match (port, default_port(&scheme)) {
            (Some(p), Some(def)) if p == def => None,
            (p, _) => p,
        };
        let mut url = Self {
            scheme,
            username,
            password,
            host,
            host_str,
            port,
            path,
            query,
            fragment,
            serialized: String::new(),
        };
        url.rebuild_serialized();
        Ok(url)
    }

    /// Resolves a redirect `Location` (absolute, scheme-relative, or path-relative) against `self`.
    pub fn join(&self, reference: &str) -> Result<Self, ParseError> {
        let r = reference.trim();
        if r.bytes().any(|b| b < 0x20 || b == 0x7F) {
            return Err(ParseError::InvalidUrl);
        }
        if r.is_empty() {
            return Ok(self.clone());
        }
        if let Some(after_slashes) = r.strip_prefix("//") {
            return Self::parse(&format!("{}://{after_slashes}", self.scheme));
        }
        if let Some((cand_scheme, _)) = r.split_once(':')
            && !cand_scheme.is_empty()
            && cand_scheme.as_bytes()[0].is_ascii_alphabetic()
            && cand_scheme
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
        {
            return Self::parse(r);
        }
        let mut next = self.clone();
        next.fragment = None;
        let (r, frag) = match r.split_once('#') {
            Some((a, b)) => (a, Some(sanitize_component(b))),
            None => (r, None),
        };
        let (r, q) = match r.split_once('?') {
            Some((a, b)) => (a, Some(sanitize_component(b))),
            None => (r, None),
        };
        let r = sanitize_component(r);
        if r.starts_with('/') {
            next.path = normalize_dot_segments(&r);
            next.query = q;
        } else if r.is_empty() {
            if q.is_some() {
                next.query = q;
            }
        } else {
            let base_dir = match next.path.rfind('/') {
                Some(idx) => &next.path[..=idx],
                None => "/",
            };
            next.path = normalize_dot_segments(&format!("{base_dir}{r}"));
            next.query = q;
        }
        next.fragment = frag;
        next.rebuild_serialized();
        Ok(next)
    }

    pub fn scheme(&self) -> &str {
        &self.scheme
    }

    pub fn set_scheme(&mut self, scheme: &str) -> Result<(), ParseError> {
        if scheme.is_empty()
            || !scheme.as_bytes()[0].is_ascii_alphabetic()
            || !scheme
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
        {
            return Err(ParseError::InvalidScheme);
        }
        let lower = scheme.to_ascii_lowercase();
        if is_special_scheme(&self.scheme) != is_special_scheme(&lower) {
            return Err(ParseError::InvalidScheme);
        }
        self.scheme = lower;
        if let (Some(p), Some(def)) = (self.port, default_port(&self.scheme))
            && p == def
        {
            self.port = None;
        }
        self.rebuild_serialized();
        Ok(())
    }

    pub fn username(&self) -> &str {
        &self.username
    }

    pub fn password(&self) -> Option<&str> {
        self.password.as_deref()
    }

    pub fn host(&self) -> Option<&Host> {
        self.host.as_ref()
    }

    pub fn host_str(&self) -> Option<&str> {
        self.host_str.as_deref()
    }

    pub fn port(&self) -> Option<u16> {
        self.port
    }

    pub fn port_or_known_default(&self) -> Option<u16> {
        self.port.or_else(|| default_port(&self.scheme))
    }

    pub fn path(&self) -> &str {
        &self.path
    }

    pub fn set_path(&mut self, path: &str) {
        let clean = sanitize_component(path);
        self.path = if clean.starts_with('/') {
            clean
        } else {
            format!("/{clean}")
        };
        self.rebuild_serialized();
    }

    pub fn set_query(&mut self, query: Option<&str>) {
        self.query = query.map(sanitize_component);
        self.rebuild_serialized();
    }

    pub fn query_pairs_mut(&mut self) -> QueryPairsMut<'_> {
        QueryPairsMut { url: self }
    }

    pub fn query(&self) -> Option<&str> {
        self.query.as_deref()
    }

    pub fn fragment(&self) -> Option<&str> {
        self.fragment.as_deref()
    }

    pub fn as_str(&self) -> &str {
        &self.serialized
    }

    /// HTTP origin-form request-target (`path` or `path?query`).
    pub fn request_target(&self) -> String {
        let path = if self.path.is_empty() {
            "/"
        } else {
            self.path.as_str()
        };
        match &self.query {
            Some(q) => format!("{path}?{q}"),
            None => path.to_owned(),
        }
    }

    /// HTTP absolute-form request-target for HTTP proxies (RFC 9112 §3.2.2): never includes
    /// `userinfo@` or `#fragment`.
    pub fn absolute_request_target(&self) -> Result<String, ParseError> {
        let host = self.host_header()?;
        let target = self.request_target();
        Ok(format!("{}://{host}{target}", self.scheme))
    }

    /// `Host` header value (`host` or `host:port` when non-default).
    pub fn host_header(&self) -> Result<String, ParseError> {
        let host = self.host_str.as_deref().ok_or(ParseError::EmptyHost)?;
        match self.port {
            Some(p) if Some(p) != default_port(&self.scheme) => Ok(format!("{host}:{p}")),
            _ => Ok(host.to_owned()),
        }
    }

    /// Bare host (no IPv6 brackets) and resolved port for TCP dial & TLS SNI.
    pub fn connect_target(&self) -> Result<(String, u16), ParseError> {
        let host = self.host.as_ref().ok_or(ParseError::EmptyHost)?;
        let port = self
            .port_or_known_default()
            .ok_or(ParseError::InvalidPort)?;
        Ok((host.bare(), port))
    }

    /// True if `self` and `other` share scheme, host, and effective port.
    pub fn same_origin(&self, other: &Self) -> bool {
        self.scheme == other.scheme
            && self.host.is_some()
            && self.host == other.host
            && self.port_or_known_default() == other.port_or_known_default()
    }

    fn rebuild_serialized(&mut self) {
        let mut out = String::new();
        out.push_str(&self.scheme);
        out.push(':');
        if self.host.is_some() || is_special_scheme(&self.scheme) {
            out.push_str("//");
            if !self.username.is_empty() || self.password.is_some() {
                out.push_str(&self.username);
                if let Some(pw) = &self.password {
                    out.push(':');
                    out.push_str(pw);
                }
                out.push('@');
            }
            if let Some(h) = &self.host_str {
                out.push_str(h);
            }
            if let Some(p) = self.port {
                out.push(':');
                out.push_str(&p.to_string());
            }
        }
        out.push_str(&self.path);
        if let Some(q) = &self.query {
            out.push('?');
            out.push_str(q);
        }
        if let Some(f) = &self.fragment {
            out.push('#');
            out.push_str(f);
        }
        self.serialized = out;
    }
}

impl fmt::Display for Url {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.serialized)
    }
}

/// Mutable query parameter appender for [`Url`].
pub struct QueryPairsMut<'a> {
    url: &'a mut Url,
}

impl QueryPairsMut<'_> {
    pub fn append_pair(&mut self, key: &str, value: &str) -> &mut Self {
        let mut q = self.url.query.take().unwrap_or_default();
        if !q.is_empty() {
            q.push('&');
        }
        push_query_encoded(&mut q, key);
        q.push('=');
        push_query_encoded(&mut q, value);
        self.url.query = Some(q);
        self.url.rebuild_serialized();
        self
    }
}

fn push_query_encoded(dst: &mut String, s: &str) {
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            dst.push(char::from(b));
        } else {
            const HEX: &[u8; 16] = b"0123456789ABCDEF";
            dst.push('%');
            dst.push(char::from(HEX[(b >> 4) as usize]));
            dst.push(char::from(HEX[(b & 0x0F) as usize]));
        }
    }
}

fn is_special_scheme(scheme: &str) -> bool {
    matches!(scheme, "http" | "https" | "ws" | "wss")
}

fn default_port(scheme: &str) -> Option<u16> {
    match scheme {
        "http" | "ws" => Some(80),
        "https" | "wss" => Some(443),
        _ => None,
    }
}

fn split_userinfo(authority: &str) -> (String, Option<String>, &str) {
    let Some((userinfo, hostport)) = authority.rsplit_once('@') else {
        return (String::new(), None, authority);
    };
    match userinfo.split_once(':') {
        Some((user, pass)) => (user.to_owned(), Some(pass.to_owned()), hostport),
        None => (userinfo.to_owned(), None, hostport),
    }
}

fn parse_host_port(
    hostport: &str,
    special: bool,
) -> Result<(Option<Host>, Option<u16>), ParseError> {
    if hostport.is_empty() {
        return if special {
            Err(ParseError::EmptyHost)
        } else {
            Ok((None, None))
        };
    }
    if let Some(after_open) = hostport.strip_prefix('[') {
        let Some((v6_str, rest)) = after_open.split_once(']') else {
            return Err(ParseError::InvalidIpv6);
        };
        let ip: Ipv6Addr = v6_str.parse().map_err(|_| ParseError::InvalidIpv6)?;
        let port = if rest.is_empty() {
            None
        } else if let Some(p) = rest.strip_prefix(':') {
            parse_port(p)?
        } else {
            return Err(ParseError::InvalidIpv6);
        };
        return Ok((Some(Host::Ipv6(ip)), port));
    }

    let (raw_host, port) = match hostport.rsplit_once(':') {
        Some((h, p)) => (h, parse_port(p)?),
        None => (hostport, None),
    };
    if raw_host.is_empty() {
        return Err(ParseError::EmptyHost);
    }
    let host = parse_domain_or_ipv4(raw_host)?;
    Ok((Some(host), port))
}

fn parse_port(raw: &str) -> Result<Option<u16>, ParseError> {
    if raw.is_empty() {
        return Ok(None);
    }
    if !raw.bytes().all(|b| b.is_ascii_digit()) {
        return Err(ParseError::InvalidPort);
    }
    let port: u16 = raw.parse().map_err(|_| ParseError::InvalidPort)?;
    Ok(Some(port))
}

/// Normalizes a non-bracketed host string (folding full-width ASCII/dots, percent-decoding,
/// lowercasing, validating ASCII host chars, and parsing WHATWG IPv4 literals).
fn parse_domain_or_ipv4(raw: &str) -> Result<Host, ParseError> {
    // 1. Fold full-width ASCII (`U+FF01..=U+FF5E`) and ideographic/halfwidth full stops so
    //    confusable local names like `host.ｌｏｃａｌ` normalize identically to WHATWG IDNA.
    let mut ascii = String::with_capacity(raw.len());
    for ch in raw.chars() {
        let mapped = match ch {
            '\u{FF01}'..='\u{FF5E}' => char::from((ch as u32 - 0xFEE0) as u8),
            '\u{3002}' | '\u{FF61}' => '.',
            c if c.is_ascii() => c,
            _ => return Err(ParseError::InvalidDomain),
        };
        ascii.push(mapped);
    }

    // 2. Percent-decode `%XX` sequences in the host (WHATWG host parser).
    let decoded = percent_decode_ascii(&ascii)?;
    if decoded.is_empty() {
        return Err(ParseError::EmptyHost);
    }

    // 3. Reject forbidden host code points (WHATWG).
    for b in decoded.bytes() {
        if b <= 0x20
            || b >= 0x7F
            || matches!(
                b,
                b'#' | b'/' | b':' | b'<' | b'>' | b'?' | b'@' | b'[' | b'\\' | b']' | b'^' | b'|'
            )
        {
            return Err(ParseError::InvalidDomain);
        }
    }

    let lower = decoded.to_ascii_lowercase();

    // 4. WHATWG IPv4 parser: triggered whenever the last non-empty dot-separated label is a
    //    number (decimal, 0x hex, or 0 octal) or looks like a malformed numeric IPv4 ending.
    if ends_in_a_number(&lower) {
        let ip = parse_whatwg_ipv4(&lower)?;
        return Ok(Host::Ipv4(ip));
    }

    Ok(Host::Domain(lower))
}

fn percent_decode_ascii(input: &str) -> Result<String, ParseError> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return Err(ParseError::InvalidDomain);
            }
            let hi = hex_val(bytes[i + 1]).ok_or(ParseError::InvalidDomain)?;
            let lo = hex_val(bytes[i + 2]).ok_or(ParseError::InvalidDomain)?;
            let val = (hi << 4) | lo;
            if !val.is_ascii() {
                return Err(ParseError::InvalidDomain);
            }
            out.push(val);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).map_err(|_| ParseError::InvalidDomain)
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// WHATWG URL Standard §3.5.3 `ends in a number`.
fn ends_in_a_number(host: &str) -> bool {
    let mut parts: Vec<&str> = host.split('.').collect();
    if parts.last() == Some(&"") {
        parts.pop();
    }
    let Some(&last) = parts.last() else {
        return false;
    };
    if last.is_empty() {
        return false;
    }
    if last.bytes().all(|b| b.is_ascii_digit()) {
        return true;
    }
    if let Some(hex) = last.strip_prefix("0x") {
        return hex.bytes().all(|b| b.is_ascii_hexdigit());
    }
    false
}

/// WHATWG URL Standard §3.5.2 IPv4 parser (1 to 4 parts, decimal / `0` octal / `0x` hex).
fn parse_whatwg_ipv4(host: &str) -> Result<Ipv4Addr, ParseError> {
    let mut parts: Vec<&str> = host.split('.').collect();
    if parts.last() == Some(&"") {
        if parts.len() > 1 {
            parts.pop();
        } else {
            return Err(ParseError::InvalidIpv4);
        }
    }
    if parts.is_empty() || parts.len() > 4 {
        return Err(ParseError::InvalidIpv4);
    }
    let mut nums = Vec::with_capacity(parts.len());
    for part in &parts {
        if part.is_empty() {
            return Err(ParseError::InvalidIpv4);
        }
        nums.push(parse_ipv4_number(part)?);
    }
    // Every part except the last must be <= 255.
    for &n in &nums[..nums.len() - 1] {
        if n > 255 {
            return Err(ParseError::InvalidIpv4);
        }
    }
    let last = *nums.last().unwrap();
    let max_last = 1u64 << (8 * (5 - nums.len()));
    if last >= max_last {
        return Err(ParseError::InvalidIpv4);
    }
    let mut ipv4 = last;
    for (i, &n) in nums[..nums.len() - 1].iter().enumerate() {
        ipv4 += n << (8 * (3 - i));
    }
    Ok(Ipv4Addr::from(ipv4 as u32))
}

fn parse_ipv4_number(part: &str) -> Result<u64, ParseError> {
    if let Some(hex) = part.strip_prefix("0x") {
        if hex.is_empty() {
            return Ok(0);
        }
        u64::from_str_radix(hex, 16).map_err(|_| ParseError::InvalidIpv4)
    } else if part.len() >= 2 && part.starts_with('0') {
        u64::from_str_radix(&part[1..], 8).map_err(|_| ParseError::InvalidIpv4)
    } else {
        part.parse::<u64>().map_err(|_| ParseError::InvalidIpv4)
    }
}

/// Percent-encodes ASCII control bytes (`< 0x20`, `0x7F`), spaces (`0x20`), and non-ASCII UTF-8
/// bytes (`>= 0x80`) in URL path, query, and fragment components so serialized URLs and
/// request-targets are strict printable ASCII and can never inject HTTP/WS framing.
fn sanitize_component(input: &str) -> String {
    if !input.bytes().any(|b| b <= 0x20 || b >= 0x7F) {
        return input.to_owned();
    }
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(input.len() + 8);
    for b in input.bytes() {
        if b <= 0x20 || b >= 0x7F {
            out.push('%');
            out.push(HEX[(b >> 4) as usize] as char);
            out.push(HEX[(b & 0x0F) as usize] as char);
        } else {
            out.push(b as char);
        }
    }
    out
}

fn normalize_dot_segments(path: &str) -> String {
    let mut segs: Vec<&str> = Vec::new();
    let trailing_slash = path.ends_with('/') || path.ends_with("/.") || path.ends_with("/..");
    for seg in path.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                segs.pop();
            }
            other => segs.push(other),
        }
    }
    let mut out = String::from("/");
    out.push_str(&segs.join("/"));
    if trailing_slash && !out.ends_with('/') {
        out.push('/');
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_standard_urls_and_defaults() {
        let u = Url::parse("https://api.example.com/v1/items?page=2#top").unwrap();
        assert_eq!(u.scheme(), "https");
        assert_eq!(u.host(), Some(&Host::Domain("api.example.com".into())));
        assert_eq!(u.host_str(), Some("api.example.com"));
        assert_eq!(u.port(), None);
        assert_eq!(u.port_or_known_default(), Some(443));
        assert_eq!(u.path(), "/v1/items");
        assert_eq!(u.query(), Some("page=2"));
        assert_eq!(u.fragment(), Some("top"));
        assert_eq!(u.request_target(), "/v1/items?page=2");
        assert_eq!(u.host_header().unwrap(), "api.example.com");

        let v6 = Url::parse("http://[::1]:5299/ws/stream").unwrap();
        assert_eq!(v6.host(), Some(&Host::Ipv6(Ipv6Addr::LOCALHOST)));
        assert_eq!(v6.host_str(), Some("[::1]"));
        assert_eq!(v6.port(), Some(5299));
        assert_eq!(v6.connect_target().unwrap(), ("::1".into(), 5299));
        assert_eq!(v6.host_header().unwrap(), "[::1]:5299");
    }

    #[test]
    fn normalizes_whatwg_ipv4_percent_and_fullwidth_hosts() {
        assert_eq!(
            Url::parse("https://192.82").unwrap().host(),
            Some(&Host::Ipv4(Ipv4Addr::new(192, 0, 0, 82)))
        );
        assert_eq!(
            Url::parse("https://0xc0.0.2.82").unwrap().host(),
            Some(&Host::Ipv4(Ipv4Addr::new(192, 0, 2, 82)))
        );
        assert_eq!(
            Url::parse("https://%31%39%32.0.2.82").unwrap().host(),
            Some(&Host::Ipv4(Ipv4Addr::new(192, 0, 2, 82)))
        );
        assert_eq!(
            Url::parse("https://192.0.2.82.").unwrap().host(),
            Some(&Host::Ipv4(Ipv4Addr::new(192, 0, 2, 82)))
        );
        assert_eq!(
            Url::parse("https://0x0.0").unwrap().host(),
            Some(&Host::Ipv4(Ipv4Addr::new(0, 0, 0, 0)))
        );
        assert_eq!(
            Url::parse("https://2130706433:5299").unwrap().host(),
            Some(&Host::Ipv4(Ipv4Addr::LOCALHOST))
        );
        assert_eq!(
            Url::parse("https://host.\u{ff4c}\u{ff4f}\u{ff43}\u{ff41}\u{ff4c}")
                .unwrap()
                .host(),
            Some(&Host::Domain("host.local".into()))
        );
        assert!(Url::parse("https://0x0xc0.0.2.82").is_err());
        assert!(Url::parse("https://192.0.2.09").is_err());
        assert!(Url::parse("https://api.example.com:99999").is_err());
        assert_eq!(Url::parse("https://"), Err(ParseError::EmptyHost));
    }

    #[test]
    fn joins_redirect_locations() {
        let base = Url::parse("https://downloads.example.com/stable/latest.json").unwrap();
        assert_eq!(
            base.join("/stable/v2/latest.json").unwrap().as_str(),
            "https://downloads.example.com/stable/v2/latest.json"
        );
        assert_eq!(
            base.join("v2/latest.json").unwrap().as_str(),
            "https://downloads.example.com/stable/v2/latest.json"
        );
        assert_eq!(
            base.join("https://cdn.example.com/app.zip")
                .unwrap()
                .as_str(),
            "https://cdn.example.com/app.zip"
        );
    }

    #[test]
    fn set_scheme_and_path_update_serialization() {
        let mut u = Url::parse("https://192.0.2.82:5443/base").unwrap();
        u.set_scheme("wss").unwrap();
        u.set_path("/base/ws/stream");
        assert_eq!(u.as_str(), "wss://192.0.2.82:5443/base/ws/stream");
    }

    #[test]
    fn blocks_crlf_injection_encodes_spaces_and_strips_userinfo_and_fragment_in_proxy_target() {
        assert!(Url::parse("http://127.0.0.1:80/ok HTTP/1.1\r\nX-Bad: 1").is_err());
        assert!(Url::parse("ws://127.0.0.1:80/ws\nX-Bad: 1").is_err());
        let base = Url::parse("http://127.0.0.1:80/a").unwrap();
        assert!(base.join("/next\r\nX-Bad: 1").is_err());
        let spaced = base.join("/a HTTP/1.1?q=1 2").unwrap();
        assert_eq!(spaced.request_target(), "/a%20HTTP/1.1?q=1%202");
        let utf8 = Url::parse("http://127.0.0.1/café bar").unwrap();
        assert_eq!(utf8.path(), "/caf%C3%A9%20bar");
        let mut mutated = Url::parse("http://user:pass@api.example:8080/p#frag").unwrap();
        assert_eq!(
            mutated.absolute_request_target().unwrap(),
            "http://api.example:8080/p"
        );
        mutated.set_path("/bad\r\npath");
        mutated.set_query(Some("k=v\r\n"));
        assert!(
            !mutated
                .request_target()
                .bytes()
                .any(|b| b <= 0x20 || b == 0x7F)
        );
    }
}
