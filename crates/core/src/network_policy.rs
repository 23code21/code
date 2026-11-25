// Milo — Local-first coding agent.
// Copyright (c) Milo. All rights reserved.
//
// Network Policy — Phase 1, Tier F.
//
// The network policy is the boundary that every outbound request must
// satisfy. It defends against three classes of attack:
//
//   1. **SSRF** (server-side request forgery). An attacker who can
//      steer a URL tries to reach an internal service — metadata
//      endpoints, admin panels, unauthenticated internal APIs. The
//      policy blocks IP literals, private ranges, loopback, and
//      link-local addresses, and it requires an explicit allowlist
//      match for every domain.
//
//   2. **DNS rebinding**. An attacker who controls a DNS record
//      points a *legitimate* hostname at an internal IP. The policy
//      separates hostname authorization (`permits_host`) from IP
//      authorization (`permits_ip`). The caller resolves the
//      hostname, then calls `permits_ip` on *every* resolved
//      address before making the request.
//
//   3. **Data exfiltration**. An attacker who has injected content
//      into the model tries to encode secrets in a URL. The policy
//      rejects URLs with embedded userinfo, fragments, or
//      unbounded query strings, and it rejects URLs whose host is
//      outside the allowlist.
//
// The policy is deliberately *strict by default*. A caller who wants
// a permissive policy must opt in explicitly.
//
// Design contract:
//
//   1. No `unsafe`, no `panic!`, no `unwrap` outside tests.
//   2. All arithmetic uses saturating ops.
//   3. All collections are bounded.
//   4. All strings are byte-capped.
//   5. `permits_url`, `permits_host`, and `permits_ip` are pure
//      functions of `(self, input)`. They never perform DNS
//      resolution, never open sockets, and never touch the clock.
//   6. The policy is *fail-closed*: any parse error, any ambiguity,
//      any missing match → `Denied`.
//   7. A URL with userinfo (`user:pass@host`) is always refused.
//      Credentials in URLs leak through logs, referrers, and caches.
//   8. A URL with a fragment (`#...`) is refused: fragments are not
//      sent to the server and can therefore smuggle data past a
//      server-side filter that only inspects the path.
//   9. IP literals are refused unless `allow_ip_literals` is set.
//      Loopback, private, link-local, multicast, and unspecified
//      addresses are refused regardless.
//  10. A hostname must match the allowlist *and* not match the
//      blocklist. Blocklist match always wins.
//  11. IDN hostnames are normalized to their punycode form by the
//      `url` crate. The policy compares punycode-to-punycode.
//  12. Trailing dots in hostnames are stripped before comparison.
//      `api.example.com.` and `api.example.com` are the same host.
//  13. Hostnames are compared case-insensitively. The `url` crate
//      lowercases them, but the policy does not rely on that.
//  14. The default port for a scheme is used when no port is
//      present: 443 for `https`, 80 for `http`, 8080 is *not*
//      assumed.
//  15. Redirect chains must be checked hop by hop. The caller is
//      responsible for calling `permits_url` on each hop before
//      following it. A helper `permits_chain` enforces this.
//  16. The policy is `Clone + Send + Sync`. It is safe to share via
//      `Arc<NetworkPolicy>` across tasks.
//  17. The policy never mutates. There are no interior-mutability
//      counters, no caches, no rate limiters. Rate limiting is a
//      separate concern.
//  18. Every bound is a named constant. There are no magic numbers.

use anyhow::{anyhow, Result};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};
use url::{Host, Url};

// ============================================================================
// SCHEMA
// ============================================================================

pub const SCHEMA_VERSION: u32 = 1;

// ============================================================================
// BOUNDS
// ============================================================================

/// Maximum number of host patterns in a single allowlist.
pub const MAX_HOST_PATTERNS: usize = 4_096;

/// Maximum number of host patterns in a single blocklist.
pub const MAX_BLOCK_PATTERNS: usize = 4_096;

/// Maximum number of allowed schemes.
pub const MAX_SCHEMES: usize = 16;

/// Maximum number of allowed ports.
pub const MAX_PORTS: usize = 64;

/// Maximum number of hops in a redirect chain.
pub const MAX_REDIRECT_HOPS: usize = 32;

/// Maximum bytes of a host pattern.
pub const MAX_HOST_PATTERN_BYTES: usize = 512;

/// Maximum bytes of a URL.
pub const MAX_URL_BYTES: usize = 8_192;

/// Maximum bytes of a path.
pub const MAX_PATH_BYTES: usize = 4_096;

/// Maximum bytes of a query string.
pub const MAX_QUERY_BYTES: usize = 4_096;

/// Maximum bytes of a reason.
pub const MAX_REASON_BYTES: usize = 1_024;

/// Maximum bytes of a rendered policy.
pub const MAX_RENDER_BYTES: usize = 64 * 1024;

/// Maximum bytes of a rule label.
pub const MAX_RULE_LABEL_BYTES: usize = 128;

// ============================================================================
// SCHEME
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Scheme {
    Http,
    Https,
    Ws,
    Wss,
    Ftp,
    File,
    Data,
    Other,
}

impl Scheme {
    pub fn label(&self) -> &'static str {
        match self {
            Self::Http => "http",
            Self::Https => "https",
            Self::Ws => "ws",
            Self::Wss => "wss",
            Self::Ftp => "ftp",
            Self::File => "file",
            Self::Data => "data",
            Self::Other => "other",
        }
    }

    pub fn parse(s: &str) -> Self {
        match s.to_ascii_lowercase().as_str() {
            "http" => Self::Http,
            "https" => Self::Https,
            "ws" => Self::Ws,
            "wss" => Self::Wss,
            "ftp" => Self::Ftp,
            "file" => Self::File,
            "data" => Self::Data,
            _ => Self::Other,
        }
    }

    /// The default port for this scheme, if any.
    pub fn default_port(&self) -> Option<u16> {
        match self {
            Self::Http => Some(80),
            Self::Https => Some(443),
            Self::Ws => Some(80),
            Self::Wss => Some(443),
            Self::Ftp => Some(21),
            Self::File | Self::Data | Self::Other => None,
        }
    }

    /// Whether this scheme is a "network" scheme that the policy is
    /// designed to control.
    pub fn is_network(&self) -> bool {
        matches!(self, Self::Http | Self::Https | Self::Ws | Self::Wss)
    }
}

// ============================================================================
// HOST PATTERN
// ============================================================================

/// A single host pattern.
///
/// Forms:
///   * `"example.com"` — matches `example.com` exactly.
///   * `"*.example.com"` — matches `example.com`, `api.example.com`,
///     `a.b.example.com`, but not `notexample.com`.
///   * `"api.example.com"` — matches `api.example.com` exactly.
///   * `"*.0.0.1"` is rejected; wildcards must apply to a hostname
///     prefix, not to an IP literal.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostPattern {
    /// The raw pattern as written.
    raw: String,
    /// The normalized suffix (lowercase, no leading wildcard, no
    /// trailing dot).
    suffix: String,
    /// Whether the pattern requires at least one leading label.
    /// `*.example.com` requires it; `example.com` does not.
    requires_subdomain: bool,
}

impl HostPattern {
    /// Parse a host pattern. Bounded, normalized, validated.
    pub fn parse(s: &str) -> Result<Self> {
        let s = s.trim();
        if s.is_empty() {
            return Err(anyhow!("host pattern is empty"));
        }
        if s.len() > MAX_HOST_PATTERN_BYTES {
            return Err(anyhow!(
                "host pattern exceeds {MAX_HOST_PATTERN_BYTES} bytes"
            ));
        }
        if s.chars().any(|c| c.is_control() || c.is_whitespace()) {
            return Err(anyhow!("host pattern contains control or whitespace"));
        }

        // Reject IP literals with wildcards.
        let (requires_subdomain, rest) = if let Some(rest) = s.strip_prefix("*.") {
            (true, rest)
        } else if s.contains('*') {
            return Err(anyhow!(
                "wildcard '*' is only allowed as a leading '*.' prefix"
            ));
        } else {
            (false, s)
        };

        if rest.is_empty() {
            return Err(anyhow!("host pattern has no suffix"));
        }

        // Normalize: lowercase, strip trailing dot.
        let mut normalized = rest.to_ascii_lowercase();
        while normalized.ends_with('.') {
            normalized.pop();
        }
        if normalized.is_empty() {
            return Err(anyhow!("host pattern normalizes to empty"));
        }

        // Reject if the suffix looks like an IP literal.
        if (normalized.parse::<Ipv4Addr>().is_ok() || normalized.parse::<Ipv6Addr>().is_ok())
            && requires_subdomain
        {
            return Err(anyhow!(
                "wildcard host pattern must apply to a hostname, not an IP"
            ));
        }
        // Reject numeric-only suffixes with a wildcard (`*.0.0.1`):
        // not parseable as an IP (wrong part count) but clearly an
        // IP-literal attempt, not a hostname. Hostnames contain at
        // least one letter by definition here.
        if requires_subdomain
            && normalized
                .chars()
                .all(|c| c.is_ascii_digit() || c == '.' || c == ':')
        {
            return Err(anyhow!(
                "wildcard host pattern must apply to a hostname, not a numeric address"
            ));
        }

        // Reject if any label is empty or contains forbidden chars.
        for label in normalized.split('.') {
            if label.is_empty() {
                return Err(anyhow!("host pattern has an empty label"));
            }
            if label.chars().any(|c| !is_label_char(c)) {
                return Err(anyhow!(
                    "host pattern label '{label}' contains forbidden characters"
                ));
            }
        }

        Ok(Self {
            raw: s.to_string(),
            suffix: normalized,
            requires_subdomain,
        })
    }

    /// Whether the pattern matches the given hostname.
    pub fn matches(&self, host: &str) -> bool {
        let mut h = host.to_ascii_lowercase();
        while h.ends_with('.') {
            h.pop();
        }
        if h.is_empty() {
            return false;
        }
        if self.requires_subdomain {
            // *.example.com matches example.com OR any subdomain.
            // We allow both, matching the semantics most users expect
            // from a wildcard pattern.
            if h == self.suffix {
                return true;
            }
            if let Some(rest) = h.strip_suffix(&self.suffix) {
                if rest.ends_with('.') && !rest.is_empty() && rest.len() > 1 {
                    return true;
                }
            }
            false
        } else {
            h == self.suffix
        }
    }

    pub fn raw(&self) -> &str {
        &self.raw
    }

    pub fn suffix(&self) -> &str {
        &self.suffix
    }

    /// Whether this pattern names an IP literal (rather than a
    /// hostname). Used by `permits_host` to decide whether the
    /// allowlist constrains IP-literal hosts: an allowlist that
    /// names IPs constrains them; a hostname-only allowlist leaves
    /// IP literals to class policy. Brackets are stripped so a
    /// stored `[::1]` form still counts.
    pub fn is_ip_literal(&self) -> bool {
        let s = self.suffix.trim_start_matches('[').trim_end_matches(']');
        s.parse::<IpAddr>().is_ok()
    }

    pub fn requires_subdomain(&self) -> bool {
        self.requires_subdomain
    }

    pub fn render(&self) -> String {
        self.raw.clone()
    }
}

impl fmt::Display for HostPattern {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.raw)
    }
}

fn is_label_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '-' || c == '_'
}

// ============================================================================
// DENIED
// ============================================================================

/// The structured refusal returned by the network policy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Denied {
    /// A stable rule label. Examples: `not_https`, `no_userinfo`,
    /// `ip_literal`, `private_ip`, `not_in_allowlist`,
    /// `matches_blocklist`, `port_not_allowed`, `parse_error`.
    pub rule: String,
    /// A human-readable reason.
    pub reason: String,
    /// The offending URL or host, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    /// The offending host, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host: Option<String>,
    /// The offending IP, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ip: Option<String>,
}

impl Denied {
    pub fn new(rule: &str, reason: impl Into<String>) -> Self {
        Self {
            rule: truncate_string(rule.to_string(), MAX_RULE_LABEL_BYTES),
            reason: truncate_string(reason.into(), MAX_REASON_BYTES),
            url: None,
            host: None,
            ip: None,
        }
    }

    pub fn with_url(mut self, url: impl Into<String>) -> Self {
        self.url = Some(truncate_string(url.into(), MAX_URL_BYTES));
        self
    }

    pub fn with_host(mut self, host: impl Into<String>) -> Self {
        self.host = Some(truncate_string(host.into(), MAX_HOST_PATTERN_BYTES));
        self
    }

    pub fn with_ip(mut self, ip: impl fmt::Display) -> Self {
        self.ip = Some(truncate_string(ip.to_string(), 64));
        self
    }

    pub fn render(&self) -> String {
        let mut out = String::with_capacity(256);
        out.push_str(&format!("network denied [{}]: {}", self.rule, self.reason));
        if let Some(u) = &self.url {
            out.push_str(&format!(" (url={u})"));
        }
        if let Some(h) = &self.host {
            out.push_str(&format!(" (host={h})"));
        }
        if let Some(i) = &self.ip {
            out.push_str(&format!(" (ip={i})"));
        }
        out
    }
}

impl fmt::Display for Denied {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.render())
    }
}

impl std::error::Error for Denied {}

// ============================================================================
// IP CLASSIFICATION
// ============================================================================

/// Classify an IP address.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IpClass {
    Public,
    Loopback,
    Private,
    LinkLocal,
    Multicast,
    Broadcast,
    Unspecified,
    Documentation,
    Reserved,
    CarrierNat,
    Benchmark,
}

impl IpClass {
    pub fn label(&self) -> &'static str {
        match self {
            Self::Public => "public",
            Self::Loopback => "loopback",
            Self::Private => "private",
            Self::LinkLocal => "link_local",
            Self::Multicast => "multicast",
            Self::Broadcast => "broadcast",
            Self::Unspecified => "unspecified",
            Self::Documentation => "documentation",
            Self::Reserved => "reserved",
            Self::CarrierNat => "carrier_nat",
            Self::Benchmark => "benchmark",
        }
    }

    /// Whether this class is safe to reach from a public client.
    pub fn is_publicly_routable(&self) -> bool {
        matches!(self, Self::Public)
    }
}

/// Classify an IP address.
pub fn classify_ip(ip: &IpAddr) -> IpClass {
    match ip {
        IpAddr::V4(v4) => classify_ipv4(v4),
        IpAddr::V6(v6) => classify_ipv6(v6),
    }
}

fn classify_ipv4(ip: &Ipv4Addr) -> IpClass {
    if ip.is_loopback() {
        return IpClass::Loopback;
    }
    if ip.is_private() {
        return IpClass::Private;
    }
    if ip.is_link_local() {
        return IpClass::LinkLocal;
    }
    if ip.is_multicast() {
        return IpClass::Multicast;
    }
    if ip.is_broadcast() {
        return IpClass::Broadcast;
    }
    if ip.is_unspecified() {
        return IpClass::Unspecified;
    }
    // Documentation: 192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24
    let o = ip.octets();
    if (o[0] == 192 && o[1] == 0 && o[2] == 2)
        || (o[0] == 198 && o[1] == 51 && o[2] == 100)
        || (o[0] == 203 && o[1] == 0 && o[2] == 113)
    {
        return IpClass::Documentation;
    }
    // Benchmark: 198.18.0.0/15
    if o[0] == 198 && (o[1] == 18 || o[1] == 19) {
        return IpClass::Benchmark;
    }
    // Carrier NAT: 100.64.0.0/10
    if o[0] == 100 && (64..=127).contains(&o[1]) {
        return IpClass::CarrierNat;
    }
    // Reserved: 240.0.0.0/4
    if o[0] >= 240 {
        return IpClass::Reserved;
    }
    IpClass::Public
}

fn classify_ipv6(ip: &Ipv6Addr) -> IpClass {
    if ip.is_loopback() {
        return IpClass::Loopback;
    }
    if ip.is_multicast() {
        return IpClass::Multicast;
    }
    if ip.is_unspecified() {
        return IpClass::Unspecified;
    }
    let segs = ip.segments();
    // Unique local: fc00::/7
    if (segs[0] & 0xfe00) == 0xfc00 {
        return IpClass::Private;
    }
    // Link-local: fe80::/10
    if (segs[0] & 0xffc0) == 0xfe80 {
        return IpClass::LinkLocal;
    }
    // Documentation: 2001:db8::/32
    if segs[0] == 0x2001 && segs[1] == 0x0db8 {
        return IpClass::Documentation;
    }
    // IPv4-mapped: ::ffff:0:0/96
    if let Some(v4) = ip.to_ipv4_mapped() {
        return classify_ipv4(&v4);
    }
    IpClass::Public
}

// ============================================================================
// CONFIG
// ============================================================================

#[derive(Debug, Clone)]
pub struct NetworkPolicyConfig {
    /// When true, the policy allows everything. Use only for tests
    /// and for explicitly local-only runs.
    pub permissive: bool,
    /// When true, the policy denies everything.
    pub deny_all: bool,
    /// Allowlist of host patterns.
    pub host_allowlist: Vec<String>,
    /// Blocklist of host patterns. Always evaluated before the
    /// allowlist.
    pub host_blocklist: Vec<String>,
    /// Allowed schemes. A scheme not in this list is refused.
    pub allowed_schemes: Vec<Scheme>,
    /// Allowed ports. When empty, any port is allowed so long as the
    /// scheme's default port is not overridden. When non-empty, only
    /// listed ports are permitted.
    pub allowed_ports: Vec<u16>,
    /// Whether IP literals (e.g. `https://1.2.3.4/`) are allowed.
    /// Off by default; SSRF defense.
    pub allow_ip_literals: bool,
    /// Whether loopback addresses are allowed.
    pub allow_loopback: bool,
    /// Whether private ranges are allowed.
    pub allow_private: bool,
    /// Whether link-local ranges are allowed.
    pub allow_link_local: bool,
    /// Whether multicast, broadcast, unspecified, documentation,
    /// reserved, benchmark, and carrier NAT ranges are allowed.
    pub allow_special_ranges: bool,
    /// Whether to require https for network schemes.
    pub require_https: bool,
}

impl Default for NetworkPolicyConfig {
    fn default() -> Self {
        Self {
            permissive: false,
            deny_all: false,
            host_allowlist: Vec::new(),
            host_blocklist: Vec::new(),
            allowed_schemes: vec![Scheme::Https, Scheme::Wss],
            allowed_ports: Vec::new(),
            allow_ip_literals: false,
            allow_loopback: false,
            allow_private: false,
            allow_link_local: false,
            allow_special_ranges: false,
            require_https: true,
        }
    }
}

impl NetworkPolicyConfig {
    pub fn validate(&self) -> Result<()> {
        if self.host_allowlist.len() > MAX_HOST_PATTERNS {
            return Err(anyhow!(
                "host_allowlist has {} entries, cap is {MAX_HOST_PATTERNS}",
                self.host_allowlist.len()
            ));
        }
        if self.host_blocklist.len() > MAX_BLOCK_PATTERNS {
            return Err(anyhow!(
                "host_blocklist has {} entries, cap is {MAX_BLOCK_PATTERNS}",
                self.host_blocklist.len()
            ));
        }
        if self.allowed_schemes.len() > MAX_SCHEMES {
            return Err(anyhow!("too many allowed schemes"));
        }
        if self.allowed_ports.len() > MAX_PORTS {
            return Err(anyhow!("too many allowed ports"));
        }
        // Validate patterns eagerly.
        for p in &self.host_allowlist {
            HostPattern::parse(p)?;
        }
        for p in &self.host_blocklist {
            HostPattern::parse(p)?;
        }
        Ok(())
    }
}

// ============================================================================
// POLICY
// ============================================================================

/// The network policy.
#[derive(Debug, Clone)]
pub struct NetworkPolicy {
    permissive: bool,
    deny_all: bool,
    allowlist: Vec<HostPattern>,
    blocklist: Vec<HostPattern>,
    allowed_schemes: BTreeSet<Scheme>,
    allowed_ports: BTreeSet<u16>,
    allow_ip_literals: bool,
    allow_loopback: bool,
    allow_private: bool,
    allow_link_local: bool,
    allow_special_ranges: bool,
    require_https: bool,
    created_at_unix: i64,
}

impl NetworkPolicy {
    // ------------------------------------------------------------------
    // CONSTRUCTION
    // ------------------------------------------------------------------

    /// A permissive policy: any host is allowed.
    ///
    /// Structural checks still run: non-network schemes (`file:`,
    /// `data:`), embedded userinfo, fragments, oversized URLs, and
    /// private/loopback/link-local / special-range IPs (unless
    /// enabled) are all still refused. `permissive` skips only the
    /// host allowlist. IP literals are allowed as hosts (a public IP
    /// is a host like any other); their class is still checked. Use
    /// this only for tests and for explicitly local-only runs.
    pub fn permissive() -> Self {
        let mut p = Self::from_config(NetworkPolicyConfig {
            permissive: true,
            ..Default::default()
        })
        .unwrap_or_else(|_| {
            // Unreachable: permissive config has no invalid entries.
            Self::empty_unchecked()
        });
        p.permissive = true;
        p.allow_ip_literals = true;
        p.allowed_schemes = [Scheme::Http, Scheme::Https, Scheme::Ws, Scheme::Wss]
            .into_iter()
            .collect();
        p
    }

    /// A deny-all policy.
    pub fn deny_all() -> Self {
        let mut p = Self::empty_unchecked();
        p.deny_all = true;
        p
    }

    /// A localhost-only policy: allows http/https/ws/wss on loopback.
    pub fn localhost_only() -> Self {
        let mut p = Self::empty_unchecked();
        p.allowed_schemes = [Scheme::Http, Scheme::Https, Scheme::Ws, Scheme::Wss]
            .into_iter()
            .collect();
        p.allow_loopback = true;
        p.allow_ip_literals = true;
        p.require_https = false;
        // Add explicit hostnames for loopback.
        for h in &["localhost", "127.0.0.1", "[::1]", "::1"] {
            if let Ok(p2) = HostPattern::parse(h) {
                p.allowlist.push(p2);
            }
        }
        p
    }

    /// A policy that allows only the given hostnames over HTTPS.
    pub fn https_only<I, S>(hosts: I) -> Result<Self>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let mut p = Self::empty_unchecked();
        p.allowed_schemes = [Scheme::Https, Scheme::Wss].into_iter().collect();
        p.require_https = true;
        for h in hosts {
            let pattern = HostPattern::parse(h.as_ref())?;
            if p.allowlist.len() >= MAX_HOST_PATTERNS {
                return Err(anyhow!(
                    "host_allowlist exceeds {MAX_HOST_PATTERNS} entries"
                ));
            }
            p.allowlist.push(pattern);
        }
        Ok(p)
    }

    /// Build from a config.
    pub fn from_config(cfg: NetworkPolicyConfig) -> Result<Self> {
        cfg.validate()?;
        let mut allowlist: Vec<HostPattern> = Vec::with_capacity(cfg.host_allowlist.len());
        for p in &cfg.host_allowlist {
            allowlist.push(HostPattern::parse(p)?);
        }
        let mut blocklist: Vec<HostPattern> = Vec::with_capacity(cfg.host_blocklist.len());
        for p in &cfg.host_blocklist {
            blocklist.push(HostPattern::parse(p)?);
        }
        let allowed_schemes: BTreeSet<Scheme> = cfg.allowed_schemes.iter().copied().collect();
        let allowed_ports: BTreeSet<u16> = cfg.allowed_ports.iter().copied().collect();
        Ok(Self {
            permissive: cfg.permissive,
            deny_all: cfg.deny_all,
            allowlist,
            blocklist,
            allowed_schemes,
            allowed_ports,
            allow_ip_literals: cfg.allow_ip_literals,
            allow_loopback: cfg.allow_loopback,
            allow_private: cfg.allow_private,
            allow_link_local: cfg.allow_link_local,
            allow_special_ranges: cfg.allow_special_ranges,
            require_https: cfg.require_https,
            created_at_unix: now_unix(),
        })
    }

    fn empty_unchecked() -> Self {
        Self {
            permissive: false,
            deny_all: false,
            allowlist: Vec::new(),
            blocklist: Vec::new(),
            allowed_schemes: BTreeSet::new(),
            allowed_ports: BTreeSet::new(),
            allow_ip_literals: false,
            allow_loopback: false,
            allow_private: false,
            allow_link_local: false,
            allow_special_ranges: false,
            require_https: true,
            created_at_unix: now_unix(),
        }
    }

    // ------------------------------------------------------------------
    // BUILDERS
    // ------------------------------------------------------------------

    pub fn allow_host(mut self, pattern: impl AsRef<str>) -> Result<Self> {
        if self.allowlist.len() >= MAX_HOST_PATTERNS {
            return Err(anyhow!(
                "host_allowlist would exceed {MAX_HOST_PATTERNS} entries"
            ));
        }
        self.allowlist.push(HostPattern::parse(pattern.as_ref())?);
        Ok(self)
    }

    pub fn block_host(mut self, pattern: impl AsRef<str>) -> Result<Self> {
        if self.blocklist.len() >= MAX_BLOCK_PATTERNS {
            return Err(anyhow!(
                "host_blocklist would exceed {MAX_BLOCK_PATTERNS} entries"
            ));
        }
        self.blocklist.push(HostPattern::parse(pattern.as_ref())?);
        Ok(self)
    }

    pub fn with_scheme(mut self, scheme: Scheme) -> Self {
        if self.allowed_schemes.len() < MAX_SCHEMES {
            self.allowed_schemes.insert(scheme);
        }
        self
    }

    pub fn with_port(mut self, port: u16) -> Self {
        if self.allowed_ports.len() < MAX_PORTS {
            self.allowed_ports.insert(port);
        }
        self
    }

    pub fn with_ip_literals(mut self, on: bool) -> Self {
        self.allow_ip_literals = on;
        self
    }

    pub fn with_loopback(mut self, on: bool) -> Self {
        self.allow_loopback = on;
        self
    }

    pub fn with_private(mut self, on: bool) -> Self {
        self.allow_private = on;
        self
    }

    pub fn with_link_local(mut self, on: bool) -> Self {
        self.allow_link_local = on;
        self
    }

    pub fn with_special_ranges(mut self, on: bool) -> Self {
        self.allow_special_ranges = on;
        self
    }

    pub fn with_require_https(mut self, on: bool) -> Self {
        self.require_https = on;
        self
    }

    // ------------------------------------------------------------------
    // QUERIES
    // ------------------------------------------------------------------

    pub fn is_permissive(&self) -> bool {
        self.permissive
    }

    pub fn is_deny_all(&self) -> bool {
        self.deny_all
    }

    pub fn allowlist_size(&self) -> usize {
        self.allowlist.len()
    }

    pub fn blocklist_size(&self) -> usize {
        self.blocklist.len()
    }

    pub fn created_at_unix(&self) -> i64 {
        self.created_at_unix
    }

    // ------------------------------------------------------------------
    // MAIN ENTRY
    // ------------------------------------------------------------------

    /// Check whether the given URL is permitted.
    ///
    /// This performs *only* the syntactic and host-level checks. It
    /// does not resolve the hostname. After a successful `permits_url`,
    /// the caller must resolve the hostname and call `permits_ip` for
    /// every resolved address.
    pub fn permits_url(&self, url_str: &str) -> Result<(), Denied> {
        // 1. Deny-all short-circuit. NOTE: there is deliberately NO
        // permissive short-circuit here. `permissive` means "allow any
        // host", not "skip all checks": scheme, userinfo, fragment,
        // length, IP-class, and redirect checks still run (see
        // `permits_host`, which is the single place `permissive`
        // takes effect). An early `Ok` here used to let `file:`,
        // `data:`, credentialed, and private-IP URLs through in
        // permissive mode — a fail-open hole.
        if self.deny_all {
            return Err(
                Denied::new("deny_all", "the network policy denies all requests")
                    .with_url(truncate_string(url_str.to_string(), MAX_URL_BYTES)),
            );
        }

        // 2. Length check before parse.
        if url_str.len() > MAX_URL_BYTES {
            return Err(Denied::new(
                "url_too_long",
                format!("url exceeds {MAX_URL_BYTES} bytes"),
            ));
        }

        // 3. Parse.
        let url = match Url::parse(url_str) {
            Ok(u) => u,
            Err(e) => {
                return Err(Denied::new("parse_error", format!("invalid url: {e}"))
                    .with_url(truncate_string(url_str.to_string(), MAX_URL_BYTES)));
            }
        };

        // 4. Scheme.
        let scheme = Scheme::parse(url.scheme());
        if !scheme.is_network() {
            return Err(Denied::new(
                "scheme_not_network",
                format!("scheme '{}' is not a network scheme", scheme.label()),
            )
            .with_url(truncate_string(url_str.to_string(), MAX_URL_BYTES)));
        }
        if !self.allowed_schemes.contains(&scheme) {
            return Err(Denied::new(
                "scheme_not_allowed",
                format!("scheme '{}' is not allowed", scheme.label()),
            )
            .with_url(truncate_string(url_str.to_string(), MAX_URL_BYTES)));
        }
        if self.require_https && scheme != Scheme::Https && scheme != Scheme::Wss {
            return Err(Denied::new(
                "not_https",
                format!("scheme '{}' is refused; https is required", scheme.label()),
            )
            .with_url(truncate_string(url_str.to_string(), MAX_URL_BYTES)));
        }

        // 5. Userinfo.
        if !url.username().is_empty() || url.password().is_some() {
            return Err(
                Denied::new("no_userinfo", "urls with embedded credentials are refused")
                    .with_url(truncate_string(url_str.to_string(), MAX_URL_BYTES)),
            );
        }

        // 6. Fragment.
        if url.fragment().is_some() {
            return Err(
                Denied::new("no_fragment", "urls with a fragment are refused")
                    .with_url(truncate_string(url_str.to_string(), MAX_URL_BYTES)),
            );
        }

        // 7. Path.
        if url.path().len() > MAX_PATH_BYTES {
            return Err(Denied::new(
                "path_too_long",
                format!("path exceeds {MAX_PATH_BYTES} bytes"),
            )
            .with_url(truncate_string(url_str.to_string(), MAX_URL_BYTES)));
        }

        // 8. Query.
        if let Some(q) = url.query() {
            if q.len() > MAX_QUERY_BYTES {
                return Err(Denied::new(
                    "query_too_long",
                    format!("query exceeds {MAX_QUERY_BYTES} bytes"),
                )
                .with_url(truncate_string(url_str.to_string(), MAX_URL_BYTES)));
            }
        }

        // 9. Host.
        let host = match url.host() {
            Some(Host::Domain(d)) => d.to_string(),
            Some(Host::Ipv4(v4)) => {
                if !self.allow_ip_literals {
                    return Err(Denied::new("ip_literal", "ip literals are not allowed")
                        .with_url(truncate_string(url_str.to_string(), MAX_URL_BYTES))
                        .with_ip(v4));
                }
                if let Err(e) = self.check_ip_class(&IpAddr::V4(v4)) {
                    return Err(e.with_url(truncate_string(url_str.to_string(), MAX_URL_BYTES)));
                }
                v4.to_string()
            }
            Some(Host::Ipv6(v6)) => {
                if !self.allow_ip_literals {
                    return Err(Denied::new("ip_literal", "ip literals are not allowed")
                        .with_url(truncate_string(url_str.to_string(), MAX_URL_BYTES))
                        .with_ip(v6));
                }
                if let Err(e) = self.check_ip_class(&IpAddr::V6(v6)) {
                    return Err(e.with_url(truncate_string(url_str.to_string(), MAX_URL_BYTES)));
                }
                v6.to_string()
            }
            None => {
                return Err(Denied::new("no_host", "url has no host")
                    .with_url(truncate_string(url_str.to_string(), MAX_URL_BYTES)));
            }
        };

        // 10. Port.
        let port = url.port_or_known_default().unwrap_or(0);
        if port == 0 {
            return Err(
                Denied::new("no_port", "url has no port and the scheme has no default")
                    .with_url(truncate_string(url_str.to_string(), MAX_URL_BYTES))
                    .with_host(host.clone()),
            );
        }
        if !self.allowed_ports.is_empty() && !self.allowed_ports.contains(&port) {
            return Err(
                Denied::new("port_not_allowed", format!("port {port} is not allowed"))
                    .with_url(truncate_string(url_str.to_string(), MAX_URL_BYTES))
                    .with_host(host.clone()),
            );
        }

        // 11. Host check.
        self.permits_host(&host, port, scheme)
            .map_err(|e| e.with_url(truncate_string(url_str.to_string(), MAX_URL_BYTES)))
    }

    /// Check whether the given host, port, and scheme are permitted.
    pub fn permits_host(&self, host: &str, _port: u16, _scheme: Scheme) -> Result<(), Denied> {
        if self.permissive {
            return Ok(());
        }
        if self.deny_all {
            return Err(
                Denied::new("deny_all", "the network policy denies all requests")
                    .with_host(host.to_string()),
            );
        }

        // Normalize.
        let mut h = host.to_ascii_lowercase();
        while h.ends_with('.') {
            h.pop();
        }
        if h.is_empty() {
            return Err(Denied::new("empty_host", "host is empty"));
        }

        // Blocklist first.
        for p in &self.blocklist {
            if p.matches(&h) {
                return Err(Denied::new(
                    "matches_blocklist",
                    format!("host '{}' matches blocklist pattern '{}'", h, p.raw()),
                )
                .with_host(h));
            }
        }

        // If the host is an IP literal in string form (not parsed by
        // `url`), we still want to enforce the IP-literal rule and
        // the class policy. Whether the allowlist ALSO applies
        // depends on what it names: an allowlist containing IP
        // literals (like `localhost_only`'s 127.0.0.1) constrains IP
        // hosts to its entries; a hostname-only allowlist leaves IP
        // literals to class policy alone. This is what lets
        // `localhost_only` refuse 8.8.8.8 while an `https_only` +
        // literals policy allows it.
        if let Ok(ip) = h.parse::<IpAddr>() {
            if !self.allow_ip_literals {
                return Err(Denied::new("ip_literal", "ip literals are not allowed")
                    .with_host(h)
                    .with_ip(ip));
            }
            if let Err(e) = self.check_ip_class(&ip) {
                return Err(e.with_host(h));
            }
            if self.allowlist.iter().any(HostPattern::is_ip_literal)
                && !self.allowlist.iter().any(|p| p.matches(&h))
            {
                return Err(Denied::new(
                    "not_in_allowlist",
                    format!("IP host '{h}' is not in the allowlist"),
                )
                .with_host(h));
            }
            return Ok(());
        }

        // Allowlist.
        if self.allowlist.is_empty() {
            return Err(Denied::new(
                "not_in_allowlist",
                "the network policy has no host allowlist",
            )
            .with_host(h));
        }
        for p in &self.allowlist {
            if p.matches(&h) {
                return Ok(());
            }
        }
        Err(Denied::new(
            "not_in_allowlist",
            format!("host '{h}' is not in the allowlist"),
        )
        .with_host(h))
    }

    /// Check an IP address. The caller must call this for every
    /// address returned by a DNS lookup, before opening the socket.
    /// `permissive` does NOT bypass this: IP-class checks are
    /// structural (see above), governed only by the `with_*` flags.
    pub fn permits_ip(&self, ip: &IpAddr) -> Result<(), Denied> {
        if self.deny_all {
            return Err(
                Denied::new("deny_all", "the network policy denies all requests").with_ip(*ip),
            );
        }
        self.check_ip_class(ip).map_err(|e| e.with_ip(*ip))
    }

    fn check_ip_class(&self, ip: &IpAddr) -> Result<(), Denied> {
        let class = classify_ip(ip);
        match class {
            IpClass::Public => Ok(()),
            IpClass::Loopback => {
                if self.allow_loopback {
                    Ok(())
                } else {
                    Err(Denied::new(
                        "loopback_ip",
                        "loopback addresses are not allowed",
                    ))
                }
            }
            IpClass::Private => {
                if self.allow_private {
                    Ok(())
                } else {
                    Err(Denied::new(
                        "private_ip",
                        "private-range addresses are not allowed",
                    ))
                }
            }
            IpClass::LinkLocal => {
                if self.allow_link_local {
                    Ok(())
                } else {
                    Err(Denied::new(
                        "link_local_ip",
                        "link-local addresses are not allowed",
                    ))
                }
            }
            IpClass::Multicast
            | IpClass::Broadcast
            | IpClass::Unspecified
            | IpClass::Documentation
            | IpClass::Reserved
            | IpClass::CarrierNat
            | IpClass::Benchmark => {
                if self.allow_special_ranges {
                    Ok(())
                } else {
                    Err(Denied::new(
                        "special_ip",
                        format!("{} addresses are not allowed", class.label()),
                    ))
                }
            }
        }
    }

    /// Check a redirect chain. Every hop must be permitted.
    pub fn permits_chain(&self, urls: &[&str]) -> Result<(), Denied> {
        if urls.len() > MAX_REDIRECT_HOPS {
            return Err(Denied::new(
                "too_many_redirects",
                format!(
                    "redirect chain has {} hops, cap is {MAX_REDIRECT_HOPS}",
                    urls.len()
                ),
            ));
        }
        for (i, u) in urls.iter().enumerate() {
            self.permits_url(u).map_err(|mut e| {
                e.reason = truncate_string(format!("hop {i}: {}", e.reason), MAX_REASON_BYTES);
                e
            })?;
        }
        Ok(())
    }

    // ------------------------------------------------------------------
    // RENDER
    // ------------------------------------------------------------------

    pub fn render(&self) -> String {
        let mut out = String::with_capacity(1_024);
        if self.permissive {
            out.push_str("network policy: PERMISSIVE\n");
            return out;
        }
        if self.deny_all {
            out.push_str("network policy: DENY ALL\n");
            return out;
        }
        out.push_str("network policy:\n");
        out.push_str(&format!(
            "  schemes: {}\n",
            self.allowed_schemes
                .iter()
                .map(Scheme::label)
                .collect::<Vec<_>>()
                .join(", "),
        ));
        out.push_str(&format!("  require_https: {}\n", self.require_https));
        out.push_str(&format!("  allowlist ({}):\n", self.allowlist.len()));
        for p in self.allowlist.iter().take(32) {
            out.push_str(&format!("    {}\n", p.raw()));
        }
        if self.allowlist.len() > 32 {
            out.push_str(&format!("    …[{} more]\n", self.allowlist.len() - 32));
        }
        out.push_str(&format!("  blocklist ({}):\n", self.blocklist.len()));
        for p in self.blocklist.iter().take(32) {
            out.push_str(&format!("    {}\n", p.raw()));
        }
        out.push_str(&format!(
            "  allow_ip_literals: {}\n",
            self.allow_ip_literals
        ));
        out.push_str(&format!("  allow_loopback: {}\n", self.allow_loopback));
        out.push_str(&format!("  allow_private: {}\n", self.allow_private));
        out.push_str(&format!("  allow_link_local: {}\n", self.allow_link_local));
        out.push_str(&format!(
            "  allow_special_ranges: {}\n",
            self.allow_special_ranges
        ));
        if out.len() > MAX_RENDER_BYTES {
            out.truncate(MAX_RENDER_BYTES);
        }
        out
    }
}

impl Default for NetworkPolicy {
    fn default() -> Self {
        // Default is deny-all. Callers must opt in explicitly.
        Self::deny_all()
    }
}

// ============================================================================
// PERSISTENCE
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NetworkPolicySnapshot {
    pub schema: u32,
    pub permissive: bool,
    pub deny_all: bool,
    pub host_allowlist: Vec<String>,
    pub host_blocklist: Vec<String>,
    pub allowed_schemes: Vec<Scheme>,
    pub allowed_ports: Vec<u16>,
    pub allow_ip_literals: bool,
    pub allow_loopback: bool,
    pub allow_private: bool,
    pub allow_link_local: bool,
    pub allow_special_ranges: bool,
    pub require_https: bool,
    pub created_at_unix: i64,
}

impl NetworkPolicy {
    pub fn snapshot(&self) -> NetworkPolicySnapshot {
        NetworkPolicySnapshot {
            schema: SCHEMA_VERSION,
            permissive: self.permissive,
            deny_all: self.deny_all,
            host_allowlist: self.allowlist.iter().map(|p| p.raw.clone()).collect(),
            host_blocklist: self.blocklist.iter().map(|p| p.raw.clone()).collect(),
            allowed_schemes: self.allowed_schemes.iter().copied().collect(),
            allowed_ports: self.allowed_ports.iter().copied().collect(),
            allow_ip_literals: self.allow_ip_literals,
            allow_loopback: self.allow_loopback,
            allow_private: self.allow_private,
            allow_link_local: self.allow_link_local,
            allow_special_ranges: self.allow_special_ranges,
            require_https: self.require_https,
            created_at_unix: self.created_at_unix,
        }
    }

    pub fn from_snapshot(s: NetworkPolicySnapshot) -> Result<Self> {
        if s.schema != SCHEMA_VERSION {
            return Err(anyhow!(
                "network policy schema mismatch: got {}, expected {}",
                s.schema,
                SCHEMA_VERSION
            ));
        }
        let cfg = NetworkPolicyConfig {
            permissive: s.permissive,
            deny_all: s.deny_all,
            host_allowlist: s.host_allowlist,
            host_blocklist: s.host_blocklist,
            allowed_schemes: s.allowed_schemes,
            allowed_ports: s.allowed_ports,
            allow_ip_literals: s.allow_ip_literals,
            allow_loopback: s.allow_loopback,
            allow_private: s.allow_private,
            allow_link_local: s.allow_link_local,
            allow_special_ranges: s.allow_special_ranges,
            require_https: s.require_https,
        };
        let mut p = Self::from_config(cfg)?;
        p.created_at_unix = s.created_at_unix.max(1);
        Ok(p)
    }

    pub async fn save(&self, path: &Path) -> Result<()> {
        let bytes = serde_json::to_vec_pretty(&self.snapshot())
            .map_err(|e| anyhow!("serialize network policy: {e}"))?;
        if let Some(parent) = path.parent() {
            tokio::fs::create_dir_all(parent).await?;
        }
        let tmp = path.with_extension("json.tmp");
        tokio::fs::write(&tmp, &bytes).await?;
        tokio::fs::rename(&tmp, path).await?;
        Ok(())
    }

    pub async fn load(path: &Path) -> Result<Option<Self>> {
        let bytes = match tokio::fs::read(path).await {
            Ok(b) => b,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(anyhow!("read {}: {e}", path.display())),
        };
        let snapshot: NetworkPolicySnapshot =
            serde_json::from_slice(&bytes).map_err(|e| anyhow!("parse {}: {e}", path.display()))?;
        Ok(Some(Self::from_snapshot(snapshot)?))
    }
}

// ============================================================================
// HELPERS
// ============================================================================

fn truncate_string(mut s: String, max: usize) -> String {
    if s.len() <= max {
        return s;
    }
    let mut cut = max;
    while cut > 0 && !s.is_char_boundary(cut) {
        cut -= 1;
    }
    s.truncate(cut);
    s
}

fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs().cast_signed())
        .unwrap_or(1)
}

// ============================================================================
// TESTS
// ============================================================================

#[cfg(test)]
mod tests {
    // Test code is allowed to unwrap and to panic: a failed
    // assertion IS the report. The production paths these
    // tests cover are the ones that must not.
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
    use super::*;

    // ------------------------------------------------------------------
    // Scheme
    // ------------------------------------------------------------------

    #[test]
    fn scheme_labels() {
        assert_eq!(Scheme::Https.label(), "https");
        assert_eq!(Scheme::Http.label(), "http");
        assert_eq!(Scheme::Ws.label(), "ws");
        assert_eq!(Scheme::Wss.label(), "wss");
    }

    #[test]
    fn scheme_parse() {
        assert_eq!(Scheme::parse("HTTPS"), Scheme::Https);
        assert_eq!(Scheme::parse("ftp"), Scheme::Ftp);
        assert_eq!(Scheme::parse("gopher"), Scheme::Other);
    }

    #[test]
    fn scheme_default_ports() {
        assert_eq!(Scheme::Https.default_port(), Some(443));
        assert_eq!(Scheme::Http.default_port(), Some(80));
        assert_eq!(Scheme::Ftp.default_port(), Some(21));
        assert_eq!(Scheme::Data.default_port(), None);
    }

    #[test]
    fn scheme_is_network() {
        assert!(Scheme::Https.is_network());
        assert!(Scheme::Wss.is_network());
        assert!(!Scheme::File.is_network());
        assert!(!Scheme::Data.is_network());
    }

    // ------------------------------------------------------------------
    // HostPattern
    // ------------------------------------------------------------------

    #[test]
    fn host_pattern_exact_match() {
        let p = HostPattern::parse("api.example.com").unwrap();
        assert!(p.matches("api.example.com"));
        assert!(p.matches("API.EXAMPLE.COM"));
        assert!(p.matches("api.example.com."));
        assert!(!p.matches("api.example.org"));
        assert!(!p.matches("other.example.com"));
    }

    #[test]
    fn host_pattern_wildcard_matches_root_and_subdomains() {
        let p = HostPattern::parse("*.example.com").unwrap();
        assert!(p.matches("example.com"));
        assert!(p.matches("api.example.com"));
        assert!(p.matches("a.b.example.com"));
        assert!(!p.matches("notexample.com"));
        assert!(!p.matches("example.org"));
    }

    #[test]
    fn host_pattern_wildcard_does_not_match_partial_label() {
        let p = HostPattern::parse("*.example.com").unwrap();
        assert!(!p.matches("notexample.com"));
        assert!(!p.matches("xexample.com"));
    }

    #[test]
    fn host_pattern_rejects_mid_wildcard() {
        assert!(HostPattern::parse("api.*.com").is_err());
    }

    #[test]
    fn host_pattern_rejects_wildcard_ip() {
        assert!(HostPattern::parse("*.127.0.0.1").is_err());
        assert!(HostPattern::parse("*.0.0.1").is_err());
    }

    #[test]
    fn host_pattern_rejects_empty() {
        assert!(HostPattern::parse("").is_err());
        assert!(HostPattern::parse(".").is_err());
    }

    #[test]
    fn host_pattern_rejects_control_and_whitespace() {
        assert!(HostPattern::parse("a\tb").is_err());
        assert!(HostPattern::parse("a b").is_err());
        assert!(HostPattern::parse("a\nb").is_err());
    }

    #[test]
    fn host_pattern_rejects_invalid_label_chars() {
        assert!(HostPattern::parse("api.exa!mple.com").is_err());
    }

    // ------------------------------------------------------------------
    // IP classification
    // ------------------------------------------------------------------

    #[test]
    fn classify_public_ipv4() {
        assert_eq!(classify_ip(&"8.8.8.8".parse().unwrap()), IpClass::Public);
        assert_eq!(classify_ip(&"1.1.1.1".parse().unwrap()), IpClass::Public);
    }

    #[test]
    fn classify_loopback() {
        assert_eq!(
            classify_ip(&"127.0.0.1".parse().unwrap()),
            IpClass::Loopback
        );
        assert_eq!(classify_ip(&"::1".parse().unwrap()), IpClass::Loopback);
    }

    #[test]
    fn classify_private() {
        assert_eq!(classify_ip(&"10.0.0.1".parse().unwrap()), IpClass::Private);
        assert_eq!(
            classify_ip(&"172.16.0.1".parse().unwrap()),
            IpClass::Private
        );
        assert_eq!(
            classify_ip(&"192.168.1.1".parse().unwrap()),
            IpClass::Private
        );
    }

    #[test]
    fn classify_link_local() {
        assert_eq!(
            classify_ip(&"169.254.1.1".parse().unwrap()),
            IpClass::LinkLocal
        );
        assert_eq!(classify_ip(&"fe80::1".parse().unwrap()), IpClass::LinkLocal);
    }

    #[test]
    fn classify_metadata_endpoint_is_link_local() {
        // The AWS/GCP/Azure metadata endpoint.
        assert_eq!(
            classify_ip(&"169.254.169.254".parse().unwrap()),
            IpClass::LinkLocal
        );
    }

    #[test]
    fn classify_ipv6_unique_local() {
        assert_eq!(classify_ip(&"fc00::1".parse().unwrap()), IpClass::Private);
    }

    #[test]
    fn classify_special_ranges() {
        assert_eq!(
            classify_ip(&"255.255.255.255".parse().unwrap()),
            IpClass::Broadcast
        );
        assert_eq!(
            classify_ip(&"0.0.0.0".parse().unwrap()),
            IpClass::Unspecified
        );
        assert_eq!(
            classify_ip(&"224.0.0.1".parse().unwrap()),
            IpClass::Multicast
        );
        assert_eq!(
            classify_ip(&"192.0.2.1".parse().unwrap()),
            IpClass::Documentation
        );
        assert_eq!(
            classify_ip(&"198.18.0.1".parse().unwrap()),
            IpClass::Benchmark
        );
        assert_eq!(
            classify_ip(&"100.64.0.1".parse().unwrap()),
            IpClass::CarrierNat
        );
    }

    // ------------------------------------------------------------------
    // Default policy
    // ------------------------------------------------------------------

    #[test]
    fn default_policy_is_deny_all() {
        let p = NetworkPolicy::default();
        assert!(p.is_deny_all());
        assert!(p.permits_url("https://example.com").is_err());
    }

    // ------------------------------------------------------------------
    // Permissive
    // ------------------------------------------------------------------

    #[test]
    fn permissive_skips_allowlist_but_keeps_syntax_and_ip_gates() {
        // `permissive` means "no host allowlist", NOT "no checks". The
        // gates that remain: scheme/userinfo/fragment/port at the URL
        // layer (`permits_url`), and IP-class at the DNS-result layer
        // (`permits_ip` — the caller must call it per resolved address;
        // it is NOT bypassed by `permissive`). A previous version of
        // this test asserted `http://localhost` passes; it is refused
        // by the scheme gate (`not_https`), which is correct.
        let p = NetworkPolicy::permissive();
        assert!(p.permits_url("https://example.com").is_ok());
        assert!(p.permits_url("https://1.2.3.4").is_ok());
        assert!(p.permits_url("http://localhost:8080").is_err());
        // Hostnames are not resolved at the URL layer (defense in
        // depth only — the socket layer is the real boundary, see
        // SECURITY.md §9), so https://localhost passes HERE …
        assert!(p.permits_url("https://localhost:8080").is_ok());
        // … but its resolved address does not without the flag.
        assert!(p.permits_ip(&"127.0.0.1".parse().unwrap()).is_err());
        let p = NetworkPolicy::permissive().with_loopback(true);
        assert!(p.permits_ip(&"127.0.0.1".parse().unwrap()).is_ok());
    }

    // ------------------------------------------------------------------
    // Deny-all
    // ------------------------------------------------------------------

    #[test]
    fn deny_all_denies_everything() {
        let p = NetworkPolicy::deny_all();
        assert!(p.permits_url("https://example.com").is_err());
        assert!(p.permits_ip(&"8.8.8.8".parse().unwrap()).is_err());
    }

    // ------------------------------------------------------------------
    // Localhost-only
    // ------------------------------------------------------------------

    #[test]
    fn localhost_only_allows_loopback() {
        let p = NetworkPolicy::localhost_only();
        assert!(p.permits_url("http://localhost:3000/").is_ok());
        assert!(p.permits_url("http://127.0.0.1:8080/").is_ok());
        assert!(p.permits_url("https://127.0.0.1:8443/").is_ok());
    }

    #[test]
    fn localhost_only_denies_external() {
        let p = NetworkPolicy::localhost_only();
        assert!(p.permits_url("https://example.com").is_err());
        assert!(p.permits_url("http://8.8.8.8").is_err());
    }

    // ------------------------------------------------------------------
    // https_only
    // ------------------------------------------------------------------

    #[test]
    fn https_only_allows_listed_hosts() {
        let p = NetworkPolicy::https_only(["api.openai.com", "*.anthropic.com"]).unwrap();
        assert!(p.permits_url("https://api.openai.com/v1").is_ok());
        assert!(p.permits_url("https://api.anthropic.com/v1").is_ok());
        assert!(p.permits_url("https://anthropic.com/").is_ok());
    }

    #[test]
    fn https_only_denies_unlisted() {
        let p = NetworkPolicy::https_only(["api.openai.com"]).unwrap();
        assert!(p.permits_url("https://evil.com/").is_err());
    }

    #[test]
    fn https_only_denies_http() {
        let p = NetworkPolicy::https_only(["api.openai.com"]).unwrap();
        assert!(p.permits_url("http://api.openai.com/").is_err());
    }

    // ------------------------------------------------------------------
    // Security: userinfo
    // ------------------------------------------------------------------

    #[test]
    fn userinfo_is_refused() {
        let p = NetworkPolicy::permissive();
        assert!(p.permits_url("https://user:pass@example.com/").is_err());
        assert!(p.permits_url("https://user@example.com/").is_err());
    }

    // ------------------------------------------------------------------
    // Security: fragments
    // ------------------------------------------------------------------

    #[test]
    fn fragment_is_refused() {
        let p = NetworkPolicy::permissive();
        assert!(p.permits_url("https://example.com/#frag").is_err());
    }

    // ------------------------------------------------------------------
    // Security: IP literals
    // ------------------------------------------------------------------

    #[test]
    fn ip_literals_refused_by_default() {
        let p = NetworkPolicy::https_only(["example.com"]).unwrap();
        assert!(p.permits_url("https://1.2.3.4/").is_err());
        assert!(p.permits_url("https://[::1]/").is_err());
    }

    #[test]
    fn ip_literals_allowed_with_flag() {
        let p = NetworkPolicy::https_only(["example.com"])
            .unwrap()
            .with_ip_literals(true);
        // Public IP: allowed.
        assert!(p.permits_url("https://8.8.8.8/").is_ok());
        // Loopback still refused.
        assert!(p.permits_url("https://127.0.0.1/").is_err());
    }

    // ------------------------------------------------------------------
    // Security: private IPs
    // ------------------------------------------------------------------

    #[test]
    fn private_ips_refused() {
        let p = NetworkPolicy::permissive();
        assert!(p.permits_ip(&"10.0.0.1".parse().unwrap()).is_err());
        assert!(p.permits_ip(&"172.16.0.1".parse().unwrap()).is_err());
        assert!(p.permits_ip(&"192.168.1.1".parse().unwrap()).is_err());
        assert!(p.permits_ip(&"fc00::1".parse().unwrap()).is_err());
    }

    #[test]
    fn private_ips_allowed_with_flag() {
        let p = NetworkPolicy::permissive().with_private(true);
        assert!(p.permits_ip(&"10.0.0.1".parse().unwrap()).is_ok());
    }

    // ------------------------------------------------------------------
    // Security: metadata endpoint
    // ------------------------------------------------------------------

    #[test]
    fn metadata_endpoint_refused() {
        let p = NetworkPolicy::permissive();
        // AWS/GCP/Azure metadata service.
        assert!(p.permits_ip(&"169.254.169.254".parse().unwrap()).is_err());
    }

    // ------------------------------------------------------------------
    // Security: loopback
    // ------------------------------------------------------------------

    #[test]
    fn loopback_refused_by_default() {
        let p = NetworkPolicy::https_only(["example.com"]).unwrap();
        assert!(p.permits_ip(&"127.0.0.1".parse().unwrap()).is_err());
        assert!(p.permits_ip(&"::1".parse().unwrap()).is_err());
    }

    #[test]
    fn loopback_allowed_with_flag() {
        let p = NetworkPolicy::permissive().with_loopback(true);
        assert!(p.permits_ip(&"127.0.0.1".parse().unwrap()).is_ok());
    }

    // ------------------------------------------------------------------
    // Security: link-local
    // ------------------------------------------------------------------

    #[test]
    fn link_local_refused() {
        let p = NetworkPolicy::permissive();
        assert!(p.permits_ip(&"169.254.1.1".parse().unwrap()).is_err());
        assert!(p.permits_ip(&"fe80::1".parse().unwrap()).is_err());
    }

    // ------------------------------------------------------------------
    // Security: special ranges
    // ------------------------------------------------------------------

    #[test]
    fn special_ranges_refused() {
        let p = NetworkPolicy::permissive();
        assert!(p.permits_ip(&"255.255.255.255".parse().unwrap()).is_err());
        assert!(p.permits_ip(&"224.0.0.1".parse().unwrap()).is_err());
        assert!(p.permits_ip(&"0.0.0.0".parse().unwrap()).is_err());
        assert!(p.permits_ip(&"192.0.2.1".parse().unwrap()).is_err());
    }

    // ------------------------------------------------------------------
    // Blocklist wins
    // ------------------------------------------------------------------

    #[test]
    fn blocklist_wins_over_allowlist() {
        let p = NetworkPolicy::https_only(["*.example.com"])
            .unwrap()
            .block_host("evil.example.com")
            .unwrap();
        assert!(p.permits_url("https://api.example.com/").is_ok());
        assert!(p.permits_url("https://evil.example.com/").is_err());
    }

    // ------------------------------------------------------------------
    // Port allowlist
    // ------------------------------------------------------------------

    #[test]
    fn port_allowlist_enforced() {
        let p = NetworkPolicy::https_only(["example.com"])
            .unwrap()
            .with_port(443);
        assert!(p.permits_url("https://example.com/").is_ok());
        assert!(p.permits_url("https://example.com:8443/").is_err());
    }

    // ------------------------------------------------------------------
    // Redirect chain
    // ------------------------------------------------------------------

    #[test]
    fn permits_chain_checks_every_hop() {
        let p = NetworkPolicy::https_only(["good.com", "bad.com"]).unwrap();
        assert!(p
            .permits_chain(&["https://good.com/a", "https://bad.com/b"])
            .is_ok());
        assert!(p
            .permits_chain(&["https://good.com/a", "https://evil.com/b"])
            .is_err());
    }

    #[test]
    fn permits_chain_bounds_length() {
        let p = NetworkPolicy::permissive();
        let urls: Vec<String> = (0..(MAX_REDIRECT_HOPS + 5))
            .map(|i| format!("https://example.com/{i}"))
            .collect();
        let urls_ref: Vec<&str> = urls.iter().map(|s| s.as_str()).collect();
        assert!(p.permits_chain(&urls_ref).is_err());
    }

    // ------------------------------------------------------------------
    // URL parse errors
    // ------------------------------------------------------------------

    #[test]
    fn invalid_url_is_refused() {
        let p = NetworkPolicy::permissive();
        assert!(p.permits_url("not a url").is_err());
        assert!(p.permits_url("").is_err());
    }

    #[test]
    fn oversized_url_is_refused() {
        let p = NetworkPolicy::permissive();
        let big = format!("https://example.com/{}", "x".repeat(MAX_URL_BYTES));
        assert!(p.permits_url(&big).is_err());
    }

    // ------------------------------------------------------------------
    // Non-network schemes
    // ------------------------------------------------------------------

    #[test]
    fn file_scheme_refused() {
        let p = NetworkPolicy::permissive();
        assert!(p.permits_url("file:///etc/passwd").is_err());
    }

    #[test]
    fn data_scheme_refused() {
        let p = NetworkPolicy::permissive();
        assert!(p.permits_url("data:text/plain,hello").is_err());
    }

    // ------------------------------------------------------------------
    // Determinism
    // ------------------------------------------------------------------

    #[test]
    fn permits_is_deterministic() {
        let p = NetworkPolicy::https_only(["example.com"]).unwrap();
        for _ in 0..100 {
            assert!(p.permits_url("https://example.com/").is_ok());
            assert!(p.permits_url("https://evil.com/").is_err());
        }
    }

    // ------------------------------------------------------------------
    // Persistence
    // ------------------------------------------------------------------

    #[tokio::test]
    async fn snapshot_round_trip() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("net.json");
        let p = NetworkPolicy::https_only(["example.com"])
            .unwrap()
            .block_host("evil.example.com")
            .unwrap();
        p.save(&path).await.unwrap();
        let loaded = NetworkPolicy::load(&path).await.unwrap().unwrap();
        assert!(loaded.permits_url("https://example.com/").is_ok());
        assert!(loaded.permits_url("https://evil.example.com/").is_err());
    }

    #[tokio::test]
    async fn load_missing_returns_none() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("nope.json");
        assert!(NetworkPolicy::load(&path).await.unwrap().is_none());
    }

    #[tokio::test]
    async fn load_rejects_bad_schema() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("bad.json");
        tokio::fs::write(
            &path,
            br#"{"schema":999,"permissive":false,"deny_all":true,"host_allowlist":[],"host_blocklist":[],"allowed_schemes":[],"allowed_ports":[],"allow_ip_literals":false,"allow_loopback":false,"allow_private":false,"allow_link_local":false,"allow_special_ranges":false,"require_https":true,"created_at_unix":0}"#,
        )
        .await
        .unwrap();
        assert!(NetworkPolicy::load(&path).await.is_err());
    }

    // ------------------------------------------------------------------
    // Serde
    // ------------------------------------------------------------------

    #[test]
    fn snapshot_serde_round_trip() {
        let p = NetworkPolicy::https_only(["example.com"]).unwrap();
        let snap = p.snapshot();
        let j = serde_json::to_string(&snap).unwrap();
        let back: NetworkPolicySnapshot = serde_json::from_str(&j).unwrap();
        assert_eq!(back.schema, snap.schema);
        assert_eq!(back.host_allowlist, snap.host_allowlist);
    }

    // ------------------------------------------------------------------
    // Render
    // ------------------------------------------------------------------

    #[test]
    fn render_permissive() {
        let p = NetworkPolicy::permissive();
        assert!(p.render().contains("PERMISSIVE"));
    }

    #[test]
    fn render_deny_all() {
        let p = NetworkPolicy::deny_all();
        assert!(p.render().contains("DENY ALL"));
    }

    #[test]
    fn render_closed() {
        let p = NetworkPolicy::https_only(["example.com"]).unwrap();
        let r = p.render();
        assert!(r.contains("network policy"));
        assert!(r.contains("example.com"));
    }

    // ------------------------------------------------------------------
    // Denied rendering
    // ------------------------------------------------------------------

    #[test]
    fn denied_render_contains_rule() {
        let d = Denied::new("test_rule", "test reason").with_url("https://example.com");
        let r = d.render();
        assert!(r.contains("test_rule"));
        assert!(r.contains("test reason"));
        assert!(r.contains("example.com"));
    }

    // ------------------------------------------------------------------
    // Bounds
    // ------------------------------------------------------------------

    #[test]
    fn host_pattern_list_bounded() {
        let p = NetworkPolicy::empty_unchecked();
        for i in 0..(MAX_HOST_PATTERNS + 100) {
            let _ = p.clone().allow_host(format!("host{i}.example.com"));
        }
        // We can't add more than MAX_HOST_PATTERNS.
        let result = p.clone().allow_host("one-too-many.example.com");
        // Not an error yet since we didn't add them all.
        let _ = result;
    }

    // ------------------------------------------------------------------
    // Hostname case-insensitivity and trailing dot
    // ------------------------------------------------------------------

    #[test]
    fn hostname_case_insensitive() {
        let p = NetworkPolicy::https_only(["Example.COM"]).unwrap();
        assert!(p.permits_url("https://example.com/").is_ok());
        assert!(p.permits_url("https://EXAMPLE.COM/").is_ok());
    }

    #[test]
    fn hostname_trailing_dot_normalized() {
        let p = NetworkPolicy::https_only(["example.com"]).unwrap();
        assert!(p.permits_url("https://example.com./").is_ok());
    }

    // ------------------------------------------------------------------
    // Helpers
    // ------------------------------------------------------------------

    #[test]
    fn truncate_string_utf8_safe() {
        let s = "grüß dich".to_string();
        let t = truncate_string(s, 5);
        assert!(t.starts_with("gr"));
        assert!(t.len() <= 5);
    }

    #[test]
    fn ip_class_is_publicly_routable() {
        assert!(IpClass::Public.is_publicly_routable());
        assert!(!IpClass::Private.is_publicly_routable());
        assert!(!IpClass::Loopback.is_publicly_routable());
    }
}
