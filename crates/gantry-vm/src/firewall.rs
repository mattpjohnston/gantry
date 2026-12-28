use std::fmt::Write as _;
use std::net::Ipv4Addr;

use serde::{Deserialize, Serialize};

use crate::backend::{FilteredTapConfig, VmError};

/// Network egress isolation profile attached to a filtered-TAP VM.
///
/// Air-gapped (`NetworkSpec::None`) and broker-only (`NetworkSpec::Mediated`) VMs attach
/// **no guest NIC at all** and do not rely on `nftables` rules.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "kebab-case")]
pub enum EgressPolicy {
    /// Default-deny RFC1918, Tailscale CGNAT (`100.64.0.0/10`), link-local/metadata
    /// (`169.254.0.0/16`), loopback, multicast, host services, and all IPv6 traffic;
    /// allow only public IPv4 internet + optional host cache proxy & host DNS.
    #[default]
    PublicInternetOnly,
    /// Allow only explicit host cache proxy over IPv4; drop DNS, IPv6, and all internet egress.
    CacheProxyOnly,
}

/// Parameters required to generate a per-VM `nftables` isolation ruleset.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FirewallSpec {
    pub vm_id: String,
    pub tap_device: String,
    pub guest_ip: Ipv4Addr,
    pub host_ip: Ipv4Addr,
    pub cache_proxy_port: Option<u16>,
    pub allow_host_dns: bool,
    pub policy: EgressPolicy,
}

impl FirewallSpec {
    /// Builds a `FirewallSpec` from a `FilteredTapConfig` and egress policy.
    pub fn from_filtered(
        vm_id: impl Into<String>,
        cfg: &FilteredTapConfig,
        policy: EgressPolicy,
    ) -> Self {
        Self {
            vm_id: vm_id.into(),
            tap_device: cfg.tap_device.clone(),
            guest_ip: cfg.guest_ip,
            host_ip: cfg.host_ip,
            cache_proxy_port: cfg.cache_proxy_port,
            allow_host_dns: matches!(policy, EgressPolicy::PublicInternetOnly)
                && cfg.allow_host_dns,
            policy,
        }
    }
}

/// Renders an atomic, per-VM `nftables` ruleset enforcing strict guest-to-LAN isolation.
///
/// Key invariants:
/// - All IPv6 traffic from the TAP is dropped unconditionally (prevents reaching LAN hosts
///   assigned global IPv6 addresses).
/// - Offline (`CacheProxyOnly`) mode NEVER permits host DNS (`udp/tcp 53`).
/// - Linux `IFNAMSIZ` interface name limits (`<= 15` chars) are strictly validated.
pub fn render_nftables_ruleset(spec: &FirewallSpec) -> Result<String, VmError> {
    validate_token(&spec.vm_id, "vm_id", 24)?;
    validate_token(&spec.tap_device, "tap_device", 15)?;
    if let Some(0) = spec.cache_proxy_port {
        return Err(VmError::InvalidSpec(
            "cache_proxy_port must be non-zero when set".to_owned(),
        ));
    }
    if spec.policy == EgressPolicy::CacheProxyOnly && spec.allow_host_dns {
        return Err(VmError::InvalidSpec(
            "allow_host_dns cannot be enabled in cache-proxy-only offline mode".to_owned(),
        ));
    }

    let table_name = format!("gantry_{}", spec.vm_id.replace('-', "_"));

    let mut input_allows = String::new();
    if let Some(port) = spec.cache_proxy_port {
        let _ = writeln!(
            input_allows,
            "        ip saddr {} ip daddr {} tcp dport {} accept",
            spec.guest_ip, spec.host_ip, port
        );
    }
    if spec.allow_host_dns {
        let _ = writeln!(
            input_allows,
            "        ip saddr {} ip daddr {} udp dport 53 accept",
            spec.guest_ip, spec.host_ip
        );
        let _ = writeln!(
            input_allows,
            "        ip saddr {} ip daddr {} tcp dport 53 accept",
            spec.guest_ip, spec.host_ip
        );
    }

    let forward_tail = match spec.policy {
        EgressPolicy::PublicInternetOnly => "        accept",
        EgressPolicy::CacheProxyOnly => "        drop",
    };

    let ruleset = format!(
        r#"table inet {table_name} {{
    set blocked_v4 {{
        type ipv4_addr
        flags interval
        elements = {{
            0.0.0.0/8,
            10.0.0.0/8,
            100.64.0.0/10,
            127.0.0.0/8,
            169.254.0.0/16,
            172.16.0.0/12,
            192.168.0.0/16,
            224.0.0.0/4,
            240.0.0.0/4
        }}
    }}

    chain input {{
        type filter hook input priority 0; policy accept;
        iifname != "{tap}" return
        meta nfproto ipv6 drop
        ct state established,related accept
{input_allows}        drop
    }}

    chain forward {{
        type filter hook forward priority 0; policy accept;
        iifname != "{tap}" return
        meta nfproto ipv6 drop
        ct state established,related accept
        ip saddr != {guest_ip} drop
        ip daddr @blocked_v4 drop
{forward_tail}
    }}
}}
"#,
        table_name = table_name,
        tap = spec.tap_device,
        guest_ip = spec.guest_ip,
        input_allows = input_allows,
        forward_tail = forward_tail,
    );

    Ok(ruleset)
}

fn validate_token(value: &str, field: &str, max_len: usize) -> Result<(), VmError> {
    if value.is_empty()
        || value.len() > max_len
        || !value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(VmError::InvalidSpec(format!(
            "{field} `{value}` must be 1..={max_len} ASCII alphanumeric, `-`, or `_` characters"
        )));
    }
    Ok(())
}
