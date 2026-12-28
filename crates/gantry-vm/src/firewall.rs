use std::net::Ipv4Addr;

use serde::{Deserialize, Serialize};

use crate::backend::VmError;

/// Network egress isolation profile attached to each ephemeral VM.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "kebab-case")]
pub enum EgressPolicy {
    /// Default-deny RFC1918, Tailscale CGNAT (`100.64.0.0/10`), link-local/metadata
    /// (`169.254.0.0/16`), loopback, IPv6 ULA/link-local, and VM-to-VM traffic;
    /// allow only public internet + explicit host cache proxy & DNS.
    #[default]
    PublicInternetOnly,
    /// Fully offline build: allow only host cache proxy; drop all internet egress.
    CacheProxyOnly,
}

/// Parameters required to generate a per-VM `nftables` isolation ruleset.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FirewallSpec {
    pub vm_id: String,
    pub tap_device: String,
    pub guest_ip: Ipv4Addr,
    pub host_ip: Ipv4Addr,
    pub cache_proxy_port: u16,
    pub policy: EgressPolicy,
}

/// Renders an atomic, per-VM `nftables` ruleset enforcing strict guest-to-LAN isolation.
pub fn render_nftables_ruleset(spec: &FirewallSpec) -> Result<String, VmError> {
    validate_nft_token(&spec.vm_id, "vm_id")?;
    validate_nft_token(&spec.tap_device, "tap_device")?;
    if spec.cache_proxy_port == 0 {
        return Err(VmError::InvalidSpec(
            "cache_proxy_port must be non-zero".to_owned(),
        ));
    }

    let table_name = format!("gantry_{}", spec.vm_id.replace('-', "_"));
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

    set blocked_v6 {{
        type ipv6_addr
        flags interval
        elements = {{
            ::1/128,
            fc00::/7,
            fe80::/10,
            ff00::/8
        }}
    }}

    chain input {{
        type filter hook input priority 0; policy accept;
        iifname != "{tap}" return
        ct state established,related accept
        ip saddr {guest_ip} ip daddr {host_ip} tcp dport {cache_port} accept
        ip saddr {guest_ip} ip daddr {host_ip} udp dport 53 accept
        ip saddr {guest_ip} ip daddr {host_ip} tcp dport 53 accept
        drop
    }}

    chain forward {{
        type filter hook forward priority 0; policy accept;
        iifname != "{tap}" return
        ct state established,related accept
        ip saddr != {guest_ip} drop
        ip daddr @blocked_v4 drop
        ip6 daddr @blocked_v6 drop
{forward_tail}
    }}
}}
"#,
        table_name = table_name,
        tap = spec.tap_device,
        guest_ip = spec.guest_ip,
        host_ip = spec.host_ip,
        cache_port = spec.cache_proxy_port,
        forward_tail = forward_tail,
    );

    Ok(ruleset)
}

fn validate_nft_token(value: &str, field: &str) -> Result<(), VmError> {
    if value.is_empty()
        || value.len() > 24
        || !value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(VmError::InvalidSpec(format!(
            "{field} `{value}` must be 1..=24 ASCII alphanumeric, `-`, or `_` characters"
        )));
    }
    Ok(())
}
