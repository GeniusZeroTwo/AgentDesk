//! Virtual Overlay Network IP (Tailscale, ZeroTier, EasyTier, WireGuard) & LAN / IPv6 discovery.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use zerotwo_proto::{CandidateAddr, CandidateKind, OverlayProvider};

/// Returns `true` if `ip` belongs to ZeroTwo's built-in userspace Virtual IPv4 Overlay subnet (`100.126.0.0/16`).
pub fn is_builtin_virtual_ipv4(ip: IpAddr) -> bool {
    let ip = match ip {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        },
        other => other,
    };
    matches!(ip, IpAddr::V4(v4) if v4.octets()[0] == 100 && v4.octets()[1] == 126)
}

/// Returns `true` if `ip` belongs to the RFC 6598 CGNAT range (`100.64.0.0/10`),
/// used by Tailscale and Headscale virtual overlay networks.
pub fn is_cgnat_ipv4(ip: Ipv4Addr) -> bool {
    let octets = ip.octets();
    octets[0] == 100 && (64..=127).contains(&octets[1])
}

/// Returns `true` if `ip` belongs to Tailscale's ULA IPv6 prefix (`fd7a:115c:a1e0::/48`).
pub fn is_tailscale_ipv6(ip: Ipv6Addr) -> bool {
    let seg = ip.segments();
    seg[0] == 0xfd7a && seg[1] == 0x115c && seg[2] == 0xa1e0
}

/// Returns `true` if `ip` is a globally routable public IPv6 unicast address (`2000::/3`),
/// excluding RFC 3849 documentation prefix (`2001:db8::/32`).
pub fn is_global_unicast_ipv6(ip: Ipv6Addr) -> bool {
    let seg = ip.segments();
    if seg[0] == 0x2001 && seg[1] == 0x0db8 {
        return false;
    }
    (seg[0] & 0xe000) == 0x2000
}

/// Returns `true` if `ip` is an IPv6 Unique Local Address (`fc00::/7`).
pub fn is_ula_ipv6(ip: Ipv6Addr) -> bool {
    (ip.segments()[0] & 0xfe00) == 0xfc00
}

fn detect_overlay_from_ifname(if_name: &str) -> Option<OverlayProvider> {
    let lower = if_name.to_ascii_lowercase();
    if lower.starts_with("tailscale") || lower.contains("tailscale") {
        Some(OverlayProvider::Tailscale)
    } else if lower.starts_with("zt") || lower.contains("zerotier") {
        Some(OverlayProvider::ZeroTier)
    } else if lower.starts_with("easytier")
        || lower.starts_with("et_")
        || lower.starts_with("et-")
        || (lower.starts_with("et")
            && lower[2..].chars().all(|c| c.is_ascii_digit())
            && lower.len() > 2)
    {
        Some(OverlayProvider::EasyTier)
    } else if lower.starts_with("wg") || lower.contains("wireguard") {
        Some(OverlayProvider::WireGuard)
    } else if lower.starts_with("utun")
        || lower.starts_with("tun")
        || lower.starts_with("tap")
        || lower.contains("wintun")
    {
        Some(OverlayProvider::GenericTun)
    } else {
        None
    }
}

/// Classify an `(interface_name, ip)` pair into a P2P candidate category, or `None` if unroutable
/// (loopback, link-local, multicast, unspecified).
pub fn classify_interface_ip(if_name: &str, ip: IpAddr) -> Option<CandidateKind> {
    classify_interface_ip_with_flags(if_name, ip, false)
}

/// Classify an `(interface_name, ip, is_p2p)` tuple into a P2P candidate category.
///
/// `is_p2p` comes from OS tunnel flags (`IFF_POINTOPOINT` on POSIX, `IF_TYPE_TUNNEL` / `IF_TYPE_PPP`
/// on Windows), enabling detection of custom-named Windows WireGuard/WinTun/EasyTier adapters.
pub fn classify_interface_ip_with_flags(
    if_name: &str,
    ip: IpAddr,
    is_p2p: bool,
) -> Option<CandidateKind> {
    // Normalize IPv4-mapped IPv6
    let ip = match ip {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        },
        other => other,
    };

    if ip.is_loopback() || ip.is_unspecified() || ip.is_multicast() {
        return None;
    }

    match ip {
        IpAddr::V4(v4) => {
            if v4.is_link_local() || v4.is_broadcast() {
                return None;
            }
            // 1. Tailscale / Headscale CGNAT subnet (`100.64.0.0/10`)
            if is_cgnat_ipv4(v4) {
                return Some(CandidateKind::VirtualOverlay {
                    provider: OverlayProvider::Tailscale,
                });
            }

            let oct = v4.octets();
            let is_easytier_default_subnet = oct[0] == 10 && oct[1] == 126 && oct[2] == 126;

            // 2. Named virtual network interfaces (ZeroTier, EasyTier, WireGuard, TUN/utun)
            if let Some(mut provider) = detect_overlay_from_ifname(if_name) {
                if provider == OverlayProvider::GenericTun
                    && (is_easytier_default_subnet || (oct[0] == 10 && oct[1] == 144))
                {
                    provider = OverlayProvider::EasyTier;
                }
                return Some(CandidateKind::VirtualOverlay { provider });
            }

            // 3. EasyTier signature default subnet (`10.126.126.0/24`) even on localized Windows TAP names ("以太网 2")
            if is_easytier_default_subnet {
                return Some(CandidateKind::VirtualOverlay {
                    provider: OverlayProvider::EasyTier,
                });
            }

            // 4. OS point-to-point / tunnel interfaces (`IF_TYPE_TUNNEL` on Windows, `IFF_POINTOPOINT` on Unix)
            if is_p2p {
                let provider = if oct[0] == 10 && oct[1] == 144 {
                    OverlayProvider::EasyTier
                } else {
                    OverlayProvider::GenericTun
                };
                return Some(CandidateKind::VirtualOverlay { provider });
            }

            // 5. Physical LAN private IPv4 (`10/8`, `172.16/12`, `192.168/16`) or public IPv4 NIC
            Some(CandidateKind::Lan)
        }
        IpAddr::V6(v6) => {
            // Filter out fe80::/10 link-local (requires scope_id, cannot traverse across machines reliably via tickets)
            if (v6.segments()[0] & 0xffc0) == 0xfe80 {
                return None;
            }
            if is_tailscale_ipv6(v6) {
                return Some(CandidateKind::VirtualOverlay {
                    provider: OverlayProvider::Tailscale,
                });
            }
            if let Some(provider) = detect_overlay_from_ifname(if_name)
                && (is_ula_ipv6(v6) || is_global_unicast_ipv6(v6))
            {
                return Some(CandidateKind::VirtualOverlay { provider });
            }
            if is_p2p && is_ula_ipv6(v6) {
                return Some(CandidateKind::VirtualOverlay {
                    provider: OverlayProvider::GenericTun,
                });
            }
            if is_global_unicast_ipv6(v6) {
                return Some(CandidateKind::PublicIpv6);
            }
            None
        }
    }
}

/// Classify a direct user-entered `IP:Port` address when no interface metadata is available.
pub fn classify_direct_addr(addr: SocketAddr) -> CandidateKind {
    if is_builtin_virtual_ipv4(addr.ip()) {
        return CandidateKind::VirtualOverlay {
            provider: OverlayProvider::ZeroTwoMesh,
        };
    }
    match addr.ip() {
        IpAddr::V4(v4) if is_cgnat_ipv4(v4) => CandidateKind::VirtualOverlay {
            provider: OverlayProvider::Tailscale,
        },
        IpAddr::V4(v4) => {
            let oct = v4.octets();
            if (oct[0] == 10 && oct[1] == 126 && oct[2] == 126) || (oct[0] == 10 && oct[1] == 144) {
                CandidateKind::VirtualOverlay {
                    provider: OverlayProvider::EasyTier,
                }
            } else if v4.is_private() || v4.is_loopback() {
                CandidateKind::Lan
            } else {
                CandidateKind::StunReflexive {
                    symmetric_nat_hint: false,
                }
            }
        }
        IpAddr::V6(v6) if is_tailscale_ipv6(v6) => CandidateKind::VirtualOverlay {
            provider: OverlayProvider::Tailscale,
        },
        IpAddr::V6(v6) if is_ula_ipv6(v6) => CandidateKind::VirtualOverlay {
            provider: OverlayProvider::GenericTun,
        },
        IpAddr::V6(_) => CandidateKind::PublicIpv6,
    }
}

/// Enumerate all active local host network interfaces and return sorted P2P candidates for `bound_port`.
pub fn discover_local_candidates(bound_port: u16, allow_ipv6: bool) -> Vec<CandidateAddr> {
    let Ok(ifaces) = if_addrs::get_if_addrs() else {
        return Vec::new();
    };

    let mut raw = Vec::new();
    for iface in ifaces {
        if iface.is_loopback() {
            continue;
        }
        if matches!(
            iface.oper_status,
            if_addrs::IfOperStatus::Down
                | if_addrs::IfOperStatus::NotPresent
                | if_addrs::IfOperStatus::LowerLayerDown
        ) {
            continue;
        }
        let ip = iface.ip();
        if ip.is_ipv6() && !allow_ipv6 {
            continue;
        }
        let is_p2p = iface.is_p2p();
        if let Some(kind) = classify_interface_ip_with_flags(&iface.name, ip, is_p2p) {
            raw.push(CandidateAddr {
                addr: SocketAddr::new(ip, bound_port),
                kind,
                interface_name: Some(iface.name),
            });
        }
    }

    raw.sort_by_key(|c| c.kind.priority_rank());
    let mut out = Vec::with_capacity(raw.len());
    for c in raw {
        if !out
            .iter()
            .any(|existing: &CandidateAddr| existing.addr == c.addr)
        {
            out.push(c);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_tailscale_zerotier_easytier_wireguard_ipv6_and_lan() {
        // Tailscale CGNAT IPv4 on macOS utun
        assert_eq!(
            classify_interface_ip("utun4", "100.101.55.9".parse().unwrap()),
            Some(CandidateKind::VirtualOverlay {
                provider: OverlayProvider::Tailscale
            })
        );
        // Tailscale ULA IPv6
        assert_eq!(
            classify_interface_ip("utun4", "fd7a:115c:a1e0::1234".parse().unwrap()),
            Some(CandidateKind::VirtualOverlay {
                provider: OverlayProvider::Tailscale
            })
        );
        // ZeroTier interface
        assert_eq!(
            classify_interface_ip("zt6abc123", "10.147.20.15".parse().unwrap()),
            Some(CandidateKind::VirtualOverlay {
                provider: OverlayProvider::ZeroTier
            })
        );
        // EasyTier on utun via subnet heuristic & named interface
        assert_eq!(
            classify_interface_ip("utun7", "10.126.126.2".parse().unwrap()),
            Some(CandidateKind::VirtualOverlay {
                provider: OverlayProvider::EasyTier
            })
        );
        assert_eq!(
            classify_interface_ip("easytier0", "192.168.99.2".parse().unwrap()),
            Some(CandidateKind::VirtualOverlay {
                provider: OverlayProvider::EasyTier
            })
        );
        // WireGuard interface
        assert_eq!(
            classify_interface_ip("wg0", "10.8.0.2".parse().unwrap()),
            Some(CandidateKind::VirtualOverlay {
                provider: OverlayProvider::WireGuard
            })
        );
        // Public IPv6
        assert_eq!(
            classify_interface_ip("en0", "240e:3a1:1234::99".parse().unwrap()),
            Some(CandidateKind::PublicIpv6)
        );
        // Physical LAN
        assert_eq!(
            classify_interface_ip("en0", "192.168.31.88".parse().unwrap()),
            Some(CandidateKind::Lan)
        );
        // Filtered unroutable addresses: link-local fe80::, loopback, 169.254.x.x, RFC3849 doc
        assert_eq!(
            classify_interface_ip("utun0", "fe80::1".parse().unwrap()),
            None
        );
        assert_eq!(
            classify_interface_ip("lo0", "127.0.0.1".parse().unwrap()),
            None
        );
        assert_eq!(
            classify_interface_ip("en0", "169.254.10.20".parse().unwrap()),
            None
        );
        assert_eq!(
            classify_interface_ip("en0", "2001:db8::1".parse().unwrap()),
            None
        );

        // Windows friendly interface names & point-to-point tunnel (`IF_TYPE_TUNNEL`) heuristics
        assert_eq!(
            classify_interface_ip(
                "ZeroTier One [8056c2e21c000001]",
                "10.147.17.5".parse().unwrap()
            ),
            Some(CandidateKind::VirtualOverlay {
                provider: OverlayProvider::ZeroTier
            })
        );
        assert_eq!(
            classify_interface_ip("以太网 2", "10.126.126.9".parse().unwrap()),
            Some(CandidateKind::VirtualOverlay {
                provider: OverlayProvider::EasyTier
            })
        );
        assert_eq!(
            classify_interface_ip_with_flags("office-cloud", "10.8.0.4".parse().unwrap(), true),
            Some(CandidateKind::VirtualOverlay {
                provider: OverlayProvider::GenericTun
            })
        );
    }
}
