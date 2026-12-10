//! Pure-Rust RFC 5389 STUN Binding client & test responder for serverless UDP NAT discovery.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

pub const STUN_MAGIC_COOKIE: u32 = 0x2112_A442;
const STUN_BINDING_REQUEST: u16 = 0x0001;
const STUN_BINDING_SUCCESS_RESPONSE: u16 = 0x0101;

const ATTR_MAPPED_ADDRESS: u16 = 0x0001;
const ATTR_XOR_MAPPED_ADDRESS: u16 = 0x0020;
const ATTR_XOR_MAPPED_ADDRESS_ALT: u16 = 0x8020;

/// Public free STUN servers used for zero-VPS NAT reflexive address & symmetric NAT stride profiling.
///
/// Ordered with verified low-RTT domestic Mainland China STUN nodes on distinct IPv4 networks first
/// (so split-tunnel proxies like Clash/Surge route STUN DIRECT rather than via overseas proxy exits),
/// followed by verified global STUN fallbacks for overseas deployments.
pub const DEFAULT_PUBLIC_STUN_SERVERS: &[&str] = &[
    "stun.douyucdn.cn:18000",
    "stun.hitv.com:3478",
    "stun.chat.bilibili.com:3478",
    "stun.miwifi.com:3478",
    "stun.l.google.com:19302",
    "global.stun.twilio.com:3478",
];

/// Prefix used inside `CandidateAddr::interface_name` to propagate observed sequential CGNAT stride
/// (`stun:delta=<i16>`) across `Ticket`, `Rendezvous`, and `NegotiateDirectP2p` without breaking wire compat.
pub const STUN_STRIDE_TAG_PREFIX: &str = "stun:delta=";

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct StunProbeReport {
    pub reflexive_addrs: Vec<SocketAddr>,
    pub primary_addr: Option<SocketAddr>,
    /// `true` when two distinct STUN servers observed different mapped ports for the same UDP socket & public IP.
    pub symmetric_nat_hint: bool,
    /// Observed port allocation delta (`port_2 - port_1`) when `symmetric_nat_hint` is `true`
    /// and the difference fits in `i16`, enabling sequential-allocation CGNAT stride prediction.
    pub port_delta: Option<i16>,
}

impl StunProbeReport {
    /// Encode `port_delta` as a backward-compatible `CandidateAddr::interface_name` metadata tag.
    pub fn stride_interface_tag(&self) -> Option<String> {
        self.port_delta
            .filter(|d| *d != 0 && d.unsigned_abs() <= 512)
            .map(|d| format!("{STUN_STRIDE_TAG_PREFIX}{d}"))
    }
}

/// Parse a `stun:delta=<i16>` stride metadata tag from `CandidateAddr::interface_name`.
pub fn parse_stun_stride_tag(tag: Option<&str>) -> Option<i16> {
    let raw = tag?.trim().strip_prefix(STUN_STRIDE_TAG_PREFIX)?;
    let delta: i16 = raw.parse().ok()?;
    (delta != 0 && delta.unsigned_abs() <= 512).then_some(delta)
}

/// Fast wire check returning `true` if `buf` is an RFC 5389 STUN Binding packet.
pub fn is_stun_packet(buf: &[u8]) -> bool {
    if buf.len() < 20 {
        return false;
    }
    // RFC 5389 Section 6: most significant 2 bits must be 0b00, magic cookie at bytes 4..8
    if (buf[0] & 0b1100_0000) != 0 {
        return false;
    }
    let cookie = u32::from_be_bytes([buf[4], buf[5], buf[6], buf[7]]);
    if cookie != STUN_MAGIC_COOKIE {
        return false;
    }
    let msg_len = u16::from_be_bytes([buf[2], buf[3]]) as usize;
    (msg_len & 0b11) == 0 && buf.len() >= 20 + msg_len
}

/// Encode a 20-byte RFC 5389 STUN Binding Request.
pub fn encode_binding_request(tx_id: [u8; 12]) -> [u8; 20] {
    let mut pkt = [0u8; 20];
    pkt[0..2].copy_from_slice(&STUN_BINDING_REQUEST.to_be_bytes());
    pkt[2..4].copy_from_slice(&0u16.to_be_bytes());
    pkt[4..8].copy_from_slice(&STUN_MAGIC_COOKIE.to_be_bytes());
    pkt[8..20].copy_from_slice(&tx_id);
    pkt
}

/// Encode an RFC 5389 STUN Binding Success Response with `XOR-MAPPED-ADDRESS` (used by tests & diagnostics).
pub fn encode_binding_response(tx_id: [u8; 12], reflexive: SocketAddr) -> Vec<u8> {
    let cookie_bytes = STUN_MAGIC_COOKIE.to_be_bytes();
    let mut attr = Vec::with_capacity(24);
    attr.extend_from_slice(&ATTR_XOR_MAPPED_ADDRESS.to_be_bytes());

    match reflexive {
        SocketAddr::V4(v4) => {
            attr.extend_from_slice(&8u16.to_be_bytes());
            attr.push(0x00);
            attr.push(0x01); // IPv4 family
            let xport = v4.port() ^ ((STUN_MAGIC_COOKIE >> 16) as u16);
            attr.extend_from_slice(&xport.to_be_bytes());
            let ip_oct = v4.ip().octets();
            for i in 0..4 {
                attr.push(ip_oct[i] ^ cookie_bytes[i]);
            }
        }
        SocketAddr::V6(v6) => {
            attr.extend_from_slice(&20u16.to_be_bytes());
            attr.push(0x00);
            attr.push(0x02); // IPv6 family
            let xport = v6.port() ^ ((STUN_MAGIC_COOKIE >> 16) as u16);
            attr.extend_from_slice(&xport.to_be_bytes());
            let ip_oct = v6.ip().octets();
            for i in 0..4 {
                attr.push(ip_oct[i] ^ cookie_bytes[i]);
            }
            for i in 0..12 {
                attr.push(ip_oct[4 + i] ^ tx_id[i]);
            }
        }
    }

    let mut pkt = Vec::with_capacity(20 + attr.len());
    pkt.extend_from_slice(&STUN_BINDING_SUCCESS_RESPONSE.to_be_bytes());
    pkt.extend_from_slice(&(attr.len() as u16).to_be_bytes());
    pkt.extend_from_slice(&cookie_bytes);
    pkt.extend_from_slice(&tx_id);
    pkt.extend_from_slice(&attr);
    pkt
}

/// Parse an RFC 5389 STUN Binding Success Response and extract the reflexive `SocketAddr`.
pub fn parse_binding_response(
    buf: &[u8],
    expected_tx_id: Option<&[u8; 12]>,
) -> Option<([u8; 12], SocketAddr)> {
    if !is_stun_packet(buf) {
        return None;
    }
    let msg_type = u16::from_be_bytes([buf[0], buf[1]]);
    if msg_type != STUN_BINDING_SUCCESS_RESPONSE {
        return None;
    }
    let msg_len = u16::from_be_bytes([buf[2], buf[3]]) as usize;
    let tx_id: [u8; 12] = buf[8..20].try_into().ok()?;
    if let Some(exp) = expected_tx_id
        && &tx_id != exp
    {
        return None;
    }

    let cookie_bytes = STUN_MAGIC_COOKIE.to_be_bytes();
    let mut offset = 20usize;
    let end = 20 + msg_len;
    let mut fallback_mapped: Option<SocketAddr> = None;

    while offset + 4 <= end && offset + 4 <= buf.len() {
        let attr_type = u16::from_be_bytes([buf[offset], buf[offset + 1]]);
        let attr_len = u16::from_be_bytes([buf[offset + 2], buf[offset + 3]]) as usize;
        offset += 4;
        if offset + attr_len > buf.len() || offset + attr_len > end {
            break;
        }
        let val = &buf[offset..offset + attr_len];

        match attr_type {
            ATTR_XOR_MAPPED_ADDRESS | ATTR_XOR_MAPPED_ADDRESS_ALT => {
                if let Some(addr) = decode_address_attr(val, Some((&cookie_bytes, &tx_id))) {
                    return Some((tx_id, addr));
                }
            }
            ATTR_MAPPED_ADDRESS if fallback_mapped.is_none() => {
                fallback_mapped = decode_address_attr(val, None);
            }
            _ => {}
        }

        // STUN attributes are padded to 4-byte boundaries
        let padded = (attr_len + 3) & !3;
        offset += padded;
    }

    fallback_mapped.map(|addr| (tx_id, addr))
}

fn decode_address_attr(val: &[u8], xor_mask: Option<(&[u8; 4], &[u8; 12])>) -> Option<SocketAddr> {
    if val.len() < 8 {
        return None;
    }
    let family = val[1];
    let raw_port = u16::from_be_bytes([val[2], val[3]]);
    let port = if let Some((cookie, _)) = xor_mask {
        let hi = u16::from_be_bytes([cookie[0], cookie[1]]);
        raw_port ^ hi
    } else {
        raw_port
    };

    match family {
        0x01 => {
            let mut oct = [val[4], val[5], val[6], val[7]];
            if let Some((cookie, _)) = xor_mask {
                for i in 0..4 {
                    oct[i] ^= cookie[i];
                }
            }
            Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::from(oct)), port))
        }
        0x02 if val.len() >= 20 => {
            let mut oct = [0u8; 16];
            oct.copy_from_slice(&val[4..20]);
            if let Some((cookie, tx_id)) = xor_mask {
                for i in 0..4 {
                    oct[i] ^= cookie[i];
                }
                for i in 0..12 {
                    oct[4 + i] ^= tx_id[i];
                }
            }
            Some(SocketAddr::new(IpAddr::V6(Ipv6Addr::from(oct)), port))
        }
        _ => None,
    }
}

/// Analyze reflexive addresses gathered from multiple STUN servers on the same local UDP socket.
pub fn summarize_stun_observations(mut addrs: Vec<SocketAddr>) -> StunProbeReport {
    // Normalize any IPv4-mapped IPv6 addresses to IPv4
    for a in &mut addrs {
        if let SocketAddr::V6(v6) = *a
            && let Some(v4) = v6.ip().to_ipv4_mapped()
        {
            *a = SocketAddr::new(IpAddr::V4(v4), v6.port());
        }
    }

    if addrs.is_empty() {
        return StunProbeReport::default();
    }

    // Pick the majority public IP (protecting against split-tunnel proxy outliers if 2+ domestic
    // STUN servers saw the real ISP WAN IP while 1 overseas fallback saw a proxy exit IP),
    // tie-breaking by earliest observation order.
    let mut ip_counts: Vec<(IpAddr, usize)> = Vec::new();
    for a in &addrs {
        if let Some(entry) = ip_counts.iter_mut().find(|(ip, _)| *ip == a.ip()) {
            entry.1 += 1;
        } else {
            ip_counts.push((a.ip(), 1));
        }
    }
    let mut dominant_ip = addrs[0].ip();
    let mut best_count = 0usize;
    for &(ip, count) in &ip_counts {
        // Strict `>` guarantees ties break by earliest observation order (unlike `Iterator::max_by_key`
        // which returns the last equal item and would pick a slower overseas proxy exit on 1-vs-1 ties).
        if count > best_count {
            best_count = count;
            dominant_ip = ip;
        }
    }

    let mut symmetric_nat_hint = false;
    let mut port_delta: Option<i16> = None;

    let same_ip_ports: Vec<u16> = addrs
        .iter()
        .filter(|a| a.ip() == dominant_ip)
        .map(SocketAddr::port)
        .collect();
    if let Some(&first_port) = same_ip_ports.first() {
        let mut prev_port = first_port;
        for &p in same_ip_ports.iter().skip(1) {
            if p != first_port {
                symmetric_nat_hint = true;
            }
            if p != prev_port {
                let diff = i32::from(p) - i32::from(prev_port);
                if let Ok(d16) = i16::try_from(diff) {
                    // Prefer the tightest non-zero sequential step if 3+ observations arrived
                    let replace = match port_delta {
                        None => true,
                        Some(cur) => d16.unsigned_abs() < cur.unsigned_abs(),
                    };
                    if replace {
                        port_delta = Some(d16);
                    }
                }
                prev_port = p;
            }
        }
    }

    // Place the most recently allocated port on `dominant_ip` FIRST so `primary_addr` and `k = 1`
    // sequential CGNAT stride extrapolation (`latest_port + port_delta`) immediately target the
    // very next NAT port allocation rather than an already-consumed earlier STUN port.
    let mut dedup = Vec::with_capacity(addrs.len());
    for a in addrs
        .iter()
        .rev()
        .filter(|a| a.ip() == dominant_ip)
        .chain(addrs.iter().filter(|a| a.ip() != dominant_ip))
    {
        if !dedup.contains(a) {
            dedup.push(*a);
        }
    }
    let primary_addr = dedup.first().copied();

    StunProbeReport {
        reflexive_addrs: dedup,
        primary_addr,
        symmetric_nat_hint,
        port_delta,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stun_ipv4_and_ipv6_xor_mapped_roundtrip_and_symmetric_detection() {
        let tx = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12];
        let req = encode_binding_request(tx);
        assert!(is_stun_packet(&req));

        let v4_addr: SocketAddr = "203.0.113.45:51234".parse().unwrap();
        let resp_v4 = encode_binding_response(tx, v4_addr);
        assert!(is_stun_packet(&resp_v4));
        let (parsed_tx, parsed_v4) = parse_binding_response(&resp_v4, Some(&tx)).unwrap();
        assert_eq!(parsed_tx, tx);
        assert_eq!(parsed_v4, v4_addr);

        let v6_addr: SocketAddr = "[240e:3a1:88::abcd]:60123".parse().unwrap();
        let resp_v6 = encode_binding_response(tx, v6_addr);
        let (_, parsed_v6) = parse_binding_response(&resp_v6, Some(&tx)).unwrap();
        assert_eq!(parsed_v6, v6_addr);

        // Wrong transaction ID must be rejected
        let wrong_tx = [9u8; 12];
        assert!(parse_binding_response(&resp_v4, Some(&wrong_tx)).is_none());

        // Cone NAT (same mapped port across two STUN servers)
        let cone = summarize_stun_observations(vec![
            "203.0.113.45:51234".parse().unwrap(),
            "203.0.113.45:51234".parse().unwrap(),
        ]);
        assert!(!cone.symmetric_nat_hint);
        assert_eq!(cone.port_delta, None);
        assert_eq!(cone.reflexive_addrs.len(), 1);

        // Symmetric NAT (different mapped ports for same public IP across two STUN servers):
        // freshest allocated port (`51299`) must lead `reflexive_addrs` and `primary_addr`!
        let sym = summarize_stun_observations(vec![
            "203.0.113.45:51234".parse().unwrap(),
            "203.0.113.45:51299".parse().unwrap(),
        ]);
        assert!(sym.symmetric_nat_hint);
        assert_eq!(sym.port_delta, Some(65));
        assert_eq!(
            sym.primary_addr,
            Some("203.0.113.45:51299".parse().unwrap())
        );
        assert_eq!(
            sym.reflexive_addrs[0],
            "203.0.113.45:51299".parse().unwrap()
        );
        assert_eq!(
            parse_stun_stride_tag(sym.stride_interface_tag().as_deref()),
            Some(65)
        );
        assert_eq!(sym.reflexive_addrs.len(), 2);

        // Split-tunnel 1-vs-1 tie MUST prefer earliest (domestic direct WAN) IP over later proxy exit IP
        let split_tie = summarize_stun_observations(vec![
            "223.116.224.218:40100".parse().unwrap(),
            "54.65.63.204:55200".parse().unwrap(),
        ]);
        assert_eq!(
            split_tie.primary_addr,
            Some("223.116.224.218:40100".parse().unwrap())
        );
        assert_eq!(
            split_tie.reflexive_addrs[0],
            "223.116.224.218:40100".parse().unwrap()
        );

        // 2-vs-1 majority vote overrides an early proxy outlier and still detects Symmetric NAT stride
        let split_majority = summarize_stun_observations(vec![
            "54.65.63.204:55200".parse().unwrap(),
            "223.116.224.218:40100".parse().unwrap(),
            "223.116.224.218:40106".parse().unwrap(),
        ]);
        assert!(split_majority.symmetric_nat_hint);
        assert_eq!(split_majority.port_delta, Some(6));
        assert_eq!(
            split_majority.primary_addr,
            Some("223.116.224.218:40106".parse().unwrap())
        );
    }
}
