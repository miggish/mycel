//! Which IP addresses an origin may point at: [`is_global`] tells public
//! unicast addresses from loopback, private, link-local and other
//! non-global ones. The edge checks it at connect time (with
//! `[origins] allow_private = false`); clients may check IP literals with
//! it on input.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// Whether `ip` is a public unicast address. Not global:
///
/// IPv4: `0.0.0.0/8` (this network), `10.0.0.0/8`, `172.16.0.0/12`,
/// `192.168.0.0/16` (private), `100.64.0.0/10` (shared, CGNAT),
/// `127.0.0.0/8` (loopback), `169.254.0.0/16` (link-local),
/// `192.0.0.0/24` (IETF protocol assignments), `192.0.2.0/24`,
/// `198.51.100.0/24`, `203.0.113.0/24` (documentation), `192.88.99.0/24`
/// (6to4 relay anycast), `198.18.0.0/15` (benchmarking), `224.0.0.0/4`
/// (multicast), `240.0.0.0/4` (reserved, incl. broadcast).
///
/// IPv6: `::` and `::1`, `::/96` (IPv4-compatible, deprecated),
/// `64:ff9b:1::/48` (local NAT64), `100::/64` (discard), `2001::/23` (IETF
/// special purpose, incl. Teredo `2001::/32`), `2001:db8::/32` and
/// `3fff::/20` (documentation), `fc00::/7` (unique local), `fe80::/10`
/// (link-local), `fec0::/10` (site-local, deprecated), `ff00::/8`
/// (multicast). Addresses that carry an IPv4 address are judged by it:
/// `::ffff:0:0/96` (IPv4-mapped), `64:ff9b::/96` (NAT64) and `2002::/16`
/// (6to4).
///
/// Everything else is global.
pub fn is_global(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => is_global_v4(ip),
        IpAddr::V6(ip) => is_global_v6(ip),
    }
}

fn is_global_v4(ip: Ipv4Addr) -> bool {
    let [a, b, c, _] = ip.octets();
    !matches!(
        (a, b, c),
        (0 | 10 | 127, _, _)
            | (100, 64..=127, _)
            | (169, 254, _)
            | (172, 16..=31, _)
            | (192, 0, 0 | 2)
            | (192, 88, 99)
            | (192, 168, _)
            | (198, 18..=19, _)
            | (198, 51, 100)
            | (203, 0, 113)
            | (224..=255, _, _)
    )
}

fn is_global_v6(ip: Ipv6Addr) -> bool {
    let s = ip.segments();
    let embedded = |hi: u16, lo: u16| Ipv4Addr::from((u32::from(hi) << 16) | u32::from(lo));
    match s {
        // IPv4-mapped.
        [0, 0, 0, 0, 0, 0xffff, hi, lo] => is_global_v4(embedded(hi, lo)),
        // IPv4-compatible, `::` and `::1`.
        [0, 0, 0, 0, 0, 0, _, _] => false,
        // NAT64 well-known prefix.
        [0x64, 0xff9b, 0, 0, 0, 0, hi, lo] => is_global_v4(embedded(hi, lo)),
        // Local-use NAT64.
        [0x64, 0xff9b, 1, ..] => false,
        // Discard-only.
        [0x100, 0, 0, 0, ..] => false,
        // IETF protocol assignments (2001::/23), documentation.
        [0x2001, 0..=0x1ff, ..] | [0x2001, 0xdb8, ..] => false,
        // 6to4.
        [0x2002, hi, lo, ..] => is_global_v4(embedded(hi, lo)),
        // Documentation (3fff::/20).
        [0x3fff, 0..=0x0fff, ..] => false,
        // Unique local, link-local, site-local, multicast.
        [first, ..] => !matches!(first, 0xfc00..=0xfdff | 0xfe80..=0xffff),
    }
}

/// `host` (the host of a URI) without the brackets of an IPv6 literal.
pub fn bare_host(host: &str) -> &str {
    host.trim_start_matches('[').trim_end_matches(']')
}

/// The address `host` (the host of a URI) names literally: an IPv4 or IPv6
/// address with or without brackets, or one of the numeric IPv4 forms
/// resolvers accept (`inet_aton`): `127.1`, `0x7f.0.0.1`, `0177.0.0.1`,
/// `2130706433`. A trailing dot is ignored. `None` for a hostname.
pub fn host_address(host: &str) -> Option<IpAddr> {
    let host = host.strip_suffix('.').unwrap_or(host);
    if let Some(inner) = host.strip_prefix('[').and_then(|h| h.strip_suffix(']')) {
        return inner.parse::<Ipv6Addr>().ok().map(IpAddr::V6);
    }
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Some(ip);
    }
    inet_aton(host).map(IpAddr::V4)
}

/// `a`, `a.b`, `a.b.c` or `a.b.c.d`, each part decimal, octal (leading
/// `0`) or hex (`0x`); the last part fills the remaining bytes.
fn inet_aton(text: &str) -> Option<Ipv4Addr> {
    let mut parts = [0u32; 4];
    let mut count = 0;
    for part in text.split('.') {
        if count == 4 {
            return None;
        }
        parts[count] = number(part)?;
        count += 1;
    }
    let (head, last) = (&parts[..count - 1], parts[count - 1]);
    if head.iter().any(|&p| p > 0xff) {
        return None;
    }
    let free_bits = 32 - 8 * head.len() as u32;
    if free_bits < 32 && last >> free_bits != 0 {
        return None;
    }
    let value = head
        .iter()
        .enumerate()
        .fold(last, |acc, (i, &p)| acc | (p << (24 - 8 * i)));
    Some(Ipv4Addr::from(value))
}

/// One part of [`inet_aton`]; at most 32 bits.
fn number(part: &str) -> Option<u32> {
    let (digits, radix) =
        if let Some(hex) = part.strip_prefix("0x").or_else(|| part.strip_prefix("0X")) {
            // `0x` alone is 0 for inet_aton.
            if hex.is_empty() {
                return Some(0);
            }
            (hex, 16)
        } else if part.len() > 1 && part.starts_with('0') {
            (&part[1..], 8)
        } else {
            (part, 10)
        };
    if digits.is_empty() || !digits.chars().all(|c| c.is_digit(radix)) {
        return None;
    }
    u32::from_str_radix(digits, radix).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn global(text: &str) -> bool {
        is_global(text.parse().unwrap())
    }

    #[test]
    fn ipv4_ranges() {
        for ip in [
            "0.0.0.0",
            "0.255.255.255",
            "10.0.0.1",
            "10.255.255.255",
            "100.64.0.1",
            "100.127.255.255",
            "127.0.0.1",
            "127.255.255.254",
            "169.254.169.254",
            "172.16.0.1",
            "172.31.255.255",
            "192.0.0.8",
            "192.0.2.1",
            "192.88.99.1",
            "192.168.1.1",
            "198.18.0.1",
            "198.19.255.255",
            "198.51.100.7",
            "203.0.113.9",
            "224.0.0.1",
            "239.255.255.255",
            "240.0.0.1",
            "255.255.255.255",
        ] {
            assert!(!global(ip), "{ip} is not global");
        }
        for ip in [
            "1.1.1.1",
            "8.8.8.8",
            "9.255.255.255",
            "11.0.0.0",
            "100.63.255.255",
            "100.128.0.0",
            "126.255.255.255",
            "128.0.0.0",
            "169.253.255.255",
            "169.255.0.0",
            "172.15.255.255",
            "172.32.0.0",
            "192.0.1.1",
            "192.0.3.1",
            "192.88.98.1",
            "192.88.100.1",
            "192.167.255.255",
            "192.169.0.0",
            "198.17.255.255",
            "198.20.0.0",
            "198.51.99.1",
            "203.0.112.1",
            "223.255.255.255",
        ] {
            assert!(global(ip), "{ip} is global");
        }
    }

    #[test]
    fn ipv6_ranges() {
        for ip in [
            "::",
            "::1",
            "::127.0.0.1",
            "::8.8.8.8",
            "::ffff:127.0.0.1",
            "::ffff:10.1.2.3",
            "::ffff:0.0.0.0",
            "64:ff9b::10.0.0.1",
            "64:ff9b::127.0.0.1",
            "64:ff9b:1::1",
            "64:ff9b:1:ffff::1",
            "100::1",
            "100::ffff:ffff:ffff:ffff",
            "2001::1",
            "2001:0:4136:e378:8000:63bf:3fff:fdd2",
            "2001:1ff:ffff::1",
            "2001:db8::1",
            "2001:db8:ffff::1",
            "2002:7f00:1::1",
            "2002:c0a8:101::1",
            "3fff::1",
            "3fff:fff:ffff::1",
            "fc00::1",
            "fd12:3456::1",
            "fe80::1",
            "febf::1",
            "fec0::1",
            "feff::1",
            "ff02::1",
            "ffff::1",
        ] {
            assert!(!global(ip), "{ip} is not global");
        }
        for ip in [
            "2001:4860:4860::8888",
            "2606:4700:4700::1111",
            "::ffff:8.8.8.8",
            "64:ff9b::8.8.8.8",
            "64:ff9b:2::1",
            "100:0:0:1::1",
            "2001:200::1",
            "2001:db7::1",
            "2001:db9::1",
            "2002:808:808::1",
            "3fff:1000::1",
            "3ffe::1",
            "fbff::1",
            "fe00::1",
            "4000::1",
            "::1:0:0:1",
        ] {
            assert!(global(ip), "{ip} is global");
        }
    }

    #[test]
    fn literal_hosts() {
        let v4 = |s: &str| Some(IpAddr::V4(s.parse().unwrap()));
        assert_eq!(host_address("127.0.0.1"), v4("127.0.0.1"));
        assert_eq!(host_address("127.0.0.1."), v4("127.0.0.1"));
        assert_eq!(host_address("127.1"), v4("127.0.0.1"));
        assert_eq!(host_address("127.0.1"), v4("127.0.0.1"));
        assert_eq!(host_address("10.65535"), v4("10.0.255.255"));
        assert_eq!(host_address("0x7f.0.0.1"), v4("127.0.0.1"));
        assert_eq!(host_address("0X7F.1"), v4("127.0.0.1"));
        assert_eq!(host_address("0177.0.0.1"), v4("127.0.0.1"));
        assert_eq!(host_address("0x7f000001"), v4("127.0.0.1"));
        assert_eq!(host_address("017700000001"), v4("127.0.0.1"));
        assert_eq!(host_address("2130706433"), v4("127.0.0.1"));
        assert_eq!(host_address("0"), v4("0.0.0.0"));
        assert_eq!(host_address("0x"), v4("0.0.0.0"));
        assert_eq!(host_address("4294967295"), v4("255.255.255.255"));
        assert_eq!(host_address("[::1]"), Some("::1".parse().unwrap()));
        assert_eq!(host_address("::1"), Some("::1".parse().unwrap()));
        assert_eq!(
            host_address("[::ffff:127.0.0.1]"),
            Some("::ffff:127.0.0.1".parse().unwrap())
        );

        for name in [
            "localhost",
            "example.com",
            "127.0.0.1.nip.io",
            "1.2.3.4.5",
            "4294967296",
            "256.0.0.1",
            "1.256.0.1",
            "1.2.65536",
            "1.16777216",
            "08.0.0.1",
            "0x1g.0.0.1",
            "1..1",
            ".1",
            "",
            "[127.0.0.1]",
            "[localhost]",
            "+1",
            "-1",
            "1e3",
            "99999999999999999999",
        ] {
            assert_eq!(host_address(name), None, "{name:?}");
        }
    }
}
