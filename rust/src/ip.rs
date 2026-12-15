use std::net::IpAddr;
pub(crate) fn parse_public(s: &str) -> Option<IpAddr> {
    let ip: IpAddr = s.parse().ok()?;
    let ip = match ip {
        IpAddr::V6(v) => v.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(ip),
        _ => ip,
    };
    let public = match ip {
        IpAddr::V4(v) => {
            let [a, b, c, _] = v.octets();
            !v.is_private()
                && !v.is_loopback()
                && !v.is_link_local()
                && !v.is_multicast()
                && !v.is_unspecified()
                && !v.is_broadcast()
                && !v.is_documentation()
                && a != 0
                && a < 224
                && !(a == 100 && (64..=127).contains(&b))
                && !(a == 198 && (b == 18 || b == 19))
                && !(a == 192 && b == 0 && c == 0)
        }
        IpAddr::V6(v) => {
            let s = v.segments();
            // Limit to global-unicast space and reject documentation/benchmark ranges.
            (s[0] & 0xe000) == 0x2000
                && !(s[0] == 0x2001 && s[1] == 0xdb8)
                && !(s[0] == 0x2001 && s[1] == 2 && s[2] == 0)
                && !(s[0] == 0x3fff && s[1] & 0xf000 == 0)
        }
    };
    public.then_some(ip)
}
