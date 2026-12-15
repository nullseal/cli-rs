use std::net::SocketAddr;

use anyhow::Result;
use tokio::net::UdpSocket;

/// Discover the best local IP for WebRTC/LAN communication.
/// Prefers real LAN IPs over Tailscale/CGNAT IPs.
pub fn discover_local_ip() -> std::net::IpAddr {
    if let Some(lan_ip) = discover_lan_ip() {
        return lan_ip;
    }

    // Fallback: probe via UDP connect to find any outbound IP
    std::net::UdpSocket::bind("0.0.0.0:0")
        .and_then(|s| {
            s.connect("8.8.8.8:80")?;
            s.local_addr()
        })
        .map(|a| a.ip())
        .unwrap_or(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST))
}

/// Discover a LAN-suitable IP by enumerating network interfaces.
/// Skips loopback, Tailscale (100.64.0.0/10), link-local, and other non-LAN IPs.
fn discover_lan_ip() -> Option<std::net::IpAddr> {
    let output = std::process::Command::new("ifconfig")
        .output()
        .or_else(|_| std::process::Command::new("ip").args(["addr", "show"]).output())
        .ok()?;

    let stdout = String::from_utf8_lossy(&output.stdout);

    for line in stdout.lines() {
        let line = line.trim();
        if let Some(rest) = line.strip_prefix("inet ") {
            let ip_str = rest
                .split(|c: char| c.is_whitespace() || c == '/')
                .next()
                .unwrap_or("");
            if let Ok(ip) = ip_str.parse::<std::net::Ipv4Addr>() {
                if is_private_lan_ip(&std::net::IpAddr::V4(ip)) {
                    return Some(std::net::IpAddr::V4(ip));
                }
            }
        }
    }
    None
}

/// Check if an IP is a standard private/LAN address (not Tailscale/CGNAT).
fn is_private_lan_ip(ip: &std::net::IpAddr) -> bool {
    match ip {
        std::net::IpAddr::V4(v4) => {
            let o = v4.octets();
            // 10.0.0.0/8
            if o[0] == 10 {
                return true;
            }
            // 172.16.0.0/12
            if o[0] == 172 && (o[1] & 0xF0) == 16 {
                return true;
            }
            // 192.168.0.0/16
            if o[0] == 192 && o[1] == 168 {
                return true;
            }
            false
        }
        _ => false,
    }
}

/// Whether `ip` is publicly routable: an address a relay on the open internet can be asked to
/// reach. Pure; used only to decide what is sent through a public TURN relay (task 295).
///
/// Not public, IPv4: `0.0.0.0/8`, `10.0.0.0/8`, `100.64.0.0/10`, `127.0.0.0/8`,
/// `169.254.0.0/16`, `172.16.0.0/12`, `192.0.0.0/24`, `192.0.2.0/24`, `192.88.99.0/24`,
/// `192.168.0.0/16`, `198.18.0.0/15`, `198.51.100.0/24`, `203.0.113.0/24` and `224.0.0.0` up.
/// Not public, IPv6: `::`, `::1`, `fc00::/7`, `fe80::/10`, `ff00::/8`, `2001:db8::/32`.
/// An IPv4 address written as IPv6 (`::ffff:a.b.c.d`) is judged as IPv4.
///
/// This is not [`is_private_lan_ip`], which picks the host address to advertise and has a
/// narrower job.
pub fn is_public_ip(ip: &std::net::IpAddr) -> bool {
    match ip {
        std::net::IpAddr::V4(v4) => is_public_v4(v4.octets()),
        std::net::IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return is_public_v4(mapped.octets());
            }
            let seg = v6.segments();
            let not_public = v6.is_unspecified()
                || v6.is_loopback()
                || (seg[0] & 0xfe00) == 0xfc00
                || (seg[0] & 0xffc0) == 0xfe80
                || (seg[0] & 0xff00) == 0xff00
                || (seg[0] == 0x2001 && seg[1] == 0x0db8);
            !not_public
        }
    }
}

fn is_public_v4(o: [u8; 4]) -> bool {
    let not_public = o[0] == 0
        || o[0] == 10
        || (o[0] == 100 && (o[1] & 0xC0) == 64)
        || o[0] == 127
        || (o[0] == 169 && o[1] == 254)
        || (o[0] == 172 && (o[1] & 0xF0) == 16)
        || (o[0] == 192 && o[1] == 0 && o[2] == 0)
        || (o[0] == 192 && o[1] == 0 && o[2] == 2)
        || (o[0] == 192 && o[1] == 88 && o[2] == 99)
        || (o[0] == 192 && o[1] == 168)
        || (o[0] == 198 && (o[1] & 0xFE) == 18)
        || (o[0] == 198 && o[1] == 51 && o[2] == 100)
        || (o[0] == 203 && o[1] == 0 && o[2] == 113)
        || o[0] >= 224;
    !not_public
}

pub async fn bind_udp(bind_ip: Option<std::net::IpAddr>) -> Result<(UdpSocket, SocketAddr)> {
    let ip = bind_ip.unwrap_or_else(discover_local_ip);
    // Always bind to 0.0.0.0 so the socket can receive from any interface.
    // Use the specified/discovered IP only for the ICE candidate address.
    let socket = UdpSocket::bind("0.0.0.0:0").await?;
    let port = socket.local_addr()?.port();
    let effective_addr = SocketAddr::new(ip, port);
    Ok((socket, effective_addr))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    #[test]
    fn private_10_x_is_lan() {
        assert!(is_private_lan_ip(&IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))));
        assert!(is_private_lan_ip(&IpAddr::V4(Ipv4Addr::new(10, 255, 255, 255))));
    }

    #[test]
    fn private_172_16_is_lan() {
        assert!(is_private_lan_ip(&IpAddr::V4(Ipv4Addr::new(172, 16, 0, 1))));
        assert!(is_private_lan_ip(&IpAddr::V4(Ipv4Addr::new(172, 31, 255, 254))));
    }

    #[test]
    fn private_172_32_is_not_lan() {
        assert!(!is_private_lan_ip(&IpAddr::V4(Ipv4Addr::new(172, 32, 0, 1))));
    }

    #[test]
    fn private_192_168_is_lan() {
        assert!(is_private_lan_ip(&IpAddr::V4(Ipv4Addr::new(192, 168, 0, 1))));
        assert!(is_private_lan_ip(&IpAddr::V4(Ipv4Addr::new(192, 168, 255, 254))));
    }

    #[test]
    fn tailscale_cgnat_is_not_lan() {
        assert!(!is_private_lan_ip(&IpAddr::V4(Ipv4Addr::new(100, 64, 0, 1))));
        assert!(!is_private_lan_ip(&IpAddr::V4(Ipv4Addr::new(100, 127, 255, 254))));
    }

    #[test]
    fn public_ip_is_not_lan() {
        assert!(!is_private_lan_ip(&IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8))));
        assert!(!is_private_lan_ip(&IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))));
    }

    #[test]
    fn loopback_is_not_lan() {
        assert!(!is_private_lan_ip(&IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1))));
    }

    #[test]
    fn ipv6_is_not_lan() {
        assert!(!is_private_lan_ip(&IpAddr::V6(Ipv6Addr::LOCALHOST)));
    }

    #[test]
    fn discover_local_ip_returns_valid_ip() {
        let ip = discover_local_ip();
        assert!(!ip.is_unspecified());
    }

    #[tokio::test]
    async fn bind_udp_with_none_succeeds() {
        let (socket, addr) = bind_udp(None).await.unwrap();
        assert!(addr.port() > 0);
        drop(socket);
    }

    #[tokio::test]
    async fn bind_udp_with_explicit_ip_uses_that_ip() {
        let ip = IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1));
        let (_socket, addr) = bind_udp(Some(ip)).await.unwrap();
        assert_eq!(addr.ip(), ip);
        assert!(addr.port() > 0);
    }

    // ── is_public_ip (task 295) ──

    fn v4(a: u8, b: u8, c: u8, d: u8) -> IpAddr {
        IpAddr::V4(Ipv4Addr::new(a, b, c, d))
    }

    #[test]
    fn every_non_public_ipv4_range_is_not_public_at_both_edges_and_its_neighbours_are() {
        // (first, last, address just below first, address just above last)
        let ranges: [([u8; 4], [u8; 4], Option<[u8; 4]>, Option<[u8; 4]>); 13] = [
            ([0, 0, 0, 0], [0, 255, 255, 255], None, Some([1, 0, 0, 0])),
            ([10, 0, 0, 0], [10, 255, 255, 255], Some([9, 255, 255, 255]), Some([11, 0, 0, 0])),
            ([100, 64, 0, 0], [100, 127, 255, 255], Some([100, 63, 255, 255]), Some([100, 128, 0, 0])),
            ([127, 0, 0, 0], [127, 255, 255, 255], Some([126, 255, 255, 255]), Some([128, 0, 0, 0])),
            ([169, 254, 0, 0], [169, 254, 255, 255], Some([169, 253, 255, 255]), Some([169, 255, 0, 0])),
            ([172, 16, 0, 0], [172, 31, 255, 255], Some([172, 15, 255, 255]), Some([172, 32, 0, 0])),
            ([192, 0, 0, 0], [192, 0, 0, 255], Some([191, 255, 255, 255]), Some([192, 0, 1, 0])),
            ([192, 0, 2, 0], [192, 0, 2, 255], Some([192, 0, 1, 255]), Some([192, 0, 3, 0])),
            ([192, 88, 99, 0], [192, 88, 99, 255], Some([192, 88, 98, 255]), Some([192, 88, 100, 0])),
            ([192, 168, 0, 0], [192, 168, 255, 255], Some([192, 167, 255, 255]), Some([192, 169, 0, 0])),
            ([198, 18, 0, 0], [198, 19, 255, 255], Some([198, 17, 255, 255]), Some([198, 20, 0, 0])),
            ([198, 51, 100, 0], [198, 51, 100, 255], Some([198, 51, 99, 255]), Some([198, 51, 101, 0])),
            ([203, 0, 113, 0], [203, 0, 113, 255], Some([203, 0, 112, 255]), Some([203, 0, 114, 0])),
        ];
        for (first, last, below, above) in ranges {
            let [a, b, c, d] = first;
            assert!(!is_public_ip(&v4(a, b, c, d)), "{first:?} is not public");
            let [a, b, c, d] = last;
            assert!(!is_public_ip(&v4(a, b, c, d)), "{last:?} is not public");
            for neighbour in [below, above].into_iter().flatten() {
                let [a, b, c, d] = neighbour;
                assert!(is_public_ip(&v4(a, b, c, d)), "{neighbour:?} is public");
            }
        }
    }

    #[test]
    fn multicast_and_everything_above_it_is_not_public_and_223_is() {
        assert!(is_public_ip(&v4(223, 255, 255, 255)));
        assert!(!is_public_ip(&v4(224, 0, 0, 0)));
        assert!(!is_public_ip(&v4(239, 255, 255, 255)));
        assert!(!is_public_ip(&v4(255, 255, 255, 255)));
    }

    #[test]
    fn ordinary_public_ipv4_addresses_are_public() {
        for a in [v4(1, 1, 1, 77), v4(8, 8, 8, 9), v4(100, 0, 0, 1), v4(192, 0, 3, 1)] {
            assert!(is_public_ip(&a), "{a} is public");
        }
    }

    #[test]
    fn every_non_public_ipv6_range_is_not_public_at_both_edges_and_its_neighbours_are() {
        let not_public = [
            "::", "::1", "fc00::", "fdff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", "fe80::",
            "febf:ffff:ffff:ffff:ffff:ffff:ffff:ffff", "ff00::", "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
            "2001:db8::", "2001:db8:ffff:ffff:ffff:ffff:ffff:ffff",
        ];
        for a in not_public {
            assert!(!is_public_ip(&a.parse().unwrap()), "{a} is not public");
        }
        let public = [
            "::2", "fbff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", "fe00::", "fec0::",
            "feff:ffff::1", "2001:db7:ffff:ffff:ffff:ffff:ffff:ffff", "2001:db9::",
        ];
        for a in public {
            assert!(is_public_ip(&a.parse().unwrap()), "{a} is public");
        }
    }

    #[test]
    fn an_ipv4_address_written_as_ipv6_is_judged_as_ipv4() {
        assert!(!is_public_ip(&"::ffff:192.168.1.1".parse().unwrap()));
        assert!(!is_public_ip(&"::ffff:127.0.0.1".parse().unwrap()));
        assert!(is_public_ip(&"::ffff:8.8.8.9".parse().unwrap()));
    }

    #[test]
    fn the_lan_picker_is_unchanged_by_the_public_check() {
        // 100.64/10 is not public, yet it is still not a "private LAN" address for the picker.
        assert!(!is_public_ip(&v4(100, 64, 0, 1)));
        assert!(!is_private_lan_ip(&v4(100, 64, 0, 1)));
        assert!(!is_public_ip(&v4(10, 0, 0, 1)) && is_private_lan_ip(&v4(10, 0, 0, 1)));
    }
}
