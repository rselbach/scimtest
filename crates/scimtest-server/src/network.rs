use axum::{
    extract::Request,
    http::{HeaderMap, uri::Authority},
};
use ipnet::IpNet;
use std::{
    collections::BTreeMap,
    net::{IpAddr, Ipv6Addr, SocketAddr},
};

pub(crate) fn hostname(value: &str) -> String {
    let value = value.trim().to_lowercase();
    let host = if let Some(rest) = value.strip_prefix('[') {
        rest.split_once("]:")
            .filter(|(host, port)| !host.contains(['[', ']']) && !port.contains([':', '[', ']']))
            .map_or(value.as_str(), |(host, _)| host)
    } else if value.matches(':').count() == 1 && !value.contains(['[', ']']) {
        value
            .split_once(':')
            .map_or(value.as_str(), |(host, _)| host)
    } else {
        &value
    };
    let host = host.trim_matches(['[', ']']);
    host.strip_suffix('.').unwrap_or(host).into()
}

pub(crate) fn same_host(a: &str, b: &str) -> bool {
    hostname(a) == hostname(b)
}

pub(crate) fn request_host(request: &Request) -> &str {
    let mut hosts = request.headers().get_all("host").iter();
    match (hosts.next(), hosts.next()) {
        (Some(host), None) => host.to_str().unwrap_or(""),
        (None, None) => request.uri().authority().map_or("", Authority::as_str),
        _ => "",
    }
}

pub(crate) fn host_allowed(
    host: &str,
    configured: &str,
    peer: SocketAddr,
    behind_proxy: bool,
) -> bool {
    let Ok(authority) = host.parse::<Authority>() else {
        return false;
    };
    if host.contains('@')
        || (authority.host() != host && authority.port().is_none())
        || (authority.host().starts_with('[') && hostname(host).parse::<Ipv6Addr>().is_err())
    {
        return false;
    }
    if is_loopback_host(host) {
        return !behind_proxy && is_loopback_peer(peer);
    }
    same_host(host, configured)
}

pub(crate) fn is_loopback_peer(peer: SocketAddr) -> bool {
    canonical_ip(peer.ip()).is_loopback()
}

pub(crate) fn is_loopback_host(host: &str) -> bool {
    let host = hostname(host);
    host == "localhost"
        || host
            .parse::<IpAddr>()
            .is_ok_and(|ip| canonical_ip(ip).is_loopback())
}

fn canonical_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(ip) => ip.to_ipv4_mapped().map_or(IpAddr::V6(ip), IpAddr::V4),
        ip => ip,
    }
}

pub(crate) fn enrollment_ip(value: &str) -> String {
    match value.trim().parse::<IpAddr>().map(canonical_ip) {
        Ok(IpAddr::V4(ip)) => ip.to_string(),
        Ok(IpAddr::V6(ip)) => format!("{}/48", Ipv6Addr::from(u128::from(ip) & (u128::MAX << 80))),
        Err(_) => value.trim().to_lowercase(),
    }
}

pub(crate) fn client_ip(
    peer: SocketAddr,
    headers: &HeaderMap,
    behind: bool,
    trusted: &[IpNet],
) -> String {
    let remote = canonical_ip(peer.ip());
    if !behind || !trusted.iter().any(|net| net.contains(&remote)) {
        return remote.to_string();
    }
    let all: Vec<_> = headers
        .get_all("x-forwarded-for")
        .iter()
        .flat_map(|value| value.as_bytes().split(|byte| *byte == b','))
        .collect();
    for entry in all.into_iter().rev() {
        let Ok(entry) = std::str::from_utf8(entry) else {
            return remote.to_string();
        };
        let entry = entry.trim();
        if entry.is_empty() {
            continue;
        }
        let Ok(ip) = entry.parse::<IpAddr>() else {
            return remote.to_string();
        };
        if !trusted.iter().any(|net| net.contains(&canonical_ip(ip))) {
            return entry.into();
        }
    }
    remote.to_string()
}

pub(crate) fn scheme(
    peer: SocketAddr,
    headers: &HeaderMap,
    behind: bool,
    trusted: &[IpNet],
) -> String {
    if behind
        && trusted
            .iter()
            .any(|net| net.contains(&canonical_ip(peer.ip())))
        && let Some(value) = headers
            .get("x-forwarded-proto")
            .and_then(|value| value.to_str().ok())
            .filter(|value| !value.is_empty())
    {
        return value.into();
    }
    "http".into()
}

pub(crate) fn remove_hop_headers(headers: &mut HeaderMap) {
    let dynamic: Vec<_> = headers
        .get_all("connection")
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(',').map(str::trim))
        .map(str::to_owned)
        .collect();
    for name in dynamic {
        headers.remove(name.as_str());
    }
    for name in [
        "connection",
        "keep-alive",
        "proxy-authenticate",
        "proxy-authorization",
        "te",
        "trailer",
        "transfer-encoding",
        "upgrade",
    ] {
        headers.remove(name);
    }
}

pub(crate) fn wire_headers(headers: &HeaderMap) -> BTreeMap<String, Vec<String>> {
    let mut result = BTreeMap::new();
    for name in headers.keys() {
        let mut upper = true;
        let canonical: String = name
            .as_str()
            .chars()
            .map(|ch| {
                let result = if upper { ch.to_ascii_uppercase() } else { ch };
                upper = ch == '-';
                result
            })
            .collect();
        result.insert(
            canonical,
            headers
                .get_all(name)
                .iter()
                .map(|value| String::from_utf8_lossy(value.as_bytes()).into())
                .collect(),
        );
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ambiguous_host_headers_do_not_fall_back_to_the_uri() {
        let request = Request::builder()
            .uri("https://admin.greendale.test/dashboard")
            .header("host", "admin.greendale.test")
            .header("host", "public.greendale.test")
            .body(axum::body::Body::empty())
            .unwrap();
        assert_eq!(request_host(&request), "");
    }

    #[test]
    fn loopback_hosts_require_a_direct_loopback_peer() {
        let local = "127.0.0.1:7000".parse().unwrap();
        let mapped = "[::ffff:127.0.0.1]:7000".parse().unwrap();
        let remote = "192.0.2.42:7000".parse().unwrap();
        let configured = "admin.greendale.test";
        for host in [
            "127.0.0.1",
            "localhost:7000",
            "[::1]",
            "[::ffff:127.0.0.1]:7000",
        ] {
            assert!(host_allowed(host, configured, local, false));
            assert!(host_allowed(host, configured, mapped, false));
            assert!(!host_allowed(host, configured, remote, false));
            assert!(!host_allowed(host, configured, local, true));
            assert!(!host_allowed(host, host, remote, false));
        }
        assert!(host_allowed(configured, configured, remote, true));
        for host in [
            "",
            "[admin.greendale.test]",
            "admin.greendale.test:invalid",
            "localhost:65536",
            "localhost:7000@admin.greendale.test",
        ] {
            assert!(!host_allowed(host, configured, local, false));
        }
    }
}
