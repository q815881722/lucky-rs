//! 网络工具：端口解析、CIDR 匹配、客户端 IP 识别、网卡枚举。
use ipnet::IpNet;
use once_cell::sync::OnceCell;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};

pub fn parse_ports(s: &str) -> Vec<u16> {
    let mut out = Vec::with_capacity(16);
    for part in s.split(',') {
        let part = part.trim();
        if part.is_empty() {
            continue;
        }
        if let Some((a, b)) = part.split_once('-') {
            if let (Ok(a), Ok(b)) = (a.trim().parse::<u16>(), b.trim().parse::<u16>()) {
                if a > 0 && b >= a {
                    for p in a..=b {
                        out.push(p);
                    }
                }
            }
        } else if let Ok(p) = part.parse::<u16>() {
            if p > 0 {
                out.push(p);
            }
        }
    }
    out
}

pub fn parse_cidrs(list: &[String]) -> Vec<IpNet> {
    list.iter()
        .filter_map(|s| s.trim().parse::<IpNet>().ok())
        .collect()
}

/// 带缓存的 CIDR 解析：反代每条请求都会用到黑白名单，
/// 之前每请求都重新解析一遍字符串，是热路径上最明显的一处浪费。
pub fn parse_cidrs_cached(list: &[String]) -> Vec<IpNet> {
    use dashmap::DashMap;
    use std::sync::OnceLock;
    static CACHE: OnceLock<DashMap<String, Vec<IpNet>>> = OnceLock::new();
    if list.is_empty() {
        return Vec::new();
    }
    let key = list.join(",");
    let cache = CACHE.get_or_init(DashMap::new);
    if let Some(v) = cache.get(&key) {
        return v.clone();
    }
    let parsed = parse_cidrs(list);
    if cache.len() < 256 {
        cache.insert(key, parsed.clone());
    }
    parsed
}

pub fn ip_hit(ip: IpAddr, list: &[IpNet]) -> bool {
    list.iter().any(|n| n.contains(&ip))
}

/// 计算真实客户端 IP：仅在可信代理链上采信 X-Forwarded-For 等头。
pub fn client_ip(
    remote: IpAddr,
    headers: &[(String, String)],
    trust: &[IpNet],
    header_names: &[String],
) -> IpAddr {
    if !ip_hit(remote, trust) {
        return remote;
    }
    for name in header_names {
        for (k, v) in headers {
            if k.eq_ignore_ascii_case(name) {
                if let Some(first) = v.split(',').next() {
                    if let Ok(ip) = first.trim().parse::<IpAddr>() {
                        return ip;
                    }
                }
            }
        }
    }
    remote
}

static LOCAL_NETS: OnceCell<Vec<IpNet>> = OnceCell::new();

pub fn is_local_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4 == Ipv4Addr::UNSPECIFIED
        }
        IpAddr::V6(v6) => v6.is_loopback() || v6.is_unique_local() || v6.is_unicast_link_local(),
    }
}

pub fn local_nets() -> &'static Vec<IpNet> {
    LOCAL_NETS.get_or_init(|| {
        let nets = vec![
            "127.0.0.0/8".parse().unwrap(),
            "10.0.0.0/8".parse().unwrap(),
            "172.16.0.0/12".parse().unwrap(),
            "192.168.0.0/16".parse().unwrap(),
            "169.254.0.0/16".parse().unwrap(),
            "::1/128".parse().unwrap(),
            "fc00::/7".parse().unwrap(),
            "fe80::/10".parse().unwrap(),
        ];
        nets
    })
}

#[allow(dead_code)]
pub fn is_private_net(ip: IpAddr) -> bool {
    ip_hit(ip, local_nets()) || is_local_ip(ip)
}

/// 从网卡上获取匹配正则的第一个 IP 字符串。
pub fn ip_from_iface(kind: &str, iface: &str, regex: &str) -> Option<String> {
    static CACHE: once_cell::sync::Lazy<dashmap::DashMap<String, Option<regex::Regex>>> =
        once_cell::sync::Lazy::new(dashmap::DashMap::new);
    let re = if regex.is_empty() {
        None
    } else if let Some(v) = CACHE.get(regex) {
        v.clone()
    } else {
        let c = regex::Regex::new(regex).ok();
        CACHE.insert(regex.to_string(), c.clone());
        c
    };
    let ifs = if_addrs::get_if_addrs().ok()?;
    for i in ifs {
        if !iface.is_empty() && i.name != iface {
            continue;
        }
        let ip = i.addr.ip();
        let ok = match kind {
            "ipv4" | "IPv4" | "4" => ip.is_ipv4(),
            "ipv6" | "IPv6" | "6" => ip.is_ipv6(),
            _ => true,
        };
        if !ok {
            continue;
        }
        let s = ip.to_string();
        if re.as_ref().map_or(true, |r| r.is_match(&s)) {
            return Some(s);
        }
    }
    None
}

pub fn net_interfaces() -> (Vec<String>, Vec<String>) {
    let mut v4 = Vec::new();
    let mut v6 = Vec::new();
    if let Ok(ifs) = if_addrs::get_if_addrs() {
        for i in ifs {
            let ip = i.addr.ip();
            let s = format!("{}/{}", i.name, ip);
            if ip.is_ipv4() {
                v4.push(s);
            } else {
                v6.push(s);
            }
        }
    }
    (v4, v6)
}

pub fn broadcast_ips() -> Vec<IpAddr> {
    let mut out = vec![IpAddr::V4(Ipv4Addr::BROADCAST)];
    if let Ok(ifs) = if_addrs::get_if_addrs() {
        for i in ifs {
            if let IpAddr::V4(v4) = i.addr.ip() {
                if let if_addrs::IfAddr::V4(a) = i.addr {
                    if let Some(b) = a.broadcast {
                        out.push(IpAddr::V4(b));
                    }
                    if !v4.is_loopback() {
                        let b = Ipv4Addr::new(
                            v4.octets()[0] | !a.netmask.octets()[0],
                            v4.octets()[1] | !a.netmask.octets()[1],
                            v4.octets()[2] | !a.netmask.octets()[2],
                            v4.octets()[3] | !a.netmask.octets()[3],
                        );
                        out.push(IpAddr::V4(b));
                    }
                }
            }
        }
    }
    out.sort();
    out.dedup();
    out
}

pub fn bind_socket(addr: SocketAddr, reuse_port: bool) -> std::io::Result<socket2::Socket> {
    let domain = if addr.is_ipv4() {
        socket2::Domain::IPV4
    } else {
        socket2::Domain::IPV6
    };
    let sock = socket2::Socket::new(domain, socket2::Type::STREAM, Some(socket2::Protocol::TCP))?;
    sock.set_reuse_address(true)?;
    #[cfg(unix)]
    if reuse_port {
        sock.set_reuse_port(true)?;
    }
    sock.set_nonblocking(true)?;
    sock.bind(&addr.into())?;
    sock.listen(32768)?;
    Ok(sock)
}

pub fn tune_tcp(stream: &std::net::TcpStream) {
    let _ = stream.set_nodelay(true);
    #[cfg(unix)]
    {
        use std::os::fd::AsRawFd;
        let fd = stream.as_raw_fd();
        let buf: i32 = 256 * 1024;
        unsafe {
            libc::setsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_RCVBUF,
                &buf as *const _ as *const libc::c_void,
                std::mem::size_of::<i32>() as libc::socklen_t,
            );
            libc::setsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_SNDBUF,
                &buf as *const _ as *const libc::c_void,
                std::mem::size_of::<i32>() as libc::socklen_t,
            );
        }
    }
}
