//! Wake-on-LAN：构造魔术包并向局域网广播。
use crate::config::WOLDevice;
use crate::netutil::broadcast_ips;
use std::net::{IpAddr, SocketAddr, UdpSocket};

pub fn magic_packet(mac: &str) -> Result<Vec<u8>, String> {
    let normalized: Vec<u8> = mac
        .split(|c| c == ':' || c == '-' || c == ' ')
        .filter(|s| !s.is_empty())
        .map(|s| u8::from_str_radix(s, 16).map_err(|_| format!("MAC 格式错误: {mac}")))
        .collect::<Result<_, _>>()?;
    if normalized.len() != 6 {
        return Err(format!("MAC 必须为 6 字节: {mac}"));
    }
    let mut pkt = Vec::with_capacity(102);
    pkt.extend_from_slice(&[0xff; 6]);
    for _ in 0..16 {
        pkt.extend_from_slice(&normalized);
    }
    Ok(pkt)
}

pub fn wake_device(device: &WOLDevice) -> Result<usize, String> {
    let mut packets = Vec::with_capacity(device.MacList.len());
    for mac in &device.MacList {
        packets.push(magic_packet(mac)?);
    }
    if packets.is_empty() {
        return Err("未配置 MAC 地址".into());
    }
    let port = if device.Port == 0 { 9 } else { device.Port };
    let targets: Vec<IpAddr> = if device.BroadcastIPs.is_empty() {
        broadcast_ips()
    } else {
        device
            .BroadcastIPs
            .iter()
            .filter_map(|s| s.parse().ok())
            .collect()
    };
    let sock = UdpSocket::bind("0.0.0.0:0").map_err(|e| e.to_string())?;
    sock.set_broadcast(true).map_err(|e| e.to_string())?;
    let mut sent = 0;
    let repeat = device.Repeat.max(1).min(16);
    for ip in targets {
        let addr = SocketAddr::new(ip, port);
        for pkt in &packets {
            for _ in 0..repeat {
                if sock.send_to(pkt, addr).is_ok() {
                    sent += 1;
                }
            }
        }
    }
    if sent == 0 {
        return Err("没有可用的广播地址".into());
    }
    Ok(sent)
}
