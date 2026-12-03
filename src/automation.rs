//! 自动化：cron 定时任务 + STUN 公网地址探测。
use crate::config::AppState;
use crate::extra_config::{CronTask, STUNConfigure};
use chrono::{Datelike, Local, Timelike};
use std::sync::Arc;
use std::time::Duration;

pub async fn cron_loop(state: Arc<AppState>) {
    let mut tick = tokio::time::interval(Duration::from_secs(1));
    loop {
        tick.tick().await;
        let now = Local::now();
        let stamp = now.format("%Y%m%d%H%M").to_string();
        let tasks: Vec<CronTask> = state.config().CronTaskList.iter().filter(|t| t.Enable).cloned().collect();
        for task in tasks {
            if task.LastRun == stamp { continue; }
            if !cron_match(&task.Cron, &now) { continue; }
            let st = state.clone();
            let t = task.clone();
            let s = stamp.clone();
            tokio::spawn(async move {
                st.update(|c| {
                    if let Some(x) = c.CronTaskList.iter_mut().find(|x| x.Key == t.Key) { x.LastRun = s; }
                }).ok();
                let result = run_task(&t).await;
                st.logs.push("info", format!("定时任务[{}] 执行完成: {}", t.Name, result.chars().take(160).collect::<String>()));
                st.update(|c| {
                    if let Some(x) = c.CronTaskList.iter_mut().find(|x| x.Key == t.Key) { x.LastResult = result; }
                }).ok();
            });
        }
    }
}

fn field_match(field: &str, value: u32) -> bool {
    if field == "*" { return true; }
    for part in field.split(',') {
        let part = part.trim();
        if part.is_empty() { continue; }
        if let Some((base, step)) = part.split_once('/') {
            let step = step.parse::<u32>().unwrap_or(1).max(1);
            if base == "*" && value % step == 0 { return true; }
            if let Ok(start) = base.parse::<u32>() {
                if value >= start && (value - start) % step == 0 { return true; }
            }
        } else if let Some((a, b)) = part.split_once('-') {
            if let (Ok(a), Ok(b)) = (a.parse::<u32>(), b.parse::<u32>()) {
                if value >= a && value <= b { return true; }
            }
        } else if part.parse::<u32>() == Ok(value) { return true; }
    }
    false
}

/// 常用宏（@daily 等）展开为标准 5 段表达式
fn expand_macro(expr: &str) -> Option<&'static str> {
    match expr.trim().to_ascii_lowercase().as_str() {
        "@yearly" | "@annually" => Some("0 0 1 1 *"),
        "@monthly" => Some("0 0 1 * *"),
        "@weekly" => Some("0 0 * * 0"),
        "@daily" | "@midnight" => Some("0 0 * * *"),
        "@hourly" => Some("0 * * * *"),
        _ => None,
    }
}

pub fn cron_match(expr: &str, now: &chrono::DateTime<Local>) -> bool {
    let raw = expr.trim();
    let expr = expand_macro(raw).unwrap_or(raw);
    let f: Vec<&str> = expr.split_whitespace().collect();
    // 兼容 6 段（带秒）写法：秒位必须为 0 或 * 才按分钟粒度处理
    let f: Vec<&str> = match f.len() {
        6 => {
            if !(f[0] == "0" || f[0] == "*") { return false; }
            f[1..].to_vec()
        }
        5 => f,
        _ => return false,
    };
    if !field_match(f[0], now.minute())
        || !field_match(f[1], now.hour())
        || !field_match(f[3], now.month())
    {
        return false;
    }
    // 标准 cron 语义：day 与 weekday 都受限时取「或」，只写一个时按「与」处理。
    // 此前两者恒为 AND，`0 0 1 * 1` 会变成「每月 1 号且是周一」。
    let dom_restricted = f[2] != "*";
    let dow_restricted = f[4] != "*";
    let dom_ok = field_match(f[2], now.day());
    let dow_ok = field_match(f[4], now.weekday().num_days_from_sunday());
    match (dom_restricted, dow_restricted) {
        (true, true) => dom_ok || dow_ok,
        (true, false) => dom_ok,
        (false, true) => dow_ok,
        (false, false) => true,
    }
}

pub async fn run_task(t: &CronTask) -> String {
    if t.ActionType == "http" {
        let client = reqwest::Client::builder().timeout(Duration::from_secs(t.TimeoutSec.max(3))).build().unwrap_or_default();
        let mut req = client.request(t.Method.parse().unwrap_or(reqwest::Method::GET), &t.URL);
        for h in &t.Headers {
            if let Some((k, v)) = h.split_once(':') { req = req.header(k.trim(), v.trim()); }
        }
        if !t.Body.is_empty() { req = req.body(t.Body.clone()); }
        return match req.send().await {
            Ok(r) => format!("HTTP {}", r.status()),
            Err(e) => format!("HTTP 失败: {e}"),
        };
    }
    match tokio::process::Command::new("sh").arg("-c").arg(&t.Command).output().await {
        Ok(o) => {
            let out = String::from_utf8_lossy(&o.stdout);
            let err = String::from_utf8_lossy(&o.stderr);
            format!("exit={} stdout={} stderr={}", o.status, out.chars().take(300).collect::<String>(), err.chars().take(200).collect::<String>())
        }
        Err(e) => format!("命令执行失败: {e}"),
    }
}

pub async fn stun_loop(state: Arc<AppState>) {
    let mut tick = tokio::time::interval(Duration::from_secs(30));
    loop {
        tick.tick().await;
        let cfg = state.config().STUNConfigure.clone();
        if !cfg.Enable { continue; }
        if std::env::var("LUCKY_RS_STUN_EVERY").is_ok() { /* 允许外部降低频率 */ }
        let server = if cfg.IPv4Server.is_empty() { "stun.l.google.com:19302".into() } else { cfg.IPv4Server.clone() };
        match stun_query(&server).await {
            Ok(ip) => {
                state.logs.push("info", format!("STUN 公网 IPv4: {ip}"));
                state.update(|c| { c.STUNConfigure.IPv4Server = server.clone(); }).ok();
            }
            Err(e) => state.logs.push("warn", format!("STUN 查询失败: {e}")),
        }
        if !cfg.IPv6Server.is_empty() {
            match stun_query(&cfg.IPv6Server).await {
                Ok(ip) => state.logs.push("info", format!("STUN 公网 IPv6: {ip}")),
                Err(e) => state.logs.push("warn", format!("STUN IPv6 查询失败: {e}")),
            }
        }
        let interval = cfg.Interval.max(60);
        // 通过 sleep 实现可配置间隔（tick 固定 30s 用于快速响应开关）
        tokio::time::sleep(Duration::from_secs(interval.saturating_sub(30).min(3600))).await;
    }
}

async fn stun_query(server: &str) -> Result<String, String> {
    use tokio::net::UdpSocket;
    let addr = tokio::net::lookup_host(server).await.map_err(|e| e.to_string())?.next().ok_or("DNS 解析失败")?;
    let sock = UdpSocket::bind(if addr.is_ipv4() { "0.0.0.0:0" } else { "[::]:0" }).await.map_err(|e| e.to_string())?;
    let mut req = vec![0u8; 20];
    req[0] = 0x00; req[1] = 0x01; req[2] = 0x00; req[3] = 0x08;
    req[4..8].copy_from_slice(&0x2112A442u32.to_be_bytes());
    let cookie: [u8; 12] = rand::random();
    req[8..20].copy_from_slice(&cookie);
    sock.send_to(&req, addr).await.map_err(|e| e.to_string())?;
    let mut buf = [0u8; 1500];
    let (n, _) = tokio::time::timeout(Duration::from_secs(3), sock.recv_from(&mut buf))
        .await.map_err(|_| "超时".to_string())?.map_err(|e| e.to_string())?;
    if n < 32 { return Err("响应过短".into()); }
    let mut i = 20usize;
    while i + 4 <= n {
        let typ = u16::from_be_bytes([buf[i], buf[i+1]]);
        let len = u16::from_be_bytes([buf[i+2], buf[i+3]]) as usize;
        if i + 4 + len > n { break; }
        if typ == 0x0020 && len >= 8 { // XOR-MAPPED-ADDRESS
            let family = buf[i+6];
            let port = u16::from_be_bytes([buf[i+8], buf[i+9]]) ^ 0x2112;
            if family == 0x01 {
                let ip = std::net::Ipv4Addr::new(buf[i+10]^0x21, buf[i+11]^0x12, buf[i+12]^0xA4, buf[i+13]^0x42);
                return Ok(format!("{ip}:{port}"));
            }
        }
        i += 4 + ((len + 3) / 4) * 4;
    }
    Err("响应中无 XOR-MAPPED-ADDRESS".into())
}
