//! 网络工具：Ping / DNS 解析 / TCP 端口探测 / HTTP 探测 / 本机网卡与出口 IP。
use serde_json::{json, Value};
use std::time::{Duration, Instant};

fn now_ms(d: Duration) -> u64 { d.as_millis() as u64 }

/// kind: ping | dns | tcp | http | interfaces
pub async fn run(kind: &str, target: &str, port: u16, count: u32) -> Value {
    let t0 = Instant::now();
    let out = match kind {
        "ping" => ping(target, count.clamp(1, 10)).await,
        "dns" => dns(target, port).await,
        "tcp" => tcp(target, port).await,
        "http" => http(target).await,
        "interfaces" | "myip" => interfaces().await,
        _ => json!({"ok":false,"output":"未知工具类型"}),
    };
    let mut v = out;
    if let Value::Object(ref mut m) = v {
        m.insert("kind".into(), json!(kind));
        m.insert("target".into(), json!(target));
        m.insert("elapsedMs".into(), json!(now_ms(t0.elapsed())));
    }
    json!({"ret":0,"data":v})
}

async fn ping(host: &str, count: u32) -> Value {
    if host.is_empty() { return json!({"ok":false,"output":"请输入主机地址"}); }
    let c = count.to_string();
    // 参数是平台相关的：此前写死 Linux 语法，Windows / 精简容器下直接失败
    let mut cmd = tokio::process::Command::new("ping");
    #[cfg(windows)]
    {
        cmd.args(["-n", &c, "-w", "1000", host]);
    }
    #[cfg(not(windows))]
    {
        cmd.args(["-c", &c, "-W", "1", "-n", host]);
    }
    let out = cmd.output().await;
    match out {
        Ok(o) => {
            let text = format!("{}{}", String::from_utf8_lossy(&o.stdout), String::from_utf8_lossy(&o.stderr));
            let loss = text.split("packet loss").next().unwrap_or("")
                .split(',').last().unwrap_or("").trim().to_string();
            let times: Vec<&str> = text.lines().filter(|l| l.contains("time="))
                .filter_map(|l| l.split("time=").nth(1).and_then(|s| s.split(' ').next()))
                .collect();
            let avg = if times.is_empty() { "-".into() } else {
                let vals: Vec<f64> = times.iter().filter_map(|s| s.parse::<f64>().ok()).collect();
                if vals.is_empty() { "-".into() } else { format!("{:.2} ms", vals.iter().sum::<f64>() / vals.len() as f64) }
            };
            json!({"ok":o.status.success(),"output":text.trim().to_string(),"loss":loss,"avg":avg,"received":times.len()})
        }
        Err(e) => json!({"ok":false,"output":format!("无法执行 ping：{e}")}),
    }
}

async fn dns(host: &str, port: u16) -> Value {
    if host.is_empty() { return json!({"ok":false,"output":"请输入域名"}); }
    let p = if port == 0 { 80 } else { port };
    match tokio::time::timeout(Duration::from_secs(5), tokio::net::lookup_host((host, p))).await {
        Ok(Ok(it)) => {
            let ips: Vec<String> = it.map(|a| a.ip().to_string()).collect();
            let ok = !ips.is_empty();
            json!({"ok":ok,"ips":ips,"output":if ok { format!("解析到 {} 个地址", ips.len()) } else { "无解析结果".into() }})
        }
        Ok(Err(e)) => json!({"ok":false,"output":format!("解析失败：{e}")}),
        Err(_) => json!({"ok":false,"output":"解析超时（5s）"}),
    }
}

async fn tcp(host: &str, port: u16) -> Value {
    if host.is_empty() || port == 0 { return json!({"ok":false,"output":"请输入主机与端口"}); }
    let addr = format!("{host}:{port}");
    match tokio::time::timeout(Duration::from_secs(3), tokio::net::TcpStream::connect(&addr)).await {
        Ok(Ok(_)) => json!({"ok":true,"output":format!("{addr} 端口开放，TCP 连接成功")}),
        Ok(Err(e)) => json!({"ok":false,"output":format!("{addr} 连接失败：{e}")}),
        Err(_) => json!({"ok":false,"output":format!("{addr} 连接超时（3s）")}),
    }
}

async fn http(url: &str) -> Value {
    if url.is_empty() { return json!({"ok":false,"output":"请输入 URL"}); }
    let u = if url.starts_with("http://") || url.starts_with("https://") { url.to_string() } else { format!("http://{url}") };
    let client = reqwest::Client::builder().timeout(Duration::from_secs(8)).build().unwrap_or_default();
    let t = Instant::now();
    match client.get(&u).send().await {
        Ok(r) => {
            let status = r.status().as_u16();
            let hdr = r.headers().get("content-type").and_then(|v| v.to_str().ok()).unwrap_or("-").to_string();
            let len = r.content_length().unwrap_or(0);
            json!({"ok":r.status().is_success(),"status":status,"contentType":hdr,"size":len,
                "output":format!("HTTP {status} · {hdr} · {len} B · {} ms", t.elapsed().as_millis())})
        }
        Err(e) => json!({"ok":false,"output":format!("请求失败：{e}")}),
    }
}

async fn interfaces() -> Value {
    let list: Vec<Value> = if_addrs::get_if_addrs()
        .unwrap_or_default()
        .into_iter()
        .map(|i| json!({"name":i.name,"ip":i.ip().to_string(),"isLoopback":i.is_loopback()}))
        .collect();
    json!({"ok":true,"list":list,"output":format!("共 {} 个网络接口", list.len())})
}
