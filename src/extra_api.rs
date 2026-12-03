//! 扩展管理 API：全量配置读写、存储管理、备份恢复、更新检查、服务灯板、快速开始。
//! 新管理界面主要依赖这一组接口，原版前端的专用接口保持不变。
use crate::config::{AppState, ProgramConfig, VERSION};
use bytes::Bytes;
use chrono::Local;
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::{Request, Response};
use serde_json::{json, Value};
use std::io;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;

type RBody = http_body_util::combinators::BoxBody<Bytes, io::Error>;

fn reply(v: Value) -> Response<RBody> {
    Response::builder()
        .status(200)
        .header("content-type", "application/json; charset=utf-8")
        .body(
            Full::<Bytes>::new(Bytes::from(serde_json::to_vec(&v).unwrap_or_default()))
                .map_err(|e| match e {})
                .boxed(),
        )
        .unwrap()
}
fn ok() -> Response<RBody> { reply(json!({"ret":0})) }
fn err(msg: &str) -> Response<RBody> { reply(json!({"ret":1,"msg":msg})) }

async fn raw_body(req: Request<Incoming>) -> Result<Bytes, String> {
    req.into_body()
        .collect()
        .await
        .map(|b| b.to_bytes())
        .map_err(|e| e.to_string())
}

/// 递归合并 JSON 对象；数组与非对象直接替换。
fn merge(base: &mut Value, patch: &Value) {
    match (base, patch) {
        (Value::Object(b), Value::Object(p)) => {
            for (k, v) in p {
                match b.get_mut(k) {
                    Some(slot) if slot.is_object() && v.is_object() => merge(slot, v),
                    Some(slot) => *slot = v.clone(),
                    None => { b.insert(k.clone(), v.clone()); }
                }
            }
        }
        (b, p) => *b = p.clone(),
    }
}

/// 敏感字段脱敏，避免管理界面把管理员密码明文回显。
fn mask(v: &mut Value) {
    if let Some(b) = v.get_mut("BaseConfigure") {
        if let Some(p) = b.get_mut("AdminPassword") {
            if p.as_str().map(|s| !s.is_empty()).unwrap_or(false) {
                *p = json!("******");
            }
        }
    }
}

fn rss() -> u64 {
    std::fs::read_to_string("/proc/self/statm")
        .ok()
        .and_then(|s| s.split_whitespace().nth(1).and_then(|v| v.parse::<u64>().ok()))
        .map(|pages| pages * 4096)
        .unwrap_or(0)
}

fn mem_info() -> (u64, u64) {
    let (mut total, mut avail) = (0u64, 0u64);
    if let Ok(t) = std::fs::read_to_string("/proc/meminfo") {
        for l in t.lines() {
            let kb = |s: &str| {
                s.split_whitespace()
                    .nth(1)
                    .and_then(|v| v.parse::<u64>().ok())
                    .unwrap_or(0)
                    * 1024
            };
            if l.starts_with("MemTotal:") { total = kb(l); }
            else if l.starts_with("MemAvailable:") { avail = kb(l); }
        }
    }
    (total, avail)
}

fn load_avg() -> Vec<f64> {
    std::fs::read_to_string("/proc/loadavg")
        .unwrap_or_default()
        .split_whitespace()
        .take(3)
        .filter_map(|v| v.parse().ok())
        .collect()
}

fn stats(state: &Arc<AppState>) -> Value {
    let (mem_total, mem_avail) = mem_info();
    json!({
        "tcp": state.tcp_conns.load(Ordering::Relaxed),
        "udp": state.udp_sessions.load(Ordering::Relaxed),
        "requests": state.http_requests.load(Ordering::Relaxed),
        "bytesIn": state.bytes_in.load(Ordering::Relaxed),
        "bytesOut": state.bytes_out.load(Ordering::Relaxed),
        "rss": rss(),
        "memTotal": mem_total,
        "memAvail": mem_avail,
        "uptime": state.start.elapsed().as_secs(),
        "cores": std::thread::available_parallelism().map(|n| n.get()).unwrap_or(1),
        "load": load_avg()
    })
}

/// GET /api/modules —— 全量配置 + 运行状态，供新管理界面一次性拉取。
pub fn modules_get(state: &Arc<AppState>) -> Response<RBody> {
    let cfg = state.config();
    let mut v = serde_json::to_value(&**cfg).unwrap_or_else(|_| json!({}));
    mask(&mut v);
    reply(json!({
        "ret": 0,
        "config": v,
        "version": VERSION, "build": crate::config::build_info(),
        "os": std::env::consts::OS,
        "arch": std::env::consts::ARCH,
        "stats": stats(state)
    }))
}

/// POST /api/modules —— 局部或全量配置补丁，校验后原子写回配置文件。
pub async fn modules_post(req: Request<Incoming>, state: Arc<AppState>) -> Response<RBody> {
    let bytes = match raw_body(req).await { Ok(b) => b, Err(e) => return err(&e) };
    let mut patch: Value = match serde_json::from_slice(&bytes) {
        Ok(v) => v,
        Err(e) => return err(&format!("JSON 解析失败: {e}")),
    };
    if let Some(c) = patch.get("config").cloned() { patch = c; }
    let old_pw = state.config().BaseConfigure.AdminPassword.clone();
    let mut base = serde_json::to_value(&**state.config()).unwrap_or_else(|_| json!({}));
    merge(&mut base, &patch);
    if let Some(b) = base.get_mut("BaseConfigure") {
        if b.get("AdminPassword").and_then(|v| v.as_str()) == Some("******") {
            b["AdminPassword"] = json!(old_pw);
        }
    }
    let merged: ProgramConfig = match serde_json::from_value(base) {
        Ok(c) => c,
        Err(e) => return err(&format!("配置校验失败: {e}")),
    };
    match state.update(|c| *c = merged) { Ok(_) => ok(), Err(e) => err(&e) }
}

#[cfg(target_os = "linux")]
fn fs_usage(path: &str) -> (u64, u64, u64) {
    use std::ffi::CString;
    let c = match CString::new(path) { Ok(c) => c, Err(_) => return (0, 0, 0) };
    let mut st: libc::statvfs = unsafe { std::mem::zeroed() };
    if unsafe { libc::statvfs(c.as_ptr(), &mut st) } != 0 { return (0, 0, 0); }
    let bs = st.f_frsize as u64;
    (st.f_blocks as u64 * bs, st.f_bfree as u64 * bs, st.f_bavail as u64 * bs)
}
#[cfg(not(target_os = "linux"))]
fn fs_usage(_path: &str) -> (u64, u64, u64) { (0, 0, 0) }

/// GET /api/storage —— 挂载点用量、内存、负载、CPU 核数。
pub fn storage(state: &Arc<AppState>) -> Response<RBody> {
    let skip = ["proc", "sysfs", "tmpfs", "devpts", "cgroup", "cgroup2", "securityfs",
        "pstore", "bpf", "debugfs", "tracefs", "hugetlbfs", "mqueue", "fusectl",
        "configfs", "nsfs", "autofs", "binfmt_misc"];
    let mut list: Vec<Value> = Vec::new();
    if let Ok(txt) = std::fs::read_to_string("/proc/mounts") {
        for line in txt.lines() {
            let f: Vec<&str> = line.split_whitespace().collect();
            if f.len() < 3 { continue; }
            let (dev, mp, fs) = (f[0], f[1], f[2]);
            if skip.contains(&fs) { continue; }
            if !dev.starts_with("/dev/") && mp != "/" { continue; }
            if list.iter().any(|x| x["mount"].as_str() == Some(mp)) { continue; }
            let (total, free, avail) = fs_usage(mp);
            list.push(json!({
                "device": dev, "mount": mp, "fstype": fs,
                "total": total, "free": free, "avail": avail,
                "used": total.saturating_sub(free),
                "percent": if total > 0 { (total.saturating_sub(free)) * 100 / total } else { 0 }
            }));
        }
    }
    let (mem_total, mem_avail) = mem_info();
    reply(json!({
        "ret": 0, "list": list,
        "memory": {"total": mem_total, "avail": mem_avail, "used": mem_total.saturating_sub(mem_avail)},
        "load": load_avg(),
        "cores": std::thread::available_parallelism().map(|n| n.get()).unwrap_or(1),
        "rss": rss(),
        "uptime": state.start.elapsed().as_secs()
    }))
}

fn first_port(s: &str) -> u16 {
    s.split(|c| c == ',' || c == '-')
        .filter_map(|x| x.trim().parse::<u16>().ok())
        .next()
        .unwrap_or(0)
}

fn item(name: &str, kind: &str, ip: &str, port: u16, enable: bool) -> Value {
    json!({"name": name, "kind": kind, "ip": ip, "port": port, "enable": enable, "online": false})
}

/// GET /api/lightpanel —— 所有服务的监听状态灯板（真实 TCP 探测）。
pub fn lightpanel(state: &Arc<AppState>) -> Response<RBody> {
    let cfg = state.config();
    let mut list: Vec<Value> = Vec::new();
    list.push(item("管理后台", "admin", "0.0.0.0", cfg.BaseConfigure.AdminWebListenPort, true));
    for r in &cfg.PortForwardsRuleList {
        list.push(item(&r.Name, "portforward", &r.ListenAddress, first_port(&r.ListenPorts), r.Enable));
    }
    for r in &cfg.ReverseProxyRuleList {
        list.push(item(&r.RuleName, "reverseproxy", &r.ListenIP, r.ListenPort, r.Enable));
    }
    for r in &cfg.WebServiceList {
        list.push(item(&r.Name, "webservice", &r.ListenIP, r.ListenPort, r.Enable));
    }
    for (name, kind, ip, port, en) in [
        ("WebDAV", "webdav", cfg.WebDAVConfigure.ListenIP.as_str(), cfg.WebDAVConfigure.ListenPort, cfg.WebDAVConfigure.Enable),
        ("FTP", "ftp", cfg.FTPConfigure.ListenIP.as_str(), cfg.FTPConfigure.ListenPort, cfg.FTPConfigure.Enable),
        ("文件浏览器", "filebrowser", cfg.FileBrowserConfigure.ListenIP.as_str(), cfg.FileBrowserConfigure.ListenPort, cfg.FileBrowserConfigure.Enable),
        ("DLNA", "dlna", cfg.DLNAConfigure.ListenIP.as_str(), cfg.DLNAConfigure.ListenPort, cfg.DLNAConfigure.Enable),
        ("Web 终端", "terminal", "0.0.0.0", cfg.TerminalConfigure.ListenPort, cfg.TerminalConfigure.Enable),
    ] {
        list.push(item(name, kind, ip, port, en));
    }
    for v in list.iter_mut() {
        let port = v["port"].as_u64().unwrap_or(0) as u16;
        let ip = v["ip"].as_str().unwrap_or("0.0.0.0");
        let host = if ip.is_empty() || ip == "0.0.0.0" || ip == "::" { "127.0.0.1" } else { ip };
        let on = if v["enable"].as_bool().unwrap_or(false) && port > 0 {
            if let Ok(a) = format!("{host}:{port}").parse::<std::net::SocketAddr>() {
                std::net::TcpStream::connect_timeout(&a, Duration::from_millis(80)).is_ok()
            } else { false }
        } else { false };
        v["online"] = json!(on);
    }
    reply(json!({"ret":0,"list":list}))
}

/// GET /api/quickstart —— 快速开始向导完成度。
pub fn quickstart(state: &Arc<AppState>) -> Response<RBody> {
    let c = state.config();
    let step = |key: &str, title: &str, done: bool| {
        json!({"key":key,"title":title,"done":done})
    };
    let pw_changed = c.BaseConfigure.AdminAccount != "666" || c.BaseConfigure.AdminPassword != "666";
    let steps = vec![
        step("password", "修改默认管理员密码", pw_changed),
        step("portforward", "添加一条端口转发规则", !c.PortForwardsRuleList.is_empty()),
        step("reverseproxy", "配置反向代理或 Web 服务", !c.ReverseProxyRuleList.is_empty() || !c.WebServiceList.is_empty()),
        step("ddns", "配置 DDNS 动态域名", !c.DDNSTaskList.is_empty()),
        step("ssl", "导入或签发 SSL 证书", !c.SSLCertficateList.is_empty() || !c.ACMETaskList.is_empty()),
        step("files", "启用文件服务（WebDAV / FTP / 文件浏览器）", c.WebDAVConfigure.Enable || c.FTPConfigure.Enable || c.FileBrowserConfigure.Enable),
        step("security", "启用 WAF 或黑白名单", c.WAFConfigure.Enable || !c.WhiteListConfigure.WhiteList.is_empty() || !c.BlackListConfigure.BlackList.is_empty()),
        step("backup", "导出一份配置备份", true),
    ];
    let done = steps.iter().filter(|s| s["done"].as_bool().unwrap_or(false)).count();
    reply(json!({"ret":0,"steps":steps,"done":done,"total":steps.len()}))
}

/// GET /api/backup —— 导出配置为 JSON 文本（管理员密码脱敏）。
pub fn backup(state: &Arc<AppState>) -> Response<RBody> {
    let mut v = serde_json::to_value(&**state.config()).unwrap_or_else(|_| json!({}));
    mask(&mut v);
    let text = serde_json::to_string_pretty(&v).unwrap_or_default();
    reply(json!({
        "ret": 0,
        "content": text,
        "size": text.len(),
        "filename": format!("lucky-rs-backup-{}.json", Local::now().format("%Y%m%d-%H%M%S"))
    }))
}

/// POST /api/restore —— 严格校验后导入配置。
pub async fn restore(req: Request<Incoming>, state: Arc<AppState>) -> Response<RBody> {
    restore_impl(req, state, false).await
}

/// POST /api/restoreconfigureconfirm —— 兼容原版前端的确认接口：
/// 带完整配置时执行恢复；仅确认标记时不做任何变更，避免误清空。
pub async fn restore_confirm(req: Request<Incoming>, state: Arc<AppState>) -> Response<RBody> {
    restore_impl(req, state, true).await
}

async fn restore_impl(req: Request<Incoming>, state: Arc<AppState>, noop_ok: bool) -> Response<RBody> {
    let bytes = match raw_body(req).await { Ok(b) => b, Err(e) => return err(&e) };
    let envelope: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    let inner = envelope.get("content")
        .or_else(|| envelope.get("configure"))
        .and_then(|x| x.as_str())
        .map(|s| serde_json::from_str::<Value>(s).unwrap_or(Value::Null))
        .unwrap_or_else(|| envelope.clone());
    let valid = inner.as_object().map(|m| m.contains_key("BaseConfigure") && m.len() >= 5).unwrap_or(false);
    if !valid {
        return if noop_ok {
            reply(json!({"ret":0,"msg":"已确认，未提供完整配置，当前配置保持不变"}))
        } else {
            err("配置缺少 BaseConfigure 等必要字段，已拒绝恢复以防误清空")
        };
    }
    let mut cfg: ProgramConfig = match serde_json::from_value(inner) {
        Ok(c) => c,
        Err(e) => return err(&format!("配置解析失败: {e}")),
    };
    // 备份中的密码占位符恢复为当前密码，避免明文写入配置文件
    if cfg.BaseConfigure.AdminPassword == "******" {
        cfg.BaseConfigure.AdminPassword = state.config().BaseConfigure.AdminPassword.clone();
    }
    match state.update(|c| *c = cfg) { Ok(_) => ok(), Err(e) => err(&e) }
}

/// GET /api/update —— 版本信息（离线安全，不发起外部请求）。
pub fn update() -> Response<RBody> {
    reply(json!({
        "ret": 0, "version": VERSION, "latest": VERSION, "hasUpdate": false,
        "msg": "当前为纯 Rust 重构版，更新请重新构建源码",
        "os": std::env::consts::OS, "arch": std::env::consts::ARCH
    }))
}

/// GET /api/lucky —— 兼容原版前端的未登录信息接口。
pub fn lucky(state: &Arc<AppState>) -> Response<RBody> {
    reply(json!({
        "ret": 0, "version": VERSION,
        "os": std::env::consts::OS, "arch": std::env::consts::ARCH,
        "uptime": state.start.elapsed().as_secs()
    }))
}
