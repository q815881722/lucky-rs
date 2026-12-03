//! 管理后台：与原版前端 API 兼容的零分配风格路由。
use crate::config::{
    random_key, AppState, BaseConfigure, DDNSConfigure, DDNSTask, PortForwardsConfigure,
    PortForwardsRule, ProgramConfig, ReverseProxyRule, SSLCertficate, WOLDevice, VERSION,
};
use crate::extra_config::{
    ACMETask, CronTask, DLNAConfigure, ExternalProgram, FTPConfigure, FileBrowserConfigure,
    PasskeyConfigure, SafeGroup, STUNConfigure, ThirdAuthConfigure, WAFConfigure,
    WebDAVConfigure, WebService,
};
use crate::netutil::{ip_from_iface, is_private_net, net_interfaces};
use crate::security::{self, PasskeyState};
use crate::wol;
use dashmap::DashMap;
use std::net::IpAddr;
use std::sync::OnceLock;

static PASSKEY: OnceLock<PasskeyState> = OnceLock::new();
fn passkey() -> &'static PasskeyState { PASSKEY.get_or_init(PasskeyState::default) }

fn session_of(req: &Request<Incoming>) -> String {
    req.headers().get("authorization").and_then(|v| v.to_str().ok())
        .and_then(|v| v.split('.').nth(1)).unwrap_or("anon").to_string()
}
use base64::Engine;
use bytes::Bytes;
use chrono::Local;
use hmac::{Hmac, Mac};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::header::HeaderValue;
use hyper::{Request, Response};
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto;
use include_dir::{include_dir, Dir};
use serde::de::DeserializeOwned;
use serde_json::{json, Value};
use sha2::Sha256;
use std::io;
use std::net::SocketAddr;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;

type RBody = http_body_util::combinators::BoxBody<Bytes, io::Error>;
static WEB: Dir<'static> = include_dir!("$CARGO_MANIFEST_DIR/web-dist");

fn body(status: u16, bytes: Bytes, ct: &str) -> Response<RBody> {
    Response::builder()
        .status(status)
        .header("content-type", HeaderValue::from_str(ct).unwrap())
        .header("access-control-allow-origin", "*")
        .header("cache-control", "no-store")
        .body(Full::<Bytes>::new(bytes).map_err(|e| match e {}).boxed())
        .unwrap()
}

fn json_resp(status: u16, v: Value) -> Response<RBody> {
    body(
        status,
        Bytes::from(serde_json::to_vec(&v).unwrap_or_default()),
        "application/json; charset=utf-8",
    )
}

fn ok() -> Response<RBody> {
    json_resp(200, json!({"ret": 0}))
}
fn fail(msg: &str) -> Response<RBody> {
    json_resp(200, json!({"ret": 1, "msg": msg}))
}

async fn parse_body<T: DeserializeOwned>(req: Request<Incoming>) -> Result<T, Response<RBody>> {
    let bytes = req
        .into_body()
        .collect()
        .await
        .map_err(|_| fail("请求体读取失败"))?
        .to_bytes();
    serde_json::from_slice(&bytes).map_err(|_| fail("请求解析出错"))
}

fn b64() -> base64::engine::general_purpose::GeneralPurpose {
    base64::engine::general_purpose::URL_SAFE_NO_PAD
}

fn make_token(state: &AppState, account: &str, loginkey: &str) -> String {
    let header = b64().encode(br#"{"alg":"HS256","typ":"JWT"}"#);
    let exp = Local::now().timestamp() + 86400;
    // 令牌里不写入密码，避免 localStorage 泄露即等于泄露管理员口令
    let payload = json!({"account":account,"loginkey":loginkey,"exp":exp});
    let payload = b64().encode(serde_json::to_vec(&payload).unwrap_or_default());
    let signed = format!("{header}.{payload}");
    let mut mac = Hmac::<Sha256>::new_from_slice(&state.token_secret).unwrap();
    mac.update(signed.as_bytes());
    format!("{signed}.{}", b64().encode(mac.finalize().into_bytes()))
}

/// 登录 JWT 或静态 API Token 均可访问管理接口。
fn verify_token_or_api(state: &AppState, token: &str) -> bool {
    if verify_token(state, token) { return true; }
    if token.is_empty() { return false; }
    state.config().ApiTokenList.iter().any(|t| {
        t.Enable && !t.Token.is_empty() && ct_eq(&t.Token, token) && !token_expired(&t.ExpireAt)
    })
}

/// 过期判断：按年月日数值比较，兼容 `2026-1-1` 与 `2026-01-01` 两种写法
/// （此前直接做字符串比较，`2026-1-1` 会被判成未过期）。
fn token_expired(exp: &str) -> bool {
    let exp = exp.trim();
    if exp.is_empty() {
        return false;
    }
    let mut it = exp.split('-');
    let y = it.next().and_then(|s| s.trim().parse::<i32>().ok());
    let m = it.next().and_then(|s| s.trim().parse::<u32>().ok());
    let d = it.next().and_then(|s| s.trim().parse::<u32>().ok());
    let (y, m, d) = match (y, m, d) {
        (Some(y), Some(m), Some(d)) => (y, m, d),
        _ => return false,
    };
    match chrono::NaiveDate::from_ymd_opt(y, m.clamp(1, 12), d.clamp(1, 31)) {
        Some(v) => v < Local::now().date_naive(),
        None => false,
    }
}

fn verify_token(state: &AppState, token: &str) -> bool {
    let parts: Vec<&str> = token.split('.').collect();
    if parts.len() != 3 {
        return false;
    }
    let signed = format!("{}.{}", parts[0], parts[1]);
    let sig = match b64().decode(parts[2]) {
        Ok(s) => s,
        Err(_) => return false,
    };
    let mut mac = Hmac::<Sha256>::new_from_slice(&state.token_secret).unwrap();
    mac.update(signed.as_bytes());
    if mac.verify_slice(&sig).is_err() {
        return false;
    }
    let payload = match b64().decode(parts[1]) {
        Ok(p) => p,
        Err(_) => return false,
    };
    let v: Value = match serde_json::from_slice(&payload) {
        Ok(v) => v,
        Err(_) => return false,
    };
    // 过期时间必须真正生效（此前 exp 只写不校验）
    let exp = v["exp"].as_i64().unwrap_or(0);
    if exp <= Local::now().timestamp() {
        return false;
    }
    let cfg = state.config();
    v["account"].as_str() == Some(cfg.BaseConfigure.AdminAccount.as_str())
        && v["loginkey"].as_str() == Some(state.login_key.read().as_str())
}

fn query_pairs(uri: &hyper::Uri) -> Vec<(String, String)> {
    let mut out = Vec::new();
    if let Some(q) = uri.query() {
        for part in q.split('&') {
            if let Some((k, v)) = part.split_once('=') {
                out.push((urlencoding_decode(k), urlencoding_decode(v)));
            } else {
                out.push((urlencoding_decode(part), String::new()));
            }
        }
    }
    out
}

fn urlencoding_decode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(b) = u8::from_str_radix(&s[i + 1..i + 3], 16) {
                out.push(b as char);
                i += 3;
                continue;
            }
        }
        if bytes[i] == b'+' {
            out.push(' ');
        } else {
            out.push(bytes[i] as char);
        }
        i += 1;
    }
    out
}

fn q<'a>(pairs: &'a [(String, String)], key: &str) -> Option<&'a str> {
    pairs.iter().find(|(k, _)| k == key).map(|(_, v)| v.as_str())
}

pub async fn run_admin(state: Arc<AppState>, port: u16, tls_port: u16, use_tls: bool) {
    let addr = SocketAddr::from(([0, 0, 0, 0], port));
    let listener = match TcpListener::bind(addr).await {
        Ok(l) => l,
        Err(e) => {
            state.logs.push("error", format!("管理后台监听失败: {e}"));
            return;
        }
    };
    state.logs.push("info", format!("管理后台已监听 http://0.0.0.0:{port}"));
    let tls = if use_tls {
        let cfg = crate::reverseproxy::admin_tls_config(&state.config().SSLCertficateList);
        match cfg {
            Some(c) => Some(TlsAcceptor::from(c)),
            None => {
                state.logs.push("warn", "管理后台 TLS 已启用但没有可用证书");
                None
            }
        }
    } else {
        None
    };
    if let Some(acceptor) = tls {
        let tls_listener = match TcpListener::bind(SocketAddr::from(([0, 0, 0, 0], tls_port))).await {
            Ok(l) => l,
            Err(e) => {
                state.logs.push("error", format!("管理后台 HTTPS 监听失败: {e}"));
                return;
            }
        };
        let st = state.clone();
        tokio::spawn(async move {
            serve_tls_loop(tls_listener, acceptor, st).await;
        });
    }

    loop {
        let (stream, peer) = match listener.accept().await {
            Ok(v) => v,
            Err(_) => continue,
        };
        let ip = peer.ip();
        let st = state.clone();
        tokio::spawn(async move {
            let svc = hyper::service::service_fn(move |req| dispatch(req, st.clone(), ip));
            let _ = auto::Builder::new(TokioExecutor::new())
                .serve_connection(TokioIo::new(stream), svc)
                .await;
        });
    }
}

async fn serve_tls_loop(listener: TcpListener, acceptor: TlsAcceptor, state: Arc<AppState>) {
    while let Ok((stream, peer)) = listener.accept().await {
        let a = acceptor.clone();
        let st = state.clone();
        let ip = peer.ip();
        tokio::spawn(async move {
            if let Ok(s) = a.accept(stream).await {
                let svc = hyper::service::service_fn(move |req| dispatch(req, st.clone(), ip));
                let _ = auto::Builder::new(TokioExecutor::new())
                    .serve_connection(TokioIo::new(s), svc)
                    .await;
            }
        });
    }
}

async fn dispatch(
    req: Request<Incoming>,
    state: Arc<AppState>,
    peer: IpAddr,
) -> Result<Response<RBody>, io::Error> {
    let method = req.method().clone();
    let path = req.uri().path().to_string();
    let pairs = query_pairs(req.uri());

    // 与原版一致：未开启「允许公网访问」时，仅内网/回环地址可访问管理后台。
    if !state.config().BaseConfigure.AllowInternetaccess && !is_private_net(peer) {
        return Ok(json_resp(
            403,
            json!({"ret":403,"msg":"未开启公网访问，请从内网访问，或在「系统设置」中开启允许公网访问"}),
        ));
    }

    if path == "/api/login" && method == hyper::Method::POST {
        return Ok(login(req, state, peer).await);
    }
    if path == "/version" {
        return Ok(json_resp(200, json!({"ret":0,"version":VERSION,"build":crate::config::build_info()})));
    }
    if path == "/api/lucky" {
        return Ok(crate::extra_api::lucky(&state));
    }
    if path == "/wl" || path.starts_with("/wl/") {
        return Ok(whitelist_entry(&req, &state, &path));
    }
    if !path.starts_with("/api/") {
        return Ok(static_file(&path, Some(req.headers())));
    }

    let token = q(&pairs, "Authorization")
        .or_else(|| req.headers().get("authorization").and_then(|v| v.to_str().ok()))
        .unwrap_or("");
    if path != "/api/logout" && !verify_token_or_api(&state, token) {
        return Ok(json_resp(200, json!({"ret":-1,"msg":"登录失效"})));
    }

    let r = match (method.as_str(), path.as_str()) {
        ("PUT", "/api/logout") => {
            *state.login_key.write() = random_key(16);
            json_resp(200, json!({"ret":0,"msg":"已注销登录"}))
        }
        // ---- 新管理界面统一接口 ----
        ("GET", "/api/modules") => crate::extra_api::modules_get(&state),
        ("POST", "/api/modules") => return Ok(crate::extra_api::modules_post(req, state.clone()).await),
        ("GET", "/api/storage") => crate::extra_api::storage(&state),
        ("GET", "/api/lightpanel") => crate::extra_api::lightpanel(&state),
        ("GET", "/api/quickstart") => crate::extra_api::quickstart(&state),
        ("GET", "/api/backup") => crate::extra_api::backup(&state),
        ("POST", "/api/restore") => return Ok(crate::extra_api::restore(req, state.clone()).await),
        ("POST", "/api/restoreconfigureconfirm") => return Ok(crate::extra_api::restore_confirm(req, state.clone()).await),
        ("GET", "/api/update") => crate::extra_api::update(),
        ("GET", "/api/status") => status(&state),
        ("GET", "/api/info") => info(&state),
        ("GET", "/api/logs") => {
            if let Some(after) = q(&pairs, "since").and_then(|s| s.parse::<u64>().ok()) {
                let (logs, last) = state.logs.since(after);
                json_resp(200, json!({"ret":0,"logs":logs,"logsCount":last,"since":last}))
            } else {
                let n = q(&pairs, "count").and_then(|s| s.parse().ok()).unwrap_or(200);
                json_resp(200, json!({"ret":0,"logs":state.logs.latest(n),"logsCount":state.logs.total.load(Ordering::Relaxed)}))
            }
        }
        ("GET", "/api/baseconfigure") => json_resp(200, json!({"ret":0,"baseconfigure":state.config().BaseConfigure})),
        ("PUT", "/api/baseconfigure") => {
            let c: BaseConfigure = match parse_body(req).await { Ok(c) => c, Err(r) => return Ok(r) };
            match state.update(|cfg| cfg.BaseConfigure = c) {
                Ok(_) => ok(),
                Err(e) => fail(&e),
            }
        }
        ("GET", "/api/configure") => json_resp(200, json!({
            "ret":0,
            "time":Local::now().format("%y%m%d%H%M%S").to_string(),
            "configure":serde_json::to_string_pretty(&**state.config()).unwrap_or_default()
        })),
        ("POST", "/api/configure") => {
            let v: Value = match parse_body(req).await { Ok(v) => v, Err(r) => return Ok(r) };
            let text = v["configure"].as_str().unwrap_or("{}");
            let mut c: ProgramConfig = serde_json::from_str(text).unwrap_or_default();
            c.normalize(state.config().BaseConfigure.AdminWebListenPort);
            match state.save(c) { Ok(_) => ok(), Err(e) => fail(&e) }
        }
        ("GET", "/api/reboot_program") => ok(),
        ("GET", "/api/netinterfaces") => {
            let (v4, v6) = net_interfaces();
            json_resp(200, json!({"ret":0,"data":{"IPv4NewInterfaces":v4,"IPv6NewInterfaces":v6}}))
        }
        ("GET", "/api/ipregtest") => {
            let kind = q(&pairs, "iptype").unwrap_or("ipv4");
            let iface = q(&pairs, "netinterface").unwrap_or("");
            let re = q(&pairs, "ipreg").unwrap_or("");
            json_resp(200, json!({"ret":0,"ip":ip_from_iface(kind,iface,re)}))
        }
        ("GET", "/api/portforwards") => portforwards(&state),
        ("POST", "/api/portforward") => {
            let mut r: PortForwardsRule = match parse_body(req).await { Ok(r) => r, Err(x) => return Ok(x) };
            if r.Key.is_empty() { r.Key = random_key(8); }
            match state.update(|c| c.PortForwardsRuleList.push(r)) { Ok(_) => ok(), Err(e) => fail(&e) }
        }
        ("PUT", "/api/portforward") => {
            let r: PortForwardsRule = match parse_body(req).await { Ok(r) => r, Err(x) => return Ok(x) };
            match state.update(|c| {
                if let Some(x) = c.PortForwardsRuleList.iter_mut().find(|x| x.Key == r.Key) { *x = r; }
            }) { Ok(_) => ok(), Err(e) => fail(&e) }
        }
        ("DELETE", "/api/portforward") => {
            let key = q(&pairs, "key").unwrap_or("").to_string();
            match state.update(|c| c.PortForwardsRuleList.retain(|r| r.Key != key)) { Ok(_) => ok(), Err(e) => fail(&e) }
        }
        ("GET", "/api/portforward/enable") => {
            let key = q(&pairs, "key").unwrap_or("").to_string();
            let enable = q(&pairs, "enable").map_or(true, |v| v != "0" && v != "false");
            match state.update(|c| {
                if let Some(r) = c.PortForwardsRuleList.iter_mut().find(|r| r.Key == key) { r.Enable = enable; }
            }) { Ok(_) => ok(), Err(e) => fail(&e) }
        }
        ("GET", "/api/portforward/configure") => json_resp(200, json!({"ret":0,"configure":state.config().PortForwardsConfigure})),
        ("PUT", "/api/portforward/configure") => {
            let c: PortForwardsConfigure = match parse_body(req).await { Ok(c) => c, Err(x) => return Ok(x) };
            match state.update(|cfg| cfg.PortForwardsConfigure = c) { Ok(_) => ok(), Err(e) => fail(&e) }
        }
        ("GET", "/api/portforward/logs") => logs_by_key(&state, &pairs, "portforward"),
        ("GET", "/api/reverseproxyrules") => json_resp(200, json!({"ret":0,"list":state.config().ReverseProxyRuleList,"data":state.config().ReverseProxyRuleList})),
        ("POST", "/api/reverseproxyrule") => {
            let mut r: ReverseProxyRule = match parse_body(req).await { Ok(r) => r, Err(x) => return Ok(x) };
            if r.RuleKey.is_empty() { r.RuleKey = random_key(8); }
            match state.update(|c| c.ReverseProxyRuleList.push(r)) { Ok(_) => ok(), Err(e) => fail(&e) }
        }
        ("PUT", "/api/reverseproxyrule") => {
            let r: ReverseProxyRule = match parse_body(req).await { Ok(r) => r, Err(x) => return Ok(x) };
            match state.update(|c| {
                if let Some(x) = c.ReverseProxyRuleList.iter_mut().find(|x| x.RuleKey == r.RuleKey) { *x = r; }
            }) { Ok(_) => ok(), Err(e) => fail(&e) }
        }
        ("DELETE", "/api/reverseproxyrule") => {
            let key = q(&pairs, "key").unwrap_or("").to_string();
            match state.update(|c| c.ReverseProxyRuleList.retain(|r| r.RuleKey != key)) { Ok(_) => ok(), Err(e) => fail(&e) }
        }
        ("GET", "/api/reverseproxyrule/enable") => {
            let key = q(&pairs, "key").unwrap_or("").to_string();
            let enable = q(&pairs, "enable").map_or(true, |v| v != "0" && v != "false");
            match state.update(|c| {
                if let Some(r) = c.ReverseProxyRuleList.iter_mut().find(|r| r.RuleKey == key) { r.Enable = enable; }
            }) { Ok(_) => ok(), Err(e) => fail(&e) }
        }
        ("GET", "/api/reverseproxyrule/logs") => logs_by_key(&state, &pairs, "reverseproxy"),
        ("GET", "/api/ddns/configure") => json_resp(200, json!({"ret":0,"ddnsconfigure":state.config().DDNSConfigure})),
        ("PUT", "/api/ddns/configure") => {
            let c: DDNSConfigure = match parse_body(req).await { Ok(c) => c, Err(x) => return Ok(x) };
            match state.update(|cfg| cfg.DDNSConfigure = c) { Ok(_) => ok(), Err(e) => fail(&e) }
        }
        ("GET", "/api/ddnstasklist") => {
            if !state.config().DDNSConfigure.Enable {
                json_resp(200, json!({"ret":6,"msg":"请先在设置页面启用DDNS动态域名服务"}))
            } else {
                let list: Vec<Value> = state.config().DDNSTaskList.iter().map(|t| {
                    json!({"TaskName":t.TaskName,"TaskKey":t.TaskKey,"Enable":t.Enable,"TaskType":t.TaskType,
                           "Domains":t.Domains,"DNSName":t.DNS.Name,"Status":"正常","Message":""})
                }).collect();
                json_resp(200, json!({"ret":0,"data":list}))
            }
        }
        ("POST", "/api/ddns") => {
            let mut t: DDNSTask = match parse_body(req).await { Ok(t) => t, Err(x) => return Ok(x) };
            if t.TaskKey.is_empty() { t.TaskKey = random_key(8); }
            match state.update(|c| c.DDNSTaskList.push(t)) { Ok(_) => ok(), Err(e) => fail(&e) }
        }
        ("PUT", "/api/ddns") => {
            let t: DDNSTask = match parse_body(req).await { Ok(t) => t, Err(x) => return Ok(x) };
            match state.update(|c| {
                if let Some(x) = c.DDNSTaskList.iter_mut().find(|x| x.TaskKey == t.TaskKey) { *x = t; }
            }) { Ok(_) => ok(), Err(e) => fail(&e) }
        }
        ("DELETE", "/api/ddns") => {
            let key = q(&pairs, "key").unwrap_or("").to_string();
            match state.update(|c| c.DDNSTaskList.retain(|t| t.TaskKey != key)) { Ok(_) => ok(), Err(e) => fail(&e) }
        }
        ("GET", "/api/ddns/enable") => {
            let key = q(&pairs, "key").unwrap_or("").to_string();
            let enable = q(&pairs, "enable").map_or(true, |v| v != "0" && v != "false");
            match state.update(|c| {
                if let Some(t) = c.DDNSTaskList.iter_mut().find(|t| t.TaskKey == key) { t.Enable = enable; }
            }) { Ok(_) => ok(), Err(e) => fail(&e) }
        }
        ("GET", "/api/ssl") => json_resp(200, json!({"ret":0,"list":state.config().SSLCertficateList})),
        ("POST", "/api/ssl") => {
            let mut c: SSLCertficate = match parse_body(req).await { Ok(c) => c, Err(x) => return Ok(x) };
            if c.Key.is_empty() { c.Key = random_key(8); }
            if c.AddTime.is_empty() { c.AddTime = Local::now().format("%Y-%m-%d %H:%M:%S").to_string(); }
            match state.update(|cfg| cfg.SSLCertficateList.push(c)) { Ok(_) => ok(), Err(e) => fail(&e) }
        }
        ("PUT", "/api/ssl") => {
            let c: SSLCertficate = match parse_body(req).await { Ok(c) => c, Err(x) => return Ok(x) };
            match state.update(|cfg| {
                if let Some(x) = cfg.SSLCertficateList.iter_mut().find(|x| x.Key == c.Key) { *x = c; }
            }) { Ok(_) => ok(), Err(e) => fail(&e) }
        }
        ("DELETE", "/api/ssl") => {
            let key = q(&pairs, "key").unwrap_or("").to_string();
            match state.update(|c| c.SSLCertficateList.retain(|x| x.Key != key)) { Ok(_) => ok(), Err(e) => fail(&e) }
        }
        ("GET", "/api/wol/devices") => json_resp(200, json!({"ret":0,"list":state.config().WOLDeviceList})),
        ("POST", "/api/wol/device") => {
            let mut d: WOLDevice = match parse_body(req).await { Ok(d) => d, Err(x) => return Ok(x) };
            if d.Key.is_empty() { d.Key = random_key(8); }
            match state.update(|c| c.WOLDeviceList.push(d)) { Ok(_) => ok(), Err(e) => fail(&e) }
        }
        ("PUT", "/api/wol/device") => {
            let d: WOLDevice = match parse_body(req).await { Ok(d) => d, Err(x) => return Ok(x) };
            match state.update(|c| {
                if let Some(x) = c.WOLDeviceList.iter_mut().find(|x| x.Key == d.Key) { *x = d; }
            }) { Ok(_) => ok(), Err(e) => fail(&e) }
        }
        ("DELETE", "/api/wol/device") => {
            let key = q(&pairs, "key").unwrap_or("").to_string();
            match state.update(|c| c.WOLDeviceList.retain(|x| x.Key != key)) { Ok(_) => ok(), Err(e) => fail(&e) }
        }
        ("GET", "/api/wol/device/wakeup") => {
            let key = q(&pairs, "key").unwrap_or("").to_string();
            let dev = state.config().WOLDeviceList.iter().find(|d| d.Key == key).cloned();
            match dev {
                Some(d) => match wol::wake_device(&d) {
                    Ok(n) => json_resp(200, json!({"ret":0,"msg":format!("已发送 {n} 个唤醒包")})),
                    Err(e) => fail(&e),
                },
                None => fail("设备不存在"),
            }
        }
        ("GET", "/api/whitelist") => json_resp(200, json!({"ret":0,"data":state.config().WhiteListConfigure.WhiteList})),
        ("GET", "/api/blacklist") => json_resp(200, json!({"ret":0,"data":state.config().BlackListConfigure.BlackList})),
        ("DELETE", "/api/whitelist") => {
            let ip = q(&pairs, "ip").unwrap_or("").to_string();
            match state.update(|c| c.WhiteListConfigure.WhiteList.retain(|x| x.IP != ip)) { Ok(_) => ok(), Err(e) => fail(&e) }
        }
        ("DELETE", "/api/blacklist") => {
            let ip = q(&pairs, "ip").unwrap_or("").to_string();
            match state.update(|c| c.BlackListConfigure.BlackList.retain(|x| x.IP != ip)) { Ok(_) => ok(), Err(e) => fail(&e) }
        }
        ("GET", "/api/whitelist/configure") => json_resp(200, json!({"ret":0,"configure":state.config().WhiteListConfigure.BaseConfigure})),
        ("PUT", "/api/whitelist/configure") => {
            use crate::config::WhiteListBaseConfigure;
            let c: WhiteListBaseConfigure = match parse_body(req).await { Ok(c) => c, Err(x) => return Ok(x) };
            match state.update(|cfg| cfg.WhiteListConfigure.BaseConfigure = c) { Ok(_) => ok(), Err(e) => fail(&e) }
        }
        // ---- Web 服务（静态站点 / 重定向 / 反向代理） ----
        ("GET", "/api/webservices") => json_resp(200, json!({"ret":0,"list":state.config().WebServiceList})),
        ("POST", "/api/webservice") => {
            let mut w: WebService = match parse_body(req).await { Ok(v) => v, Err(r) => return Ok(r) };
            if w.Key.is_empty() { w.Key = random_key(8); }
            match state.update(|c| c.WebServiceList.push(w)) { Ok(_) => ok(), Err(e) => fail(&e) }
        }
        ("PUT", "/api/webservice") => {
            let w: WebService = match parse_body(req).await { Ok(v) => v, Err(r) => return Ok(r) };
            match state.update(|c| { if let Some(x) = c.WebServiceList.iter_mut().find(|x| x.Key == w.Key) { *x = w; } }) { Ok(_) => ok(), Err(e) => fail(&e) }
        }
        ("DELETE", "/api/webservice") => {
            let k = q(&pairs, "key").unwrap_or("").to_string();
            match state.update(|c| c.WebServiceList.retain(|x| x.Key != k)) { Ok(_) => ok(), Err(e) => fail(&e) }
        }
        ("GET", "/api/webservice/enable") => {
            let k = q(&pairs, "key").unwrap_or("").to_string();
            let enable = q(&pairs, "enable").map_or(true, |v| v != "0" && v != "false");
            match state.update(|c| { if let Some(x) = c.WebServiceList.iter_mut().find(|x| x.Key == k) { x.Enable = enable; } }) { Ok(_) => ok(), Err(e) => fail(&e) }
        }
        // ---- 文件服务 ----
        ("GET", "/api/ftp/configure") => json_resp(200, json!({"ret":0,"configure":state.config().FTPConfigure})),
        ("PUT", "/api/ftp/configure") => {
            let c: FTPConfigure = match parse_body(req).await { Ok(v) => v, Err(r) => return Ok(r) };
            match state.update(|x| x.FTPConfigure = c) { Ok(_) => ok(), Err(e) => fail(&e) }
        }
        ("GET", "/api/webdav/configure") => json_resp(200, json!({"ret":0,"configure":state.config().WebDAVConfigure})),
        ("PUT", "/api/webdav/configure") => {
            let c: WebDAVConfigure = match parse_body(req).await { Ok(v) => v, Err(r) => return Ok(r) };
            match state.update(|x| x.WebDAVConfigure = c) { Ok(_) => ok(), Err(e) => fail(&e) }
        }
        ("GET", "/api/filebrowser/configure") => json_resp(200, json!({"ret":0,"configure":state.config().FileBrowserConfigure})),
        ("PUT", "/api/filebrowser/configure") => {
            let c: FileBrowserConfigure = match parse_body(req).await { Ok(v) => v, Err(r) => return Ok(r) };
            match state.update(|x| x.FileBrowserConfigure = c) { Ok(_) => ok(), Err(e) => fail(&e) }
        }
        ("GET", "/api/dlna/configure") => json_resp(200, json!({"ret":0,"configure":state.config().DLNAConfigure})),
        ("PUT", "/api/dlna/configure") => {
            let c: DLNAConfigure = match parse_body(req).await { Ok(v) => v, Err(r) => return Ok(r) };
            match state.update(|x| x.DLNAConfigure = c) { Ok(_) => ok(), Err(e) => fail(&e) }
        }
        // ---- 自动化 ----
        ("GET", "/api/cron/tasks") => json_resp(200, json!({"ret":0,"list":state.config().CronTaskList})),
        ("POST", "/api/cron/task") => {
            let mut t: CronTask = match parse_body(req).await { Ok(v) => v, Err(r) => return Ok(r) };
            if t.Key.is_empty() { t.Key = random_key(8); }
            match state.update(|c| c.CronTaskList.push(t)) { Ok(_) => ok(), Err(e) => fail(&e) }
        }
        ("PUT", "/api/cron/task") => {
            let t: CronTask = match parse_body(req).await { Ok(v) => v, Err(r) => return Ok(r) };
            match state.update(|c| { if let Some(x) = c.CronTaskList.iter_mut().find(|x| x.Key == t.Key) { *x = t; } }) { Ok(_) => ok(), Err(e) => fail(&e) }
        }
        ("DELETE", "/api/cron/task") => {
            let k = q(&pairs, "key").unwrap_or("").to_string();
            match state.update(|c| c.CronTaskList.retain(|x| x.Key != k)) { Ok(_) => ok(), Err(e) => fail(&e) }
        }
        ("POST", "/api/cron/run") => {
            let k = q(&pairs, "key").unwrap_or("").to_string();
            let t = state.config().CronTaskList.iter().find(|x| x.Key == k).cloned();
            match t { Some(t) => { let r = crate::automation::run_task(&t).await; json_resp(200, json!({"ret":0,"result":r})) }, None => fail("任务不存在") }
        }
        ("GET", "/api/stun/configure") => json_resp(200, json!({"ret":0,"configure":state.config().STUNConfigure})),
        ("PUT", "/api/stun/configure") => {
            let c: STUNConfigure = match parse_body(req).await { Ok(v) => v, Err(r) => return Ok(r) };
            match state.update(|x| x.STUNConfigure = c) { Ok(_) => ok(), Err(e) => fail(&e) }
        }
        // ---- 安全 ----
        ("GET", "/api/waf/configure") => json_resp(200, json!({"ret":0,"configure":state.config().WAFConfigure})),
        ("PUT", "/api/waf/configure") => {
            let c: WAFConfigure = match parse_body(req).await { Ok(v) => v, Err(r) => return Ok(r) };
            match state.update(|x| x.WAFConfigure = c) { Ok(_) => ok(), Err(e) => fail(&e) }
        }
        ("POST", "/api/waf/rule") => {
            let v: Value = match parse_body(req).await { Ok(v) => v, Err(r) => return Ok(r) };
            let mut r: crate::extra_config::WAFRule = serde_json::from_value(v).unwrap_or_default();
            if r.Key.is_empty() { r.Key = random_key(8); }
            match state.update(|c| c.WAFConfigure.Rules.push(r)) { Ok(_) => ok(), Err(e) => fail(&e) }
        }
        ("DELETE", "/api/waf/rule") => {
            let k = q(&pairs, "key").unwrap_or("").to_string();
            match state.update(|c| c.WAFConfigure.Rules.retain(|x| x.Key != k)) { Ok(_) => ok(), Err(e) => fail(&e) }
        }
        ("GET", "/api/thirdauth/configure") => json_resp(200, json!({"ret":0,"configure":state.config().ThirdAuthConfigure})),
        ("PUT", "/api/thirdauth/configure") => {
            let c: ThirdAuthConfigure = match parse_body(req).await { Ok(v) => v, Err(r) => return Ok(r) };
            match state.update(|x| x.ThirdAuthConfigure = c) { Ok(_) => ok(), Err(e) => fail(&e) }
        }
        ("POST", "/api/thirdauth/test") => {
            let token = q(&pairs, "token").unwrap_or("").to_string();
            match security::third_auth_verify(&token, &state.config().ThirdAuthConfigure).await {
                Ok(v) => json_resp(200, json!({"ret":0,"valid":v})), Err(e) => fail(&e)
            }
        }
        ("GET", "/api/passkey/configure") => json_resp(200, json!({"ret":0,"configure":state.config().PasskeyConfigure})),
        ("PUT", "/api/passkey/configure") => {
            let c: PasskeyConfigure = match parse_body(req).await { Ok(v) => v, Err(r) => return Ok(r) };
            match state.update(|x| x.PasskeyConfigure = c) { Ok(_) => ok(), Err(e) => fail(&e) }
        }
        ("POST", "/api/passkey/register/begin") => {
            let s = session_of(&req);
            json_resp(200, security::passkey_begin(passkey(), &s, &state.config().PasskeyConfigure))
        }
        ("POST", "/api/passkey/register/finish") => {
            let s = session_of(&req);
            let v: Value = match parse_body(req).await { Ok(v) => v, Err(r) => return Ok(r) };
            match security::passkey_register(passkey(), &s, &v, &state.config().PasskeyConfigure) { Ok(v) => json_resp(200, v), Err(e) => fail(&e) }
        }
        ("POST", "/api/passkey/login/begin") => {
            let s = session_of(&req);
            json_resp(200, security::passkey_begin(passkey(), &s, &state.config().PasskeyConfigure))
        }
        ("POST", "/api/passkey/login/finish") => {
            let s = session_of(&req);
            let v: Value = match parse_body(req).await { Ok(v) => v, Err(r) => return Ok(r) };
            let verified = {
                let cfg = state.config();
                security::passkey_login(passkey(), &s, &v, &cfg.PasskeyConfigure)
            };
            match verified {
                // 校验通过必须签发令牌，否则前端拿不到凭据，指纹登录等于不可用
                Ok(_) => {
                    let key = random_key(16);
                    *state.login_key.write() = key.clone();
                    let account = state.config().BaseConfigure.AdminAccount.clone();
                    let token = make_token(&state, &account, &key);
                    state.logs.push("info", "Passkey 登录成功");
                    json_resp(200, json!({"ret":0,"msg":"验证成功","token":token}))
                }
                Err(e) => fail(&e),
            }
        }
        ("GET", "/api/terminal/configure") => json_resp(200, json!({"ret":0,"configure":state.config().TerminalConfigure})),
        ("PUT", "/api/terminal/configure") => {
            let c: crate::extra_config::TerminalConfigure = match parse_body(req).await { Ok(v) => v, Err(r) => return Ok(r) };
            match state.update(|x| x.TerminalConfigure = c) { Ok(_) => ok(), Err(e) => fail(&e) }
        }
        ("GET", "/api/safegroups") => json_resp(200, json!({"ret":0,"list":state.config().SafeGroupList})),
        ("POST", "/api/safegroup") => {
            let mut g: SafeGroup = match parse_body(req).await { Ok(v) => v, Err(r) => return Ok(r) };
            if g.Key.is_empty() { g.Key = random_key(8); }
            match state.update(|c| c.SafeGroupList.push(g)) { Ok(_) => ok(), Err(e) => fail(&e) }
        }
        ("DELETE", "/api/safegroup") => {
            let k = q(&pairs, "key").unwrap_or("").to_string();
            match state.update(|c| c.SafeGroupList.retain(|x| x.Key != k)) { Ok(_) => ok(), Err(e) => fail(&e) }
        }
        // ---- 外部集成 ----
        ("GET", "/api/extprogs") => json_resp(200, crate::extproc::status_all(&state).await),
        ("POST", "/api/extprog") => {
            let mut p: ExternalProgram = match parse_body(req).await { Ok(v) => v, Err(r) => return Ok(r) };
            if p.Key.is_empty() { p.Key = random_key(8); }
            match state.update(|c| c.ExternalProgramList.push(p)) { Ok(_) => ok(), Err(e) => fail(&e) }
        }
        ("PUT", "/api/extprog") => {
            let p: ExternalProgram = match parse_body(req).await { Ok(v) => v, Err(r) => return Ok(r) };
            match state.update(|c| { if let Some(x) = c.ExternalProgramList.iter_mut().find(|x| x.Key == p.Key) { *x = p; } }) { Ok(_) => ok(), Err(e) => fail(&e) }
        }
        ("DELETE", "/api/extprog") => {
            let k = q(&pairs, "key").unwrap_or("").to_string();
            match state.update(|c| c.ExternalProgramList.retain(|x| x.Key != k)) { Ok(_) => ok(), Err(e) => fail(&e) }
        }
        ("GET", "/api/docker") => {
            let action = q(&pairs, "action").unwrap_or("ps");
            let name = q(&pairs, "name").unwrap_or("");
            match crate::extproc::docker_action(action, name).await {
                Ok(v) => json_resp(200, v), Err(e) => fail(&e)
            }
        }
        ("POST", "/api/docker") => {
            let v: Value = match parse_body(req).await { Ok(v) => v, Err(r) => return Ok(r) };
            let action = v["action"].as_str().unwrap_or("ps");
            let name = v["name"].as_str().unwrap_or("");
            match crate::extproc::docker_action(action, name).await { Ok(v) => json_resp(200, v), Err(e) => fail(&e) }
        }
        ("POST", "/api/rclone") => {
            let v: Value = match parse_body(req).await { Ok(v) => v, Err(r) => return Ok(r) };
            let action = v["action"].as_str().unwrap_or("listremotes");
            let args: Vec<String> = v["args"].as_array().map(|a| a.iter().filter_map(|x| x.as_str().map(String::from)).collect()).unwrap_or_default();
            match crate::extproc::rclone_action(action, &args).await { Ok(v) => json_resp(200, v), Err(e) => fail(&e) }
        }
        ("GET", "/api/acme/tasks") => json_resp(200, json!({"ret":0,"list":state.config().ACMETaskList})),
        ("POST", "/api/acme/task") => {
            let mut t: ACMETask = match parse_body(req).await { Ok(v) => v, Err(r) => return Ok(r) };
            if t.Key.is_empty() { t.Key = random_key(8); }
            match state.update(|c| c.ACMETaskList.push(t)) { Ok(_) => ok(), Err(e) => fail(&e) }
        }
        ("PUT", "/api/acme/task") => {
            let t: ACMETask = match parse_body(req).await { Ok(v) => v, Err(r) => return Ok(r) };
            match state.update(|c| { if let Some(x) = c.ACMETaskList.iter_mut().find(|x| x.Key == t.Key) { *x = t; } }) { Ok(_) => ok(), Err(e) => fail(&e) }
        }
        ("DELETE", "/api/acme/task") => {
            let k = q(&pairs, "key").unwrap_or("").to_string();
            match state.update(|c| c.ACMETaskList.retain(|x| x.Key != k)) { Ok(_) => ok(), Err(e) => fail(&e) }
        }
        ("POST", "/api/acme/issue") => {
            let k = q(&pairs, "key").unwrap_or("").to_string();
            let t = state.config().ACMETaskList.iter().find(|x| x.Key == k).cloned();
            match t { Some(t) => match crate::extproc::acme_issue(&t, state.clone()).await { Ok(v) => json_resp(200, v), Err(e) => fail(&e) }, None => fail("任务不存在") }
        }
        // ---- DDNS 厂商 / 通知 / 网络工具 / 流量统计 ----
        ("GET", "/api/dnsproviders") => json_resp(200, crate::dnsprovider::list()),
        ("GET", "/api/notify/kinds") => json_resp(200, crate::notify::kinds()),
        ("POST", "/api/notify/test") => {
            let v: Value = match parse_body(req).await { Ok(v) => v, Err(r) => return Ok(r) };
            json_resp(200, crate::notify::test(&v).await)
        }
        ("POST", "/api/nettools") => {
            let v: Value = match parse_body(req).await { Ok(v) => v, Err(r) => return Ok(r) };
            let kind = v["kind"].as_str().unwrap_or("ping");
            let target = v["target"].as_str().unwrap_or("");
            let port = v["port"].as_u64().unwrap_or(0) as u16;
            let count = v["count"].as_u64().unwrap_or(4) as u32;
            json_resp(200, crate::nettools::run(kind, target, port, count).await)
        }
        ("GET", "/api/traffic") => json_resp(200, crate::traffic::snapshot()),
        ("POST", "/api/traffic/reset") => { crate::traffic::reset(); ok() }
        ("GET", "/api/rewrites") => json_resp(200, json!({"ret":0,"list":state.config().RewriteRuleList})),
        ("GET", "/api/apitokens") => {
            let list: Vec<Value> = state.config().ApiTokenList.iter().map(|t| json!({
                "Key":t.Key,"Name":t.Name,"Enable":t.Enable,"Scopes":t.Scopes,
                "ExpireAt":t.ExpireAt,"Remark":t.Remark,"Token":"******"
            })).collect();
            json_resp(200, json!({"ret":0,"list":list}))
        }
        _ => json_resp(200, json!({"ret":404,"msg":"未实现的接口"})),
    };
    Ok(r)
}

/// 常量时间字符串比较，避免通过响应时间逐字节猜测口令。
fn ct_eq(a: &str, b: &str) -> bool {
    let (a, b) = (a.as_bytes(), b.as_bytes());
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for i in 0..a.len() {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

const LOGIN_WINDOW: u64 = 300;   // 统计窗口：5 分钟
const LOGIN_MAX_FAIL: u32 = 5;   // 同一 IP 连续失败上限

fn login_guard() -> &'static DashMap<IpAddr, (u32, std::time::Instant)> {
    static G: OnceLock<DashMap<IpAddr, (u32, std::time::Instant)>> = OnceLock::new();
    G.get_or_init(DashMap::new)
}

async fn login(req: Request<Incoming>, state: Arc<AppState>, peer: IpAddr) -> Response<RBody> {
    #[derive(serde::Deserialize)]
    struct L { Account: String, Password: String }
    let l: L = match parse_body(req).await {
        Ok(v) => v,
        Err(_) => return fail("登录失败,登录请求解析出错"),
    };

    // 按来源 IP 限速：超限仅临时封禁该 IP，避免旧逻辑（全局计数 99 次后必须重启）被用来打死登录。
    let now = std::time::Instant::now();
    let waited = login_guard()
        .get(&peer)
        .map(|e| now.duration_since(e.1).as_secs())
        .unwrap_or(LOGIN_WINDOW);
    if waited < LOGIN_WINDOW {
        let cnt = login_guard().get(&peer).map(|e| e.0).unwrap_or(0);
        if cnt >= LOGIN_MAX_FAIL {
            return fail(&format!("登录尝试过于频繁，请 {} 秒后重试", LOGIN_WINDOW - waited));
        }
    } else {
        login_guard().remove(&peer);
    }

    let cfg = state.config();
    if !ct_eq(&cfg.BaseConfigure.AdminAccount, &l.Account)
        || !ct_eq(&cfg.BaseConfigure.AdminPassword, &l.Password)
    {
        state.login_errors.fetch_add(1, Ordering::Relaxed);
        let mut e = login_guard().entry(peer).or_insert((0, now));
        if now.duration_since(e.1).as_secs() >= LOGIN_WINDOW {
            *e = (0, now);
        }
        e.0 += 1;
        return fail("登录失败,账号或密码有误");
    }
    login_guard().remove(&peer);
    let key = random_key(16);
    *state.login_key.write() = key.clone();
    let token = make_token(&state, &l.Account, &key);
    json_resp(200, json!({"ret":0,"msg":"登录成功","token":token}))
}

fn whitelist_entry(req: &Request<Incoming>, state: &AppState, path: &str) -> Response<RBody> {
    let bc = &state.config().WhiteListConfigure.BaseConfigure;
    let suffix = path.strip_prefix("/wl").unwrap_or("").trim_start_matches('/');
    if bc.URL.is_empty() || suffix != bc.URL {
        return body(404, Bytes::from_static(b"not found"), "text/plain");
    }
    let auth = req.headers().get("authorization").and_then(|v| v.to_str().ok()).unwrap_or("");
    use base64::Engine;
    let decoded = base64::engine::general_purpose::STANDARD
        .decode(auth.strip_prefix("Basic ").unwrap_or(""))
        .unwrap_or_default();
    let pair = String::from_utf8_lossy(&decoded);
    let expect = format!("{}:{}", bc.BasicAccount, bc.BasicPassword);
    if pair != expect {
        return body(401, Bytes::from_static(b"Unauthorized"), "text/plain");
    }
    ok()
}

fn mime_of(rel: &str) -> &'static str {
    match rel.rsplit('.').next().unwrap_or("") {
        "html" | "htm" => "text/html; charset=utf-8",
        "js" | "mjs" => "application/javascript; charset=utf-8",
        "css" => "text/css; charset=utf-8",
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "webp" => "image/webp",
        "gif" => "image/gif",
        "ico" => "image/x-icon",
        "svg" => "image/svg+xml",
        "json" => "application/json; charset=utf-8",
        "woff2" => "font/woff2",
        "txt" => "text/plain; charset=utf-8",
        "map" => "application/json",
        _ => "application/octet-stream",
    }
}

/// 内嵌资源的 ETag 与 Content-Type 只算一次（编译期内容固定）。
static ASSET_META: OnceLock<std::collections::HashMap<&'static str, (&'static str, String)>> = OnceLock::new();

fn asset_meta() -> &'static std::collections::HashMap<&'static str, (&'static str, String)> {
    ASSET_META.get_or_init(|| {
        let mut m = std::collections::HashMap::new();
        for f in WEB.files() {
            let rel = f.path().to_string_lossy().replace('\\', "/");
            let rel: &'static str = Box::leak(rel.into_boxed_str());
            let mut h: u64 = 0xcbf29ce484222325;
            for b in f.contents() {
                h ^= *b as u64;
                h = h.wrapping_mul(0x100000001b3);
            }
            m.insert(rel, (mime_of(rel), format!("\"{h:x}\"")));
        }
        m
    })
}

fn static_file(path: &str, req_headers: Option<&hyper::HeaderMap>) -> Response<RBody> {
    let rel = path.trim_start_matches('/');
    let rel = if rel.is_empty() { "index.html" } else { rel };
    let hit = WEB.get_file(rel).map(|f| (rel, f)).or_else(|| WEB.get_file("index.html").map(|f| ("index.html", f)));
    let Some((name, f)) = hit else {
        return body(404, Bytes::from_static(b"not found"), "text/plain");
    };
    let meta = asset_meta().get(name);
    let (ct, etag) = match meta {
        Some((ct, etag)) => (*ct, Some(etag.as_str())),
        None => (mime_of(name), None),
    };
    // 条件请求：命中 ETag 直接 304，省掉整包传输
    if let (Some(tag), Some(h)) = (etag, req_headers) {
        if h.get("if-none-match").and_then(|v| v.to_str().ok()) == Some(tag) {
            return Response::builder()
                .status(304)
                .header("etag", tag)
                .header("cache-control", "no-cache, must-revalidate")
                .body(Full::<Bytes>::new(Bytes::new()).map_err(|e| match e {}).boxed())
                .unwrap();
        }
    }
    // 关键：此前非 HTML 资源缓存 1 小时，升级后浏览器仍用旧 app.js，界面看起来没更新。
    // 现在所有资源都走 ETag 协商（命中即 304，只传几百字节头），并且 HTML 里的资源引用
    // 带内容哈希查询串，版本一变 URL 就变，任何缓存层都无法再返回旧文件。
    let is_html = name.ends_with(".html");
    let payload: Bytes = if is_html {
        Bytes::from(inject_asset_version(f.contents()))
    } else {
        Bytes::copy_from_slice(f.contents())
    };
    let mut b = Response::builder()
        .status(200)
        .header("content-type", ct)
        .header("cache-control", "no-cache, must-revalidate")
        .header("x-content-type-options", "nosniff");
    if let Some(tag) = etag { b = b.header("etag", tag); }
    b.body(Full::<Bytes>::new(payload).map_err(|e| match e {}).boxed())
        .unwrap()
}

/// 把 HTML 里的 /app.css、/app.js 等资源引用改成带内容哈希的 URL。
/// 引用变了浏览器就会重新拉取，不再受旧缓存影响。
fn inject_asset_version(html: &[u8]) -> Vec<u8> {
    let text = match std::str::from_utf8(html) {
        Ok(t) => t,
        Err(_) => return html.to_vec(),
    };
    let meta = asset_meta();
    let mut out = text.to_string();
    for f in WEB.files() {
        let rel = f.path().to_string_lossy().replace('\\', "/");
        if rel.ends_with(".html") {
            continue;
        }
        let ver = match meta.get(rel.as_str()) {
            Some((_, tag)) => tag.trim_matches('"').to_string(),
            None => continue,
        };
        let url = format!("/{rel}");
        let with_ver = format!("/{rel}?v={ver}");
        // 精确匹配带引号的引用形式，避免误伤其它文本
        for quote in ['"', '\''] {
            let from = format!("{quote}{url}{quote}");
            let to = format!("{quote}{with_ver}{quote}");
            out = out.replace(&from, &to);
        }
    }
    out.into_bytes()
}

/// 进程累计 CPU 时间（utime + stime，单位 tick）
fn proc_cpu_ticks() -> u64 {
    std::fs::read_to_string("/proc/self/stat")
        .ok()
        .and_then(|s| {
            let rp = s.rfind(')')?;
            let rest: Vec<&str> = s[rp + 2..].split_whitespace().collect();
            // rest[0] 是第 3 个字段（state），utime/stime 是第 14/15 个字段
            let ut: u64 = rest.get(11)?.parse().ok()?;
            let st: u64 = rest.get(12)?.parse().ok()?;
            Some(ut + st)
        })
        .unwrap_or(0)
}

/// 两次采样之间的 CPU 占用率（单核百分比，与 top 一致）
fn process_cpu_percent() -> f64 {
    use std::sync::{Mutex, OnceLock};
    use std::time::Instant;
    static LAST: OnceLock<Mutex<(u64, Instant)>> = OnceLock::new();
    let ticks = proc_cpu_ticks();
    let now = Instant::now();
    let cell = LAST.get_or_init(|| Mutex::new((ticks, now)));
    let mut g = cell.lock().unwrap_or_else(|e| e.into_inner());
    let (last_ticks, last_at) = *g;
    let dt = now.duration_since(last_at).as_secs_f64();
    *g = (ticks, now);
    if dt <= 0.001 || ticks < last_ticks {
        return 0.0;
    }
    ((ticks - last_ticks) as f64 / 100.0) / dt * 100.0
}

fn mem_info() -> (u64, u64) {
    let s = std::fs::read_to_string("/proc/meminfo").unwrap_or_default();
    let pick = |prefix: &str| -> u64 {
        s.lines()
            .find(|l| l.starts_with(prefix))
            .and_then(|l| l.split_whitespace().nth(1))
            .and_then(|v| v.parse::<u64>().ok())
            .unwrap_or(0)
            * 1024
    };
    (pick("MemTotal:"), pick("MemAvailable:"))
}

fn thread_count() -> usize {
    std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|s| {
            s.lines()
                .find(|l| l.starts_with("Threads:"))
                .and_then(|l| l.split_whitespace().nth(1))
                .and_then(|v| v.parse().ok())
        })
        .unwrap_or(0)
}

fn fmt_bytes(b: u64) -> String {
    const MB: f64 = 1024.0 * 1024.0;
    const GB: f64 = 1024.0 * MB;
    let f = b as f64;
    if f >= GB {
        format!("{:.1} GB", f / GB)
    } else {
        format!("{:.0} MB", f / MB)
    }
}

fn status(state: &AppState) -> Response<RBody> {
    let rss = std::fs::read_to_string("/proc/self/statm")
        .ok()
        .and_then(|s| s.split_whitespace().nth(1).and_then(|v| v.parse::<u64>().ok()))
        .map(|pages| pages * 4096)
        .unwrap_or(0);
    // 之前这里全是硬编码的 "-" / "0.00%" / "0"，仪表盘一半数据是假的
    let (total, avail) = mem_info();
    let cpu = process_cpu_percent();
    let cfg = state.config();
    json_resp(200, json!({"ret":0,"data":{
        "totleMem":fmt_bytes(total),
        "usedMem":fmt_bytes(total.saturating_sub(avail)),
        "unusedMem":fmt_bytes(avail),
        "processUsedMem":fmt_bytes(rss),
        "currentProcessUsedCPU":format!("{cpu:.2}%"),
        "goroutine":thread_count().to_string(),
        "currentTCPConnections":state.tcp_conns.load(Ordering::Relaxed).to_string(),
        "currentUDPConnections":state.udp_sessions.load(Ordering::Relaxed).to_string(),
        "maxTCPConnections":cfg.PortForwardsConfigure.TCPPortforwardMaxConnections.to_string(),
        "usedCPU":format!("{cpu:.2}%"),
        "runTime":Local::now().format("%Y-%m-%d %H:%M:%S").to_string(),
        "httpRequests":state.http_requests.load(Ordering::Relaxed)
    }}))
}

fn info(state: &AppState) -> Response<RBody> {
    let up = state.start.elapsed().as_secs();
    json_resp(200, json!({"ret":0,"info":{
        "version":VERSION,"build":crate::config::build_info(),"os":std::env::consts::OS,"arch":std::env::consts::ARCH,
        "runTime":format!("{}s",up),"uptime":up
    }}))
}

fn portforwards(state: &AppState) -> Response<RBody> {
    let cfg = state.config();
    // 之前所有规则共用同一份全局日志，规则详情页日志是错的
    let all = state.logs.latest(4096);
    let list: Vec<Value> = cfg
        .PortForwardsRuleList
        .iter()
        .map(|r| {
            let logs: Vec<_> = all
                .iter()
                .filter(|l| !r.Key.is_empty() && l.content.contains(&r.Key))
                .take(64)
                .cloned()
                .collect();
            json!({
                "Name":r.Name,"Key":r.Key,"Enable":r.Enable,"ForwardTypes":r.ForwardTypes,
                "ListenAddress":r.ListenAddress,"ListenPorts":r.ListenPorts,
                "TargetAddressList":r.TargetAddressList,"TargetPorts":r.TargetPorts,
                "Options":r.Options,"ProxyList":[],"LastLogs":logs
            })
        })
        .collect();
    json_resp(200, json!({"ret":0,"data":list,"list":list}))
}

fn logs_by_key(state: &AppState, pairs: &[(String, String)], prefix: &str) -> Response<RBody> {
    let key = q(pairs, "key").or_else(|| q(pairs, "ruleKey")).unwrap_or("");
    let page: usize = q(pairs, "page").and_then(|v| v.parse().ok()).unwrap_or(1);
    let size: usize = q(pairs, "pageSize").and_then(|v| v.parse().ok()).unwrap_or(10);
    let all: Vec<Value> = state
        .logs
        .latest(4096)
        .into_iter()
        .filter(|e| e.content.contains(prefix) && e.content.contains(key))
        .map(|e| serde_json::to_value(e).unwrap_or_default())
        .collect();
    let total = all.len();
    let start = page.saturating_sub(1).saturating_mul(size).min(total);
    let end = start.saturating_add(size).min(total);
    json_resp(200, json!({"ret":0,"total":total,"page":page,"pageSize":size,"logs":all[start..end]}))
}
