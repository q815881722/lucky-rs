//! HTTP/HTTPS 反向代理：域名 + 路径路由、多上游轮询、IP/UA/BasicAuth 过滤、流式转发。
use crate::config::{AppState, ReverseProxyRule, SSLCertficate, SubRule};
use crate::netutil::{bind_socket, client_ip, parse_cidrs_cached};
use bytes::Bytes;
use dashmap::DashMap;
use futures_util::StreamExt;
use http_body::Frame;
use http_body_util::combinators::BoxBody;
use http_body_util::{BodyExt, Full, StreamBody};
use hyper::body::Incoming;
use hyper::header::{HeaderName, HeaderValue};
use hyper::{Request, Response};
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto;
use std::io;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpListener;
use tokio_rustls::rustls::pki_types::{CertificateDer, PrivateKeyDer};
use tokio_rustls::TlsAcceptor;
use tokio_util::sync::CancellationToken;

type RBody = BoxBody<Bytes, io::Error>;

struct Running {
    cancel: CancellationToken,
    signature: u64,
}

pub struct ReverseProxyManager {
    state: Arc<AppState>,
    running: DashMap<String, Running>,
}

impl ReverseProxyManager {
    pub fn new(state: Arc<AppState>) -> Arc<Self> {
        Arc::new(Self {
            state,
            running: DashMap::new(),
        })
    }

    pub async fn run(self: Arc<Self>) {
        let mut rx = self.state.reload_rx.clone();
        self.apply();
        loop {
            if rx.changed().await.is_err() {
                break;
            }
            self.apply();
        }
    }

    fn apply(&self) {
        let cfg = self.state.config();
        let mut want: Vec<(String, u64, ReverseProxyRule, Vec<SSLCertficate>)> = Vec::new();
        for rule in cfg.ReverseProxyRuleList.iter().filter(|r| r.Enable) {
            if rule.ListenPort == 0 {
                continue;
            }
            let mut sig = 0u64;
            let encoded = serde_json::to_vec(rule).unwrap_or_default();
            for b in &encoded {
                sig = sig.wrapping_mul(131).wrapping_add(*b as u64);
            }
            for c in cfg.SSLCertficateList.iter().filter(|c| c.Enable) {
                for b in c.CertBase64.as_bytes() {
                    sig = sig.wrapping_mul(31).wrapping_add(*b as u64);
                }
            }
            want.push((rule.RuleKey.clone(), sig, rule.clone(), cfg.SSLCertficateList.clone()));
        }

        self.running.retain(|k, v| {
            if want.iter().find(|(key, ..)| key == k).map_or(true, |(_, sig, ..)| *sig != v.signature) {
                v.cancel.cancel();
                false
            } else {
                true
            }
        });

        for (key, sig, rule, certs) in want {
            if self.running.contains_key(&key) {
                continue;
            }
            let cancel = CancellationToken::new();
            let st = self.state.clone();
            let task_cancel = cancel.clone();
            tokio::spawn(async move {
                run_rule(rule, certs, st, task_cancel).await;
            });
            self.running.insert(key, Running { cancel, signature: sig });
        }
    }
}

pub fn admin_tls_config(certs: &[SSLCertficate]) -> Option<Arc<tokio_rustls::rustls::ServerConfig>> {
    build_tls(certs)
}

fn build_tls(certs: &[SSLCertficate]) -> Option<Arc<tokio_rustls::rustls::ServerConfig>> {
    use base64::Engine;
    use rustls::server::ResolvesServerCertUsingSni;
    use rustls::sign::CertifiedKey;

    let engine = base64::engine::general_purpose::STANDARD;
    let mut resolver = ResolvesServerCertUsingSni::new();
    let mut fallback: Option<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>)> = None;
    let mut added = 0usize;

    for c in certs.iter().filter(|c| c.Enable) {
        let cert_der = match engine.decode(c.CertBase64.trim()) { Ok(v) => v, Err(_) => continue };
        let key_der = match engine.decode(c.KeyBase64.trim()) { Ok(v) => v, Err(_) => continue };
        let mut cursor = io::Cursor::new(cert_der);
        let chain: Vec<CertificateDer<'static>> =
            match rustls_pemfile::certs(&mut cursor).collect::<Result<_, _>>() { Ok(v) => v, Err(_) => continue };
        if chain.is_empty() { continue; }
        let mut kc = io::Cursor::new(key_der);
        let key = match rustls_pemfile::private_key(&mut kc) { Ok(Some(k)) => k, _ => continue };

        if fallback.is_none() {
            fallback = Some((chain.clone(), key.clone_key()));
        }
        // 按 SNI 分发：每个证书只服务自己配置的域名，之前所有 HTTPS 站点共用第一张证书
        let signing = match tokio_rustls::rustls::crypto::ring::sign::any_supported_type(&key) {
            Ok(v) => v,
            Err(_) => continue,
        };
        let certified = Arc::new(CertifiedKey::new(chain, signing));
        for d in c.Domains.iter().map(|d| d.trim()).filter(|d| !d.is_empty()) {
            if resolver.add(d, (*certified).clone()).is_ok() { added += 1; }
        }
    }

    let builder = tokio_rustls::rustls::ServerConfig::builder().with_no_client_auth();
    if added > 0 {
        return Some(Arc::new(builder.with_cert_resolver(Arc::new(resolver))));
    }
    // 没有任何域名标注时退回单证书，保证老配置仍可用
    let (chain, key) = fallback?;
    Some(Arc::new(builder.with_single_cert(chain, key).ok()?))
}

async fn run_rule(
    rule: ReverseProxyRule,
    certs: Vec<SSLCertficate>,
    state: Arc<AppState>,
    cancel: CancellationToken,
) {
    let addr = if rule.ListenIP.is_empty() || rule.ListenIP == "0.0.0.0" {
        SocketAddr::new("0.0.0.0".parse().unwrap(), rule.ListenPort)
    } else {
        SocketAddr::new(rule.ListenIP.parse().unwrap_or("0.0.0.0".parse().unwrap()), rule.ListenPort)
    };
    let sock = match bind_socket(addr, true) {
        Ok(s) => s,
        Err(e) => {
            state.logs.push("error", format!("反向代理监听 {addr} 失败: {e}"));
            return;
        }
    };
    let listener = match TcpListener::from_std(sock.into()) {
        Ok(l) => l,
        Err(e) => {
            state.logs.push("error", format!("反向代理监听转换失败: {e}"));
            return;
        }
    };
    let tls = if rule.EnableTLS {
        match build_tls(&certs) {
            Some(c) => Some(TlsAcceptor::from(c)),
            None => {
                state.logs.push("error", format!("反向代理 {addr} 启用 TLS 但没有可用证书"));
                None
            }
        }
    } else {
        None
    };
    state.logs.push("info", format!("反向代理已监听 {addr}{}", if tls.is_some() { " (TLS)" } else { "" }));

    let rule = Arc::new(rule);
    let http_client = reqwest::Client::builder()
        .pool_max_idle_per_host(2048)
        .pool_idle_timeout(Duration::from_secs(90))
        .tcp_nodelay(true)
        .http1_only()
        .build()
        .unwrap_or_default();
    let rr = Arc::new(AtomicUsize::new(0));

    loop {
        let accept = tokio::select! {
            _ = cancel.cancelled() => break,
            r = listener.accept() => r,
        };
        let (stream, peer) = match accept {
            Ok(v) => v,
            Err(_) => continue,
        };
        let _ = stream.set_nodelay(true);
        let tls = tls.clone();
        let rule = rule.clone();
        let st = state.clone();
        let client = http_client.clone();
        let rr = rr.clone();
        tokio::spawn(async move {
            let svc_st = st.clone();
            let svc = hyper::service::service_fn(move |req: Request<Incoming>| {
                handle(
                    req,
                    peer.ip(),
                    rule.clone(),
                    svc_st.clone(),
                    client.clone(),
                    rr.clone(),
                )
            });
            let builder = auto::Builder::new(TokioExecutor::new());
            let result = if let Some(acceptor) = tls {
                match acceptor.accept(stream).await {
                    Ok(s) => builder.serve_connection(TokioIo::new(s), svc).await,
                    Err(e) => {
                        st.logs.push("warn", format!("TLS 握手失败 {peer}: {e}"));
                        return;
                    }
                }
            } else {
                builder.serve_connection(TokioIo::new(stream), svc).await
            };
            if let Err(e) = result {
                st.logs.push("warn", format!("HTTP 连接处理异常 {peer}: {e}"));
            }
        });
    }
}

fn text_response(status: u16, body: impl Into<String>, extra: &[(&str, &str)]) -> Response<RBody> {
    let mut b = Response::builder().status(status).header("content-type", "text/plain; charset=utf-8");
    for (k, v) in extra {
        b = b.header(*k, *v);
    }
    b.body(Full::<Bytes>::new(Bytes::from(body.into())).map_err(|e| match e {}).boxed())
        .unwrap()
}

async fn handle(
    req: Request<Incoming>,
    remote_ip: std::net::IpAddr,
    rule: Arc<ReverseProxyRule>,
    state: Arc<AppState>,
    client: reqwest::Client,
    rr: Arc<AtomicUsize>,
) -> Result<Response<RBody>, io::Error> {
    state.http_requests.fetch_add(1, Ordering::Relaxed);
    let cfg = state.config();
    let method = req.method().clone();
    let uri = req.uri().clone();
    let path = uri.path().to_string();
    let query = uri.query().unwrap_or("").to_string();
    let headers: Vec<(String, String)> = req
        .headers()
        .iter()
        .map(|(k, v)| (k.as_str().to_string(), v.to_str().unwrap_or("").to_string()))
        .collect();
    let host = headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("host"))
        .map(|(_, v)| v.split(':').next().unwrap_or("").to_string())
        .unwrap_or_default();
    let ua = headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("user-agent"))
        .map(|(_, v)| v.clone())
        .unwrap_or_default();

    if let Some(blocked) = crate::security::waf_check(
        method.as_str(), &uri.to_string(), &headers, &[], &cfg.WAFConfigure, &state,
    ) {
        return Ok(blocked);
    }

    let sub: &SubRule = rule
        .ProxyList
        .iter()
        .find(|p| p.Enable && p.Domains.iter().any(|d| d.eq_ignore_ascii_case(&host)))
        .map(|p| &p.SubRule)
        .unwrap_or(&rule.DefaultProxy);

    if sub.CustomRobotTxt && path == "/robots.txt" {
        return Ok(text_response(200, sub.RobotTxt.clone(), &[]));
    }

    let trusted = parse_cidrs_cached(&sub.TrustedCIDRsStrList);
    let real_ip = client_ip(remote_ip, &headers, &trusted, &sub.RemoteIPHeaders);
    let wl_items: Vec<String> = cfg.WhiteListConfigure.WhiteList.iter().map(|i| i.IP.clone()).collect();
    let bl_items: Vec<String> = cfg.BlackListConfigure.BlackList.iter().map(|i| i.IP.clone()).collect();
    let whitelist = parse_cidrs_cached(&wl_items);
    let blacklist = parse_cidrs_cached(&bl_items);

    // 安全组：此前 SafeGroupList 只在增删查里出现，反代从不引用，等于死配置
    if !sub.SafeGroupKey.is_empty() {
        if let Some(g) = cfg.SafeGroupList.iter().find(|g| g.Enable && g.Key == sub.SafeGroupKey) {
            let nets = parse_cidrs_cached(&g.CIDRs);
            let hit = nets.iter().any(|n| n.contains(&real_ip));
            let deny = if g.Mode.as_str() == "allow" { !hit } else { hit };
            if deny {
                return Ok(text_response(403, "Forbidden", &[]));
            }
        }
    }
    match sub.SafeIPMode.as_str() {
        "whitelist" if !whitelist.iter().any(|n| n.contains(&real_ip)) => {
            return Ok(text_response(403, "Forbidden", &[]));
        }
        "blacklist" if blacklist.iter().any(|n| n.contains(&real_ip)) => {
            return Ok(text_response(403, "Forbidden", &[]));
        }
        _ => {}
    }
    if !sub.UserAgentfilter.is_empty() {
        let hit = sub.UserAgentfilter.iter().any(|f| ua.contains(f));
        match sub.SafeUserAgentMode.as_str() {
            "whitelist" if !hit => return Ok(text_response(403, "Forbidden", &[])),
            "blacklist" if hit => return Ok(text_response(403, "Forbidden", &[])),
            _ => {}
        }
    }
    if sub.EnableBasicAuth && !sub.BasicAuthUser.is_empty() {
        let auth = headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("authorization"))
            .map(|(_, v)| v.as_str())
            .unwrap_or("");
        use base64::Engine;
        let expect = format!(
            "Basic {}",
            base64::engine::general_purpose::STANDARD.encode(format!("{}:{}", sub.BasicAuthUser, sub.BasicAuthPasswd))
        );
        if auth != expect {
            return Ok(text_response(401, "Unauthorized", &[("www-authenticate", "Basic realm=\"Authorization Required\"")]));
        }
    }

    // URL 重写 / Header 改写 / 重定向（在路由与转发之前生效）
    let (rw_path, redirect, extra_headers) =
        crate::rewrite::apply(&cfg.RewriteRuleList, &rule.RuleKey, &path);
    if let Some((code, loc)) = redirect {
        let h = vec![("location", loc.as_str())];
        return Ok(text_response(code, String::new(), &h));
    }
    let locations = if sub.Locations.is_empty() {
        vec!["/".to_string()]
    } else {
        sub.Locations.clone()
    };
    let idx = rr.fetch_add(1, Ordering::Relaxed) % locations.len();
    let location = &locations[idx];
    let target = if location.starts_with("http://") || location.starts_with("https://") {
        let base = location.trim_end_matches('/');
        format!("{base}{rw_path}{}", if query.is_empty() { String::new() } else { format!("?{query}") })
    } else if location.starts_with('/') {
        let base = location.trim_end_matches('/');
        format!("{base}{rw_path}{}", if query.is_empty() { String::new() } else { format!("?{query}") })
    } else {
        format!("/{rw_path}{}", if query.is_empty() { String::new() } else { format!("?{query}") })
    };
    let target_url = if location.starts_with("http") {
        target
    } else {
        format!("http://{target}")
    };

    let mut upstream = client.request(method.clone(), &target_url);
    for (k, v) in &headers {
        let lower = k.to_ascii_lowercase();
        if matches!(lower.as_str(), "host" | "connection" | "content-length" | "transfer-encoding" | "accept-encoding") {
            continue;
        }
        // 非法头名直接跳过：unwrap 在 panic=abort 下会直接杀掉整个进程
        if let (Ok(name), Ok(val)) = (HeaderName::from_bytes(k.as_bytes()), HeaderValue::from_str(v.as_str())) {
            upstream = upstream.header(name, val);
        }
    }
    for (k, v) in &extra_headers {
        if let Ok(name) = HeaderName::from_bytes(k.as_bytes()) {
            upstream = upstream.header(name, v.as_str());
        }
    }
    if sub.AddRemoteIPToHeader && !sub.AddRemoteIPHeaderKey.is_empty() {
        if let Ok(name) = HeaderName::from_bytes(sub.AddRemoteIPHeaderKey.as_bytes()) {
            upstream = upstream.header(name, real_ip.to_string());
        }
    }
    let body_stream = req.into_body().into_data_stream().map(|r| r.map(|b| b));
    let upstream_resp = match upstream.body(reqwest::Body::wrap_stream(body_stream)).send().await {
        Ok(r) => r,
        Err(e) => {
            state.logs.push("warn", format!("上游请求失败 {target_url}: {e}"));
            return Ok(text_response(502, "Bad Gateway", &[]));
        }
    };

    let status = upstream_resp.status().as_u16();
    let mut builder = Response::builder().status(status);
    for (k, v) in upstream_resp.headers() {
        let lower = k.as_str().to_ascii_lowercase();
        if matches!(lower.as_str(), "connection" | "transfer-encoding" | "content-length") {
            continue;
        }
        // 上游响应头可能含非法字节（恶意上游/中间设备），绝不能 unwrap
        if let (Ok(name), Ok(val)) = (HeaderName::from_bytes(k.as_str().as_bytes()), HeaderValue::from_bytes(v.as_bytes())) {
            builder = builder.header(name, val);
        }
    }
    let stream = upstream_resp.bytes_stream().map(|r| r.map_err(io::Error::other).map(Frame::data));
    let resp = match builder.body(BodyExt::boxed(StreamBody::new(stream))) {
        Ok(r) => r,
        Err(_) => return Ok(text_response(502, "Bad Gateway", &[])),
    };

    if sub.EnableAccessLog {
        state.logs.push(
            "access",
            format!(
                "{} {} {} -> {} status={} ip={}",
                rule.RuleKey, method, host, target_url, status, real_ip
            ),
        );
    }
    if status >= 400 {
        crate::notify::fire(&state, "error", "反向代理上游异常",
            &format!("{} {} → {} status={}", rule.RuleKey, host, target_url, status));
    }
    Ok(resp)
}
