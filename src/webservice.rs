//! Web 服务：静态网站、重定向、路径前缀反代。
use crate::config::AppState;
use crate::extra_config::WebService;
use crate::netutil::bind_socket;
use bytes::Bytes;
use dashmap::DashMap;
use futures_util::StreamExt;
use http_body_util::{BodyExt, Full, StreamBody};
use hyper::body::Incoming;
use hyper::{Request, Response};
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto;
use std::io;
use std::net::SocketAddr;
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;
use tokio_util::sync::CancellationToken;

type RBody = http_body_util::combinators::BoxBody<Bytes, io::Error>;

struct Running { cancel: CancellationToken, signature: u64 }

pub struct WebServiceManager {
    state: Arc<AppState>,
    running: DashMap<String, Running>,
}

impl WebServiceManager {
    pub fn new(state: Arc<AppState>) -> Arc<Self> {
        Arc::new(Self { state, running: DashMap::new() })
    }
    pub async fn run(self: Arc<Self>) {
        let mut rx = self.state.reload_rx.clone();
        self.apply();
        while rx.changed().await.is_ok() { self.apply(); }
    }
    fn apply(&self) {
        let cfg = self.state.config();
        let mut want: Vec<(String, u64, WebService)> = Vec::new();
        for s in cfg.WebServiceList.iter().filter(|s| s.Enable && s.ListenPort > 0) {
            let mut sig = 0u64;
            for b in serde_json::to_vec(s).unwrap_or_default() { sig = sig.wrapping_mul(131).wrapping_add(b as u64); }
            want.push((s.Key.clone(), sig, s.clone()));
        }
        self.running.retain(|k, v| {
            if want.iter().find(|(key, ..)| key == k).map_or(true, |(_, sig, ..)| *sig != v.signature) {
                v.cancel.cancel(); false
            } else { true }
        });
        for (key, sig, svc) in want {
            if self.running.contains_key(&key) { continue; }
            let cancel = CancellationToken::new();
            let st = self.state.clone();
            let task_cancel = cancel.clone();
            tokio::spawn(async move { serve(svc, st, task_cancel).await });
            self.running.insert(key, Running { cancel, signature: sig });
        }
    }
}

fn resp(status: u16, bytes: Bytes, ct: &str) -> Response<RBody> {
    Response::builder().status(status).header("content-type", ct)
        .body(Full::<Bytes>::new(bytes).map_err(|e| match e {}).boxed()).unwrap()
}

fn safe_join(root: &str, uri_path: &str) -> Option<PathBuf> {
    let root = Path::new(root).canonicalize().ok()?;
    let decoded = percent_decode(uri_path);
    let mut p = root.clone();
    for c in Path::new(&decoded).components() {
        match c {
            Component::Normal(s) => p.push(s),
            Component::CurDir => {},
            Component::RootDir => {},
            _ => return None,
        }
    }
    let real = p.canonicalize().ok()?;
    if !real.starts_with(&root) { return None; }
    Some(real)
}

fn percent_decode(s: &str) -> String {
    let b = s.as_bytes(); let mut out = Vec::with_capacity(b.len()); let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' && i + 2 < b.len() {
            if let Ok(v) = u8::from_str_radix(&s[i+1..i+3], 16) { out.push(v); i += 3; continue; }
        }
        out.push(b[i]); i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn mime(p: &Path) -> &'static str {
    match p.extension().and_then(|e| e.to_str()).unwrap_or("").to_ascii_lowercase().as_str() {
        "html" | "htm" => "text/html; charset=utf-8", "js" => "application/javascript; charset=utf-8",
        "css" => "text/css; charset=utf-8", "json" => "application/json", "xml" => "application/xml",
        "png" => "image/png", "jpg" | "jpeg" => "image/jpeg", "gif" => "image/gif",
        "svg" => "image/svg+xml", "ico" => "image/x-icon", "webp" => "image/webp",
        "mp4" => "video/mp4", "mp3" => "audio/mpeg", "pdf" => "application/pdf",
        "zip" => "application/zip", "txt" => "text/plain; charset=utf-8", "wasm" => "application/wasm",
        _ => "application/octet-stream",
    }
}

fn basic_auth_ok(req: &Request<Incoming>, user: &str, pass: &str) -> bool {
    use base64::Engine;
    if user.is_empty() { return true; }
    let auth = req.headers().get("authorization").and_then(|v| v.to_str().ok()).unwrap_or("");
    let decoded = base64::engine::general_purpose::STANDARD
        .decode(auth.strip_prefix("Basic ").unwrap_or("")).unwrap_or_default();
    String::from_utf8_lossy(&decoded) == format!("{user}:{pass}")
}

async fn serve(svc: WebService, state: Arc<AppState>, cancel: CancellationToken) {
    let addr = if svc.ListenIP.is_empty() { SocketAddr::from(([0,0,0,0], svc.ListenPort)) }
        else { SocketAddr::new(svc.ListenIP.parse().unwrap_or("0.0.0.0".parse().unwrap()), svc.ListenPort) };
    let sock = match bind_socket(addr, true) {
        Ok(s) => s,
        Err(e) => { state.logs.push("error", format!("Web服务[{}]监听失败: {e}", svc.Name)); return; }
    };
    let listener = match TcpListener::from_std(sock.into()) { Ok(l) => l, Err(_) => return };
    state.logs.push("info", format!("Web服务[{}]已监听 {} ({})", svc.Name, addr, svc.ServiceType));
    // Web 服务此前从不建 TLS，EnableTLS 勾了也没用
    let tls_acceptor = if svc.EnableTLS {
        let certs = state.config().SSLCertficateList.clone();
        match crate::reverseproxy::admin_tls_config(&certs) {
            Some(c) => Some(TlsAcceptor::from(c)),
            None => {
                state.logs.push("warn", format!("Web服务[{}] 已启用 TLS 但没有可用证书，已按 HTTP 启动", svc.Name));
                None
            }
        }
    } else {
        None
    };
    let svc = Arc::new(svc);
    let client = reqwest::Client::builder().pool_max_idle_per_host(1024).build().unwrap_or_default();
    loop {
        let accept = tokio::select! { _ = cancel.cancelled() => break, r = listener.accept() => r };
        let (stream, _) = match accept { Ok(v) => v, Err(_) => continue };
        let s = svc.clone(); let st = state.clone(); let c = client.clone();
        let acc = tls_acceptor.clone();
        tokio::spawn(async move {
            match acc {
                Some(a) => {
                    if let Ok(tls_stream) = a.accept(stream).await {
                        let f = hyper::service::service_fn(move |req: Request<Incoming>| {
                            handle(req, s.clone(), st.clone(), c.clone())
                        });
                        let _ = auto::Builder::new(TokioExecutor::new())
                            .serve_connection(TokioIo::new(tls_stream), f).await;
                    }
                }
                None => {
                    let f = hyper::service::service_fn(move |req: Request<Incoming>| {
                        handle(req, s.clone(), st.clone(), c.clone())
                    });
                    let _ = auto::Builder::new(TokioExecutor::new())
                        .serve_connection(TokioIo::new(stream), f).await;
                }
            }
        });
    }
}

fn html_escape(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;")
}

fn url_encode_path(s: &str) -> String {
    let mut out = String::new();
    for b in s.as_bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => out.push(*b as char),
            _ => out.push_str(&format!("%{:02X}", b)),
        }
    }
    out
}

/// 目录列表页（此前 ListDirectory 配置项没有实现，勾了也只会 404）
fn dir_listing(dir: &Path, url_path: &str) -> Response<RBody> {
    let mut items: Vec<(String, bool, u64)> = Vec::new();
    if let Ok(rd) = std::fs::read_dir(dir) {
        for e in rd.flatten() {
            let name = e.file_name().to_string_lossy().to_string();
            let md = e.metadata().ok();
            items.push((
                name,
                md.as_ref().map(|m| m.is_dir()).unwrap_or(false),
                md.map(|m| m.len()).unwrap_or(0),
            ));
        }
    }
    items.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.to_lowercase().cmp(&b.0.to_lowercase())));

    let mut html = String::from(
        "<!doctype html><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">",
    );
    html.push_str("<title>Index of ");
    html.push_str(&html_escape(url_path));
    html.push_str("</title><style>body{font-family:system-ui,-apple-system,sans-serif;margin:32px;line-height:2;color:#1b2330}");
    html.push_str("a{color:#4f6ef7;text-decoration:none}a:hover{text-decoration:underline}td{padding-right:24px}td.s{color:#7a869a;text-align:right}</style>");
    html.push_str("<h3>目录：");
    html.push_str(&html_escape(url_path));
    html.push_str("</h3><table>");
    if url_path != "/" {
        html.push_str("<tr><td><a href=\"../\">../</a></td><td class=\"s\"></td></tr>");
    }
    for (name, is_dir, size) in items {
        let base = if url_path.ends_with('/') { url_path.to_string() } else { format!("{url_path}/") };
        let href = format!("{base}{}", url_encode_path(&name));
        html.push_str(&format!(
            "<tr><td><a href=\"{}\">{}{}</a></td><td class=\"s\">{}</td></tr>",
            html_escape(&href),
            html_escape(&name),
            if is_dir { "/" } else { "" },
            if is_dir { String::new() } else { format!("{} B", size) }
        ));
    }
    html.push_str("</table>");
    resp(200, Bytes::from(html), "text/html; charset=utf-8")
}

async fn handle(req: Request<Incoming>, svc: Arc<WebService>, state: Arc<AppState>, client: reqwest::Client)
    -> Result<Response<RBody>, io::Error>
{
    state.http_requests.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    if svc.EnableBasicAuth && !basic_auth_ok(&req, &svc.BasicAuthUser, &svc.BasicAuthPasswd) {
        return Ok(Response::builder().status(401).header("www-authenticate", "Basic realm=\"Authorization Required\"")
            .body(Full::<Bytes>::new(Bytes::from_static(b"Unauthorized")).map_err(|e| match e {}).boxed()).unwrap());
    }
    let path = req.uri().path().to_string();
    let method = req.method().clone();
    let started = std::time::Instant::now();
    let query = req.uri().query().unwrap_or("").to_string();
    let host = req.headers().get("host").and_then(|v| v.to_str().ok()).unwrap_or("").to_string();
    if !svc.Domain.is_empty() && !svc.Domain.split(',').any(|d| d.trim().eq_ignore_ascii_case(host.split(':').next().unwrap_or(""))) {
        return Ok(resp(403, Bytes::from_static(b"Forbidden"), "text/plain"));
    }
    for h in &svc.CustomHeaders {
        if let Some((k, v)) = h.split_once(':') { let _ = (k, v); }
    }
    let out = match svc.ServiceType.as_str() {
        "redirect" => {
            let sep = if svc.RedirectURL.contains('?') { "&" } else { "?" };
            let target = if query.is_empty() { svc.RedirectURL.clone() } else { format!("{}{}{}", svc.RedirectURL, sep, query) };
            let code = if (300..=399).contains(&svc.RedirectCode) { svc.RedirectCode } else { 302 };
            let mut b = Response::builder().status(code).header("location", target.as_str());
            for h in &svc.CustomHeaders {
                if let Some((k, v)) = h.split_once(':') {
                    if let (Ok(n), Ok(val)) = (hyper::header::HeaderName::from_bytes(k.trim().as_bytes()), hyper::header::HeaderValue::from_str(v.trim())) {
                        b = b.header(n, val);
                    }
                }
            }
            Ok(b.body(Full::<Bytes>::new(Bytes::new()).map_err(|e| match e {}).boxed()).unwrap())
        }
        "reverse" => {
            let target = format!("{}{}{}", svc.Root.trim_end_matches('/'), path, if query.is_empty() { String::new() } else { format!("?{query}") });
            let mut r = client.request(req.method().clone(), &target);
            for (k, v) in req.headers() {
                if matches!(k.as_str().to_ascii_lowercase().as_str(), "host" | "content-length" | "connection") { continue; }
                r = r.header(k.clone(), v.clone());
            }
            let body = req.into_body().into_data_stream();
            match r.body(reqwest::Body::wrap_stream(body)).send().await {
                Ok(up) => {
                    let status = up.status().as_u16();
                    let mut b = Response::builder().status(status);
                    for (k, v) in up.headers() {
                        if matches!(k.as_str().to_ascii_lowercase().as_str(), "connection" | "transfer-encoding") { continue; }
                        b = b.header(k.clone(), v.clone());
                    }
                    let st = up.bytes_stream().map(|r| r.map_err(io::Error::other).map(http_body::Frame::data));
                    Ok(b.body(BodyExt::boxed(StreamBody::new(st))).unwrap())
                }
                Err(_) => Ok(resp(502, Bytes::from_static(b"Bad Gateway"), "text/plain")),
            }
        }
        _ => {
            let mut p = safe_join(&svc.Root, &path).unwrap_or_default();
            if p.is_dir() || path.ends_with('/') {
                let idx = if svc.Index.is_empty() { "index.html".to_string() } else { svc.Index.clone() };
                let candidate = p.join(&idx);
                if candidate.is_file() {
                    p = candidate;
                } else if svc.ListDirectory {
                    return Ok(dir_listing(&p, &path));
                } else {
                    p = candidate;
                }
            }
            match tokio::fs::read(&p).await {
                Ok(bytes) => {
                    let mut b = Response::builder().status(200).header("content-type", mime(&p));
                    for h in &svc.CustomHeaders {
                        if let Some((k, v)) = h.split_once(':') {
                            if let (Ok(n), Ok(val)) = (hyper::header::HeaderName::from_bytes(k.trim().as_bytes()), hyper::header::HeaderValue::from_str(v.trim())) { b = b.header(n, val); }
                        }
                    }
                    Ok(b.body(Full::<Bytes>::new(Bytes::from(bytes)).map_err(|e| match e {}).boxed()).unwrap())
                }
                Err(_) => Ok(resp(404, Bytes::from_static(b"404 Not Found"), "text/plain")),
            }
        }
    };
    if svc.EnableAccessLog {
        let status = out.as_ref().map(|r| r.status().as_u16()).unwrap_or(500);
        state.logs.push(
            "access",
            format!("web[{}] {} {} status={} {}ms", svc.Name, method, path, status, started.elapsed().as_millis()),
        );
    }
    out
}
