//! 文件服务：WebDAV、FTP、文件浏览器。
use crate::config::AppState;
use crate::extra_config::{FileShareUser, FTPConfigure, WebDAVConfigure, FileBrowserConfigure};
use bytes::Bytes;
use dashmap::DashMap;
use futures_util::{SinkExt, StreamExt};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::{Request, Response};
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto;
use std::io;
use std::net::{IpAddr, SocketAddr, TcpListener as StdTcpListener};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU16, Ordering};
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_util::sync::CancellationToken;

type RBody = http_body_util::combinators::BoxBody<Bytes, io::Error>;

struct RunningService { cancel: CancellationToken, sig: u64, handle: tokio::task::JoinHandle<()> }

pub struct FileServiceManager {
    state: Arc<AppState>,
    running: DashMap<&'static str, RunningService>,
}

fn cfg_sig<T: serde::Serialize>(v: &T) -> u64 {
    let mut sig = 0u64;
    for b in serde_json::to_vec(v).unwrap_or_default() {
        sig = sig.wrapping_mul(131).wrapping_add(b as u64);
    }
    sig
}

impl FileServiceManager {
    pub fn new(state: Arc<AppState>) -> Arc<Self> {
        Arc::new(Self { state, running: DashMap::new() })
    }
    pub async fn run(self: Arc<Self>) {
        let mut rx = self.state.reload_rx.clone();
        self.apply().await;
        while rx.changed().await.is_ok() { self.apply().await; }
    }

    /// 配置变化时取消旧监听再启动新的。此前是无条件 spawn 且不取消旧任务，
    /// 结果既改不动配置（旧任务仍在跑），又会端口冲突刷一屏「监听失败」。
    async fn restart_if_changed<F>(&self, key: &'static str, sig: u64, build: F)
    where
        F: FnOnce(CancellationToken) -> tokio::task::JoinHandle<()>,
    {
        if let Some(r) = self.running.get(key) {
            if r.sig == sig {
                return;
            }
        }
        // 先取消并等旧任务真正退出（释放监听端口），否则新任务绑定会失败
        if let Some((_, old)) = self.running.remove(key) {
            old.cancel.cancel();
            let _ = tokio::time::timeout(std::time::Duration::from_secs(3), old.handle).await;
        }
        let cancel = CancellationToken::new();
        let handle = build(cancel.clone());
        self.running.insert(key, RunningService { cancel, sig, handle });
    }

    async fn stop(&self, key: &'static str) {
        if let Some((_, r)) = self.running.remove(key) {
            r.cancel.cancel();
            let _ = tokio::time::timeout(std::time::Duration::from_secs(3), r.handle).await;
        }
    }

    async fn apply(&self) {
        let cfg = self.state.config();

        if cfg.WebDAVConfigure.Enable {
            let c = cfg.WebDAVConfigure.clone();
            let st = self.state.clone();
            self.restart_if_changed("webdav", cfg_sig(&c), move |cancel| {
                let st2 = st.clone();
                tokio::spawn(async move { webdav_server(c, st2, cancel).await })
            }).await;
        } else {
            self.stop("webdav").await;
        }

        if cfg.FTPConfigure.Enable {
            let c = cfg.FTPConfigure.clone();
            let st = self.state.clone();
            self.restart_if_changed("ftp", cfg_sig(&c), move |cancel| {
                let st2 = st.clone();
                tokio::spawn(async move { ftp_server(c, st2, cancel).await })
            }).await;
        } else {
            self.stop("ftp").await;
        }

        if cfg.FileBrowserConfigure.Enable {
            let c = cfg.FileBrowserConfigure.clone();
            let st = self.state.clone();
            self.restart_if_changed("browser", cfg_sig(&c), move |cancel| {
                let st2 = st.clone();
                tokio::spawn(async move { browser_server(c, st2, cancel).await })
            }).await;
        } else {
            self.stop("browser").await;
        }
    }
}

fn decode(s: &str) -> String {
    let b = s.as_bytes(); let mut o = Vec::with_capacity(b.len()); let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' && i + 2 < b.len() {
            if let Ok(v) = u8::from_str_radix(&s[i+1..i+3], 16) { o.push(v); i += 3; continue; }
        }
        o.push(b[i]); i += 1;
    }
    String::from_utf8_lossy(&o).into_owned()
}

/// 路径必须落在 base 之内（同时防符号链接逃逸）。
fn within(base: &Path, p: &Path) -> bool {
    match p.canonicalize() {
        Ok(real) => real.starts_with(base),
        Err(_) => p.starts_with(base),
    }
}

fn resolve(root: &str, uri: &str) -> PathBuf {
    let base = Path::new(root).canonicalize().unwrap_or_else(|_| PathBuf::from(root));
    let mut p = base.clone();
    for c in Path::new(&decode(uri)).components() {
        match c { Component::Normal(s) => p.push(s), Component::CurDir | Component::RootDir => {}, _ => {} }
    }
    let _ = std::fs::create_dir_all(&base);
    if !within(&base, &p) { return base; }
    p
}

fn check_auth(req: &Request<Incoming>, users: &[FileShareUser]) -> Option<FileShareUser> {
    use base64::Engine;
    let auth = req.headers().get("authorization").and_then(|v| v.to_str().ok()).unwrap_or("");
    let raw = base64::engine::general_purpose::STANDARD.decode(auth.strip_prefix("Basic ").unwrap_or("")).unwrap_or_default();
    let pair = String::from_utf8_lossy(&raw);
    let (u, p) = pair.split_once(':')?;
    users.iter().find(|x| x.Username == u && x.Password == p).cloned()
}

fn xml_escape(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;")
}

async fn webdav_server(cfg: WebDAVConfigure, state: Arc<AppState>, cancel: CancellationToken) {
    let addr = SocketAddr::new(cfg.ListenIP.parse().unwrap_or("0.0.0.0".parse().unwrap()), cfg.ListenPort);
    let listener = match TcpListener::bind(addr).await { Ok(l) => l, Err(e) => { state.logs.push("error", format!("WebDAV 监听失败: {e}")); return; } };
    state.logs.push("info", format!("WebDAV 已监听 {addr}"));
    let cfg = Arc::new(cfg);
    loop {
        let accept = tokio::select! {
            _ = cancel.cancelled() => break,
            r = listener.accept() => r,
        };
        let (stream, _) = match accept { Ok(v) => v, Err(_) => continue };
        let c = cfg.clone(); let st = state.clone();
        tokio::spawn(async move {
            let svc = hyper::service::service_fn(move |req: Request<Incoming>| webdav_handle(req, c.clone(), st.clone()));
            let _ = auto::Builder::new(TokioExecutor::new()).serve_connection(TokioIo::new(stream), svc).await;
        });
    }
}

async fn webdav_handle(req: Request<Incoming>, cfg: Arc<WebDAVConfigure>, state: Arc<AppState>) -> Result<Response<RBody>, io::Error> {
    let user = if cfg.EnableBasicAuth {
        match check_auth(&req, &cfg.Users) {
            Some(u) => u,
            None => return Ok(Response::builder().status(401).header("www-authenticate", "Basic realm=\"WebDAV\"")
                .body(Full::<Bytes>::new(Bytes::new()).map_err(|e| match e {}).boxed()).unwrap()),
        }
    } else { FileShareUser { Root: cfg.PathPrefix.clone(), AllowWrite: true, ..Default::default() } };
    let root = if user.Root.is_empty() { &cfg.PathPrefix } else { &user.Root };
    let uri = req.uri().path().to_string();
    let p = resolve(root, &uri);
    let method = req.method().clone();
    let m = method.as_str();
    let destination = req.headers().get("destination").and_then(|v| v.to_str().ok()).map(|s| s.to_string());
    let body = match req.into_body().collect().await { Ok(b) => b.to_bytes(), Err(_) => Bytes::new() };
    let mut r = Response::builder();
    let (status, out, ct): (u16, Bytes, &str) = match m {
        "OPTIONS" => (200, Bytes::new(), "text/plain"),
        "PROPFIND" | "PROPSTAT" => {
            // 目录扫描是阻塞 IO，放到 blocking 线程池，避免卡住 Tokio 工作线程
            let dir = p.clone();
            let (entries, meta) = tokio::task::spawn_blocking(move || {
                let mut entries: Vec<(std::path::PathBuf, bool, u64)> = Vec::new();
                let mut is_dir = false;
                if let Ok(md) = std::fs::metadata(&dir) {
                    is_dir = md.is_dir();
                    entries.push((dir.clone(), is_dir, md.len()));
                    if is_dir {
                        if let Ok(rd) = std::fs::read_dir(&dir) {
                            for e in rd.flatten() {
                                let path = e.path();
                                let (d, len) = std::fs::metadata(&path)
                                    .map(|m| (m.is_dir(), m.len()))
                                    .unwrap_or((false, 0));
                                entries.push((path, d, len));
                            }
                        }
                    }
                }
                (entries, is_dir)
            })
            .await
            .unwrap_or((Vec::new(), false));
            let _ = meta;
            let mut xml = String::from("<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<D:multistatus xmlns:D=\"DAV:\">");
            for (e, isdir, len) in &entries {
                let name = e.file_name().and_then(|n| n.to_str()).unwrap_or("");
                let href = format!("/{}{}", uri.trim_start_matches('/'), if e == &p { "" } else { name });
                xml.push_str(&format!(
                    "<D:response><D:href>{}</D:href><D:propstat><D:prop><D:displayname>{}</D:displayname><D:resourcetype>{}</D:resourcetype><D:getcontentlength>{}</D:getcontentlength></D:prop><D:status>HTTP/1.1 200 OK</D:status></D:propstat></D:response>",
                    xml_escape(&href), xml_escape(name),
                    if *isdir { "<D:collection/>" } else { "" },
                    len
                ));
            }
            xml.push_str("</D:multistatus>");
            r = r.header("dav", "1,2");
            (207, Bytes::from(xml), "application/xml; charset=utf-8")
        }
        "GET" | "HEAD" => match tokio::fs::read(&p).await {
            Ok(b) => (200, Bytes::from(b), "application/octet-stream"),
            Err(_) => (404, Bytes::from_static(b"Not Found"), "text/plain"),
        },
        "PUT" => {
            if user.ReadOnly || !user.AllowWrite { (403, Bytes::from_static(b"Forbidden"), "text/plain") }
            else if body.len() > cfg.MaxBodyMB.saturating_mul(1024*1024).max(64*1024*1024) { (413, Bytes::from_static(b"Too Large"), "text/plain") }
            else if let Some(parent) = p.parent() {
                let _ = tokio::fs::create_dir_all(parent).await;
                match tokio::fs::write(&p, &body).await { Ok(_) => (201, Bytes::new(), "text/plain"), Err(_) => (500, Bytes::from_static(b"Write error"), "text/plain") }
            } else { (400, Bytes::new(), "text/plain") }
        }
        "DELETE" => {
            if user.ReadOnly || !user.AllowWrite {
                (403, Bytes::from_static(b"Forbidden"), "text/plain")
            } else {
                match if p.is_dir() { tokio::fs::remove_dir_all(&p).await } else { tokio::fs::remove_file(&p).await } {
                    Ok(_) => (204, Bytes::new(), "text/plain"), Err(_) => (404, Bytes::new(), "text/plain")
                }
            }
        }
        "MKCOL" => match tokio::fs::create_dir(&p).await { Ok(_) => (201, Bytes::new(), "text/plain"), Err(_) => (405, Bytes::new(), "text/plain") },
        "COPY" | "MOVE" => {
            if let Some(d) = destination.clone() {
                let target = resolve(root, &d);
                let ok = if m == "MOVE" { tokio::fs::rename(&p, &target).await } else { tokio::fs::copy(&p, &target).await.map(|_| ()) };
                match ok { Ok(_) => (201, Bytes::new(), "text/plain"), Err(_) => (500, Bytes::new(), "text/plain") }
            } else { (400, Bytes::new(), "text/plain") }
        }
        _ => (405, Bytes::new(), "text/plain"),
    };
    if m == "OPTIONS" { r = r.header("dav", "1,2").header("allow", "OPTIONS,PROPFIND,GET,HEAD,PUT,DELETE,MKCOL,COPY,MOVE"); }
    state.bytes_out.fetch_add(out.len() as u64, Ordering::Relaxed);
    Ok(r.status(status).header("content-type", ct)
        .body(Full::<Bytes>::new(out).map_err(|e| match e {}).boxed()).unwrap())
}

async fn ftp_server(cfg: FTPConfigure, state: Arc<AppState>, cancel: CancellationToken) {
    let addr = SocketAddr::new(cfg.ListenIP.parse().unwrap_or("0.0.0.0".parse().unwrap()), cfg.ListenPort);
    let listener = match StdTcpListener::bind(addr) { Ok(l) => l, Err(e) => { state.logs.push("error", format!("FTP 监听失败: {e}")); return; } };
    let _ = listener.set_nonblocking(true);
    let listener = match TcpListener::from_std(listener) { Ok(l) => l, Err(_) => return };
    state.logs.push("info", format!("FTP 已监听 {addr}"));
    let passive = Arc::new(AtomicU16::new(cfg.PassivePortStart.max(1024)));
    let cfg = Arc::new(cfg);
    loop {
        let accept = tokio::select! {
            _ = cancel.cancelled() => break,
            r = listener.accept() => r,
        };
        let (stream, _) = match accept { Ok(v) => v, Err(_) => continue };
        let c = cfg.clone(); let st = state.clone(); let ps = passive.clone();
        tokio::spawn(async move { ftp_session(stream, c, st, ps).await });
    }
}

async fn ftp_session(mut stream: TcpStream, cfg: Arc<FTPConfigure>, state: Arc<AppState>, passive: Arc<AtomicU16>) {
    let _ = stream.write_all(format!("220 {}\r\n", cfg.Banner).as_bytes()).await;
    let mut user = String::new();
    let mut authed = false;
    // 配置了用户则强制登录；未配置用户时允许匿名只读，写操作需显式放开
    let require_auth = !cfg.Users.is_empty();
    let mut cwd = PathBuf::from("/");
    let mut pasv: Option<StdTcpListener> = None;
    let mut buf = vec![0u8; 8192];
    // 被动模式必须返回客户端能连到的真实地址，固定 127,0,0,1 会让公网客户端无法连接
    let pasv_ip = match stream.local_addr().map(|a| a.ip()) {
        Ok(std::net::IpAddr::V4(v4)) if !v4.is_loopback() && !v4.is_unspecified() => {
            let o = v4.octets(); format!("{},{},{},{}", o[0], o[1], o[2], o[3])
        }
        _ => "127,0,0,1".to_string(),
    };
    loop {
        let n = match stream.read(&mut buf).await { Ok(0) | Err(_) => break, Ok(n) => n };
        let line = String::from_utf8_lossy(&buf[..n]).trim().to_string();
        let (cmd, arg) = line.split_once(' ').unwrap_or((&line, ""));
        let cmd = cmd.to_ascii_uppercase();
        let readonly_user = authed
            && cfg.Users.iter().find(|u| u.Username == user).map_or(false, |u| u.ReadOnly);
        let write_cmd = matches!(cmd.as_str(), "STOR" | "DELE" | "MKD" | "RMD");
        let denied = (require_auth && !authed
            && !matches!(cmd.as_str(), "USER" | "PASS" | "QUIT" | "SYST" | "FEAT" | "NOOP" | "TYPE"))
            || ((!authed && !cfg.AllowAnonymousWrite || readonly_user) && write_cmd);
        let reply = if denied { "530 Not logged in or write forbidden".to_string() } else { match cmd.as_str() {
            "USER" => { user = arg.to_string(); "331 Password required".to_string() }
            "PASS" => {
                authed = cfg.Users.iter().any(|u| u.Username == user && u.Password == arg);
                if authed { "230 Logged in".to_string() } else { "530 Login incorrect".to_string() }
            }
            "QUIT" => { let _ = stream.write_all(b"221 Bye\r\n").await; break; }
            "SYST" => "215 UNIX Type: L8".to_string(),
            "FEAT" => "211-Features\r\n PASV\r\n SIZE\r\n REST\r\n211 End".to_string(),
            "NOOP" => "200 OK".to_string(),
            "TYPE" => "200 Type set".to_string(),
            "PWD" | "XPWD" => format!("257 \"{}\" is current directory", cwd.display()),
            "CWD" | "XCWD" => {
                let p = resolve_ftp_root(&cfg, &user, &cwd,arg);
                if p.is_dir() { cwd = virtual_cd(&cwd, arg); "250 CWD successful".to_string() } else { "550 No such directory".to_string() }
            }
            "CDUP" => { cwd = ftp_parent(&cwd); "250 CDUP successful".to_string() }
            "PASV" => {
                let port = next_passive(&passive, &cfg);
                match StdTcpListener::bind(("0.0.0.0", port)) {
                    Ok(l) => { let _ = l.set_nonblocking(true); pasv = Some(l); format!("227 Entering Passive Mode ({},{},{})", pasv_ip, port >> 8, port & 0xff) }
                    Err(_) => "425 Can't open passive connection".to_string(),
                }
            }
            "LIST" | "NLST" | "MLSD" => {
                let p = resolve_ftp_root(&cfg, &user, &cwd,"");
                // 目录遍历放到 blocking 线程池
                let dir = p.clone();
                let list = tokio::task::spawn_blocking(move || {
                    let mut list = String::new();
                    if let Ok(rd) = std::fs::read_dir(&dir) {
                        for e in rd.flatten() {
                            let md = e.metadata().ok();
                            list.push_str(&format!("{} 1 owner group {:>12} Jan 01 00:00 {}\r\n",
                                if md.as_ref().map_or(false, |m| m.is_dir()) { "drwxr-xr-x" } else { "-rw-r--r--" },
                                md.map_or(0, |m| m.len()), e.file_name().to_string_lossy()));
                        }
                    }
                    list
                }).await.unwrap_or_default();
                let data = if cmd == "NLST" {
                    list.lines().filter_map(|l| l.split_whitespace().last()).collect::<Vec<_>>().join("\r\n") + "\r\n"
                } else { list };
                if let Some(l) = pasv.take() {
                    let _ = stream.write_all(b"150 Opening data connection\r\n").await;
                    if let Ok((mut ds, _)) = TcpListener::from_std(l).unwrap().accept().await {
                        let _ = ds.write_all(data.as_bytes()).await;
                    }
                    "226 Transfer complete".to_string()
                } else { "425 Use PASV first".to_string() }
            }
            "RETR" => {
                let p = resolve_ftp_root(&cfg, &user, &cwd,arg);
                match tokio::fs::read(&p).await {
                    Ok(data) => {
                        if let Some(l) = pasv.take() {
                            let _ = stream.write_all(b"150 Opening data connection\r\n").await;
                            if let Ok((mut ds, _)) = TcpListener::from_std(l).unwrap().accept().await { let _ = ds.write_all(&data).await; }
                            state.bytes_out.fetch_add(data.len() as u64, Ordering::Relaxed);
                            "226 Transfer complete".to_string()
                        } else { "425 Use PASV first".to_string() }
                    }
                    Err(_) => "550 File not found".to_string(),
                }
            }
            "STOR" => {
                if !authed && !cfg.AllowAnonymousWrite { "530 Not logged in".to_string() }
                else if let Some(l) = pasv.take() {
                    let _ = stream.write_all(b"150 Opening data connection\r\n").await;
                    let p = resolve_ftp_root(&cfg, &user, &cwd,arg);
                    if let Some(parent) = p.parent() { let _ = tokio::fs::create_dir_all(parent).await; }
                    let mut data = Vec::new();
                    if let Ok((mut ds, _)) = TcpListener::from_std(l).unwrap().accept().await { let _ = ds.read_to_end(&mut data).await; }
                    let _ = tokio::fs::write(&p, &data).await;
                    state.bytes_in.fetch_add(data.len() as u64, Ordering::Relaxed);
                    "226 Transfer complete".to_string()
                } else { "425 Use PASV first".to_string() }
            }
            "DELE" | "MKD" | "RMD" => {
                let p = resolve_ftp_root(&cfg, &user, &cwd,arg);
                let ok = match cmd.as_str() {
                    "DELE" => tokio::fs::remove_file(&p).await,
                    "MKD" => tokio::fs::create_dir(&p).await,
                    _ => tokio::fs::remove_dir(&p).await,
                };
                if ok.is_ok() { "250 OK".to_string() } else { "550 Operation failed".to_string() }
            }
            "SIZE" => {
                let p = resolve_ftp_root(&cfg, &user, &cwd,arg);
                match tokio::fs::metadata(&p).await { Ok(m) => format!("213 {}", m.len()), Err(_) => "550 Not found".to_string() }
            }
            _ => "502 Command not implemented".to_string(),
        } };
        if stream.write_all(format!("{reply}\r\n").as_bytes()).await.is_err() { break; }
    }
}

fn next_passive(p: &Arc<AtomicU16>, cfg: &FTPConfigure) -> u16 {
    let cur = p.fetch_add(1, Ordering::Relaxed);
    if cur >= cfg.PassivePortEnd || cur == 0 { p.store(cfg.PassivePortStart.max(1024), Ordering::Relaxed); cfg.PassivePortStart.max(1024) } else { cur }
}
fn ftp_parent(p: &Path) -> PathBuf { p.parent().unwrap_or(Path::new("/")).to_path_buf() }
fn virtual_cd(p: &Path, arg: &str) -> PathBuf {
    if arg.starts_with('/') { PathBuf::from(arg) } else { p.join(arg) }
}
fn resolve_ftp_root(cfg: &FTPConfigure, user: &str, cwd: &Path, arg: &str) -> PathBuf {
    let root = cfg.Users.iter().find(|u| u.Username == user)
        .map(|u| u.Root.clone()).filter(|s| !s.is_empty())
        .unwrap_or_else(|| cfg.Root.clone());
    let root = if root.is_empty() { ".".to_string() } else { root };
    let base = Path::new(&root).canonicalize().unwrap_or_else(|_| PathBuf::from(&root));
    let joined = if arg.starts_with('/') { PathBuf::from(arg) } else { cwd.join(arg) };
    let mut out = base.clone();
    for c in joined.components() {
        match c {
            Component::Normal(s) => out.push(s),
            // 只允许回退到根目录为止，否则 .. 可以跳出 FTP 根目录读取任意文件
            Component::ParentDir => { if out != base { out.pop(); } }
            _ => {}
        }
    }
    if !within(&base, &out) { return base; }
    out
}

async fn browser_server(cfg: FileBrowserConfigure, state: Arc<AppState>, cancel: CancellationToken) {
    let addr = SocketAddr::new(cfg.ListenIP.parse().unwrap_or("0.0.0.0".parse().unwrap()), cfg.ListenPort);
    let listener = match TcpListener::bind(addr).await { Ok(l) => l, Err(e) => { state.logs.push("error", format!("文件浏览器监听失败: {e}")); return; } };
    state.logs.push("info", format!("文件浏览器已监听 {addr}"));
    let cfg = Arc::new(cfg);
    loop {
        let accept = tokio::select! {
            _ = cancel.cancelled() => break,
            r = listener.accept() => r,
        };
        let (stream, _) = match accept { Ok(v) => v, Err(_) => continue };
        let c = cfg.clone(); let st = state.clone();
        tokio::spawn(async move {
            let svc = hyper::service::service_fn(move |req: Request<Incoming>| browser_handle(req, c.clone(), st.clone()));
            let _ = auto::Builder::new(TokioExecutor::new()).serve_connection(TokioIo::new(stream), svc).await;
        });
    }
}

async fn browser_handle(req: Request<Incoming>, cfg: Arc<FileBrowserConfigure>, state: Arc<AppState>) -> Result<Response<RBody>, io::Error> {
    // 鉴权必须先于任何文件操作：此前 EnableBasicAuth 只在结构体里，从未校验，
    // 监听 0.0.0.0 时任何人都能匿名浏览/下载/上传/删除。
    if cfg.EnableBasicAuth {
        let denied = if cfg.Users.is_empty() {
            true // 开了鉴权却没配用户：拒绝服务，而不是放行
        } else {
            check_auth(&req, &cfg.Users).is_none()
        };
        if denied {
            return Ok(Response::builder()
                .status(401)
                .header("www-authenticate", "Basic realm=\"FileBrowser\"")
                .body(Full::<Bytes>::new(Bytes::from_static(b"Unauthorized")).map_err(|e| match e {}).boxed())
                .unwrap());
        }
    }
    let uri = req.uri().path().to_string();
    let query = req.uri().query().unwrap_or("").to_string();
    let method = req.method().clone();
    let body = req.into_body().collect().await.map(|b| b.to_bytes()).unwrap_or_default();
    // 原始（未解码）参数，交给 resolve 统一做一次 URL 解码，避免双重解码
    let param = |name: &str| -> String {
        query.split('&').find_map(|kv| {
            let (k, v) = kv.split_once('=').unwrap_or((kv, ""));
            if k == name { Some(v.to_string()) } else { None }
        }).unwrap_or_default()
    };
    let rel = param("path");
    let rel = if rel.is_empty() { "/".to_string() } else { rel };
    let p = resolve(&cfg.Root, &rel);
    let (code, bytes, ct, extra): (u16, Bytes, &'static str, Option<(&'static str, String)>) = if uri == "/api/list" {
        // 目录读取是阻塞 IO，移到 blocking 线程池
        let dir = p.clone();
        let entries: Vec<serde_json::Value> = tokio::task::spawn_blocking(move || {
            std::fs::read_dir(&dir).map(|rd| rd.flatten().map(|e| {
                serde_json::json!({"name":e.file_name().to_string_lossy(),"dir":e.path().is_dir(),"size":e.metadata().map(|m|m.len()).unwrap_or(0)})
            }).collect()).unwrap_or_default()
        }).await.unwrap_or_default();
        (200, Bytes::from(serde_json::to_vec(&serde_json::json!({"ret":0,"list":entries})).unwrap()), "application/json", None)
    } else if uri == "/api/delete" && method == hyper::Method::DELETE && cfg.EnableDelete {
        let ok = if p.is_dir() { tokio::fs::remove_dir_all(&p).await } else { tokio::fs::remove_file(&p).await }.is_ok();
        (200, Bytes::from(serde_json::to_vec(&serde_json::json!({"ret": if ok {0} else {1}})).unwrap()), "application/json", None)
    } else if (uri == "/api/upload" || uri == "/upload") && method == hyper::Method::POST && cfg.EnableUpload {
        let name = decode(&param("name"));
        let dir = if rel == "/" { "" } else { rel.trim_end_matches('/') };
        let target = resolve(&cfg.Root, &format!("{dir}/{name}"));
        let ok = if name.is_empty() { false } else {
            if let Some(parent) = target.parent() { let _ = tokio::fs::create_dir_all(parent).await; }
            tokio::fs::write(&target, &body).await.is_ok()
        };
        state.bytes_in.fetch_add(body.len() as u64, Ordering::Relaxed);
        (200, Bytes::from(serde_json::to_vec(&serde_json::json!({"ret": if ok {0} else {1}})).unwrap()), "application/json", None)
    } else if uri == "/api/download" {
        match tokio::fs::read(&p).await {
            Ok(b) => {
                state.bytes_out.fetch_add(b.len() as u64, Ordering::Relaxed);
                (200, Bytes::from(b), "application/octet-stream",
                 Some(("content-disposition", format!("attachment; filename=\"{}\"", p.file_name().and_then(|n| n.to_str()).unwrap_or("file")))))
            }
            Err(_) => (404, Bytes::from_static(b"not found"), "text/plain", None),
        }
    } else if p.is_file() {
        match tokio::fs::read(&p).await {
            Ok(b) => { state.bytes_out.fetch_add(b.len() as u64, Ordering::Relaxed); (200, Bytes::from(b), "application/octet-stream", None) }
            Err(_) => (404, Bytes::from_static(b"not found"), "text/plain", None),
        }
    } else {
        (200, Bytes::from(browser_html()), "text/html; charset=utf-8", None)
    };
    let mut r = Response::builder().status(code).header("content-type", ct);
    if let Some((k, v)) = extra { r = r.header(k, v); }
    Ok(r.body(Full::<Bytes>::new(bytes).map_err(|e| match e {}).boxed()).unwrap())
}

fn browser_html() -> String {
    r#"<!doctype html><html><head><meta charset="utf-8"><title>Lucky RS 文件浏览器</title>
<style>body{font:14px system-ui;margin:24px;color:#222}table{border-collapse:collapse;width:100%}td,th{padding:8px;border-bottom:1px solid #ddd;text-align:left}a{color:#06c;text-decoration:none}#bar{display:flex;gap:10px;align-items:center;margin-bottom:16px}button{cursor:pointer;padding:4px 12px}#p{font-family:monospace;color:#555}</style></head>
<body><h2>Lucky RS 文件浏览器</h2>
<div id="bar"><button onclick="up()">上级目录</button><span id="p"></span><input type="file" id="f"><button onclick="upload()">上传</button></div>
<table><thead><tr><th>名称</th><th>类型</th><th>大小</th><th>操作</th></tr></thead><tbody id="l"></tbody></table>
<script>
const p=new URLSearchParams(location.search).get('path')||'/';
document.getElementById('p').textContent=p;
function esc(s){return String(s).replace(/[&<>\"]/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','\"':'&quot;'}[c]));}
function list(){fetch('/api/list?path='+encodeURIComponent(p)).then(r=>r.json()).then(d=>{
  document.getElementById('l').innerHTML=(d.list||[]).map(x=>{
    const cp=p==='/'?'/'+x.name:p.replace(/\/$/,'')+'/'+x.name;
    const href='?path='+encodeURIComponent(cp);
    const dl='/api/download?path='+encodeURIComponent(cp);
    const name=x.dir?'<a href="'+href+'">'+esc(x.name)+'</a>':'<a href="'+dl+'">'+esc(x.name)+'</a>';
    const op=x.dir?'':'<button onclick="del(\''+encodeURIComponent(cp)+'\')">删除</button>';
    return '<tr><td>'+name+'</td><td>'+(x.dir?'目录':'文件')+'</td><td>'+x.size+'</td><td>'+op+'</td></tr>';
  }).join('');});}
function up(){if(p==='/')return;const a=p.split('/').filter(Boolean);a.pop();location.href='?path='+encodeURIComponent('/'+a.join('/'));}
function upload(){const f=document.getElementById('f').files[0];if(!f)return;fetch('/api/upload?path='+encodeURIComponent(p)+'&name='+encodeURIComponent(f.name),{method:'POST',body:f}).then(()=>list());}
function del(cp){if(!confirm('确认删除?'))return;fetch('/api/delete?path='+cp,{method:'DELETE'}).then(()=>list());}
list();
</script></body></html>"#.to_string()
}
