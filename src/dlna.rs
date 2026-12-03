//! DLNA/UPnP MediaServer：SSDP 发现 + 描述文档 + 内容目录浏览。
use crate::config::AppState;
use crate::extra_config::DLNAConfigure;
use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::{Request, Response};
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, UdpSocket};
use std::sync::Arc;
use tokio::net::TcpListener;

type RBody = http_body_util::combinators::BoxBody<Bytes, io::Error>;

pub async fn start(cfg: DLNAConfigure, state: Arc<AppState>) {
    if !cfg.Enable { return; }
    let uuid = if cfg.UUID.is_empty() { crate::config::random_key(32) } else { cfg.UUID.clone() };
    let host_ip = local_ip().unwrap_or(Ipv4Addr::LOCALHOST);
    let port = if cfg.ListenPort == 0 { 1901 } else { cfg.ListenPort };
    let addr = SocketAddr::new(IpAddr::V4(host_ip), port);

    tokio::spawn(ssdp_loop(uuid.clone(), host_ip, port, state.clone()));
    let listener = match TcpListener::bind(addr).await {
        Ok(l) => l,
        Err(e) => { state.logs.push("error", format!("DLNA HTTP 监听失败: {e}")); return; }
    };
    state.logs.push("info", format!("DLNA 媒体服务器已启动 http://{addr}"));
    let cfg = Arc::new((cfg, uuid, host_ip));
    while let Ok((stream, _)) = listener.accept().await {
        let c = cfg.clone();
        tokio::spawn(async move {
            let svc = hyper::service::service_fn(move |req: Request<Incoming>| handle(req, c.clone()));
            let _ = auto::Builder::new(TokioExecutor::new()).serve_connection(TokioIo::new(stream), svc).await;
        });
    }
}

fn local_ip() -> Option<Ipv4Addr> {
    let s = std::net::UdpSocket::bind("0.0.0.0:0").ok()?;
    s.connect("223.5.5.5:80").ok()?;
    s.local_addr().ok()?.ip().to_string().parse().ok()
}

async fn ssdp_loop(uuid: String, ip: Ipv4Addr, port: u16, state: Arc<AppState>) {
    let sock = match UdpSocket::bind("0.0.0.0:1900") {
        Ok(s) => s,
        Err(e) => { state.logs.push("warn", format!("SSDP 绑定失败: {e}")); return; }
    };
    let _ = sock.join_multicast_v4(&Ipv4Addr::new(239,255,255,250), &Ipv4Addr::UNSPECIFIED);
    let mut buf = [0u8; 4096];
    loop {
        let (n, peer) = match sock.recv_from(&mut buf) { Ok(v) => v, Err(_) => continue };
        let req = String::from_utf8_lossy(&buf[..n]);
        if !req.to_ascii_uppercase().contains("M-SEARCH") { continue; }
        let target = req.lines().find(|l| l.to_ascii_lowercase().starts_with("st:"))
            .map(|l| l[3..].trim().to_string()).unwrap_or_else(|| "ssdp:all".into());
        let targets: Vec<&str> = if target == "ssdp:all" {
            vec!["upnp:rootdevice", "uuid:device", "urn:schemas-upnp-org:device:MediaServer:1", "urn:schemas-upnp-org:service:ContentDirectory:1"]
        } else { vec![target.as_str()] };
        for st in targets {
            let usn = if st == "upnp:rootdevice" { format!("uuid:{uuid}::upnp:rootdevice") }
                else if st.starts_with("uuid:") { format!("uuid:{uuid}") }
                else { format!("uuid:{uuid}::{st}") };
            let resp = format!(
                "HTTP/1.1 200 OK\r\nCACHE-CONTROL: max-age=1800\r\nEXT:\r\nLOCATION: http://{ip}:{port}/description.xml\r\nOPT: \"http://schemas.upnp.org/upnp/1/0/\"; ns=01\r\nSERVER: Lucky-RS/2.0 UPnP/1.0\r\nST: {st}\r\nUSN: {usn}\r\n\r\n"
            );
            let _ = sock.send_to(resp.as_bytes(), peer);
        }
    }
}

async fn handle(req: Request<Incoming>, ctx: Arc<(DLNAConfigure, String, Ipv4Addr)>) -> Result<Response<RBody>, io::Error> {
    let path = req.uri().path().to_string();
    let (cfg, uuid, ip) = (&ctx.0, &ctx.1, &ctx.2);
    let (code, body, ct): (u16, String, &str) = match path.as_str() {
        "/description.xml" => (200, description_xml(uuid, *ip, cfg), "text/xml; charset=utf-8"),
        "/ContentDirectory/control" => {
            let b = req.into_body().collect().await.map(|x| x.to_bytes()).unwrap_or_default();
            let soap = String::from_utf8_lossy(&b);
            let port = if cfg.ListenPort == 0 { 1901 } else { cfg.ListenPort };
            let base = format!("http://{ip}:{port}");
            (200, browse_response(&soap, cfg, &base), "text/xml; charset=utf-8")
        }
        // 真正的媒体文件出口：DLNA 客户端拿到的 <res> 是这个地址
        p if p.starts_with("/media/") => {
            let rel = percent_decode(&p["/media/".len()..]);
            match serve_media(&cfg.MediaRoot, &rel) {
                Some((bytes, mime)) => {
                    return Ok(Response::builder()
                        .status(200)
                        .header("content-type", mime)
                        .header("accept-ranges", "bytes")
                        .body(Full::<Bytes>::new(bytes).map_err(|e| match e {}).boxed())
                        .unwrap());
                }
                None => (404, String::new(), "text/plain"),
            }
        }
        "/ContentDirectory/scpd.xml" => (200, scpd_xml(), "text/xml; charset=utf-8"),
        "/ContentDirectory/event.xml" => (200, event_xml(), "text/xml; charset=utf-8"),
        "/favicon.ico" => (404, String::new(), "image/x-icon"),
        _ => (404, String::new(), "text/plain"),
    };
    Ok(Response::builder().status(code).header("content-type", ct)
        .body(Full::<Bytes>::new(Bytes::from(body)).map_err(|e| match e {}).boxed()).unwrap())
}

fn percent_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' && i + 2 < b.len() {
            if let Ok(v) = u8::from_str_radix(&s[i + 1..i + 3], 16) {
                out.push(v);
                i += 3;
                continue;
            }
        }
        out.push(b[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// 安全读取媒体文件：限制在 MediaRoot 内，禁止 .. 穿越
fn serve_media(root: &str, rel: &str) -> Option<(Bytes, &'static str)> {
    if rel.contains("..") {
        return None;
    }
    let base = std::path::Path::new(root).canonicalize().ok()?;
    let target = base.join(rel).canonicalize().ok()?;
    if !target.starts_with(&base) || !target.is_file() {
        return None;
    }
    let name = target.file_name()?.to_string_lossy().into_owned();
    let bytes = std::fs::read(&target).ok()?;
    Some((Bytes::from(bytes), media_mime(&name)))
}

fn description_xml(uuid: &str, ip: Ipv4Addr, cfg: &DLNAConfigure) -> String {
    format!(r#"<?xml version="1.0" encoding="utf-8"?>
<root xmlns="urn:schemas-upnp-org:device-1-0" xmlns:dlna="urn:schemas-dlna-org:device-1-0">
<specVersion><major>1</major><minor>0</minor></specVersion>
<URLBase>http://{ip}:{}/</URLBase>
<device><deviceType>urn:schemas-upnp-org:device:MediaServer:1</deviceType>
<friendlyName>{}</friendlyName><manufacturer>Lucky-RS</manufacturer><modelName>Lucky-RS MediaServer</modelName>
<modelNumber>2.0</modelNumber><serialNumber>{uuid}</serialNumber><UDN>uuid:{uuid}</UDN>
<serviceList><service><serviceType>urn:schemas-upnp-org:service:ContentDirectory:1</serviceType>
<serviceId>urn:upnp-org:serviceId:ContentDirectory</serviceId>
<SCPDURL>/ContentDirectory/scpd.xml</SCPDURL><controlURL>/ContentDirectory/control</controlURL>
<subscriptionURL>/ContentDirectory/event.xml</subscriptionURL></service></serviceList>
</device></root>"#, if cfg.ListenPort == 0 { 1901 } else { cfg.ListenPort }, cfg.DeviceName)
}

fn scpd_xml() -> String {
    r#"<?xml version="1.0"?><scpd xmlns="urn:schemas-upnp-org:service-1-0">
<specVersion><major>1</major><minor>0</minor></specVersion>
<actionList><action><name>Browse</name><argumentList>
<argument><name>ObjectID</name><direction>in</direction><relatedStateVariable>A_ARG_TYPE_ObjectID</relatedStateVariable></argument>
<argument><name>BrowseFlag</name><direction>in</direction><relatedStateVariable>A_ARG_TYPE_BrowseFlag</relatedStateVariable></argument>
<argument><name>RequestedCount</name><direction>in</direction><relatedStateVariable>A_ARG_TYPE_Count</relatedStateVariable></argument>
<argument><name>Result</name><direction>out</direction><relatedStateVariable>A_ARG_TYPE_Result</relatedStateVariable></argument>
</argumentList></action></actionList>
<serviceStateTable>
<stateVariable sendEvents="no"><name>A_ARG_TYPE_ObjectID</name><dataType>string</dataType></stateVariable>
<stateVariable sendEvents="no"><name>A_ARG_TYPE_BrowseFlag</name><dataType>string</dataType></stateVariable>
<stateVariable sendEvents="no"><name>A_ARG_TYPE_Count</name><dataType>ui4</dataType></stateVariable>
<stateVariable sendEvents="no"><name>A_ARG_TYPE_Result</name><dataType>string</dataType></stateVariable>
</serviceStateTable></scpd>"#.to_string()
}

fn event_xml() -> String {
    r#"<?xml version="1.0"?><propertyset xmlns="urn:schemas-upnp-org:event-1-0"><property><name>SystemUpdateID</name><value>0</value></property></propertyset>"#.to_string()
}

/// 从 SOAP 请求里取出 ObjectID（默认 0 表示根目录）
fn soap_object_id(soap: &str) -> String {
    let key = "<ObjectID>";
    if let Some(i) = soap.find(key) {
        let rest = &soap[i + key.len()..];
        if let Some(j) = rest.find("</ObjectID>") {
            let v = rest[..j].trim();
            if !v.is_empty() {
                return v.to_string();
            }
        }
    }
    "0".to_string()
}

/// ObjectID 采用相对路径编码（根为 0，其余为相对 MediaRoot 的路径），
/// 之前恒为 "0"，客户端永远只能看到根目录一层。
fn object_to_path(root: &str, object_id: &str) -> Option<std::path::PathBuf> {
    let base = std::path::Path::new(root);
    if object_id == "0" || object_id.is_empty() {
        return Some(base.to_path_buf());
    }
    let rel = object_id.trim_start_matches("dir:");
    if rel.contains("..") {
        return None;
    }
    Some(base.join(rel))
}

fn xml_esc(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

fn media_mime(name: &str) -> &'static str {
    match name.rsplit('.').next().unwrap_or("").to_ascii_lowercase().as_str() {
        "mp4" | "m4v" => "video/mp4",
        "mkv" => "video/x-matroska",
        "avi" => "video/x-msvideo",
        "mov" => "video/quicktime",
        "mp3" => "audio/mpeg",
        "flac" => "audio/flac",
        "m4a" => "audio/mp4",
        "jpg" | "jpeg" => "image/jpeg",
        "png" => "image/png",
        _ => "application/octet-stream",
    }
}

fn is_media(name: &str) -> bool {
    matches!(
        name.rsplit('.').next().unwrap_or("").to_ascii_lowercase().as_str(),
        "mp4" | "m4v" | "mkv" | "avi" | "mov" | "mp3" | "flac" | "m4a" | "jpg" | "jpeg" | "png"
    )
}

fn browse_response(soap: &str, cfg: &DLNAConfigure, base_url: &str) -> String {
    let object = soap_object_id(soap);
    let dir = object_to_path(&cfg.MediaRoot, &object);
    let mut didl = String::from(
        r#"<DIDL-Lite xmlns="urn:schemas-upnp-org:metadata-1-0/DIDL-Lite/" xmlns:dc="http://purl.org/dc/elements/1.1/" xmlns:upnp="urn:schemas-upnp-org:metadata-1-0/upnp/">"#,
    );
    let mut returned = 0u32;
    if let Some(dir) = dir {
        if let Ok(rd) = std::fs::read_dir(&dir) {
            let mut entries: Vec<_> = rd.flatten().collect();
            entries.sort_by_key(|e| e.file_name());
            for e in entries {
                if returned >= 200 {
                    break;
                }
                let name = e.file_name().to_string_lossy().into_owned();
                let path = e.path();
                let is_dir = path.is_dir();
                if !is_dir && !is_media(&name) {
                    continue;
                }
                let rel = path
                    .strip_prefix(&cfg.MediaRoot)
                    .map(|p| p.to_string_lossy().replace('\\', "/"))
                    .unwrap_or_else(|_| name.clone());
                let id = format!("dir:{rel}");
                let parent = if object == "0" { "0".to_string() } else { object.clone() };
                if is_dir {
                    didl.push_str(&format!(
                        r#"<container id="{id}" parentID="{parent}" restricted="1" searchable="0"><dc:title>{title}</dc:title><upnp:class>object.container.storageFolder</upnp:class></container>"#,
                        id = xml_esc(&id),
                        parent = xml_esc(&parent),
                        title = xml_esc(&name)
                    ));
                } else {
                    // res 必须是客户端能直接请求的 HTTP URL；此前塞的是 file:// 本地路径，播放器无法播放
                    let url = format!("{}/media/{}", base_url.trim_end_matches('/'), urlencode(&rel));
                    let size = e.metadata().map(|m| m.len()).unwrap_or(0);
                    didl.push_str(&format!(
                        r#"<item id="{id}" parentID="{parent}" restricted="1"><dc:title>{title}</dc:title><upnp:class>object.item.{kind}Item</upnp:class><res protocolInfo="http-get:*:{mime}:*" size="{size}">{url}</res></item>"#,
                        id = xml_esc(&id),
                        parent = xml_esc(&parent),
                        title = xml_esc(&name),
                        kind = if media_mime(&name).starts_with("video") { "video" } else if media_mime(&name).starts_with("audio") { "audio" } else { "image" },
                        mime = media_mime(&name),
                        size = size,
                        url = xml_esc(&url)
                    ));
                }
                returned += 1;
            }
        }
    }
    didl.push_str("</DIDL-Lite>");
    let didl_esc = xml_esc(&didl);
    format!(
        r#"<?xml version="1.0"?><s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/" s:encodingStyle="http://schemas.xmlsoap.org/soap/encoding/">
<s:Body><u:BrowseResponse xmlns:u="urn:schemas-upnp-org:service:ContentDirectory:1">
<Result>{didl_esc}</Result><NumberReturned>{returned}</NumberReturned><TotalMatches>{returned}</TotalMatches><UpdateID>0</UpdateID>
</u:BrowseResponse></s:Body></s:Envelope>"#
    )
}

fn urlencode(s: &str) -> String {
    let mut out = String::new();
    for b in s.as_bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' | b'/' => out.push(*b as char),
            _ => out.push_str(&format!("%{:02X}", b)),
        }
    }
    out
}
