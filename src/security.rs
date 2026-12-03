//! 安全：WAF 规则引擎、第三方认证、Passkey(WebAuthn) 验证。
use crate::config::AppState;
use crate::extra_config::{PasskeyConfigure, ThirdAuthConfigure, WAFConfigure};
use base64::Engine;
use bytes::Bytes;
use dashmap::DashMap;
use http_body_util::{BodyExt, Full};
use hyper::{Request, Response};
use p256::ecdsa::signature::Verifier;
use p256::ecdsa::{Signature, VerifyingKey};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::io;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

type RBody = http_body_util::combinators::BoxBody<Bytes, io::Error>;

#[derive(Clone)]
pub struct PasskeyState {
    pub challenges: Arc<DashMap<String, (String, u64)>>,        // session -> (challenge, ts)
    pub credentials: Arc<DashMap<String, Vec<u8>>>,            // credential_id -> P-256 SEC1 pubkey
}

impl Default for PasskeyState {
    fn default() -> Self {
        Self { challenges: Arc::new(DashMap::new()), credentials: Arc::new(DashMap::new()) }
    }
}

/// 百分号解码（含 + -> 空格），不做 UTF-8 强校验以覆盖畸形载荷。
fn url_decode(s: &str) -> String {
    fn hex(c: u8) -> Option<u8> {
        match c {
            b'0'..=b'9' => Some(c - b'0'),
            b'a'..=b'f' => Some(c - b'a' + 10),
            b'A'..=b'F' => Some(c - b'A' + 10),
            _ => None,
        }
    }
    let b = s.as_bytes();
    let mut o = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' && i + 2 < b.len() {
            if let (Some(h), Some(l)) = (hex(b[i + 1]), hex(b[i + 2])) {
                o.push(h * 16 + l);
                i += 3;
                continue;
            }
        }
        o.push(if b[i] == b'+' { b' ' } else { b[i] });
        i += 1;
    }
    String::from_utf8_lossy(&o).into_owned()
}

/// 正则缓存：规则内容为键，避免每请求重新编译（WAF 在反代热路径上）。
static RE_CACHE: std::sync::OnceLock<DashMap<String, Option<regex::Regex>>> = std::sync::OnceLock::new();

fn cached_regex(pattern: &str) -> Option<regex::Regex> {
    let cache = RE_CACHE.get_or_init(DashMap::new);
    if let Some(v) = cache.get(pattern) {
        return v.clone();
    }
    let compiled = regex::Regex::new(pattern).ok();
    // 缓存上限，防止恶意规则无限增长
    if cache.len() < 512 {
        cache.insert(pattern.to_string(), compiled.clone());
    }
    compiled
}

fn waf_block(_msg: &'static str) -> Response<RBody> {
    Response::builder()
        .status(403)
        .header("content-type", "text/plain; charset=utf-8")
        .body(Full::<Bytes>::new(Bytes::from_static(b"Forbidden by WAF")).map_err(|e| match e {}).boxed())
        .unwrap_or_else(|_| Response::new(Full::<Bytes>::new(Bytes::from_static(b"Forbidden")).map_err(|e| match e {}).boxed()))
        .into()
}

/// WAF 检查：返回 Some(response) 表示拦截。
pub fn waf_check(
    method: &str,
    uri: &str,
    headers: &[(String, String)],
    body: &[u8],
    cfg: &WAFConfigure,
    state: &Arc<AppState>,
) -> Option<Response<RBody>> {
    if !cfg.Enable { return None; }

    // URL 长度限制：此前 MaxURLBytes 配置项从未生效
    if cfg.MaxURLBytes > 0 && uri.len() > cfg.MaxURLBytes {
        state.logs.push("warn", format!("WAF 拦截 {method} URL 超长 {} > {}", uri.len(), cfg.MaxURLBytes));
        return Some(waf_block("URL Too Long"));
    }
    // 请求体大小限制：用 Content-Length 判断，不缓冲流式请求体（避免破坏大文件上传与转发性能）
    if cfg.MaxBodyMB > 0 {
        let cl = headers.iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("content-length"))
            .and_then(|(_, v)| v.trim().parse::<u64>().ok());
        if let Some(len) = cl {
            if len > (cfg.MaxBodyMB as u64).saturating_mul(1024 * 1024) {
                state.logs.push("warn", format!("WAF 拦截 {method} 请求体过大 {len} 字节"));
                return Some(waf_block("Payload Too Large"));
            }
        }
    }
    // 同时检测原始 URI 与解码后的 URI（含二次解码），防止百分号编码绕过
    let d1 = url_decode(uri);
    let d2 = url_decode(&d1);
    let text = format!("{} {} {} {} {}", method, uri, d1, d2, String::from_utf8_lossy(body));
    let ua = headers.iter().find(|(k, _)| k.eq_ignore_ascii_case("user-agent")).map(|(_, v)| v.as_str()).unwrap_or("");
    let mut hit = String::new();
    let lower = text.to_ascii_lowercase();
    if cfg.BlockSQLi {
        for p in ["union select", "union%0aselect", "or 1=1", "'; drop", "'--", "-- ", "sleep(", "benchmark(", "information_schema"] {
            if lower.contains(p) { hit = format!("SQLi:{p}"); break; }
        }
    }
    if hit.is_empty() && cfg.BlockXSS {
        for p in ["<script", "javascript:", "onerror=", "onload=", "<iframe", "document.cookie"] {
            if lower.contains(p) { hit = format!("XSS:{p}"); break; }
        }
    }
    if hit.is_empty() && cfg.BlockTraversal {
        for p in ["../", "..\\", "%2e%2e", "/etc/passwd", "file://"] {
            if lower.contains(p) { hit = format!("Traversal:{p}"); break; }
        }
    }
    if hit.is_empty() {
        for r in cfg.Rules.iter().filter(|r| r.Enable) {
            if let Some(re) = cached_regex(&r.Pattern) {
                let header_text = headers.iter().map(|(_, v)| v.as_str()).collect::<Vec<_>>().join(" ");
                let url_all = format!("{uri} {d1} {d2}");
                let target = match r.Target.as_str() {
                    "url" => url_all.as_str(),
                    "ua" => ua,
                    "header" => header_text.as_str(),
                    "body" => std::str::from_utf8(body).unwrap_or(""),
                    _ => text.as_str(),
                };
                if re.is_match(target) { hit = format!("Rule:{}", r.Name); break; }
            }
        }
    }
    if hit.is_empty() { return None; }
    state.logs.push("warn", format!("WAF 拦截 {method} {uri} 原因={hit}"));
    crate::notify::fire(state, "waf", "WAF 已拦截可疑请求", &format!("{method} {uri}\n原因：{hit}"));
    if cfg.Rules.iter().any(|r| r.Enable && r.Name.contains(&hit) && r.Action == "log") {
        return None;
    }
    let mut resp = waf_block("Forbidden");
    // challenge 动作：带上挑战标识，交给前端/网关处理（此前只是挂了个响应头就 403）
    if let Some(r) = cfg.Rules.iter().find(|r| r.Enable && r.Action == "challenge") {
        if let Ok(v) = hyper::header::HeaderValue::from_str(r.Key.as_str()) {
            resp.headers_mut().insert("x-waf-challenge", v);
        }
        resp.headers_mut().insert("x-waf-action", hyper::header::HeaderValue::from_static("challenge"));
    }
    Some(resp)
}

pub fn waf_request(req: &Request<Bytes>, cfg: &WAFConfigure, state: &Arc<AppState>) -> Option<Response<RBody>> {
    let headers: Vec<(String, String)> = req.headers().iter()
        .map(|(k, v)| (k.as_str().to_string(), v.to_str().unwrap_or("").to_string())).collect();
    waf_check(req.method().as_str(), &req.uri().to_string(), &headers, req.body(), cfg, state)
}

pub async fn third_auth_verify(value: &str, cfg: &ThirdAuthConfigure) -> Result<bool, String> {
    if !cfg.Enable { return Ok(true); }
    let client = reqwest::Client::builder().timeout(std::time::Duration::from_secs(8)).build().unwrap_or_default();
    let mut req = client.get(&cfg.AuthURL);
    if !cfg.TokenHeader.is_empty() { req = req.header(&cfg.TokenHeader, value); }
    else { req = req.bearer_auth(value); }
    let resp = req.send().await.map_err(|e| e.to_string())?;
    let status_ok = resp.status().is_success();
    let text = resp.text().await.map_err(|e| e.to_string())?;
    if cfg.RequiredContent.is_empty() { return Ok(status_ok); }
    Ok(cfg.RequiredContent.iter().all(|s| text.contains(s)))
}

fn rand_challenge() -> String {
    let b: [u8; 32] = rand::random();
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b)
}

pub fn passkey_begin(pk: &PasskeyState, session: &str, cfg: &PasskeyConfigure) -> Value {
    let challenge = rand_challenge();
    pk.challenges.insert(session.to_string(), (challenge.clone(), now()));
    json!({
        "ret": 0,
        "challenge": challenge,
        "rp": {"id": cfg.RelyingPartyID, "name": cfg.RelyingPartyName},
        "origin": cfg.Origin,
        "userVerification": if cfg.UserVerification.is_empty() { "preferred" } else { &cfg.UserVerification },
        "pubKeyCredParams": [{"type":"public-key","alg":-7}]
    })
}

/// 简化 WebAuthn 注册：客户端传回 credentialId 与 P-256 SEC1 公钥（65 字节）。
pub fn passkey_register(
    pk: &PasskeyState, session: &str, body: &Value, cfg: &PasskeyConfigure,
) -> Result<Value, String> {
    if !cfg.Enable { return Err("Passkey 未启用".into()); }
    let (challenge, ts) = pk.challenges.get(session).map(|v| v.clone()).ok_or("无注册挑战")?;
    if now() - ts > 300 { return Err("挑战已过期".into()); }
    let client_data = body["clientDataJSON"].as_str().ok_or("缺少 clientDataJSON")?;
    let decoded: Value = serde_json::from_slice(&base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(client_data).map_err(|e| e.to_string())?).map_err(|e| e.to_string())?;
    if decoded["challenge"].as_str() != Some(challenge.as_str()) { return Err("challenge 不匹配".into()); }
    if !cfg.Origin.is_empty() && decoded["origin"].as_str() != Some(cfg.Origin.as_str()) { return Err("origin 不匹配".into()); }
    let cred = body["credentialId"].as_str().ok_or("缺少 credentialId")?;
    let key_b64 = body["publicKey"].as_str().ok_or("缺少 publicKey")?;
    let key = base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(key_b64).map_err(|e| e.to_string())?;
    VerifyingKey::from_sec1_bytes(&key).map_err(|e| format!("公钥格式错误: {e}"))?;
    pk.credentials.insert(cred.to_string(), key);
    pk.challenges.remove(session);
    Ok(json!({"ret":0,"msg":"注册成功"}))
}

pub fn passkey_login(pk: &PasskeyState, session: &str, body: &Value, cfg: &PasskeyConfigure) -> Result<Value, String> {
    if !cfg.Enable { return Err("Passkey 未启用".into()); }
    let (challenge, ts) = pk.challenges.get(session).map(|v| v.clone()).ok_or("无登录挑战")?;
    if now() - ts > 300 { return Err("挑战已过期".into()); }
    let cred = body["credentialId"].as_str().ok_or("缺少 credentialId")?;
    let key = pk.credentials.get(cred).map(|v| v.clone()).ok_or("凭据不存在")?;
    let client_data = body["clientDataJSON"].as_str().ok_or("缺少 clientDataJSON")?;
    let raw_client = base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(client_data).map_err(|e| e.to_string())?;
    let decoded: Value = serde_json::from_slice(&raw_client).map_err(|e| e.to_string())?;
    if decoded["challenge"].as_str() != Some(challenge.as_str()) { return Err("challenge 不匹配".into()); }
    let auth_data = base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(body["authenticatorData"].as_str().ok_or("缺少 authenticatorData")?).map_err(|e| e.to_string())?;
    let sig = base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(body["signature"].as_str().ok_or("缺少 signature")?).map_err(|e| e.to_string())?;
    let hash = Sha256::digest(&raw_client);
    let mut msg = auth_data;
    msg.extend_from_slice(&hash);
    let vk = VerifyingKey::from_sec1_bytes(&key).map_err(|e| e.to_string())?;
    let signature = if sig.len() == 64 {
        Signature::try_from(sig.as_slice()).map_err(|e| e.to_string())?
    } else {
        Signature::from_der(&sig).map_err(|e| e.to_string())?
    };
    vk.verify(&msg, &signature).map_err(|_| "签名验证失败".to_string())?;
    pk.challenges.remove(session);
    Ok(json!({"ret":0,"msg":"验证成功"}))
}

fn now() -> u64 { SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs() }
