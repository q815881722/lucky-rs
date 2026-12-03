//! DDNS 厂商原生 API：阿里云 / DNSPod(腾讯云) / Cloudflare / Porkbun / GoDaddy /
//! Dynv6 / DuckDNS / No-IP / NameSilo / 华为云(SDK-HMAC-SHA256) / 百度云(bce-auth-v1) / 自定义 Callback。
//! 全部走 reqwest 异步客户端，不引入额外 crate；SHA1/HMAC-SHA1 为内联实现。
use crate::config::DDNSTask;
use base64::Engine;
use serde_json::{json, Value};
use std::time::{SystemTime, UNIX_EPOCH};

const ALIYUN_ENDPOINT: &str = "https://alidns.aliyuncs.com/";

/// 供管理界面下拉使用的厂商清单。
pub fn list() -> Value {
    json!({"ret":0,"list":[
        {"id":"callback","name":"自定义 Callback","fields":["URL","Method","Headers","RequestBody"],"hint":"通用 HTTP 回调，使用 #{ip} #{domain} #{recordType} #{ttl} 占位符"},
        {"id":"aliyun","name":"阿里云云解析 DNS","fields":["ID","Secret"],"hint":"AccessKey ID / AccessKey Secret，RPC HMAC-SHA1 签名"},
        {"id":"dnspod","name":"腾讯云 DNSPod","fields":["ID","Secret"],"hint":"DNSPod API Token，格式 ID,Token 或直接填 ID 与 Token"},
        {"id":"cloudflare","name":"Cloudflare","fields":["Secret"],"hint":"API Token（需 Zone:DNS 编辑权限），ID 可填邮箱备用"},
        {"id":"huaweicloud","name":"华为云解析 DNS","fields":["ID","Secret"],"hint":"AccessKey ID / Secret AccessKey，SDK-HMAC-SHA256 原生签名"},
        {"id":"baiducloud","name":"百度云 DNS","fields":["ID","Secret"],"hint":"AccessKey ID / Secret Access Key，bce-auth-v1 原生签名"},
        {"id":"porkbun","name":"Porkbun","fields":["ID","Secret"],"hint":"API Key / Secret API Key"},
        {"id":"godaddy","name":"GoDaddy","fields":["ID","Secret"],"hint":"SSO Key / Secret"},
        {"id":"dynv6","name":"Dynv6","fields":["Secret"],"hint":"HTTP Token"},
        {"id":"duckdns","name":"DuckDNS","fields":["ID"],"hint":"Token"},
        {"id":"noip","name":"No-IP","fields":["ID","Secret"],"hint":"用户名 / 密码"},
        {"id":"namesilo","name":"NameSilo","fields":["Secret"],"hint":"API Key"}
    ]})
}

fn provider_of(task: &DDNSTask) -> String {
    let p = task.DNS.Provider.trim().to_ascii_lowercase();
    if !p.is_empty() && p != "callback" && p != "custom" {
        return p;
    }
    let n = task.DNS.Name.to_ascii_lowercase();
    let table = [
        ("aliyun", "阿里"), ("aliyun", "aliyun"), ("aliyun", "ali"),
        ("dnspod", "腾讯"), ("dnspod", "dnspod"), ("dnspod", "tencent"),
        ("cloudflare", "cloudflare"), ("cloudflare", "cf"),
        ("huaweicloud", "华为"), ("huaweicloud", "huawei"),
        ("porkbun", "porkbun"), ("godaddy", "godaddy"),
        ("dynv6", "dynv6"), ("duckdns", "duckdns"), ("noip", "no-ip"), ("noip", "noip"),
        ("namesilo", "namesilo"),
        ("baiducloud", "百度"), ("baiducloud", "baidu"),
    ];
    for (id, kw) in table {
        if n.contains(kw) { return id.to_string(); }
    }
    "callback".to_string()
}

/// 拆分主机名为 (根域, 子域)。子域为空时返回 "@"。
fn split_domain(domain: &str) -> (String, String) {
    let d = domain.trim().trim_end_matches('.');
    let parts: Vec<&str> = d.split('.').collect();
    if parts.len() <= 2 {
        (d.to_string(), "@".to_string())
    } else {
        let root = parts[parts.len() - 2..].join(".");
        let sub = parts[..parts.len() - 2].join(".");
        (root, if sub.is_empty() { "@".to_string() } else { sub })
    }
}

fn nonce() -> String {
    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default();
    format!("{}{}", now.as_nanos(), rand::random::<u64>())
}

fn pct(s: &str) -> String {
    let mut out = String::with_capacity(s.len() * 2);
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => out.push(b as char),
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

/* ---------------- 内联 SHA1 / HMAC-SHA1（阿里云 RPC 签名需要） ---------------- */
fn sha1(data: &[u8]) -> [u8; 20] {
    let mut h: [u32; 5] = [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0];
    let bit_len = (data.len() as u64) * 8;
    let mut msg = data.to_vec();
    msg.push(0x80);
    while msg.len() % 64 != 56 { msg.push(0); }
    msg.extend_from_slice(&bit_len.to_be_bytes());
    for chunk in msg.chunks_exact(64) {
        let mut w = [0u32; 80];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([chunk[i*4], chunk[i*4+1], chunk[i*4+2], chunk[i*4+3]]);
        }
        for i in 16..80 {
            w[i] = (w[i-3] ^ w[i-8] ^ w[i-14] ^ w[i-16]).rotate_left(1);
        }
        let (mut a, mut b, mut c, mut d, mut e) = (h[0], h[1], h[2], h[3], h[4]);
        for i in 0..80 {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5A827999u32),
                20..=39 => (b ^ c ^ d, 0x6ED9EBA1),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1BBCDC),
                _ => (b ^ c ^ d, 0xCA62C1D6),
            };
            let t = a.rotate_left(5).wrapping_add(f).wrapping_add(e).wrapping_add(k).wrapping_add(w[i]);
            e = d; d = c; c = b.rotate_left(30); b = a; a = t;
        }
        h[0] = h[0].wrapping_add(a); h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c); h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
    }
    let mut out = [0u8; 20];
    for (i, v) in h.iter().enumerate() { out[i*4..i*4+4].copy_from_slice(&v.to_be_bytes()); }
    out
}

fn hmac_sha1(key: &[u8], data: &[u8]) -> [u8; 20] {
    let mut k = [0u8; 64];
    if key.len() > 64 { k[..20].copy_from_slice(&sha1(key)); }
    else { k[..key.len()].copy_from_slice(key); }
    let mut inner = Vec::with_capacity(64 + data.len());
    let mut outer = Vec::with_capacity(64 + 20);
    for b in k { inner.push(b ^ 0x36); outer.push(b ^ 0x5c); }
    inner.extend_from_slice(data);
    let ih = sha1(&inner);
    outer.extend_from_slice(&ih);
    sha1(&outer)
}

fn b64(data: &[u8]) -> String { base64::engine::general_purpose::STANDARD.encode(data) }

fn utc_now() -> String {
    let secs = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs();
    let days = (secs / 86400) as i64;
    let sod = secs % 86400;
    // 简易公历换算（1970 起），仅用于签名时间戳
    let (mut y, mut m, mut d) = (1970i64, 1i64, 1i64);
    let mut left = days;
    loop {
        let leap = (y % 4 == 0 && y % 100 != 0) || y % 400 == 0;
        let yd = if leap { 366 } else { 365 };
        if left < yd { break; }
        left -= yd; y += 1;
    }
    let leap = (y % 4 == 0 && y % 100 != 0) || y % 400 == 0;
    let md = [31, if leap {29} else {28}, 31,30,31,30,31,31,30,31,30,31];
    for (i, v) in md.iter().enumerate() {
        if left < *v { m = i as i64 + 1; d = left + 1; break; }
        left -= *v;
    }
    format!("{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z", y, m, d, sod/3600, (sod%3600)/60, sod%60)
}

fn hex_lower(b: &[u8]) -> String {
    let mut s = String::with_capacity(b.len() * 2);
    for x in b {
        s.push_str(&format!("{:02x}", x));
    }
    s
}

fn sha256_hex(data: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(data);
    hex_lower(&h.finalize())
}

fn hmac_sha256(key: &[u8], msg: &[u8]) -> Vec<u8> {
    use hmac::{Hmac, Mac};
    let mut mac = match Hmac::<sha2::Sha256>::new_from_slice(key) {
        Ok(m) => m,
        Err(_) => return Vec::new(),
    };
    mac.update(msg);
    mac.finalize().into_bytes().to_vec()
}

/// RFC3986 严格转义（华为云/百度云签名要求，字符集与 query 编码不同）
fn rfc3986(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.as_bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => out.push(*b as char),
            _ => out.push_str(&format!("%{:02X}", b)),
        }
    }
    out
}

/// 华为云 AK/SK 签名：SDK-HMAC-SHA256
/// 参照 huaweicloud API Gateway 规范，CanonicalRequest 含 method/uri/query/headers/signedHeaders/payloadHash。
fn huawei_sign(method: &str, url: &str, body: &[u8], ak: &str, sk: &str) -> Option<(String, String)> {
    let u = url::Url::parse(url).ok()?;
    let host = u.host_str()?.to_string();
    // 规范 URI：路径逐段转义并保证以 / 结尾
    let mut canon_uri = String::new();
    for seg in u.path().split('/') {
        canon_uri.push('/');
        canon_uri.push_str(&rfc3986(seg));
    }
    if !canon_uri.ends_with('/') {
        canon_uri.push('/');
    }
    // 规范查询串：按 key 排序
    let mut pairs: Vec<(String, String)> = u
        .query_pairs()
        .map(|(k, v)| (rfc3986(&k), rfc3986(&v)))
        .collect();
    pairs.sort();
    let canon_query = pairs
        .iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join("&");

    let x_date = utc_now_stamp()?; // YYYYMMDDTHHMMSSZ
    let signed_headers = "content-type;host;x-sdk-date";
    let canon_headers = format!(
        "content-type:application/json\nhost:{host}\nx-sdk-date:{x_date}\n"
    );
    let payload_hash = sha256_hex(body);
    let canonical_request = format!(
        "{method}\n{canon_uri}\n{canon_query}\n{canon_headers}\n{signed_headers}\n{payload_hash}"
    );
    let string_to_sign = format!(
        "SDK-HMAC-SHA256\n{x_date}\n{}",
        sha256_hex(canonical_request.as_bytes())
    );
    let signature = hex_lower(&hmac_sha256(sk.as_bytes(), string_to_sign.as_bytes()));
    let auth = format!(
        "SDK-HMAC-SHA256 Access={ak}, SignedHeaders={signed_headers}, Signature={signature}"
    );
    Some((x_date, auth))
}

fn utc_now_stamp() -> Option<String> {
    let secs = SystemTime::now().duration_since(UNIX_EPOCH).ok()?.as_secs();
    let days = (secs / 86400) as i64;
    let sod = secs % 86400;
    let (mut y, mut m, mut d) = (1970i64, 1i64, 1i64);
    let mut left = days;
    loop {
        let leap = (y % 4 == 0 && y % 100 != 0) || y % 400 == 0;
        let yd = if leap { 366 } else { 365 };
        if left < yd { break; }
        left -= yd; y += 1;
    }
    let leap = (y % 4 == 0 && y % 100 != 0) || y % 400 == 0;
    let md = [31, if leap { 29 } else { 28 }, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
    for (i, v) in md.iter().enumerate() {
        if left < *v { m = i as i64 + 1; d = left + 1; break; }
        left -= *v;
    }
    Some(format!(
        "{:04}{:02}{:02}T{:02}{:02}{:02}Z",
        y, m, d, sod / 3600, (sod % 3600) / 60, sod % 60
    ))
}

/* ---------------- 华为云 ---------------- */
async fn huaweicloud(
    client: &reqwest::Client,
    ak: &str,
    sk: &str,
    root: &str,
    sub: &str,
    ip: &str,
    rtype: &str,
    ttl: &str,
) -> bool {
    if ak.is_empty() || sk.is_empty() {
        return false;
    }
    let fqdn = if sub == "@" || sub.is_empty() { root.to_string() } else { format!("{sub}.{root}") };
    let ttl_v: u64 = ttl.parse().unwrap_or(300).max(1);

    let send = |method: &'static str, url: String, body: Vec<u8>| {
        let c = client.clone();
        let ak_s = ak.to_string();
        let sk_s = sk.to_string();
        async move {
            let (x_date, auth) = match huawei_sign(method, &url, &body, &ak_s, &sk_s) {
                Some(v) => v,
                None => return (0u16, String::new()),
            };
            let req = c
                .request(method.parse().unwrap_or(reqwest::Method::GET), &url)
                .header("content-type", "application/json")
                .header("x-sdk-date", x_date)
                .header("authorization", auth);
            let req = if body.is_empty() { req } else { req.body(body) };
            match req.send().await {
                Ok(r) => text_of(r).await,
                Err(_) => (0, String::new()),
            }
        }
    };

    // 1. 查询是否已有同名记录
    let list_url = format!(
        "https://dns.myhuaweicloud.com/v2/recordsets?type={}&name={}",
        rfc3986(rtype),
        rfc3986(&fqdn)
    );
    let (code, text) = send("GET", list_url, Vec::new()).await;
    if code != 200 {
        return false;
    }
    let v: Value = serde_json::from_str(&text).unwrap_or_default();
    let existing = v["recordsets"].as_array().and_then(|a| {
        a.iter()
            .find(|r| r["name"].as_str().map(|n| n.trim_end_matches('.') == fqdn).unwrap_or(false))
            .map(|r| {
                (
                    r["zone_id"].as_str().unwrap_or("").to_string(),
                    r["id"].as_str().unwrap_or("").to_string(),
                )
            })
    });

    match existing {
        // 2a. 已有记录 -> PUT 更新
        Some((zone_id, record_id)) => {
            let body = json!({"records":[ip],"ttl":ttl_v}).to_string();
            let url = format!(
                "https://dns.myhuaweicloud.com/v2/zones/{zone_id}/recordsets/{record_id}"
            );
            let (code, _) = send("PUT", url, body.into_bytes()).await;
            code == 200
        }
        // 2b. 无记录 -> 先找 zone 再 POST 新增
        None => {
            let zone_url = format!("https://dns.myhuaweicloud.com/v2/zones?name={}", rfc3986(root));
            let (code, text) = send("GET", zone_url, Vec::new()).await;
            if code != 200 {
                return false;
            }
            let zv: Value = serde_json::from_str(&text).unwrap_or_default();
            let zone_id = zv["zones"]
                .as_array()
                .and_then(|a| {
                    a.iter()
                        .find(|z| z["name"].as_str().map(|n| n.trim_end_matches('.') == root).unwrap_or(false))
                        .or_else(|| a.first())
                })
                .and_then(|z| z["id"].as_str())
                .map(|s| s.to_string());
            let zone_id = match zone_id {
                Some(v) => v,
                None => return false,
            };
            let body = json!({
                "name": format!("{fqdn}."),
                "type": rtype,
                "ttl": ttl_v,
                "records": [ip]
            })
            .to_string();
            let url = format!("https://dns.myhuaweicloud.com/v2/zones/{zone_id}/recordsets");
            let (code, _) = send("POST", url, body.into_bytes()).await;
            code == 200 || code == 201 || code == 202
        }
    }
}

/* ---------------- 百度云 ---------------- */
async fn baiducloud(
    client: &reqwest::Client,
    ak: &str,
    sk: &str,
    root: &str,
    sub: &str,
    ip: &str,
    rtype: &str,
    ttl: &str,
) -> bool {
    if ak.is_empty() || sk.is_empty() {
        return false;
    }
    let endpoint = "https://bcd.baidubce.com";
    let host = "bcd.baidubce.com";
    let ttl_v: u64 = ttl.parse().unwrap_or(300).max(1);
    let sub_domain = if sub == "@" || sub.is_empty() { root.to_string() } else { format!("{sub}.{root}") };

    // bce-auth-v1/{ak}/{timestamp}/{expire} + HMAC(secret, prefix) 再 HMAC 规范请求
    let send = |path: &'static str, body: Value| {
        let c = client.clone();
        let ak_s = ak.to_string();
        let sk_s = sk.to_string();
        let body_s = body.to_string();
        async move {
            let ts = match utc_now_stamp() {
                Some(v) => v,
                None => return (0u16, String::new()),
            };
            // 百度要求 2006-01-02T15:04:05Z 格式
            let ts_fmt = format!(
                "{}-{}-{}T{}:{}:{}Z",
                &ts[0..4], &ts[4..6], &ts[6..8], &ts[9..11], &ts[11..13], &ts[13..15]
            );
            let prefix = format!("bce-auth-v1/{ak_s}/{ts_fmt}/1800");
            let signing_key = hex_lower(&hmac_sha256(sk_s.as_bytes(), prefix.as_bytes()));
            let canonical = format!("POST
{path}

host:{host}");
            let signature = hex_lower(&hmac_sha256(signing_key.as_bytes(), canonical.as_bytes()));
            let auth = format!("{prefix}/host/{signature}");
            match c
                .post(format!("{endpoint}{path}"))
                .header("host", host)
                .header("content-type", "application/json")
                .header("authorization", auth)
                .body(body_s)
                .send()
                .await
            {
                Ok(r) => text_of(r).await,
                Err(_) => (0, String::new()),
            }
        }
    };

    // 1. 列出解析记录
    let (code, text) = send(
        "/v1/domain/resolve/list",
        json!({"domain": root, "pageNum": 1, "pageSize": 1000}),
    )
    .await;
    if code != 200 {
        return false;
    }
    let v: Value = serde_json::from_str(&text).unwrap_or_default();
    let found = v["result"].as_array().and_then(|a| {
        a.iter()
            .find(|r| {
                r["domain"].as_str().map(|d| d.trim_end_matches('.') == sub_domain).unwrap_or(false)
            })
            .cloned()
    });

    match found {
        // 2a. 更新
        Some(rec) => {
            let body = json!({
                "recordId": rec["recordId"],
                "domain": rec["domain"],
                "view": rec["view"],
                "rdType": rtype,
                "ttl": rec["ttl"].as_u64().unwrap_or(ttl_v),
                "rdata": ip,
                "zoneName": rec["zoneName"]
            });
            let (code, _) = send("/v1/domain/resolve/edit", body).await;
            code == 200
        }
        // 2b. 新增
        None => {
            let body = json!({
                "domain": sub_domain,
                "rdType": rtype,
                "ttl": ttl_v,
                "rdata": ip,
                "zoneName": root
            });
            let (code, _) = send("/v1/domain/resolve/add", body).await;
            code == 200
        }
    }
}

async fn text_of(resp: reqwest::Response) -> (u16, String) {
    let s = resp.status().as_u16();
    let t = resp.text().await.unwrap_or_default();
    (s, t)
}

/// 返回 None 表示该厂商未被原生实现（调用方回落通用 Callback）；Some(bool) 为更新结果。
pub async fn update(
    client: &reqwest::Client,
    task: &DDNSTask,
    ip: &str,
    domain: &str,
    rtype: &str,
    ttl: &str,
) -> Option<bool> {
    let p = provider_of(task);
    let id = task.DNS.ID.trim();
    let secret = task.DNS.Secret.trim();
    let (root, sub) = split_domain(domain);
    let res = match p.as_str() {
        "aliyun" => aliyun(client, id, secret, &root, &sub, ip, rtype, ttl).await,
        "dnspod" => dnspod(client, id, secret, &root, &sub, ip, rtype, ttl).await,
        "cloudflare" => cloudflare(client, id, secret, domain, ip, rtype, ttl).await,
        "porkbun" => porkbun(client, id, secret, domain, ip, rtype, ttl).await,
        "godaddy" => godaddy(client, id, secret, &root, &sub, ip, rtype, ttl).await,
        "dynv6" => dynv6(client, secret, domain, ip, rtype).await,
        "duckdns" => duckdns(client, id, domain, ip).await,
        "noip" => noip(client, id, secret, domain, ip).await,
        "namesilo" => namesilo(client, secret, &root, &sub, ip, rtype, ttl).await,
        "huaweicloud" => huaweicloud(client, id, secret, &root, &sub, ip, rtype, ttl).await,
        "baiducloud" => baiducloud(client, id, secret, &root, &sub, ip, rtype, ttl).await,
        _ => return None,
    };
    Some(res)
}

/* ---------------- 阿里云 ---------------- */
fn aliyun_base(action: &str, id: &str) -> Vec<(String, String)> {
    vec![
        ("Format".into(), "JSON".into()), ("Version".into(), "2015-01-09".into()),
        ("AccessKeyId".into(), id.into()), ("SignatureMethod".into(), "HMAC-SHA1".into()),
        ("SignatureVersion".into(), "1.0".into()), ("SignatureNonce".into(), nonce()),
        ("Timestamp".into(), utc_now()), ("Action".into(), action.into()),
    ]
}

fn aliyun_sign(params: &[(String, String)], secret: &str) -> String {
    let mut v: Vec<(&str, &str)> = params.iter().map(|(k, x)| (k.as_str(), x.as_str())).collect();
    v.sort_by(|a, b| a.0.cmp(b.0));
    let q = v.iter().map(|(k, x)| format!("{}={}", pct(k), pct(x))).collect::<Vec<_>>().join("&");
    let canonical = format!("GET&{}&{}", pct("/"), pct(&q));
    b64(&hmac_sha1(format!("{secret}&").as_bytes(), canonical.as_bytes()))
}

async fn aliyun_call(client: &reqwest::Client, secret: &str, mut params: Vec<(String, String)>) -> (u16, String) {
    let sig = aliyun_sign(&params, secret);
    params.push(("Signature".into(), sig));
    let url = format!("{}?{}", ALIYUN_ENDPOINT,
        params.iter().map(|(k, v)| format!("{}={}", pct(k), pct(v))).collect::<Vec<_>>().join("&"));
    match client.get(&url).send().await { Ok(r) => text_of(r).await, Err(_) => (0, String::new()) }
}

async fn aliyun(client: &reqwest::Client, id: &str, secret: &str, root: &str, sub: &str, ip: &str, rtype: &str, ttl: &str) -> bool {
    if id.is_empty() || secret.is_empty() { return false; }
    let mut p = aliyun_base("DescribeDomainRecords", id);
    p.push(("DomainName".into(), root.into()));
    p.push(("RRKeyWord".into(), sub.into()));
    p.push(("Type".into(), rtype.into()));
    let (code, body) = aliyun_call(client, secret, p).await;
    if code != 200 { return false; }
    let v: Value = serde_json::from_str(&body).unwrap_or_default();
    let existing = v["DomainRecords"]["Record"].as_array()
        .and_then(|a| a.iter().find(|r| r["RR"].as_str() == Some(sub) && r["Type"].as_str() == Some(rtype)))
        .and_then(|r| r["RecordId"].as_str()).map(str::to_string);
    let mut p = aliyun_base(if existing.is_some() { "UpdateDomainRecord" } else { "AddDomainRecord" }, id);
    if let Some(rid) = existing { p.push(("RecordId".into(), rid)); }
    p.push(("DomainName".into(), root.into()));
    p.push(("RR".into(), sub.into()));
    p.push(("Type".into(), rtype.into()));
    p.push(("Value".into(), ip.into()));
    p.push(("TTL".into(), ttl.into()));
    let (code, body) = aliyun_call(client, secret, p).await;
    code == 200 && !body.contains("\"Code\"")
}

/* ---------------- DNSPod（腾讯云） ---------------- */
fn dnspod_token(id: &str, secret: &str) -> String {
    if id.contains(',') { id.to_string() } else { format!("{id},{secret}") }
}
async fn dnspod_post(client: &reqwest::Client, path: &str, token: &str, mut form: Vec<(String, String)>) -> (u16, String) {
    form.push(("login_token".into(), token.into()));
    form.push(("format".into(), "json".into()));
    let url = format!("https://dnsapi.cn/{path}");
    match client.post(&url).form(&form).header("User-Agent", "lucky-rs/1.0").send().await {
        Ok(r) => text_of(r).await, Err(_) => (0, String::new()),
    }
}
async fn dnspod(client: &reqwest::Client, id: &str, secret: &str, root: &str, sub: &str, ip: &str, rtype: &str, ttl: &str) -> bool {
    if id.is_empty() { return false; }
    let token = dnspod_token(id, secret);
    let (code, body) = dnspod_post(client, "Record.List", &token, vec![
        ("domain".into(), root.into()), ("sub_domain".into(), sub.into()), ("record_type".into(), rtype.into()),
    ]).await;
    if code != 200 { return false; }
    let v: Value = serde_json::from_str(&body).unwrap_or_default();
    if v["status"]["code"].as_str() != Some("1") { return false; }
    let rid = v["records"].as_array().and_then(|a| a.first()).and_then(|r| r["id"].as_str()).map(str::to_string);
    let mut form = vec![
        ("domain".into(), root.into()), ("sub_domain".into(), sub.into()),
        ("record_type".into(), rtype.into()), ("record_line".into(), "默认".into()),
        ("value".into(), ip.into()), ("ttl".into(), ttl.into()),
    ];
    let action = if let Some(r) = rid { form.push(("record_id".into(), r)); "Record.Modify" } else { "Record.Create" };
    let (code, body) = dnspod_post(client, action, &token, form).await;
    if code != 200 { return false; }
    let v: Value = serde_json::from_str(&body).unwrap_or_default();
    v["status"]["code"].as_str() == Some("1")
}

/* ---------------- Cloudflare ---------------- */
async fn cloudflare(client: &reqwest::Client, _id: &str, token: &str, domain: &str, ip: &str, rtype: &str, ttl: &str) -> bool {
    if token.is_empty() { return false; }
    let (root, _) = split_domain(domain);
    let auth = format!("Bearer {token}");
    let zurl = format!("https://api.cloudflare.com/client/v4/zones?name={}", pct(&root));
    let z: Value = match client.get(&zurl).header("Authorization", &auth).send().await {
        Ok(r) => serde_json::from_str(&text_of(r).await.1).unwrap_or_default(),
        Err(_) => return false,
    };
    let zid = match z["result"].as_array().and_then(|a| a.first()).and_then(|x| x["id"].as_str()) {
        Some(v) => v.to_string(), None => return false,
    };
    let base = format!("https://api.cloudflare.com/client/v4/zones/{zid}/dns_records");
    let q = format!("{base}?name={}&type={}", pct(domain), pct(rtype));
    let cur: Value = match client.get(&q).header("Authorization", &auth).send().await {
        Ok(r) => serde_json::from_str(&text_of(r).await.1).unwrap_or_default(),
        Err(_) => return false,
    };
    let payload = json!({"type":rtype,"name":domain,"content":ip,"ttl":ttl.parse::<u64>().unwrap_or(600)});
    let resp = if let Some(rid) = cur["result"].as_array().and_then(|a| a.first()).and_then(|x| x["id"].as_str()) {
        client.patch(format!("{base}/{rid}")).header("Authorization", &auth).json(&payload).send().await
    } else {
        client.post(&base).header("Authorization", &auth).json(&payload).send().await
    };
    match resp {
        Ok(r) => { let (s, t) = text_of(r).await; s == 200 && serde_json::from_str::<Value>(&t).map(|v| v["success"].as_bool() == Some(true)).unwrap_or(false) }
        Err(_) => false,
    }
}

/* ---------------- Porkbun ---------------- */
async fn porkbun(client: &reqwest::Client, id: &str, secret: &str, domain: &str, ip: &str, rtype: &str, ttl: &str) -> bool {
    if id.is_empty() || secret.is_empty() { return false; }
    let base = format!("https://porkbun.com/api/json/v3/dns");
    let body = json!({"apikey":id,"secretapikey":secret,"content":ip,"ttl":ttl});
    let edit = format!("{base}/editByNameType/{}/{}/", pct(domain), pct(rtype));
    if let Ok(r) = client.post(&edit).json(&body).send().await {
        let (_, t) = text_of(r).await;
        if t.contains("\"status\":\"SUCCESS\"") { return true; }
    }
    let create = format!("{base}/create/{}/", pct(domain));
    let mut b = body.clone();
    b["type"] = json!(rtype); b["name"] = json!(domain);
    match client.post(&create).json(&b).send().await {
        Ok(r) => text_of(r).await.1.contains("\"status\":\"SUCCESS\""),
        Err(_) => false,
    }
}

/* ---------------- GoDaddy ---------------- */
async fn godaddy(client: &reqwest::Client, id: &str, secret: &str, root: &str, sub: &str, ip: &str, rtype: &str, ttl: &str) -> bool {
    if id.is_empty() || secret.is_empty() { return false; }
    let url = format!("https://api.godaddy.com/v1/domains/{}/records/{}/{}", pct(root), pct(rtype), pct(sub));
    let auth = format!("sso-key {id}:{secret}");
    let payload = json!([{"data":ip,"ttl":ttl.parse::<u64>().unwrap_or(600)}]);
    match client.put(&url).header("Authorization", auth).json(&payload).send().await {
        Ok(r) => r.status().is_success(),
        Err(_) => false,
    }
}

/* ---------------- Dynv6 / DuckDNS / No-IP / NameSilo ---------------- */
async fn dynv6(client: &reqwest::Client, token: &str, domain: &str, ip: &str, rtype: &str) -> bool {
    if token.is_empty() { return false; }
    let key = if rtype == "AAAA" { "ipv6" } else { "ipv4" };
    let url = format!("https://dynv6.com/api/update?hostname={}&token={}&{key}={}", pct(domain), pct(token), pct(ip));
    match client.get(&url).send().await { Ok(r) => { let (s, t) = text_of(r).await; s == 200 && !t.contains("invalid") }, Err(_) => false }
}
async fn duckdns(client: &reqwest::Client, token: &str, domain: &str, ip: &str) -> bool {
    if token.is_empty() { return false; }
    let sub = domain.split('.').next().unwrap_or(domain);
    let url = format!("https://www.duckdns.org/update?domains={}&token={}&ip={}", pct(sub), pct(token), pct(ip));
    match client.get(&url).send().await { Ok(r) => text_of(r).await.1.trim() == "OK", Err(_) => false }
}
async fn noip(client: &reqwest::Client, user: &str, pass: &str, domain: &str, ip: &str) -> bool {
    if user.is_empty() { return false; }
    let url = format!("https://dynupdate.no-ip.com/nic/update?hostname={}&myip={}", pct(domain), pct(ip));
    let auth = format!("Basic {}", b64(format!("{user}:{pass}").as_bytes()));
    match client.get(&url).header("Authorization", auth).header("User-Agent", "lucky-rs/1.0").send().await {
        Ok(r) => { let (s, t) = text_of(r).await; s == 200 && (t.starts_with("good") || t.starts_with("nochg")) },
        Err(_) => false,
    }
}
async fn namesilo(client: &reqwest::Client, key: &str, root: &str, sub: &str, ip: &str, rtype: &str, ttl: &str) -> bool {
    if key.is_empty() { return false; }
    let host = if sub == "@" { root.to_string() } else { format!("{sub}.{root}") };
    let list = format!("https://www.namesilo.com/api/dnsListRecords?version=1&type=xml&key={}&domain={}", pct(key), pct(root));
    let (_, t) = match client.get(&list).send().await { Ok(r) => text_of(r).await, Err(_) => return false };
    let rid = t.split("<record_id>").nth(1).and_then(|s| s.split("</record_id>").next()).unwrap_or("").trim().to_string();
    let url = if rid.is_empty() {
        format!("https://www.namesilo.com/api/dnsAddRecord?version=1&type=xml&key={}&domain={}&rrtype={}&rrhost={}&rrvalue={}&rrttl={}", pct(key), pct(root), pct(rtype), pct(&host), pct(ip), pct(ttl))
    } else {
        format!("https://www.namesilo.com/api/dnsUpdateRecord?version=1&type=xml&key={}&domain={}&rrid={}&rrhost={}&rrvalue={}&rrttl={}", pct(key), pct(root), pct(&rid), pct(&host), pct(ip), pct(ttl))
    };
    match client.get(&url).send().await { Ok(r) => { let (_, b) = text_of(r).await; b.contains("<code>300</code>") || b.contains("<detail>success</detail>") }, Err(_) => false }
}
