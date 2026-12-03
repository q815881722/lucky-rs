//! 全局消息通知：Telegram / 企业微信 / 钉钉 / 飞书 / Server酱 / Bark /
//! PushPlus / 自定义 Webhook。带事件开关与节流，通知不在数据热路径上。
use crate::config::AppState;
use crate::extra_config::{NotifyChannel, NotifyConfigure};
use base64::Engine;
use chrono::Local;
use hmac::{Hmac, Mac};
use once_cell::sync::Lazy;
use parking_lot::Mutex;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

type RClient = reqwest::Client;
static CLIENT: Lazy<RClient> = Lazy::new(|| {
    reqwest::Client::builder()
        .timeout(Duration::from_secs(10))
        .pool_max_idle_per_host(16)
        .build()
        .unwrap_or_default()
});
static LAST: Lazy<Mutex<HashMap<String, Instant>>> = Lazy::new(|| Mutex::new(HashMap::new()));

fn allowed(cfg: &NotifyConfigure, event: &str) -> bool {
    if !cfg.Enable { return false; }
    match event {
        "startup" => cfg.OnStartup,
        "ddns" => cfg.OnDDNS,
        "waf" => cfg.OnWAF,
        "error" => cfg.OnError,
        "cron" => cfg.OnCron,
        _ => true,
    }
}

/// 系统事件入口。非阻塞：内部 spawn，调用方永远立即返回。
pub fn fire(state: &Arc<AppState>, event: &str, title: &str, text: &str) {
    let cfg = state.config().NotifyConfigure.clone();
    if !allowed(&cfg, event) || cfg.Channels.is_empty() {
        return;
    }
    let window = cfg.ThrottleSec.max(1);
    {
        let mut m = LAST.lock();
        let k = format!("{event}|{title}");
        if let Some(t) = m.get(&k) {
            if t.elapsed().as_secs() < window { return; }
        }
        m.insert(k, Instant::now());
    }
    let channels: Vec<NotifyChannel> = cfg.Channels.into_iter().filter(|c| c.Enable).collect();
    if channels.is_empty() { return; }
    let (title, text, event) = (title.to_string(), text.to_string(), event.to_string());
    let state = state.clone();
    tokio::spawn(async move {
        for ch in channels {
            let ok = send_one(&ch, &title, &text, &event).await;
            state.logs.push(if ok { "info" } else { "warn" },
                format!("通知[{}] {} {}", ch.Kind, ch.Name, if ok { "发送成功" } else { "发送失败" }));
        }
    });
}

fn b64(d: &[u8]) -> String { base64::engine::general_purpose::STANDARD.encode(d) }

async fn post_json(url: String, body: Value) -> bool {
    match CLIENT.post(&url).json(&body).send().await {
        Ok(r) => r.status().is_success(),
        Err(_) => false,
    }
}

/// 飞书自定义机器人签名：HMAC-SHA256(key = "{ts}\n{secret}", msg = "") -> base64
/// 与钉钉的参数位置相反。之前套用钉钉算法，配了密钥的飞书机器人必然报 19021 签名错误。
fn feishu_sign(secret: &str) -> (String, String) {
    let ts = chrono::Utc::now().timestamp().to_string();
    let key = format!("{ts}\n{secret}");
    let mut mac = match Hmac::<sha2::Sha256>::new_from_slice(key.as_bytes()) {
        Ok(m) => m, Err(_) => return (ts, String::new()),
    };
    mac.update(b"");
    (ts, b64(&mac.finalize().into_bytes()))
}

fn sign_ts(secret: &str) -> (String, String) {
    let ts = chrono::Utc::now().timestamp().to_string();
    let s = format!("{ts}\n{secret}");
    // 钉钉/飞书签名：HMAC-SHA256(key=secret, msg="{ts}\n{secret}") -> base64
    let mut mac = match Hmac::<sha2::Sha256>::new_from_slice(secret.as_bytes()) {
        Ok(m) => m, Err(_) => return (ts, String::new()),
    };
    mac.update(s.as_bytes());
    (ts, b64(&mac.finalize().into_bytes()))
}

async fn send_one(ch: &NotifyChannel, title: &str, text: &str, event: &str) -> bool {
    let content = format!("【{title}】\n{text}\n时间：{}", Local::now().format("%Y-%m-%d %H:%M:%S"));
    match ch.Kind.to_ascii_lowercase().as_str() {
        "telegram" => {
            if ch.Token.is_empty() || ch.ChatID.is_empty() { return false; }
            let url = format!("https://api.telegram.org/bot{}/sendMessage", ch.Token);
            post_json(url, json!({"chat_id":ch.ChatID,"text":content,"disable_web_page_preview":true})).await
        }
        "wecom" | "wechatwork" => {
            if ch.Token.is_empty() { return false; }
            let url = format!("https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key={}", ch.Token);
            post_json(url, json!({"msgtype":"text","text":{"content":content}})).await
        }
        "dingtalk" => {
            if ch.Token.is_empty() { return false; }
            let mut url = format!("https://oapi.dingtalk.com/robot/send?access_token={}", ch.Token);
            if !ch.Secret.is_empty() {
                let (ts, sig) = sign_ts(&ch.Secret);
                url.push_str(&format!("&timestamp={}&sign={}", ts, urlencode(&sig)));
            }
            post_json(url, json!({"msgtype":"text","text":{"content":content}})).await
        }
        "feishu" | "lark" => {
            if ch.Token.is_empty() { return false; }
            let url = format!("https://open.feishu.cn/open-apis/bot/v2/hook/{}", ch.Token);
            let mut body = json!({"msg_type":"text","content":{"text":content}});
            if !ch.Secret.is_empty() {
                let (ts, sig) = feishu_sign(&ch.Secret);
                body["timestamp"] = json!(ts);
                body["sign"] = json!(sig);
            }
            post_json(url, body).await
        }
        "serverchan" | "server酱" => {
            if ch.Token.is_empty() { return false; }
            let url = format!("https://sctapi.ftqq.com/{}.send", ch.Token);
            match CLIENT.post(&url).form(&[("title", title), ("desp", text)]).send().await {
                Ok(r) => r.status().is_success(), Err(_) => false,
            }
        }
        "bark" => {
            if ch.Token.is_empty() { return false; }
            let url = ch.URL.trim().trim_end_matches('/').to_string();
            let base = if url.is_empty() { "https://api.day.app".to_string() } else { url };
            let endpoint = format!("{base}/{}/{}", ch.Token, urlencode(title));
            let body = json!({"body":text,"title":title,"group":"Lucky RS"});
            post_json(endpoint, body).await
        }
        "pushplus" => {
            if ch.Token.is_empty() { return false; }
            post_json("https://www.pushplus.plus/send".into(),
                json!({"token":ch.Token,"title":title,"content":text,"template":"txt"})).await
        }
        "webhook" | "custom" => {
            if ch.URL.is_empty() { return false; }
            let mut req = CLIENT.post(&ch.URL);
            if !ch.Secret.is_empty() { req = req.header("Authorization", &ch.Secret); }
            match req.json(&json!({
                "title":title,"text":text,"content":content,"event":event,
                "timestamp":Local::now().format("%Y-%m-%d %H:%M:%S").to_string()
            })).send().await { Ok(r) => r.status().is_success(), Err(_) => false }
        }
        _ => false,
    }
}

fn urlencode(s: &str) -> String {
    let mut out = String::new();
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => out.push(b as char),
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

pub fn kinds() -> Value {
    json!({"ret":0,"list":[
        {"id":"telegram","name":"Telegram Bot","need":["Token","ChatID"]},
        {"id":"wecom","name":"企业微信机器人","need":["Token"]},
        {"id":"dingtalk","name":"钉钉机器人","need":["Token","Secret"]},
        {"id":"feishu","name":"飞书机器人","need":["Token","Secret"]},
        {"id":"serverchan","name":"Server酱","need":["Token"]},
        {"id":"bark","name":"Bark","need":["Token","URL"]},
        {"id":"pushplus","name":"PushPlus","need":["Token"]},
        {"id":"webhook","name":"自定义 Webhook","need":["URL","Secret"]}
    ]})
}

/// POST /api/notify/test：{kind,token,secret,url,chatid} 单渠道测试。
pub async fn test(v: &Value) -> Value {
    let ch = NotifyChannel {
        Key: String::new(), Name: "测试".into(), Enable: true,
        Kind: v["kind"].as_str().unwrap_or("webhook").to_string(),
        Token: v["token"].as_str().unwrap_or("").to_string(),
        Secret: v["secret"].as_str().unwrap_or("").to_string(),
        URL: v["url"].as_str().unwrap_or("").to_string(),
        ChatID: v["chatid"].as_str().unwrap_or("").to_string(),
        Topic: String::new(),
    };
    // 测试不走节流
    let ok = send_one(&ch, "Lucky RS 测试通知", "如果你看到这条消息，说明通知渠道配置正确。", "test").await;
    json!({"ret":if ok {0} else {1},"ok":ok,"msg":if ok {"发送成功"} else {"发送失败，请检查参数与网络"}})
}
