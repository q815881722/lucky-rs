//! DDNS：IP 探测、变更检测、回调更新、Webhook 通知。
use crate::config::{AppState, DDNSTask};
use crate::netutil::ip_from_iface;
use dashmap::DashMap;
use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

pub struct DdnsEngine {
    state: Arc<AppState>,
    cache: Arc<DashMap<String, (String, Instant)>>,
    client: reqwest::Client,
}

impl DdnsEngine {
    pub fn new(state: Arc<AppState>) -> Arc<Self> {
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(8))
            .pool_max_idle_per_host(64)
            .build()
            .unwrap_or_default();
        Arc::new(Self {
            state,
            cache: Arc::new(DashMap::new()),
            client,
        })
    }

    pub async fn run(self: Arc<Self>) {
        let first = self.state.config().DDNSConfigure.FirstCheckDelay.max(1);
        tokio::time::sleep(Duration::from_secs(first)).await;
        let mut tick = tokio::time::interval(Duration::from_secs(
            self.state.config().DDNSConfigure.Intervals.max(30),
        ));
        loop {
            tick.tick().await;
            if !self.state.config().DDNSConfigure.Enable {
                continue;
            }
            let tasks: Vec<DDNSTask> = self
                .state
                .config()
                .DDNSTaskList
                .iter()
                .filter(|t| t.Enable)
                .cloned()
                .collect();
            let mut jobs = Vec::with_capacity(tasks.len());
            for t in tasks {
                let engine = self.clone();
                jobs.push(tokio::spawn(async move { engine.check_task(t).await }));
            }
            for j in jobs {
                let _ = j.await;
            }
        }
    }

    async fn check_task(self: Arc<Self>, task: DDNSTask) {
        let ip = match self.detect_ip(&task).await {
            Some(ip) => ip,
            None => {
            self.state
                .logs
                .push("warn", format!("DDNS[{}] 获取 IP 失败", task.TaskName));
                crate::notify::fire(&self.state, "error", "DDNS 获取 IP 失败", &task.TaskName);
                if task.Webhook.WebhookEnable && task.Webhook.WebhookCallOnGetIPfail {
                    self.fire_webhook(&task, "", false).await;
                }
                return;
            }
        };

        let force = task.DNS.ForceInterval.max(60);
        let changed = match self.cache.get(&task.TaskKey) {
            Some(v) => v.0 != ip || v.1.elapsed().as_secs() >= force,
            None => true,
        };
        if !changed {
            return;
        }

        let ttl = if task.TTL.is_empty() { "600" } else { task.TTL.as_str() };
        let mut all_ok = true;
        for domain in &task.Domains {
            let record_type = if ip.contains(':') { "AAAA" } else { "A" };
            if !self.update_dns(&task, &ip, domain, record_type, ttl).await {
                all_ok = false;
            }
        }
        if all_ok {
            self.cache.insert(task.TaskKey.clone(), (ip.clone(), Instant::now()));
            self.state
                .logs
                .push("info", format!("DDNS[{}] 更新成功 {}", task.TaskName, ip));
            crate::notify::fire(&self.state, "ddns", "DDNS 更新成功", &format!("{} → {}", task.TaskName, ip));
            if task.Webhook.WebhookEnable {
                self.fire_webhook(&task, &ip, true).await;
            }
        } else {
            self.state
                .logs
                .push("warn", format!("DDNS[{}] 更新失败", task.TaskName));
            crate::notify::fire(&self.state, "error", "DDNS 更新失败", &format!("{} · {}", task.TaskName, ip));
            if task.Webhook.WebhookEnable {
                self.fire_webhook(&task, &ip, false).await;
            }
        }
    }

    async fn detect_ip(&self, task: &DDNSTask) -> Option<String> {
        if task.GetType == "netInterface" || task.URL.is_empty() {
            let kind = if task.TaskType.eq_ignore_ascii_case("ipv6") || task.TaskType == "6" {
                "ipv6"
            } else {
                "ipv4"
            };
            return ip_from_iface(kind, &task.NetInterface, &task.IPReg);
        }
        for url in &task.URL {
            if let Ok(resp) = self.client.get(url).send().await {
                if let Ok(text) = resp.text().await {
                    if let Some(ip) = extract_ip(&text, task.TaskType.eq_ignore_ascii_case("ipv6") || task.TaskType == "6") {
                        return Some(ip);
                    }
                }
            }
        }
        None
    }

    fn params(&self, ip: &str, domain: &str, record_type: &str, ttl: &str) -> HashMap<&'static str, String> {
        let mut m = HashMap::with_capacity(4);
        m.insert("ip", ip.to_string());
        m.insert("domain", domain.to_string());
        m.insert("recordType", record_type.to_string());
        m.insert("ttl", ttl.to_string());
        m
    }

    fn render(template: &str, params: &HashMap<&str, String>) -> String {
        let mut s = template.to_string();
        for (k, v) in params {
            s = s.replace(&format!("#{{{k}}}"), v);
        }
        s
    }

    async fn update_dns(&self, task: &DDNSTask, ip: &str, domain: &str, record_type: &str, ttl: &str) -> bool {
        // 优先走厂商原生 API；provider=callback 或未知厂商时返回 None，回落通用回调。
        if let Some(ok) = crate::dnsprovider::update(&self.client, task, ip, domain, record_type, ttl).await {
            self.state.logs.push(if ok { "info" } else { "warn" },
                format!("DDNS[{}] 厂商[{}] 更新 {} {}", task.TaskName, task.DNS.Provider, domain, if ok { "成功" } else { "失败" }));
            return ok;
        }
        let cb = &task.DNS.Callback;
        if cb.URL.is_empty() {
            self.state
                .logs
                .push("warn", format!("DDNS[{}] 未配置回调地址，跳过 {}", task.TaskName, domain));
            return false;
        }
        let params = self.params(ip, domain, record_type, ttl);
        let url = Self::render(&cb.URL, &params);
        let body = Self::render(&cb.RequestBody, &params);
        let method = if cb.Method.is_empty() { "GET" } else { cb.Method.as_str() };
        let mut req = self.client.request(method.parse().unwrap_or(reqwest::Method::GET), &url);
        for h in &cb.Headers {
            if let Some((k, v)) = h.split_once(':') {
                req = req.header(k.trim(), Self::render(v.trim(), &params));
            }
        }
        if !body.is_empty() {
            req = req.body(body);
        }
        match req.send().await {
            Ok(resp) => {
                let status = resp.status();
                if cb.DisableCallbackSuccessContentCheck {
                    return status.is_success();
                }
                let text = resp.text().await.unwrap_or_default();
                if cb.CallbackSuccessContent.is_empty() {
                    status.is_success()
                } else {
                    cb.CallbackSuccessContent.iter().any(|s| text.contains(&Self::render(s, &params)))
                }
            }
            Err(e) => {
                self.state.logs.push("warn", format!("DDNS 回调失败 {url}: {e}"));
                false
            }
        }
    }

    async fn fire_webhook(&self, task: &DDNSTask, ip: &str, success: bool) {
        let wh = &task.Webhook;
        if wh.WebhookURL.is_empty() {
            return;
        }
        let params = self.params(ip, "", "", "");
        let url = Self::render(&wh.WebhookURL, &params);
        let body = Self::render(&wh.WebhookRequestBody, &params);
        let method = if wh.WebhookMethod.is_empty() { "POST" } else { wh.WebhookMethod.as_str() };
        let mut req = self.client.request(method.parse().unwrap_or(reqwest::Method::POST), &url);
        for h in &wh.WebhookHeaders {
            if let Some((k, v)) = h.split_once(':') {
                req = req.header(k.trim(), Self::render(v.trim(), &params));
            }
        }
        if !body.is_empty() {
            req = req.body(body);
        }
        if let Ok(resp) = req.send().await {
            if !wh.WebhookDisableCallbackSuccessContentCheck {
                let text = resp.text().await.unwrap_or_default();
                if !wh.WebhookSuccessContent.is_empty()
                    && !wh.WebhookSuccessContent.iter().any(|s| text.contains(s))
                {
                    return;
                }
            }
        }
        let _ = success;
    }
}

fn extract_ip(text: &str, ipv6: bool) -> Option<String> {
    use once_cell::sync::Lazy;
    static V4: Lazy<Option<regex::Regex>> =
        Lazy::new(|| regex::Regex::new(r"\b(?:\d{1,3}\.){3}\d{1,3}\b").ok());
    static V6: Lazy<Option<regex::Regex>> =
        Lazy::new(|| regex::Regex::new(r"(?:[0-9A-Fa-f]{1,4}:){2,7}[0-9A-Fa-f]{1,4}").ok());
    let re = if ipv6 { V6.as_ref()? } else { V4.as_ref()? };
    re.find(text).map(|m| m.as_str().to_string())
}
