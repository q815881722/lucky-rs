//! 外部集成：Rclone / Samba / Docker / Cloudflared / FRP / ACME(acme.sh) 进程与生命周期管理。
use crate::config::{AppState, SSLCertficate};
use crate::extra_config::{ACMETask, ExternalProgram};
use dashmap::DashMap;
use serde_json::{json, Value};
use std::sync::Arc;
use std::time::Duration;
use tokio::process::Command;
use tokio::sync::watch;
use tokio_util::sync::CancellationToken;

struct Running { cancel: CancellationToken, signature: u64 }

pub struct ExtProcManager {
    state: Arc<AppState>,
    running: DashMap<String, Running>,
}

impl ExtProcManager {
    pub fn new(state: Arc<AppState>) -> Arc<Self> { Arc::new(Self { state, running: DashMap::new() }) }

    pub async fn run(self: Arc<Self>) {
        let mut rx = self.state.reload_rx.clone();
        self.apply();
        while rx.changed().await.is_ok() { self.apply(); }
    }

    fn apply(&self) {
        let cfg = self.state.config();
        let mut want: Vec<(String, u64, ExternalProgram)> = Vec::new();
        for p in cfg.ExternalProgramList.iter() {
            if !p.Enable && !p.AutoStart { continue; }
            let mut sig = 0u64;
            for b in serde_json::to_vec(p).unwrap_or_default() { sig = sig.wrapping_mul(131).wrapping_add(b as u64); }
            want.push((p.Key.clone(), sig, p.clone()));
        }
        self.running.retain(|k, v| {
            if want.iter().find(|(key, ..)| key == k).map_or(true, |(_, sig, ..)| *sig != v.signature) {
                v.cancel.cancel(); false
            } else { true }
        });
        for (key, sig, p) in want {
            if self.running.contains_key(&key) { continue; }
            let cancel = CancellationToken::new();
            let task_cancel = cancel.clone();
            let st = self.state.clone();
            tokio::spawn(async move { supervise(p, st, task_cancel).await });
            self.running.insert(key, Running { cancel, signature: sig });
        }
    }
}

async fn supervise(p: ExternalProgram, state: Arc<AppState>, cancel: CancellationToken) {
    if !p.ConfigFile.is_empty() {
        if let Some(parent) = std::path::Path::new(&p.ConfigFile).parent() {
            let _ = std::fs::create_dir_all(parent);
        }
    }
    state.logs.push("info", format!("外部程序[{}] 启动 {}", p.Name, p.Executable));
    loop {
        if cancel.is_cancelled() { break; }
        let mut cmd = Command::new(&p.Executable);
        cmd.args(&p.Args);
        if !p.WorkDir.is_empty() { cmd.current_dir(&p.WorkDir); }
        for e in &p.Env {
            if let Some((k, v)) = e.split_once('=') { cmd.env(k, v); }
        }
        match cmd.spawn() {
            Ok(mut child) => {
                loop {
                    tokio::select! {
                        _ = cancel.cancelled() => { let _ = child.kill().await; return; }
                        status = child.wait() => {
                            let code = status.map(|s| s.to_string()).unwrap_or_else(|e| e.to_string());
                            state.logs.push("warn", format!("外部程序[{}] 退出: {code}", p.Name));
                            break;
                        }
                    }
                }
            }
            Err(e) => state.logs.push("error", format!("外部程序[{}] 启动失败: {e}", p.Name)),
        }
        if !p.RestartOnExit { break; }
        tokio::select! { _ = cancel.cancelled() => break, _ = tokio::time::sleep(Duration::from_secs(3)) => {} }
    }
    state.logs.push("info", format!("外部程序[{}] 已停止", p.Name));
}

/// Docker CLI 操作封装（docker 命令需由用户安装）。
pub async fn docker_action(action: &str, name: &str) -> Result<Value, String> {
    let args: Vec<&str> = match action {
        "ps" => vec!["ps", "-a", "--format", "{{json .}}"],
        "start" => vec!["start", name],
        "stop" => vec!["stop", name],
        "restart" => vec!["restart", name],
        "logs" => vec!["logs", "--tail", "100", name],
        "images" => vec!["images", "--format", "{{json .}}"],
        "info" => vec!["info", "--format", "{{json .ServerVersion}}"],
        _ => return Err("不支持的 Docker 操作".into()),
    };
    let out = Command::new("docker").args(&args).output().await.map_err(|e| format!("docker 执行失败: {e}"))?;
    let text = String::from_utf8_lossy(&out.stdout);
    if action == "ps" || action == "images" {
        let list: Vec<Value> = text.lines().filter_map(|l| serde_json::from_str(l).ok()).collect();
        return Ok(json!({"ret":0,"list":list}));
    }
    if !out.status.success() {
        return Err(String::from_utf8_lossy(&out.stderr).to_string());
    }
    Ok(json!({"ret":0,"output":text}))
}

/// Rclone 常用操作封装。
pub async fn rclone_action(action: &str, args: &[String]) -> Result<Value, String> {
    let mut c = Command::new("rclone");
    match action {
        "listremotes" => { c.arg("listremotes"); }
        "ls" => { c.arg("ls").args(args); }
        "copy" | "sync" | "move" => { c.arg(action).args(args); }
        "mount" => { c.arg("mount").args(args); }
        "version" => { c.arg("version"); }
        _ => return Err("不支持的 Rclone 操作".into()),
    }
    let out = c.output().await.map_err(|e| format!("rclone 执行失败: {e}"))?;
    Ok(json!({"ret":0,"output":String::from_utf8_lossy(&out.stdout),"error":String::from_utf8_lossy(&out.stderr)}))
}

/// ACME 签发（acme.sh）。签发的证书自动导入证书列表。
pub async fn acme_issue(task: &ACMETask, state: Arc<AppState>) -> Result<Value, String> {
    let mut args = vec!["--issue".to_string()];
    for d in &task.Domains { args.push("-d".into()); args.push(d.clone()); }
    args.push("--webroot".into()); args.push(task.WebRoot.clone());
    if task.KeyAlgorithm == "rsa" { args.push("--keylength".into()); args.push("2048".into()); }
    else { args.push("--keylength".into()); args.push("ec-256".into()); }
    if !task.Email.is_empty() { args.push("--accountemail".into()); args.push(task.Email.clone()); }
    let home = std::env::var("HOME").unwrap_or_else(|_| "/root".into());
    let out = Command::new(format!("{home}/.acme.sh/acme.sh")).args(&args).output().await
        .map_err(|e| format!("acme.sh 执行失败（请先安装 acme.sh）: {e}"))?;
    let stdout = String::from_utf8_lossy(&out.stdout).to_string();
    let stderr = String::from_utf8_lossy(&out.stderr).to_string();
    if !out.status.success() {
        state.logs.push("warn", format!("ACME[{}] 签发失败: {}", task.Key, stderr));
        return Ok(json!({"ret":1,"msg":stderr,"output":stdout}));
    }
    let domain = task.Domains.first().cloned().unwrap_or_default();
    let cert_path = format!("{home}/.acme.sh/{domain}/fullchain.cer");
    let key_path = format!("{home}/.acme.sh/{domain}/{domain}.key");
    use base64::Engine;
    if let (Ok(cert), Ok(key)) = (std::fs::read(&cert_path), std::fs::read(&key_path)) {
        let c = SSLCertficate {
            Key: if task.CertKey.is_empty() { crate::config::random_key(8) } else { task.CertKey.clone() },
            Enable: true, Remark: format!("ACME {domain}"),
            CertBase64: base64::engine::general_purpose::STANDARD.encode(cert),
            KeyBase64: base64::engine::general_purpose::STANDARD.encode(key),
            AddTime: chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string(),
            // 自动把 ACME 任务里的域名绑到证书上，供 SNI 多证书分发使用
            Domains: if task.Domains.is_empty() { vec![domain.clone()] } else { task.Domains.clone() },
        };
        state.update(|cfg| {
            if let Some(x) = cfg.ACMETaskList.iter_mut().find(|x| x.Key == task.Key) {
                x.LastRun = chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string();
                x.Status = "成功".into();
            }
            cfg.SSLCertficateList.retain(|x| x.Key != c.Key);
            cfg.SSLCertficateList.push(c);
        }).map_err(|e| e)?;
    }
    state.logs.push("info", format!("ACME[{}] 签发成功", task.Key));
    Ok(json!({"ret":0,"msg":"签发成功","output":stdout}))
}

/// ACME 自动续期检查。
pub async fn acme_loop(state: Arc<AppState>) {
    let mut tick = tokio::time::interval(Duration::from_secs(3600));
    loop {
        tick.tick().await;
        let tasks: Vec<ACMETask> = state.config().ACMETaskList.iter().filter(|t| t.Enable).cloned().collect();
        for t in tasks {
            let need = t.LastRun.is_empty() || {
                let days = chrono::NaiveDateTime::parse_from_str(&t.LastRun, "%Y-%m-%d %H:%M:%S")
                    .map(|d| chrono::Local::now().naive_local().signed_duration_since(d).num_days())
                    .unwrap_or(365);
                days >= (90 - t.RenewBeforeDays.max(1)) as i64
            };
            if need { let _ = acme_issue(&t, state.clone()).await; }
        }
    }
}

/// 汇总外部程序运行状态（供管理页展示）。
pub async fn status_all(state: &Arc<AppState>) -> Value {
    let cfg = state.config();
    let list: Vec<Value> = cfg.ExternalProgramList.iter().map(|p| {
        json!({"Key":p.Key,"Name":p.Name,"Kind":p.Kind,"Enable":p.Enable,
               "Executable":p.Executable,"AutoStart":p.AutoStart,"RestartOnExit":p.RestartOnExit})
    }).collect();
    json!({"ret":0,"list":list})
}

/// 保留 watch 导入，供未来扩展事件订阅。
#[allow(dead_code)]
fn _keep_watch_import(_: watch::Receiver<u64>) {}
