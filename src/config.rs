//! 配置模型：与 Lucky 原版 JSON 完全兼容，读取时对所有字段做容错默认值。
use arc_swap::ArcSwap;
use parking_lot::RwLock;
use serde::{Deserialize, Serialize};
use std::collections::VecDeque;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, AtomicU64};
use std::sync::Arc;
use std::time::Instant;

/// 版本号在编译期从 Cargo.toml 读取，避免代码里再写死一份导致与发布版本不一致。
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// 构建时间（由 build.sh 注入，没有则为空）
pub const BUILD_TIME: &str = match option_env!("BUILD_TIME") {
    Some(v) => v,
    None => "",
};

/// 构建信息：版本 + 构建时间（无注入时只有版本号）
pub fn build_info() -> String {
    if BUILD_TIME.is_empty() {
        VERSION.to_string()
    } else {
        format!("{VERSION} ({BUILD_TIME})")
    }
}

#[allow(non_snake_case)]
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct BaseConfigure {
    pub AdminWebListenPort: u16,
    pub AdminWebListenTLS: bool,
    pub AdminWebListenHttpsPort: u16,
    pub AdminAccount: String,
    pub AdminPassword: String,
    pub AllowInternetaccess: bool,
    pub LogMaxSize: usize,
}

#[allow(non_snake_case)]
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct WhiteListBaseConfigure {
    pub URL: String,
    pub ActivelifeDuration: i32,
    pub BasicAccount: String,
    pub BasicPassword: String,
}

#[allow(non_snake_case)]
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct WhiteListItem {
    pub IP: String,
    #[serde(rename = "Effectivetime")]
    pub EffectiveTime: String,
}

#[allow(non_snake_case)]
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct WhiteListConfigure {
    pub BaseConfigure: WhiteListBaseConfigure,
    pub WhiteList: Vec<WhiteListItem>,
}

#[allow(non_snake_case)]
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct BlackListConfigure {
    pub BlackList: Vec<WhiteListItem>,
}

#[allow(non_snake_case)]
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct DDNSConfigure {
    pub Enable: bool,
    pub HttpClientSecureVerify: bool,
    pub FirstCheckDelay: u64,
    pub Intervals: u64,
}

#[allow(non_snake_case)]
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct Webhook {
    pub WebhookEnable: bool,
    pub WebhookCallOnGetIPfail: bool,
    pub WebhookURL: String,
    pub WebhookMethod: String,
    pub WebhookHeaders: Vec<String>,
    pub WebhookRequestBody: String,
    pub WebhookDisableCallbackSuccessContentCheck: bool,
    pub WebhookSuccessContent: Vec<String>,
    pub WebhookProxy: String,
    pub WebhookProxyAddr: String,
    pub WebhookProxyUser: String,
    pub WebhookProxyPassword: String,
}

#[allow(non_snake_case)]
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct DNSCallback {
    pub URL: String,
    pub Method: String,
    pub Headers: Vec<String>,
    pub RequestBody: String,
    pub Server: String,
    pub DisableCallbackSuccessContentCheck: bool,
    pub CallbackSuccessContent: Vec<String>,
}

#[allow(non_snake_case)]
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct DNSConfig {
    pub Name: String,
    /// 厂商标识：aliyun / dnspod / cloudflare / porkbun / godaddy / dynv6 /
    /// duckdns / noip / namesilo / huaweicloud / callback。留空时按 Name 推断。
    pub Provider: String,
    pub ID: String,
    pub Secret: String,
    pub ForceInterval: u64,
    pub ResolverDoaminCheck: bool,
    pub DNSServerList: Vec<String>,
    pub CallAPINetwork: String,
    pub Callback: DNSCallback,
    pub HttpClientProxyType: String,
    pub HttpClientProxyAddr: String,
    pub HttpClientProxyUser: String,
    pub HttpClientProxyPassword: String,
}

#[allow(non_snake_case)]
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct DDNSTask {
    pub TaskName: String,
    pub TaskKey: String,
    pub TaskType: String,
    pub Enable: bool,
    pub GetType: String,
    pub URL: Vec<String>,
    pub NetInterface: String,
    pub IPReg: String,
    pub Domains: Vec<String>,
    pub DNS: DNSConfig,
    #[serde(flatten)]
    pub Webhook: Webhook,
    pub TTL: String,
    pub HttpClientTimeout: u64,
}

#[allow(non_snake_case)]
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct SubRule {
    pub Key: String,
    pub Locations: Vec<String>,
    pub EnableAccessLog: bool,
    pub LogLevel: i32,
    pub LogOutputToConsole: bool,
    pub AccessLogMaxNum: usize,
    pub WebListShowLastLogMaxCount: usize,
    pub ForwardedByClientIP: bool,
    pub TrustedCIDRsStrList: Vec<String>,
    pub RemoteIPHeaders: Vec<String>,
    pub AddRemoteIPToHeader: bool,
    pub AddRemoteIPHeaderKey: String,
    pub EnableBasicAuth: bool,
    pub BasicAuthUser: String,
    pub BasicAuthPasswd: String,
    pub SafeIPMode: String,
    pub SafeGroupKey: String,
    pub SafeUserAgentMode: String,
    pub UserAgentfilter: Vec<String>,
    pub CustomRobotTxt: bool,
    pub RobotTxt: String,
}

#[allow(non_snake_case)]
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct ReverseProxy {
    #[serde(flatten)]
    pub SubRule: SubRule,
    pub Enable: bool,
    pub Remark: String,
    pub Domains: Vec<String>,
}

#[allow(non_snake_case)]
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct ReverseProxyRule {
    pub RuleName: String,
    pub RuleKey: String,
    pub Enable: bool,
    pub ListenIP: String,
    pub ListenPort: u16,
    pub EnableTLS: bool,
    pub Network: String,
    pub DefaultProxy: SubRule,
    pub ProxyList: Vec<ReverseProxy>,
}

#[allow(non_snake_case)]
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct SSLCertficate {
    pub Key: String,
    pub Enable: bool,
    pub Remark: String,
    pub CertBase64: String,
    pub KeyBase64: String,
    pub AddTime: String,
    /// 该证书服务的域名列表，用于 TLS SNI 多证书分发；留空则退回单证书模式
    pub Domains: Vec<String>,
}

#[allow(non_snake_case)]
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct RelayRuleOptions {
    pub UDPPackageSize: usize,
    pub SingleProxyMaxTCPConnections: i64,
    pub SingleProxyMaxUDPReadTargetDatagoroutineCount: i64,
    pub UDPProxyPerformanceMode: bool,
    pub UDPShortMode: bool,
    pub SafeMode: String,
}

#[allow(non_snake_case)]
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct PortForwardsRule {
    pub Name: String,
    pub Key: String,
    pub Enable: bool,
    pub ForwardTypes: Vec<String>,
    pub ListenAddress: String,
    pub ListenPorts: String,
    pub TargetAddressList: Vec<String>,
    pub TargetPorts: String,
    pub Options: RelayRuleOptions,
    pub LogLevel: i32,
    pub LogOutputToConsole: bool,
    pub AccessLogMaxNum: usize,
    pub WebListShowLastLogMaxCount: usize,
}

#[allow(non_snake_case)]
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct PortForwardsConfigure {
    pub PortForwardsLimit: i64,
    pub TCPPortforwardMaxConnections: i64,
    pub UDPReadTargetDataMaxgoroutineCount: i64,
}

#[allow(non_snake_case)]
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct WOLDevice {
    pub Key: String,
    pub DeviceName: String,
    pub MacList: Vec<String>,
    pub BroadcastIPs: Vec<String>,
    pub Port: u16,
    pub Relay: bool,
    pub Repeat: i32,
}

#[allow(non_snake_case)]
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct ProgramConfig {
    pub BaseConfigure: BaseConfigure,
    pub WhiteListConfigure: WhiteListConfigure,
    pub BlackListConfigure: BlackListConfigure,
    pub DDNSConfigure: DDNSConfigure,
    pub DDNSTaskList: Vec<DDNSTask>,
    pub ReverseProxyRuleList: Vec<ReverseProxyRule>,
    pub SSLCertficateList: Vec<SSLCertficate>,
    pub PortForwardsRuleList: Vec<PortForwardsRule>,
    pub PortForwardsConfigure: PortForwardsConfigure,
    pub WOLDeviceList: Vec<WOLDevice>,
    pub WebServiceList: Vec<crate::extra_config::WebService>,
    pub FTPConfigure: crate::extra_config::FTPConfigure,
    pub WebDAVConfigure: crate::extra_config::WebDAVConfigure,
    pub FileBrowserConfigure: crate::extra_config::FileBrowserConfigure,
    pub DLNAConfigure: crate::extra_config::DLNAConfigure,
    pub CronTaskList: Vec<crate::extra_config::CronTask>,
    pub STUNConfigure: crate::extra_config::STUNConfigure,
    pub WAFConfigure: crate::extra_config::WAFConfigure,
    pub ThirdAuthConfigure: crate::extra_config::ThirdAuthConfigure,
    pub PasskeyConfigure: crate::extra_config::PasskeyConfigure,
    pub TerminalConfigure: crate::extra_config::TerminalConfigure,
    pub ExternalProgramList: Vec<crate::extra_config::ExternalProgram>,
    pub ACMETaskList: Vec<crate::extra_config::ACMETask>,
    pub SafeGroupList: Vec<crate::extra_config::SafeGroup>,
    pub NotifyConfigure: crate::extra_config::NotifyConfigure,
    pub RewriteRuleList: Vec<crate::extra_config::RewriteRule>,
    pub ApiTokenList: Vec<crate::extra_config::ApiToken>,
}

impl ProgramConfig {
    pub fn normalize(&mut self, listen_port: u16) {
        if self.BaseConfigure.AdminWebListenPort == 0 {
            self.BaseConfigure.AdminWebListenPort = listen_port;
        }
        if self.BaseConfigure.AdminWebListenHttpsPort == 0 {
            self.BaseConfigure.AdminWebListenHttpsPort = 16626;
        }
        if self.BaseConfigure.AdminAccount.is_empty() {
            self.BaseConfigure.AdminAccount = "666".into();
        }
        if self.BaseConfigure.AdminPassword.is_empty() {
            self.BaseConfigure.AdminPassword = "666".into();
        }
        if !(1024..=40960).contains(&self.BaseConfigure.LogMaxSize) {
            self.BaseConfigure.LogMaxSize = 2048;
        }
        if self.PortForwardsConfigure.PortForwardsLimit <= 0 {
            self.PortForwardsConfigure.PortForwardsLimit = 512;
        }
        if self.PortForwardsConfigure.TCPPortforwardMaxConnections <= 0 {
            self.PortForwardsConfigure.TCPPortforwardMaxConnections = 65536;
        }
        if self.PortForwardsConfigure.UDPReadTargetDataMaxgoroutineCount <= 0 {
            self.PortForwardsConfigure.UDPReadTargetDataMaxgoroutineCount = 8192;
        }
        if self.DDNSConfigure.Intervals == 0 {
            self.DDNSConfigure.Intervals = 300;
        }
        if self.DDNSConfigure.FirstCheckDelay == 0 {
            self.DDNSConfigure.FirstCheckDelay = 10;
        }
    }
}

/// 有界环形日志缓冲，写入无分配，读取 O(1)。
pub struct LogBuf {
    inner: RwLock<VecDeque<LogEntry>>,
    cap: RwLock<usize>,
    pub total: AtomicU64,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct LogEntry {
    pub timestamp: String,
    #[serde(rename = "log")]
    pub content: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub level: Option<String>,
    /// 单调递增序号，仅内部使用，用于增量拉取
    #[serde(skip)]
    pub seq: u64,
}

impl LogBuf {
    pub fn new(cap: usize) -> Arc<Self> {
        Arc::new(Self {
            inner: RwLock::new(VecDeque::with_capacity(cap.min(65536))),
            cap: RwLock::new(cap),
            total: AtomicU64::new(0),
        })
    }
    pub fn set_capacity(&self, cap: usize) {
        let mut c = self.cap.write();
        *c = cap.max(16).min(65536);
        let mut q = self.inner.write();
        while q.len() > *c {
            q.pop_front();
        }
    }
    pub fn push(&self, level: &str, content: impl Into<String>) {
        let ts = chrono::Local::now().format("%Y-%m-%d %H:%M:%S%.3f").to_string();
        let seq = self.total.fetch_add(1, std::sync::atomic::Ordering::Relaxed) + 1;
        let entry = LogEntry {
            timestamp: ts,
            content: content.into(),
            level: Some(level.to_string()),
            seq,
        };
        let cap = *self.cap.read();
        let mut q = self.inner.write();
        if q.len() >= cap {
            q.pop_front();
        }
        q.push_back(entry);
    }
    pub fn latest(&self, n: usize) -> Vec<LogEntry> {
        let q = self.inner.read();
        q.iter().rev().take(n.min(4096)).cloned().collect::<Vec<_>>().into_iter().rev().collect()
    }
    /// 增量拉取：返回序号大于 `after_seq` 的日志（最多 500 条）与当前最大序号。
    /// 之前这里是空实现，`ts` 被丢弃，每次都返回最后 200 条。
    pub fn since(&self, after_seq: u64) -> (Vec<LogEntry>, u64) {
        let q = self.inner.read();
        let last = self.total.load(std::sync::atomic::Ordering::Relaxed);
        let mut out: Vec<LogEntry> = q.iter().filter(|e| e.seq > after_seq).cloned().collect();
        if out.len() > 500 {
            let cut = out.len() - 500;
            out.drain(..cut);
        }
        (out, last)
    }
}

pub struct AppState {
    pub cfg: ArcSwap<ProgramConfig>,
    pub path: PathBuf,
    pub cfg_lock: RwLock<()>,
    pub logs: Arc<LogBuf>,
    pub login_key: RwLock<String>,
    pub token_secret: [u8; 32],
    pub login_errors: AtomicU32,
    pub start: Instant,
    pub reload_tx: tokio::sync::watch::Sender<u64>,
    pub reload_rx: tokio::sync::watch::Receiver<u64>,
    pub tcp_conns: AtomicU64,
    pub udp_sessions: AtomicU64,
    pub http_requests: AtomicU64,
    pub bytes_in: AtomicU64,
    pub bytes_out: AtomicU64,
}

impl AppState {
    pub fn new(cfg: ProgramConfig, path: PathBuf) -> Arc<Self> {
        let logs = LogBuf::new(cfg.BaseConfigure.LogMaxSize);
        let (reload_tx, reload_rx) = tokio::sync::watch::channel(0u64);
        let secret: [u8; 32] = rand::random();
        Arc::new(Self {
            cfg: ArcSwap::from_pointee(cfg),
            path,
            cfg_lock: RwLock::new(()),
            logs,
            login_key: RwLock::new(random_key(16)),
            token_secret: secret,
            login_errors: AtomicU32::new(0),
            start: Instant::now(),
            reload_tx,
            reload_rx,
            tcp_conns: AtomicU64::new(0),
            udp_sessions: AtomicU64::new(0),
            http_requests: AtomicU64::new(0),
            bytes_in: AtomicU64::new(0),
            bytes_out: AtomicU64::new(0),
        })
    }
    pub fn config(&self) -> arc_swap::Guard<Arc<ProgramConfig>> {
        self.cfg.load()
    }
    pub fn save(&self, cfg: ProgramConfig) -> Result<(), String> {
        let text = serde_json::to_string_pretty(&cfg).map_err(|e| e.to_string())?;
        let tmp = self.path.with_extension("tmp");
        std::fs::write(&tmp, text.as_bytes()).map_err(|e| e.to_string())?;
        std::fs::rename(&tmp, &self.path).map_err(|e| e.to_string())?;
        self.cfg.store(Arc::new(cfg));
        self.reload_tx.send_modify(|v| *v = v.wrapping_add(1));
        Ok(())
    }
    pub fn update<F: FnOnce(&mut ProgramConfig)>(&self, f: F) -> Result<(), String> {
        let _g = self.cfg_lock.write();
        let mut c = (*self.cfg.load_full()).clone();
        f(&mut c);
        self.save(c)
    }
}

pub fn random_key(n: usize) -> String {
    const CHARS: &[u8] = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
    let mut out = String::with_capacity(n);
    for _ in 0..n {
        let idx = (rand::random::<u64>() as usize) % CHARS.len();
        out.push(CHARS[idx] as char);
    }
    out
}

pub fn load_config(path: &Path, port: u16) -> ProgramConfig {
    let mut cfg = match std::fs::read(path) {
        Ok(bytes) => serde_json::from_slice::<ProgramConfig>(&bytes).unwrap_or_else(|e| {
            eprintln!("配置文件解析失败: {e}，使用默认配置");
            ProgramConfig::default()
        }),
        Err(_) => ProgramConfig::default(),
    };
    cfg.normalize(port);
    cfg
}
