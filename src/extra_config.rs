//! 扩展功能配置：Web 服务、文件服务、自动化、安全、外部集成。
use serde::{Deserialize, Serialize};

macro_rules! conf {
    ($name:ident { $($f:ident : $t:ty),* $(,)? }) => {
        #[allow(non_snake_case)]
        #[derive(Debug, Clone, Serialize, Deserialize, Default)]
        #[serde(default)]
        pub struct $name { $(pub $f: $t),* }
    };
}

conf!(WebService {
    Key: String, Name: String, Enable: bool,
    ServiceType: String,        // static / redirect / reverse
    ListenIP: String, ListenPort: u16, EnableTLS: bool,
    Domain: String, Root: String, RedirectURL: String, RedirectCode: u16,
    Index: String, ListDirectory: bool, EnableBasicAuth: bool,
    BasicAuthUser: String, BasicAuthPasswd: String,
    CustomHeaders: Vec<String>, EnableAccessLog: bool,
});

conf!(FileShareUser {
    Username: String, Password: String, Root: String,
    ReadOnly: bool, AllowWrite: bool,
});

conf!(FTPConfigure {
    Enable: bool, ListenIP: String, ListenPort: u16,
    PassivePortStart: u16, PassivePortEnd: u16,
    MaxConnections: usize, Banner: String,
    TLS: bool, Users: Vec<FileShareUser>,
    Root: String, AllowAnonymousWrite: bool,
});

conf!(WebDAVConfigure {
    Enable: bool, ListenIP: String, ListenPort: u16,
    PathPrefix: String, MaxBodyMB: usize,
    EnableBasicAuth: bool, Users: Vec<FileShareUser>,
});

conf!(FileBrowserConfigure {
    Enable: bool, ListenIP: String, ListenPort: u16,
    Root: String, EnableUpload: bool, EnableDelete: bool,
    EnableBasicAuth: bool, Users: Vec<FileShareUser>,
});

conf!(DLNAConfigure {
    Enable: bool, ListenIP: String, ListenPort: u16,
    MediaRoot: String, DeviceName: String, UUID: String,
    ScanInterval: u64,
});

conf!(CronTask {
    Key: String, Name: String, Enable: bool,
    Cron: String,                 // 分 时 日 月 周
    ActionType: String,           // command / http
    Command: String, URL: String, Method: String, Body: String, Headers: Vec<String>,
    TimeoutSec: u64, LastRun: String, LastResult: String,
});

conf!(STUNConfigure {
    Enable: bool, Interval: u64,
    IPv4Server: String, IPv6Server: String,
});

conf!(WAFRule {
    Key: String, Name: String, Enable: bool,
    Pattern: String,              // 正则
    Target: String,               // url / args / header / body / ua
    Action: String,               // block / log / challenge
    Description: String,
});

conf!(WAFConfigure {
    Enable: bool, BlockSQLi: bool, BlockXSS: bool, BlockTraversal: bool,
    MaxBodyMB: usize, MaxURLBytes: usize, Rules: Vec<WAFRule>,
});

conf!(ThirdAuthConfigure {
    Enable: bool, Name: String, AuthURL: String, CallbackURL: String,
    TokenHeader: String, RequiredContent: Vec<String>,
});

conf!(PasskeyConfigure {
    Enable: bool, RelyingPartyID: String, RelyingPartyName: String,
    Origin: String, UserVerification: String,
});

conf!(TerminalConfigure {
    Enable: bool, ListenPort: u16, Shell: String, MaxSessions: usize,
    ReadOnlyMode: bool,
});

conf!(ExternalProgram {
    Key: String, Name: String, Kind: String,  // rclone / samba / docker / cloudflared / frp / acme
    Enable: bool, Executable: String, Args: Vec<String>,
    WorkDir: String, Env: Vec<String>,
    ConfigFile: String, AutoStart: bool,
    HealthURL: String, RestartOnExit: bool,
});

conf!(ACMETask {
    Key: String, Enable: bool, Domains: Vec<String>,
    Email: String, Provider: String,        // letsencrypt / zerossl
    ChallengeType: String,                  // http-01
    WebRoot: String, RenewBeforeDays: u64,
    KeyAlgorithm: String, CertKey: String,
    LastRun: String, Status: String,
});

conf!(SafeGroup {
    Key: String, Name: String, Enable: bool,
    CIDRs: Vec<String>, Mode: String,       // allow / deny
    Description: String,
});

conf!(NotifyChannel {
    Key: String, Name: String, Enable: bool,
    Kind: String,       // telegram / wecom / dingtalk / feishu / serverchan / bark / pushplus / webhook
    Token: String, Secret: String, URL: String,
    ChatID: String, Topic: String,
});

conf!(NotifyConfigure {
    Enable: bool, Channels: Vec<NotifyChannel>,
    OnStartup: bool, OnDDNS: bool, OnWAF: bool, OnError: bool, OnCron: bool,
    ThrottleSec: u64,       // 同一事件节流窗口，避免风暴
});

conf!(RewriteRule {
    Key: String, Name: String, Enable: bool,
    RuleKey: String,        // 关联的反代规则 RuleKey，空表示全局
    Match: String,          // 正则
    Replacement: String,    // 支持 $1 反向引用
    Target: String,         // url / header / host
    HeaderName: String,
    Flag: String,           // redirect / break / proxy
    RedirectCode: u16,
});

conf!(ApiToken {
    Key: String, Name: String, Enable: bool,
    Token: String, Scopes: Vec<String>,
    ExpireAt: String, Remark: String,
});
