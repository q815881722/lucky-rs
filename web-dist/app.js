/* Lucky RS 管理界面：通用配置引擎 + 全模块页面 */
const $ = (s, r = document) => r.querySelector(s);
const $$ = (s, r = document) => [...r.querySelectorAll(s)];
const esc = s => String(s ?? '').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const fmtBytes = n => { if (!n) return '0 B'; const u=['B','KB','MB','GB','TB']; let i=0; while(n>=1024&&i<4){n/=1024;i++} return n.toFixed(i?1:0)+' '+u[i]; };
const fmtDur = s => {
  s = Number(s) || 0;
  if (s < 60) return s + ' 秒';
  const d=Math.floor(s/86400),h=Math.floor(s%86400/3600),m=Math.floor(s%3600/60);
  return (d?d+' 天 ':'')+(h?h+' 小时 ':'')+m+' 分钟';
};
/* ---------- 中英文案映射 ---------- */
const L = {
  // 通用
  Key:'标识', Name:'名称', Enable:'启用', Remark:'备注', Description:'描述', Status:'状态',
  Type:'类型', Mode:'模式', Port:'端口', Host:'主机', Domain:'域名', Domains:'域名列表',
  URL:'地址', Method:'请求方法', Headers:'请求头', Body:'请求体', Timeout:'超时',
  User:'用户名', Username:'用户名', Password:'密码', Passwd:'密码', Token:'令牌',
  Secret:'密钥', Root:'根目录', Path:'路径', Size:'大小', Count:'数量', Interval:'间隔',
  // 端口转发
  ListenAddress:'监听地址', ListenIP:'监听地址', ListenPort:'监听端口', ListenPorts:'监听端口',
  TargetAddressList:'目标地址', TargetPorts:'目标端口', ForwardTypes:'转发协议',
  TCPPortforwardMaxConnections:'全局 TCP 连接上限', PortForwardsLimit:'规则数量上限',
  UDPReadTargetDataMaxgoroutineCount:'UDP 并发读取数',
  SingleProxyMaxTCPConnections:'单规则连接上限', UDPPackageSize:'UDP 包大小',
  UDPProxyPerformanceMode:'UDP 性能模式', UDPShortMode:'UDP 短连接模式', SafeMode:'安全模式',
  SingleProxyMaxUDPReadTargetDatagoroutineCount:'UDP 并发目标数',
  // 反向代理
  RuleName:'规则名称', RuleKey:'规则标识', EnableTLS:'启用 TLS', DefaultProxy:'默认上游',
  ProxyList:'上游列表', Locations:'上游地址', Domains:'域名', Network:'网络类型',
  EnableAccessLog:'记录访问日志', LogLevel:'日志级别', LogOutputToConsole:'输出到控制台',
  AccessLogMaxNum:'访问日志上限', WebListShowLastLogMaxCount:'页面显示日志条数',
  ForwardedByClientIP:'转发客户端 IP', TrustedCIDRsStrList:'信任的代理网段',
  RemoteIPHeaders:'真实 IP 请求头', AddRemoteIPToHeader:'回传真实 IP 到上游',
  AddRemoteIPHeaderKey:'真实 IP 请求头名', EnableBasicAuth:'启用基础认证',
  BasicAuthUser:'认证用户名', BasicAuthPasswd:'认证密码',
  SafeIPMode:'IP 访问控制', SafeUserAgentMode:'UA 访问控制',
  UserAgentfilter:'UA 过滤列表', CustomRobotTxt:'自定义 robots.txt', RobotTxt:'robots.txt 内容',
  // Web 服务
  ServiceType:'服务类型', Root:'网站根目录', RedirectURL:'跳转地址', RedirectCode:'跳转状态码',
  Index:'默认首页', ListDirectory:'允许目录浏览', CustomHeaders:'自定义响应头',
  // 文件服务
  PassivePortStart:'被动端口起始', PassivePortEnd:'被动端口结束',
  MaxConnections:'最大连接数', Banner:'欢迎信息', Users:'用户列表',
  AllowAnonymousWrite:'允许匿名写入', ReadOnly:'只读', AllowWrite:'允许写入',
  PathPrefix:'路径前缀', MaxBodyMB:'请求体上限(MB)', EnableUpload:'允许上传',
  EnableDelete:'允许删除', MediaRoot:'媒体目录', DeviceName:'设备名称', UUID:'设备标识',
  ScanInterval:'扫描间隔',
  // 自动化
  Cron:'Cron 表达式', ActionType:'动作类型', Command:'命令', TimeoutSec:'超时(秒)',
  LastRun:'上次执行', LastResult:'上次结果', LastIP:'上次 IP',
  IPv4Server:'IPv4 探测服务器', IPv6Server:'IPv6 探测服务器',
  Shell:'Shell 程序', MaxSessions:'最大会话数', ReadOnlyMode:'只读模式',
  // 安全
  BlockSQLi:'拦截 SQL 注入', BlockXSS:'拦截 XSS', BlockTraversal:'拦截路径穿越',
  MaxURLBytes:'URL 长度上限', Rules:'规则列表', Pattern:'匹配规则', Target:'检测位置',
  Action:'动作', AuthURL:'鉴权地址', CallbackURL:'回调地址', TokenHeader:'令牌请求头',
  RequiredContent:'必须包含内容', RelyingPartyID:'依赖方标识', RelyingPartyName:'依赖方名称',
  Origin:'允许来源', UserVerification:'用户验证方式',
  CIDRs:'IP 网段', SafeGroupList:'安全组', IPList:'IP 列表', Effectivetime:'生效时间',
  // DDNS
  TaskName:'任务名称', TaskKey:'任务标识', TaskType:'IP 类型', GetType:'获取方式',
  NetInterface:'网卡', IPReg:'IP 匹配规则', DNS:'DNS 配置', Provider:'DNS 厂商',
  SafeGroupKey:'引用的安全组', Domains:'域名列表', Domains2:'域名',
  ResolverDoaminCheck:'校验解析结果', DNSServerList:'指定 DNS 服务器',
  MaxURLBytes:'URL 最大长度(字节)', MaxBodyMB:'请求体最大(MB)',
  ListDirectory:'允许目录列表', EnableAccessLog:'记录访问日志',
  ReadOnlyMode:'只读模式', HealthURL:'健康检查地址', Scopes:'权限范围',
  CIDRs:'IP 段列表', Mode:'模式(allow/deny)',
  ID:'账号 ID', ForceInterval:'强制更新间隔', TTL:'TTL', HttpClientTimeout:'请求超时',
  WebhookEnable:'启用通知回调', WebhookURL:'回调地址', WebhookMethod:'回调方法',
  WebhookRequestBody:'回调请求体', Intervals:'检查间隔', FirstCheckDelay:'首次延迟',
  DDNSConfigure:'DDNS 全局参数', CallAPINetwork:'调用网络', Callback:'通用回调',
  DisableCallbackSuccessContentCheck:'跳过成功内容校验', CallbackSuccessContent:'成功标识',
  ResolverDoaminCheck:'解析结果校验', DNSServerList:'DNS 服务器',
  // 证书
  CertBase64:'证书内容', KeyBase64:'私钥内容', AddTime:'添加时间',
  ChallengeType:'验证方式', WebRoot:'网站根目录', RenewBeforeDays:'提前续期天数',
  KeyAlgorithm:'密钥算法', CertKey:'证书标识', Email:'邮箱',
  // 外部程序
  Kind:'程序类型', Executable:'可执行文件', Args:'启动参数', WorkDir:'工作目录',
  Env:'环境变量', ConfigFile:'配置文件', AutoStart:'随程序启动',
  HealthURL:'健康检查地址', RestartOnExit:'退出后自动重启',
  // 通知
  Channels:'渠道列表', ChatID:'会话 ID', Topic:'话题', OnStartup:'服务启动时',
  OnDDNS:'DDNS 更新时', OnWAF:'WAF 拦截时', OnError:'发生异常时', OnCron:'定时任务时',
  ThrottleSec:'节流窗口(秒)',
  // 重写
  Match:'匹配规则', Replacement:'替换为', HeaderName:'请求头名称', Flag:'处理方式',
  // 令牌
  Scopes:'权限范围', ExpireAt:'过期时间',
  // 全局
  AdminWebListenPort:'管理端口', AdminWebListenHTTPSPort:'HTTPS 端口',
  AdminWebListenHttpsPort:'HTTPS 端口', AdminWebListenTLS:'启用 HTTPS',
  AdminAccount:'管理员账号', AdminPassword:'管理员密码',
  AllowInternetaccess:'允许公网访问', LogMaxSize:'日志缓存条数',
  FirstCheckDelay:'首次检查延迟', Intervals:'检查间隔',
};
const zh = k => L[k] || k;
const randKey = () => Math.random().toString(36).slice(2,10);

const P = {
  menu:'<line x1="3" y1="6" x2="21" y2="6"/><line x1="3" y1="12" x2="21" y2="12"/><line x1="3" y1="18" x2="21" y2="18"/>',
  grip:'<circle cx="9" cy="6" r="1.4"/><circle cx="15" cy="6" r="1.4"/><circle cx="9" cy="12" r="1.4"/><circle cx="15" cy="12" r="1.4"/><circle cx="9" cy="18" r="1.4"/><circle cx="15" cy="18" r="1.4"/>',
  grid:'<rect x="3" y="3" width="7" height="7"/><rect x="14" y="3" width="7" height="7"/><rect x="3" y="14" width="7" height="7"/><rect x="14" y="14" width="7" height="7"/>',
  rocket:'<path d="M4.5 16.5c-1.5 1.3-2 4-2 4s2.7-.5 4-2c.6-.7.6-1.7 0-2.4-.7-.6-1.4-.6-2 .4z"/><path d="M12 15l-3-3a12 12 0 0 1 8-9 12 12 0 0 1-1 8l-4 4z"/><path d="M9 12H4s.5-2.8 2-4c1.7-1.3 5-1 5-1"/>',
  bulb:'<path d="M9 18h6"/><path d="M10 22h4"/><path d="M12 2a7 7 0 0 0-4 12.7V18h8v-3.3A7 7 0 0 0 12 2z"/>',
  list:'<line x1="8" y1="6" x2="21" y2="6"/><line x1="8" y1="12" x2="21" y2="12"/><line x1="8" y1="18" x2="21" y2="18"/><line x1="3" y1="6" x2="3.01" y2="6"/><line x1="3" y1="12" x2="3.01" y2="12"/><line x1="3" y1="18" x2="3.01" y2="18"/>',
  shuffle:'<path d="M16 3h5v5"/><path d="M4 20L21 3"/><path d="M21 16v5h-5"/><path d="M15 15l6 6"/><path d="M4 4l5 5"/>',
  globe:'<circle cx="12" cy="12" r="10"/><line x1="2" y1="12" x2="22" y2="12"/><path d="M12 2a15 15 0 0 1 0 20a15 15 0 0 1 0-20z"/>',
  layers:'<polygon points="12 2 2 7 12 12 22 7 12 2"/><polyline points="2 17 12 22 22 17"/><polyline points="2 12 12 17 22 12"/>',
  refresh:'<polyline points="23 4 23 10 17 10"/><polyline points="1 20 1 14 7 14"/><path d="M3.51 9a9 9 0 0 1 14.85-3.36L23 10M1 14l4.64 4.36A9 9 0 0 0 20.49 15"/>',
  lock:'<rect x="3" y="11" width="18" height="11" rx="2"/><path d="M7 11V7a5 5 0 0 1 10 0v4"/>',
  compass:'<circle cx="12" cy="12" r="10"/><polygon points="16.24 7.76 14.12 14.12 7.76 16.24 9.88 9.88 16.24 7.76"/>',
  database:'<ellipse cx="12" cy="5" rx="9" ry="3"/><path d="M21 12c0 1.66-4 3-9 3s-9-1.34-9-3"/><path d="M3 5v14c0 1.66 4 3 9 3s9-1.34 9-3V5"/>',
  folder:'<path d="M22 19a2 2 0 0 1-2 2H4a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h5l2 3h9a2 2 0 0 1 2 2z"/>',
  play:'<polygon points="5 3 19 12 5 21 5 3"/>',
  cloud:'<path d="M18 10h-1.26A8 8 0 1 0 9 20h9a5 5 0 0 0 0-10z"/>',
  clock:'<circle cx="12" cy="12" r="10"/><polyline points="12 6 12 12 16 14"/>',
  power:'<path d="M18.36 6.64a9 9 0 1 1-12.73 0"/><line x1="12" y1="2" x2="12" y2="12"/>',
  terminal:'<polyline points="4 17 10 11 4 5"/><line x1="12" y1="19" x2="20" y2="19"/>',
  box:'<path d="M21 16V8a2 2 0 0 0-1-1.73l-7-4a2 2 0 0 0-2 0l-7 4A2 2 0 0 0 3 8v8a2 2 0 0 0 1 1.73l7 4a2 2 0 0 0 2 0l7-4A2 2 0 0 0 21 16z"/><polyline points="3.27 6.96 12 12.01 20.73 6.96"/><line x1="12" y1="22.08" x2="12" y2="12"/>',
  shield:'<path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/>',
  filter:'<polygon points="22 3 2 3 10 12.46 10 19 14 21 14 12.46 22 3"/>',
  users:'<path d="M17 21v-2a4 4 0 0 0-4-4H5a4 4 0 0 0-4 4v2"/><circle cx="9" cy="7" r="4"/><path d="M23 21v-2a4 4 0 0 0-3-3.87"/><path d="M16 3.13a4 4 0 0 1 0 7.75"/>',
  key:'<path d="M21 2l-2 2m-7.61 7.61a5.5 5.5 0 1 1-7.778 7.778 5.5 5.5 0 0 1 7.777-7.777zm0 0L15.5 7.5m0 0l3 3L22 7l-3-3"/>',
  fingerprint:'<path d="M12 11a4 4 0 0 1 4 4v3"/><path d="M8 15v3a4 4 0 0 0 8 0"/><path d="M12 3a8 8 0 0 0-8 8v3"/><path d="M20 11a8 8 0 0 0-4-6.9"/>',
  plug:'<path d="M12 22v-5"/><path d="M9 8V2"/><path d="M15 8V2"/><path d="M18 8v5a4 4 0 0 1-4 4h-4a4 4 0 0 1-4-4V8z"/>',
  cert:'<circle cx="12" cy="8" r="5"/><path d="M8 12l-2 9 6-3 6 3-2-9"/>',
  archive:'<polyline points="21 8 21 21 3 21 3 8"/><rect x="1" y="3" width="22" height="5"/><line x1="10" y1="12" x2="14" y2="12"/>',
  code:'<polyline points="16 18 22 12 16 6"/><polyline points="8 6 2 12 8 18"/>',
  info:'<circle cx="12" cy="12" r="10"/><line x1="12" y1="16" x2="12" y2="12"/><line x1="12" y1="8" x2="12.01" y2="8"/>',
  plus:'<line x1="12" y1="5" x2="12" y2="19"/><line x1="5" y1="12" x2="19" y2="12"/>',
  trash:'<polyline points="3 6 5 6 21 6"/><path d="M19 6v14a2 2 0 0 1-2 2H7a2 2 0 0 1-2-2V6m3 0V4a2 2 0 0 1 2-2h4a2 2 0 0 1 2 2v2"/>',
  edit:'<path d="M11 4H4a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h14a2 2 0 0 0 2-2v-7"/><path d="M18.5 2.5a2.12 2.12 0 0 1 3 3L12 15l-4 1 1-4z"/>',
  download:'<path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><polyline points="7 10 12 15 17 10"/><line x1="12" y1="15" x2="12" y2="3"/>',
  upload:'<path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><polyline points="17 8 12 3 7 8"/><line x1="12" y1="3" x2="12" y2="15"/>',
  sun:'<circle cx="12" cy="12" r="4"/><path d="M12 2v2M12 20v2M4.93 4.93l1.41 1.41M17.66 17.66l1.41 1.41M2 12h2M20 12h2M6.34 17.66l-1.41 1.41M19.07 4.93l-1.41 1.41"/>',
  moon:'<path d="M21 12.79A9 9 0 1 1 11.21 3 7 7 0 0 0 21 12.79z"/>',
  logout:'<path d="M9 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h4"/><polyline points="16 17 21 12 16 7"/><line x1="21" y1="12" x2="9" y2="12"/>',
  activity:'<polyline points="22 12 18 12 15 21 9 3 6 12 2 12"/>',
  cpu:'<rect x="4" y="4" width="16" height="16" rx="2"/><rect x="9" y="9" width="6" height="6"/><path d="M9 1v3M15 1v3M9 20v3M15 20v3M20 9h3M20 14h3M1 9h3M1 14h3"/>',
  x:'<line x1="18" y1="6" x2="6" y2="18"/><line x1="6" y1="6" x2="18" y2="18"/>',
  check:'<polyline points="20 6 9 17 4 12"/>',
  zap:'<polygon points="13 2 3 14 12 14 11 22 21 10 12 10 13 2"/>',
  settings:'<circle cx="12" cy="12" r="3"/><path d="M19.4 15a1.65 1.65 0 0 0 .33 1.82l.06.06a2 2 0 1 1-2.83 2.83l-.06-.06a1.65 1.65 0 0 0-1.82-.33 1.65 1.65 0 0 0-1 1.51V21a2 2 0 1 1-4 0v-.09A1.65 1.65 0 0 0 9 19.4a1.65 1.65 0 0 0-1.82.33l-.06.06a2 2 0 1 1-2.83-2.83l.06-.06a1.65 1.65 0 0 0 .33-1.82 1.65 1.65 0 0 0-1.51-1H3a2 2 0 1 1 0-4h.09A1.65 1.65 0 0 0 4.6 9a1.65 1.65 0 0 0-.33-1.82l-.06-.06a2 2 0 1 1 2.83-2.83l.06.06a1.65 1.65 0 0 0 1.82.33H9a1.65 1.65 0 0 0 1-1.51V3a2 2 0 1 1 4 0v.09a1.65 1.65 0 0 0 1 1.51 1.65 1.65 0 0 0 1.82-.33l.06-.06a2 2 0 1 1 2.83 2.83l-.06.06a1.65 1.65 0 0 0-.33 1.82V9a1.65 1.65 0 0 0 1.51 1H21a2 2 0 1 1 0 4h-.09a1.65 1.65 0 0 0-1.51 1z"/>',
  external:'<path d="M18 13v6a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V8a2 2 0 0 1 2-2h6"/><polyline points="15 3 21 3 21 9"/><line x1="10" y1="14" x2="21" y2="3"/>',
  save:'<path d="M19 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h11l5 5v11a2 2 0 0 1-2 2z"/><polyline points="17 21 17 13 7 13 7 21"/><polyline points="7 3 7 8 15 8"/>',
  search:'<circle cx="11" cy="11" r="8"/><line x1="21" y1="21" x2="16.65" y2="16.65"/>',
  bell:'<path d="M18 8A6 6 0 0 0 6 8c0 7-3 9-3 9h18s-3-2-3-9"/><path d="M13.73 21a2 2 0 0 1-3.46 0"/>',
};
const svg = n => `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">${P[n]||P.grid}</svg>`;

/* ---------- 模块定义 ---------- */
const LIST = {
  portforwards:{path:'PortForwardsRuleList',title:'端口转发',icon:'shuffle',desc:'TCP/UDP 端口映射、端口段、多目标轮询与连接数限制',
    cols:['Name','Enable','ForwardTypes','ListenAddress','ListenPorts','TargetAddressList','TargetPorts'],
    template:{Name:'新规则',Key:'',Enable:true,ForwardTypes:['tcp'],ListenAddress:'0.0.0.0',ListenPorts:'',TargetAddressList:[],TargetPorts:'',Options:{}}},
  reverseproxy:{path:'ReverseProxyRuleList',title:'反向代理',icon:'globe',desc:'HTTP/HTTPS 域名与路径路由、多上游负载均衡、TLS',
    cols:['RuleName','Enable','ListenIP','ListenPort','EnableTLS','DefaultProxy'],
    template:{RuleName:'新规则',RuleKey:'',Enable:true,ListenIP:'0.0.0.0',ListenPort:0,EnableTLS:false,DefaultProxy:{Key:'default',Locations:[],EnableAccessLog:true},ProxyList:[]}},
  webservices:{path:'WebServiceList',title:'Web 服务',icon:'layers',desc:'静态网站、重定向、目录列表与自定义响应头',
    cols:['Name','Enable','ServiceType','ListenIP','ListenPort','Root','RedirectURL'],
    template:{Name:'新站点',Key:'',Enable:true,ServiceType:'static',ListenIP:'0.0.0.0',ListenPort:0,Root:'',RedirectURL:'',RedirectCode:302,Index:'index.html',ListDirectory:false,EnableBasicAuth:false,BasicAuthUser:'',BasicAuthPasswd:'',CustomHeaders:[],EnableAccessLog:false}},
  ddns:{path:'DDNSTaskList',title:'DDNS 动态域名',icon:'refresh',keyField:'TaskKey',
    desc:'IPv4/IPv6 地址探测、多厂商原生签名与 DNS 记录更新',
    cols:['TaskName','Enable','TaskType','Domains','TTL'],
    template:{TaskName:'新任务',TaskKey:'',Enable:true,TaskType:'ipv4',GetType:'url',
      URL:['https://api.ipify.org'],NetInterface:'',IPReg:'',Domains:[],
      DNS:{Name:'',Provider:'aliyun',ID:'',Secret:'',ForceInterval:600,ResolverDoaminCheck:false,DNSServerList:[],
        Callback:{URL:'',Method:'GET',Headers:[],RequestBody:'',DisableCallbackSuccessContentCheck:true,CallbackSuccessContent:[]}},
      WebhookEnable:false,WebhookURL:'',WebhookMethod:'POST',WebhookRequestBody:'',TTL:'600',HttpClientTimeout:10}},
  ssl:{path:'SSLCertficateList',title:'SSL 证书',icon:'lock',desc:'证书与私钥管理，供管理后台和反代使用',
    cols:['Key','Enable','Remark','AddTime'],
    template:{Key:'',Enable:true,Remark:'',Domains:[],CertBase64:'',KeyBase64:'',AddTime:''}},
  cron:{path:'CronTaskList',title:'定时任务',icon:'clock',desc:'Cron 表达式驱动的命令与 HTTP 任务',action:'cron',
    cols:['Name','Enable','Cron','ActionType','Command','LastResult'],
    template:{Name:'新任务',Key:'',Enable:true,Cron:'* * * * *',ActionType:'command',Command:'',URL:'',Method:'GET',Body:'',Headers:[],TimeoutSec:30,LastRun:'',LastResult:''}},
  wol:{path:'WOLDeviceList',title:'网络唤醒',icon:'power',desc:'通过魔术包唤醒局域网设备',action:'wol',
    cols:['DeviceName','MacList','BroadcastIPs','Port'],
    template:{Key:'',DeviceName:'新设备',MacList:[],BroadcastIPs:['255.255.255.255'],Port:9,Relay:false,Repeat:3}},
  safegroups:{path:'SafeGroupList',title:'安全组',icon:'users',desc:'把 IP 规则分组复用到多个服务',
    cols:['Name','Enable','Mode','CIDRs','Description'],
    template:{Key:'',Name:'新安全组',Enable:true,CIDRs:[],Mode:'allow',Description:''}},
  rewrites:{path:'RewriteRuleList',title:'URL 重写',icon:'code',desc:'反向代理路径重写、Header 改写与重定向',
    cols:['Name','Enable','RuleKey','Match','Replacement','Target'],
    template:{Key:'',Name:'新规则',Enable:true,RuleKey:'',Match:'^/old/(.*)$',Replacement:'/new/$1',Target:'url',HeaderName:'',Flag:'proxy',RedirectCode:302}},
  apitokens:{path:'ApiTokenList',title:'API Token',icon:'key',desc:'为脚本与第三方系统签发静态访问令牌',
    cols:['Name','Enable','Scopes','ExpireAt','Remark'],
    template:{Key:'',Name:'新令牌',Enable:true,Token:'',Scopes:['read'],ExpireAt:'',Remark:''}},
  extprogs:{path:'ExternalProgramList',title:'外部程序',icon:'plug',desc:'托管 Rclone / Samba / Cloudflared / FRP 等外部进程',
    cols:['Name','Enable','Kind','Executable','AutoStart','RestartOnExit'],
    template:{Name:'新程序',Key:'',Enable:true,Kind:'other',Executable:'',Args:[],WorkDir:'',Env:[],ConfigFile:'',AutoStart:true,HealthURL:'',RestartOnExit:true}},
  acme:{path:'ACMETaskList',title:'ACME 证书',icon:'cert',desc:'自动签发与续期 SSL 证书',action:'acme',
    cols:['Key','Enable','Domains','Provider','Status'],
    template:{Key:'',Enable:true,Domains:[],Email:'',Provider:'letsencrypt',ChallengeType:'http-01',WebRoot:'',RenewBeforeDays:30,KeyAlgorithm:'ECDSA',CertKey:'',Status:''}},
};
const FORM = {
  settings:{path:'BaseConfigure',title:'系统设置',icon:'settings',desc:'管理端口、管理员账号与安全入口'},
  portforwardcfg:{path:'PortForwardsConfigure',title:'转发全局参数',icon:'shuffle',desc:'全局连接数限制与超时'},
  ddnsconfig:{path:'DDNSConfigure',title:'DDNS 全局参数',icon:'refresh',desc:'IP 探测源与检查周期'},
  stun:{path:'STUNConfigure',title:'STUN 内网穿透',icon:'compass',desc:'公网 IP/端口探测与保活'},
  webdav:{path:'WebDAVConfigure',title:'WebDAV',icon:'folder',desc:'WebDAV 文件服务与用户权限'},
  ftp:{path:'FTPConfigure',title:'FTP 服务',icon:'folder',desc:'FTP/PASV 与匿名访问策略'},
  filebrowser:{path:'FileBrowserConfigure',title:'文件浏览器',icon:'folder',desc:'网页文件管理、上传与删除权限'},
  dlna:{path:'DLNAConfigure',title:'DLNA 媒体服务',icon:'play',desc:'UPnP 媒体库与设备发现'},
  waf:{path:'WAFConfigure',title:'WAF 防火墙',icon:'shield',desc:'SQLi / XSS / 路径穿越拦截与自定义规则'},
  thirdauth:{path:'ThirdAuthConfigure',title:'第三方认证',icon:'key',desc:'外部鉴权服务对接',action:'thirdauth'},
  passkey:{path:'PasskeyConfigure',title:'Passkey',icon:'fingerprint',desc:'WebAuthn 无密码登录',action:'passkey'},
  terminalcfg:{path:'TerminalConfigure',title:'Web 终端设置',icon:'terminal',desc:'终端端口、Shell 与会话上限'},
};
const MENU = [
  {g:'总览',items:[['dashboard','仪表盘','grid'],['traffic','流量监控','activity'],['quickstart','快速开始','rocket'],['lightpanel','服务灯板','bulb'],['logs','实时日志','list']]},
  {g:'网络与域名',items:[['portforwards','端口转发','shuffle'],['reverseproxy','反向代理','globe'],['webservices','Web 服务','layers'],['rewrites','URL 重写','code'],['ddns','DDNS 动态域名','refresh'],['ssl','SSL 证书','lock'],['stun','STUN 穿透','compass'],['portforwardcfg','转发全局参数','shuffle'],['ddnsconfig','DDNS 全局参数','refresh'],['nettools','网络工具','compass']]},
  {g:'文件与存储',items:[['storage','存储管理','database'],['webdav','WebDAV','folder'],['ftp','FTP 服务','folder'],['filebrowser','文件浏览器','folder'],['dlna','DLNA 媒体','play'],['rclone','Rclone','cloud']]},
  {g:'自动化',items:[['cron','定时任务','clock'],['notify','消息通知','zap'],['wol','网络唤醒','power'],['terminal','Web 终端','terminal'],['terminalcfg','终端设置','settings'],['docker','Docker 管理','box']]},
  {g:'安全',items:[['waf','WAF 防火墙','shield'],['ipfilter','IP 黑白名单','filter'],['safegroups','安全组','users'],['apitokens','API Token','key'],['thirdauth','第三方认证','key'],['passkey','Passkey','fingerprint']]},
  {g:'集成',items:[['extprogs','外部程序','plug'],['acme','ACME 证书','cert'],['cloudflared','隧道与共享','cloud']]},
  {g:'系统',items:[['backup','备份与恢复','archive'],['advanced','高级配置','code'],['settings','系统设置','settings'],['about','关于','info']]},
];
const TITLE = {}; MENU.forEach(g=>g.items.forEach(([k,t])=>TITLE[k]=t));
Object.entries(LIST).forEach(([k,m])=>TITLE[k]=m.title);
Object.entries(FORM).forEach(([k,m])=>TITLE[k]=m.title);

let S = {token:localStorage.getItem('lucky_token')||'',config:{},stats:{},version:'',page:'dashboard',
  hist:[],logs:[],lamps:[],steps:[],drawerSave:null,ws:null,dark:localStorage.getItem('lucky_dark')==='1'};

/* ---------- 请求 ---------- */
async function api(path, opts={}) {
  const h = {'Content-Type':'application/json'};
  if (S.token) h['Authorization'] = S.token;
  try {
    const r = await fetch(path, {...opts, headers:{...h,...(opts.headers||{})}});
    const t = await r.text();
    try { return JSON.parse(t); } catch { return {raw:t}; }
  } catch(e) { return {ret:1,msg:e.message}; }
}
function toast(msg,bad=false){
  let t=$('#toast'); if(!t){ t=document.createElement('div'); t.id='toast'; t.className='toast'; document.body.appendChild(t); }
  t.textContent=(bad?'✗ ':'✓ ')+msg; t.style.background=bad?'#b4232c':'var(--side)';
  t.classList.add('show'); clearTimeout(t._t); t._t=setTimeout(()=>t.classList.remove('show'),2600);
}
async function pull(){
  const j = await api('/api/modules');
  if (j.ret === -1 || j.ret === undefined) { showLogin('登录已失效，请重新登录'); return false; }
  if (j.ret !== 0) { toast(j.msg||'加载失败',true); return false; }
  S.config=j.config||{}; S.stats=j.stats||{}; S.version=j.version||''; S.build=j.build||j.version||'';
  const s=S.stats, now=Date.now();
  S.hist.push({t:now,v:(s.bytesIn||0)+(s.bytesOut||0)});
  if(S.hist.length>40) S.hist.shift();
  return true;
}
async function refresh(silent=true){ if(await pull()){ if(silent) renderContent(); else render(); } }
async function saveMod(path,value){
  const j=await api('/api/modules',{method:'POST',body:JSON.stringify({[path]:value})});
  if(j.ret===0){ toast('已保存'); closeDrawer(); await refresh(); }
  else toast('保存失败: '+(j.msg||'未知错误'),true);
}

/* ---------- 登录 ---------- */
function showLogin(msg=''){
  document.body.innerHTML=`<div class="login-wrap"><div class="login-card">
    <div class="login-logo"><div class="mark">L</div><div><h1>Lucky RS</h1><small>PURE RUST EDITION</small></div></div>
    <div class="login-sub">高性能网络服务管理控制台</div>
    <div class="field"><label>管理员账号</label><input class="input" id="li-a" value="666" autocomplete="username"></div>
    <div class="field"><label>管理员密码</label><input class="input" id="li-p" type="password" value="666" autocomplete="current-password"></div>
    <button class="btn block" id="li-go">登 录</button><div class="login-err" id="li-err">${esc(msg)}</div>
    <div style="margin-top:18px;text-align:center;color:var(--muted);font-size:11px">默认账号密码均为 666，登录后请立即修改</div>
  </div></div>`;
  const go=async()=>{
    const a=$('#li-a').value,p=$('#li-p').value;
    const j=await api('/api/login',{method:'POST',body:JSON.stringify({Account:a,Password:p})});
    if(j.ret===0&&j.token){ S.token=j.token; localStorage.setItem('lucky_token',j.token); boot(); }
    else $('#li-err').textContent=j.msg||'登录失败';
  };
  $('#li-go').onclick=go;
  $('#li-p').onkeydown=e=>{if(e.key==='Enter')go()};
  $('#li-a').onkeydown=e=>{if(e.key==='Enter')go()};
}
async function boot(){
  if(!S.token){ showLogin(); return; }
  if(!await pull()){ showLogin(); return; }
  applyTheme(); render();
  setInterval(async()=>{
    if(!['dashboard','logs','lightpanel','storage','traffic'].includes(S.page)) return;
    if(await pull()){
      if(S.page==='logs'){ const j=await api('/api/logs?count=200'); S.logs=j.logs||[]; }
      if(S.page==='lightpanel'){ const j=await api('/api/lightpanel'); S.lamps=j.list||[]; }
      renderContent();
    }
  },5000);
}
function applyTheme(){ document.documentElement.dataset.theme=S.dark?'dark':'light'; }
function logout(){ localStorage.removeItem('lucky_token'); S.token=''; api('/api/logout',{method:'PUT'}); showLogin(); }

/* ---------- 菜单顺序（拖拽排序，本地持久化） ---------- */
const NAVKEY='lucky_nav_order';
function navSaved(){ try{ return JSON.parse(localStorage.getItem(NAVKEY))||{}; }catch(e){ return {}; } }
function navOrderOf(g){
  const saved=navSaved()[g.g]||[];
  const pos=new Map(saved.map((k,i)=>[k,i]));
  return g.items.map((it,i)=>({it,i})).sort((a,b)=>{
    const pa=pos.has(a.it[0])?pos.get(a.it[0]):1e6+a.i;
    const pb=pos.has(b.it[0])?pos.get(b.it[0]):1e6+b.i;
    return pa-pb;
  }).map(x=>x.it);
}

/* ---------- 渲染骨架 ---------- */
function render(){
  applyTheme();
  const nav=MENU.map(g=>`<div class="sb-group">${esc(g.g)}</div>`+navOrderOf(g).map(([k,t,i])=>{
    let cnt='';
    const m=LIST[k];
    if(m&&Array.isArray(S.config[m.path])) cnt=`<span class="cnt">${S.config[m.path].length}</span>`;
    return `<div class="sb-item ${S.page===k?'active':''}" draggable="true" data-act="nav" data-page="${k}" data-group="${esc(g.g)}" title="${esc(t)}（可拖动排序）">${svg(i)}<span>${esc(t)}</span>${cnt}</div>`;
  }).join('')).join('');
  document.body.innerHTML=`<div class="app">
    <aside class="sidebar"><div class="sb-brand"><div class="mark">L</div><div><b>Lucky RS</b><small>PURE RUST · v${esc(S.version)}</small></div></div>
      <nav class="sb-nav">${nav}</nav><div class="sb-foot"><span>© 2026 Lucky RS</span><button class="sb-reset" data-act="nav-reset" title="恢复默认菜单顺序">恢复默认顺序</button></div></aside>
    <div class="nav-mask" data-act="nav-toggle"></div>
    <div class="main"><header class="topbar"><button class="icon-btn menu-btn" data-act="nav-toggle" title="菜单">${svg('menu')}</button><div class="crumb">${esc(TITLE[S.page]||'')}<span id="crumb-sub"></span></div>
      <div class="spacer"></div><div class="status-pill"><i class="dot"></i><span>服务运行中</span></div>
      <button class="icon-btn" data-act="theme" title="切换主题">${svg(S.dark?'sun':'moon')}</button>
      <button class="icon-btn" data-act="refresh" title="刷新">${svg('refresh')}</button>
      <button class="icon-btn" data-act="logout" title="退出登录">${svg('logout')}</button>
    </header><main class="content" id="content"></main></div>
  </div><div class="overlay" id="overlay" data-act="close-drawer"></div>
  <aside class="drawer" id="drawer"><div class="drawer-head"><h3 id="drawer-title">编辑</h3>
    <button class="icon-btn" data-act="close-drawer">${svg('x')}</button></div>
    <div class="drawer-body" id="drawer-body"></div>
    <div class="drawer-foot"><button class="btn ghost" data-act="close-drawer">取消</button>
    <button class="btn" data-act="save-drawer">${svg('check')} 保存</button></div></aside>
  <div class="toast" id="toast"></div>`;
  renderContent();
}
function renderContent(){
  const c=$('#content'); if(!c) return;
  const f=PAGE[S.page]||PAGE.about;
  c.innerHTML=f();
  const sub=$('#crumb-sub'); if(sub) sub.textContent=f.sub||'';
  bindPage();
}
const head=(t,d,right='')=>`<div class="page-head"><div><h2>${esc(t)}</h2><p>${esc(d)}</p></div><div class="spacer"></div>${right}</div>`;
const card=(t,s,inner,extra='')=>`<section class="card ${extra}"><h3>${esc(t)}</h3>${s?`<div class="sub">${esc(s)}</div>`:''}${inner}</section>`;

/* ---------- 页面 ---------- */
const PAGE={};
PAGE.dashboard=()=>{
  const s=S.stats||{}, cfg=S.config||{};
  const mods=[['端口转发',cfg.PortForwardsRuleList],['反向代理',cfg.ReverseProxyRuleList],['Web 服务',cfg.WebServiceList],
    ['DDNS',cfg.DDNSTaskList],['证书',cfg.SSLCertficateList],['定时任务',cfg.CronTaskList],['WOL 设备',cfg.WOLDeviceList],['外部程序',cfg.ExternalProgramList],['ACME',cfg.ACMETaskList],['安全组',cfg.SafeGroupList]];
  const enabled=mods.filter(([,v])=>Array.isArray(v)&&v.some(x=>x&&x.Enable)).length;
  const rates=[]; for(let i=1;i<S.hist.length;i++) rates.push(Math.max(0,(S.hist[i].v-S.hist[i-1].v)/5));
  const pts=rates.slice(-30); const max=Math.max(1,...pts);
  const poly=pts.map((v,i)=>`${(i/Math.max(1,pts.length-1))*600},${170-(v/max)*150}`).join(' ');
  return `<div class="hero"><div><h2>你好，欢迎使用 Lucky RS</h2>
    <p>纯 Rust 重构 · 全模块启用 · 当前版本 ${esc(S.version)}　|　已运行 ${fmtDur(s.uptime||0)}　|　${esc(s.os||'')||'linux'} / ${esc(s.arch||'')||'x86_64'}</p></div>
    <div class="spacer"></div><button class="btn" data-act="nav" data-page="quickstart">${svg('rocket')} 快速开始</button></div>
  <div class="grid g4" style="margin-bottom:16px">
    ${card('运行时长','',`<div class="ic">${svg('clock')}</div><div class="val">${fmtDur(s.uptime||0)}</div><div class="hint">${s.cores||1} 核 · 负载 ${(s.load||[]).join(' / ')||'-'}</div>`,'stat')}
    ${card('当前连接','TCP / UDP',`<div class="ic">${svg('activity')}</div><div class="val">${(s.tcp||0)+(s.udp||0)}</div><div class="hint">TCP ${s.tcp||0} · UDP ${s.udp||0}</div>`,'stat')}
    ${card('HTTP 请求','累计处理',`<div class="ic">${svg('zap')}</div><div class="val">${s.requests||0}</div><div class="hint">入 ${fmtBytes(s.bytesIn||0)} · 出 ${fmtBytes(s.bytesOut||0)}</div>`,'stat')}
    ${card('进程内存','RSS',`<div class="ic">${svg('cpu')}</div><div class="val">${fmtBytes(s.rss||0)}</div><div class="hint">系统可用 ${fmtBytes(s.memAvail||0)}</div>`,'stat')}
  </div>
  <div class="grid g2" style="margin-bottom:16px">
    ${card('实时流量','每 5 秒采样，单位 B/s',`<svg class="chart" viewBox="0 0 600 190" preserveAspectRatio="none">
      <defs><linearGradient id="grad" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="var(--brand)"/><stop offset="1" stop-color="var(--brand)" stop-opacity="0"/></linearGradient></defs>
      <line class="chart-grid" x1="0" y1="20" x2="600" y2="20"/><line class="chart-grid" x1="0" y1="95" x2="600" y2="95"/><line class="chart-grid" x1="0" y1="170" x2="600" y2="170"/>
      ${pts.length>1?`<polygon class="chart-area" points="0,170 ${poly} 600,170"/><polyline class="chart-line" points="${poly}"/>`:'<text x="300" y="100" text-anchor="middle" fill="var(--muted)" font-size="13">正在采集数据…</text>'}
      </svg><div class="legend"><span><i style="background:var(--brand)"></i>总吞吐量</span><span>峰值 ${fmtBytes(max)}/s</span></div>`)}
    ${card('模块概览','已启用的功能模块',mods.map(([n,v])=>{
      const on=Array.isArray(v)&&v.some(x=>x&&x.Enable); const len=Array.isArray(v)?v.length:0;
      return `<div class="step ${on?'done':''}"><div class="no">${on?svg('check'):'–'}</div><b>${esc(n)}</b><div class="spacer"></div><span class="badge ${on?'ok':''}">${len} 条</span></div>`;
    }).join('')+`<div style="margin-top:12px;color:var(--muted);font-size:12px">共 ${enabled} / ${mods.length} 个模块已启用</div>`)}
  </div>
  <div class="grid g2">
    ${card('服务灯板','监听端口在线状态','<div id="dash-lamps" class="lamp-grid">加载中…</div>')}
    ${card('快速开始','配置完成度','<div id="dash-steps">加载中…</div>')}
  </div>`;
};
PAGE.dashboard.sub='系统运行状态总览';
PAGE.quickstart=()=>`${head('快速开始','按步骤完成基础配置，快速把服务用起来')}
  <div class="grid g2"><div>${card('配置向导','点击右侧按钮直达对应页面','<div id="qs-steps">加载中…</div>')}</div>
  <div>${card('常用入口','',`<div class="grid g2" style="gap:10px">
    ${[['portforwards','端口转发','shuffle'],['reverseproxy','反向代理','globe'],['webservices','Web 服务','layers'],['ddns','DDNS','refresh'],['ssl','SSL 证书','lock'],['backup','备份配置','archive']].map(([k,t,i])=>
      `<button class="btn ghost" data-act="nav" data-page="${k}" style="justify-content:flex-start">${svg(i)} ${t}</button>`).join('')}</div>`)}
    ${card('安全提醒','',`<div style="font-size:13px;line-height:1.9;color:var(--muted)">首次使用请立即修改默认账号密码（当前默认值 666/666）；把管理界面暴露到公网前请启用白名单、安全入口与 WAF。</div>
    <button class="btn soft" style="margin-top:12px" data-act="nav" data-page="settings">前往系统设置</button>`)}</div></div>`;
PAGE.lightpanel=()=>`${head('服务灯板','实时探测每个服务的监听端口是否在线',`<button class="btn ghost" data-act="refresh">${svg('refresh')} 重新探测</button>`)}
  <div class="card"><div id="lamp-all" class="lamp-grid">加载中…</div></div>`;
PAGE.logs=()=>`${head('实时日志','每 5 秒自动刷新，展示最近 200 条',`<button class="btn ghost" data-act="refresh">${svg('refresh')} 刷新</button>`)}
  <div class="card"><div class="toolbar"><select class="input" id="log-lv" style="width:150px"><option value="">全部级别</option><option value="info">info</option><option value="warn">warn</option><option value="error">error</option><option value="access">access</option></select></div>
  <div class="log-list" id="log-list">加载中…</div></div>`;
PAGE.storage=()=>`${head('存储管理','磁盘挂载点用量、内存与系统负载')}<div id="storage-body">加载中…</div>`;
PAGE.backup=()=>`${head('备份与恢复','导出配置为 JSON，或导入备份快速还原')}
  <div class="grid g2">${card('导出配置','包含全部模块设置',
    `<p style="color:var(--muted);font-size:13px;line-height:1.8">导出的文件可用于迁移或灾难恢复。出于安全考虑，管理员密码以 ****** 占位，恢复时自动沿用当前密码。</p>
     <button class="btn" data-act="backup-download">${svg('download')} 下载配置备份</button><div id="bk-info" style="margin-top:12px;color:var(--muted);font-size:12px"></div>`)}
  ${card('导入配置','粘贴 JSON 或选择本地文件',
    `<div class="field"><label>选择备份文件</label><input class="input" type="file" id="bk-file" accept=".json,application/json"></div>
     <div class="field"><label>配置内容</label><textarea class="input" id="bk-text" placeholder="粘贴配置 JSON…"></textarea></div>
     <button class="btn" data-act="backup-restore">${svg('upload')} 校验并恢复</button>`)}</div>
  <div style="margin-top:16px">${card('危险操作','',`<p style="color:var(--muted);font-size:13px">恢复配置会覆盖当前全部设置并触发服务重载，请确认备份来源可信。</p>
    <a href="/legacy.html" class="btn ghost" target="_blank">${svg('external')||''} 打开原版管理界面（兼容模式）</a>`)}</div>`;
PAGE.advanced=()=>`${head('高级配置','直接编辑完整配置 JSON，适合批量修改与调试')}
  <div class="card"><div class="toolbar"><span class="badge info">共 ${Object.keys(S.config||{}).length} 个配置段</span><div class="spacer"></div>
    <button class="btn" data-act="save-advanced">${svg('save')||svg('check')} 应用配置</button></div>
    <textarea class="input" id="adv-json" style="min-height:calc(100vh - 260px)">${esc(JSON.stringify(S.config,null,2))}</textarea>
    <div style="color:var(--muted);font-size:12px;margin-top:10px">提示：密码字段显示为 ******，保持不变即可；应用后会原子写入配置文件并重载服务。</div></div>`;
PAGE.about=()=>`${head('关于','版本、平台与功能清单')}
  <div class="grid g2"><div>${card('系统信息','',`<div class="kv">
    <div class="k">版本</div><div>v${esc(S.version)}${S.build && S.build!==S.version ? ` <span class="badge">${esc(S.build)}</span>` : ''}</div><div class="k">实现</div><div>100% Rust · Tokio · Hyper · rustls</div>
    <div class="k">操作系统</div><div>${esc(S.stats.os||'linux')||'linux'}</div><div class="k">架构</div><div>${esc(S.stats.arch||'x86_64')||'x86_64'}</div>
    <div class="k">运行时长</div><div>${fmtDur(S.stats.uptime||0)}</div><div class="k">CPU 核心</div><div>${S.stats.cores||1}</div>
    <div class="k">进程内存</div><div>${fmtBytes(S.stats.rss||0)}</div><div class="k">配置段</div><div>${Object.keys(S.config||{}).length} 个</div>
  </div>`)}</div>
  <div>${card('已实现模块','共 '+MENU.reduce((a,g)=>a+g.items.length,0)+' 个管理页面',
    MENU.map(g=>`<div style="margin-bottom:10px"><div style="font-size:11px;color:var(--muted);font-weight:700;letter-spacing:1px;margin-bottom:6px">${g.g}</div>
      <div style="display:flex;flex-wrap:wrap;gap:6px">${g.items.map(([,t])=>`<span class="badge">${esc(t)}</span>`).join('')}</div></div>`).join(''))}</div></div>`;
PAGE.settings=null; // 由 form 引擎接管

/* 通用列表页 */
function listPage(key){
  const m=LIST[key]; const arr=Array.isArray(S.config[m.path])?S.config[m.path]:[];
  const cols=m.cols||(()=>{const k=new Set();arr.slice(0,4).forEach(o=>Object.keys(o||{}).forEach(x=>k.add(x)));return [...k].filter(x=>!['Options','ProxyList','LastLogs'].includes(x)).slice(0,6);})();
  const cell=(o,k)=>{
    const v=o?.[k];
    if(typeof v==='boolean') return `<span class="badge ${v?'ok':''}">${v?'启用':'停用'}</span>`;
    if(Array.isArray(v)) return `<span class="mono">${esc(v.length?v.slice(0,2).join(', ')+(v.length>2?' …':'') : '[]')}</span>`;
    if(v&&typeof v==='object') return `<span class="mono">${esc(JSON.stringify(v).slice(0,40))}${JSON.stringify(v).length>40?'…':''}</span>`;
    const s=String(v??''); return esc(s.length>46?s.slice(0,46)+'…':s)||'<span style="color:var(--muted)">—</span>';
  };
  const rows=arr.map((o,i)=>`<tr>${cols.map(k=>`<td data-label="${esc(zh(k))}">${cell(o,k)}</td>`).join('')}
    <td class="cell-actions">
      ${typeof o?.Enable==='boolean'?`<button class="switch ${o.Enable?'on':''}" data-act="toggle" data-mod="${key}" data-idx="${i}" title="启用/停用"></button>`:''}
      ${m.action?`<button class="btn sm soft" data-act="mod-action" data-mod="${key}" data-idx="${i}">${m.action==='cron'?'执行':m.action==='wol'?'唤醒':'签发'}</button>`:''}
      <button class="btn sm ghost" data-act="edit" data-mod="${key}" data-idx="${i}" title="编辑">${svg('edit')}</button>
      <button class="btn sm danger" data-act="del" data-mod="${key}" data-idx="${i}" title="删除">${svg('trash')}</button>
    </td></tr>`).join('');
  return head(m.title,m.desc,`<button class="btn" data-act="add" data-mod="${key}">${svg('plus')} 新增${esc(m.title)}</button>`)+
    `<div class="card"><div class="toolbar"><span class="badge info">${arr.length} 条规则</span><div class="spacer"></div>
      <input class="input search" id="tbl-search" placeholder="搜索…"><button class="btn ghost" data-act="refresh">${svg('refresh')}</button></div>
    ${arr.length?`<div style="overflow-x:auto"><table><thead><tr>${cols.map(k=>`<th>${esc(zh(k))}</th>`).join('')}<th style="text-align:right">操作</th></tr></thead><tbody>${rows}</tbody></table></div>`
      :`<div class="empty">${svg('box')}暂无数据，点击右上角「新增」开始配置</div>`}</div>`;
}
/* 通用表单页 */
function formPage(key){
  const m=FORM[key]; const obj=S.config[m.path]||{};
  const extra=m.action==='passkey'?`<button class="btn ghost" data-act="passkey-begin">生成注册挑战</button>`:
    m.action==='thirdauth'?`<button class="btn ghost" data-act="thirdauth-test">测试鉴权接口</button>`:'';
  return head(m.title,m.desc,extra)+
    `<div class="card" style="max-width:820px"><form id="form-${key}" onsubmit="return false">${fieldsHtml(obj)}</form>
      <div style="margin-top:16px"><button class="btn" data-act="save-form" data-mod="${key}">${svg('check')} 保存设置</button></div>
      ${m.action?'<div id="action-out" style="margin-top:14px"></div>':''}</div>`;
}
function fieldType(v){
  if(typeof v==='boolean') return 'bool';
  if(typeof v==='number') return 'number';
  if(Array.isArray(v)) return v.every(x=>typeof x==='string')?'array':'json';
  if(v&&typeof v==='object') return 'json';
  return 'text';
}
function fieldsHtml(obj, depth=0){
  return Object.entries(obj||{}).map(([k,v])=>{
    const t=fieldType(v);
    const label=zh(k);
    // 布尔项用字段中文名做标签，避免多个「启用」无法区分
    const hint=label!==k?`<span class="mono" style="opacity:.45;font-weight:400;margin-left:7px">${esc(k)}</span>`:'';
    if(t==='bool'){
      return `<div class="form-row bool-row"><label class="checkline">
        <input type="checkbox" data-field="${esc(k)}" data-type="bool" ${v?'checked':''}>
        <span>${esc(label)}${hint}</span></label></div>`;
    }
    let input;
    if(t==='json') input=`<textarea class="input" data-field="${esc(k)}" data-type="json" rows="5">${esc(JSON.stringify(v,null,2))}</textarea><div class="hint">JSON 格式</div>`;
    else if(t==='array') input=`<input class="input" data-field="${esc(k)}" data-type="array" value="${esc(v.join(', '))}"><div class="hint">多个值用英文逗号分隔</div>`;
    else if(t==='number') input=`<input class="input" type="number" data-field="${esc(k)}" data-type="number" value="${v}">`;
    else input=String(v??'').length>60
      ? `<textarea class="input" data-field="${esc(k)}" data-type="text" rows="4">${esc(v)}</textarea>`
      : `<input class="input" data-field="${esc(k)}" data-type="text" value="${esc(v??'')}" ${/password|passwd|secret|token/i.test(k)?'type="password"':''}>`;
    return `<div class="form-row"><label>${esc(label)}${hint}</label>${input}</div>`;
  }).join('')||'<div class="empty">该模块暂无可配置项</div>';
}
function collect(root){
  const o={};
  $$('[data-field]',root).forEach(el=>{
    const k=el.dataset.field,t=el.dataset.type;
    let v;
    if(t==='bool') v=el.checked;
    else if(t==='number') v=Number(el.value)||0;
    else if(t==='json'){ try{v=JSON.parse(el.value)}catch{v=el.value} }
    else if(t==='array') v=el.value.split(/[,\n]/).map(s=>s.trim()).filter(Boolean);
    else v=el.value;
    o[k]=v;
  });
  return o;
}

/* 自定义页面 */
PAGE.ipfilter=()=>{
  const w=(S.config.WhiteListConfigure?.WhiteList)||[], b=(S.config.BlackListConfigure?.BlackList)||[];
  const panel=(arr,name,color)=>{
    let rows='';
    if(arr.length){
      rows=arr.map((x,i)=>{
        const ip=x?.IP||x||'';
        return `<div class="step"><div class="no">${i+1}</div><b class="mono">${esc(ip)}</b><div class="spacer"></div>
          <button class="btn sm danger" data-act="ip-del" data-kind="${color}" data-idx="${i}">${svg('trash')}</button></div>`;
      }).join('');
    } else rows='<div class="empty">暂无条目</div>';
    const add=`<div class="term-input"><input class="input" id="ip-${color}" placeholder="输入 IP 或 CIDR，如 192.168.1.0/24"><button class="btn" data-act="ip-add" data-kind="${color}">${svg('plus')} 添加</button></div>`;
    return card(name,'',rows+add);
  };
  return head('IP 黑白名单','基于 IP/CIDR 的访问控制，命中白名单优先放行',`<button class="btn ghost" data-act="refresh">${svg('refresh')}</button>`)+
    `<div class="grid g2">${panel(w,'白名单 · 允许','w')}${panel(b,'黑名单 · 拒绝','b')}</div>`;
};
PAGE.rclone=()=>`${head('Rclone','调用本机 rclone 管理远程存储',`<button class="btn" data-act="rclone-run">${svg('play')} 列出远程</button>`)}
  <div class="grid g2">${card('远程列表','','<div id="rclone-out" class="term">点击「列出远程」执行 rclone listremotes</div>')}
  ${card('自定义命令','参数将原样传给 rclone',`<div class="field"><label>参数</label><input class="input" id="rclone-args" value="listremotes"></div>
    <button class="btn ghost" data-act="rclone-custom">执行</button><div id="rclone-custom-out" class="term" style="margin-top:12px;height:150px"></div>`)}</div>`;
PAGE.docker=()=>`${head('Docker 管理','查看并管理本机容器（需已安装 docker CLI）',`<button class="btn" data-act="docker-ps">${svg('refresh')} 刷新容器</button>`)}
  <div class="card"><div id="docker-out" class="term">点击「刷新容器」查看 docker ps 输出</div>
  <div class="term-input"><input class="input" id="docker-name" placeholder="容器名称"><button class="btn ghost" data-act="docker-start">启动</button>
  <button class="btn ghost" data-act="docker-stop">停止</button><button class="btn ghost" data-act="docker-restart">重启</button></div></div>`;
PAGE.terminal=()=>{
  const p=S.config.TerminalConfigure?.ListenPort||16609;
  return head('Web 终端','通过 WebSocket 连接本机 Shell',`<button class="btn" data-act="term-connect">${svg('terminal')} 连接</button>
    <button class="btn ghost" data-act="term-close">断开</button>`)+
    `<div class="card"><div class="toolbar"><span class="badge" id="term-state">未连接</span><span class="mono" style="color:var(--muted)">ws://${esc(location.hostname)}:${p}/</span></div>
      <div class="term" id="term-out">等待连接…</div>
      <div class="term-input"><input class="input" id="term-cmd" placeholder="输入命令后回车（如 ls -la /）"><button class="btn" data-act="term-send">发送</button></div></div>`;
};
PAGE.cloudflared=()=>{
  const all=S.config.ExternalProgramList||[];
  const kinds=['cloudflared','frp','samba','rclone'];
  const rows=all.filter(x=>kinds.includes((x.Kind||'').toLowerCase()));
  return head('隧道与共享','Cloudflared / FRP / Samba 由外部程序模块托管')+
    `<div class="card">${rows.length?`<table><thead><tr><th>名称</th><th>类型</th><th>可执行文件</th><th>启用</th></tr></thead><tbody>
      ${rows.map(x=>`<tr><td>${esc(x.Name)}</td><td><span class="badge info">${esc(x.Kind)}</span></td><td class="mono">${esc(x.Executable)}</td><td><span class="badge ${x.Enable?'ok':''}">${x.Enable?'启用':'停用'}</span></td></tr>`).join('')}
      </tbody></table>`:'<div class="empty">尚未配置隧道或共享程序</div>'}
      <div style="margin-top:16px"><button class="btn" data-act="nav" data-page="extprogs">${svg('plus')} 前往外部程序添加</button></div></div>`;
};
PAGE.backup.sub='';
/* form / list 页注册 */
Object.keys(LIST).forEach(k=>PAGE[k]=()=>listPage(k));
Object.keys(FORM).forEach(k=>PAGE[k]=()=>formPage(k));

/* ---------- DNS 厂商清单 ---------- */
PAGE.ddns=()=>listPage('ddns')+card('支持的 DNS 厂商','在任务的 DNS.Provider 中填写 id；留空则按 DNS.Name 推断',
  '<div id="dns-providers" class="grid g2"><div class="empty">加载中…</div></div>');

/* ---------- 消息通知 ---------- */
const NOTIFY_KINDS=[['telegram','Telegram Bot'],['wecom','企业微信机器人'],['dingtalk','钉钉机器人'],
  ['feishu','飞书机器人'],['serverchan','Server酱'],['bark','Bark'],['pushplus','PushPlus'],['webhook','自定义 Webhook']];
PAGE.notify=()=>{
  const c=S.config.NotifyConfigure||{};
  const chans=Array.isArray(c.Channels)?c.Channels:[];
  const sw=(k,label)=>`<label class="checkline"><input type="checkbox" id="nf-${k}" ${c[k]?'checked':''}> ${esc(label)}</label>`;
  const rows=chans.length?chans.map((x,i)=>`<div class="step"><div class="no">${i+1}</div>
      <b>${esc(x.Name||x.Kind)}</b><span class="badge">${esc(x.Kind)}</span>
      <span class="badge ${x.Enable?'ok':''}">${x.Enable?'启用':'停用'}</span><div class="spacer"></div>
      <button class="btn sm soft" data-act="notify-test" data-idx="${i}">测试</button>
      <button class="btn sm ghost" data-act="notify-toggle" data-idx="${i}">开关</button>
      <button class="btn sm danger" data-act="notify-del" data-idx="${i}">${svg('trash')}</button></div>`).join('')
    :'<div class="empty">尚未添加通知渠道</div>';
  const opts=NOTIFY_KINDS.map(([v,t])=>`<option value="${v}">${esc(t)}</option>`).join('');
  return head('消息通知','系统事件推送到 Telegram / 企业微信 / 钉钉 / 飞书 / Server酱 / Bark / PushPlus / Webhook')+
    card('全局设置','事件开关与发送节流',
      `<div class="grid g3" style="gap:10px">${sw('Enable','启用通知')}${sw('OnStartup','服务启动')}${sw('OnDDNS','DDNS 更新')}${sw('OnWAF','WAF 拦截')}${sw('OnError','异常告警')}${sw('OnCron','定时任务')}</div>
       <div class="form-row" style="margin-top:12px"><label>节流窗口（秒）</label><input class="input" id="nf-throttle" type="number" value="${c.ThrottleSec||60}"></div>
       <div style="margin-top:14px"><button class="btn" data-act="notify-save">${svg('check')} 保存设置</button></div>`)+
    card('通知渠道',`共 ${chans.length} 个渠道`,rows+
      `<div class="term-input" style="margin-top:14px;flex-wrap:wrap;gap:8px">
        <select class="input" id="nf-kind" style="max-width:170px">${opts}</select>
        <input class="input" id="nf-name" placeholder="名称" style="max-width:130px">
        <input class="input" id="nf-token" placeholder="Token / Key" style="max-width:170px">
        <input class="input" id="nf-secret" placeholder="Secret（可选）" style="max-width:150px">
        <input class="input" id="nf-url" placeholder="URL（Webhook / Bark）" style="max-width:180px">
        <input class="input" id="nf-chatid" placeholder="Chat ID（Telegram）" style="max-width:150px">
        <button class="btn" data-act="notify-add">${svg('plus')} 添加渠道</button></div>`);
};

/* ---------- 网络工具 ---------- */
PAGE.nettools=()=>head('网络工具','Ping / DNS 解析 / TCP 端口探测 / HTTP 探测 / 本机网卡')+
  card('发起探测','结果在服务端执行，避免浏览器跨域限制',
    `<div class="term-input" style="flex-wrap:wrap;gap:8px">
      <select class="input" id="nt-kind" style="max-width:150px">
        <option value="ping">Ping</option><option value="dns">DNS 解析</option>
        <option value="tcp">TCP 端口</option><option value="http">HTTP 探测</option>
        <option value="interfaces">本机网卡</option></select>
      <input class="input" id="nt-target" placeholder="域名 / IP / URL" style="max-width:260px" value="8.8.8.8">
      <input class="input" id="nt-port" type="number" placeholder="端口" style="max-width:110px" value="80">
      <input class="input" id="nt-count" type="number" placeholder="次数" style="max-width:100px" value="4">
      <button class="btn" data-act="nt-run">${svg('play')} 执行</button></div>
     <pre class="term" id="nt-out" style="margin-top:14px;min-height:120px;white-space:pre-wrap">等待执行…</pre>`);

/* ---------- 流量监控 ---------- */
PAGE.traffic=()=>head('流量监控','按转发规则统计连接数与收发字节，每 5 秒刷新','<button class="btn ghost" data-act="traffic-reset">清空统计</button>')+
  `<div class="grid g4" style="margin-bottom:16px">
    ${card('总连接数','',`<div class="val" id="tr-conns">0</div><div class="hint">累计建立的 TCP 连接</div>`,'stat')}
    ${card('入站流量','',`<div class="val" id="tr-in">0 B</div><div class="hint">客户端 → Lucky</div>`,'stat')}
    ${card('出站流量','',`<div class="val" id="tr-out">0 B</div><div class="hint">Lucky → 上游</div>`,'stat')}
    ${card('活跃规则','',`<div class="val" id="tr-rules">0</div><div class="hint">有流量的转发规则</div>`,'stat')}</div>
   ${card('吞吐趋势','最近 60 次采样 · 字节/秒','<div id="tr-chart" style="height:180px">加载中…</div>')}
   ${card('规则明细','按累计入站字节排序','<div id="tr-table">加载中…</div>')}`;

/* ---------- 抽屉 ---------- */
function openDrawer(title,body,onSave){
  $('#drawer-title').textContent=title;
  $('#drawer-body').innerHTML=body;
  S.drawerSave=onSave;
  $('#overlay').classList.add('show'); $('#drawer').classList.add('show');
}
function closeDrawer(){ $('#overlay')?.classList.remove('show'); $('#drawer')?.classList.remove('show'); S.drawerSave=null; }
function openEdit(key,idx){
  const m=LIST[key]; const arr=S.config[m.path]||[];
  const obj=idx===null?JSON.parse(JSON.stringify(m.template||arr[0]||{Name:'新条目',Key:'',Enable:true})):JSON.parse(JSON.stringify(arr[idx]));
  openDrawer((idx===null?'新增':'编辑')+' · '+m.title,fieldsHtml(obj),async()=>{
    const v=collect($('#drawer-body'));
    const kf=m.keyField||'Key'; if(!v[kf]) v[kf]=randKey();
    const next=[...arr]; if(idx===null) next.push(v); else next[idx]=v;
    await saveMod(m.path,next);
  });
}

/* ---------- 页面异步数据与事件 ---------- */
function bindPage(){
  const p=S.page;
  if(p==='dashboard'){
    api('/api/lightpanel').then(j=>{const el=$('#dash-lamps'); if(el) el.innerHTML=(j.list||[]).slice(0,8).map(lampHtml).join('')||'<div class="empty">暂无服务</div>';});
    api('/api/quickstart').then(j=>{const el=$('#dash-steps'); if(el) el.innerHTML=stepsHtml(j.steps||[],j.done,j.total);});
  }
  if(p==='quickstart') api('/api/quickstart').then(j=>{const el=$('#qs-steps'); if(el) el.innerHTML=stepsHtml(j.steps||[],j.done,j.total,true);});
  if(p==='lightpanel') api('/api/lightpanel').then(j=>{S.lamps=j.list||[];const el=$('#lamp-all'); if(el) el.innerHTML=S.lamps.map(lampHtml).join('')||'<div class="empty">暂无服务</div>';});
  if(p==='logs') loadLogs();
  if(p==='storage') loadStorage();
  if(p==='backup') api('/api/backup').then(j=>{const el=$('#bk-text'); if(el) el.value=j.content||''; const i=$('#bk-info'); if(i) i.textContent=`建议文件名：${j.filename||''} · ${fmtBytes(j.size||0)}`;});
  if(p==='traffic') loadTraffic();
  if(p==='ddns') api('/api/dnsproviders').then(j=>{
    const el=$('#dns-providers'); if(!el) return;
    el.innerHTML=(j.list||[]).map(x=>`<div class="card" style="padding:12px"><b>${esc(x.name)}</b>
      <div class="mono" style="font-size:11px;color:var(--muted);margin:4px 0">id: ${esc(x.id)}</div>
      <div class="hint">${esc(x.hint||'')}</div></div>`).join('')||'<div class="empty">加载失败</div>';
  });
  if(p==='terminal'){}
}
function loadTraffic(){
  api('/api/traffic').then(j=>{
    const t=j.total||{},rules=j.rules||[];
    const set=(id,v)=>{const el=$('#'+id); if(el) el.textContent=v;};
    set('tr-conns',(t.conns||0).toLocaleString()); set('tr-in',fmtBytes(t.bytesIn||0));
    set('tr-out',fmtBytes(t.bytesOut||0)); set('tr-rules',rules.length);
    const chart=$('#tr-chart');
    if(chart){
      const s=j.series||[];
      if(s.length<2) chart.innerHTML='<div class="empty">采样中，请稍候刷新…</div>';
      else{
        const vals=s.map((p,i)=>i?Math.max(0,(Number(p[1])+Number(p[2]))-(Number(s[i-1][1])+Number(s[i-1][2]))):0);
        const max=Math.max(1,...vals), W=640,H=170;
        const pts=vals.map((v,i)=>`${(i/(vals.length-1)*W).toFixed(1)},${(H-v/max*(H-16)-8).toFixed(1)}`).join(' ');
        chart.innerHTML=`<svg viewBox="0 0 ${W} ${H}" preserveAspectRatio="none" style="width:100%;height:100%">
          <defs><linearGradient id="tg" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="var(--brand)" stop-opacity=".28"/><stop offset="1" stop-color="var(--brand)" stop-opacity="0"/></linearGradient></defs>
          <polyline points="0,${H} ${pts} ${W},${H}" fill="url(#tg)" stroke="none"/>
          <polyline points="${pts}" fill="none" stroke="var(--brand)" stroke-width="2" stroke-linejoin="round"/>
          </svg><div class="hint" style="margin-top:4px">峰值 ${fmtBytes(max)} / 采样间隔</div>`;
      }
    }
    const tb=$('#tr-table');
    if(tb) tb.innerHTML=rules.length?`<div style="overflow-x:auto"><table><thead><tr><th>规则 Key</th><th>连接数</th><th>入站</th><th>出站</th><th>最近活动</th></tr></thead><tbody>
      ${rules.map(r=>`<tr><td class="mono">${esc(r.key)}</td><td>${r.conns}</td><td>${fmtBytes(r.bytesIn)}</td><td>${fmtBytes(r.bytesOut)}</td>
      <td>${r.last?new Date(r.last*1000).toLocaleTimeString():'—'}</td></tr>`).join('')}</tbody></table></div>`
      :'<div class="empty">暂无流量数据，产生转发连接后即可显示</div>';
  });
}
const lampHtml=l=>`<div class="lamp ${l.online?'on':''}"><div class="bulb"></div><div><b>${esc(l.name)}</b>
  <small>${esc(l.kind)} · ${esc(l.ip)}:${l.port}</small></div><div class="spacer"></div>
  <span class="badge ${l.online?'ok':'err'}">${l.online?'在线':'离线'}</span></div>`;
const stepsHtml=(steps,done,total,jump=false)=>steps.length?`<div style="margin-bottom:12px"><div class="progress"><i style="width:${Math.round(done/Math.max(1,total)*100)}%"></i></div>
  <div style="font-size:12px;color:var(--muted);margin-top:6px">已完成 ${done} / ${total} 项</div></div>`+
  steps.map((s,i)=>`<div class="step ${s.done?'done':''}"><div class="no">${s.done?svg('check'):i+1}</div><b>${esc(s.title)}</b><div class="spacer"></div>
    ${s.done?'<span class="badge ok">已完成</span>':jump?`<button class="btn sm soft" data-act="nav" data-page="${QS_PAGE[s.key]||'settings'}">去配置</button>`:'<span class="badge">待完成</span>'}</div>`).join(''):'<div class="empty">加载中…</div>';
const QS_PAGE={password:'settings',portforward:'portforwards',reverseproxy:'reverseproxy',ddns:'ddns',ssl:'ssl',files:'webdav',security:'waf',backup:'backup'};
function loadLogs(){
  api('/api/logs?count=200').then(j=>{
    S.logs=j.logs||[]; const el=$('#log-list');
    if(!el) return;
    const lv=$('#log-lv')?.value||'';
    const rows=S.logs.filter(x=>!lv||x.level===lv);
    el.innerHTML=rows.length?rows.map(x=>`<div class="log-row"><span class="ts">${esc(x.timestamp)}</span>
      <span class="lv ${esc(x.level)}">${esc(x.level)}</span><span>${esc(x.log)}</span></div>`).join('')
      :'<div class="empty">暂无日志</div>';
  });
}
function loadStorage(){
  api('/api/storage').then(j=>{
    const el=$('#storage-body'); if(!el) return;
    const m=j.memory||{};
    el.innerHTML=`<div class="grid g4" style="margin-bottom:16px">
      ${card('物理内存','',`<div class="val">${fmtBytes(m.used||0)}</div><div class="hint">共 ${fmtBytes(m.total||0)} · 可用 ${fmtBytes(m.avail||0)}</div>`,'stat')}
      ${card('进程内存','RSS',`<div class="val">${fmtBytes(j.rss||0)}</div><div class="hint">Lucky RS 自身占用</div>`,'stat')}
      ${card('系统负载','1 / 5 / 15 分钟',`<div class="val">${(j.load||[])[0]??'-'}</div><div class="hint">${(j.load||[]).join(' / ')||'-'}</div>`,'stat')}
      ${card('CPU 核心','',`<div class="val">${j.cores||1}</div><div class="hint">运行 ${fmtDur(j.uptime||0)}</div>`,'stat')}</div>
      <div class="card"><h3>挂载点用量</h3><div class="sub">来自 /proc/mounts 与 statvfs</div>
      ${(j.list||[]).length?(j.list||[]).map(d=>`<div style="margin-bottom:16px">
        <div style="display:flex;gap:10px;font-size:13px;margin-bottom:7px"><b class="mono">${esc(d.mount)}</b>
          <span class="badge">${esc(d.fstype)}</span><div class="spacer" style="flex:1"></div>
          <span style="color:var(--muted)">${fmtBytes(d.used)} / ${fmtBytes(d.total)} · ${d.percent}%</span></div>
        <div class="progress"><i style="width:${Math.min(100,d.percent)}%"></i></div>
        <div style="font-size:11px;color:var(--muted);margin-top:5px">设备 ${esc(d.device)} · 可用 ${fmtBytes(d.avail)}</div></div>`).join('')
        :'<div class="empty">未读取到物理挂载点（容器环境常见）</div>'}</div>`;
  });
}

/* ---------- 全局事件委托 ---------- */
/* ---------- 侧栏拖拽排序 ---------- */
let navDrag=null;
const clearDrop=()=>document.querySelectorAll('.sb-item').forEach(x=>x.classList.remove('dragging','drop-before','drop-after'));
document.addEventListener('dragstart',e=>{
  const it=e.target.closest?.('.sb-item'); if(!it) return;
  navDrag={key:it.dataset.page,group:it.dataset.group};
  it.classList.add('dragging');
  try{ e.dataTransfer.effectAllowed='move'; e.dataTransfer.setData('text/plain',it.dataset.page); }catch(_){}
});
document.addEventListener('dragover',e=>{
  const it=e.target.closest?.('.sb-item');
  if(!navDrag||!it||it.dataset.group!==navDrag.group||it.dataset.page===navDrag.key) return;
  e.preventDefault();
  try{ e.dataTransfer.dropEffect='move'; }catch(_){}
  const r=it.getBoundingClientRect();
  const after=e.clientY>r.top+r.height/2;
  document.querySelectorAll('.sb-item.drop-before,.sb-item.drop-after').forEach(x=>x.classList.remove('drop-before','drop-after'));
  it.classList.add(after?'drop-after':'drop-before');
});
document.addEventListener('drop',e=>{
  const it=e.target.closest?.('.sb-item');
  if(!navDrag||!it||it.dataset.group!==navDrag.group) return;
  e.preventDefault();
  const g=navDrag.group, after=it.classList.contains('drop-after');
  const items=[...document.querySelectorAll(`.sb-item[data-group="${g}"]`)].map(x=>x.dataset.page);
  const from=items.indexOf(navDrag.key);
  if(from>=0){
    items.splice(from,1);
    let to=items.indexOf(it.dataset.page);
    if(to<0) to=items.length;
    if(after) to+=1;
    items.splice(to,0,navDrag.key);
    const saved=navSaved(); saved[g]=items;
    localStorage.setItem(NAVKEY,JSON.stringify(saved));
  }
  clearDrop(); navDrag=null; render();
});
document.addEventListener('dragend',()=>{ clearDrop(); navDrag=null; });

document.addEventListener('click',async e=>{
  const el=e.target.closest('[data-act]'); if(!el) return;
  const a=el.dataset.act;
  if(a==='nav'){ S.page=el.dataset.page; document.querySelector('.app')?.classList.remove('nav-open'); render(); window.scrollTo(0,0); return; }
  if(a==='nav-toggle'){ document.querySelector('.app')?.classList.toggle('nav-open'); return; }
  if(a==='nav-reset'){ localStorage.removeItem(NAVKEY); render(); toast('菜单顺序已恢复默认'); return; }
  if(a==='theme'){ S.dark=!S.dark; localStorage.setItem('lucky_dark',S.dark?'1':'0'); applyTheme(); render(); return; }
  if(a==='refresh'){ await refresh(); toast('已刷新'); return; }
  if(a==='logout'){ logout(); return; }
  if(a==='close-drawer'){ closeDrawer(); return; }
  if(a==='save-drawer'){ if(S.drawerSave) await S.drawerSave(); return; }
  if(a==='add'){ openEdit(el.dataset.mod,null); return; }
  if(a==='edit'){ openEdit(el.dataset.mod,Number(el.dataset.idx)); return; }
  if(a==='del'){
    const k=el.dataset.mod,m=LIST[k],arr=S.config[m.path]||[],i=Number(el.dataset.idx);
    if(!confirm(`确认删除「${arr[i]?.Name||arr[i]?.TaskName||arr[i]?.RuleName||arr[i]?.DeviceName||arr[i]?.Key||'该条目'}」？`)) return;
    const next=arr.filter((_,x)=>x!==i); await saveMod(m.path,next); return;
  }
  if(a==='toggle'){
    const k=el.dataset.mod,m=LIST[k],arr=[...S.config[m.path]],i=Number(el.dataset.idx);
    arr[i]={...arr[i],Enable:!arr[i].Enable}; await saveMod(m.path,arr); return;
  }
  if(a==='save-form'){
    const k=el.dataset.mod,m=FORM[k]; await saveMod(m.path,collect($('#form-'+k))); return;
  }
  if(a==='mod-action'){
    const k=el.dataset.mod,m=LIST[k],arr=S.config[m.path]||[],o=arr[Number(el.dataset.idx)]||{};
    const key=o[m.keyField||'Key']||o.Key||o.RuleKey||'';
    const url=m.action==='cron'?`/api/cron/run?key=${encodeURIComponent(key)}`
      :m.action==='wol'?`/api/wol/device/wakeup?key=${encodeURIComponent(key)}`
      :`/api/acme/issue?key=${encodeURIComponent(key)}`;
    const j=await api(url,{method:'POST'}); toast(j.ret===0?'操作已执行':(j.msg||'操作失败'),j.ret!==0);
    if(j.result) toast(String(j.result).slice(0,120)); await refresh(); return;
  }
  if(a==='passkey-begin'){ const j=await api('/api/passkey/register/begin',{method:'POST'});
    const o=$('#action-out'); if(o) o.innerHTML=`<div class="term">${esc(JSON.stringify(j,null,2))}</div>`; return; }
  if(a==='thirdauth-test'){ const j=await api('/api/thirdauth/test?token=test',{method:'POST'});
    const o=$('#action-out'); if(o) o.innerHTML=`<div class="term">${esc(JSON.stringify(j,null,2))}</div>`; return; }
  if(a==='backup-download'){
    const j=await api('/api/backup');
    const blob=new Blob([j.content||''],{type:'application/json'});
    const u=URL.createObjectURL(blob), a2=document.createElement('a');
    a2.href=u; a2.download=j.filename||'lucky-rs-backup.json'; a2.click(); URL.revokeObjectURL(u);
    toast('备份已下载'); return;
  }
  if(a==='backup-restore'){
    const txt=$('#bk-text')?.value||''; if(!txt.trim()){ toast('请先选择文件或粘贴配置',true); return; }
    if(!confirm('确认用该配置覆盖当前全部设置？')) return;
    const j=await api('/api/restore',{method:'POST',body:JSON.stringify({content:txt})});
    toast(j.ret===0?'配置已恢复':(j.msg||'恢复失败'),j.ret!==0); if(j.ret===0) await refresh(); return;
  }
  if(a==='nt-run'){
    const o=$('#nt-out'); if(o) o.textContent='执行中…';
    const j=await api('/api/nettools',{method:'POST',body:JSON.stringify({
      kind:$('#nt-kind')?.value||'ping', target:$('#nt-target')?.value||'',
      port:Number($('#nt-port')?.value||0), count:Number($('#nt-count')?.value||4)})});
    const d=j.data||{};
    let out=d.output||'无输出';
    if(d.avg) out+='\n平均延迟：'+d.avg;
    if(d.loss) out+='\n丢包：'+d.loss;
    if(Array.isArray(d.ips)) out+='\n解析结果：'+d.ips.join(', ');
    if(Array.isArray(d.list)) out+='\n'+d.list.map(x=>x.name+'  '+x.ip).join('\n');
    out+='\n耗时：'+(d.elapsedMs||0)+' ms';
    if(o) o.textContent=out; return;
  }
  if(a==='traffic-reset'){
    if(!confirm('确认清空流量统计？')) return;
    const j=await api('/api/traffic/reset',{method:'POST'});
    toast(j.ret===0?'已清空':'操作失败',j.ret!==0); await refresh(); return;
  }
  if(a==='notify-save'||a==='notify-add'||a==='notify-del'||a==='notify-toggle'||a==='notify-test'){
    const c=JSON.parse(JSON.stringify(S.config.NotifyConfigure||{}));
    c.Channels=Array.isArray(c.Channels)?c.Channels:[];
    const i=Number(el.dataset.idx||0);
    if(a==='notify-save'){
      ['Enable','OnStartup','OnDDNS','OnWAF','OnError','OnCron'].forEach(k=>{const e=$('#nf-'+k); if(e) c[k]=e.checked;});
      const t=$('#nf-throttle'); if(t) c.ThrottleSec=Number(t.value)||60;
      await saveMod('NotifyConfigure',c); return;
    }
    if(a==='notify-del'){ if(!confirm('确认删除该通知渠道？')) return; c.Channels.splice(i,1); await saveMod('NotifyConfigure',c); return; }
    if(a==='notify-toggle'){ c.Channels[i].Enable=!c.Channels[i].Enable; await saveMod('NotifyConfigure',c); return; }
    if(a==='notify-test'){
      const j=await api('/api/notify/test',{method:'POST',body:JSON.stringify(c.Channels[i]||{})});
      toast(j.msg||'已发送',j.ret!==0); return;
    }
    if(a==='notify-add'){
      const kind=$('#nf-kind')?.value||'webhook';
      c.Channels.push({Key:randKey(),Name:$('#nf-name')?.value||kind,Enable:true,Kind:kind,
        Token:$('#nf-token')?.value||'',Secret:$('#nf-secret')?.value||'',URL:$('#nf-url')?.value||'',
        ChatID:$('#nf-chatid')?.value||'',Topic:''});
      await saveMod('NotifyConfigure',c); return;
    }
  }
  if(a==='save-advanced'){
    let v; try{ v=JSON.parse($('#adv-json').value); }catch(err){ toast('JSON 语法错误: '+err.message,true); return; }
    const j=await api('/api/modules',{method:'POST',body:JSON.stringify(v)});
    toast(j.ret===0?'配置已应用':(j.msg||'应用失败'),j.ret!==0); if(j.ret===0) await refresh(); return;
  }
  if(a==='ip-add'||a==='ip-del'){
    const kind=el.dataset.kind, isW=kind==='w';
    const path=isW?'WhiteListConfigure':'BlackListConfigure', field=isW?'WhiteList':'BlackList';
    const cur=(S.config[path]?.[field])||[];
    let next;
    if(a==='ip-add'){ const v=$('#ip-'+kind)?.value.trim(); if(!v){toast('请输入 IP',true);return;}
      next=[...cur,{IP:v,Remark:''}]; }
    else next=cur.filter((_,i)=>i!==Number(el.dataset.idx));
    const j=await api('/api/modules',{method:'POST',body:JSON.stringify({[path]:{[field]:next}})});
    if(j.ret===0){ await refresh(); toast('已保存'); } else toast(j.msg||'保存失败',true);
    return;
  }
  if(a==='rclone-run'||a==='rclone-custom'){
    const args=a==='rclone-run'?['listremotes']:($('#rclone-args')?.value||'').split(/\s+/).filter(Boolean);
    const j=await api('/api/rclone',{method:'POST',body:JSON.stringify({action:args[0]||'listremotes',args:args.slice(1)})});
    const o=$(a==='rclone-run'?'#rclone-out':'#rclone-custom-out');
    if(o) o.textContent=typeof j==='object'?JSON.stringify(j,null,2):String(j); return;
  }
  if(a==='docker-ps'||a==='docker-start'||a==='docker-stop'||a==='docker-restart'){
    const action=a==='docker-ps'?'ps':a.replace('docker-','');
    const j=await api(`/api/docker?action=${action}&name=${encodeURIComponent($('#docker-name')?.value||'')}`);
    const o=$('#docker-out'); if(o) o.textContent=JSON.stringify(j,null,2); return;
  }
  if(a==='term-connect'){
    const p=S.config.TerminalConfigure?.ListenPort||16609;
    try{
      if(S.ws) S.ws.close();
      const ws=new WebSocket(`ws://${location.hostname}:${p}/`); S.ws=ws;
      $('#term-state').textContent='连接中…';
      ws.onopen=()=>{ $('#term-state').textContent='已连接'; $('#term-state').className='badge ok'; };
      ws.onmessage=ev=>{ const o=$('#term-out'); if(o){ o.textContent+=ev.data+'\n'; o.scrollTop=o.scrollHeight; } };
      ws.onclose=()=>{ const s=$('#term-state'); if(s){s.textContent='已断开';s.className='badge err';} };
      ws.onerror=()=>toast('终端连接失败，请确认已启用 Web 终端',true);
    }catch(err){ toast(err.message,true); }
    return;
  }
  if(a==='term-close'){ if(S.ws){S.ws.close();S.ws=null;} const s=$('#term-state'); if(s){s.textContent='未连接';s.className='badge';} return; }
  if(a==='term-send'){ const i=$('#term-cmd'); if(S.ws&&S.ws.readyState===1&&i?.value){ S.ws.send(i.value+'\n'); i.value=''; } else toast('请先连接终端',true); return; }
});
document.addEventListener('change',e=>{
  if(e.target.id==='log-lv') loadLogs();
  if(e.target.id==='bk-file'){
    const f=e.target.files?.[0]; if(!f) return;
    const r=new FileReader(); r.onload=()=>{ const t=$('#bk-text'); if(t) t.value=r.result; }; r.readAsText(f);
  }
});
document.addEventListener('keydown',e=>{
  if(e.key==='Enter'&&e.target.id==='term-cmd'){ const b=$('[data-act="term-send"]'); b?.click(); }
  if(e.key==='Escape') closeDrawer();
});
document.addEventListener('input',e=>{
  if(e.target.id==='tbl-search'){
    const q=e.target.value.toLowerCase();
    $$('tbody tr').forEach(tr=>tr.style.display=tr.textContent.toLowerCase().includes(q)?'':'none');
  }
});
if(S.token) boot(); else showLogin();
