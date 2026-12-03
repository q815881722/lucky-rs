# Lucky RS

**纯 Rust 重写的 Lucky 网络工具箱** —— 端口转发、反向代理、DDNS、Web 服务、内网穿透、文件共享，一个 10MB 单文件搞定。

<p align="center">
  <img alt="Rust" src="https://img.shields.io/badge/Rust-1.80%2B-000?logo=rust&logoColor=white">
  <img alt="License" src="https://img.shields.io/badge/License-MIT-blue">
  <img alt="Size" src="https://img.shields.io/badge/binary-~10MB-informational">
  <img alt="Platform" src="https://img.shields.io/badge/platform-linux%20%7C%20macOS%20%7C%20windows-lightgrey">
</p>

> 配置文件与 Lucky 1.4.10 的 JSON 结构保持兼容，可从原版平滑迁移。

![仪表盘](docs/screenshots/dashboard.jpg)

---

## 为什么用它

- **快**：Tokio 多线程运行时 + 零拷贝转发，静态站 1.3 万 RPS、反向代理 8 千 RPS（200 并发实测）
- **省**：空闲常驻内存约 28MB，25 个线程，单二进制无运行时依赖
- **全**：40 个管理页面，覆盖端口转发、反代、DDNS、证书、文件服务、自动化、安全防护
- **安全**：管理后台默认仅限内网访问、令牌不含明文口令、登录按 IP 限速、WAF 拦截、备份脱敏

---

## 快速开始

### 方式一：Docker（推荐）

```bash
mkdir -p /opt/lucky && cd /opt/lucky
curl -fsSLO https://raw.githubusercontent.com/q815881722/lucky-rs/main/docker-compose.yml
docker compose up -d
```

或者不用 compose，一条命令：

```bash
docker run -d --name lucky-rs --restart unless-stopped \
  --network host \
  -v /opt/lucky/data:/app/data \
  -e TZ=Asia/Shanghai \
  lucky-rs:latest
```

> **为什么用 `--network host`**：端口转发、DLNA（SSDP 广播）、STUN 都需要真实网络栈。桥接模式下这些功能会失效。
>
> 如果必须用桥接网络，把 `--network host` 换成 `-p 16601:16601 -p 8080:8080`（业务端口按规则逐个映射）。

自己构建镜像：

```bash
git clone https://github.com/q815881722/lucky-rs.git && cd lucky-rs
docker build -t lucky-rs:latest .
# 追求极限性能（按构建机 CPU 优化，不能跨机器分发）：
docker build --build-arg RUSTFLAGS="-C target-cpu=native" -t lucky-rs:latest .
```

### 方式二：二进制 + systemd

```bash
# 1. 下载对应架构的压缩包（Releases 页），解压
tar xzf lucky-rs-x86_64-unknown-linux-gnu.tar.gz
install -m 755 lucky-rs /usr/local/bin/lucky-rs

# 2. 建立数据目录
mkdir -p /opt/lucky

# 3. 注册为系统服务
cp deploy/lucky-rs.service /etc/systemd/system/
systemctl daemon-reload
systemctl enable --now lucky-rs

# 4. 看状态
systemctl status lucky-rs
journalctl -u lucky-rs -f
```

### 方式三：源码编译

```bash
git clone https://github.com/q815881722/lucky-rs.git && cd lucky-rs
cargo build --release
# 产物：target/release/lucky-rs
```

极限性能构建（按本机 CPU 指令集优化，不能跨机器运行）：

```bash
RUSTFLAGS="-C target-cpu=native" cargo build --release
```

依赖只有 Rust 工具链和 C 链接器，不需要 OpenSSL（全程 rustls）。

---

## 首次使用

1. 浏览器打开 `http://服务器IP:16601`
2. 默认账号密码都是 **`666`**
3. **第一件事：进「系统设置」改掉账号密码**
4. 需要从公网访问后台时，再打开「允许公网访问」开关

> 出于安全默认，**未开启「允许公网访问」时后台只接受内网/回环地址**，公网 IP 访问会返回 403。

![登录页](docs/screenshots/login.jpg)

---

## 功能一览

### 网络与域名

| 功能 | 说明 |
|---|---|
| 端口转发 | TCP / UDP，支持端口段、多目标轮询、连接数限制、IP 黑白名单 |
| 反向代理 | 域名 + 路径路由、多上游轮询、WebSocket、**TLS SNI 多证书**、安全组接入、自定义请求头 |
| Web 服务 | 静态站点、**目录列表**、301/302 重定向、自定义响应头、BasicAuth、**HTTPS**、访问日志 |
| URL 重写 | 路径重写、Header 改写、重定向，作用于反代路由之前 |
| DDNS | 12 家厂商原生签名：阿里云、DNSPod、Cloudflare、华为云(SDK-HMAC-SHA256)、百度云(bce-auth-v1)、Porkbun、GoDaddy、Dynv6、DuckDNS、No-IP、NameSilo、自定义 Callback |
| SSL 证书 | 证书私钥管理，供后台与反代使用 |
| STUN 穿透 | 内网端口打洞，获取公网映射 |
| 网络工具 | Ping、DNS 查询、TCP 端口探测、HTTP 探测、本机网卡信息 |

### 文件与存储

WebDAV、FTP（含被动模式、多用户、根目录隔离）、文件浏览器、DLNA 媒体服务、Rclone 远程存储挂载。

### 自动化

定时任务（cron）、网络唤醒（WOL 魔术包）、Web 终端（WebSocket PTY）、Docker 管理、外部程序托管。

### 安全

| 功能 | 说明 |
|---|---|
| WAF 防火墙 | SQL 注入、XSS、路径穿越检测，支持自定义正则规则 |
| IP 黑白名单 | 基于 IP / CIDR，可复用的安全组 |
| 第三方认证 | 转发到外部鉴权接口 |
| Passkey | WebAuthn 简化实现 |
| API Token | 静态令牌与登录 JWT 并存，列表脱敏 |

### 系统

仪表盘、实时日志、流量监控（每规则连接数与收发字节）、服务灯板、快速开始、备份与恢复、高级配置、消息通知（Telegram / 企业微信 / 钉钉 / 飞书 / Server酱 / Bark / PushPlus / Webhook）。

<table>
<tr>
<td><img src="docs/screenshots/traffic.jpg" alt="流量监控"></td>
<td><img src="docs/screenshots/dark.jpg" alt="深色主题"></td>
</tr>
</table>

---

## 手机适配

侧边栏在窄屏自动收起为抽屉，表格自动转为卡片式布局，编辑面板全屏展开。菜单支持**拖拽排序**，顺序保存在浏览器本地。

<p align="center"><img src="docs/screenshots/mobile.jpg" alt="手机端" width="320"></p>

---

## 命令行参数

```
lucky-rs [-p 管理端口] [-c 配置文件]

  -p, --port <PORT>     管理后台端口，默认 16601
  -c, --config <FILE>   配置文件路径，默认 ./lucky.conf
  -v, --version         打印版本与构建时间
  -h, --help            打印帮助
```

版本号在编译期从 `Cargo.toml` 读取，`./build.sh --release` 还会写入构建时间，方便确认运行中的二进制是否为最新编译。`/version` 与界面「关于」页显示同一份信息。

配置为 JSON，首次启动自动生成；结构与 Lucky 1.4.10 一致，可直接拿原版配置替换。

---

## 配置迁移

1. 停掉原版 Lucky
2. 把原 `lucky.conf` 放到 `lucky-rs` 同目录（或 `-c` 指定路径）
3. 启动 `lucky-rs`

字段名保持原版的 PascalCase 风格（`PortForwardsRuleList`、`ReverseProxyRuleList` 等），未识别的字段会被忽略而不是报错。

---

## 性能实测

24 核 / Debian 13，200 并发持续 5 秒：

| 场景 | RPS |
|---|---|
| 静态站点 | 13,441 |
| 反向代理 + WAF | 8,381 |
| 管理后台 | 11,560 |
| 端口转发（TCP） | 4,690 |

空闲资源占用：**27.6MB RSS / 25 线程**。压测后 RSS 会短暂升高到约 100MB，那是 mimalloc 保留的空闲页，会自动归还，不是泄漏。

优化手段：`lto = "fat"`、`codegen-units = 1`、`panic = "abort"`、mimalloc、无锁配置读（`ArcSwap`）、正则编译缓存、静态资源 ETag 协商缓存、热路径只做原子计数。

---

## 安全说明

- 管理后台默认**仅内网可访问**，公网访问需显式开启
- 登录令牌（JWT）**不包含明文口令**，且 24 小时后过期
- 同一 IP 连续 5 次密码错误会被临时限速 5 分钟（不影响其他来源）
- 口令比较使用常量时间算法
- FTP / WebDAV / 文件浏览器均做根目录限制与符号链接校验，`..` 无法跳出
- 配置备份导出时管理员口令自动脱敏为 `******`
- WAF 对 URL 做双重解码后再匹配，避免 `%252e%252e` 这类绕过
- WAF 支持 URL 长度与请求体大小限制（`MaxURLBytes` / `MaxBodyMB`）
- 文件浏览器开启 BasicAuth 后强制校验，配了鉴权但没配用户会直接拒绝服务
- WebDAV 删除操作同样校验只读/写权限
- 反向代理的请求/响应头处理不做 `unwrap`，非法头只会被跳过而不会让进程退出
- API Token 使用常量时间比较，过期日期按年月日数值判定
- 管理后台的健康检查在 `/api/status` 返回真实的 CPU、内存与线程数

发现安全问题请开 Issue 或私下联系维护者，不要公开利用细节。

---

## 质量与验证

这个项目在发布前做过一轮针对性审计，修掉的问题包括：

| 类别 | 处理 |
|---|---|
| 认证链路 | Passkey 校验通过后签发令牌（此前只返回 `ret:0`，指纹登录根本进不去） |
| 文件服务 | 文件浏览器 BasicAuth 强制生效；WebDAV `DELETE` 校验写权限 |
| 稳定性 | 反代请求/响应头不再 `unwrap`（`panic=abort` 下会直接杀进程） |
| 并发 | TCP 连接限流改用 CAS；UDP 会话计数正确递减，不再只增不减 |
| 热路径 | CIDR 黑白名单解析结果缓存，不再每请求重新解析 |
| 正确性 | 飞书签名算法修正；cron 支持 `@daily` 等宏且 day/weekday 为「或」语义 |
| 可观测 | `/api/status` 返回真实 CPU/内存/线程数；日志接口支持 `since` 增量拉取 |
| 配置生效 | 安全组、Web 服务 TLS/目录列表/访问日志、终端只读模式、WAF 长度限制等此前「能填不生效」的字段已接线 |

验证方式：接口全量回归（16 个管理接口 + 5 种网络工具）、真实转发/反代/静态站/WebDAV/文件浏览/DLNA 端到端请求、伪造非法头确认进程不崩、配置写入-读回往返、路径穿越与未授权访问尝试。

---

## 已知边界

- 与 Lucky 1.4.10 **之后**的闭源版本无法 1:1 复刻，部分新界面功能没有对应实现
- Rclone / Docker / Samba / Cloudflared / FRP / ACME 采用「进程托管 + 命令行调用」，需要宿主机装好对应程序
- Passkey 为简化版 WebAuthn 流程（签名校验后签发登录令牌，可用）
- UPnP / NAT-PMP 自动端口映射、SMTP 邮件通知尚未实现
- WAF 为内置规则集，不是 OWASP CRS / Coraza 那种工业级引擎
- 没有 IP 地理位置库，IP 过滤仅支持 CIDR
- 反代上游固定 HTTP/1.1，暂不支持 h2c

---

## 目录结构

```
lucky-rs/
├── src/
│   ├── main.rs           启动、参数、运行时
│   ├── config.rs         配置结构与状态（ArcSwap 热更新）
│   ├── admin.rs          管理 API 路由、登录鉴权
│   ├── forward.rs        TCP / UDP 端口转发
│   ├── reverseproxy.rs   反向代理
│   ├── webservice.rs     静态站点 / 重定向
│   ├── fileservice.rs    WebDAV / FTP / 文件浏览器
│   ├── dnsprovider.rs    DDNS 厂商签名
│   ├── security.rs       WAF / 第三方认证 / Passkey
│   ├── notify.rs         消息通知渠道
│   ├── traffic.rs        流量统计
│   ├── nettools.rs       Ping / DNS / 端口探测
│   ├── terminal.rs       Web 终端
│   ├── dlna.rs           DLNA 媒体服务
│   ├── automation.rs     cron / STUN
│   ├── extproc.rs        外部程序托管
│   └── ...
├── web-dist/             编译期嵌入的管理界面（原生 JS，无构建步骤）
├── deploy/               systemd 单元文件
├── docs/                 文档与截图
├── Dockerfile
└── docker-compose.yml
```

前端没有 npm、没有打包器，`include_dir` 在编译时把 `web-dist/` 打进二进制，所以**单文件即可运行**。

升级后界面没变化时，先看 `/version` 或「关于」页的构建时间：如果时间没变，说明跑的还是旧二进制；如果变了但界面还是旧的，强制刷新一次即可——入口 HTML 会给静态资源带上内容哈希，正常情况下不会再有陈旧缓存。

---

## 常见问题

**Q：启动后打不开后台？**
先确认端口没被占用：`ss -ltnp | grep 16601`。Docker 桥接模式下要映射端口。

**Q：公网访问返回 403？**
「系统设置」里打开「允许公网访问」，或从内网地址访问。

**Q：端口转发不生效？**
检查宿主机防火墙 / 云厂商安全组；Docker 必须用 host 网络模式。

**Q：配置会丢吗？**
配置在 `-c` 指定的文件里，Docker 下即 `/app/data/lucky.conf`，记得挂载卷。

**Q：能替代原版 Lucky 吗？**
常规的转发、反代、DDNS、Web 服务、文件共享可以。依赖闭源新特性的场景不行，见「已知边界」。

---

## 开发

```bash
cargo check                # 快速类型检查
./build.sh --release       # 构建（注入构建时间，推荐）
cargo build --release      # 不注入构建时间
node --check web-dist/app.js    # 前端语法检查
```

前端改动后需要重新 `cargo build`，因为资源是编译期嵌入的。

---

## 致谢与许可

- 功能设计与配置格式参考 [gdy666/lucky](https://github.com/gdy666/lucky)（MIT）
- 本项目以 MIT 协议开源，见 [LICENSE](LICENSE)

本项目是独立实现，与原作者无隶属关系。使用前请自行评估是否符合你的场景与当地法规。
