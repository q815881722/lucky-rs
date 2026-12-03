//! TCP/UDP 端口转发：热路径无锁，Linux 下 TCP 支持 splice 零拷贝。
use crate::config::{AppState, PortForwardsRule, RelayRuleOptions};
use crate::netutil::{bind_socket, parse_ports};
use dashmap::DashMap;
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio_util::sync::CancellationToken;

type Targets = Arc<Vec<(String, u16)>>;

struct Running {
    cancel: CancellationToken,
    signature: u64,
}

pub struct ForwardManager {
    state: Arc<AppState>,
    running: DashMap<String, Running>,
}

impl ForwardManager {
    pub fn new(state: Arc<AppState>) -> Arc<Self> {
        Arc::new(Self {
            state,
            running: DashMap::new(),
        })
    }

    pub async fn run(self: Arc<Self>) {
        let mut rx = self.state.reload_rx.clone();
        self.apply();
        loop {
            if rx.changed().await.is_err() {
                break;
            }
            self.apply();
        }
    }

    fn apply(&self) {
        let cfg = self.state.config();
        let mut want: HashMap<String, (u64, PortForwardsRule, String, u16, Targets, RelayRuleOptions)> =
            HashMap::new();

        let pf_limit = cfg.PortForwardsConfigure.PortForwardsLimit as usize;
        let mut pf_count = 0usize;
        {
            // 之前是「规则总数超上限就整块跳过」，加第 N+1 条规则会让所有转发同时停摆
            for rule in cfg.PortForwardsRuleList.iter().filter(|r| r.Enable) {
                if pf_limit > 0 && pf_count >= pf_limit {
                    self.state.logs.push("warn", format!("转发规则数超过上限 {pf_limit}，其余规则未生效"));
                    break;
                }
                pf_count += 1;
                let listens = parse_ports(&rule.ListenPorts);
                let targets_ports = parse_ports(&rule.TargetPorts);
                if listens.len() != targets_ports.len() {
                    self.state.logs.push(
                        "warn",
                        format!("转发规则[{}]监听端口与目标端口数量不一致", rule.Name),
                    );
                    continue;
                }
                for ftype in &rule.ForwardTypes {
                    for (lp, tp) in listens.iter().zip(targets_ports.iter()) {
                        let key = format!("{}|{}|{}|{}", rule.Key, ftype, rule.ListenAddress, lp);
                        let mut sig = 0u64;
                        for b in key.as_bytes() {
                            sig = sig.wrapping_mul(131).wrapping_add(*b as u64);
                        }
                        for t in &rule.TargetAddressList {
                            for b in t.as_bytes() {
                                sig = sig.wrapping_mul(131).wrapping_add(*b as u64);
                            }
                        }
                        sig ^= (rule.Options.SingleProxyMaxTCPConnections as u64) << 1;
                        sig ^= rule.Options.UDPProxyPerformanceMode as u64;
                        let targets: Vec<(String, u16)> = rule
                            .TargetAddressList
                            .iter()
                            .map(|h| (h.clone(), *tp))
                            .collect();
                        want.insert(
                            key,
                            (sig, rule.clone(), ftype.clone(), *lp, Arc::new(targets), rule.Options.clone()),
                        );
                    }
                }
            }
        }

        self.running.retain(|k, v| {
            if want.get(k).map_or(true, |(sig, ..)| *sig != v.signature) {
                v.cancel.cancel();
                false
            } else {
                true
            }
        });

        for (key, (sig, _rule, ftype, port, targets, opts)) in want {
            if self.running.contains_key(&key) {
                continue;
            }
            let cancel = CancellationToken::new();
            let state = self.state.clone();
            let listen_addr = resolve_bind(&_rule.ListenAddress, port);
            let rule_key = _rule.Key.clone();
            let is_udp = ftype.starts_with("udp");
            if is_udp {
                let task_cancel = cancel.clone();
                tokio::spawn(async move {
                    udp_proxy(listen_addr, targets, opts, state, task_cancel, rule_key).await;
                });
            } else {
                let task_cancel = cancel.clone();
                tokio::spawn(async move {
                    tcp_proxy(listen_addr, targets, opts, state, task_cancel, rule_key).await;
                });
            }
            self.running.insert(key, Running { cancel, signature: sig });
        }
    }
}

fn resolve_bind(addr: &str, port: u16) -> SocketAddr {
    if addr.is_empty() || addr == "0.0.0.0" || addr == "::" {
        SocketAddr::new(IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED), port)
    } else if let Ok(ip) = addr.parse::<IpAddr>() {
        SocketAddr::new(ip, port)
    } else {
        use std::str::FromStr;
        SocketAddr::from_str(addr).unwrap_or_else(|_| {
            SocketAddr::new(IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED), port)
        })
    }
}

async fn resolve_targets(targets: &Targets) -> Vec<SocketAddr> {
    let mut out = Vec::with_capacity(targets.len());
    for (host, port) in targets.iter() {
        if let Ok(ip) = host.parse::<IpAddr>() {
            out.push(SocketAddr::new(ip, *port));
        } else if let Ok(mut ips) = tokio::net::lookup_host((host.as_str(), *port)).await {
            if let Some(a) = ips.next() {
                out.push(a);
            }
        }
    }
    out
}

async fn tcp_proxy(
    listen: SocketAddr,
    targets: Targets,
    opts: RelayRuleOptions,
    state: Arc<AppState>,
    cancel: CancellationToken,
    rule_key: String,
) {
    let sock = match bind_socket(listen, true) {
        Ok(s) => s,
        Err(e) => {
            state.logs.push("error", format!("TCP 监听 {listen} 失败: {e}"));
            return;
        }
    };
    let listener = match TcpListener::from_std(sock.into()) {
        Ok(l) => l,
        Err(e) => {
            state.logs.push("error", format!("TCP 监听转换失败: {e}"));
            return;
        }
    };
    state.logs.push("info", format!("TCP 转发已监听 {listen}"));

    let resolved: Arc<tokio::sync::OnceCell<Vec<SocketAddr>>> = Arc::new(tokio::sync::OnceCell::new());
    let counter = Arc::new(AtomicUsize::new(0));
    let rr = Arc::new(AtomicUsize::new(0));
    // 0 表示不限制；此前 0 会算成上限 0，导致所有连接被直接丢弃
    let global_limit = match state.config().PortForwardsConfigure.TCPPortforwardMaxConnections as usize {
        0 => usize::MAX,
        v => v,
    };
    let per_limit = if opts.SingleProxyMaxTCPConnections > 0 {
        opts.SingleProxyMaxTCPConnections as usize
    } else {
        usize::MAX
    };

    loop {
        let accept = tokio::select! {
            _ = cancel.cancelled() => break,
            r = listener.accept() => r,
        };
        let (client, peer) = match accept {
            Ok(v) => v,
            Err(e) => {
                state.logs.push("warn", format!("TCP accept 失败: {e}"));
                continue;
            }
        };
        // load + fetch_add 不是原子操作，高并发下会突破上限，改用 CAS
        let limit = per_limit.min(global_limit);
        if counter
            .fetch_update(Ordering::AcqRel, Ordering::Relaxed, |cur| {
                if cur >= limit { None } else { Some(cur + 1) }
            })
            .is_err()
        {
            drop(client);
            continue;
        }
        state.tcp_conns.fetch_add(1, Ordering::Relaxed);
        crate::traffic::conn(&rule_key);

        let addrs = resolved
            .get_or_init(|| async { resolve_targets(&targets).await })
            .await
            .clone();
        if addrs.is_empty() {
            counter.fetch_sub(1, Ordering::Relaxed);
            state.tcp_conns.fetch_sub(1, Ordering::Relaxed);
            drop(client);
            continue;
        }
        let idx = rr.fetch_add(1, Ordering::Relaxed) % addrs.len();
        let target_addr = addrs[idx];
        let st = state.clone();
        let cnt = counter.clone();
        let rkey = rule_key.clone();
        tokio::spawn(async move {
            let _guard = ConnGuard { cnt, st: st.clone() };
            let _ = client.set_nodelay(true);
            let mut client = client;
            match TcpStream::connect(target_addr).await {
                Ok(mut upstream) => {
                    let _ = upstream.set_nodelay(true);
                    #[cfg(target_os = "linux")]
                    if std::env::var("LUCKY_RS_SPLICE").ok().as_deref() != Some("0") {
                        if std::env::var("LUCKY_RS_SPLICE").ok().as_deref() == Some("1")
                            && splice_slot_available()
                        {
                            let _ = try_splice_relay(client, upstream, &st);
                            return;
                        }
                    }
                    relay_async(client, upstream, &st, &rkey).await;
                }
                Err(e) => st.logs.push("warn", format!("连接目标 {target_addr} 失败: {e}")),
            }
            let _ = peer;
        });
    }
    state.logs.push("info", format!("TCP 转发已停止 {listen}"));
}

struct ConnGuard {
    cnt: Arc<AtomicUsize>,
    st: Arc<AppState>,
}
impl Drop for ConnGuard {
    fn drop(&mut self) {
        self.cnt.fetch_sub(1, Ordering::Relaxed);
        self.st.tcp_conns.fetch_sub(1, Ordering::Relaxed);
    }
}

async fn relay_async(mut client: TcpStream, mut upstream: TcpStream, state: &Arc<AppState>, rule_key: &str) {
    if let Ok((tin, tout)) = tokio::io::copy_bidirectional(&mut client, &mut upstream).await {
        state.bytes_in.fetch_add(tin, Ordering::Relaxed);
        state.bytes_out.fetch_add(tout, Ordering::Relaxed);
        crate::traffic::hit(rule_key, tin, tout);
    }
}

#[cfg(target_os = "linux")]
static SPLICE_ACTIVE: AtomicUsize = AtomicUsize::new(0);

/// 尝试进入零拷贝通道；超过 LUCKY_RS_SPLICE_MAX 上限时返回 false，调用方回落异步拷贝。
#[cfg(target_os = "linux")]
fn splice_slot_available() -> bool {
    let cap = std::env::var("LUCKY_RS_SPLICE_MAX")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(512usize);
    SPLICE_ACTIVE.fetch_update(Ordering::Relaxed, Ordering::Relaxed, |v| {
        if v < cap { Some(v + 1) } else { None }
    }).is_ok()
}

/// Linux 零拷贝：单线程 poll 双向 splice，不经用户空间缓冲区。
#[cfg(target_os = "linux")]
fn try_splice_relay(
    client: TcpStream,
    upstream: TcpStream,
    state: &Arc<AppState>,
) -> Option<()> {
    use std::os::fd::IntoRawFd;
    let cs = match client.into_std() {
        Ok(s) => s,
        Err(e) => {
            state.logs.push("warn", format!("splice: into_std(client) 失败: {e}"));
            SPLICE_ACTIVE.fetch_sub(1, Ordering::Relaxed);
            return None;
        }
    };
    let us = match upstream.into_std() {
        Ok(s) => s,
        Err(e) => {
            state.logs.push("warn", format!("splice: into_std(upstream) 失败: {e}"));
            SPLICE_ACTIVE.fetch_sub(1, Ordering::Relaxed);
            return None;
        }
    };
    let cfd = cs.into_raw_fd();
    let ufd = us.into_raw_fd();
    unsafe {
        libc::fcntl(cfd, libc::F_SETFL, 0);
        libc::fcntl(ufd, libc::F_SETFL, 0);
    }
    let st = state.clone();
    let _ = std::thread::Builder::new()
        .name("splice-relay".into())
        .stack_size(64 * 1024)
        .spawn(move || unsafe { splice_pump(cfd, ufd, &st) });
    Some(())
}

#[cfg(target_os = "linux")]
unsafe fn splice_pump(cfd: i32, ufd: i32, state: &Arc<AppState>) {
    let mut p1 = [0i32; 2];
    let mut p2 = [0i32; 2];
    if libc::pipe(p1.as_mut_ptr()) != 0 || libc::pipe(p2.as_mut_ptr()) != 0 {
        libc::close(cfd);
        libc::close(ufd);
        SPLICE_ACTIVE.fetch_sub(1, Ordering::Relaxed);
        return;
    }
    let mut c_eof = false;
    let mut u_eof = false;
    let mut total: u64 = 0;
    const CHUNK: usize = 1 << 20;
    while !(c_eof && u_eof) {
        let mut fds = [
            libc::pollfd { fd: cfd, events: libc::POLLIN, revents: 0 },
            libc::pollfd { fd: ufd, events: libc::POLLIN, revents: 0 },
        ];
        let n = libc::poll(fds.as_mut_ptr(), 2, 1000);
        if n < 0 {
            if std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            break;
        }
        if !c_eof && fds[0].revents & (libc::POLLIN | libc::POLLHUP) != 0 {
            let moved = splice_one(cfd, p1[1], p1[0], ufd, CHUNK);
            total += moved.1;
            if moved.0 {
                libc::shutdown(ufd, libc::SHUT_WR);
                c_eof = true;
            }
        }
        if !u_eof && fds[1].revents & (libc::POLLIN | libc::POLLHUP) != 0 {
            let moved = splice_one(ufd, p2[1], p2[0], cfd, CHUNK);
            total += moved.1;
            if moved.0 {
                libc::shutdown(cfd, libc::SHUT_WR);
                u_eof = true;
            }
        }
    }
    libc::close(p1[0]); libc::close(p1[1]);
    libc::close(p2[0]); libc::close(p2[1]);
    libc::close(cfd); libc::close(ufd);
    state.bytes_out.fetch_add(total, Ordering::Relaxed);
    SPLICE_ACTIVE.fetch_sub(1, Ordering::Relaxed);
}

/// 返回 (是否 EOF, 搬运字节数)。
#[cfg(target_os = "linux")]
unsafe fn splice_one(src: i32, pipe_w: i32, pipe_r: i32, dst: i32, chunk: usize) -> (bool, u64) {
    let flags = libc::SPLICE_F_MOVE | libc::SPLICE_F_MORE;
    let n = libc::splice(src, std::ptr::null_mut(), pipe_w, std::ptr::null_mut(), chunk, flags);
    if n <= 0 {
        return (n == 0, 0);
    }
    let mut left = n as usize;
    let mut done = 0u64;
    while left > 0 {
        let m = libc::splice(pipe_r, std::ptr::null_mut(), dst, std::ptr::null_mut(), left, flags);
        if m <= 0 {
            break;
        }
        left -= m as usize;
        done += m as u64;
    }
    (false, done)
}

struct UdpSession {
    sock: Arc<UdpSocket>,
    last: AtomicU64,
    cancel: CancellationToken,
}

fn now_ms() -> u64 {
    Instant::now().elapsed().as_millis() as u64
}

async fn udp_proxy(
    listen: SocketAddr,
    targets: Targets,
    opts: RelayRuleOptions,
    state: Arc<AppState>,
    cancel: CancellationToken,
    rule_key: String,
) {
    let sock = match UdpSocket::bind(listen).await {
        Ok(s) => Arc::new(s),
        Err(e) => {
            state.logs.push("error", format!("UDP 监听 {listen} 失败: {e}"));
            return;
        }
    };
    state.logs.push("info", format!("UDP 转发已监听 {listen}"));
    let sessions: Arc<DashMap<SocketAddr, UdpSession>> = Arc::new(DashMap::new());
    let addrs = resolve_targets(&targets).await;
    if addrs.is_empty() {
        state.logs.push("error", format!("UDP 目标解析失败: {listen}"));
        return;
    }
    let rr = Arc::new(AtomicUsize::new(0));
    let pkt_size = if opts.UDPPackageSize > 0 && opts.UDPPackageSize <= 65535 {
        opts.UDPPackageSize
    } else {
        65535
    };
    let front = sock.clone();
    let sessions_gc = sessions.clone();
    let cancel_gc = cancel.clone();
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_secs(10));
        loop {
            tokio::select! {
                _ = cancel_gc.cancelled() => break,
                _ = tick.tick() => {
                    let now = now_ms();
                    // 只取消、不在这里删除：由会话任务退出时统一 remove 并递减计数，
                    // 两处都删会导致计数重复扣减或漏减（此前完全没有递减，计数只增不减）。
                    for kv in sessions_gc.iter() {
                        if now - kv.value().last.load(Ordering::Relaxed) >= 120_000 {
                            kv.value().cancel.cancel();
                        }
                    }
                }
            }
        }
    });

    // 缓冲提到循环外复用，避免每个报文都分配 64KB
    let mut buf = vec![0u8; pkt_size];
    loop {
        let recv = tokio::select! {
            _ = cancel.cancelled() => break,
            r = sock.recv_from(&mut buf) => r,
        };
        let (n, peer) = match recv {
            Ok(v) => v,
            Err(_) => continue,
        };
        state.bytes_in.fetch_add(n as u64, Ordering::Relaxed);
        crate::traffic::packet(&rule_key, n as u64, false);
        let session = if let Some(s) = sessions.get(&peer) {
            s.last.store(now_ms(), Ordering::Relaxed);
            s.sock.clone()
        } else {
            let idx = rr.fetch_add(1, Ordering::Relaxed) % addrs.len();
            let up = match UdpSocket::bind("0.0.0.0:0").await {
                Ok(s) => Arc::new(s),
                Err(_) => continue,
            };
            let _ = up.connect(addrs[idx]).await;
            let token = CancellationToken::new();
            let back = up.clone();
            let task_cancel = token.clone();
            let f = front.clone();
            let list = sessions.clone();
            let st = state.clone();
            let p = peer;
            let rkey = rule_key.clone();
            tokio::spawn(async move {
                let mut b = vec![0u8; pkt_size];
                loop {
                    let r = tokio::select! {
                        _ = task_cancel.cancelled() => break,
                        r = back.recv(&mut b) => r,
                    };
                    match r {
                        Ok(m) => {
                            let _ = f.send_to(&b[..m], p).await;
                            st.bytes_out.fetch_add(m as u64, Ordering::Relaxed);
                            crate::traffic::packet(&rkey, m as u64, true);
                        }
                        Err(_) => break,
                    }
                }
                if list.remove(&p).is_some() {
                    st.udp_sessions.fetch_sub(1, Ordering::Relaxed);
                }
            });
            state.udp_sessions.fetch_add(1, Ordering::Relaxed);
            let out = up.clone();
            let s = UdpSession {
                sock: up,
                last: AtomicU64::new(now_ms()),
                cancel: token,
            };
            sessions.insert(peer, s);
            out
        };
        let _ = session.send(&buf[..n]).await;
    }
    for s in sessions.iter_mut() {
        s.cancel.cancel();
    }
    state.logs.push("info", format!("UDP 转发已停止 {listen}"));
}
