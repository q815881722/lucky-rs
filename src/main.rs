mod admin;
mod automation;
mod config;
mod ddns;
mod dlna;
mod dnsprovider;
mod extproc;
mod extra_api;
mod extra_config;
mod fileservice;
mod forward;
mod nettools;
mod netutil;
mod notify;
mod rewrite;
mod reverseproxy;
mod security;
mod terminal;
mod traffic;
mod webservice;
mod wol;

use config::{build_info, load_config, AppState, VERSION};
use std::path::PathBuf;

#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

fn args() -> (u16, PathBuf) {
    let mut port = 16601u16;
    let mut path = PathBuf::from("lucky.conf");
    let mut it = std::env::args().skip(1);
    while let Some(a) = it.next() {
        match a.as_str() {
            "-p" | "--port" => {
                if let Some(v) = it.next() {
                    port = v.parse().unwrap_or(16601);
                }
            }
            "-c" | "--config" => {
                if let Some(v) = it.next() {
                    path = PathBuf::from(v);
                }
            }
            "-v" | "--version" => {
                println!("lucky-rs {VERSION}\n构建: {}", build_info());
                std::process::exit(0);
            }
            "-h" | "--help" => {
                println!("lucky-rs {VERSION}\n构建: {}\n用法: lucky-rs [-p 管理端口] [-c 配置文件]", build_info());
                std::process::exit(0);
            }
            _ => {}
        }
    }
    (port, path)
}

fn main() {
    let (port, path) = args();
    let cfg = load_config(&path, port);
    let listen_port = cfg.BaseConfigure.AdminWebListenPort;
    let tls_port = cfg.BaseConfigure.AdminWebListenHttpsPort;
    let use_tls = cfg.BaseConfigure.AdminWebListenTLS;
    let state = AppState::new(cfg, path);

    state.logs.push("info", format!("lucky-rs {VERSION} 启动"));

    let workers = std::thread::available_parallelism().map(|n| n.get()).unwrap_or(4);
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(workers)
        .max_blocking_threads(2048)
        .thread_name("lucky-rs")
        .enable_all()
        .build()
        .expect("创建 Tokio 运行时失败");

    rt.block_on(async move {
        notify::fire(&state, "startup", "Lucky RS 已启动", &format!("版本 {VERSION}，管理端口 {listen_port}"));
        let forward = forward::ForwardManager::new(state.clone());
        let rp = reverseproxy::ReverseProxyManager::new(state.clone());
        let ddns = ddns::DdnsEngine::new(state.clone());

        tokio::spawn(async move { forward.run().await });
        tokio::spawn(async move { rp.run().await });
        let web = webservice::WebServiceManager::new(state.clone());
        tokio::spawn(async move { web.run().await });
        let files = fileservice::FileServiceManager::new(state.clone());
        tokio::spawn(async move { files.run().await });
        let ext = extproc::ExtProcManager::new(state.clone());
        tokio::spawn(async move { ext.run().await });
        if state.config().DDNSConfigure.Enable {
            tokio::spawn(async move { ddns.run().await });
        }
        {
            let c = state.config();
            let cron_on = c.CronTaskList.iter().any(|t| t.Enable);
            let stun_on = c.STUNConfigure.Enable;
            let dlna_cfg = c.DLNAConfigure.clone();
            let term_cfg = c.TerminalConfigure.clone();
            let acme_on = c.ACMETaskList.iter().any(|t| t.Enable);
            if cron_on { let s = state.clone(); tokio::spawn(async move { automation::cron_loop(s).await }); }
            if stun_on { let s = state.clone(); tokio::spawn(async move { automation::stun_loop(s).await }); }
            if dlna_cfg.Enable { let s = state.clone(); tokio::spawn(async move { dlna::start(dlna_cfg, s).await }); }
            if term_cfg.Enable { let s = state.clone(); tokio::spawn(async move { terminal::start(term_cfg, s).await; }); }
            if acme_on { let s = state.clone(); tokio::spawn(async move { extproc::acme_loop(s).await }); }
        }
        let admin_state = state.clone();
        tokio::spawn(async move { admin::run_admin(admin_state, listen_port, tls_port, use_tls).await });

        match tokio::signal::ctrl_c().await {
            Ok(_) => {}
            Err(e) => eprintln!("信号监听失败: {e}"),
        }
        state.logs.push("info", "lucky-rs 正在退出");
    });
}
