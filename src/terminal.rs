//! Web 终端：WebSocket 桥接到 PTY（通过 script 提供伪终端）。
use crate::config::AppState;
use crate::extra_config::TerminalConfigure;
use futures_util::{SinkExt, StreamExt};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::process::{Child, Command};
use tokio_tungstenite::tungstenite::Message;

pub async fn start(cfg: TerminalConfigure, state: Arc<AppState>) {
    if !cfg.Enable { return; }
    let port = if cfg.ListenPort == 0 { 16609 } else { cfg.ListenPort };
    let listener = match TcpListener::bind(("0.0.0.0", port)).await {
        Ok(l) => l,
        Err(e) => { state.logs.push("error", format!("Web 终端监听失败: {e}")); return; }
    };
    state.logs.push("info", format!("Web 终端已监听 ws://0.0.0.0:{port}"));
    let cfg = Arc::new(cfg);
    let sessions = Arc::new(AtomicUsize::new(0));
    while let Ok((stream, peer)) = listener.accept().await {
        if sessions.load(Ordering::Relaxed) >= cfg.MaxSessions.max(1) { drop(stream); continue; }
        sessions.fetch_add(1, Ordering::Relaxed);
        let c = cfg.clone(); let st = state.clone(); let s = sessions.clone();
        tokio::spawn(async move {
            terminal_session(stream, c, st).await;
            s.fetch_sub(1, Ordering::Relaxed);
            let _ = peer;
        });
    }
}

async fn terminal_session(stream: tokio::net::TcpStream, cfg: Arc<TerminalConfigure>, state: Arc<AppState>) {
    let ws = match tokio_tungstenite::accept_async(stream).await {
        Ok(w) => w,
        Err(e) => { state.logs.push("warn", format!("终端 WebSocket 握手失败: {e}")); return; }
    };
    let shell = if cfg.Shell.is_empty() { "/bin/sh".to_string() } else { cfg.Shell.clone() };
    let mut child: Child = match Command::new("script")
        .args(["-q", "-c", &shell, "/dev/null"])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .spawn()
    {
        Ok(c) => c,
        Err(e) => { state.logs.push("error", format!("终端启动失败: {e}")); return; }
    };
    let mut stdin = child.stdin.take();
    let mut stdout = child.stdout.take();
    let (mut sink, mut source) = ws.split();
    let reader = tokio::spawn(async move {
        if let Some(mut out) = stdout.take() {
            let mut b = vec![0u8; 16384];
            loop {
                match out.read(&mut b).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        if sink.send(Message::Binary(b[..n].to_vec())).await.is_err() { break; }
                    }
                }
            }
            let _ = sink.send(Message::Close(None)).await;
        }
    });
    while let Some(msg) = source.next().await {
        match msg {
            Ok(Message::Binary(b)) => {
                // 只读模式：丢弃所有输入，只保留输出（此前 ReadOnlyMode 配置项完全没实现）
                if cfg.ReadOnlyMode { continue; }
                if let Some(s) = stdin.as_mut() { let _ = s.write_all(&b).await; }
            }
            Ok(Message::Text(t)) => {
                if cfg.ReadOnlyMode { continue; }
                if let Some(s) = stdin.as_mut() { let _ = s.write_all(t.as_bytes()).await; }
            }
            Ok(Message::Close(_)) => break,
            Err(_) => break,
            _ => {}
        }
    }
    reader.abort();
    drop(stdin);
    let _ = child.kill().await;
}
