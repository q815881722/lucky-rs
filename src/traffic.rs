//! 每规则流量统计：热路径仅原子加，时序采样只在管理接口调用时发生（零热路径锁竞争）。
use dashmap::DashMap;
use once_cell::sync::Lazy;
use parking_lot::Mutex;
use serde_json::{json, Value};
use std::collections::VecDeque;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

const MAX_POINTS: usize = 60;

#[derive(Default)]
pub struct Stat {
    pub conns: AtomicU64,
    pub bytes_in: AtomicU64,
    pub bytes_out: AtomicU64,
    pub last: AtomicU64,
    hist: Mutex<VecDeque<(u64, u64, u64, u64)>>, // ts, cum_in, cum_out, conns
}

static MAP: Lazy<DashMap<String, Arc<Stat>>> = Lazy::new(DashMap::new);
static GLOBAL: Lazy<Stat> = Lazy::new(Stat::default);

fn ts() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs()
}
fn stamp() -> u64 { ts() }

fn entry(key: &str) -> Arc<Stat> {
    if let Some(r) = MAP.get(key) {
        return (*r).clone();
    }
    let s = Arc::new(Stat::default());
    MAP.insert(key.to_string(), s.clone());
    s
}

/// 每个已完成连接调用一次（累计字节）。
pub fn hit(key: &str, bytes_in: u64, bytes_out: u64) {
    if key.is_empty() { return; }
    let s = entry(key);
    s.bytes_in.fetch_add(bytes_in, Ordering::Relaxed);
    s.bytes_out.fetch_add(bytes_out, Ordering::Relaxed);
    s.last.store(stamp(), Ordering::Relaxed);
    GLOBAL.bytes_in.fetch_add(bytes_in, Ordering::Relaxed);
    GLOBAL.bytes_out.fetch_add(bytes_out, Ordering::Relaxed);
}

/// 每建立一个 TCP 连接调用一次。
pub fn conn(key: &str) {
    if key.is_empty() { return; }
    let s = entry(key);
    s.conns.fetch_add(1, Ordering::Relaxed);
    s.last.store(stamp(), Ordering::Relaxed);
    GLOBAL.conns.fetch_add(1, Ordering::Relaxed);
}

/// 单次 UDP 报文（收发各算一次）。
pub fn packet(key: &str, n: u64, outbound: bool) {
    if key.is_empty() { return; }
    let s = entry(key);
    if outbound { s.bytes_out.fetch_add(n, Ordering::Relaxed); }
    else { s.bytes_in.fetch_add(n, Ordering::Relaxed); }
    s.last.store(stamp(), Ordering::Relaxed);
}

fn push(h: &Mutex<VecDeque<(u64, u64, u64, u64)>>, point: (u64, u64, u64, u64)) {
    let mut d = h.lock();
    d.push_back(point);
    while d.len() > MAX_POINTS { d.pop_front(); }
}

pub fn snapshot() -> Value {
    let t = ts();
    let mut rules: Vec<Value> = Vec::new();
    for r in MAP.iter() {
        let s = r.value();
        let (bi, bo, cn) = (
            s.bytes_in.load(Ordering::Relaxed),
            s.bytes_out.load(Ordering::Relaxed),
            s.conns.load(Ordering::Relaxed),
        );
        push(&s.hist, (t, bi, bo, cn));
        let series: Vec<Value> = s.hist.lock().iter()
            .map(|&(x, a, b, c)| json!([x, a, b, c])).collect();
        rules.push(json!({
            "key":r.key().clone(),
            "conns":cn,"bytesIn":bi,"bytesOut":bo,
            "last":s.last.load(Ordering::Relaxed),"series":series
        }));
    }
    let (gbi, gbo, gcn) = (
        GLOBAL.bytes_in.load(Ordering::Relaxed),
        GLOBAL.bytes_out.load(Ordering::Relaxed),
        GLOBAL.conns.load(Ordering::Relaxed),
    );
    push(&GLOBAL.hist, (t, gbi, gbo, gcn));
    let series: Vec<Value> = GLOBAL.hist.lock().iter().map(|&(x, a, b, c)| json!([x, a, b, c])).collect();
    rules.sort_by(|a, b| b["bytesIn"].as_u64().unwrap_or(0).cmp(&a["bytesIn"].as_u64().unwrap_or(0)));
    json!({"ret":0,"ts":t,"total":{"conns":gcn,"bytesIn":gbi,"bytesOut":gbo},"series":series,"rules":rules})
}

pub fn reset() {
    MAP.clear();
    GLOBAL.bytes_in.store(0, Ordering::Relaxed);
    GLOBAL.bytes_out.store(0, Ordering::Relaxed);
    GLOBAL.conns.store(0, Ordering::Relaxed);
    GLOBAL.hist.lock().clear();
}
