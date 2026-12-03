//! URL 重写 / Header 改写 / 重定向规则，作用于反向代理路由之前。
use crate::extra_config::RewriteRule;
use dashmap::DashMap;
use once_cell::sync::Lazy;
use regex::Regex;

/// 反向代理热路径上，正则以「规则内容」为键缓存，避免每次请求重新编译。
static CACHE: Lazy<DashMap<String, Option<Regex>>> = Lazy::new(DashMap::new);

fn cached(pattern: &str) -> Option<Regex> {
    if let Some(v) = CACHE.get(pattern) {
        return v.clone();
    }
    let c = Regex::new(pattern).ok();
    if CACHE.len() < 512 {
        CACHE.insert(pattern.to_string(), c.clone());
    }
    c
}

/// 返回 (重写后的 path, 可选重定向(code,location), 附加请求头)。
pub fn apply(
    rules: &[RewriteRule],
    rule_key: &str,
    path: &str,
) -> (String, Option<(u16, String)>, Vec<(String, String)>) {
    if rules.is_empty() {
        return (path.to_string(), None, Vec::new());
    }
    let mut current = path.to_string();
    let mut redirect = None;
    let mut headers = Vec::new();
    for r in rules.iter().filter(|r| r.Enable && (r.RuleKey.is_empty() || r.RuleKey == rule_key)) {
        let re = match cached(&r.Match) {
            Some(v) => v,
            None => continue,
        };
        match r.Target.as_str() {
            "url" | "path" | "" => {
                if !re.is_match(&current) { continue; }
                let rep = re.replace_all(&current, r.Replacement.as_str()).to_string();
                match r.Flag.as_str() {
                    "redirect" => {
                        redirect = Some((if r.RedirectCode == 0 { 302 } else { r.RedirectCode }, rep.clone()));
                        current = rep;
                    }
                    "break" => { current = rep; break; }
                    _ => current = rep,
                }
            }
            "host" => {
                let rep = re.replace_all(&current, r.Replacement.as_str()).to_string();
                headers.push(("host".to_string(), rep));
            }
            "header" => {
                let name = if r.HeaderName.is_empty() { "X-Rewrite".to_string() } else { r.HeaderName.clone() };
                let rep = re.replace_all(&current, r.Replacement.as_str()).to_string();
                headers.push((name, rep));
            }
            _ => {}
        }
    }
    (current, redirect, headers)
}
