//! 管理面板会话：内存存储 + 过期 + 登录限速。
//!
//! 设计（`docs/architecture/security.md` §2、`docs/architecture/web-api.md` §1）：
//! - 会话只存内存，**不落盘**（进程重启后全部失效，用户重新登录）；
//! - Cookie 为 `HttpOnly; SameSite=Strict; Path=/`，生产经 TLS 反代时加 `Secure`；
//! - 会话同时携带独立的 CSRF token，改变状态的方法必须回传 `X-CSRF-Token`；
//! - 会话数有硬上限（默认 1024），满了先清过期、再淘汰最久未用，绝不无界增长；
//! - 登录失败按 `(用户名, 客户端 IP)` 计数：默认 5 次/10 分钟 → 锁 15 分钟。

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use crate::util::{ct_eq, random_hex};

/// 默认会话 Cookie 名。
pub const COOKIE_NAME: &str = "rustmail_session";

/// 令牌随机字节数（hex 后 64 字符）。
const TOKEN_BYTES: usize = 32;

#[derive(Debug, Clone)]
struct SessionEntry {
    user_id: String,
    username: String,
    csrf: String,
    last_seen: Instant,
}

/// 会话存储（线程安全，容量有界）。
#[derive(Debug)]
pub struct SessionStore {
    ttl: Duration,
    max_sessions: usize,
    inner: Mutex<HashMap<String, SessionEntry>>,
}

/// 新建会话的结果：返回给 handler 用来写 Cookie 与响应体。
#[derive(Debug, Clone)]
pub struct NewSession {
    pub token: String,
    pub csrf: String,
    pub expires_in_secs: u64,
}

/// 已验证的会话视图。
#[derive(Debug, Clone)]
pub struct SessionView {
    pub user_id: String,
    pub username: String,
    pub csrf: String,
    pub token: String,
}

impl SessionStore {
    pub fn new(ttl: Duration, max_sessions: usize) -> Self {
        Self {
            ttl,
            max_sessions: max_sessions.max(1),
            inner: Mutex::new(HashMap::new()),
        }
    }

    /// 创建会话。RNG 不可用时返回 `None`（调用方转 500，绝不退化弱随机）。
    pub fn create(&self, user_id: &str, username: &str) -> Option<NewSession> {
        let token = random_hex(TOKEN_BYTES)?;
        let csrf = random_hex(TOKEN_BYTES)?;
        let now = Instant::now();
        let mut sessions = self.lock();
        purge(&mut sessions, self.ttl, now);
        if sessions.len() >= self.max_sessions
            && let Some(victim) = sessions
                .iter()
                .min_by_key(|(_, s)| s.last_seen)
                .map(|(k, _)| k.clone())
        {
            sessions.remove(&victim);
        }
        sessions.insert(
            token.clone(),
            SessionEntry {
                user_id: user_id.to_string(),
                username: username.to_string(),
                csrf: csrf.clone(),
                last_seen: now,
            },
        );
        Some(NewSession {
            token,
            csrf,
            expires_in_secs: self.ttl.as_secs(),
        })
    }

    /// 读取并续期（滑动过期）；过期/不存在返回 `None`。
    pub fn get(&self, token: &str) -> Option<SessionView> {
        let now = Instant::now();
        let mut sessions = self.lock();
        let entry = sessions.get_mut(token)?;
        if now.duration_since(entry.last_seen) >= self.ttl {
            sessions.remove(token);
            return None;
        }
        entry.last_seen = now;
        Some(SessionView {
            user_id: entry.user_id.clone(),
            username: entry.username.clone(),
            csrf: entry.csrf.clone(),
            token: token.to_string(),
        })
    }

    pub fn remove(&self, token: &str) {
        self.lock().remove(token);
    }

    /// 用户改密/被删除后撤销其全部会话，返回撤销数量。
    pub fn revoke_user(&self, user_id: &str) -> usize {
        let mut sessions = self.lock();
        let before = sessions.len();
        sessions.retain(|_, s| s.user_id != user_id);
        before - sessions.len()
    }

    /// 撤销该用户**除当前会话以外**的会话（自助改密：改完自己不掉线，其它客户端失效），
    /// 返回撤销数量。
    pub fn revoke_user_except(&self, user_id: &str, keep_token: &str) -> usize {
        let mut sessions = self.lock();
        let before = sessions.len();
        sessions.retain(|token, s| s.user_id != user_id || token == keep_token);
        before - sessions.len()
    }

    /// 校验 CSRF token（常量时间比较）。
    pub fn verify_csrf(&self, token: &str, presented: &str) -> bool {
        match self.get(token) {
            Some(view) => ct_eq(&view.csrf, presented),
            None => false,
        }
    }

    pub fn len(&self) -> usize {
        self.lock().len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn ttl(&self) -> Duration {
        self.ttl
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<String, SessionEntry>> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }
}

fn purge(sessions: &mut HashMap<String, SessionEntry>, ttl: Duration, now: Instant) {
    if sessions.is_empty() {
        return;
    }
    sessions.retain(|_, s| now.duration_since(s.last_seen) < ttl);
}

/// 登录限速器：`(用户名, IP)` → 失败计数窗口 → 锁定截止。
#[derive(Debug)]
pub struct LoginLimiter {
    max_failures: u32,
    window: Duration,
    lockout: Duration,
    max_keys: usize,
    inner: Mutex<HashMap<String, Attempt>>,
}

#[derive(Debug, Clone, Copy)]
struct Attempt {
    failures: u32,
    window_start: Instant,
    locked_until: Option<Instant>,
}

/// 限速检查结果。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LoginGate {
    Allow,
    /// 已锁定，剩余秒数（向上取整，至少 1）。
    Blocked {
        retry_after_secs: u64,
    },
}

impl LoginLimiter {
    pub fn new(max_failures: u32, window: Duration, lockout: Duration) -> Self {
        Self {
            max_failures: max_failures.max(1),
            window,
            lockout,
            max_keys: 4096,
            inner: Mutex::new(HashMap::new()),
        }
    }

    pub fn check(&self, key: &str) -> LoginGate {
        let now = Instant::now();
        let mut map = self.lock();
        if let Some(attempt) = map.get(key) {
            if let Some(until) = attempt.locked_until
                && now < until
            {
                return LoginGate::Blocked {
                    retry_after_secs: until.duration_since(now).as_secs().max(1),
                };
            }
            if now.duration_since(attempt.window_start) < self.window {
                return LoginGate::Allow;
            }
        }
        map.clear_stale(now, self.window, self.lockout);
        LoginGate::Allow
    }

    /// 记录一次失败；达到阈值则开始锁定。
    pub fn record_failure(&self, key: &str) {
        let now = Instant::now();
        let mut map = self.lock();
        if map.len() >= self.max_keys {
            map.clear_stale(now, self.window, self.lockout);
            if map.len() >= self.max_keys
                && let Some(victim) = map
                    .iter()
                    .min_by_key(|(_, a)| a.window_start)
                    .map(|(k, _)| k.clone())
            {
                map.remove(&victim);
            }
        }
        let entry = map.entry(key.to_string()).or_insert(Attempt {
            failures: 0,
            window_start: now,
            locked_until: None,
        });
        if now.duration_since(entry.window_start) >= self.window {
            entry.failures = 0;
            entry.window_start = now;
            entry.locked_until = None;
        }
        entry.failures = entry.failures.saturating_add(1);
        if entry.failures >= self.max_failures {
            entry.locked_until = Some(now + self.lockout);
        }
    }

    /// 登录成功：清掉该键的计数。
    pub fn record_success(&self, key: &str) {
        self.lock().remove(key);
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<String, Attempt>> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }
}

trait ClearStale {
    fn clear_stale(&mut self, now: Instant, window: Duration, lockout: Duration);
}

impl ClearStale for HashMap<String, Attempt> {
    fn clear_stale(&mut self, now: Instant, window: Duration, lockout: Duration) {
        self.retain(|_, a| {
            if let Some(until) = a.locked_until {
                now < until + lockout.max(Duration::from_secs(1))
            } else {
                now.duration_since(a.window_start) < window
            }
        });
    }
}

/// 解析 `Cookie` 头里的指定名字（返回值不做 URL 解码：token 是 hex）。
pub fn cookie_value(cookie_header: &str, name: &str) -> Option<String> {
    cookie_header.split(';').find_map(|pair| {
        let (k, v) = pair.split_once('=')?;
        if k.trim() == name {
            Some(v.trim().to_string())
        } else {
            None
        }
    })
}

/// 构造会话 Cookie（`Max-Age` 为 0 时表示清除）。
pub fn session_cookie(name: &str, token: &str, max_age_secs: u64, secure: bool) -> String {
    let mut cookie =
        format!("{name}={token}; Path=/; HttpOnly; SameSite=Strict; Max-Age={max_age_secs}");
    if secure {
        cookie.push_str("; Secure");
    }
    cookie
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn session_lifecycle() {
        let store = SessionStore::new(Duration::from_secs(60), 8);
        let created = store.create("u_1", "admin").unwrap();
        assert_eq!(created.token.len(), 64);
        assert_eq!(created.csrf.len(), 64);
        assert_ne!(created.token, created.csrf);

        let view = store.get(&created.token).unwrap();
        assert_eq!(view.user_id, "u_1");
        assert_eq!(view.username, "admin");
        assert!(store.verify_csrf(&created.token, &created.csrf));
        assert!(!store.verify_csrf(&created.token, "deadbeef"));

        store.remove(&created.token);
        assert!(store.get(&created.token).is_none());
    }

    #[test]
    fn sessions_expire() {
        let store = SessionStore::new(Duration::from_millis(20), 8);
        let created = store.create("u_1", "admin").unwrap();
        std::thread::sleep(Duration::from_millis(40));
        assert!(store.get(&created.token).is_none());
    }

    #[test]
    fn revoke_user_sessions() {
        let store = SessionStore::new(Duration::from_secs(60), 8);
        let a = store.create("u_1", "a").unwrap();
        let b = store.create("u_1", "a").unwrap();
        let c = store.create("u_2", "b").unwrap();
        assert_eq!(store.revoke_user("u_1"), 2);
        assert!(store.get(&a.token).is_none());
        assert!(store.get(&b.token).is_none());
        assert!(store.get(&c.token).is_some());
    }

    #[test]
    fn session_capacity_is_bounded() {
        let store = SessionStore::new(Duration::from_secs(60), 2);
        let first = store.create("u_1", "a").unwrap();
        std::thread::sleep(Duration::from_millis(2));
        store.create("u_2", "b").unwrap();
        std::thread::sleep(Duration::from_millis(2));
        store.create("u_3", "c").unwrap();
        assert_eq!(store.len(), 2);
        assert!(store.get(&first.token).is_none(), "最久未用的会话应被淘汰");
    }

    #[test]
    fn limiter_locks_after_threshold() {
        let limiter = LoginLimiter::new(2, Duration::from_secs(10), Duration::from_secs(5));
        let key = "admin|127.0.0.1";
        assert_eq!(limiter.check(key), LoginGate::Allow);
        limiter.record_failure(key);
        assert_eq!(limiter.check(key), LoginGate::Allow);
        limiter.record_failure(key);
        match limiter.check(key) {
            LoginGate::Blocked { retry_after_secs } => assert!((4..=5).contains(&retry_after_secs)),
            LoginGate::Allow => panic!("阈值后应锁定"),
        }
        limiter.record_success(key);
        assert_eq!(limiter.check(key), LoginGate::Allow);
    }

    #[test]
    fn cookie_parsing() {
        let header = "a=1; rustmail_session=deadbeef; b=2";
        assert_eq!(
            cookie_value(header, COOKIE_NAME).as_deref(),
            Some("deadbeef")
        );
        assert_eq!(cookie_value(header, "missing"), None);
        assert_eq!(cookie_value("RUSTMAIL_SESSION=x", COOKIE_NAME), None);
    }

    #[test]
    fn cookie_attributes() {
        let secure = session_cookie(COOKIE_NAME, "tok", 3600, true);
        assert!(secure.contains("HttpOnly"));
        assert!(secure.contains("SameSite=Strict"));
        assert!(secure.contains("Secure"));
        assert!(secure.contains("Max-Age=3600"));
        let plain = session_cookie(COOKIE_NAME, "tok", 0, false);
        assert!(!plain.contains("Secure"));
        assert!(plain.contains("Max-Age=0"));
    }
}
