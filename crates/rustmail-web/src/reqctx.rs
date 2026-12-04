//! 每请求上下文：request id 与客户端 IP。
//!
//! - **request id**：优先复用入口 `X-Request-Id`（只接受 `[A-Za-z0-9._-]{1,64}`），
//!   否则生成 16 位十六进制。错误响应的 `request_id` 与响应头 `X-Request-Id` 一致，
//!   便于从审计日志/结构化日志反查（`docs/architecture/web-api.md` §2）。
//! - **客户端 IP**：管理 API 只绑回环（`docs/architecture/security.md` §1），公网流量经
//!   nginx 反代进来，真实地址在 `X-Forwarded-For`。只在**对端是回环**时才信任该头，
//!   避免管理 API 被直连时伪造限速键。

use std::net::{IpAddr, SocketAddr};

use axum::extract::{ConnectInfo, FromRequestParts, Request};
use axum::http::request::Parts;
use axum::http::{HeaderMap, HeaderValue, Method, header};
use axum::middleware::Next;
use axum::response::Response;

const REQUEST_ID_HEADER: &str = "x-request-id";

tokio::task_local! {
    static REQUEST_ID: String;
}

/// 当前请求 id；不在请求作用域内时返回 `"unknown"`（例如单测直接调 handler）。
pub fn current_request_id() -> String {
    REQUEST_ID
        .try_with(Clone::clone)
        .unwrap_or_else(|_| "unknown".to_string())
}

/// 客户端地址（可能缺失：单测 / 非 TCP 传输）。
#[derive(Debug, Clone, Copy)]
pub struct ClientIp(pub Option<IpAddr>);

impl ClientIp {
    /// 是否来自回环（`/metrics` 只允许本机，见 web-api.md §6.9）。
    pub fn is_loopback(&self) -> bool {
        self.0.is_some_and(|ip| ip.is_loopback())
    }

    /// 限速键用的文本形式。
    pub fn as_key(self) -> String {
        match self.0 {
            Some(ip) => ip.to_string(),
            None => "unknown".to_string(),
        }
    }
}

impl<S> FromRequestParts<S> for ClientIp
where
    S: Send + Sync,
{
    type Rejection = std::convert::Infallible;

    async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self, Self::Rejection> {
        Ok(parts
            .extensions
            .get::<ClientIp>()
            .copied()
            .unwrap_or(ClientIp(None)))
    }
}

/// 最外层中间件：注入 request id（任务局部 + 响应头）与 [`ClientIp`]。
pub async fn attach(mut req: Request, next: Next) -> Response {
    let id = request_id_from(req.headers()).unwrap_or_else(generate_request_id);
    let peer = req
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|ci| ci.0)
        .or_else(|| req.extensions().get::<SocketAddr>().copied());
    // 允许上层（测试 / 未来非 TCP 传输）预先注入 ClientIp；没有才按 peer + XFF 推导。
    let ip = match req.extensions().get::<ClientIp>().copied() {
        Some(ClientIp(Some(preset))) => Some(preset),
        _ => client_ip(peer, req.headers()),
    };
    req.extensions_mut().insert(ClientIp(ip));
    req.extensions_mut().insert(RequestId(id.clone()));

    let mut response = REQUEST_ID.scope(id.clone(), next.run(req)).await;
    if let Ok(value) = HeaderValue::from_str(&id) {
        response.headers_mut().insert(REQUEST_ID_HEADER, value);
    }
    response
}

/// 请求 id（供 extractor 使用）。
#[derive(Debug, Clone)]
pub struct RequestId(pub String);

fn request_id_from(headers: &HeaderMap) -> Option<String> {
    let raw = headers.get(REQUEST_ID_HEADER)?.to_str().ok()?;
    if raw.is_empty() || raw.len() > 64 {
        return None;
    }
    if !raw
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return None;
    }
    Some(raw.to_string())
}

fn generate_request_id() -> String {
    crate::util::random_hex(8).unwrap_or_else(|| format!("{:x}", crate::timefmt::now_unix()))
}

fn client_ip(peer: Option<SocketAddr>, headers: &HeaderMap) -> Option<IpAddr> {
    let peer_ip = peer.map(|p| p.ip());
    if peer_ip.is_some_and(|ip| ip.is_loopback())
        && let Some(forwarded) = headers.get("x-forwarded-for").and_then(|v| v.to_str().ok())
        && let Some(first) = forwarded.split(',').next()
        && let Ok(ip) = first.trim().parse::<IpAddr>()
    {
        return Some(ip);
    }
    peer_ip
}

/// 判断请求方法是否改变状态（需要 CSRF 校验）。
pub fn is_state_changing(method: &Method) -> bool {
    !matches!(*method, Method::GET | Method::HEAD | Method::OPTIONS)
}

/// 提取请求 id 响应头名（测试用）。
pub fn request_id_header() -> &'static str {
    REQUEST_ID_HEADER
}

/// 供测试直接构造携带 request id 的响应头（保持与 `attach` 一致）。
pub fn request_id_value(id: &str) -> Option<HeaderValue> {
    HeaderValue::from_str(id).ok()
}

/// 判断 `Sec-Fetch-Site` 是否安全（`none` 表示用户直接输入地址）。
pub fn fetch_site_is_safe(headers: &HeaderMap) -> bool {
    match headers.get("sec-fetch-site").and_then(|v| v.to_str().ok()) {
        None => true,
        Some(site) => matches!(site, "same-origin" | "none"),
    }
}

/// 校验 `Origin` 与 `Host` 同源（两者都存在时才校验）。
pub fn origin_matches_host(headers: &HeaderMap) -> bool {
    let Some(origin) = headers.get(header::ORIGIN).and_then(|v| v.to_str().ok()) else {
        return true;
    };
    let Some(host) = headers.get(header::HOST).and_then(|v| v.to_str().ok()) else {
        return true;
    };
    let origin_host = match origin.split_once("://") {
        Some((_scheme, rest)) => rest.split('/').next().unwrap_or(rest),
        None => origin,
    };
    origin_host.eq_ignore_ascii_case(host)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn headers(pairs: &[(&str, &str)]) -> HeaderMap {
        let mut h = HeaderMap::new();
        for (k, v) in pairs {
            h.insert(
                axum::http::HeaderName::from_bytes(k.as_bytes()).unwrap(),
                HeaderValue::from_str(v).unwrap(),
            );
        }
        h
    }

    #[test]
    fn accepts_clean_request_ids() {
        let h = headers(&[("x-request-id", "abc-123.X_y")]);
        assert_eq!(request_id_from(&h).as_deref(), Some("abc-123.X_y"));
    }

    #[test]
    fn rejects_hostile_request_ids() {
        for bad in ["", "bad id", "a/b", &"x".repeat(65)] {
            let h = headers(&[("x-request-id", bad)]);
            assert!(request_id_from(&h).is_none(), "{bad:?}");
        }
    }

    #[test]
    fn forwarded_for_only_trusted_from_loopback() {
        let h = headers(&[("x-forwarded-for", "203.0.113.9, 10.0.0.1")]);
        let loopback = SocketAddr::from(([127, 0, 0, 1], 1234));
        assert_eq!(
            client_ip(Some(loopback), &h),
            Some("203.0.113.9".parse().unwrap())
        );
        let public = SocketAddr::from(([198, 51, 100, 2], 1234));
        assert_eq!(
            client_ip(Some(public), &h),
            Some("198.51.100.2".parse().unwrap())
        );
        assert_eq!(client_ip(None, &h), None);
    }

    #[test]
    fn origin_must_match_host() {
        assert!(origin_matches_host(&headers(&[
            ("origin", "https://mail.example.com"),
            ("host", "mail.example.com"),
        ])));
        assert!(!origin_matches_host(&headers(&[
            ("origin", "https://evil.example"),
            ("host", "mail.example.com"),
        ])));
        assert!(origin_matches_host(&headers(&[])));
    }

    #[test]
    fn fetch_site_checks() {
        assert!(fetch_site_is_safe(&headers(&[])));
        assert!(fetch_site_is_safe(&headers(&[(
            "sec-fetch-site",
            "same-origin"
        )])));
        assert!(!fetch_site_is_safe(&headers(&[(
            "sec-fetch-site",
            "cross-site"
        )])));
    }
}
