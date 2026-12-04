//! 全局安全响应头。
//!
//! CSP 严格到"无 inline script / 无外部源"（`docs/architecture/security.md` §4）：
//! 前端构建产物全部是 `'self'` 下的静态文件，图表用 SVG 而非 eval 型图表库。
//!
//! 唯一的例外是 `style-src-attr 'unsafe-inline'`：Svelte 会把模板里的静态
//! `style="…"` 编译进 HTML 模板，浏览器按内联样式属性解析，必须放行属性级样式；
//! `<style>` 标签仍受 `style-src 'self'` 限制，脚本仍完全禁止内联。
//! 若未来要收紧到零 `unsafe-inline`，需把全部静态样式改成 class 或 CSS 变量。

use axum::extract::Request;
use axum::http::{HeaderName, HeaderValue, header};
use axum::middleware::Next;
use axum::response::Response;

/// 内容安全策略（生产唯一版本）。
pub const CSP: &str = "default-src 'self'; \
     script-src 'self'; \
     style-src 'self'; \
     style-src-attr 'unsafe-inline'; \
     img-src 'self' data:; \
     font-src 'self'; \
     connect-src 'self'; \
     form-action 'self'; \
     frame-ancestors 'none'; \
     base-uri 'none'; \
     object-src 'none'";

const X_CONTENT_TYPE_OPTIONS: HeaderName = header::X_CONTENT_TYPE_OPTIONS;
const X_FRAME_OPTIONS: HeaderName = header::X_FRAME_OPTIONS;
const REFERRER_POLICY: HeaderName = header::REFERRER_POLICY;
const STRICT_TRANSPORT_SECURITY: HeaderName = header::STRICT_TRANSPORT_SECURITY;
const CONTENT_SECURITY_POLICY: HeaderName = header::CONTENT_SECURITY_POLICY;

/// 给响应补齐安全头。已存在的头不覆盖（静态资源可自行设置缓存策略）。
pub async fn security_headers(hsts: bool, req: Request, next: Next) -> Response {
    let path = req.uri().path().to_string();
    let is_api = path == "/metrics" || path.starts_with("/api/");
    let mut response = next.run(req).await;
    let headers = response.headers_mut();

    put(headers, CONTENT_SECURITY_POLICY, CSP);
    put(headers, X_CONTENT_TYPE_OPTIONS, "nosniff");
    put(headers, X_FRAME_OPTIONS, "DENY");
    put(headers, REFERRER_POLICY, "no-referrer");
    put_static(headers, "cross-origin-opener-policy", "same-origin");
    put_static(headers, "cross-origin-resource-policy", "same-origin");
    put_static(
        headers,
        "permissions-policy",
        "geolocation=(), camera=(), microphone=(), payment=(), usb=()",
    );
    if hsts {
        put(
            headers,
            STRICT_TRANSPORT_SECURITY,
            "max-age=31536000; includeSubDomains",
        );
    }
    if is_api {
        put(headers, header::CACHE_CONTROL, "no-store");
    }
    response
}

fn put(headers: &mut axum::http::HeaderMap, name: HeaderName, value: &'static str) {
    headers
        .entry(name)
        .or_insert_with(|| HeaderValue::from_static(value));
}

fn put_static(headers: &mut axum::http::HeaderMap, name: &'static str, value: &'static str) {
    put(headers, HeaderName::from_static(name), value);
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::Router;
    use axum::body::Body;
    use axum::http::StatusCode;
    use axum::routing::get;
    use tower::ServiceExt;

    async fn app(hsts: bool) -> Router {
        Router::new()
            .route("/api/x", get(|| async { "ok" }))
            .route("/page", get(|| async { "html" }))
            .layer(axum::middleware::from_fn(move |req, next| {
                security_headers(hsts, req, next)
            }))
    }

    #[tokio::test]
    async fn headers_present_on_api_and_pages() {
        for path in ["/api/x", "/page"] {
            let response = app(true)
                .await
                .oneshot(Request::builder().uri(path).body(Body::empty()).unwrap())
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::OK);
            let headers = response.headers();
            let csp = headers
                .get(CONTENT_SECURITY_POLICY)
                .unwrap()
                .to_str()
                .unwrap();
            assert!(csp.contains("script-src 'self'"));
            assert!(csp.contains("style-src 'self'"));
            assert!(csp.contains("style-src-attr 'unsafe-inline'"));
            let script_directive = csp
                .split(';')
                .map(str::trim)
                .find(|part| part.starts_with("script-src"))
                .expect("必须有 script-src");
            assert!(
                !script_directive.contains("unsafe-inline"),
                "脚本绝不放开 inline: {script_directive}"
            );
            assert_eq!(headers.get(X_CONTENT_TYPE_OPTIONS).unwrap(), "nosniff");
            assert_eq!(headers.get(X_FRAME_OPTIONS).unwrap(), "DENY");
            assert_eq!(headers.get(REFERRER_POLICY).unwrap(), "no-referrer");
            assert_eq!(
                headers.get(STRICT_TRANSPORT_SECURITY).unwrap(),
                "max-age=31536000; includeSubDomains"
            );
        }
    }

    #[tokio::test]
    async fn api_is_no_store_and_hsts_can_be_disabled() {
        let response = app(false)
            .await
            .oneshot(
                Request::builder()
                    .uri("/api/x")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            response.headers().get(header::CACHE_CONTROL).unwrap(),
            "no-store"
        );
        assert!(response.headers().get(STRICT_TRANSPORT_SECURITY).is_none());
    }
}
