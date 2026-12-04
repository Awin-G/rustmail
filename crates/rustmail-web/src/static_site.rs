//! 内嵌前端静态资源。
//!
//! `web/dist` 由 `build.rs` 复制到 `$OUT_DIR/frontend` 后经 `include_dir!` 编译进二进制，
//! 运行时不需要任何外部文件（`docs/architecture/web-api.md` §1.3）。
//!
//! - 真实文件：按扩展名给 Content-Type + 强缓存（`/assets/*` 带内容哈希 → immutable）；
//! - 未命中且路径不像静态文件（没有扩展名）：回落 `index.html`（hash 路由 SPA）；
//! - 未命中且像静态文件：404（避免把 JS 请求错误地回成 HTML）。

use axum::body::Body;
use axum::extract::Request;
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use include_dir::{Dir, include_dir};

static FRONTEND: Dir<'static> = include_dir!("$OUT_DIR/frontend");

const INDEX: &str = "index.html";

/// SPA fallback handler：`GET /`、`GET /assets/…`、`GET /unknown/route` 都走这里。
pub async fn serve(req: Request) -> Response {
    let path = req.uri().path();
    let relative = path.trim_start_matches('/');

    if relative == "api" || relative.starts_with("api/") {
        return json_not_found();
    }

    let served_path = if relative.is_empty() { INDEX } else { relative };
    if let Some(file) = FRONTEND.get_file(served_path) {
        return file_response(served_path, file.contents(), req.headers());
    }

    let looks_like_asset = relative.rsplit('/').next().is_some_and(|n| n.contains('.'));
    if looks_like_asset {
        return text_response(StatusCode::NOT_FOUND, "not found", "no-cache");
    }
    match FRONTEND.get_file(INDEX) {
        Some(index) => file_response(INDEX, index.contents(), req.headers()),
        None => text_response(
            StatusCode::SERVICE_UNAVAILABLE,
            "前端产物缺失：请先构建 web/dist",
            "no-cache",
        ),
    }
}

fn file_response(path: &str, bytes: &'static [u8], req_headers: &header::HeaderMap) -> Response {
    let etag = etag_for(path, bytes);
    if let Some(if_none_match) = req_headers
        .get(header::IF_NONE_MATCH)
        .and_then(|v| v.to_str().ok())
        && if_none_match.split(',').any(|v| v.trim() == etag)
    {
        return Response::builder()
            .status(StatusCode::NOT_MODIFIED)
            .header(header::ETAG, &etag)
            .body(Body::empty())
            .unwrap_or_else(|_| StatusCode::NOT_MODIFIED.into_response());
    }

    let cache_control = if path.starts_with("assets/") {
        "public, max-age=31536000, immutable"
    } else if path == INDEX {
        "no-cache"
    } else {
        "public, max-age=3600"
    };

    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, content_type(path))
        .header(header::CACHE_CONTROL, cache_control)
        .header(header::ETAG, etag)
        .body(Body::from(bytes))
        .unwrap_or_else(|_| {
            text_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "response error",
                "no-store",
            )
        })
}

fn text_response(status: StatusCode, text: &'static str, cache_control: &'static str) -> Response {
    Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, "text/plain; charset=utf-8")
        .header(header::CACHE_CONTROL, cache_control)
        .body(Body::from(text.as_bytes()))
        .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
}

fn json_not_found() -> Response {
    Response::builder()
        .status(StatusCode::NOT_FOUND)
        .header(header::CONTENT_TYPE, "application/json; charset=utf-8")
        .header(header::CACHE_CONTROL, "no-store")
        .body(Body::from(
            r#"{"code":"not_found","message":"接口不存在","request_id":"unknown"}"#.as_bytes(),
        ))
        .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
}

fn content_type(path: &str) -> HeaderValue {
    let ext = path.rsplit('.').next().unwrap_or_default();
    let mime = match ext {
        "html" | "htm" => "text/html; charset=utf-8",
        "js" | "mjs" => "text/javascript; charset=utf-8",
        "css" => "text/css; charset=utf-8",
        "svg" => "image/svg+xml",
        "png" => "image/png",
        "webp" => "image/webp",
        "jpg" | "jpeg" => "image/jpeg",
        "ico" => "image/x-icon",
        "json" => "application/json; charset=utf-8",
        "webmanifest" => "application/manifest+json",
        "woff2" => "font/woff2",
        "txt" | "map" => "text/plain; charset=utf-8",
        _ => "application/octet-stream",
    };
    HeaderValue::from_static(mime)
}

/// FNV-1a 64：配合构建产物哈希做 ETag，不需要额外依赖。
fn etag_for(path: &str, bytes: &[u8]) -> String {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for b in path.as_bytes().iter().chain(bytes.iter()) {
        hash ^= u64::from(*b);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    format!("\"{hash:016x}\"")
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::to_bytes;
    use axum::http::Request as HttpRequest;

    fn request(path: &str) -> Request {
        HttpRequest::builder()
            .uri(path)
            .body(Body::empty())
            .unwrap()
    }

    #[tokio::test]
    async fn serves_index_for_root_and_spa_routes() {
        for path in ["/", "/users", "/queue/123"] {
            let response = serve(request(path)).await;
            assert_eq!(response.status(), StatusCode::OK, "{path}");
            assert_eq!(
                response.headers().get(header::CONTENT_TYPE).unwrap(),
                "text/html; charset=utf-8"
            );
            let body = to_bytes(response.into_body(), 1024 * 1024).await.unwrap();
            assert!(String::from_utf8_lossy(&body).contains("<html"));
        }
    }

    #[tokio::test]
    async fn missing_asset_is_404_not_html() {
        let response = serve(request("/assets/does-not-exist.js")).await;
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn etag_revalidation() {
        let first = serve(request("/")).await;
        let etag = first
            .headers()
            .get(header::ETAG)
            .unwrap()
            .to_str()
            .unwrap()
            .to_string();
        let mut req = request("/");
        req.headers_mut()
            .insert(header::IF_NONE_MATCH, HeaderValue::from_str(&etag).unwrap());
        let second = serve(req).await;
        assert_eq!(second.status(), StatusCode::NOT_MODIFIED);
    }

    #[test]
    fn embedded_frontend_assets_resolve() {
        let index = FRONTEND.get_file(INDEX).expect("index.html 必须内嵌");
        let html = String::from_utf8_lossy(index.contents());
        let mut checked = 0usize;
        for token in html.split(['"', '\'']) {
            let path = token.trim_start_matches('/');
            if path.starts_with("assets/") {
                assert!(
                    FRONTEND.get_file(path).is_some(),
                    "index.html 引用了未内嵌的资源: {path}"
                );
                checked += 1;
            }
        }
        if FRONTEND.get_dir("assets").is_some() {
            assert!(
                checked > 0,
                "构建产物含 assets/，但 index.html 未引用任何资源"
            );
        }
    }

    #[test]
    fn content_types_by_extension() {
        assert_eq!(
            content_type("assets/a.js"),
            "text/javascript; charset=utf-8"
        );
        assert_eq!(content_type("favicon.svg"), "image/svg+xml");
        assert_eq!(content_type("index.html"), "text/html; charset=utf-8");
        assert_eq!(content_type("unknown.bin"), "application/octet-stream");
    }

    #[test]
    fn etag_changes_with_content() {
        assert_ne!(etag_for("a.js", b"one"), etag_for("a.js", b"two"));
        assert_eq!(etag_for("a.js", b"one"), etag_for("a.js", b"one"));
        assert!(etag_for("a.js", b"one").starts_with('"'));
    }
}
