//! 通用工具：阻塞桥接、分页、搜索与输入安全。

use std::time::{SystemTime, UNIX_EPOCH};

use rustmail_web::backend::{BackendError, Paging};

use crate::error::invalid;

/// 在 tokio 的阻塞线程池里执行 sync 代码（`AGENTS.md` §3：async 上下文禁止阻塞 IO）。
///
/// 闭包必须 `'static`：调用方在进入闭包前克隆 `Arc` / 复制值。
pub(crate) async fn blocking<T, F>(job: F) -> Result<T, BackendError>
where
    T: Send + 'static,
    F: FnOnce() -> Result<T, BackendError> + Send + 'static,
{
    match tokio::task::spawn_blocking(job).await {
        Ok(result) => result,
        Err(join) => Err(BackendError::Internal(format!("阻塞任务失败: {join}"))),
    }
}

/// 当前 Unix 秒（UTC）。
pub(crate) fn now_unix() -> i64 {
    match SystemTime::now().duration_since(UNIX_EPOCH) {
        Ok(d) => d.as_secs().min(i64::MAX as u64) as i64,
        Err(_) => 0,
    }
}

/// 归一化分页：`None` 表示一次返回全部（内部调用方语义）。
///
/// 返回 `(page, per_page, offset, limit)`。
pub(crate) fn resolve_paging(paging: Option<Paging>, total: u64) -> (u32, u32, usize, usize) {
    match paging {
        Some(p) => (p.page, p.per_page, p.offset(), p.limit()),
        None => {
            let per_page = total.min(u64::from(u32::MAX)).max(1) as u32;
            (1, per_page, 0, per_page as usize)
        }
    }
}

/// 内存分页：`items` 已排序且已过滤，返回当前页与过滤后总数。
#[cfg(test)]
pub(crate) fn paginate<T>(items: Vec<T>, paging: Option<Paging>) -> rustmail_web::backend::Page<T> {
    let total = items.len() as u64;
    let (page, per_page, offset, limit) = resolve_paging(paging, total);
    let page_items: Vec<T> = items.into_iter().skip(offset).take(limit).collect();
    rustmail_web::backend::Page::new(page_items, page, per_page, total)
}

/// 大小写无关子串匹配（搜索条件都来自管理员输入，不做正则）。
pub(crate) fn contains_ci(haystack: &str, needle: &str) -> bool {
    if needle.is_empty() {
        return true;
    }
    haystack.to_lowercase().contains(&needle.to_lowercase())
}

/// 校验来自 URL / 文件名的 ID，返回规范化的键。
///
/// 用途：别名 ID（= 地址，可能含 `*@`）、队列 ID（= 文件名主干）。
/// 拒绝路径穿越与路径分隔符（`AGENTS.md` §3「外部输入不可信」）：
/// 非空、≤320 字节、可见 ASCII、不含 `/` `\`、不以 `.` 开头、不含 `..`。
pub(crate) fn safe_key(raw: &str) -> Result<String, BackendError> {
    let key = raw.trim();
    if key.is_empty() {
        return Err(invalid("资源 id 不能为空"));
    }
    if key.len() > 320 {
        return Err(invalid("资源 id 过长"));
    }
    if !key.is_ascii() {
        return Err(invalid("资源 id 必须是可见 ASCII"));
    }
    if key
        .bytes()
        .any(|b| b < 0x21 || b == 0x7f || b == b'/' || b == b'\\')
    {
        return Err(invalid("资源 id 含非法字符"));
    }
    if key.starts_with('.') || key.contains("..") {
        return Err(invalid("资源 id 不能包含路径片段"));
    }
    Ok(key.to_string())
}

/// 截断字符串到 `max` 个字符（用于审计字段上限，防止单条记录无限膨胀）。
pub(crate) fn cap_chars(value: &str, max: usize) -> String {
    if value.chars().count() <= max {
        return value.to_string();
    }
    value.chars().take(max).collect()
}

/// 截断 `Option<String>`。
pub(crate) fn cap_opt(value: Option<String>, max: usize) -> Option<String> {
    value.map(|v| cap_chars(&v, max))
}

/// 由文件名主干推导队列 ID：仅接受 `safe_key` 通过的形态。
pub(crate) fn id_from_stem(stem: &str, suffix: &str) -> Option<String> {
    let id = stem.strip_suffix(suffix)?;
    safe_key(id).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn paging_none_returns_everything() {
        let page = paginate((0..3).collect::<Vec<_>>(), None);
        assert_eq!(page.total, 3);
        assert_eq!(page.items.len(), 3);
        assert_eq!((page.page, page.per_page), (1, 3));
    }

    #[test]
    fn paging_slices_and_clamps() {
        let items: Vec<u32> = (0..10).collect();
        let page = paginate(
            items,
            Some(Paging {
                page: 2,
                per_page: 3,
            }),
        );
        assert_eq!(page.items, vec![3, 4, 5]);
        assert_eq!(page.total, 10);
        let beyond = paginate(
            (0..2).collect::<Vec<u32>>(),
            Some(Paging {
                page: 9,
                per_page: 5,
            }),
        );
        assert!(beyond.items.is_empty());
        assert_eq!(beyond.total, 2);
    }

    #[test]
    fn search_is_case_insensitive() {
        assert!(contains_ci("Alice@Example.ORG", "alice"));
        assert!(contains_ci("alice", ""));
        assert!(!contains_ci("alice", "bob"));
    }

    #[test]
    fn safe_key_rejects_traversal() {
        assert_eq!(
            safe_key(" 20261202T003000Z-0001-a1b2 ").unwrap(),
            "20261202T003000Z-0001-a1b2"
        );
        assert_eq!(safe_key("*@example.org").unwrap(), "*@example.org");
        for bad in [
            "", "..", "../x", "a/b", "a\\b", ".hidden", "a..b", "存在", "a b",
        ] {
            assert!(safe_key(bad).is_err(), "{bad:?} 应被拒绝");
        }
    }

    #[test]
    fn cap_chars_is_multibyte_safe() {
        assert_eq!(cap_chars("中文测试", 2), "中文");
        assert_eq!(cap_chars("abc", 10), "abc");
        assert_eq!(cap_opt(Some("abcd".into()), 2).as_deref(), Some("ab"));
        assert_eq!(cap_opt(None, 2), None);
    }

    #[test]
    fn id_from_stem_requires_the_suffix() {
        assert_eq!(
            id_from_stem("abc-1.meta.json", ".meta.json").as_deref(),
            Some("abc-1")
        );
        assert_eq!(id_from_stem("abc.eml", ".meta.json"), None);
        assert_eq!(id_from_stem("../x.meta.json", ".meta.json"), None);
    }
}
