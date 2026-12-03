//! MTA-STS 策略文件的发布（写盘）与记录建议。
//!
//! 只做"生成 + 原子写盘"；HTTPS 服务由 nginx 提供（ADR-0001 边界），
//! 记录发布由部署者写入 DNS（`docs/architecture/mta-sts.md`）。

use std::path::Path;

use anyhow::Context;

use rustmail_mailauth::mta_sts::{MtaStsConfig, MtaStsSettings};

/// 生成的策略信息（供日志/审计/运维展示）。
#[derive(Debug, Clone)]
pub struct PublishedPolicy {
    /// 策略文本（写入文件的内容；供测试与运维诊断读取）。
    #[allow(dead_code)]
    pub text: String,
    /// policy id（`_mta-sts` TXT 的 `id=`）。
    pub id: String,
    /// 实际写入的路径。
    pub path: std::path::PathBuf,
}

/// 按配置生成策略并原子写入 `path`。
///
/// 返回 `Ok(None)` 表示配置未启用（不生成、不写盘）。
/// 原子性：同目录写 `*.tmp` → fsync → rename → fsync(目录)，避免 nginx 读到半截文件。
pub fn publish(config: &MtaStsConfig, path: &Path) -> anyhow::Result<Option<PublishedPolicy>> {
    let settings = MtaStsSettings::from_config(config)
        .map_err(|e| anyhow::anyhow!("MTA-STS 配置无效: {e}"))?;
    let Some(publication) = settings.publication() else {
        return Ok(None);
    };

    let text = publication.text.clone();
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("创建 MTA-STS 目录失败: {}", parent.display()))?;
    }
    let tmp = path.with_extension("tmp");
    {
        use std::io::Write as _;
        let mut f = std::fs::File::create(&tmp)
            .with_context(|| format!("写入 MTA-STS 临时文件失败: {}", tmp.display()))?;
        f.write_all(text.as_bytes())?;
        f.sync_all()?;
    }
    std::fs::rename(&tmp, path)
        .with_context(|| format!("替换 MTA-STS 策略文件失败: {}", path.display()))?;
    if let Some(parent) = path.parent()
        && let Ok(dir) = std::fs::File::open(parent)
    {
        let _ = dir.sync_all();
    }

    Ok(Some(PublishedPolicy {
        text,
        id: publication.id,
        path: path.to_path_buf(),
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config() -> MtaStsConfig {
        MtaStsConfig {
            enabled: true,
            mode: "testing".to_string(),
            max_age: 86400,
            rua: None,
            mx: vec!["mail.example.com".to_string()],
        }
    }

    #[test]
    fn writes_policy_atomically_and_id_is_stable() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("mta-sts/mta-sts.txt");
        let first = publish(&config(), &path).unwrap().expect("应生成策略");
        assert!(path.exists());
        assert!(first.text.starts_with("version: STSv1\r\n"));
        assert_eq!(first.id.len(), 32);

        // 内容不变 → id 不变
        let second = publish(&config(), &path).unwrap().unwrap();
        assert_eq!(first.id, second.id);
        assert_eq!(std::fs::read_to_string(&path).unwrap(), first.text);
        // 没有残留 tmp
        assert!(!path.with_extension("tmp").exists());
    }

    #[test]
    fn disabled_returns_none_and_writes_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("mta-sts.txt");
        let mut cfg = config();
        cfg.enabled = false;
        assert!(publish(&cfg, &path).unwrap().is_none());
        assert!(!path.exists());
    }

    #[test]
    fn invalid_config_is_error() {
        let dir = tempfile::tempdir().unwrap();
        let mut cfg = config();
        cfg.mode = "bogus".to_string();
        assert!(publish(&cfg, &dir.path().join("x.txt")).is_err());
    }
}
