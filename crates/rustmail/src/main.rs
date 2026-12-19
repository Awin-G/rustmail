#![forbid(unsafe_code)]

//! rustmail 二进制入口：配置加载、日志与指标初始化、账号库与存储装配、
//! SMTP / IMAP / POP3 / 管理 API 监听器的启动，以及信号处理与优雅退出。
//!
//! 单进程、非 root 运行（仅需 `CAP_NET_BIND_SERVICE`）。各协议与存储实现分别位于对应的
//! `rustmail-*` crate，本文件只负责依赖装配与进程生命周期，不实现协议逻辑。

use std::path::PathBuf;

/// 全局分配器：mimalloc 归还内存及时、单 arena 设计，避免 glibc 每线程 arena 保留
/// 已释放的 argon2 工作集（实测 50 并发 IMAP 连接 RSS 171MB → 见下）。
#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

mod app;
#[cfg(test)]
mod deploy_tests;
#[allow(dead_code)] // 计数器与 /metrics 端点由服务接入
mod metrics;
mod mtasts;
mod tls;

use anyhow::Context;

/// 命令行参数（不引第三方解析库，保持依赖最小）。
struct Args {
    config: PathBuf,
    check_config: bool,
    check_paths: bool,
}

fn parse_args() -> anyhow::Result<Option<Args>> {
    let mut config = PathBuf::from("/etc/rustmail/config.toml");
    let mut check_config = false;
    let mut check_paths = false;
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "-V" | "--version" => {
                println!("rustmail {}", env!("CARGO_PKG_VERSION"));
                return Ok(None);
            }
            "-h" | "--help" => {
                println!(
                    "rustmail {}\n\n用法:\n  rustmail [--config <路径>] [--check-config] [--check-paths]\n  \
                     rustmail user <add|passwd|delete|list|import|repair-mailboxes|login-name> [参数] [--config <路径>]\n  \
                     rustmail alias <add|catchall|remove|list> [参数] [--config <路径>]\n\n\
                     选项:\n  -c, --config <路径>   配置文件（默认 /etc/rustmail/config.toml）\n      \
                     --check-config    只校验配置结构与数值边界后退出\n      \
                     --check-paths     额外校验证书/密钥文件是否存在\n  \
                     -V, --version         显示版本\n  -h, --help            显示帮助\n\n\
                     账号运维:\n  \
                     user repair-mailboxes [--user <用户名>]\n      \
                     幂等补建默认邮箱（Sent/Drafts/Trash/Junk/Archive），\n      \
                     用于导入账号；已存在的邮箱不改动（缺 SPECIAL-USE 时只补属性）\n\
                     附加登录名:\n  \
                     user login-name <list|add|remove> <主名> [新名]\n      \
                     主名（users.username）不可改不可删；新增名可增可删，\n      \
                     认证到主名、投递到主名 INBOX；上限 [auth] max_login_names（默认 2，含主名）",
                    env!("CARGO_PKG_VERSION")
                );
                return Ok(None);
            }
            "-c" | "--config" => {
                config = PathBuf::from(args.next().context("--config 需要一个路径参数")?);
            }
            "--check-config" => check_config = true,
            "--check-paths" => check_paths = true,
            other => anyhow::bail!("未知参数: {other}（--help 查看用法）"),
        }
    }
    Ok(Some(Args {
        config,
        check_config,
        check_paths,
    }))
}

fn main() -> anyhow::Result<()> {
    // 限制 blocking 线程池：每个线程都会拖一个 glibc arena（argon2 8-19MiB 工作集），
    // 默认上限 512 会让并发登录把 RSS 顶到几百 MB（实测 50 连接 171MB → 48MB）。
    //
    // 安全审计 A-1：16 个 blocking 线程 × 19 MiB 已超过生产 `MemoryMax=200M`，
    // 降到 8 —— 同时最多 8 个阻塞线程，其中认证槽位有界（协议 2 + 面板 2 = 4），
    // 其余留给 maildir / SQLite / 投递；超出的认证请求在闸门里**排队**（5 s 超时），
    // 而不是继续堆线程把 cgroup 打爆。
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .max_blocking_threads(8)
        .enable_all()
        .build()
        .context("创建 tokio 运行时失败")?;
    runtime.block_on(async_main())
}

async fn async_main() -> anyhow::Result<()> {
    if maybe_handle_user_cmd()? {
        return Ok(());
    }
    let Some(args) = parse_args()? else {
        return Ok(());
    };

    let filter = std::env::var("RUSTMAIL_LOG").unwrap_or_else(|_| "info".to_string());
    rustmail_core::init_logging(true, &filter).map_err(|e| anyhow::anyhow!(e))?;

    let cfg = rustmail_core::Config::load(&args.config)
        .with_context(|| format!("加载配置失败: {}", args.config.display()))?;

    if args.check_paths {
        cfg.verify_paths().map_err(|e| anyhow::anyhow!(e))?;
    }

    if args.check_config {
        tracing::info!(
            hostname = %cfg.server.hostname,
            domains = ?cfg.server.domains,
            soft_limit_mib = cfg.memory.soft_limit_mib,
            hard_limit_mib = cfg.memory.hard_limit_mib,
            "配置校验通过"
        );
        println!(
            "配置有效: hostname={} domains={:?} 内存上限={}MiB",
            cfg.server.hostname, cfg.server.domains, cfg.memory.hard_limit_mib
        );
        return Ok(());
    }

    run(cfg).await
}

/// `rustmail user add|list` 子命令（账号运维入口）。
fn maybe_handle_user_cmd() -> anyhow::Result<bool> {
    let mut it = std::env::args().skip(1);
    let Some(first) = it.next() else {
        return Ok(false);
    };
    if first != "user" && first != "alias" {
        return Ok(false);
    }
    // `alias add/list` 直接作为一级子命令；`user add/passwd/delete/list/import/repair-mailboxes` 走 user 分支
    let sub = if first == "alias" {
        "alias".to_string()
    } else {
        it.next().context(
            "用法: rustmail user <add|passwd|delete|list|import|repair-mailboxes|login-name> [参数] [--config <路径>]",
        )?
    };
    let mut rest: Vec<String> = it.collect();
    let mut config = PathBuf::from("/etc/rustmail/config.toml");
    if let Some(i) = rest.iter().position(|a| a == "--config" || a == "-c") {
        config = PathBuf::from(
            rest.get(i + 1)
                .cloned()
                .context("--config 需要一个路径参数")?,
        );
        rest.drain(i..(i + 2).min(rest.len()));
    }
    let cfg = rustmail_core::Config::load(&config)
        .with_context(|| format!("加载配置失败: {}", config.display()))?;
    let store =
        rustmail_auth::UserStore::open_with(cfg.server.data_dir.join("rustmail.db"), &cfg.auth)
            .context("打开用户库失败")?;
    if sub == "alias" {
        match rest.first().map(String::as_str) {
            Some("add") => {
                let address = rest
                    .get(1)
                    .context("用法: rustmail alias add <地址> <目标用户>")?;
                let target = rest
                    .get(2)
                    .context("用法: rustmail alias add <地址> <目标用户>")?;
                store.set_alias(address, target)?;
                println!("已创建别名: {address} -> {target}");
            }
            Some("catchall") => {
                let domain = rest
                    .get(1)
                    .context("用法: rustmail alias catchall <域> <目标用户>")?;
                let target = rest
                    .get(2)
                    .context("用法: rustmail alias catchall <域> <目标用户>")?;
                store.set_catch_all(domain, target)?;
                println!("已设置 catch-all: *@{domain} -> {target}");
            }
            Some("remove") => {
                let address = rest.get(1).context("用法: rustmail alias remove <地址>")?;
                if store.remove_alias(address)? {
                    println!("已删除别名: {address}");
                } else {
                    anyhow::bail!("别名不存在: {address}");
                }
            }
            _ => {
                for alias in store.list_aliases()? {
                    println!("{}\t-> {}", alias.address, alias.target_user);
                }
            }
        }
        return Ok(true);
    }
    match sub.as_str() {
        "add" => {
            let username = rest
                .first()
                .context(
                    "用法: rustmail user add <用户名> [--password <密码>] [--admin] [--quota-mib N]",
                )?
                .clone();
            let password = if let Some(i) = rest.iter().position(|a| a == "--password") {
                rest.get(i + 1).cloned().context("--password 需要一个值")?
            } else {
                eprint!("请输入 {username} 的密码（不回显）: ");
                let mut line = String::new();
                std::io::stdin().read_line(&mut line)?;
                line.trim_end_matches(['\r', '\n']).to_string()
            };
            let is_admin = rest.iter().any(|a| a == "--admin");
            let quota_mib = rest
                .iter()
                .position(|a| a == "--quota-mib")
                .and_then(|i| rest.get(i + 1))
                .and_then(|v| v.parse::<u64>().ok());
            let user = store.create_user_full(&rustmail_auth::NewUser {
                username: &username,
                password: &password,
                quota_mib,
                is_admin,
                disabled: false,
            })?;
            println!(
                "已创建用户: {} (id={}, admin={}, quota={}MiB)",
                user.username, user.id, user.is_admin, user.quota_mib
            );
        }
        "passwd" => {
            let username = rest
                .first()
                .context("用法: rustmail user passwd <用户名> [--password <密码>]")?
                .clone();
            let password = if let Some(i) = rest.iter().position(|a| a == "--password") {
                rest.get(i + 1).cloned().context("--password 需要一个值")?
            } else {
                eprint!("请输入 {username} 的新密码（不回显）: ");
                let mut line = String::new();
                std::io::stdin().read_line(&mut line)?;
                line.trim_end_matches(['\r', '\n']).to_string()
            };
            store.set_password(&username, &password)?;
            println!("已更新用户密码: {username}");
        }
        "delete" => {
            let username = rest
                .first()
                .context("用法: rustmail user delete <用户名>")?
                .clone();
            if store.delete_user(&username)? {
                println!("已删除用户: {username}");
            } else {
                anyhow::bail!("用户不存在: {username}");
            }
        }
        "import" => {
            let legacy = rest.first().context(
                "用法: rustmail user import <旧库路径>（如 /var/lib/legacy-mail/simplemail.db）",
            )?;
            let (imported, skipped) = store.import_legacy_users(std::path::Path::new(legacy))?;
            println!("已导入 {} 个账号（保留原密码哈希）", imported.len());
            for name in &imported {
                println!("  + {name}");
            }
            for (name, reason) in &skipped {
                println!("  - {name}（跳过: {reason}）");
            }
        }
        "list" => {
            for user in store.list()? {
                println!(
                    "{}\tquota={}MiB\tadmin={}\tdisabled={}",
                    user.username, user.quota_mib, user.is_admin, user.disabled
                );
            }
        }
        "repair-mailboxes" => {
            repair_mailboxes(&cfg, &store, &rest)?;
        }
        "login-name" => {
            login_name_cmd(&store, &rest)?;
        }
        other => anyhow::bail!(
            "未知子命令: user {other}（支持 add / passwd / delete / list / import / repair-mailboxes / login-name）"
        ),
    }
    Ok(true)
}

/// `rustmail user login-name <list|add|remove> <主名> [新名]`：附加登录名运维入口。
///
/// 语义（2026-12-02 用户确认）：主名 `users.username` **不可改不可删**；新增名可增可删，
/// 都认证到主名、都投递到主名 INBOX（邮件只有一份）；新增名必须全局唯一（不与任何主名
/// 或其它登录名冲突），每账号登录名总数（含主名）受 `[auth] max_login_names` 限制。
fn login_name_cmd(store: &rustmail_auth::UserStore, rest: &[String]) -> anyhow::Result<()> {
    const USAGE: &str = "用法: rustmail user login-name <list|add|remove> <主名> [新名]";
    let action = rest.first().context(USAGE)?;
    let primary = rest.get(1).context(USAGE)?;
    match action.as_str() {
        "list" => {
            let names = store.list_login_names(primary)?;
            println!(
                "{primary} 的登录名（共 {} 个，上限 {} 个，含主名）:",
                names.len(),
                store.max_login_names()
            );
            for (index, name) in names.iter().enumerate() {
                let kind = if index == 0 {
                    "主名（不可改不可删）"
                } else {
                    "新增名（可删）"
                };
                println!("  {}. {name}\t{kind}", index + 1);
            }
        }
        "add" => {
            let new_name = rest
                .get(2)
                .context("用法: rustmail user login-name add <主名> <新名>")?;
            store.add_login_name(primary, new_name)?;
            println!("已添加登录名: {new_name} -> {primary}");
            println!("登录 {new_name}（或 {new_name}@<本地域>）进入 {primary} 的收件箱");
        }
        "remove" => {
            let name = rest
                .get(2)
                .context("用法: rustmail user login-name remove <主名> <新名>")?;
            store.remove_login_name(primary, name)?;
            println!("已删除登录名: {name}（该地址立即失效，邮件不再投递）");
        }
        other => anyhow::bail!("未知 login-name 子命令: {other}（支持 list / add / remove）"),
    }
    Ok(())
}

/// `rustmail user repair-mailboxes [--user <用户名>]`：幂等补建默认邮箱
/// （Sent/Drafts/Trash/Junk/Archive）。
///
/// 背景：从旧库**导入**的账号只搬了邮件，没走 `create_user` 的初始化路径，
/// 因此缺默认邮箱（尤其是 `Junk`），客户端无法识别 `\Junk` 特殊用途。
/// 已存在的邮箱一律跳过，**不改动已有邮件/UID/UIDVALIDITY**；只是同名邮箱缺
/// SPECIAL-USE 属性时补写属性（如手工建过 `Junk`，补成 `\Junk`）。
fn repair_mailboxes(
    cfg: &rustmail_core::Config,
    store: &rustmail_auth::UserStore,
    rest: &[String],
) -> anyhow::Result<()> {
    let only = repair_target(rest)?;
    let users: Vec<String> = match only {
        Some(name) => {
            if store.find(&name)?.is_none() {
                anyhow::bail!("用户不存在: {name}");
            }
            vec![name]
        }
        None => store
            .list()?
            .into_iter()
            .map(|user| user.username)
            .collect(),
    };
    if users.is_empty() {
        println!("没有账号需要补建");
        return Ok(());
    }
    let registry = rustmail_store::StoreRegistry::new(
        cfg.server.maildir_base.clone(),
        crate::app::build_store_options(cfg),
    );
    let mut failed = 0usize;
    let mut created_total = 0usize;
    for (user, result) in registry.ensure_default_mailboxes(&users) {
        match result {
            Ok(report) => {
                created_total += report.created().count();
                print!("{}", format_repair_report(&report));
            }
            Err(error) => {
                failed += 1;
                eprintln!("用户 {user}: 补建失败: {error}");
            }
        }
    }
    if failed > 0 {
        anyhow::bail!("{failed} 个用户补建失败（见上方错误；已成功的用户不受影响）");
    }
    println!(
        "完成: 共 {} 个用户，新建 {} 个默认邮箱（已存在的邮箱未做任何改动）",
        users.len(),
        created_total
    );
    Ok(())
}

/// 解析 `repair-mailboxes` 的目标：`Some(用户)` 只处理单个账号，`None` 处理全部。
fn repair_target(rest: &[String]) -> anyhow::Result<Option<String>> {
    let mut only = None;
    let mut index = 0;
    while index < rest.len() {
        match rest[index].as_str() {
            "--user" => {
                only = Some(
                    rest.get(index + 1)
                        .cloned()
                        .context("--user 需要一个用户名")?,
                );
                index += 2;
            }
            other => anyhow::bail!(
                "repair-mailboxes 未知参数: {other}（用法: rustmail user repair-mailboxes [--user <用户名>]）"
            ),
        }
    }
    Ok(only)
}

/// 渲染单个用户的补建结果（每行一个邮箱 + 一行小结）。
fn format_repair_report(report: &rustmail_store::DefaultMailboxReport) -> String {
    use rustmail_store::DefaultMailboxOutcome;
    let mut out = format!("用户 {}:\n", report.user);
    let (mut created, mut filled, mut skipped) = (0usize, 0usize, 0usize);
    for entry in &report.entries {
        match entry.outcome {
            DefaultMailboxOutcome::Created => {
                created += 1;
                out.push_str(&format!(
                    "  + {} ({}) 新建\n",
                    entry.name, entry.special_use
                ));
            }
            DefaultMailboxOutcome::SpecialUseFilled => {
                filled += 1;
                out.push_str(&format!(
                    "  ~ {} ({}) 已存在，补写 SPECIAL-USE\n",
                    entry.name, entry.special_use
                ));
            }
            DefaultMailboxOutcome::Existing => {
                skipped += 1;
                out.push_str(&format!(
                    "  = {} ({}) 已存在，跳过\n",
                    entry.name, entry.special_use
                ));
            }
        }
    }
    out.push_str(&format!(
        "  小结: 新建 {created}，补属性 {filled}，跳过 {skipped}\n"
    ));
    out
}

/// 服务主循环：装配 → 启监听 → 等信号 → 优雅退出。
async fn run(cfg: rustmail_core::Config) -> anyhow::Result<()> {
    let app = std::sync::Arc::new(app::App::build(&cfg)?);
    tracing::info!(
        version = env!("CARGO_PKG_VERSION"),
        hostname = %cfg.server.hostname,
        domains = ?cfg.server.domains,
        smtp = %cfg.listen.smtp,
        submission = %cfg.listen.submission,
        submissions = %cfg.listen.submissions,
        imaps = %cfg.listen.imaps,
        admin = %cfg.listen.admin,
        "rustmail 启动"
    );

    let runner = {
        let app = std::sync::Arc::clone(&app);
        let cfg = cfg.clone();
        tokio::spawn(async move { app.run(&cfg).await })
    };

    let mut sigterm = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    let mut sighup = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup())?;
    loop {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {
                tracing::info!("收到 SIGINT，开始优雅退出");
                break;
            }
            _ = sigterm.recv() => {
                tracing::info!("收到 SIGTERM，开始优雅退出");
                break;
            }
            _ = sighup.recv() => {
                match app.reload_tls() {
                    Ok(()) => tracing::info!("SIGHUP：TLS 证书已热加载"),
                    Err(e) => tracing::error!(error = %e, "SIGHUP：证书热加载失败，继续使用旧证书"),
                }
                match app.republish_mta_sts() {
                    Ok(Some(id)) => tracing::info!(id = %id, "SIGHUP：MTA-STS 策略已重新生成"),
                    Ok(None) => tracing::debug!("SIGHUP：MTA-STS 未启用"),
                    Err(e) => tracing::error!(error = %e, "SIGHUP：MTA-STS 策略生成失败"),
                }
            }
        }
    }
    app.shutdown();
    match tokio::time::timeout(std::time::Duration::from_secs(35), runner).await {
        Ok(Ok(Ok(()))) => tracing::info!("全部监听器已退出"),
        Ok(Ok(Err(e))) => tracing::error!(error = %e, "监听器退出时出错"),
        Ok(Err(e)) => tracing::error!(error = %e, "监听任务 panic"),
        Err(_) => tracing::warn!("优雅退出超时，强制结束"),
    }
    Ok(())
}

#[cfg(test)]
mod cli_tests {
    use super::{format_repair_report, repair_target};
    use rustmail_store::{DefaultMailboxOutcome, DefaultMailboxReport, DefaultMailboxStatus};

    fn report(
        user: &str,
        entries: &[(&'static str, &'static str, DefaultMailboxOutcome)],
    ) -> DefaultMailboxReport {
        DefaultMailboxReport {
            user: user.to_string(),
            entries: entries
                .iter()
                .map(|(name, special_use, outcome)| DefaultMailboxStatus {
                    name,
                    special_use,
                    outcome: *outcome,
                })
                .collect(),
        }
    }

    #[test]
    fn repair_target_defaults_to_all_users() {
        assert_eq!(repair_target(&[]).unwrap(), None);
    }

    #[test]
    fn repair_target_accepts_single_user() {
        let rest = vec!["--user".to_string(), "alice".to_string()];
        assert_eq!(repair_target(&rest).unwrap(), Some("alice".to_string()));
    }

    #[test]
    fn repair_target_requires_value_after_user_flag() {
        let error = repair_target(&["--user".to_string()]).unwrap_err();
        assert!(error.to_string().contains("--user"), "{error}");
    }

    #[test]
    fn repair_target_rejects_unknown_argument() {
        let error = repair_target(&["--all".to_string()]).unwrap_err();
        assert!(error.to_string().contains("--all"), "{error}");
    }

    #[test]
    fn format_report_lists_created_filled_and_skipped() {
        let report = report(
            "alice",
            &[
                ("Sent", "\\Sent", DefaultMailboxOutcome::Existing),
                ("Drafts", "\\Drafts", DefaultMailboxOutcome::Existing),
                ("Trash", "\\Trash", DefaultMailboxOutcome::Existing),
                ("Junk", "\\Junk", DefaultMailboxOutcome::Created),
                (
                    "Archive",
                    "\\Archive",
                    DefaultMailboxOutcome::SpecialUseFilled,
                ),
            ],
        );
        let text = format_repair_report(&report);
        assert!(text.contains("用户 alice:"), "{text}");
        assert!(text.contains("+ Junk (\\Junk) 新建"), "{text}");
        assert!(
            text.contains("~ Archive (\\Archive) 已存在，补写 SPECIAL-USE"),
            "{text}"
        );
        assert!(text.contains("= Sent (\\Sent) 已存在，跳过"), "{text}");
        assert!(text.contains("新建 1，补属性 1，跳过 3"), "{text}");
    }

    #[test]
    fn format_report_for_noop_repair() {
        let report = report(
            "admin",
            &[("Junk", "\\Junk", DefaultMailboxOutcome::Existing)],
        );
        let text = format_repair_report(&report);
        assert!(text.contains("新建 0，补属性 0，跳过 1"), "{text}");
    }
}
