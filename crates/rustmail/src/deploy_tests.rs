//! `deploy/rustmail.service` 的 systemd 沙箱硬化回归测试（M-12）。
//!
//! 只做静态文本断言：确保 hardened 指令在后续编辑中不被误删或弱化。这里不启动服务、
//! 不依赖 systemd 或任何外部 crate；指令语义与可运行性由 `systemd-analyze verify`、
//! `systemd-analyze security --offline=yes` 以及部署前用同等配置的临时单元冒烟验证负责。
//!
//! 背景：服务需要在宿主机网络命名空间绑定 25/587/465/993/995 等特权端口，所以刻意不启用
//! `PrivateUsers=`（开启后 `CAP_NET_BIND_SERVICE` 只在子 user namespace 生效，宿主机网络
//! 命名空间里 `bind(<1024)` 会 `EACCES`）。取舍与实测依据写在单元注释与
//! `docs/architecture/security.md §1`。

const UNIT_PATH: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../deploy/rustmail.service");

/// 单元文件里一行生效的 `Key=Value`（注释、空行、节头不计入）。
struct Entry {
    key: String,
    value: String,
}

fn load_unit() -> String {
    std::fs::read_to_string(UNIT_PATH).unwrap_or_else(|err| panic!("读取 {UNIT_PATH} 失败: {err}"))
}

fn is_comment(line: &str) -> bool {
    line.starts_with('#') || line.starts_with(';')
}

/// 解析所有生效的 `Key=Value` 行；保留重复键的出现顺序（`SystemCallFilter=` 允许出现多次）。
fn effective_entries(unit: &str) -> Vec<Entry> {
    let mut entries = Vec::new();
    for (idx, raw) in unit.lines().enumerate() {
        let line = raw.trim();
        if line.is_empty() || is_comment(line) || (line.starts_with('[') && line.ends_with(']')) {
            continue;
        }
        let (key, value) = line
            .split_once('=')
            .unwrap_or_else(|| panic!("第 {} 行不是 Key=Value: {:?}", idx + 1, raw));
        entries.push(Entry {
            key: key.trim().to_string(),
            value: value.trim().to_string(),
        });
    }
    entries
}

fn values<'a>(entries: &'a [Entry], key: &str) -> Vec<&'a str> {
    entries
        .iter()
        .filter(|entry| entry.key == key)
        .map(|entry| entry.value.as_str())
        .collect()
}

/// 该键必须恰好出现一次且值为 `yes`。
fn require_yes(entries: &[Entry], key: &str) {
    let got = values(entries, key);
    assert_eq!(got, vec!["yes"], "{key}=yes 必须生效（实际: {got:?}）");
}

/// 该键必须恰好出现一次且等于期望值。
fn require_exact(entries: &[Entry], key: &str, expected: &str) {
    let got = values(entries, key);
    assert_eq!(
        got,
        vec![expected],
        "{key}={expected} 必须保持（实际: {got:?}）"
    );
}

/// M-12 新增的硬化项必须生效：只读内核日志、清理用户 IPC、禁实时调度、隐藏其它进程与非进程 /proc，
/// 以及 seccomp 白名单上的额外拒绝列表。
#[test]
fn required_hardening_directives_are_effective() {
    let unit = load_unit();
    let entries = effective_entries(&unit);

    require_yes(&entries, "ProtectKernelLogs");
    require_yes(&entries, "RemoveIPC");
    require_yes(&entries, "RestrictRealtime");
    require_exact(&entries, "ProtectProc", "invisible");
    require_exact(&entries, "ProcSubset", "pid");

    // 白名单：@system-service 必须存在（不能变成空/仅拒绝列表）。
    let filters = values(&entries, "SystemCallFilter");
    assert!(
        filters.iter().any(|value| value
            .split_whitespace()
            .any(|token| token == "@system-service")),
        "SystemCallFilter 必须包含 @system-service 白名单（实际: {filters:?}）"
    );
    // 拒绝列表：一行以 `~` 开头，同时拦掉 @privileged 与 @resources。
    let deny = filters
        .iter()
        .find(|value| value.trim_start().starts_with('~'))
        .unwrap_or_else(|| panic!("缺少 `~@privileged @resources` 拒绝列表（实际: {filters:?}）"));
    let denied: Vec<&str> = deny.trim_start_matches('~').split_whitespace().collect();
    for group in ["@privileged", "@resources"] {
        assert!(
            denied.contains(&group),
            "SystemCallFilter 拒绝列表必须包含 {group}（实际: {deny:?}）"
        );
    }
    require_exact(&entries, "SystemCallErrorNumber", "EPERM");
}

/// 关键安全项与低端口运行前提不得被误改：非 root + 仅 CAP_NET_BIND_SERVICE、只读根文件系统、
/// 私有 /tmp、禁止提权、网络地址族白名单、用户与组。
#[test]
fn critical_safety_directives_are_not_weakened() {
    let unit = load_unit();
    let entries = effective_entries(&unit);

    require_yes(&entries, "NoNewPrivileges");
    require_exact(&entries, "ProtectSystem", "strict");
    require_exact(&entries, "CapabilityBoundingSet", "CAP_NET_BIND_SERVICE");
    require_exact(&entries, "AmbientCapabilities", "CAP_NET_BIND_SERVICE");
    require_exact(
        &entries,
        "RestrictAddressFamilies",
        "AF_INET AF_INET6 AF_UNIX",
    );
    require_yes(&entries, "ProtectHome");
    require_yes(&entries, "PrivateTmp");
    require_yes(&entries, "PrivateDevices");
    require_exact(&entries, "User", "rustmail");
    require_exact(&entries, "Group", "rustmail");

    // 既有硬化项同样不能被回退。
    require_yes(&entries, "ProtectKernelTunables");
    require_yes(&entries, "ProtectKernelModules");
    require_yes(&entries, "ProtectControlGroups");
    require_yes(&entries, "ProtectClock");
    require_yes(&entries, "ProtectHostname");
    require_yes(&entries, "RestrictNamespaces");
    require_yes(&entries, "RestrictSUIDSGID");
    require_yes(&entries, "LockPersonality");
    require_yes(&entries, "MemoryDenyWriteExecute");
    require_exact(&entries, "SystemCallArchitectures", "native");
    require_exact(&entries, "UMask", "0077");
}

/// 基础格式检查：节顺序固定；生效行都是 `Key=Value`（键/值非空、键仅 ASCII 字母数字、无 tab/CR/
/// 首尾空白）；注释行不参与；文件以换行结尾。避免注释里的示例或坏行被当成生效指令。
#[test]
fn unit_file_format_is_well_formed() {
    let unit = load_unit();
    assert!(unit.ends_with('\n'), "单元文件应以换行结尾");
    assert!(!unit.contains('\r'), "单元文件不应包含 CR（CRLF）");

    let mut sections: Vec<&str> = Vec::new();
    let mut effective_lines = 0usize;
    for (idx, raw) in unit.lines().enumerate() {
        let lineno = idx + 1;
        // 注释（必须以 # 或 ; 开头）与空行不参与生效行检查。
        if raw.is_empty() || is_comment(raw) {
            continue;
        }
        assert_eq!(raw, raw.trim(), "第 {lineno} 行有多余的首尾空白: {raw:?}");
        assert!(!raw.contains('\t'), "第 {lineno} 行包含 tab 字符: {raw:?}");
        if raw.starts_with('[') {
            assert!(
                raw.ends_with(']') && raw.len() > 2,
                "第 {lineno} 行节头不合法: {raw:?}"
            );
            let name = &raw[1..raw.len() - 1];
            assert!(
                matches!(name, "Unit" | "Service" | "Install"),
                "第 {lineno} 行出现未知节: {raw:?}"
            );
            sections.push(name);
            continue;
        }
        let (key, value) = raw
            .split_once('=')
            .unwrap_or_else(|| panic!("第 {lineno} 行不是 Key=Value: {raw:?}"));
        assert!(!key.is_empty(), "第 {lineno} 行键为空: {raw:?}");
        assert!(
            key.chars().all(|c| c.is_ascii_alphanumeric()),
            "第 {lineno} 行键含非法字符: {raw:?}"
        );
        assert!(!value.trim().is_empty(), "第 {lineno} 行值为空: {raw:?}");
        effective_lines += 1;
    }

    assert_eq!(
        sections,
        vec!["Unit", "Service", "Install"],
        "节数量/顺序异常（期望 [Unit] → [Service] → [Install]）"
    );
    assert!(
        effective_lines >= 20,
        "生效指令过少（{effective_lines} 行），文件可能被截断"
    );
}

/// `PrivateUsers=` 必须保持关闭：服务要在宿主机网络命名空间绑 25/587/465/993/995，开启后
/// `CAP_NET_BIND_SERVICE` 只对子 user namespace 生效，低端口 `bind` 会 `EACCES`（M-12 用
/// systemd 262 临时单元实测，见单元注释）。若未来改为高端口或同时做端口转发，需同时更新
/// 单元注释、`docs/architecture/security.md §1` 与本测试。
#[test]
fn private_users_stays_disabled_for_low_port_binding() {
    let unit = load_unit();
    let entries = effective_entries(&unit);

    for value in values(&entries, "PrivateUsers") {
        assert!(
            matches!(value.to_ascii_lowercase().as_str(), "no" | "false"),
            "不得启用 PrivateUsers={value}：会破坏 25/587/465/993/995 低端口绑定"
        );
    }
    // 低端口能力仍由 ambient capability 提供（PrivateUsers 关闭时才在宿主机 user namespace 生效）。
    require_exact(&entries, "AmbientCapabilities", "CAP_NET_BIND_SERVICE");
}
