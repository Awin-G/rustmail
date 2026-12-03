//! 前端构建产物内嵌准备。
//!
//! `web/dist`（Vite 产物）不在 Rust 源码树内，因此构建脚本把它复制到
//! `$OUT_DIR/frontend`，`static_site.rs` 用 `include_dir!` 编译期嵌入。
//!
//! 若 `web/dist` 缺失（例如只跑 `cargo test` 而没装 Node），退化为一个
//! 无脚本、无内联样式的占位页；**不会**让 `cargo build` 失败，避免 Rust
//! 侧对 Node 工具链产生硬依赖。

use std::path::{Path, PathBuf};
use std::{env, fs};

const FALLBACK_INDEX: &str = r#"<!doctype html>
<html lang="zh-CN"><head><meta charset="utf-8"><title>rustmail</title></head>
<body><h1>rustmail 管理面板</h1>
<p>前端产物未构建。在仓库根目录执行：</p>
<pre>cd web &amp;&amp; npm ci &amp;&amp; npm run build</pre>
<p>然后重新编译 rustmail-web。</p></body></html>
"#;

fn main() {
    println!("cargo:rerun-if-changed=build.rs");

    let manifest = PathBuf::from(env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR"));
    let dist = manifest.join("../../web/dist");
    let out = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR")).join("frontend");

    if out.exists() {
        let _ = fs::remove_dir_all(&out);
    }
    fs::create_dir_all(&out).expect("创建 OUT_DIR/frontend");

    if dist.join("index.html").is_file() {
        copy_tree(&dist, &out, &mut Vec::new());
    } else {
        fs::write(out.join("index.html"), FALLBACK_INDEX).expect("写占位页");
        println!(
            "cargo:warning=web/dist 缺失，已内嵌占位页；先执行 cd web && npm ci && npm run build"
        );
    }
}

fn copy_tree(src: &Path, dst: &Path, seen: &mut Vec<PathBuf>) {
    let Ok(entries) = fs::read_dir(src) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let name = entry.file_name();
        let target = dst.join(&name);
        if path.is_dir() {
            fs::create_dir_all(&target).expect("创建目录");
            copy_tree(&path, &target, seen);
        } else {
            fs::copy(&path, &target)
                .unwrap_or_else(|e| panic!("复制 {} 失败: {e}", path.display()));
            // 逐文件声明依赖，前端每次重建都会触发本 crate 重编译。
            if !seen.contains(&path) {
                seen.push(path.clone());
                println!("cargo:rerun-if-changed={}", path.display());
            }
        }
    }
}
