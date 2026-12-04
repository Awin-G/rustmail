#!/usr/bin/env node
// 文档链接检查：验证仓库内所有 Markdown 的相对链接目标存在。
//
// 用法：
//   node .github/scripts/check-links.mjs            # 检查全仓库
//   node .github/scripts/check-links.mjs docs/api   # 只检查某个目录
//
// 检查范围：
//   - 相对路径链接（`[x](foo.md)`、`[x](../a/b.md#anchor)`）；
//   - 图片/资源引用（`![x](assets/logo.svg)`、`<img src="...">`）；
//   - 跳过：绝对 URL（http/https/mailto）、页内锚点（#...）、文档内部明确标注的占位链接。
//
// 退出码：有断链 → 1；否则 0。

import { readFile, stat } from "node:fs/promises";
import { readdir } from "node:fs/promises";
import path from "node:path";

const ROOT = path.resolve(import.meta.dirname, "../..");
const SKIP_DIRS = new Set([".git", "node_modules", "target", "dist", "docs/internal"]);

const linkRe = /!?\[[^\]]*\]\(([^)\s]+)(?:\s+"[^"]*")?\)/g;
const imgRe = /<(?:img|source)\b[^>]*?\bsrc=["']([^"']+)["']/gi;

function isExternal(target) {
  return /^(https?:|mailto:|tel:|data:|#|\/\/)/i.test(target);
}

async function walk(dir, out = []) {
  const entries = await readdir(dir, { withFileTypes: true });
  for (const entry of entries) {
    const full = path.join(dir, entry.name);
    const rel = path.relative(ROOT, full);
    if (entry.isDirectory()) {
      if (SKIP_DIRS.has(entry.name) || rel === "docs/internal") continue;
      await walk(full, out);
    } else if (entry.name.endsWith(".md")) {
      out.push(full);
    }
  }
  return out;
}

const targets = process.argv.slice(2);
const files = targets.length
  ? (await Promise.all(targets.map((t) => walk(path.resolve(ROOT, t))))).flat()
  : await walk(ROOT);

const broken = [];
let checked = 0;

await Promise.all(
  files.map(async (file) => {
    const text = await readFile(file, "utf8");
    const relFile = path.relative(ROOT, file);
    const seen = new Set();
    for (const re of [linkRe, imgRe]) {
      re.lastIndex = 0;
      for (const match of text.matchAll(re)) {
        const raw = match[1];
        if (!raw || isExternal(raw)) continue;
        const target = decodeURI(raw.split("#")[0].split("?")[0]);
        if (!target) continue;
        const key = `${relFile} -> ${target}`;
        if (seen.has(key)) continue;
        seen.add(key);
        checked += 1;
        const resolved = path.resolve(path.dirname(file), target);
        try {
          await stat(resolved);
        } catch {
          broken.push(key);
        }
      }
    }
  }),
);

if (broken.length) {
  console.error(`✗ ${broken.length} 个断链（共检查 ${checked} 个链接）：`);
  for (const b of broken.sort()) console.error(`  ${b}`);
  process.exit(1);
}
console.log(`✓ 链接检查通过：${files.length} 个文件，${checked} 个相对链接`);
