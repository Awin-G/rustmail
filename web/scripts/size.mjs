// 统计构建产物体积（原始 + gzip -9），用于校核 <300KB 的预算。
import { readdirSync, readFileSync, statSync } from 'node:fs';
import { join, relative } from 'node:path';
import { gzipSync } from 'node:zlib';

const root = new URL('../dist/', import.meta.url).pathname;

function walk(dir, files = []) {
  for (const entry of readdirSync(dir)) {
    const path = join(dir, entry);
    if (statSync(path).isDirectory()) walk(path, files);
    else files.push(path);
  }
  return files;
}

const files = walk(root)
  .map((path) => {
    const bytes = readFileSync(path);
    return {
      name: relative(root, path),
      raw: bytes.length,
      gzip: gzipSync(bytes, { level: 9 }).length
    };
  })
  .sort((a, b) => b.gzip - a.gzip);

const kb = (n) => (n / 1024).toFixed(1).padStart(8);

let rawTotal = 0;
let gzipTotal = 0;
for (const file of files) {
  rawTotal += file.raw;
  gzipTotal += file.gzip;
  console.log(`${kb(file.raw)} KiB raw  ${kb(file.gzip)} KiB gzip  ${file.name}`);
}

console.log('-'.repeat(64));
console.log(`${kb(rawTotal)} KiB raw  ${kb(gzipTotal)} KiB gzip  合计 ${files.length} 个文件`);
console.log(`预算 300 KiB gzip：${gzipTotal / 1024 <= 300 ? '通过' : '超限'}（余量 ${(300 - gzipTotal / 1024).toFixed(1)} KiB）`);
if (gzipTotal / 1024 > 300) process.exitCode = 1;
