# rustmail 常用开发命令。所有目标都可以在干净 checkout 上直接运行。
#
# 需要 Rust stable（见 rust-toolchain.toml）；web/ 目标额外需要 Node.js 20+。
# 快速开始：make help

SHELL      := /usr/bin/env bash
CARGO      ?= cargo
WEB        := web
DOCS_VENV  ?= $(HOME)/.cache/tmp/rustmail-docs-venv

.DEFAULT_GOAL := help
.PHONY: help fmt fmt-check clippy test doc check build release release-arm64 web web-install docs docs-install docs-serve clean

help: ## 显示可用目标
	@awk 'BEGIN {FS = ":.*## "} /^[a-zA-Z_-]+:.*## / {printf "  \033[36m%-14s\033[0m %s\n", $$1, $$2}' $(MAKEFILE_LIST)

fmt: ## 格式化 Rust 代码
	$(CARGO) fmt --all

fmt-check: ## 检查代码格式（与 CI 一致）
	$(CARGO) fmt --all --check

clippy: ## 静态检查（零警告门槛）
	$(CARGO) clippy --workspace --all-targets --locked -- -D warnings

test: ## 跑全部测试（单元 + 集成 + doctest）
	$(CARGO) test --workspace --locked

doc: ## 构建 API 文档，rustdoc 警告视为错误
	RUSTDOCFLAGS="-D warnings" $(CARGO) doc --workspace --no-deps --locked

check: fmt-check clippy test doc ## 合并前完整门禁（与 CI 同款）

build: ## Debug 构建整个 workspace
	$(CARGO) build --workspace --locked

release: ## 生产构建（x86_64）：zig + glibc 2.31，产物在 target/prod-glibc231/release/
	./deploy/build-for-prod.sh

release-arm64: ## 生产构建（aarch64）：zig 交叉编译，产物在 target/prod-glibc231-aarch64/release/
	./deploy/build-for-prod.sh --arch aarch64

web-install: ## 安装前端依赖
	cd $(WEB) && npm ci

web: ## 前端单测 + 构建 + 体积预算
	cd $(WEB) && npm test && npm run build && npm run size

docs: ## 构建文档站（MkDocs Material，需先 make docs-install）
	$(DOCS_VENV)/bin/mkdocs build --strict

docs-install: ## 创建文档站本地 venv
	python3 -m venv $(DOCS_VENV) && $(DOCS_VENV)/bin/pip install -r docs/requirements.txt

docs-serve: ## 本地预览文档站（http://127.0.0.1:8000）
	$(DOCS_VENV)/bin/mkdocs serve

clean: ## 清理构建产物
	$(CARGO) clean
