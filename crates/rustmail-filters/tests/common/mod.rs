//! 集成测试共用工具。
#![allow(dead_code)]

use std::path::Path;

use rustmail_filters::engine::{CompileOutcome, Engine, FilterOutcome, Limits};
use rustmail_filters::message::{BodySource, Header, MessageContext};
use rustmail_filters::rule::{Action, Condition, Field, Op, Rule};
use rustmail_filters::store::{RuleSource, RuleStoreError, StaticRules};
use std::sync::Arc;

/// 用字符串形式构造规则（与 web-api / 管理库的字段写法一致）。
pub fn rule(
    id: &str,
    user: &str,
    priority: u16,
    field: &str,
    op: &str,
    value: &str,
    action: &str,
) -> Rule {
    Rule::new(
        id,
        user,
        priority,
        Condition::new(
            Field::parse(field).expect("测试用的 field 必须合法"),
            Op::parse(op).expect("测试用的 op 必须合法"),
            value,
        ),
        Action::parse(action).expect("测试用的 action 必须合法"),
    )
}

/// 编译（坏规则进 `skipped`）。
pub fn compile(rules: Vec<Rule>) -> CompileOutcome {
    Engine::compile(rules, Limits::default())
}

/// 编译并断言没有坏规则。
pub fn compile_ok(rules: Vec<Rule>) -> Engine {
    let outcome = compile(rules);
    assert!(
        outcome.skipped.is_empty(),
        "不应有坏规则：{:?}",
        outcome.skipped
    );
    outcome.engine
}

/// 测试消息（持有所有字段，便于构造 `MessageContext` 的借用）。
#[derive(Debug)]
pub struct TestMessage {
    pub user: String,
    pub from: String,
    pub to: String,
    pub subject: String,
    pub headers: Vec<Header>,
    pub size: u64,
    pub attachments: Vec<String>,
    pub body: BodySource,
}

impl Default for TestMessage {
    fn default() -> Self {
        Self::new()
    }
}

impl TestMessage {
    pub fn new() -> Self {
        Self {
            user: "alice".to_string(),
            from: "sender@example.org".to_string(),
            to: "alice@example.org".to_string(),
            subject: "Hello".to_string(),
            headers: Vec::new(),
            size: 512,
            attachments: Vec::new(),
            body: BodySource::Absent,
        }
    }

    pub fn user(mut self, user: &str) -> Self {
        self.user = user.to_string();
        self
    }

    pub fn from(mut self, from: &str) -> Self {
        self.from = from.to_string();
        self
    }

    pub fn to(mut self, to: &str) -> Self {
        self.to = to.to_string();
        self
    }

    pub fn subject(mut self, subject: &str) -> Self {
        self.subject = subject.to_string();
        self
    }

    pub fn header(mut self, name: &str, value: &str) -> Self {
        self.headers.push(Header::new(name, value));
        self
    }

    pub fn size(mut self, size: u64) -> Self {
        self.size = size;
        self
    }

    pub fn attachment(mut self, name: &str) -> Self {
        self.attachments.push(name.to_string());
        self
    }

    pub fn body(mut self, bytes: impl Into<Vec<u8>>) -> Self {
        self.body = BodySource::bytes(bytes.into());
        self
    }

    /// 构造消息视图并交给引擎求值（正文会被取走）。
    pub fn evaluate(&mut self, engine: &Engine) -> FilterOutcome {
        let mut ctx = MessageContext {
            user: &self.user,
            from: &self.from,
            to: &self.to,
            subject: &self.subject,
            headers: &self.headers,
            size: self.size,
            attachment_names: &self.attachments,
            body: std::mem::take(&mut self.body),
        };
        engine.evaluate(&mut ctx)
    }
}

/// 在临时目录里打开一个用户 store（自动建 INBOX 与默认邮箱）。
pub fn open_store(dir: &Path, user: &str) -> rustmail_store::Store {
    rustmail_store::Store::open(dir, user).expect("打开测试 store 失败")
}

/// 简单的内存规则源（供 RuleCache / RuleSource 测试）。
pub struct MapSource {
    pub rules: Vec<Rule>,
}

impl RuleSource for MapSource {
    fn load_rules(&self, user: &str) -> Result<Vec<Rule>, RuleStoreError> {
        Ok(self
            .rules
            .iter()
            .filter(|rule| rule.user == user)
            .cloned()
            .collect())
    }
}

/// 总是失败的规则源。
pub struct FailingSource;

impl RuleSource for FailingSource {
    fn load_rules(&self, _user: &str) -> Result<Vec<Rule>, RuleStoreError> {
        Err(RuleStoreError::load("模拟 SQLite 读取失败"))
    }
}

/// 共享的静态规则源。
pub fn static_source(rules: Vec<Rule>) -> Arc<StaticRules> {
    Arc::new(StaticRules::new(rules))
}
