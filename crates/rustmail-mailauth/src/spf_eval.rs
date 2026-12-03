//! `SpfEvaluator` 的求值实现：机制/修饰符求值、DNS 预算、宏上下文与 exp 展开。
//!
//! 从 `spf.rs` 拆出以控制单文件长度；这里只放 `impl` 与内部状态，公开类型仍在
//! [`crate::spf`]。

use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::pin::Pin;
use std::time::Instant;

use crate::dns::{DnsError, DnsResolver};
use crate::spf::{
    MAX_MX_ADDRESSES, MAX_PTR_ADDRESSES, MAX_RECORD_LEN, MAX_RECURSION_DEPTH, SpfConfig,
    SpfEvaluator, SpfProblem, SpfQualifier, SpfQuery, SpfResult, SpfVerdict,
};
use crate::spf_macros::{MacroContext, MacroString, is_queryable_domain};
use crate::spf_record::{self, Mechanism};
use crate::spf_result::sanitize_explanation;
use crate::{is_valid_domain, normalize_domain};

impl<'a, R: DnsResolver + ?Sized> SpfEvaluator<'a, R> {
    /// 使用默认配置。
    pub fn new(resolver: &'a R) -> Self {
        Self {
            resolver,
            config: SpfConfig::default(),
        }
    }

    /// 使用自定义配置。
    pub fn with_config(resolver: &'a R, config: SpfConfig) -> Self {
        Self { resolver, config }
    }

    /// 执行 `check_host()`。
    pub async fn check_host(&self, query: &SpfQuery) -> SpfResult {
        let started = Instant::now();
        let mut state = EvalState {
            budget: Budget::new(self.config, started),
            validated_ptr: None,
        };
        let outcome = if !is_valid_domain(&query.domain) {
            Outcome::none(SpfProblem::InvalidDomain)
        } else {
            self.check_domain(query, query.domain.clone(), &mut state, 0, true)
                .await
        };
        let elapsed_ms = u32::try_from(started.elapsed().as_millis()).unwrap_or(u32::MAX);
        SpfResult {
            result: outcome.verdict,
            identity: query.identity,
            domain: query.domain.clone(),
            sender: query.sender.clone(),
            helo: query.helo.clone(),
            client_ip: query.client_ip,
            receiver: query.receiver.clone(),
            mechanism: outcome.mechanism,
            qualifier: outcome.qualifier,
            exp_text: outcome.exp_text,
            dns_queries_used: state.budget.lookups,
            void_lookups_used: state.budget.void_lookups,
            elapsed_ms,
            problem: outcome.problem,
        }
    }

    /// 递归求值一个域的 SPF 记录。
    ///
    /// `allow_exp = false` 用于 `include` 递归（§6.2：include 的 exp 不得使用）；
    /// `redirect` 与顶层使用 `true`。
    fn check_domain<'s>(
        &'s self,
        query: &'s SpfQuery,
        domain: String,
        state: &'s mut EvalState,
        depth: u8,
        allow_exp: bool,
    ) -> Pin<Box<dyn Future<Output = Outcome> + Send + 's>> {
        Box::pin(async move {
            if depth > MAX_RECURSION_DEPTH {
                return Outcome::perm(SpfProblem::RedirectPermError(domain));
            }
            if let Err(problem) = state.budget.check_time() {
                return Outcome::temp(problem);
            }
            // §4.4：只查 TXT；初始记录查询不计入 10 次 term 预算。
            let records = match self.resolver.lookup_txt(&domain).await {
                Ok(records) => records,
                Err(DnsError::NxDomain) => return Outcome::none(SpfProblem::InvalidDomain),
                Err(_) => return Outcome::temp(SpfProblem::DnsTempError),
            };
            // §4.5：只保留 version section 正好是 `v=spf1` 的记录。
            let mut candidates: Vec<String> = records
                .iter()
                .map(|record| record.to_lossy_string())
                .filter(|text| spf_record::is_spf_record(text))
                .collect();
            match candidates.len() {
                0 => return Outcome::none(SpfProblem::InvalidDomain),
                1 => {}
                _ => return Outcome::perm(SpfProblem::MultipleRecords),
            }
            let record_text = candidates.pop().expect("刚刚确认只有一条记录");
            if record_text.len() > MAX_RECORD_LEN {
                return Outcome::perm(SpfProblem::RecordSyntax(format!(
                    "record exceeds {MAX_RECORD_LEN} bytes"
                )));
            }
            let record = match spf_record::parse(&record_text) {
                Ok(record) => record,
                Err(problem) => return Outcome::perm(problem),
            };
            for directive in &record.directives {
                if let Err(problem) = state.budget.check_time() {
                    return Outcome::temp(problem);
                }
                match self
                    .eval_mechanism(query, &directive.mechanism, &domain, state)
                    .await
                {
                    Ok(Some(mechanism_text)) => {
                        let verdict = directive.qualifier.verdict();
                        let mut outcome = Outcome {
                            verdict,
                            mechanism: Some(mechanism_text),
                            qualifier: Some(directive.qualifier),
                            exp_text: None,
                            problem: None,
                        };
                        if verdict == SpfVerdict::Fail
                            && allow_exp
                            && let Some(exp) = &record.exp
                        {
                            outcome.exp_text = self.eval_exp(query, exp, &domain, state).await;
                        }
                        return outcome;
                    }
                    Ok(None) => continue,
                    Err(problem) => {
                        let verdict = if problem_is_temporary(&problem) {
                            SpfVerdict::TempError
                        } else {
                            SpfVerdict::PermError
                        };
                        return Outcome {
                            verdict,
                            mechanism: None,
                            qualifier: None,
                            exp_text: None,
                            problem: Some(problem),
                        };
                    }
                }
            }
            // §6.1：有 `all` 机制时 redirect 必须忽略。
            if let Some(redirect) = &record.redirect
                && !record.has_all()
            {
                if let Err(problem) = state.budget.charge_lookup() {
                    return Outcome::perm(problem);
                }
                let target = {
                    let ctx = self.macro_context(query, &domain, state);
                    redirect.expand_domain(&ctx)
                };
                if !is_queryable_domain(&target) {
                    return Outcome::perm(SpfProblem::RedirectPermError(target));
                }
                let outcome = self
                    .check_domain(query, target.clone(), state, depth + 1, true)
                    .await;
                return match outcome.verdict {
                    SpfVerdict::Pass
                    | SpfVerdict::Fail
                    | SpfVerdict::Softfail
                    | SpfVerdict::Neutral => outcome,
                    SpfVerdict::TempError => Outcome::temp(SpfProblem::DnsTempError),
                    SpfVerdict::PermError | SpfVerdict::None => {
                        Outcome::perm(SpfProblem::RedirectPermError(target))
                    }
                };
            }
            // §4.7：隐式 `?all`。
            Outcome::neutral()
        })
    }

    /// 求值单个 mechanism；`Ok(Some(text))` = 命中，`Ok(None)` = 未命中。
    async fn eval_mechanism(
        &self,
        query: &SpfQuery,
        mechanism: &Mechanism,
        domain: &str,
        state: &mut EvalState,
    ) -> Result<Option<String>, SpfProblem> {
        match mechanism {
            Mechanism::All => Ok(Some("all".to_string())),
            Mechanism::Ip4 { network, prefix } => {
                if let IpAddr::V4(ip) = query.client_ip
                    && prefix_matches_v4(ip, *network, *prefix)
                {
                    return Ok(Some(format_ip4_mechanism(*network, *prefix)));
                }
                Ok(None)
            }
            Mechanism::Ip6 { network, prefix } => {
                if let IpAddr::V6(ip) = query.client_ip
                    && prefix_matches_v6(ip, *network, *prefix)
                {
                    return Ok(Some(format_ip6_mechanism(*network, *prefix)));
                }
                Ok(None)
            }
            Mechanism::A {
                domain_spec,
                prefix4,
                prefix6,
            } => {
                state.budget.charge_lookup()?;
                let target = self.expand_target(query, domain_spec.as_ref(), domain, state);
                if !is_queryable_domain(&target) {
                    return Ok(None);
                }
                match query.client_ip {
                    IpAddr::V4(ip) => {
                        let addresses = self.lookup_a(&target, state).await?;
                        if addresses
                            .iter()
                            .any(|address| prefix_matches_v4(ip, *address, *prefix4))
                        {
                            Ok(Some(format!("a:{target}")))
                        } else {
                            Ok(None)
                        }
                    }
                    IpAddr::V6(ip) => {
                        let addresses = self.lookup_aaaa(&target, state).await?;
                        if addresses
                            .iter()
                            .any(|address| prefix_matches_v6(ip, *address, *prefix6))
                        {
                            Ok(Some(format!("a:{target}")))
                        } else {
                            Ok(None)
                        }
                    }
                }
            }
            Mechanism::Mx {
                domain_spec,
                prefix4,
                prefix6,
            } => {
                state.budget.charge_lookup()?;
                let target = self.expand_target(query, domain_spec.as_ref(), domain, state);
                if !is_queryable_domain(&target) {
                    return Ok(None);
                }
                let mut exchanges = match self.resolver.lookup_mx(&target).await {
                    Ok(exchanges) => exchanges,
                    Err(DnsError::NxDomain) => {
                        state.budget.charge_void()?;
                        return Ok(None);
                    }
                    Err(_) => return Err(SpfProblem::DnsTempError),
                };
                if exchanges.is_empty() {
                    state.budget.charge_void()?;
                    return Ok(None);
                }
                // §4.6.4：`mx` 展开的地址记录查询上限 10，超出 → permerror。
                if exchanges.len() > MAX_MX_ADDRESSES {
                    return Err(SpfProblem::TooManyMxAddresses);
                }
                exchanges.sort_by_key(|mx| mx.preference);
                for mx in exchanges {
                    let matched = match query.client_ip {
                        IpAddr::V4(ip) => self
                            .lookup_a(&mx.exchange, state)
                            .await?
                            .iter()
                            .any(|address| prefix_matches_v4(ip, *address, *prefix4)),
                        IpAddr::V6(ip) => self
                            .lookup_aaaa(&mx.exchange, state)
                            .await?
                            .iter()
                            .any(|address| prefix_matches_v6(ip, *address, *prefix6)),
                    };
                    if matched {
                        return Ok(Some(format!("mx:{target}")));
                    }
                }
                Ok(None)
            }
            Mechanism::Include(spec) => {
                state.budget.charge_lookup()?;
                let target = self.expand_target(query, Some(spec), domain, state);
                if !is_queryable_domain(&target) {
                    return Err(SpfProblem::IncludePermError(target));
                }
                // §6.2：include 递归不得使用目标域的 exp。
                let outcome = self
                    .check_domain(query, target.clone(), state, 0, false)
                    .await;
                match outcome.verdict {
                    SpfVerdict::Pass => Ok(Some(format!("include:{target}"))),
                    SpfVerdict::Fail | SpfVerdict::Softfail | SpfVerdict::Neutral => Ok(None),
                    SpfVerdict::TempError => Err(SpfProblem::DnsTempError),
                    SpfVerdict::PermError | SpfVerdict::None => {
                        Err(SpfProblem::IncludePermError(target))
                    }
                }
            }
            Mechanism::Exists(spec) => {
                state.budget.charge_lookup()?;
                let target = self.expand_target(query, Some(spec), domain, state);
                if !is_queryable_domain(&target) {
                    return Ok(None);
                }
                match self.lookup_a(&target, state).await {
                    Ok(addresses) if !addresses.is_empty() => Ok(Some(format!("exists:{target}"))),
                    Ok(_) => Ok(None),
                    Err(problem) => Err(problem),
                }
            }
            Mechanism::Ptr { domain_spec } => {
                if !self.config.allow_ptr {
                    // 项目取舍：不实现 ptr，按“永不匹配”处理且不消耗 DNS（§1.4）。
                    return Ok(None);
                }
                state.budget.charge_lookup()?;
                let scope = self.expand_target(query, domain_spec.as_ref(), domain, state);
                if !is_queryable_domain(&scope) {
                    return Ok(None);
                }
                let names = match self.resolver.lookup_ptr(query.client_ip).await {
                    Ok(names) => names,
                    Err(DnsError::NxDomain) => {
                        state.budget.charge_void()?;
                        return Ok(None);
                    }
                    Err(_) => return Err(SpfProblem::DnsTempError),
                };
                if names.is_empty() {
                    state.budget.charge_void()?;
                    return Ok(None);
                }
                for name in names.iter().take(MAX_PTR_ADDRESSES) {
                    let validated = match query.client_ip {
                        IpAddr::V4(ip) => self.lookup_a(name, state).await?.contains(&ip),
                        IpAddr::V6(ip) => self.lookup_aaaa(name, state).await?.contains(&ip),
                    };
                    if validated {
                        let normalized = normalize_domain(name);
                        if state.validated_ptr.is_none() {
                            state.validated_ptr = Some(normalized.clone());
                        }
                        if normalized == scope || normalized.ends_with(&format!(".{scope}")) {
                            return Ok(Some(format!("ptr:{scope}")));
                        }
                    }
                }
                Ok(None)
            }
        }
    }

    /// 展开 mechanism 的 domain-spec；缺省用当前 `<domain>`。
    fn expand_target(
        &self,
        query: &SpfQuery,
        spec: Option<&MacroString>,
        domain: &str,
        state: &EvalState,
    ) -> String {
        match spec {
            Some(spec) => {
                let ctx = self.macro_context(query, domain, state);
                spec.expand_domain(&ctx)
            }
            None => domain.to_string(),
        }
    }

    /// `a`/`mx`/`ptr` 的地址记录查询：空 / NXDOMAIN 计 void，临时错误上抛。
    async fn lookup_a(
        &self,
        name: &str,
        state: &mut EvalState,
    ) -> Result<Vec<Ipv4Addr>, SpfProblem> {
        match self.resolver.lookup_a(name).await {
            Ok(addresses) => {
                if addresses.is_empty() {
                    state.budget.charge_void()?;
                }
                Ok(addresses)
            }
            Err(DnsError::NxDomain) => {
                state.budget.charge_void()?;
                Ok(Vec::new())
            }
            Err(_) => Err(SpfProblem::DnsTempError),
        }
    }

    async fn lookup_aaaa(
        &self,
        name: &str,
        state: &mut EvalState,
    ) -> Result<Vec<Ipv6Addr>, SpfProblem> {
        match self.resolver.lookup_aaaa(name).await {
            Ok(addresses) => {
                if addresses.is_empty() {
                    state.budget.charge_void()?;
                }
                Ok(addresses)
            }
            Err(DnsError::NxDomain) => {
                state.budget.charge_void()?;
                Ok(Vec::new())
            }
            Err(_) => Err(SpfProblem::DnsTempError),
        }
    }

    /// 构造宏上下文（借用 `state.validated_ptr`）。
    fn macro_context<'c>(
        &'c self,
        query: &'c SpfQuery,
        domain: &'c str,
        state: &'c EvalState,
    ) -> MacroContext<'c> {
        MacroContext {
            sender: &query.sender,
            sender_local: &query.sender_local,
            sender_domain: &query.sender_domain,
            domain,
            ip: query.client_ip,
            helo: &query.helo,
            receiver: &query.receiver,
            validated_ptr: state.validated_ptr.as_deref(),
            timestamp: time_now(),
        }
    }

    /// `exp` 文本查询与展开（§6.2）。失败一律返回 `None`（用默认解释文本）。
    async fn eval_exp(
        &self,
        query: &SpfQuery,
        spec: &MacroString,
        domain: &str,
        state: &mut EvalState,
    ) -> Option<String> {
        let target = {
            let ctx = self.macro_context(query, domain, state);
            spec.expand_domain(&ctx)
        };
        if !is_queryable_domain(&target) {
            return None;
        }
        // §6.2：exp 查询不计入 10 次 term 预算；RCODE 非 0 / 0 条 / 多条 / 语法错 → 无解释。
        let records = self.resolver.lookup_txt(&target).await.ok()?;
        if records.len() != 1 {
            return None;
        }
        let text = records[0].to_lossy_string();
        let macro_text = MacroString::parse(&text, true).ok()?;
        let expanded = {
            let ctx = self.macro_context(query, domain, state);
            macro_text.expand(&ctx)
        };
        Some(sanitize_explanation(&expanded))
    }
}

struct EvalState {
    budget: Budget,
    validated_ptr: Option<String>,
}

/// DNS 预算（§4.6.4）。
struct Budget {
    lookups: u8,
    void_lookups: u8,
    max_lookups: u8,
    max_void_lookups: u8,
    deadline: Instant,
}

impl Budget {
    fn new(config: SpfConfig, started: Instant) -> Self {
        Self {
            lookups: 0,
            void_lookups: 0,
            max_lookups: config.max_lookups,
            max_void_lookups: config.max_void_lookups,
            deadline: started + config.time_budget,
        }
    }

    fn charge_lookup(&mut self) -> Result<(), SpfProblem> {
        if self.lookups >= self.max_lookups {
            return Err(SpfProblem::TooManyLookups);
        }
        self.lookups += 1;
        Ok(())
    }

    fn charge_void(&mut self) -> Result<(), SpfProblem> {
        if self.void_lookups >= self.max_void_lookups {
            return Err(SpfProblem::VoidLookupLimit);
        }
        self.void_lookups += 1;
        Ok(())
    }

    fn check_time(&self) -> Result<(), SpfProblem> {
        if Instant::now() > self.deadline {
            return Err(SpfProblem::Timeout);
        }
        Ok(())
    }
}

/// 一次递归求值的结果。
#[derive(Debug, Clone)]
struct Outcome {
    verdict: SpfVerdict,
    mechanism: Option<String>,
    qualifier: Option<SpfQualifier>,
    exp_text: Option<String>,
    problem: Option<SpfProblem>,
}

impl Outcome {
    fn none(problem: SpfProblem) -> Self {
        Self {
            verdict: SpfVerdict::None,
            mechanism: None,
            qualifier: None,
            exp_text: None,
            problem: Some(problem),
        }
    }

    fn neutral() -> Self {
        Self {
            verdict: SpfVerdict::Neutral,
            mechanism: None,
            qualifier: None,
            exp_text: None,
            problem: None,
        }
    }

    fn temp(problem: SpfProblem) -> Self {
        Self {
            verdict: SpfVerdict::TempError,
            mechanism: None,
            qualifier: None,
            exp_text: None,
            problem: Some(problem),
        }
    }

    fn perm(problem: SpfProblem) -> Self {
        Self {
            verdict: SpfVerdict::PermError,
            mechanism: None,
            qualifier: None,
            exp_text: None,
            problem: Some(problem),
        }
    }
}

fn problem_is_temporary(problem: &SpfProblem) -> bool {
    matches!(problem, SpfProblem::DnsTempError | SpfProblem::Timeout)
}

/// 当前 Unix 秒（宏 `%{t}` 用；注入式测试不依赖真实时间）。
fn time_now() -> i64 {
    time::OffsetDateTime::now_utc().unix_timestamp()
}

fn prefix_matches_v4(ip: Ipv4Addr, network: Ipv4Addr, prefix: u8) -> bool {
    if prefix == 0 {
        return true;
    }
    let mask = u32::MAX << (32 - u32::from(prefix));
    (u32::from(ip) & mask) == (u32::from(network) & mask)
}

fn prefix_matches_v6(ip: Ipv6Addr, network: Ipv6Addr, prefix: u8) -> bool {
    if prefix == 0 {
        return true;
    }
    let mask = u128::MAX << (128 - u32::from(prefix));
    (u128::from(ip) & mask) == (u128::from(network) & mask)
}

fn format_ip4_mechanism(network: Ipv4Addr, prefix: u8) -> String {
    if prefix == 32 {
        format!("ip4:{network}")
    } else {
        format!("ip4:{network}/{prefix}")
    }
}

fn format_ip6_mechanism(network: Ipv6Addr, prefix: u8) -> String {
    if prefix == 128 {
        format!("ip6:{network}")
    } else {
        format!("ip6:{network}/{prefix}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prefix_matching_handles_zero_and_boundaries() {
        let network: Ipv4Addr = "192.0.2.0".parse().unwrap();
        assert!(prefix_matches_v4(
            "192.0.2.10".parse().unwrap(),
            network,
            24
        ));
        assert!(!prefix_matches_v4(
            "192.0.3.10".parse().unwrap(),
            network,
            24
        ));
        assert!(prefix_matches_v4(
            "203.0.113.1".parse().unwrap(),
            network,
            0
        ));

        let network: Ipv6Addr = "2001:db8::".parse().unwrap();
        assert!(prefix_matches_v6(
            "2001:db8::1".parse().unwrap(),
            network,
            32
        ));
        assert!(!prefix_matches_v6(
            "2001:db9::1".parse().unwrap(),
            network,
            32
        ));
    }
}
