//! 极简 Prometheus 指标注册表（无第三方依赖）。
//!
//! 只支持 counter 与 gauge —— 邮件服务器的指标需求集中在这两类；histogram 后续按需补。
//! 名称采用 Prometheus 约定：`smtp_sessions_total`、`memory_accounted_bytes`。

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

/// 指标注册表（线程安全，名称到原子计数的映射）。
#[derive(Debug, Default)]
pub struct Metrics {
    counters: Mutex<BTreeMap<String, Arc<AtomicU64>>>,
    gauges: Mutex<BTreeMap<String, Arc<AtomicI64>>>,
    help: Mutex<BTreeMap<String, (&'static str, &'static str)>>,
}

impl Metrics {
    pub fn new() -> Self {
        Self::default()
    }

    /// 取得（必要时创建）一个 counter 句柄；句柄可缓存以避免每次查表。
    pub fn counter(&self, name: &str, help: &'static str) -> Counter {
        let mut counters = self.counters.lock().expect("metrics 锁未中毒");
        self.help
            .lock()
            .expect("metrics 锁未中毒")
            .insert(name.to_string(), ("counter", help));
        let value = counters
            .entry(name.to_string())
            .or_insert_with(|| Arc::new(AtomicU64::new(0)))
            .clone();
        Counter {
            name: name.to_string(),
            value,
        }
    }

    /// 取得（必要时创建）一个 gauge 句柄。
    pub fn gauge(&self, name: &str, help: &'static str) -> Gauge {
        let mut gauges = self.gauges.lock().expect("metrics 锁未中毒");
        self.help
            .lock()
            .expect("metrics 锁未中毒")
            .insert(name.to_string(), ("gauge", help));
        let value = gauges
            .entry(name.to_string())
            .or_insert_with(|| Arc::new(AtomicI64::new(0)))
            .clone();
        Gauge {
            name: name.to_string(),
            value,
        }
    }

    /// 渲染 Prometheus 文本格式（`/metrics` 端点内容）。
    pub fn render(&self) -> String {
        let help = self.help.lock().expect("metrics 锁未中毒");
        let mut out = String::new();
        let counters = self.counters.lock().expect("metrics 锁未中毒");
        for (name, value) in counters.iter() {
            if let Some((kind, text)) = help.get(name) {
                out.push_str(&format!("# HELP {name} {text}\n# TYPE {name} {kind}\n"));
            }
            out.push_str(&format!("{name} {}\n", value.load(Ordering::Relaxed)));
        }
        let gauges = self.gauges.lock().expect("metrics 锁未中毒");
        for (name, value) in gauges.iter() {
            if let Some((kind, text)) = help.get(name) {
                out.push_str(&format!("# HELP {name} {text}\n# TYPE {name} {kind}\n"));
            }
            out.push_str(&format!("{name} {}\n", value.load(Ordering::Relaxed)));
        }
        out
    }
}

/// 只增计数器句柄。
#[derive(Debug, Clone)]
pub struct Counter {
    name: String,
    value: Arc<AtomicU64>,
}

impl Counter {
    pub fn inc(&self) {
        self.value.fetch_add(1, Ordering::Relaxed);
    }
    pub fn add(&self, n: u64) {
        self.value.fetch_add(n, Ordering::Relaxed);
    }
    pub fn get(&self) -> u64 {
        self.value.load(Ordering::Relaxed)
    }
    pub fn name(&self) -> &str {
        &self.name
    }
}

/// 可增可减的仪表句柄。
#[derive(Debug, Clone)]
pub struct Gauge {
    name: String,
    value: Arc<AtomicI64>,
}

impl Gauge {
    pub fn set(&self, v: i64) {
        self.value.store(v, Ordering::Relaxed);
    }
    pub fn inc(&self) {
        self.value.fetch_add(1, Ordering::Relaxed);
    }
    pub fn dec(&self) {
        self.value.fetch_sub(1, Ordering::Relaxed);
    }
    pub fn get(&self) -> i64 {
        self.value.load(Ordering::Relaxed)
    }
    pub fn name(&self) -> &str {
        &self.name
    }
}

/// 进程级连接计数（全局单例，供协议服务与 /metrics 共用）。
static GLOBAL_CONNS: std::sync::OnceLock<Gauge> = std::sync::OnceLock::new();

pub fn conn_gauge() -> &'static Gauge {
    GLOBAL_CONNS.get_or_init(|| Gauge {
        name: "rustmail_connections".to_string(),
        value: Arc::new(AtomicI64::new(0)),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counter_and_gauge_render_prometheus_text() {
        let m = Metrics::new();
        let c = m.counter("smtp_sessions_total", "SMTP 会话总数");
        c.inc();
        c.add(2);
        let g = m.gauge("memory_accounted_bytes", "内存记账字节数");
        g.set(1024);
        g.dec();
        assert_eq!(c.get(), 3);
        assert_eq!(g.get(), 1023);

        let text = m.render();
        assert!(text.contains("# TYPE smtp_sessions_total counter"));
        assert!(text.contains("smtp_sessions_total 3"));
        assert!(text.contains("# TYPE memory_accounted_bytes gauge"));
        assert!(text.contains("memory_accounted_bytes 1023"));
    }

    #[test]
    fn handles_are_shared_across_lookups() {
        let m = Metrics::new();
        let a = m.counter("x_total", "x");
        a.inc();
        let b = m.counter("x_total", "x");
        assert_eq!(b.get(), 1);
        assert!(Arc::ptr_eq(&a.value, &b.value));
    }

    #[test]
    fn empty_registry_renders_empty() {
        assert!(Metrics::new().render().is_empty());
    }
}
