//! 出站队列的数据模型（web-api.md §6.3）。

use serde::{Deserialize, Serialize};

use super::Paging;
use crate::timefmt::Ts;

// ---------------------------------------------------------------------------
// 队列
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QueueState {
    Queued,
    Deferred,
    Delivering,
    Failed,
}

impl QueueState {
    pub fn as_str(self) -> &'static str {
        match self {
            QueueState::Queued => "queued",
            QueueState::Deferred => "deferred",
            QueueState::Delivering => "delivering",
            QueueState::Failed => "failed",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct QueueItem {
    pub id: String,
    pub from: String,
    pub to: String,
    pub subject: Option<String>,
    pub size_bytes: u64,
    pub attempts: u32,
    pub state: QueueState,
    pub created_at: Ts,
    pub next_attempt_at: Option<Ts>,
    pub last_error: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct QueueQuery {
    #[serde(default)]
    pub state: Option<QueueState>,
    #[serde(default)]
    pub q: Option<String>,
    #[serde(default)]
    pub page: Option<u32>,
    #[serde(default)]
    pub per_page: Option<u32>,
}

#[derive(Debug, Clone, Default)]
pub struct QueueListQuery {
    pub state: Option<QueueState>,
    pub search: Option<String>,
    pub paging: Option<Paging>,
}
