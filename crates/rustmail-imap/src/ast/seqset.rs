//! `sequence set`（RFC 3501 §4.3、§9）。
//!
//! 解析阶段保留客户端原始写法（含 `*`），归一化到闭区间由 [`SequenceSet::resolve`]
//! 在**知道 mailbox 最大值**之后完成——`*` 的语义依赖上下文（seqno 最大值 / UID 最大值），
//! 解析器不能提前固化。
//!
//! 🔴 端点顺序无关：`4:2` 等价 `2:4`；`559:*` 在最大 UID 为 100 时仍**必须包含最后一封**
//! （RFC 3501 §6.4.8：`*` 是最大 UID，范围按端点排序）。`resolve` 正是这样实现的。

/// `sequence set` 的端点：显式数字或 `*`。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SeqEndpoint {
    /// 非零 32-bit 序列号 / UID。
    Number(u32),
    /// 该 mailbox 的最大 seqno / 最大 UID。
    Star,
}

impl SeqEndpoint {
    pub const fn resolve(&self, max: u32) -> u32 {
        match self {
            Self::Number(value) => *value,
            Self::Star => max,
        }
    }
}

/// 单个条目：`a` 或 `a:b`。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SeqEntry {
    pub from: SeqEndpoint,
    pub to: SeqEndpoint,
}

impl SeqEntry {
    pub const fn single(value: SeqEndpoint) -> Self {
        Self {
            from: value,
            to: value,
        }
    }

    pub const fn range(from: SeqEndpoint, to: SeqEndpoint) -> Self {
        Self { from, to }
    }
}

/// 解析后的 sequence set（按客户端顺序保存，未归一化）。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SequenceSet {
    entries: Vec<SeqEntry>,
}

impl SequenceSet {
    pub(crate) fn from_entries(entries: Vec<SeqEntry>) -> Self {
        Self { entries }
    }

    pub fn entries(&self) -> &[SeqEntry] {
        &self.entries
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// 归一化为**已排序、已合并**的闭区间；端点顺序无关，`*` = `max`。
    ///
    /// `max == 0`（空 mailbox）时返回空集合：RFC 3501 §4.3 要求 `FETCH 1:*` 对空邮箱
    /// 返回 `OK` 且零条 untagged，而不是报错。区间与现存 `[1, max]` 求交后裁剪。
    pub fn resolve(&self, max: u32) -> Vec<(u32, u32)> {
        let mut ranges = Vec::with_capacity(self.entries.len());
        if max == 0 {
            return ranges;
        }
        for entry in &self.entries {
            let first = entry.from.resolve(max);
            let second = entry.to.resolve(max);
            let low = first.min(second).max(1);
            let high = first.max(second).min(max);
            if low <= high {
                ranges.push((low, high));
            }
        }
        ranges.sort_unstable();
        let mut merged: Vec<(u32, u32)> = Vec::with_capacity(ranges.len());
        for (low, high) in ranges {
            match merged.last_mut() {
                // 相邻区间也能合并：seqno 是连续的。
                Some(last) if low <= last.1.saturating_add(1) => last.1 = last.1.max(high),
                _ => merged.push((low, high)),
            }
        }
        merged
    }

    /// 判断 `value` 是否落在集合内（不分配）。
    pub fn contains(&self, max: u32, value: u32) -> bool {
        if max == 0 {
            return false;
        }
        self.entries.iter().any(|entry| {
            let first = entry.from.resolve(max);
            let second = entry.to.resolve(max);
            let low = first.min(second).max(1);
            let high = first.max(second).min(max);
            low <= value && value <= high
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn set(entries: &[(SeqEndpoint, SeqEndpoint)]) -> SequenceSet {
        SequenceSet::from_entries(
            entries
                .iter()
                .map(|(from, to)| SeqEntry::range(*from, *to))
                .collect(),
        )
    }

    #[test]
    fn star_resolves_to_max_and_range_is_order_independent() {
        // RFC 3501 §6.4.8：559:* 在 max=100 时仍包含最后一封。
        let seq = set(&[(SeqEndpoint::Number(559), SeqEndpoint::Star)]);
        assert_eq!(seq.resolve(100), vec![(100, 100)]);
        assert!(seq.contains(100, 100));
        assert!(!seq.contains(100, 99));

        // 4:2 等价 2:4。
        let seq = set(&[(SeqEndpoint::Number(4), SeqEndpoint::Number(2))]);
        assert_eq!(seq.resolve(10), vec![(2, 4)]);
    }

    #[test]
    fn resolve_merges_overlaps_and_adjacent_ranges() {
        let seq = set(&[
            (SeqEndpoint::Number(3), SeqEndpoint::Number(5)),
            (SeqEndpoint::Number(1), SeqEndpoint::Number(2)),
            (SeqEndpoint::Number(5), SeqEndpoint::Number(7)),
        ]);
        assert_eq!(seq.resolve(10), vec![(1, 7)]);
        assert_eq!(seq.resolve(4), vec![(1, 4)]);
    }

    #[test]
    fn empty_mailbox_yields_empty_set() {
        let seq = set(&[(SeqEndpoint::Number(1), SeqEndpoint::Star)]);
        assert!(seq.resolve(0).is_empty());
        assert!(!seq.contains(0, 1));
    }
}
