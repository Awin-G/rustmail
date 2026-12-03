//! 本地时区偏移（只用于通知正文的“本地时间”展示）。
//!
//! 通知正文要求同时给出 UTC 与服务器本地时间（`docs/architecture/notifications.md` §3）。
//! 本项目不引入 `chrono` / `tz-rs`（依赖面控制，见 `docs/architecture/security.md` §6），
//! `time` crate 的 `local-offset` 特性在多线程进程里不可用（tokio 是多线程运行时），
//! 因此这里直接读 `/etc/localtime` 的 **TZif**（RFC 8536）数据，取“当前时刻”的 UTC 偏移。
//!
//! 只做一件事：给出偏移秒数。解析失败/文件缺失/超出认知范围一律返回 `None`，调用方退回
//! UTC（通知正文里仍会写 UTC 时间，功能不降级，只是不显示本地时间）。

use std::time::{SystemTime, UNIX_EPOCH};

/// 系统时区文件（glibc/Arch 约定；`TZ` 环境变量的时区库路径不在本函数处理范围）。
const LOCALTIME_PATH: &str = "/etc/localtime";
/// 只读前 256 KiB：TZif 文件通常 < 4 KiB，大文件（含历史转换）也不会超过这个量级。
const MAX_TZIF_BYTES: u64 = 256 * 1024;
/// TZif 头部长度（magic 4 + version 1 + reserved 15 + 6 × u32 计数）。
const HEADER_BYTES: usize = 44;
/// 允许的偏移范围（RFC 8536 §3.2 与真实时区都在 ±14 小时内）。
const MAX_OFFSET_SECS: i64 = 14 * 3600;

/// 一个数据块的解析结果：转换时刻、各时刻对应的类型下标、类型表（偏移, 是否 DST）。
type TransitionTable = (Vec<i64>, Vec<u8>, Vec<(i32, bool)>);

/// 当前本地时区相对 UTC 的偏移（秒）；拿不到时返回 `None`。
pub(super) fn local_utc_offset_secs() -> Option<i32> {
    let bytes = read_localtime()?;
    let now = SystemTime::now().duration_since(UNIX_EPOCH).ok()?.as_secs() as i64;
    parse_tzif(&bytes, now)
}

fn read_localtime() -> Option<Vec<u8>> {
    use std::io::Read as _;
    let file = std::fs::File::open(LOCALTIME_PATH).ok()?;
    let mut bytes = Vec::with_capacity(4096);
    file.take(MAX_TZIF_BYTES).read_to_end(&mut bytes).ok()?;
    Some(bytes)
}

/// 解析 TZif 数据，返回“`now` 时刻”生效的 UTC 偏移（秒）。
///
/// 支持 v1（32 位转换时间）与 v2/v3/v4（跳过 v1 块，用 64 位转换时间）。
/// v2+ 之后的 POSIX TZ 尾串（`RFC 8536 §3.3`）**不解析**：只用最后一个已记录的转换点；
/// 对 `now` 晚于最后一次转换的时区（如已取消夏令时的地区）这是正确的近似，
/// 对有持续 DST 规则但转换表已用完的时区可能偏差一小时——宁可少一小时显示精度，
/// 也不引入一个完整的 TZ 规则引擎。
pub(super) fn parse_tzif(bytes: &[u8], now: i64) -> Option<i32> {
    let head = Header::parse(bytes, 0)?;
    let v1_len = head.block_len(4)?;
    let (use_64, start) = match head.version {
        0x32..=0x39 => {
            // '2'..='9'：v2+，第二个块用 64 位转换时间。
            (true, HEADER_BYTES.checked_add(v1_len)?)
        }
        _ => (false, 0),
    };
    let head = if use_64 {
        Header::parse(bytes, start)?
    } else {
        head
    };
    let (times, indices, infos) = head.parse_block(bytes, start, use_64)?;
    offset_at(now, &times, &indices, &infos)
}

/// TZif 头部计数。
struct Header {
    version: u8,
    ttisgmtcnt: usize,
    ttisstdcnt: usize,
    leapcnt: usize,
    timecnt: usize,
    typecnt: usize,
    charcnt: usize,
}

impl Header {
    fn parse(bytes: &[u8], at: usize) -> Option<Self> {
        let header = bytes.get(at..at.checked_add(HEADER_BYTES)?)?;
        if &header[..4] != b"TZif" {
            return None;
        }
        let count = |offset: usize| -> Option<usize> {
            let raw = header.get(offset..offset + 4)?;
            usize::try_from(u32::from_be_bytes([raw[0], raw[1], raw[2], raw[3]])).ok()
        };
        Some(Self {
            version: header[4],
            ttisgmtcnt: count(20)?,
            ttisstdcnt: count(24)?,
            leapcnt: count(28)?,
            timecnt: count(32)?,
            typecnt: count(36)?,
            charcnt: count(40)?,
        })
    }

    /// 一个数据块（不含 44 字节头部）的字节数。
    fn block_len(&self, time_size: usize) -> Option<usize> {
        let times = self.timecnt.checked_mul(time_size)?;
        let indices = self.timecnt;
        let infos = self.typecnt.checked_mul(6)?;
        let leaps = self.leapcnt.checked_mul(time_size + 4)?;
        times
            .checked_add(indices)?
            .checked_add(infos)?
            .checked_add(self.charcnt)?
            .checked_add(leaps)?
            .checked_add(self.ttisstdcnt)?
            .checked_add(self.ttisgmtcnt)
    }

    /// 解析转换时间、类型下标与类型表（只保留偏移，忽略缩写与 DST 标记之外的字段）。
    fn parse_block(&self, bytes: &[u8], at: usize, wide: bool) -> Option<TransitionTable> {
        let time_size = if wide { 8 } else { 4 };
        let mut cursor = at.checked_add(HEADER_BYTES)?;
        if bytes.len() < cursor.checked_add(self.block_len(time_size)?)? {
            return None;
        }
        let mut times = Vec::with_capacity(self.timecnt);
        for _ in 0..self.timecnt {
            let chunk = bytes.get(cursor..cursor + time_size)?;
            let seconds = if wide {
                i64::from_be_bytes([
                    chunk[0], chunk[1], chunk[2], chunk[3], chunk[4], chunk[5], chunk[6], chunk[7],
                ])
            } else {
                i64::from(i32::from_be_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]))
            };
            times.push(seconds);
            cursor += time_size;
        }
        let mut indices = Vec::with_capacity(self.timecnt);
        for _ in 0..self.timecnt {
            indices.push(*bytes.get(cursor)?);
            cursor += 1;
        }
        let mut infos = Vec::with_capacity(self.typecnt);
        for _ in 0..self.typecnt {
            let raw = bytes.get(cursor..cursor + 6)?;
            let offset = i32::from_be_bytes([raw[0], raw[1], raw[2], raw[3]]);
            let is_dst = raw[4] != 0;
            infos.push((offset, is_dst));
            cursor += 6;
        }
        Some((times, indices, infos))
    }
}

/// 取 `now` 之后（含）最后一个转换点的类型偏移。
fn offset_at(now: i64, times: &[i64], indices: &[u8], infos: &[(i32, bool)]) -> Option<i32> {
    let offset = match times.iter().rposition(|transition| *transition <= now) {
        Some(index) => {
            let kind = usize::from(*indices.get(index)?);
            infos.get(kind)?.0
        }
        // 早于所有转换点：优先取第一个“标准时间”（非 DST）类型。
        None => match infos.iter().find(|(_, is_dst)| !*is_dst) {
            Some((offset, _)) => *offset,
            None => infos.first()?.0,
        },
    };
    (i64::from(offset).abs() <= MAX_OFFSET_SECS).then_some(offset)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 构造一个最小可用的 TZif v1 数据块（两个转换点 + 两个类型）。
    fn tzif_v1(version: u8, transitions: &[(i32, u8)], infos: &[(i32, bool)]) -> Vec<u8> {
        let mut bytes = Vec::new();
        bytes.extend_from_slice(b"TZif");
        bytes.push(version);
        bytes.extend_from_slice(&[0u8; 15]);
        for count in [
            0u32, // ttisgmtcnt
            0u32, // ttisstdcnt
            0u32, // leapcnt
            transitions.len() as u32,
            infos.len() as u32,
            4u32, // charcnt
        ] {
            bytes.extend_from_slice(&count.to_be_bytes());
        }
        for (at, _) in transitions {
            bytes.extend_from_slice(&at.to_be_bytes());
        }
        for (_, kind) in transitions {
            bytes.push(*kind);
        }
        for (offset, is_dst) in infos {
            bytes.extend_from_slice(&offset.to_be_bytes());
            bytes.push(u8::from(*is_dst));
            bytes.push(0);
        }
        bytes.extend_from_slice(b"UTC\0");
        bytes
    }

    #[test]
    fn v1_uses_last_transition_not_after_now() {
        // 0 → +3600（DST），1_000_000_000 → +7200（更晚的转换）
        let data = tzif_v1(
            0,
            &[(0, 0), (1_000_000_000, 1)],
            &[(0, false), (3600, false), (7200, false)],
        );
        assert_eq!(parse_tzif(&data, 0), Some(0));
        assert_eq!(parse_tzif(&data, 999_999_999), Some(0));
        assert_eq!(parse_tzif(&data, 1_000_000_000), Some(3600));
    }

    #[test]
    fn early_timestamp_falls_back_to_first_standard_type() {
        let data = tzif_v1(0, &[(1_000_000_000, 1)], &[(7200, false), (3600, true)]);
        assert_eq!(
            parse_tzif(&data, 0),
            Some(7200),
            "早于所有转换点时用标准时间"
        );
    }

    #[test]
    fn v2_uses_64_bit_block() {
        // 先写 v1 块（空），再写 v2 块（一个转换点 + 一个类型）。
        let mut bytes = tzif_v1(0x32, &[], &[]);
        // v1 块长度 = 44（v1 头部之后没有数据），v2 头部紧随其后。
        let mut v2 = Vec::new();
        v2.extend_from_slice(b"TZif");
        v2.push(0x32);
        v2.extend_from_slice(&[0u8; 15]);
        for count in [0u32, 0u32, 0u32, 1, 1, 4] {
            v2.extend_from_slice(&count.to_be_bytes());
        }
        v2.extend_from_slice(&1_700_000_000i64.to_be_bytes());
        v2.push(0);
        v2.extend_from_slice(&28_800i32.to_be_bytes());
        v2.push(0);
        v2.push(0);
        v2.extend_from_slice(b"MSK\0");
        bytes.extend_from_slice(&v2);
        assert_eq!(parse_tzif(&bytes, 1_800_000_000), Some(28_800));
    }

    #[test]
    fn garbage_and_truncated_input_is_none() {
        assert_eq!(parse_tzif(b"", 0), None);
        assert_eq!(parse_tzif(b"not a tzif file at all", 0), None);
        let mut truncated = tzif_v1(0, &[(0, 0)], &[(3600, false)]);
        truncated.truncate(HEADER_BYTES + 2);
        assert_eq!(parse_tzif(&truncated, 0), None);
    }

    #[test]
    fn absurd_offsets_are_rejected() {
        let data = tzif_v1(0, &[(0, 0)], &[(100_000, false)]);
        assert_eq!(parse_tzif(&data, 0), None, "超出 ±14h 的偏移按不可信处理");
    }

    #[test]
    fn system_timezone_offset_is_plausible() {
        // 不依赖具体时区：只要求落在 TZif 允许范围内（拿不到文件时是 None）。
        if let Some(offset) = local_utc_offset_secs() {
            assert!(
                (offset as i64).abs() <= MAX_OFFSET_SECS,
                "系统时区偏移异常: {offset}"
            );
        }
    }
}
