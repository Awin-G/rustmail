//! 并发写入验收：多任务同时 APPEND 不能丢 UID、不能互相覆盖。

mod common;

use rustmail_store::AsyncStore;

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_appends_do_not_lose_or_reuse_uids() {
    let dir = tempfile::tempdir().unwrap();
    let store = AsyncStore::open(dir.path(), "alice").await.unwrap();
    let mut handles = Vec::new();
    for task in 0..8u32 {
        let store = store.clone();
        handles.push(tokio::spawn(async move {
            let mut uids = Vec::new();
            for index in 0..25u32 {
                let seed = (task * 25 + index) as u8;
                let stored = store
                    .append("INBOX", common::payload(32, seed))
                    .await
                    .expect("并发 APPEND 不应失败");
                uids.push(stored.uid);
            }
            uids
        }));
    }
    let mut all = Vec::new();
    for handle in handles {
        all.extend(handle.await.unwrap());
    }
    all.sort_unstable();
    assert_eq!(all.len(), 200);
    assert_eq!(
        all,
        (1..=200u32).collect::<Vec<_>>(),
        "UID 必须唯一且连续（不能出现重复/空洞）"
    );

    let sync = store.store();
    let inbox = sync.index().mailbox_by_name("INBOX").unwrap().unwrap();
    assert_eq!(inbox.uidnext, 201);
    assert_eq!(sync.index().message_count(inbox.id).unwrap(), 200);
    assert_eq!(common::disk_count(sync, "INBOX"), 200);
    let report = sync.calibrate("INBOX").unwrap();
    assert!(
        !report.is_dirty(),
        "并发写入后索引与磁盘必须一致: {report:?}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_status_reads_do_not_block_or_fail() {
    let dir = tempfile::tempdir().unwrap();
    let store = AsyncStore::open(dir.path(), "alice").await.unwrap();
    let writer = {
        let store = store.clone();
        tokio::spawn(async move {
            for index in 0..50u32 {
                store
                    .append("INBOX", common::payload(16, index as u8))
                    .await
                    .unwrap();
            }
        })
    };
    let reader = {
        let store = store.clone();
        tokio::spawn(async move {
            let mut last = 0u32;
            for _ in 0..50 {
                let (_, stats) = store.status("INBOX").await.unwrap();
                assert!(stats.messages >= last, "统计只能单调增长");
                last = stats.messages;
            }
        })
    };
    writer.await.unwrap();
    reader.await.unwrap();

    let sync = store.store();
    let inbox = sync.index().mailbox_by_name("INBOX").unwrap().unwrap();
    assert_eq!(sync.index().message_count(inbox.id).unwrap(), 50);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn concurrent_flag_updates_serialize_on_one_lock() {
    let dir = tempfile::tempdir().unwrap();
    let store = AsyncStore::open(dir.path(), "alice").await.unwrap();
    for index in 0..4u32 {
        store
            .append("INBOX", common::payload(8, index as u8))
            .await
            .unwrap();
    }
    let mut handles = Vec::new();
    for uid in 1..=4u32 {
        let store = store.clone();
        handles.push(tokio::spawn(async move {
            store
                .set_flags("INBOX", uid, rustmail_store::Flags::SEEN)
                .await
                .unwrap()
        }));
    }
    let mut modseqs = Vec::new();
    for handle in handles {
        modseqs.push(handle.await.unwrap().modseq);
    }
    modseqs.sort_unstable();
    modseqs.dedup();
    assert_eq!(modseqs.len(), 4, "每次 flag 修改必须独立分配 modseq");
    let sync = store.store();
    let inbox = sync.index().mailbox_by_name("INBOX").unwrap().unwrap();
    let messages = sync.index().messages(inbox.id).unwrap();
    assert_eq!(messages.len(), 4);
    assert!(
        messages
            .iter()
            .all(|message| message.flags == rustmail_store::Flags::SEEN)
    );
}
