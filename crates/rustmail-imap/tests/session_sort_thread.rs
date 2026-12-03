//! `SORT` / `THREAD` 协议级验收（`RFC 5256`；`imap-extensions.md` §2.5.1/§2.5.2）。

mod support;

use support::TestServer;

fn message(headers: &str, body: &str) -> Vec<u8> {
    format!("{headers}\r\n{body}\r\n").into_bytes()
}

#[tokio::test]
async fn sort_by_size_ascending_and_reverse() {
    let server = TestServer::new();
    server.append("INBOX", &message("Subject: big\r\n", &"x".repeat(300)));
    server.append("INBOX", &message("Subject: small\r\n", "xx"));
    server.append("INBOX", &message("Subject: medium\r\n", &"y".repeat(100)));

    let mut client = server.connect().await;
    client.login().await;
    client
        .command("s1", "SELECT INBOX")
        .await
        .assert_tagged("s1 OK");

    let ascending = client.command("a1", "SORT (SIZE) US-ASCII ALL").await;
    ascending.assert_tagged("a1 OK");
    assert_eq!(ascending.text(), "* SORT 2 3 1", "{ascending:?}");

    let descending = client
        .command("a2", "SORT (REVERSE SIZE) US-ASCII ALL")
        .await;
    assert_eq!(descending.text(), "* SORT 1 3 2", "{descending:?}");

    let uid = client.command("a3", "UID SORT (SIZE) US-ASCII ALL").await;
    assert_eq!(uid.text(), "* SORT 2 3 1", "UID SORT 输出 UID: {uid:?}");
}

#[tokio::test]
async fn sort_by_date_header() {
    let server = TestServer::new();
    server.append(
        "INBOX",
        &message(
            "Subject: late\r\nDate: Mon, 3 Jan 2024 10:00:00 +0000\r\n",
            "c",
        ),
    );
    server.append(
        "INBOX",
        &message(
            "Subject: early\r\nDate: Mon, 1 Jan 2024 10:00:00 +0000\r\n",
            "a",
        ),
    );
    server.append(
        "INBOX",
        &message(
            "Subject: middle\r\nDate: Tue, 2 Jan 2024 10:00:00 +0000\r\n",
            "b",
        ),
    );

    let mut client = server.connect().await;
    client.login().await;
    client
        .command("s1", "SELECT INBOX")
        .await
        .assert_tagged("s1 OK");
    let sorted = client.command("a1", "SORT (DATE) UTF-8 ALL").await;
    assert_eq!(sorted.text(), "* SORT 2 3 1", "{sorted:?}");
    let reverse = client.command("a2", "SORT (REVERSE DATE) UTF-8 ALL").await;
    assert_eq!(reverse.text(), "* SORT 1 3 2", "{reverse:?}");
}

#[tokio::test]
async fn sort_by_base_subject_ignores_reply_prefix() {
    let server = TestServer::new();
    server.append("INBOX", &message("Subject: Zebra\r\n", "1"));
    server.append("INBOX", &message("Subject: Re: Alpha\r\n", "2"));
    server.append("INBOX", &message("Subject: alpha\r\n", "3"));
    server.append("INBOX", &message("Subject: [list] Beta\r\n", "4"));

    let mut client = server.connect().await;
    client.login().await;
    client
        .command("s1", "SELECT INBOX")
        .await
        .assert_tagged("s1 OK");
    let sorted = client.command("a1", "SORT (SUBJECT) US-ASCII ALL").await;
    // base-subject：alpha(2), alpha(3), beta(4), zebra(1)；同键按 UID 稳定排序。
    assert_eq!(sorted.text(), "* SORT 2 3 4 1", "{sorted:?}");
}

#[tokio::test]
async fn sort_applies_search_criteria_and_rejects_bad_charset() {
    let server = TestServer::new();
    server.append("INBOX", &message("Subject: keep\r\n", "1"));
    server.append("INBOX", &message("Subject: drop\r\n", "2"));
    let mut client = server.connect().await;
    client.login().await;
    client
        .command("s1", "SELECT INBOX")
        .await
        .assert_tagged("s1 OK");
    client
        .command("a1", "STORE 2 +FLAGS (\\Deleted)")
        .await
        .assert_tagged("a1 OK");
    let sorted = client.command("a2", "SORT (SIZE) US-ASCII UNDELETED").await;
    assert_eq!(sorted.text(), "* SORT 1", "{sorted:?}");

    let bad = client.command("a3", "SORT (SIZE) KOI8-R ALL").await;
    bad.assert_tagged("a3 NO");
    assert!(bad.tagged.contains("[BADCHARSET"), "{bad:?}");
}

#[tokio::test]
async fn thread_references_builds_reply_chain() {
    let server = TestServer::new();
    server.append(
        "INBOX",
        &message("Message-ID: <a@example>\r\nSubject: root\r\n", "a"),
    );
    server.append(
        "INBOX",
        &message(
            "Message-ID: <b@example>\r\nReferences: <a@example>\r\nSubject: Re: root\r\n",
            "b",
        ),
    );
    server.append(
        "INBOX",
        &message(
            "Message-ID: <c@example>\r\nReferences: <a@example> <b@example>\r\nSubject: Re: root\r\n",
            "c",
        ),
    );

    let mut client = server.connect().await;
    client.login().await;
    client
        .command("s1", "SELECT INBOX")
        .await
        .assert_tagged("s1 OK");
    let thread = client.command("a1", "THREAD REFERENCES UTF-8 ALL").await;
    thread.assert_tagged("a1 OK");
    assert_eq!(thread.text(), "* THREAD (1 (2 (3)))", "{thread:?}");

    let uid_thread = client
        .command("a2", "UID THREAD REFERENCES UTF-8 ALL")
        .await;
    assert_eq!(uid_thread.text(), "* THREAD (1 (2 (3)))", "{uid_thread:?}");
}

#[tokio::test]
async fn thread_orderedsubject_groups_by_base_subject() {
    let server = TestServer::new();
    server.append(
        "INBOX",
        &message("Subject: Re: Topic\r\nMessage-ID: <t1@x>\r\n", "1"),
    );
    server.append(
        "INBOX",
        &message("Subject: Topic\r\nMessage-ID: <t2@x>\r\n", "2"),
    );
    server.append(
        "INBOX",
        &message("Subject: Other\r\nMessage-ID: <o1@x>\r\n", "3"),
    );
    let mut client = server.connect().await;
    client.login().await;
    client
        .command("s1", "SELECT INBOX")
        .await
        .assert_tagged("s1 OK");
    let thread = client
        .command("a1", "THREAD ORDEREDSUBJECT US-ASCII ALL")
        .await;
    thread.assert_tagged("a1 OK");
    assert_eq!(thread.text(), "* THREAD (1 2)(3)", "{thread:?}");
}

#[tokio::test]
async fn thread_reference_cycle_does_not_hang() {
    let server = TestServer::new();
    server.append(
        "INBOX",
        &message(
            "Message-ID: <a@x>\r\nReferences: <b@x>\r\nSubject: cycle\r\n",
            "a",
        ),
    );
    server.append(
        "INBOX",
        &message(
            "Message-ID: <b@x>\r\nReferences: <a@x>\r\nSubject: cycle\r\n",
            "b",
        ),
    );
    let mut client = server.connect().await;
    client.login().await;
    client
        .command("s1", "SELECT INBOX")
        .await
        .assert_tagged("s1 OK");
    let thread = client.command("a1", "THREAD REFERENCES US-ASCII ALL").await;
    thread.assert_tagged("a1 OK");
    // 环路被断开成根，不能出现死循环/重复 UID。
    for uid in ['1', '2'] {
        assert_eq!(
            thread.text().matches(uid).count(),
            1,
            "UID {uid} 只能出现一次: {thread:?}"
        );
    }
}

#[tokio::test]
async fn sort_empty_result_returns_empty_line() {
    let server = TestServer::new();
    let mut client = server.connect().await;
    client.login().await;
    client
        .command("s1", "SELECT INBOX")
        .await
        .assert_tagged("s1 OK");
    let sorted = client.command("a1", "SORT (DATE) US-ASCII ALL").await;
    sorted.assert_tagged("a1 OK");
    assert_eq!(sorted.text(), "* SORT", "{sorted:?}");
    let thread = client.command("a2", "THREAD REFERENCES US-ASCII ALL").await;
    assert_eq!(thread.text(), "* THREAD", "{thread:?}");
}

#[tokio::test]
async fn sort_requires_selected_state() {
    let server = TestServer::new();
    let mut client = server.connect().await;
    client.login().await;
    client
        .command("a1", "SORT (DATE) US-ASCII ALL")
        .await
        .assert_tagged("a1 BAD");
    client
        .command("a2", "THREAD REFERENCES US-ASCII ALL")
        .await
        .assert_tagged("a2 BAD");
}
