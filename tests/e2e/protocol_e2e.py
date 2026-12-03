import smtplib, ssl, imaplib, sys, os

# 端口与账号可用环境变量覆盖（生产验收：E2E_* 设为 25/587/465/993/995 等）
PORT_IN = int(os.environ.get("E2E_SMTP_PORT", "10025"))
PORT_SUB = int(os.environ.get("E2E_SUBMISSION_PORT", "10587"))
PORT_SUBS = int(os.environ.get("E2E_SUBMISSIONS_PORT", "10465"))
PORT_IMAPS = int(os.environ.get("E2E_IMAPS_PORT", "10993"))
PORT_POP3S = int(os.environ.get("E2E_POP3S_PORT", "10995"))
AUTH_USER = os.environ.get("E2E_AUTH_USER", "admin")
AUTH_PASS = os.environ.get("E2E_AUTH_PASS", "<SET-ME>")
ADMIN_ADDR = os.environ.get("E2E_ADMIN_ADDR", "admin@example.com")
# 入站测试发件人：生产开启 spf_enforce 时必须是 SPF none/pass 的地址（如 @localhost）
INBOUND_FROM = os.environ.get("E2E_INBOUND_FROM", "someone@example.com")

ctx = ssl._create_unverified_context()
ok = []
def step(name, fn):
    try:
        fn(); ok.append(name); print(f"PASS {name}")
    except Exception as e:
        print(f"FAIL {name}: {e!r}"); sys.exit(1)

# 1. 25 入站
def inbound():
    s = smtplib.SMTP('127.0.0.1', PORT_IN, timeout=10)
    s.ehlo('client.example')
    s.sendmail(INBOUND_FROM, [ADMIN_ADDR], f'Subject: hello inbound\r\nFrom: {INBOUND_FROM}\r\n\r\nbody one\r\n')
    s.quit()
step('SMTP 25 入站投递', inbound)

# 2. 587 STARTTLS + AUTH + 本地投递到 mail. 域
def submission():
    s = smtplib.SMTP('127.0.0.1', PORT_SUB, timeout=10)
    s.ehlo('client.example')
    s.starttls(context=ctx)
    s.ehlo('client.example')
    s.login(AUTH_USER, AUTH_PASS)
    s.sendmail(ADMIN_ADDR, [ADMIN_ADDR.replace('@', '@mail.')] if False else ['admin@mail.example.com'], 'Subject: hello submission\r\n\r\nbody two\r\n')
    s.quit()
step('587 STARTTLS+AUTH 提交', submission)

# 3. 465 隐式 TLS
def submissions():
    s = smtplib.SMTP_SSL('127.0.0.1', PORT_SUBS, timeout=10, context=ctx)
    s.ehlo('client.example')
    s.login(AUTH_USER, AUTH_PASS)
    s.sendmail(ADMIN_ADDR, [ADMIN_ADDR], 'Subject: hello 465\r\n\r\nbody three\r\n')
    s.quit()
step('465 隐式 TLS 提交', submissions)

# 4. 未知用户必须在 RCPT 阶段被拒（不能收下再退信）
def unknown_rcpt():
    s = smtplib.SMTP('127.0.0.1', PORT_IN, timeout=10)
    s.ehlo('client.example')
    code, msg = s.mail(INBOUND_FROM)
    assert code == 250, (code, msg)
    code, msg = s.rcpt('nobody@example.com')
    assert code == 550, (code, msg)
    s.quit()
step('未知用户 RCPT 即 550', unknown_rcpt)

# 5. IMAPS 登录 + 收件
def imap():
    m = imaplib.IMAP4_SSL('127.0.0.1', PORT_IMAPS, ssl_context=ctx)
    m.login(AUTH_USER, AUTH_PASS)
    typ, data = m.select('INBOX')
    assert typ == 'OK', (typ, data)
    typ, data = m.fetch('1:*', '(UID FLAGS RFC822.SIZE BODY[HEADER.FIELDS (SUBJECT)])')
    assert typ == 'OK', data
    blob = b' '.join(x[1] if isinstance(x, tuple) else x for x in data if x)
    assert b'hello inbound' in blob, blob[:300]
    assert b'hello submission' in blob, blob[:300]
    m.logout()
step('IMAPS 登录并 FETCH 三封', imap)

# 6. 未认证提交必须 530
def anon_submission():
    s = smtplib.SMTP('127.0.0.1', PORT_SUB, timeout=10)
    s.ehlo('client.example')
    code, msg = s.mail(ADMIN_ADDR)
    assert code == 530, (code, msg)
    s.quit()
step('未认证 587 发信 530', anon_submission)

# 7. POP3S（995）：STAT/LIST/UIDL/RETR/QUIT
def pop3():
    import poplib
    p = poplib.POP3_SSL('127.0.0.1', PORT_POP3S, context=ctx, timeout=10)
    p.user(AUTH_USER)
    p.pass_(AUTH_PASS)
    count, size = p.stat()
    assert count >= 3, (count, size)
    msg = p.retr(1)
    blob = b'\n'.join(msg[1])
    assert b'Return-Path' in blob, blob[:200]
    uidl = p.uidl()
    assert len(uidl[1]) == count
    p.quit()
step('POP3S STAT/RETR/UIDL/QUIT', pop3)

print("ALL", len(ok), "PASS")
