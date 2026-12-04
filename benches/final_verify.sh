#!/usr/bin/env bash
set -uo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."
echo "=== 1. fmt ==="
cargo fmt --all --check >/dev/null 2>&1 && echo "PASS" || echo "FAIL"
echo "=== 2. clippy ==="
cargo clippy --workspace --all-targets -- -D warnings >/dev/null 2>&1 && echo "PASS" || echo "FAIL"
echo "=== 3. tests ==="
cargo test --workspace 2>&1 | grep -E 'test result' | awk '{s+=$4; if($3=="FAILED") f=1} END{print "tests=" s, "failed=" f+0}'
echo "=== 4. E2E ==="
rm -rf /tmp/fv && mkdir -p /tmp/fv/{data,mail,spool,tls}
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -keyout /tmp/fv/tls/key.pem -out /tmp/fv/tls/cert.pem -days 3 -nodes -subj "/CN=localhost" -addext "subjectAltName=DNS:localhost" 2>/dev/null
sed 's#/tmp/rustmail-e2e#/tmp/fv#g' tests/e2e/config.example.toml > /tmp/fv/config.toml
./target/release/rustmail user add admin --password "<SET-ME>" --config /tmp/fv/config.toml >/dev/null
./target/release/rustmail --config /tmp/fv/config.toml > /tmp/fv/server.log 2>&1 &
SRV=$!
sleep 3
python3 tests/e2e/protocol_e2e.py 2>&1 | tail -1
echo "=== 5. 空载 RSS ==="
grep VmRSS /proc/$SRV/status | awk '{print $2" KB"}'
echo "=== 6. 1000 空闲 IMAPS ==="
bash -c "ulimit -n 16384; python3 tests/e2e/idle_conns.py 1000 10993" 2>&1 | tail -2
echo "=== 7. Web 面板 API 冒烟 ==="
curl -s -c /tmp/fv/cookies -X POST http://127.0.0.1:18443/api/login -H 'Content-Type: application/json' -d '{"username":"admin","password":"<SET-ME>"}' -o /tmp/fv/login.json -w "login=%{http_code}\n"
curl -s -b /tmp/fv/cookies http://127.0.0.1:18443/api/users -w "\nusers=%{http_code}\n" | tail -2
curl -s -b /tmp/fv/cookies http://127.0.0.1:18443/metrics | grep -cE '^(smtp_queue_depth|mtasts_|rustmail_)' | sed 's/^/metrics_lines=/'
kill $SRV 2>/dev/null
echo "=== 8. 崩溃注入 ==="
bash benches/crash_test.sh 2>&1 | grep -E 'PASS|FAIL' | tr '\n' ' '; echo
echo "=== 9. 慢速攻击 ==="
bash benches/slowloris_test.sh 300 5 2>&1 | grep -E 'PASS|已断开|RSS' | tr '\n' ' '; echo
echo "=== 10. 队列积压 ==="
bash benches/queue_backlog_test.sh 200 2>&1 | grep -E 'PASS|消息总数' | tr '\n' ' '; echo
echo "=== DONE ==="
