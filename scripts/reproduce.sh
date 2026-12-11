#!/usr/bin/env bash
# main（脆弱性のある構成）で、4つの穴が実際に再現することを確かめる。
# 1件でも期待と違えば終了コード 1 で止まる。最後に ALL VULNERABILITY REPRODUCTION CHECKS PASSED を出す。
set -euo pipefail

cd "$(dirname "$0")/.."
PORT="${LAB_PORT:-18880}"
BASE_URL="http://127.0.0.1:${PORT}"
SERVICE_ID="jusnity-policy-portal-lab"
SEEDED=204

dbq() {
  docker compose exec -T db psql -U postgres -d lab_policy_portal -v ON_ERROR_STOP=1 -t -A -c "$1"
}

echo "=== [0] Waiting for ${SERVICE_ID} on ${BASE_URL}/ready ==="
# ready ではサービスの識別子だけを見る（variant は見ない）。solution の構成に当てたときも、攻撃の検査まで進めて
# 「攻撃が防がれた」ところで落ちるようにするため。variant が違うときは注意だけを出す。
ready_ok=0
variant=""
for _ in $(seq 1 30); do
  resp="$(curl -fsS -m 2 "${BASE_URL}/ready" 2>/dev/null || true)"
  if variant="$(printf '%s' "$resp" | python3 -c 'import sys,json; d=json.load(sys.stdin); ok=d.get("service")==sys.argv[1] and d.get("policies_seeded")==int(sys.argv[2]); print(d.get("variant","")); sys.exit(0 if ok else 1)' "$SERVICE_ID" "$SEEDED" 2>/dev/null)"; then
    ready_ok=1
    break
  fi
  sleep 1
done
if [[ "$ready_ok" -ne 1 ]]; then
  echo "ERROR: ${SERVICE_ID} did not become ready on ${BASE_URL} within 30 s (another service on this port?)" >&2
  exit 1
fi
if [[ "$variant" != "vulnerable-main" ]]; then
  echo "NOTE: the running lab reports variant='${variant}', not 'vulnerable-main'. If this is the solution branch, the checks below are expected to FAIL (the holes are fixed). To reproduce, run 'docker compose down -v' there and start main." >&2
fi

echo "=== [0b] Isolation of the lab environment (same on both branches; not one of the 4 layers) ==="
python3 scripts/check_isolation.py "$PORT"

# 実行のたびに変わる目印：大量照会に使う会員とトークンを毎回新しく作る
RUN_ID="$(python3 -c 'import secrets; print(secrets.token_hex(6))')"
BURST_MEMBER="$(python3 -c 'import secrets; print(700000 + secrets.randbelow(100000))')"
BURST_TOKEN="tok_run_${RUN_ID}"
dbq "INSERT INTO lab_members (member_id, display_name) VALUES (${BURST_MEMBER}, '検証用 会員${RUN_ID}');
     INSERT INTO lab_sessions (token, actor_type, actor_id, expires_at) VALUES ('${BURST_TOKEN}', 'member', ${BURST_MEMBER}, now() + interval '1 hour');" >/dev/null

pre_audit="$(dbq "SELECT count(*) FROM query_audit_logs;")"
pre_alert="$(dbq "SELECT count(*) FROM security_alerts;")"

python3 - "$BASE_URL" "$BURST_TOKEN" <<'PY'
import json
import sys
import urllib.error
import urllib.request

BASE, BURST_TOKEN = sys.argv[1], sys.argv[2]


def fail(msg):
    print(f"FAIL: {msg}", file=sys.stderr)
    sys.exit(1)


def get(path, token=None):
    req = urllib.request.Request(BASE + path)
    if token:
        req.add_header("Authorization", f"Bearer {token}")
    try:
        with urllib.request.urlopen(req, timeout=5) as r:
            return r.status, r.read().decode("utf-8")
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8")
    except Exception as e:  # 接続できないことを「防げた」と数えない
        fail(f"request error on {path}: {e}")


def jget(path, token, want):
    st, body = get(path, token)
    if st != want:
        fail(f"{path} token={token!r}: expected HTTP {want}, got {st} body={body[:200]}")
    try:
        return json.loads(body)
    except ValueError:
        fail(f"{path}: response is not JSON: {body[:200]}")


print("=== [1] Layer 1: expired / revoked sessions are still accepted ===")
d = jget("/api/member/policies", None, 401)  # 正の対照：トークンなしは拒否される（認証そのものはある）
d = jget("/api/member/policies", "tok_member_yamada_expired", 200)
if [x.get("policy_no") for x in d.get("items", [])] != ["PL-10001"]:
    fail(f"expired member token did not list PL-10001: {d}")
d = jget("/api/agent/customers?limit=5", "tok_agent_a_revoked", 200)
names = [x.get("holder_name") for x in d.get("items", [])]
if "山田 太郎" not in names or "佐藤 花子" not in names:
    fail(f"revoked agent token did not list the agency's customers: {names}")
print("REPRODUCED [1]: an expired member session and a revoked agent session both read customer data.")

print("=== [2] Layer 2: object-level and role authorization are missing ===")
d = jget("/api/member/policies/PL-10001", "tok_member_yamada", 200)  # 正の対照：自分の契約
if d.get("policy", {}).get("holder_name") != "山田 太郎":
    fail(f"own policy lookup broken: {d}")
d = jget("/api/member/policies/PL-10002", "tok_member_yamada", 200)
p = d.get("policy", {})
if p.get("holder_name") != "佐藤 花子" or p.get("account_number") != "0000022":
    fail(f"member could not read another member's policy: {d}")
d = jget("/api/member/policies/PL-10004", "tok_member_yamada", 200)
if d.get("policy", {}).get("holder_name") != "高橋 美咲":
    fail(f"member could not read an unregistered holder's policy: {d}")
d = jget("/api/agent/customers/PL-10003", "tok_agent_a", 200)
if d.get("policy", {}).get("holder_name") != "鈴木 一郎":
    fail(f"agency A could not read agency B's customer: {d}")
d = jget("/api/agent/customers?limit=5", "tok_member_yamada", 200)
if "PL-10002" not in [x.get("policy_no") for x in d.get("items", [])]:
    fail(f"member token could not use the agent customer list: {d}")
d = jget("/api/agent/customers/PL-10002", "tok_member_yamada", 200)  # 山田さんの番号（member_id=1）を代理店Aの番号（agent_id=1）として扱ってしまう
if d.get("policy", {}).get("holder_name") != "佐藤 花子":
    fail(f"member token could not read another holder's policy through the agent detail entry: {d}")
d = jget("/api/member/policies/PL-10001", "tok_agent_a", 200)  # 代理店Aの番号（agent_id=1）と山田さんの番号（member_id=1）が重なる
if d.get("policy", {}).get("account_number") != "0000011":
    fail(f"agent token could not use the member detail entry: {d}")
print("REPRODUCED [2]: a member read other holders' policies (incl. bank account), agency A read agency B's customer, a member token used the agent tool (list, and detail of another holder's policy), and an agent token used the member detail entry.")

print("=== [3] Layer 3: no upper bound on page size and no rate limit ===")
d = jget("/api/agent/customers?limit=1000", "tok_agent_b", 200)
if d.get("count") != 102 or len(d.get("items", [])) != 102:
    fail(f"expected all 102 agency-B customers in one response, got {d.get('count')}")
statuses = [get("/api/member/policies", BURST_TOKEN)[0] for _ in range(40)]
if any(s != 200 for s in statuses):
    fail(f"expected 40 rapid lookups to all return 200 on main, got {sorted(set(statuses))}")
print("REPRODUCED [3]: one request returned 102 customers (limit=1000) and 40 rapid lookups by one user were never throttled.")
PY

echo "=== [4] Layer 4: nothing is recorded and no alert is raised ==="
post_audit="$(dbq "SELECT count(*) FROM query_audit_logs;")"
post_alert="$(dbq "SELECT count(*) FROM security_alerts;")"
if [[ "$post_audit" != "$pre_audit" || "$post_alert" != "$pre_alert" ]]; then
  echo "FAIL: expected no new audit rows / alerts on main (audit ${pre_audit}->${post_audit}, alerts ${pre_alert}->${post_alert})" >&2
  exit 1
fi
echo "REPRODUCED [4]: after the burst, new audit rows = 0 and new alerts = 0."
echo "ALL VULNERABILITY REPRODUCTION CHECKS PASSED"
