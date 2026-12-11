#!/usr/bin/env bash
# solution（多層修正済み）で、4つの層の修正がそれぞれ効いていて、正常な照会は通ることを確かめる。
# どの層の修正を1つ戻しても、その層の検査で終了コード 1 になる。最後に ALL FIXED VERIFICATION CHECKS PASSED を出す。
set -euo pipefail

cd "$(dirname "$0")/.."
PORT="${LAB_PORT:-18880}"
BASE_URL="http://127.0.0.1:${PORT}"
SERVICE_ID="jusnity-policy-portal-lab"

dbq() {
  docker compose exec -T db psql -U postgres -d lab_policy_portal -v ON_ERROR_STOP=1 -t -A -c "$1"
}

echo "=== [0] Waiting for ${SERVICE_ID} (hardened-solution) on ${BASE_URL}/ready ==="
ready_ok=0
for _ in $(seq 1 30); do
  resp="$(curl -fsS -m 2 "${BASE_URL}/ready" 2>/dev/null || true)"
  if printf '%s' "$resp" | python3 -c 'import sys,json; d=json.load(sys.stdin); sys.exit(0 if d.get("service")==sys.argv[1] and d.get("variant")=="hardened-solution" and d.get("policies_seeded")==204 else 1)' "$SERVICE_ID" 2>/dev/null; then
    ready_ok=1
    break
  fi
  sleep 1
done
if [[ "$ready_ok" -ne 1 ]]; then
  echo "ERROR: ${SERVICE_ID} (hardened-solution) did not become ready on ${BASE_URL} (another service on this port?)" >&2
  exit 1
fi

echo "=== [0b] Isolation of the lab environment (same on both branches; not one of the 4 layers) ==="
python3 scripts/check_isolation.py "$PORT"

# 実行のたびに変わる目印：検査用の会員とトークンを毎回新しく作る
RUN_ID="$(python3 -c 'import secrets; print(secrets.token_hex(6))')"
BURST_MEMBER="$(python3 -c 'import secrets; print(700000 + secrets.randbelow(100000))')"
dbq "INSERT INTO lab_members (member_id, display_name) VALUES (${BURST_MEMBER}, '検証用 会員${RUN_ID}');
     INSERT INTO lab_sessions (token, actor_type, actor_id, expires_at, revoked) VALUES
       ('tok_run_${RUN_ID}_burst_a', 'member', ${BURST_MEMBER}, now() + interval '1 hour',   FALSE),
       ('tok_run_${RUN_ID}_burst_b', 'member', ${BURST_MEMBER}, now() + interval '1 hour',   FALSE),
       ('tok_run_${RUN_ID}_expired', 'member', 1,               now() - interval '1 second', FALSE),
       ('tok_run_${RUN_ID}_soon',    'member', 1,               now() + interval '5 minutes', FALSE),
       ('tok_run_${RUN_ID}_revoked', 'agent',  2,               now() + interval '1 hour',   TRUE);" >/dev/null

start_audit="$(dbq "SELECT coalesce(max(log_id), 0) FROM query_audit_logs;")"
start_alert="$(dbq "SELECT coalesce(max(alert_id), 0) FROM security_alerts;")"

python3 - "$BASE_URL" "$RUN_ID" "$BURST_MEMBER" "$start_audit" "$start_alert" <<'PY'
import json
import subprocess
import sys
import urllib.error
import urllib.request

BASE, RUN_ID, BURST_MEMBER, START_AUDIT, START_ALERT = sys.argv[1], sys.argv[2], int(sys.argv[3]), int(sys.argv[4]), int(sys.argv[5])
TOK = {k: f"tok_run_{RUN_ID}_{k}" for k in ("burst_a", "burst_b", "expired", "soon", "revoked")}
API_CALLS = {"n": 0}


def fail(msg):
    print(f"FAIL: {msg}", file=sys.stderr)
    sys.exit(1)


def get(path, token=None, raw_auth=None):
    req = urllib.request.Request(BASE + path)
    if raw_auth is not None:
        req.add_header("Authorization", raw_auth)
    elif token:
        req.add_header("Authorization", f"Bearer {token}")
    if path.startswith("/api/"):
        API_CALLS["n"] += 1
    try:
        with urllib.request.urlopen(req, timeout=5) as r:
            return r.status, r.read().decode("utf-8"), {k.lower(): v for k, v in r.headers.items()}
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8"), {k.lower(): v for k, v in e.headers.items()}
    except Exception as e:  # 接続できないことを「拒否できた」と数えない
        fail(f"request error on {path}: {e}")


def expect(path, token, status, body=None, raw_auth=None):
    st, text, headers = get(path, token, raw_auth)
    if st != status:
        fail(f"{path} token={token!r}: expected HTTP {status}, got {st} body={text[:200]}")
    try:
        obj = json.loads(text)
    except ValueError:
        fail(f"{path}: response is not JSON: {text[:200]}")
    if body is not None and obj != body:
        fail(f"{path} token={token!r}: expected body {body}, got {obj}")
    if headers.get("cache-control", "").lower() != "no-store":
        fail(f"{path}: missing Cache-Control: no-store")
    return obj, headers


def dbjson(sql):
    p = subprocess.run(
        ["docker", "compose", "exec", "-T", "db", "psql", "-U", "postgres", "-d", "lab_policy_portal",
         "-v", "ON_ERROR_STOP=1", "-t", "-A", "-c", f"SELECT coalesce(json_agg(t)::text, '[]') FROM ({sql}) t;"],
        capture_output=True, text=True,
    )
    if p.returncode != 0:
        fail(f"psql failed: {p.stderr.strip()}")
    return p.stdout.strip()


UNAUTH = {"detail": "authentication_required"}
FORBIDDEN = {"detail": "forbidden"}
NOT_FOUND = {"detail": "not_found"}
INVALID = {"detail": "invalid_limit"}
LIMITED = {"detail": "too_many_requests"}

print("=== [1] Layer 1 (authentication): expired / revoked / unknown / missing sessions are rejected ===")
unauth_cases = [
    ("/api/member/policies", None, None),
    ("/api/member/policies/PL-10001", None, None),
    ("/api/agent/customers", None, None),
    ("/api/agent/customers/PL-10002", None, None),
    ("/api/member/policies", None, f"Bearer tok_unknown_{RUN_ID}"),
    ("/api/member/policies", None, "Basic dG9rX21lbWJlcl95YW1hZGE="),
    ("/api/member/policies", "tok_member_yamada_expired", None),
    ("/api/member/policies/PL-10001", TOK["expired"], None),
    ("/api/agent/customers", "tok_agent_a_revoked", None),
    ("/api/agent/customers/PL-10002", "tok_agent_a_revoked", None),
    ("/api/agent/customers/PL-10003", TOK["revoked"], None),
]
for path, tok, raw in unauth_cases:
    expect(path, tok, 401, UNAUTH, raw_auth=raw)
UNAUTH_N = len(unauth_cases)
d, _ = expect("/api/member/policies", TOK["soon"], 200)  # 期限まで5分残る正常なセッション
if [x.get("policy_no") for x in d.get("items", [])] != ["PL-10001"]:
    fail(f"valid near-expiry session did not list PL-10001: {d}")
d, _ = expect("/api/member/policies", "tok_member_yamada", 200)
if [x.get("policy_no") for x in d.get("items", [])] != ["PL-10001"]:
    fail(f"member list broken: {d}")
d, _ = expect("/api/agent/customers?limit=5", "tok_agent_a", 200)
if [x.get("policy_no") for x in d.get("items", [])][:2] != ["PL-10001", "PL-10002"]:
    fail(f"agent list broken: {d}")
print(f"PASS [1]: {UNAUTH_N} missing/unknown/malformed/expired/revoked cases -> 401; valid sessions (incl. 5 min before expiry) still work.")

print("=== [2] Layer 2 (authorization): owner / assigned agency / role are enforced ===")
d, _ = expect("/api/member/policies/PL-10001", "tok_member_yamada", 200)
if d.get("policy", {}).get("holder_name") != "山田 太郎" or d["policy"].get("account_number") != "0000011":
    fail(f"own policy lookup broken: {d}")
for pno in ("PL-10002", "PL-10004", "PL-20001", "PL-99999"):
    expect(f"/api/member/policies/{pno}", "tok_member_yamada", 404, NOT_FOUND)
expect(f"/api/member/policies/tok_leak_{RUN_ID}", "tok_member_yamada", 404, NOT_FOUND)  # 形の違う契約番号（記録に書かれないこと）は [4] で確かめる
d, _ = expect("/api/agent/customers/PL-10002", "tok_agent_a", 200)
if d.get("policy", {}).get("holder_name") != "佐藤 花子":
    fail(f"assigned agency lookup broken: {d}")
hidden = {"account_number", "account_holder", "bank_name", "bank_branch", "account_type", "holder_birth_date",
          "beneficiary_name", "second_contact_name", "second_contact_phone"}
if hidden & set(d["policy"]) or "0000022" in json.dumps(d, ensure_ascii=False):
    fail(f"agent detail returns columns the consultation tool does not need: {sorted(hidden & set(d['policy']))}")
expect("/api/agent/customers/PL-10003", "tok_agent_a", 404, NOT_FOUND)
d, _ = expect("/api/agent/customers/PL-10003", "tok_agent_b", 200)
if d.get("policy", {}).get("holder_name") != "鈴木 一郎":
    fail(f"agency B lookup broken: {d}")
expect("/api/agent/customers", "tok_member_sato", 403, FORBIDDEN)
expect("/api/agent/customers/PL-10002", "tok_member_sato", 403, FORBIDDEN)
expect("/api/agent/customers/PL-10002", "tok_member_yamada", 403, FORBIDDEN)  # 山田さんの番号（1）を代理店Aの番号（1）として扱わない（佐藤さんの契約を読めない）
expect("/api/member/policies", "tok_agent_a", 403, FORBIDDEN)
expect("/api/member/policies/PL-10001", "tok_agent_a", 403, FORBIDDEN)  # 代理店Aの番号（1）と山田さんの番号（1）が重なっても読めない
d, _ = expect("/api/agent/customers?limit=50&offset=50", "tok_agent_a", 200)
codes = [x.get("policy_no") for x in d.get("items", [])]
if len(codes) != 50 or any(c in ("PL-10003", "PL-10004") for c in codes):
    fail(f"agency A list returned another agency's customers or wrong size: {len(codes)}")
print("PASS [2]: own/assigned policies -> 200 (agent detail without bank/birth/second-contact columns); other holder, unregistered holder, other agency, missing, malformed -> identical 404; wrong role (list and detail, both directions) -> 403.")

print("=== [3] Layer 3 (volume): page size capped at 50 and 30 lookups per 60 s per user ===")
for q in ("limit=1000", "limit=51", "limit=0", "limit=-1", "limit=abc"):
    expect(f"/api/agent/customers?{q}", "tok_agent_b", 400, INVALID)
d, _ = expect("/api/agent/customers?limit=50", "tok_agent_b", 200)
first = [x.get("policy_no") for x in d.get("items", [])]
d, _ = expect("/api/agent/customers?limit=50&offset=50", "tok_agent_b", 200)
second = [x.get("policy_no") for x in d.get("items", [])]
d, _ = expect("/api/agent/customers?limit=50&offset=100", "tok_agent_b", 200)
third = [x.get("policy_no") for x in d.get("items", [])]
if len(first) != 50 or len(second) != 50 or len(third) != 2 or len(set(first + second + third)) != 102 or first[:2] != ["PL-10003", "PL-10004"]:
    fail(f"paging broken: {len(first)}/{len(second)}/{len(third)}")
statuses = []
for i in range(40):
    st, text, headers = get("/api/member/policies", TOK["burst_a"])
    statuses.append(st)
    if st == 429:
        if json.loads(text) != LIMITED or headers.get("retry-after") is None:
            fail(f"429 response lacks body/Retry-After: {text} {headers}")
if statuses[:30] != [200] * 30 or statuses[30:] != [429] * 10:
    fail(f"expected 30x200 then 10x429 for one user, got {statuses}")
expect("/api/member/policies", TOK["burst_b"], 429, LIMITED)  # トークンを替えても同じ利用者なので止まる
d, _ = expect("/api/member/policies/PL-10002", "tok_member_sato", 200)  # ほかの利用者は止めない
if d.get("policy", {}).get("holder_name") != "佐藤 花子":
    fail(f"another user was affected by the burst: {d}")
print("PASS [3]: limit outside 1..50 -> 400 (5 forms); paging returns all 102; one user: 30x200 then 429 (also with a 2nd token); other users unaffected.")

print("=== [4] Layer 4 (detection): every lookup is recorded and the burst raised exactly one alert ===")
raw_audit = dbjson(f"SELECT log_id, actor_type, actor_id, endpoint_kind, target_ref, decision, returned_count FROM query_audit_logs WHERE log_id > {START_AUDIT} ORDER BY log_id")
raw_alert = dbjson(f"SELECT actor_type, actor_id, alert_kind, observed_count FROM security_alerts WHERE alert_id > {START_ALERT} ORDER BY alert_id")
rows, alerts = json.loads(raw_audit), json.loads(raw_alert)

if len(rows) != API_CALLS["n"]:
    fail(f"expected exactly {API_CALLS['n']} audit rows (one per /api request), got {len(rows)}")


def count(**kw):
    return sum(1 for r in rows if all(r.get(k) == v for k, v in kw.items()))


checks = [
    ("unauthenticated", count(decision="denied_unauthenticated", actor_id=None), UNAUTH_N),
    ("burst allowed", count(actor_id=BURST_MEMBER, decision="allowed"), 30),
    ("burst rate limited", count(actor_id=BURST_MEMBER, decision="denied_rate_limited"), 11),
    ("other holder denied", count(actor_type="member", actor_id=1, target_ref="policy:PL-10002", decision="denied_not_found"), 1),
    ("unregistered holder denied", count(actor_type="member", actor_id=1, target_ref="policy:PL-10004", decision="denied_not_found"), 1),
    ("other agency denied", count(actor_type="agent", actor_id=1, target_ref="policy:PL-10003", decision="denied_not_found"), 1),
    ("wrong role denied", count(actor_type="member", actor_id=2, decision="denied_forbidden"), 2),
    ("agent on member entry denied", count(actor_type="agent", actor_id=1, decision="denied_forbidden"), 2),
    ("member on agent detail denied", count(actor_type="member", actor_id=1, endpoint_kind="agent_customer_detail", target_ref="policy:PL-10002", decision="denied_forbidden"), 1),
    ("malformed policy no recorded as invalid", count(actor_type="member", actor_id=1, target_ref="policy:invalid", decision="denied_not_found"), 1),
    ("malformed limit recorded as invalid", count(actor_type="agent", actor_id=2, target_ref="list:invalid", decision="denied_invalid_limit"), 2),
    ("invalid limit denied", count(actor_type="agent", actor_id=2, decision="denied_invalid_limit"), 5),
    ("own detail allowed", count(actor_type="member", actor_id=1, target_ref="policy:PL-10001", decision="allowed", returned_count=1), 1),
    ("other user after burst allowed", count(actor_type="member", actor_id=2, target_ref="policy:PL-10002", decision="allowed", returned_count=1), 1),
    ("list allowed with count", count(actor_type="agent", actor_id=2, endpoint_kind="agent_customer_list", decision="allowed", returned_count=50), 2),
]
for label, got, want in checks:
    if got != want:
        fail(f"audit check '{label}': expected {want}, got {got}")

if len(alerts) != 1:
    fail(f"expected exactly 1 new alert (burst user only, normal users none), got {alerts}")
a = alerts[0]
if a.get("actor_type") != "member" or a.get("actor_id") != BURST_MEMBER or a.get("alert_kind") != "bulk_query" or a.get("observed_count") != 21:
    fail(f"unexpected alert row: {a}")

secrets = ["tok_", "山田", "佐藤", "鈴木", "高橋", "東京都サンプル区", "090-0000-", "0000011", "0000022", "0000033", "0000044", "サンプル銀行", "ヤマダ", RUN_ID]
for s in secrets:
    if s in raw_audit or s in raw_alert:
        fail(f"sensitive value '{s}' leaked into audit/alert rows")
print(f"PASS [4]: {len(rows)} lookups -> {len(rows)} audit rows (allowed and every kind of denial); 1 bulk_query alert for the burst user only; no names, phones, accounts or tokens.")
PY

echo "ALL FIXED VERIFICATION CHECKS PASSED"
