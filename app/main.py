"""教材用の契約照会ポータル（多層修正済み：solution ブランチ）。

2つの入口を1つのアプリに置く。
- 契約者向けの照会：/api/member/policies、/api/member/policies/{policy_no}
- 代理店向けの相談ツール：/api/agent/customers、/api/agent/customers/{policy_no}

直した4つの層：
  層1 認証：期限切れ・失効・未知のトークンを 401 で拒否する
  層2 認可：持ち主・担当の契約だけを返し、利用者の種類（member / agent）を入口ごとに確かめる
  層3 量  ：一覧の件数を1〜50に限り、同じ利用者の照会を60秒間に30回までにする（超えたら 429）
  層4 検知：照会ごとに query_audit_logs へ記録し、60秒間に20回を超えたら security_alerts に1行を残す
層の外：代理店向けの詳細は相談に要る列だけを返す（口座・生年月日・受取人・第二連絡先を返さない）
データはすべて架空。
"""
import logging
import os
import re
import threading
import time
from collections import defaultdict, deque
from typing import Optional

import psycopg
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
from psycopg.rows import dict_row

SERVICE_ID = "jusnity-policy-portal-lab"
VARIANT = "hardened-solution"
DATABASE_URL = os.environ["DATABASE_URL"]

RATE_WINDOW_SEC = 60   # 数える時間の幅
RATE_LIMIT = 30        # 層3：この回数を超えた照会は 429
ALERT_THRESHOLD = 20   # 層4：この回数を超えたら security_alerts に記録
MAX_PAGE_SIZE = 50     # 層3：一覧の1回の上限
MAX_OFFSET = 100000
TOKEN_MAX_LEN = 128
DIGITS = re.compile(r"^[0-9]{1,6}$")
POLICY_NO = re.compile(r"^PL-[0-9]{5}$")

logger = logging.getLogger("demo_policy_portal")
logging.basicConfig(level=logging.INFO)

app = FastAPI(title="Demo Policy Portal Lab", docs_url=None, redoc_url=None, openapi_url=None)

# 契約者本人が自分の契約を見るときの列（全列）
DETAIL_COLUMNS = """
    policy_no, holder_name, holder_birth_date::text AS holder_birth_date, holder_address, holder_phone,
    insured_name, beneficiary_name, second_contact_name, second_contact_phone, coverage_summary,
    bank_name, bank_branch, account_type, account_number, account_holder
"""
# 代理店が相談ツールで見るときの列（データの最小化：口座・生年月日・受取人・第二連絡先は返さない）
AGENT_DETAIL_COLUMNS = "policy_no, holder_name, holder_address, holder_phone, insured_name, coverage_summary"
LIST_COLUMNS = "policy_no, holder_name, holder_phone, coverage_summary"
NO_STORE = {"Cache-Control": "no-store"}


@app.exception_handler(psycopg.Error)
async def handle_db_error(_request: Request, exc: psycopg.Error):
    logger.error("database error: sqlstate=%s", getattr(exc, "sqlstate", "unknown"))
    return JSONResponse({"detail": "internal_server_error"}, status_code=500, headers=NO_STORE)


def get_conn() -> psycopg.Connection:
    return psycopg.connect(DATABASE_URL, row_factory=dict_row, autocommit=True)


def reply(body: dict, status: int = 200, extra_headers: Optional[dict] = None) -> JSONResponse:
    headers = dict(NO_STORE)
    if extra_headers:
        headers.update(extra_headers)
    return JSONResponse(body, status_code=status, headers=headers)


# ---- 層3・層4 で使う、利用者ごとの照会回数（スライディングウィンドウ） -------------

class VolumeCounter:
    """利用者（actor_type, actor_id）ごとに、直近 RATE_WINDOW_SEC 秒の照会の回数を数える。

    トークンではなく利用者で数えるので、同じ利用者がトークンを替えても回数は引き継がれる。
    教材のため1プロセスのメモリに持つ（複数台に増やすときは共有の置き場が要る）。
    """

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._hits: dict = defaultdict(deque)

    def hit(self, key: tuple) -> int:
        now = time.monotonic()
        with self._lock:
            q = self._hits[key]
            while q and now - q[0] >= RATE_WINDOW_SEC:
                q.popleft()
            q.append(now)
            return len(q)


VOLUME = VolumeCounter()


# ---- 層4：記録 -----------------------------------------------------------------

def policy_target(policy_no: str) -> str:
    # 形の違う値（トークンや個人情報を入れて送られた値など）はそのまま記録に書かない
    return f"policy:{policy_no}" if POLICY_NO.match(policy_no) else "policy:invalid"


def list_target(limit: str, offset: str) -> str:
    if DIGITS.match(limit) and DIGITS.match(offset):
        return f"list:limit={limit},offset={offset}"
    return "list:invalid"


def record_audit(conn, session: Optional[dict], endpoint_kind: str, target_ref: str, decision: str, returned_count: int) -> None:
    # 氏名・住所・電話番号・口座番号・トークンは書かない（契約番号と利用者の番号だけ）
    conn.execute(
        """
        INSERT INTO query_audit_logs (actor_type, actor_id, endpoint_kind, target_ref, decision, returned_count)
        VALUES (%s, %s, %s, %s, %s, %s)
        """,
        (
            session["actor_type"] if session else None,
            session["actor_id"] if session else None,
            endpoint_kind,
            target_ref[:64],
            decision,
            returned_count,
        ),
    )


def raise_alert(conn, session: dict, observed_count: int) -> None:
    conn.execute(
        "INSERT INTO security_alerts (actor_type, actor_id, alert_kind, observed_count) VALUES (%s, %s, 'bulk_query', %s)",
        (session["actor_type"], session["actor_id"], observed_count),
    )
    logger.warning("ALERT bulk_query actor=%s:%s count=%s", session["actor_type"], session["actor_id"], observed_count)


# ---- 層1：認証 -----------------------------------------------------------------

def bearer_token(request: Request) -> Optional[str]:
    scheme, _, token = request.headers.get("authorization", "").partition(" ")
    token = token.strip()
    if scheme.lower() != "bearer" or not token or len(token) > TOKEN_MAX_LEN:
        return None
    return token


def authenticate(conn, request: Request) -> Optional[dict]:
    token = bearer_token(request)
    if token is None:
        return None
    # 期限内で、失効していないセッションだけを通す
    return conn.execute(
        """
        SELECT actor_type, actor_id FROM lab_sessions
        WHERE token = %s AND revoked = FALSE AND expires_at > now()
        """,
        (token,),
    ).fetchone()


def guard(conn, request: Request, endpoint_kind: str, target_ref: str, required_type: str):
    """認証 → 回数（層3・層4）→ 利用者の種類（層2）の順に確かめる。

    通れば (session, None)、拒否なら (None, 応答) を返す。拒否も必ず記録する。
    """
    session = authenticate(conn, request)
    if session is None:
        record_audit(conn, None, endpoint_kind, target_ref, "denied_unauthenticated", 0)
        return None, reply({"detail": "authentication_required"}, 401)

    count = VOLUME.hit((session["actor_type"], session["actor_id"]))
    if count == ALERT_THRESHOLD + 1:
        raise_alert(conn, session, count)
    if count > RATE_LIMIT:
        record_audit(conn, session, endpoint_kind, target_ref, "denied_rate_limited", 0)
        return None, reply({"detail": "too_many_requests"}, 429, {"Retry-After": str(RATE_WINDOW_SEC)})

    if session["actor_type"] != required_type:
        record_audit(conn, session, endpoint_kind, target_ref, "denied_forbidden", 0)
        return None, reply({"detail": "forbidden"}, 403)
    return session, None


@app.get("/")
def index():
    return reply({"service": SERVICE_ID, "note": "local training lab with fictional data only"})


@app.get("/ready")
def ready():
    with get_conn() as conn:
        n = conn.execute("SELECT count(*) AS n FROM lab_policies").fetchone()["n"]
    return reply({"service": SERVICE_ID, "variant": VARIANT, "policies_seeded": n})


# ---- 契約者向けの照会 -------------------------------------------------------

@app.get("/api/member/policies")
def member_policies(request: Request):
    with get_conn() as conn:
        s, denied = guard(conn, request, "member_policy_list", "own_policies", "member")
        if denied:
            return denied
        rows = conn.execute(
            "SELECT policy_no, coverage_summary FROM lab_policies WHERE holder_member_id = %s ORDER BY policy_no",
            (s["actor_id"],),
        ).fetchall()
        record_audit(conn, s, "member_policy_list", "own_policies", "allowed", len(rows))
    return reply({"count": len(rows), "items": rows})


@app.get("/api/member/policies/{policy_no}")
def member_policy_detail(policy_no: str, request: Request):
    target = policy_target(policy_no)
    with get_conn() as conn:
        s, denied = guard(conn, request, "member_policy_detail", target, "member")
        if denied:
            return denied
        # 層2：持ち主（holder_member_id）がログイン中の契約者である契約だけを返す
        row = conn.execute(
            f"SELECT {DETAIL_COLUMNS} FROM lab_policies WHERE policy_no = %s AND holder_member_id = %s",
            (policy_no, s["actor_id"]),
        ).fetchone()
        if row is None:
            # 他人の契約と存在しない契約を同じ応答にする（契約番号の有無を教えない）
            record_audit(conn, s, "member_policy_detail", target, "denied_not_found", 0)
            return reply({"detail": "not_found"}, 404)
        record_audit(conn, s, "member_policy_detail", target, "allowed", 1)
    return reply({"policy": row})


# ---- 代理店向けの相談ツール -------------------------------------------------

@app.get("/api/agent/customers")
def agent_customers(request: Request, limit: str = "20", offset: str = "0"):
    target = list_target(limit, offset)
    with get_conn() as conn:
        s, denied = guard(conn, request, "agent_customer_list", target, "agent")
        if denied:
            return denied
        # 層3：1回で返す件数を1〜50に限る
        if not (DIGITS.match(limit) and DIGITS.match(offset)):
            record_audit(conn, s, "agent_customer_list", target, "denied_invalid_limit", 0)
            return reply({"detail": "invalid_limit"}, 400)
        n_limit, n_offset = int(limit), int(offset)
        if not (1 <= n_limit <= MAX_PAGE_SIZE) or n_offset > MAX_OFFSET:
            record_audit(conn, s, "agent_customer_list", target, "denied_invalid_limit", 0)
            return reply({"detail": "invalid_limit"}, 400)
        # 層2：担当（agent_id）の契約だけ
        rows = conn.execute(
            f"SELECT {LIST_COLUMNS} FROM lab_policies WHERE agent_id = %s ORDER BY policy_no LIMIT %s OFFSET %s",
            (s["actor_id"], n_limit, n_offset),
        ).fetchall()
        record_audit(conn, s, "agent_customer_list", target, "allowed", len(rows))
    return reply({"count": len(rows), "items": rows})


@app.get("/api/agent/customers/{policy_no}")
def agent_customer_detail(policy_no: str, request: Request):
    target = policy_target(policy_no)
    with get_conn() as conn:
        s, denied = guard(conn, request, "agent_customer_detail", target, "agent")
        if denied:
            return denied
        # 層2：担当の代理店（agent_id）がログイン中の代理店である契約だけを、相談に要る列だけで返す
        row = conn.execute(
            f"SELECT {AGENT_DETAIL_COLUMNS} FROM lab_policies WHERE policy_no = %s AND agent_id = %s",
            (policy_no, s["actor_id"]),
        ).fetchone()
        if row is None:
            record_audit(conn, s, "agent_customer_detail", target, "denied_not_found", 0)
            return reply({"detail": "not_found"}, 404)
        record_audit(conn, s, "agent_customer_detail", target, "allowed", 1)
    return reply({"policy": row})
