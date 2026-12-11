"""教材用の契約照会ポータル（脆弱性のある構成：main ブランチ）。

2つの入口を1つのアプリに置く。
- 契約者向けの照会：/api/member/policies、/api/member/policies/{policy_no}
- 代理店向けの相談ツール：/api/agent/customers、/api/agent/customers/{policy_no}

このブランチには、演習で直す4つの穴が意図的に入っている（README の「演習の手順」を参照）。
データはすべて架空。
"""
import os
from typing import Optional

import psycopg
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
from psycopg.rows import dict_row

SERVICE_ID = "jusnity-policy-portal-lab"
VARIANT = "vulnerable-main"
DATABASE_URL = os.environ["DATABASE_URL"]

app = FastAPI(title="Demo Policy Portal Lab", docs_url=None, redoc_url=None, openapi_url=None)

DETAIL_COLUMNS = """
    policy_no, holder_name, holder_birth_date::text AS holder_birth_date, holder_address, holder_phone,
    insured_name, beneficiary_name, second_contact_name, second_contact_phone, coverage_summary,
    bank_name, bank_branch, account_type, account_number, account_holder
"""
LIST_COLUMNS = "policy_no, holder_name, holder_phone, coverage_summary"
NO_STORE = {"Cache-Control": "no-store"}


def get_conn() -> psycopg.Connection:
    return psycopg.connect(DATABASE_URL, row_factory=dict_row, autocommit=True)


def reply(body: dict, status: int = 200) -> JSONResponse:
    return JSONResponse(body, status_code=status, headers=NO_STORE)


def bearer_token(request: Request) -> Optional[str]:
    scheme, _, token = request.headers.get("authorization", "").partition(" ")
    if scheme.lower() != "bearer" or not token.strip():
        return None
    return token.strip()


def load_session(conn: psycopg.Connection, request: Request) -> Optional[dict]:
    token = bearer_token(request)
    if token is None:
        return None
    # 【穴1：アクセス時の認証】トークンが表にあれば通す。
    # 期限（expires_at）が過ぎたものも、失効（revoked）したものも、そのまま使えてしまう。
    return conn.execute(
        "SELECT actor_type, actor_id FROM lab_sessions WHERE token = %s",
        (token,),
    ).fetchone()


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
        s = load_session(conn, request)
        if s is None:
            return reply({"detail": "authentication_required"}, 401)
        # 【穴2：照会時の認可】利用者の種類（member / agent）を確かめていない。
        rows = conn.execute(
            "SELECT policy_no, coverage_summary FROM lab_policies WHERE holder_member_id = %s ORDER BY policy_no",
            (s["actor_id"],),
        ).fetchall()
    return reply({"count": len(rows), "items": rows})


@app.get("/api/member/policies/{policy_no}")
def member_policy_detail(policy_no: str, request: Request):
    with get_conn() as conn:
        s = load_session(conn, request)
        if s is None:
            return reply({"detail": "authentication_required"}, 401)
        # 【穴2：照会時の認可】ログインしていれば、誰の契約番号でも照会できる（持ち主を確かめない）。
        row = conn.execute(f"SELECT {DETAIL_COLUMNS} FROM lab_policies WHERE policy_no = %s", (policy_no,)).fetchone()
    if row is None:
        return reply({"detail": "not_found"}, 404)
    return reply({"policy": row})


# ---- 代理店向けの相談ツール -------------------------------------------------

@app.get("/api/agent/customers")
def agent_customers(request: Request, limit: str = "20", offset: str = "0"):
    with get_conn() as conn:
        s = load_session(conn, request)
        if s is None:
            return reply({"detail": "authentication_required"}, 401)
        try:
            n_limit, n_offset = int(limit), int(offset)
        except ValueError:
            return reply({"detail": "invalid_limit"}, 400)
        if n_limit < 1 or n_offset < 0:
            return reply({"detail": "invalid_limit"}, 400)
        # 【穴2：照会時の認可】利用者の種類を確かめない（契約者のトークンでも代理店の一覧が引ける）。
        # 【穴3：量の制御】1回で取れる件数に上限がなく、短時間に何回でも照会できる。
        rows = conn.execute(
            f"SELECT {LIST_COLUMNS} FROM lab_policies WHERE agent_id = %s ORDER BY policy_no LIMIT %s OFFSET %s",
            (s["actor_id"], n_limit, n_offset),
        ).fetchall()
    # 【穴4：検知】誰が何を何件照会したかを記録せず、大量の照会を見つける仕組みもない。
    return reply({"count": len(rows), "items": rows})


@app.get("/api/agent/customers/{policy_no}")
def agent_customer_detail(policy_no: str, request: Request):
    with get_conn() as conn:
        s = load_session(conn, request)
        if s is None:
            return reply({"detail": "authentication_required"}, 401)
        # 【穴2：照会時の認可】担当の代理店かどうかも、利用者の種類も確かめない。
        row = conn.execute(f"SELECT {DETAIL_COLUMNS} FROM lab_policies WHERE policy_no = %s", (policy_no,)).fetchone()
    if row is None:
        return reply({"detail": "not_found"}, 404)
    return reply({"policy": row})
