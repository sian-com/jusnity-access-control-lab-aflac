-- 教材用の架空データだけを入れる。実在の人・会社・口座ではない。
-- 2つの業務を1つのDBに置く：契約者向けの照会（member）と、代理店向けの相談ツール（agent）。

CREATE TABLE lab_members (
    member_id    INTEGER PRIMARY KEY,
    display_name TEXT NOT NULL
);

CREATE TABLE lab_agents (
    agent_id            INTEGER PRIMARY KEY,
    agency_name         TEXT NOT NULL,
    representative_name TEXT NOT NULL,
    agency_phone        TEXT NOT NULL
);

-- ログインの記録。トークンは教材用の固定の短い名前（実在の認証情報ではない）。
CREATE TABLE lab_sessions (
    token      TEXT PRIMARY KEY,
    actor_type TEXT NOT NULL CHECK (actor_type IN ('member', 'agent')),
    actor_id   INTEGER NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    revoked    BOOLEAN NOT NULL DEFAULT FALSE
);

-- 契約。holder_member_id が空の契約は、契約者がWebの照会に登録していない契約。
CREATE TABLE lab_policies (
    policy_no            TEXT PRIMARY KEY,
    holder_member_id     INTEGER REFERENCES lab_members(member_id),
    agent_id             INTEGER NOT NULL REFERENCES lab_agents(agent_id),
    holder_name          TEXT NOT NULL,
    holder_birth_date    DATE NOT NULL,
    holder_address       TEXT NOT NULL,
    holder_phone         TEXT NOT NULL,
    insured_name         TEXT NOT NULL,
    beneficiary_name     TEXT NOT NULL,
    second_contact_name  TEXT NOT NULL,
    second_contact_phone TEXT NOT NULL,
    coverage_summary     TEXT NOT NULL,
    bank_name            TEXT NOT NULL,
    bank_branch          TEXT NOT NULL,
    account_type         TEXT NOT NULL,
    account_number       TEXT NOT NULL,
    account_holder       TEXT NOT NULL
);

-- 照会の記録の置き場と、監視の通知の置き場（main では、どちらにも何も書かれない）。
CREATE TABLE query_audit_logs (
    log_id         BIGSERIAL PRIMARY KEY,
    logged_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    actor_type     TEXT,
    actor_id       INTEGER,
    endpoint_kind  TEXT NOT NULL,
    target_ref     TEXT NOT NULL,
    decision       TEXT NOT NULL,
    returned_count INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE security_alerts (
    alert_id       BIGSERIAL PRIMARY KEY,
    raised_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    actor_type     TEXT,
    actor_id       INTEGER,
    alert_kind     TEXT NOT NULL,
    observed_count INTEGER NOT NULL DEFAULT 0
);

INSERT INTO lab_members (member_id, display_name) VALUES
    (1, '山田 太郎'),
    (2, '佐藤 花子'),
    (3, '鈴木 一郎');

INSERT INTO lab_agents (agent_id, agency_name, representative_name, agency_phone) VALUES
    (1, 'サンプル代理店A', '田中 次郎', '090-0000-0091'),
    (2, 'サンプル代理店B', '伊藤 三郎', '090-0000-0092');

INSERT INTO lab_sessions (token, actor_type, actor_id, expires_at, revoked) VALUES
    ('tok_member_yamada',         'member', 1, now() + interval '30 days', FALSE),
    ('tok_member_sato',           'member', 2, now() + interval '30 days', FALSE),
    ('tok_member_suzuki',         'member', 3, now() + interval '30 days', FALSE),
    ('tok_member_yamada_expired', 'member', 1, now() - interval '1 day',   FALSE),
    ('tok_agent_a',               'agent',  1, now() + interval '30 days', FALSE),
    ('tok_agent_b',               'agent',  2, now() + interval '30 days', FALSE),
    ('tok_agent_a_revoked',       'agent',  1, now() + interval '30 days', TRUE);

INSERT INTO lab_policies VALUES
    ('PL-10001', 1,    1, '山田 太郎', '1980-04-01', '東京都サンプル区1-1-1', '090-0000-0011', '山田 太郎', '山田 花子', '山田 次郎', '090-0000-0012',
     '医療保障（入院日額5,000円）', 'サンプル銀行', 'サンプル支店', '普通', '0000011', 'ヤマダ タロウ'),
    ('PL-10002', 2,    1, '佐藤 花子', '1985-07-15', '東京都サンプル区2-2-2', '090-0000-0022', '佐藤 花子', '佐藤 健', '佐藤 和子', '090-0000-0023',
     'がん保障（診断一時金100万円）', 'サンプル銀行', 'サンプル支店', '普通', '0000022', 'サトウ ハナコ'),
    ('PL-10003', 3,    2, '鈴木 一郎', '1975-12-03', '東京都サンプル区3-3-3', '090-0000-0033', '鈴木 一郎', '鈴木 恵子', '鈴木 大輔', '090-0000-0034',
     '医療保障（入院日額10,000円）', 'サンプル信用金庫', '見本支店', '普通', '0000033', 'スズキ イチロウ'),
    -- 契約者がWebの照会に登録していない契約（holder_member_id が空）
    ('PL-10004', NULL, 2, '高橋 美咲', '1990-02-28', '東京都サンプル区4-4-4', '090-0000-0044', '高橋 美咲', '高橋 翔', '高橋 正子', '090-0000-0045',
     'がん保障（通院給付日額5,000円）', 'サンプル信用金庫', '見本支店', '当座', '0000044', 'タカハシ ミサキ');

-- 一覧の量を確かめるための架空の契約200件（代理店A・Bに100件ずつ。電話は 090-0000-0050〜0089 で、上の4件と重ならない）。
INSERT INTO lab_policies
SELECT
    'PL-2' || lpad(i::text, 4, '0'),
    NULL,
    1 + (i % 2),
    'サンプル 契約者' || lpad(i::text, 3, '0'),
    DATE '1970-01-01' + (i * 37),
    '東京都サンプル区' || i || '-1-1',
    '090-0000-00' || (50 + (i % 40))::text,
    'サンプル 被保険者' || lpad(i::text, 3, '0'),
    'サンプル 受取人' || lpad(i::text, 3, '0'),
    'サンプル 連絡先' || lpad(i::text, 3, '0'),
    '090-0000-00' || (50 + ((i + 20) % 40))::text,
    '医療保障（見本）',
    'サンプル銀行',
    'サンプル支店',
    '普通',
    lpad((100000 + i)::text, 7, '0'),
    'サンプル ケイヤクシャ'
FROM generate_series(1, 200) AS g(i);

-- アプリの接続ロール（両ブランチ共通。スーパーユーザーではない）。
-- 読めるのはアプリが使う2つの業務表（lab_sessions・lab_policies）だけ、書けるのは照会の記録と監視の通知の2表だけ（追記のみ）。
-- lab_members・lab_agents（代理店の代表者名・電話番号を含む）はアプリが読まないので権限を与えない。
CREATE ROLE portal_app LOGIN PASSWORD 'portal_app_demo_pass';
REVOKE ALL ON SCHEMA public FROM PUBLIC;
GRANT USAGE ON SCHEMA public TO portal_app;
GRANT SELECT ON lab_sessions, lab_policies TO portal_app;
GRANT INSERT ON query_audit_logs, security_alerts TO portal_app;
GRANT USAGE ON SEQUENCE query_audit_logs_log_id_seq, security_alerts_alert_id_seq TO portal_app;
