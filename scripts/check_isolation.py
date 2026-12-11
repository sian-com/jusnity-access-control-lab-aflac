#!/usr/bin/env python3
"""ラボの隔離条件を実測する（main・solution 共通。演習の4つの層とは別の、環境の確認）。

reproduce.sh / verify_fixed.sh から `python3 scripts/check_isolation.py <PORT>` で呼ばれる。
1件でも期待と違えば終了コード 1。確かめること：
  1. ホストへ出ているのは gateway の 127.0.0.1:<PORT> だけ（api・db は出していない）
  2. api と db がつながるネットワークはすべて internal（外へ出る経路が無い）。db は gateway と同じネットワークにいない
  3. gateway の各ネットワークから db:5432 に届かない（pg_isready の rc=2）。db のネットワークからは届く（rc=0、対照）
  4. api のコンテナから外部の IP（3か所）へ TCP で接続できない。db:5432 へは接続できる（対照）
  5. Nginx は Host ヘッダーが localhost / 127.0.0.1 以外の要求に応答せず接続を切る（DNS リバインディング対策）
"""
import http.client
import json
import subprocess
import sys

PORT = sys.argv[1] if len(sys.argv) > 1 else "18880"
PROBE_IMAGE = "postgres:16-alpine"  # db と同じイメージ（起動済みならローカルにある）
EXTERNAL = (("1.1.1.1", 443), ("8.8.8.8", 53), ("9.9.9.9", 443))


def fail(msg: str) -> None:
    print(f"FAIL: {msg}", file=sys.stderr)
    sys.exit(1)


def run(args: list[str], timeout: int = 60) -> subprocess.CompletedProcess:
    try:
        return subprocess.run(args, capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        fail(f"timed out: {' '.join(args)}")
    except OSError as e:
        fail(f"cannot run {args[0]}: {e}")


def container(svc: str) -> str:
    p = run(["docker", "compose", "ps", "-q", svc])
    cid = p.stdout.strip()
    if p.returncode != 0 or not cid:
        fail(f"container for service '{svc}' not found (is 'docker compose up -d --build' running here?) {p.stderr.strip()}")
    return cid


def inspect(cid: str, fmt: str):
    p = run(["docker", "inspect", "-f", fmt, cid])
    if p.returncode != 0:
        fail(f"docker inspect {cid[:12]} failed: {p.stderr.strip()}")
    return json.loads(p.stdout) or {}


def is_internal(net: str) -> bool:
    p = run(["docker", "network", "inspect", "-f", "{{.Internal}}", net])
    if p.returncode != 0:
        fail(f"docker network inspect {net} failed: {p.stderr.strip()}")
    return p.stdout.strip() == "true"


def pg_isready(net: str, host: str) -> tuple[int, str]:
    p = run(["docker", "run", "--rm", "--pull", "never", "--network", net, PROBE_IMAGE,
             "pg_isready", "-h", host, "-p", "5432", "-t", "3"], timeout=120)
    return p.returncode, (p.stdout + p.stderr).strip()


def host_probe(host: str):
    conn = http.client.HTTPConnection("127.0.0.1", int(PORT), timeout=5)
    try:
        conn.request("GET", "/ready", headers={"Host": host})
        return conn.getresponse().status
    except (http.client.RemoteDisconnected, ConnectionResetError, http.client.BadStatusLine):
        return "closed"
    except OSError as e:
        fail(f"request with Host={host!r} failed unexpectedly: {e}")
    finally:
        conn.close()


api, db, gw = container("api"), container("db"), container("gateway")

# 1. ホストへの公開
for name, cid in (("api", api), ("db", db)):
    ports = inspect(cid, "{{json .NetworkSettings.Ports}}")
    if any(v for v in ports.values()):
        fail(f"{name} publishes host ports: {ports}")
gw_ports = inspect(gw, "{{json .NetworkSettings.Ports}}")
bind = gw_ports.get("8080/tcp") or []
others = {k: v for k, v in gw_ports.items() if k != "8080/tcp" and v}
if others or len(bind) != 1 or bind[0].get("HostIp") != "127.0.0.1" or bind[0].get("HostPort") != PORT:
    fail(f"gateway is not published strictly on 127.0.0.1:{PORT}: {gw_ports}")
print(f"PASS [iso-1]: api/db publish nothing; gateway is bound to 127.0.0.1:{PORT} only.")

# 2. ネットワークの形
nets = {name: inspect(cid, "{{json .NetworkSettings.Networks}}") for name, cid in (("api", api), ("db", db), ("gateway", gw))}
for name in ("api", "db"):
    if not nets[name] or not all(is_internal(n) for n in nets[name]):
        fail(f"{name} is attached to a non-internal network: {sorted(nets[name])}")
shared = set(nets["db"]) & set(nets["gateway"])
if shared:
    fail(f"gateway shares a network with db: {sorted(shared)}")
print(f"PASS [iso-2]: api {sorted(nets['api'])} and db {sorted(nets['db'])} are internal-only; gateway {sorted(nets['gateway'])} shares none with db.")

# 3. gateway 側から db へ届かない（対照：db のネットワークからは届く）
db_ips = [v.get("IPAddress") for v in nets["db"].values() if v.get("IPAddress")]
if not db_ips:
    fail(f"db has no IP address: {nets['db']}")
for n in nets["db"]:
    rc, out = pg_isready(n, "db")
    if rc != 0:
        fail(f"control failed: a probe on db's network {n} could not reach db:5432 (rc={rc}: {out})")
for n in nets["gateway"]:
    for host in ("db", *db_ips):
        rc, out = pg_isready(n, host)
        if rc != 2:
            fail(f"db:5432 answered from gateway network {n} via {host} (rc={rc}: {out})")
print(f"PASS [iso-3]: db:5432 is unreachable from every gateway network (by name and by IP {db_ips}); reachable from db's own network (control).")

# 4. api から外へ出られない（対照：db へは接続できる）
code = (
    "import socket\n"
    "res = []\n"
    f"for h, p in [('db', 5432)] + {list(EXTERNAL)!r}:\n"
    "    try:\n"
    "        socket.create_connection((h, p), 3).close()\n"
    "        res.append('connected')\n"
    "    except OSError as e:\n"
    "        res.append(type(e).__name__)\n"
    "print(','.join(res))\n"
)
p = run(["docker", "compose", "exec", "-T", "api", "python", "-c", code], timeout=60)
res = p.stdout.strip().split(",")
if p.returncode != 0 or len(res) != 1 + len(EXTERNAL):
    fail(f"egress probe in api did not run: rc={p.returncode} out={p.stdout.strip()} err={p.stderr.strip()[-300:]}")
if res[0] != "connected":
    fail(f"control failed: api could not connect to db:5432 ({res[0]})")
leaks = [f"{h}:{port}" for (h, port), r in zip(EXTERNAL, res[1:]) if r == "connected"]
if leaks:
    fail(f"api reached external addresses: {leaks}")
print(f"PASS [iso-4]: api cannot open TCP to {[f'{h}:{port}' for h, port in EXTERNAL]} ({res[1:]}); db:5432 works (control).")

# 5. Host ヘッダー
for host in ("localhost", f"localhost:{PORT}", "127.0.0.1", f"127.0.0.1:{PORT}"):
    st = host_probe(host)
    if st != 200:
        fail(f"control failed: Host={host!r} returned {st}, expected 200")
for host in ("attacker.example", f"attacker.example:{PORT}", "127.0.0.1.attacker.example"):
    st = host_probe(host)
    if st != "closed":
        fail(f"Host={host!r} was answered with HTTP {st}; expected the connection to be closed (444)")
print("PASS [iso-5]: Host localhost/127.0.0.1 -> 200; other Host headers -> connection closed.")
