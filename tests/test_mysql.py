import asyncio

import pymysql
import pytest

import protocol as p
from conftest import load_app, of_type

mysql = load_app("mysql")


def test_lenenc_roundtrip():
    for n in (0, 250, 251, 65535, 65536, 1 << 24):
        enc = p.lenenc_int(n)
        assert p.read_lenenc_int(enc, 0) == (n, len(enc))


def test_sql_classification():
    assert mysql.classify_sql("SELECT LOAD_FILE('/etc/passwd')") == "file_read"
    assert mysql.classify_sql("select 1 into outfile '/tmp/x'") == "file_write"
    assert mysql.classify_sql("SELECT sys_exec('id')") == "udf_command_exec"
    assert mysql.classify_sql("select * from mysql.user") == "credential_access"
    assert mysql.classify_sql("DROP DATABASE portal_prod") == "destructive"
    assert mysql.classify_sql("SELECT name FROM t") == "none"


def test_query_engine_answers():
    e = mysql.QueryEngine("root", "203.0.113.5")
    assert e.run("SHOW TABLES").error[0] == 1046
    assert e.run("USE nope").error[0] == 1049
    assert e.run("use `ops`;").error is None
    assert ["ci_credentials"] in e.run("show tables").rows
    assert e.run("SELECT * FROM missing").error[0] == 1146
    assert e.run("SELECT 1, 'x', @@version_comment").rows == [[1, "x", "(Ubuntu)"]]
    assert e.run("gibberish").error[0] == 1064


async def test_real_client_session(events, serve):
    port = await serve(mysql.handle)

    def client():
        conn = pymysql.connect(host="127.0.0.1", port=port, user="root", password="toor",
                               database="portal_prod", connect_timeout=5)
        with conn.cursor() as cur:
            cur.execute("SELECT DATABASE(), CURRENT_USER()")
            assert cur.fetchone() == ("portal_prod", "root@%")
            cur.execute("SHOW DATABASES")
            assert ("ops",) in cur.fetchall()
            cur.execute("SELECT * FROM customers")
            rows = cur.fetchall()
            assert len(rows) == 3 and rows[0][0] == 1
            assert [d[0] for d in cur.description][:2] == ["id", "email"]
            cur.execute("UPDATE customers SET email='x' WHERE id=1")
            with pytest.raises(pymysql.err.OperationalError) as err:
                cur.execute("SELECT LOAD_FILE('/etc/shadow')")
            assert err.value.args[0] == 1290
        conn.ping()
        conn.select_db("ops")
        conn.close()

    await asyncio.to_thread(client)
    await asyncio.sleep(0.1)

    auth = of_type(events, "authentication")[0]["data"]
    assert auth["username"] == "root" and auth["database"] == "portal_prod"
    assert auth["auth_hash"].startswith("$mysqlna$") and not auth["empty_password"]
    assert auth["client_attributes"].get("_client_name") == "pymysql"

    queries = {e["data"]["query"]: e["data"] for e in of_type(events, "query")}
    assert queries["SELECT LOAD_FILE('/etc/shadow')"]["is_malicious"]
    assert queries["SELECT * FROM customers"]["pattern"] == "none"
    assert "USE ops" in queries


async def test_deny_mode(events, serve, monkeypatch):
    monkeypatch.setattr(mysql, "AUTH_MODE", "deny")
    port = await serve(mysql.handle)

    def client():
        with pytest.raises(pymysql.err.OperationalError) as err:
            pymysql.connect(host="127.0.0.1", port=port, user="sa", password="x", connect_timeout=5)
        assert err.value.args[0] == 1045

    await asyncio.to_thread(client)
    await asyncio.sleep(0.1)
    assert of_type(events, "login_failure")[0]["data"]["username"] == "sa"


async def test_planted_password_is_recognised(events, serve):
    port = await serve(mysql.handle)

    def client(user, pw):
        conn = pymysql.connect(host="127.0.0.1", port=port, user=user, password=pw, connect_timeout=5)
        conn.close()

    await asyncio.to_thread(client, "app_rw", "Nb!app_rw_2024")   # from web-prod-01:/var/www/portal/.env
    await asyncio.to_thread(client, "app_rw", "guess123")
    await asyncio.sleep(0.1)
    first, second = [e["data"] for e in of_type(events, "login_success")]
    assert first["password"] == "Nb!app_rw_2024" and first["breadcrumb"] == "app-db-env"
    assert first["breadcrumb_valid"] is True and first["is_malicious"] is True
    assert second["password"] == "" and "breadcrumb" not in second
