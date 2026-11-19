import os
import re
import sys
from pathlib import Path

import pytest

os.environ["LICENSE_SERVER_NO_APP"] = "1"
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from fastapi.testclient import TestClient  # noqa: E402

import app as server  # noqa: E402

ADMIN_PW = "correct horse battery"
# Set to a Postgres URL to run the tests against Postgres too (each test gets its own schema,
# dropped afterwards), e.g. postgresql://jl@127.0.0.1:55432/postgres for a local throwaway server.
PG_URL = os.environ.get("LICENSE_TEST_DATABASE_URL", "")


@pytest.fixture()
def pg_schema():
    if not PG_URL:
        pytest.skip("LICENSE_TEST_DATABASE_URL not set")
    import psycopg

    schema = "jl_test_" + os.urandom(4).hex()
    yield schema
    with psycopg.connect(PG_URL, autocommit=True) as conn:
        conn.execute(f'DROP SCHEMA IF EXISTS "{schema}" CASCADE')


def make_app(target, schema=None, **extra):
    return server.create_app(target, secret_key="s" * 40, admin_username="boss",
                             admin_password_hash=server.hash_password(ADMIN_PW), check_interval_s=120,
                             db_schema=schema, **extra)


@pytest.fixture(params=["sqlite", "postgres"])
def client(request, tmp_path):
    if request.param == "sqlite":
        yield TestClient(make_app(tmp_path / "t.db"))
        return
    schema = request.getfixturevalue("pg_schema")
    application = make_app(PG_URL, schema)
    yield TestClient(application)
    application.state.db._drop()               # close its connection before the schema is dropped


def admin_login(client):
    r = client.post("/admin/login", data={"username": "boss", "password": ADMIN_PW}, follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == "/admin"
    return client


def csrf(client):
    return re.search(r'name="csrf" value="([^"]+)"', client.get("/admin").text).group(1)


def create_user(client, name="anita", devices=2, days=""):
    r = client.post("/admin/users", data={"csrf": csrf(client), "username": name, "max_devices": devices,
                                          "days": days, "note": "test"})
    assert r.status_code == 200, r.text
    return re.search(r'<code class="secret">([^<]+)</code>', r.text).group(1)


def login(client, name, password, device="device-0001"):
    return client.post("/api/v1/login", json={"username": name, "password": password, "device_id": device,
                                              "device_name": "Test PC", "app_version": "0.5"})


def check(client, token):
    return client.post("/api/v1/check", json={"app_version": "0.5"}, headers={"Authorization": f"Bearer {token}"})


def test_password_hash_roundtrip():
    stored = server.hash_password("secret pass")
    assert "$" not in stored
    assert server.verify_password("secret pass", stored)
    assert not server.verify_password("wrong", stored)
    assert not server.verify_password("x", "garbage")


def test_admin_pages_need_login(client):
    assert client.get("/admin", follow_redirects=False).headers["location"] == "/admin/login"
    r = client.post("/admin/login", data={"username": "boss", "password": "nope"}, follow_redirects=False)
    assert r.headers["location"] == "/admin/login?m=bad"
    r = client.post("/admin/users", data={"csrf": "x", "username": "eve"}, follow_redirects=False)
    assert r.status_code == 303


def test_csrf_required(client):
    admin_login(client)
    r = client.post("/admin/users", data={"csrf": "forged", "username": "eve"})
    assert r.status_code == 403


def test_full_lifecycle(client):
    admin_login(client)
    password = create_user(client)
    assert login(client, "anita", "wrong").json()["error"] == "invalid_credentials"
    r = login(client, "ANITA", password)          # usernames are case-insensitive
    assert r.status_code == 200, r.text
    token = r.json()["token"]
    assert r.json()["check_interval_s"] == 120
    assert check(client, token).json()["status"] == "active"
    uid = int(re.search(r"/admin/users/(\d+)/disable", client.get("/admin").text).group(1))
    token_csrf = csrf(client)

    # Disable: check-in refused, sign-in refused; enable: works again with the same token.
    client.post(f"/admin/users/{uid}/disable", data={"csrf": token_csrf})
    assert check(client, token).json()["error"] == "account_disabled"
    assert login(client, "anita", password).json()["error"] == "account_disabled"
    client.post(f"/admin/users/{uid}/enable", data={"csrf": token_csrf})
    assert check(client, token).status_code == 200

    # Sign out all devices: the token dies, the password still works.
    client.post(f"/admin/users/{uid}/signout", data={"csrf": token_csrf})
    assert check(client, token).json()["error"] == "session_revoked"
    token = login(client, "anita", password).json()["token"]

    # New password: old password and old token stop working.
    r = client.post(f"/admin/users/{uid}/reset", data={"csrf": token_csrf})
    new_pw = re.search(r'<code class="secret">([^<]+)</code>', r.text).group(1)
    assert check(client, token).json()["error"] == "session_revoked"
    assert login(client, "anita", password).status_code == 401
    token = login(client, "anita", new_pw).json()["token"]

    # Delete needs the typed username; then everything stops.
    client.post(f"/admin/users/{uid}/delete", data={"csrf": token_csrf, "confirm": "wrong"})
    assert check(client, token).status_code == 200
    client.post(f"/admin/users/{uid}/delete", data={"csrf": token_csrf, "confirm": "anita"})
    assert check(client, token).json()["error"] == "invalid_token"
    assert login(client, "anita", new_pw).status_code == 401


def test_device_limit_and_same_device_relogin(client):
    admin_login(client)
    password = create_user(client, "ravi", devices=1)
    first = login(client, "ravi", password, "device-aaaa").json()["token"]
    second = login(client, "ravi", password, "device-aaaa")       # same device: replaces its session
    assert second.status_code == 200
    assert check(client, first).json()["error"] == "session_revoked"
    assert login(client, "ravi", password, "device-bbbb").json()["error"] == "device_limit"


def test_expiry(client):
    admin_login(client)
    password = create_user(client, "temp")
    token = login(client, "temp", password).json()["token"]
    uid = int(re.search(r"/admin/users/(\d+)/disable", client.get("/admin").text).group(1))
    client.post(f"/admin/users/{uid}/expiry", data={"csrf": csrf(client), "days": "30"})
    assert check(client, token).json()["expires_at"]
    client.post(f"/admin/users/{uid}/expiry", data={"csrf": csrf(client), "days": "0"})
    assert check(client, token).json()["expires_at"] is None


def test_expired_account_refused(client, monkeypatch):
    admin_login(client)
    password = create_user(client, "old", days="1")
    token = login(client, "old", password).json()["token"]
    monkeypatch.setattr(server, "now_iso", lambda: "2999-01-01T00:00:00Z")
    assert check(client, token).json()["error"] == "account_expired"
    assert login(client, "old", password).json()["error"] == "account_expired"

def test_login_throttle(client):
    admin_login(client)
    password = create_user(client, "slow")
    for _ in range(10):
        assert login(client, "slow", "bad").status_code == 401
    assert login(client, "slow", password).status_code == 429


class FakeBackup:
    def __init__(self):
        self.data = None
        self.saves = 0

    def restore(self, path):
        if self.data is None:
            return False
        path.write_bytes(self.data)
        return True

    def save(self, path):
        self.data = path.read_bytes()
        self.saves += 1


def test_accounts_survive_a_restart_with_a_wiped_disk(tmp_path):
    backup = FakeBackup()

    def boot(folder):
        return TestClient(server.create_app(tmp_path / folder / "t.db", secret_key="s" * 40, admin_username="boss",
                                            admin_password_hash=server.hash_password(ADMIN_PW), backup=backup))

    first = admin_login(boot("disk1"))
    password = create_user(first, "keeper")
    token = login(first, "keeper", password).json()["token"]
    saves = backup.saves
    assert saves >= 2                                  # user created, signed in
    first.get("/admin")                                # reads don't upload
    assert backup.saves == saves
    check(first, token)                                # check-ins wait for the periodic flush
    assert backup.saves == saves

    second = boot("disk2")                             # new container, empty disk
    assert check(second, token).json()["status"] == "active"
    assert login(second, "keeper", password).status_code == 200


def test_usernames_ignore_case(client):
    admin_login(client)
    password = create_user(client, "Anita")
    r = client.post("/admin/users", data={"csrf": csrf(client), "username": "anita", "max_devices": 2,
                                          "days": "", "note": ""})
    assert "already exists" in r.text
    assert login(client, "ANITA", password).status_code == 200


def test_postgres_accounts_survive_a_restart(pg_schema):
    first = make_app(PG_URL, pg_schema)
    password = create_user(admin_login(TestClient(first)), "keeper")
    token = login(TestClient(first), "keeper", password).json()["token"]
    first.state.db._drop()
    second = TestClient(make_app(PG_URL, pg_schema))      # a new server process (Render restart)
    assert check(second, token).json()["status"] == "active"
    second.app.state.db._drop()


def test_postgres_reconnects_after_the_link_drops(pg_schema):
    import psycopg

    application = make_app(PG_URL, pg_schema)
    c = admin_login(TestClient(application))
    password = create_user(c, "steady")
    pid = application.state.db._conn.info.backend_pid
    with psycopg.connect(PG_URL, autocommit=True) as admin:       # e.g. the pooler closed it
        admin.execute("SELECT pg_terminate_backend(%s)", (pid,))
    assert login(c, "steady", password).status_code == 200
    assert application.state.db._conn.info.backend_pid != pid
    application.state.db._drop()


def test_postgres_tables_have_row_level_security(pg_schema):
    import psycopg

    make_app(PG_URL, pg_schema).state.db._drop()
    with psycopg.connect(PG_URL) as conn:
        rows = conn.execute("SELECT relname, relrowsecurity FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace"
                            " WHERE n.nspname = %s AND c.relkind = 'r' ORDER BY relname", (pg_schema,)).fetchall()
    assert rows == [("audit", True), ("sessions", True), ("users", True)]


def test_postgres_schema_name_checked():
    with pytest.raises(ValueError, match="DATABASE_SCHEMA"):
        server.PostgresDatabase("postgresql://unused", 'x"; DROP TABLE users; --')


def test_row_reads_like_sqlite_row():
    row = server.Row(["id", "username"], (7, "anita"))
    assert row[0] == 7 and row["username"] == "anita" and list(row) == [7, "anita"] and row.keys() == ["id", "username"]
    with pytest.raises(IndexError):
        row["missing"]


def test_client_ip_header(monkeypatch):
    from starlette.requests import Request

    def request(headers):
        return Request({"type": "http", "headers": [(k.encode(), v.encode()) for k, v in headers.items()],
                        "client": ("10.0.0.1", 1234)})

    spoofed = {"x-forwarded-for": "6.6.6.6, 9.9.9.9", "cf-connecting-ip": "1.2.3.4"}
    assert server.client_ip(request(spoofed)) == "9.9.9.9"      # Azure: last X-Forwarded-For entry
    monkeypatch.setenv("CLIENT_IP_HEADER", "CF-Connecting-IP")
    assert server.client_ip(request(spoofed)) == "1.2.3.4"
    assert server.client_ip(request({})) == "10.0.0.1"         # header missing: socket address


def test_xss_escaped(client):
    admin_login(client)
    r = client.post("/admin/users", data={"csrf": csrf(client), "username": "safe1", "max_devices": 2,
                                          "days": "", "note": "<script>alert(1)</script>"})
    assert "<script>alert(1)</script>" not in r.text
    assert "&lt;script&gt;" in r.text
