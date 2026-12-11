from __future__ import annotations

import threading
import time
from pathlib import Path

from src.config import Settings, parse_proxy_pool
from src.db import SessionDB, parse_account_line
from src.proxy_chain import ProxyChainManager, _is_hop_in_cooldown, _is_http_200, _mark_hop_failed, _mark_hop_ok
from src.proxy_router import ProxyHealthRouter
from src.session_fetcher import FetchError, FetchResult
from src.totp import current_totp, normalize_totp_secret
from src.webapp import create_app


class _FakeFetcher:
    def __init__(self, *, fail_once: bool = False, plan_type: str = "plus"):
        self.fail_once = fail_once
        self.plan_type = plan_type
        self.calls: list[dict] = []

    def login_password_totp(self, *, email, password, totp_secret, proxy="", **kwargs):
        self.calls.append({"kind": "login", "email": email, "proxy": proxy})
        if self.fail_once and len(self.calls) == 1:
            raise FetchError("transient proxy timeout", code="proxy_error", retryable=True)
        return FetchResult(
            session={
                "accessToken": f"at_{email}",
                "expires": "2099-01-01T00:00:00.000Z",
                "account": {"id": "acc_123", "planType": self.plan_type},
                "user": {"email": email},
            },
            session_token=f"cookie_{email}",
            driver="protocol",
        )

    def refresh_with_cookie(self, session_token, *, proxy="", **kwargs):
        self.calls.append({"kind": "refresh", "session_token": session_token, "proxy": proxy})
        return FetchResult(
            session={
                "accessToken": "at_refreshed",
                "expires": "2099-02-01T00:00:00.000Z",
                "account": {"id": "acc_123", "planType": "plus"},
            },
            session_token="cookie_refreshed",
            driver="cookie_refresh",
        )


def _make_app(tmp_path: Path, *, fetcher=None, env_text: str = ""):
    if env_text:
        (tmp_path / ".env").write_text(env_text, encoding="utf-8")
    settings = Settings(
        project_root=tmp_path,
        data_dir=tmp_path / "data",
        log_dir=tmp_path / "logs",
    )
    app = create_app(settings, fetcher=fetcher or _FakeFetcher())
    app.config["TESTING"] = True
    return app, settings


def test_parse_totp_and_account_line():
    assert normalize_totp_secret("jbsw y3dp ehp k3pxp") == "JBSWY3DPEHPK3PXP"
    code = current_totp("JBSWY3DPEHPK3PXP")
    assert len(code) == 6 and code.isdigit()

    assert parse_account_line("alice@example.com----pass123----jbswy3dpehpk3pxp") == (
        "alice@example.com",
        "pass123",
        "JBSWY3DPEHPK3PXP",
    )
    assert parse_account_line("bob@example.com|pa|ss|JBSWY3DPEHPK3PXP") == (
        "bob@example.com",
        "pa|ss",
        "JBSWY3DPEHPK3PXP",
    )
    assert parse_account_line("carol@example.com----pw----JBSWY3DPEHPK3PXP----https://mail.example/code") == (
        "carol@example.com",
        "pw",
        "JBSWY3DPEHPK3PXP",
    )


def test_import_batch_refresh_filters_and_export(tmp_path: Path):
    fetcher = _FakeFetcher(fail_once=True)
    app, settings = _make_app(
        tmp_path,
        fetcher=fetcher,
        env_text='PROXY_POOL=["http://127.0.0.1:7897","http://127.0.0.1:7898"]\n',
    )
    client = app.test_client()

    imp = client.post(
        "/api/accounts/import",
        json={
            "text": (
                "a@example.com----pw1----JBSWY3DPEHPK3PXP\n"
                "b@example.com----pw2----JBSWY3DPEHPK3PXP----https://mail.test/c?id=b\n"
                "bad-line\n"
            )
        },
    ).get_json()
    assert imp["ok"] is True
    assert imp["inserted"] == 2
    assert imp["invalid"] == 1
    assert imp["counts"]["unrebound"] == 2

    start = client.post("/api/batch/start", json={"scope": "all", "mode": "login", "concurrency": 2, "retry_limit": 1})
    assert start.status_code == 200
    for _ in range(120):
        ov = client.get("/api/overview").get_json()
        if not ov["batch"]["active"]:
            break
        time.sleep(0.05)

    assert ov["counts"]["success"] == 2
    assert ov["counts"]["plus"] == 2
    assert ov["counts"]["unexported"] == 2

    # 1s refresh
    client.post("/api/batch/start", json={"scope": "all", "mode": "refresh", "concurrency": 2})
    for _ in range(50):
        ov = client.get("/api/overview").get_json()
        if not ov["batch"]["active"]:
            break
        time.sleep(0.05)
    assert any(c["kind"] == "refresh" for c in fetcher.calls)

    # Partial export of 1 with shipment note + CSV ledger
    exp1 = client.post(
        "/api/export",
        json={"format": "plus_accounts", "only_unexported": True, "limit": 1, "mark_exported": True, "note": "VIP客户", "as_json": True},
    ).get_json()
    assert exp1["count"] == 1
    exported_id = exp1["account_ids"][0]
    assert client.get("/api/overview").get_json()["counts"]["unexported"] == 1

    search_res = client.get("/api/accounts?filter=all&q=VIP客户").get_json()["accounts"]
    assert [r["id"] for r in search_res] == [exported_id]

    csv_resp = client.post("/api/export", json={"format": "csv"})
    assert csv_resp.status_code == 200
    assert "a@example.com" in csv_resp.get_data(as_text=True)

    # Reset exported status
    client.post("/api/accounts/mark-exported", json={"account_ids": [exported_id], "exported": False})
    assert client.get("/api/overview").get_json()["counts"]["unexported"] == 2

    # Re-importing must never overwrite rebound 2FA secret
    db = SessionDB(settings.db_path)
    new_sec = db.update_totp_secret(exported_id, "NB2HI4DTHIXS653XO4XHE33EMVZGS3TB", mark_rebound=True)
    reimp = client.post("/api/accounts/import", json={"text": "a@example.com----newpw----JBSWY3DPEHPK3PXP"}).get_json()
    assert reimp["updated"] == 1
    assert db.get_account(exported_id, include_secrets=True)["totp_secret"] == new_sec


def test_rebind_2fa_runner_and_api_auth(tmp_path: Path, monkeypatch):
    from src.rebind import RebindOutcome
    import src.rebind as rebind_mod
    import src.webapp as webapp_mod

    app, settings = _make_app(
        tmp_path,
        fetcher=_FakeFetcher(plan_type="free"),
        env_text="WEBUI_PASSWORD=secret123\nAPI_TOKEN=tok123\n",
    )
    client = app.test_client()

    # Auth guard checks
    assert client.get("/api/overview").status_code == 401
    assert client.post("/api/v1/fetch", json={}).status_code == 401
    assert client.post("/login", data={"password": "wrong"}).status_code == 401
    assert client.post("/login", data={"password": "secret123"}, follow_redirects=False).status_code == 302
    assert client.get("/api/overview").status_code == 200

    client.post("/api/accounts/import", json={"text": "rb1@example.com----pw1----JBSWY3DPEHPK3PXP"})
    aid = client.get("/api/accounts").get_json()["accounts"][0]["id"]

    def _fake_rebind_account(**kwargs):
        if callable(kwargs.get("on_activated")):
            kwargs["on_activated"]("KRSXG5CTMVRXEZLU")
        return RebindOutcome(
            ok=True,
            email=kwargs["email"],
            old_factor_ids=["old1"],
            new_secret="KRSXG5CTMVRXEZLU",
            rebind_ok=True,
            conversations_cleared=2,
            logged_out_devices=1,
            plan={"primary_plan": "plus", "has_active_plus": True, "active_until": "2027-01-01T00:00:00Z"},
            elapsed_seconds=1.2,
        )

    monkeypatch.setattr(rebind_mod, "rebind_account", _fake_rebind_account)
    monkeypatch.setattr(webapp_mod, "rebind_account", _fake_rebind_account)

    r = client.post("/api/rebind/start", json={"account_ids": [aid], "concurrency": 1})
    assert r.status_code == 200
    for _ in range(50):
        ov = client.get("/api/overview").get_json()
        if not ov["rebind"]["active"]:
            break
        time.sleep(0.05)

    db = SessionDB(settings.db_path)
    acc = db.get_account(aid, include_secrets=True)
    assert acc["totp_secret"] == "KRSXG5CTMVRXEZLU"
    assert acc["rebound_at"] != ""
    assert acc["has_session"] is True
    assert ov["counts"]["rebound"] == 1
    assert ov["counts"]["unrebound"] == 0

    # REST API with Bearer token
    v1_sess = client.get("/api/v1/session/rb1@example.com", headers={"Authorization": "Bearer tok123"})
    assert v1_sess.status_code == 200
    assert v1_sess.get_json()["accessToken"] == "at_rb1@example.com"


def test_dynamic_queue_append_and_account_lock(tmp_path: Path):
    gate = threading.Event()
    entered_first = threading.Event()

    class _SlowFetcher(_FakeFetcher):
        def login_password_totp(self, *, email, password, totp_secret, proxy="", **kwargs):
            if email == "slow1@example.com":
                entered_first.set()
                gate.wait(timeout=5.0)
            return super().login_password_totp(email=email, password=password, totp_secret=totp_secret, proxy=proxy, **kwargs)

    app, settings = _make_app(tmp_path, fetcher=_SlowFetcher())
    client = app.test_client()
    client.post("/api/accounts/import", json={"text": "slow1@example.com----p1----JBSWY3DPEHPK3PXP\nslow2@example.com----p2----JBSWY3DPEHPK3PXP"})
    rows = {r["email"]: r["id"] for r in client.get("/api/accounts").get_json()["accounts"]}

    r1 = client.post("/api/batch/start", json={"account_ids": [rows["slow1@example.com"]], "mode": "login", "concurrency": 1})
    assert r1.status_code == 200
    assert entered_first.wait(timeout=2.0)

    r_dup = client.post("/api/batch/start", json={"account_ids": [rows["slow1@example.com"]], "mode": "login", "append": True})
    assert r_dup.status_code == 400
    r_app = client.post("/api/batch/start", json={"account_ids": [rows["slow2@example.com"]], "mode": "login", "append": True})
    assert r_app.status_code == 200
    assert r_app.get_json()["batch"]["appended"] == 1

    gate.set()
    for _ in range(80):
        ov = client.get("/api/overview").get_json()
        if not ov["batch"]["active"]:
            break
        time.sleep(0.05)
    assert ov["batch"]["total"] == 2
    assert ov["batch"]["succeeded"] == 2


def test_proxy_chain_and_router_cooldowns(tmp_path: Path):
    assert parse_proxy_pool('["http://127.0.0.1:7897", "http://127.0.0.1:7898"]') == [
        "http://127.0.0.1:7897",
        "http://127.0.0.1:7898",
    ]
    assert _is_http_200("HTTP/1.1 200 Connection established\r\n\r\n") is True
    assert _is_http_200("HTTP/1.1 407 Proxy Auth Required\r\n\r\n") is False

    hop = ("127.0.0.1", 7897, "")
    _mark_hop_failed(hop)
    assert _is_hop_in_cooldown(hop) is True
    _mark_hop_ok(hop)
    assert _is_hop_in_cooldown(hop) is False

    chain = ProxyChainManager(tmp_path / "chain.json")
    st = chain.configure(
        enabled=True,
        first_hop="http://127.0.0.1:7897",
        upstreams="http://u1:p1@1.2.3.4:1001\nhttp://u2:p2@1.2.3.4:1002",
        base_port=39200,
    )
    try:
        assert st["running"] is True
        assert st["active_count"] == 2
    finally:
        chain.stop()

    now = [100.0]
    router = ProxyHealthRouter(clock=lambda: now[0])
    router.record_failure("http://p1", "HTTP 403 challenge")
    snap = {item["proxy"]: item for item in router.snapshot(["http://p1", "http://p2"])}
    assert snap["http://p1"]["cooldown_remaining"] == 120
    assert snap["http://p2"]["healthy"] is True
