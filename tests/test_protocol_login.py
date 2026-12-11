from __future__ import annotations

import base64
import json
from types import SimpleNamespace

import pytest

from src import protocol_login as pl
from src.fingerprint import build_profile, validate_profile
from src.sentinel import (
    build_config,
    build_sentinel_headers,
    encode_config,
    fnv1a_hash,
    requirements_token,
    solve_proof_of_work,
    turnstile_wall,
)


# ---------------------------------------------------------------- sentinel ---


def test_fingerprint_profile_is_self_consistent():
    profile = build_profile(locale="jp")
    assert validate_profile(profile) == []
    assert profile["navigator_language"] == "ja-JP"
    assert profile["timezone_iana"] == "Asia/Tokyo"
    assert "Chrome/131.0.0.0" in profile["user_agent"]


def test_config_array_and_base64_encoding():
    profile = build_profile(locale="us")
    config = build_config(profile, device_id="did-1", attempt=7, elapsed_ms=42)
    assert len(config) == 25
    assert config[3] == 7
    assert config[9] == 42
    assert config[4] == profile["user_agent"]

    decoded = json.loads(base64.b64decode(encode_config(config)).decode("utf-8"))
    assert decoded == config


def test_fnv1a_hash_is_stable_and_8_hex_chars():
    assert fnv1a_hash("") == fnv1a_hash("")
    assert len(fnv1a_hash("sentinel")) == 8
    int(fnv1a_hash("sentinel"), 16)
    assert fnv1a_hash("a") != fnv1a_hash("b")


def test_requirements_token_shape():
    profile = build_profile(locale="us")
    token = requirements_token(profile, device_id="did-1")
    assert token.startswith("gAAAAAC")
    assert token.endswith("~S")
    payload = json.loads(base64.b64decode(token[len("gAAAAAC") : -len("~S")]).decode("utf-8"))
    assert isinstance(payload, list) and len(payload) == 25


def test_proof_of_work_solves_easy_difficulty():
    profile = build_profile(locale="us")
    seed = "f1c3e5a7b9"
    difficulty = "f"
    answer = solve_proof_of_work(seed, difficulty, profile, device_id="did-1", max_attempts=200_000)
    assert answer.endswith("~S")
    encoded = answer[: -len("~S")]
    assert fnv1a_hash(seed + encoded)[: len(difficulty)] <= difficulty


def test_sentinel_headers_carry_flow_and_device():
    profile = build_profile(locale="us")
    header, so_header = build_sentinel_headers(
        {"token": "challenge-token", "proofofwork": {"required": False}, "turnstile": {"required": False}},
        flow="password_verify",
        device_id="did-9",
        profile=profile,
    )
    payload = json.loads(header)
    assert payload["c"] == "challenge-token"
    assert payload["id"] == "did-9"
    assert payload["flow"] == "password_verify"
    assert payload["p"].startswith("gAAAAAC")
    assert so_header == ""


def test_sentinel_turnstile_wall_detection():
    assert turnstile_wall({"turnstile": {"required": True}}) is True
    assert turnstile_wall({"turnstile": {"required": True, "dx": "tok"}}) is False
    assert turnstile_wall({"turnstile": {"required": False}}) is False


# ----------------------------------------------------------- pure helpers ---


def test_flow_page_type_variants():
    assert pl.flow_page_type({"page": {"type": "login-password"}}) == "login_password"
    assert pl.flow_page_type({"continue_url": "https://auth.openai.com/log-in/password"}) == "login_password"
    assert pl.flow_page_type({"page": {"type": "mfa_challenge"}}) == "mfa_challenge"
    assert pl.flow_page_type({"url": "https://chatgpt.com/api/auth/callback/openai?code=x"}) == "callback"
    assert pl.flow_page_type(None) == ""


def test_next_hop_url_prefers_continue_url():
    payload = {"continue_url": "https://auth.openai.com/next", "url": "https://other"}
    assert pl.next_hop_url(payload) == "https://auth.openai.com/next"
    assert pl.next_hop_url({}) == ""
    nested = {"page": {"payload": {"url": "/log-in/password"}}}
    assert pl.next_hop_url(nested) == "/log-in/password"


def test_extract_totp_factor_id_prefers_designated_factor():
    payload = {
        "page": {
            "type": "mfa_challenge",
            "payload": {"factor_id": "designated", "factors": [{"factor_type": "totp", "id": "other"}]},
        }
    }
    assert pl.extract_totp_factor_id(payload) == "designated"
    assert pl.extract_totp_factor_id({"factors": [{"type": "totp", "id": "only"}]}) == "only"
    assert pl.extract_totp_factor_id({"page": {"type": "mfa_challenge"}}) == ""


def test_collect_session_token_joins_chunks():
    jar = [
        SimpleNamespace(name="__Secure-next-auth.session-token.1", value="BBB"),
        SimpleNamespace(name="__Secure-next-auth.session-token.0", value="AAA"),
        SimpleNamespace(name="other", value="x"),
    ]
    assert pl.collect_session_token(SimpleNamespace(jar=jar)) == "AAABBB"

    single = [SimpleNamespace(name="__Secure-next-auth.session-token", value="SOLO")]
    assert pl.collect_session_token(SimpleNamespace(jar=single)) == "SOLO"
    assert pl.collect_session_token(SimpleNamespace(jar=[])) == ""


# --------------------------------------------------------- full login flow ---


class _FakeCookies:
    def __init__(self) -> None:
        self.jar: list[SimpleNamespace] = []

    def set(self, name, value, domain=None, path="/"):
        self.jar = [c for c in self.jar if not (c.name == name and c.domain == domain)]
        self.jar.append(SimpleNamespace(name=name, value=value, domain=domain, path=path))


class _FakeResponse:
    def __init__(self, status_code=200, data=None, text="", headers=None, url=""):
        self.status_code = status_code
        self._data = data
        self.text = text or (json.dumps(data) if data is not None else "")
        self.headers = headers or {}
        self.url = url

    def json(self):
        if self._data is None:
            raise ValueError("no json")
        return self._data


class _FakeHttpSession:
    """Routes (METHOD, path-prefix) to canned responses, recording every call."""

    def __init__(self, routes):
        self.routes = routes
        self.calls: list[dict] = []
        self.cookies = _FakeCookies()
        self.timeout = 30
        self.proxies = {}

    def request(self, method, url, headers=None, **kwargs):
        self.calls.append({"method": method, "url": url, "headers": headers or {}, "kwargs": kwargs})
        for (want_method, prefix), handler in self.routes.items():
            if method == want_method and prefix in url:
                result = handler(url, kwargs) if callable(handler) else handler
                return result
        raise AssertionError(f"unrouted request {method} {url}")


def _login_routes():
    def callback(url, kwargs):
        # NextAuth issues the (chunked) session cookie on the callback response.
        cookies = _login_routes.cookies
        cookies.set("__Secure-next-auth.session-token.0", "partA", domain="chatgpt.com")
        cookies.set("__Secure-next-auth.session-token.1", "partB", domain="chatgpt.com")
        return _FakeResponse(200, None, "<html>ok</html>", url="https://chatgpt.com/")

    routes = {
        ("POST", pl.SENTINEL_REQ_URL): _FakeResponse(
            200,
            {
                "token": "challenge-token",
                "persona": "chatgpt-paid",
                "proofofwork": {"required": False},
                "turnstile": {"required": False},
            },
        ),
        ("GET", pl.PROVIDERS_URL): _FakeResponse(200, {"openai": {"id": "openai"}}),
        ("GET", pl.CSRF_URL): _FakeResponse(200, {"csrfToken": "csrf-123"}),
        ("GET", pl.PASSWORD_PAGE_URL): _FakeResponse(200, None, "<html>password</html>", url=pl.PASSWORD_PAGE_URL),
        ("GET", pl.LOGIN_PAGE_URL): _FakeResponse(200, None, "<html>log-in</html>", url=pl.LOGIN_PAGE_URL),
        ("GET", f"{pl.CHATGPT_ORIGIN}/auth/login"): _FakeResponse(
            200, None, "<html>login</html>", url=f"{pl.CHATGPT_ORIGIN}/auth/login"
        ),
        ("POST", pl.SIGNIN_URL): _FakeResponse(
            200,
            {"url": "https://auth.openai.com/api/accounts/authorize?client_id=app_x&prompt=login"},
        ),
        ("GET", "https://auth.openai.com/api/accounts/authorize"): _FakeResponse(
            200, None, "<html>login</html>", url="https://auth.openai.com/log-in"
        ),
        ("POST", pl.AUTHORIZE_CONTINUE_URL): _FakeResponse(
            200,
            {
                "page": {
                    "type": "email_otp_verification",
                    "payload": {
                        "email_verification_mode": "passwordless_login",
                        "login_methods": [{"type": "passwordless_otp"}, {"type": "password"}],
                    },
                },
                "continue_url": "https://auth.openai.com/email-verification?auth_page=abc",
            },
        ),
        ("POST", pl.PASSWORD_VERIFY_URL): _FakeResponse(
            200,
            {"page": {"type": "mfa_challenge", "payload": {"factor_id": "factor-1"}}},
        ),
        ("POST", pl.MFA_ISSUE_CHALLENGE_URL): _FakeResponse(200, {}),
        ("POST", pl.MFA_VERIFY_URL): _FakeResponse(
            200,
            {"continue_url": "https://chatgpt.com/api/auth/callback/openai?code=code-1&state=s1"},
        ),
        ("GET", "https://chatgpt.com/api/auth/callback/openai"): callback,
        ("GET", pl.SESSION_URL): _FakeResponse(
            200,
            {
                "accessToken": "at-1",
                "expires": "2099-01-01T00:00:00.000Z",
                "account": {"id": "acc-1", "planType": "plus"},
            },
        ),
    }
    return routes


def test_full_protocol_login_flow():
    routes = _login_routes()
    http = _FakeHttpSession(routes)
    _login_routes.cookies = http.cookies

    ps = pl.ProtocolSession(http_session=http, log=lambda _m: None)
    stages: list[str] = []
    logs: list[str] = []

    result = pl.login_with_password(
        email="alice@example.com",
        password="pw-1",
        totp_secret="JBSWY3DPEHPK3PXP",
        session=ps,
        stage_cb=stages.append,
        log=logs.append,
    )

    assert result.session["accessToken"] == "at-1"
    assert result.session_token == "partApartB"
    assert "password/verify" in result.steps

    called = [(c["method"], c["url"].split("?")[0]) for c in http.calls]
    assert ("GET", pl.PROVIDERS_URL) in called
    assert ("POST", pl.SIGNIN_URL) in called
    assert ("POST", pl.AUTHORIZE_CONTINUE_URL) in called
    assert ("POST", pl.PASSWORD_VERIFY_URL) in called
    assert ("POST", pl.MFA_VERIFY_URL) in called
    assert ("GET", pl.SESSION_URL) in called

    # Sentinel header is attached to every auth-facing write.
    for call in http.calls:
        if call["url"].endswith(("authorize/continue", "password/verify", "mfa/verify")):
            assert "openai-sentinel-token" in {k.lower() for k in call["headers"]}
    # Credentials never leak into headers.
    assert all("pw-1" not in json.dumps(c["headers"]) for c in http.calls)
    assert any("提交密码" in s for s in stages)


def test_protocol_login_reports_passwordless_accounts():
    routes = _login_routes()
    routes[("POST", pl.AUTHORIZE_CONTINUE_URL)] = _FakeResponse(
        200,
        {
            "page": {
                "type": "email_otp_verification",
                "payload": {"login_methods": [{"type": "passwordless_otp"}]},
            }
        },
    )
    http = _FakeHttpSession(routes)
    ps = pl.ProtocolSession(http_session=http, log=lambda _m: None)

    with pytest.raises(pl.ProtocolError) as exc:
        pl.login_with_password(
            email="bob@example.com",
            password="pw",
            totp_secret="JBSWY3DPEHPK3PXP",
            session=ps,
        )
    assert exc.value.code == "password_flow_unavailable"
    assert exc.value.retryable is False


def test_authorize_redirect_is_never_followed_into_html_pages():
    """The 302 from /oauth/authorize carries the auth cookies; following it into
    /email-verification only triggers a Cloudflare challenge."""

    routes = _login_routes()
    routes[("GET", "https://auth.openai.com/api/accounts/authorize")] = _FakeResponse(
        302,
        None,
        "",
        headers={"location": "https://auth.openai.com/email-verification?auth_page=abc"},
        url="https://auth.openai.com/api/accounts/authorize",
    )
    http = _FakeHttpSession(routes)
    _login_routes.cookies = http.cookies
    ps = pl.ProtocolSession(http_session=http, log=lambda _m: None)

    result = pl.login_with_password(
        email="f@example.com",
        password="pw",
        totp_secret="JBSWY3DPEHPK3PXP",
        session=ps,
    )

    called = [c["url"] for c in http.calls]
    assert not any("email-verification" in u for u in called), called
    assert not any("/log-in/password" in u for u in called), called
    authorize_call = next(c for c in http.calls if "/api/accounts/authorize" in c["url"])
    assert authorize_call["kwargs"].get("allow_redirects") is False
    assert result.session["accessToken"] == "at-1"


def test_protocol_login_flags_wrong_password():
    routes = _login_routes()
    routes[("POST", pl.PASSWORD_VERIFY_URL)] = _FakeResponse(
        401,
        {"error": {"message": "Incorrect email or password", "code": "invalid_credentials"}},
    )
    http = _FakeHttpSession(routes)
    ps = pl.ProtocolSession(http_session=http, log=lambda _m: None)

    with pytest.raises(pl.ProtocolError) as exc:
        pl.login_with_password(
            email="d@example.com",
            password="wrong",
            totp_secret="JBSWY3DPEHPK3PXP",
            session=ps,
        )
    assert exc.value.code == "password_incorrect"
    assert exc.value.retryable is False


def test_protocol_login_maps_rate_limit_to_retryable_error():
    routes = _login_routes()
    routes[("POST", pl.AUTHORIZE_CONTINUE_URL)] = _FakeResponse(
        429,
        {"error": {"message": "Too many requests.", "code": "rate_limit_exceeded"}},
    )
    http = _FakeHttpSession(routes)
    ps = pl.ProtocolSession(http_session=http, log=lambda _m: None)

    with pytest.raises(pl.ProtocolError) as exc:
        pl.login_with_password(
            email="e@example.com",
            password="pw",
            totp_secret="JBSWY3DPEHPK3PXP",
            session=ps,
        )
    assert exc.value.code == "rate_limited"
    assert exc.value.retryable is True


def test_protocol_login_maps_cloudflare_block_to_retryable_error():
    routes = _login_routes()
    routes[("GET", pl.PROVIDERS_URL)] = _FakeResponse(403, None, "<html>Just a moment...</html>")
    http = _FakeHttpSession(routes)
    ps = pl.ProtocolSession(http_session=http, log=lambda _m: None)

    with pytest.raises(pl.ProtocolError) as exc:
        pl.login_with_password(
            email="c@example.com",
            password="pw",
            totp_secret="JBSWY3DPEHPK3PXP",
            session=ps,
        )
    assert exc.value.code == "challenge_blocked"
    assert exc.value.retryable is True


def test_refresh_with_cookie_writes_cookie_and_reads_session(monkeypatch):
    http = _FakeHttpSession({("GET", pl.SESSION_URL): _FakeResponse(200, {"accessToken": "at-refresh"})})
    monkeypatch.setattr(pl.cffi_requests, "Session", lambda *a, **k: http)

    result = pl.refresh_with_cookie("cookie-value", timeout=10, log=lambda _m: None)
    assert result.session["accessToken"] == "at-refresh"
    assert result.session_token == "cookie-value"
    sent = http.calls[0]
    assert sent["url"] == pl.SESSION_URL
    names = [c.name for c in http.cookies.jar]
    assert pl.SESSION_COOKIE_NAME in names
    stored = {c.name: c.value for c in http.cookies.jar}
    assert stored[pl.SESSION_COOKIE_NAME] == "cookie-value"


def test_refresh_with_cookie_flags_expired_cookie(monkeypatch):
    http = _FakeHttpSession({("GET", pl.SESSION_URL): _FakeResponse(200, {})})
    monkeypatch.setattr(pl.cffi_requests, "Session", lambda *a, **k: http)

    with pytest.raises(pl.ProtocolError) as exc:
        pl.refresh_with_cookie("cookie-value", timeout=10)
    assert exc.value.code == "cookie_expired"


def test_fetcher_translates_protocol_error(monkeypatch):
    from src import protocol_login, session_fetcher

    def boom(**_kwargs):
        raise protocol_login.ProtocolError("proxy down", code="proxy_error", retryable=True)

    monkeypatch.setattr(protocol_login, "login_with_password", boom)
    fetcher = session_fetcher.SessionFetcher(timeout_seconds=15)

    with pytest.raises(session_fetcher.FetchError) as exc:
        fetcher.login_password_totp(
            email="a@b.com",
            password="pw",
            totp_secret="JBSWY3DPEHPK3PXP",
        )
    assert exc.value.code == "proxy_error"
    assert exc.value.retryable is True
