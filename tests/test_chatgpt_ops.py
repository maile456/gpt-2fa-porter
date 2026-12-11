from __future__ import annotations

import base64
import json
import time

import pytest

from src import chatgpt_ops as ops
from src.chatgpt_ops import (
    BackendClient,
    OpsError,
    PwdAuthExpired,
    RebindFactorClearedError,
    RebindPendingActivation,
    check_pwd_auth_window,
    clear_conversations,
    plan_from_check,
    rebind_totp,
    token_auth_claims,
)


def _jwt(payload: dict) -> str:
    def seg(data: dict) -> str:
        return base64.urlsafe_b64encode(json.dumps(data).encode()).decode().rstrip("=")

    return f"{seg({'alg': 'RS256'})}.{seg(payload)}.sig"


def test_token_claims_and_pwd_auth_window():
    now_ms = 1_800_000_000_000
    token = _jwt(
        {
            "iat": int(now_ms / 1000) - 10,
            "pwd_auth_time": int(now_ms / 1000) - 5,
            "https://api.openai.com/auth": {
                "chatgpt_account_id": "acc-1",
                "chatgpt_plan_type": "plus",
            },
        }
    )
    assert token_auth_claims(token)["chatgpt_account_id"] == "acc-1"
    # 5s old -> inside the window
    assert check_pwd_auth_window(token, now_ms=now_ms) == 5
    # 400s old -> rejected before touching anything
    with pytest.raises(PwdAuthExpired) as exc:
        check_pwd_auth_window(token, now_ms=now_ms + 400_000)
    assert exc.value.code == "pwd_auth_time_expired"
    assert exc.value.age_seconds >= 400


def test_pwd_auth_time_accepts_millisecond_payload():
    now_ms = int(time.time() * 1000)
    token = _jwt({"pwd_auth_time": now_ms - 3_000})
    assert check_pwd_auth_window(token) <= 10


def test_plan_from_check_detects_plus_and_free():
    data = {
        "accounts": {
            "acc-1": {
                "account": {"plan_type": "plus", "structure": "personal"},
                "entitlement": {"has_active_subscription": True, "subscription_plan": "chatgpt-plus"},
            }
        },
        "account_ordering": ["acc-1"],
    }
    plan = plan_from_check(data, jwt_plan="plus", active_account_id="acc-1")
    assert plan["has_active_plus"] is True
    assert plan["has_personal_plus"] is True
    assert plan["primary_plan"] == "plus"

    free = plan_from_check(
        {"accounts": {"acc-1": {"account": {"plan_type": "plus"}, "entitlement": {"has_active_subscription": False}}}},
        jwt_plan="",
        active_account_id="acc-1",
    )
    assert free["primary_plan"] == "free"
    assert free["has_active_plus"] is False


def test_backend_headers_require_bearer_account_and_device():
    token = _jwt({"https://api.openai.com/auth": {"chatgpt_account_id": "acc-9", "chatgpt_plan_type": "plus"}})

    class _PS:
        device_id = "did-123"
        profile = {"navigator_language": "en-US"}

    client = BackendClient(_PS(), token)
    headers = client.headers()
    assert headers["authorization"] == f"Bearer {token}"
    assert headers["ChatGPT-Account-ID"] == "acc-9"
    assert headers["oai-device-id"] == "did-123"


class _FakeBackend:
    """Minimal stand-in for BackendClient used by rebind_totp tests."""

    def __init__(self, *, factors, activate_results, mfa_enabled_after=False):
        self.access_token = _jwt({"pwd_auth_time": int(time.time()) - 2})
        self.device_id = "did"
        self.profile = {}
        self.log = lambda _m: None
        self.factors = list(factors)
        self.activate_results = list(activate_results)
        self.mfa_enabled_after = mfa_enabled_after
        self.calls: list[str] = []
        self.activated_ids: list[str] = []

    def mfa_info(self):
        self.calls.append("mfa_info")
        totp = [{"id": f} for f in self.factors]
        return {"mfa_enabled": bool(totp), "factors": {"totp": totp}}

    def totp_factors(self):
        return [{"id": f} for f in self.factors]

    def disable_totp(self, factor_id):
        self.calls.append(f"disable:{factor_id}")
        self.factors = [f for f in self.factors if f != factor_id]

    def enroll_totp(self):
        self.calls.append("enroll")
        self.factors.append("new-factor")
        return {"secret": "JBSWY3DPEHPK3PXP", "session_id": "sess-1"}

    def activate_totp(self, session_id, code):
        self.calls.append(f"activate:{code}")
        ok = self.activate_results.pop(0) if self.activate_results else False
        return ok, {"success": ok}

    def conversations(self, limit=50):
        return []

    def hide_conversation(self, conv_id):
        pass

    def hide_all_conversations(self):
        pass


def test_rebind_totp_disables_old_enrolls_and_activates(monkeypatch):
    monkeypatch.setattr(ops, "fresh_totp", lambda secret, min_remaining=5: ("123456", 20))
    fake = _FakeBackend(factors=["old-factor"], activate_results=[True])
    result = rebind_totp(fake, require_fresh_pwd=False)
    assert result.new_secret == "JBSWY3DPEHPK3PXP"
    assert result.old_factor_ids == ["old-factor"]
    assert "disable:old-factor" in fake.calls
    assert any(c.startswith("activate:123456") for c in fake.calls)


def test_rebind_totp_verifies_via_mfa_info_when_activation_unclear(monkeypatch):
    monkeypatch.setattr(ops, "fresh_totp", lambda secret, min_remaining=5: ("654321", 18))
    fake = _FakeBackend(factors=["old-factor"], activate_results=[False])
    result = rebind_totp(fake, require_fresh_pwd=False)
    assert result.verified_via_mfa_info is True
    assert result.new_secret == "JBSWY3DPEHPK3PXP"


def test_rebind_totp_raises_pending_activation_with_secret(monkeypatch):
    monkeypatch.setattr(ops, "fresh_totp", lambda secret, min_remaining=5: ("000000", 18))
    fake = _FakeBackend(factors=["old-factor"], activate_results=[False, False, False])
    # mfa_info still shows only the newly enrolled factor as active -> it WILL verify,
    # so drop the factor to simulate "not activated".
    fake.factors = ["old-factor"]

    original_enroll = fake.enroll_totp

    def enroll_without_adding():
        fake.calls.append("enroll")
        return {"secret": "JBSWY3DPEHPK3PXP", "session_id": "sess-1"}

    fake.enroll_totp = enroll_without_adding
    with pytest.raises(RebindPendingActivation) as exc:
        rebind_totp(fake, require_fresh_pwd=False, max_activation_attempts=3)
    assert exc.value.secret == "JBSWY3DPEHPK3PXP"
    assert exc.value.code == "rebind_pending_activation"
    assert original_enroll is not None


def test_rebind_requires_fresh_pwd_auth():
    fake = _FakeBackend(factors=["old"], activate_results=[True])
    fake.access_token = _jwt({"pwd_auth_time": int(time.time()) - 600})
    with pytest.raises(PwdAuthExpired):
        rebind_totp(fake)


def test_clear_conversations_hides_until_empty():
    class _B(_FakeBackend):
        def __init__(self):
            super().__init__(factors=[], activate_results=[])
            self.remaining = [{"id": "c1"}, {"id": "c2"}]
            self.hidden: list[str] = []

        def conversations(self, limit=50):
            return list(self.remaining)

        def hide_conversation(self, conv_id):
            self.hidden.append(conv_id)

        def hide_all_conversations(self):
            self.remaining = []

    backend = _B()
    removed = clear_conversations(backend)
    assert removed == 2
    assert backend.hidden == ["c1", "c2"]


def test_ops_error_carries_status_and_retryable():
    class _Resp:
        status_code = 429
        text = '{"detail":"rate limited"}'

        def json(self):
            return {"detail": "rate limited"}

    class _PS:
        device_id = "did"
        profile = {}

        def request(self, *a, **k):
            return _Resp()

    client = BackendClient(_PS(), _jwt({}), account_id="acc")
    with pytest.raises(OpsError) as exc:
        client.mfa_info()
    assert exc.value.status == 429
    assert exc.value.retryable is True


def test_rebind_raises_factor_cleared_when_enroll_fails_after_disable():
    class _B:
        access_token = _jwt({"pwd_auth_time": int(time.time())})
        log = staticmethod(lambda _m: None)

        def totp_factors(self):
            return [{"id": "old-fac-1"}]

        def disable_totp(self, fid):
            return None

        def enroll_totp(self):
            raise OpsError("upstream 502", code="http_502", status=502, retryable=True)

    with pytest.raises(RebindFactorClearedError) as exc:
        rebind_totp(_B())
    assert exc.value.code == "mfa_cleared_enroll_failed"
    assert exc.value.retryable is False
    assert exc.value.old_factor_ids == ["old-fac-1"]
