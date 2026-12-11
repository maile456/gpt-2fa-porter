"""ChatGPT Web Session Fetcher — pure protocol mode (no browser).

Everything is plain HTTP with curl_cffi:
1. `refresh_with_cookie` — 1 second refresh of `/api/auth/session` from the
   `__Secure-next-auth.session-token` cookie;
2. `login_password_totp` — full email + password + TOTP 2FA login through the
   NextAuth/OAuth chain, including the Sentinel proof-of-work.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Callable

from . import protocol_login
from .protocol_login import ProtocolLoginResult
from .sentinel import DEFAULT_SENTINEL_SV

CHATGPT_ORIGIN = protocol_login.CHATGPT_ORIGIN
SESSION_URL = protocol_login.SESSION_URL
LOGIN_URL = protocol_login.LOGIN_PAGE_URL
SESSION_COOKIE_NAME = protocol_login.SESSION_COOKIE_NAME


class FetchError(RuntimeError):
    """Structured fetch failure with retryable classification."""

    def __init__(self, message: str, *, code: str = "fetch_failed", retryable: bool = False):
        super().__init__(message)
        self.code = code
        self.retryable = retryable


@dataclass
class FetchResult:
    session: dict[str, Any]
    session_token: str
    driver: str


def protocol_engine_available() -> tuple[str | None, str]:
    """Return ('protocol', '') when the protocol stack can run."""
    ok, reason = protocol_login.protocol_ready()
    return ("protocol", "") if ok else (None, reason)


ProtocolLoginError = protocol_login.ProtocolError


def _to_fetch_error(exc: BaseException) -> FetchError:
    return FetchError(
        str(exc),
        code=str(getattr(exc, "code", "protocol_failed") or "protocol_failed"),
        retryable=bool(getattr(exc, "retryable", False)),
    )


class SessionFetcher:
    """Stateless protocol fetcher: cookie refresh + password/TOTP login."""

    def __init__(
        self,
        *,
        timeout_seconds: int = 30,
        locale: str = "",
        user_agent: str = "",
        sentinel_sv: str = DEFAULT_SENTINEL_SV,
        max_pow_attempts: int = 500_000,
        **_compat: Any,
    ):
        self.timeout_seconds = max(10, int(timeout_seconds))
        self.locale = str(locale or "").strip()
        self.user_agent = str(user_agent or "").strip()
        self.sentinel_sv = str(sentinel_sv or DEFAULT_SENTINEL_SV).strip()
        self.max_pow_attempts = max(1_000, int(max_pow_attempts))

    @staticmethod
    def _to_result(result: ProtocolLoginResult) -> FetchResult:
        return FetchResult(
            session=result.session,
            session_token=result.session_token,
            driver=result.driver,
        )

    def refresh_with_cookie(
        self,
        session_token: str,
        *,
        proxy: str = "",
        log: Callable[[str], None] | None = None,
    ) -> FetchResult:
        """Fast ~1s refresh of /api/auth/session using the stored session cookie."""
        try:
            result = protocol_login.refresh_with_cookie(
                session_token,
                proxy=proxy,
                timeout=self.timeout_seconds,
                locale=self.locale,
                user_agent=self.user_agent,
                log=log,
            )
        except ProtocolLoginError as exc:
            raise _to_fetch_error(exc) from exc
        out = self._to_result(result)
        out.driver = "cookie_refresh"
        return out

    def login_password_totp(
        self,
        *,
        email: str,
        password: str,
        totp_secret: str,
        proxy: str = "",
        cancel_event: Any = None,
        stage_cb: Callable[[str], None] | None = None,
        log: Callable[[str], None] | None = None,
        preferred_driver: str = "protocol",
    ) -> FetchResult:
        """Complete email + password + TOTP 2FA login entirely over HTTP."""
        if str(preferred_driver or "").strip().lower() not in {"", "auto", "protocol", "api", "http"}:
            if log:
                log(f"忽略 legacy 驱动设置 {preferred_driver!r}，统一走协议通道")
        try:
            result = protocol_login.login_with_password(
                email=email,
                password=password,
                totp_secret=totp_secret,
                proxy=proxy,
                timeout=self.timeout_seconds,
                locale=self.locale,
                user_agent=self.user_agent,
                sentinel_sv=self.sentinel_sv,
                max_pow_attempts=self.max_pow_attempts,
                stage_cb=stage_cb,
                log=log,
                cancel_event=cancel_event,
            )
        except ProtocolLoginError as exc:
            raise _to_fetch_error(exc) from exc
        return self._to_result(result)

