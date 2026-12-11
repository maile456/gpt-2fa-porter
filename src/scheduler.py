"""Multi-threaded batch scheduler with instant cancel, retry, and proxy rotation."""
from __future__ import annotations

import threading
import time
from concurrent.futures import FIRST_COMPLETED, ThreadPoolExecutor, wait
from typing import Any

from .config import Settings
from .db import SessionDB, utc_now
from .proxy_router import ProxyHealthRouter
from .sentinel import DEFAULT_SENTINEL_SV
from .session_fetcher import FetchError, SessionFetcher


class BatchScheduler:
    """Runs concurrent session fetch/refresh jobs with real-time DB status updates."""

    def __init__(
        self,
        settings: Settings,
        db: SessionDB,
        *,
        fetcher: SessionFetcher | None = None,
        proxy_router: ProxyHealthRouter | None = None,
    ):
        self.settings = settings
        self.db = db
        self._custom_fetcher = fetcher
        self.proxy_router = proxy_router or ProxyHealthRouter()
        self._lock = threading.RLock()
        self._active = False
        self._stop_event = threading.Event()
        self._pending_items: list[tuple[str, str, int]] = []
        self._queued_ids: set[str] = set()
        self._batch_state: dict[str, Any] = {
            "active": False,
            "status": "idle",
            "mode": "login",
            "total": 0,
            "completed": 0,
            "succeeded": 0,
            "failed": 0,
            "concurrency": 3,
            "retry_limit": 2,
            "started_at": "",
            "finished_at": "",
        }
        self._thread: threading.Thread | None = None

    def _make_fetcher(self) -> SessionFetcher:
        if self._custom_fetcher is not None:
            return self._custom_fetcher
        return SessionFetcher(
            timeout_seconds=self.settings.get_int("REQUEST_TIMEOUT", 30, minimum=10, maximum=180),
            locale=self.settings.get("BROWSER_LOCALE", ""),
            user_agent=self.settings.get("FINGERPRINT_UA", ""),
            sentinel_sv=self.settings.get("SENTINEL_SV", DEFAULT_SENTINEL_SV),
            max_pow_attempts=self.settings.get_int(
                "SENTINEL_MAX_POW_ATTEMPTS", 500_000, minimum=1_000, maximum=5_000_000
            ),
        )

    def overview(self) -> dict[str, Any]:
        with self._lock:
            return dict(self._batch_state)

    def start_batch(
        self,
        account_ids: list[str],
        *,
        mode: str = "login",
        concurrency: int | None = None,
        retry_limit: int | None = None,
        append: bool = False,
    ) -> dict[str, Any]:
        unique_ids = list(dict.fromkeys(str(x).strip() for x in account_ids if str(x).strip()))
        if not unique_ids:
            raise ValueError("没有可执行的目标账号")
        max_conc = self.settings.get_int("MAX_CONCURRENCY", 5, minimum=1, maximum=20)
        eff_conc = max(1, min(max_conc, int(concurrency or max_conc)))
        eff_retries = max(0, min(5, int(retry_limit if retry_limit is not None else self.settings.get_int("DEFAULT_RETRY_LIMIT", 2, minimum=0, maximum=5))))
        eff_mode = "refresh" if str(mode).strip().lower() == "refresh" else "login"

        with self._lock:
            if self._active:
                if not append:
                    raise RuntimeError("当前已有批次正在运行，请先停止或等待完成")
                new_ids = [aid for aid in unique_ids if aid not in self._queued_ids]
                if not new_ids:
                    raise ValueError("目标账号已在当前执行队列中")
                for aid in new_ids:
                    self._pending_items.append((aid, eff_mode, eff_retries))
                    self._queued_ids.add(aid)
                    self.db.update_status(aid, status="queued", stage="排队中", message="已追加至当前执行队列")
                self._batch_state["total"] += len(new_ids)
                snap = dict(self._batch_state)
                snap["appended"] = len(new_ids)
                self.db._bump()
                return snap
            self._active = True
            self._stop_event.clear()
            self._pending_items = [(aid, eff_mode, eff_retries) for aid in unique_ids]
            self._queued_ids = set(unique_ids)
            self._batch_state = {
                "active": True,
                "status": "running",
                "mode": eff_mode,
                "total": len(unique_ids),
                "completed": 0,
                "succeeded": 0,
                "failed": 0,
                "concurrency": eff_conc,
                "retry_limit": eff_retries,
                "started_at": utc_now(),
                "finished_at": "",
            }
            for aid in unique_ids:
                self.db.update_status(aid, status="queued", stage="排队中", message="等待执行槽位")

            self._thread = threading.Thread(
                target=self._run_batch,
                args=(eff_conc,),
                name="session-batch-runner",
                daemon=True,
            )
            self._thread.start()
            return dict(self._batch_state)

    def stop_batch(self) -> dict[str, Any]:
        with self._lock:
            if not self._active:
                return dict(self._batch_state)
            self._stop_event.set()
            self._batch_state["status"] = "stopping"
            return dict(self._batch_state)

    def fetch_one_sync(self, account_id: str, *, mode: str = "login", retry_limit: int = 1) -> dict[str, Any]:
        """Run a single account synchronously (used by the REST API /api/v1/fetch)."""
        ok = self._process_account(account_id, mode=mode, retry_limit=retry_limit, cancel_event=None)
        acc = self.db.get_account(account_id, include_secrets=True)
        return {"ok": ok, "account": acc}

    def _run_item(self, aid: str, mode: str, retry_limit: int) -> bool:
        try:
            return bool(self._process_account(aid, mode, retry_limit, self._stop_event))
        finally:
            with self._lock:
                self._queued_ids.discard(aid)

    def _run_batch(self, concurrency: int) -> None:
        try:
            with ThreadPoolExecutor(max_workers=concurrency) as pool:
                futures: set[Any] = set()
                while True:
                    with self._lock:
                        while self._pending_items:
                            aid, item_mode, item_retry = self._pending_items.pop(0)
                            futures.add(pool.submit(self._run_item, aid, item_mode, item_retry))
                        pending_now = set(futures)
                    if not pending_now:
                        with self._lock:
                            if not self._pending_items:
                                break
                        continue
                    done, _ = wait(pending_now, timeout=0.2, return_when=FIRST_COMPLETED)
                    with self._lock:
                        futures.difference_update(done)
                    for fut in done:
                        ok = False
                        try:
                            ok = bool(fut.result())
                        except Exception:
                            ok = False
                        with self._lock:
                            self._batch_state["completed"] += 1
                            if ok:
                                self._batch_state["succeeded"] += 1
                            else:
                                self._batch_state["failed"] += 1
                        self.db._bump()
        finally:
            with self._lock:
                self._active = False
                self._pending_items.clear()
                self._queued_ids.clear()
                self._batch_state["active"] = False
                self._batch_state["status"] = "stopped" if self._stop_event.is_set() else "completed"
                self._batch_state["finished_at"] = utc_now()
            self.db._bump()

    def _process_account(
        self,
        account_id: str,
        mode: str,
        retry_limit: int,
        cancel_event: threading.Event | None,
    ) -> bool:
        with self.db.try_lock_account(account_id) as locked:
            if not locked:
                self.db.append_log(account_id, "该账号正在被其他任务操作，跳过防冲突", level="WARNING")
                return False
            return self._process_account_locked(account_id, mode, retry_limit, cancel_event)

    def _process_account_locked(
        self,
        account_id: str,
        mode: str,
        retry_limit: int,
        cancel_event: threading.Event | None,
    ) -> bool:
        acc = self.db.get_account(account_id, include_secrets=True)
        if not acc:
            return False
        if cancel_event and cancel_event.is_set():
            self.db.update_status(account_id, status="failed", stage="已取消", message="任务已手动停止")
            return False

        fetcher = self._make_fetcher()
        tried_proxies: list[str] = []
        max_attempts = max(1, retry_limit + 1)

        for attempt in range(1, max_attempts + 1):
            if cancel_event and cancel_event.is_set():
                self.db.update_status(account_id, status="failed", stage="已取消", message="任务已手动停止")
                return False

            pool = self.settings.proxy_pool()
            proxy = self.proxy_router.pick(pool, exclude=tried_proxies) if pool else ""
            if proxy:
                tried_proxies.append(proxy)

            self.db.update_status(
                account_id,
                status="running",
                stage=f"第 {attempt}/{max_attempts} 次尝试",
                message=f"正在执行（{'Cookie 刷新' if mode == 'refresh' else '协议登录（密码 + 2FA）'}）",
            )
            self.db.append_log(
                account_id,
                f"开始第 {attempt}/{max_attempts} 次任务 mode={mode} proxy={proxy or 'direct'}",
            )

            try:
                if mode == "refresh" and acc.get("session_token"):
                    result = fetcher.refresh_with_cookie(
                        str(acc["session_token"]),
                        proxy=proxy,
                        log=lambda m: self.db.append_log(account_id, m),
                    )
                else:
                    result = fetcher.login_password_totp(
                        email=str(acc["email"]),
                        password=str(acc["password"]),
                        totp_secret=str(acc["totp_secret"]),
                        proxy=proxy,
                        cancel_event=cancel_event,
                        stage_cb=lambda st: self.db.update_status(
                            account_id, status="running", stage=st, message=f"{st}..."
                        ),
                        log=lambda m: self.db.append_log(account_id, m),
                    )

                if proxy:
                    self.proxy_router.record_success(proxy)
                self.db.save_session(
                    account_id,
                    session_payload=result.session,
                    session_token=result.session_token,
                    driver_used=result.driver,
                    message="已获取网页 Session",
                )
                self.db.append_log(account_id, f"任务成功 driver={result.driver}")
                return True
            except FetchError as exc:
                if proxy and exc.retryable:
                    self.proxy_router.record_failure(proxy, str(exc))
                self.db.append_log(account_id, f"失败 [{exc.code}]: {exc}", level="WARNING")
                if exc.retryable and attempt < max_attempts and not (cancel_event and cancel_event.is_set()):
                    self.db.update_status(
                        account_id,
                        status="retry_wait",
                        stage="等待重试",
                        message=f"临时失败，3 秒后切换代理重试：{exc}",
                    )
                    time.sleep(3)
                    continue
                self.db.update_status(
                    account_id,
                    status="failed",
                    stage="执行失败",
                    message=str(exc),
                )
                return False
            except Exception as exc:
                if proxy:
                    self.proxy_router.record_failure(proxy, str(exc))
                self.db.append_log(account_id, f"未预期异常: {type(exc).__name__}: {exc}", level="ERROR")
                self.db.update_status(
                    account_id,
                    status="failed",
                    stage="执行失败",
                    message=f"{type(exc).__name__}: {exc}",
                )
                return False
        return False

