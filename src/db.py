"""SQLite (WAL) single-source-of-truth store for accounts, web sessions, exports, and logs."""
from __future__ import annotations

import hashlib
import json
import sqlite3
import threading
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator

from .totp import normalize_totp_secret


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def account_id_for_email(email: str) -> str:
    return hashlib.sha256(email.strip().casefold().encode("utf-8")).hexdigest()[:24]


def _is_ignorable_import_line(line: str) -> bool:
    s = line.strip()
    if not s or s.startswith("#"):
        return True
    if (s.startswith("===") and s.endswith("===")) or (s.startswith("---") and s.endswith("---")):
        return True
    if any(s.startswith(prefix) for prefix in ("登录教程", "使用说明", "卡密内容", "注意事项", "发货内容")):
        return True
    return False


def parse_account_line_full(raw: str) -> tuple[str, str, str, str, str] | None:
    """Parse 3-part or 4-part account lines:
    - email----password----totp
    - email----password----totp----https://mailbox-url/...
    Supports ---- / ==== / | separators.
    Returns (email, password, totp, extra_url, raw_line) or None.
    """
    line = str(raw or "").strip()
    if _is_ignorable_import_line(line):
        return None
    for sep in ("----", "====", "|"):
        if sep not in line:
            continue
        parts = line.split(sep)
        if len(parts) < 3:
            continue
        email = parts[0].strip()
        if "@" not in email or " " in email:
            continue
        extra_url = ""
        last_part = parts[-1].strip()
        if len(parts) >= 4 and last_part.lower().startswith(("http://", "https://")):
            extra_url = last_part
            totp_raw = parts[-2].strip()
            password = sep.join(parts[1:-2]).strip()
        else:
            totp_raw = last_part
            password = sep.join(parts[1:-1]).strip()
        if password and totp_raw:
            totp = normalize_totp_secret(totp_raw)
            return email, password, totp, extra_url, line
    return None


def parse_account_line(raw: str) -> tuple[str, str, str] | None:
    """Parse `email----password----totp[----url]` returning (email, password, totp)."""
    parsed = parse_account_line_full(raw)
    if parsed is None:
        return None
    return parsed[0], parsed[1], parsed[2]


class SessionDB:
    """Thread-safe WAL-mode SQLite store for GPT 2FA Porter."""

    def __init__(self, db_path: Path):
        self.db_path = Path(db_path)
        self._local = threading.local()
        self._init_lock = threading.RLock()
        self._initialized = False
        self._version = 0
        self._change_cond = threading.Condition()
        self._acct_lock_guard = threading.Lock()
        self._acct_locks: dict[str, tuple[int, int]] = {}

    @contextmanager
    def try_lock_account(self, account_id: str) -> Iterator[bool]:
        """Re-entrant per-account execution guard shared across batch and rebind runners."""
        aid = str(account_id or "").strip()
        if not aid:
            yield True
            return
        tid = threading.get_ident()
        acquired = False
        with self._acct_lock_guard:
            holder = self._acct_locks.get(aid)
            if holder is None:
                self._acct_locks[aid] = (tid, 1)
                acquired = True
            elif holder[0] == tid:
                self._acct_locks[aid] = (tid, holder[1] + 1)
                acquired = True
        if not acquired:
            yield False
            return
        try:
            yield True
        finally:
            with self._acct_lock_guard:
                cur = self._acct_locks.get(aid)
                if cur and cur[0] == tid:
                    if cur[1] <= 1:
                        self._acct_locks.pop(aid, None)
                    else:
                        self._acct_locks[aid] = (tid, cur[1] - 1)

    @property
    def version(self) -> int:
        return self._version

    def _bump(self) -> None:
        with self._change_cond:
            self._version += 1
            self._change_cond.notify_all()

    def wait_for_change(self, seen_version: int, *, timeout: float = 15.0) -> int:
        """Block until DB version changes or timeout expires."""
        with self._change_cond:
            if self._version != seen_version:
                return self._version
            self._change_cond.wait(timeout=max(0.1, float(timeout)))
            return self._version

    def recover_interrupted_state(self) -> dict[str, int]:
        """Reset accounts stuck in in-flight states after an unclean shutdown."""
        conn = self._connect()
        now = utc_now()
        conn.execute("BEGIN IMMEDIATE")
        try:
            cur = conn.execute(
                """
                UPDATE accounts
                   SET status = CASE WHEN access_token != '' THEN 'success' ELSE 'failed' END,
                       stage = CASE WHEN access_token != '' THEN '已完成' ELSE '服务已重启' END,
                       message = CASE WHEN access_token != '' THEN message ELSE '服务重启中断了上一次任务' END,
                       updated_at = ?
                 WHERE status IN ('queued', 'running', 'retry_wait')
                """,
                (now,),
            )
            conn.execute("COMMIT")
            recovered = {"accounts": cur.rowcount}
        except Exception:
            conn.execute("ROLLBACK")
            raise
        if recovered["accounts"]:
            self._bump()
        return recovered

    def _connect(self) -> sqlite3.Connection:
        conn: sqlite3.Connection | None = getattr(self._local, "conn", None)
        if conn is not None:
            return conn
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(str(self.db_path), timeout=15.0, isolation_level=None)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA synchronous=NORMAL")
        conn.execute("PRAGMA busy_timeout=5000")
        self._local.conn = conn
        if not self._initialized:
            with self._init_lock:
                if not self._initialized:
                    self._init_schema(conn)
                    self._initialized = True
        return conn

    def _init_schema(self, conn: sqlite3.Connection) -> None:
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS accounts (
                id TEXT PRIMARY KEY,
                email TEXT NOT NULL UNIQUE,
                password TEXT NOT NULL,
                totp_secret TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'pending',
                stage TEXT NOT NULL DEFAULT '',
                message TEXT NOT NULL DEFAULT '',
                driver_used TEXT NOT NULL DEFAULT '',
                access_token TEXT NOT NULL DEFAULT '',
                session_token TEXT NOT NULL DEFAULT '',
                session_json TEXT NOT NULL DEFAULT '',
                expires TEXT NOT NULL DEFAULT '',
                plan_type TEXT NOT NULL DEFAULT '',
                plus_active_until TEXT NOT NULL DEFAULT '',
                chatgpt_account_id TEXT NOT NULL DEFAULT '',
                fetched_at TEXT NOT NULL DEFAULT '',
                raw_material TEXT NOT NULL DEFAULT '',
                extra_url TEXT NOT NULL DEFAULT '',
                rebound_at TEXT NOT NULL DEFAULT '',
                exported_at TEXT NOT NULL DEFAULT '',
                export_count INTEGER NOT NULL DEFAULT 0,
                note TEXT NOT NULL DEFAULT '',
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_accounts_status ON accounts(status);
            CREATE INDEX IF NOT EXISTS idx_accounts_updated ON accounts(updated_at DESC);

            CREATE TABLE IF NOT EXISTS account_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                account_id TEXT NOT NULL,
                level TEXT NOT NULL DEFAULT 'INFO',
                message TEXT NOT NULL,
                created_at TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_logs_account ON account_logs(account_id, id DESC);
            """
        )

    def import_text(self, text: str) -> dict[str, Any]:
        parsed: list[tuple[str, str, str, str, str]] = []
        invalid_lines: list[int] = []
        for lineno, raw in enumerate(str(text or "").splitlines(), start=1):
            stripped = raw.strip()
            if _is_ignorable_import_line(stripped):
                continue
            try:
                item = parse_account_line_full(stripped)
            except ValueError:
                item = None
            if item is None:
                if len(invalid_lines) < 30:
                    invalid_lines.append(lineno)
            else:
                parsed.append(item)

        inserted = 0
        updated = 0
        imported_ids: list[str] = []
        now = utc_now()
        conn = self._connect()
        conn.execute("BEGIN IMMEDIATE")
        try:
            for email, password, totp_secret, extra_url, raw_line in parsed:
                aid = account_id_for_email(email)
                imported_ids.append(aid)
                existing = conn.execute(
                    "SELECT id, totp_secret, raw_material, rebound_at FROM accounts WHERE id = ?",
                    (aid,),
                ).fetchone()
                if existing:
                    if str(existing["rebound_at"] or "").strip():
                        cur_secret = str(existing["totp_secret"] or totp_secret)
                        cur_raw = str(existing["raw_material"] or raw_line)
                        if cur_secret and cur_secret not in cur_raw:
                            parts = [email, password, cur_secret]
                            if extra_url:
                                parts.append(extra_url)
                            cur_raw = "----".join(parts)
                        conn.execute(
                            """
                            UPDATE accounts
                               SET email = ?, password = ?, raw_material = ?,
                                   extra_url = CASE WHEN ? != '' THEN ? ELSE extra_url END,
                                   updated_at = ?
                             WHERE id = ?
                            """,
                            (email, password, cur_raw, extra_url, extra_url, now, aid),
                        )
                    else:
                        conn.execute(
                            """
                            UPDATE accounts
                               SET email = ?, password = ?, totp_secret = ?,
                                   raw_material = ?, extra_url = ?, updated_at = ?
                             WHERE id = ?
                            """,
                            (email, password, totp_secret, raw_line, extra_url, now, aid),
                        )
                    updated += 1
                else:
                    conn.execute(
                        """
                        INSERT INTO accounts
                            (id, email, password, totp_secret, raw_material, extra_url, status, created_at, updated_at)
                        VALUES (?, ?, ?, ?, ?, ?, 'pending', ?, ?)
                        """,
                        (aid, email, password, totp_secret, raw_line, extra_url, now, now),
                    )
                    inserted += 1
            conn.execute("COMMIT")
        except Exception:
            conn.execute("ROLLBACK")
            raise
        if inserted or updated:
            self._bump()
        return {
            "parsed": len(parsed),
            "inserted": inserted,
            "updated": updated,
            "imported_ids": list(dict.fromkeys(imported_ids)),
            "invalid": len(invalid_lines),
            "invalid_lines": invalid_lines,
        }

    def upsert_single(self, email: str, password: str, totp_secret: str) -> dict[str, Any]:
        normalized_totp = normalize_totp_secret(totp_secret)
        aid = account_id_for_email(email)
        now = utc_now()
        conn = self._connect()
        conn.execute("BEGIN IMMEDIATE")
        try:
            existing = conn.execute("SELECT id FROM accounts WHERE id = ?", (aid,)).fetchone()
            if existing:
                conn.execute(
                    "UPDATE accounts SET email=?, password=?, totp_secret=?, updated_at=? WHERE id=?",
                    (email.strip(), password.strip(), normalized_totp, now, aid),
                )
            else:
                conn.execute(
                    """
                    INSERT INTO accounts (id, email, password, totp_secret, status, created_at, updated_at)
                    VALUES (?, ?, ?, ?, 'pending', ?, ?)
                    """,
                    (aid, email.strip(), password.strip(), normalized_totp, now, now),
                )
            conn.execute("COMMIT")
        except Exception:
            conn.execute("ROLLBACK")
            raise
        self._bump()
        return self.get_account(aid, include_secrets=True) or {}

    @staticmethod
    def _row_to_dict(row: sqlite3.Row, *, include_secrets: bool = False) -> dict[str, Any]:
        d = dict(row)
        has_session = bool(d.get("access_token") or d.get("session_json"))
        public: dict[str, Any] = {
            "id": d["id"],
            "email": d["email"],
            "status": d["status"],
            "stage": d["stage"],
            "message": d["message"],
            "driver_used": d["driver_used"],
            "has_session": has_session,
            "has_cookie": bool(d.get("session_token")),
            "expires": d["expires"],
            "plan_type": d["plan_type"],
            "plus_active_until": str(d.get("plus_active_until") or ""),
            "chatgpt_account_id": d["chatgpt_account_id"],
            "fetched_at": d["fetched_at"],
            "extra_url": str(d.get("extra_url") or ""),
            "rebound_at": str(d.get("rebound_at") or ""),
            "exported_at": str(d.get("exported_at") or ""),
            "export_count": int(d.get("export_count") or 0),
            "note": str(d.get("note") or ""),
            "created_at": d["created_at"],
            "updated_at": d["updated_at"],
        }
        if include_secrets:
            public["password"] = d["password"]
            public["totp_secret"] = d["totp_secret"]
            public["raw_material"] = str(d.get("raw_material") or "")
            public["access_token"] = d["access_token"]
            public["session_token"] = d["session_token"]
            try:
                public["session"] = json.loads(d["session_json"]) if d["session_json"] else None
            except Exception:
                public["session"] = None
        return public

    _SQL_HAS_SESSION = "(access_token != '' OR session_json != '')"
    _SQL_IS_PLUS = "LOWER(plan_type) LIKE '%plus%'"
    _SQL_IS_FREE = "(LOWER(TRIM(plan_type)) = 'free' OR (TRIM(plan_type) = '' AND (access_token != '' OR session_json != '')))"
    _SQL_IS_REBOUND = "rebound_at != ''"
    _SQL_IS_UNEXPORTED = "COALESCE(export_count, 0) = 0"

    def list_accounts(
        self,
        *,
        status_filter: str = "all",
        query: str = "",
        only_rebound: bool = False,
        only_unexported: bool = False,
        include_secrets: bool = False,
    ) -> list[dict[str, Any]]:
        conn = self._connect()
        clauses: list[str] = []
        params: list[Any] = []
        flt = str(status_filter or "all").strip().lower()
        is_plus = self._SQL_IS_PLUS
        is_free = self._SQL_IS_FREE
        has_sess = self._SQL_HAS_SESSION
        is_reb = self._SQL_IS_REBOUND
        is_unexp = self._SQL_IS_UNEXPORTED

        filter_clauses = {
            "unrebound": "rebound_at = ''",
            "rebound": is_reb,
            "rebound_no_session": f"{is_reb} AND NOT {has_sess}",
            "success": f"(status = 'success' OR {has_sess})",
            "has_session": f"(status = 'success' OR {has_sess})",
            "no_session": f"NOT {has_sess}",
            "failed": "status = 'failed'",
            "stage_failed": "status = 'failed'",
            "pending": f"(rebound_at = '' OR NOT {has_sess}) AND status != 'failed'",
            "stage_prep": f"(rebound_at = '' OR NOT {has_sess}) AND status != 'failed'",
            "active": "status IN ('queued', 'running', 'retry_wait')",
            "unexported": is_unexp,
            "exported": "COALESCE(export_count, 0) > 0",
            "plus": is_plus,
            "plus_rebound": f"{is_plus} AND {is_reb}",
            "unexported_plus": f"{is_plus} AND {is_unexp}",
            "free": is_free,
            "free_rebound": f"{is_free} AND {is_reb}",
            "unexported_free": f"{is_free} AND {is_unexp}",
        }
        if flt in filter_clauses:
            clauses.append(filter_clauses[flt])

        if only_rebound:
            clauses.append(is_reb)
        if only_unexported:
            clauses.append(is_unexp)

        q = str(query or "").strip().lower()
        if q:
            clauses.append(
                "(LOWER(email) LIKE ? OR LOWER(message) LIKE ? OR LOWER(plan_type) LIKE ? OR LOWER(note) LIKE ?)"
            )
            like = f"%{q}%"
            params.extend([like, like, like, like])
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        order_by = (
            f"CASE WHEN {is_unexp} THEN 0 ELSE 1 END ASC, "
            f"CASE WHEN {is_reb} THEN 0 ELSE 1 END ASC, "
            "updated_at DESC, created_at DESC"
            if flt in {"plus", "free", "plus_rebound", "free_rebound", "rebound", "unexported"}
            else "updated_at DESC, created_at DESC"
        )
        rows = conn.execute(
            f"SELECT * FROM accounts {where} ORDER BY {order_by}",
            params,
        ).fetchall()
        return [self._row_to_dict(r, include_secrets=include_secrets) for r in rows]

    def counts(self) -> dict[str, int]:
        conn = self._connect()
        is_plus = self._SQL_IS_PLUS
        is_free = self._SQL_IS_FREE
        has_sess = self._SQL_HAS_SESSION
        is_reb = self._SQL_IS_REBOUND
        is_unexp = self._SQL_IS_UNEXPORTED
        row = conn.execute(
            f"""
            SELECT COUNT(*) AS total,
                   COALESCE(SUM(CASE WHEN status = 'success' OR {has_sess} THEN 1 ELSE 0 END), 0) AS success,
                   COALESCE(SUM(CASE WHEN NOT {has_sess} THEN 1 ELSE 0 END), 0) AS no_session,
                   COALESCE(SUM(CASE WHEN status IN ('queued', 'running', 'retry_wait') THEN 1 ELSE 0 END), 0) AS active,
                   COALESCE(SUM(CASE WHEN status = 'failed' THEN 1 ELSE 0 END), 0) AS failed,
                   COALESCE(SUM(CASE WHEN {is_plus} THEN 1 ELSE 0 END), 0) AS plus,
                   COALESCE(SUM(CASE WHEN {is_plus} AND {is_unexp} THEN 1 ELSE 0 END), 0) AS unexported_plus,
                   COALESCE(SUM(CASE WHEN {is_plus} AND {is_reb} THEN 1 ELSE 0 END), 0) AS rebound_plus,
                   COALESCE(SUM(CASE WHEN {is_plus} AND {is_reb} AND {is_unexp} THEN 1 ELSE 0 END), 0) AS rebound_unexported_plus,
                   COALESCE(SUM(CASE WHEN {is_free} THEN 1 ELSE 0 END), 0) AS free,
                   COALESCE(SUM(CASE WHEN {is_free} AND {is_unexp} THEN 1 ELSE 0 END), 0) AS unexported_free,
                   COALESCE(SUM(CASE WHEN {is_free} AND {is_reb} THEN 1 ELSE 0 END), 0) AS rebound_free,
                   COALESCE(SUM(CASE WHEN {is_free} AND {is_reb} AND {is_unexp} THEN 1 ELSE 0 END), 0) AS rebound_unexported_free,
                   COALESCE(SUM(CASE WHEN rebound_at = '' THEN 1 ELSE 0 END), 0) AS unrebound,
                   COALESCE(SUM(CASE WHEN {is_reb} THEN 1 ELSE 0 END), 0) AS rebound,
                   COALESCE(SUM(CASE WHEN {is_reb} AND NOT {has_sess} THEN 1 ELSE 0 END), 0) AS rebound_no_session,
                   COALESCE(SUM(CASE WHEN {is_reb} AND {is_unexp} THEN 1 ELSE 0 END), 0) AS rebound_unexported,
                   COALESCE(SUM(CASE WHEN {is_unexp} THEN 1 ELSE 0 END), 0) AS unexported,
                   COALESCE(SUM(CASE WHEN COALESCE(export_count, 0) > 0 THEN 1 ELSE 0 END), 0) AS exported
              FROM accounts
            """
        ).fetchone()
        total = int(row["total"]) if row else 0
        success = int(row["success"]) if row else 0
        active = int(row["active"]) if row else 0
        failed = int(row["failed"]) if row else 0
        return {
            "total": total,
            "success": success,
            "no_session": int(row["no_session"]) if row else 0,
            "failed": failed,
            "active": active,
            "pending": max(0, total - success - failed - active),
            "plus": int(row["plus"]) if row else 0,
            "unexported_plus": int(row["unexported_plus"]) if row else 0,
            "rebound_plus": int(row["rebound_plus"]) if row else 0,
            "rebound_unexported_plus": int(row["rebound_unexported_plus"]) if row else 0,
            "free": int(row["free"]) if row else 0,
            "unexported_free": int(row["unexported_free"]) if row else 0,
            "rebound_free": int(row["rebound_free"]) if row else 0,
            "rebound_unexported_free": int(row["rebound_unexported_free"]) if row else 0,
            "unrebound": int(row["unrebound"]) if row else 0,
            "rebound": int(row["rebound"]) if row else 0,
            "rebound_no_session": int(row["rebound_no_session"]) if row else 0,
            "rebound_unexported": int(row["rebound_unexported"]) if row else 0,
            "unexported": int(row["unexported"]) if row else 0,
            "exported": int(row["exported"]) if row else 0,
        }

    def get_account(self, account_id: str, *, include_secrets: bool = False) -> dict[str, Any] | None:
        conn = self._connect()
        row = conn.execute("SELECT * FROM accounts WHERE id = ?", (str(account_id),)).fetchone()
        return self._row_to_dict(row, include_secrets=include_secrets) if row else None

    def get_by_email(self, email: str, *, include_secrets: bool = False) -> dict[str, Any] | None:
        return self.get_account(account_id_for_email(email), include_secrets=include_secrets)

    def update_status(
        self,
        account_id: str,
        *,
        status: str,
        stage: str = "",
        message: str = "",
        driver_used: str | None = None,
    ) -> None:
        conn = self._connect()
        now = utc_now()
        conn.execute("BEGIN IMMEDIATE")
        try:
            if driver_used is not None:
                conn.execute(
                    "UPDATE accounts SET status=?, stage=?, message=?, driver_used=?, updated_at=? WHERE id=?",
                    (status, stage, message[:500], driver_used, now, str(account_id)),
                )
            else:
                conn.execute(
                    "UPDATE accounts SET status=?, stage=?, message=?, updated_at=? WHERE id=?",
                    (status, stage, message[:500], now, str(account_id)),
                )
            conn.execute("COMMIT")
        except Exception:
            conn.execute("ROLLBACK")
            raise
        self._bump()

    def save_session(
        self,
        account_id: str,
        *,
        session_payload: dict[str, Any],
        session_token: str = "",
        driver_used: str = "protocol",
        message: str = "已获取网页 Session",
    ) -> None:
        access_token = str(session_payload.get("accessToken") or "").strip()
        expires = str(session_payload.get("expires") or "").strip()
        account_obj = session_payload.get("account") if isinstance(session_payload.get("account"), dict) else {}
        plan_type = str(
            account_obj.get("planType")
            or account_obj.get("plan_type")
            or session_payload.get("planType")
            or ""
        ).strip().lower()
        plus_until = str(
            account_obj.get("active_until")
            or account_obj.get("subscription_active_until")
            or ""
        ).strip()
        chatgpt_account_id = str(account_obj.get("id") or account_obj.get("accountId") or "").strip()
        serialized = json.dumps(session_payload, ensure_ascii=False)
        now = utc_now()
        conn = self._connect()
        conn.execute("BEGIN IMMEDIATE")
        try:
            conn.execute(
                """
                UPDATE accounts
                   SET status = 'success',
                       stage = '已完成',
                       message = ?,
                       driver_used = ?,
                       access_token = ?,
                       session_token = CASE WHEN ? != '' THEN ? ELSE session_token END,
                       session_json = ?,
                       expires = ?,
                       plan_type = CASE WHEN ? != '' THEN ? ELSE plan_type END,
                       plus_active_until = CASE WHEN ? != '' THEN ? ELSE plus_active_until END,
                       chatgpt_account_id = ?,
                       fetched_at = ?,
                       updated_at = ?
                 WHERE id = ?
                """,
                (
                    message[:500],
                    driver_used,
                    access_token,
                    session_token,
                    session_token,
                    serialized,
                    expires,
                    plan_type,
                    plan_type,
                    plus_until,
                    plus_until,
                    chatgpt_account_id,
                    now,
                    now,
                    str(account_id),
                ),
            )
            conn.execute("COMMIT")
        except Exception:
            conn.execute("ROLLBACK")
            raise
        self._bump()

    def update_totp_secret(self, account_id: str, totp_secret: str, *, mark_rebound: bool = True) -> str:
        """Persist a freshly rebound TOTP secret and sync raw_material."""
        normalized = normalize_totp_secret(totp_secret)
        conn = self._connect()
        now = utc_now()
        conn.execute("BEGIN IMMEDIATE")
        try:
            row = conn.execute(
                "SELECT email, password, totp_secret, raw_material, extra_url, rebound_at FROM accounts WHERE id = ?",
                (str(account_id),),
            ).fetchone()
            if row:
                old_secret = str(row["totp_secret"] or "")
                raw_mat = str(row["raw_material"] or "")
                if old_secret and old_secret in raw_mat:
                    new_raw = raw_mat.replace(old_secret, normalized, 1)
                else:
                    parts = [str(row["email"] or ""), str(row["password"] or ""), normalized]
                    if row["extra_url"]:
                        parts.append(str(row["extra_url"]))
                    new_raw = "----".join(parts)
                new_rebound_at = now if mark_rebound else str(row["rebound_at"] or "")
                conn.execute(
                    "UPDATE accounts SET totp_secret = ?, raw_material = ?, rebound_at = ?, updated_at = ? WHERE id = ?",
                    (normalized, new_raw, new_rebound_at, now, str(account_id)),
                )
            conn.execute("COMMIT")
        except Exception:
            conn.execute("ROLLBACK")
            raise
        self._bump()
        return normalized

    def mark_exported(
        self,
        account_ids: list[str],
        *,
        exported: bool = True,
        note: str | None = None,
    ) -> int:
        ids = [str(x).strip() for x in account_ids if str(x).strip()]
        if not ids:
            return 0
        conn = self._connect()
        now = utc_now()
        placeholders = ",".join("?" for _ in ids)
        conn.execute("BEGIN IMMEDIATE")
        try:
            if not exported:
                cur = conn.execute(
                    f"UPDATE accounts SET exported_at = '', export_count = 0 WHERE id IN ({placeholders})",
                    ids,
                )
            elif note is not None and str(note).strip():
                cur = conn.execute(
                    f"""
                    UPDATE accounts
                       SET exported_at = ?,
                           export_count = COALESCE(export_count, 0) + 1,
                           note = ?
                     WHERE id IN ({placeholders})
                    """,
                    [now, str(note).strip()[:120], *ids],
                )
            else:
                cur = conn.execute(
                    f"""
                    UPDATE accounts
                       SET exported_at = ?,
                           export_count = COALESCE(export_count, 0) + 1
                     WHERE id IN ({placeholders})
                    """,
                    [now, *ids],
                )
            conn.execute("COMMIT")
            changed = cur.rowcount
        except Exception:
            conn.execute("ROLLBACK")
            raise
        if changed:
            self._bump()
        return changed

    def update_note(self, account_id: str, note: str) -> bool:
        conn = self._connect()
        clean = str(note or "").strip()[:120]
        conn.execute("BEGIN IMMEDIATE")
        try:
            cur = conn.execute("UPDATE accounts SET note = ? WHERE id = ?", (clean, str(account_id)))
            conn.execute("COMMIT")
            changed = cur.rowcount
        except Exception:
            conn.execute("ROLLBACK")
            raise
        if changed:
            self._bump()
        return bool(changed)

    def clear_session(self, account_id: str, *, message: str = "全设备已登出，旧 Session 已清理") -> None:
        conn = self._connect()
        now = utc_now()
        conn.execute("BEGIN IMMEDIATE")
        try:
            conn.execute(
                """
                UPDATE accounts
                   SET access_token = '',
                       session_token = '',
                       session_json = '',
                       expires = '',
                       status = 'pending',
                       stage = '已登出',
                       message = ?,
                       updated_at = ?
                 WHERE id = ?
                """,
                (message[:500], now, str(account_id)),
            )
            conn.execute("COMMIT")
        except Exception:
            conn.execute("ROLLBACK")
            raise
        self._bump()

    def update_plan_info(
        self,
        account_id: str,
        *,
        plan_type: str = "",
        plus_active_until: str = "",
    ) -> None:
        if not plan_type and not plus_active_until:
            return
        conn = self._connect()
        now = utc_now()
        conn.execute("BEGIN IMMEDIATE")
        try:
            row = conn.execute(
                "SELECT plan_type, plus_active_until FROM accounts WHERE id = ?",
                (str(account_id),),
            ).fetchone()
            if row:
                new_plan = plan_type or str(row["plan_type"] or "")
                new_until = plus_active_until or str(row["plus_active_until"] or "")
                conn.execute(
                    "UPDATE accounts SET plan_type = ?, plus_active_until = ?, updated_at = ? WHERE id = ?",
                    (new_plan, new_until, now, str(account_id)),
                )
            conn.execute("COMMIT")
        except Exception:
            conn.execute("ROLLBACK")
            raise
        self._bump()

    def delete_accounts(self, account_ids: list[str]) -> int:
        ids = [str(x).strip() for x in account_ids if str(x).strip()]
        if not ids:
            return 0
        conn = self._connect()
        conn.execute("BEGIN IMMEDIATE")
        try:
            placeholders = ",".join("?" for _ in ids)
            cur = conn.execute(f"DELETE FROM accounts WHERE id IN ({placeholders})", ids)
            conn.execute(f"DELETE FROM account_logs WHERE account_id IN ({placeholders})", ids)
            conn.execute("COMMIT")
            deleted = cur.rowcount
        except Exception:
            conn.execute("ROLLBACK")
            raise
        if deleted:
            self._bump()
        return deleted

    def append_log(self, account_id: str, message: str, *, level: str = "INFO") -> None:
        conn = self._connect()
        now = utc_now()
        conn.execute("BEGIN IMMEDIATE")
        try:
            cur = conn.execute(
                "INSERT INTO account_logs (account_id, level, message, created_at) VALUES (?, ?, ?, ?)",
                (str(account_id), str(level or "INFO").upper(), str(message)[:1000], now),
            )
            if (cur.lastrowid or 0) % 25 == 0:
                conn.execute(
                    """
                    DELETE FROM account_logs
                     WHERE account_id = ?
                       AND id NOT IN (
                           SELECT id FROM account_logs WHERE account_id = ? ORDER BY id DESC LIMIT 200
                       )
                    """,
                    (str(account_id), str(account_id)),
                )
            conn.execute("COMMIT")
        except Exception:
            conn.execute("ROLLBACK")
            raise

    def get_logs(self, account_id: str, *, limit: int = 120) -> list[dict[str, Any]]:
        conn = self._connect()
        rows = conn.execute(
            "SELECT id, level, message, created_at FROM account_logs WHERE account_id = ? ORDER BY id DESC LIMIT ?",
            (str(account_id), max(1, min(500, int(limit)))),
        ).fetchall()
        return [dict(r) for r in reversed(rows)]
