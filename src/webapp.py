"""Flask WebUI + REST API + SSE application for GPT 2FA Porter."""
from __future__ import annotations

import csv
import hmac
import io
import json
import threading
import time
from pathlib import Path
from typing import Any

from flask import (
    Flask,
    Response,
    jsonify,
    redirect,
    render_template,
    request,
    session,
    stream_with_context,
    url_for,
)

from .chatgpt_ops import (
    BackendClient,
    OpsError,
    clear_conversations,
    logout_all_devices,
    rebind_totp,
)
from .config import Settings, parse_proxy_pool
from .db import SessionDB, parse_account_line
from .protocol_login import SESSION_COOKIE_NAME, ProtocolSession
from .proxy_chain import ProxyChainManager
from .rebind import RebindBatchRunner, rebind_account
from .scheduler import BatchScheduler
from .sentinel import DEFAULT_SENTINEL_SV
from .session_fetcher import SessionFetcher, protocol_engine_available

_MAX_SSE_CLIENTS = 6
_SSE_MAX_SECONDS = 45.0


def create_app(
    settings: Settings,
    *,
    db: SessionDB | None = None,
    fetcher: SessionFetcher | None = None,
    proxy_chain: ProxyChainManager | None = None,
) -> Flask:
    pkg_root = Path(__file__).resolve().parents[1]
    tpl_dir = settings.project_root / "templates"
    if not tpl_dir.is_dir():
        tpl_dir = pkg_root / "templates"
    static_dir = settings.project_root / "static"
    if not static_dir.is_dir():
        static_dir = pkg_root / "static"
    app = Flask(
        __name__,
        template_folder=str(tpl_dir),
        static_folder=str(static_dir),
    )
    secret_key = settings.get("FLASK_SECRET_KEY", "").strip()
    if not secret_key:
        sk_file = settings.data_dir / ".flask_secret"
        try:
            sk_file.parent.mkdir(parents=True, exist_ok=True)
            if sk_file.exists():
                secret_key = sk_file.read_text(encoding="utf-8").strip()
            if not secret_key:
                import secrets as _sec

                secret_key = _sec.token_hex(32)
                sk_file.write_text(secret_key, encoding="utf-8")
        except Exception:
            import secrets as _sec

            secret_key = _sec.token_hex(32)
    app.secret_key = secret_key
    app.config["JSON_AS_ASCII"] = False

    @app.errorhandler(Exception)
    def _handle_unexpected_error(exc: Exception):
        from werkzeug.exceptions import HTTPException

        if isinstance(exc, HTTPException):
            if (request.path or "").startswith("/api/"):
                return jsonify({"ok": False, "error": exc.description or exc.name}), exc.code or 500
            return exc
        if (request.path or "").startswith("/api/"):
            return jsonify({"ok": False, "error": f"服务器内部异常: {type(exc).__name__}: {exc}"}), 500
        raise exc

    store = db or SessionDB(settings.db_path)
    store.recover_interrupted_state()
    chain = proxy_chain or ProxyChainManager(settings.proxy_chain_path)
    try:
        chain.start_from_config()
    except Exception:
        pass
    scheduler = BatchScheduler(settings, store, fetcher=fetcher)
    rebind_runner = RebindBatchRunner(store, settings, scheduler.proxy_router, scheduler=scheduler)
    sse_lock = threading.Lock()
    sse_active = {"count": 0}

    def _is_api_token_valid() -> bool:
        configured = settings.get("API_TOKEN", "").strip()
        if not configured:
            return False
        auth = str(request.headers.get("Authorization") or "").strip()
        token = auth[7:].strip() if auth.lower().startswith("bearer ") else str(request.headers.get("X-API-Key") or "").strip()
        return bool(token) and hmac.compare_digest(token, configured)

    @app.before_request
    def _auth_guard():
        path = request.path or "/"
        if path in {"/health", "/login", "/logout"} or path.startswith("/static/"):
            return None
        webui_pwd = settings.get("WEBUI_PASSWORD", "").strip()
        api_token = settings.get("API_TOKEN", "").strip()
        if path.startswith("/api/v1/"):
            if api_token:
                if _is_api_token_valid() or session.get("authenticated") is True:
                    return None
                return jsonify({"ok": False, "error": "Invalid or missing API token"}), 401
            if webui_pwd and session.get("authenticated") is not True:
                return jsonify({"ok": False, "error": "Authentication required"}), 401
            return None
        if not webui_pwd:
            return None
        if session.get("authenticated") is True or _is_api_token_valid():
            return None
        if path.startswith("/api/"):
            return jsonify({"ok": False, "error": "请先登录控制台"}), 401
        return redirect(url_for("login_view"))

    @app.after_request
    def _headers(resp: Response) -> Response:
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["X-Frame-Options"] = "DENY"
        resp.headers["Referrer-Policy"] = "no-referrer"
        return resp

    @app.get("/health")
    def health():
        engine, reason = protocol_engine_available()
        return jsonify(
            {
                "ok": True,
                "service": "gpt-2fa-porter",
                "engine": engine or "",
                "engine_reason": reason,
            }
        )

    @app.route("/login", methods=["GET", "POST"])
    def login_view():
        webui_pwd = settings.get("WEBUI_PASSWORD", "").strip()
        if not webui_pwd:
            return redirect(url_for("index"))
        if request.method == "GET":
            return render_template("login.html", error="")
        submitted = str(request.form.get("password") or "")
        if submitted and hmac.compare_digest(submitted, webui_pwd):
            session["authenticated"] = True
            return redirect(url_for("index"))
        return render_template("login.html", error="密码错误"), 401

    @app.post("/logout")
    def logout_view():
        session.clear()
        return redirect(url_for("login_view"))

    @app.get("/")
    def index():
        return render_template("index.html", auth_enabled=bool(settings.get("WEBUI_PASSWORD", "").strip()))

    def _overview_dict() -> dict[str, Any]:
        engine, reason = protocol_engine_available()
        pool = settings.proxy_pool()
        return {
            "ok": True,
            "version": store.version,
            "counts": store.counts(),
            "batch": scheduler.overview(),
            "rebind": rebind_runner.overview(),
            "protocol": {"available": bool(engine), "engine": engine or "", "reason": reason},
            "proxies": scheduler.proxy_router.snapshot(pool),
            "proxy_chain": chain.status(),
        }

    @app.get("/api/overview")
    def api_overview():
        return jsonify(_overview_dict())

    @app.get("/api/events")
    def api_events():
        once = str(request.args.get("once") or "").strip().lower() in {"1", "true", "yes"}
        with sse_lock:
            if not once and sse_active["count"] >= _MAX_SSE_CLIENTS:
                return Response(
                    'retry: 5000\nevent: busy\ndata: {"ok":false}\n\n',
                    mimetype="text/event-stream",
                    headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
                )
            if not once:
                sse_active["count"] += 1

        def _gen():
            started = time.monotonic()
            last_sent_ver = -1
            last_sent_ts = 0.0
            try:
                while True:
                    ov = _overview_dict()
                    b = ov["batch"]
                    rb = ov["rebind"]
                    active_now = bool(b["active"] or rb["active"])
                    now_ts = time.monotonic()
                    if ov["version"] != last_sent_ver or (active_now and now_ts - last_sent_ts >= 0.45):
                        yield f"event: status\ndata: {json.dumps(ov, ensure_ascii=False)}\n\n"
                        last_sent_ver = ov["version"]
                        last_sent_ts = now_ts
                    if once:
                        return
                    remaining = _SSE_MAX_SECONDS - (time.monotonic() - started)
                    if remaining <= 0:
                        return
                    wait_sec = min(remaining, 1.5 if active_now else 15.0)
                    store.wait_for_change(ov["version"], timeout=wait_sec)
            finally:
                if not once:
                    with sse_lock:
                        sse_active["count"] = max(0, sse_active["count"] - 1)

        return Response(
            stream_with_context(_gen()),
            mimetype="text/event-stream",
            headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
        )

    @app.get("/api/accounts")
    def api_accounts():
        flt = str(request.args.get("filter") or "all")
        q = str(request.args.get("q") or "")
        only_rebound = str(request.args.get("only_rebound") or "").strip().lower() in {"1", "true", "yes"}
        only_unexported = str(request.args.get("only_unexported") or "").strip().lower() in {"1", "true", "yes"}
        rows = store.list_accounts(
            status_filter=flt,
            query=q,
            only_rebound=only_rebound,
            only_unexported=only_unexported,
            include_secrets=False,
        )
        return jsonify({"ok": True, "counts": store.counts(), "accounts": rows})

    @app.post("/api/accounts/import")
    def api_accounts_import():
        data = request.get_json(silent=True) or {}
        text = str(data.get("text") or "")
        if not text.strip():
            return jsonify({"ok": False, "error": "请粘贴至少一行账号（email----password----2fa）"}), 400
        result = store.import_text(text)
        return jsonify({"ok": True, **result, "counts": store.counts()})

    @app.delete("/api/accounts/<account_id>")
    def api_account_delete(account_id: str):
        deleted = store.delete_accounts([account_id])
        return jsonify({"ok": True, "deleted": deleted, "counts": store.counts()})

    @app.post("/api/accounts/delete")
    def api_accounts_delete_many():
        data = request.get_json(silent=True) or {}
        ids = data.get("account_ids") if isinstance(data, dict) else []
        if not isinstance(ids, list) or not ids:
            return jsonify({"ok": False, "error": "请选择要删除的账号"}), 400
        deleted = store.delete_accounts([str(x) for x in ids])
        return jsonify({"ok": True, "deleted": deleted, "counts": store.counts()})

    @app.get("/api/accounts/<account_id>/session")
    def api_account_session(account_id: str):
        acc = store.get_account(account_id, include_secrets=True)
        if not acc:
            return jsonify({"ok": False, "error": "账号不存在"}), 404
        return jsonify(
            {
                "ok": True,
                "id": acc["id"],
                "email": acc["email"],
                "status": acc["status"],
                "plan_type": acc["plan_type"],
                "expires": acc["expires"],
                "fetched_at": acc["fetched_at"],
                "accessToken": acc["access_token"],
                "session_token": acc["session_token"],
                "session": acc["session"],
            }
        )

    @app.get("/api/accounts/<account_id>/logs")
    def api_account_logs(account_id: str):
        acc = store.get_account(account_id, include_secrets=False)
        if not acc:
            return jsonify({"ok": False, "error": "账号不存在"}), 404
        return jsonify({"ok": True, "email": acc["email"], "logs": store.get_logs(account_id)})

    @app.get("/api/accounts/<account_id>/material")
    def api_account_material(account_id: str):
        from .totp import current_totp

        acc = store.get_account(account_id, include_secrets=True)
        if not acc:
            return jsonify({"ok": False, "error": "账号不存在"}), 404
        totp_code = ""
        totp_remaining = 30 - (int(time.time()) % 30)
        try:
            totp_code = current_totp(acc["totp_secret"])
        except Exception:
            totp_code = ""
        line_3part = f"{acc['email']}----{acc['password']}----{acc['totp_secret']}"
        raw_material = acc.get("raw_material") or (
            f"{line_3part}----{acc['extra_url']}" if acc.get("extra_url") else line_3part
        )
        return jsonify(
            {
                "ok": True,
                "id": acc["id"],
                "email": acc["email"],
                "password": acc["password"],
                "totp_secret": acc["totp_secret"],
                "extra_url": acc.get("extra_url") or "",
                "line_3part": line_3part,
                "raw_material": raw_material,
                "totp_code": totp_code,
                "totp_remaining": totp_remaining,
            }
        )

    @app.post("/api/batch/start")
    def api_batch_start():
        data = request.get_json(silent=True) or {}
        mode = str(data.get("mode") or "login").strip().lower()
        scope = str(data.get("scope") or "all").strip().lower()
        ids = data.get("account_ids") if isinstance(data.get("account_ids"), list) else None
        if ids:
            target_ids = [str(x) for x in ids]
        else:
            rows = store.list_accounts(status_filter=scope, include_secrets=False)
            if mode == "refresh":
                rows = [r for r in rows if r.get("has_cookie")]
            target_ids = [r["id"] for r in rows]
        if not target_ids:
            return jsonify({"ok": False, "error": "当前筛选范围内没有可执行的账号"}), 400
        try:
            state = scheduler.start_batch(
                target_ids,
                mode=mode,
                concurrency=data.get("concurrency"),
                retry_limit=data.get("retry_limit"),
                append=bool(data.get("append", False)),
            )
        except (RuntimeError, ValueError) as exc:
            return jsonify({"ok": False, "error": str(exc)}), 400
        return jsonify({"ok": True, "batch": state})

    @app.post("/api/batch/stop")
    def api_batch_stop():
        return jsonify({"ok": True, "batch": scheduler.stop_batch()})

    @app.post("/api/rebind/start")
    def api_rebind_start():
        data = request.get_json(silent=True) or {}
        ids = data.get("account_ids") if isinstance(data.get("account_ids"), list) else None
        scope = str(data.get("scope") or "unrebound").strip().lower()
        only_unrebound = bool(data.get("only_unrebound", True))
        try:
            state = rebind_runner.start(
                account_ids=[str(x) for x in ids] if ids else None,
                scope=scope,
                only_unrebound=only_unrebound,
                concurrency=int(data.get("concurrency") or 3),
                retry_limit=int(data["retry_limit"]) if data.get("retry_limit") is not None else None,
                clear_chats=bool(data.get("clear_chats", True)),
                logout_all=bool(data.get("logout_all", True)),
                require_plus=bool(data.get("require_plus", False)),
                keep_session=bool(data.get("keep_session", False)),
                append=bool(data.get("append", False)),
            )
        except (RuntimeError, ValueError) as exc:
            return jsonify({"ok": False, "error": str(exc)}), 400
        return jsonify({"ok": True, "rebind": state})

    @app.post("/api/rebind/stop")
    def api_rebind_stop():
        return jsonify({"ok": True, "rebind": rebind_runner.stop()})

    @app.post("/api/accounts/mark-exported")
    def api_accounts_mark_exported():
        data = request.get_json(silent=True) or {}
        ids = data.get("account_ids") if isinstance(data.get("account_ids"), list) else []
        if not ids:
            return jsonify({"ok": False, "error": "缺少 account_ids"}), 400
        exported = bool(data.get("exported", True))
        note = str(data.get("note")).strip() if data.get("note") is not None else None
        marked = store.mark_exported([str(x) for x in ids], exported=exported, note=note)
        return jsonify({"ok": True, "marked": marked, "exported": exported})

    @app.post("/api/accounts/<account_id>/note")
    def api_account_note(account_id: str):
        data = request.get_json(silent=True) or {}
        note = str(data.get("note") or "").strip()
        if not store.update_note(account_id, note):
            return jsonify({"ok": False, "error": "account not found"}), 404
        return jsonify({"ok": True, "id": account_id, "note": note})

    @app.post("/api/accounts/ops")
    def api_accounts_ops():
        from concurrent.futures import ThreadPoolExecutor

        data = request.get_json(silent=True) or {}
        ids = data.get("account_ids") if isinstance(data.get("account_ids"), list) else []
        action = str(data.get("action") or "").strip().lower()
        if not ids:
            return jsonify({"ok": False, "error": "缺少 account_ids"}), 400
        if action not in {"plan", "clear_conversations", "logout_all"}:
            return jsonify({"ok": False, "error": "action 必须是 plan / clear_conversations / logout_all"}), 400

        want = {str(x) for x in ids if str(x).strip()}
        targets = [r for r in store.list_accounts(status_filter="all", include_secrets=True) if r["id"] in want]
        if not targets:
            return jsonify({"ok": False, "error": "未找到对应账号"}), 404

        pool = settings.proxy_pool()
        workers = max(1, min(5, int(data.get("concurrency") or 3), len(targets)))

        def _run_one(acc: dict[str, Any]) -> dict[str, Any]:
            aid = acc["id"]
            email = acc["email"]
            proxy = scheduler.proxy_router.pick(pool) if pool else ""
            try:
                client = _ops_client_for(acc, proxy=proxy)
                if action == "plan":
                    plan = client.plan()
                    resolved_plan = str(plan.get("primary_plan") or "").strip().lower()
                    active_until = str(plan.get("active_until") or "").strip()
                    if resolved_plan or active_until:
                        store.update_plan_info(aid, plan_type=resolved_plan, plus_active_until=active_until)
                    store.append_log(aid, f"套餐同步: {resolved_plan or 'free'} {active_until}".strip())
                    return {
                        "id": aid,
                        "email": email,
                        "ok": True,
                        "plan_type": resolved_plan,
                        "plus_active_until": active_until,
                    }
                if action == "clear_conversations":
                    removed = clear_conversations(client)
                    store.append_log(aid, f"已清空 {removed} 条对话记录")
                    return {"id": aid, "email": email, "ok": True, "removed": removed}
                count = logout_all_devices(client)
                store.clear_session(aid, message=f"已登出 {count} 台设备（旧 Session 已清理）")
                return {"id": aid, "email": email, "ok": True, "devices": count}
            except Exception as exc:
                err = str(exc)
                store.append_log(aid, f"运维操作 {action} 失败: {err}", level="WARNING")
                return {"id": aid, "email": email, "ok": False, "error": err}

        with ThreadPoolExecutor(max_workers=workers) as ex:
            results = list(ex.map(_run_one, targets))
        succeeded = sum(1 for r in results if r["ok"])
        failed = len(results) - succeeded
        return jsonify(
            {
                "ok": True,
                "action": action,
                "total": len(results),
                "succeeded": succeeded,
                "failed": failed,
                "results": results,
            }
        )

    @app.post("/api/export")
    def api_export():
        data = request.get_json(silent=True) or {}
        fmt = str(data.get("format") or "accounts_2fa").strip().lower()
        ids = data.get("account_ids") if isinstance(data.get("account_ids"), list) else []
        only_unexported = bool(data.get("only_unexported", False))
        only_rebound = bool(data.get("only_rebound", False))
        mark_exported = bool(data.get("mark_exported", False))
        as_json = bool(data.get("as_json", False))
        status_filter = str(data.get("filter") or "all").strip().lower()
        try:
            limit = max(0, int(data.get("limit") or 0))
        except (TypeError, ValueError):
            limit = 0
        note = str(data.get("note")).strip() if data.get("note") is not None else None

        if fmt == "csv":
            rows = store.list_accounts(status_filter="plus" if status_filter == "plus" else status_filter, include_secrets=False)
            if ids:
                want = {str(x) for x in ids}
                rows = [r for r in rows if r["id"] in want]
            if only_unexported:
                rows = [r for r in rows if int(r.get("export_count") or 0) == 0]
            if only_rebound:
                rows = [r for r in rows if bool(r.get("rebound_at"))]
            if limit > 0 and not ids:
                rows = rows[:limit]
            buf = io.StringIO()
            writer = csv.writer(buf)
            writer.writerow(
                ["email", "plan_type", "plus_active_until", "rebound_at", "has_session", "expires", "export_count", "exported_at", "note", "status"]
            )
            for r in rows:
                writer.writerow(
                    [
                        r.get("email", ""),
                        r.get("plan_type", ""),
                        r.get("plus_active_until", ""),
                        r.get("rebound_at", ""),
                        "yes" if r.get("has_session") else "no",
                        r.get("expires", ""),
                        r.get("export_count", 0),
                        r.get("exported_at", ""),
                        r.get("note", ""),
                        r.get("status", ""),
                    ]
                )
            return Response(
                "\ufeff" + buf.getvalue(),
                mimetype="text/csv; charset=utf-8",
                headers={"Content-Disposition": "attachment; filename=gpt-2fa-porter-ledger.csv"},
            )

        text_export_formats = {
            "accounts_2fa": status_filter,
            "raw": status_filter,
            "plus_accounts": "plus",
            "free_accounts": "free",
            "rebound_accounts": "rebound",
            "accounts_2fa_plan": status_filter,
        }
        if fmt in text_export_formats:
            flt = text_export_formats[fmt]
            rows = store.list_accounts(status_filter=flt, include_secrets=True)
            if ids:
                want = {str(x) for x in ids}
                rows = [r for r in rows if r["id"] in want]
            if only_unexported:
                rows = [r for r in rows if int(r.get("export_count") or 0) == 0]
            if only_rebound or fmt == "rebound_accounts":
                rows = [r for r in rows if bool(r.get("rebound_at"))]
            if fmt == "raw":
                valid_rows = [
                    r for r in rows if r.get("raw_material") or (r.get("email") and r.get("password") and r.get("totp_secret"))
                ]
                if limit > 0 and not ids:
                    valid_rows = valid_rows[:limit]
                lines = [
                    str(r.get("raw_material") or f"{r['email']}----{r['password']}----{r['totp_secret']}")
                    for r in valid_rows
                ]
            else:
                valid_rows = [r for r in rows if r.get("email") and r.get("password") and r.get("totp_secret")]
                if limit > 0 and not ids:
                    valid_rows = valid_rows[:limit]
                if fmt == "accounts_2fa_plan":
                    lines = [
                        f"{r['email']}----{r['password']}----{r['totp_secret']}----{str(r.get('plan_type') or 'unknown').lower()}"
                        for r in valid_rows
                    ]
                else:
                    lines = [f"{r['email']}----{r['password']}----{r['totp_secret']}" for r in valid_rows]
            exported_ids = [r["id"] for r in valid_rows]
            if mark_exported and exported_ids:
                store.mark_exported(exported_ids, note=note)
            text = "\n".join(lines) + ("\n" if lines else "")
            if as_json:
                return jsonify({"ok": True, "count": len(lines), "text": text, "account_ids": exported_ids})
            return Response(
                text,
                mimetype="text/plain; charset=utf-8",
                headers={"Content-Disposition": f"attachment; filename=gpt-{fmt}.txt"},
            )

        rows = store.list_accounts(status_filter="success", include_secrets=True)
        if ids:
            want = {str(x) for x in ids}
            rows = [r for r in rows if r["id"] in want]
        if only_unexported:
            rows = [r for r in rows if int(r.get("export_count") or 0) == 0]
        if only_rebound:
            rows = [r for r in rows if bool(r.get("rebound_at"))]
        rows = [r for r in rows if r.get("access_token") or r.get("session")]
        if fmt == "access_token":
            valid_rows = [r for r in rows if r.get("access_token")]
            if limit > 0 and not ids:
                valid_rows = valid_rows[:limit]
            lines = [f"{r['email']}----{r['access_token']}" for r in valid_rows]
            exported_ids = [r["id"] for r in valid_rows]
            if mark_exported and exported_ids:
                store.mark_exported(exported_ids, note=note)
            text = "\n".join(lines) + ("\n" if lines else "")
            if as_json:
                return jsonify({"ok": True, "count": len(lines), "text": text, "account_ids": exported_ids})
            return Response(
                text,
                mimetype="text/plain; charset=utf-8",
                headers={"Content-Disposition": "attachment; filename=chatgpt-access-tokens.txt"},
            )
        if fmt == "session_token":
            valid_rows = [r for r in rows if r.get("session_token")]
            if limit > 0 and not ids:
                valid_rows = valid_rows[:limit]
            lines = [f"{r['email']}----{r['session_token']}" for r in valid_rows]
            exported_ids = [r["id"] for r in valid_rows]
            if mark_exported and exported_ids:
                store.mark_exported(exported_ids, note=note)
            text = "\n".join(lines) + ("\n" if lines else "")
            if as_json:
                return jsonify({"ok": True, "count": len(lines), "text": text, "account_ids": exported_ids})
            return Response(
                text,
                mimetype="text/plain; charset=utf-8",
                headers={"Content-Disposition": "attachment; filename=chatgpt-session-tokens.txt"},
            )

        if limit > 0 and not ids:
            rows = rows[:limit]
        exported_ids = [r["id"] for r in rows]
        if mark_exported and exported_ids:
            store.mark_exported(exported_ids, note=note)
        exported = [
            {
                "email": r["email"],
                "plan_type": r["plan_type"],
                "expires": r["expires"],
                "accessToken": r["access_token"],
                "session_token": r["session_token"],
                "session": r["session"],
            }
            for r in rows
        ]
        text = json.dumps(exported, ensure_ascii=False, indent=2) + "\n"
        if as_json:
            return jsonify({"ok": True, "count": len(exported), "text": text, "account_ids": exported_ids})
        return Response(
            text,
            mimetype="application/json; charset=utf-8",
            headers={"Content-Disposition": "attachment; filename=chatgpt-web-sessions.json"},
        )

    @app.get("/api/settings")
    def api_get_settings():
        return jsonify(
            {
                "ok": True,
                "settings": {
                    "browser_locale": settings.get("BROWSER_LOCALE", ""),
                    "fingerprint_ua": settings.get("FINGERPRINT_UA", ""),
                    "sentinel_sv": settings.get("SENTINEL_SV", DEFAULT_SENTINEL_SV),
                    "sentinel_max_pow_attempts": settings.get_int(
                        "SENTINEL_MAX_POW_ATTEMPTS", 500_000, minimum=1_000, maximum=5_000_000
                    ),
                    "max_concurrency": settings.get_int("MAX_CONCURRENCY", 5, minimum=1, maximum=20),
                    "default_retry_limit": settings.get_int("DEFAULT_RETRY_LIMIT", 2, minimum=0, maximum=5),
                    "request_timeout": settings.get_int("REQUEST_TIMEOUT", 30, minimum=10, maximum=180),
                    "proxy_pool": "\n".join(settings.proxy_pool()),
                    "api_token_configured": bool(settings.get("API_TOKEN", "").strip()),
                    "webui_password_configured": bool(settings.get("WEBUI_PASSWORD", "").strip()),
                },
            }
        )

    @app.post("/api/settings")
    def api_save_settings():
        data = request.get_json(silent=True) or {}
        updates: dict[str, str] = {}
        if "browser_locale" in data:
            locale = str(data.get("browser_locale") or "").strip().lower()
            updates["BROWSER_LOCALE"] = locale if locale.isalpha() and len(locale) <= 8 else ""
        if "fingerprint_ua" in data:
            updates["FINGERPRINT_UA"] = str(data.get("fingerprint_ua") or "").strip()
        if "sentinel_sv" in data:
            sv = str(data.get("sentinel_sv") or "").strip()
            updates["SENTINEL_SV"] = sv if sv.isalnum() else DEFAULT_SENTINEL_SV
        if "sentinel_max_pow_attempts" in data:
            try:
                pow_attempts = int(data["sentinel_max_pow_attempts"])
            except (TypeError, ValueError):
                pow_attempts = 500_000
            updates["SENTINEL_MAX_POW_ATTEMPTS"] = str(max(1_000, min(5_000_000, pow_attempts)))
        if "max_concurrency" in data:
            updates["MAX_CONCURRENCY"] = str(max(1, min(20, int(data["max_concurrency"] or 5))))
        if "default_retry_limit" in data:
            updates["DEFAULT_RETRY_LIMIT"] = str(max(0, min(5, int(data["default_retry_limit"] or 2))))
        if "request_timeout" in data:
            updates["REQUEST_TIMEOUT"] = str(max(10, min(180, int(data["request_timeout"] or 30))))
        if "proxy_pool" in data:
            parsed = parse_proxy_pool(data.get("proxy_pool"))
            updates["PROXY_POOL"] = json.dumps(parsed, ensure_ascii=False)
        if str(data.get("api_token") or "").strip():
            updates["API_TOKEN"] = str(data["api_token"]).strip()
        if str(data.get("webui_password") or "").strip():
            updates["WEBUI_PASSWORD"] = str(data["webui_password"]).strip()
        if updates:
            settings.update_env(updates)
        return jsonify({"ok": True, "proxy_count": len(settings.proxy_pool())})

    @app.get("/api/proxy-chain")
    def api_get_proxy_chain():
        return jsonify({"ok": True, "chain": chain.status()})

    @app.post("/api/proxies/probe")
    def api_probe_proxies():
        from concurrent.futures import ThreadPoolExecutor
        from curl_cffi import requests as cffi_requests
        from .fingerprint import IMPERSONATE

        pool = settings.proxy_pool()
        if not pool:
            return jsonify({"ok": True, "results": [], "healthy": 0, "total": 0})

        def _probe_one(proxy: str) -> dict[str, Any]:
            t0 = time.monotonic()
            try:
                resp = cffi_requests.get(
                    "https://chatgpt.com/api/auth/providers",
                    proxies={"http": proxy, "https": proxy},
                    impersonate=IMPERSONATE,
                    timeout=10,
                )
                ms = int((time.monotonic() - t0) * 1000)
                cf_mitigated = str(resp.headers.get("cf-mitigated") or "").lower()
                if resp.status_code == 200 and not cf_mitigated and "openai" in (resp.text or "").lower():
                    login_resp = cffi_requests.get(
                        "https://chatgpt.com/auth/login",
                        proxies={"http": proxy, "https": proxy},
                        impersonate=IMPERSONATE,
                        timeout=10,
                        allow_redirects=True,
                    )
                    login_cf = str(login_resp.headers.get("cf-mitigated") or "").lower()
                    if login_resp.status_code == 403 or login_cf == "challenge":
                        reason = f"/auth/login HTTP {login_resp.status_code} ({login_cf or 'CF/拦截'})"
                        scheduler.proxy_router.record_failure(proxy, reason=reason, cooldown_seconds=180)
                        return {"proxy": proxy, "ok": False, "status": login_resp.status_code, "latency_ms": ms, "reason": reason}
                    scheduler.proxy_router.record_success(proxy, latency_ms=ms)
                    return {"proxy": proxy, "ok": True, "status": 200, "latency_ms": ms, "reason": ""}
                reason = f"HTTP {resp.status_code} ({'cf-mitigated' if cf_mitigated else 'CF/拦截'})"
                scheduler.proxy_router.record_failure(proxy, reason=reason, cooldown_seconds=180)
                return {"proxy": proxy, "ok": False, "status": resp.status_code, "latency_ms": ms, "reason": reason}
            except Exception as exc:
                ms = int((time.monotonic() - t0) * 1000)
                reason = f"{type(exc).__name__}: {str(exc)[:80]}"
                scheduler.proxy_router.record_failure(proxy, reason=reason, cooldown_seconds=180)
                return {"proxy": proxy, "ok": False, "status": 0, "latency_ms": ms, "reason": reason}

        with ThreadPoolExecutor(max_workers=min(10, len(pool))) as tp:
            results = list(tp.map(_probe_one, pool))
        healthy = sum(1 for r in results if r["ok"])
        store._bump()
        return jsonify({"ok": True, "results": results, "healthy": healthy, "total": len(results)})

    @app.post("/api/proxy-chain")
    def api_save_proxy_chain():
        data = request.get_json(silent=True) or {}
        try:
            st = chain.configure(
                enabled=bool(data.get("enabled", True)),
                first_hop=str(data.get("first_hop") or ""),
                base_port=data.get("base_port", 31200),
                upstreams=data.get("upstreams", ""),
            )
        except ValueError as exc:
            return jsonify({"ok": False, "error": str(exc)}), 400
        if st.get("running") and bool(data.get("apply_to_pool", True)) and st.get("local_proxies"):
            settings.update_env({"PROXY_POOL": json.dumps(st["local_proxies"], ensure_ascii=False)})
        return jsonify({"ok": True, "chain": st})

    # ---------------- Programmatic REST API (/api/v1/*) ----------------

    @app.post("/api/v1/fetch")
    def api_v1_fetch():
        data = request.get_json(silent=True) or {}
        email = str(data.get("email") or "").strip()
        password = str(data.get("password") or "").strip()
        totp_secret = str(data.get("totp_secret") or data.get("totp") or "").strip()
        line = str(data.get("line") or "").strip()
        if line and not (email and password and totp_secret):
            try:
                parsed = parse_account_line(line)
            except ValueError as exc:
                return jsonify({"ok": False, "error": str(exc)}), 400
            if not parsed:
                return jsonify({"ok": False, "error": "line 格式应为 email----password----2fa"}), 400
            email, password, totp_secret = parsed
        if not (email and password and totp_secret):
            return jsonify({"ok": False, "error": "缺少 email / password / totp_secret"}), 400
        try:
            acc = store.upsert_single(email, password, totp_secret)
        except ValueError as exc:
            return jsonify({"ok": False, "error": str(exc)}), 400

        retry_limit = max(0, min(3, int(data.get("retry_limit", 1))))
        res = scheduler.fetch_one_sync(acc["id"], mode="login", retry_limit=retry_limit)
        out_acc = res.get("account") or {}
        if not res.get("ok"):
            return (
                jsonify(
                    {
                        "ok": False,
                        "email": email,
                        "error": out_acc.get("message") or "获取网页 Session 失败",
                    }
                ),
                502,
            )
        return jsonify(
            {
                "ok": True,
                "email": out_acc["email"],
                "plan_type": out_acc["plan_type"],
                "expires": out_acc["expires"],
                "accessToken": out_acc["access_token"],
                "session_token": out_acc["session_token"],
                "session": out_acc["session"],
            }
        )

    @app.post("/api/v1/refresh")
    def api_v1_refresh():
        data = request.get_json(silent=True) or {}
        email = str(data.get("email") or "").strip()
        direct_cookie = str(data.get("session_token") or "").strip()
        if email:
            acc = store.get_by_email(email, include_secrets=True)
            if not acc:
                return jsonify({"ok": False, "error": "账号不存在"}), 404
            if not acc.get("session_token"):
                return jsonify({"ok": False, "error": "该账号尚未保存 session_token Cookie"}), 400
            res = scheduler.fetch_one_sync(acc["id"], mode="refresh", retry_limit=1)
            out_acc = res.get("account") or {}
            if not res.get("ok"):
                return jsonify({"ok": False, "error": out_acc.get("message") or "刷新失败"}), 502
            return jsonify(
                {
                    "ok": True,
                    "email": out_acc["email"],
                    "accessToken": out_acc["access_token"],
                    "session_token": out_acc["session_token"],
                    "expires": out_acc["expires"],
                    "session": out_acc["session"],
                }
            )
        if direct_cookie:
            pool = settings.proxy_pool()
            proxy = scheduler.proxy_router.pick(pool) if pool else ""
            try:
                f = scheduler._make_fetcher()
                r = f.refresh_with_cookie(direct_cookie, proxy=proxy)
            except Exception as exc:
                return jsonify({"ok": False, "error": str(exc)}), 502
            return jsonify(
                {
                    "ok": True,
                    "accessToken": r.session.get("accessToken", ""),
                    "session_token": r.session_token,
                    "expires": r.session.get("expires", ""),
                    "session": r.session,
                }
            )
        return jsonify({"ok": False, "error": "请提供 email 或 session_token"}), 400

    @app.get("/api/v1/session/<email>")
    def api_v1_get_session(email: str):
        acc = store.get_by_email(email, include_secrets=True)
        if not acc or not (acc.get("access_token") or acc.get("session")):
            return jsonify({"ok": False, "error": "未找到该账号的已保存 Session"}), 404
        return jsonify(
            {
                "ok": True,
                "email": acc["email"],
                "plan_type": acc["plan_type"],
                "expires": acc["expires"],
                "fetched_at": acc["fetched_at"],
                "accessToken": acc["access_token"],
                "session_token": acc["session_token"],
                "session": acc["session"],
            }
        )

    def _ops_client_for(acc: dict[str, Any], *, proxy: str = "") -> BackendClient:
        token = str(acc.get("session_token") or "").strip()
        access_token = str(acc.get("access_token") or "").strip()
        if not access_token:
            raise OpsError("该账号没有已保存的 accessToken，请先获取 Session", code="missing_access_token")
        ps = ProtocolSession(
            proxy=proxy,
            timeout=settings.get_int("REQUEST_TIMEOUT", 30, minimum=10, maximum=180),
            locale=settings.get("BROWSER_LOCALE", ""),
            user_agent=settings.get("FINGERPRINT_UA", ""),
            sentinel_sv=settings.get("SENTINEL_SV", DEFAULT_SENTINEL_SV),
        )
        if token:
            try:
                ps.session.cookies.set(SESSION_COOKIE_NAME, token, domain="chatgpt.com", path="/")
            except Exception:
                pass
        return BackendClient(ps, access_token)

    @app.post("/api/v1/rebind-2fa")
    def api_v1_rebind_2fa():
        data = request.get_json(silent=True) or {}
        email = str(data.get("email") or "").strip()
        password = str(data.get("password") or "").strip()
        totp_secret = str(data.get("totp_secret") or data.get("totp") or "").strip()
        line = str(data.get("line") or "").strip()
        if line and not (email and password and totp_secret):
            try:
                parsed = parse_account_line(line)
            except ValueError as exc:
                return jsonify({"ok": False, "error": str(exc)}), 400
            if not parsed:
                return jsonify({"ok": False, "error": "line 格式应为 email----password----2fa"}), 400
            email, password, totp_secret = parsed
        if email and not (password and totp_secret):
            existing = store.get_by_email(email, include_secrets=True)
            if existing:
                password = password or str(existing.get("password") or "")
                totp_secret = totp_secret or str(existing.get("totp_secret") or "")
        if not (email and password and totp_secret):
            return jsonify({"ok": False, "error": "缺少 email / password / totp_secret"}), 400

        try:
            acc = store.upsert_single(email, password, totp_secret)
        except ValueError as exc:
            return jsonify({"ok": False, "error": str(exc)}), 400

        pool = settings.proxy_pool()
        proxy = scheduler.proxy_router.pick(pool) if pool else ""
        persisted = {"saved": False}

        def _append_hist(tag: str, sec: str) -> None:
            try:
                hist_file = settings.data_dir / "2fa_change_history.log"
                hist_file.parent.mkdir(parents=True, exist_ok=True)
                ts = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime())
                with hist_file.open("a", encoding="utf-8") as fh:
                    fh.write(
                        f"[{ts}] [{tag}] {email} | {totp_secret} -> {sec} "
                        f"| line={email}----{password}----{sec}\n"
                    )
                    fh.flush()
            except Exception:
                pass

        def _on_enrolled(sec: str) -> None:
            _append_hist("CANDIDATE", sec)
            store.append_log(acc["id"], f"候选新 2FA 已即时落盘备份: {sec}")

        def _on_activated(sec: str) -> None:
            try:
                store.update_totp_secret(acc["id"], sec, mark_rebound=True)
                persisted["saved"] = True
                store.append_log(acc["id"], f"✅ 新 2FA 已零延迟写入数据库: {sec}")
            except Exception as exc:
                store.append_log(acc["id"], f"保存新秘钥失败: {exc}", level="ERROR")
            _append_hist("CONFIRMED", sec)

        try:
            outcome = rebind_account(
                email=email,
                password=password,
                totp_secret=totp_secret,
                proxy=proxy,
                timeout=settings.get_int("REQUEST_TIMEOUT", 30, minimum=10, maximum=180),
                locale=settings.get("BROWSER_LOCALE", ""),
                user_agent=settings.get("FINGERPRINT_UA", ""),
                sentinel_sv=settings.get("SENTINEL_SV", DEFAULT_SENTINEL_SV),
                clear_chats=bool(data.get("clear_chats", True)),
                logout_all=bool(data.get("logout_all", True)),
                require_plus=bool(data.get("require_plus", False)),
                keep_session=bool(data.get("keep_session", False)),
                log=lambda m: store.append_log(acc["id"], m),
                on_enrolled=_on_enrolled,
                on_activated=_on_activated,
            )
        except Exception as exc:
            return jsonify({"ok": False, "email": email, "error": f"{type(exc).__name__}: {exc}"}), 500

        if outcome.new_secret and not persisted["saved"]:
            try:
                store.update_totp_secret(acc["id"], outcome.new_secret, mark_rebound=bool(outcome.rebind_ok))
                store.append_log(acc["id"], f"2FA 秘钥已更新为 {outcome.new_secret}（已同步原始素材）")
            except Exception as exc:
                store.append_log(acc["id"], f"保存新秘钥失败: {exc}", level="ERROR")
            _append_hist("CONFIRMED" if outcome.rebind_ok else "PENDING_ACTIVATION", outcome.new_secret)

        plan_info = outcome.plan or {}
        resolved_plan = str(plan_info.get("primary_plan") or plan_info.get("planType") or "").strip().lower()
        if not resolved_plan and plan_info.get("has_active_plus"):
            resolved_plan = "plus"
        active_until = str(plan_info.get("active_until") or "").strip()
        if resolved_plan or active_until:
            try:
                store.update_plan_info(acc["id"], plan_type=resolved_plan, plus_active_until=active_until)
            except Exception:
                pass

        did_logout_all = bool(
            outcome.logged_out_devices > 0
            or (bool(data.get("logout_all", True)) and not bool(data.get("keep_session", False)) and outcome.ok)
        )
        if did_logout_all:
            try:
                msg = (
                    "换绑 2FA 并全设备登出完成（旧 Session 已清理）"
                    if outcome.rebind_ok
                    else "全设备已登出（旧 Session 已清理）"
                )
                store.clear_session(acc["id"], message=msg)
            except Exception:
                pass
        elif outcome.session_payload:
            try:
                store.save_session(
                    acc["id"],
                    session_payload=outcome.session_payload,
                    session_token=outcome.session_token,
                    driver_used="protocol",
                    message="换绑 2FA 完成并已保存最新 Session" if outcome.rebind_ok else "已保存最新 Session",
                )
            except Exception:
                pass

        payload = outcome.as_dict()
        payload["line"] = f"{email}----{password}----{outcome.new_secret}" if outcome.new_secret else ""
        return jsonify(payload), (200 if outcome.ok else 502)

    @app.post("/api/v1/ops")
    def api_v1_ops():
        data = request.get_json(silent=True) or {}
        email = str(data.get("email") or "").strip()
        action = str(data.get("action") or "").strip().lower()
        if not email:
            return jsonify({"ok": False, "error": "缺少 email"}), 400
        acc = store.get_by_email(email, include_secrets=True)
        if not acc:
            return jsonify({"ok": False, "error": "账号不存在"}), 404
        try:
            client = _ops_client_for(acc)
        except OpsError as exc:
            return jsonify({"ok": False, "error": str(exc), "code": exc.code}), 400

        try:
            if action == "plan":
                plan = client.plan()
                resolved_plan = str(plan.get("primary_plan") or "").strip().lower()
                active_until = str(plan.get("active_until") or "").strip()
                if resolved_plan or active_until:
                    store.update_plan_info(acc["id"], plan_type=resolved_plan, plus_active_until=active_until)
                return jsonify({"ok": True, "email": email, "plan": plan})
            if action == "mfa_info":
                return jsonify({"ok": True, "email": email, "mfa_info": client.mfa_info()})
            if action == "sessions":
                info = client.sessions()
                devices = info.get("devices") or []
                return jsonify({"ok": True, "email": email, "devices": devices, "count": len(devices)})
            if action == "conversations":
                items = client.conversations(limit=int(data.get("limit") or 50))
                return jsonify({"ok": True, "email": email, "count": len(items), "items": items})
            if action == "clear_conversations":
                removed = clear_conversations(client)
                return jsonify({"ok": True, "email": email, "removed": removed})
            if action == "logout_all":
                count = logout_all_devices(client)
                store.clear_session(acc["id"], message=f"已登出 {count} 台设备（旧 Session 已清理）")
                return jsonify({"ok": True, "email": email, "devices": count})
            if action == "rebind_mfa":
                old_sec = str(acc.get("totp_secret") or "")
                result = rebind_totp(client)
                store.update_totp_secret(acc["id"], result.new_secret)
                store.append_log(acc["id"], f"2FA 秘钥已更新为 {result.new_secret}（已同步原始素材）")
                try:
                    hist_file = settings.data_dir / "2fa_change_history.log"
                    hist_file.parent.mkdir(parents=True, exist_ok=True)
                    ts = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime())
                    with hist_file.open("a", encoding="utf-8") as fh:
                        fh.write(
                            f"[{ts}] [CONFIRMED] {email} | {old_sec} -> {result.new_secret} "
                            f"| line={email}----{acc.get('password', '')}----{result.new_secret}\n"
                        )
                except Exception:
                    pass
                return jsonify(
                    {
                        "ok": True,
                        "email": email,
                        "old_factor_ids": result.old_factor_ids,
                        "new_totp_secret": result.new_secret,
                        "verified_via_mfa_info": result.verified_via_mfa_info,
                        "attempts": result.attempts,
                    }
                )
            return (
                jsonify(
                    {
                        "ok": False,
                        "error": "action 必须是 plan / mfa_info / sessions / conversations / "
                        "clear_conversations / logout_all / rebind_mfa",
                    }
                ),
                400,
            )
        except OpsError as exc:
            return jsonify({"ok": False, "email": email, "error": str(exc), "code": exc.code}), 502

    return app
