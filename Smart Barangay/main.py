
import os
import base64
import csv
import hashlib
import hmac
import io
import re
import secrets
import socket
import time
import uuid
from datetime import date, datetime, timedelta
from functools import wraps
from urllib.parse import urlencode
from urllib.request import urlopen
import json
import httpx
from xml.sax.saxutils import escape as xml_escape

from flask import Flask, jsonify, make_response, redirect, render_template, request, session, url_for
from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER, TA_JUSTIFY, TA_LEFT, TA_RIGHT
from reportlab.lib.pagesizes import A4, landscape
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import inch
from reportlab.platypus import Image as RLImage, Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle
from reportlab.graphics.barcode import qr as rl_qr
from reportlab.graphics.shapes import Drawing
from reportlab.graphics import renderPDF, renderSVG

from supabase_repository import (
    RepositoryConfigurationError,
    RepositoryConflictError,
    RepositoryRateLimitError,
    add_calendar_months,
    get_document_policy,
    supabase_repository,
)

from offline_sync_store import OfflineSyncStore
from time_utils import manila_now, manila_today


def _resolve_app_secret_key() -> str:
    explicit = str(os.getenv("FLASK_SECRET_KEY") or "").strip()
    if explicit:
        return explicit
    service_key = str(os.getenv("SUPABASE_SERVICE_ROLE_KEY") or "").strip()
    if service_key:
        return hmac.new(b"smartbarangay-session-secret-v1", service_key.encode("utf-8"), hashlib.sha256).hexdigest()
    return "change-this-development-secret"


app = Flask(__name__, static_folder="public/static", static_url_path="/static")
app.secret_key = _resolve_app_secret_key()
_is_https_env = bool(os.getenv("VERCEL")) or os.getenv("FLASK_SESSION_SECURE", "false").lower() == "true"
app.config.update(
    TEMPLATES_AUTO_RELOAD=True,
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=_is_https_env,
    PERMANENT_SESSION_LIFETIME=timedelta(hours=8),
    MAX_CONTENT_LENGTH=20 * 1024 * 1024,
)

@app.after_request
def add_security_and_cache_headers(response):
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "SAMEORIGIN")
    response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
    response.headers.setdefault("Permissions-Policy", "geolocation=(), microphone=(), camera=()")
    if response.content_type.startswith(("text/html", "text/css", "application/javascript")):
        response.headers["Cache-Control"] = "no-cache, no-store, must-revalidate"
        response.headers["Pragma"] = "no-cache"
        response.headers["Expires"] = "0"
    return response

ALL_RBAC_MODULES = [
    "Dashboard",
    "Residents",
    "Field Surveys",
    "Manage Officials",
    "Documents",
    "Concerns",
    "Announcements",
    "Weather & Alerts",
    "Reports",
    "Settings",
]
ALL_RBAC_MODULES_SET = set(ALL_RBAC_MODULES)
_BUNDLED_RBAC_ROLES_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "rbac_roles.json")
RBAC_ROLES_FILE = supabase_repository._local_path("rbac_roles.json")
_RBAC_ROLES_META_KEY = "rbac_roles_v1"
_RBAC_ROLES_CACHE: dict[str, object] = {"roles": None, "ts": 0.0, "persisted": False}
_RBAC_ROLES_CACHE_TTL = 5.0

DEFAULT_RBAC_ROLES = [
    {
        "id": "super-admin",
        "name": "Super Admin (Barangay Captain)",
        "description": "Full system control & registers Barangay Officials",
        "modules": list(ALL_RBAC_MODULES),
    },
    {
        "id": "admin",
        "name": "Barangay Secretary",
        "description": "Manage residents, documents, concerns & reports",
        "modules": ["Dashboard", "Residents", "Field Surveys", "Documents", "Reports", "Settings"],
    },
    {
        "id": "barangay-official",
        "name": "Barangay Officials",
        "description": "Officials registered by the Super Admin",
        "modules": ["Dashboard", "Residents", "Documents", "Concerns"],
    },
]

ROLE_ACCESS = {
    "super_admin": set(ALL_RBAC_MODULES),
    "admin": {"Dashboard", "Residents", "Field Surveys", "Documents", "Reports", "Settings"},
    "barangay_official": {"Dashboard", "Residents", "Documents", "Concerns"},
    "official": {"Dashboard", "Residents", "Documents", "Concerns"},
}


def _normalize_rbac_roles(raw_roles) -> list[dict]:
    if not isinstance(raw_roles, list) or not raw_roles:
        return [dict(r, modules=list(r["modules"])) for r in DEFAULT_RBAC_ROLES]
    normalized: list[dict] = []
    seen_ids: set[str] = set()
    for idx, item in enumerate(raw_roles):
        if not isinstance(item, dict):
            continue
        rid = str(item.get("id") or f"role-{idx + 1}").strip()
        if not rid or rid in seen_ids:
            continue
        seen_ids.add(rid)
        name = str(item.get("name") or "Custom Role").strip()[:80] or "Custom Role"
        desc = str(item.get("description") or "").strip()[:200]
        if rid == "super-admin":
            mods = list(ALL_RBAC_MODULES)
        else:
            raw_mods = item.get("modules") if isinstance(item.get("modules"), list) else []
            mods = [m for m in ALL_RBAC_MODULES if m in set(str(x).strip() for x in raw_mods)]
        entry: dict[str, object] = {"id": rid, "name": name, "description": desc, "modules": mods}
        official_id = str(item.get("official_id") or "").strip()[:120]
        official_email = str(item.get("official_email") or "").strip().lower()[:180]
        official_position = str(item.get("official_position") or "").strip()[:120]
        if official_id:
            entry["official_id"] = official_id
        if official_email:
            entry["official_email"] = official_email
        if official_position:
            entry["official_position"] = official_position
        normalized.append(entry)
    if "super-admin" not in seen_ids:
        normalized.insert(0, dict(DEFAULT_RBAC_ROLES[0], modules=list(ALL_RBAC_MODULES)))
    return normalized


def _write_local_rbac_file(cleaned: list[dict]) -> bool:
    try:
        target = supabase_repository._local_path("rbac_roles.json")
        tmp_path = f"{target}.tmp"
        with open(tmp_path, "w", encoding="utf-8") as fh:
            json.dump(cleaned, fh, indent=2, ensure_ascii=False)
        os.replace(tmp_path, target)
        return True
    except OSError:
        app.logger.warning("Could not write local rbac_roles.json (read-only filesystem)")
        return False


def load_rbac_roles(force_refresh: bool = False) -> list[dict]:
    import time

    now_ts = time.time()
    cached_roles = _RBAC_ROLES_CACHE.get("roles")
    if (
        not force_refresh
        and isinstance(cached_roles, list)
        and (now_ts - float(_RBAC_ROLES_CACHE.get("ts") or 0.0)) < _RBAC_ROLES_CACHE_TTL
    ):
        return [dict(r, modules=list(r["modules"])) for r in cached_roles]

    # 1. Primary source: Supabase Cloud Storage (persistent across Vercel cold starts & all users)
    try:
        cloud_raw = supabase_repository.load_cloud_json("rbac_roles.json")
        if isinstance(cloud_raw, list) and cloud_raw:
            cleaned = _normalize_rbac_roles(cloud_raw)
            _RBAC_ROLES_CACHE.update({"roles": cleaned, "ts": now_ts, "persisted": True})
            try:
                supabase_repository.offline_store.set_meta(_RBAC_ROLES_META_KEY, json.dumps(cleaned, ensure_ascii=False))
            except Exception:
                pass
            _write_local_rbac_file(cleaned)
            return [dict(r, modules=list(r["modules"])) for r in cleaned]
    except Exception:
        app.logger.exception("Could not load rbac_roles.json from cloud storage")

    # 2. Secondary source: SQLite offline meta store (writable on local and /tmp on Vercel)
    try:
        raw_meta = supabase_repository.offline_store.get_meta(_RBAC_ROLES_META_KEY)
        if raw_meta:
            parsed = json.loads(raw_meta)
            if isinstance(parsed, list) and parsed:
                cleaned = _normalize_rbac_roles(parsed)
                _RBAC_ROLES_CACHE.update({"roles": cleaned, "ts": now_ts, "persisted": True})
                return [dict(r, modules=list(r["modules"])) for r in cleaned]
    except Exception:
        pass

    # 3. Tertiary source: Writable local file (or bundled rbac_roles.json on first boot)
    for path, is_persisted in (
        (supabase_repository._local_path("rbac_roles.json"), not bool(os.getenv("VERCEL"))),
        (_BUNDLED_RBAC_ROLES_FILE, False),
    ):
        if path and os.path.exists(path):
            try:
                with open(path, "r", encoding="utf-8") as fh:
                    cleaned = _normalize_rbac_roles(json.load(fh))
                _RBAC_ROLES_CACHE.update({"roles": cleaned, "ts": now_ts, "persisted": is_persisted})
                return [dict(r, modules=list(r["modules"])) for r in cleaned]
            except Exception:
                app.logger.exception("Could not read %s; trying next fallback", path)

    defaults = [dict(r, modules=list(r["modules"])) for r in DEFAULT_RBAC_ROLES]
    _RBAC_ROLES_CACHE.update({"roles": defaults, "ts": now_ts, "persisted": False})
    return [dict(r, modules=list(r["modules"])) for r in defaults]


def save_rbac_roles(raw_roles) -> tuple[list[dict], bool]:
    import time

    cleaned = _normalize_rbac_roles(raw_roles)
    cloud_saved = False
    try:
        cloud_saved = supabase_repository.save_cloud_json("rbac_roles.json", cleaned)
    except Exception:
        app.logger.exception("Could not persist rbac_roles.json to cloud storage")

    local_saved = _write_local_rbac_file(cleaned)
    try:
        supabase_repository.offline_store.set_meta(_RBAC_ROLES_META_KEY, json.dumps(cleaned, ensure_ascii=False))
    except Exception:
        pass

    _RBAC_ROLES_CACHE.update({"roles": cleaned, "ts": time.time(), "persisted": bool(cloud_saved or local_saved)})
    return [dict(r, modules=list(r["modules"])) for r in cleaned], cloud_saved


def resolve_user_rbac(user: dict | None, force_refresh: bool = False) -> tuple[set[str], dict | None]:
    if not user:
        return set(), None
    roles = load_rbac_roles(force_refresh=force_refresh)
    by_id = {r["id"]: r for r in roles}
    raw_role = str(user.get("role") or "").strip().lower()
    pos = str(user.get("position") or "").strip().lower()
    dept = str(user.get("department") or "").strip().lower()

    if raw_role == "super_admin":
        sa = by_id.get("super-admin") or DEFAULT_RBAC_ROLES[0]
        return set(ALL_RBAC_MODULES), sa

    # 0. Highest priority: Direct per-official RBAC role assigned to this registered official
    uid = str(user.get("id") or "").strip()
    uemail = str(user.get("email") or "").strip().lower()
    uname = str(user.get("full_name") or "").strip().lower()
    built_in_ids = {"super-admin", "admin", "barangay-official"}
    for r in roles:
        if r["id"] in built_in_ids:
            continue
        r_oid = str(r.get("official_id") or "").strip()
        r_oemail = str(r.get("official_email") or "").strip().lower()
        rname = str(r.get("name") or "").strip().lower()
        if (uid and r_oid and uid == r_oid) or (uemail and r_oemail and uemail == r_oemail):
            return set(r.get("modules") or []), r
        if uname and rname and uname == rname and (r_oid or r_oemail):
            return set(r.get("modules") or []), r

    # 1. Check custom position/department roles added by Super Admin
    for r in roles:
        if r["id"] in built_in_ids or r.get("official_id") or r.get("official_email"):
            continue
        rname = str(r.get("name") or "").strip().lower()
        if not rname:
            continue
        if pos and (rname == pos or (len(rname) >= 4 and rname in pos) or (len(pos) >= 4 and pos in rname)):
            return set(r.get("modules") or []), r
        if dept and rname == dept:
            return set(r.get("modules") or []), r

    # 2. Barangay Secretary / Admin role
    if raw_role == "admin" or "secretary" in pos:
        sec_role = by_id.get("admin") or next((r for r in roles if "secretary" in r["name"].lower()), None)
        if sec_role:
            return set(sec_role.get("modules") or []), sec_role
        return set(ROLE_ACCESS.get("admin", set())), None

    # 3. Authorized Barangay Officials role
    if raw_role in {"barangay_official", "official"}:
        off_role = by_id.get("barangay-official") or next((r for r in roles if "official" in r["name"].lower()), None)
        if off_role:
            return set(off_role.get("modules") or []), off_role
        return set(ROLE_ACCESS.get("barangay_official", set())), None

    return set(ROLE_ACCESS.get(raw_role, set())), None
DEPARTMENT_CATEGORIES = {
    "Health & Sanitation": {"Health & Sanitation"},
    "Peace & Order": {"Peace & Order"},
    "Infrastructure": {"Infrastructure"},
    "Social Services": {"Social Services"},
    "DRRMC": {"Weather & Alerts"},
}
DOCUMENT_TYPES = {"Barangay Clearance", "Certificate of Residency", "Certificate of Indigency", "Business Clearance"}
DOCUMENT_STATUSES = {"Pending", "In Progress", "Processing", "Approved", "Rejected", "Resolved"}
CONCERN_STATUSES = {"Pending", "Open", "In Progress", "Escalated", "Resolved"}
CONCERN_PRIORITIES = {"Low", "Medium", "High", "Critical"}
ANNOUNCEMENT_CATEGORIES = {"General", "Assembly", "Health", "Emergency", "Livelihood", "Social Services"}
ALERT_SEVERITIES = {"Open", "Advisory", "Warning", "Critical", "Escalated", "Resolved"}
CIVIL_STATUSES = {"Single", "Live-in", "Married", "Widowed", "Widow/Widower", "Separated", "Divorced"}


def server_data_unavailable():
    return jsonify(
        {
            "error": "Server-side Supabase access is not configured. Set SUPABASE_SERVICE_ROLE_KEY.",
            "configured": supabase_repository.configured,
            "configuration": supabase_repository.configuration,
        }
    ), 503


def current_department_categories(user: dict | None) -> set[str] | None:
    return None


_SESSION_TIMEOUT_CACHE: dict[str, object] = {"enabled": True, "minutes": 15, "ts": 0.0}
_SESSION_TIMEOUT_CACHE_TTL = 15.0
_BACKGROUND_POLL_PATHS = {"/api/sync/status", "/health"}


def _get_session_timeout_policy(force_refresh: bool = False) -> dict:
    now_ts = time.time()
    if not force_refresh and (now_ts - float(_SESSION_TIMEOUT_CACHE.get("ts") or 0.0)) < _SESSION_TIMEOUT_CACHE_TTL:
        return {
            "enabled": bool(_SESSION_TIMEOUT_CACHE.get("enabled", True)),
            "minutes": int(_SESSION_TIMEOUT_CACHE.get("minutes", 15)),
        }
    try:
        cfg = get_barangay_settings()
        enabled = bool(cfg.get("auto_session_timeout", True))
        try:
            minutes = max(1, min(120, int(cfg.get("session_timeout_minutes", 15))))
        except (TypeError, ValueError):
            minutes = 15
        _SESSION_TIMEOUT_CACHE.update({"enabled": enabled, "minutes": minutes, "ts": now_ts})
        return {"enabled": enabled, "minutes": minutes}
    except Exception:
        return {
            "enabled": bool(_SESSION_TIMEOUT_CACHE.get("enabled", True)),
            "minutes": int(_SESSION_TIMEOUT_CACHE.get("minutes", 15)),
        }


def current_user() -> dict | None:
    user = session.get("user")
    if not user:
        return None
    raw_role = str(user.get("role") or "").strip().lower()
    pos = str(user.get("position") or "").strip().lower()
    if raw_role == "official":
        user = {**user, "role": "barangay_official"}
        session["user"] = user
    elif raw_role == "admin" and "secretary" not in pos:
        user = {**user, "role": "super_admin"}
        session["user"] = user
    if user.get("role") != "super_admin" and supabase_repository.is_official_archived(user.get("id"), user.get("email")):
        session.clear()
        return None

    # Server-side Auto Session Timeout enforcement
    try:
        policy = _get_session_timeout_policy()
        now_ts = int(time.time())
        if policy.get("enabled"):
            last_act = session.get("last_activity")
            max_idle_sec = int(policy.get("minutes", 15)) * 60
            if last_act is not None and (now_ts - int(last_act)) > max_idle_sec:
                actor_snapshot = dict(user)
                session.clear()
                session["_timed_out"] = True
                try:
                    record_audit_log(
                        "SESSION_TIMEOUT_LOGOUT",
                        "Security",
                        f"Automatically signed out inactive session for {actor_snapshot.get('full_name') or actor_snapshot.get('email')} after {policy.get('minutes', 15)} min inactivity.",
                        severity="info",
                        actor=actor_snapshot,
                    )
                except Exception:
                    pass
                return None
        is_bg_poll = (
            request.headers.get("X-Background-Poll") == "1"
            or request.path in _BACKGROUND_POLL_PATHS
        )
        if not is_bg_poll:
            prev_act = session.get("last_activity")
            if prev_act is None or (now_ts - int(prev_act)) >= 20:
                session["last_activity"] = now_ts
                session.modified = True
    except RuntimeError:
        pass
    return user


def login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if not current_user():
            timed_out = bool(session.pop("_timed_out", False))
            if request.path.startswith("/api/"):
                return jsonify({
                    "error": "Your session expired due to inactivity. Please sign in again." if timed_out else "Authentication required",
                    "session_timeout": timed_out,
                }), 401
            if timed_out:
                return redirect(url_for("login", reason="timeout"))
            return redirect(url_for("login"))
        return view(*args, **kwargs)
    return wrapped


def roles_required(*roles):
    allowed = set(roles)
    if "admin" in allowed:
        allowed.add("super_admin")

    def decorator(view):
        @wraps(view)
        def wrapped(*args, **kwargs):
            user = current_user()
            if not user:
                return jsonify({"error": "Authentication required"}), 401
            if user.get("role") not in allowed:
                return jsonify({"error": "You do not have permission for this action"}), 403
            return view(*args, **kwargs)
        return wrapped
    return decorator


def module_required(module_name: str):
    def decorator(view):
        @wraps(view)
        def wrapped(*args, **kwargs):
            user = current_user()
            if not user:
                return jsonify({"error": "Authentication required"}), 401
            allowed_modules, _ = resolve_user_rbac(user)
            if module_name not in allowed_modules:
                return jsonify({"error": f"Your role does not have permission to access {module_name}."}), 403
            return view(*args, **kwargs)
        return wrapped
    return decorator


@app.get("/health")
def health():
    ready = supabase_repository.server_configured
    return jsonify(
        {
            "status": "ok" if ready else "degraded",
            "service": "smartbarangay",
            "supabase": supabase_repository.configuration,
        }
    ), 200 if ready else 503


@app.get("/sw.js")
def service_worker():
    sw_path = os.path.join(app.static_folder or "public/static", "sw.js")
    if not os.path.exists(sw_path):
        return "", 404
    with open(sw_path, "r", encoding="utf-8") as f:
        content = f.read()
    resp = make_response(content)
    resp.headers["Content-Type"] = "application/javascript; charset=utf-8"
    resp.headers["Service-Worker-Allowed"] = "/"
    resp.headers["Cache-Control"] = "no-cache"
    return resp


@app.get("/api/sync/status")
@login_required
def sync_status():
    probe = str(request.args.get("probe", "0")).strip().lower() in ("1", "true", "yes")
    return jsonify({"data": supabase_repository.get_sync_status(probe=probe)})


@app.post("/api/sync/run")
@login_required
def sync_run():
    result = supabase_repository.sync_now()
    return jsonify({"data": result})


# ============================================================================
# Real Audit Trail, Login Attempt Lockout & Suspicious Activity Alerts (#7 & #10)
# ============================================================================
import threading

MAX_LOGIN_ATTEMPTS = 5
LOCKOUT_MINUTES = 15
_LOGIN_ATTEMPTS_LOCK = threading.RLock()
_LOGIN_META_KEY = "security_login_attempts_v1"
_LOGIN_ATTEMPTS_CLOUD_FILE = "login_lockouts.json"


def _get_client_ip() -> str:
    try:
        fwd = str(request.headers.get("X-Forwarded-For") or "").strip()
        if fwd:
            return fwd.split(",")[0].strip()[:64]
        return str(request.remote_addr or "unknown")[:64]
    except Exception:
        return "unknown"


def _get_user_agent() -> str:
    try:
        return str(request.headers.get("User-Agent") or "")[:240]
    except Exception:
        return ""


def _load_login_attempts() -> dict:
    try:
        cloud_store = supabase_repository.load_cloud_json(_LOGIN_ATTEMPTS_CLOUD_FILE)
        if isinstance(cloud_store, dict):
            try:
                supabase_repository.offline_store.set_meta(_LOGIN_META_KEY, json.dumps(cloud_store))
            except Exception:
                pass
            return cloud_store
    except Exception:
        pass
    try:
        raw = supabase_repository.offline_store.get_meta(_LOGIN_META_KEY)
        if raw:
            parsed = json.loads(raw)
            if isinstance(parsed, dict):
                return parsed
    except Exception:
        pass
    return {}


def _save_login_attempts(store: dict) -> None:
    try:
        supabase_repository.offline_store.set_meta(_LOGIN_META_KEY, json.dumps(store))
    except Exception:
        pass
    try:
        supabase_repository.save_cloud_json(_LOGIN_ATTEMPTS_CLOUD_FILE, store)
    except Exception:
        pass


def _check_login_lockout(email: str) -> tuple[bool, int]:
    key = str(email or "").strip().lower()
    if not key:
        return False, 0
    now_dt = manila_now()
    with _LOGIN_ATTEMPTS_LOCK:
        store = _load_login_attempts()
        rec = store.get(key)
        if not isinstance(rec, dict):
            return False, 0
        locked_until_raw = rec.get("locked_until")
        if not locked_until_raw:
            return False, 0
        try:
            locked_dt = datetime.fromisoformat(str(locked_until_raw))
            if locked_dt.tzinfo is None:
                locked_dt = locked_dt.replace(tzinfo=now_dt.tzinfo)
            if locked_dt > now_dt:
                rem_sec = max(1, int((locked_dt - now_dt).total_seconds()))
                rem_min = max(1, (rem_sec + 59) // 60)
                return True, rem_min
            # Lockout expired -> reset
            store.pop(key, None)
            _save_login_attempts(store)
        except Exception:
            pass
    return False, 0


def _clear_login_attempts(email: str) -> None:
    key = str(email or "").strip().lower()
    if not key:
        return
    with _LOGIN_ATTEMPTS_LOCK:
        store = _load_login_attempts()
        if key in store:
            store.pop(key, None)
            _save_login_attempts(store)


def _record_failed_login(email: str, ip_addr: str) -> tuple[int, bool]:
    key = str(email or "").strip().lower()
    if not key:
        return 0, False
    now_dt = manila_now()
    with _LOGIN_ATTEMPTS_LOCK:
        store = _load_login_attempts()
        rec = store.get(key) if isinstance(store.get(key), dict) else {}
        count = int(rec.get("count") or 0) + 1
        locked = count >= MAX_LOGIN_ATTEMPTS
        locked_until = (now_dt + timedelta(minutes=LOCKOUT_MINUTES)).isoformat() if locked else None
        store[key] = {
            "count": count,
            "locked_until": locked_until,
            "last_ip": ip_addr,
            "last_attempt": now_dt.isoformat(),
        }
        _save_login_attempts(store)
        return count, locked


def _list_active_lockouts() -> list[dict]:
    now_dt = manila_now()
    active: list[dict] = []
    with _LOGIN_ATTEMPTS_LOCK:
        store = _load_login_attempts()
        changed = False
        for email_key, rec in list(store.items()):
            if not isinstance(rec, dict) or not rec.get("locked_until"):
                continue
            try:
                locked_dt = datetime.fromisoformat(str(rec["locked_until"]))
                if locked_dt.tzinfo is None:
                    locked_dt = locked_dt.replace(tzinfo=now_dt.tzinfo)
                if locked_dt > now_dt:
                    rem_min = max(1, (int((locked_dt - now_dt).total_seconds()) + 59) // 60)
                    active.append({
                        "email": email_key,
                        "attempts": int(rec.get("count") or MAX_LOGIN_ATTEMPTS),
                        "last_ip": rec.get("last_ip") or "unknown",
                        "locked_until": rec["locked_until"],
                        "remaining_minutes": rem_min,
                    })
                else:
                    store.pop(email_key, None)
                    changed = True
            except Exception:
                continue
        if changed:
            _save_login_attempts(store)
    return active


def record_audit_log(
    action: str,
    module: str,
    details: str,
    severity: str = "info",
    actor: dict | None = None,
) -> dict | None:
    try:
        u = actor if actor is not None else (current_user() or {})
        sev = severity if severity in ("info", "warning", "critical") else "info"
        entry = {
            "actor_id": str(u.get("id") or "") or None,
            "actor_email": str(u.get("email") or "").strip().lower() or None,
            "actor_name": str(u.get("full_name") or u.get("email") or "System").strip(),
            "actor_role": str(u.get("role") or "system").strip(),
            "action": str(action).strip()[:80],
            "module": str(module).strip()[:60],
            "severity": sev,
            "details": str(details).strip()[:600],
            "ip_address": _get_client_ip(),
            "user_agent": _get_user_agent(),
            "created_at": manila_now().isoformat(),
        }
        return supabase_repository.insert_row("audit_logs", entry)
    except Exception:
        return None


def _send_security_alert_email_async(subject: str, body: str) -> None:
    admin_email = (os.getenv("SECURITY_ALERT_EMAIL") or os.getenv("SMTP_EMAIL") or "").strip()
    if not admin_email:
        return

    def _worker():
        try:
            _send_gmail_notification(admin_email, subject, body, resident_name="Barangay Administrator")
        except Exception:
            pass

    threading.Thread(target=_worker, daemon=True).start()


# ============================================================================
# MFA (Email OTP), Real Email Verification & Strong Password Validation
# ============================================================================
MFA_LOGIN_OTP_TTL_SECONDS = 300       # 5 minutes
MFA_REGISTER_OTP_TTL_SECONDS = 600    # 10 minutes
MFA_OTP_MAX_ATTEMPTS = 5
MFA_RESEND_COOLDOWN_SECONDS = 30

_EMAIL_SYNTAX_RE = re.compile(
    r"^[a-zA-Z0-9.!#$%&'*+/=?^_`{|}~-]+@"
    r"[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?"
    r"(?:\.[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)+$"
)
_BLOCKED_EMAIL_DOMAINS = {
    "example.com", "example.org", "example.net", "test.com", "fake.com",
    "invalid", "invalid.com", "localhost", "localhost.localdomain",
    "mailinator.com", "guerrillamail.com", "guerrillamail.org", "guerrillamail.net",
    "tempmail.com", "temp-mail.org", "temp-mail.io", "10minutemail.com", "10minutemail.net",
    "yopmail.com", "yopmail.fr", "yopmail.net", "sharklasers.com", "throwawaymail.com",
    "trashmail.com", "trashmail.net", "getnada.com", "dispostable.com", "maildrop.cc",
    "fakeinbox.com", "mohmal.com", "emailondeck.com", "burnermail.io", "mailnesia.com",
    "mintemail.com", "spamgourmet.com", "getairmail.com", "mytemp.email",
}
_TYPO_EMAIL_DOMAINS = {
    "gmal.com": "gmail.com",
    "gmial.com": "gmail.com",
    "gamil.com": "gmail.com",
    "gnail.com": "gmail.com",
    "gmaill.com": "gmail.com",
    "gmail.con": "gmail.com",
    "gmail.cm": "gmail.com",
    "gmail.co": "gmail.com",
    "yahooo.com": "yahoo.com",
    "yaho.com": "yahoo.com",
    "yahoo.con": "yahoo.com",
    "outlok.com": "outlook.com",
    "hotmial.com": "hotmail.com",
}


def _validate_strong_password(raw_password: str) -> str | None:
    pw = str(raw_password or "")
    if (
        len(pw) < 8
        or not re.search(r"[A-Z]", pw)
        or not re.search(r"[a-z]", pw)
        or not re.search(r"[0-9]", pw)
        or not re.search(r"[^A-Za-z0-9]", pw)
    ):
        return "Password must be at least 8 characters and include uppercase, lowercase, number, and special character."
    return None


def _validate_real_email(raw_email: str) -> tuple[bool, str]:
    email = str(raw_email or "").strip().lower()
    if not email or len(email) > 254 or ".." in email:
        return False, "Please enter a valid email address."
    if not _EMAIL_SYNTAX_RE.match(email):
        return False, "Invalid email address format. Please enter a real email address."
    local_part, _, domain = email.partition("@")
    if not local_part or local_part.startswith(".") or local_part.endswith("."):
        return False, "Invalid email address format. Please enter a real email address."
    if domain in _TYPO_EMAIL_DOMAINS:
        return False, f"Invalid email domain '{domain}'. Did you mean '@{_TYPO_EMAIL_DOMAINS[domain]}'?"
    if domain in _BLOCKED_EMAIL_DOMAINS or domain.endswith((".local", ".localhost", ".invalid", ".test", ".example")):
        return False, "Disposable or fake email domains are not allowed. Please use a real, active email address."

    # Verify the email domain actually exists and can receive mail (DNS MX / A via DoH with socket fallback)
    try:
        resp = httpx.get(
            "https://dns.google/resolve",
            params={"name": domain, "type": "MX"},
            timeout=3.5,
        )
        if resp.status_code == 200:
            data = resp.json()
            dns_status = int(data.get("Status") or 0)
            answers = data.get("Answer") or []
            if dns_status == 3:
                return False, f"The email domain '{domain}' does not exist. Please enter a real, active email address."
            if dns_status == 0 and any(a.get("data") for a in answers):
                return True, ""
            # Fallback to A record check if MX is empty
            a_resp = httpx.get(
                "https://dns.google/resolve",
                params={"name": domain, "type": "A"},
                timeout=3.0,
            )
            if a_resp.status_code == 200:
                a_data = a_resp.json()
                if int(a_data.get("Status") or 0) == 0 and (a_data.get("Answer") or []):
                    return True, ""
                return False, f"The email domain '{domain}' cannot receive emails. Please enter a real, active email address."
    except Exception:
        # Offline / DoH unreachable fallback: check system DNS resolver
        try:
            socket.getaddrinfo(domain, None)
        except socket.gaierror:
            return False, f"The email domain '{domain}' could not be verified. Please enter a real, active email address."
        except Exception:
            pass

    return True, ""


def _generate_otp_code() -> str:
    return f"{secrets.randbelow(900000) + 100000:06d}"


def _hash_otp(nonce: str, email: str, otp_code: str, purpose: str) -> str:
    key = str(app.secret_key or "smartbarangay").encode("utf-8")
    msg = f"{purpose}:{nonce}:{email.strip().lower()}:{otp_code.strip()}".encode("utf-8")
    return hmac.new(key, msg, hashlib.sha256).hexdigest()


def _mask_email(email: str) -> str:
    clean = str(email or "").strip()
    local, sep, domain = clean.partition("@")
    if not sep:
        return clean
    if len(local) <= 2:
        masked_local = local[:1] + "***"
    else:
        masked_local = local[:2] + ("*" * min(6, max(3, len(local) - 3))) + local[-1:]
    return f"{masked_local}@{domain}"


def _compact_session_user(user: dict) -> dict:
    """Keep session cookie well under 4KB (trim huge base64 avatars while in pending MFA)."""
    compact = {
        "id": user.get("id"),
        "email": user.get("email"),
        "role": user.get("role"),
        "full_name": user.get("full_name", ""),
        "department": user.get("department"),
        "position": user.get("position"),
        "phone": user.get("phone"),
    }
    avatar = user.get("avatar_url")
    if avatar and len(str(avatar)) <= 500:
        compact["avatar_url"] = avatar
    return compact


def _send_login_otp_email(email: str, full_name: str, otp_code: str, ip_addr: str) -> dict:
    brgy_cfg = get_barangay_settings()
    brgy_name = str(brgy_cfg.get("barangay_name") or DEFAULT_BARANGAY_SETTINGS["barangay_name"])
    brgy_city = str(brgy_cfg.get("municipality") or DEFAULT_BARANGAY_SETTINGS["municipality"])
    now_str = manila_now().strftime("%B %d, %Y %I:%M %p PHT")
    subject = f"[SmartBarangay] Your Login Verification Code: {otp_code}"
    body = (
        f"Hello {full_name or 'Barangay Official'},\n\n"
        f"A sign-in attempt was made to your SmartBarangay Officials Portal account ({email}).\n\n"
        f"YOUR ONE-TIME VERIFICATION CODE (OTP):\n"
        f"    {otp_code}\n\n"
        f"• Valid for: 5 minutes\n"
        f"• Time: {now_str}\n\n"
        f"Enter this 6-digit code on the login page to complete your sign-in.\n"
        f"If you did not attempt to log in, DO NOT share this code and change your password immediately.\n\n"
        f"SmartBarangay Security Team\n"
        f"{brgy_name}, {brgy_city}"
    )
    return _send_gmail_notification(email, subject, body, resident_name=full_name or "Barangay Official")


def _send_registration_otp_email(email: str, full_name: str, position: str, otp_code: str) -> dict:
    brgy_cfg = get_barangay_settings()
    brgy_name = str(brgy_cfg.get("barangay_name") or DEFAULT_BARANGAY_SETTINGS["barangay_name"])
    brgy_city = str(brgy_cfg.get("municipality") or DEFAULT_BARANGAY_SETTINGS["municipality"])
    now_str = manila_now().strftime("%B %d, %Y %I:%M %p PHT")
    subject = f"[SmartBarangay] Verify Your Email Address — Code: {otp_code}"
    body = (
        f"Hello {full_name or 'Barangay Official'},\n\n"
        f"You are being registered as a Barangay Official ({position or 'Barangay Official'}) on the SmartBarangay Portal for {brgy_name}, {brgy_city}.\n\n"
        f"EMAIL VERIFICATION CODE (OTP):\n"
        f"    {otp_code}\n\n"
        f"• Registered Email: {email}\n"
        f"• Valid for: 10 minutes\n"
        f"• Requested At: {now_str}\n\n"
        f"Please provide this 6-digit code to the Barangay Administrator to verify that this is a real, active email address and activate your official account.\n\n"
        f"SmartBarangay Security Team\n"
        f"{brgy_name}, {brgy_city}"
    )
    return _send_gmail_notification(email, subject, body, resident_name=full_name or "Barangay Official")


@app.get("/login")
def login():
    if current_user():
        return redirect(url_for("home"))
    return render_template("login.html")


@app.post("/api/login")
def login_api():
    payload = request.get_json(silent=True) or request.form
    email = str(payload.get("email", "")).strip().lower()
    password = str(payload.get("password", ""))
    if not email or not password:
        return jsonify({"error": "Email and password are required"}), 400

    ip_addr = _get_client_ip()
    is_locked, rem_min = _check_login_lockout(email)
    if is_locked:
        record_audit_log(
            "LOGIN_BLOCKED_LOCKOUT",
            "Security",
            f"Blocked login attempt for locked account {email} from IP {ip_addr} ({rem_min} min remaining).",
            severity="warning",
            actor={"email": email, "full_name": email, "role": "guest"},
        )
        return jsonify({
            "error": f"Account temporarily locked due to too many failed login attempts. Please try again in {rem_min} minute(s) or contact the Barangay Captain.",
            "locked": True,
            "remaining_minutes": rem_min,
        }), 429

    try:
        user = supabase_repository.sign_in(email, password)
        if user.get("role") not in {"super_admin", "admin", "barangay_official"}:
            record_audit_log(
                "LOGIN_DENIED_ROLE",
                "Auth",
                f"Resident/unauthorized role login blocked on web portal for {email} from IP {ip_addr}.",
                severity="warning",
                actor=user,
            )
            return jsonify({
                "error": "This web portal is for authorized Barangay Officials only. Residents should use the SmartBarangay Mobile App."
            }), 403
        if user.get("role") != "super_admin" and supabase_repository.is_official_archived(user.get("id"), user.get("email")):
            record_audit_log(
                "LOGIN_DENIED_ARCHIVED",
                "Security",
                f"Deactivated official account {email} attempted to sign in from IP {ip_addr}.",
                severity="warning",
                actor=user,
            )
            return jsonify({
                "error": "This official account has been deactivated because you are no longer serving as a barangay official. Please contact the Barangay Captain for assistance."
            }), 403

        target_email = str(user.get("email") or email).strip().lower()
        otp_code = _generate_otp_code()
        email_result = _send_login_otp_email(
            target_email,
            str(user.get("full_name") or target_email),
            otp_code,
            ip_addr,
        )
        if not email_result.get("smtp_delivered"):
            smtp_err = email_result.get("smtp_error") or "Email OTP service (SMTP) is not configured or unavailable."
            record_audit_log(
                "LOGIN_OTP_DELIVERY_FAILED",
                "Security",
                f"Could not deliver login OTP to {target_email}: {smtp_err}",
                severity="warning",
                actor=user,
            )
            return jsonify({
                "error": f"Unable to send login OTP to your registered email ({_mask_email(target_email)}): {smtp_err}"
            }), 503

        now_ts = int(time.time())
        nonce = secrets.token_hex(16)
        session.pop("user", None)
        session["pending_mfa"] = {
            "nonce": nonce,
            "email": target_email,
            "otp_hash": _hash_otp(nonce, target_email, otp_code, "login"),
            "expires_at": now_ts + MFA_LOGIN_OTP_TTL_SECONDS,
            "last_sent_at": now_ts,
            "attempts": 0,
            "user": _compact_session_user(user),
        }
        session.modified = True
        record_audit_log(
            "LOGIN_OTP_SENT",
            "Auth",
            f"Password verified for {user.get('full_name') or target_email}; 6-digit MFA OTP sent to {target_email} from IP {ip_addr}.",
            severity="info",
            actor=user,
        )
        return jsonify({
            "mfa_required": True,
            "masked_email": _mask_email(target_email),
            "expires_in": MFA_LOGIN_OTP_TTL_SECONDS,
            "resend_cooldown": MFA_RESEND_COOLDOWN_SECONDS,
            "message": f"A 6-digit verification code was sent to {_mask_email(target_email)}.",
        })
    except RepositoryConfigurationError as error:
        return jsonify({"error": str(error), "configured": False}), 503
    except ValueError as error:
        msg = str(error)
        if "offline" in msg.lower():
            return jsonify({"error": msg}), 503
        attempts, just_locked = _record_failed_login(email, ip_addr)
        if just_locked:
            record_audit_log(
                "ACCOUNT_LOCKED",
                "Security",
                f"Suspicious activity: {email} locked for {LOCKOUT_MINUTES} minutes after {attempts} consecutive failed login attempts from IP {ip_addr}.",
                severity="critical",
                actor={"email": email, "full_name": email, "role": "guest"},
            )
            _send_security_alert_email_async(
                f"[SmartBarangay Security Alert] Account Locked: {email}",
                (
                    f"SECURITY ALERT — SUSPICIOUS LOGIN ACTIVITY DETECTED\n\n"
                    f"• Target Account: {email}\n"
                    f"• Failed Attempts: {attempts} consecutive failures\n"
                    f"• Action Taken: Account temporarily locked for {LOCKOUT_MINUTES} minutes\n"
                    f"• Time: {manila_now().strftime('%B %d, %Y %I:%M %p PHT')}\n\n"
                    f"Review Settings -> Security & Access -> Audit Logs to investigate or manually unlock the account."
                ),
            )
            return jsonify({
                "error": f"Account temporarily locked for {LOCKOUT_MINUTES} minutes after {MAX_LOGIN_ATTEMPTS} failed login attempts. Administrators have been alerted.",
                "locked": True,
                "remaining_minutes": LOCKOUT_MINUTES,
            }), 429
        remaining = max(0, MAX_LOGIN_ATTEMPTS - attempts)
        record_audit_log(
            "LOGIN_FAILED",
            "Security",
            f"Failed login attempt #{attempts} for {email} from IP {ip_addr} ({remaining} attempt(s) remaining).",
            severity="warning",
            actor={"email": email, "full_name": email, "role": "guest"},
        )
        return jsonify({"error": f"Invalid email or password ({remaining} attempt(s) remaining before lockout)"}), 401
    except Exception:
        app.logger.exception("Login failed")
        attempts, just_locked = _record_failed_login(email, ip_addr)
        if just_locked:
            record_audit_log(
                "ACCOUNT_LOCKED",
                "Security",
                f"Suspicious activity: {email} locked for {LOCKOUT_MINUTES} minutes after {attempts} failed login attempts from IP {ip_addr}.",
                severity="critical",
                actor={"email": email, "full_name": email, "role": "guest"},
            )
            _send_security_alert_email_async(
                f"[SmartBarangay Security Alert] Account Locked: {email}",
                f"Account {email} was locked for {LOCKOUT_MINUTES} minutes after {attempts} failed login attempts.",
            )
            return jsonify({
                "error": f"Account temporarily locked for {LOCKOUT_MINUTES} minutes after {MAX_LOGIN_ATTEMPTS} failed login attempts.",
                "locked": True,
                "remaining_minutes": LOCKOUT_MINUTES,
            }), 429
        record_audit_log(
            "LOGIN_FAILED",
            "Security",
            f"Failed login attempt #{attempts} for {email} from IP {ip_addr}.",
            severity="warning",
            actor={"email": email, "full_name": email, "role": "guest"},
        )
        return jsonify({"error": "Invalid email or password"}), 401


@app.post("/api/login/verify-otp")
def verify_login_otp_api():
    payload = request.get_json(silent=True) or request.form
    otp_code = re.sub(r"\s+", "", str(payload.get("otp") or payload.get("otp_code") or ""))
    pending = session.get("pending_mfa")
    ip_addr = _get_client_ip()

    if not isinstance(pending, dict) or not pending.get("otp_hash") or not pending.get("email"):
        return jsonify({"error": "Your login verification session has expired. Please sign in again.", "restart": True}), 401

    email = str(pending.get("email") or "").strip().lower()
    user = dict(pending.get("user") or {})
    now_ts = int(time.time())

    if now_ts > int(pending.get("expires_at") or 0):
        session.pop("pending_mfa", None)
        record_audit_log(
            "LOGIN_OTP_EXPIRED",
            "Security",
            f"Expired login OTP submitted for {email} from IP {ip_addr}.",
            severity="warning",
            actor=user or {"email": email, "full_name": email, "role": "guest"},
        )
        return jsonify({"error": "Verification code has expired. Please request a new code or sign in again.", "expired": True}), 400

    if not re.fullmatch(r"\d{6}", otp_code):
        return jsonify({"error": "Please enter the 6-digit verification code sent to your email."}), 400

    expected_hash = str(pending.get("otp_hash") or "")
    provided_hash = _hash_otp(str(pending.get("nonce") or ""), email, otp_code, "login")
    if not hmac.compare_digest(expected_hash, provided_hash):
        attempts = int(pending.get("attempts") or 0) + 1
        if attempts >= MFA_OTP_MAX_ATTEMPTS:
            session.pop("pending_mfa", None)
            record_audit_log(
                "LOGIN_OTP_LOCKED",
                "Security",
                f"MFA challenge invalidated for {email} after {attempts} incorrect OTP attempts from IP {ip_addr}.",
                severity="critical",
                actor=user or {"email": email, "full_name": email, "role": "guest"},
            )
            return jsonify({
                "error": "Too many invalid verification codes. Please sign in again to receive a new code.",
                "restart": True,
            }), 429
        pending["attempts"] = attempts
        session["pending_mfa"] = pending
        session.modified = True
        rem = MFA_OTP_MAX_ATTEMPTS - attempts
        record_audit_log(
            "LOGIN_OTP_FAILED",
            "Security",
            f"Invalid login OTP attempt #{attempts} for {email} from IP {ip_addr} ({rem} attempt(s) left).",
            severity="warning",
            actor=user or {"email": email, "full_name": email, "role": "guest"},
        )
        return jsonify({"error": f"Invalid verification code ({rem} attempt(s) remaining)."}), 401

    # OTP verified! Complete sign-in and invalidate challenge (one-time use)
    session.pop("pending_mfa", None)
    _clear_login_attempts(email)
    session["user"] = user
    session["last_activity"] = int(time.time())
    session.permanent = True
    session.modified = True
    record_audit_log(
        "LOGIN_SUCCESS",
        "Auth",
        f"Successful MFA sign-in (Email OTP verified) by {user.get('full_name') or email} ({user.get('position') or user.get('role')}) from IP {ip_addr}.",
        severity="info",
        actor=user,
    )
    return jsonify({"data": user})


@app.post("/api/login/resend-otp")
def resend_login_otp_api():
    pending = session.get("pending_mfa")
    ip_addr = _get_client_ip()
    if not isinstance(pending, dict) or not pending.get("email") or not pending.get("user"):
        return jsonify({"error": "Your login session has expired. Please sign in again.", "restart": True}), 401

    now_ts = int(time.time())
    last_sent = int(pending.get("last_sent_at") or 0)
    elapsed = now_ts - last_sent
    if elapsed < MFA_RESEND_COOLDOWN_SECONDS:
        wait_s = MFA_RESEND_COOLDOWN_SECONDS - elapsed
        return jsonify({"error": f"Please wait {wait_s} second(s) before requesting a new code.", "retry_after": wait_s}), 429

    email = str(pending["email"]).strip().lower()
    user = dict(pending.get("user") or {})
    otp_code = _generate_otp_code()
    email_result = _send_login_otp_email(email, str(user.get("full_name") or email), otp_code, ip_addr)
    if not email_result.get("smtp_delivered"):
        smtp_err = email_result.get("smtp_error") or "Email OTP delivery failed."
        return jsonify({"error": f"Could not resend verification code: {smtp_err}"}), 503

    nonce = secrets.token_hex(16)
    pending.update({
        "nonce": nonce,
        "otp_hash": _hash_otp(nonce, email, otp_code, "login"),
        "expires_at": now_ts + MFA_LOGIN_OTP_TTL_SECONDS,
        "last_sent_at": now_ts,
        "attempts": 0,
    })
    session["pending_mfa"] = pending
    session.modified = True
    record_audit_log(
        "LOGIN_OTP_RESENT",
        "Auth",
        f"Resent 6-digit MFA login OTP to {email} from IP {ip_addr}.",
        severity="info",
        actor=user,
    )
    return jsonify({
        "ok": True,
        "masked_email": _mask_email(email),
        "expires_in": MFA_LOGIN_OTP_TTL_SECONDS,
        "resend_cooldown": MFA_RESEND_COOLDOWN_SECONDS,
        "message": f"A new 6-digit verification code was sent to {_mask_email(email)}.",
    })


def _send_recovery_otp_email(email: str, full_name: str, otp_code: str, ip_addr: str, is_locked: bool) -> dict:
    brgy_cfg = get_barangay_settings()
    brgy_name = str(brgy_cfg.get("barangay_name") or DEFAULT_BARANGAY_SETTINGS["barangay_name"])
    brgy_city = str(brgy_cfg.get("municipality") or DEFAULT_BARANGAY_SETTINGS["municipality"])
    now_str = manila_now().strftime("%B %d, %Y %I:%M %p PHT")
    reason_line = (
        "Your account is currently locked due to repeated failed password attempts. "
        "Verifying this code will immediately UNLOCK your profile and let you set a new password."
        if is_locked
        else "We received a request to recover your official account and reset your password."
    )
    subject = f"[SmartBarangay] Account Recovery & Password Reset Code: {otp_code}"
    body = (
        f"Hello {full_name or 'Barangay Official'},\n\n"
        f"{reason_line}\n\n"
        f"ACCOUNT RECOVERY VERIFICATION CODE (OTP):\n"
        f"    {otp_code}\n\n"
        f"• Registered Email: {email}\n"
        f"• Valid for: 10 minutes\n"
        f"• Requested At: {now_str}\n\n"
        f"Enter this 6-digit code together with your new password on the SmartBarangay Sign In page to unlock your account and update your password.\n"
        f"If you did not request this, ignore this message and notify the Barangay Administrator.\n\n"
        f"SmartBarangay Security Team\n"
        f"{brgy_name}, {brgy_city}"
    )
    return _send_gmail_notification(email, subject, body, resident_name=full_name or "Barangay Official")


@app.post("/api/auth/recovery/send-otp")
def send_account_recovery_otp_api():
    payload = request.get_json(silent=True) or request.form
    email = str(payload.get("email", "")).strip().lower()
    ip_addr = _get_client_ip()
    if not email or not _EMAIL_SYNTAX_RE.match(email):
        return jsonify({"error": "Please enter a valid registered email address."}), 400

    try:
        official = supabase_repository.find_official_by_email(email)
    except RepositoryConfigurationError as error:
        return jsonify({"error": str(error), "configured": False}), 503
    except Exception:
        app.logger.exception("Recovery lookup failed")
        return jsonify({"error": "Could not look up account right now. Please try again."}), 502

    if not official:
        record_audit_log(
            "ACCOUNT_RECOVERY_UNKNOWN_EMAIL",
            "Security",
            f"Password recovery requested for unrecognized official email {email} from IP {ip_addr}.",
            severity="warning",
            actor={"email": email, "full_name": email, "role": "guest"},
        )
        return jsonify({"error": "No active Barangay Official account found with that email address."}), 404

    if official.get("role") != "super_admin" and supabase_repository.is_official_archived(official.get("id"), official.get("email")):
        record_audit_log(
            "ACCOUNT_RECOVERY_DENIED_ARCHIVED",
            "Security",
            f"Archived official {email} attempted account recovery from IP {ip_addr}.",
            severity="warning",
            actor=official,
        )
        return jsonify({"error": "This official account has been deactivated. Please contact the Barangay Captain."}), 403

    now_ts = int(time.time())
    prev = session.get("pending_recovery_otp")
    if isinstance(prev, dict) and prev.get("email") == email:
        elapsed = now_ts - int(prev.get("last_sent_at") or 0)
        if elapsed < MFA_RESEND_COOLDOWN_SECONDS:
            wait_s = MFA_RESEND_COOLDOWN_SECONDS - elapsed
            return jsonify({"error": f"Please wait {wait_s} second(s) before requesting another recovery code.", "retry_after": wait_s}), 429

    is_locked, _ = _check_login_lockout(email)
    otp_code = _generate_otp_code()
    email_result = _send_recovery_otp_email(
        email,
        str(official.get("full_name") or email),
        otp_code,
        ip_addr,
        is_locked,
    )
    if not email_result.get("smtp_delivered"):
        smtp_err = email_result.get("smtp_error") or "Recovery email could not be delivered."
        return jsonify({"error": f"Unable to send recovery code to {_mask_email(email)}: {smtp_err}"}), 503

    nonce = secrets.token_hex(16)
    session["pending_recovery_otp"] = {
        "nonce": nonce,
        "user_id": str(official["id"]),
        "email": email,
        "full_name": str(official.get("full_name") or email),
        "role": str(official.get("role") or "barangay_official"),
        "was_locked": bool(is_locked),
        "otp_hash": _hash_otp(nonce, email, otp_code, "recovery"),
        "expires_at": now_ts + MFA_REGISTER_OTP_TTL_SECONDS,
        "last_sent_at": now_ts,
        "attempts": 0,
    }
    session.modified = True
    record_audit_log(
        "ACCOUNT_RECOVERY_OTP_SENT",
        "Security",
        f"Sent 6-digit account recovery & password reset OTP to {email} (locked={is_locked}) from IP {ip_addr}.",
        severity="info",
        actor=official,
    )
    return jsonify({
        "otp_sent": True,
        "was_locked": bool(is_locked),
        "masked_email": _mask_email(email),
        "expires_in": MFA_REGISTER_OTP_TTL_SECONDS,
        "resend_cooldown": MFA_RESEND_COOLDOWN_SECONDS,
        "message": (
            f"Recovery code sent to {_mask_email(email)}. Enter the 6-digit code and your new password to unlock your account."
            if is_locked
            else f"Recovery code sent to {_mask_email(email)}. Enter the 6-digit code and your new password below."
        ),
    })


@app.post("/api/auth/recovery/reset")
def complete_account_recovery_api():
    payload = request.get_json(silent=True) or request.form
    otp_code = re.sub(r"\s+", "", str(payload.get("otp") or payload.get("otp_code") or ""))
    new_password = str(payload.get("new_password") or payload.get("password") or "")
    confirm_password = str(payload.get("confirm_password") or payload.get("confirmation") or "")
    pending = session.get("pending_recovery_otp")
    ip_addr = _get_client_ip()

    if not isinstance(pending, dict) or not pending.get("otp_hash") or not pending.get("user_id") or not pending.get("email"):
        return jsonify({"error": "Your recovery session has expired. Please request a new recovery code.", "restart": True}), 401

    email = str(pending["email"]).strip().lower()
    user_id = str(pending["user_id"])
    actor_info = {"id": user_id, "email": email, "full_name": pending.get("full_name") or email, "role": pending.get("role") or "barangay_official"}

    if int(time.time()) > int(pending.get("expires_at") or 0):
        session.pop("pending_recovery_otp", None)
        return jsonify({"error": "Recovery code has expired. Please request a new code.", "expired": True}), 400

    if not re.fullmatch(r"\d{6}", otp_code):
        return jsonify({"error": "Please enter the 6-digit recovery code sent to your email."}), 400

    if new_password != confirm_password:
        return jsonify({"error": "New password and confirmation do not match."}), 400

    pw_err = _validate_strong_password(new_password)
    if pw_err:
        return jsonify({"error": pw_err}), 400

    expected_hash = str(pending.get("otp_hash") or "")
    provided_hash = _hash_otp(str(pending.get("nonce") or ""), email, otp_code, "recovery")
    if not hmac.compare_digest(expected_hash, provided_hash):
        attempts = int(pending.get("attempts") or 0) + 1
        if attempts >= MFA_OTP_MAX_ATTEMPTS:
            session.pop("pending_recovery_otp", None)
            record_audit_log(
                "ACCOUNT_RECOVERY_OTP_LOCKED",
                "Security",
                f"Recovery challenge invalidated for {email} after {attempts} incorrect OTP attempts from IP {ip_addr}.",
                severity="critical",
                actor=actor_info,
            )
            return jsonify({"error": "Too many invalid recovery codes. Please request a new code.", "restart": True}), 429
        pending["attempts"] = attempts
        session["pending_recovery_otp"] = pending
        session.modified = True
        rem = MFA_OTP_MAX_ATTEMPTS - attempts
        return jsonify({"error": f"Invalid recovery code ({rem} attempt(s) remaining)."}), 401

    try:
        supabase_repository.update_password(user_id, new_password)
    except ValueError as error:
        return jsonify({"error": str(error)}), 400
    except RepositoryConfigurationError as error:
        return jsonify({"error": str(error), "configured": False}), 503
    except Exception:
        app.logger.exception("Password reset failed during account recovery")
        return jsonify({"error": "Could not update password right now. Please try again."}), 502

    # Unlock profile & clear all failed login attempts immediately
    _clear_login_attempts(email)
    session.pop("pending_recovery_otp", None)
    session.pop("pending_mfa", None)
    session.modified = True

    record_audit_log(
        "ACCOUNT_RECOVERED_PASSWORD_RESET",
        "Security",
        f"Official {actor_info['full_name']} ({email}) recovered & unlocked profile via Email OTP and updated password from IP {ip_addr}.",
        severity="info",
        actor=actor_info,
    )

    def _notify_recovery_done():
        try:
            _send_gmail_notification(
                email,
                "[SmartBarangay] Account Unlocked & Password Updated",
                (
                    f"Hello {actor_info['full_name']},\n\n"
                    f"Your SmartBarangay official account ({email}) has been unlocked and your password was successfully updated on {manila_now().strftime('%B %d, %Y %I:%M %p PHT')}.\n\n"
                    f"You can now sign in with your new password (an Email OTP will be sent for MFA verification).\n"
                    f"If you did not perform this action, contact the Barangay Captain immediately."
                ),
                resident_name=actor_info["full_name"],
            )
        except Exception:
            pass

    threading.Thread(target=_notify_recovery_done, daemon=True).start()

    return jsonify({
        "ok": True,
        "email": email,
        "unlocked": True,
        "message": "Your account has been unlocked and your password has been updated! You can now log in with your new password.",
    })


@app.post("/api/logout")
def logout_api():
    payload = request.get_json(silent=True) or {}
    reason = str(payload.get("reason") or "").strip().lower()
    u = session.get("user")
    if u:
        if reason == "timeout":
            record_audit_log(
                "SESSION_TIMEOUT_LOGOUT",
                "Security",
                f"Automatically signed out inactive session: {u.get('full_name') or u.get('email')}",
                severity="info",
                actor=u,
            )
        else:
            record_audit_log("LOGOUT", "Auth", f"Signed out: {u.get('full_name') or u.get('email')}", severity="info", actor=u)
    session.clear()
    return jsonify({"ok": True})


@app.post("/api/session/keepalive")
@login_required
def session_keepalive_api():
    session["last_activity"] = int(time.time())
    session.modified = True
    return jsonify({"ok": True, "session_timeout": _get_session_timeout_policy()})


@app.get("/api/security/audit-logs")
@module_required("Settings")
def get_security_audit_logs():
    severity_filter = str(request.args.get("severity") or "all").strip().lower()
    module_filter = str(request.args.get("module") or "all").strip().lower()
    try:
        logs = supabase_repository.list_table("audit_logs", "created_at") or []
    except Exception:
        logs = []

    now_dt = manila_now()
    cutoff_24h = now_dt - timedelta(hours=24)
    failed_24h = 0
    critical_cnt = 0
    for item in logs:
        sev = str(item.get("severity") or "info").lower()
        act = str(item.get("action") or "").upper()
        if sev == "critical":
            critical_cnt += 1
        if act in ("LOGIN_FAILED", "ACCOUNT_LOCKED", "LOGIN_BLOCKED_LOCKOUT"):
            raw_ts = str(item.get("created_at") or "")
            try:
                dt = datetime.fromisoformat(raw_ts.replace("Z", "+00:00"))
                if dt.tzinfo is None:
                    dt = dt.replace(tzinfo=now_dt.tzinfo)
                if dt >= cutoff_24h:
                    failed_24h += 1
            except Exception:
                failed_24h += 1

    filtered = []
    for item in logs:
        if severity_filter != "all" and str(item.get("severity") or "info").lower() != severity_filter:
            continue
        if module_filter != "all" and str(item.get("module") or "").lower() != module_filter:
            continue
        filtered.append(item)

    lockouts = _list_active_lockouts()
    return jsonify({
        "data": {
            "logs": filtered[:150],
            "lockouts": lockouts,
            "summary": {
                "total_events": len(logs),
                "failed_logins_24h": failed_24h,
                "active_lockouts": len(lockouts),
                "critical_alerts": critical_cnt,
            },
        }
    })


@app.post("/api/security/unlock")
@module_required("Settings")
def unlock_locked_account():
    user = current_user() or {}
    if str(user.get("role") or "").lower() not in ("super_admin", "admin"):
        return jsonify({"error": "Only the Barangay Captain or Barangay Secretary can unlock accounts."}), 403
    payload = request.get_json(silent=True) or {}
    target_email = str(payload.get("email") or "").strip().lower()
    if not target_email:
        return jsonify({"error": "Email address is required."}), 400
    _clear_login_attempts(target_email)
    record_audit_log(
        "ACCOUNT_UNLOCKED",
        "Security",
        f"Manually unlocked account {target_email} by {user.get('full_name') or user.get('email')}.",
        severity="info",
        actor=user,
    )
    return jsonify({"unlocked": True, "email": target_email})


@app.get("/api/security/alerts")
@login_required
def get_security_alerts():
    user = current_user() or {}
    if str(user.get("role") or "").lower() not in ("super_admin", "admin"):
        return jsonify({"data": []})
    try:
        logs = supabase_repository.list_table("audit_logs", "created_at") or []
    except Exception:
        logs = []
    alerts = [
        item for item in logs
        if str(item.get("severity") or "").lower() in ("warning", "critical")
    ][:25]
    return jsonify({"data": alerts})


@app.post("/api/security/log-backup")
@module_required("Settings")
def log_system_backup():
    payload = request.get_json(silent=True) or {}
    detail = str(payload.get("details") or "Full JSON system backup downloaded.").strip()
    now_iso = manila_now().isoformat()
    try:
        supabase_repository.offline_store.set_meta("last_backup_at", now_iso)
    except Exception:
        pass
    record_audit_log("SYSTEM_BACKUP", "Settings", detail, severity="info")
    return jsonify({"logged": True, "backup_at": now_iso})


@app.post("/api/system/maintenance")
@module_required("Settings")
def set_scheduled_maintenance():
    user = current_user() or {}
    if str(user.get("role") or "").lower() not in ("super_admin", "admin"):
        return jsonify({"error": "Only the Barangay Captain or Barangay Secretary can schedule maintenance notices."}), 403
    payload = request.get_json(silent=True) or {}
    message = str(payload.get("message") or "").strip()[:300]
    scheduled_for = str(payload.get("scheduled_for") or "").strip()[:80]
    if not message:
        try:
            supabase_repository.offline_store.set_meta("scheduled_maintenance_v1", "")
        except Exception:
            pass
        record_audit_log("MAINTENANCE_CLEARED", "Settings", "Cleared scheduled system maintenance notice.", severity="info")
        return jsonify({"cleared": True})
    notice = {
        "message": message,
        "scheduled_for": scheduled_for or "Upcoming window",
        "created_by": user.get("full_name") or user.get("email") or "Administrator",
        "updated_at": manila_now().isoformat(),
    }
    try:
        supabase_repository.offline_store.set_meta("scheduled_maintenance_v1", json.dumps(notice))
    except Exception:
        pass
    record_audit_log("MAINTENANCE_SCHEDULED", "Settings", f"Scheduled maintenance: {message} ({notice['scheduled_for']}).", severity="warning")
    return jsonify({"data": notice})


@app.get("/api/system/notifications")
@login_required
def get_system_notifications():
    import shutil

    user = current_user() or {}
    role = str(user.get("role") or "").lower()
    user_email = str(user.get("email") or "").strip().lower()
    is_admin = role in ("super_admin", "admin")
    today = manila_today()
    now_iso = manila_now().isoformat()
    alerts: list[dict] = []

    # 1. Survey Assignments & Deadlines (#10)
    try:
        campaigns = supabase_repository.list_table("survey_campaigns", "created_at") or []
        for c in campaigns:
            if str(c.get("status") or "Active") != "Active":
                continue
            assigned_email = str(c.get("assigned_collector_email") or "").strip().lower()
            is_mine = bool(user_email and assigned_email and assigned_email == user_email)
            deadline_str = str(c.get("deadline") or "").strip()
            days_left = None
            if deadline_str:
                try:
                    days_left = (date.fromisoformat(deadline_str[:10]) - today).days
                except ValueError:
                    days_left = None
            if is_mine or is_admin:
                if days_left is not None and days_left < 0:
                    alerts.append({
                        "key": f"survey:overdue:{c.get('id')}",
                        "category": "survey",
                        "title": f"Overdue Survey: {c.get('title') or 'Field Survey'}",
                        "subtitle": f"{c.get('target_purok') or 'All Puroks'} · Due {deadline_str} ({abs(days_left)}d overdue)",
                        "statusLabel": "Overdue",
                        "statusTone": "danger",
                        "timestamp": c.get("created_at") or now_iso,
                    })
                elif days_left is not None and days_left <= 7:
                    alerts.append({
                        "key": f"survey:due:{c.get('id')}",
                        "category": "survey",
                        "title": f"Survey Deadline Soon: {c.get('title') or 'Field Survey'}",
                        "subtitle": f"{c.get('target_purok') or 'All Puroks'} · Due {deadline_str} ({days_left}d left)",
                        "statusLabel": "Due Soon",
                        "statusTone": "warn",
                        "timestamp": c.get("created_at") or now_iso,
                    })
                elif is_mine:
                    alerts.append({
                        "key": f"survey:assigned:{c.get('id')}",
                        "category": "survey",
                        "title": f"Assigned Field Survey: {c.get('title') or 'Field Survey'}",
                        "subtitle": f"{c.get('target_purok') or 'All Puroks'} · Target {c.get('target_households') or 50} households",
                        "statusLabel": "Assigned",
                        "statusTone": "info",
                        "timestamp": c.get("created_at") or now_iso,
                    })
    except Exception:
        pass

    # 2. Scheduled System Maintenance & Updates (#10)
    try:
        raw_maint = supabase_repository.offline_store.get_meta("scheduled_maintenance_v1")
        if raw_maint:
            maint = json.loads(raw_maint)
            if isinstance(maint, dict) and maint.get("message"):
                alerts.append({
                    "key": f"system:maintenance:{maint.get('updated_at', '')}",
                    "category": "system",
                    "title": f"Scheduled Maintenance ({maint.get('scheduled_for') or 'Upcoming'})",
                    "subtitle": str(maint.get("message")),
                    "statusLabel": "Maintenance",
                    "statusTone": "warn",
                    "timestamp": maint.get("updated_at") or now_iso,
                })
    except Exception:
        pass

    # 3. Database Backup Status & Low Storage Warnings (Admins only) (#10)
    if is_admin:
        try:
            last_bak = supabase_repository.offline_store.get_meta("last_backup_at")
            if not last_bak:
                alerts.append({
                    "key": "system:backup:none",
                    "category": "system",
                    "title": "Database Backup Recommended",
                    "subtitle": "No recent JSON database backup recorded. Go to Settings -> Data & Backup -> Backup Now.",
                    "statusLabel": "Backup Due",
                    "statusTone": "warn",
                    "timestamp": now_iso,
                })
            else:
                try:
                    bak_dt = datetime.fromisoformat(last_bak.replace("Z", "+00:00"))
                    age_days = (manila_now().date() - bak_dt.date()).days
                    if age_days >= 7:
                        alerts.append({
                            "key": f"system:backup:stale:{bak_dt.date().isoformat()}",
                            "category": "system",
                            "title": "Database Backup Overdue",
                            "subtitle": f"Last backup was {age_days} days ago. Run a fresh backup in Settings -> Data & Backup.",
                            "statusLabel": "Backup Due",
                            "statusTone": "warn",
                            "timestamp": last_bak,
                        })
                except Exception:
                    pass
        except Exception:
            pass

        try:
            check_path = "/tmp" if os.getenv("VERCEL") else os.path.dirname(os.path.abspath(__file__))
            usage = shutil.disk_usage(check_path)
            free_pct = round((usage.free / usage.total) * 100, 1) if usage.total else 100.0
            free_gb = round(usage.free / (1024 ** 3), 2)
            if usage.total > 0 and free_pct < 15.0:
                alerts.append({
                    "key": f"system:storage:low:{int(free_pct)}",
                    "category": "system",
                    "title": f"Low System Storage Warning ({free_pct}% Free)",
                    "subtitle": f"Only {free_gb} GB remaining on server storage. Archive or clean old exports.",
                    "statusLabel": "Low Storage",
                    "statusTone": "danger",
                    "timestamp": now_iso,
                })
        except Exception:
            pass

    return jsonify({"data": alerts})


def _can_verify_residents(user: dict | None) -> bool:
    return str((user or {}).get("role") or "").strip().lower() in {"super_admin", "admin"}


@app.get("/api/me")
def me():
    user = current_user()
    if not user:
        return jsonify({"user": None}), 401
    user_payload = dict(user)
    try:
        fresh = supabase_repository.get_profile_by_id(str(user.get("id") or ""))
        if isinstance(fresh, dict):
            for field in ("full_name", "department", "position", "phone", "avatar_url"):
                if field in fresh and fresh.get(field) is not None:
                    user_payload[field] = fresh[field]
            if fresh.get("email"):
                user_payload["email"] = str(fresh["email"]).strip().lower()
            # Keep session cookie small (<4KB) so browsers never drop Set-Cookie
            compact = _compact_session_user(user_payload)
            if compact != session.get("user"):
                session["user"] = compact
                session.modified = True
    except Exception:
        pass
    allowed_modules, matched_role = resolve_user_rbac(user_payload, force_refresh=True)
    resp = make_response(jsonify({
        "user": user_payload,
        "access": sorted(allowed_modules),
        "matched_role": matched_role,
        "can_verify_residents": _can_verify_residents(user_payload),
        "session_timeout": _get_session_timeout_policy(force_refresh=True),
    }))
    resp.headers["Cache-Control"] = "no-cache, no-store, must-revalidate"
    return resp


@app.get("/api/rbac/roles")
@login_required
def get_rbac_roles():
    user = current_user()
    roles = load_rbac_roles(force_refresh=True)
    resp = make_response(jsonify({
        "data": roles,
        "persisted": bool(_RBAC_ROLES_CACHE.get("persisted")),
        "can_edit": user.get("role") == "super_admin",
    }))
    resp.headers["Cache-Control"] = "no-cache, no-store, must-revalidate"
    return resp


@app.put("/api/rbac/roles")
@roles_required("super_admin")
def update_rbac_roles():
    payload = request.get_json(silent=True) or {}
    roles = payload.get("roles")
    if not isinstance(roles, list) or not roles:
        return jsonify({"error": "A non-empty roles list is required"}), 400

    # Ensure any newly added role corresponds to an active registered Barangay Official
    existing_roles = load_rbac_roles(force_refresh=True)
    existing_ids = {str(r.get("id") or "").strip() for r in existing_roles} | {"super-admin", "admin", "barangay-official"}
    new_entries = [r for r in roles if isinstance(r, dict) and str(r.get("id") or "").strip() not in existing_ids]
    if new_entries:
        active_officials = [
            o for o in (supabase_repository.list_officials() or [])
            if str(o.get("status") or "Active").strip().lower() not in ("archived", "inactive", "suspended")
        ]
        by_id = {str(o.get("id") or "").strip(): o for o in active_officials if o.get("id")}
        by_email = {str(o.get("email") or "").strip().lower(): o for o in active_officials if o.get("email")}
        by_name = {str(o.get("full_name") or "").strip().lower(): o for o in active_officials if o.get("full_name")}
        for item in new_entries:
            oid = str(item.get("official_id") or "").strip()
            oemail = str(item.get("official_email") or "").strip().lower()
            oname = str(item.get("name") or "").strip().lower()
            matched = by_id.get(oid) or by_email.get(oemail) or by_name.get(oname)
            if not matched:
                return jsonify({
                    "error": "Only active registered Barangay Officials can be added to Roles & Permissions."
                }), 400
            item["official_id"] = str(matched.get("id") or oid).strip()
            item["official_email"] = str(matched.get("email") or oemail).strip().lower()
            item["official_position"] = str(matched.get("position") or item.get("official_position") or "Barangay Official").strip()
            item["name"] = str(matched.get("full_name") or item.get("name") or "Barangay Official").strip()

    saved, cloud_saved = save_rbac_roles(roles)
    record_audit_log("UPDATE_RBAC_ROLES", "Security", f"Updated RBAC role permissions ({len(saved)} roles configured).", severity="warning")
    resp = make_response(jsonify({
        "data": saved,
        "persisted": True,
        "cloud_persisted": cloud_saved,
    }))
    resp.headers["Cache-Control"] = "no-cache, no-store, must-revalidate"
    return resp


@app.patch("/api/profile")
@login_required
def update_profile():
    payload = request.get_json(silent=True) or {}
    full_name = str(payload.get("full_name", "")).strip()
    if not full_name:
        return jsonify({"error": "Full name is required"}), 400
    updates = {"full_name": full_name}
    for field in ("phone", "position", "avatar_url"):
        if field in payload:
            updates[field] = str(payload[field] or "").strip() or None
    if updates.get("avatar_url"):
        raw_av = str(updates["avatar_url"])
        if len(raw_av) > 1_200_000:
            return jsonify({"error": "Profile photo is too large. Please choose a smaller image."}), 400
        if not (raw_av.startswith("data:image/") or raw_av.startswith("https://") or raw_av.startswith("http://")):
            return jsonify({"error": "Invalid profile photo format"}), 400
    try:
        cur_u = current_user()
        profile = supabase_repository.update_profile(cur_u["id"], updates)
        merged_session = dict(cur_u)
        for key in ("full_name", "phone", "position", "avatar_url"):
            if key in updates and (key != "avatar_url" or updates[key]):
                merged_session[key] = updates[key]
        # Never store large base64 data URLs inside the 4KB Flask session cookie
        session["user"] = _compact_session_user(merged_session)
        session.modified = True
        eff_pos = str(updates.get("position") or session["user"].get("position") or "").strip().lower()
        if full_name and any(k in eff_pos for k in ("punong barangay", "barangay captain", "brgy. captain", "brgy captain")):
            try:
                brgy_cur = get_barangay_settings()
                if str(brgy_cur.get("punong_barangay") or "").strip() != full_name:
                    brgy_cur["punong_barangay"] = full_name
                    brgy_cur["updated_at"] = manila_now().isoformat()
                    _save_barangay_settings_store(brgy_cur)
            except Exception:
                pass
        return jsonify({"data": profile})
    except RepositoryConfigurationError as error:
        return jsonify({"error": str(error), "configured": False}), 503
    except Exception as error:
        app.logger.exception("Profile update failed")
        return jsonify({"error": str(error)}), 502


@app.post("/api/account/password")
@login_required
def update_password():
    payload = request.get_json(silent=True) or {}
    password = str(payload.get("password", ""))
    confirmation = str(payload.get("confirmation", ""))
    if password != confirmation:
        return jsonify({"error": "Passwords do not match"}), 400
    pw_err = _validate_strong_password(password)
    if pw_err:
        return jsonify({"error": pw_err}), 400
    try:
        supabase_repository.update_password(current_user()["id"], password)
        record_audit_log("PASSWORD_CHANGED", "Security", "User updated account password.", severity="info")
        return jsonify({"ok": True})
    except ValueError as error:
        return jsonify({"error": str(error)}), 400
    except RepositoryConfigurationError as error:
        return jsonify({"error": str(error), "configured": False}), 503
    except Exception as error:
        app.logger.exception("Password update failed")
        return jsonify({"error": str(error)}), 502


@app.route("/")
@login_required
def home():
    user = current_user()
    if user.get("role") not in {"super_admin", "admin", "barangay_official"}:
        session.clear()
        return redirect(url_for("login"))
    return render_template(
        "dashboard.html",
        dashboard_role=user.get("role"),
        dashboard_department=user.get("department"),
        official_mode=False,
    )


@app.get("/api/residents")
@roles_required("admin", "barangay_official")
def residents():
    if not supabase_repository.server_configured:
        return server_data_unavailable()
    try:
        return jsonify({"data": supabase_repository.list_residents(), "configured": True})
    except RepositoryConfigurationError as error:
        return jsonify({"error": str(error), "configured": False}), 503
    except Exception as error:
        app.logger.exception("Could not load residents from Supabase")
        return jsonify({"error": str(error), "configured": True}), 502


@app.get("/api/officials")
@module_required("Manage Officials")
def officials():
    if not supabase_repository.server_configured:
        return server_data_unavailable()
    try:
        resp = make_response(jsonify({"data": supabase_repository.list_officials(), "configured": True}))
        resp.headers["Cache-Control"] = "no-cache, no-store, must-revalidate"
        return resp
    except RepositoryConfigurationError as error:
        return jsonify({"error": str(error), "configured": False}), 503
    except Exception as error:
        app.logger.exception("Could not load barangay officials")
        return jsonify({"error": str(error), "configured": True}), 502


@app.patch("/api/officials/<official_id>")
@module_required("Manage Officials")
def update_official_endpoint(official_id: str):
    if not supabase_repository.server_configured:
        return server_data_unavailable()
    payload = request.get_json(silent=True) or {}
    updates: dict = {}
    if "full_name" in payload:
        name_val = str(payload.get("full_name") or "").strip()
        if not name_val:
            return jsonify({"error": "Full name cannot be empty"}), 400
        updates["full_name"] = name_val
    if "position" in payload:
        pos_val = str(payload.get("position") or "").strip()
        if not pos_val:
            return jsonify({"error": "Position cannot be empty"}), 400
        updates["position"] = pos_val
        updates["role"] = "admin" if "secretary" in pos_val.lower() else "barangay_official"
    if "department" in payload:
        dept_val = str(payload.get("department") or "").strip()
        if dept_val in DEPARTMENT_CATEGORIES:
            updates["department"] = dept_val
    if "phone" in payload:
        updates["phone"] = str(payload.get("phone") or "").strip()
    if "status" in payload:
        st_val = str(payload.get("status") or "").strip().lower()
        if st_val not in ("active", "archived"):
            return jsonify({"error": "Status must be Active or Archived"}), 400
        updates["status"] = "Archived" if st_val == "archived" else "Active"
    if not updates:
        return jsonify({"error": "No valid update fields provided"}), 400
    try:
        updated = supabase_repository.update_official(official_id, updates)
        return jsonify({"data": updated})
    except RepositoryConfigurationError as error:
        return jsonify({"error": str(error), "configured": False}), 503
    except Exception as error:
        app.logger.exception("Could not update barangay official")
        return jsonify({"error": str(error)}), 502


@app.get("/api/dashboard")
@login_required
def dashboard_summary():
    if not supabase_repository.server_configured:
        return server_data_unavailable()
    try:
        return jsonify({"data": supabase_repository.dashboard_summary(current_department_categories(current_user())), "configured": True})
    except RepositoryConfigurationError as error:
        return jsonify({"error": str(error), "configured": False}), 503
    except Exception as error:
        app.logger.exception("Could not load dashboard summary from Supabase")
        return jsonify({"error": str(error), "configured": True}), 502


def table_endpoint(table_name: str, own_only: bool = False):
    if not supabase_repository.server_configured:
        return server_data_unavailable()
    try:
        user = current_user()
        user_id = user.get("id") if own_only else None
        categories = current_department_categories(user)
        return jsonify({"data": supabase_repository.list_table(table_name, own_only=own_only, user_id=user_id, categories=categories), "configured": True})
    except RepositoryConfigurationError as error:
        return jsonify({"error": str(error), "configured": False}), 503
    except Exception as error:
        app.logger.exception("Could not load %s from Supabase", table_name)
        return jsonify({"error": str(error), "configured": True}), 502


@app.get("/api/documents")
@login_required
def documents():
    return table_endpoint("documents", own_only=current_user()["role"] == "resident")


@app.get("/api/concerns")
@login_required
def concerns():
    return table_endpoint("concerns", own_only=current_user()["role"] == "resident")


@app.get("/api/announcements")
@login_required
def announcements():
    return table_endpoint("announcements")


ANNOUNCEMENT_IMAGE_MAX_BYTES = 10 * 1024 * 1024  # 10 MB standard photo upload limit
ANNOUNCEMENT_ALLOWED_EXTS = {".jpg", ".jpeg", ".png", ".webp", ".gif"}
ANNOUNCEMENT_ALLOWED_MIMES = {
    "image/jpeg": ".jpg",
    "image/jpg": ".jpg",
    "image/png": ".png",
    "image/webp": ".webp",
    "image/gif": ".gif",
}


def _sanitize_announcement_image_url(raw_val) -> str | None:
    if raw_val is None:
        return None
    val = str(raw_val).strip()
    if not val:
        return None
    if val.startswith("/static/uploads/announcements/") or val.startswith("https://") or val.startswith("http://"):
        return val
    if val.startswith("data:image/") and ";base64," in val:
        return val
    return None


@app.post("/api/announcements/upload-image")
@module_required("Announcements")
def upload_announcement_image():
    file = request.files.get("image")
    if not file or not file.filename:
        return jsonify({"error": "Please select an image file to upload."}), 400
    orig_name = str(file.filename).strip()
    ext = os.path.splitext(orig_name)[1].lower()
    mime = (file.mimetype or "").lower().strip()
    if ext not in ANNOUNCEMENT_ALLOWED_EXTS:
        ext = ANNOUNCEMENT_ALLOWED_MIMES.get(mime, "")
    if ext not in ANNOUNCEMENT_ALLOWED_EXTS:
        return jsonify({"error": "Unsupported image format. Please upload JPG, PNG, WEBP, or GIF."}), 400
    data = file.read(ANNOUNCEMENT_IMAGE_MAX_BYTES + 1)
    if not data:
        return jsonify({"error": "Uploaded image file is empty."}), 400
    if len(data) > ANNOUNCEMENT_IMAGE_MAX_BYTES:
        return jsonify({"error": "Image is too large. Maximum allowed size is 10 MB."}), 413

    filename = f"ann_{uuid.uuid4().hex}{ext}"
    upload_dir = os.path.join(os.path.dirname(os.path.abspath(__file__)), "public", "static", "uploads", "announcements")
    try:
        os.makedirs(upload_dir, exist_ok=True)
        dest_path = os.path.join(upload_dir, filename)
        with open(dest_path, "wb") as fh:
            fh.write(data)
        return jsonify({
            "image_url": f"/static/uploads/announcements/{filename}",
            "size_bytes": len(data),
        }), 201
    except OSError:
        # Fallback for read-only serverless filesystems (e.g., Vercel)
        safe_mime = mime if mime in ANNOUNCEMENT_ALLOWED_MIMES else ("image/png" if ext == ".png" else "image/jpeg")
        b64 = base64.b64encode(data).decode("ascii")
        return jsonify({
            "image_url": f"data:{safe_mime};base64,{b64}",
            "size_bytes": len(data),
        }), 201


@app.post("/api/announcements")
@module_required("Announcements")
def create_announcement():
    payload = request.get_json(silent=True) or {}
    title = str(payload.get("title") or "").strip()
    description = str(payload.get("description") or "").strip() or None
    audience = str(payload.get("audience") or "All Residents").strip() or "All Residents"
    is_urgent = bool(payload.get("is_urgent", False))
    is_pinned = bool(payload.get("is_pinned", False))
    image_url = _sanitize_announcement_image_url(payload.get("image_url"))
    raw_category = str(payload.get("category") or "").strip()
    if raw_category in ANNOUNCEMENT_CATEGORIES:
        category = raw_category
    else:
        category = "Emergency" if is_urgent else "General"
    if not title or len(title) > 180:
        return jsonify({"error": "Announcement title must be between 1 and 180 characters"}), 400
    if description and len(description) > 2000:
        return jsonify({"error": "Announcement description must be 2000 characters or fewer"}), 400
    try:
        row_data = {
            "category": category,
            "title": title,
            "description": description,
            "audience": audience,
            "author": current_user().get("full_name", current_user()["email"]),
            "published_at": manila_today().isoformat(),
            "status": "Active",
            "is_urgent": is_urgent,
            "is_pinned": is_pinned,
        }
        if image_url:
            row_data["image_url"] = image_url
        return jsonify(
            {
                "data": supabase_repository.insert_row(
                    "announcements",
                    row_data,
                )
            }
        ), 201
    except RepositoryConfigurationError as error:
        return jsonify({"error": str(error), "configured": False}), 503
    except Exception as error:
        app.logger.exception("Could not create announcement")
        return jsonify({"error": str(error)}), 502


@app.patch("/api/announcements/<int:announcement_id>")
@module_required("Announcements")
def update_announcement(announcement_id: int):
    payload = request.get_json(silent=True) or {}
    updates: dict[str, object] = {}
    if "status" in payload:
        status = str(payload.get("status", "")).strip()
        if status not in {"Active", "Archived", "Expired"}:
            return jsonify({"error": "Invalid announcement status"}), 400
        updates["status"] = "Archived" if status == "Expired" else status
    if "title" in payload:
        title = str(payload.get("title") or "").strip()
        if not title or len(title) > 180:
            return jsonify({"error": "Announcement title must be between 1 and 180 characters"}), 400
        updates["title"] = title
    if "description" in payload:
        description = str(payload.get("description") or "").strip()
        if len(description) > 2000:
            return jsonify({"error": "Announcement description must be 2000 characters or fewer"}), 400
        updates["description"] = description or None
    if "audience" in payload:
        updates["audience"] = str(payload.get("audience") or "All Residents").strip() or "All Residents"
    if "is_urgent" in payload:
        is_urgent = bool(payload.get("is_urgent"))
        updates["is_urgent"] = is_urgent
        if "category" not in payload:
            updates["category"] = "Emergency" if is_urgent else "General"
    if "is_pinned" in payload:
        updates["is_pinned"] = bool(payload.get("is_pinned"))
    if "image_url" in payload:
        updates["image_url"] = _sanitize_announcement_image_url(payload.get("image_url"))
    if "category" in payload:
        cat = str(payload.get("category") or "").strip()
        if cat in ANNOUNCEMENT_CATEGORIES:
            updates["category"] = cat
    if not updates:
        return jsonify({"error": "No announcement fields to update"}), 400
    try:
        return jsonify({"data": supabase_repository.update_row("announcements", announcement_id, updates)})
    except RepositoryConfigurationError as error:
        return jsonify({"error": str(error), "configured": False}), 503
    except Exception as error:
        app.logger.exception("Could not update announcement")
        return jsonify({"error": str(error)}), 502


@app.get("/api/weather-alerts")
@login_required
def weather_alerts():
    return table_endpoint("weather_alerts")


@app.post("/api/weather-alerts")
@module_required("Weather & Alerts")
def create_weather_alert():
    payload = request.get_json(silent=True) or {}
    required = ("alert_type", "title", "description", "severity")
    if any(not str(payload.get(field, "")).strip() for field in required):
        return jsonify({"error": "Alert type, title, description, and severity are required"}), 400
    severity = str(payload["severity"]).strip()
    if severity not in ALERT_SEVERITIES:
        return jsonify({"error": "Choose a valid alert severity"}), 400
    try:
        return jsonify(
            {
                "data": supabase_repository.insert_row(
                    "weather_alerts",
                    {
                        "alert_type": str(payload["alert_type"]).strip(),
                        "title": str(payload["title"]).strip(),
                        "description": str(payload["description"]).strip(),
                        "severity": severity,
                        "author": current_user().get("full_name", current_user()["email"]),
                        "issued_at": manila_now().isoformat(),
                    },
                )
            }
        ), 201
    except RepositoryConfigurationError as error:
        return jsonify({"error": str(error), "configured": False}), 503
    except Exception as error:
        app.logger.exception("Could not create weather alert")
        return jsonify({"error": str(error)}), 502


@app.post("/api/weather/auto-alert")
@module_required("Weather & Alerts")
def auto_weather_early_warning():
    if not supabase_repository.server_configured:
        return server_data_unavailable()
    payload = request.get_json(silent=True) or {}
    title = str(payload.get("title") or "").strip()
    description = str(payload.get("description") or "").strip()
    severity = str(payload.get("severity") or "Advisory").strip()
    alert_type = str(payload.get("alert_type") or "ADVANCE EARLY WARNING").strip()
    if not title or not description:
        return jsonify({"error": "Title and description are required"}), 400
    if severity not in ALERT_SEVERITIES:
        severity = "Advisory"

    now_dt = manila_now()
    cutoff_dt = now_dt - timedelta(hours=6)
    try:
        existing = supabase_repository.list_table("weather_alerts") or []
        for row in existing:
            raw_ts = str(row.get("issued_at") or row.get("created_at") or "")
            same_alert = (
                str(row.get("title") or "").strip().lower() == title.lower()
                or (
                    str(row.get("alert_type") or "").strip().upper() == alert_type.upper()
                    and str(row.get("severity") or "").strip().lower() == severity.lower()
                )
            )
            if not same_alert:
                continue
            try:
                parsed = now_dt.fromisoformat(raw_ts.replace("Z", "+00:00"))
                if parsed.tzinfo is None:
                    parsed = parsed.replace(tzinfo=now_dt.tzinfo)
                if parsed >= cutoff_dt:
                    return jsonify({"data": {"created": False, "deduplicated": True, "existing": row}}), 200
            except Exception:
                continue

        alert_row = supabase_repository.insert_row(
            "weather_alerts",
            {
                "alert_type": alert_type,
                "title": title,
                "description": description,
                "severity": severity,
                "author": "SmartBarangay Advance Early-Warning (Verify PAGASA)",
                "issued_at": now_dt.isoformat(),
            },
        )
        announcement_row = None
        try:
            announcement_row = supabase_repository.insert_row(
                "announcements",
                {
                    "category": "Emergency",
                    "title": title,
                    "description": description,
                    "audience": "All Residents & Barangay Officials",
                    "author": "SmartBarangay Advance Early-Warning",
                    "published_at": manila_today().isoformat(),
                    "status": "Active",
                },
            )
        except Exception:
            announcement_row = None

        return jsonify({"data": {"created": True, "alert": alert_row, "announcement": announcement_row}}), 201
    except RepositoryConfigurationError as error:
        return jsonify({"error": str(error), "configured": False}), 503
    except Exception as error:
        app.logger.exception("Could not record automated advance weather alert")
        return jsonify({"error": str(error)}), 502


def _parse_iso_date_prefix(raw: object) -> date | None:
    s = str(raw or "").strip()
    if len(s) < 10:
        return None
    try:
        return date.fromisoformat(s[:10])
    except ValueError:
        return None


def _matches_report_period(raw_date: object, period: str) -> bool:
    p = str(period or "all").strip()
    if not p or p.lower() == "all":
        return True
    dt = _parse_iso_date_prefix(raw_date)
    if not dt:
        return False
    m_month = re.match(r"^(\d{4})-(\d{2})$", p)
    if m_month:
        return dt.year == int(m_month.group(1)) and dt.month == int(m_month.group(2))
    m_q = re.match(r"^Q([1-4])-(\d{4})$", p, re.IGNORECASE)
    if m_q:
        q = int(m_q.group(1))
        yr = int(m_q.group(2))
        q_start = (q - 1) * 3 + 1
        return dt.year == yr and q_start <= dt.month <= q_start + 2
    m_yr = re.match(r"^(\d{4})$", p)
    if m_yr:
        return dt.year == int(m_yr.group(1))
    return True


def _build_report_pdf(
    title: str,
    subtitle: str,
    filters_summary: str,
    summary_cards: list[dict[str, object]],
    columns: list[tuple[str, str]],
    rows: list[dict[str, object]],
    prepared_by: str,
) -> bytes:
    styles = getSampleStyleSheet()
    page_size = landscape(A4)
    margin = 0.55 * inch
    usable_w = page_size[0] - (margin * 2)

    brgy_cfg = get_barangay_settings()
    brgy_name_val = str(brgy_cfg.get("barangay_name") or DEFAULT_BARANGAY_SETTINGS["barangay_name"])
    brgy_muni_val = str(brgy_cfg.get("municipality") or DEFAULT_BARANGAY_SETTINGS["municipality"])
    brgy_captain_val = _resolve_punong_barangay(brgy_cfg).upper()

    buf = io.BytesIO()
    pdf = SimpleDocTemplate(
        buf,
        pagesize=page_size,
        leftMargin=margin,
        rightMargin=margin,
        topMargin=0.55 * inch,
        bottomMargin=0.55 * inch,
        title=title,
        author=f"{brgy_name_val}, {brgy_muni_val}",
    )

    h_gov = ParagraphStyle("RptGov", parent=styles["Normal"], fontName="Helvetica", fontSize=9, leading=12, alignment=TA_CENTER, textColor=colors.HexColor("#475569"))
    h_title = ParagraphStyle("RptTitle", parent=styles["Normal"], fontName="Helvetica-Bold", fontSize=16, leading=20, alignment=TA_CENTER, textColor=colors.HexColor("#0B2545"))
    h_sub = ParagraphStyle("RptSub", parent=styles["Normal"], fontName="Helvetica", fontSize=9.5, leading=13, alignment=TA_CENTER, textColor=colors.HexColor("#64748B"))
    th_style = ParagraphStyle("RptTh", parent=styles["Normal"], fontName="Helvetica-Bold", fontSize=8.5, leading=11, textColor=colors.white)
    td_style = ParagraphStyle("RptTd", parent=styles["Normal"], fontName="Helvetica", fontSize=8.5, leading=11.5, textColor=colors.HexColor("#1E293B"))
    kpi_lbl = ParagraphStyle("RptKpiLbl", parent=styles["Normal"], fontName="Helvetica-Bold", fontSize=7.5, leading=10, alignment=TA_CENTER, textColor=colors.HexColor("#64748B"))
    kpi_val = ParagraphStyle("RptKpiVal", parent=styles["Normal"], fontName="Helvetica-Bold", fontSize=14, leading=17, alignment=TA_CENTER, textColor=colors.HexColor("#0B2545"))
    sig_style = ParagraphStyle("RptSig", parent=styles["Normal"], fontName="Helvetica", fontSize=9, leading=13, textColor=colors.HexColor("#0F172A"))

    now_label = manila_now().strftime("%B %d, %Y · %I:%M %p")
    story: list[object] = [
        Paragraph(f"Republic of the Philippines · {xml_escape(brgy_muni_val)} · {xml_escape(brgy_name_val)}", h_gov),
        Spacer(1, 3),
        Paragraph(xml_escape(title), h_title),
        Paragraph(f"{xml_escape(subtitle)} &nbsp;|&nbsp; Generated: {xml_escape(now_label)}", h_sub),
        Paragraph(f"<b>Filters:</b> {xml_escape(filters_summary)}", h_sub),
        Spacer(1, 12),
    ]

    if summary_cards:
        card_cells = [
            Paragraph(f"{xml_escape(str(c['label']).upper())}<br/><font size='13' color='#0B2545'><b>{xml_escape(str(c['value']))}</b></font>", kpi_lbl)
            for c in summary_cards
        ]
        kpi_tbl = Table([card_cells], colWidths=[usable_w / len(card_cells)] * len(card_cells))
        kpi_tbl.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, -1), colors.HexColor("#F8FAFC")),
            ("BOX", (0, 0), (-1, -1), 0.75, colors.HexColor("#CBD5E1")),
            ("INNERGRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#E2E8F0")),
            ("TOPPADDING", (0, 0), (-1, -1), 8),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 8),
            ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
        ]))
        story.extend([kpi_tbl, Spacer(1, 12)])

    if rows:
        header_row = [Paragraph(xml_escape(lbl), th_style) for _, lbl in columns]
        body_rows = [
            [Paragraph(xml_escape(str(r.get(key) if r.get(key) not in (None, "") else "—")), td_style) for key, _ in columns]
            for r in rows
        ]
        col_w = usable_w / max(len(columns), 1)
        data_tbl = Table([header_row, *body_rows], colWidths=[col_w] * len(columns), repeatRows=1)
        tbl_styles = [
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0B2545")),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#E2E8F0")),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("LEFTPADDING", (0, 0), (-1, -1), 6),
            ("RIGHTPADDING", (0, 0), (-1, -1), 6),
            ("TOPPADDING", (0, 0), (-1, -1), 5),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
        ]
        for idx in range(1, len(body_rows) + 1):
            if idx % 2 == 0:
                tbl_styles.append(("BACKGROUND", (0, idx), (-1, idx), colors.HexColor("#F8FAFC")))
        data_tbl.setStyle(TableStyle(tbl_styles))
        story.append(data_tbl)
    else:
        story.append(Paragraph("No matching records found for the selected filters.", h_sub))

    story.extend([
        Spacer(1, 22),
        Table(
            [[
                Paragraph(f"Prepared by:<br/><br/><b>{xml_escape(prepared_by)}</b><br/>Barangay Official", sig_style),
                Paragraph(f"Noted by:<br/><br/><b>{xml_escape(brgy_captain_val)}</b><br/>Punong Barangay", ParagraphStyle("RptSigR", parent=sig_style, alignment=TA_RIGHT)),
            ]],
            colWidths=[usable_w * 0.5, usable_w * 0.5],
        ),
    ])

    pdf.build(story)
    return buf.getvalue()


@app.get("/api/reports/<report_name>")
@module_required("Reports")
def download_report(report_name: str):
    if not supabase_repository.server_configured:
        return server_data_unavailable()
    categories = current_department_categories(current_user())
    out_format = str(request.args.get("format", "csv")).strip().lower()
    prepared_by = str(current_user().get("full_name") or current_user().get("email") or "Barangay Official")

    try:
        if report_name == "residents":
            all_rows = supabase_repository.list_residents()
            period = str(request.args.get("period", "all")).strip()
            purok = str(request.args.get("purok", "all")).strip()
            groups_raw = [g.strip().lower() for g in str(request.args.get("groups", "all")).split(",") if g.strip()]
            use_all_groups = (not groups_raw) or ("all" in groups_raw)

            filtered = []
            for r in all_rows:
                if str(r.get("status") or "").strip().lower() == "inactive":
                    continue
                if not _matches_report_period(r.get("resident_since") or r.get("created_at"), period):
                    continue
                if purok and purok.lower() != "all":
                    addr = str(r.get("address") or "").lower()
                    if purok.lower() not in addr:
                        continue
                try:
                    age_num = int(r.get("age") or 0)
                except (TypeError, ValueError):
                    age_num = 0
                sec = str(r.get("sector") or "").lower()
                is_head = bool(r.get("is_head")) or str(r.get("household_role") or "").strip().lower() == "head"
                is_senior = age_num >= 60 or bool(r.get("is_senior")) or "senior" in sec
                is_pwd = bool(r.get("is_pwd")) or "pwd" in sec
                is_lgbt = bool(r.get("is_lgbt")) or "lgbt" in sec
                is_solo_parent = bool(r.get("is_solo_parent")) or "solo parent" in sec
                is_pregnant = bool(r.get("is_pregnant")) or "pregnant" in sec
                is_young_parent = bool(r.get("is_young_parent")) or "young parent" in sec
                is_4ps = bool(r.get("is_4ps")) or "4ps" in sec

                if not use_all_groups:
                    matched_group = False
                    if "leader" in groups_raw and is_head:
                        matched_group = True
                    if ("kids" in groups_raw or "minors" in groups_raw) and 0 <= age_num <= 17:
                        matched_group = True
                    if "adults" in groups_raw and 18 <= age_num <= 59:
                        matched_group = True
                    if "seniors" in groups_raw and is_senior:
                        matched_group = True
                    if "pwd" in groups_raw and is_pwd:
                        matched_group = True
                    if "lgbt" in groups_raw and is_lgbt:
                        matched_group = True
                    if "solo_parent" in groups_raw and is_solo_parent:
                        matched_group = True
                    if "pregnant" in groups_raw and is_pregnant:
                        matched_group = True
                    if "young_parent" in groups_raw and is_young_parent:
                        matched_group = True
                    if "4ps" in groups_raw and is_4ps:
                        matched_group = True
                    if not matched_group:
                        continue

                sector_tags = []
                if is_head:
                    sector_tags.append("Household Head")
                if age_num < 18:
                    sector_tags.append("Kids / Minors (0-17)")
                elif is_senior:
                    sector_tags.append("Senior Citizen (60+)")
                else:
                    sector_tags.append("Adults (18-59)")
                if is_pwd:
                    sector_tags.append("PWD")
                if is_lgbt:
                    sector_tags.append("LGBT")
                if is_solo_parent:
                    sector_tags.append("Solo Parent")
                if is_pregnant:
                    sector_tags.append("Pregnant")
                if is_young_parent:
                    sector_tags.append("Young Parent (13-19 yrs. old)")
                if is_4ps:
                    sector_tags.append("4Ps Beneficiary")

                row_copy = dict(r)
                row_copy["sector"] = ", ".join(sector_tags)
                filtered.append(row_copy)

            group_labels_map = {
                "leader": "Household Heads",
                "kids": "Kids / Minors (0-17)",
                "minors": "Kids / Minors (0-17)",
                "adults": "Adults (18-59)",
                "seniors": "Senior Citizen (60+)",
                "pwd": "PWD",
                "lgbt": "LGBT",
                "solo_parent": "Solo Parent",
                "pregnant": "Pregnant",
                "young_parent": "Young Parent (13-19 yrs. old)",
                "4ps": "4Ps Beneficiary",
            }
            title = "Resident Registration Report"
            subtitle = "Residents by age group and sector"
            period_lbl = "All Time" if period.lower() == "all" else period
            grp_lbl = "All Sectors" if use_all_groups else ", ".join(group_labels_map.get(g, g.replace("_", " ").title()) for g in groups_raw)
            purok_lbl = "All Puroks" if purok.lower() == "all" else purok
            filters_summary = f"Period: {period_lbl} · Sector: {grp_lbl} · Purok: {purok_lbl}"
            columns = [
                ("full_name", "Full Name"),
                ("gender", "Sex"),
                ("marital_status", "Civil Status"),
                ("household", "Household Number"),
            ]
            verified_cnt = sum(1 for r in filtered if str(r.get("status") or "").lower() == "verified")
            hh_cnt = len({str(r.get("household") or "").strip() for r in filtered if str(r.get("household") or "").strip()})
            summary_cards = [
                {"label": "Total Residents", "value": len(filtered)},
                {"label": "Verified", "value": verified_cnt},
                {"label": "Households", "value": hh_cnt},
            ]
            rows = filtered

        elif report_name == "documents":
            all_rows = supabase_repository.list_table("documents", "date_requested")
            period = str(request.args.get("period", "all")).strip()
            types_raw = [t.strip() for t in str(request.args.get("doc_types", "all")).split(",") if t.strip()]
            use_all_types = (not types_raw) or any(t.lower() == "all" for t in types_raw)
            types_lower = {t.lower() for t in types_raw}

            filtered = []
            for d in all_rows:
                if not _matches_report_period(d.get("date_requested") or d.get("created_at"), period):
                    continue
                if not use_all_types:
                    dtype = str(d.get("document_type") or "").strip().lower()
                    if dtype not in types_lower:
                        continue
                row_copy = dict(d)
                row_copy["approved_by"] = d.get("verified_by") or d.get("processor") or "—"
                row_copy["fee_display"] = f"PHP {float(d.get('amount_paid') or 0):.2f}" if d.get("amount_paid") not in (None, "") else "—"
                filtered.append(row_copy)

            title = "Document Issuance Summary"
            subtitle = "Clearances and certificates issued"
            period_lbl = "All Time" if period.lower() == "all" else period
            types_lbl = "All Types" if use_all_types else ", ".join(types_raw)
            filters_summary = f"Period: {period_lbl} · Document Type: {types_lbl}"
            columns = [
                ("resident_name", "Resident Name"),
                ("document_type", "Document Type"),
                ("date_requested", "Date Requested"),
                ("fee_display", "Fee Paid"),
                ("approved_by", "Processed By"),
            ]
            total_fees = sum(
                float(r.get("amount_paid") or 0)
                for r in filtered
                if str(r.get("verification_status") or "").lower() != "rejected"
            )
            summary_cards = [
                {"label": "Total Requests", "value": len(filtered)},
                {"label": "Total Fees", "value": f"PHP {total_fees:,.2f}"},
            ]
            rows = filtered

        elif report_name == "concerns":
            all_rows = supabase_repository.list_table("concerns", "submitted_at", categories=categories)
            month_param = str(request.args.get("month", "all")).strip()
            year_param = str(request.args.get("year", "all")).strip()

            filtered = []
            for c in all_rows:
                dt = _parse_iso_date_prefix(c.get("submitted_at") or c.get("created_at"))
                if year_param and year_param.lower() != "all":
                    if not dt or str(dt.year) != year_param:
                        continue
                if month_param and month_param.lower() != "all":
                    if not dt or str(dt.month) != str(int(month_param)):
                        continue
                row_copy = dict(c)
                desc = str(c.get("description") or "").strip()
                row_copy["description"] = desc if desc else "No additional description provided."
                filtered.append(row_copy)

            month_names = ["", "January", "February", "March", "April", "May", "June", "July", "August", "September", "October", "November", "December"]
            m_lbl = month_names[int(month_param)] if month_param.isdigit() and 1 <= int(month_param) <= 12 else "All Months"
            y_lbl = "All Years" if year_param.lower() == "all" else year_param
            title = "Community Concerns Monitoring"
            subtitle = "Submitted community concerns by month and year"
            filters_summary = f"Month: {m_lbl} · Year: {y_lbl}"
            columns = [
                ("title", "Title"),
                ("description", "Description"),
                ("submitted_by", "Submitted By"),
                ("submitted_at", "Date Submitted"),
            ]
            summary_cards = [
                {"label": "Total Concerns", "value": len(filtered)},
            ]
            rows = filtered

        elif report_name == "weather-alerts":
            rows = supabase_repository.list_table("weather_alerts")
            title, subtitle, filters_summary = "Emergency Preparedness Report", "Weather and emergency alerts", "All records"
            columns = [("alert_type", "Type"), ("title", "Title"), ("severity", "Severity"), ("issued_at", "Issued At")]
            summary_cards = [{"label": "Total Alerts", "value": len(rows)}]
        elif report_name == "demographics":
            summary = supabase_repository.dashboard_summary(categories)
            rows = [{"metric": key, "value": value} for key, value in summary["age_groups"].items()]
            title, subtitle, filters_summary = "Demographic Profile Report", "Age demographics summary", "All residents"
            columns = [("metric", "Age Group"), ("value", "Count")]
            summary_cards = [{"label": "Total Residents", "value": summary["total_residents"]}]
        elif report_name == "audit":
            summary = supabase_repository.dashboard_summary(categories)
            rows = [
                {"metric": "Total Residents", "value": summary["total_residents"]},
                {"metric": "Total Documents", "value": summary["documents_total"]},
                {"metric": "Open Concerns", "value": summary["open_concerns"]},
            ]
            title, subtitle, filters_summary = "Governance Audit Summary", "Key operational metrics", "Current snapshot"
            columns = [("metric", "Metric"), ("value", "Value")]
            summary_cards = []
        elif report_name == "surveys":
            record_type = str(request.args.get("record_type", "all")).strip().lower()
            period = str(request.args.get("period", "all")).strip()
            responses = supabase_repository.list_table("survey_responses", "submitted_at") or []

            rows = []
            new_cnt = 0
            updated_cnt = 0
            for r in responses:
                ts_raw = r.get("submitted_at") or r.get("created_at") or ""
                if not _matches_report_period(ts_raw, period):
                    continue
                ch_type = str(r.get("change_type") or "Household Update").strip()
                ch_low = ch_type.lower()
                is_new_reg = any(k in ch_low for k in ("new", "newborn", "register", "added", "transfer in"))
                category_label = "Newly Registered" if is_new_reg else "Updated"
                if record_type == "new" and not is_new_reg:
                    continue
                if record_type == "updated" and is_new_reg:
                    continue
                if is_new_reg:
                    new_cnt += 1
                else:
                    updated_cnt += 1
                date_only = str(ts_raw)[:10] if len(str(ts_raw)) >= 10 else "—"
                rev_st = str(r.get("review_status") or "Pending Review").strip()
                display_st = "Approved" if rev_st.lower() == "approved" else ("Pending" if "pending" in rev_st.lower() else rev_st)
                rows.append({
                    "resident_name": str(r.get("resident_name") or "—").strip(),
                    "household": str(r.get("household") or "—").strip(),
                    "record_category": category_label,
                    "change_type": ch_type,
                    "collector_name": str(r.get("collector_name") or "Field Surveyor").strip(),
                    "date_surveyed": date_only,
                    "review_status": display_st,
                })

            period_lbl = "All Time" if period.lower() == "all" else period
            type_lbl_map = {
                "all": "All (Updated & Newly Registered)",
                "updated": "Updated Residents Only",
                "new": "Newly Registered Only",
            }
            type_lbl = type_lbl_map.get(record_type, "All (Updated & Newly Registered)")
            title = "Field Survey Completion Report"
            subtitle = "Updated and newly registered residents from field surveys"
            filters_summary = f"Period: {period_lbl} · Type: {type_lbl}"
            columns = [
                ("resident_name", "Full Name"),
                ("household", "Household Number"),
                ("record_category", "Category"),
                ("change_type", "Update Type"),
                ("collector_name", "Surveyed By"),
                ("date_surveyed", "Date Surveyed"),
                ("review_status", "Status"),
            ]
            summary_cards = [
                {"label": "Total Surveyed", "value": len(rows)},
                {"label": "Newly Registered", "value": new_cnt},
                {"label": "Updated Residents", "value": updated_cnt},
            ]
        elif report_name == "archived_deceased":
            archive_type = str(request.args.get("archive_type", "all")).strip().lower()
            purok = str(request.args.get("purok", "all")).strip()
            all_res = supabase_repository.list_residents()
            rows = []
            deceased_cnt = 0
            archived_cnt = 0
            for r in all_res:
                is_dec = bool(r.get("is_deceased")) or str(r.get("status") or "").strip().lower() == "deceased"
                is_arch = str(r.get("status") or "").strip().lower() == "inactive"
                if not is_dec and not is_arch:
                    continue
                if purok and purok.lower() != "all":
                    if purok.lower() not in str(r.get("address") or "").lower():
                        continue
                if archive_type == "deceased" and not is_dec:
                    continue
                if archive_type == "archived" and (is_dec or not is_arch):
                    continue
                if is_dec:
                    deceased_cnt += 1
                    rec_status = "Deceased"
                else:
                    archived_cnt += 1
                    rec_status = "Archived / Inactive"
                rows.append({
                    "full_name": str(r.get("full_name") or "—").strip(),
                    "gender": str(r.get("gender") or "—").strip(),
                    "marital_status": str(r.get("marital_status") or "—").strip(),
                    "household": str(r.get("household") or "—").strip(),
                    "record_status": rec_status,
                })
            purok_lbl = "All Puroks" if purok.lower() == "all" else purok
            arch_lbl_map = {
                "all": "All (Deceased & Archived)",
                "deceased": "Deceased Only",
                "archived": "Archived / Inactive Only",
            }
            arch_lbl = arch_lbl_map.get(archive_type, "All (Deceased & Archived)")
            title = "Deceased & Archived Residents Report"
            subtitle = "Deceased and archived / inactive resident records"
            filters_summary = f"Category: {arch_lbl} · Purok: {purok_lbl}"
            columns = [
                ("full_name", "Full Name"),
                ("gender", "Sex"),
                ("marital_status", "Civil Status"),
                ("household", "Household Number"),
                ("record_status", "Status"),
            ]
            summary_cards = [
                {"label": "Total Records", "value": len(rows)},
                {"label": "Deceased", "value": deceased_cnt},
                {"label": "Archived / Inactive", "value": archived_cnt},
            ]
        elif report_name == "households":
            purok_filter = str(request.args.get("purok", "all")).strip()
            all_res = [
                r for r in supabase_repository.list_residents()
                if str(r.get("status") or "").strip().lower() != "inactive"
            ]
            if purok_filter and purok_filter.lower() != "all":
                all_res = [r for r in all_res if purok_filter.lower() in str(r.get("address") or "").lower()]
            hh_map: dict[str, dict] = {}
            for r in all_res:
                hh_key = str(r.get("household") or "UNASSIGNED").strip() or "UNASSIGNED"
                entry = hh_map.setdefault(hh_key, {
                    "household": hh_key,
                    "head_name": "—",
                    "address": str(r.get("address") or "—").strip(),
                    "members_count": 0,
                    "seniors": 0,
                    "pwds": 0,
                    "voters": 0,
                })
                entry["members_count"] += 1
                is_head = bool(r.get("is_head")) or str(r.get("household_role") or "").strip().lower() == "head"
                if is_head or entry["head_name"] == "—":
                    entry["head_name"] = str(r.get("full_name") or "—").strip()
                try:
                    age_n = int(r.get("age") or 0)
                except (ValueError, TypeError):
                    age_n = 0
                sec_l = str(r.get("sector") or "").lower()
                if age_n >= 60 or bool(r.get("is_senior")) or "senior" in sec_l:
                    entry["seniors"] += 1
                if bool(r.get("is_pwd")) or "pwd" in sec_l:
                    entry["pwds"] += 1
                if bool(r.get("is_voter")) or "voter" in sec_l:
                    entry["voters"] += 1
            rows = sorted(hh_map.values(), key=lambda x: x["household"])
            title = "Household Profiling Report"
            subtitle = "Aggregated household heads, member counts, and sector breakdown"
            filters_summary = f"Total Households: {len(rows)} · Total Active Residents: {len(all_res)}"
            columns = [
                ("household", "Household No."),
                ("head_name", "Household Head"),
                ("address", "Address / Purok"),
                ("members_count", "Members"),
                ("seniors", "Seniors"),
                ("pwds", "PWD"),
                ("voters", "Voters"),
            ]
            summary_cards = [
                {"label": "Total Households", "value": len(rows)},
                {"label": "Total Residents", "value": len(all_res)},
                {"label": "Avg Size", "value": f"{(len(all_res) / len(rows)):.1f}" if rows else "0"},
            ]
        elif report_name == "performance":
            period = str(request.args.get("period", "all")).strip()
            summary = supabase_repository.dashboard_summary(categories)
            docs = supabase_repository.list_table("documents", "date_requested") or []
            cons = supabase_repository.list_table("concerns", "submitted_at", categories=categories) or []
            docs_f = [d for d in docs if _matches_report_period(d.get("date_requested") or d.get("created_at"), period)]
            cons_f = [c for c in cons if _matches_report_period(c.get("submitted_at") or c.get("created_at"), period)]
            docs_approved = sum(1 for d in docs_f if str(d.get("status") or "") in ("Approved", "Resolved"))
            total_fees = sum(float(d.get("amount_paid") or 0) for d in docs_f if str(d.get("status") or "") in ("Approved", "Resolved"))
            cons_resolved = sum(1 for c in cons_f if str(c.get("status") or "") == "Resolved")
            res_rate = round((cons_resolved / len(cons_f)) * 100, 1) if cons_f else 100.0
            srv = summary.get("survey_stats") or {}
            rows = [
                {"category": "Population", "metric": "Total Active Residents", "value": summary["total_residents"], "notes": f"{summary['verified']} verified"},
                {"category": "Population", "metric": "Total Households", "value": summary["households"], "notes": "Purok-scoped registry"},
                {"category": "Documents", "metric": "Document Requests Processed", "value": len(docs_f), "notes": f"{docs_approved} approved/released"},
                {"category": "Documents", "metric": "Total Fees Collected", "value": f"PHP {total_fees:,.2f}", "notes": "Verified receipts"},
                {"category": "Concerns", "metric": "Community Concerns Logged", "value": len(cons_f), "notes": f"{cons_resolved} resolved ({res_rate}%)"},
                {"category": "Field Surveys", "metric": "Survey Completion Rate", "value": f"{srv.get('completion_rate', 0)}%", "notes": f"{srv.get('surveyed_households', 0)} households surveyed"},
                {"category": "Forecast", "metric": "3-Month Projected Population", "value": (summary.get("predictive_analytics") or {}).get("population", {}).get("projected_3_months", summary["total_residents"]), "notes": "Linear Regression Trend"},
            ]
            period_lbl = "All Time (Annual & Cumulative)" if period.lower() == "all" else f"Period: {period}"
            title = "Barangay Performance Report"
            subtitle = "Monthly & Annual Governance KPIs, Service Delivery, and Predictive Summary"
            filters_summary = period_lbl
            columns = [
                ("category", "Area"),
                ("metric", "Performance Metric"),
                ("value", "Value"),
                ("notes", "Details / Remarks"),
            ]
            summary_cards = [
                {"label": "Residents", "value": summary["total_residents"]},
                {"label": "Docs Approved", "value": docs_approved},
                {"label": "Concern Resolution", "value": f"{res_rate}%"},
            ]
        else:
            return jsonify({"error": "Unknown report"}), 404
    except RepositoryConfigurationError as error:
        return jsonify({"error": str(error), "configured": False}), 503
    except Exception as error:
        app.logger.exception("Could not generate report")
        return jsonify({"error": str(error)}), 502

    if out_format == "json":
        preview_rows = [
            {key: (r.get(key) if r.get(key) not in (None, "") else "—") for key, _ in columns}
            for r in rows
        ]
        return jsonify({
            "data": {
                "report_name": report_name,
                "title": title,
                "subtitle": subtitle,
                "filters_summary": filters_summary,
                "generated_at": manila_now().strftime("%B %d, %Y · %I:%M %p"),
                "total": len(preview_rows),
                "summary_cards": summary_cards,
                "columns": [{"key": k, "label": lbl} for k, lbl in columns],
                "rows": preview_rows,
            }
        })

    if out_format == "pdf":
        pdf_bytes = _build_report_pdf(title, subtitle, filters_summary, summary_cards, columns, rows, prepared_by)
        response = make_response(pdf_bytes)
        response.headers["Content-Type"] = "application/pdf"
        disposition = "inline" if request.args.get("preview") in ("1", "true") else "attachment"
        response.headers["Content-Disposition"] = f'{disposition}; filename="smartbarangay-{report_name}-report.pdf"'
        response.headers["Cache-Control"] = "no-cache, no-store, must-revalidate"
        return response

    brgy_cfg = get_barangay_settings()
    brgy_banner = f"{brgy_cfg['barangay_name']}, {brgy_cfg['municipality']}, {brgy_cfg['province']}"

    if out_format in ("xlsx", "excel"):
        xlsx_bytes = _build_report_xlsx(title, f"{brgy_banner} | {filters_summary}", columns, rows)
        response = make_response(xlsx_bytes)
        response.headers["Content-Type"] = "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"
        response.headers["Content-Disposition"] = f'attachment; filename="smartbarangay-{report_name}-report.xlsx"'
        response.headers["Cache-Control"] = "no-cache, no-store, must-revalidate"
        return response

    # Excel-ready UTF-8 BOM CSV
    output = io.StringIO()
    output.write("\ufeff")
    writer = csv.writer(output)
    writer.writerow([title])
    writer.writerow([f"{brgy_banner} | {filters_summary}"])
    writer.writerow([])
    writer.writerow([lbl for _, lbl in columns])
    for r in rows:
        writer.writerow([r.get(key) if r.get(key) not in (None, "") else "" for key, _ in columns])
    response = make_response(output.getvalue())
    response.headers["Content-Type"] = "text/csv; charset=utf-8"
    response.headers["Content-Disposition"] = f'attachment; filename="smartbarangay-{report_name}-report.csv"'
    response.headers["Cache-Control"] = "no-cache, no-store, must-revalidate"
    return response


def _build_report_xlsx(title: str, subtitle_line: str, columns: list[tuple[str, str]], rows: list[dict]) -> bytes:
    """Zero-dependency native .xlsx (Office Open XML) generator using built-in zipfile."""
    import zipfile

    def _col_letter(idx: int) -> str:
        res = ""
        n = idx + 1
        while n > 0:
            n, rem = divmod(n - 1, 26)
            res = chr(65 + rem) + res
        return res

    all_rows: list[list[str]] = [
        [title],
        [subtitle_line],
        [],
        [lbl for _, lbl in columns],
    ]
    for r in rows:
        all_rows.append([str(r.get(key)) if r.get(key) not in (None, "") else "" for key, _ in columns])

    sheet_rows_xml = []
    for r_idx, r_vals in enumerate(all_rows, start=1):
        cells = []
        for c_idx, val in enumerate(r_vals):
            ref = f"{_col_letter(c_idx)}{r_idx}"
            safe = xml_escape(str(val))
            cells.append(f'<c r="{ref}" t="inlineStr"><is><t>{safe}</t></is></c>')
        sheet_rows_xml.append(f'<row r="{r_idx}">{"".join(cells)}</row>')

    sheet_xml = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
        f'<sheetData>{"".join(sheet_rows_xml)}</sheetData>'
        '</worksheet>'
    )
    content_types_xml = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
        '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
        '<Default Extension="xml" ContentType="application/xml"/>'
        '<Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>'
        '<Override PartName="/xl/worksheets/sheet1.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>'
        '</Types>'
    )
    rels_xml = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
        '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/>'
        '</Relationships>'
    )
    workbook_xml = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" '
        'xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">'
        '<sheets><sheet name="Report" sheetId="1" r:id="rId1"/></sheets>'
        '</workbook>'
    )
    wb_rels_xml = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
        '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/>'
        '</Relationships>'
    )

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("[Content_Types].xml", content_types_xml)
        zf.writestr("_rels/.rels", rels_xml)
        zf.writestr("xl/workbook.xml", workbook_xml)
        zf.writestr("xl/_rels/workbook.xml.rels", wb_rels_xml)
        zf.writestr("xl/worksheets/sheet1.xml", sheet_xml)
    return buf.getvalue()


# ============================================================================
# Generalized Barangay Settings (#15) & Real Safe Database Restore (#7)
# ============================================================================
DEFAULT_BARANGAY_SETTINGS = {
    "barangay_name": "Barangay Don Felipe Larrazabal",
    "municipality": "Ormoc City",
    "province": "Leyte",
    "punong_barangay": "Hon. Nenito S. Anonat",
    "official_on_duty": "",
    "auto_session_timeout": True,
    "session_timeout_minutes": 15,
    "contact_number": "0917 123 4567",
    "email_address": "brgy.donfelipe@ormoc.gov.ph",
    "latitude": 11.0050,
    "longitude": 124.6075,
}
_BRGY_SETTINGS_META_KEY = "barangay_settings_v1"
_BRGY_SETTINGS_CLOUD_FILE = "barangay_settings.json"
_INDIGENCY_ATTESTED_META_KEY = "indigency_attested_v1"
_INDIGENCY_ATTESTED_CLOUD_FILE = "indigency_attested.json"


def _strip_hon_prefix(name: str) -> str:
    return re.sub(r"^\s*hon\.?\s+", "", str(name or "").strip(), flags=re.IGNORECASE).strip().lower()


def _find_active_punong_barangay_official() -> str:
    """Look up an active official whose position is Punong Barangay / Barangay Captain."""
    try:
        for off in supabase_repository.list_officials() or []:
            status = str(off.get("status") or "Active").strip().lower()
            if status in ("archived", "inactive", "suspended"):
                continue
            pos = str(off.get("position") or "").strip().lower()
            name = str(off.get("full_name") or "").strip()
            if name and any(k in pos for k in ("punong barangay", "barangay captain", "brgy. captain", "brgy captain")):
                return name
    except Exception:
        pass
    return ""


def _list_duty_officials(captain_name: str = "") -> list[dict]:
    """Return active registered barangay officials available to serve as Official on Duty (excluding Punong Barangay)."""
    captain_key = _strip_hon_prefix(captain_name)
    roster: list[dict] = []
    seen_names: set[str] = set()
    try:
        for off in supabase_repository.list_officials() or []:
            status = str(off.get("status") or "Active").strip().lower()
            if status in ("archived", "inactive", "suspended"):
                continue
            name = str(off.get("full_name") or "").strip()
            if not name:
                continue
            pos = str(off.get("position") or "").strip()
            pos_lower = pos.lower()
            if any(k in pos_lower for k in ("punong barangay", "barangay captain", "brgy. captain", "brgy captain")):
                continue
            name_key = _strip_hon_prefix(name)
            if captain_key and name_key == captain_key:
                continue
            if name_key in seen_names:
                continue
            seen_names.add(name_key)
            role_val = str(off.get("role") or "barangay_official").strip().lower()
            is_brgy_official = (
                role_val == "barangay_official"
                or any(k in pos_lower for k in ("kagawad", "councilor", "official"))
            )
            roster.append({
                "id": off.get("id"),
                "full_name": name,
                "position": pos or "Barangay Official",
                "department": str(off.get("department") or "").strip(),
                "role": role_val,
                "_priority": 0 if is_brgy_official else 1,
            })
    except Exception:
        pass
    roster.sort(key=lambda item: (item.get("_priority", 1), item["full_name"].lower()))
    for item in roster:
        item.pop("_priority", None)
    return roster


def _load_indigency_attested_map() -> dict[str, str]:
    """Load per-document Indigency Official-on-Duty map (cloud primary + local SQLite fallback)."""
    try:
        cloud_map = supabase_repository.load_cloud_json(_INDIGENCY_ATTESTED_CLOUD_FILE)
        if isinstance(cloud_map, dict):
            cleaned = {str(k): str(v).strip() for k, v in cloud_map.items() if str(v or "").strip()}
            try:
                supabase_repository.offline_store.set_meta(_INDIGENCY_ATTESTED_META_KEY, json.dumps(cleaned))
            except Exception:
                pass
            return cleaned
    except Exception:
        pass
    try:
        raw = supabase_repository.offline_store.get_meta(_INDIGENCY_ATTESTED_META_KEY)
        if raw:
            saved = json.loads(raw)
            if isinstance(saved, dict):
                return {str(k): str(v).strip() for k, v in saved.items() if str(v or "").strip()}
    except Exception:
        pass
    return {}


def _save_indigency_attested(doc_id: object, attested_name: str) -> None:
    clean_name = str(attested_name or "").strip()[:180]
    if doc_id is None or not clean_name:
        return
    mapping = _load_indigency_attested_map()
    mapping[str(doc_id)] = clean_name
    try:
        supabase_repository.offline_store.set_meta(_INDIGENCY_ATTESTED_META_KEY, json.dumps(mapping))
    except Exception:
        pass
    try:
        supabase_repository.save_cloud_json(_INDIGENCY_ATTESTED_CLOUD_FILE, mapping)
    except Exception:
        pass


def _save_barangay_settings_store(updated: dict) -> bool:
    """Persist barangay profile settings to Supabase Cloud Storage, SQLite meta, and optional SQL table."""
    cloud_saved = False
    try:
        cloud_saved = bool(supabase_repository.save_cloud_json(_BRGY_SETTINGS_CLOUD_FILE, updated))
    except Exception:
        cloud_saved = False
    try:
        supabase_repository.offline_store.set_meta(_BRGY_SETTINGS_META_KEY, json.dumps(updated))
    except Exception:
        pass
    try:
        client = supabase_repository._require_server()
        sql_payload = {
            k: v for k, v in updated.items()
            if k not in ("official_on_duty", "auto_session_timeout", "session_timeout_minutes")
        }
        client.table("barangay_settings").upsert({"id": 1, **sql_payload}).execute()
    except Exception:
        pass
    return cloud_saved


def _merge_barangay_settings_dict(cfg: dict, saved: dict) -> None:
    for k in DEFAULT_BARANGAY_SETTINGS:
        if k not in saved or saved.get(k) is None:
            continue
        if k == "official_on_duty":
            cfg[k] = str(saved[k]).strip()
        elif k == "auto_session_timeout":
            cfg[k] = bool(saved[k])
        elif k == "session_timeout_minutes":
            try:
                cfg[k] = max(1, min(120, int(saved[k])))
            except (TypeError, ValueError):
                pass
        elif saved.get(k) != "":
            cfg[k] = saved[k]


def get_barangay_settings() -> dict:
    cfg = dict(DEFAULT_BARANGAY_SETTINGS)
    has_saved_punong = False

    # 1. Primary cloud-persistent config (works reliably on Vercel serverless)
    try:
        cloud_saved = supabase_repository.load_cloud_json(_BRGY_SETTINGS_CLOUD_FILE)
        if isinstance(cloud_saved, dict) and cloud_saved:
            _merge_barangay_settings_dict(cfg, cloud_saved)
            if str(cloud_saved.get("punong_barangay") or "").strip():
                has_saved_punong = True
            try:
                supabase_repository.offline_store.set_meta(_BRGY_SETTINGS_META_KEY, json.dumps(cfg))
            except Exception:
                pass
            if has_saved_punong:
                return cfg
    except Exception:
        pass

    # 2. Optional Supabase SQL table fallback
    if not has_saved_punong:
        try:
            rows = supabase_repository.list_table("barangay_settings", "updated_at") or []
            if rows:
                _merge_barangay_settings_dict(cfg, rows[0])
                if str(rows[0].get("punong_barangay") or "").strip():
                    has_saved_punong = True
                    return cfg
        except Exception:
            pass

    # 3. Local SQLite meta fallback
    if not has_saved_punong:
        try:
            raw = supabase_repository.offline_store.get_meta(_BRGY_SETTINGS_META_KEY)
            if raw:
                saved = json.loads(raw)
                if isinstance(saved, dict):
                    _merge_barangay_settings_dict(cfg, saved)
                    if str(saved.get("punong_barangay") or "").strip():
                        has_saved_punong = True
        except Exception:
            pass

    # 4. If never explicitly configured in Settings, check registered Punong Barangay official
    if not has_saved_punong:
        official_captain = _find_active_punong_barangay_official()
        if official_captain:
            cfg["punong_barangay"] = official_captain

    return cfg


def _resolve_punong_barangay(brgy_cfg: dict | None = None) -> str:
    cfg = brgy_cfg if isinstance(brgy_cfg, dict) else get_barangay_settings()
    val = str(cfg.get("punong_barangay") or "").strip()
    if val:
        return val
    official_captain = _find_active_punong_barangay_official()
    if official_captain:
        return official_captain
    return str(DEFAULT_BARANGAY_SETTINGS.get("punong_barangay") or "Punong Barangay").strip()


def _resolve_official_on_duty(document: dict | None = None, brgy_cfg: dict | None = None) -> str:
    """Resolve the Barangay Official on Duty for Certificate of Indigency (never hardcoded, never blindly using Punong Barangay)."""
    cfg = brgy_cfg if isinstance(brgy_cfg, dict) else get_barangay_settings()
    captain_name = _resolve_punong_barangay(cfg)

    # 1. Explicit per-document attested_by (direct field or cloud-persisted map)
    if isinstance(document, dict):
        direct_att = str(document.get("attested_by") or "").strip()
        if direct_att:
            return direct_att
        doc_id = document.get("id")
        if doc_id is not None:
            saved_att = _load_indigency_attested_map().get(str(doc_id), "").strip()
            if saved_att:
                return saved_att

    # 2. Configured Official on Duty in Settings / Documents page
    configured = str(cfg.get("official_on_duty") or "").strip()
    if configured:
        return configured

    # 3. First available active registered Barangay Official (excluding Punong Barangay)
    roster = _list_duty_officials(captain_name)
    if roster:
        return str(roster[0]["full_name"]).strip()

    # 4. Clean blank line if no official is configured or registered yet
    return ""


@app.get("/api/officials/duty-roster")
@login_required
def api_duty_roster():
    user = current_user() or {}
    allowed_modules, _ = resolve_user_rbac(user)
    brgy_cfg = get_barangay_settings()
    captain_name = _resolve_punong_barangay(brgy_cfg)
    roster = _list_duty_officials(captain_name)
    saved_duty = str(brgy_cfg.get("official_on_duty") or "").strip()
    resolved_duty = saved_duty or (roster[0]["full_name"] if roster else "")
    resp = make_response(jsonify({
        "officials": roster,
        "official_on_duty": saved_duty,
        "resolved_official_on_duty": resolved_duty,
        "can_edit": ("Documents" in allowed_modules) or ("Settings" in allowed_modules),
    }))
    resp.headers["Cache-Control"] = "no-cache, no-store, must-revalidate"
    return resp


@app.put("/api/settings/official-on-duty")
@login_required
def api_update_official_on_duty():
    user = current_user() or {}
    allowed_modules, _ = resolve_user_rbac(user)
    if "Documents" not in allowed_modules and "Settings" not in allowed_modules:
        return jsonify({"error": "You do not have permission to update the Barangay Official on Duty."}), 403
    payload = request.get_json(silent=True) or {}
    official_on_duty = str(payload.get("official_on_duty") or "").strip()[:180]
    updated = get_barangay_settings()
    updated["official_on_duty"] = official_on_duty
    updated["updated_at"] = manila_now().isoformat()
    cloud_saved = _save_barangay_settings_store(updated)
    record_audit_log(
        "UPDATE_OFFICIAL_ON_DUTY",
        "Documents",
        f"Updated Barangay Official on Duty for Certificate of Indigency: {official_on_duty or 'Auto (available official)'}.",
        severity="info",
    )
    resp = make_response(jsonify({
        "data": {
            "official_on_duty": official_on_duty,
            "resolved_official_on_duty": _resolve_official_on_duty(None, updated),
        },
        "cloud_persisted": cloud_saved,
    }))
    resp.headers["Cache-Control"] = "no-cache, no-store, must-revalidate"
    return resp


@app.get("/api/settings/access-control")
@login_required
def api_get_access_control():
    policy = _get_session_timeout_policy(force_refresh=True)
    resp = make_response(jsonify({
        "data": {
            "auto_session_timeout": policy["enabled"],
            "session_timeout_minutes": policy["minutes"],
        }
    }))
    resp.headers["Cache-Control"] = "no-cache, no-store, must-revalidate"
    return resp


@app.put("/api/settings/access-control")
@module_required("Settings")
def api_update_access_control():
    user = current_user() or {}
    if str(user.get("role") or "").lower() not in ("super_admin", "admin"):
        return jsonify({"error": "Only the Barangay Captain or Barangay Secretary can update access control settings."}), 403
    payload = request.get_json(silent=True) or {}
    enabled = bool(payload.get("auto_session_timeout", True))
    try:
        minutes = max(1, min(120, int(payload.get("session_timeout_minutes", 15))))
    except (TypeError, ValueError):
        return jsonify({"error": "Session timeout duration must be between 1 and 120 minutes."}), 400

    updated = get_barangay_settings()
    updated["auto_session_timeout"] = enabled
    updated["session_timeout_minutes"] = minutes
    updated["updated_at"] = manila_now().isoformat()
    cloud_saved = _save_barangay_settings_store(updated)
    _SESSION_TIMEOUT_CACHE.update({"enabled": enabled, "minutes": minutes, "ts": time.time()})

    record_audit_log(
        "UPDATE_ACCESS_CONTROL",
        "Security",
        f"Updated Auto Session Timeout: {'Enabled' if enabled else 'Disabled'} ({minutes} min inactivity).",
        severity="info",
    )
    resp = make_response(jsonify({
        "data": {
            "auto_session_timeout": enabled,
            "session_timeout_minutes": minutes,
        },
        "cloud_persisted": cloud_saved,
    }))
    resp.headers["Cache-Control"] = "no-cache, no-store, must-revalidate"
    return resp


@app.get("/api/settings/barangay")
@login_required
def api_get_barangay_settings():
    resp = make_response(jsonify({"data": get_barangay_settings()}))
    resp.headers["Cache-Control"] = "no-cache, no-store, must-revalidate"
    return resp


@app.put("/api/settings/barangay")
@module_required("Settings")
def api_update_barangay_settings():
    user = current_user() or {}
    if str(user.get("role") or "").lower() not in ("super_admin", "admin"):
        return jsonify({"error": "Only the Barangay Captain or Barangay Secretary can update barangay profile settings."}), 403
    payload = request.get_json(silent=True) or {}
    current = get_barangay_settings()
    updated = dict(current)
    for field in ("barangay_name", "municipality", "province", "punong_barangay", "contact_number", "email_address"):
        if field in payload and str(payload[field] or "").strip():
            updated[field] = str(payload[field]).strip()[:180]
    if "official_on_duty" in payload:
        updated["official_on_duty"] = str(payload.get("official_on_duty") or "").strip()[:180]
    for coord in ("latitude", "longitude"):
        if coord in payload and payload[coord] not in (None, ""):
            try:
                updated[coord] = float(payload[coord])
            except (ValueError, TypeError):
                return jsonify({"error": f"{coord} must be a valid number."}), 400
    updated["updated_at"] = manila_now().isoformat()

    cloud_saved = _save_barangay_settings_store(updated)

    record_audit_log(
        "UPDATE_BARANGAY_SETTINGS",
        "Settings",
        f"Updated barangay profile: {updated['barangay_name']}, {updated['municipality']}, {updated['province']} (Punong Barangay: {updated['punong_barangay']}, Official on Duty: {updated.get('official_on_duty') or 'Auto'}).",
        severity="info",
    )
    resp = make_response(jsonify({"data": updated, "cloud_persisted": cloud_saved}))
    resp.headers["Cache-Control"] = "no-cache, no-store, must-revalidate"
    return resp


@app.post("/api/system/restore")
@module_required("Settings")
def api_system_restore():
    user = current_user() or {}
    if str(user.get("role") or "").lower() != "super_admin":
        return jsonify({"error": "Only the Super Admin (Barangay Captain) can perform database restore."}), 403
    payload = request.get_json(silent=True) or {}
    if not isinstance(payload, dict):
        return jsonify({"error": "Invalid backup JSON payload."}), 400

    restored = {"residents": 0, "documents": 0, "concerns": 0, "announcements": 0}
    skipped = 0

    # Safe additive restore for residents (skip existing full_name + household)
    try:
        existing_res = supabase_repository.list_residents() or []
        existing_res_keys = {
            (_norm_person_name(r.get("full_name")), str(r.get("household") or "").strip().upper())
            for r in existing_res
        }
        for r in (payload.get("residents") or []):
            if not isinstance(r, dict) or not str(r.get("full_name") or "").strip():
                continue
            key = (_norm_person_name(r.get("full_name")), str(r.get("household") or "UNASSIGNED").strip().upper())
            if key in existing_res_keys:
                skipped += 1
                continue
            clean = {
                k: v for k, v in r.items()
                if k not in ("id", "resident_id", "created_at") and not str(k).startswith("_")
            }
            clean.setdefault("address", "Barangay")
            clean.setdefault("age", 18)
            clean.setdefault("gender", "Other")
            clean.setdefault("status", "Verified")
            try:
                supabase_repository.add_resident(clean)
                existing_res_keys.add(key)
                restored["residents"] += 1
            except Exception:
                skipped += 1
    except Exception:
        pass

    # Safe additive restore for announcements
    try:
        existing_ann = supabase_repository.list_table("announcements", "created_at") or []
        existing_ann_titles = {str(a.get("title") or "").strip().lower() for a in existing_ann}
        for a in (payload.get("announcements") or []):
            if not isinstance(a, dict) or not str(a.get("title") or "").strip():
                continue
            t_low = str(a.get("title")).strip().lower()
            if t_low in existing_ann_titles:
                skipped += 1
                continue
            clean = {k: v for k, v in a.items() if k not in ("id", "created_at") and not str(k).startswith("_")}
            clean.setdefault("category", "General")
            clean.setdefault("author", user.get("full_name") or "Administrator")
            try:
                supabase_repository.insert_row("announcements", clean)
                existing_ann_titles.add(t_low)
                restored["announcements"] += 1
            except Exception:
                skipped += 1
    except Exception:
        pass

    record_audit_log(
        "SYSTEM_RESTORE",
        "Settings",
        f"Restored backup snapshot: {restored['residents']} residents, {restored['announcements']} announcements added ({skipped} existing skipped).",
        severity="warning",
    )
    return jsonify({"data": {"restored": restored, "skipped": skipped}})


DEFAULT_BARANGAY_WEATHER = {
    "current": {
        "temperature_2m": 29.5,
        "relative_humidity_2m": 74,
        "precipitation": 0.0,
        "wind_speed_10m": 10.5,
        "visibility": 40000.0,
        "weather_code": 1,
    },
    "location": "Barangay Don Felipe Larrazabal, Ormoc City",
    "fallback": True,
}


@app.get("/api/weather")
@login_required
def weather():
    brgy_cfg = get_barangay_settings()
    default_lat = float(brgy_cfg.get("latitude") or 11.0050)
    default_lon = float(brgy_cfg.get("longitude") or 124.6075)
    brgy_loc_label = f"{brgy_cfg['barangay_name']}, {brgy_cfg['municipality']}, {brgy_cfg['province']}"
    try:
        lat_val = request.args.get("lat")
        lon_val = request.args.get("lon")
        latitude = float(lat_val) if lat_val is not None and str(lat_val).strip() else default_lat
        longitude = float(lon_val) if lon_val is not None and str(lon_val).strip() else default_lon
    except (ValueError, TypeError):
        latitude = default_lat
        longitude = default_lon

    params = {
        "latitude": latitude,
        "longitude": longitude,
        "current": "temperature_2m,apparent_temperature,relative_humidity_2m,precipitation,rain,weather_code,wind_speed_10m,wind_gusts_10m,wind_direction_10m,visibility,cloud_cover,is_day",
        "hourly": "temperature_2m,apparent_temperature,precipitation_probability,precipitation,weather_code,wind_speed_10m,uv_index",
        "daily": "weather_code,temperature_2m_max,temperature_2m_min,apparent_temperature_max,precipitation_sum,precipitation_probability_max,wind_speed_10m_max,uv_index_max,sunrise,sunset",
        "forecast_days": 7,
        "timezone": "Asia/Manila",
    }
    try:
        with httpx.Client(timeout=6.0) as client:
            resp = client.get("https://api.open-meteo.com/v1/forecast", params=params)
            resp.raise_for_status()
            weather_data = resp.json()
            is_default = (abs(latitude - default_lat) < 0.01 and abs(longitude - default_lon) < 0.01)
            weather_data["location"] = brgy_loc_label if is_default else "Detected Location"
            weather_data["source"] = "Open-Meteo Live Weather Telemetry (Verify PAGASA)"
            weather_data["source_url"] = "https://bagong.pagasa.dost.gov.ph/weather"
            weather_data["fetched_at"] = manila_now().isoformat()
            try:
                supabase_repository.offline_store.set_meta("last_weather_json", json.dumps(weather_data, default=str))
            except Exception:
                pass
            return jsonify({"data": weather_data})
    except Exception as error:
        cached_raw = supabase_repository.offline_store.get_meta("last_weather_json")
        if cached_raw:
            try:
                cached_wx = json.loads(cached_raw)
                cached_wx["source"] = "Offline Cached Telemetry (Last synchronized weather)"
                cached_wx["offline_cached"] = True
                return jsonify({"data": cached_wx, "offline_cached": True})
            except Exception:
                pass
        fallback = dict(DEFAULT_BARANGAY_WEATHER)
        fallback["fetched_at"] = manila_now().isoformat()
        fallback["source"] = "Fallback Telemetry (Live feed unavailable)"
        fallback["error_note"] = str(error)
        return jsonify({"data": fallback, "fallback": True})


@app.post("/api/weather/ai-assistant")
@login_required
def weather_ai_assistant():
    payload = request.get_json(silent=True) or {}
    question = str(payload.get("message") or "").strip()
    language = str(payload.get("language") or "auto").strip().lower()
    weather_ctx = payload.get("weather") or {}
    advisory_ctx = payload.get("advisory") or {}
    history = payload.get("history") or []

    if not question:
        return jsonify({"error": "Please enter a question"}), 400

    low_q = question.lower()
    if any(w in low_q for w in ("unsa", "pasabot", "kusog", "buhaton", "karon", "ugma", "diri", "salamat", "palihug", "kanus-a", "linog", "kilat", "dalugdog", "pwede", "muulan", "mag-ulan", "mag ulan", "unya", "init", "tugnaw", "bahaan", "laba", "byahe", "dagat", "pila")):
        language = "cebuano"
    elif any(w in low_q for w in ("ano", "ibig sabihin", "gawin", "ligtas", "babala", "ngayon", "bukas", "paano", "kailan", "lindol", "kidlat", "kulog", "uulan", "mamaya", "mainit", "malamig", "klase", "biyahe", "maglaba")):
        language = "filipino"
    elif any(w in low_q for w in ("what", "when", "will", "should", "how", "is it", "can i", "forecast", "tomorrow", "today", "tonight", "heat index", "humidity", "visibility", "typhoon", "rainfall", "umbrella", "safe")):
        language = "english"
    elif language not in ("cebuano", "filipino", "english"):
        language = "english"

    def _num(val, default=0.0):
        try:
            return float(val)
        except (TypeError, ValueError):
            return default

    temp_f = _num(weather_ctx.get("temperature_2m"), 0.0)
    feels_f = _num(weather_ctx.get("apparent_temperature"), temp_f)
    rain_24h = _num(weather_ctx.get("rainfall_24h", weather_ctx.get("precipitation", 0)), 0.0)
    wind_f = _num(weather_ctx.get("wind_speed_10m"), 0.0)
    gust_f = _num(weather_ctx.get("wind_gusts_10m"), wind_f)
    wind_deg = _num(weather_ctx.get("wind_direction_10m"), 0.0)
    hum_f = _num(weather_ctx.get("relative_humidity_2m"), 0.0)
    vis_km = weather_ctx.get("visibility_km", "N/A")
    cloud_f = _num(weather_ctx.get("cloud_cover"), 0.0)
    uv_now = _num(weather_ctx.get("uv_index"), 0.0)
    cond = str(weather_ctx.get("condition") or "Current weather")
    next6 = weather_ctx.get("next6") or []
    hourly24 = weather_ctx.get("hourly24") or next6
    daily7 = weather_ctx.get("daily7") or []
    adv_source = advisory_ctx.get("source") or "Open-Meteo / PAGASA"
    updated_at = weather_ctx.get("fetched_at") or manila_now().isoformat()

    compass_dirs = ["N", "NE", "E", "SE", "S", "SW", "W", "NW"]
    wind_dir_label = compass_dirs[int(((wind_deg + 22.5) % 360) // 45)]

    def _heat_category(hi_c: float, lang: str) -> str:
        if hi_c >= 52:
            return {"cebuano": "Extreme Danger (grabe ka peligro sa heat stroke)", "filipino": "Extreme Danger (napakataas na panganib ng heat stroke)"}.get(lang, "Extreme Danger (heat stroke imminent)")
        if hi_c >= 42:
            return {"cebuano": "Danger (posible ang heat cramps ug heat exhaustion)", "filipino": "Danger (posible ang heat cramps at heat exhaustion)"}.get(lang, "Danger (heat cramps/exhaustion likely)")
        if hi_c >= 33:
            return {"cebuano": "Extreme Caution (pag-inom kanunay og tubig)", "filipino": "Extreme Caution (uminom palagi ng tubig)"}.get(lang, "Extreme Caution (stay hydrated & limit midday sun)")
        if hi_c >= 27:
            return {"cebuano": "Caution (medyo init kon magdugay sa gawas)", "filipino": "Caution (bahagyang mainit sa labas)"}.get(lang, "Caution (fatigue possible with prolonged exposure)")
        return {"cebuano": "Komportable / Normal", "filipino": "Komportable / Normal"}.get(lang, "Comfortable / Normal")

    system_instruction = (
        "You are the SmartBarangay AI Weather Assistant for Barangay Don Felipe Larrazabal, Ormoc City, Leyte, Philippines. "
        f"Respond naturally, accurately, and thoroughly in {language.title()} to ANY question the user asks—whether about specific times, "
        "tomorrow/weekly forecasts, heat index, UV, rain/flooding, typhoons, travel, laundry, farming, fishing, class suspensions (DepEd DO 37), "
        "safety preparedness, or general weather science. "
        "Ground all local answers in the LIVE telemetry provided below and cite exact numbers when helpful. "
        "Strict responsibility rules: NEVER fabricate official PAGASA, PHIVOLCS, DENR-MGB, or NDRRMC warnings; never claim AI can predict exact earthquakes or landslides; "
        "always remind users to verify formal warnings directly on official government portals when relevant. "
        "Keep responses clear, structured, and easy to read (3–6 concise sentences or short bullet points).\n\n"
        f"LIVE TELEMETRY (Barangay Don Felipe Larrazabal, Ormoc City, Leyte | Updated {updated_at}):\n"
        f"- Current: {temp_f:.1f}°C (Feels like / Heat Index: {feels_f:.1f}°C), Condition: {cond}, Humidity: {hum_f:.0f}%, "
        f"Wind: {wind_f:.1f} km/h (gusts {gust_f:.1f} km/h from {wind_dir_label}), Cloud cover: {cloud_f:.0f}%, Visibility: {vis_km} km, UV: {uv_now:.1f}, 24h Rainfall: {rain_24h:.1f} mm.\n"
        f"- Next 24h Hourly Forecast: {json.dumps(hourly24[:16])}\n"
        f"- 7-Day Daily Forecast: {json.dumps(daily7[:7])}\n"
    )

    answer = ""
    ai_provider = None

    # 1. Try Gemini API if configured
    gemini_key = os.getenv("GEMINI_API_KEY", "").strip()
    if gemini_key and not answer:
        chat_turns = []
        for h in history[-6:]:
            r = "model" if h.get("role") == "bot" else "user"
            txt = str(h.get("text") or "").strip()
            if txt:
                chat_turns.append({"role": r, "parts": [{"text": txt}]})
        chat_turns.append({"role": "user", "parts": [{"text": question}]})
        for model_name in ("gemini-2.5-flash", "gemini-2.0-flash"):
            try:
                with httpx.Client(timeout=8.0) as client:
                    g_resp = client.post(
                        f"https://generativelanguage.googleapis.com/v1beta/models/{model_name}:generateContent",
                        params={"key": gemini_key},
                        json={
                            "system_instruction": {"parts": [{"text": system_instruction}]},
                            "contents": chat_turns,
                            "generationConfig": {"temperature": 0.4, "maxOutputTokens": 450},
                        },
                    )
                    if g_resp.is_success:
                        g_json = g_resp.json()
                        cand = (g_json.get("candidates") or [{}])[0]
                        parts = (cand.get("content") or {}).get("parts") or [{}]
                        answer = (parts[0].get("text") or "").strip()
                        if answer:
                            ai_provider = f"Gemini AI + Open-Meteo / PAGASA"
                            break
            except Exception:
                continue

    # 2. Try Groq or OpenAI if configured
    if not answer:
        for env_key, base_url, model_id, label in (
            ("GROQ_API_KEY", "https://api.groq.com/openai/v1/chat/completions", "llama-3.3-70b-versatile", "Groq AI + Open-Meteo / PAGASA"),
            ("OPENAI_API_KEY", "https://api.openai.com/v1/chat/completions", "gpt-4o-mini", "OpenAI + Open-Meteo / PAGASA"),
        ):
            api_key = os.getenv(env_key, "").strip()
            if not api_key:
                continue
            try:
                msgs = [{"role": "system", "content": system_instruction}]
                for h in history[-6:]:
                    r = "assistant" if h.get("role") == "bot" else "user"
                    txt = str(h.get("text") or "").strip()
                    if txt:
                        msgs.append({"role": r, "content": txt})
                msgs.append({"role": "user", "content": question})
                with httpx.Client(timeout=8.0) as client:
                    o_resp = client.post(
                        base_url,
                        headers={"Authorization": f"Bearer {api_key}", "Content-Type": "application/json"},
                        json={"model": model_id, "messages": msgs, "temperature": 0.4, "max_tokens": 450},
                    )
                    if o_resp.is_success:
                        o_json = o_resp.json()
                        answer = (((o_json.get("choices") or [{}])[0].get("message") or {}).get("content") or "").strip()
                        if answer:
                            ai_provider = label
                            break
            except Exception:
                continue

    # 3. Deep Data-Driven Local Intelligence Engine (accurate live hourly/daily reasoning even without external LLM key)
    if not answer:
        peak_rain_hr = max(hourly24[:12], key=lambda h: (_num(h.get("rain"), 0), _num(h.get("prob"), 0)), default=None)
        max_prob_12h = max((_num(h.get("prob"), 0) for h in hourly24[:12]), default=0)
        total_rain_12h = sum(_num(h.get("rain"), 0) for h in hourly24[:12])
        today_daily = daily7[0] if len(daily7) > 0 else {}
        tomorrow_daily = daily7[1] if len(daily7) > 1 else {}

        # Check specific clock time in question (e.g., "3pm", "alas 4", "15:00")
        time_match = re.search(r"\b(?:alas\s*)?(\d{1,2})(?::(\d{2}))?\s*(am|pm|sa\s+buntag|sa\s+hapon|sa\s+gabii|ng\s+umaga|ng\s+hapon|ng\s+gabi)?\b", low_q)
        matched_hour_entry = None
        if time_match and any(k in low_q for k in ("am", "pm", "alas", ":", "hapon", "gabii", "gabi", "buntag", "umaga", "time", "oras")):
            hr_num = int(time_match.group(1))
            meridiem = (time_match.group(3) or "").strip()
            if 1 <= hr_num <= 23:
                if meridiem in ("pm", "sa hapon", "sa gabii", "ng hapon", "ng gabi") and hr_num < 12:
                    hr_num += 12
                elif meridiem in ("am", "sa buntag", "ng umaga") and hr_num == 12:
                    hr_num = 0
                for h in hourly24:
                    iso = str(h.get("iso") or "")
                    if len(iso) >= 13 and iso[11:13].isdigit() and int(iso[11:13]) == hr_num:
                        matched_hour_entry = h
                        break

        if matched_hour_entry:
            hl = matched_hour_entry.get("label", "")
            ht = matched_hour_entry.get("temp", f"{temp_f:.1f}°C")
            hp = int(_num(matched_hour_entry.get("prob"), 0))
            hr = _num(matched_hour_entry.get("rain"), 0)
            hw = _num(matched_hour_entry.get("wind"), wind_f)
            if language == "cebuano":
                answer = (
                    f"Sa alas {hl} sa Barangay Don Felipe Larrazabal:\n"
                    f"• Temperatura: {ht} · Tsansa sa ulan: {hp}% ({hr:.1f} mm) · Hangin: {hw:.1f} km/h.\n"
                    f"{'Posible ang ulan anang orasa—pagdala og payong o raincoat.' if hp >= 50 or hr >= 0.5 else 'Ubos ang tsansa sa ulan anang orasa, pero bantayi gihapon ang kalit nga pagbag-o sa panahon.'}"
                )
            elif language == "filipino":
                answer = (
                    f"Pagdating ng {hl} sa Barangay Don Felipe Larrazabal:\n"
                    f"• Temperatura: {ht} · Tsansa ng ulan: {hp}% ({hr:.1f} mm) · Hangin: {hw:.1f} km/h.\n"
                    f"{'May mataas na tsansang umulan sa oras na iyan—magdala ng payong o kapote.' if hp >= 50 or hr >= 0.5 else 'Mababa ang tsansa ng ulan sa oras na iyan, ngunit manatiling handa sa biglaang pagbabago ng panahon.'}"
                )
            else:
                answer = (
                    f"Forecast for {hl} in Barangay Don Felipe Larrazabal:\n"
                    f"• Temperature: {ht} · Rain chance: {hp}% ({hr:.1f} mm) · Wind: {hw:.1f} km/h.\n"
                    f"{'Rain is likely around that hour—bring an umbrella or rain gear.' if hp >= 50 or hr >= 0.5 else 'Rain risk is relatively low at that hour, though brief local showers can still form.'}"
                )
        elif any(k in low_q for k in ("tomorrow", "ugma", "bukas", "next week", "7 day", "7-day", "semana", "weekend", "sabado", "dominggo", "linggo")):
            if any(k in low_q for k in ("7 day", "7-day", "week", "semana", "weekend", "sabado", "dominggo", "linggo")) and len(daily7) >= 3:
                lines = [
                    f"• {d.get('day')}: {d.get('min')}–{d.get('max')}°C, rain {d.get('prob')}% ({d.get('rain')} mm), wind {d.get('wind')} km/h"
                    for d in daily7[:5]
                ]
                header = {"cebuano": "5-Day Outlook sa Ormoc City:", "filipino": "5-Day Outlook sa Ormoc City:"}.get(language, "5-Day Weather Outlook for Ormoc City:")
                answer = header + "\n" + "\n".join(lines)
            elif tomorrow_daily:
                if language == "cebuano":
                    answer = (
                        f"Forecast ugma ({tomorrow_daily.get('day')}) sa Barangay Don Felipe Larrazabal:\n"
                        f"• Temperatura: {tomorrow_daily.get('min')}°C hangtod {tomorrow_daily.get('max')}°C (Heat Index: {tomorrow_daily.get('feels_max')}°C)\n"
                        f"• Tsansa sa ulan: {tomorrow_daily.get('prob')}% ({tomorrow_daily.get('rain')} mm) · Max Hangin: {tomorrow_daily.get('wind')} km/h · UV: {tomorrow_daily.get('uv')}."
                    )
                elif language == "filipino":
                    answer = (
                        f"Forecast bukas ({tomorrow_daily.get('day')}) sa Barangay Don Felipe Larrazabal:\n"
                        f"• Temperatura: {tomorrow_daily.get('min')}°C hanggang {tomorrow_daily.get('max')}°C (Heat Index: {tomorrow_daily.get('feels_max')}°C)\n"
                        f"• Tsansa ng ulan: {tomorrow_daily.get('prob')}% ({tomorrow_daily.get('rain')} mm) · Max Hangin: {tomorrow_daily.get('wind')} km/h · UV: {tomorrow_daily.get('uv')}."
                    )
                else:
                    answer = (
                        f"Tomorrow's outlook ({tomorrow_daily.get('day')}) for Barangay Don Felipe Larrazabal:\n"
                        f"• Temperature: {tomorrow_daily.get('min')}°C to {tomorrow_daily.get('max')}°C (Peak Heat Index: {tomorrow_daily.get('feels_max')}°C)\n"
                        f"• Rain chance: {tomorrow_daily.get('prob')}% ({tomorrow_daily.get('rain')} mm) · Max Wind: {tomorrow_daily.get('wind')} km/h · Max UV: {tomorrow_daily.get('uv')}."
                    )
            else:
                answer = f"Current reading: {temp_f:.1f}°C ({cond}), 24h rain {rain_24h:.1f} mm."
        elif any(k in low_q for k in ("laba", "laundry", "sampay", "dry clothes", "manglaba", "maglaba")):
            good_dry = max_prob_12h < 50 and total_rain_12h < 1.0
            peak_txt = f"{peak_rain_hr.get('label')} ({int(_num(peak_rain_hr.get('prob')))}%)" if peak_rain_hr else "later"
            if language == "cebuano":
                answer = (
                    f"{'Oo, maayo pa maglaba ug magbulad karon!' if good_dry else 'Pag-amping sa pagbulad sa gawas karon.'} "
                    f"Karon {temp_f:.1f}°C ({cond}), humidity {hum_f:.0f}%, ug ang kinatas-ang tsansa sa ulan sa sunod 12 ka oras kay {int(max_prob_12h)}% (bandang {peak_txt}). "
                    f"{' dali ra mauga ang sinina.' if good_dry else 'Mas maayo nga adunay silong o bantayan ang sinina inig ' + peak_txt + '.'}"
                )
            elif language == "filipino":
                answer = (
                    f"{'Oo, maganda ang panahon para maglaba at magsampay ngayon!' if good_dry else 'Mag-ingat sa pagsasampay sa labas ngayon.'} "
                    f"Kasalukuyang {temp_f:.1f}°C ({cond}), humidity {hum_f:.0f}%, at pinakamataas na tsansa ng ulan sa susunod na 12 oras ay {int(max_prob_12h)}% (bandang {peak_txt})."
                )
            else:
                answer = (
                    f"{'Yes, conditions are good for doing laundry and line-drying right now.' if good_dry else 'Caution with outdoor drying today.'} "
                    f"It is currently {temp_f:.1f}°C ({cond}) with {hum_f:.0f}% humidity, and peak rain probability over the next 12 hours is {int(max_prob_12h)}% around {peak_txt}."
                )
        elif any(k in low_q for k in ("byahe", "biyahe", "travel", "motor", "drive", "commute", "boat", "dagat", "fishing", "fish", "pangisda", "lakaw", "jog", "outdoor", "picnic")):
            is_sea = any(k in low_q for k in ("boat", "dagat", "fishing", "fish", "pangisda", "sea"))
            wind_risk = gust_f >= 35 or wind_f >= 25
            rain_risk = max_prob_12h >= 65 or total_rain_12h >= 5.0
            if language == "cebuano":
                if is_sea:
                    answer = f"Para sa paglawig/pangisda: Hangin karon {wind_f:.1f} km/h (gusts {gust_f:.1f} km/h gikan sa {wind_dir_label}), visibility {vis_km} km, max tsansa sa ulan {int(max_prob_12h)}%. {'Medyo kusog ang hangin—susiha una ang PAGASA Gale Warning ug PCG advisory sa Ormoc Bay.' if wind_risk else 'Kasarangan ang hangin karon, pero susiha gihapon ang opisyal nga Coast Guard/PAGASA marine advisory sa dili pa molawig.'}"
                else:
                    answer = f"Para sa byahe/gawas sa balay: {temp_f:.1f}°C ({cond}), visibility {vis_km} km, hangin {wind_f:.1f} km/h, pinakataas nga tsansa sa ulan {int(max_prob_12h)}%. {'Pagdala og raincoat/payong ug paghinay sa danlog nga dalan.' if rain_risk else 'Maayo ang kahimtang sa dalan karon; pagdala lang og tubig kon init.'}"
            elif language == "filipino":
                if is_sea:
                    answer = f"Para sa paglalayag/pangingisda: Hangin ngayon {wind_f:.1f} km/h (gusts {gust_f:.1f} km/h mula {wind_dir_label}), visibility {vis_km} km. {'Malakas ang bugso ng hangin—suriin muna ang PAGASA Gale Warning at PCG advisory.' if wind_risk else 'Katamtaman ang hangin ngayon, ngunit tiyakin pa rin ang abiso ng Coast Guard at PAGASA bago pumalaot.'}"
                else:
                    answer = f"Para sa biyahe/paglabas: {temp_f:.1f}°C ({cond}), visibility {vis_km} km, hangin {wind_f:.1f} km/h, max tsansa ng ulan {int(max_prob_12h)}%. {'Magdala ng kapote/payong at mag-ingat sa madulas na kalsada.' if rain_risk else 'Maayos ang panahon para bumiyahe ngayon; uminom ng tubig kung mainit.'}"
            else:
                if is_sea:
                    answer = f"Marine/fishing outlook: Surface wind is {wind_f:.1f} km/h (gusts {gust_f:.1f} km/h from {wind_dir_label}), visibility {vis_km} km, 12h peak rain chance {int(max_prob_12h)}%. {'Winds are gusty—verify PAGASA Gale Warnings and Philippine Coast Guard advisories before heading out.' if wind_risk else 'Winds are moderate right now, though small craft should always check PCG & PAGASA marine bulletins first.'}"
                else:
                    answer = f"Travel/outdoor outlook: Currently {temp_f:.1f}°C ({cond}), visibility {vis_km} km, wind {wind_f:.1f} km/h, peak 12h rain chance {int(max_prob_12h)}%. {'Carry rain gear and allow extra travel time for wet roads.' if rain_risk else 'Generally favorable conditions—stay hydrated if outdoors during midday heat.'}"
        elif any(k in low_q for k in ("klase", "class", "school", "suspend", "suspension", "deped", "eskwela")):
            if language == "cebuano":
                answer = (
                    f"Base sa DepEd Order No. 37, s. 2022: Awtomatiko ang suspension sa klase kon adunay opisyal nga PAGASA Tropical Cyclone Wind Signal (#1: Kindergarten; #2: K–Grade 10; #3+: tanang lebel) o Orange/Red Rainfall Warning, o kon ideklara sa LGU Ormoc City tungod sa taas nga Heat Index (≥42°C). "
                    f"Karon sa Ormoc City: {temp_f:.1f}°C (Heat Index {feels_f:.1f}°C), hangin {wind_f:.1f} km/h. Bantayi ang opisyal nga anunsyo sa Ormoc City LGU ug DepEd."
                )
            elif language == "filipino":
                answer = (
                    f"Batay sa DepEd Order No. 37, s. 2022: Awtomatiko ang class suspension kapag may opisyal na PAGASA Wind Signal (#1: Kinder; #2: K–Grade 10; #3+: lahat ng antas) o Orange/Red Rainfall Warning, o kapag idineklara ng LGU Ormoc City dahil sa mataas na Heat Index (≥42°C). "
                    f"Ngayon: {temp_f:.1f}°C (Heat Index {feels_f:.1f}°C), hangin {wind_f:.1f} km/h. Laging sundin ang opisyal na abiso ng LGU at DepEd."
                )
            else:
                answer = (
                    f"Under DepEd Order No. 37, s. 2022, automatic class suspensions follow official PAGASA Wind Signals (TCWS #1: Kindergarten; #2: K–Grade 10; #3+: all levels) or Orange/Red Rainfall Warnings, while heat-related shifts/suspensions (typically ≥42°C Heat Index) are decided by Ormoc City LGU/DepEd. "
                    f"Current reading: {temp_f:.1f}°C (Heat Index {feels_f:.1f}°C), wind {wind_f:.1f} km/h. Always confirm with official Ormoc City LGU announcements."
                )
        elif any(k in low_q for k in ("heat", "init", "hot", "feels like", "uv", "sun", "tugnaw", "cold", "temp", "pila ka degrees", "sunrise", "sunset")):
            hi_cat = _heat_category(feels_f, language)
            sr = str(today_daily.get("sunrise") or "")[-5:] or "—"
            ss = str(today_daily.get("sunset") or "")[-5:] or "—"
            if language == "cebuano":
                answer = (
                    f"Temperatura ug Heat Index karon sa Barangay Don Felipe Larrazabal:\n"
                    f"• Aktwal nga temperatura: {temp_f:.1f}°C · Gibati nga kainit (Heat Index): {feels_f:.1f}°C — {hi_cat}\n"
                    f"• UV Index: {uv_now:.1f} · Humidity: {hum_f:.0f}% · Sunrise: {sr} / Sunset: {ss}.\n"
                    f"{'Likayi ang dugay nga pagpainit gikan alas 10 AM hangtod 3 PM ug pag-inom og daghang tubig.' if feels_f >= 33 else 'Kasarangan ang temperatura karon.'}"
                )
            elif language == "filipino":
                answer = (
                    f"Temperatura at Heat Index ngayon sa Barangay Don Felipe Larrazabal:\n"
                    f"• Aktwal na temperatura: {temp_f:.1f}°C · Heat Index (Feels Like): {feels_f:.1f}°C — {hi_cat}\n"
                    f"• UV Index: {uv_now:.1f} · Humidity: {hum_f:.0f}% · Sunrise: {sr} / Sunset: {ss}.\n"
                    f"{'Iwasan ang matagal na pagbibilad mula 10 AM hanggang 3 PM at uminom ng maraming tubig.' if feels_f >= 33 else 'Katamtaman ang temperatura ngayon.'}"
                )
            else:
                answer = (
                    f"Temperature & Heat Index in Barangay Don Felipe Larrazabal:\n"
                    f"• Air Temperature: {temp_f:.1f}°C · Feels Like (Heat Index): {feels_f:.1f}°C — {hi_cat}\n"
                    f"• UV Index: {uv_now:.1f} · Humidity: {hum_f:.0f}% · Sunrise: {sr} / Sunset: {ss}.\n"
                    f"{'Limit prolonged direct sun exposure between 10 AM and 3 PM and stay well hydrated.' if feels_f >= 33 else 'Thermal conditions are currently moderate.'}"
                )
        elif any(k in low_q for k in ("heavy rain", "rainfall", "yellow", "orange", "red", "baha", "flood")):
            peak_txt = f"{peak_rain_hr.get('label')} ({int(_num(peak_rain_hr.get('prob')))}%, {_num(peak_rain_hr.get('rain')):.1f} mm)" if peak_rain_hr else "none expected"
            if language == "cebuano":
                answer = (
                    f"PAGASA Rainfall Warning Guide:\n"
                    f"• Yellow (7.5–15 mm/hr): Posible ang baha sa ubos nga lugar.\n"
                    f"• Orange (15–30 mm/hr): Peligro sa baha, pag-andam sa evacuation.\n"
                    f"• Red (>30 mm/hr): Grabe nga baha, pag-evacuate dayon.\n"
                    f"Live data karon: 24h ulan {rain_24h:.1f} mm, peak rain window sa sunod 12h kay {peak_txt}."
                )
            elif language == "filipino":
                answer = (
                    f"PAGASA Rainfall Warning Guide:\n"
                    f"• Yellow (7.5–15 mm/hr): Posibleng pagbaha sa mabababang lugar.\n"
                    f"• Orange (15–30 mm/hr): Nagbabantang pagbaha, maghanda sa paglikas.\n"
                    f"• Red (>30 mm/hr): Matinding pagbaha, lumikas agad.\n"
                    f"Live data ngayon: 24h ulan {rain_24h:.1f} mm, pinakamataas na tsansa ng ulan sa 12h: {peak_txt}."
                )
            else:
                answer = (
                    f"PAGASA Rainfall Warning Levels:\n"
                    f"• Yellow (7.5–15 mm/hr): Flooding possible in low-lying areas.\n"
                    f"• Orange (15–30 mm/hr): Flooding threatening; prepare to evacuate.\n"
                    f"• Red (>30 mm/hr): Serious flooding expected; evacuate immediately.\n"
                    f"Live Ormoc reading: 24h rainfall {rain_24h:.1f} mm; highest 12h rain window is {peak_txt}."
                )
        elif any(k in low_q for k in ("ulan", "uwan", "rain", "umbrella", "payong", "forecast", "later", "tonight", "afternoon", "hapon", "gabii", "gabi", "buntag", "morning", "unya", "mamaya", "next", "hour")):
            summary_6h = " · ".join(f"{h.get('label')}: {h.get('temp')} ({int(_num(h.get('prob')))}%)" for h in next6[:6]) if next6 else f"{temp_f:.1f}°C"
            peak_txt = f"{peak_rain_hr.get('label')} ({int(_num(peak_rain_hr.get('prob')))}%)" if peak_rain_hr else "—"
            if language == "cebuano":
                answer = (
                    f"Forecast sa sunod nga 6 ka oras sa Barangay Don Felipe Larrazabal:\n{summary_6h}\n"
                    f"• Pinakataas nga tsansa sa ulan (12h): {int(max_prob_12h)}% bandang {peak_txt} · 24h total: {rain_24h:.1f} mm.\n"
                    f"{'Mas maayo magdala og payong kon mogawas.' if max_prob_12h >= 45 else 'Ubos ang tsansa sa kusog nga ulan sa sunod nga mga oras.'}"
                )
            elif language == "filipino":
                answer = (
                    f"Susunod na 6-hour forecast sa Barangay Don Felipe Larrazabal:\n{summary_6h}\n"
                    f"• Pinakamataas na tsansa ng ulan (12h): {int(max_prob_12h)}% bandang {peak_txt} · 24h total: {rain_24h:.1f} mm.\n"
                    f"{'Magdala ng payong kung lalabas.' if max_prob_12h >= 45 else 'Mababa ang tsansa ng malakas na ulan sa susunod na mga oras.'}"
                )
            else:
                answer = (
                    f"Next 6-hour outlook for Barangay Don Felipe Larrazabal:\n{summary_6h}\n"
                    f"• Peak 12h rain probability: {int(max_prob_12h)}% around {peak_txt} · 24h rainfall total: {rain_24h:.1f} mm.\n"
                    f"{'Bringing an umbrella is recommended if heading out.' if max_prob_12h >= 45 else 'Heavy rain risk is low over the next few hours.'}"
                )
        elif any(k in low_q for k in ("typhoon", "bagyo", "signal", "tcws", "wind", "hangin", "storm", "gust")):
            if language == "cebuano":
                answer = (
                    f"Kahimtang sa hangin karon sa Barangay Don Felipe Larrazabal: {wind_f:.1f} km/h (gusts hangtod {gust_f:.1f} km/h gikan sa {wind_dir_label}).\n"
                    f"PAGASA Wind Signals: #1 (39–61 km/h), #2 (62–88 km/h), #3 (89–117 km/h), #4 (118–184 km/h), #5 (≥185 km/h).\n"
                    "Susiha kanunay ang opisyal nga PAGASA Severe Weather Bulletin para sa eksaktong track sa bagyo."
                )
            elif language == "filipino":
                answer = (
                    f"Lakas ng hangin ngayon sa Barangay Don Felipe Larrazabal: {wind_f:.1f} km/h (bugso hanggang {gust_f:.1f} km/h mula {wind_dir_label}).\n"
                    f"PAGASA Wind Signals: #1 (39–61 km/h), #2 (62–88 km/h), #3 (89–117 km/h), #4 (118–184 km/h), #5 (≥185 km/h).\n"
                    "Suriin ang opisyal na PAGASA Severe Weather Bulletin para sa aktwal na track ng bagyo."
                )
            else:
                answer = (
                    f"Current wind in Barangay Don Felipe Larrazabal: {wind_f:.1f} km/h (gusts up to {gust_f:.1f} km/h from {wind_dir_label}).\n"
                    f"PAGASA TCWS thresholds: #1 (39–61), #2 (62–88), #3 (89–117), #4 (118–184), #5 (≥185 km/h).\n"
                    "Verify official PAGASA Tropical Cyclone Bulletins for active storm tracks."
                )
        elif any(k in low_q for k in ("humidity", "alisngaw", "visibility", "fog", "cloud", "panganod")):
            if language == "cebuano":
                answer = f"Live atmospheric readings sa Ormoc City: Humidity {hum_f:.0f}%, Visibility {vis_km} km, Cloud Cover {cloud_f:.0f}%, Hangin {wind_f:.1f} km/h ({wind_dir_label}). {'Medyo alimuot tungod sa taas nga humidity.' if hum_f >= 75 else 'Komportable ang lebel sa humidity karon.'}"
            elif language == "filipino":
                answer = f"Live atmospheric readings sa Ormoc City: Humidity {hum_f:.0f}%, Visibility {vis_km} km, Cloud Cover {cloud_f:.0f}%, Hangin {wind_f:.1f} km/h ({wind_dir_label}). {'Medyo maalinsangan dahil sa mataas na humidity.' if hum_f >= 75 else 'Komportable ang antas ng humidity ngayon.'}"
            else:
                answer = f"Live atmospheric readings for Ormoc City: Humidity {hum_f:.0f}%, Visibility {vis_km} km, Cloud Cover {cloud_f:.0f}%, Wind {wind_f:.1f} km/h ({wind_dir_label}). {'Air may feel muggy due to elevated humidity.' if hum_f >= 75 else 'Humidity and visibility are currently comfortable.'}"
        elif any(k in low_q for k in ("thunder", "lightning", "kidlat", "kilat", "dalugdog", "kulog")):
            if language == "cebuano":
                answer = "Safety sa Kilat ug Dalugdog: Sulod dayon sa lig-on nga balay, i-unplug ang sensitibong appliances, likayi ang mga punoan sa kahoy, poste, ug open water, ug paghulat og 30 minutos human ang kataposang dalugdog sa dili pa mogawas."
            elif language == "filipino":
                answer = "Kaligtasan sa Kidlat at Kulog: Pumasok agad sa matibay na gusali, i-unplug ang appliances, umiwas sa matataas na puno at open water, at maghintay ng 30 minuto pagkatapos ng huling kulog bago lumabas."
            else:
                answer = "Thunderstorm & Lightning Safety: Move indoors immediately, unplug sensitive electronics, avoid tall trees, metal poles, and open water, and wait 30 minutes after the last thunder before resuming outdoor activity."
        elif any(k in low_q for k in ("landslide", "earthquake", "linog", "lindol", "tsunami", "volcan")):
            if language == "cebuano":
                answer = "Responsableng Pahinumdom: Ang AI dili makatagna sa eksaktong linog o landslide. Kon maglinog, buhata ang Duck, Cover, and Hold ug palayo sa mga bildo o taas nga estruktura. Para sa opisyal nga updates, susiha ang PHIVOLCS ug DENR-MGB."
            elif language == "filipino":
                answer = "Responsableng Paalala: Hindi kayang hulaan ng AI ang eksaktong lindol o landslide. Kapag lumindol, gawin ang Duck, Cover, and Hold at lumayo sa mabibigat na bagay. Suriin ang opisyal na PHIVOLCS at DENR-MGB updates."
            else:
                answer = "Responsible Notice: AI cannot predict exact earthquakes or landslides. During shaking, perform Duck, Cover, and Hold and move away from falling hazards. Check official PHIVOLCS and DENR-MGB bulletins for verified seismic and slope alerts."
        elif any(k in low_q for k in ("safety", "tip", "tips", "prepare", "buhaton", "gawin", "evacuate", "bakwit", "kit", "go bag", "emergency", "hotline")):
            if language == "cebuano":
                answer = (
                    f"Mga Safety Tips karon ({cond}, {temp_f:.1f}°C, Heat Index {feels_f:.1f}°C):\n"
                    "1) I-andam ang Emergency Go-Bag (tubig, flashlight, first aid, tambal, importanteng IDs, powerbank).\n"
                    "2) Ayaw paglabang sa bahaan nga dalan o kusog nga sapa; paminaw sa BDRRMC Barangay Don Felipe Larrazabal.\n"
                    "3) Kon init kaayo, pag-inom og daghang tubig ug likayi ang dugay nga pagpainit."
                )
            elif language == "filipino":
                answer = (
                    f"Mga Safety Tips ngayon ({cond}, {temp_f:.1f}°C, Heat Index {feels_f:.1f}°C):\n"
                    "1) Ihanda ang Emergency Go-Bag (tubig, flashlight, first aid, gamot, mahahalagang ID, powerbank).\n"
                    "2) Huwag tumawid sa binabahang kalsada o rumaragasang ilog; makinig sa BDRRMC Barangay Don Felipe Larrazabal.\n"
                    "3) Kapag mainit, uminom ng sapat na tubig at iwasan ang matagal na pagbibilad."
                )
            else:
                answer = (
                    f"Preparedness & Safety Tips ({cond}, {temp_f:.1f}°C, Heat Index {feels_f:.1f}°C):\n"
                    "1) Keep an Emergency Go-Bag ready (water, flashlight, first aid kit, medicines, IDs, power bank).\n"
                    "2) Never cross flooded roads or swollen waterways; coordinate with BDRRMC Barangay Don Felipe Larrazabal.\n"
                    "3) Hydrate regularly during peak heat hours and verify severe alerts with PAGASA."
                )
        elif any(k in low_q for k in ("hi", "hello", "hey", "kumusta", "maayong", "help", "tabang", "tulong")) and len(low_q) < 35:
            if language == "cebuano":
                answer = f"Maayong adlaw! Live sa Barangay Don Felipe Larrazabal karon: {temp_f:.1f}°C ({cond}, Heat Index {feels_f:.1f}°C). Pwede ka mangutana bisan unsa bahin sa panahon—sama sa oras sa ulan (e.g. 'muulan ba alas 3?'), forecast ugma, paglaba, byahe, klase, bagyo, o safety tips!"
            elif language == "filipino":
                answer = f"Magandang araw! Live sa Barangay Don Felipe Larrazabal ngayon: {temp_f:.1f}°C ({cond}, Heat Index {feels_f:.1f}°C). Maaari kang magtanong kahit ano tungkol sa panahon—oras ng ulan (hal. 'uulan ba alas 3?'), bukas/7-day forecast, paglalaba, biyahe, klase, bagyo, o safety tips!"
            else:
                answer = f"Hello! Live in Barangay Don Felipe Larrazabal: {temp_f:.1f}°C ({cond}, feels like {feels_f:.1f}°C). Ask me anything about the weather—exact hours ('will it rain at 3 PM?'), tomorrow or 5-day outlook, heat index, laundry, travel/fishing, class suspensions, typhoons, or safety tips!"
        else:
            hi_cat = _heat_category(feels_f, language)
            peak_txt = f"{peak_rain_hr.get('label')} ({int(_num(peak_rain_hr.get('prob')))}%)" if peak_rain_hr else "low risk"
            tmr_txt = f"{tomorrow_daily.get('min')}–{tomorrow_daily.get('max')}°C, {tomorrow_daily.get('prob')}% rain" if tomorrow_daily else "N/A"
            if language == "cebuano":
                answer = (
                    f"Base sa live nga weather telemetry sa Barangay Don Felipe Larrazabal, Ormoc City:\n"
                    f"• Karon: {temp_f:.1f}°C ({cond}), Heat Index {feels_f:.1f}°C ({hi_cat})\n"
                    f"• Hangin: {wind_f:.1f} km/h ({wind_dir_label}) · Humidity: {hum_f:.0f}% · Visibility: {vis_km} km\n"
                    f"• Ulan (24h): {rain_24h:.1f} mm (peak 12h chance: {peak_txt}) · Ugma: {tmr_txt}.\n"
                    "Pwede pud ko nimo pangutan-on og espesipikong oras (e.g. 'alas 4'), ugma/semana, paglaba, byahe, klase, o safety tips!"
                )
            elif language == "filipino":
                answer = (
                    f"Batay sa live weather telemetry sa Barangay Don Felipe Larrazabal, Ormoc City:\n"
                    f"• Ngayon: {temp_f:.1f}°C ({cond}), Heat Index {feels_f:.1f}°C ({hi_cat})\n"
                    f"• Hangin: {wind_f:.1f} km/h ({wind_dir_label}) · Humidity: {hum_f:.0f}% · Visibility: {vis_km} km\n"
                    f"• Ulan (24h): {rain_24h:.1f} mm (peak 12h chance: {peak_txt}) · Bukas: {tmr_txt}.\n"
                    "Maaari mo rin akong tanungin ng eksaktong oras (hal. 'alas 4'), bukas/linggo, paglalaba, biyahe, klase, o safety tips!"
                )
            else:
                answer = (
                    f"Live weather analysis for Barangay Don Felipe Larrazabal, Ormoc City:\n"
                    f"• Now: {temp_f:.1f}°C ({cond}), Heat Index {feels_f:.1f}°C ({hi_cat})\n"
                    f"• Wind: {wind_f:.1f} km/h ({wind_dir_label}) · Humidity: {hum_f:.0f}% · Visibility: {vis_km} km\n"
                    f"• 24h Rain: {rain_24h:.1f} mm (peak 12h chance: {peak_txt}) · Tomorrow: {tmr_txt}.\n"
                    "You can also ask about a specific hour (e.g. '3 PM'), tomorrow or 5-day forecast, laundry, travel/sea conditions, class suspensions, or emergency safety."
                )

    return jsonify(
        {
            "data": {
                "reply": answer,
                "language": language,
                "source": ai_provider or adv_source,
                "source_url": "https://bagong.pagasa.dost.gov.ph/weather",
                "last_updated": updated_at,
                "disclaimer": "AI-assisted explanation only — not an official PAGASA warning.",
            }
        }
    )


_RESIDENT_SUFFIX_MAP = {
    "jr": "Jr.",
    "jr.": "Jr.",
    "sr": "Sr.",
    "sr.": "Sr.",
    "ii": "II",
    "iii": "III",
    "iv": "IV",
    "v": "V",
    "vi": "VI",
    "vii": "VII",
    "viii": "VIII",
}

_COMPOUND_SURNAME_PREFIXES_2 = {("de", "la"), ("de", "las"), ("de", "los")}
_COMPOUND_SURNAME_PREFIXES_1 = {
    "dela",
    "del",
    "de",
    "san",
    "santa",
    "sta",
    "sta.",
    "sto",
    "sto.",
    "santo",
    "la",
    "las",
    "los",
    "van",
    "von",
    "mc",
    "mac",
}


def _normalize_middle_initial(raw: object) -> str:
    val = " ".join(str(raw or "").strip().split())
    if not val:
        return ""
    if re.fullmatch(r"[A-Za-z]\.?", val):
        return f"{val[0].upper()}."
    return val


def _normalize_name_suffix(raw: object) -> str:
    val = " ".join(str(raw or "").strip().split())
    if not val:
        return ""
    low = val.lower()
    if low in _RESIDENT_SUFFIX_MAP:
        return _RESIDENT_SUFFIX_MAP[low]
    return val


def _compose_resident_full_name(
    first_name: object,
    middle_initial: object = "",
    last_name: object = "",
    suffix: object = "",
) -> str:
    fn = " ".join(str(first_name or "").strip().split())
    mi = _normalize_middle_initial(middle_initial)
    ln = " ".join(str(last_name or "").strip().split())
    sfx = _normalize_name_suffix(suffix)
    return " ".join(part for part in (fn, mi, ln, sfx) if part)


def _parse_resident_name_parts(full_name: object) -> dict[str, str]:
    raw = " ".join(str(full_name or "").strip().split())
    if not raw:
        return {"first_name": "", "middle_initial": "", "last_name": "", "suffix": ""}
    tokens = raw.split()
    suffix = ""
    if len(tokens) >= 2:
        last_clean = tokens[-1].strip(",")
        if last_clean.lower() in _RESIDENT_SUFFIX_MAP:
            suffix = _RESIDENT_SUFFIX_MAP[last_clean.lower()]
            tokens = tokens[:-1]
            if tokens:
                tokens[-1] = tokens[-1].rstrip(",")
    if len(tokens) == 1:
        return {"first_name": tokens[0], "middle_initial": "", "last_name": "", "suffix": suffix}
    mi_idx = -1
    for i in range(len(tokens) - 2, 0, -1):
        if re.fullmatch(r"[A-Za-z]\.?", tokens[i]):
            mi_idx = i
            break
    if mi_idx != -1:
        return {
            "first_name": " ".join(tokens[:mi_idx]),
            "middle_initial": _normalize_middle_initial(tokens[mi_idx]),
            "last_name": " ".join(tokens[mi_idx + 1:]),
            "suffix": suffix,
        }
    surname_start = len(tokens) - 1
    if (
        len(tokens) >= 4
        and (tokens[-3].lower(), tokens[-2].lower()) in _COMPOUND_SURNAME_PREFIXES_2
    ):
        surname_start = len(tokens) - 3
    elif len(tokens) >= 3 and tokens[-2].lower() in _COMPOUND_SURNAME_PREFIXES_1:
        surname_start = len(tokens) - 2
    return {
        "first_name": " ".join(tokens[:surname_start]),
        "middle_initial": "",
        "last_name": " ".join(tokens[surname_start:]),
        "suffix": suffix,
    }


def _extract_resident_surname(resident_or_name: object) -> str:
    if isinstance(resident_or_name, dict):
        explicit_last = " ".join(str(resident_or_name.get("last_name") or "").strip().split())
        if explicit_last:
            return explicit_last.lower()
        parsed = _parse_resident_name_parts(resident_or_name.get("full_name"))
    else:
        parsed = _parse_resident_name_parts(resident_or_name)
    return (parsed.get("last_name") or "").strip().lower()


def _resolve_household_for_resident(
    full_name: str,
    raw_household: str | None,
    is_head: bool,
    current_id: int | None = None,
    last_name: str | None = None,
) -> str:
    cleaned_hh = (raw_household or "").strip()
    if cleaned_hh and cleaned_hh != "UNASSIGNED":
        return cleaned_hh

    surname = " ".join(str(last_name or "").strip().split()).lower() or _extract_resident_surname(full_name)
    if not surname and not is_head:
        return "UNASSIGNED"

    try:
        all_residents = supabase_repository.list_residents()
    except Exception:
        all_residents = []

    if not is_head and surname:
        for r in all_residents:
            if current_id is not None and r.get("id") == current_id:
                continue
            r_hh = (r.get("household") or "").strip()
            if not r_hh or r_hh == "UNASSIGNED":
                continue
            if _extract_resident_surname(r) == surname:
                return r_hh

    existing_hhs = {
        str(r.get("household") or "").strip()
        for r in all_residents
        if r.get("household")
    }
    next_num = 100 + (current_id or (len(all_residents) + 1))
    while f"HH-{next_num:04d}" in existing_hhs:
        next_num += 1
    return f"HH-{next_num:04d}"


def _build_resident_sector_string(
    *,
    is_head: bool,
    is_pwd: bool,
    is_senior: bool,
    is_lgbt: bool,
    is_solo_parent: bool,
    is_pregnant: bool,
    is_young_parent: bool,
    is_4ps: bool,
    age: int,
) -> str:
    sectors: list[str] = []
    if is_head:
        sectors.append("Leader")
    if is_pwd:
        sectors.append("PWD")
    if is_senior or age >= 60:
        sectors.append("Senior Citizen")
    if is_lgbt:
        sectors.append("LGBT")
    if is_solo_parent:
        sectors.append("Solo Parent")
    if is_pregnant:
        sectors.append("Pregnant")
    if is_young_parent:
        sectors.append("Young Parent")
    if is_4ps:
        sectors.append("4Ps")
    if age < 18:
        sectors.append("Minor")
    elif age < 60:
        sectors.append("Adult")
    return ", ".join(sectors)


def _generate_resident_temp_password(length: int = 12) -> str:
    """Generate a cryptographically secure one-time temporary password for personal handover."""
    upper = "ABCDEFGHJKLMNPQRSTUVWXYZ"
    lower = "abcdefghijkmnopqrstuvwxyz"
    digits = "23456789"
    symbols = "@#$%&*!"
    all_chars = upper + lower + digits + symbols
    chars = [
        secrets.choice(upper),
        secrets.choice(lower),
        secrets.choice(digits),
        secrets.choice(symbols),
    ] + [secrets.choice(all_chars) for _ in range(max(4, length - 4))]
    secrets.SystemRandom().shuffle(chars)
    return "".join(chars)


def _send_resident_registration_confirmation_email(to_email: str, full_name: str, reference_number: str | None = None) -> dict:
    """Send a registration confirmation email ONLY — never includes username, password, or login credentials."""
    brgy = get_barangay_settings()
    brgy_name = brgy.get("barangay_name") or "Barangay Don Felipe Larrazabal"
    municipality = brgy.get("municipality") or "Ormoc City"
    province = brgy.get("province") or "Leyte"
    ref_line = f"Your Unique 10-Digit Reference Number: {reference_number}\n\n" if reference_number else ""
    subject = f"SmartBarangay Registration Confirmation - {brgy_name}"
    body = (
        f"Dear {full_name},\n\n"
        f"Welcome to SmartBarangay!\n\n"
        f"This email confirms that your resident profile has been successfully registered and activated "
        f"in the SmartBarangay system of {brgy_name}, {municipality}, {province}.\n\n"
        f"{ref_line}"
        f"Your SmartBarangay application account has been prepared and linked to your official resident record.\n\n"
        f"Next Step - Log In to the SmartBarangay App:\n"
        f"Use your unique 10-digit Reference Number to log in to the SmartBarangay app. "
        f"If you need assistance or initial login credentials, please visit the Barangay Office "
        f"personally with a valid ID.\n\n"
        f"Thank you,\n"
        f"{brgy_name} Administration"
    )
    return _send_gmail_notification(
        to_email=to_email,
        subject=subject,
        body=body,
        resident_name=full_name,
    )


@app.post("/api/residents")
@module_required("Residents")
def create_resident():
    payload = request.get_json(silent=True) or {}
    if "sex" in payload and not payload.get("gender"):
        payload["gender"] = payload["sex"]

    date_of_birth = str(payload.get("date_of_birth") or "").strip() or None
    if date_of_birth and not str(payload.get("age") or "").strip():
        try:
            dob = date.fromisoformat(date_of_birth)
            today = manila_today()
            calc_age = today.year - dob.year - ((today.month, today.day) < (dob.month, dob.day))
            payload["age"] = max(1, calc_age)
        except ValueError:
            pass

    has_structured_name = any(
        k in payload for k in ("first_name", "middle_initial", "last_name", "suffix")
    )
    if has_structured_name:
        first_name = " ".join(str(payload.get("first_name") or "").strip().split())
        middle_initial = _normalize_middle_initial(payload.get("middle_initial"))
        last_name = " ".join(str(payload.get("last_name") or "").strip().split())
        suffix = _normalize_name_suffix(payload.get("suffix"))
        if not first_name or not last_name:
            return jsonify({"error": "First Name and Last Name are required"}), 400
        payload["full_name"] = _compose_resident_full_name(
            first_name, middle_initial, last_name, suffix
        )
    else:
        parsed_parts = _parse_resident_name_parts(payload.get("full_name"))
        first_name = parsed_parts["first_name"]
        middle_initial = parsed_parts["middle_initial"]
        last_name = parsed_parts["last_name"]
        suffix = parsed_parts["suffix"]

    required_fields = ("full_name", "address", "age", "gender")
    missing_fields = [field for field in required_fields if not str(payload.get(field, "")).strip()]
    if missing_fields:
        return jsonify({"error": f"Missing fields: {', '.join(missing_fields)}"}), 400
    try:
        age = int(payload["age"])
        gender = str(payload["gender"]).strip()
        if age < 0 or age > 120:
            return jsonify({"error": "Age must be between 0 and 120"}), 400
        if age == 0:
            age = 1
        if gender not in {"Female", "Male", "Other"}:
            return jsonify({"error": "Choose a valid sex / gender"}), 400

        full_name_clean = str(payload["full_name"]).strip()
        clean_email = str(payload.get("email", "")).strip().lower() or None

        # Prevent duplicate resident records (by same email or same full_name + date_of_birth)
        existing_residents = supabase_repository.list_residents() or []
        norm_name = " ".join(full_name_clean.lower().split())
        for ex in existing_residents:
            ex_email = str(ex.get("email") or "").strip().lower()
            ex_name = " ".join(str(ex.get("full_name") or "").lower().split())
            ex_dob = str(ex.get("date_of_birth") or "").strip()
            if clean_email and ex_email and ex_email == clean_email:
                return jsonify({"error": f"A resident record with email '{clean_email}' already exists ({ex.get('full_name')})."}), 409
            if date_of_birth and ex_dob and ex_name == norm_name and ex_dob == date_of_birth:
                return jsonify({"error": f"A resident record for '{full_name_clean}' with the same Date of Birth already exists."}), 409

        is_head = bool(payload.get("is_head", False))
        household_role = str(payload.get("household_role", "Head" if is_head else "Member")).strip() or ("Head" if is_head else "Member")
        if household_role.lower() in ("head", "head of the family", "household head", "household leader", "leader"):
            is_head = True
            household_role = "Head"
        is_pwd = bool(payload.get("is_pwd", False))
        is_senior = bool(payload.get("is_senior", False)) or (age >= 60)
        is_lgbt = bool(payload.get("is_lgbt", False))
        is_solo_parent = bool(payload.get("is_solo_parent", False))
        is_pregnant = bool(payload.get("is_pregnant", False))
        is_young_parent = bool(payload.get("is_young_parent", False))
        is_4ps = bool(payload.get("is_4ps", False))
        sector = str(payload.get("sector", "")).strip() or None
        if not sector:
            sector = _build_resident_sector_string(
                is_head=is_head,
                is_pwd=is_pwd,
                is_senior=is_senior,
                is_lgbt=is_lgbt,
                is_solo_parent=is_solo_parent,
                is_pregnant=is_pregnant,
                is_young_parent=is_young_parent,
                is_4ps=is_4ps,
                age=age,
            )

        raw_hh = str(payload.get("household", "")).strip()
        resolved_hh = _resolve_household_for_resident(
            full_name_clean, raw_hh, is_head, last_name=last_name
        )
        family_no = str(payload.get("family_no") or "").strip() or None
        marital_status = str(payload.get("marital_status") or "").strip() or None
        raw_years_living_in = payload.get("years_living_in")
        years_living_in = None
        if raw_years_living_in not in (None, ""):
            try:
                years_living_in = max(0, int(raw_years_living_in))
            except (ValueError, TypeError):
                years_living_in = None
        family_planning = str(payload.get("family_planning") or "").strip() or None
        educational_attainment = str(payload.get("educational_attainment") or "").strip() or None
        residence_type = str(payload.get("residence_type") or "").strip() or None
        religion = str(payload.get("religion") or "").strip() or None

        # Automatic Active status on resident registration (no Pending / waiting period).
        # DB stores 'Verified' to stay compatible with existing Supabase CHECK constraint,
        # while UI and API treat Active/Verified as Active.
        raw_req_status = str(payload.get("status") or "Active").strip()
        is_deceased = bool(payload.get("is_deceased", False)) or raw_req_status == "Deceased"
        if is_deceased or raw_req_status == "Inactive":
            db_status = "Inactive"
        else:
            db_status = "Verified"

        resident = supabase_repository.add_resident({
            "full_name": full_name_clean,
            "first_name": first_name,
            "middle_initial": middle_initial,
            "last_name": last_name,
            "suffix": suffix,
            "address": str(payload["address"]).strip(),
            "household": resolved_hh,
            "family_no": family_no,
            "household_role": household_role,
            "date_of_birth": date_of_birth,
            "marital_status": marital_status,
            "years_living_in": years_living_in,
            "family_planning": family_planning,
            "educational_attainment": educational_attainment,
            "residence_type": residence_type,
            "religion": religion,
            "is_head": is_head,
            "is_pwd": is_pwd,
            "is_senior": is_senior,
            "is_lgbt": is_lgbt,
            "is_solo_parent": is_solo_parent,
            "is_pregnant": is_pregnant,
            "is_young_parent": is_young_parent,
            "is_4ps": is_4ps,
            "is_deceased": is_deceased,
            "sector": sector,
            "email": clean_email,
            "phone": str(payload.get("phone", "")).strip() or None,
            "age": age,
            "gender": gender,
            "resident_since": manila_today().isoformat(),
            "status": db_status,
        })

        # Automatic SmartBarangay Resident Account Creation & Confirmation Email (non-blocking on email failure)
        account_info = {"provisioned": False, "created_new": False, "error": None}
        email_info = {"attempted": False, "sent": False, "error": None}
        now_iso = manila_now().isoformat()
        meta_updates: dict[str, object] = {}

        if clean_email and not is_deceased:
            try:
                temp_pw = _generate_resident_temp_password()
                prov = supabase_repository.provision_resident_account(
                    email=clean_email,
                    full_name=full_name_clean,
                    password=temp_pw,
                    resident_id=resident.get("id"),
                    phone=str(payload.get("phone", "")).strip() or None,
                    reference_number=str(resident.get("reference_number") or "").strip() or None,
                    reset_password=False,
                )
                account_info = {
                    "provisioned": True,
                    "created_new": bool(prov.get("created_new")),
                    "user_id": prov.get("user_id"),
                    "email": clean_email,
                    "error": None,
                }
                meta_updates.update({
                    "account_user_id": prov.get("user_id"),
                    "account_email": clean_email,
                    "account_created_at": now_iso,
                    "must_change_password": True,
                })
            except Exception as acc_err:
                app.logger.warning("Resident account auto-provisioning warning for %s: %s", clean_email, acc_err)
                account_info["error"] = str(acc_err)

            email_info["attempted"] = True
            try:
                mail_res = _send_resident_registration_confirmation_email(
                    clean_email,
                    full_name_clean,
                    reference_number=str(resident.get("reference_number") or "").strip() or None,
                )
                email_info["sent"] = bool(mail_res.get("smtp_delivered"))
                email_info["error"] = mail_res.get("smtp_error")
                if email_info["sent"]:
                    meta_updates["confirmation_email_sent"] = True
                    meta_updates["confirmation_email_sent_at"] = now_iso
            except Exception as mail_err:
                app.logger.warning("Resident confirmation email failed for %s: %s", clean_email, mail_err)
                email_info["error"] = str(mail_err)

        if meta_updates and resident.get("id") is not None:
            try:
                resident = supabase_repository.update_row("residents", int(resident["id"]), meta_updates)
            except Exception:
                pass

        display_status = "Deceased" if is_deceased else ("Inactive" if db_status == "Inactive" else "Active")
        record_audit_log(
            "CREATE_RESIDENT",
            "Residents",
            f"Registered resident {full_name_clean} (Household {resolved_hh}, Status: {display_status}, Account: {'Prepared' if account_info['provisioned'] else 'None'}).",
            severity="info",
        )
        return jsonify({
            "data": resident,
            "account": account_info,
            "email_delivery": email_info,
        }), 201
    except ValueError:
        return jsonify({"error": "Age must be a whole number"}), 400
    except RuntimeError as error:
        return jsonify({"error": str(error), "configured": supabase_repository.server_configured}), 503
    except Exception as error:
        app.logger.exception("Could not create resident in Supabase")
        return jsonify({"error": str(error)}), 502


@app.patch("/api/residents/<int:resident_id>")
@module_required("Residents")
def update_resident(resident_id: int):
    payload = request.get_json(silent=True) or {}
    if "sex" in payload and "gender" not in payload:
        payload["gender"] = payload["sex"]
    existing = supabase_repository.get_row("residents", resident_id) or {}
    updates: dict[str, object] = {}
    for field in (
        "full_name",
        "address",
        "email",
        "phone",
        "gender",
        "household_role",
        "family_no",
        "date_of_birth",
        "marital_status",
        "family_planning",
        "educational_attainment",
        "residence_type",
        "religion",
        "sector",
    ):
        if field in payload:
            value = str(payload[field] or "").strip()
            updates[field] = value or None

    has_structured_name = any(
        k in payload for k in ("first_name", "middle_initial", "last_name", "suffix")
    )
    if has_structured_name:
        base_parts = _parse_resident_name_parts(existing.get("full_name"))
        if existing.get("first_name"):
            base_parts["first_name"] = str(existing.get("first_name") or "").strip()
        if existing.get("middle_initial") is not None and str(existing.get("first_name") or "").strip():
            base_parts["middle_initial"] = str(existing.get("middle_initial") or "").strip()
        if existing.get("last_name"):
            base_parts["last_name"] = str(existing.get("last_name") or "").strip()
        if existing.get("suffix") is not None and str(existing.get("first_name") or "").strip():
            base_parts["suffix"] = str(existing.get("suffix") or "").strip()

        fn = (
            " ".join(str(payload.get("first_name") or "").strip().split())
            if "first_name" in payload
            else base_parts["first_name"]
        )
        mi = (
            _normalize_middle_initial(payload.get("middle_initial"))
            if "middle_initial" in payload
            else _normalize_middle_initial(base_parts["middle_initial"])
        )
        ln = (
            " ".join(str(payload.get("last_name") or "").strip().split())
            if "last_name" in payload
            else base_parts["last_name"]
        )
        sfx = (
            _normalize_name_suffix(payload.get("suffix"))
            if "suffix" in payload
            else _normalize_name_suffix(base_parts["suffix"])
        )
        if not fn or not ln:
            return jsonify({"error": "First Name and Last Name are required"}), 400
        updates["first_name"] = fn
        updates["middle_initial"] = mi
        updates["last_name"] = ln
        updates["suffix"] = sfx
        updates["full_name"] = _compose_resident_full_name(fn, mi, ln, sfx)
    elif "full_name" in updates and updates["full_name"]:
        parsed_parts = _parse_resident_name_parts(updates["full_name"])
        updates["first_name"] = parsed_parts["first_name"]
        updates["middle_initial"] = parsed_parts["middle_initial"]
        updates["last_name"] = parsed_parts["last_name"]
        updates["suffix"] = parsed_parts["suffix"]
    if "years_living_in" in payload:
        raw_yli = payload.get("years_living_in")
        if raw_yli in (None, ""):
            updates["years_living_in"] = None
        else:
            try:
                updates["years_living_in"] = max(0, int(raw_yli))
            except (ValueError, TypeError):
                updates["years_living_in"] = None
    if "age" in payload:
        try:
            parsed_age = int(payload["age"])
            updates["age"] = max(1, parsed_age)
        except (ValueError, TypeError):
            pass
    elif "date_of_birth" in updates and updates["date_of_birth"]:
        try:
            dob = date.fromisoformat(str(updates["date_of_birth"]))
            today = manila_today()
            calc_age = today.year - dob.year - ((today.month, today.day) < (dob.month, dob.day))
            updates["age"] = max(1, calc_age)
        except ValueError:
            pass
    if "is_head" in payload:
        updates["is_head"] = bool(payload["is_head"])
        if updates["is_head"] and not updates.get("household_role"):
            updates["household_role"] = "Head"
    if "household_role" in payload:
        role_val = str(payload["household_role"]).strip()
        updates["household_role"] = role_val
        if role_val.lower() in ("head", "head of the family", "household head", "household leader", "leader"):
            updates["is_head"] = True
            updates["household_role"] = "Head"
    for bool_col in ("is_pwd", "is_senior", "is_lgbt", "is_solo_parent", "is_pregnant", "is_young_parent", "is_4ps"):
        if bool_col in payload:
            updates[bool_col] = bool(payload[bool_col])

    effective_name = str(updates.get("full_name") or existing.get("full_name") or "").strip()
    effective_last_name = str(updates.get("last_name") or existing.get("last_name") or "").strip() or None
    effective_is_head = bool(updates.get("is_head", existing.get("is_head", False)))

    if "household" in payload:
        raw_hh = str(payload.get("household") or "").strip()
        # Explicit unlink from family modal sends household="UNASSIGNED" without full_name
        if raw_hh == "UNASSIGNED" and "full_name" not in payload and "last_name" not in payload:
            updates["household"] = "UNASSIGNED"
        else:
            existing_hh = str(existing.get("household") or "").strip()
            candidate_hh = raw_hh or (existing_hh if existing_hh != "UNASSIGNED" else "")
            updates["household"] = _resolve_household_for_resident(
                effective_name,
                candidate_hh,
                effective_is_head,
                current_id=resident_id,
                last_name=effective_last_name,
            )
    elif str(existing.get("household") or "UNASSIGNED") == "UNASSIGNED":
        resolved_hh = _resolve_household_for_resident(
            effective_name,
            "",
            effective_is_head,
            current_id=resident_id,
            last_name=effective_last_name,
        )
        if resolved_hh != "UNASSIGNED":
            updates["household"] = resolved_hh

    # Recompute the sector string whenever any boolean classification changes
    sector_trigger_keys = (
        "is_head",
        "is_pwd",
        "is_senior",
        "is_lgbt",
        "is_solo_parent",
        "is_pregnant",
        "is_young_parent",
        "is_4ps",
        "age",
        "household_role",
    )
    if any(k in payload for k in sector_trigger_keys):
        _age = int(updates.get("age") or existing.get("age") or 0)
        _is_senior = bool(updates.get("is_senior", existing.get("is_senior", False))) or (_age >= 60)
        updates["is_senior"] = _is_senior
        updates["sector"] = _build_resident_sector_string(
            is_head=bool(updates.get("is_head", existing.get("is_head", False))),
            is_pwd=bool(updates.get("is_pwd", existing.get("is_pwd", False))),
            is_senior=_is_senior,
            is_lgbt=bool(updates.get("is_lgbt", existing.get("is_lgbt", False))),
            is_solo_parent=bool(updates.get("is_solo_parent", existing.get("is_solo_parent", False))),
            is_pregnant=bool(updates.get("is_pregnant", existing.get("is_pregnant", False))),
            is_young_parent=bool(updates.get("is_young_parent", existing.get("is_young_parent", False))),
            is_4ps=bool(updates.get("is_4ps", existing.get("is_4ps", False))),
            age=_age,
        )
    user = current_user() or {}
    can_verify = _can_verify_residents(user)
    existing_status = str(existing.get("status") or "Pending").strip()
    if "status" in payload or "is_deceased" in payload:
        raw_status = str(payload.get("status", existing_status)).strip()
        marked_deceased = bool(payload.get("is_deceased", False)) or raw_status == "Deceased"
        if raw_status == "Deceased":
            status = "Inactive"
        elif raw_status == "Active":
            status = "Verified"
        else:
            status = raw_status
        if status not in {"Verified", "Pending", "Inactive"}:
            return jsonify({"error": "Invalid resident status. Allowed: Active, Inactive, Deceased."}), 400
        updates["status"] = status
        if marked_deceased:
            updates["is_deceased"] = True
        elif "status" in payload and status in {"Verified", "Pending"}:
            updates["is_deceased"] = False
        elif "status" in payload and status == "Inactive" and not payload.get("is_deceased"):
            updates["is_deceased"] = False
    if not updates:
        return jsonify({"error": "No resident changes were provided"}), 400
    if "full_name" in updates and not updates["full_name"]:
        return jsonify({"error": "Full name cannot be empty"}), 400
    if "address" in updates and not updates["address"]:
        return jsonify({"error": "Address cannot be empty"}), 400
    try:
        resident = supabase_repository.update_row("residents", resident_id, updates)
        new_status = updates.get("status")
        if updates.get("is_deceased"):
            res_label = str(updates.get("full_name") or existing.get("full_name") or f"ID #{resident_id}")
            record_audit_log("DECEASED_RESIDENT", "Residents", f"Marked resident {res_label} as Deceased (stored in Archives).", severity="info")
        elif new_status and new_status != existing_status:
            res_label = str(updates.get("full_name") or existing.get("full_name") or f"ID #{resident_id}")
            if new_status == "Verified":
                record_audit_log("VERIFY_RESIDENT", "Residents", f"Verified resident {res_label}.", severity="info")
            elif new_status == "Inactive":
                record_audit_log("ARCHIVE_RESIDENT", "Residents", f"Archived / set resident {res_label} to Inactive.", severity="info")
        return jsonify({"data": resident})
    except RepositoryConfigurationError as error:
        return jsonify({"error": str(error), "configured": False}), 503
    except Exception as error:
        app.logger.exception("Could not update resident")
        return jsonify({"error": str(error)}), 502


@app.post("/api/residents/<int:resident_id>/issue-credentials")
@module_required("Residents")
def issue_resident_credentials(resident_id: int):
    """Securely generates a one-time temporary password for personal handover at the Barangay Office.
    Never stored in plain text and never sent via email; requires password change on first login."""
    existing = supabase_repository.get_row("residents", resident_id)
    if not existing:
        return jsonify({"error": "Resident record not found."}), 404
    email = str(existing.get("email") or existing.get("account_email") or "").strip().lower()
    if not email or "@" not in email:
        return jsonify({"error": "This resident does not have a registered email address. Please edit the resident profile and add an email first."}), 400
    full_name = str(existing.get("full_name") or "Resident").strip()
    ref_number = str(existing.get("reference_number") or "").strip()
    temp_password = _generate_resident_temp_password()
    try:
        prov = supabase_repository.provision_resident_account(
            email=email,
            full_name=full_name,
            password=temp_password,
            resident_id=resident_id,
            phone=str(existing.get("phone") or "").strip() or None,
            reference_number=ref_number or None,
            reset_password=True,
        )
        now_iso = manila_now().isoformat()
        supabase_repository.update_row("residents", resident_id, {
            "account_user_id": prov.get("user_id"),
            "account_email": email,
            "must_change_password": True,
            "credentials_issued_at": now_iso,
        })
        record_audit_log(
            "ISSUE_RESIDENT_CREDENTIALS",
            "Residents",
            f"Issued temporary login credentials in-person for {full_name} ({email}, Ref: {ref_number or 'N/A'}).",
            severity="info",
        )
        return jsonify({
            "data": {
                "resident_id": resident_id,
                "reference_number": ref_number,
                "full_name": full_name,
                "email": email,
                "temporary_password": temp_password,
                "must_change_password": True,
                "issued_at": now_iso,
            }
        })
    except Exception as error:
        app.logger.exception("Could not issue resident credentials")
        return jsonify({"error": str(error)}), 502


@app.post("/api/resident-app/login")
def resident_app_reference_login():
    """Authenticate a resident for the SmartBarangay app using their unique 10-digit Reference Number."""
    payload = request.get_json(silent=True) or {}
    raw_ref = str(payload.get("reference_number") or payload.get("ref_no") or "").strip()
    clean_ref = re.sub(r"\D", "", raw_ref)
    if len(clean_ref) != 10:
        return jsonify({"error": "Please enter a valid 10-digit Reference Number."}), 400
    resident = supabase_repository.get_resident_by_reference_number(clean_ref)
    if not resident:
        return jsonify({"error": "Reference Number not found. Please check with the Barangay Office."}), 404
    if bool(resident.get("is_deceased")) or str(resident.get("status") or "").strip().lower() in ("inactive", "deceased"):
        return jsonify({"error": "This resident account is currently inactive. Please contact the Barangay Office."}), 403
    return jsonify({
        "ok": True,
        "data": {
            "id": resident.get("id"),
            "resident_id": resident.get("resident_id"),
            "reference_number": resident.get("reference_number"),
            "full_name": resident.get("full_name"),
            "household": resident.get("household"),
            "household_role": resident.get("household_role"),
            "is_head": bool(resident.get("is_head")),
            "address": resident.get("address"),
            "email": resident.get("email"),
            "phone": resident.get("phone"),
            "status": resident.get("status"),
        }
    })


@app.post("/api/residents/<int:resident_id>/resend-confirmation")
@module_required("Residents")
def resend_resident_confirmation_email(resident_id: int):
    """Resends the registration confirmation email ONLY (no credentials, no duplicate accounts)."""
    existing = supabase_repository.get_row("residents", resident_id)
    if not existing:
        return jsonify({"error": "Resident record not found."}), 404
    email = str(existing.get("email") or existing.get("account_email") or "").strip().lower()
    if not email or "@" not in email:
        return jsonify({"error": "This resident does not have a registered email address."}), 400
    full_name = str(existing.get("full_name") or "Resident").strip()
    mail_res = _send_resident_registration_confirmation_email(
        email,
        full_name,
        reference_number=str(existing.get("reference_number") or "").strip() or None,
    )
    sent = bool(mail_res.get("smtp_delivered"))
    if sent:
        try:
            supabase_repository.update_row("residents", resident_id, {
                "confirmation_email_sent": True,
                "confirmation_email_sent_at": manila_now().isoformat(),
            })
        except Exception:
            pass
        record_audit_log(
            "RESEND_REGISTRATION_EMAIL",
            "Residents",
            f"Resent registration confirmation email to {full_name} ({email}).",
            severity="info",
        )
    return jsonify({
        "sent": sent,
        "email": email,
        "error": mail_res.get("smtp_error"),
        "delivery": mail_res.get("delivery"),
    }), (200 if sent else 503)


@app.delete("/api/residents/<int:resident_id>")
@module_required("Residents")
def delete_resident(resident_id: int):
    try:
        supabase_repository.delete_row("residents", resident_id)
        record_audit_log("DELETE_RESIDENT", "Residents", f"Deleted resident record ID #{resident_id}.", severity="warning")
        return jsonify({"deleted": True, "id": resident_id})
    except Exception as error:
        app.logger.exception("Could not delete resident")
        return jsonify({"error": str(error)}), 502


# ============================================================================
# Smart Field Survey Module (#1)
# ============================================================================
SURVEY_CAMPAIGN_STATUSES = {"Active", "Completed", "Paused", "Archived"}
SURVEY_ASSIGNMENT_SCOPES = {"Purok", "Households", "Families"}
SURVEY_CHANGE_TYPES = {
    "New Member",
    "Newborn",
    "Death",
    "Transfer In",
    "Transfer Out",
    "Household Update",
    "Demographic Update",
}
SURVEY_REVIEW_STATUSES = {"Pending Review", "Approved", "Rejected", "Revision Requested"}


def _can_manage_surveys(user: dict | None) -> bool:
    if not user:
        return False
    return str(user.get("role") or "").strip().lower() in {"super_admin", "admin", "barangay_official", "official"}


def _is_popcom_official(off: dict) -> bool:
    blob = " ".join([
        str(off.get("position") or ""),
        str(off.get("department") or ""),
        str(off.get("role") or ""),
    ]).lower()
    return any(tok in blob for tok in ("popcom", "population", "collector", "survey", "census"))


def _build_households_catalog() -> list[dict]:
    try:
        all_res = supabase_repository.list_residents() or []
    except Exception:
        return []
    active = [
        r for r in all_res
        if str(r.get("status") or "").strip().lower() not in ("inactive", "deceased")
        and not bool(r.get("is_deceased"))
    ]
    by_hh: dict[str, list[dict]] = {}
    for r in active:
        hh = str(r.get("household") or "").strip()
        if not hh or hh.upper() == "UNASSIGNED":
            continue
        by_hh.setdefault(hh, []).append(r)
    catalog = []
    for hh, members in sorted(by_hh.items()):
        head = next((m for m in members if m.get("is_head") or m.get("household_role") == "Head"), members[0])
        addr = str(head.get("address") or "")
        purok_m = re.search(r"(Purok\s*\d+|Sitio\s+[A-Za-z0-9]+)", addr, re.IGNORECASE)
        purok = purok_m.group(1) if purok_m else "General"
        fams = {
            str(m.get("family_no") or "").strip() or "DEFAULT"
            for m in members
        }
        catalog.append({
            "household": hh,
            "head_name": head.get("full_name") or f"Household {hh}",
            "purok": purok,
            "address": addr,
            "member_count": len(members),
            "family_count": max(1, len(fams)),
            "families": sorted([f for f in fams if f != "DEFAULT"]),
        })
    return catalog


@app.get("/api/surveys/overview")
@module_required("Field Surveys")
def surveys_overview():
    user = current_user() or {}
    can_manage = _can_manage_surveys(user)
    user_email = str(user.get("email") or "").strip().lower()
    today_iso = manila_today().isoformat()
    try:
        campaigns = supabase_repository.list_table("survey_campaigns", "created_at") or []
        responses = supabase_repository.list_table("survey_responses", "submitted_at") or []

        campaign_title_map = {str(c.get("id") or ""): c.get("title") or f"Campaign #{c.get('id')}" for c in campaigns}

        # Group responses by campaign_id
        by_campaign: dict[str, list[dict]] = {}
        for r in responses:
            cid = str(r.get("campaign_id") or "")
            by_campaign.setdefault(cid, []).append(r)

        enriched_campaigns = []
        total_assigned_hh = 0
        total_surveyed_hh = 0
        total_completed_hh = 0
        active_count = 0
        for c in campaigns:
            cid = str(c.get("id") or "")
            c_resps = by_campaign.get(cid, [])
            assigned_hh_list = c.get("assigned_households") if isinstance(c.get("assigned_households"), list) else []
            surveyed_hh_set = {
                str(r.get("household") or "").strip().upper()
                for r in c_resps
                if str(r.get("household") or "").strip()
            }
            approved_hh_set = {
                str(r.get("household") or "").strip().upper()
                for r in c_resps
                if str(r.get("household") or "").strip()
                and str(r.get("review_status") or "Pending Review").strip().lower() == "approved"
            }
            target_hh = max(1, len(assigned_hh_list) if assigned_hh_list else int(c.get("target_households") or 1))
            surveyed_cnt = len(surveyed_hh_set)
            completed_cnt = len(approved_hh_set)
            pending_cnt = max(0, target_hh - surveyed_cnt)
            pct = min(100, round((surveyed_cnt / target_hh) * 100))
            status = str(c.get("status") or "Active").strip()
            deadline = str(c.get("deadline") or "").strip()
            is_overdue = bool(deadline and status == "Active" and deadline < today_iso and pct < 100)
            assigned_email = str(c.get("assigned_collector_email") or "").strip().lower()
            is_mine = bool(user_email and assigned_email and assigned_email == user_email)

            if status == "Active":
                active_count += 1
            if status != "Archived":
                total_assigned_hh += target_hh
                total_surveyed_hh += min(surveyed_cnt, target_hh)
                total_completed_hh += min(completed_cnt, target_hh)

            enriched_campaigns.append({
                **c,
                "assignment_scope": c.get("assignment_scope") or ("Households" if assigned_hh_list else "Purok"),
                "assigned_households": assigned_hh_list,
                "assigned_count": target_hh,
                "surveyed_households": surveyed_cnt,
                "pending_households": pending_cnt,
                "completed_households": completed_cnt,
                "completed_residents": len(c_resps),
                "completion_rate": pct,
                "is_overdue": is_overdue,
                "is_assigned_to_me": is_mine,
            })

        collectors = []
        try:
            for off in supabase_repository.list_officials():
                if off.get("archived"):
                    continue
                collectors.append({
                    "id": off.get("id"),
                    "full_name": off.get("full_name") or off.get("email"),
                    "email": off.get("email"),
                    "position": off.get("position") or off.get("role") or "Official",
                    "department": off.get("department") or "",
                    "is_popcom": _is_popcom_official(off),
                })
            collectors.sort(key=lambda o: (0 if o["is_popcom"] else 1, str(o.get("full_name") or "").lower()))
        except Exception:
            collectors = []

        households_catalog = _build_households_catalog()
        hh_lookup = {str(h.get("household") or "").strip().upper(): h for h in households_catalog}

        # Surveyor-level monitoring aggregation
        surveyor_map: dict[str, dict] = {}
        for c in enriched_campaigns:
            if c.get("status") == "Archived":
                continue
            s_name = c.get("assigned_collector_name") or "Unassigned"
            s_email = str(c.get("assigned_collector_email") or "").strip().lower()
            s_key = s_email or s_name.lower()
            entry = surveyor_map.setdefault(s_key, {
                "surveyor_name": s_name,
                "surveyor_email": s_email,
                "campaigns_count": 0,
                "assigned_households": 0,
                "surveyed_households": 0,
                "pending_households": 0,
                "approved_households": 0,
                "last_submission_at": None,
            })
            entry["campaigns_count"] += 1
            entry["assigned_households"] += int(c.get("assigned_count") or 0)
            entry["surveyed_households"] += int(c.get("surveyed_households") or 0)
            entry["pending_households"] += int(c.get("pending_households") or 0)
            entry["approved_households"] += int(c.get("completed_households") or 0)

        enriched_responses = []
        review_counts = {"pending": 0, "approved": 0, "rejected": 0, "revision": 0}
        change_counts = {
            "new_member": 0,
            "newborn": 0,
            "death": 0,
            "transfer": 0,
            "demographic_update": 0,
        }
        for r in responses:
            rev_st = str(r.get("review_status") or "Pending Review").strip()
            rev_low = rev_st.lower()
            if rev_low == "approved":
                review_counts["approved"] += 1
            elif rev_low == "rejected":
                review_counts["rejected"] += 1
            elif "revision" in rev_low:
                review_counts["revision"] += 1
            else:
                review_counts["pending"] += 1

            ch_type = str(r.get("change_type") or "Household Update").strip()
            ch_low = ch_type.lower()
            added_cnt = 0
            deceased_cnt = 0
            transferred_cnt = 0
            if "newborn" in ch_low:
                change_counts["newborn"] += 1
                added_cnt = 1
            elif "death" in ch_low or "deceased" in ch_low:
                change_counts["death"] += 1
                deceased_cnt = 1
            elif "transfer out" in ch_low:
                change_counts["transfer"] += 1
                transferred_cnt = 1
            elif "transfer" in ch_low:
                change_counts["transfer"] += 1
                added_cnt = 1
            elif "new member" in ch_low:
                change_counts["new_member"] += 1
                added_cnt = 1
            else:
                change_counts["demographic_update"] += 1

            sub_p = r.get("submitted_payload") if isinstance(r.get("submitted_payload"), dict) else {}
            hh_code = str(r.get("household") or "").strip().upper()
            hh_info = hh_lookup.get(hh_code) or {}
            base_pop = int(sub_p.get("previous_population") or hh_info.get("member_count") or 1)
            added_cnt = int(sub_p.get("members_added") if sub_p.get("members_added") is not None else added_cnt)
            deceased_cnt = int(sub_p.get("members_deceased") if sub_p.get("members_deceased") is not None else deceased_cnt)
            transferred_cnt = int(sub_p.get("members_transferred") if sub_p.get("members_transferred") is not None else transferred_cnt)
            updated_pop = int(sub_p.get("updated_population") if sub_p.get("updated_population") is not None else max(0, base_pop + added_cnt - deceased_cnt - transferred_cnt))

            # Update surveyor last_submission_at
            r_email = str(r.get("collector_email") or "").strip().lower()
            r_name = str(r.get("collector_name") or "").strip()
            s_key = r_email or r_name.lower()
            if s_key in surveyor_map:
                sub_ts = r.get("submitted_at") or r.get("created_at")
                if sub_ts and (not surveyor_map[s_key]["last_submission_at"] or str(sub_ts) > str(surveyor_map[s_key]["last_submission_at"])):
                    surveyor_map[s_key]["last_submission_at"] = sub_ts

            enriched_responses.append({
                **r,
                "review_status": rev_st,
                "change_type": ch_type,
                "campaign_title": campaign_title_map.get(str(r.get("campaign_id") or ""), "General Survey"),
                "family_id": sub_p.get("family_no") or r.get("household") or "—",
                "household_head": sub_p.get("household_head") or hh_info.get("head_name") or r.get("resident_name") or "—",
                "previous_population": base_pop,
                "updated_population": updated_pop,
                "members_added": added_cnt,
                "members_deceased": deceased_cnt,
                "members_transferred": transferred_cnt,
            })

        surveyor_monitoring = []
        for s in surveyor_map.values():
            asgn = max(1, s["assigned_households"]) if s["assigned_households"] else 0
            pct = min(100, round((s["surveyed_households"] / asgn) * 100)) if asgn else 0
            if s["assigned_households"] > 0 and s["approved_households"] >= s["assigned_households"]:
                s_status = "Approved"
            elif s["surveyed_households"] > 0:
                s_status = "In Progress"
            else:
                s_status = "Pending"
            surveyor_monitoring.append({
                **s,
                "completion_rate": pct,
                "status": s_status,
            })
        surveyor_monitoring.sort(key=lambda x: (-x["assigned_households"], x["surveyor_name"].lower()))

        # Unified chronological survey history (campaigns + submissions + approvals)
        history_events = []
        for c in enriched_campaigns:
            history_events.append({
                "event_type": "Campaign Assigned",
                "timestamp": c.get("created_at") or c.get("start_date") or "",
                "title": c.get("title") or f"Campaign #{c.get('id')}",
                "household": f"{c.get('target_purok') or 'All Puroks'} ({c.get('assigned_count') or 0} HH)",
                "actor": c.get("assigned_collector_name") or "Unassigned POPCOM",
                "status": c.get("status") or "Active",
                "details": f"Created by {c.get('created_by') or 'Admin'} · Scope: {c.get('assignment_scope') or 'Purok'}",
            })
        for r in enriched_responses:
            history_events.append({
                "event_type": "Survey Submitted" if r.get("review_status") == "Pending Review" else f"Review: {r.get('review_status')}",
                "timestamp": r.get("reviewed_at") or r.get("submitted_at") or r.get("created_at") or "",
                "title": f"{r.get('resident_name') or 'Resident'} ({r.get('change_type') or 'Update'})",
                "household": f"HH {r.get('household') or '—'} · {r.get('purok') or ''}".strip(" ·"),
                "actor": r.get("collector_name") or "POPCOM Surveyor",
                "status": r.get("review_status") or "Pending Review",
                "details": f"Reviewed by {r.get('reviewed_by')}" if r.get("reviewed_by") else f"Campaign: {r.get('campaign_title')}",
            })
        history_events.sort(key=lambda e: str(e.get("timestamp") or ""), reverse=True)

        all_unique_hh = {
            str(r.get("household") or "").strip().upper()
            for r in responses
            if str(r.get("household") or "").strip()
        }
        gps_tagged = sum(
            1 for r in responses
            if r.get("latitude") not in (None, "") and r.get("longitude") not in (None, "")
        )
        consent_verified = sum(1 for r in responses if r.get("consent_given", True))
        overall_rate = min(100, round((total_surveyed_hh / total_assigned_hh) * 100)) if total_assigned_hh else 0

        return jsonify({
            "data": {
                "campaigns": enriched_campaigns,
                "responses": enriched_responses[:300],
                "collectors": collectors,
                "households_catalog": households_catalog,
                "surveyor_monitoring": surveyor_monitoring,
                "history": history_events[:250],
                "can_manage": can_manage,
                "summary": {
                    "total_campaigns": len([c for c in enriched_campaigns if c.get("status") != "Archived"]),
                    "active_campaigns": active_count,
                    "assigned_households": total_assigned_hh,
                    "surveyed_households": total_surveyed_hh,
                    "pending_households": max(0, total_assigned_hh - total_surveyed_hh),
                    "completed_households": total_completed_hh,
                    "total_responses": len(responses),
                    "unique_households": len(all_unique_hh),
                    "overall_completion_rate": overall_rate,
                    "gps_tagged_count": gps_tagged,
                    "consent_verified_count": consent_verified,
                    "pending_reviews": review_counts["pending"],
                    "approved_reviews": review_counts["approved"],
                    "rejected_reviews": review_counts["rejected"],
                    "revision_requested": review_counts["revision"],
                    "composition_changes": change_counts,
                },
            }
        })
    except Exception as error:
        app.logger.exception("Could not load field surveys overview")
        return jsonify({"error": str(error)}), 502


@app.post("/api/surveys/campaigns")
@module_required("Field Surveys")
def create_survey_campaign():
    user = current_user() or {}
    if not _can_manage_surveys(user):
        return jsonify({"error": "Only the Barangay Captain or Barangay Secretary can create survey campaigns."}), 403
    payload = request.get_json(silent=True) or {}
    title = str(payload.get("title") or "").strip()
    if not title:
        return jsonify({"error": "Campaign title is required."}), 400
    target_purok = str(payload.get("target_purok") or "All Puroks").strip() or "All Puroks"
    assignment_scope = str(payload.get("assignment_scope") or "Purok").strip()
    if assignment_scope not in SURVEY_ASSIGNMENT_SCOPES:
        assignment_scope = "Purok"
    raw_hh = payload.get("assigned_households")
    assigned_households = [
        str(item).strip()
        for item in (raw_hh if isinstance(raw_hh, list) else [])
        if str(item).strip()
    ]
    try:
        default_target = len(assigned_households) if assigned_households else 50
        target_households = int(payload.get("target_households") or default_target)
        if assigned_households and assignment_scope in ("Households", "Families"):
            target_households = max(len(assigned_households), 1)
        if target_households < 1 or target_households > 50000:
            return jsonify({"error": "Target households must be between 1 and 50,000."}), 400
    except (ValueError, TypeError):
        return jsonify({"error": "Target households must be a whole number."}), 400

    start_date = str(payload.get("start_date") or "").strip() or None
    if start_date:
        try:
            date.fromisoformat(start_date)
        except ValueError:
            return jsonify({"error": "Start date must be a valid date (YYYY-MM-DD)."}), 400

    deadline = str(payload.get("deadline") or "").strip() or None
    if deadline:
        try:
            date.fromisoformat(deadline)
        except ValueError:
            return jsonify({"error": "Deadline must be a valid date (YYYY-MM-DD)."}), 400

    assigned_name = str(payload.get("assigned_collector_name") or "").strip() or None
    assigned_email = str(payload.get("assigned_collector_email") or "").strip().lower() or None
    assigned_id = str(payload.get("assigned_collector_id") or "").strip() or None
    description = str(payload.get("description") or "").strip() or None

    record = {
        "title": title,
        "description": description,
        "target_purok": target_purok,
        "target_households": target_households,
        "assignment_scope": assignment_scope,
        "assigned_households": assigned_households,
        "assigned_collector_id": assigned_id,
        "assigned_collector_name": assigned_name,
        "assigned_collector_email": assigned_email,
        "start_date": start_date,
        "deadline": deadline,
        "status": "Active",
        "created_by": user.get("full_name") or user.get("email") or "Barangay Admin",
    }
    try:
        created = supabase_repository.insert_row("survey_campaigns", record)
        record_audit_log(
            "CREATE_SURVEY_CAMPAIGN",
            "Field Surveys",
            f"Created survey campaign '{title}' ({assignment_scope}: {target_purok}, {target_households} HH, POPCOM surveyor: {assigned_name or 'Unassigned'}).",
            severity="info",
        )
        return jsonify({"data": created}), 201
    except Exception as error:
        app.logger.exception("Could not create survey campaign")
        return jsonify({"error": str(error)}), 502


@app.patch("/api/surveys/campaigns/<int:campaign_id>")
@module_required("Field Surveys")
def update_survey_campaign(campaign_id: int):
    user = current_user() or {}
    if not _can_manage_surveys(user):
        return jsonify({"error": "Only the Barangay Captain or Barangay Secretary can update survey campaigns."}), 403
    payload = request.get_json(silent=True) or {}
    updates: dict[str, object] = {}
    if "status" in payload:
        st = str(payload.get("status") or "").strip()
        if st not in SURVEY_CAMPAIGN_STATUSES:
            return jsonify({"error": "Invalid campaign status."}), 400
        updates["status"] = st
    if "assignment_scope" in payload:
        sc = str(payload.get("assignment_scope") or "Purok").strip()
        if sc in SURVEY_ASSIGNMENT_SCOPES:
            updates["assignment_scope"] = sc
    if "assigned_households" in payload and isinstance(payload.get("assigned_households"), list):
        updates["assigned_households"] = [str(x).strip() for x in payload["assigned_households"] if str(x).strip()]
    for field in ("title", "description", "target_purok", "assigned_collector_name", "assigned_collector_email", "assigned_collector_id", "start_date", "deadline"):
        if field in payload:
            updates[field] = str(payload.get(field) or "").strip() or None
    if "target_households" in payload and payload["target_households"] not in (None, ""):
        try:
            updates["target_households"] = max(1, int(payload["target_households"]))
        except (ValueError, TypeError):
            return jsonify({"error": "Target households must be a whole number."}), 400
    if not updates:
        return jsonify({"error": "No valid fields to update."}), 400
    try:
        updated = supabase_repository.update_row("survey_campaigns", campaign_id, updates)
        return jsonify({"data": updated})
    except Exception as error:
        app.logger.exception("Could not update survey campaign")
        return jsonify({"error": str(error)}), 502


@app.post("/api/surveys/responses/<int:response_id>/review")
@module_required("Field Surveys")
def review_survey_submission(response_id: int):
    """Admin reviews a POPCOM field survey submission: approve (+ sync to Residents), reject, or request revision."""
    user = current_user() or {}
    if not _can_manage_surveys(user):
        return jsonify({"error": "Only Barangay Administrators can review and approve field survey submissions."}), 403

    payload = request.get_json(silent=True) or {}
    action = str(payload.get("action") or "").strip().lower()
    review_notes = str(payload.get("review_notes") or "").strip() or None
    if action not in {"approve", "reject", "request_revision"}:
        return jsonify({"error": "Action must be 'approve', 'reject', or 'request_revision'."}), 400

    responses = supabase_repository.list_table("survey_responses", "submitted_at") or []
    target = next((r for r in responses if str(r.get("id")) == str(response_id)), None)
    if not target:
        return jsonify({"error": "Survey submission not found."}), 404

    reviewer_name = user.get("full_name") or user.get("email") or "Barangay Admin"
    now_iso = manila_now().isoformat()

    if action in {"reject", "request_revision"}:
        new_status = "Rejected" if action == "reject" else "Revision Requested"
        updated = supabase_repository.update_row("survey_responses", response_id, {
            "review_status": new_status,
            "review_notes": review_notes,
            "reviewed_by": reviewer_name,
            "reviewed_at": now_iso,
        })
        record_audit_log(
            "REVIEW_SURVEY_SUBMISSION",
            "Field Surveys",
            f"Marked survey submission #{response_id} ({target.get('resident_name')}) as {new_status}.",
            severity="info",
        )
        return jsonify({"data": updated, "synced": False})

    # Approve & Synchronize with official Residents Management records
    sub_data = target.get("submitted_payload") if isinstance(target.get("submitted_payload"), dict) else {}
    change_type = str(target.get("change_type") or "Household Update").strip()
    ch_low = change_type.lower()
    synced_resident = None
    synced_resident_id = target.get("synced_resident_id") or target.get("resident_id")

    try:
        all_residents = supabase_repository.list_residents() or []
        matched = None
        if synced_resident_id:
            matched = next((r for r in all_residents if str(r.get("id")) == str(synced_resident_id)), None)
        if not matched:
            target_name_low = str(target.get("resident_name") or "").strip().lower()
            target_hh_low = str(target.get("household") or "").strip().lower()
            matched = next(
                (
                    r for r in all_residents
                    if str(r.get("full_name") or "").strip().lower() == target_name_low
                    and (not target_hh_low or str(r.get("household") or "").strip().lower() == target_hh_low)
                ),
                None,
            )

        if "death" in ch_low or "deceased" in ch_low:
            if matched:
                synced_resident = supabase_repository.update_row("residents", int(matched["id"]), {
                    "status": "Inactive",
                    "is_deceased": True,
                })
                synced_resident_id = matched["id"]
        elif "transfer out" in ch_low:
            if matched:
                synced_resident = supabase_repository.update_row("residents", int(matched["id"]), {
                    "status": "Inactive",
                })
                synced_resident_id = matched["id"]
        else:
            if matched:
                res_updates = {"status": "Verified"}
                for k in (
                    "address", "household", "family_no", "household_role", "date_of_birth", "age",
                    "gender", "marital_status", "educational_attainment", "residence_type", "religion",
                    "phone", "email", "is_pwd", "is_senior", "is_solo_parent", "is_4ps", "is_pregnant",
                    "is_young_parent", "is_lgbt", "is_voter", "latitude", "longitude",
                ):
                    if k in sub_data and sub_data[k] not in (None, ""):
                        res_updates[k] = sub_data[k]
                synced_resident = supabase_repository.update_row("residents", int(matched["id"]), res_updates)
                synced_resident_id = matched["id"]
            else:
                age_val = int(sub_data.get("age") or 0)
                if age_val < 1:
                    age_val = 1
                new_res_payload = {
                    "full_name": sub_data.get("full_name") or target.get("resident_name") or "Resident",
                    "first_name": sub_data.get("first_name") or "",
                    "middle_initial": sub_data.get("middle_initial") or "",
                    "last_name": sub_data.get("last_name") or "",
                    "suffix": sub_data.get("suffix") or "",
                    "address": sub_data.get("address") or target.get("address") or "Barangay Don Felipe Larrazabal",
                    "household": sub_data.get("household") or target.get("household") or "UNASSIGNED",
                    "family_no": sub_data.get("family_no") or None,
                    "household_role": sub_data.get("household_role") or "Member",
                    "is_head": bool(sub_data.get("is_head", False)),
                    "date_of_birth": sub_data.get("date_of_birth") or None,
                    "age": age_val,
                    "gender": sub_data.get("gender") or "Other",
                    "marital_status": sub_data.get("marital_status") or "Single",
                    "educational_attainment": sub_data.get("educational_attainment") or None,
                    "residence_type": sub_data.get("residence_type") or None,
                    "religion": sub_data.get("religion") or None,
                    "phone": sub_data.get("phone") or None,
                    "email": sub_data.get("email") or None,
                    "is_pwd": bool(sub_data.get("is_pwd", False)),
                    "is_senior": bool(sub_data.get("is_senior", False)) or age_val >= 60,
                    "is_solo_parent": bool(sub_data.get("is_solo_parent", False)),
                    "is_4ps": bool(sub_data.get("is_4ps", False)),
                    "is_pregnant": bool(sub_data.get("is_pregnant", False)),
                    "is_young_parent": bool(sub_data.get("is_young_parent", False)),
                    "is_lgbt": bool(sub_data.get("is_lgbt", False)),
                    "is_voter": bool(sub_data.get("is_voter", False)),
                    "status": "Verified",
                    "resident_since": manila_today().isoformat(),
                    "latitude": target.get("latitude"),
                    "longitude": target.get("longitude"),
                    "consent_given": bool(target.get("consent_given", True)),
                    "survey_campaign_id": target.get("campaign_id"),
                    "collected_by": target.get("collector_name"),
                }
                synced_resident = supabase_repository.add_resident(new_res_payload)
                synced_resident_id = synced_resident.get("id")

        updated_resp = supabase_repository.update_row("survey_responses", response_id, {
            "review_status": "Approved",
            "review_notes": review_notes,
            "reviewed_by": reviewer_name,
            "reviewed_at": now_iso,
            "synced_to_residents": True,
            "synced_resident_id": synced_resident_id,
        })
        record_audit_log(
            "APPROVE_SURVEY_SUBMISSION",
            "Field Surveys",
            f"Approved & synced POPCOM submission #{response_id} ({target.get('resident_name')} · {change_type}) to Residents Management.",
            severity="info",
        )
        return jsonify({
            "data": updated_resp,
            "synced": True,
            "synced_resident": synced_resident,
        })
    except Exception as error:
        app.logger.exception("Could not approve and sync survey submission")
        return jsonify({"error": str(error)}), 502


@app.get("/api/popcom/assignments")
@login_required
def popcom_surveyor_assignments():
    """Shared backend sync endpoint for the separate POPCOM Field Surveyor application."""
    user = current_user() or {}
    surveyor_email = str(request.args.get("surveyor_email") or user.get("email") or "").strip().lower()
    try:
        campaigns = supabase_repository.list_table("survey_campaigns", "created_at") or []
        responses = supabase_repository.list_table("survey_responses", "submitted_at") or []
        assigned = []
        for c in campaigns:
            if str(c.get("status") or "").strip() not in ("Active", "Paused"):
                continue
            c_email = str(c.get("assigned_collector_email") or "").strip().lower()
            if surveyor_email and c_email and c_email != surveyor_email:
                continue
            assigned.append({
                "id": c.get("id"),
                "campaign_code": c.get("campaign_code"),
                "title": c.get("title"),
                "description": c.get("description"),
                "target_purok": c.get("target_purok"),
                "target_households": c.get("target_households"),
                "assignment_scope": c.get("assignment_scope") or "Purok",
                "assigned_households": c.get("assigned_households") or [],
                "deadline": c.get("deadline"),
                "status": c.get("status"),
            })
        revisions = [
            r for r in responses
            if str(r.get("review_status") or "").strip().lower() == "revision requested"
            and (not surveyor_email or str(r.get("collector_email") or "").strip().lower() == surveyor_email)
        ]
        return jsonify({
            "data": {
                "surveyor_email": surveyor_email,
                "assigned_campaigns": assigned,
                "revisions_requested": revisions,
            }
        })
    except Exception as error:
        app.logger.exception("Could not fetch POPCOM surveyor assignments")
        return jsonify({"error": str(error)}), 502


@app.post("/api/popcom/submissions")
@login_required
def popcom_submit_survey():
    """Shared backend submission endpoint for the separate POPCOM Field Surveyor app.
    Queues submissions as 'Pending Review' for Admin approval before syncing to Residents Management."""
    user = current_user() or {}
    payload = request.get_json(silent=True) or {}
    if not bool(payload.get("consent_given")):
        return jsonify({"error": "RA 10173 informed consent is required."}), 400

    resident_name = str(payload.get("resident_name") or payload.get("full_name") or "").strip()
    household = str(payload.get("household") or "").strip()
    address = str(payload.get("address") or "").strip()
    if not resident_name or not household or not address:
        return jsonify({"error": "resident_name, household, and address are required."}), 400

    change_type = str(payload.get("change_type") or "Household Update").strip()
    if change_type not in SURVEY_CHANGE_TYPES:
        change_type = "Household Update"

    now_iso = manila_now().isoformat()
    record = {
        "campaign_id": payload.get("campaign_id") or None,
        "resident_id": payload.get("resident_id") or None,
        "resident_name": resident_name,
        "household": household,
        "address": address,
        "purok": str(payload.get("purok") or "").strip() or None,
        "latitude": payload.get("latitude"),
        "longitude": payload.get("longitude"),
        "consent_given": True,
        "consent_timestamp": now_iso,
        "collector_id": user.get("id"),
        "collector_name": str(payload.get("collector_name") or user.get("full_name") or user.get("email") or "POPCOM Surveyor"),
        "collector_email": str(payload.get("collector_email") or user.get("email") or "").strip().lower() or None,
        "notes": str(payload.get("notes") or "").strip() or None,
        "submitted_at": now_iso,
        "review_status": "Pending Review",
        "change_type": change_type,
        "submitted_payload": payload.get("submitted_payload") if isinstance(payload.get("submitted_payload"), dict) else payload,
        "synced_to_residents": False,
    }
    try:
        created = supabase_repository.insert_row("survey_responses", record)
        record_audit_log(
            "POPCOM_SURVEY_SUBMITTED",
            "Field Surveys",
            f"POPCOM submission received for {resident_name} ({household}, {change_type}) — awaiting Admin review.",
            severity="info",
        )
        return jsonify({"data": created}), 201
    except Exception as error:
        app.logger.exception("Could not queue POPCOM survey submission")
        return jsonify({"error": str(error)}), 502


@app.post("/api/surveys/responses")
@module_required("Field Surveys")
def submit_field_survey():
    user = current_user() or {}
    payload = request.get_json(silent=True) or {}

    # 1. Enforce Data Privacy Act (RA 10173) Informed Consent
    if not bool(payload.get("consent_given")):
        return jsonify({
            "error": "Informed consent under the Data Privacy Act of 2012 (RA 10173) is required before submitting resident survey data."
        }), 400

    # 2. Validate required resident fields & auto-compute age from DOB
    has_structured_name = any(
        k in payload for k in ("first_name", "middle_initial", "last_name", "suffix")
    )
    if has_structured_name:
        fs_first_name = " ".join(str(payload.get("first_name") or "").strip().split())
        fs_middle_initial = _normalize_middle_initial(payload.get("middle_initial"))
        fs_last_name = " ".join(str(payload.get("last_name") or "").strip().split())
        fs_suffix = _normalize_name_suffix(payload.get("suffix"))
        full_name = _compose_resident_full_name(
            fs_first_name, fs_middle_initial, fs_last_name, fs_suffix
        )
    else:
        full_name = str(payload.get("full_name") or "").strip()
        fs_parts = _parse_resident_name_parts(full_name)
        fs_first_name = fs_parts["first_name"]
        fs_middle_initial = fs_parts["middle_initial"]
        fs_last_name = fs_parts["last_name"]
        fs_suffix = fs_parts["suffix"]
    address = str(payload.get("address") or "").strip()
    purok = str(payload.get("purok") or "").strip()
    if purok and purok.lower() not in address.lower():
        address = f"{purok}, {address}" if address else purok
    gender = str(payload.get("gender") or payload.get("sex") or "").strip()
    date_of_birth = str(payload.get("date_of_birth") or "").strip() or None
    raw_age = payload.get("age")

    if date_of_birth and (raw_age in (None, "")):
        try:
            dob = date.fromisoformat(date_of_birth)
            today = manila_today()
            if dob > today:
                return jsonify({"error": "Date of birth cannot be in the future."}), 400
            raw_age = max(1, today.year - dob.year - ((today.month, today.day) < (dob.month, dob.day)))
        except ValueError:
            return jsonify({"error": "Date of birth must be a valid date."}), 400

    missing = []
    if has_structured_name:
        if not fs_first_name:
            missing.append("First Name")
        if not fs_last_name:
            missing.append("Last Name")
    elif not full_name:
        missing.append("Full Name")
    if not address:
        missing.append("Address / Purok")
    if raw_age in (None, ""):
        missing.append("Age or Date of Birth")
    if gender not in {"Female", "Male", "Other"}:
        missing.append("Sex / Gender")
    if missing:
        return jsonify({"error": f"Please complete required fields: {', '.join(missing)}"}), 400

    try:
        age = int(raw_age)
        if age < 0 or age > 120:
            return jsonify({"error": "Age must be between 0 and 120."}), 400
        if age == 0:
            age = 1
    except (ValueError, TypeError):
        return jsonify({"error": "Age must be a whole number."}), 400

    # 3. Duplicate resident check (automatic data validation)
    if not bool(payload.get("allow_duplicate")):
        norm_name = _norm_person_name(full_name)
        try:
            for existing in supabase_repository.list_residents():
                if str(existing.get("status") or "").strip().lower() == "inactive":
                    continue
                if _norm_person_name(existing.get("full_name")) == norm_name:
                    ex_addr = str(existing.get("address") or "").strip().lower()
                    if not ex_addr or ex_addr == address.lower() or (purok and purok.lower() in ex_addr):
                        return jsonify({
                            "error": f"Possible duplicate resident detected: '{existing.get('full_name')}' already exists ({existing.get('resident_id') or existing.get('household')}). Check 'Confirm not a duplicate' only if this is a different person.",
                            "duplicate": True,
                            "existing_resident": {
                                "id": existing.get("id"),
                                "resident_id": existing.get("resident_id"),
                                "full_name": existing.get("full_name"),
                                "household": existing.get("household"),
                                "address": existing.get("address"),
                            },
                        }), 409
        except Exception:
            pass

    # 4. Parse optional GPS coordinates
    lat_val = None
    lon_val = None
    if payload.get("latitude") not in (None, "") and payload.get("longitude") not in (None, ""):
        try:
            lat_val = float(payload["latitude"])
            lon_val = float(payload["longitude"])
            if not (-90 <= lat_val <= 90 and -180 <= lon_val <= 180):
                return jsonify({"error": "Invalid GPS coordinates."}), 400
        except (ValueError, TypeError):
            return jsonify({"error": "GPS coordinates must be valid numbers."}), 400

    # 5. Build resident record & sync directly into central `residents` table
    is_head = bool(payload.get("is_head", False))
    household_role = str(payload.get("household_role") or ("Head" if is_head else "Member")).strip() or ("Head" if is_head else "Member")
    if household_role.lower() in ("head", "head of the family", "household head", "household leader", "leader"):
        is_head = True
        household_role = "Head"

    is_pwd = bool(payload.get("is_pwd", False))
    is_senior = bool(payload.get("is_senior", False)) or (age >= 60)
    is_lgbt = bool(payload.get("is_lgbt", False))
    is_solo_parent = bool(payload.get("is_solo_parent", False))
    is_pregnant = bool(payload.get("is_pregnant", False))
    is_young_parent = bool(payload.get("is_young_parent", False))
    is_4ps = bool(payload.get("is_4ps", False))
    is_voter = bool(payload.get("is_voter", False))

    sector = _build_resident_sector_string(
        is_head=is_head,
        is_pwd=is_pwd,
        is_senior=is_senior,
        is_lgbt=is_lgbt,
        is_solo_parent=is_solo_parent,
        is_pregnant=is_pregnant,
        is_young_parent=is_young_parent,
        is_4ps=is_4ps,
        age=age,
    )
    if is_voter:
        sector = f"{sector}, Registered Voter" if sector else "Registered Voter"

    raw_hh = str(payload.get("household") or "").strip()
    resolved_hh = _resolve_household_for_resident(
        full_name, raw_hh, is_head, last_name=fs_last_name
    )
    now_iso = manila_now().isoformat()
    collector_name = str(user.get("full_name") or user.get("email") or "Barangay Official").strip()
    collector_email = str(user.get("email") or "").strip().lower() or None
    campaign_id_raw = payload.get("campaign_id")
    campaign_id = None
    if campaign_id_raw not in (None, ""):
        try:
            campaign_id = int(campaign_id_raw)
        except (ValueError, TypeError):
            campaign_id = None

    raw_years = payload.get("years_living_in")
    years_living_in = None
    if raw_years not in (None, ""):
        try:
            years_living_in = max(0, int(raw_years))
        except (ValueError, TypeError):
            years_living_in = None

    resident_data = {
        "full_name": full_name,
        "first_name": fs_first_name,
        "middle_initial": fs_middle_initial,
        "last_name": fs_last_name,
        "suffix": fs_suffix,
        "address": address,
        "household": resolved_hh,
        "family_no": str(payload.get("family_no") or "").strip() or None,
        "household_role": household_role,
        "date_of_birth": date_of_birth,
        "marital_status": str(payload.get("marital_status") or "").strip() or None,
        "years_living_in": years_living_in,
        "educational_attainment": str(payload.get("educational_attainment") or "").strip() or None,
        "residence_type": str(payload.get("residence_type") or "").strip() or None,
        "religion": str(payload.get("religion") or "").strip() or None,
        "is_head": is_head,
        "is_pwd": is_pwd,
        "is_senior": is_senior,
        "is_lgbt": is_lgbt,
        "is_solo_parent": is_solo_parent,
        "is_pregnant": is_pregnant,
        "is_young_parent": is_young_parent,
        "is_4ps": is_4ps,
        "is_voter": is_voter,
        "sector": sector,
        "email": str(payload.get("email") or "").strip() or None,
        "phone": str(payload.get("phone") or "").strip() or None,
        "age": age,
        "gender": gender,
        "resident_since": manila_today().isoformat(),
        "status": "Verified" if _can_verify_residents(user) else "Pending",
        "latitude": lat_val,
        "longitude": lon_val,
        "consent_given": True,
        "consent_timestamp": now_iso,
        "survey_campaign_id": campaign_id,
        "collected_by": collector_name,
    }

    try:
        created_resident = supabase_repository.add_resident(resident_data)
        res_db_id = created_resident.get("id")
        if OfflineSyncStore.is_local_temp_id(res_db_id):
            res_db_id = None
        camp_db_id = campaign_id
        if camp_db_id is not None and OfflineSyncStore.is_local_temp_id(camp_db_id):
            camp_db_id = None

        survey_response_data = {
            "campaign_id": camp_db_id if camp_db_id is not None else campaign_id,
            "resident_id": res_db_id,
            "resident_name": full_name,
            "household": resolved_hh,
            "address": address,
            "purok": purok or None,
            "latitude": lat_val,
            "longitude": lon_val,
            "consent_given": True,
            "consent_timestamp": now_iso,
            "collector_id": user.get("id"),
            "collector_name": collector_name,
            "collector_email": collector_email,
            "notes": str(payload.get("notes") or "").strip() or None,
            "submitted_at": now_iso,
        }
        created_response = supabase_repository.insert_row("survey_responses", survey_response_data)
        record_audit_log("SUBMIT_FIELD_SURVEY", "Field Surveys", f"Field survey submitted for {full_name} ({resolved_hh}, RA 10173 consent verified).", severity="info")
        return jsonify({
            "data": {
                "resident": created_resident,
                "survey_response": created_response,
            }
        }), 201
    except Exception as error:
        app.logger.exception("Could not submit field survey response")
        return jsonify({"error": str(error)}), 502


@app.post("/api/documents")
@login_required
def create_document():
    payload = request.get_json(silent=True) or {}
    document_type = str(payload.get("document_type", "")).strip()
    if document_type not in DOCUMENT_TYPES:
        return jsonify({"error": "Choose a document type"}), 400
    try:
        user = current_user()
        if not user:
            return jsonify({"error": "Authentication required"}), 401
        is_resident = user["role"] == "resident"
        resident_name = str(payload.get("resident_name", "")).strip() if not is_resident else str(
            payload.get("full_name") or user.get("full_name") or user.get("email", "")
        ).strip()
        if not resident_name:
            return jsonify({"error": "Resident name is required"}), 400
        purpose = str(payload.get("purpose", "")).strip() or None
        applicant_address = str(payload.get("address", payload.get("applicant_address", ""))).strip() or None
        applicant_contact = str(payload.get("contact_number", payload.get("applicant_contact", ""))).strip() or None
        applicant_date_of_birth = str(payload.get("date_of_birth", payload.get("applicant_date_of_birth", ""))).strip() or None
        applicant_place_of_birth = str(payload.get("place_of_birth", payload.get("applicant_place_of_birth", ""))).strip() or None
        applicant_civil_status = str(payload.get("civil_status", payload.get("applicant_civil_status", ""))).strip() or None
        business_name = str(payload.get("business_name", "")).strip() or None
        business_address = str(payload.get("business_address", "")).strip() or None
        if is_resident:
            required_fields = {
                "Address": applicant_address,
                "Contact number": applicant_contact,
                "Purpose": purpose,
            }
            missing = [label for label, value in required_fields.items() if not value]
            if missing:
                return jsonify({"error": f"Complete the following fields: {', '.join(missing)}"}), 400
            if applicant_civil_status and applicant_civil_status not in CIVIL_STATUSES:
                return jsonify({"error": "Choose a valid civil status"}), 400
            if document_type == "Business Clearance" and (not business_name or not business_address):
                return jsonify({"error": "Business name and business address are required for a Business Clearance"}), 400
        if applicant_date_of_birth:
            try:
                parsed_birth_date = date.fromisoformat(applicant_date_of_birth)
            except ValueError:
                return jsonify({"error": "Date of birth must use a valid date"}), 400
            if parsed_birth_date > manila_today():
                return jsonify({"error": "Date of birth cannot be in the future"}), 400
        if purpose and len(purpose) > 500:
            return jsonify({"error": "Purpose must be 500 characters or fewer"}), 400
        for label, value, maximum in (
            ("Address", applicant_address, 500),
            ("Contact number", applicant_contact, 40),
            ("Place of birth", applicant_place_of_birth, 180),
            ("Business name", business_name, 180),
            ("Business address", business_address, 500),
        ):
            if value and len(value) > maximum:
                return jsonify({"error": f"{label} must be {maximum} characters or fewer"}), 400
        supporting_doc_type = str(payload.get("supporting_doc_type", "")).strip() or None
        submitted_email = str(payload.get("resident_email") or payload.get("email") or "").strip()
        resolved_email = (
            submitted_email
            or (str(user.get("email") or "").strip() if is_resident and user.get("email") else "")
            or supabase_repository._resolve_account_email(None, resident_name)
        )
        doc_policy = get_document_policy(document_type)
        data = {
            "document_type": document_type,
            "resident_name": resident_name,
            "requester_id": user["id"] if is_resident else None,
            "resident_email": resolved_email,
            "purpose": purpose,
            "applicant_address": applicant_address,
            "applicant_contact": applicant_contact,
            "applicant_date_of_birth": applicant_date_of_birth,
            "applicant_place_of_birth": applicant_place_of_birth,
            "applicant_civil_status": applicant_civil_status,
            "business_name": business_name,
            "business_address": business_address,
            "supporting_doc_type": supporting_doc_type,
            "amount_due": float(doc_policy["fee"]),
            "date_requested": manila_today().isoformat(),
            "status": "Pending",
        }
        if is_resident and not supabase_repository.can_create_document(user["id"], document_type):
            return jsonify({"error": "You already have an active request for this document"}), 429
        if not is_resident and user["role"] not in {"super_admin", "admin", "barangay_official"}:
            return jsonify({"error": "You do not have permission to create document requests"}), 403
        return jsonify({"data": supabase_repository.insert_row("documents", data)}), 201
    except RepositoryConfigurationError as error:
        return jsonify({"error": str(error), "configured": False}), 503
    except Exception as error:
        app.logger.exception("Could not create document request")
        return jsonify({"error": str(error)}), 502


@app.post("/api/documents/walk-in")
@module_required("Documents")
def create_walkin_document():
    payload = request.get_json(silent=True) or {}
    document_type = str(payload.get("document_type", "")).strip()
    if document_type not in DOCUMENT_TYPES:
        return jsonify({"error": "Choose a valid document type"}), 400
    try:
        user = current_user()
        if not user:
            return jsonify({"error": "Authentication required"}), 401

        resident_name = str(payload.get("resident_name") or payload.get("full_name") or "").strip()
        if not resident_name:
            return jsonify({"error": "Resident full name is required"}), 400

        submitted_email = str(payload.get("resident_email") or payload.get("email") or "").strip()
        matched_res = _find_matching_resident(resident_name, submitted_email) or {}

        purpose = str(payload.get("purpose", "")).strip() or None
        applicant_address = (
            str(payload.get("applicant_address", payload.get("address", ""))).strip()
            or str(matched_res.get("address") or "").strip()
            or None
        )
        applicant_contact = (
            str(payload.get("applicant_contact", payload.get("contact_number", ""))).strip()
            or str(matched_res.get("phone") or "").strip()
            or None
        )
        applicant_date_of_birth = (
            str(payload.get("applicant_date_of_birth", payload.get("date_of_birth", ""))).strip()
            or str(matched_res.get("date_of_birth") or "").strip()
            or None
        )
        applicant_place_of_birth = (
            str(payload.get("applicant_place_of_birth", payload.get("place_of_birth", ""))).strip()
            or str(matched_res.get("place_of_birth") or "").strip()
            or None
        )
        applicant_civil_status = (
            str(payload.get("applicant_civil_status", payload.get("civil_status", ""))).strip()
            or str(matched_res.get("marital_status") or matched_res.get("civil_status") or "").strip()
            or None
        )
        applicant_gender = (
            str(payload.get("applicant_gender", payload.get("gender", ""))).strip()
            or str(matched_res.get("gender") or "").strip()
            or None
        )
        raw_age = payload.get("applicant_age", payload.get("age"))
        applicant_age = None
        if raw_age not in (None, ""):
            try:
                parsed_age = int(str(raw_age).strip())
                if 1 <= parsed_age <= 120:
                    applicant_age = parsed_age
            except (ValueError, TypeError):
                return jsonify({"error": "Age must be a valid number between 1 and 120"}), 400
        elif matched_res.get("age") not in (None, ""):
            try:
                applicant_age = int(matched_res["age"])
            except (ValueError, TypeError):
                applicant_age = None

        business_name = str(payload.get("business_name", "")).strip() or None
        business_address = str(payload.get("business_address", "")).strip() or None

        if document_type == "Business Clearance":
            if not business_name or not business_address:
                return jsonify({"error": "Business name and business address are required for a Business Clearance"}), 400
            if not purpose:
                return jsonify({"error": "Nature of business / purpose is required for a Business Clearance"}), 400
        else:
            if not applicant_address:
                return jsonify({"error": "Resident address is required"}), 400
            if not purpose:
                return jsonify({"error": "Purpose of the document request is required"}), 400

        if applicant_date_of_birth:
            try:
                parsed_birth_date = date.fromisoformat(applicant_date_of_birth[:10])
                applicant_date_of_birth = parsed_birth_date.isoformat()
            except ValueError:
                return jsonify({"error": "Date of birth must use a valid date"}), 400
            if parsed_birth_date > manila_today():
                return jsonify({"error": "Date of birth cannot be in the future"}), 400
            if applicant_age is None:
                applicant_age = _compute_age_from_dob(applicant_date_of_birth)

        if purpose and len(purpose) > 500:
            return jsonify({"error": "Purpose must be 500 characters or fewer"}), 400
        for label, value, maximum in (
            ("Address", applicant_address, 500),
            ("Contact number", applicant_contact, 40),
            ("Place of birth", applicant_place_of_birth, 180),
            ("Business name", business_name, 180),
            ("Business address", business_address, 500),
        ):
            if value and len(value) > maximum:
                return jsonify({"error": f"{label} must be {maximum} characters or fewer"}), 400

        resolved_email = (
            submitted_email
            or str(matched_res.get("email") or "").strip()
            or supabase_repository._resolve_account_email(None, resident_name)
        )

        official_name = str(user.get("full_name") or user.get("email") or "Barangay Official").strip()
        doc_policy = get_document_policy(document_type)
        fixed_fee = float(doc_policy["fee"])
        validity_months = int(doc_policy["validity_months"])
        validity_label = str(doc_policy["validity_label"])
        issued_date = manila_today()
        expires_date = add_calendar_months(issued_date, validity_months)
        now_iso = manila_now().isoformat()

        or_number = str(payload.get("or_number") or "").strip()[:60] or None
        raw_pay_method = str(payload.get("payment_method") or "").strip()
        payment_method = "Walk-In (FREE)" if fixed_fee == 0 else (raw_pay_method or "Walk-In (Cash)")
        attested_by_val = str(payload.get("attested_by") or "").strip()[:180] or None
        if document_type == "Certificate of Indigency" and not attested_by_val:
            attested_by_val = _resolve_official_on_duty() or None

        fee_desc = "FREE (₱0.00)" if fixed_fee == 0 else f"₱{fixed_fee:.2f} via {payment_method}"
        data: dict[str, object] = {
            "document_type": document_type,
            "resident_name": resident_name,
            "requester_id": None,
            "resident_email": resolved_email,
            "purpose": purpose,
            "applicant_address": applicant_address,
            "applicant_contact": applicant_contact,
            "applicant_date_of_birth": applicant_date_of_birth,
            "applicant_place_of_birth": applicant_place_of_birth,
            "applicant_civil_status": applicant_civil_status,
            "applicant_gender": applicant_gender,
            "applicant_age": applicant_age,
            "business_name": business_name,
            "business_address": business_address,
            "date_requested": issued_date.isoformat(),
            "status": "Approved",
            "processor": official_name,
            "is_walk_in": True,
            "request_source": "Walk-In",
            "or_number": or_number,
            "attested_by": attested_by_val,
            "amount_due": fixed_fee,
            "amount_paid": fixed_fee,
            "payment_status": "Verified",
            "payment_method": payment_method,
            "receipt_amount": fixed_fee,
            "receipt_date": issued_date.isoformat(),
            "verification_status": "Verified",
            "checklist_summary": "Walk-In Over-the-Counter Verified",
            "verified_by": official_name,
            "verified_at": now_iso,
            "issued_at": issued_date.isoformat(),
            "expires_at": expires_date.isoformat(),
            "validity_months": validity_months,
            "validity_label": validity_label,
            "action_performed": "Walk-In Issued & Paid Over-the-Counter",
            "manual_checks": ["registration", "address_match", "completeness", "supporting_docs"],
        }
        if or_number:
            data["tx_ref"] = or_number
            data["receipt_ref_no"] = or_number
            data["transaction_history"] = [
                {
                    "timestamp": now_iso,
                    "actor": official_name,
                    "event": "Walk-In Document Issued & Approved",
                    "details": f"Direct over-the-counter issuance for {resident_name} ({document_type}) · {fee_desc} · O.R. #{or_number}.",
                }
            ]

        created = supabase_repository.insert_row("documents", data)
        doc_id = created.get("id")
        if document_type == "Certificate of Indigency" and attested_by_val and doc_id is not None:
            _save_indigency_attested(doc_id, attested_by_val)
            created["attested_by"] = attested_by_val
        if not or_number and doc_id is not None:
            id_num = abs(int(doc_id))
            auto_ref = (
                f"WALKIN-OFF-{id_num % 10000:04d}"
                if OfflineSyncStore.is_local_temp_id(doc_id)
                else f"WALKIN-SB-{issued_date.year}-{id_num:04d}"
            )
            tx_history = [
                {
                    "timestamp": now_iso,
                    "actor": official_name,
                    "event": "Walk-In Document Issued & Approved",
                    "details": f"Direct over-the-counter issuance for {resident_name} ({document_type}) · {fee_desc} · Ref: {auto_ref}.",
                }
            ]
            created = supabase_repository.update_row(
                "documents",
                doc_id,
                {
                    "tx_ref": auto_ref,
                    "receipt_ref_no": auto_ref,
                    "transaction_history": tx_history,
                },
            )

        record_audit_log(
            "WALKIN_DOCUMENT_ISSUED",
            "Documents",
            f"Walk-In Issued: {document_type} #{doc_id} for {resident_name} ({fee_desc}, Ref: {created.get('tx_ref') or 'N/A'}).",
            severity="info",
            actor=user,
        )
        return jsonify(
            {
                "data": created,
                "pdf_url": f"/api/documents/{doc_id}/certificate.pdf?download=1",
                "preview_url": f"/api/documents/{doc_id}/pdf",
            }
        ), 201
    except RepositoryConfigurationError as error:
        return jsonify({"error": str(error), "configured": False}), 503
    except Exception as error:
        app.logger.exception("Could not create walk-in document request")
        return jsonify({"error": str(error)}), 502


def _resolve_resident_email(doc: dict) -> str:
    for email_key in ("resident_email", "email", "applicant_email", "requester_email", "contact_email"):
        cur = str(doc.get(email_key) or "").strip()
        if cur:
            return cur
    return supabase_repository._resolve_account_email(
        doc.get("requester_id") or doc.get("resident_id"),
        doc.get("resident_name"),
    )


def _send_gmail_notification(
    to_email: str,
    subject: str,
    body: str,
    resident_name: str | None = None,
    attachments: list[tuple[str, bytes, str, str]] | None = None,
) -> dict:
    import html as html_lib
    import smtplib
    from email.message import EmailMessage
    from email.utils import formataddr, formatdate, make_msgid

    smtp_user = os.getenv("SMTP_EMAIL", "").strip()
    smtp_pass = os.getenv("SMTP_PASSWORD", "").replace(" ", "").strip()
    clean_subject = subject.replace("—", "-").replace("–", "-")
    clean_body = body.replace("•", "-").replace("—", "-")
    recipients = [addr.strip() for addr in str(to_email or "").split(",") if addr.strip()]
    delivery = "SmartBarangay Mobile App Notification (SMTP Not Configured)"
    smtp_delivered = False
    smtp_error = None
    attached_names: list[str] = []
    if smtp_user and smtp_pass and recipients:
        try:
            msg = EmailMessage()
            msg["Subject"] = clean_subject
            msg["From"] = formataddr(("SmartBarangay Official", smtp_user))
            msg["To"] = ", ".join(recipients)
            msg["Reply-To"] = smtp_user
            msg["Date"] = formatdate(localtime=True)
            domain = smtp_user.split("@")[1] if "@" in smtp_user else "smartbarangay.local"
            msg["Message-ID"] = make_msgid(domain=domain)
            msg.set_content(clean_body)

            html_lines = "<br>".join(html_lib.escape(line) for line in clean_body.splitlines())
            brgy_footer = get_barangay_settings()
            brgy_footer_txt = html_lib.escape(f"{brgy_footer['barangay_name']}, {brgy_footer['municipality']}, {brgy_footer['province']}")
            html_body = (
                f"<div style='font-family:Segoe UI,Arial,sans-serif;max-width:600px;margin:0 auto;"
                f"padding:20px;border:1px solid #e2e8f0;border-radius:10px;color:#0f172a;'>"
                f"<h2 style='color:#0b2545;margin-top:0;'>SmartBarangay Official Notification</h2>"
                f"<p style='font-size:14px;line-height:1.6;color:#334155;'>{html_lines}</p>"
                f"<hr style='border:none;border-top:1px solid #e2e8f0;margin:16px 0;'>"
                f"<small style='color:#64748b;'>{brgy_footer_txt}</small>"
                f"</div>"
            )
            msg.add_alternative(html_body, subtype="html")

            for att_name, att_bytes, maintype, subtype in (attachments or []):
                if att_bytes:
                    msg.add_attachment(att_bytes, maintype=maintype, subtype=subtype, filename=att_name)
                    attached_names.append(att_name)

            with smtplib.SMTP("smtp.gmail.com", 587, timeout=20) as server:
                server.ehlo()
                server.starttls()
                server.ehlo()
                server.login(smtp_user, smtp_pass)
                refused = server.send_message(msg, from_addr=smtp_user, to_addrs=recipients)
                if refused:
                    raise RuntimeError(f"Recipient refused by server: {refused}")
            att_suffix = f" (Attached: {', '.join(attached_names)})" if attached_names else ""
            delivery = f"Sent from {smtp_user} to {', '.join(recipients)}{att_suffix}"
            smtp_delivered = True
            print(f"[SMTP DELIVERED] From {smtp_user} -> To {recipients}{att_suffix} | Subject: {clean_subject}", flush=True)
        except Exception as err:
            smtp_error = str(err)
            delivery = f"Notification Only (SMTP Error: {smtp_error})"
            print(f"[SMTP ERROR] {smtp_error}", flush=True)
    elif not recipients:
        smtp_error = "No resident email address on record."
        delivery = "No recipient email address"
    return {
        "from": smtp_user or "SmartBarangay System",
        "to": ", ".join(recipients) if recipients else to_email,
        "resident_name": resident_name or "Resident",
        "subject": clean_subject,
        "body": clean_body,
        "sent_at": manila_now().isoformat(),
        "delivery": delivery,
        "attachments": attached_names,
        "smtp_delivered": smtp_delivered,
        "smtp_configured": bool(smtp_user and smtp_pass),
        "smtp_error": smtp_error,
    }


@app.get("/api/settings/smtp")
@module_required("Settings")
def get_smtp_settings():
    smtp_user = os.getenv("SMTP_EMAIL", "").strip()
    smtp_pass = os.getenv("SMTP_PASSWORD", "").replace(" ", "").strip()
    return jsonify({
        "configured": bool(smtp_user and smtp_pass),
        "smtp_email": smtp_user,
    })


@app.post("/api/settings/smtp")
@module_required("Settings")
def save_smtp_settings():
    import smtplib

    payload = request.get_json(silent=True) or {}
    smtp_email = str(payload.get("smtp_email") or "").strip()
    smtp_password = str(payload.get("smtp_password") or "").replace(" ", "").strip()
    if not smtp_email or not smtp_password:
        return jsonify({"error": "Both Sender Gmail Address and 16-character Google App Password are required"}), 400
    try:
        with smtplib.SMTP("smtp.gmail.com", 587, timeout=10) as server:
            server.starttls()
            server.login(smtp_email, smtp_password)
    except Exception as err:
        return jsonify({
            "error": f"Gmail SMTP login failed: {err}. Make sure you use a 16-character Google App Password (from myaccount.google.com/apppasswords), not your regular Gmail password."
        }), 400

    os.environ["SMTP_EMAIL"] = smtp_email
    os.environ["SMTP_PASSWORD"] = smtp_password
    env_file = os.path.join(os.path.dirname(__file__), ".env")
    lines = []
    if os.path.exists(env_file):
        with open(env_file, "r", encoding="utf-8") as f:
            lines = [
                ln.rstrip("\r\n")
                for ln in f.readlines()
                if not ln.startswith("SMTP_EMAIL=") and not ln.startswith("SMTP_PASSWORD=")
            ]
    lines.append(f"SMTP_EMAIL={smtp_email}")
    lines.append(f"SMTP_PASSWORD={smtp_password}")
    with open(env_file, "w", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n")

    return jsonify({"configured": True, "smtp_email": smtp_email})


def _evaluate_receipt_auto_checks(
    doc: dict,
    receipt_ref: str,
    receipt_amount: float,
    receipt_date: str,
    payment_method: str,
    has_file: bool,
) -> dict:
    expected_ref = str(doc.get("tx_ref") or "").strip()
    expected_amt = float(get_document_policy(doc.get("document_type"))["fee"])
    ref_clean = (receipt_ref or "").strip()

    ref_ok = len(ref_clean) >= 6
    ref_exact_tx = bool(expected_ref and ref_clean.upper() == expected_ref.upper())
    amt_ok = receipt_amount >= expected_amt and receipt_amount >= 0
    date_ok = bool(receipt_date and len(receipt_date.strip()) >= 8)
    file_ok = bool(has_file and payment_method)

    checks = [
        {
            "key": "ref",
            "label": "Transaction / Receipt Reference",
            "passed": ref_ok,
            "state": "green" if ref_ok else "red",
            "detail": f"Ref #{ref_clean} ({'Matches TXN Ref' if ref_exact_tx else 'Valid Receipt Reference Format'})" if ref_ok else "Missing or invalid transaction reference number",
        },
        {
            "key": "amount",
            "label": "Payment Amount Match",
            "passed": amt_ok,
            "state": "green" if amt_ok else "red",
            "detail": f"Submitted ₱{receipt_amount:.2f} matches required ₱{expected_amt:.2f}" if amt_ok else f"Submitted ₱{receipt_amount:.2f} is less than required ₱{expected_amt:.2f}",
        },
        {
            "key": "date",
            "label": "Payment Date Validity",
            "passed": date_ok,
            "state": "green" if date_ok else "red",
            "detail": f"Payment date recorded: {receipt_date}" if date_ok else "Missing payment date on receipt",
        },
        {
            "key": "proof",
            "label": "Receipt Proof & Payment Method",
            "passed": file_ok,
            "state": "green" if file_ok else "yellow",
            "detail": f"Uploaded receipt image/proof via {payment_method}" if file_ok else "Receipt attachment requires manual official inspection",
        },
    ]
    passed_count = sum(1 for c in checks if c["passed"])
    return {
        "checks": checks,
        "passed_count": passed_count,
        "total": len(checks),
        "all_passed": passed_count == len(checks),
        "summary": f"{passed_count}/{len(checks)} Receipt Checks Passed",
    }


import threading

_DOC_EMAIL_DEDUP_LOCK = threading.Lock()
_DOC_EMAIL_DEDUP_TS: dict[tuple[int, str], float] = {}


def _claim_doc_email_slot(document_id: int, action: str, ttl_seconds: float = 15.0) -> bool:
    """Prevent duplicate emails to a resident if Confirm/Send is clicked twice concurrently."""
    now = time.time()
    key = (int(document_id), str(action))
    with _DOC_EMAIL_DEDUP_LOCK:
        prev = _DOC_EMAIL_DEDUP_TS.get(key)
        if prev is not None and (now - prev) < ttl_seconds:
            return False
        _DOC_EMAIL_DEDUP_TS[key] = now
        if len(_DOC_EMAIL_DEDUP_TS) > 500:
            cutoff = now - 120.0
            for k in [k for k, v in _DOC_EMAIL_DEDUP_TS.items() if v < cutoff]:
                _DOC_EMAIL_DEDUP_TS.pop(k, None)
        return True


@app.post("/api/documents/<int:document_id>/send-payment-instructions")
@module_required("Documents")
def send_document_payment_instructions(document_id: int):
    payload = request.get_json(silent=True) or {}
    try:
        doc = supabase_repository.get_row("documents", document_id)
        if not doc:
            return jsonify({"error": "Document request not found"}), 404
        if not _claim_doc_email_slot(document_id, "payment_instructions", ttl_seconds=15.0):
            return jsonify({"data": doc, "deduplicated": True, "message": "Payment instructions were already sent."})
        official_name = current_user().get("full_name", current_user()["email"])
        doc_type = doc.get("document_type", "Barangay Certificate")
        doc_policy = get_document_policy(doc_type)
        amount_due = float(doc_policy["fee"])
        validity_label = str(doc_policy["validity_label"])

        tx_ref = doc.get("tx_ref") or f"TXN-SB-{manila_today().year}-{document_id:04d}"
        resident_name = str(doc.get("resident_name") or "Resident").strip()
        to_email = str(_resolve_resident_email(doc) or payload.get("resident_email") or "").strip()
        if not to_email:
            return jsonify({"error": "No resident email address is associated with this document request."}), 400

        brgy_cfg = get_barangay_settings()
        brgy_name_str = str(brgy_cfg.get("barangay_name") or DEFAULT_BARANGAY_SETTINGS["barangay_name"])
        brgy_city_str = str(brgy_cfg.get("municipality") or DEFAULT_BARANGAY_SETTINGS["municipality"])
        brgy_prov_str = str(brgy_cfg.get("province") or DEFAULT_BARANGAY_SETTINGS["province"])
        punong_str = _resolve_punong_barangay(brgy_cfg)

        fee_line = "FREE (PHP 0.00)" if amount_due == 0 else f"PHP {amount_due:.2f} (Fixed Barangay Fee)"
        subject = f"[SmartBarangay] Payment Instructions for {resident_name} — {doc_type} ({tx_ref})"
        body = (
            f"Dear {resident_name},\n\n"
            f"Your document request for {doc_type} has passed initial verification by {official_name}.\n\n"
            f"PAYMENT DETAILS & INSTRUCTIONS:\n"
            f"• Applicant / Resident Name: {resident_name}\n"
            f"• Transaction Reference No.: {tx_ref}\n"
            f"• Document Requested: {doc_type}\n"
            f"• Required Fee Amount: {fee_line}\n"
            f"• Document Validity: {validity_label} from date of approval\n"
            f"• Accepted Payment Methods:\n"
            f"   1. GCash: 0917-123-4567 ({brgy_name_str} Treasury)\n"
            f"   2. Maya: 0918-765-4321 ({brgy_name_str})\n"
            f"   3. Over-the-Counter: Barangay Hall Treasurer's Office\n\n"
            f"NEXT STEP:\n"
            f"Once payment is completed, please open the SmartBarangay Mobile App and upload your payment receipt / proof of payment referencing {tx_ref}.\n\n"
            f"Thank you,\n"
            f"Office of the Punong Barangay — {punong_str}\n"
            f"{brgy_name_str}, {brgy_city_str}, {brgy_prov_str}"
        )
        email_entry = _send_gmail_notification(to_email, subject, body, resident_name=resident_name)
        email_logs = list(doc.get("email_logs") or [])
        email_logs.insert(0, email_entry)

        tx_history = list(doc.get("transaction_history") or [])
        tx_history.insert(0, {
            "timestamp": manila_now().isoformat(),
            "actor": official_name,
            "event": "Payment Instructions Sent via Gmail",
            "details": f"Sent payment instructions for {resident_name} (₱{amount_due:.2f}, Ref: {tx_ref}) to {to_email}",
        })

        updates: dict[str, object] = {
            "status": "Processing",
            "processor": official_name,
            "tx_ref": tx_ref,
            "amount_due": amount_due,
            "resident_email": to_email,
            "payment_status": "Awaiting Payment",
            "verification_status": "Verified",
            "checklist_summary": payload.get("checklist_summary") or "4/4 Verified",
            "verified_by": official_name,
            "verified_at": manila_now().isoformat(),
            "action_performed": "Checklist Verified & Payment Email Sent",
            "manual_checks": payload.get("manual_checks") or ["registration", "address_match", "completeness", "supporting_docs"],
            "email_logs": email_logs,
            "transaction_history": tx_history,
        }
        if payload.get("verification_remarks"):
            updates["verification_remarks"] = str(payload["verification_remarks"]).strip()

        updated = supabase_repository.update_row("documents", document_id, updates)
        return jsonify({"data": updated, "email_sent": email_entry})
    except Exception as error:
        app.logger.exception("Could not send payment instructions")
        return jsonify({"error": str(error)}), 502


@app.post("/api/documents/<int:document_id>/receipt")
@login_required
def upload_document_receipt(document_id: int):
    payload = request.get_json(silent=True) or {}
    try:
        doc = supabase_repository.get_row("documents", document_id)
        if not doc:
            return jsonify({"error": "Document request not found"}), 404
        user = current_user()
        payment_method = str(payload.get("payment_method") or "GCash").strip()
        receipt_ref_no = str(payload.get("receipt_ref_no") or "").strip()
        receipt_date = str(payload.get("receipt_date") or manila_today().isoformat()).strip()
        receipt_filename = str(payload.get("receipt_filename") or "payment-receipt.png").strip()
        receipt_file_url = str(payload.get("receipt_file_url") or "").strip()
        try:
            receipt_amount = float(payload.get("receipt_amount") or 0)
        except (ValueError, TypeError):
            return jsonify({"error": "Enter a valid payment amount"}), 400
        if not receipt_ref_no:
            return jsonify({"error": "Transaction / Receipt Reference Number is required"}), 400

        auto_checks = _evaluate_receipt_auto_checks(
            doc=doc,
            receipt_ref=receipt_ref_no,
            receipt_amount=receipt_amount,
            receipt_date=receipt_date,
            payment_method=payment_method,
            has_file=bool(receipt_file_url or receipt_filename),
        )

        tx_history = list(doc.get("transaction_history") or [])
        tx_history.insert(0, {
            "timestamp": manila_now().isoformat(),
            "actor": user.get("full_name") or user.get("email") or doc.get("resident_name", "Resident"),
            "event": "Payment Receipt Uploaded by Resident",
            "details": f"Method: {payment_method} · Ref: {receipt_ref_no} · Amount: ₱{receipt_amount:.2f} · Auto-check: {auto_checks['summary']}",
        })

        updates: dict[str, object] = {
            "payment_status": "Pending Verification",
            "payment_method": payment_method,
            "receipt_ref_no": receipt_ref_no,
            "receipt_amount": receipt_amount,
            "receipt_date": receipt_date,
            "receipt_filename": receipt_filename,
            "receipt_file_url": receipt_file_url,
            "receipt_submitted_at": manila_now().isoformat(),
            "receipt_auto_checks": auto_checks,
            "action_performed": "Receipt Submitted — Pending Official Verification",
            "transaction_history": tx_history,
        }
        updated = supabase_repository.update_row("documents", document_id, updates)
        return jsonify({"data": updated, "auto_checks": auto_checks})
    except Exception as error:
        app.logger.exception("Could not upload payment receipt")
        return jsonify({"error": str(error)}), 502


@app.patch("/api/documents/<int:document_id>")
@module_required("Documents")
def update_document(document_id):
    payload = request.get_json(silent=True) or {}
    status = payload.get("status")
    if status and status not in DOCUMENT_STATUSES:
        return jsonify({"error": "Invalid document status"}), 400
    official_name = current_user().get("full_name", current_user()["email"])
    doc = supabase_repository.get_row("documents", document_id) or {}
    updates: dict[str, object] = {"processor": official_name}
    if status:
        updates["status"] = status
    if "scheduled_date" in payload:
        updates["scheduled_date"] = payload["scheduled_date"] or None
    if "scheduled_time" in payload:
        updates["scheduled_time"] = payload["scheduled_time"] or None
    if "amount_paid" in payload and payload["amount_paid"] not in (None, ""):
        try:
            updates["amount_paid"] = float(payload["amount_paid"])
        except (ValueError, TypeError):
            pass
    for meta_field in (
        "tx_ref",
        "amount_due",
        "resident_email",
        "payment_status",
        "payment_method",
        "receipt_ref_no",
        "receipt_amount",
        "receipt_date",
        "supporting_doc_type",
        "verification_status",
        "checklist_summary",
        "action_performed",
        "verification_remarks",
        "manual_checks",
        "attested_by",
    ):
        if meta_field in payload:
            updates[meta_field] = payload[meta_field]
    if updates.get("attested_by"):
        clean_att = str(updates["attested_by"]).strip()[:180]
        updates["attested_by"] = clean_att
        if clean_att:
            _save_indigency_attested(document_id, clean_att)
    updates["verified_by"] = official_name
    updates["verified_at"] = manila_now().isoformat()

    tx_history = list(doc.get("transaction_history") or [])
    email_logs = list(doc.get("email_logs") or [])
    to_email = str(updates.get("resident_email") or doc.get("resident_email") or _resolve_resident_email(doc)).strip()
    tx_ref = str(updates.get("tx_ref") or doc.get("tx_ref") or f"TXN-SB-{manila_today().year}-{document_id:04d}")
    updates.setdefault("tx_ref", tx_ref)
    updates.setdefault("resident_email", to_email)

    resident_name = str(doc.get("resident_name") or "Resident").strip()
    already_approved = str(doc.get("status") or "").strip() in {"Approved", "Resolved"}
    if status == "Approved" or payload.get("payment_status") == "Verified":
        if already_approved or not _claim_doc_email_slot(document_id, "approve_release", ttl_seconds=30.0):
            return jsonify({"data": doc, "deduplicated": True})
        doc_type = str(doc.get("document_type") or "Barangay Certificate")
        doc_policy = get_document_policy(doc_type)
        paid_float = float(doc_policy["fee"])
        validity_months = int(doc_policy["validity_months"])
        validity_label = str(doc_policy["validity_label"])
        issued_date = manila_today()
        expires_date = add_calendar_months(issued_date, validity_months)
        valid_until_str = expires_date.strftime("%B %d, %Y")

        updates["payment_status"] = "Verified"
        updates["status"] = "Approved"
        updates["amount_due"] = paid_float
        updates["amount_paid"] = paid_float
        updates["issued_at"] = issued_date.isoformat()
        updates["expires_at"] = expires_date.isoformat()
        updates["validity_months"] = validity_months
        updates["validity_label"] = validity_label
        if doc_type == "Certificate of Indigency":
            resolved_att = str(updates.get("attested_by") or doc.get("attested_by") or _resolve_official_on_duty(doc)).strip()
            if resolved_att:
                updates["attested_by"] = resolved_att
                _save_indigency_attested(document_id, resolved_att)

        merged_for_pdf = {**doc, **updates}
        pdf_bytes = None
        pdf_filename = ""
        try:
            pdf_bytes = _certificate_pdf(merged_for_pdf)
            req_slug = re.sub(r"[^A-Za-z0-9_-]+", "-", str(merged_for_pdf.get("request_id") or tx_ref or document_id))
            doc_slug = re.sub(r"[^A-Za-z0-9_-]+", "-", doc_type.lower())
            pdf_filename = f"{doc_slug}-{req_slug}.pdf"
        except Exception:
            app.logger.exception("Could not generate PDF attachment for approval email")

        brgy_cfg = get_barangay_settings()
        brgy_name_str = str(brgy_cfg.get("barangay_name") or DEFAULT_BARANGAY_SETTINGS["barangay_name"])
        brgy_city_str = str(brgy_cfg.get("municipality") or DEFAULT_BARANGAY_SETTINGS["municipality"])
        brgy_prov_str = str(brgy_cfg.get("province") or DEFAULT_BARANGAY_SETTINGS["province"])
        punong_str = _resolve_punong_barangay(brgy_cfg)

        fee_summary_str = "FREE (PHP 0.00)" if paid_float == 0 else f"PHP {paid_float:.2f}"
        subject = f"[SmartBarangay] Official {doc_type} Released for {resident_name} ({tx_ref})"
        body = (
            f"Dear {resident_name},\n\n"
            f"We are pleased to inform you that your requested {doc_type} has been officially approved and released by {official_name}.\n\n"
            f"RELEASE & VALIDITY SUMMARY:\n"
            f"• Applicant / Resident Name: {resident_name}\n"
            f"• Document Type: {doc_type}\n"
            f"• Transaction Reference: {tx_ref}\n"
            f"• Fee Amount: {fee_summary_str}\n"
            f"• Valid Until: {valid_until_str} (Valid for {validity_label})\n"
            f"• Status: APPROVED & RELEASED\n\n"
            f"Attached to this email is your official {doc_type} PDF issued by {brgy_name_str}, {brgy_city_str}. Please note that once this document expires on {valid_until_str}, it can no longer be downloaded and you will need to submit a new request.\n\n"
            f"Thank you,\n"
            f"Office of the Punong Barangay — {punong_str}\n"
            f"{brgy_name_str}, {brgy_city_str}, {brgy_prov_str}"
        )
        attachments = [(pdf_filename, pdf_bytes, "application", "pdf")] if pdf_bytes else None
        email_entry = _send_gmail_notification(
            to_email,
            subject,
            body,
            resident_name=resident_name,
            attachments=attachments,
        )
        email_logs.insert(0, email_entry)
        tx_history.insert(0, {
            "timestamp": manila_now().isoformat(),
            "actor": official_name,
            "event": "Document Released & Official PDF Emailed" if email_entry.get("smtp_delivered") else "Document Released (Email Pending)",
            "details": (
                f"Verified ₱{paid_float:.2f} for {resident_name} (Ref: {doc.get('receipt_ref_no') or tx_ref}). "
                f"{'Sent official PDF to ' + to_email if email_entry.get('smtp_delivered') else (email_entry.get('smtp_error') or 'Email not delivered')}"
            ),
        })
        updates["email_logs"] = email_logs
        updates["transaction_history"] = tx_history
    elif status == "Rejected":
        updates["status"] = "Rejected"
        updates["verification_status"] = "Rejected"
        if doc.get("payment_status") == "Verified" or payload.get("payment_status") == "Rejected":
            updates["payment_status"] = "Rejected"
        reason = str(payload.get("verification_remarks") or "Document requirements not met").strip()
        tx_history.insert(0, {
            "timestamp": manila_now().isoformat(),
            "actor": official_name,
            "event": "Rejected Request",
            "details": reason,
        })
        updates["transaction_history"] = tx_history
    elif payload.get("payment_status") == "Rejected":
        updates["payment_status"] = "Rejected"
        reason = str(payload.get("verification_remarks") or "Submitted payment receipt could not be validated.").strip()
        punong_str = _resolve_punong_barangay()
        subject = f"[SmartBarangay] Payment Receipt Update for {resident_name} — {doc.get('document_type', 'Certificate')} ({tx_ref})"
        body = (
            f"Dear {resident_name},\n\n"
            f"Your uploaded payment receipt for {doc.get('document_type', 'your document request')} ({tx_ref}) could not be verified.\n"
            f"Reason / Official Remarks: {reason}\n\n"
            f"Please open the SmartBarangay Mobile App and upload a valid proof of payment.\n\n"
            f"Office of the Punong Barangay — {punong_str}"
        )
        email_entry = _send_gmail_notification(to_email, subject, body, resident_name=resident_name)
        email_logs.insert(0, email_entry)
        tx_history.insert(0, {
            "timestamp": manila_now().isoformat(),
            "actor": official_name,
            "event": "Payment Receipt Rejected",
            "details": f"Rejected receipt for {resident_name}: {reason}",
        })
        updates["email_logs"] = email_logs
        updates["transaction_history"] = tx_history
    elif payload.get("action_performed"):
        tx_history.insert(0, {
            "timestamp": manila_now().isoformat(),
            "actor": official_name,
            "event": str(payload["action_performed"]),
            "details": str(payload.get("verification_remarks") or "Updated verification record"),
        })
        updates["transaction_history"] = tx_history

    try:
        updated_doc = supabase_repository.update_row("documents", document_id, updates)
        doc_action = "APPROVE_DOCUMENT" if updates.get("status") == "Approved" else ("REJECT_DOCUMENT" if updates.get("status") == "Rejected" else "UPDATE_DOCUMENT")
        record_audit_log(
            doc_action,
            "Documents",
            f"{doc_action.replace('_', ' ').title()}: {doc.get('document_type') or 'Document'} #{document_id} for {resident_name} (status: {updates.get('status') or doc.get('status')}).",
            severity="info",
        )
        return jsonify({"data": updated_doc})
    except RepositoryConfigurationError as error:
        return jsonify({"error": str(error), "configured": False}), 503
    except Exception as error:
        app.logger.exception("Could not update document")
        return jsonify({"error": str(error)}), 502


def _norm_person_name(value: object) -> str:
    cleaned = re.sub(r"[^a-z0-9\s]+", " ", str(value or "").strip().lower())
    return re.sub(r"\s+", " ", cleaned).strip()


def _find_matching_resident(resident_name: str | None, resident_email: str | None = None) -> dict | None:
    target = _norm_person_name(resident_name)
    target_email = str(resident_email or "").strip().lower()
    if not target and not target_email:
        return None
    try:
        residents = supabase_repository.list_residents()
    except Exception:
        return None
    # Pass 1: exact normalized name match
    for r in residents:
        rname = _norm_person_name(r.get("full_name") or r.get("name"))
        if target and rname and rname == target:
            return r
    # Pass 2: email match
    if target_email:
        for r in residents:
            rem = str(r.get("email") or "").strip().lower()
            if rem and rem == target_email:
                return r
    # Pass 3: substring name match
    for r in residents:
        rname = _norm_person_name(r.get("full_name") or r.get("name"))
        if target and rname and (target in rname or rname in target):
            return r
    return None


def _format_dob_label(raw_dob: object) -> str:
    s = str(raw_dob or "").strip()
    if not s:
        return ""
    for fmt in ("%Y-%m-%d", "%m/%d/%Y", "%d/%m/%Y", "%B %d, %Y"):
        try:
            dt = datetime.strptime(s[:10] if fmt == "%Y-%m-%d" else s, fmt).date()
            return dt.strftime("%B %d, %Y").upper()
        except ValueError:
            continue
    try:
        dt = date.fromisoformat(s[:10])
        return dt.strftime("%B %d, %Y").upper()
    except ValueError:
        return s.upper()


def _compute_age_from_dob(raw_dob: object) -> int | None:
    s = str(raw_dob or "").strip()
    if not s:
        return None
    try:
        dob = date.fromisoformat(s[:10])
        today = manila_today()
        return today.year - dob.year - ((today.month, today.day) < (dob.month, dob.day))
    except ValueError:
        return None


def _normalize_barangay_address(raw_addr: str) -> str:
    addr = re.sub(r"\s+", " ", str(raw_addr or "").strip()).strip(" ,")
    if not addr:
        return "Barangay Don Felipe Larrazabal, Ormoc City"
    # Fix common single-r spelling typo ("Larazabal" -> "Larrazabal")
    addr = re.sub(r"\blar+azabal\b", "Larrazabal", addr, flags=re.IGNORECASE)
    # Collapse accidental duplicate barangay suffixes
    addr = re.sub(
        r"(?:,?\s*(?:Barangay|Brgy\.?)\s+Don\s+Felipe\s+Larrazabal){2,}",
        ", Barangay Don Felipe Larrazabal",
        addr,
        flags=re.IGNORECASE,
    ).strip(" ,")
    has_brgy = bool(re.search(r"don\s+felipe\s+larrazabal", addr, re.IGNORECASE))
    has_city = bool(re.search(r"\bormoc(\s+city)?\b|\bo\.?c\.?\b", addr, re.IGNORECASE))
    if not has_brgy:
        addr = f"{addr}, Barangay Don Felipe Larrazabal"
    if not has_city:
        addr = f"{addr}, Ormoc City"
    return addr


def _certificate_pdf(document: dict) -> bytes:
    styles = getSampleStyleSheet()
    matched_res = _find_matching_resident(
        document.get("resident_name"),
        document.get("resident_email") or document.get("email"),
    ) or {}

    def clean_first(*candidates: object) -> str:
        invalid = {"", "n/a", "na", "none", "null", "not provided", "-", "--", "—", "none / n/a"}
        for val in candidates:
            if val is None:
                continue
            s = str(val).strip()
            if s and s.lower() not in invalid:
                return s
        return ""

    def text(value: object, fallback: str = "") -> str:
        s = clean_first(value)
        return xml_escape(s) if s else fallback

    document_type = str(document.get("document_type") or "Barangay Clearance").strip()
    full_name = text(clean_first(document.get("resident_name"), matched_res.get("full_name")), "RESIDENT NAME").upper()
    purpose_raw = clean_first(document.get("purpose"))
    purpose = xml_escape(purpose_raw) if purpose_raw else ""
    request_id = text(clean_first(document.get("request_id"), document.get("tx_ref"), f"DOC-{document.get('id', '0000')}"), "")
    tx_ref = text(clean_first(document.get("tx_ref"), document.get("receipt_ref_no")), "")
    processor_name = text(clean_first(document.get("verified_by"), document.get("processor")), "")

    raw_address = clean_first(
        document.get("applicant_address"),
        matched_res.get("address"),
    )
    full_address = _normalize_barangay_address(raw_address)
    full_address_escaped = xml_escape(full_address)

    raw_dob = clean_first(
        document.get("applicant_date_of_birth"),
        matched_res.get("date_of_birth"),
        matched_res.get("dob"),
        matched_res.get("birthdate"),
    )
    dob_label = text(_format_dob_label(raw_dob), "N/A")
    age_val = document.get("applicant_age") or _compute_age_from_dob(raw_dob) or matched_res.get("age")
    age_display = f"{int(str(age_val).strip())} years old" if age_val not in (None, "") and str(age_val).strip().isdigit() else "of legal age"

    gender_raw = clean_first(
        document.get("applicant_gender"),
        matched_res.get("gender"),
        matched_res.get("sex"),
    )
    gender_display = text(gender_raw.upper(), "N/A")
    gender_prose = xml_escape(gender_raw.lower()) if gender_raw else ""

    civil_raw = clean_first(
        document.get("applicant_civil_status"),
        matched_res.get("marital_status"),
        matched_res.get("civil_status"),
    )
    civil_display = text(civil_raw.upper(), "N/A")
    civil_prose = xml_escape(civil_raw.lower()) if civil_raw else "single"

    birthplace_display = text(
        clean_first(document.get("applicant_place_of_birth"), matched_res.get("place_of_birth"), "ORMOC CITY"),
        "ORMOC CITY",
    ).upper()

    resident_since_raw = str(matched_res.get("resident_since") or "").strip()
    since_year = resident_since_raw[:4] if len(resident_since_raw) >= 4 and resident_since_raw[:4].isdigit() else ""

    today = manila_today()
    raw_issued = str(document.get("issued_at") or document.get("verified_at") or "").strip()
    if len(raw_issued) >= 10:
        try:
            today = date.fromisoformat(raw_issued[:10])
        except ValueError:
            today = manila_today()
    doc_policy = get_document_policy(document_type)
    validity_months = int(document.get("validity_months") or doc_policy["validity_months"])
    validity_label = str(document.get("validity_label") or doc_policy["validity_label"])
    raw_expires = str(document.get("expires_at") or "").strip()
    expires_date = None
    if len(raw_expires) >= 10:
        try:
            expires_date = date.fromisoformat(raw_expires[:10])
        except ValueError:
            expires_date = None
    if expires_date is None:
        expires_date = add_calendar_months(today, validity_months)
    valid_until_label = f"{expires_date.strftime('%B')} {expires_date.day}, {expires_date.year}"

    day = today.day
    ord_suffix = "th" if 11 <= (day % 100) <= 13 else {1: "st", 2: "nd", 3: "rd"}.get(day % 10, "th")
    month_upper = today.strftime("%B").upper()
    month_title = today.strftime("%B")
    issue_date_long = f"{day}<sup>{ord_suffix}</sup> day of {month_upper}, {today.year}"

    # Typography aligned to the official Barangay Don Felipe Larrazabal templates
    title_style = ParagraphStyle(
        "OfficialCertTitle",
        parent=styles["Normal"],
        fontName="Helvetica-Bold",
        fontSize=21,
        leading=27,
        alignment=TA_CENTER,
        textColor=colors.black,
    )
    title_upper_style = ParagraphStyle(
        "OfficialCertTitleUpper",
        parent=styles["Normal"],
        fontName="Helvetica-Bold",
        fontSize=19.5,
        leading=26,
        alignment=TA_CENTER,
        textColor=colors.black,
    )
    to_whom_style = ParagraphStyle(
        "OfficialToWhom",
        parent=styles["Normal"],
        fontName="Times-Bold",
        fontSize=11.5,
        leading=16,
        alignment=TA_LEFT,
        textColor=colors.black,
    )
    body_style = ParagraphStyle(
        "OfficialBody",
        parent=styles["Normal"],
        fontName="Times-Roman",
        fontSize=11.5,
        leading=18.5,
        alignment=TA_JUSTIFY,
        firstLineIndent=34,
        textColor=colors.black,
    )
    body_plain_style = ParagraphStyle(
        "OfficialBodyPlain",
        parent=styles["Normal"],
        fontName="Times-Roman",
        fontSize=11.5,
        leading=17.5,
        alignment=TA_LEFT,
        textColor=colors.black,
    )
    field_label_style = ParagraphStyle(
        "OfficialFieldLabel",
        parent=styles["Normal"],
        fontName="Times-Bold",
        fontSize=11,
        leading=16,
        alignment=TA_LEFT,
        textColor=colors.black,
    )
    field_val_style = ParagraphStyle(
        "OfficialFieldVal",
        parent=styles["Normal"],
        fontName="Times-Roman",
        fontSize=11,
        leading=16,
        alignment=TA_LEFT,
        textColor=colors.black,
    )
    captain_name_style = ParagraphStyle(
        "OfficialCaptainName",
        parent=styles["Normal"],
        fontName="Times-Bold",
        fontSize=11.5,
        leading=15,
        alignment=TA_CENTER,
        textColor=colors.black,
    )
    captain_sub_style = ParagraphStyle(
        "OfficialCaptainSub",
        parent=styles["Normal"],
        fontName="Times-Roman",
        fontSize=10.5,
        leading=14,
        alignment=TA_CENTER,
        textColor=colors.black,
    )
    meta_style = ParagraphStyle(
        "OfficialMeta",
        parent=styles["Normal"],
        fontName="Times-Roman",
        fontSize=9.5,
        leading=14,
        alignment=TA_LEFT,
        textColor=colors.black,
    )
    seal_notice_style = ParagraphStyle(
        "OfficialSealNotice",
        parent=styles["Normal"],
        fontName="Times-BoldItalic",
        fontSize=9.5,
        leading=13,
        alignment=TA_RIGHT,
        textColor=colors.HexColor("#334155"),
    )

    buffer = io.BytesIO()
    # Symmetric horizontal margins for true page-center alignment, and top margin cleanly below the 2.30" header divider
    left_m = 1.25 * inch
    right_m = 1.25 * inch
    top_m = 2.68 * inch
    bottom_m = 0.72 * inch
    usable_width = A4[0] - left_m - right_m

    def _cert_title(label: str, upper: bool = False) -> Paragraph:
        return Paragraph(
            f'<u width="1.2" offset="-3"><b>{label}</b></u>',
            title_upper_style if upper else title_style,
        )

    brgy_cfg = get_barangay_settings()
    brgy_name_raw = str(brgy_cfg.get("barangay_name") or DEFAULT_BARANGAY_SETTINGS["barangay_name"]).strip()
    brgy_city_raw = str(brgy_cfg.get("municipality") or DEFAULT_BARANGAY_SETTINGS["municipality"]).strip()
    brgy_prov_raw = str(brgy_cfg.get("province") or DEFAULT_BARANGAY_SETTINGS["province"]).strip()
    captain_name_raw = _resolve_punong_barangay(brgy_cfg)

    brgy_name = xml_escape(brgy_name_raw)
    brgy_city = xml_escape(brgy_city_raw)
    brgy_prov = xml_escape(brgy_prov_raw)
    captain_name = xml_escape(captain_name_raw)

    pdf = SimpleDocTemplate(
        buffer,
        pagesize=A4,
        rightMargin=right_m,
        leftMargin=left_m,
        topMargin=top_m,
        bottomMargin=bottom_m,
        title=f"{document_type} - {request_id}",
        author=f"{brgy_name_raw}, {brgy_city_raw}",
    )

    _base_dir = os.path.dirname(os.path.abspath(__file__))
    _letterhead_candidates = [
        os.path.join(_base_dir, "templates", "barangay_letterhead.png"),
        os.path.join(app.root_path, "templates", "barangay_letterhead.png"),
        os.path.join(_base_dir, "public", "static", "barangay_letterhead.png"),
        os.path.join(app.root_path, "public", "static", "barangay_letterhead.png"),
    ]
    letterhead_path = next((p for p in _letterhead_candidates if os.path.exists(p)), "")

    verify_record = _ensure_verification_record_for_document(document)
    verify_doc_ref = str(verify_record.get("doc_ref") or "").strip() if verify_record else ""
    verify_url = _build_public_verify_url(verify_doc_ref) if verify_doc_ref else ""

    def _draw_official_letterhead(canvas, _doc):
        canvas.saveState()
        if letterhead_path and os.path.exists(letterhead_path):
            canvas.drawImage(
                letterhead_path,
                0,
                0,
                width=A4[0],
                height=A4[1],
                preserveAspectRatio=False,
                mask="auto",
            )
        else:
            canvas.setFont("Times-Bold", 12)
            canvas.drawCentredString(A4[0] / 2, A4[1] - 48, "Republic of the Philippines")
            canvas.drawCentredString(A4[0] / 2, A4[1] - 64, "OFFICE OF THE SANGGUNIANG BARANGAY")
            canvas.drawCentredString(A4[0] / 2, A4[1] - 80, f"{brgy_name_raw}, {brgy_city_raw}")

        # Official Digital Document Verification QR Code stamp (bottom-right)
        if verify_doc_ref and verify_url:
            try:
                qr_size = 64.0
                box_w = 192.0
                box_h = 74.0
                box_x = A4[0] - box_w - 30.0
                box_y = 26.0

                canvas.setFillColor(colors.white)
                canvas.setStrokeColor(colors.HexColor("#CBD5E1"))
                canvas.setLineWidth(0.75)
                canvas.roundRect(box_x, box_y, box_w, box_h, 6, stroke=1, fill=1)

                qr_widget = rl_qr.QrCodeWidget(verify_url, barLevel="M")
                qx0, qy0, qx1, qy1 = qr_widget.getBounds()
                qw = max(1.0, float(qx1 - qx0))
                qh = max(1.0, float(qy1 - qy0))
                qscale = qr_size / max(qw, qh)
                qr_drawing = Drawing(
                    qr_size,
                    qr_size,
                    transform=[qscale, 0, 0, qscale, -qx0 * qscale, -qy0 * qscale],
                )
                qr_drawing.add(qr_widget)
                renderPDF.draw(qr_drawing, canvas, box_x + 5.0, box_y + 5.0)

                text_x = box_x + qr_size + 11.0
                canvas.setFillColor(colors.HexColor("#0B2545"))
                canvas.setFont("Helvetica-Bold", 6.6)
                canvas.drawString(text_x, box_y + box_h - 14.0, "OFFICIAL VERIFICATION")
                canvas.setFillColor(colors.HexColor("#1D4ED8"))
                canvas.setFont("Courier-Bold", 6.6)
                canvas.drawString(text_x, box_y + box_h - 24.5, verify_doc_ref[:22])
                canvas.setFillColor(colors.HexColor("#475569"))
                canvas.setFont("Helvetica", 5.8)
                canvas.drawString(text_x, box_y + box_h - 36.5, "Verify the authenticity of this")
                canvas.drawString(text_x, box_y + box_h - 44.5, "document by scanning the")
                canvas.drawString(text_x, box_y + box_h - 52.5, "QR code.")
                canvas.setFillColor(colors.HexColor("#64748B"))
                canvas.setFont("Helvetica-Oblique", 5.2)
                canvas.drawString(text_x, box_y + 7.5, "Authorized Barangay Record")
            except Exception:
                pass
        canvas.restoreState()

    def _signature_block(
        name_line: str = captain_name,
        title_line: str = "Punong Barangay",
        include_resident_sig: bool = False,
        attested_by: str | None = None,
        attested_title: str = "Barangay Official on Duty",
    ):
        cap_col_w = 205 if attested_by else 212
        captain_tbl = Table(
            [
                [Paragraph(f"<u><b>{name_line}</b></u>", captain_name_style)],
                [Paragraph(title_line, captain_sub_style)],
            ],
            colWidths=[cap_col_w],
            hAlign="RIGHT",
        )
        captain_tbl.setStyle(TableStyle([
            ("ALIGN", (0, 0), (-1, -1), "CENTER"),
            ("TOPPADDING", (0, 0), (-1, -1), 1),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 1),
        ]))

        if include_resident_sig:
            res_tbl = Table(
                [
                    [Paragraph("___________________________", captain_name_style)],
                    [Paragraph("Signature of Resident", captain_sub_style)],
                ],
                colWidths=[190],
                hAlign="LEFT",
            )
            res_tbl.setStyle(TableStyle([
                ("ALIGN", (0, 0), (-1, -1), "CENTER"),
                ("TOPPADDING", (0, 0), (-1, -1), 1),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 1),
            ]))
            grid = Table([[res_tbl, captain_tbl]], colWidths=[usable_width * 0.48, usable_width * 0.52])
            grid.setStyle(TableStyle([
                ("VALIGN", (0, 0), (-1, -1), "BOTTOM"),
                ("LEFTPADDING", (0, 0), (-1, -1), 0),
                ("RIGHTPADDING", (0, 0), (-1, -1), 0),
            ]))
            return grid

        if attested_by is not None:
            att_lbl_style = ParagraphStyle("AttLbl", parent=captain_sub_style, alignment=TA_LEFT)
            att_name_style = ParagraphStyle("AttName", parent=captain_name_style, alignment=TA_LEFT)
            att_sub_style = ParagraphStyle("AttSub", parent=captain_sub_style, alignment=TA_LEFT)
            att_display = f"<u><b>{attested_by.strip().upper()}</b></u>" if attested_by.strip() else "___________________________"
            att_tbl = Table(
                [
                    [Paragraph("Attested by:", att_lbl_style)],
                    [Spacer(1, 16)],
                    [Paragraph(att_display, att_name_style)],
                    [Paragraph(attested_title or "Barangay Official on Duty", att_sub_style)],
                ],
                colWidths=[usable_width],
                hAlign="LEFT",
            )
            att_tbl.setStyle(TableStyle([
                ("ALIGN", (0, 0), (-1, -1), "LEFT"),
                ("LEFTPADDING", (0, 0), (-1, -1), 0),
                ("RIGHTPADDING", (0, 0), (-1, -1), 0),
                ("TOPPADDING", (0, 0), (-1, -1), 1),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 1),
            ]))
            grid = Table([["", captain_tbl], [att_tbl, ""]], colWidths=[usable_width * 0.45, usable_width * 0.55])
            grid.setStyle(TableStyle([
                ("SPAN", (0, 1), (1, 1)),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("LEFTPADDING", (0, 0), (-1, -1), 0),
                ("RIGHTPADDING", (0, 0), (-1, -1), 0),
                ("TOPPADDING", (0, 0), (-1, -1), 4),
            ]))
            return grid

        grid = Table([["", captain_tbl]], colWidths=[usable_width * 0.45, usable_width * 0.55])
        grid.setStyle(TableStyle([
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("LEFTPADDING", (0, 0), (-1, -1), 0),
            ("RIGHTPADDING", (0, 0), (-1, -1), 0),
        ]))
        return grid

    has_purpose = bool(purpose_raw and purpose_raw.lower() not in ("not provided", "none", "general", "whatever legal purposes it may serve"))
    story: list[object] = []

    if document_type == "Barangay Clearance":
        # Exact format matching EMILY T. MANGAHOC Barangay Clearance template
        purpose_display = text(purpose_raw.upper(), "WHATEVER LEGAL PURPOSES IT MAY SERVE")
        info_rows = [
            [Paragraph("Full Name", field_label_style), Paragraph(f":  <b>{full_name}</b>", field_val_style)],
            [Paragraph("Age", field_label_style), Paragraph(f":  {age_display}", field_val_style)],
            [Paragraph("Address", field_label_style), Paragraph(f":  {full_address_escaped}", field_val_style)],
            [Paragraph("Gender", field_label_style), Paragraph(f":  {gender_display}", field_val_style)],
            [Paragraph("Civil Status", field_label_style), Paragraph(f":  {civil_display}", field_val_style)],
            [Paragraph("Date of Birth", field_label_style), Paragraph(f":  {dob_label}", field_val_style)],
            [Paragraph("Place of Birth", field_label_style), Paragraph(f":  {birthplace_display}", field_val_style)],
            [Paragraph("Purpose", field_label_style), Paragraph(f":  <b>{purpose_display}</b>", field_val_style)],
        ]
        info_table = Table(info_rows, colWidths=[110, usable_width - 110], hAlign="LEFT")
        info_table.setStyle(TableStyle([
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("LEFTPADDING", (0, 0), (-1, -1), 8),
            ("RIGHTPADDING", (0, 0), (-1, -1), 2),
            ("TOPPADDING", (0, 0), (-1, -1), 3),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 3),
        ]))
        footer_meta = Table(
            [[
                Paragraph(
                    f"Comm. Tax : ________________<br/>"
                    f"Issued On : {month_title} {day}, {today.year}<br/>"
                    f"Issued At : {brgy_city}<br/>"
                    f"O.R Number : {tx_ref or '________________'}",
                    meta_style,
                ),
                Paragraph("NOT VALID WITHOUT A SEAL", seal_notice_style),
            ]],
            colWidths=[usable_width * 0.62, usable_width * 0.38],
        )
        footer_meta.setStyle(TableStyle([
            ("VALIGN", (0, 0), (-1, -1), "BOTTOM"),
            ("LEFTPADDING", (0, 0), (-1, -1), 0),
            ("RIGHTPADDING", (0, 0), (-1, -1), 0),
        ]))
        story = [
            _cert_title("Barangay Clearance"),
            Spacer(1, 20),
            Paragraph("To whom it may concern:", to_whom_style),
            Spacer(1, 10),
            Paragraph("This is to CERTIFY that according to the record available in this Office that,", body_plain_style),
            Spacer(1, 10),
            info_table,
            Spacer(1, 14),
            Paragraph(
                f"Is a bona-fide resident of {brgy_name}, {brgy_city}. "
                f"This certifies further that, <b>{full_name}</b> has no derogatory/criminal record in our barangay. "
                f"This certification is being issued upon the request of said party.",
                body_style,
            ),
            Spacer(1, 14),
            Paragraph(
                f"ISSUED THIS {issue_date_long}, at {brgy_name}, {brgy_city}, {brgy_prov}, Philippines.",
                body_style,
            ),
            Spacer(1, 28),
            _signature_block(captain_name, "Punong Barangay", include_resident_sig=True),
            Spacer(1, 20),
            footer_meta,
        ]

    elif document_type == "Certificate of Residency":
        # Exact format matching NOR HISHAM R. IBRA CERTIFICATION OF RESIDENCY template
        desc_bits = [bit for bit in (age_display, civil_prose, gender_prose, "Filipino") if bit]
        since_clause = f", since {since_year} up to the present" if since_year else " up to the present"
        purpose_clause = f" in support of his/her requirement for <b>{purpose}</b> and as proof of his/her residency purposes." if has_purpose else " in support of his/her requirement and as proof of his/her residency purposes."
        story = [
            _cert_title("CERTIFICATION OF RESIDENCY", upper=True),
            Spacer(1, 26),
            Paragraph("To Whom it may concern:", to_whom_style),
            Spacer(1, 18),
            Paragraph(
                f"THIS IS TO CERTIFY that, <b>{full_name}</b>, {', '.join(desc_bits)}, "
                f"bona-fide resident at {brgy_name}.",
                body_style,
            ),
            Spacer(1, 16),
            Paragraph(
                f"THIS IS TO CERTIFY that the person mentioned above is a bona-fide resident at "
                f"<b>{full_address_escaped}</b>{since_clause}.",
                body_style,
            ),
            Spacer(1, 16),
            Paragraph(
                f"THIS CERTIFICATION is issued upon the request of the aforementioned{purpose_clause}",
                body_style,
            ),
            Spacer(1, 18),
            Paragraph(
                f"Issued this {issue_date_long} at {brgy_name}, {brgy_city}.",
                body_style,
            ),
            Spacer(1, 56),
            _signature_block(captain_name, "Punong Barangay"),
        ]

    elif document_type == "Certificate of Indigency":
        # Exact format matching official Certificate of Indigency template
        desc_bits = [bit for bit in (age_display, gender_prose, civil_prose) if bit]
        purpose_clause = f"for <b>{purpose}</b> purposes." if has_purpose else "for whatever legal or medical/financial assistance purposes it may serve."
        attested_raw = _resolve_official_on_duty(document, brgy_cfg)
        attested_name = xml_escape(attested_raw) if attested_raw else ""
        attested_title = "Barangay Official on Duty"
        story = [
            _cert_title("Certificate of Indigency"),
            Spacer(1, 24),
            Paragraph("TO WHOM IT MAY CONCERN:", to_whom_style),
            Spacer(1, 18),
            Paragraph(
                f"This is to certify that, <b>{full_name}</b>, {', '.join(desc_bits)}, "
                f"a bona-fide resident of {full_address_escaped}.",
                body_style,
            ),
            Spacer(1, 16),
            Paragraph(
                "Certifies further that, the above-named person earns a living as a low income "
                "which is not sufficient for their daily needs that government interventions are necessary.",
                body_style,
            ),
            Spacer(1, 16),
            Paragraph(
                f"THIS CERTIFICATION is issued upon the request of the above person {purpose_clause}",
                body_style,
            ),
            Spacer(1, 18),
            Paragraph(
                f"Done this {issue_date_long}, at {brgy_name}, {brgy_city}, {brgy_prov}.",
                body_style,
            ),
            Spacer(1, 44),
            _signature_block(
                captain_name,
                "Punong Barangay",
                attested_by=attested_name,
                attested_title=attested_title,
            ),
        ]

    elif document_type == "Business Clearance":
        # Exact format matching SHAWNIX BARBERSHOP Barangay Business Clearance template
        business_name = text(document.get("business_name"), "BUSINESS ESTABLISHMENT").upper()
        business_addr_raw = str(document.get("business_address") or full_address).strip()
        brgy_key = brgy_name_raw.lower().replace("barangay ", "").strip()
        if brgy_key and brgy_key in business_addr_raw.lower():
            business_addr_full = business_addr_raw if brgy_city_raw.lower() in business_addr_raw.lower() else f"{business_addr_raw}, {brgy_city_raw}"
        else:
            business_addr_full = f"{business_addr_raw}, {brgy_name_raw}, {brgy_city_raw}"
        business_addr = text(business_addr_raw, f"{brgy_name_raw}, {brgy_city_raw}")
        business_addr_full_escaped = text(business_addr_full, f"{brgy_name_raw}, {brgy_city_raw}")
        nature_business = text(purpose_raw.upper(), "GENERAL MERCHANDISE / SERVICES")
        biz_rows = [
            [Paragraph("Business Name:", field_label_style), Paragraph(f"<b>{business_name}</b>", field_val_style)],
            [Paragraph("Business Address:", field_label_style), Paragraph(business_addr, field_val_style)],
            [Paragraph("Nature of Business:", field_label_style), Paragraph(f"<b>{nature_business}</b>", field_val_style)],
        ]
        biz_table = Table(biz_rows, colWidths=[125, usable_width - 125], hAlign="LEFT")
        biz_table.setStyle(TableStyle([
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("LEFTPADDING", (0, 0), (-1, -1), 0),
            ("TOPPADDING", (0, 0), (-1, -1), 4),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
        ]))
        series_no = f"{today.year}-{int(document.get('id') or 0):03d}"
        biz_meta = Paragraph(
            f"<b>Series No.:</b> &nbsp;&nbsp;&nbsp;&nbsp;{series_no}<br/>"
            f"<b>OR No.:</b> &nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;{tx_ref or '________________'}<br/>"
            f"<b>CTC No.:</b> &nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;________________<br/>"
            f"<b>Date Issued:</b> &nbsp;{month_upper} {day}, {today.year}",
            meta_style,
        )
        story = [
            _cert_title("Barangay Business Clearance"),
            Spacer(1, 22),
            biz_table,
            Spacer(1, 20),
            Paragraph(
                f"This is to certify that <b>{full_name}</b> of legal age, and engaging a business "
                f"in our barangay situated at {business_addr_full_escaped}.",
                body_style,
            ),
            Spacer(1, 16),
            Paragraph(
                "This Business Clearance is issued upon the request of the above mentioned name "
                "for whatever legal purposes it may serve and avail.",
                body_style,
            ),
            Spacer(1, 16),
            Paragraph(
                f"Issued this {issue_date_long} at {brgy_name}, {brgy_city}.",
                body_style,
            ),
            Spacer(1, 44),
            _signature_block(captain_name, "Punong Barangay"),
            Spacer(1, 28),
            biz_meta,
        ]

    else:
        # Generic Barangay Certification template
        desc_bits = [bit for bit in (age_display, gender_prose, civil_prose, "Filipino citizen") if bit]
        purpose_clause = f"for <b>{purpose}</b> purposes." if has_purpose else "for whatever legal purposes it may serve."
        story = [
            _cert_title("Barangay Certification"),
            Spacer(1, 24),
            Paragraph("TO WHOM IT MAY CONCERN:", to_whom_style),
            Spacer(1, 18),
            Paragraph(
                f"THIS IS TO CERTIFY that <b>{full_name}</b>, {', '.join(desc_bits)}, "
                f"is a bona-fide resident of {full_address_escaped}.",
                body_style,
            ),
            Spacer(1, 16),
            Paragraph(
                f"This certification is issued upon the request of the name above mentioned {purpose_clause}",
                body_style,
            ),
            Spacer(1, 18),
            Paragraph(
                f"Issued this {issue_date_long} at {brgy_name}, {brgy_city}, {brgy_prov}, Philippines.",
                body_style,
            ),
            Spacer(1, 52),
            _signature_block(captain_name, "Punong Barangay"),
        ]

    pdf.build(story, onFirstPage=_draw_official_letterhead, onLaterPages=_draw_official_letterhead)
    return buffer.getvalue()


@app.post("/api/documents/<int:document_id>/send-document-email")
@module_required("Documents")
def send_released_document_email(document_id: int):
    try:
        doc = supabase_repository.get_row("documents", document_id)
        if not doc:
            return jsonify({"error": "Document request not found"}), 404
        if doc.get("status") not in {"Approved", "Resolved"}:
            return jsonify({"error": "Only approved/released documents can be emailed to residents"}), 409
        if doc.get("is_expired"):
            return jsonify({
                "error": f"This document expired on {doc.get('expires_at')}. The resident must submit a new document request.",
                "expired": True,
                "expires_at": doc.get("expires_at"),
            }), 410
        if not _claim_doc_email_slot(document_id, "send_pdf", ttl_seconds=15.0):
            return jsonify({"data": doc, "deduplicated": True, "message": "Official PDF was already sent."})

        official_name = current_user().get("full_name", current_user()["email"])
        resident_name = str(doc.get("resident_name") or "Resident").strip()
        doc_type = str(doc.get("document_type") or "Barangay Certificate").strip()
        tx_ref = str(doc.get("tx_ref") or f"TXN-SB-{manila_today().year}-{document_id:04d}")
        to_email = str(_resolve_resident_email(doc) or "").strip()
        if not to_email:
            return jsonify({"error": "No resident email address is associated with this document request."}), 400

        pdf_bytes = _certificate_pdf(doc)
        req_slug = re.sub(r"[^A-Za-z0-9_-]+", "-", str(doc.get("request_id") or tx_ref or document_id))
        doc_slug = re.sub(r"[^A-Za-z0-9_-]+", "-", doc_type.lower())
        pdf_filename = f"{doc_slug}-{req_slug}.pdf"

        brgy_cfg = get_barangay_settings()
        brgy_name_str = str(brgy_cfg.get("barangay_name") or DEFAULT_BARANGAY_SETTINGS["barangay_name"])
        brgy_city_str = str(brgy_cfg.get("municipality") or DEFAULT_BARANGAY_SETTINGS["municipality"])
        brgy_prov_str = str(brgy_cfg.get("province") or DEFAULT_BARANGAY_SETTINGS["province"])
        punong_str = _resolve_punong_barangay(brgy_cfg)

        subject = f"[SmartBarangay] Official {doc_type} Released for {resident_name} ({tx_ref})"
        body = (
            f"Dear {resident_name},\n\n"
            f"Your requested {doc_type} from {brgy_name_str}, {brgy_city_str} has been officially approved and released by {official_name}.\n\n"
            f"DOCUMENT SUMMARY:\n"
            f"• Resident Name: {resident_name}\n"
            f"• Document Type: {doc_type}\n"
            f"• Transaction Reference: {tx_ref}\n"
            f"• Status: APPROVED & RELEASED\n\n"
            f"Attached to this email is your official {doc_type} PDF document.\n\n"
            f"Thank you,\n"
            f"Office of the Punong Barangay — {punong_str}\n"
            f"{brgy_name_str}, {brgy_city_str}, {brgy_prov_str}"
        )
        email_entry = _send_gmail_notification(
            to_email,
            subject,
            body,
            resident_name=resident_name,
            attachments=[(pdf_filename, pdf_bytes, "application", "pdf")],
        )
        email_logs = list(doc.get("email_logs") or [])
        email_logs.insert(0, email_entry)
        tx_history = list(doc.get("transaction_history") or [])
        tx_history.insert(0, {
            "timestamp": manila_now().isoformat(),
            "actor": official_name,
            "event": "Official PDF Document Emailed to Resident" if email_entry.get("smtp_delivered") else "Document Email Delivery Failed",
            "details": email_entry.get("delivery") or f"Target: {to_email}",
        })
        updated = supabase_repository.update_row(
            "documents",
            document_id,
            {
                "tx_ref": tx_ref,
                "resident_email": to_email,
                "email_logs": email_logs,
                "transaction_history": tx_history,
            },
        )
        if not email_entry.get("smtp_delivered"):
            return jsonify({
                "error": email_entry.get("smtp_error") or "SMTP is not configured or failed to deliver email",
                "data": updated,
                "email_sent": email_entry,
            }), 502
        return jsonify({"data": updated, "email_sent": email_entry})
    except Exception as error:
        app.logger.exception("Could not send released document PDF email")
        return jsonify({"error": str(error)}), 502


# ============================================================================
# AI-Assisted Smart Governance Pre-Approval & Data Quality Engine (#9)
# ============================================================================
@app.get("/api/ai/governance/document-review/<int:document_id>")
@module_required("Documents")
def ai_governance_document_review(document_id: int):
    try:
        doc = supabase_repository.get_row("documents", document_id)
        if not doc:
            return jsonify({"error": "Document request not found."}), 404
        residents = supabase_repository.list_residents() or []
        all_docs = supabase_repository.list_table("documents", "created_at") or []
        concerns = supabase_repository.list_table("concerns", "created_at") or []

        req_name = str(doc.get("resident_name") or "").strip()
        req_email = str(doc.get("resident_email") or "").strip().lower()
        doc_type = str(doc.get("document_type") or "").strip()
        norm_target = _norm_person_name(req_name)

        # 1. Resident Verification & Duplicate Resident Check
        matched_residents = [
            r for r in residents
            if str(r.get("status") or "").lower() != "inactive"
            and (
                (_norm_person_name(r.get("full_name")) == norm_target and norm_target)
                or (req_email and str(r.get("email") or "").strip().lower() == req_email)
            )
        ]
        primary_res = matched_residents[0] if matched_residents else None
        duplicate_res_flag = len(matched_residents) > 1

        checks = []
        score = 100
        critical_flags = 0

        if primary_res and str(primary_res.get("status") or "").lower() == "verified":
            checks.append({
                "key": "resident_match",
                "status": "pass",
                "title": "Resident Verified in Central Database",
                "detail": f"Matched {primary_res.get('full_name')} ({primary_res.get('resident_id') or primary_res.get('household')}, {primary_res.get('address') or 'Verified'}).",
            })
        elif primary_res:
            score -= 20
            checks.append({
                "key": "resident_match",
                "status": "warn",
                "title": "Resident Found — Pending Verification",
                "detail": f"Resident {primary_res.get('full_name')} is currently '{primary_res.get('status') or 'Pending'}'. Verify identity before approval.",
            })
        else:
            score -= 40
            critical_flags += 1
            checks.append({
                "key": "resident_match",
                "status": "fail",
                "title": "Applicant Not Found in Resident Registry",
                "detail": f"No active resident record matched '{req_name}'. Confirm proof of residency or register resident first.",
            })

        # 2. Documentary Requirements & Completeness Check
        missing_reqs = []
        if not str(doc.get("purpose") or "").strip():
            missing_reqs.append("Purpose")
        if not (str(doc.get("applicant_address") or "").strip() or (primary_res and str(primary_res.get("address") or "").strip())):
            missing_reqs.append("Address")
        if not (str(doc.get("applicant_contact") or "").strip() or (primary_res and str(primary_res.get("phone") or "").strip())):
            missing_reqs.append("Contact Number")
        if doc_type == "Business Clearance":
            if not str(doc.get("business_name") or "").strip():
                missing_reqs.append("Business Name")
            if not str(doc.get("business_address") or "").strip():
                missing_reqs.append("Business Address")

        if not missing_reqs:
            checks.append({
                "key": "requirements",
                "status": "pass",
                "title": "Documentary Requirements Complete",
                "detail": f"All mandatory fields for {doc_type} are complete.",
            })
        else:
            score -= min(30, 10 * len(missing_reqs))
            critical_flags += 1
            checks.append({
                "key": "requirements",
                "status": "fail",
                "title": "Incomplete Documentary Requirements",
                "detail": f"Missing: {', '.join(missing_reqs)}.",
            })

        # 3. Duplicate Document Request Check
        dup_docs = [
            d for d in all_docs
            if str(d.get("id")) != str(doc.get("id"))
            and _norm_person_name(d.get("resident_name")) == norm_target
            and str(d.get("document_type") or "").strip().lower() == doc_type.lower()
            and str(d.get("status") or "").strip() in ("Pending", "In Progress", "Processing", "Approved")
            and not d.get("is_expired")
        ]
        if dup_docs:
            score -= 25
            critical_flags += 1
            ref = dup_docs[0].get("request_id") or f"#{dup_docs[0].get('id')}"
            checks.append({
                "key": "duplicate_request",
                "status": "fail",
                "title": "Duplicate Active Request Detected",
                "detail": f"Found {len(dup_docs)} other active {doc_type} request(s) for {req_name} (e.g., {ref}, status: {dup_docs[0].get('status')}).",
            })
        elif duplicate_res_flag:
            score -= 10
            checks.append({
                "key": "duplicate_request",
                "status": "warn",
                "title": "Possible Duplicate Resident Record",
                "detail": f"{len(matched_residents)} resident entries share the name '{req_name}'. Consider merging duplicate records.",
            })
        else:
            checks.append({
                "key": "duplicate_request",
                "status": "pass",
                "title": "No Duplicate Requests Found",
                "detail": f"No conflicting active {doc_type} request or duplicate resident record.",
            })

        # 4. Community Concerns / Clearance Standing Check
        open_flagged = [
            c for c in concerns
            if str(c.get("status") or "").strip() not in ("Resolved", "Closed", "Archived")
            and norm_target
            and (
                norm_target in _norm_person_name(c.get("title"))
                or norm_target in _norm_person_name(c.get("description"))
            )
        ]
        if open_flagged:
            score -= 15
            checks.append({
                "key": "standing",
                "status": "warn",
                "title": "Open Community Concern Reference",
                "detail": f"{len(open_flagged)} open concern record(s) mention this resident. Review before issuing clearance.",
            })
        else:
            checks.append({
                "key": "standing",
                "status": "pass",
                "title": "Good Barangay Standing",
                "detail": "No unresolved escalated concerns referencing this applicant.",
            })

        score = max(0, min(100, score))
        if critical_flags == 0 and score >= 85:
            verdict = "RECOMMEND_APPROVE"
            verdict_label = "Recommended for Approval"
            tone = "green"
            summary_text = (
                f"AI Governance verified {req_name} in the central resident registry with complete {doc_type} requirements "
                f"and no duplicate requests. Safe for Barangay Secretary approval."
            )
        elif critical_flags == 0:
            verdict = "REVIEW_REQUIRED"
            verdict_label = "Secretary Review Recommended"
            tone = "amber"
            summary_text = (
                f"Applicant {req_name} passed core checks with minor warnings (score {score}/100). "
                f"Please confirm flagged items before finalizing approval."
            )
        else:
            verdict = "HOLD_OR_REJECT"
            verdict_label = "Hold — Action Required Before Approval"
            tone = "red"
            summary_text = (
                f"AI Governance detected {critical_flags} critical issue(s) for {req_name}'s {doc_type} request. "
                f"Resolve missing requirements, residency verification, or duplicate request before approving."
            )

        return jsonify({
            "data": {
                "document_id": document_id,
                "score": score,
                "verdict": verdict,
                "verdict_label": verdict_label,
                "tone": tone,
                "summary": summary_text,
                "checks": checks,
                "evaluated_at": manila_now().isoformat(),
            }
        })
    except Exception as error:
        app.logger.exception("AI governance document review failed")
        return jsonify({"error": str(error)}), 502


@app.get("/api/ai/governance/quality")
@module_required("Settings")
def ai_governance_quality():
    try:
        residents = [
            r for r in (supabase_repository.list_residents() or [])
            if str(r.get("status") or "").lower() != "inactive"
        ]
        total = len(residents)
        complete_cnt = 0
        verified_cnt = 0
        incomplete_cnt = 0
        seen_names: dict[str, int] = {}
        for r in residents:
            if str(r.get("status") or "").lower() == "verified":
                verified_cnt += 1
            core_ok = all(
                str(r.get(f) or "").strip()
                for f in ("full_name", "address", "gender", "household")
            ) and bool(r.get("age"))
            has_contact_or_dob = bool(str(r.get("phone") or "").strip() or str(r.get("email") or "").strip() or str(r.get("date_of_birth") or "").strip())
            if core_ok and has_contact_or_dob:
                complete_cnt += 1
            else:
                incomplete_cnt += 1
            nm = _norm_person_name(r.get("full_name"))
            if nm:
                seen_names[nm] = seen_names.get(nm, 0) + 1

        dup_pairs = sum(cnt - 1 for cnt in seen_names.values() if cnt > 1)
        quality_pct = round((complete_cnt / total) * 100, 1) if total else 100.0
        verified_pct = round((verified_cnt / total) * 100, 1) if total else 100.0

        return jsonify({
            "data": {
                "total_residents": total,
                "data_quality_score": quality_pct,
                "verified_rate": verified_pct,
                "duplicate_records": dup_pairs,
                "incomplete_records": incomplete_cnt,
            }
        })
    except Exception as error:
        app.logger.exception("Could not compute AI governance quality metrics")
        return jsonify({"error": str(error)}), 502


@app.get("/api/documents/<int:document_id>/pdf")
@app.get("/api/documents/<int:document_id>/certificate.pdf")
@login_required
def download_certificate(document_id: int):
    try:
        user = current_user()
        if not user:
            return jsonify({"error": "Authentication required"}), 401
        document = supabase_repository.get_row("documents", document_id)
        if not document:
            return jsonify({"error": "Document request not found"}), 404
        if user.get("role") == "resident":
            owns_by_id = str(document.get("requester_id") or "") == str(user.get("id") or "")
            owns_by_name = str(document.get("resident_name") or "").strip().lower() == str(user.get("full_name") or "").strip().lower()
            if not (owns_by_id or owns_by_name):
                return jsonify({"error": "Forbidden"}), 403
        if document.get("status") not in {"Approved", "Resolved"}:
            return jsonify({"error": "The certificate can only be downloaded after payment is verified and approved"}), 409
        if document.get("is_expired"):
            return jsonify({
                "error": f"This document expired on {document.get('expires_at')}. It can no longer be downloaded — please submit a new document request.",
                "expired": True,
                "expires_at": document.get("expires_at"),
            }), 410
        pdf_bytes = _certificate_pdf(document)
        request_id = re.sub(r"[^A-Za-z0-9_-]+", "-", str(document.get("request_id") or document_id))
        document_slug = re.sub(r"[^A-Za-z0-9_-]+", "-", str(document.get("document_type") or "certificate").lower())
        response = make_response(pdf_bytes)
        response.headers["Content-Type"] = "application/pdf"
        disposition = "attachment" if request.args.get("download") in ("1", "true") else "inline"
        response.headers["Content-Disposition"] = f'{disposition}; filename="{document_slug}-{request_id}.pdf"'
        response.headers["Cache-Control"] = "no-cache, no-store, must-revalidate"
        response.headers["Pragma"] = "no-cache"
        response.headers["Expires"] = "0"
        return response
    except RepositoryConfigurationError as error:
        return jsonify({"error": str(error), "configured": False}), 503
    except Exception as error:
        app.logger.exception("Could not generate certificate PDF")
        return jsonify({"error": str(error)}), 502


@app.post("/api/concerns")
@roles_required("admin", "barangay_official", "resident")
def create_concern():
    payload = request.get_json(silent=True) or {}
    required = ("category", "priority", "title", "latitude", "longitude")
    if any(payload.get(field) in (None, "") for field in required):
        return jsonify({"error": "Category, priority, title, and real-time location are required"}), 400
    category = str(payload["category"]).strip()
    priority = str(payload["priority"]).strip()
    title = str(payload["title"]).strip()
    description = str(payload.get("description", "")).strip() or None
    if category not in {"Infrastructure", "Health & Sanitation", "Peace & Order", "Social Services", "Other"}:
        return jsonify({"error": "Choose a valid concern category"}), 400
    if priority not in CONCERN_PRIORITIES:
        return jsonify({"error": "Choose a valid concern priority"}), 400
    if not title or len(title) > 180:
        return jsonify({"error": "Concern subject must be between 1 and 180 characters"}), 400
    if description and len(description) > 2000:
        return jsonify({"error": "Concern description must be 2000 characters or fewer"}), 400
    user = current_user()
    department_categories = current_department_categories(user)
    if department_categories and category not in department_categories:
        return jsonify({"error": "This concern is outside your assigned department"}), 403
    try:
        data = {
            "category": category,
            "priority": priority,
            "title": title,
            "description": description,
            "latitude": float(payload["latitude"]),
            "longitude": float(payload["longitude"]),
            "submitted_by": user.get("full_name", user["email"]),
            "reporter_id": user["id"] if user["role"] == "resident" else None,
            "submitted_at": manila_today().isoformat(),
            "status": "Open",
        }
        if not -90 <= data["latitude"] <= 90 or not -180 <= data["longitude"] <= 180:
            return jsonify({"error": "Location coordinates are outside the valid range"}), 400
        return jsonify({"data": supabase_repository.create_concern(data, enforce_limits=user["role"] == "resident")}), 201
    except ValueError:
        return jsonify({"error": "Location coordinates must be numeric"}), 400
    except RepositoryRateLimitError as error:
        return jsonify({"error": str(error)}), 429
    except RepositoryConflictError as error:
        return jsonify({"error": str(error)}), 409
    except RepositoryConfigurationError as error:
        return jsonify({"error": str(error), "configured": False}), 503
    except Exception as error:
        app.logger.exception("Could not create concern")
        return jsonify({"error": str(error)}), 502


@app.patch("/api/concerns/<int:concern_id>")
@module_required("Concerns")
def update_concern(concern_id):
    payload = request.get_json(silent=True) or {}
    status = payload.get("status")
    if status and status not in CONCERN_STATUSES:
        return jsonify({"error": "Invalid concern status"}), 400
    try:
        user = current_user()
        concern = supabase_repository.get_row("concerns", concern_id)
        if not concern:
            return jsonify({"error": "Concern not found"}), 404
        categories = current_department_categories(user)
        if categories and concern.get("category") not in categories:
            return jsonify({"error": "This concern is outside your assigned department"}), 403
        updates: dict[str, object] = {}
        if status:
            updates["status"] = status
            if status == "Resolved":
                updates["reviewed_by"] = user.get("full_name") or user.get("email") or "Barangay Official"
                updates["reviewed_at"] = manila_now().isoformat()
        if "assigned_to" in payload:
            updates["assigned_to"] = str(payload.get("assigned_to") or "").strip() or None
        if "official_feedback" in payload:
            fb = str(payload.get("official_feedback") or "").strip()
            updates["official_feedback"] = fb or None
            if fb:
                updates["feedback_by"] = user.get("full_name") or user.get("email") or "Barangay Official"
                updates["feedback_at"] = manila_now().isoformat()
        if "appointment_date" in payload:
            appt_date = str(payload.get("appointment_date") or "").strip()
            updates["appointment_date"] = appt_date or None
            updates["appointment_time"] = str(payload.get("appointment_time") or "").strip() or None
            updates["appointment_notes"] = str(payload.get("appointment_notes") or "").strip() or None
            if appt_date:
                # If official proposes a new date, set status to Proposed unless specified
                updates["appointment_status"] = str(payload.get("appointment_status") or "Proposed").strip()
            else:
                updates["appointment_status"] = None
        if "resolution_remarks" in payload:
            updates["resolution_remarks"] = str(payload.get("resolution_remarks") or "").strip() or None
        updates["updated_at"] = manila_now().isoformat()
        return jsonify({"data": supabase_repository.update_row("concerns", concern_id, updates)})
    except RepositoryConfigurationError as error:
        return jsonify({"error": str(error), "configured": False}), 503
    except Exception as error:
        app.logger.exception("Could not update concern")
        return jsonify({"error": str(error)}), 502


@app.patch("/api/concerns/<int:concern_id>/appointment")
@login_required
def respond_concern_appointment(concern_id: int):
    payload = request.get_json(silent=True) or {}
    decision = str(payload.get("appointment_status") or "").strip()
    if decision not in {"Confirmed", "Reschedule Requested"}:
        return jsonify({"error": "Choose Confirmed or Reschedule Requested"}), 400
    try:
        concern = supabase_repository.get_row("concerns", concern_id)
        if not concern:
            return jsonify({"error": "Concern not found"}), 404
        updates: dict[str, object] = {
            "appointment_status": decision,
            "updated_at": manila_now().isoformat(),
        }
        if decision == "Reschedule Requested":
            updates["reschedule_note"] = str(payload.get("reschedule_note") or "").strip() or "Resident requested a different schedule"
        else:
            updates["reschedule_note"] = None
        return jsonify({"data": supabase_repository.update_row("concerns", concern_id, updates)})
    except Exception as error:
        app.logger.exception("Could not update concern appointment")
        return jsonify({"error": str(error)}), 502


@app.post("/api/admin/register/send-otp")
@module_required("Manage Officials")
def send_register_official_otp():
    payload = request.get_json(silent=True) or {}
    required = ("email", "password", "full_name")
    missing = [field for field in required if not str(payload.get(field) or "").strip()]
    if missing:
        return jsonify({"error": f"Missing fields: {', '.join(missing)}"}), 400

    clean_email = str(payload.get("email") or "").strip().lower()
    full_name = str(payload.get("full_name") or "").strip()
    position = str(payload.get("position") or "").strip() or "Barangay Official"
    requested_role = str(payload.get("role", "barangay_official")).strip().lower()
    if requested_role not in ("admin", "barangay_official"):
        return jsonify({"error": "Super Admin can register Barangay Officials and Barangay Secretary only."}), 400

    pw_err = _validate_strong_password(str(payload.get("password") or ""))
    if pw_err:
        return jsonify({"error": pw_err}), 400

    email_ok, email_err = _validate_real_email(clean_email)
    if not email_ok:
        return jsonify({"error": email_err}), 400

    # Check if this email is already registered as an official (active or archived)
    try:
        for existing_off in supabase_repository.list_officials() or []:
            if str(existing_off.get("email") or "").strip().lower() == clean_email:
                if str(existing_off.get("status") or "Active").strip().lower() == "archived":
                    return jsonify({"error": "This official is currently archived. Restore them in Settings → Archives."}), 400
                return jsonify({"error": "An official with this email address is already registered."}), 400
    except Exception:
        pass

    # Enforce resend cooldown if resending to the same email
    now_ts = int(time.time())
    prev = session.get("pending_official_reg_otp")
    if isinstance(prev, dict) and prev.get("email") == clean_email:
        elapsed = now_ts - int(prev.get("last_sent_at") or 0)
        if elapsed < MFA_RESEND_COOLDOWN_SECONDS:
            wait_s = MFA_RESEND_COOLDOWN_SECONDS - elapsed
            return jsonify({"error": f"Please wait {wait_s} second(s) before resending the verification code.", "retry_after": wait_s}), 429

    otp_code = _generate_otp_code()
    email_result = _send_registration_otp_email(clean_email, full_name, position, otp_code)
    if not email_result.get("smtp_delivered"):
        smtp_err = email_result.get("smtp_error") or "Verification email could not be delivered."
        return jsonify({
            "error": f"Could not deliver verification code to {clean_email}. Make sure this is a real, active email address. ({smtp_err})"
        }), 400

    nonce = secrets.token_hex(16)
    session["pending_official_reg_otp"] = {
        "nonce": nonce,
        "email": clean_email,
        "otp_hash": _hash_otp(nonce, clean_email, otp_code, "register"),
        "expires_at": now_ts + MFA_REGISTER_OTP_TTL_SECONDS,
        "last_sent_at": now_ts,
        "attempts": 0,
    }
    session.modified = True
    record_audit_log(
        "REGISTER_OFFICIAL_OTP_SENT",
        "Officials",
        f"Sent real-email verification OTP to {clean_email} for official registration ({full_name}).",
        severity="info",
    )
    return jsonify({
        "otp_sent": True,
        "email": clean_email,
        "masked_email": _mask_email(clean_email),
        "expires_in": MFA_REGISTER_OTP_TTL_SECONDS,
        "resend_cooldown": MFA_RESEND_COOLDOWN_SECONDS,
        "message": f"A 6-digit verification code was sent to {clean_email}. Enter it below to verify this email and complete registration.",
    })


@app.post("/api/admin/register")
@module_required("Manage Officials")
def register_account():
    payload = request.get_json(silent=True) or {}
    required = ("email", "password", "full_name")
    missing = [field for field in required if not str(payload.get(field) or "").strip()]
    if missing:
        return jsonify({"error": f"Missing fields: {', '.join(missing)}"}), 400

    clean_email = str(payload["email"]).strip().lower()
    email_ok, email_err = _validate_real_email(clean_email)
    if not email_ok:
        return jsonify({"error": email_err}), 400

    position = str(payload.get("position", "")).strip() or None
    requested_role = str(payload.get("role", "barangay_official")).strip().lower()
    if requested_role not in ("admin", "barangay_official"):
        return jsonify({"error": "Super Admin can register Barangay Officials and Barangay Secretary only."}), 400
    # Barangay Secretary receives Admin role; all other registered officials use barangay_official
    assigned_role = "admin" if (position and "secretary" in position.lower()) else requested_role
    pw_err = _validate_strong_password(str(payload.get("password") or ""))
    if pw_err:
        return jsonify({"error": pw_err}), 400

    # Require verified Email OTP proving the official's email address is real and accessible
    otp_code = re.sub(r"\s+", "", str(payload.get("otp_code") or payload.get("otp") or ""))
    pending = session.get("pending_official_reg_otp")
    if not isinstance(pending, dict) or not pending.get("otp_hash") or pending.get("email") != clean_email:
        return jsonify({
            "error": "Email verification required. Please send and verify the 6-digit code sent to this official's real email address first.",
            "otp_required": True,
        }), 400
    if int(time.time()) > int(pending.get("expires_at") or 0):
        session.pop("pending_official_reg_otp", None)
        return jsonify({"error": "Email verification code has expired. Please request a new code.", "expired": True}), 400
    if not re.fullmatch(r"\d{6}", otp_code):
        return jsonify({"error": "Please enter the 6-digit verification code sent to the official's email."}), 400

    expected_hash = str(pending.get("otp_hash") or "")
    provided_hash = _hash_otp(str(pending.get("nonce") or ""), clean_email, otp_code, "register")
    if not hmac.compare_digest(expected_hash, provided_hash):
        attempts = int(pending.get("attempts") or 0) + 1
        if attempts >= MFA_OTP_MAX_ATTEMPTS:
            session.pop("pending_official_reg_otp", None)
            return jsonify({"error": "Too many invalid verification codes. Please request a new verification code.", "restart": True}), 429
        pending["attempts"] = attempts
        session["pending_official_reg_otp"] = pending
        session.modified = True
        rem = MFA_OTP_MAX_ATTEMPTS - attempts
        return jsonify({"error": f"Invalid email verification code ({rem} attempt(s) remaining)."}), 401

    department = str(payload.get("department", "")).strip() or None
    if department not in DEPARTMENT_CATEGORIES:
        department = "Social Services"
    phone = str(payload.get("phone", "")).strip() or None
    try:
        user = supabase_repository.register_account(
            email=clean_email,
            password=str(payload["password"]),
            full_name=str(payload["full_name"]).strip(),
            role=assigned_role,
            department=department,
            position=position,
            phone=phone,
        )
        session.pop("pending_official_reg_otp", None)
        session.modified = True
        record_audit_log("REGISTER_OFFICIAL", "Officials", f"Registered official {payload['full_name']} ({position or assigned_role}, {clean_email}) — real email verified via OTP.", severity="info")
        return jsonify({"data": user}), 201
    except ValueError as error:
        return jsonify({"error": str(error)}), 400
    except RepositoryConfigurationError as error:
        return jsonify({"error": str(error), "configured": False}), 503
    except Exception as error:
        app.logger.exception("Account registration failed")
        return jsonify({"error": str(error)}), 502

# ==============================================================================
# DIGITAL DOCUMENT VERIFICATION SYSTEM (QR CODE + AUTHORIZED ISSUANCE REGISTRY)
# Barangay Don Felipe Larrazabal, Ormoc City, Leyte, Philippines
# ==============================================================================
import threading as _verify_threading

_DOC_VERIFY_LOCK = _verify_threading.Lock()
_DOC_VERIFY_REGISTRY_PATH = (
    os.path.join("/tmp", "document_verification_registry.json")
    if os.getenv("VERCEL")
    else os.path.join(
        os.path.dirname(os.path.abspath(__file__)),
        "document_verification_registry.json",
    )
)
_DOC_VERIFY_DB_COLS = (
    "doc_ref",
    "document_type",
    "issuing_barangay",
    "issue_date",
    "expires_at",
    "status",
    "authorized_by",
    "linked_document_id",
    "remarks",
    "revoked_at",
    "revoked_by",
    "revoke_reason",
    "verification_count",
    "last_verified_at",
    "created_at",
)
_DOC_VERIFY_TYPE_CODES = {
    "Certificate of Indigency": "IND",
    "Barangay Clearance": "CLR",
    "Certificate of Residency": "RES",
    "Business Clearance": "BUS",
}


def _normalize_doc_ref(raw_ref: str) -> str:
    cleaned = re.sub(r"[^A-Za-z0-9_-]+", "", str(raw_ref or "").strip().upper())
    return cleaned[:48]


def _load_doc_verify_registry() -> dict[str, dict]:
    merged: dict[str, dict] = {}
    if os.path.exists(_DOC_VERIFY_REGISTRY_PATH):
        try:
            with open(_DOC_VERIFY_REGISTRY_PATH, "r", encoding="utf-8") as fh:
                data = json.load(fh)
            if isinstance(data, dict):
                for k, v in data.items():
                    if isinstance(v, dict):
                        merged[str(k).upper()] = v
        except Exception:
            pass
    try:
        client = getattr(supabase_repository, "client", None)
        if client is not None:
            resp = client.table("document_verifications").select("*").execute()
            for row in (resp.data or []):
                ref = str(row.get("doc_ref") or "").strip().upper()
                if ref:
                    merged[ref] = dict(row)
    except Exception:
        pass
    return merged


def _save_doc_verify_registry(registry: dict[str, dict], changed_record: dict | None = None) -> None:
    try:
        tmp_path = f"{_DOC_VERIFY_REGISTRY_PATH}.tmp"
        with open(tmp_path, "w", encoding="utf-8") as fh:
            json.dump(registry, fh, indent=2, ensure_ascii=False)
        os.replace(tmp_path, _DOC_VERIFY_REGISTRY_PATH)
    except Exception:
        pass
    if isinstance(changed_record, dict) and changed_record.get("doc_ref"):
        try:
            client = getattr(supabase_repository, "client", None)
            if client is not None:
                db_row = {k: changed_record.get(k) for k in _DOC_VERIFY_DB_COLS if k in changed_record}
                if db_row.get("expires_at") == "":
                    db_row["expires_at"] = None
                client.table("document_verifications").upsert(db_row, on_conflict="doc_ref").execute()
        except Exception:
            pass


def _generate_unique_doc_verify_ref(document_type: str, registry: dict[str, dict]) -> str:
    code = _DOC_VERIFY_TYPE_CODES.get(str(document_type or "").strip(), "DOC")
    year = manila_today().year
    for _ in range(100):
        digits = f"{secrets.randbelow(900000) + 100000:06d}"
        candidate = f"BDFL-{year}-{code}-{digits}"
        if candidate.upper() not in registry:
            return candidate
    return f"BDFL-{year}-{code}-{secrets.token_hex(4).upper()}"


def _build_public_verify_url(doc_ref: str) -> str:
    base = str(os.getenv("PUBLIC_BASE_URL") or "").strip().rstrip("/")
    if not base:
        try:
            base = request.host_url.rstrip("/")
        except RuntimeError:
            base = "http://127.0.0.1:5000"
    return f"{base}/verify/{doc_ref}"


def _render_qr_svg_string(content: str, size: int = 220) -> str:
    qr_widget = rl_qr.QrCodeWidget(content, barLevel="M")
    x0, y0, x1, y1 = qr_widget.getBounds()
    w = max(1.0, float(x1 - x0))
    h = max(1.0, float(y1 - y0))
    scale = float(size) / max(w, h)
    drawing = Drawing(size, size, transform=[scale, 0, 0, scale, -x0 * scale, -y0 * scale])
    drawing.add(qr_widget)
    return renderSVG.drawToString(drawing)


def _ensure_verification_record_for_document(document: dict) -> dict | None:
    """Connects an officially approved/released barangay document to a unique verification record.
    Never creates an authentic verification record for unapproved, pending, or rejected requests."""
    if not isinstance(document, dict):
        return None
    doc_status = str(document.get("status") or "").strip()
    if doc_status not in {"Approved", "Resolved"}:
        return None
    doc_type = str(document.get("document_type") or "").strip()
    if doc_type not in DOCUMENT_TYPES:
        return None

    doc_id = document.get("id")
    tx_ref = _normalize_doc_ref(
        str(document.get("verification_ref") or document.get("tx_ref") or document.get("request_id") or "")
    )
    brgy_cfg = get_barangay_settings()
    brgy_full = (
        f"{str(brgy_cfg.get('barangay_name') or DEFAULT_BARANGAY_SETTINGS['barangay_name']).strip()}, "
        f"{str(brgy_cfg.get('municipality') or DEFAULT_BARANGAY_SETTINGS['municipality']).strip()}, "
        f"{str(brgy_cfg.get('province') or DEFAULT_BARANGAY_SETTINGS['province']).strip()}, Philippines"
    )
    issued_raw = str(document.get("issued_at") or document.get("verified_at") or "").strip()
    issue_date_str = issued_raw[:10] if len(issued_raw) >= 10 else manila_today().isoformat()
    expires_raw = str(document.get("expires_at") or "").strip()
    if len(expires_raw) >= 10:
        expires_str = expires_raw[:10]
    else:
        policy = get_document_policy(doc_type)
        try:
            expires_str = add_calendar_months(date.fromisoformat(issue_date_str), int(policy["validity_months"])).isoformat()
        except Exception:
            expires_str = ""

    with _DOC_VERIFY_LOCK:
        registry = _load_doc_verify_registry()
        if doc_id is not None:
            for existing in registry.values():
                if str(existing.get("linked_document_id") or "") == str(doc_id):
                    return dict(existing)
        if tx_ref and tx_ref in registry:
            return dict(registry[tx_ref])

        doc_ref = _generate_unique_doc_verify_ref(doc_type, registry)
        now_iso = manila_now().isoformat()
        record = {
            "doc_ref": doc_ref,
            "document_type": doc_type,
            "issuing_barangay": brgy_full,
            "issue_date": issue_date_str,
            "expires_at": expires_str,
            "status": "Verified",
            "authorized_by": str(document.get("verified_by") or _resolve_punong_barangay(brgy_cfg)).strip(),
            "linked_document_id": doc_id,
            "source_tx_ref": tx_ref or None,
            "remarks": "Automatically registered upon official barangay document approval.",
            "created_at": now_iso,
            "revoked_at": None,
            "revoked_by": None,
            "revoke_reason": None,
            "verification_count": 0,
            "last_verified_at": None,
        }
        registry[doc_ref.upper()] = record
        _save_doc_verify_registry(registry, changed_record=record)
        return dict(record)


def _public_verification_payload(doc_ref_input: str, record_audit: bool = True) -> tuple[str, dict]:
    """Resolves a document reference number into a privacy-safe public verification response."""
    clean_ref = _normalize_doc_ref(doc_ref_input)
    now_iso = manila_now().isoformat()
    brgy_cfg = get_barangay_settings()
    default_brgy = (
        f"{str(brgy_cfg.get('barangay_name') or DEFAULT_BARANGAY_SETTINGS['barangay_name']).strip()}, "
        f"{str(brgy_cfg.get('municipality') or DEFAULT_BARANGAY_SETTINGS['municipality']).strip()}, "
        f"{str(brgy_cfg.get('province') or DEFAULT_BARANGAY_SETTINGS['province']).strip()}, Philippines"
    )
    matched: dict | None = None
    with _DOC_VERIFY_LOCK:
        registry = _load_doc_verify_registry()
        if clean_ref:
            matched = registry.get(clean_ref)
            if not matched:
                for rec in registry.values():
                    if _normalize_doc_ref(str(rec.get("source_tx_ref") or "")) == clean_ref:
                        matched = rec
                        break
            if matched:
                matched["verification_count"] = int(matched.get("verification_count") or 0) + 1
                matched["last_verified_at"] = now_iso
                registry[str(matched["doc_ref"]).upper()] = matched
                _save_doc_verify_registry(registry, changed_record=matched)
                matched = dict(matched)

    if not matched:
        status_code = "NOT_FOUND"
        payload = {
            "status": "NOT_FOUND",
            "status_label": "NOT FOUND",
            "status_message": "No matching authorized barangay issuance record exists for this reference number.",
            "doc_ref": clean_ref or str(doc_ref_input or "").strip(),
            "document_type": None,
            "issuing_barangay": default_brgy,
            "issue_date": None,
            "expires_at": None,
            "revoked_at": None,
            "revoke_reason": None,
            "verified_at": now_iso,
        }
    elif str(matched.get("status") or "").strip().lower() == "revoked":
        status_code = "REVOKED"
        payload = {
            "status": "REVOKED",
            "status_label": "REVOKED",
            "status_message": "This document has been officially revoked by the barangay administration and is no longer valid.",
            "doc_ref": matched.get("doc_ref"),
            "document_type": matched.get("document_type"),
            "issuing_barangay": matched.get("issuing_barangay") or default_brgy,
            "issue_date": matched.get("issue_date"),
            "expires_at": matched.get("expires_at"),
            "revoked_at": matched.get("revoked_at"),
            "revoke_reason": matched.get("revoke_reason") or "Officially revoked by Barangay Administration.",
            "verified_at": now_iso,
        }
    else:
        status_code = "VERIFIED"
        payload = {
            "status": "VERIFIED",
            "status_label": "VERIFIED",
            "status_message": "This document matches an authorized barangay issuance record.",
            "doc_ref": matched.get("doc_ref"),
            "document_type": matched.get("document_type"),
            "issuing_barangay": matched.get("issuing_barangay") or default_brgy,
            "issue_date": matched.get("issue_date"),
            "expires_at": matched.get("expires_at"),
            "revoked_at": None,
            "revoke_reason": None,
            "verified_at": now_iso,
        }

    if record_audit and clean_ref:
        try:
            client_ip = (request.headers.get("X-Forwarded-For") or request.remote_addr or "unknown").split(",")[0].strip()
            record_audit_log(
                "VERIFY_DOCUMENT_PUBLIC",
                "Document Verification",
                f"Public QR/reference verification for {clean_ref} -> {status_code} (IP: {client_ip}).",
                severity="warning" if status_code != "VERIFIED" else "info",
            )
        except Exception:
            pass
    return status_code, payload


@app.get("/verify")
def public_verify_portal():
    query_ref = str(request.args.get("ref") or "").strip()
    if query_ref:
        return redirect(url_for("public_verify_document", doc_ref=_normalize_doc_ref(query_ref) or query_ref))
    brgy_cfg = get_barangay_settings()
    return render_template(
        "verify_document.html",
        result=None,
        query_ref="",
        barangay_name=str(brgy_cfg.get("barangay_name") or DEFAULT_BARANGAY_SETTINGS["barangay_name"]),
        municipality=str(brgy_cfg.get("municipality") or DEFAULT_BARANGAY_SETTINGS["municipality"]),
        province=str(brgy_cfg.get("province") or DEFAULT_BARANGAY_SETTINGS["province"]),
    )


@app.get("/verify/<path:doc_ref>")
def public_verify_document(doc_ref: str):
    _status_code, result = _public_verification_payload(doc_ref, record_audit=True)
    brgy_cfg = get_barangay_settings()
    return render_template(
        "verify_document.html",
        result=result,
        query_ref=result.get("doc_ref") or doc_ref,
        barangay_name=str(brgy_cfg.get("barangay_name") or DEFAULT_BARANGAY_SETTINGS["barangay_name"]),
        municipality=str(brgy_cfg.get("municipality") or DEFAULT_BARANGAY_SETTINGS["municipality"]),
        province=str(brgy_cfg.get("province") or DEFAULT_BARANGAY_SETTINGS["province"]),
    )


@app.get("/api/public/verify/<path:doc_ref>")
def public_verify_document_api(doc_ref: str):
    status_code, result = _public_verification_payload(doc_ref, record_audit=True)
    http_status = 200 if status_code in {"VERIFIED", "REVOKED"} else 404
    return jsonify({"data": result}), http_status


@app.get("/api/verification/qr/<path:doc_ref>.svg")
@module_required("Documents")
def verification_qr_svg(doc_ref: str):
    clean_ref = _normalize_doc_ref(doc_ref)
    with _DOC_VERIFY_LOCK:
        registry = _load_doc_verify_registry()
        rec = registry.get(clean_ref)
    if not rec:
        return jsonify({"error": "Document reference number not found in authorized registry."}), 404
    verify_url = _build_public_verify_url(rec["doc_ref"])
    svg_str = _render_qr_svg_string(verify_url, size=240)
    resp = make_response(svg_str)
    resp.headers["Content-Type"] = "image/svg+xml; charset=utf-8"
    resp.headers["Cache-Control"] = "no-store"
    return resp


@app.get("/api/verification/registry")
@module_required("Documents")
def list_verification_registry():
    query = str(request.args.get("q") or "").strip().lower()
    status_filter = str(request.args.get("status") or "all").strip().lower()
    with _DOC_VERIFY_LOCK:
        registry = _load_doc_verify_registry()
        records = list(registry.values())
    records.sort(key=lambda item: str(item.get("created_at") or ""), reverse=True)
    total = len(records)
    verified_count = sum(1 for r in records if str(r.get("status") or "").lower() == "verified")
    revoked_count = sum(1 for r in records if str(r.get("status") or "").lower() == "revoked")
    total_scans = sum(int(r.get("verification_count") or 0) for r in records)

    filtered = []
    for rec in records:
        rec_status = str(rec.get("status") or "Verified").lower()
        if status_filter not in ("", "all") and rec_status != status_filter:
            continue
        if query:
            hay = " ".join([
                str(rec.get("doc_ref") or ""),
                str(rec.get("document_type") or ""),
                str(rec.get("issue_date") or ""),
                str(rec.get("authorized_by") or ""),
                str(rec.get("remarks") or ""),
            ]).lower()
            if query not in hay:
                continue
        item = dict(rec)
        item["verify_url"] = _build_public_verify_url(rec["doc_ref"])
        filtered.append(item)

    return jsonify({
        "data": filtered,
        "summary": {
            "total": total,
            "verified": verified_count,
            "revoked": revoked_count,
            "total_scans": total_scans,
        },
    })


@app.post("/api/verification/registry")
@module_required("Documents")
def register_verification_document():
    payload = request.get_json(silent=True) or {}
    doc_type = str(payload.get("document_type") or "").strip()
    if doc_type not in DOCUMENT_TYPES:
        return jsonify({
            "error": "Select a valid official document type: Certificate of Indigency, Barangay Clearance, Certificate of Residency, or Business Clearance."
        }), 400

    custom_ref = _normalize_doc_ref(str(payload.get("doc_ref") or ""))
    issue_date_str = str(payload.get("issue_date") or "").strip() or manila_today().isoformat()
    try:
        issue_dt = date.fromisoformat(issue_date_str[:10])
        issue_date_str = issue_dt.isoformat()
    except ValueError:
        return jsonify({"error": "Invalid issue date format. Use YYYY-MM-DD."}), 400

    policy = get_document_policy(doc_type)
    expires_str = str(payload.get("expires_at") or "").strip()
    if expires_str:
        try:
            expires_str = date.fromisoformat(expires_str[:10]).isoformat()
        except ValueError:
            return jsonify({"error": "Invalid expiry date format. Use YYYY-MM-DD."}), 400
    else:
        expires_str = add_calendar_months(issue_dt, int(policy["validity_months"])).isoformat()

    brgy_cfg = get_barangay_settings()
    brgy_full = (
        f"{str(brgy_cfg.get('barangay_name') or DEFAULT_BARANGAY_SETTINGS['barangay_name']).strip()}, "
        f"{str(brgy_cfg.get('municipality') or DEFAULT_BARANGAY_SETTINGS['municipality']).strip()}, "
        f"{str(brgy_cfg.get('province') or DEFAULT_BARANGAY_SETTINGS['province']).strip()}, Philippines"
    )
    actor = current_user() or {}
    authorized_by = str(payload.get("authorized_by") or actor.get("full_name") or _resolve_punong_barangay(brgy_cfg)).strip()
    remarks = str(payload.get("remarks") or "").strip()[:300]

    with _DOC_VERIFY_LOCK:
        registry = _load_doc_verify_registry()
        if custom_ref:
            if custom_ref in registry:
                return jsonify({"error": f"Duplicate document reference number '{custom_ref}' already exists in the registry."}), 409
            doc_ref = custom_ref
        else:
            doc_ref = _generate_unique_doc_verify_ref(doc_type, registry)

        now_iso = manila_now().isoformat()
        record = {
            "doc_ref": doc_ref,
            "document_type": doc_type,
            "issuing_barangay": brgy_full,
            "issue_date": issue_date_str,
            "expires_at": expires_str,
            "status": "Verified",
            "authorized_by": authorized_by,
            "registered_by_email": actor.get("email"),
            "linked_document_id": payload.get("linked_document_id"),
            "remarks": remarks,
            "created_at": now_iso,
            "revoked_at": None,
            "revoked_by": None,
            "revoke_reason": None,
            "verification_count": 0,
            "last_verified_at": None,
        }
        registry[doc_ref.upper()] = record
        _save_doc_verify_registry(registry, changed_record=record)

    record_audit_log(
        "REGISTER_VERIFICATION_DOC",
        "Document Verification",
        f"Registered official {doc_type} verification record {doc_ref} (Issued: {issue_date_str}, Authorized by: {authorized_by}).",
        severity="info",
    )
    out = dict(record)
    out["verify_url"] = _build_public_verify_url(doc_ref)
    return jsonify({"data": out}), 201


@app.post("/api/verification/registry/<path:doc_ref>/revoke")
@module_required("Documents")
def revoke_verification_document(doc_ref: str):
    clean_ref = _normalize_doc_ref(doc_ref)
    payload = request.get_json(silent=True) or {}
    reason = str(payload.get("reason") or "Officially revoked by Barangay Administration.").strip()[:300]
    actor = current_user() or {}
    actor_name = str(actor.get("full_name") or actor.get("email") or "Administrator").strip()
    now_iso = manila_now().isoformat()

    with _DOC_VERIFY_LOCK:
        registry = _load_doc_verify_registry()
        rec = registry.get(clean_ref)
        if not rec:
            return jsonify({"error": "Document reference number not found."}), 404
        rec["status"] = "Revoked"
        rec["revoked_at"] = now_iso
        rec["revoked_by"] = actor_name
        rec["revoke_reason"] = reason
        registry[clean_ref] = rec
        _save_doc_verify_registry(registry, changed_record=rec)
        out = dict(rec)

    record_audit_log(
        "REVOKE_VERIFICATION_DOC",
        "Document Verification",
        f"Revoked official document {clean_ref} ({out.get('document_type')}). Reason: {reason}",
        severity="warning",
    )
    out["verify_url"] = _build_public_verify_url(out["doc_ref"])
    return jsonify({"data": out})


@app.post("/api/verification/registry/<path:doc_ref>/restore")
@module_required("Documents")
def restore_verification_document(doc_ref: str):
    clean_ref = _normalize_doc_ref(doc_ref)
    actor = current_user() or {}
    actor_name = str(actor.get("full_name") or actor.get("email") or "Administrator").strip()

    with _DOC_VERIFY_LOCK:
        registry = _load_doc_verify_registry()
        rec = registry.get(clean_ref)
        if not rec:
            return jsonify({"error": "Document reference number not found."}), 404
        rec["status"] = "Verified"
        rec["revoked_at"] = None
        rec["revoked_by"] = None
        rec["revoke_reason"] = None
        registry[clean_ref] = rec
        _save_doc_verify_registry(registry, changed_record=rec)
        out = dict(rec)

    record_audit_log(
        "RESTORE_VERIFICATION_DOC",
        "Document Verification",
        f"Restored official document {clean_ref} ({out.get('document_type')}) to VERIFIED by {actor_name}.",
        severity="info",
    )
    out["verify_url"] = _build_public_verify_url(out["doc_ref"])
    return jsonify({"data": out})


if __name__ == "__main__":
    import threading

    def _startup_sync_warmup():
        try:
            supabase_repository.sync_now()
        except Exception:
            pass

    threading.Thread(target=_startup_sync_warmup, daemon=True).start()
    app.run(
        host=os.getenv("FLASK_HOST", "127.0.0.1"),
        port=int(os.getenv("PORT", "5000")),
        debug=os.getenv("FLASK_DEBUG", "false").lower() == "true",
    )
