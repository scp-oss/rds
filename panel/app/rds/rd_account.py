"""RDS-панель: вход в аккаунт из клиента RustDesk."""
import base64
import hashlib
import os
import time
from fastapi import HTTPException
from fastapi import Request
from fastapi.responses import JSONResponse
from fastapi import APIRouter
from rds.config import RDS_HOST, SPECIAL_IDS
from rds.db import db
from rds.util import body_json, clip, now
from rds.security import fail_add, fail_clear, fail_count
from rds.users import check_login, get_user
from rds.builder import server_key

router = APIRouter()


def user_payload(u):
    return {"name": u["username"], "display_name": u["display_name"] or u["username"], "email": "", "note": u["note"] or "",
            "status": 1, "is_admin": bool(u["is_admin"]), "avatar": "", "verifier": ""}

def bearer_user(req):
    a = req.headers.get("authorization", "")
    if not a.lower().startswith("bearer "): return None
    t = hashlib.sha256(a[7:].strip().encode()).hexdigest()
    with db() as c:
        r = c.execute("select username, created_at from tokens where token_sha=?", (t,)).fetchone()
        if not r or r["created_at"] < now() - 90 * 86400: return None
        c.execute("update tokens set last_used=? where token_sha=?", (now(), t))
    return get_user(r["username"])

def need_user(req):
    u = bearer_user(req)
    if not u: raise HTTPException(401, "Требуется вход")
    return u

def page(req, items):
    try: cur = max(1, int(req.query_params.get("current", 1))); size = max(1, min(1000, int(req.query_params.get("pageSize", 100))))
    except ValueError: cur, size = 1, 100
    return {"total": len(items), "data": items[(cur - 1) * size: cur * size]}

@router.get("/api/login-options")
def login_options(): return []

@router.post("/api/login")
async def api_login(req: Request):
    ip = req.client.host
    if fail_count(ip) >= 8: return JSONResponse({"error": "Слишком много попыток, подождите 15 минут"}, 429)
    j = await body_json(req)
    u = check_login(j.get("username"), j.get("password"))
    if u == "PENDING": return JSONResponse({"error": "Доступ ещё не одобрен администратором панели"}, 403)
    if not u:
        fail_add(ip, j.get("username")); time.sleep(1)
        return JSONResponse({"error": "Неверный логин или пароль"}, 401)
    fail_clear(ip)
    tok = base64.urlsafe_b64encode(os.urandom(32)).decode().rstrip("=")
    with db() as c:
        c.execute("insert into tokens values(?,?,?,?,?,?)", (hashlib.sha256(tok.encode()).hexdigest(), u["username"], now(), now(),
                  clip(j.get("id"), 40), clip(j.get("uuid"), 100)))
        c.execute("update users set last_login=? where username=?", (now(), u["username"]))
    return {"type": "access_token", "access_token": tok, "user": user_payload(u)}

@router.post("/api/currentUser")
def api_current(req: Request): return user_payload(need_user(req))

@router.post("/api/logout")
def api_logout(req: Request):
    a = req.headers.get("authorization", "")
    if a.lower().startswith("bearer "):
        with db() as c: c.execute("delete from tokens where token_sha=?", (hashlib.sha256(a[7:].strip().encode()).hexdigest(),))
    return {}

def pid(i):
    """ID для списков клиента RustDesk (см. SPECIAL_IDS)."""
    if not SPECIAL_IDS: return i
    k = server_key()
    return f"{i}@{RDS_HOST}" + (f"?key={k}" if k else "")

