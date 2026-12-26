"""RDS-панель: API-токены."""
import base64
import hashlib
import os
from fastapi import HTTPException
from fastapi import Request
from fastapi import APIRouter
from rds.db import db
from rds.util import body_json, now
from rds.security import API_TOKEN_PREFIX, _ip, admin_log, csrf, session_user, stepup, via_token
from rds.panel_auth import need_perm

router = APIRouter()


def _who(req):
    """Право «API-токены» (у администратора есть всегда); управлять токенами можно только из панели, не по токену."""
    u = need_perm(req, "api")
    if via_token(req): raise HTTPException(403, "Управление API-токенами — только из панели")
    return u

def _own(c, u, i):
    """Токен i, если он свой (администратор — любой)."""
    r = c.execute("select id, prefix, username from api_tokens where id=?", (i,)).fetchone()
    if not r or (not u["is_admin"] and r["username"] != u["username"]): raise HTTPException(404)
    return r

COLS = "id, prefix, note, username, scope, created_at, expires_at, last_used, last_ip, created_by, no2fa"

@router.get("/admin/api/api-tokens")
def api_tokens_list(req: Request):
    u = _who(req)
    with db() as c:
        if u["is_admin"]: rows = [dict(r) for r in c.execute(f"select {COLS} from api_tokens order by id desc")]
        else: rows = [dict(r) for r in c.execute(f"select {COLS} from api_tokens where username=? order by id desc", (u["username"],))]
    return {"tokens": rows, "now": now(), "admin": bool(u["is_admin"])}

SCOPE_RU = {"read": "только чтение", "write": "чтение и запись", "bind": "чтение + привязка агентов",
            "write_bind": "чтение и запись + привязка агентов"}

def _no2fa_ok(u, scope):
    """Галочка «без кода 2FA» — только администратору и только токену с правом записи."""
    if not u["is_admin"]: raise HTTPException(403, "Работа без кода 2FA — только для токенов администратора")
    if scope not in ("write", "write_bind"): raise HTTPException(400, "Без кода 2FA — только токену с правом «запись»")

@router.post("/admin/api/api-tokens")
async def api_tokens_create(req: Request):
    u = _who(req); csrf(req)
    stepup(req, "создание API-токена"); j = await body_json(req)
    note = str(j.get("note") or "").strip()[:200]; scope = j.get("scope") if j.get("scope") in ("write", "bind", "write_bind") else "read"
    if scope in ("bind", "write_bind") and not u["is_admin"]: raise HTTPException(403, "Токен для привязки агентов — только администратору")
    no2fa = bool(j.get("no2fa"))
    if no2fa: _no2fa_ok(u, scope)
    try: days = max(0, min(3650, int(j.get("days") or 0)))
    except (TypeError, ValueError): days = 0
    with db() as c:
        if c.execute("select count(*) from api_tokens").fetchone()[0] >= 100: raise HTTPException(400, "Не больше 100 токенов — удалите ненужные")
        if not u["is_admin"] and c.execute("select count(*) from api_tokens where username=?", (u["username"],)).fetchone()[0] >= 10:
            raise HTTPException(400, "Не больше 10 своих токенов — удалите ненужные")
    me = u["username"]
    tok = API_TOKEN_PREFIX + base64.urlsafe_b64encode(os.urandom(30)).decode().rstrip("=")
    with db() as c:
        c.execute("insert into api_tokens(token_sha, prefix, note, username, scope, created_at, expires_at, created_by, no2fa) values(?,?,?,?,?,?,?,?,?)",
                  (hashlib.sha256(tok.encode()).hexdigest(), tok[:14], note, me, scope, now(), now() + days * 86400 if days else 0, me, int(no2fa)))
    admin_log(me, _ip(req), f"создан API-токен {tok[:14]}… ({SCOPE_RU[scope]}{', без кода 2FA' if no2fa else ''})", note[:80])
    return {"token": tok, "prefix": tok[:14], "scope": scope}

@router.post("/admin/api/api-tokens/{i}/note")
async def api_tokens_note(i: int, req: Request):
    u = _who(req); csrf(req)
    j = await body_json(req)
    with db() as c:
        _own(c, u, i); c.execute("update api_tokens set note=? where id=?", (str(j.get("note") or "").strip()[:200], i))
    return {"ok": True}

@router.post("/admin/api/api-tokens/{i}/no2fa")
async def api_tokens_no2fa(i: int, req: Request):
    """Включить или выключить у токена работу с ПК без кода 2FA (список действий — security.TOKEN_NO2FA). Включение — с кодом."""
    u = _who(req); csrf(req); j = await body_json(req); on = bool(j.get("on"))
    if on: stepup(req, "API-токен: работа без кода 2FA")
    with db() as c:
        r = _own(c, u, i)
        if on: _no2fa_ok(u, c.execute("select scope from api_tokens where id=?", (i,)).fetchone()["scope"])
        from rds.panel_auth import guard_admin_target; guard_admin_target(req, r["username"])
        c.execute("update api_tokens set no2fa=? where id=?", (int(on), i))
    admin_log(u["username"], _ip(req), "API-токен: без кода 2FA — " + ("включено" if on else "выключено"), r["prefix"] + "…")
    return {"ok": True, "no2fa": on}

@router.delete("/admin/api/api-tokens/{i}")
def api_tokens_delete(i: int, req: Request):
    u = _who(req); csrf(req)
    with db() as c:
        r = _own(c, u, i)
        from rds.panel_auth import guard_admin_target; guard_admin_target(req, r["username"])
        c.execute("delete from api_tokens where id=?", (i,))
    admin_log(u["username"], _ip(req), "удалён API-токен", r["prefix"] + "…" + ("" if r["username"] == u["username"] else f" ({r['username']})"))
    return {"ok": True}

