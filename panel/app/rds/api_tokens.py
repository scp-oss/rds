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
from rds.panel_auth import admin_only

router = APIRouter()


@router.get("/admin/api/api-tokens")
def api_tokens_list(req: Request):
    admin_only(req)
    if via_token(req): raise HTTPException(403, "Управление API-токенами — только из панели")
    with db() as c:
        rows = [dict(r) for r in c.execute("select id, prefix, note, username, scope, created_at, expires_at, last_used, last_ip, created_by from api_tokens order by id desc")]
    return {"tokens": rows, "now": now()}

SCOPE_RU = {"read": "только чтение", "write": "чтение и запись", "bind": "чтение + привязка агентов"}

@router.post("/admin/api/api-tokens")
async def api_tokens_create(req: Request):
    admin_only(req); csrf(req)
    if via_token(req): raise HTTPException(403, "Управление API-токенами — только из панели")
    stepup(req, "создание API-токена"); j = await body_json(req)
    note = str(j.get("note") or "").strip()[:200]; scope = j.get("scope") if j.get("scope") in ("write", "bind") else "read"
    try: days = max(0, min(3650, int(j.get("days") or 0)))
    except (TypeError, ValueError): days = 0
    with db() as c:
        if c.execute("select count(*) from api_tokens").fetchone()[0] >= 100: raise HTTPException(400, "Не больше 100 токенов — удалите ненужные")
    me = session_user(req)["username"]
    tok = API_TOKEN_PREFIX + base64.urlsafe_b64encode(os.urandom(30)).decode().rstrip("=")
    with db() as c:
        c.execute("insert into api_tokens(token_sha, prefix, note, username, scope, created_at, expires_at, created_by) values(?,?,?,?,?,?,?,?)",
                  (hashlib.sha256(tok.encode()).hexdigest(), tok[:14], note, me, scope, now(), now() + days * 86400 if days else 0, me))
    admin_log(me, _ip(req), f"создан API-токен {tok[:14]}… ({SCOPE_RU[scope]})", note[:80])
    return {"token": tok, "prefix": tok[:14], "scope": scope}

@router.post("/admin/api/api-tokens/{i}/note")
async def api_tokens_note(i: int, req: Request):
    admin_only(req); csrf(req)
    if via_token(req): raise HTTPException(403, "Управление API-токенами — только из панели")
    j = await body_json(req)
    with db() as c:
        n = c.execute("update api_tokens set note=? where id=?", (str(j.get("note") or "").strip()[:200], i)).rowcount
    if not n: raise HTTPException(404)
    return {"ok": True}

@router.delete("/admin/api/api-tokens/{i}")
def api_tokens_delete(i: int, req: Request):
    admin_only(req); csrf(req)
    if via_token(req): raise HTTPException(403, "Управление API-токенами — только из панели")
    with db() as c:
        r = c.execute("select prefix from api_tokens where id=?", (i,)).fetchone()
        if not r: raise HTTPException(404)
        c.execute("delete from api_tokens where id=?", (i,))
    admin_log(session_user(req)["username"], _ip(req), "удалён API-токен", r["prefix"] + "…")
    return {"ok": True}

