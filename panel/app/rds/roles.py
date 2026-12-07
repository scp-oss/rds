"""RDS-панель: шаблоны прав (роли) и права пользователей и групп."""
import json
import re
from fastapi import HTTPException
from fastapi import Request
from fastapi import APIRouter
from rds.db import db
from rds.util import body_json, clip, now, secrets_token
from rds.security import csrf, session_user, stepup
from rds.panel_auth import PERM_KEYS, admin_only, roles_all

router = APIRouter()


def _perm_flags(j):
    return int(bool(j.get("can_connect"))), int(bool(j.get("can_password")))

@router.get("/admin/api/roles")
def admin_roles(req: Request):
    admin_only(req)
    with db() as c:
        uc = {}
        for r in c.execute("select role from users where coalesce(role,'')<>''"): uc[r[0]] = uc.get(r[0], 0) + 1
        gc = {}
        for r in c.execute("select role from groups where coalesce(role,'')<>''"): gc[r[0]] = gc.get(r[0], 0) + 1
        mc = {}
        for r in c.execute("select role from ad_maps where coalesce(role,'')<>''"): mc[r[0]] = mc.get(r[0], 0) + 1
    return {"roles": [{**r, "users": uc.get(n, 0), "groups": gc.get(n, 0), "ad_maps": mc.get(n, 0)} for n, r in roles_all().items()],
            "perm_keys": PERM_KEYS}

ROLE_RX = re.compile(r"^[a-z0-9_-]{2,30}$")
@router.post("/admin/api/roles")
async def admin_role_save(req: Request):
    """Создать или изменить шаблон: {name?, title, perms:[...]}. «Администратор» не меняется."""
    admin_only(req); csrf(req); stepup(req, "шаблон прав: изменение"); j = await body_json(req)
    title = clip(j.get("title"), 60).strip(); ps = sorted({str(x) for x in (j.get("perms") or []) if str(x) in PERM_KEYS})
    if not title: raise HTTPException(400, "Нужно название шаблона")
    name = str(j.get("name") or "").strip()
    with db() as c:
        if name:
            r = c.execute("select * from roles where name=?", (name,)).fetchone()
            if not r: raise HTTPException(404)
            if name == "admin": raise HTTPException(400, "Шаблон «Администратор» не меняется: в нём все права")
            c.execute("update roles set title=?, perms=? where name=?", (title, json.dumps(ps), name))
        else:
            base = re.sub(r"[^a-z0-9]+", "-", title.lower()).strip("-")[:20] or "role"
            name = "r-" + secrets_token(4).lower().replace("_", "x") if not ROLE_RX.match(base) or c.execute("select 1 from roles where name=?", (base,)).fetchone() else base
            c.execute("insert into roles(name, title, perms, builtin, created_at) values(?,?,?,0,?)", (name, title, json.dumps(ps), now()))
    return {"ok": True, "name": name}

@router.delete("/admin/api/roles/{name}")
def admin_role_delete(name: str, req: Request):
    """Удалить свой шаблон; у пользователей, групп и сопоставлений AD он снимается."""
    admin_only(req); csrf(req); stepup(req, "шаблон прав: удаление")
    with db() as c:
        r = c.execute("select builtin from roles where name=?", (name,)).fetchone()
        if not r: raise HTTPException(404)
        if r["builtin"]: raise HTTPException(400, "Встроенный шаблон можно изменить, но не удалить")
        c.execute("delete from roles where name=?", (name,)); c.execute("update users set role='' where role=?", (name,))
        c.execute("update groups set role='' where role=?", (name,)); c.execute("update ad_maps set role='' where role=?", (name,))
    return {"ok": True}

def _apply_user_role(c, me, name, role):
    ex = c.execute("select * from users where username=?", (name,)).fetchone()
    if not ex: raise HTTPException(404, f"Нет пользователя {name}")
    adm = 1 if role == "admin" else 0
    if ex["is_admin"] and not adm and name == me: raise HTTPException(400, "Нельзя снять права администратора с себя")
    c.execute("update users set role=?, is_admin=? where username=?", ("" if role == "admin" else role, adm, name))
    if ex["is_admin"] != adm: c.execute("update users set sess_ver=coalesce(sess_ver,0)+1 where username=?", (name,))

@router.post("/admin/api/users/role")
async def admin_users_role(req: Request):
    """Назначить шаблон одному или нескольким пользователям: {users:[...], role}. role='' — без шаблона."""
    admin_only(req); csrf(req); stepup(req, "шаблон прав: назначение"); j = await body_json(req)
    role = str(j.get("role") or ""); names = [str(x) for x in (j.get("users") or [])][:500]
    if role and role not in roles_all(): raise HTTPException(400, "Нет такого шаблона")
    me = session_user(req)["username"]
    with db() as c:
        for n in names: _apply_user_role(c, me, n, role)
    return {"ok": True, "n": len(names)}

@router.post("/admin/api/groups/{name}/role")
async def admin_group_role(name: str, req: Request):
    admin_only(req); csrf(req); stepup(req, "шаблон прав группы"); j = await body_json(req)
    role = str(j.get("role") or "")
    if role == "admin": raise HTTPException(400, "Шаблон «Администратор» группе не назначается — только пользователю или группе AD")
    if role and role not in roles_all(): raise HTTPException(400, "Нет такого шаблона")
    with db() as c:
        if not c.execute("update groups set role=? where name=?", (role, name)).rowcount: raise HTTPException(404)
    return {"ok": True}

@router.post("/admin/api/users/{name}/perms")
async def admin_user_perms(name: str, req: Request):
    admin_only(req); csrf(req); stepup(req, "права пользователя"); cc, cp = _perm_flags(await body_json(req))
    with db() as c:
        if not c.execute("select 1 from users where username=?", (name,)).fetchone(): raise HTTPException(404)
        c.execute("update users set can_connect=?, can_password=? where username=?", (cc, cp, name))
    return {"ok": True, "can_connect": bool(cc), "can_password": bool(cp)}

@router.post("/admin/api/groups/{name}/perms")
async def admin_group_perms(name: str, req: Request):
    admin_only(req); csrf(req); stepup(req, "права группы"); cc, cp = _perm_flags(await body_json(req))
    with db() as c:
        if not c.execute("select 1 from groups where name=?", (name,)).fetchone(): raise HTTPException(404)
        c.execute("update groups set can_connect=?, can_password=? where name=?", (cc, cp, name))
    return {"ok": True, "can_connect": bool(cc), "can_password": bool(cp)}

