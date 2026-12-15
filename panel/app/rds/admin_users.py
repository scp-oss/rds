"""RDS-панель: админка: пользователи, журнал действий, «я»."""
from fastapi import HTTPException
from fastapi import Request
from fastapi import APIRouter
from fastapi.responses import JSONResponse
from rds.config import RDS_HOST
from rds.db import db
from rds.util import ID_RX, _jl, body_json, clip, now
from rds.security import admin_log, csrf, fail_clear, fail_list, make_cookie, sess_ttl, session_user, stepup, via_token
from rds.users import USER_RX, gen_password, get_user, pw_check, pw_hash
from rds.builder import server_key
from rds.settings import power_cfg
from rds.config import ADMIN_USER
from rds.panel_auth import admin_only, guard_admin_target, is_master, need_master, own_perms, panel_user, perm_sources, perms, perms_ui
from rds.kerberos import PIN_MAX_FAILS
from rds.groups import clean_groups, set_user_groups

router = APIRouter()


@router.get("/admin/api/adminlog")
def admin_log_list(req: Request):
    admin_only(req)
    with db() as c:
        return {"events": [dict(r) for r in c.execute("select ts, username, ip, action, target, ok from admin_log order by id desc limit 500")]}

def user_row(r, counts=None, groups=None):
    g = (groups or {}).get(r["username"], [])
    return {"devices": (counts or {}).get(r["username"], 0), "username": r["username"], "display_name": r["display_name"], "is_admin": bool(r["is_admin"]),
            "groups": g, "group": ", ".join(g), "source": r["source"] or "local", "note": r["note"] or "", "created_at": r["created_at"], "last_login": r["last_login"],
            "can_connect": bool(r["can_connect"]), "can_password": bool(r["can_password"]), "totp": bool(r["totp_on"]),
            "role": "admin" if r["is_admin"] and not r["role"] else (r["role"] or ""), "ad_roles": _jl(r["ad_roles"]), "ad_manual": bool(r["ad_manual"]),
            "pin": bool(r["pin_hash"] or ""), "pin_locked": int(r["pin_fails"] or 0) >= PIN_MAX_FAILS,
            "master": r["username"] == ADMIN_USER,
            "perms_until": int(r["perms_until"] or 0), "perms": own_perms(r), "perm_src": {} if r["is_admin"] else perm_sources(r)}

@router.get("/admin/api/users")
def admin_users(req: Request):
    admin_only(req)
    with db() as c:
        counts = {r[0]: r[1] for r in c.execute("select owner, count(*) from devices where owner<>'' group by owner")}
        groups = {}
        for un, g in c.execute("select username, group_name from user_groups order by group_name"): groups.setdefault(un, []).append(g)
        return {"users": [dict(user_row(r, counts, groups), avatar=int(r["avatar_at"] or 0), avatar_src=r["avatar_src"] or "")
                          for r in c.execute("select * from users order by is_admin desc, username")]}

@router.post("/admin/api/users/{name}/groups")
async def admin_user_groups(name: str, req: Request):
    """Полный список групп пользователя (новые названия создаются)."""
    admin_only(req); csrf(req); guard_admin_target(req, name); stepup(req, "группы пользователя"); j = await body_json(req)
    if not get_user(name): raise HTTPException(404)
    gs = clean_groups(j.get("groups"))
    with db() as c: set_user_groups(c, name, gs)
    return {"ok": True, "groups": gs}

@router.post("/admin/api/users/{name}/devices")
async def admin_user_devices(name: str, req: Request):
    """Назначить пользователю компьютеры: ids — полный список его компьютеров."""
    admin_only(req); csrf(req); guard_admin_target(req, name); stepup(req, "компьютеры пользователя"); j = await body_json(req)
    if not get_user(name): raise HTTPException(404)
    ids = [str(i) for i in (j.get("ids") or []) if ID_RX.match(str(i))][:2000]
    with db() as c:
        c.execute("update devices set owner='' where owner=?", (name,))
        for i in ids:
            if c.execute("select 1 from devices where id=?", (i,)).fetchone():
                c.execute("update devices set owner=? where id=?", (name, i))
    return {"ok": True, "count": len(ids)}

@router.post("/admin/api/users")
async def admin_user_save(req: Request):
    admin_only(req); csrf(req); stepup(req, "пользователь: создание/изменение"); j = await body_json(req)
    name = str(j.get("username", "")).strip()
    if not USER_RX.match(name): raise HTTPException(400, "Логин: 2–40 символов, латиница, цифры, . _ @ -")
    guard_admin_target(req, name)
    pw = str(j.get("password") or "")
    if pw and len(pw) < 8: raise HTTPException(400, "Пароль — минимум 8 символов")
    is_admin = 1 if j.get("is_admin") else 0
    groups = clean_groups(j["groups"] if "groups" in j else j.get("group")); disp = clip(j.get("display_name"), 80).strip(); note = clip(j.get("note"), 300)
    me = session_user(req)
    with db() as c:
        ex = c.execute("select * from users where username=?", (name,)).fetchone()
        if bool(is_admin) != bool(ex and ex["is_admin"]): need_master(req, "Назначать и снимать администраторов")
        if not ex:
            if not pw: raise HTTPException(400, "Для нового пользователя нужен пароль")
            c.execute("insert into users(username, display_name, pw_hash, is_admin, group_name, note, created_at) values(?,?,?,?,'',?,?)",
                      (name, disp, pw_hash(pw), is_admin, note, now()))
            set_user_groups(c, name, groups)
        else:
            if ex["is_admin"] and not is_admin and name == me["username"]: raise HTTPException(400, "Нельзя снять права администратора с себя")
            if (ex["source"] or "local") == "ad" and pw: raise HTTPException(400, "Пароль пользователя из Active Directory меняется в AD")
            c.execute("update users set display_name=?, is_admin=?, note=? where username=?", (disp, is_admin, note, name))
            set_user_groups(c, name, groups)
            if pw:
                c.execute("update users set pw_hash=?, sess_ver=coalesce(sess_ver,0)+1 where username=?", (pw_hash(pw), name))
                c.execute("delete from tokens where username=?", (name,))
    return {"ok": True}

@router.get("/admin/api/gen-password")
def admin_gen_password(req: Request):
    """Предложение пароля для формы «новый пользователь» (его можно поменять перед сохранением)."""
    panel_user(req); return {"password": gen_password()}

@router.post("/admin/api/users/{name}/pw-reset")
def admin_user_pw_reset(name: str, req: Request):
    """Сброс пароля администратором: новый случайный пароль показывается один раз; сессии и входы RustDesk завершаются."""
    admin_only(req); csrf(req); guard_admin_target(req, name); stepup(req, "пользователь: сброс пароля")
    u = get_user(name)
    if not u: raise HTTPException(404, "Нет такого пользователя")
    if (u["source"] or "local") == "ad": raise HTTPException(400, "Пароль пользователя из Active Directory меняется в AD")
    pw = gen_password()
    with db() as c:
        c.execute("update users set pw_hash=?, sess_ver=coalesce(sess_ver,0)+1 where username=?", (pw_hash(pw), name))
        c.execute("delete from tokens where username=?", (name,))
    admin_log(session_user(req)["username"], req.client.host if req.client else "", "сброс пароля", name)
    return {"ok": True, "password": pw}

@router.get("/admin/api/lockouts")
def lockouts_get(req: Request):
    """Блокировки входа: адреса с неудачными попытками за 15 минут (после 8 — вход с адреса закрыт на 15 минут)."""
    admin_only(req); return {"items": fail_list()}

@router.post("/admin/api/lockouts/clear")
async def lockouts_clear(req: Request):
    """Сброс блокировки (key — один адрес, без него — все). Без подтверждения 2FA: само подтверждение могло попасть под блокировку."""
    admin_only(req); csrf(req); j = await body_json(req); key = str(j.get("key") or "")
    keys = [key] if key else [x["key"] for x in fail_list()]
    for k in keys: fail_clear(k)
    admin_log(session_user(req)["username"], req.client.host if req.client else "", "сброс блокировки входа", ", ".join(keys)[:300] or "—")
    return {"ok": True, "cleared": len(keys)}

@router.post("/admin/api/me/password")
async def me_password(req: Request):
    """Смена своего пароля (раздел «Мой вход»): нужен текущий пароль; другие сессии и входы RustDesk завершаются."""
    u = panel_user(req); csrf(req)
    if via_token(req): raise HTTPException(403, "API-токеном пароль не меняется")
    if (u["source"] or "local") == "ad": raise HTTPException(400, "Ваш пароль — из Active Directory, меняйте его в домене (Ctrl+Alt+Del → Сменить пароль)")
    j = await body_json(req); old = str(j.get("old") or ""); new = str(j.get("new") or "")
    ip = req.client.host if req.client else ""
    if not pw_check(old, u["pw_hash"]):
        admin_log(u["username"], ip, "смена своего пароля", "неверный текущий", 0); raise HTTPException(400, "Текущий пароль неверный")
    if len(new) < 8: raise HTTPException(400, "Новый пароль — минимум 8 символов")
    if new == old: raise HTTPException(400, "Новый пароль совпадает с текущим")
    with db() as c:
        c.execute("update users set pw_hash=?, sess_ver=coalesce(sess_ver,0)+1 where username=?", (pw_hash(new), u["username"]))
        c.execute("delete from tokens where username=?", (u["username"],))
    admin_log(u["username"], ip, "смена своего пароля")
    r = JSONResponse({"ok": True})
    r.set_cookie("rds_session", make_cookie(u["username"]), max_age=sess_ttl(), httponly=True, secure=True, samesite="strict")
    return r

@router.delete("/admin/api/users/{name}")
def admin_user_delete(name: str, req: Request):
    admin_only(req); csrf(req); guard_admin_target(req, name); stepup(req, "пользователь: удаление")
    if name == session_user(req)["username"]: raise HTTPException(400, "Нельзя удалить себя")
    with db() as c:
        c.execute("delete from users where username=?", (name,)); c.execute("delete from tokens where username=?", (name,))
        c.execute("update devices set owner='' where owner=?", (name,))
        c.execute("delete from ab where username=?", (name,)); c.execute("delete from user_groups where username=?", (name,))
        c.execute("delete from favs where username=?", (name,))
    return {"ok": True}

@router.get("/admin/api/me")
def admin_me(req: Request):
    u = panel_user(req); p = perms_ui(u)
    srv = {"rds": RDS_HOST, "key": server_key()} if p["connect"] else {"rds": "", "key": ""}
    pc = power_cfg()
    return {"username": u["username"], "display_name": u["display_name"] or u["username"], "is_admin": bool(u["is_admin"]), "source": u["source"] or "local", "perms": p, "srv": srv,
            "avatar": int(u["avatar_at"] or 0), "avatar_src": u["avatar_src"] or "",
            "power": {"shutdown_delay": pc["shutdown_delay"], "reboot_delay": pc["reboot_delay"]}}


