"""RDS-панель: админка: права, роли по умолчанию, проверка доступа, страница и вход."""
import json
import time
from fastapi import HTTPException
from fastapi import Request
from fastapi.responses import HTMLResponse
from fastapi.responses import JSONResponse
from pathlib import Path
from fastapi.responses import FileResponse
from fastapi import APIRouter
from rds.config import TPL
from rds.db import db
from rds.util import _jl, body_json, now
from rds.security import admin_log, authed, elev_ttl, fail_add, fail_clear, fail_count, is_admin_host, make_cookie, resync_msg, sess_ttl, session_user, totp_verify
from rds.users import check_login
from rds.settings import setting

router = APIRouter()


def admin_only(req, need_auth=True):
    if not is_admin_host(req): raise HTTPException(404)
    if need_auth:
        u = session_user(req)
        if not u: raise HTTPException(401)
        if not u["is_admin"]: raise HTTPException(403, "Только для администратора")

def panel_user(req):
    """Любой вошедший в панель (администратор или пользователь)."""
    if not is_admin_host(req): raise HTTPException(404)
    u = session_user(req)
    if not u: raise HTTPException(401)
    return u

# Права шаблонов. Действуют только на ПК групп пользователя; опасные действия — с кодом 2FA и в журнал.
PERM_KEYS = {"hw": "Железо и ПО ПК (просмотр)", "refresh": "«Обновить данные» на ПК", "connect": "Подключение к ПК",
             "password": "Пароли клиентов RustDesk", "power": "Выключение, перезагрузка, Wake-on-LAN",
             "update": "Обновление RustDesk на ПК", "deploy": "Установка и удаление ПО из каталога",
             "keys": "Ключи Windows и Office (полностью)", "edit": "Заметка и «Пользователь ПК»", "groups": "Распределять ПК по группам",
             "delete": "Удалять ПК из панели", "log": "Журнал подключений", "export": "Выгрузка списков (CSV)",
             "invite": "Приглашения в свои группы (ссылка и код)", "reports": "Отчёты по железу (выборки, CSV)"}
# плагины-действия (app/plugins/*.json) добавляют свои права «plugin:<id>» — см. ниже, после загрузки плагинов
BUILTIN_ROLES = [("viewer", "Наблюдатель", ["hw", "refresh"]), ("operator", "Оператор", ["hw", "refresh", "connect", "password", "log"]),
                 ("tech", "Техник", ["hw", "refresh", "connect", "password", "power", "update", "deploy", "keys", "edit", "log", "export", "reports"]),
                 ("admin", "Администратор", ["*"])]
with db() as c:
    for n, t, ps in BUILTIN_ROLES:
        c.execute("insert into roles(name, title, perms, builtin, created_at) values(?,?,?,1,?) on conflict do nothing", (n, t, json.dumps(ps), now()))
    c.execute("update roles set perms='[\"*\"]', title='Администратор', builtin=1 where name='admin'")
    # 1.0.7: «обновить данные» отделено от просмотра железа — кто мог смотреть, сохраняет и кнопку; встроенным — новые права
    if not c.execute("select 1 from settings where k='perm_mig_107'").fetchone():
        for r in c.execute("select name, perms from roles").fetchall():
            ps = json.loads(r["perms"] or "[]")
            add = {"viewer": ["refresh"], "operator": ["refresh", "log"], "tech": ["refresh", "keys", "edit", "log", "export"]}.get(r["name"], ["refresh"] if "hw" in ps else [])
            if "hw" in ps or r["name"] in ("viewer", "operator", "tech"):
                ps2 = sorted(set(ps) | set(add))
                if ps2 != sorted(ps): c.execute("update roles set perms=? where name=?", (json.dumps(ps2), r["name"]))
        c.execute("insert into settings(k, v) values('perm_mig_107', '1') on conflict do nothing")
    # 1.0.7: «Отчёты» — встроенному «Технику»
    if not c.execute("select 1 from settings where k='perm_mig_107r'").fetchone():
        r = c.execute("select perms from roles where name='tech'").fetchone()
        if r:
            ps = set(json.loads(r["perms"] or "[]")) | {"reports"}
            c.execute("update roles set perms=? where name='tech'", (json.dumps(sorted(ps)),))
        c.execute("insert into settings(k, v) values('perm_mig_107r', '1') on conflict do nothing")

def roles_all():
    with db() as c: return {r["name"]: {"name": r["name"], "title": r["title"], "perms": json.loads(r["perms"] or "[]"), "builtin": bool(r["builtin"])}
                            for r in c.execute("select * from roles order by builtin desc, title")}

def user_role_names(u):
    with db() as c:
        g = [r[0] for r in c.execute("select role from groups where coalesce(role,'')<>'' and name in (select group_name from user_groups where username=?)", (u["username"],))]
    return {n for n in [u["role"] or "", *_jl(u["ad_roles"]), *g] if n}

def perms(u):
    """Права пользователя = объединение шаблонов (свой, групп панели, групп AD) + старые галочки «Подключение»/«Пароли».
    Тумблер «Прямое подключение» выключает всем (и админам) пароли: кнопка подключения остаётся,
    но запрос уходит без пароля — пользователь ПК сам принимает подключение."""
    direct = setting("direct_connect", "1") == "1"
    if u["is_admin"]:
        return {"admin": True, "direct": direct, **{k: True for k in PERM_KEYS}, "connect": True, "password": direct}
    rs = roles_all(); ps = set()
    for n in user_role_names(u): ps |= set((rs.get(n) or {}).get("perms") or [])
    with db() as c:
        g = c.execute("select max(coalesce(can_connect,0)), max(coalesce(can_password,0)) from groups where name in "
                      "(select group_name from user_groups where username=?)", (u["username"],)).fetchone()
    if u["can_connect"] or (g and g[0]): ps.add("connect")
    if u["can_password"] or (g and g[1]): ps.add("password")
    out = {"admin": False, "direct": direct, **{k: k in ps for k in PERM_KEYS}}
    out["password"] = direct and out["password"]
    return out

def need_perm(req, perm, device_id=None):
    """Вошедший пользователь с правом perm; для ПК — только из его групп (админ — любой)."""
    u = panel_user(req)
    if u["is_admin"]: return u
    if not perms(u).get(perm): raise HTTPException(403, "Нет права: " + PERM_KEYS.get(perm, perm))
    if device_id is not None and device_id not in {d["id"] for d in visible_devices(u)}: raise HTTPException(404)
    return u

def admin_page(req):
    if not authed(req): return HTMLResponse((TPL / "login.html").read_text(encoding="utf-8"))
    return HTMLResponse((TPL / "admin.html").read_text(encoding="utf-8"))

ASSETS = Path(__file__).resolve().parent.parent / "static" / "admin"   # стили и скрипты админки (admin.css, js/*.js)
ASSET_TYPES = {".js": "text/javascript; charset=utf-8", ".css": "text/css; charset=utf-8"}

@router.get("/assets/{name:path}")
def admin_asset(name: str, req: Request):
    """Стили и скрипты админки — только на адресе админки; секретов в них нет (код открыт), поэтому без входа."""
    if not is_admin_host(req): raise HTTPException(404)
    p = (ASSETS / name).resolve()
    if ASSETS.resolve() not in p.parents or p.suffix not in ASSET_TYPES or not p.is_file(): raise HTTPException(404)
    return FileResponse(p, media_type=ASSET_TYPES[p.suffix])

@router.post("/login")
async def login(req: Request):
    admin_only(req, need_auth=False)
    ip = req.client.host
    if fail_count(ip) >= 8: raise HTTPException(429, "Слишком много попыток, подождите 15 минут")
    j = await body_json(req)
    u = check_login(j.get("user"), j.get("password"))
    if u == "PENDING": raise HTTPException(403, "Пароль верный, но доступ ещё не одобрен администратором панели")
    ok = u is not None
    if not ok:
        fail_add(ip, j.get("user")); time.sleep(1); raise HTTPException(403, "Неверный логин или пароль")
    if u["totp_on"]:
        if not str(j.get("otp") or "").strip():
            return JSONResponse({"detail": "Введите код из приложения-аутентификатора", "need_otp": True}, 401)
        st, rs = totp_verify(u, j.get("otp"))
        if rs is not None: return JSONResponse({"detail": resync_msg(rs), "need_otp": True, "resync": True}, 401)
        if not st:
            fail_add(ip, j.get("user")); time.sleep(1); return JSONResponse({"detail": "Неверный код", "need_otp": True}, 401)
        with db() as c: c.execute("update users set elev_until=? where username=?", (now() + elev_ttl(), u["username"]))
    fail_clear(ip)
    admin_log(u["username"], ip, "вход в панель" + (" (2FA)" if u["totp_on"] else ""))
    r = JSONResponse({"ok": True})
    with db() as c: c.execute("update users set last_login=? where username=?", (now(), u["username"]))
    r.set_cookie("rds_session", make_cookie(u["username"]), max_age=sess_ttl(), httponly=True, secure=True, samesite="strict")
    return r


def _link():
    """Имена из модулей, которые загружаются позже этого (нужны только при вызове функций).
    Вызывается из main.py, когда загружены все модули: так нет круговых импортов."""
    global visible_devices
    from rds.groups import visible_devices
