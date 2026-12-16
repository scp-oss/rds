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
from rds.security import ACCT_LIMIT, acct_fail_clear, acct_fail_count, admin_log, authed, elev_ttl, fail_add, fail_clear, fail_count, is_admin_host, make_cookie, resync_msg, sess_ttl, session_user, totp_verify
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
             "invite": "Приглашения в свои группы (ссылка и код)", "reports": "Отчёты по железу (выборки, CSV)",
             "api": "API-токены (свои)"}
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
    # 1.0.13: старые отдельные галочки пользователя «Подключение» / «Пароли» → его личные права
    if not c.execute("select 1 from settings where k='perm_mig_113'").fetchone():
        for r in c.execute("select username, perms, can_connect, can_password from users").fetchall():
            ps = set(_jl(r["perms"]))
            if r["can_connect"]: ps.add("connect")
            if r["can_password"]: ps.add("password")
            c.execute("update users set perms=?, can_connect=0, can_password=0 where username=?", (json.dumps(sorted(ps)), r["username"]))
        c.execute("insert into settings(k, v) values('perm_mig_113', '1') on conflict do nothing")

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
    rs = roles_all(); ps = set(own_perms(u))
    for n in user_role_names(u): ps |= set((rs.get(n) or {}).get("perms") or [])
    with db() as c:
        g = c.execute("select max(coalesce(can_connect,0)), max(coalesce(can_password,0)) from groups where name in "
                      "(select group_name from user_groups where username=?)", (u["username"],)).fetchone()
    if u["can_connect"] or (g and g[0]): ps.add("connect")
    if u["can_password"] or (g and g[1]): ps.add("password")
    out = {"admin": False, "direct": direct, **{k: k in ps for k in PERM_KEYS}}
    out["password"] = direct and out["password"]
    return out

def own_perms(u):
    """Личные права пользователя (Пользователи → «Права»), только известные ключи; после срока perms_until — нет."""
    try:
        ps = _jl(u["perms"]); until = int(u["perms_until"] or 0)
    except (KeyError, IndexError): ps, until = [], 0
    if until and until < now(): return []
    return sorted({str(p) for p in ps if str(p) in PERM_KEYS})

def perm_sources(u):
    """Откуда у пользователя каждое право, кроме личных: {право: ["шаблон «…»", "группа «…»", …]}."""
    rs = roles_all(); out = {}
    with db() as c:
        gr = {r[0]: r[1] for r in c.execute("select name, coalesce(role,'') from groups where name in (select group_name from user_groups where username=?)", (u["username"],))}
        gf = c.execute("select string_agg(case when coalesce(can_connect,0)=1 then name end, ', '), string_agg(case when coalesce(can_password,0)=1 then name end, ', ') "
                       "from groups where name in (select group_name from user_groups where username=?)", (u["username"],)).fetchone()
    srcs = []
    if u["role"]: srcs.append((u["role"], "шаблон пользователя"))
    for n in _jl(u["ad_roles"]): srcs.append((n, "из AD"))
    for g, n in gr.items():
        if n: srcs.append((n, f"группа «{g}»"))
    for n, why in srcs:
        r = rs.get(n)
        if not r: continue
        for p in r["perms"]:
            if p in PERM_KEYS: out.setdefault(p, []).append(f"«{r['title']}» ({why})")
    with db() as c:
        for r in c.execute("select group_name, perms, role, until from group_perms where username=? and group_name in (select group_name from user_groups where username=?)", (u["username"], u["username"])).fetchall():
            t = (roles_all().get(r["role"]) or {}).get("title") or r["role"]
            till = f", до {time.strftime('%d.%m.%Y', time.localtime(int(r['until'])))}" if int(r["until"] or 0) else ""
            for p in gp_row_perms(r): out.setdefault(p, []).append(f"только в группе «{r['group_name']}»" + (f" (шаблон «{t}»)" if r["role"] else "") + till)
    if gf and gf[0]: out.setdefault("connect", []).append(f"группа: {gf[0]}")
    if gf and gf[1]: out.setdefault("password", []).append(f"группа: {gf[1]}")
    return out

# 1.0.13: права внутри группы — выдают администратор панели или админ группы (только те, что есть у него самого в этой группе).
# Действуют только на ПК этой группы. Глобальные по смыслу права (журнал, отчёты, CSV, API, распределение по группам) так не выдаются.
GROUP_GRANTABLE = ("hw", "refresh", "connect", "password", "power", "update", "deploy", "keys", "edit", "delete", "invite")
def gperm_ok(k): return k in GROUP_GRANTABLE or (k.startswith("plugin:") and k in PERM_KEYS)
# Опасные права: выполнение команд на ПК (установка ПО, плагины), пароли, ключи, удаление. Их выдают только
# администратор панели и заместитель — админ группы не может (даже если они есть у него самого).
DANGEROUS = ("deploy", "password", "keys", "delete")
def perm_danger(k): return k in DANGEROUS or k.startswith("plugin:")

def gp_row_perms(row, rs=None):
    """Права одной записи group_perms: шаблон (только «групповые» права) + отдельные галочки; после срока — пусто."""
    if int(row["until"] or 0) and int(row["until"]) < now(): return set()
    ps = set(_jl(row["perms"]))
    if row["role"]: ps |= set(((rs or roles_all()).get(row["role"]) or {}).get("perms") or [])
    return {p for p in ps if gperm_ok(p)}

def user_group_set(u):
    with db() as c: return {r[0] for r in c.execute("select group_name from user_groups where username=?", (u["username"],))}

def group_perms(u):
    """{группа: {права}} — права, выданные пользователю внутри его групп."""
    with db() as c:
        rows = c.execute("select group_name, perms, role, until from group_perms where username=? and group_name in (select group_name from user_groups where username=?)",
                         (u["username"], u["username"])).fetchall()
    rs = roles_all(); out = {r["group_name"]: gp_row_perms(r, rs) for r in rows}
    if setting("direct_connect", "1") != "1":
        for ps in out.values(): ps.discard("password")
    return {g: ps for g, ps in out.items() if ps}

def gadmin_groups(u):
    """Группы, где пользователь — админ группы (и состоит в ней)."""
    with db() as c:
        return sorted(r[0] for r in c.execute("select group_name from group_admins where username=? and group_name in (select group_name from user_groups where username=?)",
                                              (u["username"], u["username"])))

def perm_in_group(u, perm, g):
    if u["is_admin"]: return True
    if g not in user_group_set(u): return False
    return bool(perms(u).get(perm)) or perm in group_perms(u).get(g, set())

def perm_devices(u, perm):
    """ID ПК, на которых у пользователя есть право perm (None — администратор, все)."""
    if u["is_admin"]: return None
    vis = {d["id"] for d in visible_devices(u)}
    if perms(u).get(perm): return vis
    gs = [g for g, ps in group_perms(u).items() if perm in ps]
    if not gs: return set()
    with db() as c:
        ids = {r[0] for r in c.execute(f"select id from device_groups where group_name in ({','.join('?' * len(gs))})", gs)}
    return vis & ids

def has_perm_any(u, perm):
    return bool(u["is_admin"] or perms(u).get(perm) or any(perm in ps for ps in group_perms(u).values()))

def perms_ui(u):
    """Для интерфейса: глобальные права + выданные хотя бы в одной группе (сервер всё равно проверяет каждый ПК)."""
    p = dict(perms(u))
    if not u["is_admin"]:
        for ps in group_perms(u).values():
            for k in ps: p[k] = True
    p["gadmin"] = [] if u["is_admin"] else gadmin_groups(u)
    return p

def is_master(u):
    """Мастер-администратор — встроенная учётка ADMIN_USER из .env: все права и возможности."""
    from rds.config import ADMIN_USER
    return bool(u and u["is_admin"]) and u["username"] == ADMIN_USER

def need_master(req, what="Это"):
    me = session_user(req)
    if not is_master(me): raise HTTPException(403, what + " может только мастер-администратор")
    return me

def guard_admin_target(req, name=None):
    """1.0.13: администраторы (созданные мастером или назначенные из домена) — все права, кроме действий над администраторами:
    учётки других администраторов и мастера (права, пароль, 2FA, ПИН, группы, токены, удаление) меняет только мастер. Себя — можно."""
    me = session_user(req)
    if name is None or is_master(me) or name == me["username"]: return me
    from rds.users import get_user
    t = get_user(name)
    if t and t["is_admin"]: raise HTTPException(403, "Учётку администратора может изменить только мастер-администратор")
    return me

def need_perm(req, perm, device_id=None, glob=False):
    """Вошедший пользователь с правом perm; для ПК — только из его групп (админ — любой).
    Право может быть выдано внутри группы — тогда действует только на ПК этой группы. glob — нужно право на всё, не по группе."""
    u = panel_user(req)
    if u["is_admin"]: return u
    if not (perms(u).get(perm) if glob else has_perm_any(u, perm)): raise HTTPException(403, "Нет права: " + PERM_KEYS.get(perm, perm))
    if device_id is not None:
        if device_id not in {d["id"] for d in visible_devices(u)}: raise HTTPException(404)
        pd = perm_devices(u, perm)
        if device_id not in pd: raise HTTPException(403, "Нет права на этот компьютер: " + PERM_KEYS.get(perm, perm))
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
    if acct_fail_count(j.get("user")) >= ACCT_LIMIT: raise HTTPException(429, "Слишком много неудачных попыток для этой учётной записи — подождите 15 минут")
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
    fail_clear(ip); acct_fail_clear(j.get("user"))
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
