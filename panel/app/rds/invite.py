"""RDS-панель: приглашения в группы и метка группы в установщике."""
import base64
import re
import urllib.parse
import urllib.request
from fastapi import HTTPException
from fastapi import Request
from pathlib import Path
from fastapi import APIRouter
from rds.config import CLIENT_URL
from rds.db import db
from rds.util import now
from rds.security import session_user, _ip, _rcall, admin_log, csrf, fail_add, fail_clear, fail_count, is_client_host
from rds.settings import setting
from rds.panel_auth import admin_only, need_perm, perm_in_group, perms
from rds.users import get_user
from rds.netinfo import ip_ok
from rds.groups import GROUP_RX, user_groups

router = APIRouter()


# Ссылку rd01…/#office страница превращает в /download/windows/office, /linux.sh/office и т.п.
# Группа берётся только из уже существующих (без учёта регистра) — публичная ссылка новые группы не создаёт.
GROUP_MARK = b"RDSGRP1:"      # Windows: «RDSGRP1:<base64url имени>;» в конце .exe — setup.ps1 читает хвост своего установщика
DL_GROUP_TTL = 2 * 3600       # .deb/.pkg (готовые пакеты): группа по внешнему IP скачавшего, 2 часа

def group_b64(name):
    return base64.urlsafe_b64encode(str(name).encode("utf-8")).decode("ascii").rstrip("=")

def pub_group(name):
    """Имя группы из публичной ссылки → существующая группа панели или None."""
    name = str(name or "").strip()
    if not name or len(name) > 60 or not GROUP_RX.match(name): return None
    with db() as c:
        r = c.execute("select name from groups where lower(name)=lower(?) order by name limit 1", (name,)).fetchone()
    return r[0] if r else None

# 1.0.13: личный код «i-<цифры>» вместо имени группы — в ссылке rd01/#i-123456, в путях /download/windows/i-123456,
# в метке установщика и в dl_groups. Так при регистрации ПК видно, кто его пригласил.
INV_KEY = re.compile(r"^i-([0-9]{4,8})$")

def inviter_ok(username, group):
    """Код действует, пока у его владельца есть право «Приглашения» и он в этой группе (администратор — всегда)."""
    u = get_user(username)
    if not u: return False
    return perm_in_group(u, "invite", group)   # право на всё или выданное в этой группе

def pub_target(key):
    """Ключ из ссылки (имя группы или i-<код>) → {"group", "by", "key"} или None."""
    key = str(key or "").strip()
    m = INV_KEY.match(key.lower())
    if m:
        with db() as c: r = c.execute("select group_name, username from invites where code=?", (m.group(1),)).fetchone()
        if not r or not inviter_ok(r["username"], r["group_name"]): return None
        g = pub_group(r["group_name"])
        return {"group": g, "by": r["username"], "key": "i-" + m.group(1)} if g else None
    g = pub_group(key)
    return {"group": g, "by": "", "key": g} if g else None

def req_ip(req):
    return ip_ok((req.headers.get("cf-connecting-ip") if is_client_host(req) else "") or req.client.host) or ""

def remember_dl_group(req, g):
    """g — ключ ссылки (имя группы или i-<код>)."""
    ip = req_ip(req)
    if not ip or not g: return
    with db() as c:
        c.execute("insert into dl_groups(ip, group_name, ts) values(?,?,?) on conflict(ip) do update set group_name=excluded.group_name, ts=excluded.ts",
                  (ip, g, now()))

def dl_group_for(ips):
    ips = [x for x in ips if x]
    if not ips: return None
    with db() as c:
        c.execute("delete from dl_groups where ts<?", (now() - DL_GROUP_TTL,))
        r = c.execute(f"select group_name from dl_groups where ip in ({','.join('?' * len(ips))}) order by ts desc limit 1", ips).fetchone()
    return pub_target(r[0]) if r else None

# Приглашение в группу: код из цифр (длина 4 / 6 / 8 — Настройки → Установщики) вводят на rd01 в поле
# «Код приглашения» — страница переходит на ссылку группы rd01/#группа. Неверные коды — неудачные попытки (лимит по IP).
INVITE_ALPHA = "0123456789"
INVITE_LENS = (4, 6, 8)

def invite_len():
    try: v = int(setting("invite_len", "6"))
    except (TypeError, ValueError): v = 6
    return v if v in INVITE_LENS else 6

def invite_link(name):
    return CLIENT_URL + "/#" + urllib.parse.quote(str(name).lower(), safe="")

def code_link(code):
    return CLIENT_URL + "/#i-" + code

def new_invite(c):
    import secrets
    while True:
        code = "".join(secrets.choice(INVITE_ALPHA) for _ in range(invite_len()))
        if not c.execute("select 1 from groups where invite=?", (code,)).fetchone() and not c.execute("select 1 from invites where code=?", (code,)).fetchone(): return code

def group_invite(name, regen, username):
    """Личный код пользователя в группу (у каждого свой; «Новый код» — старый перестаёт работать)."""
    with db() as c:
        if not c.execute("select 1 from groups where name=?", (name,)).fetchone(): raise HTTPException(404, "Группа не найдена")
        r = c.execute("select code from invites where group_name=? and username=?", (name, username)).fetchone()
        code = r[0] if r else ""
        if regen or not code or len(code) != invite_len():
            c.execute("delete from invites where group_name=? and username=?", (name, username))
            code = new_invite(c)
            c.execute("insert into invites(code, group_name, username, created_at) values(?,?,?,?)", (code, name, username, now()))
        shared = bool(c.execute("select 1 from groups where name=? and coalesce(invite,'')<>''", (name,)).fetchone())
    return {"group": name, "code": code, "link": code_link(code), "shared_code": shared}

@router.get("/admin/api/groups/{name}/invite")
def admin_group_invite(name: str, req: Request):
    admin_only(req); return group_invite(name, False, session_user(req)["username"])

@router.post("/admin/api/groups/{name}/invite")
def admin_group_invite_new(name: str, req: Request):
    """Новый код приглашения — старый перестаёт работать."""
    admin_only(req); csrf(req); u = session_user(req)
    with db() as c: c.execute("update groups set invite='' where name=?", (name,))   # старый общий код группы (до 1.0.13) тоже отключается
    admin_log(u["username"], _ip(req), "новый код приглашения", name)
    return group_invite(name, True, u["username"])

INVITE_COOLDOWN = 60          # после каждых 3 неверных кодов подряд: 60 с, затем 120, 180… (не больше 15 мин)
COOLDOWNS = {}                # без Redis: ключ → время окончания паузы

def cooldown_left(k):
    t = _rcall(lambda r: r.ttl("rds:cd:" + k))          # Redis: -2 — ключа нет (паузы нет)
    if t is not None: return max(0, int(t))
    return max(0, int(COOLDOWNS.get(k, 0) - now()))

def cooldown_set(k, sec):
    if _rcall(lambda r: r.set("rds:cd:" + k, 1, ex=sec), False) is False: COOLDOWNS[k] = now() + sec

@router.get("/api/invite/{code}")
def invite_lookup(code: str, req: Request):
    client_only(req); ip = req_ip(req) or "?"; key = "inv:" + ip; cd = "invcd:" + ip
    left = cooldown_left(cd)
    if left > 0: raise HTTPException(429, f"Слишком много неверных кодов. Попробуйте снова через {left} с", headers={"Retry-After": str(left)})
    if fail_count(key) >= 20: raise HTTPException(429, "Слишком много попыток, подождите 15 минут", headers={"Retry-After": "900"})
    code = "".join(ch for ch in str(code).lower() if ch in INVITE_ALPHA)[:20]
    r = None
    if len(code) >= min(INVITE_LENS):
        t = pub_target("i-" + code)   # личный код
        if t:
            fail_clear(key); return {"group": t["group"], "key": t["key"], "link": code_link(code)}
        with db() as c: r = c.execute("select name from groups where invite=?", (code,)).fetchone()   # общий код группы (до 1.0.13)
    if not r:
        fail_add(key); n = fail_count(key)
        if n and n % 3 == 0:
            sec = min(900, INVITE_COOLDOWN * (n // 3)); cooldown_set(cd, sec)
            raise HTTPException(429, f"Слишком много неверных кодов. Попробуйте снова через {sec} с", headers={"Retry-After": str(sec)})
        raise HTTPException(404, "Код не найден — проверьте и введите ещё раз")
    fail_clear(key)
    return {"group": r[0], "key": r[0].lower(), "link": invite_link(r[0])}

STATIC = Path(__file__).resolve().parent.parent / "static"

@router.get("/admin/api/my/invites")
def my_invites(req: Request):
    """Приглашения в свои группы (право «invite»; администратор — во все группы)."""
    u = need_perm(req, "invite")
    with db() as c: gs = [r[0] for r in c.execute("select name from groups order by name")] if u["is_admin"] else user_groups(c, u["username"])
    gs = [g for g in gs if perm_in_group(u, "invite", g)]
    return {"invites": [group_invite(g, False, u["username"]) for g in gs]}

@router.post("/admin/api/my/invites/{name}")
def my_invite_new(name: str, req: Request):
    u = need_perm(req, "invite"); csrf(req)
    if not u["is_admin"]:
        with db() as c:
            if name not in user_groups(c, u["username"]) or not perm_in_group(u, "invite", name): raise HTTPException(403, "Это не ваша группа")
    admin_log(u["username"], _ip(req), "новый код приглашения", name)
    return group_invite(name, True, u["username"])


def _link():
    """Имена из модулей, которые загружаются позже этого (нужны только при вызове функций).
    Вызывается из main.py, когда загружены все модули: так нет круговых импортов."""
    global client_only
    from rds.client_page import client_only
