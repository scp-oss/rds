"""RDS-панель: приглашения в группы и метка группы в установщике."""
import base64
import urllib.parse
import urllib.request
from fastapi import HTTPException
from fastapi import Request
from pathlib import Path
from fastapi import APIRouter
from rds.config import CLIENT_URL
from rds.db import db
from rds.util import now
from rds.security import _ip, _rcall, admin_log, csrf, fail_add, fail_clear, fail_count, is_client_host
from rds.settings import setting
from rds.panel_auth import admin_only, need_perm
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

def req_ip(req):
    return ip_ok((req.headers.get("cf-connecting-ip") if is_client_host(req) else "") or req.client.host) or ""

def remember_dl_group(req, g):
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
    return pub_group(r[0]) if r else None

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

def new_invite(c):
    import secrets
    while True:
        code = "".join(secrets.choice(INVITE_ALPHA) for _ in range(invite_len()))
        if not c.execute("select 1 from groups where invite=?", (code,)).fetchone(): return code

def group_invite(name, regen):
    with db() as c:
        r = c.execute("select name, coalesce(invite,'') as inv from groups where name=?", (name,)).fetchone()
        if not r: raise HTTPException(404, "Группа не найдена")
        code = r["inv"]
        if regen or not code or len(code) != invite_len():
            code = new_invite(c); c.execute("update groups set invite=? where name=?", (code, name))
    return {"group": name, "code": code, "link": invite_link(name)}

@router.get("/admin/api/groups/{name}/invite")
def admin_group_invite(name: str, req: Request):
    admin_only(req); return group_invite(name, False)

@router.post("/admin/api/groups/{name}/invite")
def admin_group_invite_new(name: str, req: Request):
    """Новый код приглашения — старый перестаёт работать."""
    admin_only(req); csrf(req); return group_invite(name, True)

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
        with db() as c: r = c.execute("select name from groups where invite=?", (code,)).fetchone()
    if not r:
        fail_add(key); n = fail_count(key)
        if n and n % 3 == 0:
            sec = min(900, INVITE_COOLDOWN * (n // 3)); cooldown_set(cd, sec)
            raise HTTPException(429, f"Слишком много неверных кодов. Попробуйте снова через {sec} с", headers={"Retry-After": str(sec)})
        raise HTTPException(404, "Код не найден — проверьте и введите ещё раз")
    fail_clear(key)
    return {"group": r[0], "link": invite_link(r[0])}

STATIC = Path(__file__).resolve().parent.parent / "static"

@router.get("/admin/api/my/invites")
def my_invites(req: Request):
    """Приглашения в свои группы (право «invite»; администратор — во все группы)."""
    u = need_perm(req, "invite")
    with db() as c: gs = [r[0] for r in c.execute("select name from groups order by name")] if u["is_admin"] else user_groups(c, u["username"])
    return {"invites": [group_invite(g, False) for g in gs]}

@router.post("/admin/api/my/invites/{name}")
def my_invite_new(name: str, req: Request):
    u = need_perm(req, "invite"); csrf(req)
    if not u["is_admin"]:
        with db() as c:
            if name not in user_groups(c, u["username"]): raise HTTPException(403, "Это не ваша группа")
    admin_log(u["username"], _ip(req), "новый код приглашения", name)
    return group_invite(name, True)


def _link():
    """Имена из модулей, которые загружаются позже этого (нужны только при вызове функций).
    Вызывается из main.py, когда загружены все модули: так нет круговых импортов."""
    global client_only
    from rds.client_page import client_only
