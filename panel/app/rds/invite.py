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
from rds.security import cf_ip, session_user, _ip, _rcall, admin_log, csrf, fail_add, fail_clear, fail_count, is_client_host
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

def group_links_on():
    """1.0.17: ссылки по имени группы (rd01/#группа) и общий код группы (до 1.0.13) — только если включено в настройках."""
    return setting("group_links", "0") == "1"

def pub_target(key, dev=None):
    """Ключ из ссылки (имя группы или i-<код>) → {"group", "by", "key", ...} или None.
    dev — ID ПК, который регистрируется: одноразовое приглашение, уже использованное этим же ПК, для него действует (переустановка)."""
    key = str(key or "").strip()
    m = INV_KEY.match(key.lower())
    if m:
        with db() as c: r = c.execute("select group_name, username, coalesce(multi,1) as multi, coalesce(used_by,'') as used_by, coalesce(revoked,0) as revoked, "
                                      "coalesce(exp,0) as exp, coalesce(max_uses,0) as max_uses, coalesce(uses,0) as uses from invites where code=?", (m.group(1),)).fetchone()
        if not r or r["revoked"] or (not r["multi"] and r["used_by"] and r["used_by"] != (dev or "")): return None
        if r["exp"] and now() > r["exp"]: return None                                    # 1.0.18: срок вышел
        if r["multi"] and r["max_uses"] and r["uses"] >= r["max_uses"] and not _was_invited(dev, m.group(1)): return None   # лимит установок
        if not inviter_ok(r["username"], r["group_name"]): return None
        g = pub_group(r["group_name"])
        return {"group": g, "by": r["username"], "key": "i-" + m.group(1), "code": m.group(1), "multi": bool(r["multi"])} if g else None
    if not group_links_on(): return None
    g = pub_group(key)
    return {"group": g, "by": "", "key": g} if g else None

def _was_invited(dev, code):
    if not dev: return False
    with db() as c: r = c.execute("select 1 from devices where id=? and invited_via=?", (dev, "i-" + code)).fetchone()
    return bool(r)

def consume_invite(c, t, dev, again=False):
    """ПК dev устанавливается по приглашению t (из pub_target). Одноразовое — занимается этим ПК (атомарно: из двух ПК
    одновременно пройдёт один). again — ПК уже был приглашён этим же кодом (переустановка): счётчик не растёт. False — не пускать."""
    code = t.get("code")
    if not code: return True                      # ссылка по имени группы
    r = c.execute("select coalesce(multi,1) as multi, coalesce(used_by,'') as used_by, coalesce(revoked,0) as revoked, coalesce(exp,0) as exp, "
                  "coalesce(max_uses,0) as max_uses from invites where code=?", (code,)).fetchone()
    if not r or r["revoked"]: return False
    if r["exp"] and now() > r["exp"]: return False
    if not r["multi"]:
        if r["used_by"] == dev: return True
        if r["used_by"]: return False
        return c.execute("update invites set used_by=?, used_at=?, uses=1 where code=? and coalesce(used_by,'')='' and coalesce(revoked,0)=0",
                         (dev, now(), code)).rowcount > 0
    if not again:
        if r["max_uses"] and c.execute("update invites set uses=coalesce(uses,0)+1 where code=? and coalesce(uses,0)<?", (code, r["max_uses"])).rowcount == 0: return False
        if r["max_uses"]: c.execute("update invites set uses=coalesce(uses,0)-1 where code=?", (code,))   # счётчик ниже — общим запросом
        c.execute("update invites set uses=coalesce(uses,0)+1, used_by=case when coalesce(used_by,'')='' then ? else used_by end, "
                  "used_at=case when coalesce(used_at,0)=0 then ? else used_at end where code=?", (dev, now(), code))
    return True

def dead_invite_info(key):
    """Ключ i-<код> отозванного/использованного приглашения → (автор, группа, причина) для журнала, иначе None."""
    m = INV_KEY.match(str(key or "").strip().lower())
    if not m: return None
    why = invite_dead(m.group(1))
    if not why: return None
    with db() as c: r = c.execute("select username, group_name from invites where code=?", (m.group(1),)).fetchone()
    return (r["username"], r["group_name"], {"used": "использовано другим ПК", "expired": "срок вышел", "limit": "лимит установок исчерпан"}.get(why, "отозвано")) if r else None

def invite_dead(code):
    """Почему код не действует: 'used' / 'revoked' / None (действует или такого нет)."""
    with db() as c: r = c.execute("select coalesce(multi,1) as multi, coalesce(used_by,'') as used_by, coalesce(revoked,0) as revoked, coalesce(exp,0) as exp, "
                                  "coalesce(max_uses,0) as max_uses, coalesce(uses,0) as uses from invites where code=?", (code,)).fetchone()
    if not r: return None
    if r["revoked"]: return "revoked"
    if not r["multi"] and r["used_by"]: return "used"
    if r["exp"] and now() > r["exp"]: return "expired"
    if r["multi"] and r["max_uses"] and r["uses"] >= r["max_uses"]: return "limit"
    return None

def req_ip(req):
    return ip_ok((cf_ip(req) if is_client_host(req) else "") or req.client.host) or ""

def remember_dl_group(req, g):
    """g — ключ ссылки (имя группы или i-<код>)."""
    ip = req_ip(req)
    if not ip or not g: return
    with db() as c:
        c.execute("insert into dl_groups(ip, group_name, ts) values(?,?,?) on conflict(ip) do update set group_name=excluded.group_name, ts=excluded.ts",
                  (ip, g, now()))

def dl_group_for(ips, dev=None):
    ips = [x for x in ips if x]
    if not ips: return None
    with db() as c:
        c.execute("delete from dl_groups where ts<?", (now() - DL_GROUP_TTL,))
        r = c.execute(f"select group_name from dl_groups where ip in ({','.join('?' * len(ips))}) order by ts desc limit 1", ips).fetchone()
    return pub_target(r[0], dev) if r else None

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
        if not c.execute("select 1 from groups where invite=?", (code,)).fetchone() and not c.execute("select 1 from invites where code=?", (code,)).fetchone(): return code   # и отозванные/использованные: код не повторяется

INVITE_NOTE = 80          # «для кого» — заметка приглашения
INVITE_MAX_OPEN = 50      # неиспользованных одноразовых приглашений у пользователя в группе — не больше

def invite_items(c, group, username=None):
    """Приглашения группы (username — только его) для списка: новые сверху, отозванные и использованные — тоже (история)."""
    q = ("select i.*, coalesce(d.hostname,'') as used_host, coalesce(u.display_name,'') as uname from invites i "
         "left join devices d on d.id=i.used_by left join users u on u.username=i.username where i.group_name=?")
    a = [group]
    if username: q += " and i.username=?"; a.append(username)
    out = []
    for r in c.execute(q + " order by coalesce(i.revoked,0), i.created_at desc limit 200", a):
        out.append({"code": r["code"], "link": code_link(r["code"]), "group": group, "username": r["username"], "user_name": r["uname"] or r["username"],
                    "note": r["note"] or "", "multi": bool(r["multi"]), "uses": int(r["uses"] or 0), "used_by": r["used_by"] or "",
                    "used_host": r["used_host"], "used_at": int(r["used_at"] or 0), "revoked": bool(r["revoked"]), "created_at": int(r["created_at"] or 0),
                    "exp": int(r["exp"] or 0), "max_uses": int(r["max_uses"] or 0)})
    return out

def group_invite(name, username=None):
    """Приглашения группы: username=None — все (администратор), иначе — только свои."""
    with db() as c:
        if not c.execute("select 1 from groups where name=?", (name,)).fetchone(): raise HTTPException(404, "Группа не найдена")
        items = invite_items(c, name, username)
        shared = bool(c.execute("select 1 from groups where name=? and coalesce(invite,'')<>''", (name,)).fetchone())
    return {"group": name, "items": items, "shared_code": shared and group_links_on(), "group_links": group_links_on(), "group_link": invite_link(name)}

def create_invite(name, username, multi, note, days=0, max_uses=0):
    note = str(note or "").strip()[:INVITE_NOTE]
    try: days, max_uses = max(0, min(int(days or 0), 3650)), max(0, min(int(max_uses or 0), 10000))
    except (TypeError, ValueError): raise HTTPException(400, "Срок и лимит — целые числа")
    exp = now() + days * 86400 if days else 0
    if not multi: max_uses = 0
    with db() as c:
        if not c.execute("select 1 from groups where name=?", (name,)).fetchone(): raise HTTPException(404, "Группа не найдена")
        if not multi and c.execute("select count(*) from invites where group_name=? and username=? and coalesce(multi,1)=0 and coalesce(used_by,'')='' and coalesce(revoked,0)=0",
                                   (name, username)).fetchone()[0] >= INVITE_MAX_OPEN:
            raise HTTPException(400, f"Неиспользованных приглашений уже {INVITE_MAX_OPEN} — отзовите лишние")
        code = new_invite(c)
        c.execute("insert into invites(code, group_name, username, created_at, multi, note, exp, max_uses) values(?,?,?,?,?,?,?,?)",
                  (code, name, username, now(), 1 if multi else 0, note, exp, max_uses))
        return next(i for i in invite_items(c, name, username) if i["code"] == code)

async def _inv_body(req):
    from rds.util import body_json
    try: j = await body_json(req)
    except Exception: j = {}
    return bool(j.get("multi")), j.get("note"), j.get("days"), j.get("max_uses")

@router.get("/admin/api/groups/{name}/invite")
def admin_group_invite(name: str, req: Request):
    """Все приглашения группы (администратор видит и чужие)."""
    admin_only(req); return group_invite(name)

@router.post("/admin/api/groups/{name}/invite")
async def admin_group_invite_new(name: str, req: Request):
    """Новое приглашение: {multi: false — одноразовое (по умолчанию) | true — можно делиться, note: для кого}."""
    admin_only(req); csrf(req); u = session_user(req); multi, note, days, mx = await _inv_body(req)
    it = create_invite(name, u["username"], multi, note, days, mx)
    admin_log(u["username"], _ip(req), "приглашение создано (" + ("многоразовое" if multi else "одноразовое") + ")", f"{name}: {it['note']}".rstrip(": "))
    return it

@router.post("/admin/api/invites/{code}/revoke")
def invite_revoke(code: str, req: Request):
    """Отозвать приглашение: своё — с правом «Приглашения», любое — администратор. Уже установленные ПК остаются в группе."""
    u = need_perm(req, "invite"); csrf(req)
    with db() as c:
        r = c.execute("select group_name, username, note from invites where code=?", (str(code)[:20],)).fetchone()
        if not r: raise HTTPException(404, "Приглашение не найдено")
        if not u["is_admin"] and r["username"] != u["username"]: raise HTTPException(403, "Это не ваше приглашение")
        c.execute("update invites set revoked=1 where code=?", (str(code)[:20],))
    admin_log(u["username"], _ip(req), "приглашение отозвано", f"{r['group_name']}: {r['note'] or code}")
    return {"ok": True}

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
        why = invite_dead(code)
        if why: raise HTTPException(410, {"used": "Это приглашение уже использовано — попросите новое", "expired": "Срок приглашения вышел — попросите новое", "limit": "По этому приглашению уже установлено максимальное число ПК — попросите новое"}.get(why, "Приглашение отозвано — попросите новое"))
        if group_links_on():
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
    return {"invites": [group_invite(g, u["username"]) for g in gs]}

@router.get("/api/glink/{name}")
def glink(name: str, req: Request):
    """Страница rd01/#группа: действует ли ссылка по имени группы (выключено в настройках — нет, и имя группы не раскрывается)."""
    client_only(req); return {"ok": bool(group_links_on() and pub_group(name))}

@router.post("/admin/api/my/invites/{name}")
async def my_invite_new(name: str, req: Request):
    u = need_perm(req, "invite"); csrf(req)
    if not u["is_admin"]:
        with db() as c:
            if name not in user_groups(c, u["username"]) or not perm_in_group(u, "invite", name): raise HTTPException(403, "Это не ваша группа")
    multi, note, days, mx = await _inv_body(req)
    it = create_invite(name, u["username"], multi, note, days, mx)
    admin_log(u["username"], _ip(req), "приглашение создано (" + ("многоразовое" if multi else "одноразовое") + ")", f"{name}: {it['note']}".rstrip(": "))
    return it


def _link():
    """Имена из модулей, которые загружаются позже этого (нужны только при вызове функций).
    Вызывается из main.py, когда загружены все модули: так нет круговых импортов."""
    global client_only
    from rds.client_page import client_only
