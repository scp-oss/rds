"""RDS-панель: вход через домен (Kerberos/SPNEGO) и ПИН."""
import base64
import hashlib
import os
import re
import subprocess
import time
from fastapi import HTTPException
from fastapi import Request
from fastapi.responses import JSONResponse
from fastapi import APIRouter
from rds.config import ADMIN_HOST, D
from rds.db import db
from rds.util import body_json, clip, now, secrets_token
from rds.security import _ip, _rcall, admin_log, bump_sessions, csrf, dev_ttl, fail_add, fail_clear, fail_count, make_cookie, sess_ttl, session_user, stepup
from rds.users import get_user, pw_check, pw_hash
from rds.ad import ad_apply, ad_cfg, ad_lookup
from rds.settings import setting
from rds.panel_auth import admin_only

router = APIRouter()


# Браузер доменного ПК отдаёт Kerberos-билет на HTTP/<адрес панели> (служебная учётка AD с этим SPN, её keytab —
# Настройки → AD → «Вход через домен»). Первый вход — придумать ПИН, дальше — ПИН при каждом входе.
# Браузер запоминается (cookie rds_dev, в базе sha256): потом сразу окно ПИН с кнопкой «Сменить пользователя».
# 5 неверных ПИН подряд — ПИН заблокирован (сбрасывает администратор), запомненные браузеры отвязываются.
KRB_KT = D / "krb5.keytab"
os.environ.setdefault("KRB5_KTNAME", "FILE:" + str(KRB_KT))
PIN_RX = re.compile(r"^[0-9]{4,8}$")
PIN_MAX_FAILS = 5
DEV_TTL = 180 * 86400
PIN_TICKETS = {}

def krb_on(): return setting("krb_on", "0") == "1" and KRB_KT.exists()

def krb_principals():
    """Принципалы в keytab (для настроек): klist -k."""
    if not KRB_KT.exists(): return []
    try:
        out = subprocess.run(["klist", "-k", str(KRB_KT)], capture_output=True, text=True, timeout=10).stdout
        return sorted({l.split()[-1] for l in out.splitlines() if re.match(r"^\s*\d+\s+\S+@\S+", l)})
    except Exception as e:
        return [f"ошибка чтения: {e}"]

def krb_accept(token_b64):
    """SPNEGO-токен из заголовка Authorization: Negotiate → имя пользователя user@REALM."""
    import gssapi
    ctx = gssapi.SecurityContext(usage="accept", creds=gssapi.Credentials(usage="accept"))
    ctx.step(base64.b64decode(token_b64))
    if not ctx.complete: raise RuntimeError("нужен ещё один шаг SPNEGO")
    return str(ctx.initiator_name)

def pin_ticket_new(username):
    t = secrets_token(24); exp = now() + 300
    if _rcall(lambda r: r.set("rds:pint:" + t, username, ex=300), False) is False: PIN_TICKETS[t] = (username, exp)
    return t

def pin_ticket_get(t, drop=False):
    t = str(t or "")[:80]
    if not t: return None
    v = _rcall(lambda r: r.get("rds:pint:" + t))
    if v is None and t in PIN_TICKETS:
        u, exp = PIN_TICKETS[t]; v = u if exp > now() else None
    if drop: _rcall(lambda r: r.delete("rds:pint:" + t)); PIN_TICKETS.pop(t, None)
    return v

def dev_user(req):
    tok = req.cookies.get("rds_dev", "")
    if not tok: return None, ""
    h = hashlib.sha256(tok.encode()).hexdigest()
    with db() as c: d = c.execute("select * from pin_devices where token_sha=?", (h,)).fetchone()
    if not d or int(d["created_at"] or 0) < now() - dev_ttl(): return None, h
    u = get_user(d["username"])
    return (u if u and (u["pin_hash"] or "") else None), h

def _login_ok(req, u, how, new_device=False, dev_sha=""):
    ip = _ip(req); fail_clear(ip)
    admin_log(u["username"], ip, "вход в панель (" + how + ")")
    r = JSONResponse({"ok": True})
    with db() as c:
        c.execute("update users set last_login=?, pin_fails=0 where username=?", (now(), u["username"]))
        if new_device:
            tok = secrets_token(32)
            c.execute("insert into pin_devices(token_sha, username, created_at, last_used, ip, ua) values(?,?,?,?,?,?)",
                      (hashlib.sha256(tok.encode()).hexdigest(), u["username"], now(), now(), clip(ip, 60), clip(req.headers.get("user-agent"), 200)))
            r.set_cookie("rds_dev", tok, max_age=dev_ttl(), httponly=True, secure=True, samesite="strict")
        elif dev_sha:
            c.execute("update pin_devices set last_used=?, ip=? where token_sha=?", (now(), clip(ip, 60), dev_sha))
    r.set_cookie("rds_session", make_cookie(u["username"]), max_age=sess_ttl(), httponly=True, secure=True, samesite="strict")
    return r

@router.get("/login/kerberos/status")
def login_krb_status(req: Request):
    admin_only(req, need_auth=False)
    u, _ = dev_user(req)
    return {"on": krb_on(), "device": ({"user": u["username"], "name": u["display_name"] or u["username"]} if u else None)}

@router.get("/login/kerberos")
def login_kerberos(req: Request):
    """Шаг 1: билет домена. Без заголовка — 401 Negotiate (браузер повторит запрос с билетом)."""
    admin_only(req, need_auth=False)
    if not krb_on(): raise HTTPException(404, "Вход через домен выключен")
    ip = _ip(req)
    if fail_count(ip) >= 8: raise HTTPException(429, "Слишком много попыток, подождите 15 минут")
    a = req.headers.get("authorization") or ""
    if a[:10].lower() != "negotiate ":
        return JSONResponse({"detail": "Браузер не передал билет домена. Войдите в компьютер доменной учёткой и откройте панель в браузере, "
                                       "которому разрешён вход через домен (для Firefox — политика SPNEGO с адресом панели)."},
                            401, headers={"WWW-Authenticate": "Negotiate"})
    try:
        princ = krb_accept(a[10:].strip())
    except Exception as e:
        print("[krb] билет не принят:", type(e).__name__, str(e)[:200], flush=True); fail_add(ip)
        return JSONResponse({"detail": "Билет домена не принят (подробности — в журнале панели)"}, 403)
    cfg = ad_cfg(); realm = ad_domain(cfg).upper()
    user, _, prealm = princ.partition("@")
    if not realm or prealm.upper() != realm:
        print(f"[krb] {princ}: другой домен (панель в {realm or '—'})", flush=True); fail_add(ip)
        return JSONResponse({"detail": f"Учётка {princ} — не из домена панели"}, 403)
    found = ad_lookup(cfg, user)
    u = ad_apply(cfg, found) if found else None
    if u == "PENDING": return JSONResponse({"detail": "Доступ ещё не одобрен администратором панели"}, 403)
    if not u:
        fail_add(ip); return JSONResponse({"detail": f"У {user} нет доступа к панели (нет групп RDS)"}, 403)
    if int(u["pin_fails"] or 0) >= PIN_MAX_FAILS:
        return JSONResponse({"detail": "ПИН заблокирован после неверных попыток — попросите администратора сбросить ПИН"}, 403)
    print(f"[krb] билет {princ} → {u['username']}", flush=True)
    return {"user": u["username"], "name": u["display_name"] or u["username"], "ticket": pin_ticket_new(u["username"]), "setup": not (u["pin_hash"] or "")}

@router.post("/login/pin")
async def login_pin(req: Request):
    """Шаг 2: ПИН. ticket — после билета домена (первый вход — задать ПИН: pin + pin2); без ticket — запомненный браузер."""
    admin_only(req, need_auth=False)
    ip = _ip(req)
    if fail_count(ip) >= 8: raise HTTPException(429, "Слишком много попыток, подождите 15 минут")
    j = await body_json(req); pin = str(j.get("pin") or "").strip(); t = j.get("ticket")
    if t:
        name = pin_ticket_get(t)
        if not name: raise HTTPException(401, "Время входа истекло — нажмите «Войти через домен» ещё раз")
        u = get_user(name); dev_sha = ""; how = "домен + ПИН"
    else:
        u, dev_sha = dev_user(req); how = "ПИН, запомненный браузер"
        if not u: raise HTTPException(401, "Браузер не запомнен — войдите через домен")
    if not u: raise HTTPException(401, "Пользователь не найден")
    if int(u["pin_fails"] or 0) >= PIN_MAX_FAILS: raise HTTPException(403, "ПИН заблокирован после неверных попыток — попросите администратора сбросить ПИН")
    if not PIN_RX.match(pin): raise HTTPException(400, "ПИН — от 4 до 8 цифр")
    if not (u["pin_hash"] or ""):
        if not t: raise HTTPException(401, "Войдите через домен")
        if str(j.get("pin2") or "").strip() != pin: raise HTTPException(400, "ПИН не совпадает — введите одинаково оба раза")
        if len(set(pin)) == 1 or pin in "0123456789" or pin in "9876543210": raise HTTPException(400, "Слишком простой ПИН — не повторяйте одну цифру и не идите подряд")
        with db() as c: c.execute("update users set pin_hash=?, pin_fails=0, pin_set_at=? where username=?", (pw_hash(pin), now(), u["username"]))
        pin_ticket_get(t, drop=True)
        print(f"[krb] {u['username']}: ПИН задан", flush=True)
        return _login_ok(req, get_user(u["username"]), "домен, ПИН задан", new_device=True)
    if not pw_check(pin, u["pin_hash"]):
        fail_add(ip)
        with db() as c:
            c.execute("update users set pin_fails=coalesce(pin_fails,0)+1 where username=?", (u["username"],))
            n = int(c.execute("select pin_fails from users where username=?", (u["username"],)).fetchone()[0] or 0)
            if n >= PIN_MAX_FAILS: c.execute("delete from pin_devices where username=?", (u["username"],))
        admin_log(u["username"], ip, "неверный ПИН", "", 0); time.sleep(1)
        if n >= PIN_MAX_FAILS: raise HTTPException(403, "ПИН заблокирован после неверных попыток — попросите администратора сбросить ПИН")
        raise HTTPException(403, f"Неверный ПИН — осталось попыток: {PIN_MAX_FAILS - n}")
    if t: pin_ticket_get(t, drop=True)
    return _login_ok(req, u, how, new_device=bool(t), dev_sha=dev_sha)

@router.post("/login/device/forget")
def login_dev_forget(req: Request):
    """«Сменить пользователя»: забыть этот браузер."""
    admin_only(req, need_auth=False)
    _, h = dev_user(req)
    if h:
        with db() as c: c.execute("delete from pin_devices where token_sha=?", (h,))
    r = JSONResponse({"ok": True}); r.delete_cookie("rds_dev"); return r

# ---- администрирование: keytab, включение, сброс ПИН
@router.get("/admin/api/kerberos")
def admin_krb_get(req: Request):
    admin_only(req); cfg = ad_cfg()
    with db() as c:
        pins = c.execute("select count(*) from users where coalesce(pin_hash,'')<>''").fetchone()[0]
        devs = c.execute("select count(*) from pin_devices").fetchone()[0]
    return {"on": setting("krb_on", "0") == "1", "keytab": KRB_KT.exists(), "principals": krb_principals(), "realm": ad_domain(cfg).upper(),
            "host": ADMIN_HOST, "pins": pins, "devices": devs}

@router.post("/admin/api/kerberos")
async def admin_krb_set(req: Request):
    admin_only(req); csrf(req); stepup(req, "вход через домен (Kerberos)"); j = await body_json(req)
    me = session_user(req)
    if "keytab_b64" in j:
        try: data = base64.b64decode(str(j.get("keytab_b64") or ""), validate=True)
        except Exception: raise HTTPException(400, "Файл не прочитан")
        if not (0 < len(data) < 65536 and data[:2] in (b"\x05\x02", b"\x05\x01")): raise HTTPException(400, "Это не keytab (MIT/Windows ktpass)")
        tmp = KRB_KT.with_suffix(".tmp"); tmp.write_bytes(data); os.chmod(tmp, 0o600); tmp.replace(KRB_KT)
        admin_log(me["username"], _ip(req), "загружен keytab для входа через домен", ", ".join(krb_principals())[:300])
    if "on" in j:
        if j.get("on") and not KRB_KT.exists(): raise HTTPException(400, "Сначала загрузите keytab")
        with db() as c: c.execute("insert into settings(k, v) values('krb_on', ?) on conflict(k) do update set v=excluded.v", ("1" if j.get("on") else "0",))
        admin_log(me["username"], _ip(req), "вход через домен " + ("включён" if j.get("on") else "выключен"))
    if j.get("delete_keytab"):
        KRB_KT.unlink(missing_ok=True)
        with db() as c: c.execute("insert into settings(k, v) values('krb_on', '0') on conflict(k) do update set v=excluded.v")
        admin_log(me["username"], _ip(req), "keytab удалён, вход через домен выключен")
    return admin_krb_get(req)

@router.post("/admin/api/users/{name}/pin/reset")
def admin_pin_reset(name: str, req: Request):
    from rds.panel_auth import guard_admin_target
    admin_only(req); csrf(req); guard_admin_target(req, name); stepup(req, "сброс ПИН")
    with db() as c:
        if not c.execute("select 1 from users where username=?", (name,)).fetchone(): raise HTTPException(404)
        c.execute("update users set pin_hash='', pin_fails=0, pin_set_at=0 where username=?", (name,))
        c.execute("delete from pin_devices where username=?", (name,))
    admin_log(session_user(req)["username"], _ip(req), "сброс ПИН", name)
    return {"ok": True}

@router.post("/logout")
def logout(req: Request):
    u = session_user(req)
    if u and req.headers.get("x-rds") == "1": bump_sessions(u["username"])   # выход завершает сессии пользователя везде
    r = JSONResponse({"ok": True}); r.delete_cookie("rds_session"); return r


def _link():
    """Имена из модулей, которые загружаются позже этого (нужны только при вызове функций).
    Вызывается из main.py, когда загружены все модули: так нет круговых импортов."""
    global ad_domain
    from rds.ad_admin import ad_domain
