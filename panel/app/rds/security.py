"""RDS-панель: Redis, сессии и cookie, журнал действий, TOTP, CSRF, приложение FastAPI и заголовки безопасности."""
import base64
import hashlib
import hmac
import os
import re
import time
from fastapi import FastAPI
from fastapi import HTTPException
from fastapi import Request
from rds.config import ADMIN_HOST, CLIENT_HOST, E, ONLINE_SEC, SECRET
from rds.db import db
from rds.util import clip, now


FAILS = {}
# Без Redis (или если он недоступен) всё работает по-старому: счётчики в памяти, «в сети» по last_seen в БД.
REDIS_URL = E("REDIS_URL", "")
_R = {"c": None, "down_until": 0}

def rds():
    if not REDIS_URL or time.time() < _R["down_until"]: return None
    if _R["c"] is None:
        import redis
        _R["c"] = redis.Redis.from_url(REDIS_URL, socket_timeout=2, socket_connect_timeout=2, decode_responses=True)
    return _R["c"]

def _rcall(fn, default=None):
    r = rds()
    if r is None: return default
    try: return fn(r)
    except Exception as e:
        print("[redis] недоступен:", type(e).__name__, str(e)[:120], flush=True); _R["down_until"] = time.time() + 30; return default

def fail_count(ip):
    v = _rcall(lambda r: r.get("rds:fail:" + ip))
    if v is not None or rds(): return int(v or 0)
    return len([t for t in FAILS.get(ip, []) if t > now() - 900])

FAIL_USERS = {}
def fail_add(ip, user=""):
    """Неудачная попытка с адреса ip (user — какой логин вводили: виден администратору в «Блокировках входа»)."""
    user = str(user or "")[:64]
    if _rcall(lambda r: r.pipeline().incr("rds:fail:" + ip).expire("rds:fail:" + ip, 900).execute(), False) is False:
        FAILS[ip] = [t for t in FAILS.get(ip, []) if t > now() - 900] + [now()]
    if user:
        if _rcall(lambda r: r.setex("rds:failu:" + ip, 900, user), False) is False: FAIL_USERS[ip] = user
        acct_fail_add(user)

# 1.0.18: перебор пароля одной учётки с разных адресов — отдельный счётчик по логину (порог выше, чтобы чужие
# попытки не так легко блокировали настоящего владельца)
ACCT_LIMIT = 20
def _acct(user): return "rds:failacct:" + str(user or "").strip().lower()[:64]
def acct_fail_count(user):
    if not str(user or "").strip(): return 0
    v = _rcall(lambda r: r.get(_acct(user)))
    if v is not None or rds(): return int(v or 0)
    return len([t for t in FAILS.get(_acct(user), []) if t > now() - 900])
def acct_fail_add(user):
    if not str(user or "").strip(): return
    k = _acct(user)
    if _rcall(lambda r: r.pipeline().incr(k).expire(k, 900).execute(), False) is False:
        FAILS[k] = [t for t in FAILS.get(k, []) if t > now() - 900] + [now()]
def acct_fail_clear(user):
    k = _acct(user); _rcall(lambda r: r.delete(k)); FAILS.pop(k, None)

# 1.0.18: заголовок CF-Connecting-IP подделывается, если до панели можно дойти мимо Cloudflare. Ему верим только при TRUST_CF_IP=1
# (страница клиентов за Cloudflare и прямой доступ к origin закрыт); иначе адрес — от своего прокси (X-Forwarded-For → req.client.host).
def cf_ip(req):
    import os
    return req.headers.get("cf-connecting-ip") or "" if os.environ.get("TRUST_CF_IP", "0") == "1" else ""

def fail_clear(ip):
    _rcall(lambda r: r.delete("rds:fail:" + ip, "rds:failu:" + ip)); FAILS.pop(ip, None); FAIL_USERS.pop(ip, None)

FAIL_LIMIT = 8   # входы, 2FA, Kerberos; приглашения (ключ inv:<ip>) — 20
def fail_list():
    """Адреса с неудачными попытками за 15 минут: [{key, ip, kind, count, limit, blocked, ttl, user}]."""
    out = {}
    def scan(r):
        for k in r.scan_iter("rds:fail:*", count=500):
            key = k[9:]; p = r.pipeline(); p.get(k); p.ttl(k); p.get("rds:failu:" + key); v, ttl, u = p.execute()
            if v: out[key] = (int(v), max(int(ttl or 0), 0), u or "")
        return True
    if not _rcall(scan, False):
        for key, ts in FAILS.items():
            ts = [t for t in ts if t > now() - 900]
            if ts: out[key] = (len(ts), max(900 - (now() - max(ts)), 0), FAIL_USERS.get(key, ""))
    res = []
    for key, (n, ttl, u) in out.items():
        inv = key.startswith("inv:"); lim = 20 if inv else FAIL_LIMIT
        res.append({"key": key, "ip": key[4:] if inv else key, "kind": "приглашение" if inv else "вход", "count": n, "limit": lim,
                    "blocked": n >= lim, "ttl": ttl, "user": u})
    res.sort(key=lambda x: (not x["blocked"], -x["count"]))
    return res

def mark_seen(i):
    """Отметка «в сети». Возвращает True, если пора записать last_seen в БД (не чаще раза в 20 с на устройство)."""
    res = _rcall(lambda r: r.pipeline().setex("rds:seen:" + i, ONLINE_SEC, now()).set("rds:lsw:" + i, 1, nx=True, ex=20).execute())
    return True if res is None else bool(res[1])

def seen_map(ids):
    """{id: время последней отметки} из Redis (пусто без Redis)."""
    ids = list(ids)
    if not ids: return {}
    vals = _rcall(lambda r: r.mget(["rds:seen:" + i for i in ids]), None) or []
    return {i: int(v) for i, v in zip(ids, vals) if v}
def sign(v): return hmac.new(SECRET, v.encode(), hashlib.sha256).hexdigest()
SESSION_TTL = 12 * 3600   # по умолчанию; действующее — sess_ttl() (Настройки → Таймауты и сроки)
# ключ: (по умолчанию, мин, макс, единица в секундах, текст ошибки)
TIME_KEYS = {"session_ttl_h": (12, 1, 168, 3600, "Длительность входа: от 1 до 168 часов"),
             "elev_ttl_min": (15, 1, 120, 60, "Подтверждение 2FA действует: от 1 до 120 минут"),
             "pin_dev_days": (180, 1, 365, 86400, "Вход по ПИН помнится: от 1 до 365 дней")}
def time_cfg(k):
    d, lo, hi, _, _ = TIME_KEYS[k]
    try: return max(lo, min(hi, int(setting(k, str(d)))))
    except ValueError: return d
def sess_ttl(): return time_cfg("session_ttl_h") * 3600
def elev_ttl(): return time_cfg("elev_ttl_min") * 60
def dev_ttl(): return time_cfg("pin_dev_days") * 86400
def make_cookie(user):
    u = get_user(user); ver = int((u["sess_ver"] if u else 0) or 0)
    v = f"{user}|{now() + sess_ttl()}|{ver}"; return v + "|" + sign("s2|" + v)
API_TOKEN_PREFIX = "rdsapi_"

def _bearer(req):
    a = req.headers.get("authorization") or ""
    t = a[7:].strip() if a[:7].lower() == "bearer " else ""
    return t if t.startswith(API_TOKEN_PREFIX) else ""

# токен с правом «bind» (кроме чтения) может только открыть окно привязки агента у НЕ привязанного ПК
BIND_PATH = re.compile(r"^/admin/api/devices/[^/]+/agent-bind$")

def api_token_user(req, tok):
    """Вход по API-токену: от имени создавшего администратора; scope read — только GET/HEAD; write_bind — запись и привязка агентов; истёкший — нет."""
    h = hashlib.sha256(tok.encode()).hexdigest()
    with db() as c: t = c.execute("select * from api_tokens where token_sha=?", (h,)).fetchone()
    if not t or (int(t["expires_at"] or 0) and int(t["expires_at"]) < now()): return None
    if t["scope"] not in ("write", "write_bind") and req.method not in ("GET", "HEAD"):
        if not (t["scope"] == "bind" and req.method == "POST" and BIND_PATH.match(req.url.path)):
            raise HTTPException(403, "API-токен только для привязки агентов" if t["scope"] == "bind" else "API-токен только для чтения")
    u = get_user(t["username"])
    if not u: return None
    if not u["is_admin"]:   # 1.0.13: токены обычных пользователей — пока у них есть право «API-токены»
        from rds.panel_auth import perms
        if not perms(u).get("api"): return None
    req.state.api_token = {"id": t["id"], "scope": t["scope"], "prefix": t["prefix"],
                           "no2fa": bool(int(t["no2fa"] or 0)) and t["scope"] in ("write", "write_bind")}
    if now() - int(t["last_used"] or 0) > 60:
        with db() as c: c.execute("update api_tokens set last_used=?, last_ip=? where id=?", (now(), _ip(req), t["id"]))
    return u

def via_token(req): return getattr(req.state, "api_token", None)

def session_user(req):
    tok = _bearer(req)
    if tok: return api_token_user(req, tok)   # с токеном cookie не используется
    c = req.cookies.get("rds_session", "")
    try:
        u, exp, ver, s = c.rsplit("|", 3)
        if not (hmac.compare_digest(s, sign(f"s2|{u}|{exp}|{ver}")) and int(exp) > now()): return None
    except ValueError:
        return None
    r = get_user(u)
    if not r or int(r["sess_ver"] or 0) != int(ver): return None   # выход / смена пароля / 2FA завершают все сессии
    return r

def bump_sessions(username):
    with db() as c: c.execute("update users set sess_ver=coalesce(sess_ver,0)+1 where username=?", (username,))

ELEV_TTL = 15 * 60
def admin_log(username, ip, action, target="", ok=1):
    try:
        with db() as c:
            c.execute("insert into admin_log(ts, username, ip, action, target, ok) values(?,?,?,?,?,?)", (now(), username, clip(ip, 60), clip(action, 80), clip(target, 300), int(ok)))
            c.execute("delete from admin_log where ts < ?", (now() - 365 * 86400,))
    except Exception as e:
        print("[adminlog]", e, flush=True)

def _ip(req): return req.client.host if req.client else ""

# 1.0.34.2: что токен с галочкой «без кода 2FA» может делать сам: задания, каталог ПО, плагины, обновление клиента, питание.
# Всё остальное (пользователи, права, настройки, AD, ключи агентов, токены, копии, любые удаления) по токену закрыто всегда.
TOKEN_NO2FA = frozenset(("задание ПО", "каталог ПО: изменение", "каталог ПО: файл установщика", "загрузка плагина", "включение плагина",
                         "обновление RustDesk на ПК", "обновление RustDesk на ПК (несколько)", "выключение/перезагрузка ПК"))

def stepup(req, action):
    """Опасное действие (задания ПО, питание, пользователи, права, настройки, AD, ключи агентов, установщик со входом).
    У администратора с 2FA — нужен код не старше ELEV_TTL (после входа с кодом окно уже открыто);
    при настройке admin_2fa_required — администратор без 2FA такие действия выполнить не может. Всё пишется в журнал."""
    u = session_user(req)
    target = req.url.path
    if via_token(req):
        if via_token(req).get("no2fa") and u["is_admin"] and action in TOKEN_NO2FA:
            admin_log(u["username"], _ip(req), action + " (API-токен " + via_token(req)["prefix"] + "…, без кода 2FA)", target, 1); return
        admin_log(u["username"], _ip(req), action + " (API-токен " + via_token(req)["prefix"] + "…)", target, 0)
        raise HTTPException(403, "Это действие требует подтверждения кодом 2FA и по API-токену недоступно")
    if u["totp_on"]:
        if int(u["elev_until"] or 0) < now():
            admin_log(u["username"], _ip(req), action, target, 0)
            raise HTTPException(403, {"need_elev": True, "msg": "Подтвердите действие кодом из приложения-аутентификатора"})
    elif setting("admin_2fa_required", "0") == "1":
        admin_log(u["username"], _ip(req), action, target, 0)
        raise HTTPException(403, "Для этого действия включите двухфакторную защиту (☰ → Двухфакторная защита)")
    admin_log(u["username"], _ip(req), action, target, 1)

def totp_new_secret(): return base64.b32encode(os.urandom(20)).decode().rstrip("=")
def _totp_at(secret, step):
    k = base64.b32decode(secret + "=" * (-len(secret) % 8))
    h = hmac.new(k, step.to_bytes(8, "big"), hashlib.sha1).digest(); o = h[-1] & 15
    return f"{(int.from_bytes(h[o:o + 4], 'big') & 0x7fffffff) % 1000000:06d}"
TOTP_RESYNC = 10   # ±10 шагов = ±5 мин: дальше — только через пару кодов подряд (RFC 6238, п. 6)

def totp_verify(u, code, wide=False):
    """Проверка кода с учётом ухода часов (сервер без интернета/NTP). Возвращает (шаг, None) — код принят;
    (0, сек) — код верен, но часы разошлись на «сек»: нужен СЛЕДУЮЩИЙ код с тем же смещением; (0, None) — неверно.
    Обычное окно — ±1 шаг вокруг запомненного смещения; оно же подстраивается при каждом входе.
    wide=True (включение 2FA со свежим секретом) — сразу ±5 мин."""
    sec = u["totp_secret"]; last = int(u["totp_last"] or 0); drift = int(u["totp_drift"] or 0)
    code = re.sub(r"\D", "", str(code or ""))
    if len(code) != 6 or not sec: return 0, None
    t = now() // 30
    def find(offs):
        for off in sorted(offs, key=lambda o: abs(o - drift)):
            st = t + off
            if st > last and hmac.compare_digest(_totp_at(sec, st), code): return off
        return None
    def accept(off):
        with db() as c: c.execute("update users set totp_last=?, totp_drift=?, totp_resync='' where username=?", (t + off, off, u["username"]))
        return t + off, None
    off = find(range(drift - 1, drift + 2))
    if off is None and wide: off = find(range(-TOTP_RESYNC, TOTP_RESYNC + 1))
    if off is not None: return accept(off)
    off = find(range(drift - TOTP_RESYNC, drift + TOTP_RESYNC + 1))   # скачок относительно запомненного смещения
    if off is None: return 0, None
    try: poff, pst = (int(x) for x in str(u["totp_resync"] or "").split(":"))
    except ValueError: poff, pst = None, 0
    if poff == off and 0 < t + off - pst <= 4: return accept(off)          # второй код подряд с тем же смещением
    with db() as c: c.execute("update users set totp_resync=? where username=?", (f"{off}:{t + off}", u["username"]))
    return 0, off * 30

def resync_msg(sec):
    return (f"Часы сервера и телефона расходятся примерно на {abs(sec)} с. Дождитесь СЛЕДУЮЩЕГО кода в приложении и введите его — "
            "панель подстроится. Лучше настроить на сервере точное время (NTP).")

def totp_check(secret, code, last_step=0):
    """Шаг (>0), если код верен (окно ±1 шаг) и не использовался раньше; иначе 0."""
    code = re.sub(r"\D", "", str(code or ""))
    if len(code) != 6 or not secret: return 0
    t = now() // 30
    for st in (t, t - 1, t + 1):
        if st > int(last_step or 0) and hmac.compare_digest(_totp_at(secret, st), code): return st
    return 0
def authed(req): return session_user(req) is not None

app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)

def host(req): return (req.headers.get("host") or "").split(":")[0].lower()
def is_admin_host(req): return host(req) in (ADMIN_HOST, "127.0.0.1", "localhost")
def is_client_host(req): return host(req) in (CLIENT_HOST, "127.0.0.1", "localhost")

@app.middleware("http")
async def security_headers(req: Request, call_next):
    r = await call_next(req)
    r.headers["X-Content-Type-Options"] = "nosniff"
    r.headers["Referrer-Policy"] = "no-referrer"
    r.headers["Strict-Transport-Security"] = "max-age=31536000"
    if is_admin_host(req):
        r.headers["X-Frame-Options"] = "DENY"; r.headers["Cache-Control"] = "no-store"
        # даже при XSS страница не отправит данные на чужой адрес и не подгрузит чужой скрипт
        r.headers["Content-Security-Policy"] = ("default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; "
                                                "img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'; object-src 'none'")
        r.headers["Cross-Origin-Opener-Policy"] = "same-origin"
        r.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=(), usb=()"
    return r

def csrf(req):
    if _bearer(req):   # Bearer-токен браузер сам не подставляет — CSRF неприменим; сам токен проверяется здесь
        if session_user(req): return
        raise HTTPException(401)
    if req.headers.get("x-rds") != "1": raise HTTPException(403)


def _link():
    """Имена из модулей, которые загружаются позже этого (нужны только при вызове функций).
    Вызывается из main.py, когда загружены все модули: так нет круговых импортов."""
    global get_user, setting
    from rds.users import get_user
    from rds.settings import setting
