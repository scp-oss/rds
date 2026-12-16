# RDS-панель: вход со страницы для клиентов (rd01) без раскрытия адреса админки (1.0.17).
# Логин/пароль (и код 2FA) проверяются на rd01; адрес админки отдаётся только после успешного входа —
# вместе с одноразовым ключом передачи (60 с). Админка обменивает ключ на свою cookie сессии.
import hashlib
import os
import secrets
import time
from fastapi import HTTPException
from fastapi import Request
from fastapi.responses import HTMLResponse
from fastapi.responses import JSONResponse
from fastapi import APIRouter
from rds.config import ADMIN_HOST
from rds.db import db
from rds.util import body_json, now
from rds.security import (ACCT_LIMIT, acct_fail_clear, acct_fail_count, _ip, admin_log, csrf, elev_ttl, fail_add, fail_clear, fail_count, is_admin_host, is_client_host,
                          make_cookie, resync_msg, sess_ttl, totp_verify)
from rds.users import check_login, get_user
from rds.invite import req_ip

router = APIRouter()
ADMIN_URL = (os.environ.get("ADMIN_URL") or f"https://{ADMIN_HOST}").rstrip("/")
TTL = 60
_sha = lambda t: hashlib.sha256(t.encode()).hexdigest()

@router.post("/api/portal/login")
async def portal_login(req: Request):
    if not is_client_host(req): raise HTTPException(404)
    if req.headers.get("x-rds") != "1": raise HTTPException(403)
    ip = req_ip(req)
    if fail_count(ip) >= 8: raise HTTPException(429, "Слишком много попыток, подождите 15 минут")
    j = await body_json(req)
    if acct_fail_count(j.get("user")) >= ACCT_LIMIT: raise HTTPException(429, "Слишком много неудачных попыток для этой учётной записи — подождите 15 минут")
    u = check_login(j.get("user"), j.get("password"))
    if u == "PENDING": raise HTTPException(403, "Пароль верный, но доступ ещё не одобрен администратором")
    if u is None:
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
    tok = secrets.token_urlsafe(32)
    with db() as c:
        c.execute("delete from sso_handoff where exp < ?", (now(),))
        c.execute("insert into sso_handoff(sha, username, exp, ip) values(?,?,?,?)", (_sha(tok), u["username"], now() + TTL, ip))
    admin_log(u["username"], ip, "вход со страницы клиентов" + (" (2FA)" if u["totp_on"] else ""))
    return {"ok": True, "go": f"{ADMIN_URL}/sso#{tok}"}

_SSO_PAGE = """<!doctype html><html lang="ru"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Вход…</title><style>body{font:15px system-ui,sans-serif;display:flex;align-items:center;justify-content:center;height:100vh;margin:0;background:#0b1020;color:#eef2fc}a{color:#8ebbff}</style></head>
<body><p id="m">Вход…</p><script>
(async()=>{const t=location.hash.slice(1);history.replaceState(null,'','/sso');
 if(!t){location.replace('/');return}
 const r=await fetch('/sso',{method:'POST',headers:{'X-RDS':'1','Content-Type':'application/json'},body:JSON.stringify({t})});
 if(r.ok){location.replace('/');return}
 document.getElementById('m').innerHTML='Ссылка входа устарела или уже использована. <a href="/">Войти заново</a>'})()
</script></body></html>"""

@router.get("/sso")
def sso_page(req: Request):
    if not is_admin_host(req): raise HTTPException(404)
    return HTMLResponse(_SSO_PAGE)

@router.post("/sso")
async def sso_redeem(req: Request):
    if not is_admin_host(req): raise HTTPException(404)
    csrf(req); j = await body_json(req); t = str(j.get("t") or "")
    if not t or len(t) > 100: raise HTTPException(403)
    with db() as c:
        r = c.execute("select username, exp, ip from sso_handoff where sha=?", (_sha(t),)).fetchone()
        if r: c.execute("delete from sso_handoff where sha=?", (_sha(t),))
    if not r or int(r["exp"]) < now(): raise HTTPException(403, "Ссылка входа устарела")
    u = get_user(r["username"])
    if not u: raise HTTPException(403)
    with db() as c: c.execute("update users set last_login=? where username=?", (now(), u["username"]))
    admin_log(u["username"], _ip(req), "вход в панель по ключу со страницы клиентов", f"с {r['ip']}")
    resp = JSONResponse({"ok": True})
    resp.set_cookie("rds_session", make_cookie(u["username"]), max_age=sess_ttl(), httponly=True, secure=True, samesite="strict")
    return resp
