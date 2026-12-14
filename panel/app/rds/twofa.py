"""RDS-панель: двухфакторная защита своего входа и подтверждение действий."""
import time
from fastapi import HTTPException
from fastapi import Request
from fastapi.responses import JSONResponse
from fastapi import APIRouter
from rds.config import ADMIN_HOST
from rds.db import db
from rds.util import body_json, now
from rds.security import _ip, admin_log, bump_sessions, csrf, elev_ttl, fail_add, fail_count, make_cookie, resync_msg, sess_ttl, stepup, totp_new_secret, totp_verify
from rds.users import get_user
from rds.panel_auth import admin_only, panel_user

router = APIRouter()


@router.get("/admin/api/me/2fa")
def me_2fa(req: Request):
    u = panel_user(req); return {"on": bool(u["totp_on"])}

@router.post("/admin/api/me/2fa/setup")
def me_2fa_setup(req: Request):
    u = panel_user(req); csrf(req)
    if u["totp_on"]: raise HTTPException(400, "2FA уже включена")
    sec = totp_new_secret()
    with db() as c: c.execute("update users set totp_secret=?, totp_on=0 where username=?", (sec, u["username"]))
    from urllib.parse import quote
    label = quote(f"RDS ({ADMIN_HOST}):{u['username']}")
    uri = f"otpauth://totp/{label}?secret={sec}&issuer={quote('RDS ' + ADMIN_HOST)}&digits=6&period=30"
    svg = ""
    try:
        import io, segno
        b = io.BytesIO(); segno.make(uri, error="m").save(b, kind="svg", scale=5, border=2, dark="#000", light="#fff"); svg = b.getvalue().decode()
    except Exception as e:
        print("[2fa] QR:", e, flush=True)
    return {"secret": sec, "uri": uri, "qr_svg": svg}

@router.post("/admin/api/me/2fa/enable")
async def me_2fa_enable(req: Request):
    u = panel_user(req); csrf(req); j = await body_json(req)
    with db() as c: c.execute("update users set totp_drift=0, totp_resync='' where username=?", (u["username"],))
    u = get_user(u["username"])
    st, _ = totp_verify(u, j.get("code"), wide=True)
    if not st: raise HTTPException(400, "Неверный код — проверьте время на телефоне и введите новый код")
    with db() as c: c.execute("update users set totp_on=1 where username=?", (u["username"],))
    bump_sessions(u["username"])
    r = JSONResponse({"ok": True})
    r.set_cookie("rds_session", make_cookie(u["username"]), max_age=sess_ttl(), httponly=True, secure=True, samesite="strict")
    print(f"[2fa] {u['username']}: включена", flush=True); return r

@router.post("/admin/api/me/2fa/disable")
async def me_2fa_disable(req: Request):
    u = panel_user(req); csrf(req); j = await body_json(req)
    if not u["totp_on"]: return {"ok": True}
    st, rs = totp_verify(u, j.get("code"))
    if rs is not None: raise HTTPException(409, resync_msg(rs))
    if not st: raise HTTPException(400, "Неверный код")
    with db() as c: c.execute("update users set totp_on=0, totp_secret='', totp_drift=0, totp_resync='' where username=?", (u["username"],))
    bump_sessions(u["username"])
    r = JSONResponse({"ok": True})
    r.set_cookie("rds_session", make_cookie(u["username"]), max_age=sess_ttl(), httponly=True, secure=True, samesite="strict")
    print(f"[2fa] {u['username']}: выключена", flush=True); return r

@router.get("/admin/api/me/elev")
def me_elev(req: Request):
    u = panel_user(req)
    return {"totp": bool(u["totp_on"]), "elevated": (not u["totp_on"]) or int(u["elev_until"] or 0) >= now()}

@router.post("/admin/api/me/elevate")
async def me_elevate(req: Request):
    """Код 2FA → на ELEV_TTL можно выполнять опасные действия без повторного ввода."""
    u = panel_user(req); csrf(req); j = await body_json(req); ip = _ip(req)
    if not u["totp_on"]: return {"ok": True}
    if fail_count(ip) >= 8: raise HTTPException(429, "Слишком много попыток, подождите 15 минут")
    st, rs = totp_verify(u, j.get("code"))
    if rs is not None: raise HTTPException(409, resync_msg(rs))
    if not st:
        fail_add(ip, u["username"]); time.sleep(1); admin_log(u["username"], ip, "подтверждение кодом", "", 0); raise HTTPException(400, "Неверный код")
    with db() as c: c.execute("update users set elev_until=? where username=?", (now() + elev_ttl(), u["username"]))
    admin_log(u["username"], ip, "подтверждение кодом"); return {"ok": True, "until": now() + elev_ttl()}

@router.post("/admin/api/users/{name}/2fa-reset")
def user_2fa_reset(name: str, req: Request):
    """Потерян телефон: администратор выключает 2FA пользователю и завершает его сессии."""
    from rds.panel_auth import guard_admin_target
    admin_only(req); csrf(req); guard_admin_target(req, name); stepup(req, "сброс 2FA пользователя")
    with db() as c: n = c.execute("update users set totp_on=0, totp_secret='' where username=?", (name,)).rowcount
    if not n: raise HTTPException(404)
    bump_sessions(name); print(f"[2fa] {name}: сброшена администратором", flush=True); return {"ok": True}

