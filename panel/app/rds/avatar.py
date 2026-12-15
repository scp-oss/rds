# RDS-панель: аватарки пользователей панели (1.0.17).
# Свои — загружает сам пользователь («👤 имя» в шапке); у пользователей домена фото берётся из AD (thumbnailPhoto)
# или FreeIPA (jpegPhoto) при каждом входе и заменяет загруженное, если в домене оно есть.
import base64
from fastapi import HTTPException
from fastapi import Request
from fastapi import Response
from fastapi import APIRouter
from rds.db import db
from rds.util import body_json, now
from rds.security import admin_log, csrf, _ip
from rds.users import get_user
from rds.panel_auth import admin_only, guard_admin_target, panel_user

router = APIRouter()
MAX = 300 * 1024

def sniff(b):
    if b[:3] == b"\xff\xd8\xff": return "image/jpeg"
    if b[:8] == b"\x89PNG\r\n\x1a\n": return "image/png"
    if b[:4] == b"RIFF" and b[8:12] == b"WEBP": return "image/webp"
    return ""

def set_avatar(username, data, src):
    """data — байты картинки (jpeg/png/webp) или b"" — убрать. → True, если сохранено."""
    t = sniff(data) if data else ""
    if data and (not t or len(data) > MAX): return False
    with db() as c:
        c.execute("update users set avatar=?, avatar_type=?, avatar_src=?, avatar_at=? where username=?",
                  (base64.b64encode(data).decode() if data else "", t, src if data else "", now() if data else 0, username))
    return True

def ad_photo(cfg, dn):
    """Фото из домена: AD — thumbnailPhoto, FreeIPA — jpegPhoto. Ошибки не мешают входу."""
    try:
        from ldap3 import BASE
        attr = "jpegPhoto" if cfg.get("kind") == "freeipa" else "thumbnailPhoto"
        svc = _ad_service(cfg)
        try:
            svc.search(dn, "(objectClass=*)", search_scope=BASE, attributes=[attr], size_limit=1)
            if not svc.entries or attr not in svc.entries[0]: return b""
            v = svc.entries[0][attr].value
            if isinstance(v, list): v = v[0] if v else b""
            return bytes(v or b"")
        finally:
            svc.unbind()
    except Exception as e:
        print("[avatar] фото из домена:", type(e).__name__, str(e)[:120], flush=True); return None

def sync_ad_photo(cfg, dn, username):
    p = ad_photo(cfg, dn)
    if p is None: return   # домен не ответил — оставить как есть
    u = get_user(username)
    if p and sniff(p) and len(p) <= MAX: set_avatar(username, p, "ad")
    elif u and (u["avatar_src"] or "") == "ad": set_avatar(username, b"", "")   # фото в домене убрали

@router.get("/admin/api/avatar/{name}")
def avatar_get(name: str, req: Request):
    panel_user(req)
    with db() as c: r = c.execute("select avatar, avatar_type from users where username=?", (name,)).fetchone()
    if not r or not r["avatar"]: raise HTTPException(404)
    return Response(base64.b64decode(r["avatar"]), media_type=r["avatar_type"] or "image/jpeg",
                    headers={"Content-Disposition": "inline"})

@router.post("/admin/api/me/avatar")
async def avatar_put(req: Request):
    u = panel_user(req); csrf(req); j = await body_json(req)
    s = str(j.get("data") or "")
    if "," in s: s = s.split(",", 1)[1]
    try: b = base64.b64decode(s, validate=True)
    except Exception: raise HTTPException(400, "Не картинка")
    if not b or not set_avatar(u["username"], b, "own"): raise HTTPException(400, "Нужна картинка JPEG, PNG или WebP до 300 КБ")
    admin_log(u["username"], _ip(req), "аватарка: загружена своя"); return {"ok": True, "avatar": now()}

@router.delete("/admin/api/me/avatar")
def avatar_del(req: Request):
    u = panel_user(req); csrf(req); set_avatar(u["username"], b"", "")
    admin_log(u["username"], _ip(req), "аватарка: убрана"); return {"ok": True}

@router.delete("/admin/api/users/{name}/avatar")
def avatar_del_user(name: str, req: Request):
    """Администратор убирает чужую аватарку (например, неподходящую). Фото из домена вернётся при следующем входе."""
    admin_only(req); csrf(req); guard_admin_target(req, name)
    if not get_user(name): raise HTTPException(404)
    set_avatar(name, b"", ""); admin_log(session_user(req)["username"], _ip(req), "аватарка пользователя убрана", name); return {"ok": True}

def _link():
    global _ad_service, session_user
    from rds.ad import _ad_service
    from rds.security import session_user
