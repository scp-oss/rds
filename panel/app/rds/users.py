"""RDS-панель: учётные записи панели: пароли, вход по паролю."""
import base64
import hashlib
import hmac
import os
import re
import time
from rds.config import ADMIN_PASSWORD, ADMIN_USER
from rds.db import db


def pw_hash(pw, salt=None):
    salt = salt or os.urandom(16)
    h = hashlib.scrypt(pw.encode(), salt=salt, n=2 ** 14, r=8, p=1, dklen=32)
    return "scrypt$" + base64.b64encode(salt).decode() + "$" + base64.b64encode(h).decode()

def pw_check(pw, stored):
    try:
        _, salt, h = (stored or "").split("$")
        return hmac.compare_digest(pw_hash(pw, base64.b64decode(salt)), stored)
    except ValueError:
        return False

PW_ALPHA = "abcdefghijkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789"   # без 0/O, 1/l/I
def gen_password(n=14):
    """Случайный пароль: строчные, заглавные и цифры (без похожих символов) — удобно продиктовать."""
    import secrets
    while True:
        p = "".join(secrets.choice(PW_ALPHA) for _ in range(n))
        if re.search(r"[a-z]", p) and re.search(r"[A-Z]", p) and re.search(r"[2-9]", p): return p

USER_RX = re.compile(r"^[A-Za-z0-9._@-]{2,40}$")
with db() as c:   # первый админ — из .env (ADMIN_USER / ADMIN_PASSWORD)
    if ADMIN_PASSWORD and not c.execute("select 1 from users").fetchone():
        c.execute("insert into users(username, display_name, pw_hash, is_admin, created_at) values(?,?,?,1,?)",
                  (ADMIN_USER, "Администратор", pw_hash(ADMIN_PASSWORD), int(time.time())))

def get_user(name):
    with db() as c: return c.execute("select * from users where username=?", (name,)).fetchone()

def check_login(name, pw):
    """Локальный пользователь → его пароль; иначе (или если это пользователь из AD) → Active Directory."""
    name = str(name or "").strip(); pw = str(pw or "")
    u = get_user(name)
    if u and (u["source"] or "local") != "ad":
        if pw_check(pw, u["pw_hash"]): return u
        return None                    # локальная учётка с таким логином — в AD не идём (нельзя «перехватить» логин)
    if ad_cfg().get("enabled") == "1" and pw:
        try:
            r = ad_login(name, pw)
            if r == "PENDING": return "PENDING"
            if r: return r
        except Exception as e:
            print("[ad] ошибка:", type(e).__name__, str(e)[:200], flush=True)
    pw_check("x", "scrypt$AAAAAAAAAAAAAAAAAAAAAA==$AAAA")   # выравниваем время ответа
    return None


def _link():
    """Имена из модулей, которые загружаются позже этого (нужны только при вызове функций).
    Вызывается из main.py, когда загружены все модули: так нет круговых импортов."""
    global ad_cfg, ad_login
    from rds.ad import ad_cfg, ad_login
