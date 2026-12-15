"""RDS-панель: Active Directory / FreeIPA по LDAP: поиск, вход, применение данных."""
import json
from rds.db import db
from rds.util import _jl, now
from rds.users import USER_RX, get_user


# kind: "ad" — Windows Active Directory, "freeipa" — FreeIPA (389 DS: uid, memberOf, nsAccountLock)
AD_KEYS = ("enabled", "kind", "url", "base_dn", "bind_user", "bind_pw", "admin_group", "group_prefix", "upn_suffix")
AD_DEFAULTS = {"enabled": "0", "kind": "ad", "url": "", "base_dn": "", "bind_user": "", "bind_pw": "", "admin_group": "RDS Admins", "group_prefix": "RDS ", "upn_suffix": ""}
KIND_NAME = {"ad": "AD", "freeipa": "FreeIPA"}

def bind_dn(cfg, user=None):
    """Логин сервисной учётки → то, чем делать bind. AD понимает user@домен и ДОМЕН\\user; FreeIPA — только DN."""
    u = (cfg["bind_user"] if user is None else user).strip()
    if cfg.get("kind") == "freeipa" and u and "=" not in u:
        u = f"uid={u.split('@')[0]},cn=users,cn=accounts,{cfg['base_dn']}"
    return u

def ad_cfg():
    with db() as c: v = {r[0][3:]: r[1] for r in c.execute("select k, v from settings where k like 'ad_%'")}
    return {k: v.get(k, AD_DEFAULTS[k]) for k in AD_KEYS}

def _ad_server(cfg):
    from ldap3 import Server, Tls
    import ssl
    url = cfg["url"].strip()
    tls = Tls(validate=ssl.CERT_NONE) if url.lower().startswith("ldaps://") else None
    return Server(url, connect_timeout=5, tls=tls, get_info=None)

def _ad_service(cfg):
    from ldap3 import Connection
    u = bind_dn(cfg)
    c = (Connection(_ad_server(cfg), user=u, password=cfg["bind_pw"], receive_timeout=8, raise_exceptions=False) if u
         else Connection(_ad_server(cfg), receive_timeout=8, raise_exceptions=False))      # пусто — анонимно (FreeIPA разрешает поиск)
    if not c.bind():
        msg = str(c.result.get("message", ""))
        codes = {"52e": "неверный логин или пароль", "525": "такой учётки нет", "530": "вход в это время запрещён", "531": "вход с этого компьютера запрещён",
                 "532": "срок пароля истёк", "533": "учётка отключена", "701": "срок учётки истёк", "773": "нужно сменить пароль", "775": "учётка заблокирована"}
        code = next((v for k, v in codes.items() if f"data {k}" in msg), None)
        raise RuntimeError("учётка " + (u or "(анонимно)") + " не вошла: " + (code or (str(c.result.get("description")) + " " + msg[:120])))
    return c

def ad_lookup(cfg, login):
    """Найти пользователя (AD: sAMAccountName; FreeIPA: uid; можно user@домен и ДОМЕН\\user)
    → (dn, логин, отображаемое имя, [группы с учётом вложенности], отключён?)."""
    from ldap3.utils.conv import escape_filter_chars as esc
    sam = login.split("\\")[-1].split("@")[0].strip()
    if not sam: return None
    svc = _ad_service(cfg)
    try:
        if cfg.get("kind") == "freeipa":
            # только cn=users,cn=accounts: в cn=compat FreeIPA дублирует тех же пользователей
            svc.search(f"cn=users,cn=accounts,{cfg['base_dn']}", f"(&(objectClass=posixAccount)(uid={esc(sam)}))",
                       attributes=["uid", "displayName", "cn", "memberOf", "nsAccountLock"], size_limit=2)
            if len(svc.entries) != 1: return None
            e = svc.entries[0]; dn = e.entry_dn
            disabled = str(e.nsAccountLock.value if "nsAccountLock" in e else "").upper() == "TRUE"
            groups = sorted({g.split(",")[0].split("=", 1)[1] for g in (e.memberOf.values if "memberOf" in e else [])
                             if ",cn=groups,cn=accounts," in g.lower()})
            name = str(e.uid.value); disp = str(e.displayName.value if "displayName" in e and e.displayName.value else (e.cn.value if "cn" in e else ""))
            return dn, name, disp, groups, disabled
        svc.search(cfg["base_dn"], f"(&(objectCategory=person)(objectClass=user)(sAMAccountName={esc(sam)}))",
                   attributes=["distinguishedName", "displayName", "sAMAccountName", "userAccountControl"], size_limit=2)
        if len(svc.entries) != 1: return None
        e = svc.entries[0]; dn = str(e.distinguishedName)
        disabled = bool(int(str(e.userAccountControl or 0) or 0) & 2)
        svc.search(cfg["base_dn"], f"(&(objectClass=group)(member:1.2.840.113556.1.4.1941:={esc(dn)}))", attributes=["cn"], size_limit=500)
        groups = sorted(str(g.cn) for g in svc.entries)
        return dn, str(e.sAMAccountName), str(e.displayName or "") if e.displayName else "", groups, disabled
    finally:
        svc.unbind()

def ad_map(cfg, groups):
    """Группы AD → (админ?, группы панели). «RDS Office» при префиксе «RDS » → «Office»."""
    adm = cfg["admin_group"].strip().lower(); pre = cfg["group_prefix"]
    is_admin = bool(adm) and any(g.lower() == adm for g in groups)
    mapped = [g[len(pre):].strip() for g in groups if pre and g.lower().startswith(pre.lower()) and g.lower() != adm]
    return is_admin, [g for g in mapped if g and GROUP_RX.match(g)]

def ad_login(login, pw):
    from ldap3 import Connection
    cfg = ad_cfg()
    found = ad_lookup(cfg, login)
    if not found: return None
    dn, sam, disp, groups, disabled = found
    if disabled: return None
    uc = Connection(_ad_server(cfg), user=dn, password=pw, receive_timeout=8, raise_exceptions=False)
    ok = uc.bind(); uc.unbind()
    if not ok: return None
    return ad_apply(cfg, found)

def ad_apply(cfg, found):
    """Учётка AD подтверждена (пароль или Kerberos-билет): группы → права панели, запись пользователя. → user / "PENDING" / None."""
    dn, sam, disp, groups, disabled = found
    if disabled: return None
    is_admin, mapped = ad_map(cfg, groups)
    # сопоставления «группа AD → группы ПК + шаблон» (таблица в админке), без учёта регистра
    lg = {g.lower() for g in groups}; ad_roles = []
    with db() as c:
        for m in c.execute("select * from ad_maps"):
            if (m["ad_group"] or "").lower() in lg:
                mapped += [g for g in _jl(m["panel_groups"]) if GROUP_RX.match(g)]
                if m["role"] == "admin": is_admin = True
                elif m["role"]: ad_roles.append(m["role"])
    mapped = sorted(set(mapped), key=str.lower); ad_roles = sorted(set(ad_roles))
    name = sam.lower()
    if not USER_RX.match(name): return None
    with db() as c:
        ex = c.execute("select * from users where username=?", (name,)).fetchone()
        if ex and (ex["source"] or "local") != "ad": return None
        manual = bool(ex and ex["ad_manual"])
        if not is_admin and not mapped and not ad_roles and not manual:
            if setting("ad_approval", "0") == "1":
                c.execute("insert into ad_pending(username, display_name, ad_groups, ip, ts) values(?,?,?,?,?) on conflict(username) do update set "
                          "display_name=excluded.display_name, ad_groups=excluded.ad_groups, ts=excluded.ts, attempts=ad_pending.attempts+1",
                          (name, disp or sam, json.dumps(groups, ensure_ascii=False), "", now()))
                print(f"[ad] {sam}: учётка подтверждена, групп RDS нет — ждёт одобрения администратора", flush=True); return "PENDING"
            print(f"[ad] {sam}: учётка подтверждена, но нет групп RDS — вход запрещён", flush=True); return None
        adm = int(is_admin or bool(ex and ex["role"] == "admin"))
        if ex and manual: adm = int(is_admin or bool(ex["is_admin"]))
        if ex: c.execute("update users set display_name=?, is_admin=?, ad_roles=? where username=?", (disp or sam, adm, json.dumps(ad_roles), name))
        else: c.execute("insert into users(username, display_name, pw_hash, is_admin, group_name, note, created_at, source, ad_roles) values(?,?,?,?,'',?,?, 'ad', ?)",
                        (name, disp or sam, "", adm, "", now(), json.dumps(ad_roles)))
        if manual: mapped = sorted(set(mapped) | set(_jl(ex["manual_groups"])), key=str.lower)
        set_user_groups(c, name, mapped)   # группы AD-пользователя: из AD (+ заданные администратором при одобрении)
    print(f"[ad] вход {name}: админ={is_admin} группы={mapped}", flush=True)
    from rds.avatar import sync_ad_photo
    sync_ad_photo(cfg, dn, name)   # 1.0.17: фото из домена → аватарка
    return get_user(name)


def _link():
    """Имена из модулей, которые загружаются позже этого (нужны только при вызове функций).
    Вызывается из main.py, когда загружены все модули: так нет круговых импортов."""
    global GROUP_RX, set_user_groups, setting
    from rds.settings import setting
    from rds.groups import GROUP_RX, set_user_groups
