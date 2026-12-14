"""RDS-панель: админка: настройка AD, ввод в домен, сопоставление групп."""
import json
import re
import socket
import time
from fastapi import HTTPException
from fastapi import Request
from fastapi import APIRouter
from rds.db import db
from rds.util import _jl, body_json, clip, now
from rds.security import csrf, stepup
from rds.ad import AD_KEYS, KIND_NAME, _ad_server, _ad_service, ad_cfg, ad_lookup, ad_map, bind_dn
from rds.settings import setting
from rds.panel_auth import admin_only, roles_all
from rds.groups import clean_groups, set_user_groups

router = APIRouter()


@router.get("/admin/api/ad")
def admin_ad_get(req: Request):
    admin_only(req); cfg = ad_cfg()
    cfg["bind_pw"] = "••••••••" if cfg["bind_pw"] else ""
    with db() as c: cfg["users"] = c.execute("select count(*) from users where source='ad'").fetchone()[0]
    return cfg

@router.post("/admin/api/ad")
async def admin_ad_save(req: Request):
    admin_only(req); csrf(req); j = await body_json(req)
    from rds.panel_auth import need_master
    from rds.ad import ad_cfg
    if "admin_group" in j and clip(j["admin_group"], 300) != ad_cfg().get("admin_group", ""): need_master(req, "Менять группу администраторов AD")
    stepup(req, "настройки AD")
    with db() as c:
        for k in AD_KEYS:
            if k not in j: continue
            v = "1" if (k == "enabled" and j[k] in (True, "1", 1)) else ("0" if k == "enabled" else clip(j[k], 300))
            if k == "kind" and v not in KIND_NAME: v = "ad"
            if k == "bind_pw" and v == "••••••••": continue      # маска — пароль не меняли
            c.execute("insert into settings(k, v) values(?,?) on conflict(k) do update set v=excluded.v", ("ad_" + k, v))
    return {"ok": True}

@router.post("/admin/api/ad/test")
async def admin_ad_test(req: Request):
    """Проверка: подключение сервисной учёткой; если указан login — что панель знает о нём (группы, права);
    если ещё и password — проверка пароля. Ничего не сохраняет."""
    admin_only(req); csrf(req); j = await body_json(req)
    cfg = ad_cfg()
    for k in AD_KEYS:
        if k in j and k != "enabled" and not (k == "bind_pw" and j[k] == "••••••••"): cfg[k] = clip(j[k], 300)
    out = {"steps": []}
    try:
        svc = _ad_service(cfg); svc.unbind(); out["steps"].append("✓ подключение и вход сервисной учётки")
    except Exception as e:
        out["steps"].append("✗ " + (str(e) or type(e).__name__)[:300]); return out
    login = str(j.get("login") or "").strip()
    if login:
        try: f = ad_lookup(cfg, login)
        except Exception as e: out["steps"].append("✗ поиск: " + str(e)[:200]); return out
        if not f: out["steps"].append(f"✗ пользователь «{login}» не найден в {cfg['base_dn']}"); return out
        dn, sam, disp, groups, disabled = f
        adm, mapped = ad_map(cfg, groups)
        out["steps"].append(f"✓ найден: {sam} ({disp}){' — ОТКЛЮЧЁН' if disabled else ''}")
        out["steps"].append("группы AD: " + (", ".join(groups) or "нет"))
        out["steps"].append("в панели: " + ("администратор; " if adm else "") + ("группы " + ", ".join(mapped) if mapped else "без групп") +
                            ("" if adm or mapped else " — ВХОД БУДЕТ ЗАПРЕЩЁН (нет групп с префиксом «" + cfg["group_prefix"] + "»)"))
        if j.get("password"):
            from ldap3 import Connection
            uc = Connection(_ad_server(cfg), user=dn, password=str(j["password"]), receive_timeout=8, raise_exceptions=False)
            ok = uc.bind(); uc.unbind()
            out["steps"].append("✓ пароль верный" if ok else "✗ пароль неверный")
    return out

_ADST = {"at": 0, "ok": None, "err": ""}
def ad_domain(cfg):
    return ".".join(x.split("=", 1)[1] for x in cfg["base_dn"].split(",") if x.strip().upper().startswith("DC=")) if cfg["base_dn"] else ""

@router.get("/admin/api/ad/status")
def admin_ad_status(req: Request, fresh: int = 0):
    """Для кнопки в шапке: в домене ли панель, какой домен, отвечает ли контроллер (проверка не чаще раза в минуту)."""
    admin_only(req); cfg = ad_cfg()
    joined = cfg["enabled"] == "1" and bool(cfg["url"])
    if joined and (fresh or time.time() - _ADST["at"] > 60):
        _ADST["at"] = time.time()
        try: _ad_service(cfg).unbind(); _ADST.update(ok=True, err="")
        except Exception as e: _ADST.update(ok=False, err=(str(e) or type(e).__name__)[:200])
    with db() as c: n = c.execute("select count(*) from users where source='ad'").fetchone()[0]
    return {"joined": joined, "kind": cfg.get("kind") or "ad", "kind_name": KIND_NAME.get(cfg.get("kind") or "ad", "AD"), "domain": ad_domain(cfg).upper(), "url": cfg["url"], "bind_user": cfg["bind_user"],
            "admin_group": cfg["admin_group"], "group_prefix": cfg["group_prefix"], "ok": _ADST["ok"] if joined else None,
            "error": _ADST["err"] if joined else "", "users": n}

@router.post("/admin/api/ad/join")
async def admin_ad_join(req: Request):
    """«Ввести в AD»: домен + (необязательно) контроллер + учётка. Base DN из имени домена, контроллер — по DNS домена,
    проверка входа; по желанию создать в AD группу администраторов RDS. Сохраняет и включает вход через AD."""
    admin_only(req); csrf(req); stepup(req, "ввод в домен"); j = await body_json(req)
    from ldap3.utils.conv import escape_filter_chars as esc
    dom = str(j.get("domain") or "").strip().lower().strip(".")
    if not re.match(r"^[a-z0-9-]+(\.[a-z0-9-]+)+$", dom): raise HTTPException(400, "Домен в формате corp.example.local")
    user = str(j.get("user") or "").strip(); pw = str(j.get("password") or "")
    if not user or not pw: raise HTTPException(400, "Нужны учётка и пароль домена (FreeIPA анонимно не показывает группы пользователей)")
    kind = "freeipa" if str(j.get("kind") or "") == "freeipa" else "ad"
    base = ",".join(("dc=" if kind == "freeipa" else "DC=") + x for x in dom.split("."))
    if kind == "ad" and "@" not in user and "\\" not in user: user = f"{user}@{dom}"
    srv = str(j.get("server") or "").strip()
    if srv:
        url = srv if "://" in srv else f"ldap://{srv}" + ("" if ":" in srv else ":389")
    else:
        try: socket.gethostbyname(dom)
        except OSError: raise HTTPException(400, f"Имя {dom} не находится в DNS этого сервера — укажите адрес контроллера домена")
        url = f"ldap://{dom}:389"
    dflt = {"ad": ("RDS Admins", "RDS "), "freeipa": ("rds-admins", "rds-")}[kind]
    cfg = {**ad_cfg(), "kind": kind, "url": url, "base_dn": base, "bind_user": user, "bind_pw": pw, "upn_suffix": dom,
           "admin_group": str(j.get("admin_group") or dflt[0]).strip(), "group_prefix": str(j.get("group_prefix") or dflt[1])}
    steps = []
    try:
        c = _ad_service(cfg); steps.append(f"✓ сервер {url} ответил, " + (f"учётка {bind_dn(cfg)} вошла" if user else "анонимный вход разрешён"))
    except Exception as e:
        raise HTTPException(400, "Не удалось войти в домен: " + (str(e) or type(e).__name__)[:250])
    try:
        from ldap3 import BASE
        if not c.search(base, "(objectClass=*)", search_scope=BASE, attributes=["objectClass"]) or not c.entries:
            raise HTTPException(400, f"В каталоге нет {base} — проверьте имя домена")
        g = cfg["admin_group"]
        c.search(base, f"(&(|(objectClass=group)(objectClass=groupOfNames))(cn={esc(g)}))", attributes=["cn"], size_limit=1)
        if c.entries: steps.append(f"✓ группа «{g}» есть в каталоге")
        elif kind == "freeipa": steps.append(f"! группы «{g}» нет — создайте на сервере FreeIPA: ipa group-add {g}  и добавьте администраторов: ipa group-add-member {g} --users=ЛОГИН")
        elif j.get("create_groups"):
            dn = f"CN={g},CN=Users,{base}"
            ok = c.add(dn, ["top", "group"], {"cn": g, "sAMAccountName": g.replace(" ", "")[:20], "groupType": -2147483646,
                                               "description": "Администраторы панели RDS (RustDesk)"})
            steps.append(f"✓ создана группа «{g}» (CN=Users)" if ok else f"✗ группу «{g}» создать не удалось: {c.result.get('description')} — создайте вручную")
        else: steps.append(f"! группы «{g}» в AD нет — создайте её и добавьте администраторов")
    finally:
        c.unbind()
    with db() as cc:
        for k in ("kind", "url", "base_dn", "bind_user", "bind_pw", "upn_suffix", "admin_group", "group_prefix"):
            cc.execute("insert into settings(k, v) values(?,?) on conflict(k) do update set v=excluded.v", ("ad_" + k, cfg[k]))
        cc.execute("insert into settings(k, v) values('ad_enabled','1') on conflict(k) do update set v='1'")
    _ADST.update(at=0)
    steps.append(f"✓ панель введена в домен {dom.upper()} ({KIND_NAME[kind]}): вход учётками домена включён")
    return {"ok": True, "steps": steps}

@router.post("/admin/api/ad/leave")
def admin_ad_leave(req: Request):
    """Вывести из домена: вход через AD выключается, настройки остаются (можно включить снова). AD-пользователи панели не удаляются."""
    admin_only(req); csrf(req); stepup(req, "вывод из домена")
    with db() as c: c.execute("insert into settings(k, v) values('ad_enabled','0') on conflict(k) do update set v='0'")
    return {"ok": True}

@router.get("/admin/api/ad/maps")
def admin_ad_maps(req: Request):
    admin_only(req)
    with db() as c:
        maps = [{"id": r["id"], "ad_group": r["ad_group"], "panel_groups": _jl(r["panel_groups"]), "role": r["role"] or ""} for r in c.execute("select * from ad_maps order by ad_group")]
        pend = [{**dict(r), "ad_groups": _jl(r["ad_groups"])} for r in c.execute("select * from ad_pending order by ts desc")]
    return {"maps": maps, "pending": pend, "approval": setting("ad_approval", "0") == "1"}

@router.post("/admin/api/ad/maps")
async def admin_ad_map_save(req: Request):
    """{id?, ad_group, panel_groups:[...], role}: участники группы AD получают эти группы ПК и шаблон."""
    admin_only(req); csrf(req); stepup(req, "сопоставление групп AD"); j = await body_json(req)
    ag = clip(j.get("ad_group"), 200).strip(); pg = clean_groups(j.get("panel_groups") or []); role = str(j.get("role") or "")
    if not ag: raise HTTPException(400, "Нужно имя группы AD")
    if role and role not in roles_all(): raise HTTPException(400, "Нет такого шаблона")
    if not pg and not role: raise HTTPException(400, "Укажите группы ПК и/или шаблон")
    from rds.panel_auth import need_master
    with db() as c: old = c.execute("select role from ad_maps where id=?", (int(j.get("id") or 0),)).fetchone()
    if role == "admin" or (old and old["role"] == "admin"): need_master(req, "Назначать администраторов из домена")
    with db() as c:
        if j.get("id"):
            if not c.execute("update ad_maps set ad_group=?, panel_groups=?, role=? where id=?", (ag, json.dumps(pg, ensure_ascii=False), role, int(j["id"]))).rowcount: raise HTTPException(404)
        else:
            c.execute("insert into ad_maps(ad_group, panel_groups, role, created_at) values(?,?,?,?)", (ag, json.dumps(pg, ensure_ascii=False), role, now()))
        for g in pg: c.execute("insert into groups(name, created_at) values(?,?) on conflict do nothing", (g, now()))
    return {"ok": True}

@router.delete("/admin/api/ad/maps/{mid}")
def admin_ad_map_delete(mid: int, req: Request):
    admin_only(req); csrf(req)
    from rds.panel_auth import need_master
    with db() as c: old = c.execute("select role from ad_maps where id=?", (mid,)).fetchone()
    if old and old["role"] == "admin": need_master(req, "Снимать администраторов из домена")
    stepup(req, "сопоставление групп AD: удаление")
    with db() as c:
        if not c.execute("delete from ad_maps where id=?", (mid,)).rowcount: raise HTTPException(404)
    return {"ok": True}

@router.post("/admin/api/ad/pending/{name}")
async def admin_ad_pending(name: str, req: Request):
    """Одобрить {action:'approve', role, groups:[...]} или отклонить {action:'reject'} доменного пользователя из очереди."""
    admin_only(req); csrf(req); stepup(req, "вход по одобрению: решение"); j = await body_json(req)
    with db() as c:
        p_ = c.execute("select * from ad_pending where username=?", (name,)).fetchone()
        if not p_: raise HTTPException(404)
        if j.get("action") == "reject":
            c.execute("delete from ad_pending where username=?", (name,)); return {"ok": True}
        role = str(j.get("role") or ""); groups = clean_groups(j.get("groups") or [])
        if role and role not in roles_all(): raise HTTPException(400, "Нет такого шаблона")
        if role == "admin":
            from rds.panel_auth import need_master; need_master(req, "Назначать администраторов")
        if not role and not groups: raise HTTPException(400, "Выберите шаблон и/или группы ПК")
        ex = c.execute("select source from users where username=?", (name,)).fetchone()
        if ex and (ex["source"] or "local") != "ad": raise HTTPException(400, "Есть локальный пользователь с таким логином")
        if not ex:
            c.execute("insert into users(username, display_name, pw_hash, is_admin, group_name, note, created_at, source) values(?,?,?,?,'',?,?, 'ad')",
                      (name, p_["display_name"] or name, "", 1 if role == "admin" else 0, "", now()))
        c.execute("update users set ad_manual=1, manual_groups=?, role=?, is_admin=? where username=?",
                  (json.dumps(groups, ensure_ascii=False), "" if role == "admin" else role, 1 if role == "admin" else 0, name))
        set_user_groups(c, name, groups); c.execute("delete from ad_pending where username=?", (name,))
    return {"ok": True}

