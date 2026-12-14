"""RDS-панель: шаблоны прав (роли) и права пользователей и групп."""
import json
import time
import re
from fastapi import HTTPException
from fastapi import Request
from fastapi import APIRouter
from rds.db import db
from rds.util import body_json, clip, now, secrets_token
from rds.security import _ip, admin_log, csrf, session_user, stepup
from rds.panel_auth import guard_admin_target, need_master, PERM_KEYS, admin_only, roles_all

router = APIRouter()


def _perm_flags(j):
    return int(bool(j.get("can_connect"))), int(bool(j.get("can_password")))

@router.get("/admin/api/roles")
def admin_roles(req: Request):
    admin_only(req)
    with db() as c:
        uc = {}
        for r in c.execute("select role from users where coalesce(role,'')<>''"): uc[r[0]] = uc.get(r[0], 0) + 1
        gc = {}
        for r in c.execute("select role from groups where coalesce(role,'')<>''"): gc[r[0]] = gc.get(r[0], 0) + 1
        mc = {}
        for r in c.execute("select role from ad_maps where coalesce(role,'')<>''"): mc[r[0]] = mc.get(r[0], 0) + 1
    return {"roles": [{**r, "users": uc.get(n, 0), "groups": gc.get(n, 0), "ad_maps": mc.get(n, 0)} for n, r in roles_all().items()],
            "perm_keys": PERM_KEYS}

ROLE_RX = re.compile(r"^[a-z0-9_-]{2,30}$")
@router.post("/admin/api/roles")
async def admin_role_save(req: Request):
    """Создать или изменить шаблон: {name?, title, perms:[...]}. «Администратор» не меняется."""
    admin_only(req); csrf(req); stepup(req, "шаблон прав: изменение"); j = await body_json(req)
    title = clip(j.get("title"), 60).strip(); ps = sorted({str(x) for x in (j.get("perms") or []) if str(x) in PERM_KEYS})
    if not title: raise HTTPException(400, "Нужно название шаблона")
    name = str(j.get("name") or "").strip()
    with db() as c:
        if name:
            r = c.execute("select * from roles where name=?", (name,)).fetchone()
            if not r: raise HTTPException(404)
            if name == "admin": raise HTTPException(400, "Шаблон «Администратор» не меняется: в нём все права")
            c.execute("update roles set title=?, perms=? where name=?", (title, json.dumps(ps), name))
        else:
            base = re.sub(r"[^a-z0-9]+", "-", title.lower()).strip("-")[:20] or "role"
            name = "r-" + secrets_token(4).lower().replace("_", "x") if not ROLE_RX.match(base) or c.execute("select 1 from roles where name=?", (base,)).fetchone() else base
            c.execute("insert into roles(name, title, perms, builtin, created_at) values(?,?,?,0,?)", (name, title, json.dumps(ps), now()))
    return {"ok": True, "name": name}

@router.delete("/admin/api/roles/{name}")
def admin_role_delete(name: str, req: Request):
    """Удалить свой шаблон; у пользователей, групп и сопоставлений AD он снимается."""
    admin_only(req); csrf(req); stepup(req, "шаблон прав: удаление")
    with db() as c:
        r = c.execute("select builtin from roles where name=?", (name,)).fetchone()
        if not r: raise HTTPException(404)
        if r["builtin"]: raise HTTPException(400, "Встроенный шаблон можно изменить, но не удалить")
        c.execute("delete from roles where name=?", (name,)); c.execute("update users set role='' where role=?", (name,))
        c.execute("update groups set role='' where role=?", (name,)); c.execute("update ad_maps set role='' where role=?", (name,))
    return {"ok": True}

def _apply_user_role(c, me, name, role):
    ex = c.execute("select * from users where username=?", (name,)).fetchone()
    if not ex: raise HTTPException(404, f"Нет пользователя {name}")
    adm = 1 if role == "admin" else 0
    if ex["is_admin"] and not adm and name == me: raise HTTPException(400, "Нельзя снять права администратора с себя")
    c.execute("update users set role=?, is_admin=? where username=?", ("" if role == "admin" else role, adm, name))
    if ex["is_admin"] != adm: c.execute("update users set sess_ver=coalesce(sess_ver,0)+1 where username=?", (name,))

@router.post("/admin/api/users/role")
async def admin_users_role(req: Request):
    """Назначить шаблон одному или нескольким пользователям: {users:[...], role}. role='' — без шаблона."""
    admin_only(req); csrf(req); j = await body_json(req)
    role = str(j.get("role") or ""); names = [str(x) for x in (j.get("users") or [])][:500]
    for n in names: guard_admin_target(req, n)
    if role == "admin": need_master(req, "Назначать администраторов")
    stepup(req, "шаблон прав: назначение")
    if role and role not in roles_all(): raise HTTPException(400, "Нет такого шаблона")
    me = session_user(req)["username"]
    with db() as c:
        for n in names: _apply_user_role(c, me, n, role)
    return {"ok": True, "n": len(names)}

@router.post("/admin/api/groups/{name}/role")
async def admin_group_role(name: str, req: Request):
    admin_only(req); csrf(req); stepup(req, "шаблон прав группы"); j = await body_json(req)
    role = str(j.get("role") or "")
    if role == "admin": raise HTTPException(400, "Шаблон «Администратор» группе не назначается — только пользователю или группе AD")
    if role and role not in roles_all(): raise HTTPException(400, "Нет такого шаблона")
    with db() as c:
        if not c.execute("update groups set role=? where name=?", (role, name)).rowcount: raise HTTPException(404)
    return {"ok": True}

@router.post("/admin/api/users/{name}/perms")
async def admin_user_perms(name: str, req: Request):
    """Личные права пользователя: {perms:[...]} — полный список (добавляются к правам его шаблонов и групп)."""
    admin_only(req); csrf(req); guard_admin_target(req, name); stepup(req, "права пользователя"); j = await body_json(req)
    with db() as c:
        r = c.execute("select perms, perms_until from users where username=?", (name,)).fetchone()
        if not r: raise HTTPException(404)
        until = _until(j.get("until")) if "until" in j and str(j.get("until") or "0") not in ("0", str(int(r["perms_until"] or 0)), time.strftime("%Y-%m-%d", time.localtime(int(r["perms_until"] or 0)))) else (0 if "until" in j and str(j.get("until") or "0") == "0" else None)
        if not r: raise HTTPException(404)
        old = set(json.loads(r["perms"] or "[]"))
        if "perms" in j: ps = sorted({str(x) for x in (j.get("perms") or []) if str(x) in PERM_KEYS})
        else:   # старый формат {can_connect, can_password}
            cc, cp = _perm_flags(j); ps = sorted((old - {"connect", "password"}) | ({"connect"} if cc else set()) | ({"password"} if cp else set()))
        c.execute("update users set perms=?, can_connect=0, can_password=0 where username=?", (json.dumps(ps), name))
        if until is not None: c.execute("update users set perms_until=? where username=?", (until, name))
    add, rem = sorted(set(ps) - old), sorted(old - set(ps))
    if add or rem:
        admin_log(session_user(req)["username"], _ip(req), "личные права пользователя",
                  name + ": " + ", ".join([*("+" + PERM_KEYS.get(p, p) for p in add), *("−" + PERM_KEYS.get(p, p) for p in rem)]))
    return {"ok": True, "perms": ps}

@router.post("/admin/api/groups/{name}/perms")
async def admin_group_perms(name: str, req: Request):
    admin_only(req); csrf(req); stepup(req, "права группы"); cc, cp = _perm_flags(await body_json(req))
    with db() as c:
        if not c.execute("select 1 from groups where name=?", (name,)).fetchone(): raise HTTPException(404)
        c.execute("update groups set can_connect=?, can_password=? where name=?", (cc, cp, name))
    return {"ok": True, "can_connect": bool(cc), "can_password": bool(cp)}



def _until(v):
    """Срок права: '' / 0 — бессрочно, 'YYYY-MM-DD' — до конца этого дня (местное время), или unix-время. Прошедшая дата — 400."""
    import datetime
    v = str(v or "").strip()
    if not v or v == "0": return 0
    try:
        t = int(v) if v.isdigit() else int(datetime.datetime.strptime(v, "%Y-%m-%d").replace(hour=23, minute=59, second=59).timestamp())
    except ValueError: raise HTTPException(400, "Срок — дата ГГГГ-ММ-ДД")
    if t < now(): raise HTTPException(400, "Срок уже прошёл")
    return t

# ---- 1.0.13: админы групп и права внутри группы
def _gp_manage(u, g):
    """Может ли u раздавать права в группе g: администратор панели или админ этой группы."""
    from rds.panel_auth import gadmin_groups
    return bool(u["is_admin"]) or g in gadmin_groups(u)

def _gp_ceiling(u, g):
    """Какие права u может выдать в группе g: администратор — все «групповые»; админ группы — только свои в этой группе и не опасные."""
    from rds.panel_auth import gperm_ok, perm_danger, perm_in_group
    ks = [k for k in PERM_KEYS if gperm_ok(k)]
    return ks if u["is_admin"] else [k for k in ks if not perm_danger(k) and perm_in_group(u, k, g)]

def _role_gperms(role):
    from rds.panel_auth import gperm_ok
    return sorted(p for p in (roles_all().get(role) or {}).get("perms") or [] if gperm_ok(p))

@router.get("/admin/api/gperms")
def gperms_list(req: Request):
    """Группы, где вошедший раздаёт права: участники, их шаблон и права в группе, срок; что можно выдать."""
    from rds.panel_auth import gadmin_groups, gp_row_perms, panel_user, perm_danger, perms
    u = panel_user(req); rs = roles_all()
    with db() as c:
        gs = [r[0] for r in c.execute("select name from groups order by name")] if u["is_admin"] else gadmin_groups(u)
        out = []
        for g in gs:
            adm = {r[0] for r in c.execute("select username from group_admins where group_name=?", (g,))}
            gp = {r["username"]: r for r in c.execute("select * from group_perms where group_name=?", (g,)).fetchall()}
            ceil = _gp_ceiling(u, g)
            roles = [{"name": n, "title": x["title"], "perms": _role_gperms(n)} for n, x in rs.items() if n != "admin" and _role_gperms(n)]
            for x in roles: x["ok"] = set(x["perms"]) <= set(ceil)
            mem = []
            for r in c.execute("select * from users where coalesce(is_admin,0)=0 and username in (select username from user_groups where group_name=?) order by username", (g,)).fetchall():
                row = gp.get(r["username"])
                mem.append({"username": r["username"], "display_name": r["display_name"] or "", "gadmin": r["username"] in adm,
                            "role": (row["role"] or "") if row else "", "perms": sorted(p for p in json.loads(row["perms"] or "[]") if p in PERM_KEYS) if row else [],
                            "until": int(row["until"] or 0) if row else 0, "effective": sorted(gp_row_perms(row, rs)) if row else [],
                            "global": sorted(k for k, v in perms(r).items() if v is True and k in PERM_KEYS)})
            out.append({"group": g, "members": mem, "ceiling": ceil, "roles": roles})
    return {"groups": out, "perm_keys": PERM_KEYS, "danger": [k for k in PERM_KEYS if perm_danger(k)], "admin": bool(u["is_admin"]), "me": u["username"]}

@router.post("/admin/api/gperms/{group}/{name}")
async def gperms_set(group: str, name: str, req: Request):
    """Права участника в группе: {role, until, perms}. Админ группы назначает шаблон (все его права — в пределах своих и не опасные)
    и срок; отдельные галочки (исключения, в т.ч. опасные) — только администратор."""
    from rds.panel_auth import panel_user
    u = panel_user(req); csrf(req)
    if not _gp_manage(u, group): raise HTTPException(403, "Вы не админ этой группы")
    if name == u["username"] and not u["is_admin"]: raise HTTPException(403, "Свои права в группе меняет администратор")
    stepup(req, "права в группе"); j = await body_json(req)
    with db() as c:
        t = c.execute("select is_admin from users where username=? and username in (select username from user_groups where group_name=?)", (name, group)).fetchone()
        if not t: raise HTTPException(404, "Такого участника в группе нет")
        if t["is_admin"]: raise HTTPException(400, "У администратора и так все права")
        r = c.execute("select * from group_perms where username=? and group_name=?", (name, group)).fetchone()
        o_role, o_ps, o_until = ((r["role"] or ""), json.loads(r["perms"] or "[]"), int(r["until"] or 0)) if r else ("", [], 0)
        ceil = set(_gp_ceiling(u, group))
        role = str(j.get("role", o_role) or "")
        if role and (role == "admin" or role not in roles_all()): raise HTTPException(400, "Нет такого шаблона")
        if role != o_role and not set(_role_gperms(role)) <= ceil:
            raise HTTPException(403, "В шаблоне есть права, которые вы не можете выдать (опасные или которых нет у вас)")
        if u["is_admin"] and "perms" in j: ps = sorted({str(x) for x in j.get("perms") or []} & ceil)
        elif "perms" in j:   # админ группы: только права из своего «потолка», остальные сохраняются
            ps = sorted((set(o_ps) - ceil) | ({str(x) for x in j.get("perms") or []} & ceil))
        else: ps = sorted(o_ps)
        until = _until(j.get("until")) if "until" in j and str(j.get("until") or "0") != str(o_until) else o_until
        c.execute("insert into group_perms(username, group_name, perms, role, until) values(?,?,?,?,?) on conflict(username, group_name) do update set "
                  "perms=excluded.perms, role=excluded.role, until=excluded.until", (name, group, json.dumps(ps), role, until))
    ch = []
    if role != o_role: ch.append(f"шаблон «{(roles_all().get(role) or {}).get('title', role) if role else 'нет'}»")
    ch += ["+" + PERM_KEYS.get(p, p) for p in sorted(set(ps) - set(o_ps))] + ["−" + PERM_KEYS.get(p, p) for p in sorted(set(o_ps) - set(ps))]
    if until != o_until: ch.append("срок " + (time.strftime("%d.%m.%Y", time.localtime(until)) if until else "бессрочно"))
    if ch: admin_log(u["username"], _ip(req), "права в группе", f"{group} / {name}: " + ", ".join(ch))
    return {"ok": True, "role": role, "perms": ps, "until": until}

@router.post("/admin/api/groups/{group}/gadmins")
async def gadmins_set(group: str, req: Request):
    """Админы группы (назначает только администратор панели): {users:[...]} — полный список, только участники группы."""
    admin_only(req); csrf(req); stepup(req, "админы группы"); j = await body_json(req)
    want = {str(x) for x in (j.get("users") or [])}
    with db() as c:
        if not c.execute("select 1 from groups where name=?", (group,)).fetchone(): raise HTTPException(404, "Группа не найдена")
        mem = {r[0] for r in c.execute("select username from user_groups where group_name=?", (group,))}
        old = {r[0] for r in c.execute("select username from group_admins where group_name=?", (group,))}
        new = want & mem
        c.execute("delete from group_admins where group_name=?", (group,))
        for n in sorted(new): c.execute("insert into group_admins(username, group_name) values(?,?)", (n, group))
    if new != old:
        admin_log(session_user(req)["username"], _ip(req), "админы группы", f"{group}: " + (", ".join(sorted(new)) or "нет"))
    return {"ok": True, "users": sorted(new)}
