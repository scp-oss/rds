"""RDS-панель: группы: ПК и пользователи в группах, видимость устройств."""
import re
from fastapi import HTTPException
from fastapi import Request
from fastapi import APIRouter
from rds.db import db
from rds.util import ID_RX, body_json, clip, now
from rds.security import csrf, stepup
from rds.panel_auth import admin_only, need_perm

router = APIRouter()


def user_groups(c, name):
    return [r[0] for r in c.execute("select group_name from user_groups where username=? order by group_name", (name,))]

def set_user_groups(c, name, groups):
    c.execute("delete from user_groups where username=?", (name,))
    for g in groups:
        c.execute("insert or ignore into groups(name, created_at) values(?,?)", (g, now()))
        c.execute("insert or ignore into user_groups(username, group_name) values(?,?)", (name, g))

def clean_groups(v):
    """Список групп из запроса: список строк или строка через запятую."""
    if isinstance(v, str): v = v.split(",")
    out = []
    for g in (v or [])[:100]:
        g = clip(g, 60).strip()
        if g and GROUP_RX.match(g) and g not in out: out.append(g)
    return out

# 1.0.33: тяжёлые поля (списки ПО/принтеров/антивирусов, отложенный отчёт) списку и проверкам доступа не нужны,
# а «select *» на 10 000 ПК читал ~400 МБ. Нужны — отдельным запросом по одному ПК.
HEAVY_COLS = ("software", "printers", "scanners", "antivirus", "hw_pending")
_LIGHT = []

def light_cols():
    if not _LIGHT:
        with db() as c:
            cols = [r[0] for r in c.execute("select column_name from information_schema.columns where table_name='devices' order by ordinal_position")]
        _LIGHT.append(", ".join(x for x in cols if x not in HEAVY_COLS))
    return _LIGHT[0]

def visible_devices(u):
    cols = light_cols()
    with db() as c:
        if u["is_admin"]: return c.execute(f"select {cols} from devices").fetchall()
        # 1.0.18: ПК в карантине (ждёт принятия) видят только администраторы
        return c.execute(f"select {cols} from devices where coalesce(pending,0)=0 and (owner=? or id in (select id from device_groups where group_name in "
                         "(select group_name from user_groups where username=?)))", (u["username"], u["username"])).fetchall()

def dev_groups():
    """{ID: [группы]} — все группы компьютеров."""
    out = {}
    with db() as c:
        for i, g in c.execute("select id, group_name from device_groups order by group_name"): out.setdefault(i, []).append(g)
    return out

def set_dev_groups(i, groups, c=None):
    """Полный список групп компьютера; devices.group_name = первая (RustDesk API знает только одну)."""
    groups = sorted({g for g in (str(x).strip() for x in groups) if g and GROUP_RX.match(g)}, key=str.lower)
    def go(c):
        c.execute("delete from device_groups where id=?", (i,))
        for g in groups:
            c.execute("insert into groups(name, created_at) values(?,?) on conflict do nothing", (g, now()))
            c.execute("insert into device_groups(id, group_name) values(?,?) on conflict do nothing", (i, g))
        c.execute("update devices set group_name=? where id=?", (groups[0] if groups else "", i))
    if c is not None: go(c)
    else:
        with db() as c2: go(c2)
    return groups

def sync_primary_group(c, ids=None):
    """После массовых изменений групп: devices.group_name = первая группа компьютера (или '')."""
    q = "update devices d set group_name=coalesce((select min(group_name) from device_groups g where g.id=d.id), '')"
    if ids is None: c.execute(q)
    else:
        for i in ids: c.execute(q + " where d.id=?", (i,))

@router.post("/admin/api/devices/{i}/group")
async def device_group(i: str, req: Request):
    u = need_perm(req, "groups", i); csrf(req); j = await body_json(req)
    groups = j.get("groups") if isinstance(j.get("groups"), list) else ([j.get("group")] if j.get("group") else [])
    groups = [clip(g, 60) for g in groups][:50]
    if not u["is_admin"]:   # не администратор: добавляет и убирает только свои группы, чужие у ПК остаются как были
        with db() as c: mine = set(user_groups(c, u["username"]))
        cur = set(dev_groups().get(i, []))
        groups = sorted((cur - mine) | (set(groups) & mine), key=str.lower)
    return {"ok": True, "groups": set_dev_groups(i, groups)}

def ensure_group(g):
    if g:
        with db() as c: c.execute("insert or ignore into groups(name, created_at) values(?,?)", (g, now()))

GROUP_RX = re.compile(r"^[^\x00-\x1f<>]{1,60}$")

@router.get("/admin/api/groups")
def admin_groups(req: Request):
    admin_only(req)
    with db() as c:
        uc = {r[0]: r[1] for r in c.execute("select group_name, count(*) from user_groups group by group_name")}
        dc = {r[0]: r[1] for r in c.execute("select group_name, count(*) from device_groups group by group_name")}
        items = [{"name": r["name"], "note": r["note"] or "", "users": uc.get(r["name"], 0), "devices": dc.get(r["name"], 0), "created_at": r["created_at"],
                  "can_connect": bool(r["can_connect"]), "can_password": bool(r["can_password"]), "role": r["role"] or ""}
                 for r in c.execute("select * from groups order by name")]
    return {"groups": [i["name"] for i in items], "items": items}

@router.post("/admin/api/groups")
async def admin_group_save(req: Request):
    """Создать (name), изменить заметку или переименовать (old_name → name)."""
    admin_only(req); csrf(req); j = await body_json(req)
    name = str(j.get("name", "")).strip(); old = str(j.get("old_name", "")).strip(); note = clip(j.get("note"), 300)
    if not GROUP_RX.match(name): raise HTTPException(400, "Название группы: 1–60 символов")
    with db() as c:
        if old and old != name:
            if not c.execute("select 1 from groups where name=?", (old,)).fetchone(): raise HTTPException(404, "Группа не найдена")
            if c.execute("select 1 from groups where name=?", (name,)).fetchone(): raise HTTPException(400, "Группа с таким названием уже есть")
            c.execute("update groups set name=?, note=? where name=?", (name, note, old))
            c.execute("update user_groups set group_name=? where group_name=?", (name, old))
            c.execute("update device_groups set group_name=? where group_name=?", (name, old))
            c.execute("update devices set group_name=? where group_name=?", (name, old))
            c.execute("update invites set group_name=? where group_name=?", (name, old))
            for t in ("group_admins", "group_perms"): c.execute(f"update {t} set group_name=? where group_name=?", (name, old))
        elif c.execute("select 1 from groups where name=?", (name,)).fetchone():
            c.execute("update groups set note=? where name=?", (note, name))
        else:
            c.execute("insert into groups(name, note, created_at) values(?,?,?)", (name, note, now()))
    return {"ok": True}

@router.delete("/admin/api/groups/{name}")
def admin_group_delete(name: str, req: Request):
    admin_only(req); csrf(req)
    with db() as c:
        c.execute("delete from groups where name=?", (name,))
        c.execute("delete from user_groups where group_name=?", (name,))
        c.execute("delete from invites where group_name=?", (name,))
        for t in ("group_admins", "group_perms"): c.execute(f"delete from {t} where group_name=?", (name,))
        c.execute("delete from device_groups where group_name=?", (name,)); sync_primary_group(c)
    return {"ok": True}

@router.post("/admin/api/groups/{name}/members")
async def admin_group_members(name: str, req: Request):
    """Полный состав группы: users — логины, devices — ID. Кто был в группе и не попал в списки — выходит из неё."""
    admin_only(req); csrf(req); stepup(req, "состав группы"); j = await body_json(req)
    users = [str(u) for u in (j.get("users") or [])][:2000]; devs = [str(d) for d in (j.get("devices") or []) if ID_RX.match(str(d))][:5000]
    with db() as c:
        if not c.execute("select 1 from groups where name=?", (name,)).fetchone(): raise HTTPException(404, "Группа не найдена")
        c.execute("delete from user_groups where group_name=?", (name,))   # у пользователя остаются другие группы
        # компьютер, как и пользователь, остаётся в своих других группах
        was = [r[0] for r in c.execute("select id from device_groups where group_name=?", (name,))]
        c.execute("delete from device_groups where group_name=?", (name,))
        nu = sum(c.execute("insert or ignore into user_groups(username, group_name) select username, cast(? as text) from users where username=?", (name, u)).rowcount for u in users)
        nd = sum(c.execute("insert into device_groups(id, group_name) select id, cast(? as text) from devices where id=? on conflict do nothing", (name, d)).rowcount for d in devs)
        sync_primary_group(c, set(was) | set(devs))
    return {"ok": True, "users": nu, "devices": nd}

