"""RDS-панель: справочники: локация и телефон."""
from fastapi import HTTPException
from fastapi import Request
from fastapi import APIRouter
from rds.db import db
from rds.util import body_json, clip
from rds.security import _ip, admin_log, csrf
from rds.panel_auth import need_perm, panel_user, perm_devices, perms
from rds.groups import visible_devices

router = APIRouter()


DICT_KINDS = {"location": "Локация", "phone": "Телефон"}
def dict_kind(k):
    if k not in DICT_KINDS: raise HTTPException(404)
    return k

def dict_val(v): return " ".join(clip(v, 120).split())

def dict_add(c, kind, v):
    if v: c.execute("insert into dicts(kind, value) values(?,?) on conflict do nothing", (kind, v))

@router.get("/admin/api/dicts")
def dicts_get(req: Request):
    panel_user(req)
    out = {k: [] for k in DICT_KINDS}
    with db() as c:
        for r in c.execute("select kind, value from dicts order by lower(value)"):
            if r["kind"] in out: out[r["kind"]].append(r["value"])
        for k in DICT_KINDS:   # сколько ПК с каждым значением — для справочника в настройках
            cnt = {r[0]: r[1] for r in c.execute(f"select {k}, count(*) from devices where coalesce({k},'')<>'' group by {k}")}
            out[k + "_n"] = cnt
    return out

@router.post("/admin/api/dicts/{kind}")
async def dicts_edit(kind: str, req: Request):
    """Справочник: add — добавить значение, rename — переименовать (и у всех ПК), delete — убрать из списка (у ПК значение остаётся)."""
    u = need_perm(req, "edit"); csrf(req); kind = dict_kind(kind); j = await body_json(req)
    op, v, to = str(j.get("op") or ""), dict_val(j.get("value")), dict_val(j.get("to"))
    if op in ("rename", "delete") and not u["is_admin"] and not perms(u).get("edit"):   # меняет значение у всех ПК — право на всё, не по группе
        raise HTTPException(403, "Переименовать или удалить значение справочника может только тот, у кого право «Заметка» на все свои ПК")
    if not v: raise HTTPException(400, "Пустое значение")
    with db() as c:
        if op == "add": dict_add(c, kind, v)
        elif op == "rename":
            if not to: raise HTTPException(400, "Пустое новое значение")
            c.execute("delete from dicts where kind=? and value=?", (kind, v)); dict_add(c, kind, to)
            c.execute(f"update devices set {kind}=? where {kind}=?", (to, v))
        elif op == "delete": c.execute("delete from dicts where kind=? and value=?", (kind, v))
        else: raise HTTPException(400, "Неизвестная операция")
    admin_log(u["username"], _ip(req), f"справочник «{DICT_KINDS[kind]}»: {op}", v + (" → " + to if op == "rename" else ""))
    return {"ok": True}

@router.post("/admin/api/devices/{i}/field")
async def device_field(i: str, req: Request):
    """Локация или телефон ПК; новое значение сразу попадает в справочник."""
    need_perm(req, "edit", i); csrf(req); j = await body_json(req)
    kind = dict_kind(str(j.get("kind") or "")); v = dict_val(j.get("value"))
    with db() as c:
        if not c.execute("select 1 from devices where id=?", (i,)).fetchone(): raise HTTPException(404)
        dict_add(c, kind, v); c.execute(f"update devices set {kind}=? where id=?", (v, i))
    return {"ok": True, "value": v}

@router.post("/admin/api/devices-field")
async def devices_field_bulk(req: Request):
    """Локация или телефон сразу для выбранных ПК."""
    u = need_perm(req, "edit"); csrf(req); j = await body_json(req)
    kind = dict_kind(str(j.get("kind") or "")); v = dict_val(j.get("value"))
    ids = [str(x) for x in (j.get("ids") or [])][:5000]
    vis = perm_devices(u, "edit")
    ids = [x for x in ids if vis is None or x in vis]
    with db() as c:
        dict_add(c, kind, v)
        for x in ids: c.execute(f"update devices set {kind}=? where id=?", (v, x))
    admin_log(u["username"], _ip(req), f"{DICT_KINDS[kind]} для {len(ids)} ПК", v or "(очищено)")
    return {"ok": True, "n": len(ids)}

