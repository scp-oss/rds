"""RDS-панель: API клиента RustDesk: heartbeat, sysinfo, адресная книга, список ПК."""
import json
import sqlite3
import time
from fastapi import Request
from fastapi.responses import JSONResponse
from fastapi.responses import PlainTextResponse
from fastapi import APIRouter
from rds.config import HBBS_DB
from rds.db import db
from rds.util import ID_RX, body_json, clip, now
from rds.security import mark_seen
from rds.rd_account import need_user, page, pid, user_payload

router = APIRouter()


def upsert(id_, **f):
    with db() as c:
        if not c.execute("select 1 from devices where id=?", (id_,)).fetchone():
            c.execute("insert into devices(id, first_seen) values(?,?)", (id_, now()))
        if f:
            c.execute(f"update devices set {', '.join(k + '=?' for k in f)} where id=?", (*f.values(), id_))

def in_hbbs(i):
    try:
        c = sqlite3.connect(f"file:{HBBS_DB}?mode=ro", uri=True, timeout=5)
        r = c.execute("select 1 from peer where id=?", (i,)).fetchone(); c.close(); return bool(r)
    except sqlite3.Error:
        return False

@router.post("/api/heartbeat")
async def heartbeat(req: Request):
    j = await body_json(req); i = str(j.get("id", ""))
    if not ID_RX.match(i): return JSONResponse({})
    with db() as c: row = c.execute("select sysinfo_at from devices where id=?", (i,)).fetchone()
    if not row and not in_hbbs(i): return JSONResponse({})   # чужие/выдуманные ID не заводим
    if mark_seen(i) or not row: upsert(i, last_seen=now(), uuid=clip(j.get("uuid"), 100), rd_host=clip(req.headers.get("host"), 100), **ip_fields(req))
    if not row or not row["sysinfo_at"]: return JSONResponse({"sysinfo": True})
    return JSONResponse({})

@router.post("/api/sysinfo")
async def sysinfo(req: Request):
    j = await body_json(req); i = str(j.get("id", ""))
    if not ID_RX.match(i): return PlainTextResponse("ID_NOT_FOUND")
    with db() as c: known = c.execute("select 1 from devices where id=?", (i,)).fetchone()
    if not known and not in_hbbs(i): return PlainTextResponse("ID_NOT_FOUND")
    dedupe_by_uuid(i, clip(j.get("hostname")))   # тот же ПК с новым ID (без агента) — перенести старую запись
    upsert(i, hostname=clip(j.get("hostname")), username=clip(j.get("username")), os=clip(j.get("os")),
           version=clip(j.get("version"), 40), cpu=clip(j.get("cpu")), memory=clip(j.get("memory"), 40),
           sysinfo_at=now(), last_seen=now(), **ip_fields(req))
    mark_seen(i)
    return PlainTextResponse("SYSINFO_UPDATED")

@router.post("/api/sysinfo_ver")
async def sysinfo_ver(): return PlainTextResponse("")

@router.get("/api/time")
def server_time():
    """Время сервера — страница входа и окно 2FA сравнивают его с часами устройства."""
    return JSONResponse({"t": time.time()}, headers={"Cache-Control": "no-store"})

@router.get("/api/users")
def api_users(req: Request):
    u = need_user(req)
    with db() as c:
        if u["is_admin"]: rows = c.execute("select * from users order by username").fetchall()
        else:
            rows = c.execute("""select * from users where username=? or username in (select username from user_groups
                                where group_name in (select group_name from user_groups where username=?)) order by username""",
                             (u["username"], u["username"])).fetchall()
    return page(req, [user_payload(r) for r in rows])

@router.get("/api/peers")
def api_peers(req: Request):
    u = need_user(req)
    items = [{"id": pid(r["id"]), "info": {"username": r["username"] or "", "os": r["os"] or "", "device_name": r["hostname"] or ""},
              "status": 1, "user": r["owner"] or "", "user_name": r["owner"] or "", "device_group_name": r["group_name"] or "", "note": r["note"] or ""}
             for r in visible_devices(u)]
    return page(req, items)

@router.get("/api/device-group/accessible")
def api_groups(req: Request):
    u = need_user(req)
    dg = dev_groups(); names = sorted({g for r in visible_devices(u) for g in dg.get(r["id"], [])})
    return page(req, [{"name": n} for n in names])

# адресная книга (старый формат RustDesk: одна книга на пользователя, хранится как есть)
FAV_TAG = "⭐ Избранное"

def _platform(os_):
    o = (os_ or "").lower()
    return "Windows" if o.startswith("windows") else "Mac OS" if o.startswith("mac") else "Linux" if "linux" in o or o.startswith("debian") or o.startswith("ubuntu") else ""

@router.get("/api/ab")
def api_ab_get(req: Request):
    """Личная книга пользователя + автоматически все доступные ему компьютеры (метка = группа).
    Добавленные панелью записи запоминаются в ab.auto и убираются, когда доступ пропадает."""
    u = need_user(req)
    with db() as c: r = c.execute("select data, auto from ab where username=?", (u["username"],)).fetchone()
    try: book = json.loads(r["data"]) if r and r["data"] else {}
    except ValueError: book = {}
    if not isinstance(book, dict): book = {}
    peers = [p for p in book.get("peers", []) if isinstance(p, dict)]
    tags = [t for t in book.get("tags", []) if isinstance(t, str)]
    auto_old = set(json.loads(r["auto"] or "[]")) if r else set()
    vis = {pid(d["id"]): d for d in visible_devices(u)}; dg = dev_groups()
    peers = [p for p in peers if not (p.get("id") in auto_old and p.get("id") not in vis)]   # доступ пропал
    have = {p.get("id") for p in peers}; auto = set(i for i in auto_old if i in vis)
    for i, d in vis.items():
        tag = dg.get(d["id"], [])
        if i in have:
            if i in auto:   # обновляем то, что добавила панель
                for p in peers:
                    if p.get("id") == i:
                        p.update(hostname=d["hostname"] or "", username=d["username"] or "", platform=_platform(d["os"]))
                        p["tags"] = list(p.get("tags", [])) + [t for t in tag if t not in p.get("tags", [])]
            continue
        peers.append({"id": i, "hash": "", "username": d["username"] or "", "hostname": d["hostname"] or "",
                      "platform": _platform(d["os"]), "alias": d["hostname"] or "", "tags": tag})
        auto.add(i)
    with db() as c: favs = {pid(r[0]) for r in c.execute("select id from favs where username=?", (u["username"],))}
    for p in peers:   # метка «⭐ Избранное» — по звёздочкам в панели
        t = [x for x in p.get("tags", []) if x != FAV_TAG]
        if p.get("id") in favs: t.append(FAV_TAG)
        p["tags"] = t
    if favs and FAV_TAG not in tags: tags.insert(0, FAV_TAG)
    if not favs and FAV_TAG in tags: tags.remove(FAV_TAG)
    for d in vis.values():
        for g in dg.get(d["id"], []):
            if g not in tags: tags.append(g)
    book.update(peers=peers, tags=tags); book.setdefault("tag_colors", "{}")
    data = json.dumps(book, ensure_ascii=False)
    with db() as c:
        c.execute("insert into ab(username, data, updated_at, auto) values(?,?,?,?) on conflict(username) do update set data=excluded.data, auto=excluded.auto",
                  (u["username"], data, now(), json.dumps(sorted(auto))))
    return {"data": data}

def _fav_ids(data):
    """ID (без «@сервер?key=…») записей адресной книги с меткой «⭐ Избранное»."""
    try: book = json.loads(data) if data else {}
    except ValueError: return set()
    peers = book.get("peers", []) if isinstance(book, dict) else []
    return {str(p.get("id", "")).split("@")[0] for p in peers
            if isinstance(p, dict) and FAV_TAG in (p.get("tags") or []) and ID_RX.match(str(p.get("id", "")).split("@")[0])}

@router.post("/api/ab")
async def api_ab_set(req: Request):
    """Клиент сохранил адресную книгу. Метка «⭐ Избранное», поставленная или снятая в клиенте, → звёздочка в панели
    (сравниваем с прошлой версией книги, чтобы не затереть звёздочки, поставленные в панели за это время)."""
    u = need_user(req); j = await body_json(req)
    data = str(j.get("data", ""))[:1_000_000]
    with db() as c:
        r = c.execute("select data from ab where username=?", (u["username"],)).fetchone()
        old, new = _fav_ids(r["data"] if r else ""), _fav_ids(data)
        for i in new - old: c.execute("insert or ignore into favs(username, id) values(?,?)", (u["username"], i))
        for i in old - new: c.execute("delete from favs where username=? and id=?", (u["username"], i))
        c.execute("insert into ab(username, data, updated_at) values(?,?,?) on conflict(username) do update set data=excluded.data, updated_at=excluded.updated_at",
                  (u["username"], data, now()))
    if new != old: print(f"[ab] избранное {u['username']} из клиента: +{sorted(new - old)} -{sorted(old - new)}", flush=True)
    return {}

@router.post("/api/ab/get")
def api_ab_get_post(req: Request): return api_ab_get(req)


def _link():
    """Имена из модулей, которые загружаются позже этого (нужны только при вызове функций).
    Вызывается из main.py, когда загружены все модули: так нет круговых импортов."""
    global dedupe_by_uuid, dev_groups, ip_fields, visible_devices
    from rds.netinfo import ip_fields
    from rds.groups import dev_groups, visible_devices
    from rds.agent import dedupe_by_uuid
