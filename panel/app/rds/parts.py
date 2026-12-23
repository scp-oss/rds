"""RDS-панель: реестр комплектующих (1.0.33). Серийники платы, дисков, планок памяти, мониторов и MAC сетевых карт
привязаны к ПК. Новая деталь регистрируется на ПК, где её увидел сборщик; деталь, которая числится за другим ПК, —
«переставлена с ПК X»; пропавшая из отчёта — «снята». У процессоров уникального серийника нет — их в реестре нет.
Реестр же помогает защите карточки от чужих данных (hardware.same_pc): диски этого ПК в отчёте — тот же ПК."""
import json
import re
from fastapi import APIRouter, HTTPException, Request
from rds.config import E
from rds.db import db
from rds.util import clip, now
from rds.panel_auth import admin_only, need_perm
from rds.hardware import real_serial

router = APIRouter()
KINDS = {"board": "Материнская плата", "disk": "Диск", "ram": "Память", "monitor": "Монитор", "nic": "Сетевая карта"}
_MAC = re.compile(r"^([0-9a-f]{2})[:-]?([0-9a-f]{2})[:-]?([0-9a-f]{2})[:-]?([0-9a-f]{2})[:-]?([0-9a-f]{2})[:-]?([0-9a-f]{2})$", re.I)
EV_TEXT = {"inventory": "учёт", "added": "установка", "moved": "перестановка", "removed": "снятие", "returned": "возврат"}

def _link():
    if E("RDS_ROLE", "") == "agent": return   # схему создаёт основная панель
    with db() as c:
        c.execute("""create table if not exists parts(id bigserial primary key, kind text not null, serial text not null,
            model text default '', info text default '', device_id text default '', first_seen bigint, last_seen bigint,
            removed_at bigint default 0, unique(kind, serial))""")
        c.execute("create index if not exists parts_dev on parts(device_id)")
        c.execute("""create table if not exists part_events(id bigserial primary key, part_id bigint, ts bigint, ev text,
            device_id text default '', from_device text default '')""")
        c.execute("create index if not exists part_events_dev on part_events(device_id, ts)")
        c.execute("create index if not exists part_events_part on part_events(part_id, ts)")

def _serial(kind, s):
    s = " ".join(str(s or "").split())
    if kind == "nic":
        m = _MAC.match(s.replace(" ", ""))
        if not m: return ""
        b0 = int(m.group(1), 16)
        if b0 & 2 or b0 & 1: return ""   # локально назначенный (ВМ, Wi-Fi со случайным MAC) или групповой — не деталь
        mac = ":".join(x.lower() for x in m.groups())
        return "" if mac.replace(":", "").strip("0f") == "" else mac
    s = real_serial(s)
    if len(s) < 4 or len(set(s.replace(" ", ""))) < 2: return ""   # «0», «1111» и подобные заглушки
    return s.upper()

def normalize(raw):
    """[{k, m, s, x}] от сборщика (строка JSON или список) → [{kind, serial, model, info}] без заглушек и повторов."""
    try: lst = json.loads(raw) if isinstance(raw, str) else (raw or [])
    except ValueError: return []
    out, seen = [], set()
    for p in lst if isinstance(lst, list) else []:
        if not isinstance(p, dict): continue
        k = str(p.get("k") or "")
        if k not in KINDS: continue
        s = _serial(k, p.get("s"))
        if not s or (k, s) in seen: continue
        seen.add((k, s)); out.append({"kind": k, "serial": clip(s, 120), "model": clip(" ".join(str(p.get("m") or "").split()), 160), "info": clip(p.get("x"), 120)})
    return out[:64]

def vote(i, parts):
    """Для защиты карточки: (сколько деталей отчёта числятся за этим ПК, сколько — за другим живым ПК).
    Платы и сетевые карты не считаем — они и так в проверке (board_serial, mac)."""
    same = other = 0
    keys = [(p["kind"], p["serial"]) for p in parts if p["kind"] in ("disk", "ram", "monitor")]
    if not keys: return 0, 0
    with db() as c:
        for k, s in keys:
            r = c.execute("select device_id from parts where kind=? and serial=? and coalesce(removed_at,0)=0", (k, s)).fetchone()
            if not r or not r["device_id"]: continue
            if r["device_id"] == i: same += 1
            elif c.execute("select 1 from devices where id=? and coalesce(removed_at,0)=0", (r["device_id"],)).fetchone(): other += 1
    return same, other

def sync(i, parts, kinds=None):
    """Записать детали из принятого отчёта ПК i. kinds — какие виды сборщик прислал (не пришедшие виды не «снимаем»)."""
    t = now(); evs = []
    kinds = set(kinds or {p["kind"] for p in parts}) | {p["kind"] for p in parts}
    with db() as c:
        first = not c.execute("select 1 from parts where device_id=? limit 1", (i,)).fetchone()
        cur = {(r["kind"], r["serial"]): r for r in c.execute("select * from parts where device_id=? and coalesce(removed_at,0)=0", (i,))}
        seen = set()
        for p in parts:
            key = (p["kind"], p["serial"]); seen.add(key)
            r = c.execute("select * from parts where kind=? and serial=?", key).fetchone()
            if not r:
                pid = c.execute("insert into parts(kind, serial, model, info, device_id, first_seen, last_seen, removed_at) values(?,?,?,?,?,?,?,0) returning id",
                                (p["kind"], p["serial"], p["model"], p["info"], i, t, t)).fetchone()["id"]
                evs.append((pid, "inventory" if first else "added", "", p))
            elif r["device_id"] != i:
                c.execute("update parts set device_id=?, model=?, info=?, last_seen=?, removed_at=0 where id=?", (i, p["model"] or r["model"], p["info"], t, r["id"]))
                evs.append((r["id"], "moved", r["device_id"] or "", p))
            else:
                c.execute("update parts set model=?, info=?, last_seen=?, removed_at=0 where id=?", (p["model"] or r["model"], p["info"], t, r["id"]))
                if int(r["removed_at"] or 0): evs.append((r["id"], "returned", "", p))
        for key, r in cur.items():
            if key not in seen and r["kind"] in kinds:
                c.execute("update parts set removed_at=? where id=?", (t, r["id"]))
                evs.append((r["id"], "removed", "", {"kind": r["kind"], "serial": r["serial"], "model": r["model"]}))
        for pid, ev, frm, p in evs:
            c.execute("insert into part_events(part_id, ts, ev, device_id, from_device) values(?,?,?,?,?)", (pid, t, ev, i, frm))
            if ev == "moved":   # и в истории изменений обоих ПК — её смотрят первой
                what = f"{KINDS[p['kind']]} {p['model']} · {p['serial']}".strip()
                c.execute("insert into hw_history(id, ts, field, old, new) values(?,?,?,?,?)", (i, t, "parts", f"стоял(а) на ПК {frm}", what))
                c.execute("insert into hw_history(id, ts, field, old, new) values(?,?,?,?,?)", (frm, t, "parts", what, f"перестановка на ПК {i}"))
            elif ev in ("added", "removed"):
                what = f"{KINDS[p['kind']]} {p['model']} · {p['serial']}".strip()
                c.execute("insert into hw_history(id, ts, field, old, new) values(?,?,?,?,?)", (i, t, "parts", "—" if ev == "added" else what, what if ev == "added" else "снятие"))
    if evs: print(f"[parts] {i}: " + ", ".join(f"{e[1]} {e[3]['kind']}" for e in evs[:10]), flush=True)
    return [e[1] for e in evs]

def _names(c, ids):
    ids = [x for x in set(ids) if x]
    if not ids: return {}
    return {r["id"]: r["hostname"] or "" for r in c.execute("select id, hostname from devices where id = any(?)", (ids,))}

def _ev_view(c, rows):
    nm = _names(c, [r["device_id"] for r in rows] + [r["from_device"] for r in rows])
    return [{"ts": r["ts"], "ev": r["ev"], "text": EV_TEXT.get(r["ev"], r["ev"]), "kind": r["kind"], "kind_name": KINDS.get(r["kind"], r["kind"]),
             "model": r["model"], "serial": r["serial"], "device_id": r["device_id"], "device_name": nm.get(r["device_id"], ""),
             "from_device": r["from_device"], "from_name": nm.get(r["from_device"], "")} for r in rows]

@router.get("/admin/api/devices/{i}/parts")
def device_parts(i: str, req: Request):
    """Карточка ПК: детали на нём сейчас и их движения (последние 50)."""
    need_perm(req, "hw", i)
    with db() as c:
        cur = [{"kind": r["kind"], "kind_name": KINDS.get(r["kind"], r["kind"]), "model": r["model"], "serial": r["serial"], "info": r["info"],
                "first_seen": r["first_seen"], "last_seen": r["last_seen"]}
               for r in c.execute("select * from parts where device_id=? and coalesce(removed_at,0)=0 order by kind, model, serial", (i,))]
        ev = _ev_view(c, c.execute("select e.*, p.kind, p.model, p.serial from part_events e join parts p on p.id=e.part_id "
                                   "where (e.device_id=? or e.from_device=?) and e.ev<>'inventory' order by e.ts desc, e.id desc limit 50", (i, i)).fetchall())
    return {"id": i, "parts": cur, "events": ev, "kinds": KINDS}

@router.get("/admin/api/parts")
def parts_search(req: Request, q: str = ""):
    """Где деталь: поиск по серийнику или модели (администратор). Пустой запрос — последние перестановки."""
    admin_only(req)
    q = clip(q, 80).strip()
    with db() as c:
        if q:
            rows = c.execute("select * from parts where serial ilike ? or model ilike ? order by last_seen desc limit 100", (f"%{q}%", f"%{q}%")).fetchall()
            nm = _names(c, [r["device_id"] for r in rows])
            items = [{"kind": r["kind"], "kind_name": KINDS.get(r["kind"], r["kind"]), "model": r["model"], "serial": r["serial"], "device_id": r["device_id"],
                      "device_name": nm.get(r["device_id"], ""), "removed_at": int(r["removed_at"] or 0), "first_seen": r["first_seen"], "last_seen": r["last_seen"]} for r in rows]
            return {"q": q, "items": items}
        ev = _ev_view(c, c.execute("select e.*, p.kind, p.model, p.serial from part_events e join parts p on p.id=e.part_id "
                                   "where e.ev='moved' order by e.ts desc, e.id desc limit 100").fetchall())
    return {"q": "", "moved": ev}

# Сроки хранения (1.0.33): журналы не растут бесконечно и на 10 000 ПК. Раз в сутки, один процесс (замок в Postgres).
HIST_DAYS = int(E("RDS_HW_HISTORY_DAYS", "1095") or 1095)   # история железа и перемещения деталей — 3 года
HIST_PER_PC = 300                                              # и не больше 300 последних записей на ПК
GONE_DAYS = 365                                                # снятая деталь, не появлявшаяся год, — из реестра (события остаются до срока)

def retention():
    t = now(); out = {}
    with db() as c:
        if not c.execute("select pg_try_advisory_xact_lock(7133)").fetchone()["pg_try_advisory_xact_lock"]: return {}
        out["hw_history"] = c.execute("delete from hw_history where ts < ?", (t - HIST_DAYS * 86400,)).rowcount
        out["hw_history_cap"] = c.execute("""delete from hw_history h using (select ctid from (select ctid, row_number() over (partition by id order by ts desc) n
            from hw_history) z where n > ?) x where h.ctid = x.ctid""", (HIST_PER_PC,)).rowcount
        out["part_events"] = c.execute("delete from part_events where ts < ?", (t - HIST_DAYS * 86400,)).rowcount
        out["parts"] = c.execute("delete from parts p where removed_at > 0 and removed_at < ? and not exists (select 1 from part_events e where e.part_id=p.id)",
                                 (t - GONE_DAYS * 86400,)).rowcount
    if any(out.values()): print("[retention] " + ", ".join(f"{k} −{v}" for k, v in out.items() if v), flush=True)
    return out

def _ret_loop():
    import time as _t
    _t.sleep(300)
    while True:
        try: retention()
        except Exception as e: print(f"[retention] {e}", flush=True)
        _t.sleep(86400)

def start_background():
    if E("RDS_ROLE", "") == "agent" or E("RDS_NO_BUILDER"): return
    import threading
    threading.Thread(target=_ret_loop, daemon=True).start()
