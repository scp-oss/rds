"""RDS-панель: админка: устройства и действия с ними."""
import json
import socket
import sqlite3
import threading
from fastapi import HTTPException
from fastapi import Request
from fastapi import APIRouter
from fastapi import Response
from urllib.parse import urlparse
from rds.config import API_URL, CLIENT_URL, D, DIST, HBBS_DB, ONLINE_SEC, RDS_HOST
from rds.db import db
from rds.util import ID_RX, body_json, clip, now
from rds.security import _ip, admin_log, csrf, seen_map, session_user, stepup, via_token
from rds.ad import ad_cfg, ad_lookup
from rds.builder import STATE, current_version, cycle, server_key
from rds.panel_auth import admin_only, need_perm, panel_user, perm_devices, perms
from rds.client_api import upsert
from rds.netinfo import HAIRPIN_IP, ISP, MAC_RX, ip_ok, is_private, isp_name, isp_on
from rds.hardware import dev_platform, key_search_text
from rds.groups import dev_groups, visible_devices

router = APIRouter()


def hbbs_peers():
    if not HBBS_DB.exists(): return {}
    try:
        c = sqlite3.connect(f"file:{HBBS_DB}?mode=ro", uri=True, timeout=5)
        out = {r[0]: (r[1], r[2]) for r in c.execute("select id, created_at, info from peer")}
        c.close(); return out
    except sqlite3.Error:
        return {}

API_HOST = urlparse(API_URL).netloc.lower()

@router.get("/admin/api/devices")
def devices(req: Request):
    u = panel_user(req); me = u["username"]; adm = bool(u["is_admin"])
    rows = [dict(r) for r in visible_devices(u)]; dg = dev_groups(); kd = perm_devices(u, "keys")   # полные ключи — где есть право (None — админ)
    with db() as c: unames = {r[0]: r[1] or "" for r in c.execute("select username, display_name from users")}   # имя пользователя панели — для поиска
    with db() as c:
        favs = {r[0] for r in c.execute("select id from favs where username=?", (me,))}
        hwch = {r[0]: r[1] for r in c.execute("select id, max(ts) from hw_history where ts>? group by id", (now() - 14 * 86400,))}
    peers = hbbs_peers(); t = now(); res = []
    seen = seen_map(r["id"] for r in rows)
    isp = isp_on() and bool(ISP["orgs"])
    for r in rows:
        if seen.get(r["id"], 0) > (r["last_seen"] or 0): r["last_seen"] = seen[r["id"]]
        r["has_password"] = bool(r.pop("password")); r["online"] = bool(r["last_seen"] and t - r["last_seen"] < ONLINE_SEC)
        r["in_hbbs"] = r["id"] in peers; r["fav"] = r["id"] in favs; r["hw_changed"] = hwch.get(r["id"])
        r["has_hw"] = bool(r.get("hw_cpu") or r.get("cpu")); r["sw_count"] = int(r.get("sw_count") or 0)
        r["agent_ok"] = now() - int(r.get("agent_at") or 0) < 300
        r["agent_bound"] = bool(r.pop("agent_key_sha", "")); r.pop("agent_key_at", None); r.pop("agent_bind_until", None)
        # ключи Windows/Office в список не отдаём (раньше уходили целиком всем, кто видит ПК); для поиска — kq:
        # коды продукта и последние 5 символов ключа — всем, полные ключи — только администратору (как в карточке ПК)
        r["kq"] = key_search_text(r.pop("keys", None), kd is None or r["id"] in kd)
        r["owner_name"] = unames.get(r.get("owner") or "", "")
        r["invited_name"] = unames.get(r.get("invited_by") or "", "")
        r["inst_user"] = r.get("inst_user") or r.get("username") or ""
        r["groups"] = dg.get(r["id"], [])
        ah, rh = (r.get("agent_host") or "").lower(), (r.get("rd_host") or "").lower()   # 1.0.18: ходит ли ПК на старый адрес панели
        r["old_addr"] = bool((ah and ah != API_HOST) or (rh and rh != API_HOST))
        lu = str(r.get("logged_user") or ""); dom = lu.split("\\")[0] if "\\" in lu else ""
        r["domain"] = dom if dom and dom.lower() != str(r.get("hostname") or "").lower() else ""
        if isp:
            lip = r.get("last_ip") or ""
            r["isp"] = isp_name(r.get("ext_ip") or ("" if is_private(lip) else lip))
        # результат последней команды показываем ограниченное время: «выключается/перезагружается» — 10 мин
        # (дальше это уже не новость), остальное (обновление, ошибка, отмена) — сутки; в базе он остаётся
        if r.get("cmd_result") and not r.get("cmd"):
            age = t - int(r.get("cmd_at") or 0)
            if age > (600 if r["cmd_result"].startswith(("выключается", "перезагружается")) else 86400): r["cmd_result"] = ""
        res.append(r)
    known = {r["id"] for r in rows}
    for pid, (created, info) in (peers.items() if adm else []):
        if pid in known: continue
        try: ip = json.loads(info or "{}").get("ip", "").replace("::ffff:", "")
        except ValueError: ip = ""
        res.append({"id": pid, "source": "hbbs", "hostname": "", "os": "", "version": "", "online": False,
                    "installed_at": None, "created_at": created, "last_ip": ip, "has_password": False, "master": None,
                    "note": "", "in_hbbs": True})
    # у ПК в сети last_seen меняется с каждым heartbeat — сортировать их по нему нельзя (строки прыгали);
    # в сети — по имени, не в сети — по времени последнего появления
    res.sort(key=lambda r: (not r.get("fav"), not r["online"], r["source"] == "hbbs",
                            0 if r["online"] else -(r.get("last_seen") or r.get("installed_at") or 0),
                            (r.get("hostname") or "").lower(), r["id"]))
    # 1.0.33: готовый JSON мимо jsonable_encoder FastAPI (на 10 000 ПК он один занимал ~1,5 с)
    return Response(json.dumps({"devices": res, "now": t, "latest": current_version() or ""}, ensure_ascii=False, separators=(",", ":"), default=str), media_type="application/json")

@router.post("/admin/api/devices/{i}/wake")
def device_wake(i: str, req: Request):
    """Разбудить ПК (Wake-on-LAN). Работает для ПК в локальной сети сервера; MAC сообщает установщик."""
    need_perm(req, "power", i); csrf(req)
    with db() as c: r = c.execute("select mac, local_ip from devices where id=?", (i,)).fetchone()
    if not r or not r["mac"]: raise HTTPException(400, "MAC-адрес неизвестен — переустановите RustDesk новым установщиком")
    sent = wake_on_lan(r["mac"], r["local_ip"] or "")
    if not sent: raise HTTPException(500, "Не удалось отправить пакет")
    return {"ok": True, "mac": r["mac"], "sent": sent}

@router.get("/admin/api/devices/{i}/password")
def device_password(i: str, req: Request):
    u = panel_user(req)
    p = perms(u)
    if not p["direct"]: raise HTTPException(403, "Прямое подключение выключено")
    if not u["is_admin"]:
        if i not in {d["id"] for d in visible_devices(u)}: raise HTTPException(404)
        if i not in perm_devices(u, "password"): raise HTTPException(403, "Нет доступа к паролям — попросите администратора")
    with db() as c: r = c.execute("select password from devices where id=?", (i,)).fetchone()
    if not r: raise HTTPException(404)
    return {"password": r["password"] or ""}

@router.post("/admin/api/devices/{i}/note")
async def device_note(i: str, req: Request):
    need_perm(req, "edit", i); csrf(req); j = await body_json(req)
    upsert(i, note=clip(j.get("note"), 500)); return {"ok": True}

@router.delete("/admin/api/devices/{i}")
def device_delete(i: str, req: Request):
    need_perm(req, "delete", i); csrf(req); stepup(req, "удаление ПК")
    with db() as c: c.execute("delete from devices where id=?", (i,)); c.execute("delete from device_groups where id=?", (i,))
    return {"ok": True}

@router.get("/admin/api/status")
def status(req: Request):
    admin_only(req)
    v = STATE["version"] or current_version()
    files = sorted(p.name for p in (DIST / v).iterdir()) if v and (DIST / v).is_dir() else []
    files += sorted(p.name + " (macOS-VM)" for p in (D / "macpkg").glob("*.pkg"))
    return {**STATE, "files": files, "rds_host": RDS_HOST, "api": API_URL, "client_url": CLIENT_URL, "key": server_key()}

@router.post("/admin/api/devices/{i}/agent-reset")
def device_agent_reset(i: str, req: Request):
    """Сбросить привязку агента (переустановка ОС / замена ПК): следующий запрос агента в течение часа получит новый ключ."""
    admin_only(req); csrf(req); stepup(req, "сброс ключа агента")
    with db() as c:
        n = c.execute("update devices set agent_key_sha='', agent_key_at='', agent_bind_until=?, agent_revoked=0 where id=?", (str(now() + 3600), i)).rowcount
    if not n: raise HTTPException(404)
    print(f"[agent] {i}: привязка сброшена администратором", flush=True)
    return {"ok": True}

@router.post("/admin/api/devices/{i}/agent-revoke")
def device_agent_revoke(i: str, req: Request):
    """Отозвать привязку агента: ключ удаляется, окно привязки закрывается, агент этого ПК отклоняется
    (и старым ключом, и общим токеном), пока администратор не нажмёт «Разрешить привязку»."""
    admin_only(req); csrf(req); stepup(req, "отзыв привязки агента")
    with db() as c:
        n = c.execute("update devices set agent_key_sha='', agent_key_at='', agent_bind_until='', agent_revoked=1 where id=?", (i,)).rowcount
    if not n: raise HTTPException(404)
    admin_log(session_user(req)["username"], req.client.host if req.client else "", "отозвана привязка агента", i)
    print(f"[agent] {i}: привязка отозвана администратором", flush=True)
    return {"ok": True}

@router.post("/admin/api/devices/{i}/agent-bind")
def device_agent_bind(i: str, req: Request):
    """Разрешить привязку агента у ПК, который ещё НЕ привязан (строгий режим отклоняет его агент).
    Окно 15 мин: первый запрос агента с общим токеном получит свой ключ. Ключ уже привязанного ПК не трогается.
    Из панели — с подтверждением 2FA; по API — только токеном с правом «привязка агентов»."""
    admin_only(req); csrf(req)
    tok = via_token(req)
    if tok:
        if tok["scope"] not in ("bind", "write_bind"): raise HTTPException(403, "Нужен API-токен с правом «привязка агентов»")
        admin_log(session_user(req)["username"], req.client.host if req.client else "", f"разрешение привязки агента (API-токен {tok['prefix']}…)", i, 1)
    else:
        stepup(req, "разрешение привязки агента")
    with db() as c:
        if not c.execute("select 1 from devices where id=?", (i,)).fetchone(): raise HTTPException(404)
        n = c.execute("update devices set agent_bind_until=? where id=? and coalesce(agent_key_sha,'')=''", (str(now() + 900), i)).rowcount
    if not n: raise HTTPException(409, "ПК уже привязан — для переустановки системы используйте сброс ключа")
    print(f"[agent] {i}: открыто окно привязки на 15 мин", flush=True)
    return {"ok": True, "until": now() + 900}

@router.post("/admin/api/rebuild")
def rebuild(req: Request):
    admin_only(req); csrf(req)
    threading.Thread(target=cycle, kwargs={"force": True}, daemon=True).start(); return {"ok": True}
def mac_ok(v):
    m = MAC_RX.match(str(v or "").strip())
    if not m or m.group(0).replace(":", "").replace("-", "").strip("0") == "": return ""
    return ":".join(x.lower() for x in m.groups())

def wake_on_lan(mac, local_ip=""):
    """Magic packet: 6×FF + 16×MAC, широковещательно на UDP 9 и 7 (и на broadcast /24 сети ПК, если она известна)."""
    pkt = b"\xff" * 6 + bytes.fromhex(mac.replace(":", "")) * 16
    targets = {"255.255.255.255"}
    if local_ip and is_private(local_ip) and local_ip.count(".") == 3: targets.add(local_ip.rsplit(".", 1)[0] + ".255")
    if HAIRPIN_IP.count(".") == 3: targets.add(HAIRPIN_IP.rsplit(".", 1)[0] + ".255")
    sent = []
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as so:
        so.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        for t in sorted(targets):
            for port in (9, 7):
                try: so.sendto(pkt, (t, port)); sent.append(f"{t}:{port}")
                except OSError: pass
    return sent

def ad_person(i):
    """ПК в домене (вошёл ДОМЕН\\user, домен ≠ имя ПК) и панель введена в AD/FreeIPA → displayName пользователя в person_ad."""
    try:
        with db() as c: r = c.execute("select hostname, logged_user, inst_user, username from devices where id=?", (i,)).fetchone()
        if not r: return
        lu = str(r["logged_user"] or "")
        if "\\" not in lu or lu.split("\\")[0].lower() == str(r["hostname"] or "").lower(): return
        cfg = ad_cfg()
        if cfg.get("enabled") != "1" or not cfg.get("url"): return
        found = ad_lookup(cfg, lu)
        if found and found[2]: upsert(i, person_ad=clip(found[2], 120))
    except Exception as e:
        print(f"[ad] имя пользователя ПК {i}: {e}", flush=True)

@router.post("/admin/api/devices/{i}/update")
def device_update(i: str, req: Request):
    need_perm(req, "update", i); csrf(req); stepup(req, "обновление RustDesk на ПК")
    with db() as c:
        r = c.execute("select version, agent_at from devices where id=?", (i,)).fetchone()
        if not r: raise HTTPException(404)
        c.execute("update devices set cmd='update', cmd_at=?, cmd_result='' where id=?", (str(now()), i))
    agent = int(r["agent_at"] or 0)
    return {"ok": True, "latest": current_version(), "agent_ok": now() - agent < 300,
            "note": "" if now() - agent < 300 else "агент на этом ПК не отвечал последние 5 мин — задание выполнится, когда он появится (на старых установках выполните команду обновления данных от администратора)"}

@router.post("/admin/api/devices/{i}/power")
async def device_power(i: str, req: Request):
    """Выключить / перезагрузить ПК: команда агенту (заберёт в течение минуты)."""
    need_perm(req, "power", i); csrf(req); stepup(req, "выключение/перезагрузка ПК"); j = await body_json(req)
    act = str(j.get("action") or "")
    if act not in ("shutdown", "reboot"): raise HTTPException(400, "action: shutdown или reboot")
    with db() as c:
        r = c.execute("select agent_at from devices where id=?", (i,)).fetchone()
        if not r: raise HTTPException(404)
        c.execute("update devices set cmd=?, cmd_at=?, cmd_result='' where id=?", (act, str(now()), i))
    agent = int(r["agent_at"] or 0)
    return {"ok": True, "agent_ok": now() - agent < 300,
            "note": "" if now() - agent < 300 else "агент на этом ПК давно не отвечал — команда выполнится, когда он появится"}

@router.post("/admin/api/devices/{i}/accept")
def device_accept(i: str, req: Request):
    """1.0.18: принять ПК из карантина — он появится у пользователей своих групп."""
    admin_only(req); csrf(req); u = session_user(req)
    with db() as c:
        r = c.execute("select hostname, coalesce(pending,0) as p from devices where id=?", (i,)).fetchone()
        if not r: raise HTTPException(404)
        if not r["p"]: return {"ok": True}
        c.execute("update devices set pending=0 where id=?", (i,))
    admin_log(u["username"], _ip(req), "ПК принят (карантин)", f"{i} {r['hostname'] or ''}".strip()); return {"ok": True}

@router.post("/admin/api/devices/{i}/reject")
def device_reject(i: str, req: Request):
    """1.0.18: отклонить ПК из карантина — убрать из групп и удалить с него клиент (как «Удалить клиент»)."""
    admin_only(req); csrf(req); stepup(req, "отклонение ПК из карантина"); u = session_user(req)
    with db() as c:
        r = c.execute("select hostname, coalesce(pending,0) as p from devices where id=?", (i,)).fetchone()
        if not r: raise HTTPException(404)
        if not r["p"]: raise HTTPException(400, "ПК не в карантине")
        c.execute("delete from device_groups where id=?", (i,))
        c.execute("update devices set group_name='', cmd='remove', cmd_at=?, cmd_result='' where id=?", (str(now()), i))
    admin_log(u["username"], _ip(req), "ПК отклонён (карантин): клиент будет удалён", f"{i} {r['hostname'] or ''}".strip()); return {"ok": True}

@router.post("/admin/api/devices/{i}/remove-client")
def device_remove_client(i: str, req: Request):
    """1.0.17: удалить клиент с ПК. Агент при следующем опросе (раз в минуту, если ПК включён) удаляет RustDesk, его настройки
    и свои задания/таймеры, затем отчитывается; запись ПК в панели остаётся с пометкой «клиент удалён». Только администратор + 2FA."""
    admin_only(req); csrf(req); stepup(req, "удаление клиента с ПК"); u = session_user(req)
    with db() as c:
        r = c.execute("select agent_at, hostname, coalesce(removed_at,0) as removed_at from devices where id=?", (i,)).fetchone()
        if not r: raise HTTPException(404)
        if r["removed_at"]: raise HTTPException(400, "Клиент на этом ПК уже удалён")
        c.execute("update devices set cmd='remove', cmd_at=?, cmd_result='' where id=?", (str(now()), i))
    admin_log(u["username"], _ip(req), "удаление клиента с ПК (команда)", f"{i} {r['hostname'] or ''}".strip())
    agent = int(r["agent_at"] or 0)
    return {"ok": True, "agent_ok": now() - agent < 300,
            "note": "" if now() - agent < 300 else "ПК сейчас не на связи — клиент удалится, когда ПК включат"}

@router.post("/admin/api/devices/{i}/update/cancel")
def device_update_cancel(i: str, req: Request):
    need_perm(req, "update", i); csrf(req); upsert(i, cmd="", cmd_result="отменено"); return {"ok": True}

@router.get("/admin/api/devices/{i}/software")
def device_software(i: str, req: Request):
    need_perm(req, "hw", i)
    with db() as c: r = c.execute("select hostname, software, sw_at from devices where id=?", (i,)).fetchone()
    if not r: raise HTTPException(404)
    try: sw = json.loads(r["software"] or "[]")
    except ValueError: sw = []
    return {"id": i, "hostname": r["hostname"] or "", "software": sw, "sw_at": int(r["sw_at"] or 0) or None,
            "cmd_win": f"iex ((New-Object Net.WebClient).DownloadString('{CLIENT_URL}/hw.ps1'))", "cmd_unix": f"curl -fsSL {CLIENT_URL}/hw.sh | sudo sh"}

@router.get("/admin/api/software")
def software_inventory(req: Request):
    """Вкладка «ПО»: сводка установленного ПО по всем ПК — программа + ОС → версии и компьютеры."""
    admin_only(req)
    items, no_data = {}, []
    with db() as c: rows = c.execute("select id, hostname, os, software, sw_at, source from devices").fetchall()
    for r in rows:
        if r["source"] == "hbbs": continue
        try: sw = json.loads(r["software"] or "[]")
        except ValueError: sw = []
        if not sw and not str(r["sw_at"] or "").strip("0 "):
            no_data.append({"id": r["id"], "hostname": r["hostname"] or ""}); continue
        plat = dev_platform(r["os"])
        for a in sw if isinstance(sw, list) else []:
            n = str((a or {}).get("n") or "").strip()
            if not n: continue
            it = items.setdefault((plat, n), {"n": n, "p": str(a.get("p") or ""), "plat": plat, "versions": {}, "devices": []})
            v = str(a.get("v") or "")
            it["versions"][v] = it["versions"].get(v, 0) + 1
            it["devices"].append({"id": r["id"], "hostname": r["hostname"] or "", "v": v})
    out = sorted(items.values(), key=lambda x: (-len(x["devices"]), x["n"].lower()))
    return {"items": out, "no_data": no_data,
            "cmd_win": f"iex ((New-Object Net.WebClient).DownloadString('{CLIENT_URL}/hw.ps1'))", "cmd_unix": f"curl -fsSL {CLIENT_URL}/hw.sh | sudo sh"}

@router.post("/admin/api/devices/{i}/net")
async def device_net(i: str, req: Request):
    """Ручная правка MAC/локального IP из админки (пусто — стереть)."""
    admin_only(req); csrf(req); j = await body_json(req)
    f = {}
    if "mac" in j:
        m = str(j["mac"] or "").strip()
        if m and not mac_ok(m): raise HTTPException(400, "MAC в формате aa:bb:cc:dd:ee:ff")
        f["mac"] = mac_ok(m) if m else ""
    if "local_ip" in j:
        ip = str(j["local_ip"] or "").strip()
        if ip and not (ip_ok(ip) and is_private(ip)): raise HTTPException(400, "Локальный IP — адрес частной сети, например 192.168.0.10")
        f["local_ip"] = ip_ok(ip) if ip else ""
    if f: upsert(i, **f)
    return {"ok": True, **f}

@router.post("/admin/api/devices/{i}/person")
async def device_person(i: str, req: Request):
    """Имя и фамилия пользователя ПК (вписывает админ или право «edit»; для ПК в домене имя берётся из AD)."""
    need_perm(req, "edit", i); csrf(req); j = await body_json(req)
    upsert(i, person=" ".join(clip(j.get("person"), 120).split())); return {"ok": True}

@router.get("/admin/api/devices/with-software")
def devices_with_software(req: Request, q: str = ""):
    """Фильтр «Есть ПО»: ID видимых ПК, в списке программ которых есть q (без учёта регистра)."""
    u = need_perm(req, "hw"); q = clip(q, 80).strip().lower()
    if len(q) < 2: return {"ids": []}
    vis = perm_devices(u, "hw")
    if vis is None: vis = {d["id"] for d in visible_devices(u)}
    with db() as c:
        ids = [r[0] for r in c.execute("select id from devices where lower(coalesce(software,'')) like ?", ("%" + q.replace("%", "").replace("_", "") + "%",))]
    return {"ids": [i for i in ids if i in vis]}


@router.post("/admin/api/devices/{i}/fav")
async def device_fav(i: str, req: Request):
    """Звёздочка: избранное текущего администратора (в его адресной книге RustDesk — метка «⭐ Избранное»)."""
    u = panel_user(req); csrf(req); j = await body_json(req); me = u["username"]
    if not u["is_admin"] and i not in {d["id"] for d in visible_devices(u)}: raise HTTPException(404)
    with db() as c:
        if j.get("fav"): c.execute("insert or ignore into favs values(?,?)", (me, i))
        else: c.execute("delete from favs where username=? and id=?", (me, i))
    return {"ok": True}


@router.post("/admin/api/devices/update")
async def devices_bulk_update(req: Request):
    """Обновить RustDesk на выбранных ПК (то же, что кнопка в карточке): агент заберёт команду в течение 5 мин.
    По умолчанию пропускает ПК, где уже стоит версия сборки панели (all=1 — всем)."""
    u = need_perm(req, "update"); csrf(req); stepup(req, "обновление RustDesk на ПК (несколько)"); j = await body_json(req)
    ids = [str(i) for i in (j.get("ids") or []) if ID_RX.match(str(i))][:5000]
    if not u["is_admin"]:
        vis = perm_devices(u, "update"); ids = [i for i in ids if i in vis]
    latest = current_version() or ""; force = bool(j.get("all"))
    queued, same, noagent = 0, 0, []
    with db() as c:
        for i in ids:
            r = c.execute("select version, agent_at, hostname from devices where id=?", (i,)).fetchone()
            if not r: continue
            if not force and latest and str(r["version"] or "") == latest: same += 1; continue
            c.execute("update devices set cmd='update', cmd_at=?, cmd_result='' where id=?", (str(now()), i)); queued += 1
            if now() - int(r["agent_at"] or 0) > 86400: noagent.append(r["hostname"] or i)
    return {"ok": True, "queued": queued, "same": same, "latest": latest, "noagent": noagent[:50]}

@router.post("/admin/api/devices/delete")
async def devices_bulk_delete(req: Request):
    """Удалить выбранные устройства из панели (и старые записи из базы hbbs). RustDesk на самих ПК не трогается."""
    u = need_perm(req, "delete"); csrf(req); stepup(req, "удаление ПК (несколько)"); j = await body_json(req)
    ids = [str(i) for i in (j.get("ids") or []) if ID_RX.match(str(i))][:5000]
    if not u["is_admin"]:
        vis = perm_devices(u, "delete"); ids = [i for i in ids if i in vis]
    n_panel = n_hbbs = 0
    with db() as c:
        for i in ids:
            n_panel += c.execute("delete from devices where id=?", (i,)).rowcount; c.execute("delete from device_groups where id=?", (i,))
            c.execute("delete from favs where id=?", (i,))
    try:
        h = sqlite3.connect(HBBS_DB, timeout=10)
        for i in ids: n_hbbs += h.execute("delete from peer where id=?", (i,)).rowcount
        h.commit(); h.close()
    except sqlite3.Error:
        pass
    return {"ok": True, "panel": n_panel, "hbbs": n_hbbs}

