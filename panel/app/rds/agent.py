"""RDS-панель: агент RDS на ПК: регистрация установщиком, ключ агента, опрос команд, отчёты."""
import asyncio
import base64
import hashlib
import hmac
import re
import threading
from fastapi import HTTPException
from fastapi import Request
from fastapi import APIRouter
from rds.config import ONLINE_SEC, REG_TOKEN
from rds.db import db
from rds.util import ID_RX, _b64, body_json, clip, now, secrets_token
from rds.security import admin_log
from rds.builder import HWV_UNIX, HWV_WIN, current_version
from rds.settings import power_cfg, power_text, setting
from rds.client_api import upsert
from rds.netinfo import ip_fields, ip_ok
from rds.hardware import apply_hw, hw_fields
from rds.groups import set_dev_groups

router = APIRouter()


FRESH_SEC = 1800   # запись ПК младше 30 минут без ключа агента и без отчёта установщика считается новой установкой

@router.post("/api/rds/register")
async def register(req: Request):
    j = await body_json(req)
    i = str(j.get("id", ""))
    if not ID_RX.match(i): raise HTTPException(400, "bad id")
    rebind_by_key(i, str(j.get("akey") or ""))   # переустановка на ПК, у которого сменился ID RustDesk
    with db() as c: known = c.execute("select coalesce(agent_key_sha,'') as k, installed_at, first_seen, coalesce(removed_at,0) as removed_at from devices where id=?", (i,)).fetchone()
    gone = bool(known) and bool(known["removed_at"])   # 1.0.17: клиент удаляли из панели — ПК возвращается как новый: без групп и прежнего приглашения
    if gone:
        with db() as c:
            c.execute("delete from device_groups where id=?", (i,))
            c.execute("update devices set removed_at=0, group_name='', invited_by='', invited_via='', invited_at=0, agent_revoked=0, agent_key_sha='', "
                      "cmd='', cmd_result='' where id=?", (i,))
    # RustDesk сразу после установки сам отмечается в панели (heartbeat) и заводит запись раньше, чем установщик пришлёт
    # отчёт. Такая запись — без ключа агента, ни разу не регистрировалась установщиком и появилась только что:
    # это та же новая установка (иначе в строгом режиме отчёт отклонялся — без пароля и без группы из приглашения)
    fresh = bool(known) and not known["k"] and not known["installed_at"] and now() - int(known["first_seen"] or 0) < FRESH_SEC
    if not known or fresh or gone:   # новый ПК: общий токен + час на привязку агента (его первый запрос получит ключ)
        if not REG_TOKEN or not hmac.compare_digest(str(j.get("token", "")), REG_TOKEN): raise HTTPException(403)
    else:           # уже известный: привязанный — только своим ключом (переустановка на том же ПК)
        agent_auth(j)
    master = bool(j.get("master"))
    # подробную ОС («windows / Windows 11 Pro - 11 (28000)») присылает сам RustDesk в /api/sysinfo — не затираем её
    # коротким «windows» установщика; sysinfo_at=NULL — при следующем heartbeat панель попросит RustDesk прислать данные заново
    with db() as c: row = c.execute("select os from devices where id=?", (i,)).fetchone()
    f = dict(hostname=clip(j.get("hostname")), username=clip(j.get("username")),
             master=int(master), password=clip(j.get("password"), 64) if master else "",
             installed_at=now(), source="installer", sysinfo_at=None, **ip_fields(req))
    if j.get("username"): f["inst_user"] = clip(j.get("username"), 120)
    # что сообщил сам установщик (локальный адрес сетевой карты и внешний через rd01/whoami) — точнее адреса запроса
    hw = hw_fields(j)
    if "want_master" in j: f["want_master"] = 1 if j.get("want_master") in (True, 1, "1", "true") else 0   # какой вариант скачали
    if not row or " / " not in (row["os"] or ""): f["os"] = clip(j.get("os"), 20)
    if not known or fresh: f["agent_bind_until"] = str(now() + 3600)
    if (not known or fresh or gone) and setting("quarantine", "0") == "1":   # 1.0.18: карантин — новый ПК ждёт принятия
        f["pending"], f["pending_at"] = 1, now()
    upsert(i, **f); apply_hw(i, hw)
    # установка по ссылке rd01/#группа: метка из установщика, иначе — по IP, с которого скачали пакет
    gb = re.sub(r"[^A-Za-z0-9_-]", "", str(j.get("group_b64") or ""))[:200]; grp = None
    if gb:
        try: key = base64.urlsafe_b64decode(gb + "=" * (-len(gb) % 4)).decode("utf-8")
        except Exception: key = ""
        grp = pub_target(key, i) if key else None
        dead = None if grp else dead_invite_info(key)
        if dead: admin_log(dead[0], req_ip(req), "установка по использованному приглашению отклонена", f"{i} → {dead[1]} ({key}: {dead[2]})")
    if not gb: grp = dl_group_for([req_ip(req), ip_ok(str(j.get("ext_ip") or ""))], i)   # метки нет — .deb/.pkg, скачанный по ссылке
    t, grp = grp, (grp or {}).get("group")
    if grp:
        with db() as c:
            via = t["key"] if t["by"] else "#" + t["key"]
            r = c.execute("select coalesce(invited_by,''), coalesce(invited_via,'') from devices where id=?", (i,)).fetchone()
            # 1.0.17: одноразовое приглашение занимает первый ПК; второй ПК по той же ссылке в группу не попадает
            if not consume_invite(c, t, i, again=bool(r and r[1] == via)): grp = None
        if not grp: admin_log(t["by"] or "?", req_ip(req), "установка по использованному приглашению отклонена", f"{i} → {t['group']} ({t['key']})")
    if grp:
        with db() as c:
            cur = [r[0] for r in c.execute("select group_name from device_groups where id=?", (i,))]
            if grp not in cur: set_dev_groups(i, cur + [grp], c)
            # 1.0.13: кто пригласил — личный код (i-…); общая ссылка/код группы — «#группа»; первое приглашение не перезаписывается
            r = c.execute("select coalesce(invited_by,''), coalesce(invited_via,'') from devices where id=?", (i,)).fetchone()
            if r and not r[0] and (t["by"] or not r[1]):
                c.execute("update devices set invited_by=?, invited_via=?, invited_at=? where id=?", (t["by"], via, now(), i))
        if t["by"]: admin_log(t["by"], req_ip(req), "ПК установлен по приглашению" + ("" if t.get("multi", True) else " (одноразовому)"), f"{i} → {grp}")
    return {"ok": True, "group": grp or ""}

@router.post("/api/rds/hwinfo")
async def hwinfo(req: Request):
    """Обновить железо/IP/MAC уже установленного ПК без переустановки RustDesk (команда «обновить данные»)."""
    j = await body_json(req); ipf = ip_fields(req)
    return await asyncio.to_thread(_hwinfo_sync, j, ipf)   # 1.0.33: разбор отчёта и запись — не в цикле событий

def _hwinfo_sync(j, ipf):
    i = str(j.get("id", ""))
    if not ID_RX.match(i): raise HTTPException(400, "bad id")
    with db() as c: known = c.execute("select 1 from devices where id=?", (i,)).fetchone()
    if not known: raise HTTPException(404, "ПК с таким ID нет в панели — установите RustDesk с rd01")
    i, nk = agent_auth(j, bind=True)
    f = hw_fields(j); f.update({k: v for k, v in ipf.items() if k == "ext_ip" and "ext_ip" not in f})
    ch = apply_hw(i, f)
    if "software" in f: _learn_names(i, f["software"])
    threading.Thread(target=ad_person, args=(i,), daemon=True).start()
    return {"ok": True, "updated": sorted(f), "changed": ch, **({"akey_new": nk} if nk else {})}

# Кнопка ставит devices.cmd='update'; агент на ПК (задание/таймер, раз в 5 мин) спрашивает /api/rds/poll,
# получает команду (cmd → 'running'), обновляет RustDesk и сообщает /api/rds/cmdresult.
def _ak_sha(k): return hashlib.sha256(("rds-agent-key:" + k).encode()).hexdigest()

AGENT_AT_STEP = 120   # 1.0.33: как часто обновлять devices.agent_at (с). «Агент на связи» в списке — моложе 300 с

def agent_strict(): return setting("agent_key_strict", "0") == "1"

# ID RustDesk на одном и том же ПК может смениться (Linux: служба запустила процесс в сеансе экрана входа или
# другого пользователя со своим конфигом). Ключ агента доказывает, что это тот же компьютер: переносим запись.
REBIND_LIVE = ("uuid", "username", "version", "last_seen", "last_ip", "sysinfo_at", "logged_user")
def rebind_device(old, new):
    """Перенести ПК old → new (тот же ключ агента): строка devices, группы, избранное, задания, история, журнал."""
    if old == new or not ID_RX.match(old) or not ID_RX.match(new): return False
    with db() as c:
        o = c.execute("select * from devices where id=?", (old,)).fetchone()
        if not o: return False
        n = c.execute("select * from devices where id=?", (new,)).fetchone()
        live = {k: n[k] for k in REBIND_LIVE if n and n[k] not in (None, "", 0, "0")}
        if n and n["agent_key_sha"] and n["agent_key_sha"] != o["agent_key_sha"]: return False   # чужой привязанный ПК не трогаем
        c.execute("delete from devices where id=?", (new,))
        c.execute("update devices set id=? where id=?", (new, old))
        if live: c.execute("update devices set " + ", ".join(f"{k}=?" for k in live) + " where id=?", (*live.values(), new))
        for t in ("device_groups", "favs"):
            key = "group_name" if t == "device_groups" else "username"
            c.execute(f"insert into {t}(id, {key}) select ?, {key} from {t} where id=? on conflict do nothing", (new, old))
            c.execute(f"delete from {t} where id=?", (old,))
        c.execute("update sw_jobs set device_id=? where device_id=?", (new, old))
        c.execute("update hw_history set id=? where id=?", (new, old))
        c.execute("update audit set id=? where id=?", (new, old))
        grp = [r[0] for r in c.execute("select group_name from device_groups where id=?", (new,))]
        if grp: set_dev_groups(new, grp, c)   # devices.group_name = первая группа
    print(f"[agent] ID ПК сменился: {old} → {new} — запись перенесена", flush=True)
    admin_log("агент", "-", "ID ПК сменился, запись перенесена (тот же ключ агента)", f"{old} → {new} · {o['hostname'] or ''}")
    return True

def rebind_by_key(i, ak):
    """Ключ агента принадлежит другому ПК → это тот же компьютер с новым ID RustDesk: перенести запись на i."""
    if not ak or not ID_RX.match(i): return False
    with db() as c:
        cur = c.execute("select agent_key_sha from devices where id=?", (i,)).fetchone()
        if cur and cur["agent_key_sha"]: return False   # у этого ID уже свой ключ — переносить нечего
        r = c.execute("select id from devices where agent_key_sha=? and id<>?", (_ak_sha(ak), i)).fetchone()
    if not r: return False
    return rebind_device(r["id"], i)

def dedupe_by_uuid(i, hostname):
    """Защита от дублей без агента: новый ID с тем же uuid RustDesk (системный ID машины) и тем же именем ПК,
    что у известного ПК, который сейчас НЕ на связи, — это тот же компьютер (сменился ID): перенести запись.
    Если старый ПК на связи — это клон (у клонов ВМ uuid одинаковый), не склеиваем."""
    hn = (hostname or "").strip().lower()
    if not hn or not ID_RX.match(i): return False
    with db() as c:
        cur = c.execute("select uuid, agent_key_sha from devices where id=?", (i,)).fetchone()
        if not cur or not (cur["uuid"] or "").strip() or cur["agent_key_sha"]: return False
        o = c.execute("select id from devices where uuid=? and id<>? and lower(coalesce(hostname,''))=? "
                      "and coalesce(last_seen,0) < ? order by coalesce(last_seen,0) desc limit 1",
                      (cur["uuid"], i, hn, now() - ONLINE_SEC * 3)).fetchone()
    return bool(o) and rebind_device(o["id"], i)

def agent_auth(j, bind=False):
    """Агент ПК → панель. Привязанный ПК (agent_key_sha) — только своим ключом akey, общий токен не принимается.
    Не привязанный — общим REG_TOKEN (он есть в публичных скриптах), и если агент умеет хранить ключ (ak=1)
    и bind=True, панель выдаёт ему новый ключ (возвращается вторым значением, агент сохраняет его из akey_new).
    Строгий режим (настройка agent_key_strict): без ключа — только ПК с открытым окном привязки
    (новая установка или «Разрешить привязку агента» в панели)."""
    i = str(j.get("id", ""))
    if not ID_RX.match(i): raise HTTPException(400, "bad id")
    ak = str(j.get("akey") or "")
    rebind_by_key(i, ak)   # тот же ПК пришёл с новым ID — сначала перенести запись
    with db() as c: r = c.execute("select agent_key_sha, agent_bind_until, coalesce(agent_revoked,0) as agent_revoked from devices where id=?", (i,)).fetchone()
    if r and r["agent_key_sha"]:
        if ak and hmac.compare_digest(_ak_sha(ak), r["agent_key_sha"]): return i, None
        print(f"[agent] {i}: неверный ключ агента", flush=True); raise HTTPException(403, "bad agent key")
    if not REG_TOKEN or not hmac.compare_digest(str(j.get("token", "")), REG_TOKEN): raise HTTPException(403)
    if not r: return i, None
    open_win = int(r["agent_bind_until"] or 0) > now()
    if r["agent_revoked"] and not open_win: raise HTTPException(403, "agent revoked")   # привязку отозвал администратор
    if agent_strict() and not open_win: raise HTTPException(403, "agent not bound")
    if bind and j.get("ak") in (1, True, "1", "true"):
        k = secrets_token(32)
        with db() as c:
            n = c.execute("update devices set agent_key_sha=?, agent_key_at=?, agent_bind_until='', agent_revoked=0 where id=? and coalesce(agent_key_sha,'')=''",
                          (_ak_sha(k), str(now()), i)).rowcount
        if n: print(f"[agent] {i}: агент привязан (выдан ключ)", flush=True); return i, k
        raise HTTPException(403, "bad agent key")   # параллельный запрос успел привязать
    return i, None

def _client_auth(j): return agent_auth(j)[0]

_AGV = {}
def agent_versions():
    """sha256 сборок Rust-агента (static/agent): agv_win / agv_linux — агент сверяет со своим и обновляется."""
    from rds.client_page import AGENT_DIR
    out = {}
    for k, n in (("agv_win", "rds-agent.exe"), ("agv_linux", "rds-agent-linux")):
        f = AGENT_DIR / n
        try: st = f.stat()
        except OSError: continue
        key = (st.st_mtime_ns, st.st_size)
        if _AGV.get(n, (None,))[0] != key: _AGV[n] = (key, hashlib.sha256(f.read_bytes()).hexdigest())
        out[k] = _AGV[n][1]
    return out

@router.post("/api/rds/poll")
async def rds_poll(req: Request):
    j = await body_json(req); h = clip(req.headers.get("host"), 100)
    return await asyncio.to_thread(_rds_poll_sync, j, h)   # 1.0.33: БД синхронная — в поток, цикл событий не ждёт

def _rds_poll_sync(j, h):
    i, nk = agent_auth(j, bind=True)
    with db() as c: c.execute("update devices set agent_host=? where id=? and coalesce(agent_host,'')<>?", (h, i, h))
    r = _rds_poll(i, j)
    if nk: r = {**(r or {}), "akey_new": nk}
    return r

def _rds_poll(i, j):
    rdv = clip(j.get("rdv"), 40).strip()   # версия RustDesk от агента: sysinfo шлёт только клиент, подключённый к серверу
    if re.fullmatch(r"\d+(\.\d+){1,3}", rdv):
        with db() as c: c.execute("update devices set version=? where id=? and coalesce(version,'')<>?", (rdv, i, rdv))
    ver = {"hwv_win": HWV_WIN, "hwv_unix": HWV_UNIX, **agent_versions()}   # агент обновит сборщик (и Rust-агент — себя), если версия другая
    with db() as c:
        r = c.execute("select cmd, cmd_at, agent_at from devices where id=?", (i,)).fetchone()
        if not r: return {}
        try: last = int(r["agent_at"] or 0)
        except ValueError: last = 0
        if now() - last >= AGENT_AT_STEP: c.execute("update devices set agent_at=? where id=?", (str(now()), i))
        cmd, at = r["cmd"] or "", int(r["cmd_at"] or 0)
        if cmd == "running" and now() - at > 1800:      # агент пропал посреди обновления
            c.execute("update devices set cmd='', cmd_result=? where id=?", ("ошибка: обновление не завершилось за 30 мин", i)); return ver
        if cmd in ("shutdown", "reboot"):
            c.execute("update devices set cmd='', cmd_at=? where id=?", (str(now()), i))
            pc = power_cfg()   # задержка и текст из меню ☰ (строки — агент на sh разбирает JSON sed-ом)
            return {"cmd": cmd, "delay": str(pc[cmd + "_delay"]), "msg_b64": _b64(power_text(cmd, pc))}
        if cmd == "remove":   # 1.0.17: удалить клиент с ПК (кнопка в карточке Hardware)
            c.execute("update devices set cmd='removing', cmd_at=? where id=?", (str(now()), i))
            return {"cmd": "remove"}
        if cmd == "removing":
            if now() - at > 1800: c.execute("update devices set cmd='', cmd_result=? where id=?", ("ошибка: удаление клиента не подтверждено за 30 мин", i))
            return ver
        if cmd == "hw":   # «Обновить данные» из карточки Hardware: агент сразу запускает сбор
            c.execute("update devices set cmd='', cmd_at=? where id=?", (str(now()), i))
            return {"cmd": "hw", **ver}
        if cmd != "update":
            job = _next_job(c, i)
            out = {**ver, **poll_info(c, i)}   # 1.0.34: запрос на удалённый сеанс / открытый сеанс
            return {"job": job, **out} if job else out
        c.execute("update devices set cmd='running', cmd_at=? where id=?", (str(now()), i))
    return {"cmd": "update", "version": current_version() or ""}

@router.post("/api/rds/cmdresult")
async def rds_cmdresult(req: Request):
    j = await body_json(req); i = _client_auth(j)
    ver = clip(j.get("version"), 40).strip(); ok = bool(j.get("ok")); act = str(j.get("action") or "update")
    if act == "remove":   # 1.0.17: агент удалил клиент (или не смог)
        if ok:
            upsert(i, cmd="", cmd_at=str(now()), cmd_result="клиент удалён с ПК", removed_at=now(), agent_key_sha="", agent_bind_until="")
            admin_log("агент", req_ip(req), "клиент удалён с ПК", i)
        else:
            upsert(i, cmd="", cmd_at=str(now()), cmd_result="ошибка удаления клиента: " + (clip(j.get("msg"), 200) or "неизвестно"))
        print(f"[remove] {i}: {'ok' if ok else j.get('msg')}", flush=True); return {"ok": True}
    if act in ("shutdown", "reboot"):
        d = power_cfg()[act + "_delay"]   # «через N с» читает обратный отсчёт в панели
        res = {"shutdown": "выключается", "reboot": "перезагружается"}[act] + f" (через {d} с)"
        upsert(i, cmd="", cmd_at=str(now()), cmd_result=res); print(f"[power] {i}: {act}", flush=True); return {"ok": True}
    res = f"обновлено до {ver}" if ok else "ошибка: " + (clip(j.get("msg"), 200) or "неизвестно")
    f = {"cmd": "", "cmd_at": str(now()), "cmd_result": res}
    if ok and ver: f["version"] = ver
    upsert(i, **f)
    print(f"[update] {i}: {res}", flush=True)
    return {"ok": True}


def _link():
    """Имена из модулей, которые загружаются позже этого (нужны только при вызове функций).
    Вызывается из main.py, когда загружены все модули: так нет круговых импортов."""
    global _learn_names, _next_job, poll_info, ad_person, consume_invite, dead_invite_info, dl_group_for, pub_target, req_ip
    from rds.invite import consume_invite, dead_invite_info, dl_group_for, pub_target, req_ip
    from rds.devices import ad_person
    from rds.software import _learn_names, _next_job
    from rds.remote import poll_info
