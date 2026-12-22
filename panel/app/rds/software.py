"""RDS-панель: программы: каталог и развёртывание на ПК."""
import base64
import hashlib
import hmac
import json
import os
import re
import urllib.parse
import urllib.request
from fastapi import HTTPException
from fastapi import Request
from fastapi.responses import FileResponse
from fastapi import APIRouter
from rds.config import API_URL, D
from rds.db import db
from rds.util import ID_RX, _b64, body_json, clip, now, secrets_token
from rds.security import _ip, admin_log, csrf, session_user, stepup
from rds.settings import setting
from rds.panel_auth import admin_only, need_perm, perm_devices
from rds.hardware import dev_platform
from rds.groups import visible_devices
from rds.agent import _client_auth

router = APIRouter()


PKG_DIR = D / "pkgs"
SW_KINDS = {"windows": ("msi", "exe", "ps1", "winget", "plugin"), "linux": ("pkg", "script", "plugin"), "mac": ("macpkg", "script", "plugin")}
FILE_KINDS = ("msi", "exe", "macpkg")   # установщик: загруженный файл, ссылка или файл из хранилища (soft:путь)
SW_ACTIONS = ("install", "upgrade", "uninstall", "auto")   # auto: стоит на ПК → обновить, нет → установить
JOB_TIMEOUT = 2 * 3600   # запасной срок для заданий без tmo (поставлены до 1.0.5)
def job_tmo():
    """Тайм-аут установщика на ПК, минуты (☰ Настройки → Задания ПО); агент останавливает установщик по нему."""
    try: v = int(setting("job_timeout_min", "30"))
    except ValueError: v = 30
    return max(5, min(480, v))
STALE_SQL = "status='running' and started_at < ? - coalesce(tmo * 60 + 1800, %d)" % JOB_TIMEOUT   # тайм-аут агента + 30 мин на ответ
STALE_MSG = "агент не сообщил результат (ПК выключен или агент старый)"

def _pkg_row(r):
    d = dict(r); d.pop("file", None); return d

def _installed_on(c, dev, p):
    """Стоит ли программа каталога на ПК — по списку установленного ПО от агента (имя для удаления или название)."""
    need = (p["detect_name"] or p["name"] or "").strip().lower()
    if not need: return False
    r = c.execute("select software from devices where id=?", (dev,)).fetchone()
    try: sw = json.loads((r["software"] if r else "") or "[]")
    except ValueError: return False
    return any(need in str((a or {}).get("n") or "").lower() for a in sw if isinstance(a, dict))

def _sw_names(raw):
    try: sw = json.loads(raw or "[]")
    except (ValueError, TypeError): return []
    return [str(a.get("n") or "").strip() for a in sw if isinstance(a, dict) and str(a.get("n") or "").strip()]

def _base_name(n):
    """«7-Zip 23.01 (x64)» → «7-Zip»: без версии имя подходит и к следующим версиям программы."""
    b = re.sub(r"\s+v?\d+(\.\d+)+\b.*$", "", n).strip(" -–(")
    return b if len(b) >= 3 else n

def _best_name(new, *hints):
    if len(new) == 1: return new[0]
    words = {w for w in re.findall(r"\w{3,}", " ".join(h or "" for h in hints).lower())}
    sc = sorted(((sum(w in n.lower() for w in words), n) for n in new), reverse=True)
    return sc[0][1] if sc and sc[0][0] > 0 and (len(sc) == 1 or sc[0][0] > sc[1][0]) else ""

def _learn_names(i, raw):
    """Имя в «Установленное ПО» пустое → после успешной установки берём программу, которая появилась на ПК."""
    after = _sw_names(raw)
    if not after: return
    with db() as c:
        for j in c.execute("select id, package_id, sw_before from sw_jobs where device_id=? and status='ok' and sw_before is not null", (i,)).fetchall():
            c.execute("update sw_jobs set sw_before=null where id=?", (j["id"],))
            p = c.execute("select id, name, detect_name, file_name, source from sw_packages where id=?", (j["package_id"],)).fetchone()
            if not p or (p["detect_name"] or "").strip(): continue
            try: before = set(json.loads(j["sw_before"] or "[]"))
            except ValueError: continue
            pick = _best_name([n for n in after if n not in before], p["name"], p["file_name"], p["source"] if len(p["source"] or "") < 200 else "")
            if not pick: continue
            dn = _base_name(pick)[:200]
            c.execute("update sw_packages set detect_name=? where id=? and coalesce(detect_name,'')=''", (dn, p["id"]))
            c.execute("update sw_jobs set msg=coalesce(msg,'') || ? where id=?", (f" · на ПК появилась «{pick}» — имя «{dn}» записано в каталог", j["id"]))
            print(f"[sw] {i}: программа каталога {p['id']} → имя «{dn}»", flush=True)

def _job_spec(p, action):
    """Снимок того, что агенту надо сделать (правка программы в каталоге не меняет уже поставленные задания)."""
    src = p["source"] or ""
    if p["kind"] in FILE_KINDS and not p["file"] and src.startswith("soft:"):   # файл из хранилища ПО: имя — из пути
        return {**_job_spec_raw(p, action), "fname": src.rsplit("/", 1)[-1]}
    return _job_spec_raw(p, action)

def _job_spec_raw(p, action):
    return {"kind": p["kind"], "action": action, "src": p["source"] or "", "args": p["install_args"] or "",
            "ukind": p["uninstall_kind"] or "", "uargs": p["uninstall_args"] or "", "name": p["detect_name"] or p["name"] or "",
            "cfg": p["config"] or "", "post": p["post_script"] or "", "file": p["file"] or "", "fname": p["file_name"] or "", "sha": p["sha256"] or ""}

def _next_job(c, i):
    """Самое старое задание ПК в очереди → running; для агента всё в base64 (PowerShell 2.0 без JSON-парсера)."""
    c.execute("update sw_jobs set status='error', msg=?, finished_at=? where device_id=? and " + STALE_SQL, (STALE_MSG, now(), i, now()))
    if c.execute("select 1 from sw_jobs where device_id=? and status='running'", (i,)).fetchone(): return None
    j = c.execute("select * from sw_jobs where device_id=? and status='queued' order by id limit 1", (i,)).fetchone()
    if not j: return None
    sp = json.loads(j["spec"] or "{}")
    tmo = job_tmo()
    try: tmo = max(tmo, min(480, int(sp.get("tmo") or 0)))   # плагин может просить больше (установка Office)
    except (TypeError, ValueError): pass
    c.execute("update sw_jobs set status='running', started_at=?, tmo=? where id=?", (now(), tmo, j["id"]))
    if sp.get("action") in ("install", "upgrade") and j["package_id"]:   # имя программы ещё не известно → запомнить, что стоит до установки
        p = c.execute("select detect_name from sw_packages where id=?", (j["package_id"],)).fetchone()
        r = c.execute("select software from devices where id=?", (i,)).fetchone()
        if p and not (p["detect_name"] or "").strip() and r and (r["software"] or "").strip():
            c.execute("update sw_jobs set sw_before=? where id=?", (json.dumps(_sw_names(r["software"]), ensure_ascii=False), j["id"]))
    url = f"{API_URL}/api/rds/pkgfile/{j['id']}/{j['secret']}" if sp.get("file") else (sp.get("src") if re.match(r"^https?://", sp.get("src") or "") else "")
    if not url and sp.get("kind") in FILE_KINDS and str(sp.get("src") or "").startswith("soft:"):   # файл хранилища — по адресу этого задания
        url = f"{API_URL}/api/rds/soft/{j['id']}/{j['secret']}/" + urllib.parse.quote(sp["src"][5:].strip("/"))
    out = {"id": str(j["id"]), "act": sp.get("action", ""), "kind": sp.get("kind", ""), "sha": sp.get("sha", ""), "fname": sp.get("fname", ""), "tmo": str(tmo)}
    soft = f"{API_URL}/api/rds/soft/{j['id']}/{j['secret']}"   # хранилище ПО для этого задания (действует, пока задание выполняется)
    for k in ("src", "args", "ukind", "uargs", "name", "cfg", "post"): out[k + "_b64"] = _b64(str(sp.get(k) or "").replace("%RDS_SOFT%", soft))
    out["url_b64"] = _b64(url)
    return out

@router.get("/api/rds/pkgfile/{jid}/{secret}")
def pkg_file(jid: int, secret: str):
    with db() as c: j = c.execute("select status, secret, spec from sw_jobs where id=?", (jid,)).fetchone()
    if not j or j["status"] != "running" or not hmac.compare_digest(str(j["secret"]), secret): raise HTTPException(404)
    sp = json.loads(j["spec"] or "{}"); f = PKG_DIR / str(sp.get("file") or "")
    if not sp.get("file") or not f.is_file(): raise HTTPException(404)
    return FileResponse(f, filename=sp.get("fname") or f.name, media_type="application/octet-stream")

JOB_LOG_DAYS = 3   # лог задания с ПК нужен для разбора ошибки — дольше не храним
def _log_purge(c): c.execute("update sw_jobs set log=null, log_at=null where log_at is not null and log_at < ?", (now() - JOB_LOG_DAYS * 86400,))

@router.post("/api/rds/jobresult")
async def rds_jobresult(req: Request):
    j = await body_json(req); i = _client_auth(j)
    try: jid = int(j.get("job") or 0)
    except ValueError: raise HTTPException(400)
    ok = bool(j.get("ok")); msg = clip(j.get("msg"), 600)
    log = ""
    try: log = base64.b64decode(str(j.get("log_b64") or "")[:60000]).decode("utf-8", "replace")[-30000:]
    except Exception: log = ""
    code = str(j.get("code") or "").strip()
    if code == "canceled":   # отменили в панели — агент остановил установщик
        with db() as c:
            c.execute("update sw_jobs set msg='отменено в панели, установщик на ПК остановлен', finished_at=? where id=? and device_id=? and status='canceled'", (now(), jid, i))
        return {"ok": True}
    if code == "timeout":   # агент остановил установщик, который не завершился за отведённое время
        mins = re.sub(r"\D", "", str(j.get("mins") or "")) or "30"
        msg = (f"установщик не завершился за {mins} мин и остановлен — вероятно, ждёт ответа на экране. "
               "Укажите в программе каталога ключи тихой установки (например /S, /quiet, /VERYSILENT)")
    elif re.fullmatch(r"-?\d+", code) and code != "-1":   # код выхода установщика → по-русски
        c_ = int(code); txt = f"код {c_}" + (": нужна перезагрузка" if c_ in (3010, 1641) else "")
        if msg == "reinstall": msg = "та же версия уже стояла — удалена и поставлена заново с новыми параметрами"
        if msg.startswith("reinstall: "): msg = "не удалось удалить прежнюю установку перед переустановкой (" + msg[11:] + ")"
        msg = txt + (" · " + msg if msg else "")
    with db() as c:
        c.execute("update sw_jobs set status=?, msg=?, finished_at=? where id=? and device_id=? and status='running'",
                  ("ok" if ok else "error", msg, now(), jid, i))
        if not ok: c.execute("update sw_jobs set sw_before=null where id=?", (jid,))
        if log.strip(): c.execute("update sw_jobs set log=?, log_at=? where id=? and device_id=?", (log, now(), jid, i))
        _log_purge(c)
        jr = c.execute("select action from sw_jobs where id=? and device_id=?", (jid, i)).fetchone()
        if jr and jr["action"] == "plugin":   # плагин поменял состояние ПК — попросить агента сразу собрать данные
            c.execute("update devices set cmd='hw', cmd_at=? where id=? and coalesce(cmd,'')=''", (str(now()), i))
    print(f"[sw] {i} задание {jid}: {'ok' if ok else 'ошибка'} {msg[:120]}", flush=True)
    return {"ok": True}

@router.get("/admin/api/pkgs")
def admin_pkgs(req: Request):
    need_perm(req, "deploy")
    with db() as c: return {"pkgs": [_pkg_row(r) for r in c.execute("select * from sw_packages order by name")]}

@router.post("/admin/api/pkgs")
async def admin_pkg_save(req: Request):
    admin_only(req); csrf(req); stepup(req, "каталог ПО: изменение"); j = await body_json(req)
    plat = str(j.get("platform") or ""); kind = str(j.get("kind") or "")
    if plat not in SW_KINDS or kind not in SW_KINDS[plat]: raise HTTPException(400, "Неверная платформа или тип установки")
    name = clip(j.get("name"), 120).strip()
    if not name: raise HTTPException(400, "Нужно название")
    f = {"name": name, "platform": plat, "kind": kind, "source": clip(j.get("source"), 20000), "install_args": clip(j.get("install_args"), 2000),
         "uninstall_kind": clip(j.get("uninstall_kind"), 20), "uninstall_args": clip(j.get("uninstall_args"), 20000),
         "detect_name": clip(j.get("detect_name"), 200), "config": clip(j.get("config"), 20000), "post_script": clip(j.get("post_script"), 20000), "note": clip(j.get("note"), 500), "updated_at": now()}
    if kind == "plugin":   # программа каталога = действие плагина с сохранёнными параметрами (source «плагин/действие», install_args — JSON параметров)
        from rds.plugins import PLUGINS, params_values
        m = re.fullmatch(r"([a-z0-9_-]{2,30})/([a-z0-9_-]{1,30})", f["source"].strip())
        pl = PLUGINS.get(m.group(1)) if m else None
        a = next((x for x in (pl or {}).get("actions", []) if x.get("id") == m.group(2) and x.get("catalog")), None) if pl else None
        if not a: raise HTTPException(400, "Нет такого действия плагина для каталога (плагин выключен?)")
        if not a.get(plat): raise HTTPException(400, f"У действия плагина нет сценария для {plat}")
        try: given = json.loads(f["install_args"] or "{}")
        except ValueError: raise HTTPException(400, "Параметры плагина: неверный JSON")
        params_values(a, given if isinstance(given, dict) else {})
        f.update(source=m.group(0), install_args=json.dumps(given if isinstance(given, dict) else {}, ensure_ascii=False), uninstall_kind="", uninstall_args="", config="", post_script="")
    elif kind in FILE_KINDS and f["source"].strip().startswith("soft:"):
        from rds.soft import _rel
        full, rel = _rel(f["source"].strip()[5:])
        if not full.is_file(): raise HTTPException(400, "В хранилище нет такого файла")
        f["source"] = "soft:" + rel
    with db() as c:
        pid = int(j.get("id") or 0)
        if pid:
            if not c.execute("select 1 from sw_packages where id=?", (pid,)).fetchone(): raise HTTPException(404)
            c.execute("update sw_packages set " + ", ".join(f"{k}=?" for k in f) + " where id=?", (*f.values(), pid))
        else:
            pid = c.execute("insert into sw_packages(" + ", ".join(f) + ", created_at) values(" + ", ".join("?" for _ in f) + ", ?) returning id",
                            (*f.values(), now())).fetchone()[0]
    return {"ok": True, "id": pid}

@router.post("/admin/api/pkgs/{pid}/file")
async def admin_pkg_file(pid: int, req: Request):
    """Файл установщика (MSI/EXE/PKG) — тело запроса как есть, имя в заголовке X-Filename (URL-кодированное)."""
    admin_only(req); csrf(req); stepup(req, "каталог ПО: файл установщика")
    with db() as c: p = c.execute("select file from sw_packages where id=?", (pid,)).fetchone()
    if not p: raise HTTPException(404)
    fname = os.path.basename(urllib.parse.unquote(req.headers.get("x-filename") or "installer.bin"))[:150] or "installer.bin"
    PKG_DIR.mkdir(parents=True, exist_ok=True)
    store = f"{pid}-{secrets_token(8)}{os.path.splitext(fname)[1][:8]}"; tmp = PKG_DIR / (store + ".part")
    h = hashlib.sha256(); size = 0
    with open(tmp, "wb") as out:
        async for chunk in req.stream():
            out.write(chunk); h.update(chunk); size += len(chunk)
            if size > 4 * 1024 ** 3: out.close(); tmp.unlink(missing_ok=True); raise HTTPException(413, "Файл больше 4 ГБ")
    if size == 0: tmp.unlink(missing_ok=True); raise HTTPException(400, "Пустой файл")
    tmp.rename(PKG_DIR / store)
    old = p["file"]
    with db() as c: c.execute("update sw_packages set file=?, file_name=?, file_size=?, sha256=?, updated_at=? where id=?", (store, fname, size, h.hexdigest(), now(), pid))
    if old:
        with db() as c: still = c.execute("select 1 from sw_jobs where status in ('queued','running') and spec like ?", (f'%"{old}"%',)).fetchone()
        if not still: (PKG_DIR / old).unlink(missing_ok=True)
    return {"ok": True, "size": size, "sha256": h.hexdigest(), "file_name": fname}

@router.delete("/admin/api/pkgs/{pid}")
def admin_pkg_delete(pid: int, req: Request):
    admin_only(req); csrf(req); stepup(req, "каталог ПО: удаление")
    with db() as c:
        p = c.execute("select file from sw_packages where id=?", (pid,)).fetchone()
        if not p: raise HTTPException(404)
        c.execute("delete from sw_packages where id=?", (pid,))
        c.execute("update sw_jobs set status='canceled', msg='программа удалена из каталога', finished_at=? where package_id=? and status='queued'", (now(), pid))
    if p["file"]: (PKG_DIR / p["file"]).unlink(missing_ok=True)
    return {"ok": True}

@router.post("/admin/api/jobs")
async def admin_jobs_create(req: Request):
    """Поставить задания: {package_id, action, devices:[ID]} или удаление установленной программы по имени: {action:'uninstall', name, args, devices}."""
    u = need_perm(req, "deploy"); csrf(req); stepup(req, "задание ПО"); j = await body_json(req); me = u["username"]
    action = str(j.get("action") or ""); devs = [str(d) for d in (j.get("devices") or []) if ID_RX.match(str(d))][:2000]
    if action not in SW_ACTIONS or not devs: raise HTTPException(400, "Нужны действие и компьютеры")
    if not u["is_admin"]:
        if not j.get("package_id"): raise HTTPException(403, "Удаление программы по имени — только администратору")
        mine = perm_devices(u, "deploy")
        if any(d not in mine for d in devs): raise HTTPException(403, "Часть компьютеров не из ваших групп (или нет права «Установка ПО» в их группе)")
    with db() as c:
        osmap = {r["id"]: dev_platform(r["os"]) for r in c.execute("select id, os from devices")}
        if j.get("package_id"):
            p = c.execute("select * from sw_packages where id=?", (int(j["package_id"]),)).fetchone()
            if not p: raise HTTPException(404, "Программы нет в каталоге")
            if p["kind"] in FILE_KINDS and action != "uninstall" and not p["file"] and not re.match(r"^(https?://|soft:)", p["source"] or ""):
                raise HTTPException(400, "Для этой программы не загружен установщик и не указана ссылка")
            if p["kind"] == "plugin":
                from rds.plugins import PLUGINS
                ppid, paid = (p["source"] or "/").split("/", 1); pa = next((x for x in (PLUGINS.get(ppid) or {}).get("actions", []) if x.get("id") == paid), None)
                if not pa: raise HTTPException(400, "Плагин этой программы выключен или удалён")
                if action == "upgrade": raise HTTPException(400, "Программа плагина обновляется своим способом (для Office — сервер обновлений); «Обновить» не нужно")
                if action == "uninstall" and not pa.get("uninstall"): raise HTTPException(400, "У действия плагина нет удаления")
            spec = _job_spec(p, action if action != "auto" else "install"); plat = p["platform"]; pname = p["name"]; pkg_id = p["id"]
        else:
            name = clip(j.get("name"), 200).strip()
            if action != "uninstall" or not name: raise HTTPException(400, "Удаление по имени: нужно имя программы")
            p = None
            spec = {"kind": "byname", "action": "uninstall", "name": name, "uargs": clip(j.get("args"), 2000)}; plat = None; pname = name; pkg_id = None
        n = 0; skipped = []; cnt = {"install": 0, "upgrade": 0}
        upg_ok = p is not None and p["kind"] in ("pkg", "winget", "msi", "exe", "macpkg")
        for d in devs:
            if plat and osmap.get(d) != plat: skipped.append(d); continue
            if p is not None and p["kind"] == "plugin":   # действие плагина с параметрами из каталога
                from rds.plugins import plugin_spec
                if action == "auto" and _installed_on(c, d, p): skipped.append(d); continue   # уже стоит — не переустанавливаем
                try: given = json.loads(p["install_args"] or "{}")
                except ValueError: given = {}
                sp, _ = plugin_spec(ppid, pa["uninstall"] if action == "uninstall" else paid, given if action != "uninstall" else {}, plat)
                if not sp: skipped.append(d); continue
                act = "uninstall" if action == "uninstall" else "install"; cnt["install"] += action == "auto"
                sp = {**sp, "action": act, "name": p["name"]}
                c.execute("insert into sw_jobs(device_id, package_id, pkg_name, action, status, secret, spec, created_by, created_at) values(?,?,?,?,'queued',?,?,?,?)",
                          (d, pkg_id, pname, act, secrets_token(16), json.dumps(sp, ensure_ascii=False), me, now())); n += 1
                continue
            if spec["kind"] == "byname": spec = {**spec, "plat": osmap.get(d, "")}
            act, sp = action, spec
            if action == "auto":   # по списку установленного ПО этого ПК (данные агента)
                act = "upgrade" if upg_ok and _installed_on(c, d, p) else "install"
                sp = {**spec, "action": act}; cnt[act] += 1
            c.execute("insert into sw_jobs(device_id, package_id, pkg_name, action, status, secret, spec, created_by, created_at) values(?,?,?,?,'queued',?,?,?,?)",
                      (d, pkg_id, pname, act, secrets_token(16), json.dumps(sp, ensure_ascii=False), me, now())); n += 1
    print(f"[sw] {me}: {action} «{pname}» на {n} ПК" + (f", пропущено (другая ОС): {skipped}" if skipped else ""), flush=True)
    return {"ok": True, "queued": n, "skipped": skipped, **({"installs": cnt["install"], "upgrades": cnt["upgrade"]} if action == "auto" else {})}

@router.get("/admin/api/jobs")
def admin_jobs(req: Request, device: str = "", limit: int = 200):
    u = need_perm(req, "deploy"); mine = perm_devices(u, "deploy")
    with db() as c:
        c.execute("update sw_jobs set status='error', msg=?, finished_at=? where " + STALE_SQL, (STALE_MSG, now(), now()))
        names = {r["id"]: r["hostname"] for r in c.execute("select id, hostname from devices")}
        _log_purge(c)
        q = "select id, device_id, package_id, pkg_name, action, status, msg, created_by, created_at, started_at, finished_at, tmo, (log is not null) as has_log, case when status='running' then progress end as progress, progress_at from sw_jobs"
        rows = c.execute(q + (" where device_id=?" if device else "") + " order by id desc limit ?", ((device, min(limit, 1000)) if device else (min(limit, 1000),))).fetchall()
    return {"now": now(), "jobs": [{**dict(r), "hostname": names.get(r["device_id"], "")} for r in rows if mine is None or r["device_id"] in mine]}

@router.get("/admin/api/jobs/{jid}/log")
def admin_job_log(jid: int, req: Request):
    """Вывод задания с ПК (скрипт, установщик Office) — хранится JOB_LOG_DAYS дней."""
    u = need_perm(req, "deploy"); mine = perm_devices(u, "deploy")
    with db() as c:
        _log_purge(c); r = c.execute("select device_id, log, log_at from sw_jobs where id=?", (jid,)).fetchone()
    if not r or (mine is not None and r["device_id"] not in mine): raise HTTPException(404)
    return {"log": r["log"] or "", "at": r["log_at"], "days": JOB_LOG_DAYS}

@router.post("/admin/api/jobs/{jid}/cancel")
def admin_job_cancel(jid: int, req: Request):
    """В очереди — просто отменить; выполняется — отменить и попросить агента остановить установщик
    (агент спрашивает /api/rds/jobstate раз в 30 с, пока установщик работает)."""
    admin_only(req); csrf(req)
    with db() as c:
        n = c.execute("update sw_jobs set status='canceled', msg='отменено', finished_at=? where id=? and status='queued'", (now(), jid)).rowcount
        run = 0 if n else c.execute("update sw_jobs set status='canceled', msg='отменено во время выполнения — агент остановит установщик (до 30 с)', finished_at=? where id=? and status='running'",
                                    (now(), jid)).rowcount
    if not n and not run: raise HTTPException(409, "Задание уже завершено")
    admin_log(session_user(req)["username"], _ip(req), "задание ПО: отмена" + (" во время выполнения" if run else ""), str(jid))
    return {"ok": True, "running": bool(run)}

@router.post("/api/rds/jobstate")
async def rds_jobstate(req: Request):
    """Агент во время установки: не отменили ли задание в панели."""
    j = await body_json(req); i = _client_auth(j)
    try: jid = int(j.get("job") or 0)
    except ValueError: raise HTTPException(400)
    prog = clip(j.get("prog"), 300).strip()
    with db() as c:
        r = c.execute("select status from sw_jobs where id=? and device_id=?", (jid, i)).fetchone()
        if prog and r and r["status"] == "running": c.execute("update sw_jobs set progress=?, progress_at=? where id=?", (prog, now(), jid))
    return {"cancel": bool(r and r["status"] == "canceled")}

@router.post("/admin/api/jobs/clear")
async def admin_jobs_clear(req: Request):
    """Очистить историю заданий ПО: удаляются завершённые (выполнено / ошибка / отменено) для платформы
    {platform} (пусто — все ОС); выполняющиеся и ожидающие остаются. Сама очистка пишется в журнал действий."""
    admin_only(req); csrf(req); stepup(req, "задания ПО: очистка истории"); j = await body_json(req)
    plat = str(j.get("platform") or "")
    if plat and plat not in ("windows", "linux", "mac"): raise HTTPException(400, "Неверная платформа")
    with db() as c:
        os_ = {r["id"]: dev_platform(r["os"]) for r in c.execute("select id, os from devices")}
        ids = [r["id"] for r in c.execute("select id, device_id from sw_jobs where status in ('ok', 'error', 'canceled')")
               if not plat or os_.get(r["device_id"], plat) == plat]   # задания удалённых ПК видны в любой ОС
        for k in range(0, len(ids), 500):
            part = ids[k:k + 500]
            c.execute("delete from sw_jobs where id in (" + ",".join(["?"] * len(part)) + ")", part)
    admin_log(session_user(req)["username"], _ip(req), f"задания ПО: очищена история ({len(ids)})", plat or "все ОС")
    return {"deleted": len(ids)}

@router.post("/admin/api/devices/{i}/refresh")
def device_refresh(i: str, req: Request):
    """Кнопка «Обновить данные» в Hardware — то же, что команда iex …/hw.ps1 на самом ПК, но через агента."""
    need_perm(req, "refresh", i); csrf(req)
    with db() as c:
        r = c.execute("select cmd, agent_at from devices where id=?", (i,)).fetchone()
        if not r: raise HTTPException(404)
        if r["cmd"] in ("shutdown", "reboot", "update", "running"): raise HTTPException(409, "У ПК уже есть другая команда")
        c.execute("update devices set cmd='hw', cmd_at=? where id=?", (str(now()), i))
    return {"ok": True, "agent_ok": now() - int(r["agent_at"] or 0) < 300}

