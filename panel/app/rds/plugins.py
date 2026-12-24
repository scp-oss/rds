"""RDS-панель: плагины-действия."""
import hashlib
import json
import re
import urllib.parse
import urllib.request
from fastapi import HTTPException
from fastapi import Request
from fastapi.responses import PlainTextResponse
from pathlib import Path
from fastapi import APIRouter
from rds.config import D
from rds.db import db
from rds.util import ID_RX, body_json, clip, now, secrets_token
from rds.security import _ip, admin_log, csrf, session_user, stepup
from rds.settings import setting
from rds.panel_auth import PERM_KEYS, admin_only, need_perm, panel_user, perm_devices, perms, perms_ui
from rds.hardware import dev_platform
from rds.groups import visible_devices

router = APIRouter()


# Плагин = app/plugins/<id>.json: название, своё право «plugin:<id>», действия со сценариями для windows / linux / mac.
# Выполняется заданием агента (тот же путь, что скрипт из каталога ПО: Windows — PowerShell, Linux/macOS — sh, от SYSTEM/root),
# поэтому агенты на ПК обновлять не нужно. После действия — сбор данных (refresh), чтобы в карточке ПК было новое состояние.
PLUGIN_DIR = Path(__file__).resolve().parent.parent / "plugins"   # встроенные (в образе)
PLUGIN_UDIR = D / "plugins"                     # загруженные администратором (Настройки → Плагины)
PLUGINS = {}       # включённые — их видят пользователи и можно запускать
PLUGINS_ALL = {}   # все: id → (плагин, источник builtin|upload, файл)
PLUGIN_MAX = 256 * 1024

def plugin_check(p):
    """Проверка формата плагина → текст ошибки или ''."""
    if not isinstance(p, dict): return "ожидается объект JSON"
    if not re.fullmatch(r"[a-z0-9_-]{2,30}", str(p.get("id", ""))): return "id: 2–30 символов a-z, 0-9, _ и -"
    if not str(p.get("title", "")).strip(): return "нет title"
    ui = p.get("ui")
    if ui is not None and (not isinstance(ui, str) or not ui.strip() or len(ui) > 200000): return "ui: код интерфейса — строка до 200 КБ"
    acts = p.get("actions", [] if ui else None)
    if not isinstance(acts, list) or (not acts and not ui) or len(acts) > 20: return "actions: от 1 до 20 действий (или ui — плагин интерфейса)"
    for a in acts:
        if not isinstance(a, dict) or not re.fullmatch(r"[a-z0-9_-]{1,30}", str(a.get("id", ""))): return "у действия нет корректного id"
        if not str(a.get("title", "")).strip(): return f"у действия {a.get('id')} нет title"
        sc = [k for k in ("windows", "linux", "mac") if a.get(k)]
        if not sc: return f"у действия {a.get('id')} нет сценария ни для одной ОС (windows / linux / mac)"
        if any(not isinstance(a[k], str) or len(a[k]) > 100000 for k in sc): return f"сценарий действия {a.get('id')}: строка до 100 КБ"
        if a.get("tmo") is not None and not (isinstance(a["tmo"], int) and 5 <= a["tmo"] <= 480): return f"tmo действия {a.get('id')}: минуты 5–480"
        e = _params_check(a.get("params"))
        if e: return f"params действия {a.get('id')}: {e}"
        if a.get("catalog") is not None and not isinstance(a["catalog"], bool): return f"catalog действия {a.get('id')}: true / false"
        if a.get("uninstall") is not None and a["uninstall"] not in [x.get("id") for x in acts]: return f"uninstall действия {a.get('id')}: id другого действия"
    inv = p.get("inventory")
    if inv is not None:
        if not isinstance(inv, dict) or not isinstance(inv.get("match"), str) or not 0 < len(inv["match"]) <= 300: return "inventory: {match: регулярное выражение до 300 символов, action}"
        try: re.compile(inv["match"])
        except re.error as x: return f"inventory.match: {x}"
        if inv.get("action") not in [x.get("id") for x in acts]: return "inventory.action: id действия плагина"
    return ""

# Параметры действия: перед запуском пользователь выбирает значения (один вариант или несколько галочками);
# в сценарий подставляется %RDS_P_<id>% — id выбранных вариантов через запятую (только [A-Za-z0-9_.-], проверяется сервером).
PARAM_ID = re.compile(r"^[A-Za-z0-9_.-]{1,40}$")
def _params_check(ps):
    if ps is None: return ""
    if not isinstance(ps, list) or len(ps) > 10: return "список до 10 параметров"
    for x in ps:
        if not isinstance(x, dict) or not PARAM_ID.match(str(x.get("id", ""))) or not str(x.get("title", "")).strip(): return "у параметра нужны id и title"
        if x.get("type", "one") not in ("one", "multi"): return f"{x.get('id')}: type — one или multi"
        it = x.get("items")
        if not isinstance(it, list) or not it or len(it) > 50: return f"{x.get('id')}: items — от 1 до 50 вариантов"
        if any(not isinstance(v, dict) or not PARAM_ID.match(str(v.get("id", ""))) for v in it): return f"{x.get('id')}: у варианта нужен id из A-Z a-z 0-9 _ . -"
    return ""

def params_values(a, given):
    """Значения параметров из запроса → {id: 'v1,v2'}; неизвестные варианты отбрасываются, пустое — варианты по умолчанию (on)."""
    out = {}
    for x in a.get("params") or []:
        ok = [str(v["id"]) for v in x["items"]]; g = (given or {}).get(x["id"])
        vals = [str(v) for v in (g if isinstance(g, list) else [g] if g not in (None, "") else []) if str(v) in ok]
        if not vals and isinstance(g, list) and x.get("type") == "multi": raise HTTPException(400, f"Выберите хотя бы один вариант: {x.get('title')}")
        if not vals: vals = [str(v["id"]) for v in x["items"] if v.get("on")] or [ok[0]]
        if x.get("type", "one") == "one": vals = vals[:1]
        out[x["id"]] = ",".join(dict.fromkeys(vals))
    return out

def plugins_load():
    PLUGINS.clear(); PLUGINS_ALL.clear()
    for k in [k for k in PERM_KEYS if k.startswith("plugin:")]: PERM_KEYS.pop(k)
    for src, d in (("builtin", PLUGIN_DIR), ("upload", PLUGIN_UDIR)):
        for f in sorted(d.glob("*.json")) if d.is_dir() else []:
            try:
                p = json.loads(f.read_text(encoding="utf-8"))
                err = plugin_check(p)
                if err: print(f"[plugin] {f.name}: {err}", flush=True); continue
                if p["id"] in PLUGINS_ALL: print(f"[plugin] {f.name}: id {p['id']} уже занят", flush=True); continue
                PLUGINS_ALL[p["id"]] = (p, src, f)
            except Exception as e:
                print(f"[plugin] {f.name}: {e}", flush=True)
    for pid, (p, src, f) in PLUGINS_ALL.items():
        if setting("plugin_off_" + pid, "1" if src == "upload" or p.get("default_off") else "0") == "1": continue   # 1.0.34: default_off — встроенный, но выключен, пока не включат   # загруженный — выключен, пока не включат
        PLUGINS[pid] = p
        PERM_KEYS["plugin:" + pid] = p.get("perm") or ("Плагин «" + p.get("title", pid) + "»")
plugins_load()

# ---- управление плагинами (Настройки → Плагины): только администратор, загрузка/включение/удаление — с подтверждением 2FA
def _plugin_row(pid):
    p, src, f = PLUGINS_ALL[pid]; raw = f.read_bytes()
    return {"id": pid, "title": p.get("title", pid), "desc": p.get("desc", ""), "perm": p.get("perm") or "", "source": src, "enabled": pid in PLUGINS,
            "version": str(p.get("version", "")), "author": str(p.get("author", "")), "sha256": hashlib.sha256(raw).hexdigest(), "size": len(raw),
            "updated_at": int(f.stat().st_mtime), "origin": setting("plugin_origin_" + pid, ""),
            "ui": bool(p.get("ui")),
            "actions": [{"id": a["id"], "title": a.get("title", a["id"]), "platforms": [k for k in ("windows", "linux", "mac") if a.get(k)]} for a in p.get("actions", [])]}

@router.get("/admin/api/plugins/all")
def plugins_all(req: Request):
    admin_only(req); return {"plugins": [_plugin_row(pid) for pid in sorted(PLUGINS_ALL)]}

@router.get("/admin/api/plugins/{pid}/source")
def plugin_source(pid: str, req: Request):
    admin_only(req)
    if pid not in PLUGINS_ALL: raise HTTPException(404)
    return PlainTextResponse(PLUGINS_ALL[pid][2].read_text(encoding="utf-8"), headers={"Cache-Control": "no-store"})

@router.post("/admin/api/plugins/upload")
async def plugin_upload(req: Request):
    """Загрузить плагин: текст файла (json_text) или ссылка (url, https). Новый плагин выключен — включает администратор."""
    admin_only(req); csrf(req); stepup(req, "загрузка плагина"); j = await body_json(req); me = session_user(req)
    url = str(j.get("url") or "").strip(); origin = "файл"
    if url:
        if not re.match(r"^https://[^\s]+$", url): raise HTTPException(400, "Ссылка должна начинаться с https://")
        try:
            rq = urllib.request.Request(url, headers={"User-Agent": "RDS-panel"})
            with urllib.request.urlopen(rq, timeout=20) as r: data = r.read(PLUGIN_MAX + 1)
        except Exception as e: raise HTTPException(400, f"Не удалось скачать: {type(e).__name__}")
        origin = url
    else:
        data = str(j.get("json_text") or "").encode("utf-8")
    if len(data) > PLUGIN_MAX: raise HTTPException(400, "Файл плагина больше 256 КБ")
    try: p = json.loads(data.decode("utf-8-sig"))
    except Exception: raise HTTPException(400, "Это не JSON")
    err = plugin_check(p)
    if err: raise HTTPException(400, "Плагин не подходит: " + err)
    pid = p["id"]
    if pid in PLUGINS_ALL and PLUGINS_ALL[pid][1] == "builtin": raise HTTPException(400, f"id «{pid}» занят встроенным плагином")
    upd = pid in PLUGINS_ALL
    PLUGIN_UDIR.mkdir(parents=True, exist_ok=True)
    f = PLUGIN_UDIR / f"{pid}.json"; tmp = f.with_suffix(".tmp"); tmp.write_bytes(data); tmp.replace(f)
    with db() as c:
        c.execute("insert into settings(k, v) values(?, '1') on conflict(k) do update set v='1'", ("plugin_off_" + pid,))   # и после обновления — выключен до проверки
        c.execute("insert into settings(k, v) values(?, ?) on conflict(k) do update set v=excluded.v", ("plugin_origin_" + pid, clip(origin, 300)))
    plugins_load()
    admin_log(me["username"], _ip(req), ("обновлён" if upd else "загружен") + " плагин (выключен)", f"{pid} · {origin[:200]} · sha256 {hashlib.sha256(data).hexdigest()[:16]}")
    return {"ok": True, "plugin": _plugin_row(pid), "updated": upd}

@router.post("/admin/api/plugins/{pid}/state")
async def plugin_state(pid: str, req: Request):
    admin_only(req); csrf(req); j = await body_json(req); on = bool(j.get("enabled"))
    if pid not in PLUGINS_ALL: raise HTTPException(404)
    if on: stepup(req, "включение плагина")
    with db() as c: c.execute("insert into settings(k, v) values(?, ?) on conflict(k) do update set v=excluded.v", ("plugin_off_" + pid, "0" if on else "1"))
    plugins_load(); admin_log(session_user(req)["username"], _ip(req), "плагин " + ("включён" if on else "выключен"), pid)
    return {"ok": True, "plugin": _plugin_row(pid)}

@router.delete("/admin/api/plugins/{pid}")
def plugin_delete(pid: str, req: Request):
    admin_only(req); csrf(req); stepup(req, "удаление плагина")
    if pid not in PLUGINS_ALL: raise HTTPException(404)
    if PLUGINS_ALL[pid][1] != "upload": raise HTTPException(400, "Встроенный плагин удалить нельзя — его можно выключить")
    PLUGINS_ALL[pid][2].unlink(missing_ok=True)
    with db() as c:
        c.execute("delete from settings where k in (?, ?)", ("plugin_off_" + pid, "plugin_origin_" + pid))
        c.execute("update sw_jobs set status='canceled', msg='плагин удалён', finished_at=? where status='queued' and action='plugin' and spec like ?", (now(), f'%"plugin": "{pid}/%'))
    plugins_load(); admin_log(session_user(req)["username"], _ip(req), "плагин удалён", pid)
    return {"ok": True}

@router.get("/admin/api/plugins")
def plugins_list(req: Request):
    u = panel_user(req); pm = perms_ui(u)
    return {"plugins": [{"id": p["id"], "title": p.get("title", p["id"]), "desc": p.get("desc", ""), "field": p.get("field", ""), "ui": bool(p.get("ui")),
                         "inventory": p.get("inventory") or None,
                         "actions": [{"id": a["id"], "title": a.get("title", a["id"]), "confirm": a.get("confirm", ""), "danger": bool(a.get("danger")),
                                      "catalog": bool(a.get("catalog")), "uninstall": a.get("uninstall") or "",
                                      "platforms": [k for k in ("windows", "linux", "mac") if a.get(k)], "params": a.get("params") or []} for a in p.get("actions", [])]}
                        for p in PLUGINS.values() if _can(u, p, pm)]}

def _can(u, p, pm=None):
    """Право на плагин: своё «plugin:<id>» или (для плагинов интерфейса) любое из need — например, soft."""
    if u["is_admin"]: return True
    pm = pm if pm is not None else perms_ui(u)
    return bool(pm.get("plugin:" + p["id"]) or (p.get("ui") and any(pm.get(k) for k in (p.get("need") or []) if isinstance(k, str))))

@router.get("/admin/api/plugins/{pid}/ui.js")
def plugin_ui(pid: str, req: Request):
    """Код интерфейса плагина (поле ui) — для админки, если плагин включён и у пользователя есть его право."""
    p = PLUGINS.get(pid)
    if not p or not p.get("ui"): raise HTTPException(404)
    if not _can(panel_user(req), p): raise HTTPException(403)
    return PlainTextResponse("(()=>{\n" + p["ui"] + "\n})();\n", media_type="text/javascript; charset=utf-8", headers={"Cache-Control": "no-store"})

def plugin_spec(pid, aid, given, plat, note_extra=""):
    """Задание действия плагина для ПК платформы plat → (spec, текст выбранных параметров) или (None, '') — нет сценария для этой ОС.
    Общий путь для кнопок плагина и программ каталога типа «плагин»."""
    p = PLUGINS.get(pid)
    if not p: raise HTTPException(400, f"Плагин «{pid}» выключен или не установлен")
    a = next((x for x in p.get("actions", []) if x.get("id") == aid), None)
    if not a: raise HTTPException(400, f"У плагина «{pid}» нет действия «{aid}»")
    pv = params_values(a, given if isinstance(given, dict) else {})
    from rds.soft import offupd_url
    ou = offupd_url()
    src = a.get(plat) or ""
    if not src: return None, ""
    src = re.sub(r"%RDS_P_([A-Za-z0-9_.-]{1,40})%", lambda m: pv.get(m.group(1), ""), src).replace("%RDS_OFFUPD%", ou)
    note = "; ".join(f"{x.get('title')}: {_ptitle(x, pv[x['id']])}" for x in a.get("params") or [])
    spec = {"kind": "ps1" if plat == "windows" else "script", "action": "install", "src": src, "args": "", "ukind": "", "uargs": "",
            "name": f'{p.get("title", pid)}: {a.get("title", aid)}' + (f" ({note})" if note else "")[:600], "cfg": "", "post": "", "file": "", "fname": "", "sha": "",
            "plugin": f"{pid}/{aid}", "tmo": int(a.get("tmo") or 0)}
    return spec, note

def _ptitle(x, v):
    t = {str(i["id"]): str(i.get("title") or i["id"]) for i in x.get("items") or []}
    return ", ".join(t.get(k, k) for k in v.split(",") if k)

@router.post("/admin/api/plugins/{pid}/{aid}")
async def plugin_run(pid: str, aid: str, req: Request):
    p = PLUGINS.get(pid)
    if not p: raise HTTPException(404)
    a = next((x for x in p.get("actions", []) if x.get("id") == aid), None)
    if not a: raise HTTPException(404)
    u = need_perm(req, "plugin:" + pid); csrf(req); j = await body_json(req)
    ids = [str(i) for i in (j.get("ids") or []) if ID_RX.match(str(i))][:2000]
    pd = perm_devices(u, "plugin:" + pid)
    vis = {d["id"]: d for d in visible_devices(u) if pd is None or d["id"] in pd}   # право плагина может быть выдано только в группе
    made, skipped = 0, []
    given = j.get("params") if isinstance(j.get("params"), dict) else {}
    pv = params_values(a, given)   # проверка значений до постановки заданий
    note = "; ".join(f"{x.get('title')}: {_ptitle(x, pv[x['id']])}" for x in a.get("params") or [])
    with db() as c:
        for i in ids:
            d = vis.get(i)
            if not d: continue
            plat = {"windows": "windows", "mac": "mac"}.get(dev_platform(d["os"]), "linux") if d["os"] else ""
            spec = plugin_spec(pid, aid, given, plat)[0] if plat else None
            if not spec: skipped.append(d["hostname"] or i); continue
            c.execute("insert into sw_jobs(device_id, package_id, pkg_name, action, status, secret, spec, created_by, created_at) values(?,?,?,?,?,?,?,?,?)",
                      (i, None, spec["name"], "plugin", "queued", secrets_token(16), json.dumps(spec, ensure_ascii=False), u["username"], now()))
            made += 1
    admin_log(u["username"], _ip(req), f"плагин {pid}: {aid}", f"{made} ПК" + (f" · {note}" if note else ""))
    return {"ok": True, "queued": made, "skipped": skipped}

