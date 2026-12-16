"""RDS-панель: уведомления (колокольчик)."""
import json
import shutil
import time
from fastapi import Request
from fastapi import APIRouter
from urllib.parse import urlparse
from rds.config import API_URL, D
from rds.db import db
from rds.util import now
from rds.security import csrf
from rds.settings import setting
from rds.panel_auth import panel_user

router = APIRouter()


# События (новые ПК, пользователи AD на одобрение, неудачные задания) — «непрочитанные» после отметки пользователя;
# аварии (место под базу/копии, копия не делается, хранилище недоступно) — видны, пока не устранены.
NOTICE_DAYS = 14
def _disk_free(path):
    try: st = shutil.disk_usage(path); return st.free, st.total
    except OSError: return None, None

API_HOST = urlparse(API_URL).netloc.lower()

def notices_for(u):
    adm = bool(u["is_admin"]); out = []; t = now(); since = t - NOTICE_DAYS * 86400
    seen = int(setting("notice_seen_" + u["username"], "0") or 0)
    cleared = int(setting("notice_cleared_" + u["username"], "0") or 0)
    with db() as c:
        if adm:
            for r in c.execute("select id, hostname, os, installed_at from devices where coalesce(source,'')<>'hbbs' and coalesce(installed_at,0)>? order by installed_at desc limit 30", (since,)):
                out.append({"kind": "dev", "level": "info", "ts": int(r["installed_at"] or 0), "title": "Новый компьютер: " + (r["hostname"] or r["id"]),
                            "text": f'ID {r["id"]}' + (" · " + r["os"].split(" / ")[0] if r["os"] else ""), "go": "dev", "ref": r["id"]})
            for r in c.execute("select id, hostname, pending_at from devices where coalesce(pending,0)=1 order by pending_at desc limit 30"):
                out.append({"kind": "pend", "level": "warn", "ts": int(r["pending_at"] or t), "title": "ПК ждёт принятия: " + (r["hostname"] or r["id"]),
                            "text": f'ID {r["id"]} — карантин: примите или отклоните в «Устройствах»', "go": "dev", "ref": r["id"]})
            old = c.execute("select count(*) from devices where coalesce(removed_at,0)=0 and ((coalesce(agent_host,'')<>'' and agent_host<>?) or (coalesce(rd_host,'')<>'' and rd_host<>?))",
                            (API_HOST, API_HOST)).fetchone()[0]
            if old:
                out.append({"kind": "oldaddr", "level": "info", "ts": t, "title": f"ПК на старом адресе панели: {old}",
                            "text": f"Агент или RustDesk ещё ходят не на {API_HOST}; агенты перейдут сами (до суток). Список — фильтр «Агент: старый адрес»", "go": "dev"})
            for r in c.execute("select username, display_name, ts from ad_pending order by ts desc limit 30"):
                out.append({"kind": "aduser", "level": "warn", "ts": int(r["ts"] or 0), "title": "Пользователь AD ждёт допуска: " + (r["display_name"] or r["username"]),
                            "text": r["username"], "go": "ad", "ref": r["username"]})
        # 1.0.18: «по вашему приглашению установлен ПК» — автору приглашения
        for r in c.execute("select id, hostname, invited_via, invited_at, coalesce(pending,0) as p from devices where invited_by=? and coalesce(invited_at,0)>? order by invited_at desc limit 30",
                           (u["username"], since)):
            out.append({"kind": "invused", "level": "info", "ts": int(r["invited_at"] or 0), "title": "По вашему приглашению установлен ПК: " + (r["hostname"] or r["id"]),
                        "text": f'ID {r["id"]} · {r["invited_via"]}' + (" · ждёт принятия администратором" if r["p"] else ""), "go": "dev", "ref": r["id"]})
        q = ("select j.id, j.pkg_name, j.msg, j.finished_at, j.created_by, d.hostname, j.device_id from sw_jobs j left join devices d on d.id=j.device_id "
             "where j.status='error' and coalesce(j.finished_at,0)>?" + ("" if adm else " and j.created_by=?") + " order by j.finished_at desc limit 30")
        for r in c.execute(q, (since,) if adm else (since, u["username"])):
            out.append({"kind": "job", "level": "warn", "ts": int(r["finished_at"] or 0), "title": "Задание не выполнено: " + (r["pkg_name"] or "задание"),
                        "text": (r["hostname"] or r["device_id"] or "") + (" · " + r["msg"][:120] if r["msg"] else "") + (f' · поставил {r["created_by"]}' if adm and r["created_by"] else ""),
                        "go": "jobs", "ref": str(r["id"])})
    if adm:
        cfg = backup_cfg()
        free, total = _disk_free(str(D))
        if free is not None and (free < 2 * 1024**3 or free < total * 0.05):
            out.append({"kind": "disk", "level": "crit", "ts": t, "title": "Мало места под базу", "text": f"Свободно {free // 1024**2} МБ из {total // 1024**3} ГБ на диске данных панели — база может остановиться", "go": "sBk"})
        try: idx = json.loads((BACKUP_DIR / ".index.json").read_text())
        except (OSError, ValueError): idx = {}
        tot = sum(int(f.get("size") or 0) for f in idx.get("files") or [])
        lim = cfg["backup_max_mb"] * 1024**2
        if lim and tot > lim * 0.9:
            out.append({"kind": "bkfull", "level": "crit", "ts": t, "title": "Копии почти заняли отведённое место", "text": f"{tot // 1024**2} МБ из {cfg['backup_max_mb']} МБ — старые копии будут удаляться раньше срока", "go": "sBk"})
        if idx.get("free") is not None and int(idx.get("free") or 0) < 1024**3:
            out.append({"kind": "bkdisk", "level": "crit", "ts": t, "title": "Мало места в каталоге копий", "text": f"Свободно {int(idx['free']) // 1024**2} МБ в {idx.get('dir') or cfg['backup_dir']}", "go": "sBk"})
        try: st = json.loads((BACKUP_DIR / ".status").read_text())
        except (OSError, ValueError): st = None
        if st and not st.get("ok"):
            out.append({"kind": "bkfail", "level": "crit", "ts": int(st.get("ts") or t), "title": "Резервная копия не создана", "text": st.get("error") or "ошибка службы копирования", "go": "sBk"})
        elif st and int(st.get("ts") or 0) < t - (2 * cfg["backup_every_h"] + 1) * 3600:
            out.append({"kind": "bkold", "level": "crit", "ts": int(st.get("ts") or 0), "title": "Копии давно не делались", "text": "Последняя — " + time.strftime("%d.%m %H:%M", time.localtime(int(st.get("ts") or 0))) + ". Проверьте службу rds-pg-backup на сервере", "go": "sBk"})
        if st and st.get("warn"):
            out.append({"kind": "bkwarn", "level": "warn", "ts": int(st.get("ts") or t), "title": "Предупреждение службы копий", "text": str(st["warn"])[:200], "go": "sBk"})
        try: vst = json.loads((VAULT_HOST_DIR / "status.json").read_text())
        except (OSError, ValueError): vst = {}
        with db() as c: vaults = c.execute("select id, name, host from vaults").fetchall()
        for v in vaults:
            x = vst.get(str(v["id"])) or {}
            if x.get("ok") is False or (x and int(x.get("checked") or 0) < t - (2 * cfg["backup_every_h"] + 1) * 3600):
                out.append({"kind": "vault", "level": "crit", "ts": int(x.get("checked") or t), "title": "Хранилище копий недоступно: " + (v["name"] or v["host"]),
                            "text": (x.get("error") or "давно не было связи")[:200], "go": "sBk", "ref": str(v["id"])})
    out = [n for n in out if n["level"] == "crit" or n["ts"] > cleared]   # «Очистить» убирает события; аварии видны, пока не устранены
    rank = {"crit": 0, "warn": 1, "info": 2}
    out.sort(key=lambda n: (rank[n["level"]], -n["ts"]))
    for n in out: n["unread"] = n["level"] == "crit" or n["ts"] > seen
    return {"notices": out[:60], "unread": sum(n["unread"] for n in out), "crit": sum(n["level"] == "crit" for n in out), "seen": seen}

@router.get("/admin/api/notices")
def notices_get(req: Request):
    return notices_for(panel_user(req))

@router.post("/admin/api/notices/seen")
def notices_seen(req: Request):
    u = panel_user(req); csrf(req)
    with db() as c: c.execute("insert into settings(k, v) values(?, ?) on conflict(k) do update set v=excluded.v", ("notice_seen_" + u["username"], str(now())))
    return {"ok": True}


@router.post("/admin/api/notices/clear")
def notices_clear(req: Request):
    """Очистить уведомления: события до этого момента скрываются (аварии остаются, пока не устранены)."""
    u = panel_user(req); csrf(req); t = str(now())
    with db() as c:
        for k in ("notice_cleared_", "notice_seen_"):
            c.execute("insert into settings(k, v) values(?, ?) on conflict(k) do update set v=excluded.v", (k + u["username"], t))
    return {"ok": True}


def _link():
    """Имена из модулей, которые загружаются позже этого (нужны только при вызове функций).
    Вызывается из main.py, когда загружены все модули: так нет круговых импортов."""
    global BACKUP_DIR, VAULT_HOST_DIR, backup_cfg
    from rds.backups import BACKUP_DIR, VAULT_HOST_DIR, backup_cfg
