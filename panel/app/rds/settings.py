"""RDS-панель: настройки панели (таблица settings), сообщения об управлении питанием."""
import threading
from fastapi import HTTPException
from fastapi import Request
from fastapi import APIRouter
from rds.db import db
from rds.util import body_json
from rds.security import TIME_KEYS, csrf, session_user, stepup, time_cfg

router = APIRouter()


def setting(k, default=""):
    with db() as c: r = c.execute("select v from settings where k=?", (k,)).fetchone()
    return r["v"] if r and r["v"] is not None else default

PWR_DEF_MSG = "Компьютер будет {действие} через {время} по команде администратора. Сохраните работу."

def power_cfg():
    """Настройки выключения/перезагрузки из меню ☰: задержки в секундах и текст предупреждения."""
    def num(k):
        try: return max(0, min(86400, int(setting(k, "60"))))
        except ValueError: return 60
    return {"shutdown_delay": num("pwr_shutdown_delay"), "reboot_delay": num("pwr_reboot_delay"),
            "message": setting("pwr_message", "") or PWR_DEF_MSG}

def human_secs(s):
    s = int(s)
    if s <= 0: return "несколько секунд"
    if s < 60: return f"{s} с"
    return f"{s // 60} мин" + (f" {s % 60} с" if s % 60 else "")

def power_text(act, cfg):
    d = cfg[act + "_delay"]
    return cfg["message"].replace("{действие}", "выключен" if act == "shutdown" else "перезагружен").replace("{время}", human_secs(d))

@router.get("/admin/api/settings")
def admin_settings_get(req: Request):
    admin_only(req); return _settings_out()

def _settings_out():
    pc = power_cfg()
    return {"direct_connect": setting("direct_connect", "1") == "1", "pwr_shutdown_delay": pc["shutdown_delay"],
            "pwr_reboot_delay": pc["reboot_delay"], "pwr_message": pc["message"], "pwr_default_message": PWR_DEF_MSG,
            "agent_key_strict": agent_strict(), "agents_unbound": _agents_unbound(),
            "admin_2fa_required": setting("admin_2fa_required", "0") == "1", "ad_approval": setting("ad_approval", "0") == "1",
            "quarantine": setting("quarantine", "0") == "1",
            "job_timeout_min": job_tmo(), **{k: time_cfg(k) for k in TIME_KEYS}, "invite_len": invite_len(), "group_links": setting("group_links", "0") == "1", "isp_lookup": isp_on(), "isp_db": ISP["file"], "isp_err": ISP["err"], "isp_busy": ISP["busy"], **backup_cfg()}

def _agents_unbound():
    with db() as c: return c.execute("select count(*) from devices where coalesce(agent_key_sha,'')=''").fetchone()[0]

@router.post("/admin/api/settings")
async def admin_settings_set(req: Request):
    admin_only(req); csrf(req); stepup(req, "настройки панели"); j = await body_json(req)
    if "direct_connect" in j:
        with db() as c: c.execute("insert into settings(k, v) values('direct_connect', ?) on conflict(k) do update set v=excluded.v",
                                  ("1" if j.get("direct_connect") else "0",))
    if "admin_2fa_required" in j:
        me = session_user(req)
        if j.get("admin_2fa_required") and not me["totp_on"]: raise HTTPException(400, "Сначала включите 2FA себе, иначе вы потеряете доступ к настройкам")
        with db() as c: c.execute("insert into settings(k, v) values('admin_2fa_required', ?) on conflict(k) do update set v=excluded.v",
                                  ("1" if j.get("admin_2fa_required") else "0",))
    if "group_links" in j:   # 1.0.17: ссылки rd01/#группа и общий код группы
        with db() as c: c.execute("insert into settings(k, v) values('group_links', ?) on conflict(k) do update set v=excluded.v", ("1" if j.get("group_links") else "0",))
    if "ad_approval" in j:
        with db() as c: c.execute("insert into settings(k, v) values('ad_approval', ?) on conflict(k) do update set v=excluded.v",
                                  ("1" if j.get("ad_approval") else "0",))
    if "isp_lookup" in j:
        with db() as c: c.execute("insert into settings(k, v) values('isp_lookup', ?) on conflict(k) do update set v=excluded.v",
                                  ("1" if j.get("isp_lookup") else "0",))
        if j.get("isp_lookup"): threading.Thread(target=isp_refresh, daemon=True).start()
    if "quarantine" in j:   # 1.0.18: новые ПК ждут принятия администратором
        with db() as c: c.execute("insert into settings(k, v) values('quarantine', ?) on conflict(k) do update set v=excluded.v",
                                  ("1" if j.get("quarantine") else "0",))
    if "agent_key_strict" in j:
        with db() as c: c.execute("insert into settings(k, v) values('agent_key_strict', ?) on conflict(k) do update set v=excluded.v",
                                  ("1" if j.get("agent_key_strict") else "0",))
    upd = {}
    if "backup_dir" in j:
        bd = str(j.get("backup_dir") or "").strip().rstrip("/") or BACKUP_DIR_DEF
        if not backup_dir_ok(bd): raise HTTPException(400, "Каталог — только внутри /mnt, /media, /srv, /backup, /home или /opt/RDS/data/backup (латиница, цифры, . _ -, без пробелов)")
        upd["backup_dir"] = "" if bd == BACKUP_DIR_DEF else bd
    for k, (_, lo, hi, msg) in BACKUP_KEYS.items():
        if k in j:
            try: v = int(j.get(k))
            except (TypeError, ValueError): raise HTTPException(400, msg)
            if not lo <= v <= hi: raise HTTPException(400, msg)
            upd[k] = str(v)
    if "invite_len" in j:
        try: v = int(j.get("invite_len"))
        except (TypeError, ValueError): v = 0
        if v not in INVITE_LENS: raise HTTPException(400, "Длина кода приглашения: 4, 6 или 8 цифр")
        if v != invite_len():   # новая длина — все коды заменяются (выдаются заново при открытии «Приглашения»)
            upd["invite_len"] = str(v)
            with db() as c: c.execute("update groups set invite=''"); c.execute("update invites set revoked=1 where coalesce(revoked,0)=0")   # история остаётся
    for k, (_, lo, hi, _, msg) in TIME_KEYS.items():
        if k in j:
            try: v = int(j.get(k))
            except (TypeError, ValueError): raise HTTPException(400, msg)
            if not lo <= v <= hi: raise HTTPException(400, msg)
            upd[k] = str(v)
    if "job_timeout_min" in j:
        try: v = int(j.get("job_timeout_min"))
        except (TypeError, ValueError): raise HTTPException(400, "Тайм-аут — целое число минут")
        if not 5 <= v <= 480: raise HTTPException(400, "Тайм-аут установщика: от 5 до 480 минут")
        upd["job_timeout_min"] = str(v)
    for k in ("pwr_shutdown_delay", "pwr_reboot_delay"):
        if k in j:
            try: v = int(j.get(k))
            except (TypeError, ValueError): raise HTTPException(400, "Задержка — целое число секунд")
            if not 0 <= v <= 86400: raise HTTPException(400, "Задержка: от 0 до 86400 секунд (24 ч)")
            upd[k] = str(v)
    if "pwr_message" in j:
        msg = str(j.get("pwr_message") or "").replace("\r", "").strip()
        if len(msg) > 500: raise HTTPException(400, "Сообщение длиннее 500 символов (предел Windows)")
        upd["pwr_message"] = "" if msg == PWR_DEF_MSG else msg
    if upd:
        with db() as c:
            for k, v in upd.items(): c.execute("insert into settings(k, v) values(?, ?) on conflict(k) do update set v=excluded.v", (k, v))
    return _settings_out()


def _link():
    """Имена из модулей, которые загружаются позже этого (нужны только при вызове функций).
    Вызывается из main.py, когда загружены все модули: так нет круговых импортов."""
    global BACKUP_DIR_DEF, BACKUP_KEYS, INVITE_LENS, ISP, admin_only, agent_strict, backup_cfg, backup_dir_ok, invite_len, isp_on, isp_refresh, job_tmo
    from rds.panel_auth import admin_only
    from rds.netinfo import ISP, isp_on, isp_refresh
    from rds.agent import agent_strict
    from rds.invite import INVITE_LENS, invite_len
    from rds.backups import BACKUP_DIR_DEF, BACKUP_KEYS, backup_cfg, backup_dir_ok
    from rds.software import job_tmo
