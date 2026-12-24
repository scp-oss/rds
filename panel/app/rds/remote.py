"""RDS-панель: удалённые команды по разрешению пользователя ПК (1.0.34).

Администратор (или его API-токен с правом записи — так работает Claude) просит сеанс на ПК: причина и срок.
Агент на ПК показывает пользователю окно «Разрешить?» (по умолчанию «Нет», через 60 с — отказ; нет вошедшего
пользователя — отказ). После «Да» сеанс активен до срока; команды (PowerShell / cmd / sh) ставятся в очередь,
агент забирает их раз в секунду, выполняет и возвращает код и вывод. Пользователь может прервать сеанс на ПК
(«Отмена» в окне сеанса), администратор — в панели. Каждый шаг пишется в журнал действий."""
from fastapi import APIRouter, HTTPException, Request
from rds.config import E
from rds.db import db
from rds.util import body_json, clip, now
from rds.security import admin_log, session_user
from rds.panel_auth import need_perm
from rds.security import csrf
from rds.plugins import PLUGINS

router = APIRouter()
ASK_SEC = 90          # агент показывает окно до 60 с; запрос без ответа дольше — «нет ответа»
MAX_MIN = 240
OUT_MAX = 200_000
SHELLS = ("ps", "cmd", "sh")

def _link():
    global req_ip, agent_auth
    from rds.invite import req_ip
    from rds.agent import agent_auth
    if E("RDS_ROLE", "") == "agent": return   # схему создаёт основная панель
    with db() as c:
        c.execute("""create table if not exists remote_sessions(id bigserial primary key, device_id text not null, username text,
            reason text default '', minutes int, status text, created_at bigint, decided_at bigint default 0,
            expires_at bigint default 0, end_reason text default '')""")
        c.execute("create index if not exists remote_sessions_dev on remote_sessions(device_id, status)")
        c.execute("""create table if not exists remote_cmds(id bigserial primary key, session_id bigint, username text,
            shell text, cmd text, tmo int, status text, created_at bigint, started_at bigint default 0,
            finished_at bigint default 0, code int, out text default '')""")
        c.execute("create index if not exists remote_cmds_s on remote_cmds(session_id, status)")

def _expire(c, did=None):
    t = now()
    q, a = ("and device_id=?", (did,)) if did else ("", ())
    c.execute(f"update remote_sessions set status='expired', end_reason='истёк срок' where status='active' and expires_at<? {q}", (t, *a))
    c.execute(f"update remote_sessions set status='denied', decided_at=?, end_reason='нет ответа на ПК' where status='pending' and created_at<? {q}", (t, t - ASK_SEC, *a))

def poll_info(c, did):
    """Для /api/rds/poll: запрос на подтверждение или активный сеанс этого ПК."""
    _expire(c, did)
    r = c.execute("select id, status, username, reason, minutes, expires_at from remote_sessions where device_id=? and status in ('pending','active') order by id desc limit 1", (did,)).fetchone()
    if not r: return {}
    return {"remote": {"sid": str(r["id"]), "state": r["status"], "who": r["username"] or "", "reason": r["reason"] or "",
                       "minutes": str(r["minutes"] or 0), "left": str(max(0, int(r["expires_at"] or 0) - now()))}}

def _me(req, did=None, post=False):
    """Плагин «Claude» включён и у пользователя (или владельца API-токена) есть его право на этот ПК."""
    if "claude" not in PLUGINS: raise HTTPException(404, "Плагин «Claude» выключен")
    if post: csrf(req)
    return need_perm(req, "plugin:claude", did)["username"]

def _sess_dev(req, sid, post=False):
    with db() as c: r = _sess(c, sid)
    return _me(req, r["device_id"], post)

def _sess(c, sid):
    r = c.execute("select * from remote_sessions where id=?", (sid,)).fetchone()
    if not r: raise HTTPException(404, "Нет такого сеанса")
    return r

@router.post("/admin/api/remote/sessions")
async def remote_open(req: Request):
    j = await body_json(req)
    did = clip(j.get("device"), 20).strip(); u = _me(req, did, True); reason = clip(j.get("reason"), 300).strip()
    try: mins = max(5, min(MAX_MIN, int(j.get("minutes") or 60)))
    except (TypeError, ValueError): mins = 60
    if not reason: raise HTTPException(400, "Укажите причину — её увидит пользователь ПК")
    with db() as c:
        if not c.execute("select 1 from devices where id=?", (did,)).fetchone(): raise HTTPException(404, "Нет такого ПК")
        _expire(c, did)
        if c.execute("select 1 from remote_sessions where device_id=? and status in ('pending','active')", (did,)).fetchone():
            raise HTTPException(409, "На этом ПК уже есть запрос или открытый сеанс")
        sid = c.execute("insert into remote_sessions(device_id, username, reason, minutes, status, created_at) values(?,?,?,?, 'pending', ?) returning id",
                        (did, u, reason, mins, now())).fetchone()[0]
    admin_log(u, req_ip(req), f"удалённый сеанс: запрос на {mins} мин", f"{did}: {reason}")
    return {"ok": True, "sid": sid, "status": "pending"}

@router.get("/admin/api/remote/sessions")
def remote_list(req: Request, device: str = "", limit: int = 50):
    u = _me(req, device or None)
    if not device and not need_perm(req, "plugin:claude")["is_admin"]: raise HTTPException(400, "Укажите device")
    with db() as c:
        _expire(c)
        q, a = ("where device_id=?", (device,)) if device else ("", ())
        rows = [dict(r) for r in c.execute(f"select * from remote_sessions {q} order by id desc limit ?", (*a, max(1, min(500, limit))))]
    return {"sessions": rows, "now": now()}

@router.get("/admin/api/remote/sessions/{sid}")
def remote_get(sid: int, req: Request):
    _sess_dev(req, sid)
    with db() as c:
        _expire(c); s = dict(_sess(c, sid))
        s["cmds"] = [dict(r) for r in c.execute("select id, username, shell, cmd, status, created_at, started_at, finished_at, code from remote_cmds where session_id=? order by id", (sid,))]
    return s

@router.post("/admin/api/remote/sessions/{sid}/close")
def remote_close(sid: int, req: Request):
    u = _sess_dev(req, sid, True)
    with db() as c:
        s = _sess(c, sid)
        if s["status"] not in ("pending", "active"): return {"ok": True, "status": s["status"]}
        c.execute("update remote_sessions set status='closed', end_reason=? where id=?", ("закрыт в панели: " + u, sid))
        c.execute("update remote_cmds set status='canceled' where session_id=? and status='queued'", (sid,))
    admin_log(u, req_ip(req), "удалённый сеанс: закрыт", f"{s['device_id']} #{sid}")
    return {"ok": True, "status": "closed"}

@router.post("/admin/api/remote/sessions/{sid}/exec")
async def remote_exec(sid: int, req: Request):
    u = _sess_dev(req, sid, True); j = await body_json(req)
    cmd = str(j.get("cmd") or "")[:20000]; sh = str(j.get("shell") or "ps")
    if sh not in SHELLS: raise HTTPException(400, "shell: ps, cmd или sh")
    if not cmd.strip(): raise HTTPException(400, "Пустая команда")
    try: tmo = max(5, min(1800, int(j.get("timeout") or 120)))
    except (TypeError, ValueError): tmo = 120
    with db() as c:
        _expire(c); s = _sess(c, sid)
        if s["status"] != "active": raise HTTPException(409, "Сеанс не активен: " + s["status"])
        cid = c.execute("insert into remote_cmds(session_id, username, shell, cmd, tmo, status, created_at) values(?,?,?,?,?, 'queued', ?) returning id",
                        (sid, u, sh, cmd, tmo, now())).fetchone()[0]
    admin_log(u, req_ip(req), "удалённый сеанс: команда", f"{s['device_id']} #{sid}: {clip(cmd, 250)}")
    return {"ok": True, "cid": cid}

@router.get("/admin/api/remote/cmds/{cid}")
def remote_cmd(cid: int, req: Request):
    with db() as c:
        r = c.execute("select * from remote_cmds where id=?", (cid,)).fetchone()
        if not r: raise HTTPException(404)
    _sess_dev(req, r["session_id"])
    with db() as c:
        r = dict(r)
        if r["status"] == "running" and now() - int(r["started_at"] or 0) > int(r["tmo"] or 120) + 120:
            c.execute("update remote_cmds set status='lost' where id=?", (cid,)); r["status"] = "lost"
    return r

# --- агент ---
def _agent_sess(c, did, sid):
    try: sid = int(sid)
    except (TypeError, ValueError): raise HTTPException(400)
    r = c.execute("select * from remote_sessions where id=? and device_id=?", (sid, did)).fetchone()
    if not r: raise HTTPException(404)
    return r

@router.post("/api/rds/remote/decide")
async def agent_decide(req: Request):
    """Ответ пользователя ПК: ok=true — разрешил; ok=false — отказал или прервал открытый сеанс (end=true)."""
    j = await body_json(req); did = agent_auth(j)[0]
    ok = bool(j.get("ok")); why = clip(j.get("why"), 120)
    with db() as c:
        s = _agent_sess(c, did, j.get("sid"))
        if s["status"] == "pending":
            if ok: c.execute("update remote_sessions set status='active', decided_at=?, expires_at=? where id=?", (now(), now() + int(s["minutes"]) * 60, s["id"]))
            else: c.execute("update remote_sessions set status='denied', decided_at=?, end_reason=? where id=?", (now(), why or "отказ пользователя", s["id"]))
        elif s["status"] == "active" and not ok:
            c.execute("update remote_sessions set status='closed', end_reason=? where id=?", (why or "прерван пользователем ПК", s["id"]))
            c.execute("update remote_cmds set status='canceled' where session_id=? and status='queued'", (s["id"],))
        else: return {"ok": True, "status": s["status"]}
    act = "разрешён" if ok else ("прерван на ПК" if s["status"] == "active" else "отклонён на ПК")
    admin_log("агент", req_ip(req), "удалённый сеанс: " + act, f"{did} #{s['id']}" + (f": {why}" if why else ""))
    return {"ok": True}

@router.post("/api/rds/remote/next")
async def agent_next(req: Request):
    """Агент в открытом сеансе раз в секунду: следующая команда или конец сеанса."""
    j = await body_json(req); did = agent_auth(j)[0]
    with db() as c:
        _expire(c, did); s = _agent_sess(c, did, j.get("sid"))
        if s["status"] != "active": return {"end": True, "status": s["status"]}
        r = c.execute("update remote_cmds set status='running', started_at=? where id=(select id from remote_cmds where session_id=? and status='queued' order by id limit 1) returning id, shell, cmd, tmo",
                      (now(), s["id"])).fetchone()
    if not r: return {"left": str(int(s["expires_at"]) - now())}
    return {"cmd": {"cid": str(r["id"]), "shell": r["shell"], "cmd": r["cmd"], "tmo": str(r["tmo"])}}

@router.post("/api/rds/remote/result")
async def agent_result(req: Request):
    j = await body_json(req); did = agent_auth(j)[0]
    try: cid = int(j.get("cid"))
    except (TypeError, ValueError): raise HTTPException(400)
    out = str(j.get("out") or "")
    if len(out) > OUT_MAX: out = out[:OUT_MAX // 2] + "\n…\n" + out[-OUT_MAX // 2:]
    try: code = int(j.get("code"))
    except (TypeError, ValueError): code = -1
    with db() as c:
        r = c.execute("select c.id from remote_cmds c join remote_sessions s on s.id=c.session_id where c.id=? and s.device_id=?", (cid, did)).fetchone()
        if not r: raise HTTPException(404)
        c.execute("update remote_cmds set status='done', finished_at=?, code=?, out=? where id=?", (now(), code, out, cid))
    return {"ok": True}
