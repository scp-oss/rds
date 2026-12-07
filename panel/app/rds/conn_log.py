"""RDS-панель: журнал подключений и аудит."""
import json
from fastapi import HTTPException
from fastapi import Request
from fastapi import APIRouter
from rds.db import db
from rds.util import ID_RX, body_json, clip, now
from rds.panel_auth import need_perm
from rds.client_api import in_hbbs
from rds.groups import visible_devices

router = APIRouter()


@router.post("/api/audit/{kind}")
async def api_audit(kind: str, req: Request):
    if kind not in ("conn", "file", "alarm"): raise HTTPException(404)
    j = await body_json(req); i = str(j.get("id", ""))
    if not ID_RX.match(i) or not in_hbbs(i): return {}
    peer = j.get("peer") if isinstance(j.get("peer"), list) else []
    act = str(j.get("action", j.get("type", "")))[:40]
    with db() as c:
        c.execute("insert into audit values(?,?,?,?,?,?,?,?)", (now(), kind, i, clip(peer[0] if peer else "", 40), clip(peer[1] if len(peer) > 1 else "", 80),
                  clip(j.get("ip"), 60), act, json.dumps(j, ensure_ascii=False)[:4000]))
        c.execute("delete from audit where ts < ?", (now() - 180 * 86400,))
    return {}

@router.put("/api/audit/{kind}")
async def api_audit_put(kind: str, req: Request): return await api_audit(kind, req)

@router.get("/admin/api/audit")
def admin_audit(req: Request):
    """Журнал подключений RustDesk. Администратор — всё; право «log» — только по своим ПК."""
    u = need_perm(req, "log")
    with db() as c:
        rows = [dict(r) for r in c.execute("select ts, kind, id, peer_id, peer_name, ip, action from audit order by ts desc limit 2000")]
    if not u["is_admin"]:
        vis = {d["id"] for d in visible_devices(u)}
        rows = [r for r in rows if str(r.get("id") or "") in vis or str(r.get("peer_id") or "") in vis]
    names = {d["id"]: d["hostname"] or "" for d in visible_devices(u)}
    for r in rows[:500]: r["hostname"] = names.get(str(r.get("id") or ""), "") or names.get(str(r.get("peer_id") or ""), "")
    return {"events": rows[:500]}

