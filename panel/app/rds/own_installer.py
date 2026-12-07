"""RDS-панель: личный установщик администратора."""
import base64
import hashlib
import os
import re
import shutil
import tempfile
import time
from fastapi import HTTPException
from fastapi import Request
from fastapi.responses import Response
from pathlib import Path
from fastapi import APIRouter
from rds.config import D
from rds.db import db
from rds.util import now
from rds.security import csrf, session_user, stepup
from rds.builder import NSIS_ART, STATE, current_version, render, run
from rds.panel_auth import admin_only

router = APIRouter()


@router.get("/admin/api/installer")
def admin_installer(req: Request, master: int = 1):
    admin_only(req); stepup(req, "личный установщик со входом")
    me = session_user(req)
    tok = base64.urlsafe_b64encode(os.urandom(32)).decode().rstrip("=")
    with db() as c:
        c.execute("insert into tokens values(?,?,?,?,?,?)", (hashlib.sha256(tok.encode()).hexdigest(), me["username"], now(), now(),
                  "installer " + time.strftime("%Y-%m-%d %H:%M"), ""))
    w = Path(tempfile.mkdtemp(dir=D))
    try:
        ver = STATE["version"] or current_version() or "1.0"
        vi = ".".join((ver.split(".") + ["0", "0", "0", "0"])[:4])
        ps1 = w / "setup.ps1"; ps1.write_text(render("setup.ps1", bool(master), login_token=tok, login_user=me["username"]), encoding="ascii")
        nsi = w / "setup.nsi"; nsi.write_text(render("setup.nsi", bool(master)), encoding="utf-8-sig")
        out = w / "RustDesk-Setup-admin.exe"
        run(["makensis", "-V2", "-INPUTCHARSET", "UTF8", f"-DOUT={out}", f"-DPS1={ps1}", *NSIS_ART,
             f"-DCAPTION=Установка RustDesk ({me['username']})", f"-DRDVER={ver}", f"-DVIVER={vi}", str(nsi)])
        data = out.read_bytes()
    finally:
        shutil.rmtree(w, ignore_errors=True)
    return Response(data, media_type="application/octet-stream",
                    headers={"Content-Disposition": f'attachment; filename="RustDesk-Setup-{me["username"]}.exe"', "Cache-Control": "no-store"})

@router.get("/admin/api/tokens")
def admin_tokens(req: Request):
    admin_only(req)
    with db() as c:
        return {"tokens": [dict(r) for r in c.execute("select substr(token_sha,1,12) as ref, username, client_id, created_at, last_used from tokens order by created_at desc")]}

@router.delete("/admin/api/tokens/{ref}")
def admin_token_revoke(ref: str, req: Request):
    admin_only(req); csrf(req); stepup(req, "отзыв токена клиента")
    if not re.match(r"^[0-9a-f]{12}$", ref): raise HTTPException(400)
    with db() as c: c.execute("delete from tokens where substr(token_sha,1,12)=?", (ref,))
    return {"ok": True}

