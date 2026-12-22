"""RDS-панель: страница для клиентов (rd01): скачивание установщиков и скриптов."""
import hashlib
from pathlib import Path
from fastapi import HTTPException
from fastapi import Request
from fastapi.responses import FileResponse
from fastapi.responses import HTMLResponse
from fastapi.responses import PlainTextResponse
from fastapi.responses import Response
from fastapi import APIRouter
from rds.config import ADMIN_HOST, API_URL, CACHE, CLIENT_URL, D, DIST, RDS_HOST, TPL
from rds.security import cf_ip, host, is_admin_host, is_client_host
from rds.builder import OFFICIAL, STATE, config_string, current_version, render, server_key
from rds.panel_auth import admin_page
from rds.invite import GROUP_MARK, STATIC, group_b64, pub_target, remember_dl_group

router = APIRouter()


def client_only(req):
    if not is_client_host(req): raise HTTPException(404)

def with_cookie_banner(html):
    return html.replace("</body>", (TPL / "cookie.html").read_text(encoding="utf-8") + "\n</body>", 1)

def latest_file(name):
    v = current_version()
    if not v or not (CACHE / v / name).exists(): raise HTTPException(503, "Клиент ещё скачивается на сервер, попробуйте через пару минут")
    return CACHE / v / name

SUMS = {}
@router.get("/dl/official/SHA256SUMS")
def dl_sums(req: Request):
    """SHA-256 файлов кеша: setup.ps1 принимает по ним клиент там, где Windows 7 не умеет проверить подпись."""
    client_only(req)
    v = current_version()
    if not v: raise HTTPException(503)
    out = []
    for name in OFFICIAL:
        f = CACHE / v / name
        if not f.exists(): continue
        k = (str(f), f.stat().st_size, f.stat().st_mtime)
        if SUMS.get(name, (None,))[0] != k:
            h = hashlib.sha256()
            with open(f, "rb") as fh:
                for b in iter(lambda: fh.read(1 << 20), b""): h.update(b)
            SUMS[name] = (k, h.hexdigest())
        out.append(f"{name} {SUMS[name][1]}")
    return PlainTextResponse("\n".join(out) + "\n", headers={"Cache-Control": "no-store"})

@router.get("/dl/official/{name}")
def dl_official(name: str, req: Request):
    client_only(req)
    if name not in OFFICIAL and name not in ("agent.plist", "daemon.plist"): raise HTTPException(404)
    v = current_version(); f = latest_file(name)
    nice = name.replace("latest", v) if "latest" in name else name
    return FileResponse(f, filename=nice)

def dist(name):
    v = STATE["version"] or current_version()
    if not v or not (DIST / v / name).exists(): raise HTTPException(503, "Установщики ещё собираются, попробуйте через пару минут")
    return DIST / v / name

@router.get("/download/{kind}/{group}")
def download_group(kind: str, group: str, req: Request, master: int = 1):
    return download(kind, req, master, group)

@router.get("/download/{kind}")
def download(kind: str, req: Request, master: int = 1, group: str = ""):
    client_only(req)
    t = pub_target(group) if group else None; g = t["key"] if t else None   # ключ: имя группы или i-<личный код>
    if g and kind in ("deb", "mac"): remember_dl_group(req, g)   # готовые пакеты — метку не вписать, привязка по IP
    sfx = "" if master else "-OTP"; v = STATE["version"] or current_version() or "0"
    names = {"windows": f"RustDesk-Setup{sfx}.exe", "mac": f"RustDesk-Setup{sfx}.dmg",
             "deb": f"rustdesk-neth{sfx.lower()}_{v}_amd64.deb"}
    if kind not in names: raise HTTPException(404)
    if kind == "mac":   # .pkg собирается на macOS-VM (/opt/RDS/macbuild), если есть — отдаём его вместо .dmg
        pkg = D / "macpkg" / f"RustDesk-Setup{sfx}.pkg"
        if pkg.exists(): return FileResponse(pkg, filename=pkg.name, media_type="application/octet-stream")
    if kind == "windows" and g:   # тот же установщик + метка группы в конце файла (NSIS хвост не проверяет)
        data = dist(names[kind]).read_bytes() + b"\r\n" + GROUP_MARK + group_b64(g).encode("ascii") + b";\r\n"
        return Response(data, media_type="application/octet-stream",
                        headers={"Content-Disposition": f'attachment; filename="{names[kind]}"', "Cache-Control": "no-store"})
    return FileResponse(dist(names[kind]), filename=names[kind])

@router.get("/favicon.svg")
def favicon_svg():
    return FileResponse(STATIC / "favicon.svg", media_type="image/svg+xml", headers={"Cache-Control": "public, max-age=604800"})

@router.get("/favicon.ico")
def favicon_ico():
    return FileResponse(STATIC / "rustdesk.ico", media_type="image/x-icon", headers={"Cache-Control": "public, max-age=604800"})

@router.get("/privacy", response_class=HTMLResponse)
def privacy(req: Request):
    client_only(req)
    return HTMLResponse(with_cookie_banner((TPL / "privacy.html").read_text(encoding="utf-8").replace("{{RDS}}", RDS_HOST).replace("{{BASE}}", CLIENT_URL)))

@router.get("/whoami")
def whoami(req: Request):
    client_only(req)
    ip = cf_ip(req) or req.client.host
    return PlainTextResponse(ip, headers={"Cache-Control": "no-store"})

@router.get("/update.ps1")
def update_ps1(req: Request):
    """Для агента обновления на Windows: тот же setup.ps1 (этапы prep/download/install)."""
    client_only(req); return PlainTextResponse(render("setup.ps1", True), headers={"Cache-Control": "no-store"})

AGENT_DIR = Path(__file__).resolve().parent.parent / "static" / "agent"   # сборки rds-agent (Rust): rds-agent.exe, rds-agent-linux

@router.get("/rds-agent.exe")
@router.get("/rds-agent-linux")
def agent_bin(req: Request):
    """Rust-агент для ПК: служба заданий (скачивание в несколько потоков, установка, удаление)."""
    client_only(req)
    f = AGENT_DIR / req.url.path.lstrip("/")
    if not f.is_file(): raise HTTPException(404)
    return FileResponse(f, media_type="application/octet-stream", headers={"Cache-Control": "no-store"})

@router.get("/hw.ps1")
def hw_ps1(req: Request):
    client_only(req); return PlainTextResponse(render("hw.ps1", True), headers={"Cache-Control": "no-store"})

@router.get("/hw.sh")
def hw_sh(req: Request):
    client_only(req); return PlainTextResponse(render("hw.sh", True), headers={"Cache-Control": "no-store"})

@router.get("/mac.sh/{group}")
def mac_sh_group(group: str, req: Request, master: int = 1): return mac_sh(req, master, group)

@router.get("/mac.sh")
def mac_sh(req: Request, master: int = 1, group: str = ""):
    client_only(req); t = pub_target(group) if group else None; g = t["key"] if t else None
    return PlainTextResponse(render("mac.sh", bool(master), group=g or ""), headers={"Cache-Control": "no-store"})

@router.get("/linux.sh/{group}")
def linux_sh_group(group: str, req: Request, master: int = 1): return linux_sh(req, master, group)

@router.get("/linux.sh")
def linux_sh(req: Request, master: int = 1, group: str = ""):
    """Универсальный установщик: Debian/Ubuntu/Astra, RHEL/CentOS/Fedora/РЕД ОС, SUSE, ALT, Arch; x86_64/aarch64/armv7."""
    client_only(req); t = pub_target(group) if group else None; g = t["key"] if t else ""
    head = render("linux.sh", bool(master), group=g)
    body = render("linux-setup.sh", bool(master), group=g).split("\n", 3)[3]   # без shebang и комментариев
    return PlainTextResponse(head + "set +e\n" + body, headers={"Cache-Control": "no-store"})

@router.get("/", response_class=HTMLResponse)
def index(req: Request):
    if is_admin_host(req) and host(req) == ADMIN_HOST:
        return admin_page(req)
    client_only(req)
    v = STATE["version"] or current_version() or "—"
    return HTMLResponse(with_cookie_banner((TPL / "client.html").read_text(encoding="utf-8")
                        .replace("{{VER}}", v).replace("{{RDS}}", RDS_HOST).replace("{{KEY}}", server_key())
                        .replace("{{API}}", API_URL).replace("{{BASE}}", CLIENT_URL).replace("{{CFG}}", config_string())))

