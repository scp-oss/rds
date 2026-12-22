"""RDS-панель: хранилище ПО — папка на сервере с дистрибутивами (Office, базовый софт).
Админка: просмотр и скачивание (право soft), загрузка частями, папки, распаковка zip, удаление (право soft_up).
Агенты: файлы и список папки по ссылке задания — только пока задание выполняется (как pkgfile);
в сценарии плагина подставляется %RDS_SOFT% → адрес хранилища для этого задания."""
import os
import re
import shutil
import threading
import time
import zipfile
from pathlib import Path
from urllib.parse import quote
from fastapi import HTTPException
from fastapi import Request
from fastapi.responses import FileResponse, PlainTextResponse
from fastapi import APIRouter
from rds.config import API_URL, D
from rds.db import db
from rds.util import body_json, clip, now
from rds.security import _ip, admin_log, csrf, sign, stepup
from rds.panel_auth import need_perm, PERM_KEYS

router = APIRouter()

SOFT = D / "soft"
SOFT.mkdir(parents=True, exist_ok=True)
UP_TMP = D / "soft-up"   # недокачанные загрузки (вне хранилища — агенты их не видят)
UP_TMP.mkdir(parents=True, exist_ok=True)
CHUNK_MAX = 32 << 20
PERM_KEYS["soft"] = "Хранилище ПО: просмотр и скачивание"
PERM_KEYS["soft_up"] = "Хранилище ПО: загрузка, папки, распаковка, удаление"
NAME_RX = re.compile(r'^[^\\/:*?"<>|\x00-\x1f]{1,200}$')

# Схема хранилища (1.0.22): в корне папки ОС; в каждой — «Packages» (свои дистрибутивы, zip с Office и т. п.)
# и папка установщиков из каталога «ПО» — виртуальная, только чтение: файлы берутся из каталога (D/pkgs), меняются в разделе «ПО».
OS_DIRS = {"WIN": ("windows", "EXE-MSI"), "MAC": ("mac", "PKG-DMG"), "LINUX": ("linux", "DEB-RPM")}
PKG_SUB = "Packages"
PKG_DIR = D / "pkgs"
VIRT = {f"{k}/{v[1]}": v[0] for k, v in OS_DIRS.items()}   # путь → платформа каталога
FIXED = set(OS_DIRS) | {f"{k}/{PKG_SUB}" for k in OS_DIRS} | set(VIRT)   # нельзя удалить или переименовать
for _k in OS_DIRS: (SOFT / _k / PKG_SUB).mkdir(parents=True, exist_ok=True)
RO_MSG = "Это установщики из каталога «ПО» — добавляются и удаляются в разделе «ПО» → «Каталог»"

def _catalog(plat):
    """Файлы установщиков каталога для платформы: {имя в хранилище: строка пакета}."""
    with db() as c:
        rows = c.execute("select id, name, file, file_name, file_size, updated_at from sw_packages where platform=? and file<>'' order by id", (plat,)).fetchall()   # при одинаковых именах «чистое» — у старшего пакета
    out = {}
    for r in rows:
        n = (r["file_name"] or r["file"]).replace("/", "_")
        if not NAME_RX.match(n) or n.startswith("."): n = r["file"]
        if n in out: b, e = os.path.splitext(n); n = f"{b} ({r['id']}){e}"
        out[n] = r
    return dict(sorted(out.items(), key=lambda kv: kv[0].lower()))

def _virt(rel):
    """(платформа, имя файла) для пути в виртуальной папке каталога, иначе None."""
    for v, plat in VIRT.items():
        if rel == v: return plat, ""
        if rel.startswith(v + "/"): return plat, rel[len(v) + 1:]
    return None

def _rw(rel, fixed=False):
    """Запись: в папках каталога нельзя; fixed — ещё и сами папки схемы (WIN, WIN/Packages…) не трогать."""
    if _virt(rel): raise HTTPException(400, RO_MSG)
    if fixed and rel in FIXED: raise HTTPException(400, "Это папка схемы хранилища — её нельзя удалить или переименовать")

def _rel(p):
    """Путь из запроса → (абсолютный путь внутри хранилища, нормализованный относительный). Выход за пределы — 400.
    Файл виртуальной папки каталога → его файл в D/pkgs (для скачивания и просмотра)."""
    p = str(p or "").replace("\\", "/").strip("/")
    parts = [x for x in p.split("/") if x not in ("", ".")]
    if any(x == ".." or not NAME_RX.match(x) or x.startswith(".") for x in parts): raise HTTPException(400, "Недопустимый путь")
    rel = "/".join(parts); v = _virt(rel)
    if v:
        if not v[1]: return SOFT / ".virt-nonexistent", rel
        r = _catalog(v[0]).get(v[1])
        return (PKG_DIR / r["file"] if r else SOFT / ".virt-nonexistent"), rel
    full = SOFT.joinpath(*parts) if parts else SOFT
    try: full.resolve().relative_to(SOFT.resolve())
    except ValueError: raise HTTPException(400, "Недопустимый путь")
    return full, "/".join(parts)

def _dir_size(p):
    t = 0
    for r, _, fs in os.walk(p):
        for f in fs:
            try: t += os.path.getsize(os.path.join(r, f))
            except OSError: pass
    return t

def _view(req):
    """Просмотр и скачивание: право soft или soft_up (кто загружает, тот и видит)."""
    try: return need_perm(req, "soft", glob=True)
    except HTTPException as e:
        if e.status_code != 403: raise
        return need_perm(req, "soft_up", glob=True)

TASKS = {}   # распаковка: id → {path, done, total, err, fin}
_tl = threading.Lock()

@router.get("/admin/api/soft")
def soft_list(req: Request, path: str = ""):
    u = _view(req)
    full, rel = _rel(path)
    v = _virt(rel); ro = bool(v)
    if v:
        if v[1]: raise HTTPException(404, "Папки нет")
        items = [{"name": n, "dir": False, "size": r["file_size"], "mtime": int(r["updated_at"] or 0), "pkg": r["name"], "fixed": True}
                 for n, r in _catalog(v[0]).items()]
    else:
        if not full.is_dir(): raise HTTPException(404, "Папки нет")
        items = []
        for e in sorted(full.iterdir(), key=lambda x: (not x.is_dir(), x.name.lower())):
            if e.name.startswith(".") or e.is_symlink(): continue
            st = e.stat(); p = f"{rel}/{e.name}".strip("/")
            if p in VIRT: continue   # настоящая папка с именем виртуальной не показывается
            items.append({"name": e.name, "dir": e.is_dir(), "size": st.st_size if e.is_file() else None, "mtime": int(st.st_mtime), "fixed": p in FIXED})
        if rel in OS_DIRS:
            vn = OS_DIRS[rel][1]; n = len(_catalog(OS_DIRS[rel][0]))
            items.insert(0, {"name": vn, "dir": True, "size": None, "mtime": 0, "fixed": True, "virt": True, "count": n})
        if not rel:   # папки ОС — первыми, в порядке схемы
            order = list(OS_DIRS); items.sort(key=lambda x: (x["name"] not in order, order.index(x["name"]) if x["name"] in order else 0, not x["dir"], x["name"].lower()))
    du = shutil.disk_usage(SOFT)
    from rds.panel_auth import perms as _perms
    can_up = bool(u["is_admin"] or _perms(u).get("soft_up"))
    with _tl: tasks = [dict(v, id=k) for k, v in TASKS.items() if not v.get("fin") or v["fin"] > time.time() - 60]
    return {"path": rel, "items": items, "free": du.free, "total": du.total, "can_up": can_up and not ro, "ro": ro, "tasks": tasks}

@router.get("/admin/api/soft/size")
def soft_size(req: Request, path: str = ""):
    _view(req); full, rel = _rel(path)
    v = _virt(rel)
    if v and not v[1]: return {"size": sum(int(r["file_size"] or 0) for r in _catalog(v[0]).values())}
    if not full.exists(): raise HTTPException(404)
    return {"size": _dir_size(full) if full.is_dir() else full.stat().st_size}

@router.get("/admin/api/soft/dl")
def soft_dl(req: Request, path: str):
    u = _view(req); full, rel = _rel(path)
    if not full.is_file(): raise HTTPException(404, "Файла нет")
    if "range" not in {k.lower() for k in req.headers.keys()}: admin_log(u["username"], _ip(req), "хранилище ПО: скачивание", rel)
    return FileResponse(full, filename=rel.rsplit("/", 1)[-1], media_type="application/octet-stream")

@router.post("/admin/api/soft/upload")
async def soft_upload(req: Request, path: str = "", name: str = "", offset: int = 0, total: int = 0):
    """Загрузка частями (до 32 МБ): тело — байты части; offset — с какого байта; total — размер файла.
    Последняя часть переносит файл в хранилище. Ответ: сколько байт уже принято (для докачки после обрыва)."""
    u = need_perm(req, "soft_up", glob=True); csrf(req)
    full, rel = _rel(path); _rw(rel)
    if not full.is_dir(): raise HTTPException(404, "Папки нет")
    if not NAME_RX.match(name or "") or name.startswith(".") or name in ("..",): raise HTTPException(400, "Недопустимое имя файла")
    if total < 0 or offset < 0 or offset > total: raise HTTPException(400)
    key = re.sub(r"[^A-Za-z0-9._-]", "_", f"{u['username']}__{rel}__{name}__{total}")[:240]
    part = UP_TMP / key
    have = part.stat().st_size if part.exists() else 0
    if offset != have:   # клиент спрашивает, сколько уже есть (или прислал не ту часть)
        return {"ok": False, "have": have}
    if offset == 0 and total > shutil.disk_usage(SOFT).free - (1 << 30): raise HTTPException(507, "Не хватает места на сервере")
    body = await req.body()
    if len(body) > CHUNK_MAX: raise HTTPException(413, "Часть больше 32 МБ")
    if offset + len(body) > total: raise HTTPException(400, "Лишние данные")
    with open(part, "ab") as f: f.write(body)
    have += len(body)
    if have == total:
        dst = full / name
        if dst.is_dir(): part.unlink(missing_ok=True); raise HTTPException(409, "Есть папка с таким именем")
        os.replace(part, dst)
        admin_log(u["username"], _ip(req), "хранилище ПО: загрузка", f"{rel}/{name}".strip("/") + f" ({total} Б)")
        return {"ok": True, "have": have, "done": True}
    return {"ok": True, "have": have}

@router.post("/admin/api/soft/mkdir")
async def soft_mkdir(req: Request):
    u = need_perm(req, "soft_up", glob=True); csrf(req); j = await body_json(req)
    full, rel = _rel(j.get("path")); name = str(j.get("name") or "").strip()
    _rw(rel)
    if not full.is_dir(): raise HTTPException(404)
    if not NAME_RX.match(name) or name.startswith("."): raise HTTPException(400, "Недопустимое имя папки")
    if (full / name).exists() or f"{rel}/{name}".strip("/") in VIRT: raise HTTPException(409, "Уже есть")
    (full / name).mkdir()
    admin_log(u["username"], _ip(req), "хранилище ПО: новая папка", f"{rel}/{name}".strip("/"))
    return {"ok": True}

@router.post("/admin/api/soft/rename")
async def soft_rename(req: Request):
    u = need_perm(req, "soft_up", glob=True); csrf(req); j = await body_json(req)
    full, rel = _rel(j.get("path")); name = str(j.get("name") or "").strip()
    _rw(rel, True)
    if not rel or not full.exists(): raise HTTPException(404)
    if not NAME_RX.match(name) or name.startswith("."): raise HTTPException(400, "Недопустимое имя")
    dst = full.parent / name
    if dst.exists() or "/".join(rel.split("/")[:-1] + [name]) in VIRT: raise HTTPException(409, "Уже есть")
    full.rename(dst)
    admin_log(u["username"], _ip(req), "хранилище ПО: переименование", f"{rel} → {name}")
    return {"ok": True}

@router.post("/admin/api/soft/delete")
async def soft_delete(req: Request):
    u = need_perm(req, "soft_up", glob=True); csrf(req); j = await body_json(req)
    full, rel = _rel(j.get("path")); _rw(rel, True)
    if not rel or not full.exists(): raise HTTPException(404)
    stepup(req, "хранилище ПО: удаление")
    shutil.rmtree(full) if full.is_dir() else full.unlink()
    admin_log(u["username"], _ip(req), "хранилище ПО: удаление", rel)
    return {"ok": True}

def _unzip(tid, zp, dest):
    try:
        with zipfile.ZipFile(zp) as z:
            infos = z.infolist(); tot = sum(i.file_size for i in infos)
            if tot > shutil.disk_usage(SOFT).free - (1 << 30): raise RuntimeError("не хватает места на сервере")
            with _tl: TASKS[tid]["total"] = tot
            done = 0; root = dest.resolve()
            for i in infos:
                name = _zname(i)   # cp866-имена старых архивов Windows — как в просмотре
                t = (dest / name).resolve()
                try: t.relative_to(root)   # zip-slip
                except ValueError: raise RuntimeError("в архиве путь за пределами папки: " + name[:100])
                if name.endswith("/"): t.mkdir(parents=True, exist_ok=True); continue
                t.parent.mkdir(parents=True, exist_ok=True)
                with z.open(i) as s, open(t, "wb") as o:
                    while True:
                        b = s.read(4 << 20)
                        if not b: break
                        o.write(b); done += len(b)
                        with _tl: TASKS[tid]["done"] = done
    except Exception as e:
        with _tl: TASKS[tid]["err"] = str(e)[:300]
    finally:
        with _tl: TASKS[tid]["fin"] = time.time()

@router.post("/admin/api/soft/unzip")
async def soft_unzip(req: Request):
    """Распаковать zip в папку с тем же именем рядом (фоном; ход — в списке папки, tasks)."""
    u = need_perm(req, "soft_up", glob=True); csrf(req); j = await body_json(req)
    full, rel = _rel(j.get("path")); _rw(rel)
    if not full.is_file() or full.suffix.lower() != ".zip": raise HTTPException(400, "Это не zip")
    if not zipfile.is_zipfile(full): raise HTTPException(400, "Файл не zip или повреждён")
    dest = full.with_suffix("")
    if dest.exists() and not dest.is_dir(): raise HTTPException(409, "Рядом есть файл с именем папки")
    dest.mkdir(exist_ok=True)
    tid = str(int(time.time() * 1000))
    with _tl: TASKS[tid] = {"path": rel, "done": 0, "total": 0, "err": "", "fin": 0, "t0": time.time(), "by": u["username"]}
    threading.Thread(target=_unzip, args=(tid, full, dest), daemon=True).start()
    admin_log(u["username"], _ip(req), "хранилище ПО: распаковка", rel)
    return {"ok": True, "task": tid}

# ---------------- просмотр без распаковки (плагин «Просмотр хранилища»): содержимое zip, текст, контрольная сумма
ZIP_MAX_ENTRIES = 200000
PEEK_MAX = 256 * 1024
TEXT_EXT = {".txt", ".ini", ".cfg", ".conf", ".cmd", ".bat", ".ps1", ".sh", ".xml", ".json", ".log", ".md", ".csv", ".reg", ".inf", ".yml", ".yaml", ".config", ".nfo", ".htm", ".html"}

def _zip_open(full):
    if not full.is_file() or not zipfile.is_zipfile(full): raise HTTPException(400, "Это не zip или архив повреждён")
    return zipfile.ZipFile(full)

def _zname(i):
    """Имя в архиве: старые архивы Windows пишут имена в cp866 без флага UTF-8."""
    n = i.filename
    if not (i.flag_bits & 0x800):
        try: n = n.encode("cp437").decode("cp866")
        except (UnicodeEncodeError, UnicodeDecodeError): pass
    return n.replace("\\", "/")

@router.get("/admin/api/soft/zip")
def soft_zip_list(req: Request, path: str):
    """Содержимое zip: [{n: путь, s: размер, c: сжато, t: время, d: папка}] — дерево строит браузер."""
    _view(req); full, rel = _rel(path)
    with _zip_open(full) as z:
        il = z.infolist()
        if len(il) > ZIP_MAX_ENTRIES: raise HTTPException(400, f"В архиве больше {ZIP_MAX_ENTRIES} файлов")
        out = []
        for i in il:
            try: t = int(time.mktime(i.date_time + (0, 0, -1)))
            except (OverflowError, ValueError): t = 0
            out.append({"n": _zname(i).rstrip("/"), "s": i.file_size, "c": i.compress_size, "t": t, "d": i.is_dir(), "e": bool(i.flag_bits & 1)})
    return {"path": rel, "size": full.stat().st_size, "entries": out}

def _zip_entry(z, entry):
    for i in z.infolist():
        if _zname(i).rstrip("/") == entry and not i.is_dir(): return i
    raise HTTPException(404, "В архиве нет такого файла")

@router.get("/admin/api/soft/zipget")
def soft_zip_get(req: Request, path: str, entry: str):
    """Скачать один файл из zip без распаковки архива."""
    u = _view(req); full, rel = _rel(path)
    z = _zip_open(full); i = _zip_entry(z, entry)
    if i.flag_bits & 1: z.close(); raise HTTPException(400, "Файл в архиве зашифрован")
    admin_log(u["username"], _ip(req), "хранилище ПО: файл из архива", f"{rel} → {entry[:200]}")
    from fastapi.responses import StreamingResponse
    def gen():
        try:
            with z.open(i) as f:
                while True:
                    b = f.read(1 << 20)
                    if not b: break
                    yield b
        finally: z.close()
    name = entry.rsplit("/", 1)[-1]
    return StreamingResponse(gen(), media_type="application/octet-stream",
                             headers={"Content-Disposition": "attachment; filename*=UTF-8''" + quote(name), "Content-Length": str(i.file_size)})

@router.get("/admin/api/soft/peek")
def soft_peek(req: Request, path: str, entry: str = ""):
    """Начало текстового файла (до 256 КБ) — из хранилища или из zip (entry)."""
    _view(req); full, rel = _rel(path)
    name = entry or rel.rsplit("/", 1)[-1]
    if Path(name).suffix.lower() not in TEXT_EXT: raise HTTPException(400, "Просмотр — только для текстовых файлов")
    if entry:
        with _zip_open(full) as z:
            i = _zip_entry(z, entry)
            if i.flag_bits & 1: raise HTTPException(400, "Файл в архиве зашифрован")
            with z.open(i) as f: b = f.read(PEEK_MAX + 1)
    else:
        if not full.is_file(): raise HTTPException(404, "Файла нет")
        with open(full, "rb") as f: b = f.read(PEEK_MAX + 1)
    cut = len(b) > PEEK_MAX; b = b[:PEEK_MAX]
    for enc in ("utf-8-sig", "utf-16") if b[:2] in (b"\xff\xfe", b"\xfe\xff") else ("utf-8-sig", "cp1251"):
        try: t = b.decode(enc); break
        except UnicodeDecodeError: continue
    else: t = b.decode("utf-8", "replace")
    return {"name": name, "text": t, "cut": cut}

@router.get("/admin/api/soft/hash")
def soft_hash(req: Request, path: str):
    """SHA-256 файла хранилища (сверка дистрибутива с сайтом производителя)."""
    import hashlib
    _view(req); full, rel = _rel(path)
    if not full.is_file(): raise HTTPException(404, "Файла нет")
    h = hashlib.sha256()
    with open(full, "rb") as f:
        for b in iter(lambda: f.read(4 << 20), b""): h.update(b)
    return {"sha256": h.hexdigest(), "size": full.stat().st_size}

# ---------------- агенты: доступ по заданию
def _job_ok(jid, secret):
    import hmac
    with db() as c: j = c.execute("select status, secret from sw_jobs where id=?", (jid,)).fetchone()
    if not j or j["status"] != "running" or not hmac.compare_digest(str(j["secret"]), secret): raise HTTPException(404)

def soft_url(jid, secret):
    return f"{API_URL}/api/rds/soft/{jid}/{secret}"

@router.get("/api/rds/soft/{jid}/{secret}/{path:path}")
def agent_soft(jid: int, secret: str, path: str, req: Request, ls: int = 0):
    """Файл хранилища или (ls=1 / путь с «/» на конце) список папки рекурсивно: «размер<TAB>путь» по строке."""
    _job_ok(jid, secret)
    full, rel = _rel(path)
    if ls or path.endswith("/") or full.is_dir():
        if not full.is_dir(): raise HTTPException(404)
        out = []
        for r, ds, fs in os.walk(full):
            ds[:] = sorted(d for d in ds if not d.startswith("."))
            for f in sorted(fs):
                if f.startswith("."): continue
                p = Path(r) / f
                try: out.append(f"{p.stat().st_size}\t{p.relative_to(full).as_posix()}")
                except OSError: pass
        return PlainTextResponse("\n".join(out) + "\n")
    if not full.is_file(): raise HTTPException(404)
    return FileResponse(full, filename=full.name, media_type="application/octet-stream")


# ---- Сервер обновлений Office («Личный сервер — RDS» в плагине office).
# Click-to-Run на ПК обращается сюда сам, без задания, поэтому адрес постоянный: ключ = подпись сервера.
# Отдаются только файлы данных Office (…/Office/<версия>/Office/Data/…), остальное хранилище закрыто.
OFFUPD_RX = re.compile(r"(^|/)Office/[^/]+/Office/Data/")

def offupd_token():
    return sign("offupd|v1")[:32]

def offupd_url():
    return f"{API_URL}/api/rds/offupd/{offupd_token()}"

@router.api_route("/api/rds/offupd/{tok}/{path:path}", methods=["GET", "HEAD"])
def office_updates(tok: str, path: str):
    import hmac as _h
    if not _h.compare_digest(tok, offupd_token()): raise HTTPException(404)
    full, rel = _rel(path)
    if not OFFUPD_RX.search(rel + ("/" if full.is_dir() else "")) or not full.is_file(): raise HTTPException(404)
    return FileResponse(full, filename=full.name, media_type="application/octet-stream")
