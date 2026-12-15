"""RDS-панель: строка конфигурации клиента и фоновая сборка установщиков."""
import base64
import hashlib
import json
import re
import shutil
import subprocess
import threading
import time
import urllib.parse
import urllib.request
from pathlib import Path
from rds.config import API_URL, CACHE, CHECK_EVERY, CLIENT_URL, D, DIST, E, KEY_FILE, PROXY_URL, RDS_HOST, REG_TOKEN, TPL
from rds.util import now


def server_key(): return KEY_FILE.read_text().strip() if KEY_FILE.exists() else ""

def config_string():
    j = json.dumps({"host": RDS_HOST, "relay": RDS_HOST, "key": server_key(), "api": API_URL}, separators=(",", ":"))
    return base64.urlsafe_b64encode(j.encode()).decode().rstrip("=")[::-1]

def _collector_ver(*names):
    """Версия сборщика = хеш исходников; агенты сравнивают её с вшитой в свой скрипт и при расхождении обновляются.
    1.0.17: в хеш входят и адреса панели — после смены API_URL/CLIENT_URL (переезд, другой порт) агенты сами перейдут на новый адрес."""
    h = hashlib.sha1(f"{API_URL}|{CLIENT_URL}".encode())
    for n in names: h.update((TPL / n).read_bytes())
    return h.hexdigest()[:12]
HWV_WIN = _collector_ver("hw.ps1", "hw-core.ps1")
HWV_UNIX = _collector_ver("hw.sh")

def render(name, master, base=None, login_token="", login_user="", group=""):
    s = (TPL / name).read_text(encoding="utf-8")
    for k, v in {"__GROUPB64__": group_b64(group) if group else "", "__LOGIN_TOKEN__": login_token, "__LOGIN_USER__": login_user, "__CFG__": config_string(), "__API__": API_URL, "__RDS__": RDS_HOST, "__TOKEN__": REG_TOKEN, "__BASE__": base or CLIENT_URL,
                 "__MASTER__": ("$true" if master else "$false") if name.endswith(".ps1") else ("1" if master else "0"),
                 "__Q__": "" if master else "?master=0",
                 "__HWV__": HWV_WIN if name.endswith(".ps1") else HWV_UNIX,
                 "__HWPS__": (TPL / "hw-core.ps1").read_text(encoding="utf-8") if "__HWPS__" in s else ""}.items():
        s = s.replace(k, v)
    return s

STATE = {"version": None, "checked_at": None, "built_at": None, "error": None, "busy": False, "log": []}
LOCK = threading.Lock()
OFFICIAL = {  # имя в кеше -> регэксп ассета релиза
    "rustdesk-latest-x86_64.exe": r"^rustdesk-[\d.]+-x86_64\.exe$",
    "rustdesk-latest-x86_64.deb": r"^rustdesk-[\d.]+-x86_64\.deb$",
    "rustdesk-latest-x86_64.dmg": r"^rustdesk-[\d.]+-x86_64\.dmg$",
    "rustdesk-latest-aarch64.dmg": r"^rustdesk-[\d.]+-aarch64\.dmg$",
    # ARM и другие дистрибутивы Linux (linux.sh / setup.ps1 берут отсюда, если GitHub недоступен)
    "rustdesk-latest-aarch64.exe": r"^rustdesk-[\d.]+-aarch64\.exe$",
    "rustdesk-latest-x86-sciter.exe": r"^rustdesk-[\d.]+-x86-sciter\.exe$",   # Windows 7/8 и 32-битные
    "rustdesk-latest-aarch64.deb": r"^rustdesk-[\d.]+-aarch64\.deb$",
    "rustdesk-latest-armv7-sciter.deb": r"^rustdesk-[\d.]+-armv7-sciter\.deb$",
    "rustdesk-latest-x86_64.rpm": r"^rustdesk-[\d.]+-0\.x86_64\.rpm$",
    "rustdesk-latest-aarch64.rpm": r"^rustdesk-[\d.]+-0\.aarch64\.rpm$",
    "rustdesk-latest-x86_64-suse.rpm": r"^rustdesk-[\d.]+-0\.x86_64-suse\.rpm$",
    "rustdesk-latest-aarch64-suse.rpm": r"^rustdesk-[\d.]+-0\.aarch64-suse\.rpm$",
    "rustdesk-latest-x86_64.pkg.tar.zst": r"^rustdesk-[\d.]+-0-x86_64\.pkg\.tar\.zst$",
}
PLISTS = "https://raw.githubusercontent.com/rustdesk/rustdesk/{tag}/src/platform/privileges_scripts/{f}.plist"

def log(msg):
    STATE["log"] = (STATE["log"] + [time.strftime("%Y-%m-%d %H:%M:%S ") + msg])[-40:]
    print("[builder]", msg, flush=True)

def opener():
    h = [urllib.request.ProxyHandler({"http": PROXY_URL, "https": PROXY_URL})] if PROXY_URL else []
    o = urllib.request.build_opener(*h); o.addheaders = [("User-Agent", "rds-panel")]; return o

def fetch(url, dst=None, timeout=60):
    with opener().open(url, timeout=timeout) as r:
        if dst is None: return r.read()
        with open(dst, "wb") as f: shutil.copyfileobj(r, f, 1 << 20)

def current_version():
    v = [p.name for p in CACHE.iterdir() if p.is_dir() and not p.name.endswith(".tmp")]
    return sorted(v)[-1] if v else None

def ensure_cache():
    """Скачать последний релиз в cache/<ver>, старые версии удалить."""
    rel = json.loads(fetch("https://api.github.com/repos/rustdesk/rustdesk/releases/latest", timeout=30))
    ver = rel["tag_name"].lstrip("v")
    if (CACHE / ver).is_dir():
        missing = [k for k in OFFICIAL if not (CACHE / ver / k).exists()]
        for local in missing:   # список OFFICIAL расширился — докачиваем в текущую версию
            a = next((a for a in rel["assets"] if re.match(OFFICIAL[local], a["name"])), None)
            if not a: log(f"в релизе {ver} нет {OFFICIAL[local]}"); continue
            log(f"докачиваю {a['name']} ({a['size'] // 1048576} МБ)")
            part = CACHE / ver / (local + ".part"); fetch(a["browser_download_url"], part, timeout=900)
            if part.stat().st_size != a["size"]: part.unlink(); raise RuntimeError(f"{a['name']}: размер не совпал")
            part.rename(CACHE / ver / local)
        return ver, False
    tmp = CACHE / (ver + ".tmp"); shutil.rmtree(tmp, ignore_errors=True); tmp.mkdir()
    for local, rx in OFFICIAL.items():
        a = next((a for a in rel["assets"] if re.match(rx, a["name"])), None)
        if not a: raise RuntimeError(f"в релизе {ver} нет {rx}")
        log(f"скачиваю {a['name']} ({a['size'] // 1048576} МБ)")
        fetch(a["browser_download_url"], tmp / local, timeout=900)
        if (tmp / local).stat().st_size != a["size"]: raise RuntimeError(f"{a['name']}: размер не совпал")
    for f in ("agent", "daemon"):
        fetch(PLISTS.format(tag=rel["tag_name"], f=f), tmp / f"{f}.plist")
    tmp.rename(CACHE / ver)
    for p in CACHE.iterdir():
        if p.name != ver: shutil.rmtree(p, ignore_errors=True); log(f"удалил старый кеш {p.name}")
    return ver, True

def run(cmd, **kw):
    r = subprocess.run(cmd, capture_output=True, text=True, **kw)
    if r.returncode: raise RuntimeError(f"{cmd[0]}: {(r.stderr or r.stdout)[-600:]}")
    return r.stdout

_ST = Path(__file__).resolve().parent.parent / "static"
NSIS_ART = [f"-DICON={_ST / 'rustdesk.ico'}", f"-DHDR={_ST / 'nsis-header.bmp'}", f"-DWEL={_ST / 'nsis-welcome.bmp'}"]

def build(ver):
    out = DIST / (ver + ".tmp"); shutil.rmtree(out, ignore_errors=True); out.mkdir()
    work = D / "work"; shutil.rmtree(work, ignore_errors=True); work.mkdir()
    vi = ".".join((ver.split(".") + ["0", "0", "0", "0"])[:4])
    for master in (True, False):
        sfx = "" if master else "-OTP"
        # Windows: небольшой exe (NSIS) — сам скачивает клиент с GitHub, иначе с RDS
        ps1 = work / f"setup{sfx}.ps1"; ps1.write_text(render("setup.ps1", master), encoding="ascii")
        nsi = work / f"setup{sfx}.nsi"; nsi.write_text(render("setup.nsi", master), encoding="utf-8-sig")
        cap = "Установка RustDesk" + ("" if master else " (только одноразовый пароль)")
        run(["makensis", "-V2", "-INPUTCHARSET", "UTF8", f"-DOUT={out}/RustDesk-Setup{sfx}.exe", f"-DPS1={ps1}", *NSIS_ART,
             f"-DCAPTION={cap}", f"-DRDVER={ver}", f"-DVIVER={vi}", str(nsi)])
        # macOS: .dmg с «Install RustDesk.command» (клиент качается с GitHub, иначе с RDS)
        md = work / f"dmg{sfx}"; md.mkdir()
        cmd = md / "Install RustDesk.command"; cmd.write_text(render("mac.sh", master), encoding="utf-8"); cmd.chmod(0o755)
        (md / "README.txt").write_text(
            "1. Дважды щёлкните «Install RustDesk.command».\n"
            "   Если macOS не даёт открыть: Системные настройки → Конфиденциальность и безопасность → «Всё равно открыть».\n"
            "2. Введите пароль от Mac.\n"
            "3. Разрешите RustDesk «Запись экрана» и «Универсальный доступ».\n", encoding="utf-8")
        run(["genisoimage", "-quiet", "-V", "RustDesk Setup", "-D", "-R", "-J", "-joliet-long", "-o", f"{out}/RustDesk-Setup{sfx}.dmg", str(md)])
        # Linux: официальный .deb + настройка в postinst
        dd = work / f"deb{sfx}"
        run(["dpkg-deb", "-R", str(CACHE / ver / "rustdesk-latest-x86_64.deb"), str(dd)])
        share = dd / "usr/share/rustdesk-neth"; share.mkdir(parents=True)
        pi = dd / "DEBIAN/postinst"
        if pi.exists(): shutil.move(pi, share / "postinst.orig"); (share / "postinst.orig").chmod(0o755)
        st = share / "setup.sh"; st.write_text(render("linux-setup.sh", master), encoding="utf-8"); st.chmod(0o755)
        pi.write_text('#!/bin/sh\nset -e\n[ -x /usr/share/rustdesk-neth/postinst.orig ] && /usr/share/rustdesk-neth/postinst.orig "$@"\n'
                      'if [ "$1" = configure ]; then /usr/share/rustdesk-neth/setup.sh || true; fi\nexit 0\n'); pi.chmod(0o755)
        ctl = dd / "DEBIAN/control"; t = ctl.read_text()
        ctl.write_text(re.sub(r"^Version: (.*)$", r"Version: \1+neth", t, flags=re.M))
        run(["dpkg-deb", "-Zxz", "-b", "--root-owner-group", str(dd), f"{out}/rustdesk-neth{sfx.lower()}_{ver}_amd64.deb"])
    shutil.rmtree(work, ignore_errors=True)
    for p in DIST.iterdir():
        if p.name not in (ver, out.name): shutil.rmtree(p, ignore_errors=True)
    shutil.rmtree(DIST / ver, ignore_errors=True); out.rename(DIST / ver)

def cycle(force=False):
    if not LOCK.acquire(blocking=False): return
    STATE["busy"] = True
    try:
        try:
            ver, new = ensure_cache()
        except Exception as e:  # GitHub недоступен — работаем с тем, что в кеше
            ver, new = current_version(), False
            log(f"проверка релиза не удалась: {e}")
            if not ver: raise
        STATE["checked_at"] = now()
        need = force or new or not (DIST / ver).is_dir() or STATE["version"] != ver
        if need:
            log(f"сборка установщиков для {ver}"); build(ver); STATE["built_at"] = now(); log("сборка готова")
        STATE["version"], STATE["error"] = ver, None
    except Exception as e:
        STATE["error"] = str(e)[:800]; log(f"ошибка: {e}")
    finally:
        STATE["busy"] = False; LOCK.release()

def loop():
    first = True
    while True:
        cycle(force=first); first = False
        time.sleep(CHECK_EVERY)

def start_background():   # RDS_NO_BUILDER=1 — для служебных скриптов
    """Фоновый поток модуля; запускает main.py, когда все модули загружены и связаны."""
    if not E("RDS_NO_BUILDER"): threading.Thread(target=loop, daemon=True).start()


def _link():
    """Имена из модулей, которые загружаются позже этого (нужны только при вызове функций).
    Вызывается из main.py, когда загружены все модули: так нет круговых импортов."""
    global group_b64
    from rds.invite import group_b64
