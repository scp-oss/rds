"""RDS-панель: IP-адреса устройств и провайдер по внешнему IP."""
import bisect
import csv
import gzip
import ipaddress
import re
import socket
import threading
import time
from array import array
from rds.config import D, E, RDS_HOST
from rds.security import is_client_host
from rds.builder import fetch
from rds.settings import setting


# Из домашней сети RustDesk ходит на rds через роутер (hairpin NAT) — панель видит адрес роутера (HAIRPIN_IP),
# а не ПК. Поэтому: локальный IP сообщает установщик; внешний — установщик (через rd01/whoami, Cloudflare даёт
# настоящий адрес) и каждая отметка RustDesk с публичного адреса; отметка через hairpin = наш домашний внешний IP.
HAIRPIN_IP = E("HAIRPIN_IP", "192.168.0.1")
_HOME = {"ip": E("HOME_IP", ""), "at": 0}

def ip_ok(v):
    try: return str(ipaddress.ip_address(str(v).strip().replace("::ffff:", "")))
    except ValueError: return ""

def is_private(ip):
    try: a = ipaddress.ip_address(ip); return a.is_private or a.is_loopback or a.is_link_local
    except ValueError: return False

# Офлайн-база DB-IP «IP to ASN Lite» (CC BY 4.0, https://db-ip.com): панель скачивает её раз в месяц в PANEL_DIR/isp,
# без интернета работает последняя скачанная. IP клиентов во внешние сервисы не отправляются.
ISP_DIR = D / "isp"
ISP = {"v4s": array("L"), "v4e": array("L"), "v4o": array("I"), "v6s": [], "v6e": [], "v6o": array("I"), "orgs": [],
       "file": "", "err": "", "busy": False, "at": 0}
_ISP_CACHE = {}

def isp_on(): return setting("isp_lookup", "0") == "1"

def _isp_load(path):
    rows4, rows6, orgs, idx = [], [], [], {}
    with gzip.open(path, "rt", encoding="utf-8", newline="") as f:
        for row in csv.reader(f):
            if len(row) < 4: continue
            org, asn = (row[3] or "").strip(), (row[2] or "").strip()
            label = f"{org} (AS{asn})" if org and asn and asn != "0" else (org or (f"AS{asn}" if asn and asn != "0" else ""))
            if not label: continue
            k = idx.get(label)
            if k is None: k = idx[label] = len(orgs); orgs.append(label)
            try: a, b = ipaddress.ip_address(row[0]), ipaddress.ip_address(row[1])
            except ValueError: continue
            (rows4 if a.version == 4 else rows6).append((int(a), int(b), k))
    rows4.sort(); rows6.sort()
    ISP.update(v4s=array("L", (r[0] for r in rows4)), v4e=array("L", (r[1] for r in rows4)), v4o=array("I", (r[2] for r in rows4)),
               v6s=[r[0] for r in rows6], v6e=[r[1] for r in rows6], v6o=array("I", (r[2] for r in rows6)),
               orgs=orgs, file=path.name, err="", at=int(time.time()))
    _ISP_CACHE.clear()
    print(f"[isp] база {path.name}: IPv4 {len(rows4)}, IPv6 {len(rows6)}, провайдеров {len(orgs)}", flush=True)

def isp_name(ip):
    """Провайдер (организация и номер AS) по IP; частный адрес — «локальная сеть»; нет базы или адреса — ''."""
    ip = ip_ok(ip or "")
    if not ip: return ""
    if is_private(ip): return "локальная сеть"
    if not ISP["orgs"]: return ""
    r = _ISP_CACHE.get(ip)
    if r is not None: return r
    a = ipaddress.ip_address(ip); n = int(a)
    s, e, o = (ISP["v4s"], ISP["v4e"], ISP["v4o"]) if a.version == 4 else (ISP["v6s"], ISP["v6e"], ISP["v6o"])
    i = bisect.bisect_right(s, n) - 1
    r = ISP["orgs"][o[i]] if i >= 0 and n <= e[i] else ""
    if len(_ISP_CACHE) > 50000: _ISP_CACHE.clear()
    _ISP_CACHE[ip] = r
    return r

def _isp_fetch():
    ISP_DIR.mkdir(parents=True, exist_ok=True)
    t = time.gmtime(); prev = (t.tm_year - 1, 12) if t.tm_mon == 1 else (t.tm_year, t.tm_mon - 1)
    for y, m in ((t.tm_year, t.tm_mon), prev):
        name = f"dbip-asn-lite-{y}-{m:02d}.csv.gz"
        if (ISP_DIR / name).exists(): return ISP_DIR / name
        tmp = ISP_DIR / (name + ".tmp")
        try:
            fetch(f"https://download.db-ip.com/free/{name}", tmp, timeout=300)
            with gzip.open(tmp, "rt", encoding="utf-8") as g:
                if "," not in g.readline(): raise ValueError("не CSV")
            tmp.rename(ISP_DIR / name)
            for old in ISP_DIR.glob("dbip-asn-lite-*.csv.gz"):
                if old.name != name: old.unlink()
            return ISP_DIR / name
        except Exception as ex:
            ISP["err"] = f"не удалось скачать базу провайдеров: {type(ex).__name__}"
            tmp.unlink(missing_ok=True)
    return None

def isp_refresh(force=False):
    if ISP["busy"]: return
    ISP["busy"] = True
    try:
        have = sorted(ISP_DIR.glob("dbip-asn-lite-*.csv.gz")) if ISP_DIR.exists() else []
        cur = have[-1] if have else None
        if force or not cur or time.time() - cur.stat().st_mtime > 32 * 86400:
            cur = _isp_fetch() or cur
        if cur and (cur.name != ISP["file"] or not ISP["orgs"]): _isp_load(cur)
    except Exception as ex:
        ISP["err"] = f"{type(ex).__name__}: {str(ex)[:150]}"
    finally:
        ISP["busy"] = False

def _isp_loop():
    time.sleep(5)
    while True:
        try:
            if isp_on(): isp_refresh()
        except Exception as ex: print("[isp]", type(ex).__name__, ex, flush=True)
        time.sleep(6 * 3600)

def start_background():
    """Фоновый поток модуля; запускает main.py, когда все модули загружены и связаны."""
    if not E("RDS_NO_BUILDER"): threading.Thread(target=_isp_loop, daemon=True).start()

def home_ip():
    """Внешний IP нашей сети (env HOME_IP или A-запись RDS_HOST, кеш 1 ч)."""
    if E("HOME_IP", ""): return E("HOME_IP", "")
    if time.time() - _HOME["at"] > 3600:
        _HOME["at"] = time.time()
        try:
            ip = socket.gethostbyname(RDS_HOST)
            if not is_private(ip): _HOME["ip"] = ip
        except OSError: pass
    return _HOME["ip"]

def ip_fields(req):
    """Поля IP для upsert по адресу запроса (heartbeat/sysinfo/register)."""
    ip = ip_ok((req.headers.get("cf-connecting-ip") if is_client_host(req) else "") or req.client.host)
    f = {"last_ip": ip}
    if not ip: return f
    if not is_private(ip): f["ext_ip"] = ip
    elif ip == HAIRPIN_IP:
        if home_ip(): f["ext_ip"] = home_ip()
    else: f["local_ip"] = ip            # ПК в одной сети с сервером без hairpin — видим его настоящий адрес
    return f

MAC_RX = re.compile(r"^([0-9a-f]{2})[:-]?([0-9a-f]{2})[:-]?([0-9a-f]{2})[:-]?([0-9a-f]{2})[:-]?([0-9a-f]{2})[:-]?([0-9a-f]{2})$", re.I)

