"""RDS-панель: сведения о железе и ПО: разбор отчёта агента, карточка «Железо»."""
from urllib.parse import urlparse
import json
import re
from fastapi import HTTPException
from fastapi import Request
from fastapi import APIRouter
from rds.config import API_URL, CLIENT_URL
from rds.db import db
from rds.util import body_json, clip, now
from rds.security import _ip, admin_log, csrf, session_user
from rds.panel_auth import admin_only, need_perm, perm_devices, perms
from rds.client_api import upsert
from rds.netinfo import ip_ok, is_private, isp_name, isp_on

router = APIRouter()


HW_TRACK = {"hw_cpu": "Процессор", "gpu": "Видеокарта", "hw_ram": "Память", "disk": "Системный диск", "nic": "Сеть",
            "mac": "MAC", "printers": "Принтеры", "scanners": "Сканеры", "antivirus": "Антивирус", "pc_users": "Пользователи", "activation": "Активация Windows", "office": "MS Office",
            "board": "Материнская плата", "gpu_mem": "Видеопамять", "bt": "Bluetooth", "parts": "Комплектующие"}
ACT_STATUS = {"0": "Не активирована", "1": "Активирована", "2": "Льготный период (не активирована)", "3": "Льготный период (изменилось железо)",
              "4": "Льготный период (неподлинная)", "5": "Уведомления: не активирована", "6": "Продлённый льготный период"}

def activation_text(j):
    st = str(j.get("act_status") or "").strip()
    if st not in ACT_STATUS: return ""
    ch = clip(j.get("act_channel"), 40).strip(); kms = clip(j.get("act_kms"), 120).strip()
    try: days = int(float(j.get("act_grace") or 0)) // 1440
    except (TypeError, ValueError): days = 0
    parts = [ACT_STATUS[st]] + ([ch] if ch else []) + ([f"сервер {kms}"] if kms else [])
    if days and (st != "1" or ch in ("KMS", "Evaluation")): parts.append(f"осталось {days} дн.")
    return " · ".join(parts)

OFFICE_STATUS = {"0": "Не активирован", "1": "Активирован", "2": "Льготный период (не активирован)", "3": "Льготный период (изменилось железо)",
                 "4": "Льготный период (неподлинный)", "5": "Уведомления: не активирован", "6": "Продлённый льготный период",
                 "sub": "Подписка Microsoft 365 (лицензия в аккаунте)", "vnext": "Активирован (лицензия в учётной записи Microsoft)"}

def office_text(j):
    """«Office LTSC Standard 2024 · Активирован · KMS · сервер kms.local»; '' — Office не установлен."""
    name = clip(j.get("office_name"), 160).strip(); st = str(j.get("office_status") or "").strip()
    if not name and st not in OFFICE_STATUS: return ""
    ch = clip(j.get("office_channel"), 40).strip(); kms = clip(j.get("office_kms"), 120).strip()
    parts = [name or "Microsoft Office", OFFICE_STATUS.get(st, "статус неизвестен")] + ([ch] if ch and st != "sub" else []) + ([f"сервер {kms}"] if kms and st != "vnext" else [])
    return " · ".join(parts)

KEY_RX = re.compile(r"[A-Z0-9]{5}(-[A-Z0-9]{5}){4}"); PART_RX = re.compile(r"[A-Z0-9]{5}"); PID_RX = re.compile(r"[A-Z0-9][A-Z0-9-]{4,40}")
KEY_RX = re.compile(r"[A-Z0-9]{5}(-[A-Z0-9]{5}){4}"); PART_RX = re.compile(r"[A-Z0-9]{5}"); PID_RX = re.compile(r"[A-Z0-9][A-Z0-9-]{4,40}")
KEY_RX = re.compile(r"[A-Z0-9]{5}(-[A-Z0-9]{5}){4}"); PART_RX = re.compile(r"[A-Z0-9]{5}"); PID_RX = re.compile(r"[A-Z0-9][A-Z0-9-]{4,40}")
def _keys(j):
    """Ключи и коды продукта Windows/Office от агента — только в правильном формате."""
    out = {}
    for k, rx in (("win_key", KEY_RX), ("win_bios", KEY_RX), ("win_part", PART_RX), ("win_pid", PID_RX),
                  ("off_key", KEY_RX), ("off_part", PART_RX), ("off_pid", PID_RX)):
        v = str(j.get(k) or "").strip().upper()
        out[k] = v if rx.fullmatch(v) else ""
    more = []   # другие лицензии Office на ПК (Project, Visio): имя, код продукта, последние 5 символов ключа, статус
    for line in str(j.get("off_more") or "").splitlines()[:6]:
        p = (line.split("|") + ["", "", "", ""])[:4]
        name = re.sub(r"[^\w ,.()+-]", "", p[0])[:120].strip(); pid = p[1].strip().upper(); part = p[2].strip().upper()
        if name: more.append({"name": name, "pid": pid if PID_RX.fullmatch(pid) else "", "part": part if PART_RX.fullmatch(part) else "",
                              "status": p[3].strip() if p[3].strip().isdigit() else ""})
    out["off_more"] = more
    return out

# Общедоступные ключи KMS-клиента Office (GVLK, публикует Microsoft): у KMS-версий полный ключ на ПК не хранится,
# но он один на редакцию — находим по последним 5 символам. Ключ из таблицы показываем, только если совпал хвост.
OFFICE_GVLK = (
    "XJ2XN-FW8RK-P4HMP-DKDBV-GCVGB", "V28N4-JG22K-W66P8-VTMGK-H6HGR", "FQQ23-N4YCY-73HQ3-FM9WC-76HF4",   # LTSC 2024: ProPlus, Std, Project Pro
    "PD3TT-NTHQQ-VC7CY-MFXK3-G87F8", "B7TN8-FJ8V3-7QYCP-HQPMV-YY89G", "JMMVY-XFNQC-KK4HK-9H7R3-WQQTV",   # Project Std, Visio Pro, Visio Std
    "FXYTK-NJJ8C-GB6DW-3DYQT-6F7TH", "KDX7X-BNVR8-TXXGX-4Q7Y8-78VT3", "FTNWT-C6WBT-8HMGF-K9PRX-QV9H8",   # LTSC 2021
    "J2JDC-NJCYY-9RGQ4-YXWMH-T3D4T", "KNH8D-FGHT4-T8RK3-CTDYJ-FFHBJ", "MJVNY-BYWPY-CWV6J-2RKRT-4M8QG",
    "NMMKJ-6RK4F-KMJVX-8D9MJ-6MWKP", "6NWWJ-YQWMR-QKGCB-6TMB3-9D9HK", "B4NPR-3FKK7-T2MBV-FRQ4W-PKD2B",   # 2019
    "C4F7P-NCP8C-6CQPT-MQHV9-JXD2M", "9BGNQ-K37YR-RQHF2-38RQ3-7VCBB", "7TQNQ-K3YQQ-3PFH7-CCPPM-X4VQ2",
    "XQNVK-8JYDB-WJ9W3-YJ8YR-WFG99", "JNRGM-WHDWX-FJJG3-K47QV-DRTFM", "YG9NW-3K39V-2T3HJ-93F3Q-G83KT",   # 2016
    "GNFHQ-F6YQM-KQDGJ-327XX-KQBVC", "PD3PC-RHNGV-FXJ29-8JK7D-RJRJK", "7WHWN-4T7MP-G96JF-G33KR-W8GF4")
def office_gvlk(part):
    part = str(part or "").strip().upper()
    return next((g for g in OFFICE_GVLK if part and g.endswith("-" + part)), "")

def dev_platform(os_):
    o = str(os_ or "").lower()
    return "windows" if "windows" in o else "mac" if (o.startswith("mac") or "macos" in o) else ("linux" if o else "")

def key_search_text(raw, full):
    try: k = json.loads(raw or "{}")
    except ValueError: k = {}
    out = [str(k.get(f) or "") for f in ("win_pid", "off_pid", "win_part", "off_part")]
    if full: out += [str(k.get(f) or "") for f in ("win_key", "win_bios", "off_key")]
    for line in str(k.get("off_more") or "").splitlines():   # другие лицензии Office: имя|код продукта|последние 5|статус
        p = line.split("|"); out += [p[1] if len(p) > 1 else "", p[2] if len(p) > 2 else ""]
    out = [v.strip() for v in out if v and v.strip()]
    return " ".join(out + [v.replace("-", "") for v in out if "-" in v])

def keys_view(raw, full):
    """Для карточки ПК: администратору — полностью, остальным — только последние 5 символов."""
    try: k = json.loads(raw or "{}")
    except ValueError: k = {}
    if not isinstance(k, dict): k = {}
    def key(v, part):
        v = str(v or ""); part = str(part or "") or v[-5:]
        if full and v: return v
        return ("•••••-•••••-•••••-•••••-" + part) if (v or part) else ""
    off = str(k.get("off_key") or ""); gv = "" if off else office_gvlk(k.get("off_part"))
    more = []
    for m in [m for m in (k.get("off_more") or []) if isinstance(m, dict)][:6]:
        g = office_gvlk(m.get("part")); more.append({**m, "key": key(g, m.get("part")), "gvlk": bool(g)})
    return {"win_key": key(k.get("win_key"), k.get("win_part")), "win_bios": key(k.get("win_bios"), ""),
            "win_pid": str(k.get("win_pid") or ""), "off_key": key(off or gv, k.get("off_part")), "off_gvlk": bool(gv),
            "off_pid": str(k.get("off_pid") or ""), "full": bool(full), "off_more": more}

REDIRECTED_RX = re.compile(r"\((перенаправлено|redirected)\b", re.I)

def _printers(v):
    """JSON-строка от сборщика → нормализованный JSON-список (или '' если пусто/мусор)."""
    try: lst = json.loads(v) if isinstance(v, str) else v
    except ValueError: return ""
    out = []
    for p in (lst if isinstance(lst, list) else [])[:50]:
        if not isinstance(p, dict) or not str(p.get("name", "")).strip(): continue
        if REDIRECTED_RX.search(str(p["name"])): continue   # принтер ПК, С КОТОРОГО подключались (RDP/удалённый сеанс)
        t = p.get("type") if p.get("type") in ("usb", "network", "other") else "other"
        ip = clip(p.get("ip"), 120).strip(); mac = mac_ok(p.get("mac"))
        dflt = p.get("default")
        st = p.get("state") if p.get("state") in ("ok", "offline_mode", "disconnected", "problem") else ""
        out.append({"name": clip(p["name"], 120).strip(), "type": t, "ip": ip, "mac": mac, "default": None if dflt is None else bool(dflt), "state": st})
    out.sort(key=lambda x: (not x["default"], x["name"].lower()))
    return json.dumps(out, ensure_ascii=False) if out else "[]"

_GPU_VENDOR = re.compile(r"^(Intel( Corporation)?|NVIDIA( Corporation)?|Advanced Micro Devices,? Inc\.?|AMD|ATI Technologies Inc\.?|Microsoft|VMware,? Inc\.?)\s+", re.I)
_NIC_NOISE = re.compile(r"\b(Gigabit Ethernet Controller|Ethernet Controller|Ethernet Connection|Network Connection|Ethernet Adapter|"
                        r"Network Adapter|Wireless Network Adapter|Wireless LAN Adapter|Family Controller|Controller|Adapter|\d+MHz)\b", re.I)
def short_nic(v):
    """«Killer E2400 Gigabit Ethernet Controller» → «Killer E2400»; «Intel(R) Ethernet Controller (3) I225-V» → «Intel I225-V»;
    «Realtek PCIe GbE Family Controller» → «Realtek PCIe GbE»."""
    g = re.sub(r"\((R|TM|C)\)|®|™", "", str(v or ""), flags=re.I)
    g = re.sub(r"\(\d+\)", " ", g)
    g = re.sub(r"\b(Corporation|Corp\.?|Inc\.?|Co\.,? Ltd\.?)\b", " ", g, flags=re.I)
    g = " ".join(_NIC_NOISE.sub(" ", g).split()).strip(" -·")
    return g or " ".join(str(v or "").split())

def short_nic_line(line):
    """«Кабель · 1 Гбит/с · <название>» — сокращаем только последнюю часть (название сетевой карты)."""
    parts = str(line or "").split(" · ")
    if len(parts) >= 2 and not re.search(r"Гбит|Мбит|Кабель|Wi-Fi$", parts[-1]): parts[-1] = short_nic(parts[-1])
    return " · ".join(parts)

_BOARD_VENDOR = [(r"Micro-Star|^MSI\b", "MSI"), (r"ASUSTeK|^ASUS", "ASUS"), (r"Gigabyte|GIGA-BYTE", "Gigabyte"), (r"ASRock", "ASRock"),
                 (r"^Dell", "Dell"), (r"Hewlett|^HP\b", "HP"), (r"^LENOVO", "Lenovo"), (r"^Acer", "Acer"), (r"Biostar", "Biostar"),
                 (r"Supermicro", "Supermicro"), (r"^Intel", "Intel"), (r"^Apple", "Apple"), (r"Microsoft", "Microsoft"), (r"^QEMU", "QEMU")]
_BOARD_JUNK = re.compile(r"^(To Be Filled By O\.E\.M\.|Default string|Not Applicable|None|N/A|System Product Name|Base Board Product Name|Type2 - Board Product Name\d*)$", re.I)
def short_board(vendor, name):
    """«Micro-Star International Co., Ltd.» + «MAG B760M MORTAR WIFI (MS-7D25)» → «MSI MAG B760M MORTAR WIFI (MS-7D25)»."""
    v = " ".join(str(vendor or "").split()); n = " ".join(str(name or "").split())
    if _BOARD_JUNK.match(v): v = ""
    if _BOARD_JUNK.match(n): n = ""
    for rx, short in _BOARD_VENDOR:
        if re.search(rx, v, re.I): v = short; break
    else: v = re.sub(r",?\s*(Co\.,?\s*Ltd\.?|Inc\.?|Corporation|Corp\.?|Ltd\.?|GmbH|Technology|COMPUTER)\b\.?", "", v, flags=re.I).strip(" ,")
    if v and n.lower().startswith(v.lower()): v = ""
    n = re.sub(r"(\S)\(", r"\1 (", n)   # «PRO Z690-A DDR4(MS-7D25)» → «… DDR4 (MS-7D25)»
    return " ".join(x for x in (v, n) if x)[:160]

def _ru_plural(n, one, few, many):
    n = abs(int(n)); return one if n % 10 == 1 and n % 100 != 11 else few if 2 <= n % 10 <= 4 and not 12 <= n % 100 <= 14 else many

# RustDesk сам присылает процессор как «<модель>, 2.9GHz, 2/2 cores» — хвост с частотой и ядрами убираем,
# чтобы та же модель из опроса железа и из RustDesk не выглядела как два разных процессора
_RD_CPU_TAIL = re.compile(r"(,\s*[\d.]+\s*[GM]Hz)?,\s*\d+\s*/\s*\d+\s*cores?\s*$", re.I)
def cpu_name(s):
    return _RD_CPU_TAIL.sub("", (s or "").strip()).strip()

def cpu_line(cpu, cores, threads):
    """«Intel(R) Core(TM) i5-7600K CPU @ 3.80GHz» + 4/4 → «… · 4 ядра / 4 потока»."""
    out = cpu or ""
    try: c = int(cores or 0); t = int(threads or 0)
    except ValueError: c = t = 0
    if c or t:
        bits = ([f"{c} {_ru_plural(c, 'ядро', 'ядра', 'ядер')}"] if c else []) + ([f"{t} {_ru_plural(t, 'поток', 'потока', 'потоков')}"] if t else [])
        out = (out + " · " if out else "") + " / ".join(bits)
    return out

def fmt_vram(b):
    try: b = float(b)
    except (TypeError, ValueError): return ""
    if b <= 0: return ""
    return f"{round(b / 2**30)} GB" if b >= 0.9 * 2**30 else f"{round(b / 2**20)} MB"

def gpu_with_mem(gpu, mem):
    """«Radeon RX 7700 XT» + «12GB» → «Radeon RX 7700 XT 12GB»; несколько карт — «; » в одном порядке."""
    g = [short_gpu(x) for x in str(gpu or "").split(";")]
    m = [re.sub(r"^(\d+)\s*(GB|MB)$", r"\1 \2", x.strip()) for x in str(mem or "").split(";")]   # старое «8GB» → «8 GB»
    if len(m) != len(g): return "; ".join(x for x in g if x)
    return "; ".join(f"{a} {b}" if a and b else a for a, b in zip(g, m) if a)

def short_gpu(v):
    """«Intel Corporation CoffeeLake-S GT2 [UHD Graphics 630]» → «UHD Graphics 630»; «Intel(R) UHD Graphics 630» → то же.
    Несколько видеокарт через «; »."""
    out = []
    for g in str(v or "").split(";"):
        g = g.strip()
        if not g: continue
        br = re.findall(r"\[([^\]]+)\]", g)
        if br and not (len(br) == 1 and br[0].upper() in ("AMD/ATI", "AMD")): g = br[-1]
        g = re.sub(r"\((R|TM|C)\)|®|™", "", g, flags=re.I)
        g = _GPU_VENDOR.sub("", " ".join(g.split())).strip()
        g = re.sub(r"\s+(Series|Graphics Adapter)$", "", g, flags=re.I)   # «Radeon RX 590 Series» → «Radeon RX 590»
        if g and g not in out: out.append(g)
    return "; ".join(out)

def _swlist(v):
    try: lst = json.loads(v) if isinstance(v, str) else v
    except ValueError: return "[]"
    dok = lambda d: d if re.match(r"^(19|20)\d\d-[01]\d-[0-3]\d$", d) else ""   # дата установки YYYY-MM-DD (1.0.13)
    out = [{"n": clip(a.get("n"), 160).strip(), "v": clip(a.get("v"), 60).strip(), "p": clip(a.get("p"), 120).strip(), "d": dok(clip(a.get("d"), 10).strip())}
           for a in (lst if isinstance(lst, list) else [])[:600] if isinstance(a, dict) and str(a.get("n", "")).strip()]
    out.sort(key=lambda x: x["n"].lower())
    return json.dumps(out, ensure_ascii=False)

def ver_tuple(v):
    return tuple(int(x) for x in re.findall(r"\d+", str(v or ""))[:4]) or (0,)

def _avlist(v):
    try: lst = json.loads(v) if isinstance(v, str) else v
    except ValueError: return ""
    out = [{"name": clip(a.get("name"), 120).strip(), "enabled": bool(a.get("enabled")),
            "uptodate": a.get("uptodate") if isinstance(a.get("uptodate"), bool) else None}
           for a in (lst if isinstance(lst, list) else [])[:20] if isinstance(a, dict) and str(a.get("name", "")).strip()]
    return json.dumps(out, ensure_ascii=False)

def hw_fields(j):
    """Железо, принтеры, пользователи и сеть от сборщика (установщик или hw.ps1/hw.sh). Поля RustDesk (cpu, memory) не трогаем."""
    f = {}
    t = lambda k, n=200: clip(j.get(k), n).strip()
    if t("cpu", 120): f["hw_cpu"] = " ".join(t("cpu", 120).split())
    if "gpu" in j: f["gpu"] = short_gpu(t("gpu", 300))
    if "gpu_mem" in j: f["gpu_mem"] = "; ".join(fmt_vram(x) for x in str(j.get("gpu_mem") or "").split(";")) if str(j.get("gpu_mem") or "").strip(" ;") else ""
    if "board_vendor" in j or "board_name" in j: f["board"] = short_board(t("board_vendor", 120), t("board_name", 120))
    if "board_serial" in j: f["board_serial"] = real_serial(t("board_serial", 80))
    if "os_id" in j: f["os_id"] = re.sub(r"[^A-Za-z0-9-]", "", t("os_id", 80)).lower()
    if "parts" in j:   # 1.0.33: реестр комплектующих (в devices не пишется — rds.parts)
        from rds.parts import normalize
        raw = j.get("parts")
        try: kinds = sorted({str(x.get("k")) for x in (json.loads(raw) if isinstance(raw, str) else raw or []) if isinstance(x, dict)})
        except (ValueError, TypeError, AttributeError): kinds = []
        f["parts"] = json.dumps({"items": normalize(raw), "kinds": kinds}, ensure_ascii=False)
    try:
        ram = int(float(j.get("ram") or 0))
        if ram > 0: f["hw_ram"] = f"{round(ram / 1024 ** 3)} ГБ" if ram >= 1024 ** 3 else f"{ram // 1024 ** 2} МБ"
    except (TypeError, ValueError): pass
    if t("disk", 300): f["disk"] = t("disk", 300).replace(" GB (", " ГБ (")
    nt = t("nic_type", 20)
    if nt or t("nic_mbps", 20):
        try: sp = int(float(j.get("nic_mbps") or 0))
        except (TypeError, ValueError): sp = 0
        if nt == "wifi": nic = "Wi-Fi"
        elif nt == "ethernet" or sp:
            spd = (f"{sp // 1000} Гбит/с" if sp % 1000 == 0 else f"{sp / 1000:.1f} Гбит/с") if sp >= 1000 else (f"{sp} Мбит/с" if sp else "")
            nic = "Кабель" + (" · " + spd if spd else "")
        else: nic = "Другое"
        f["nic"] = nic + (" · " + short_nic(t("nic_name", 120)) if t("nic_name", 120) else "")
    if "printers" in j: f["printers"] = _printers(j.get("printers"))
    if "scanners" in j: f["scanners"] = _printers(j.get("scanners"))
    if "antivirus" in j: f["antivirus"] = _avlist(j.get("antivirus"))
    if "software" in j: f["software"] = _swlist(j.get("software")); f["sw_at"] = str(now())
    if activation_text(j): f["activation"] = activation_text(j)
    if "office_name" in j: f["office"] = office_text(j)   # новый сборщик прислал поле: пусто = Office удалили/нет
    if "office_detail" in j: f["office_detail"] = t("office_detail", 400)
    if "win_part" in j: f["keys"] = json.dumps(_keys(j), ensure_ascii=False)   # новый сборщик: ключи и коды продукта
    for k in ("cpu_cores", "cpu_threads"):
        if k in j:
            try: f[k] = str(max(0, min(4096, int(str(j.get(k) or "0").strip() or 0)))) if str(j.get(k) or "").strip() else ""
            except ValueError: pass
    if "ram_type" in j: f["ram_type"] = re.sub(r"[^A-Za-z0-9/ -]", "", t("ram_type", 40))
    if "ram_mods" in j or "ram_slots" in j:   # планки ОЗУ (размеры в байтах через «;») и слоты на материнской плате
        mods = []
        for x in str(j.get("ram_mods") or "").split(";")[:64]:
            try: b = int(float(x))
            except ValueError: continue
            if b > 0: mods.append(f"{round(b / 1024 ** 3)} ГБ" if b >= 1024 ** 3 else f"{b // 1024 ** 2} МБ")
        f["ram_mods"] = " + ".join(mods); f["ram_used"] = str(len(mods)) if mods else ""
        try: sl = int(str(j.get("ram_slots") or "0").strip() or 0)
        except ValueError: sl = 0
        f["ram_slots"] = str(max(sl, len(mods))) if 0 < max(sl, len(mods)) <= 64 else ""
    if "bt_state" in j:
        st = str(j.get("bt_state") or ""); nm = re.sub(r"\((R|TM)\)|®|™", "", t("bt_name", 120)).strip()
        f["bt"] = {"ok": f"{nm or 'адаптер'} · включён", "disabled": f"{nm or 'адаптер'} · отключён", "error": f"{nm or 'адаптер'} · ошибка драйвера",
                   "none": "нет адаптера"}.get(st, "")
    if "users" in j: f["pc_users"] = t("users", 400)
    if "logged_user" in j: f["logged_user"] = t("logged_user", 120)
    lip, eip = ip_ok(j.get("local_ip")), ip_ok(j.get("ext_ip"))
    if lip and is_private(lip): f["local_ip"] = lip
    if eip and not is_private(eip): f["ext_ip"] = eip
    if mac_ok(j.get("mac")): f["mac"] = mac_ok(j.get("mac"))
    if any(k in f for k in ("hw_cpu", "hw_ram", "disk", "nic", "gpu")): f["hw_at"] = str(now())
    return f

LIST_FIELDS = ("printers", "scanners", "antivirus")
def _list_summary(field, text):
    """Список (JSON) → множество строк для сравнения и истории: без служебных полей (по умолчанию, MAC из ARP)."""
    try: lst = json.loads(text or "[]")
    except ValueError: return set()
    out = set()
    for a in lst if isinstance(lst, list) else []:
        if not isinstance(a, dict): continue
        if field == "antivirus": out.add(f"{a.get('name')}: {'вкл' if a.get('enabled') else 'выкл'}")
        else:
            conn = {"usb": "USB", "network": "сеть", "other": "другое"}.get(a.get("type"), "другое")
            out.add(f"{a.get('name')} ({conn}{', ' + a['ip'] if a.get('ip') else ''})")
    return out

def _merge_list(field, old_text, new_text):
    """MAC и «по умолчанию», которых нет в новом списке (ARP пуст / сбор от SYSTEM), берём из прежнего."""
    try: old = {a["name"]: a for a in json.loads(old_text or "[]")}; new = json.loads(new_text or "[]")
    except (ValueError, KeyError, TypeError): return new_text
    for a in new:
        o = old.get(a.get("name"))
        if a.get("default") is None: a["default"] = bool(o.get("default")) if o else False
        if o and not a.get("mac") and o.get("mac") and o.get("ip") == a.get("ip"): a["mac"] = o["mac"]
    new.sort(key=lambda x: (not x.get("default"), str(x.get("name", "")).lower()))
    return json.dumps(new, ensure_ascii=False)

FOREIGN_SHOW = ("board", "hw_cpu", "mac", "hw_ram", "gpu", "nic", "disk")

def looks_foreign(r, f):
    """Сразу сменились материнская плата и процессор или MAC — похоже, отчёт пришёл с другого компьютера
    (тот же ID RustDesk на чужом ПК, перенесённый диск, клон). Замену одной платы/диска это не задевает."""
    def ch(k): return bool(r[k]) and bool(f.get(k)) and str(f[k]) != str(r[k])
    if r["board_serial"] and f.get("board_serial") == r["board_serial"]: return False   # та же плата
    return ch("board") and (ch("hw_cpu") or ch("mac") or ch("board_serial"))

JUNK_SERIAL = re.compile(r"^(|0+|1234567890|none|n/?a|default string|to be filled by o\.?e\.?m\.?|system serial number|base board serial number|not (applicable|specified|available)|serial ?number|x+|\.+|-+)$", re.I)
def real_serial(v):
    """Серийник платы; заглушки производителей («Default string», «To be filled by O.E.M.») — как нет."""
    v = " ".join(str(v or "").split())
    return "" if JUNK_SERIAL.match(v) else v

def _sw_names(v):
    try: return {str(a.get("n", "")).lower() for a in json.loads(v or "[]") if isinstance(a, dict)}
    except (ValueError, AttributeError): return set()

def _win_key(v):
    try: k = json.loads(v or "{}"); return k.get("win_key") or k.get("win_part") or ""
    except (ValueError, AttributeError): return ""

def _parts_vote(i, f):
    try: items = json.loads(f.get("parts") or "{}").get("items") or []
    except (ValueError, AttributeError): items = []
    if not items: return 0, 0
    from rds.parts import vote
    return vote(i, items)

def same_pc(r, f):
    """Плата и процессор/MAC сменились разом. Тот же ли это ПК (та же ОС на новом железе) или другой компьютер?
    → ("swap" | "foreign" | "ask", пояснение). Главное — ID установки ОС; без него — диск, пользователи, ключ Windows, программы."""
    ro, fo = r["os_id"] or "", f.get("os_id") or ""
    ps, po = _parts_vote(r["id"], f)
    if ro and fo:
        if ro == fo: return "swap", "та же установка ОС"
        if ps and not po: return "ask", f"другая установка ОС и плата, но {ps} дет. (диски/память) этого ПК"   # переустановка + новая плата
        return "foreign", "другая установка ОС и другая плата" + (f"; {po} дет. числятся за другим ПК" if po else "")
    same, diff = [], []
    if ps and not po: same.append("диски/память этого ПК")
    if po and not ps: diff.append("детали другого ПК")
    def cmp(name, a, b):
        if a and b: (same if a == b else diff).append(name)
    cmp("системный диск", r["disk"] or "", f.get("disk") or "")
    cmp("пользователи", r["pc_users"] or "", f.get("pc_users") or "")
    cmp("ключ Windows", _win_key(r["keys"]), _win_key(f.get("keys")))
    a, b = _sw_names(r["software"]), _sw_names(f.get("software"))
    if len(a) >= 10 and len(b) >= 10: (same if len(a & b) / len(a | b) >= 0.5 else diff).append("программы")
    why = "совпали: " + (", ".join(same) or "ничего") + ("; отличаются: " + ", ".join(diff) if diff else "")
    if len(same) >= 2 and not diff: return "swap", why
    if not same and len(diff) >= 2: return "foreign", why
    return "ask", why

def apply_hw(i, f, guard=True):
    """Записать данные сборщика; изменения отслеживаемых полей (не первое заполнение) — в hw_history.
    1.0.32: отчёт «с другого ПК» не записывается, а откладывается в hw_pending до решения администратора."""
    if not f: return []
    changes = []
    with db() as c:
        r = c.execute("select * from devices where id=?", (i,)).fetchone()
        if r and guard and looks_foreign(r, f):
            v, why = same_pc(r, f)
            tgt = f"{i} · {r['hostname'] or ''} · {r['board'] or ''} → {f.get('board') or ''} · {why}"
            if v == "swap":   # та же ОС на новом железе — замена железа, записываем как обычно
                admin_log("агент", "-", "Замена железа (та же ОС) — принято автоматически", tgt)
            else:
                c.execute("update devices set hw_pending=?, hw_pending_at=?, hw_pending_why=? where id=?",
                          (json.dumps(f, ensure_ascii=False), now(), ("rejected:" if v == "foreign" else "") + why, i))
                print(f"[hw] {i}: данные как с другого ПК — {'отклонены' if v == 'foreign' else 'ждут решения'} ({why})", flush=True)
                admin_log("агент", "-", "Данные с другого ПК — отклонены автоматически" if v == "foreign" else "Данные как с другого ПК — ждут решения", tgt)
                return ["hw_rejected" if v == "foreign" else "hw_pending"]
        if r:
            keys = r.keys()
            for k in ("printers", "scanners"):
                if k in f and k in keys: f[k] = _merge_list(k, r[k], f[k])
            for k, label in HW_TRACK.items():
                if k in f and k in keys:
                    old = r[k] or ""
                    if k in LIST_FIELDS:
                        if not old: continue
                        a, b = _list_summary(k, old), _list_summary(k, f[k])
                        if a != b:
                            gone, came = sorted(a - b), sorted(b - a)
                            changes.append((k, "; ".join(gone) or "—", "; ".join(came) or "—"))
                    elif old and f[k] != old: changes.append((k, old, f[k]))
            for k, old, new in changes:
                c.execute("insert into hw_history(id, ts, field, old, new) values(?,?,?,?,?)", (i, now(), k, old, new))
    pj = f.pop("parts", None)
    if "software" in f:
        try: f["sw_count"] = len(json.loads(f["software"] or "[]"))
        except (ValueError, TypeError): f["sw_count"] = 0
    upsert(i, **f)
    if pj:
        try:
            d = json.loads(pj); from rds.parts import sync
            pe = sync(i, d.get("items") or [], d.get("kinds") or [])
            if "moved" in pe: changes.append(("parts", "", ""))
        except Exception as e: print(f"[parts] {i}: {e}", flush=True)
    if changes: print(f"[hw] {i}: изменилось {[k for k, _, _ in changes]}", flush=True)
    return [k for k, _, _ in changes]

def added_info(r):
    """1.0.13: когда и кем ПК добавлен в панель: пригласивший по личному коду, иначе владелец (установщик со входом пользователя панели)."""
    by, how = (r["invited_by"] or "", "по приглашению") if r["invited_by"] else (r["owner"] or "", "своим установщиком") if r["owner"] else ("", "")
    if not by: how = "по общей ссылке группы " + r["invited_via"][1:] if (r["invited_via"] or "").startswith("#") else ("установщиком RustDesk" if r["source"] == "installer" else "")
    with db() as c: n = c.execute("select display_name from users where username=?", (by,)).fetchone() if by else None
    return {"added_at": int(r["first_seen"] or r["installed_at"] or 0), "added_by": by, "added_name": (n[0] if n else "") or "", "added_how": how}

def _pending_view(r):
    try: p = json.loads(r["hw_pending"] or "{}")
    except ValueError: p = {}
    return [{"field": HW_TRACK.get(k, k), "old": r[k] or "", "new": str(p.get(k) or "")} for k in FOREIGN_SHOW if k in p and str(p.get(k) or "") != str(r[k] or "")]

@router.post("/admin/api/devices/{i}/hw_pending")
async def hw_pending_decide(i: str, req: Request):
    """Решение по отложенному отчёту: accept — это тот же ПК (замена железа), записать; иначе — чужой ПК, отбросить."""
    admin_only(req); csrf(req); j = await body_json(req); u = session_user(req) or {}
    with db() as c:
        r = c.execute("select hostname, hw_pending from devices where id=?", (i,)).fetchone()
        if not r: raise HTTPException(404)
        if not r["hw_pending"]: return {"ok": True, "changed": []}
        try: f = json.loads(r["hw_pending"])
        except ValueError: f = {}
        c.execute("update devices set hw_pending='', hw_pending_at=0, hw_pending_why='' where id=?", (i,))
    acc = bool(j.get("accept"))
    ch = apply_hw(i, f, guard=False) if acc and f else []
    admin_log(u["username"] if u else "admin", _ip(req), "Данные железа: " + ("приняты (замена железа)" if acc else "отклонены (чужой ПК)"), f"{i} · {r['hostname'] or ''}")
    return {"ok": True, "accepted": acc, "changed": ch}

@router.get("/admin/api/devices/{i}/hw")
def device_hw(i: str, req: Request):
    """Окно «Hardware»: железо, сеть, принтеры, пользователи и история изменений."""
    u = need_perm(req, "hw", i)
    with db() as c:
        r = c.execute("select * from devices where id=?", (i,)).fetchone()
        if not r: raise HTTPException(404)
        hist = [{"ts": h["ts"], "field": HW_TRACK.get(h["field"], h["field"]),
                 "old": short_nic_line(h["old"]) if h["field"] == "nic" else h["old"], "new": short_nic_line(h["new"]) if h["field"] == "nic" else h["new"]}
                for h in c.execute("select * from hw_history where id=? order by ts desc limit 50", (i,))]
    d = dict(r)
    try: pr = json.loads(d.get("printers") or "[]")
    except ValueError: pr = []
    try: sc = json.loads(d.get("scanners") or "[]")
    except ValueError: sc = []
    try: av = json.loads(d.get("antivirus") or "[]")
    except ValueError: av = []
    lip = d.get("last_ip") or ""
    return {"id": i, "isp": isp_name(d.get("ext_ip") or ("" if is_private(lip) else lip)) if isp_on() else "",
            "hostname": d.get("hostname") or "", "os": d.get("os") or "",
            "cpu": cpu_line(cpu_name(d.get("hw_cpu") or d.get("cpu")), d.get("cpu_cores"), d.get("cpu_threads")), "gpu": gpu_with_mem(d.get("gpu") or "", d.get("gpu_mem") or ""), "board": d.get("board") or "", "ram_slots": d.get("ram_slots") or "", "ram_used": d.get("ram_used") or "", "ram_mods": d.get("ram_mods") or "", "ram": (d.get("hw_ram") or d.get("memory") or "") + (f" ({d['ram_type']})" if d.get("ram_type") and (d.get("hw_ram") or d.get("memory")) else ""),
            "disk": d.get("disk") or "", "nic": short_nic_line(d.get("nic") or ""), "mac": d.get("mac") or "", "local_ip": d.get("local_ip") or "",
            "ext_ip": d.get("ext_ip") or "", "users": d.get("pc_users") or "", "logged_user": d.get("logged_user") or "",
            "printers": pr, "scanners": sc, "antivirus": av, "activation": d.get("activation") or "", "bt": d.get("bt") or "", "office": d.get("office") or "", "office_detail": d.get("office_detail") or "", "keys": keys_view(d.get("keys"), u["is_admin"] or i in (perm_devices(u, "keys") or ()) or u["is_admin"] or perms(u).get("keys")), "hw_at": int(d.get("hw_at") or 0) or None, "history": hist,
            "from_rustdesk": not d.get("hw_cpu"),
            "agent_bound": bool(r["agent_key_sha"]), "agent_bind_open": int(r["agent_bind_until"] or 0) > now(), "agent_revoked": bool(r["agent_revoked"]),
            "invited_by": r["invited_by"] or "", "invited_via": r["invited_via"] or "", "invited_at": int(r["invited_at"] or 0),
            "hw_pending": _pending_view(r), "hw_pending_at": int(r["hw_pending_at"] or 0) if r["hw_pending"] else 0,
            "hw_pending_why": (r["hw_pending_why"] or "").removeprefix("rejected:"), "hw_rejected": (r["hw_pending_why"] or "").startswith("rejected:"),
            "cmd": r["cmd"] or "", "removed_at": int(r["removed_at"] or 0), "pending": int(r["pending"] or 0),
            "agent_host": r["agent_host"] or "", "rd_host": r["rd_host"] or "", "api_host": urlparse(API_URL).netloc.lower(),
            **added_info(r),
            "cmd_win": f"iex ((New-Object Net.WebClient).DownloadString('{CLIENT_URL}/hw.ps1'))",
            "cmd_unix": f"curl -fsSL {CLIENT_URL}/hw.sh | sudo sh"}


def _link():
    """Имена из модулей, которые загружаются позже этого (нужны только при вызове функций).
    Вызывается из main.py, когда загружены все модули: так нет круговых импортов."""
    global mac_ok
    from rds.devices import mac_ok
