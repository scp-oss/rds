"""RDS-панель: отчёты по железу."""
import json
import time
from fastapi import Request
from fastapi import APIRouter
from rds.panel_auth import need_perm
from rds.groups import dev_groups, visible_devices
from rds.hardware import cpu_name

router = APIRouter()


# (ключ, заголовок, комплектующее ли — по ним собирают «партии» одинаковых ПК)
REPORT_FIELDS = [
    ("hostname", "Компьютер", 0), ("id", "ID RustDesk", 0), ("person", "Пользователь ПК", 0), ("location", "Локация", 0),
    ("phone", "Телефон", 0), ("groups", "Группы", 0), ("os", "ОС", 0),
    ("cpu", "Процессор", 1), ("cpu_cores", "Ядра", 1), ("cpu_threads", "Потоки", 1), ("ram", "Оперативная память", 1),
    ("ram_type", "Тип памяти", 1), ("ram_used", "Планок ОЗУ", 1), ("ram_slots", "Слотов ОЗУ", 1), ("ram_mods", "Планки ОЗУ", 1),
    ("board", "Материнская плата", 1), ("gpu", "Видеокарта", 1), ("gpu_mem", "Видеопамять", 1),
    ("disk", "Диски", 1), ("nic", "Сеть", 1), ("bt", "Bluetooth", 1), ("printers", "Принтеры", 0), ("scanners", "Сканеры", 0),
    ("antivirus", "Антивирус", 0), ("activation", "Активация Windows", 0), ("office", "Office", 0),
    ("mac", "MAC", 0), ("local_ip", "Локальный IP", 0), ("ext_ip", "Внешний IP", 0), ("logged_user", "Вошедший пользователь", 0),
    ("version", "RustDesk", 0), ("hw_at", "Железо обновлено", 0), ("last_seen", "Последний раз в сети", 0),
]

def _names(text):
    try: lst = json.loads(text or "[]")
    except ValueError: return ""
    return "; ".join(sorted({str(a.get("name") or "").strip() for a in lst if isinstance(a, dict) and a.get("name")}, key=str.lower))

def _day(t):
    try: return time.strftime("%Y-%m-%d %H:%M", time.localtime(int(t))) if int(t or 0) else ""
    except (TypeError, ValueError): return ""

@router.get("/admin/api/reports")
def reports(req: Request):
    """Данные для вкладки «Отчёты»: выбранные столбцы, фильтры и группировка — в браузере."""
    u = need_perm(req, "reports")
    dg = dev_groups(); rows = []
    for r in visible_devices(u):
        r = dict(r)
        if r.get("source") == "hbbs": continue   # старые клиенты без установщика — железа нет
        v = {
            "hostname": r.get("hostname") or "", "id": r["id"], "person": r.get("person_ad") or r.get("person") or "",
            "location": r.get("location") or "", "phone": r.get("phone") or "", "groups": ", ".join(dg.get(r["id"], [])),
            "os": r.get("os") or "", "cpu": cpu_name(r.get("hw_cpu") or r.get("cpu")), "cpu_cores": r.get("cpu_cores") or "",
            "cpu_threads": r.get("cpu_threads") or "", "ram": r.get("hw_ram") or r.get("memory") or "", "ram_type": r.get("ram_type") or "",
            "ram_used": r.get("ram_used") or "", "ram_slots": r.get("ram_slots") or "", "ram_mods": r.get("ram_mods") or "",
            "board": r.get("board") or "", "gpu": r.get("gpu") or "", "gpu_mem": r.get("gpu_mem") or "", "disk": r.get("disk") or "",
            "nic": r.get("nic") or "", "bt": r.get("bt") or "", "printers": _names(r.get("printers")), "scanners": _names(r.get("scanners")),
            "antivirus": _names(r.get("antivirus")), "activation": r.get("activation") or "", "office": r.get("office") or "",
            "mac": r.get("mac") or "", "local_ip": r.get("local_ip") or "", "ext_ip": r.get("ext_ip") or "",
            "logged_user": r.get("logged_user") or "", "version": r.get("version") or "",
            "hw_at": _day(r.get("hw_at")), "last_seen": _day(r.get("last_seen")),
        }
        rows.append(v)
    rows.sort(key=lambda x: (x["hostname"] or x["id"]).lower())
    return {"fields": [{"k": k, "t": t, "hw": bool(h)} for k, t, h in REPORT_FIELDS], "rows": rows}

