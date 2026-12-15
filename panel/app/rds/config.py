"""RDS-панель: настройки из окружения и общие пути."""
import base64
import os
from pathlib import Path


"""RDS panel: админка RustDesk + страница установки + API для клиентов.

ADMIN_HOST  (rds.example.com)  — вход по логину, список устройств, пароли, сборки.
CLIENT_HOST (rd.example.com)  — скачать exe/dmg/deb, скрипты установки.
/api/*      (оба хоста)         — heartbeat/sysinfo от клиентов RustDesk и регистрация из установщиков.
Данные: PostgreSQL (PG_DSN) и Redis (REDIS_URL); файлы — /data/panel (cache — только последняя версия клиента, dist — собранные установщики).
"""

E = os.environ.get
ADMIN_HOST = E("ADMIN_HOST", "rds.example.com")
CLIENT_HOST = E("CLIENT_HOST", "rd.example.com")
RDS_HOST = E("RDS_HOST", "rds.example.com")          # ID/relay сервер для клиентов (стандартные порты)
API_URL = E("API_URL") or f"https://{ADMIN_HOST}"    # api-server в клиентах (другой адрес — если админка не на 443, напр. через CLIENT_HOST)
# 1.0.16: адрес панели для бэкап-нод — домен админки (не гостевой CLIENT_HOST); BNODE_URL в .env переопределяет
BNODE_URL = (E("BNODE_URL") or f"https://{ADMIN_HOST}").rstrip("/")
CLIENT_URL = (E("CLIENT_URL") or f"https://{CLIENT_HOST}").rstrip("/")   # с портом, если страница клиентов не на 443
ADMIN_USER = E("ADMIN_USER", "admin")
ADMIN_PASSWORD = E("ADMIN_PASSWORD", "")
def _secret():
    """Ключ подписи сессий: SECRET_KEY из окружения, иначе случайный, сохранённый в PANEL_DIR/.secret_key (600)."""
    s = E("SECRET_KEY")
    if s: return s.encode()
    f = Path(E("PANEL_DIR", "/data/panel")) / ".secret_key"
    try:
        k = f.read_bytes().strip()
        if len(k) >= 32: return k
    except OSError: pass
    f.parent.mkdir(parents=True, exist_ok=True)
    k = base64.urlsafe_b64encode(os.urandom(48)).rstrip(b"=")
    fd = os.open(f, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600); os.write(fd, k); os.close(fd)
    return k
SECRET = _secret()
REG_TOKEN = E("REG_TOKEN", "")
PROXY_URL = E("PROXY_URL", "")
KEY_FILE = Path(E("KEY_FILE", "/data/id_ed25519.pub"))
HBBS_DB = Path(E("HBBS_DB", "/data/db_v2.sqlite3"))
D = Path(E("PANEL_DIR", "/data/panel"))
CACHE, DIST = D / "cache", D / "dist"
TPL = Path(__file__).resolve().parent.parent / "templates"
ONLINE_SEC = 40   # RustDesk шлёт отметку каждые 15 с — «не в сети» после двух пропущенных с запасом
# Клиент 1.5.x, вошедший в аккаунт, требует от hbbs обмен ключами по TCP, которого нет в открытом hbbs →
# «Failed to secure tcp». Адрес «ID@сервер?key=…» идёт мимо этой проверки. Выключить (CLIENT_SPECIAL_IDS=0),
# когда hbbs научится обмену ключами.
SPECIAL_IDS = E("CLIENT_SPECIAL_IDS", "1") == "1"
CHECK_EVERY = 6 * 3600

D.mkdir(parents=True, exist_ok=True); os.chmod(D, 0o700)
D.mkdir(parents=True, exist_ok=True); os.chmod(D, 0o700)
CACHE.mkdir(exist_ok=True); DIST.mkdir(exist_ok=True)
CACHE.mkdir(exist_ok=True); DIST.mkdir(exist_ok=True)

