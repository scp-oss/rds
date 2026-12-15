#!/usr/bin/env python3
"""rds-backup-node — бэкап-нода RDS: сама забирает зашифрованные копии базы с панели.

Ставится где угодно (за NAT, без открытых портов): docker compose + BACKUP_TOKEN из панели
(☰ → Резервные копии → Шифрование и хранилища → Бэкап-ноды → Добавить).
BACKUP_TOKEN — base64url JSON {"v":1, "url": адрес панели (внешний или локальный), "id", "key"}.

Каждые NODE_INTERVAL_MIN минут: список копий на панели → скачать новые (*.sql.gz.age, проверка размера и SHA-256)
→ почистить старые (NODE_KEEP_DAYS, NODE_MAX_MB; самая свежая не удаляется никогда) → отчитаться панели.
Копии зашифрованы ключом age администратора: нода прочитать их не может. Только стандартная библиотека Python 3.
"""
import base64, hashlib, json, os, re, shutil, sys, time, urllib.error, urllib.request

VERSION = "1.0.15"
DATA = os.environ.get("NODE_DATA", "/data")
EVERY = max(1, int(os.environ.get("NODE_INTERVAL_MIN", "15") or 15)) * 60
KEEP_DAYS = int(os.environ.get("NODE_KEEP_DAYS", "90") or 90)
MAX_MB = int(os.environ.get("NODE_MAX_MB", "51200") or 51200)
NAME_RX = re.compile(r"^rds-\d{8}(-\d{4})?\.sql\.gz\.age$")


def log(*a): print(time.strftime("%Y-%m-%d %H:%M:%S"), *a, flush=True)


def token():
    t = (os.environ.get("BACKUP_TOKEN") or "").strip().strip("'\"")
    try:
        c = json.loads(base64.urlsafe_b64decode(t + "=" * (-len(t) % 4)))
        assert c.get("v") == 1 and re.match(r"^https?://", c["url"]) and int(c["id"]) > 0 and len(c["key"]) >= 20
        return c
    except Exception:
        log("BACKUP_TOKEN не задан или повреждён — скопируйте его из панели RDS"); sys.exit(1)


CFG = token()
URL = CFG["url"].rstrip("/"); AUTH = f"Bearer {int(CFG['id'])}.{CFG['key']}"


def call(path, body=None, timeout=60):
    h = {"Authorization": AUTH, "User-Agent": f"rds-backup-node/{VERSION}"}
    if body is not None: h["Content-Type"] = "application/json"
    rq = urllib.request.Request(URL + path, data=None if body is None else json.dumps(body).encode(), headers=h, method="POST" if body is not None else "GET")
    return urllib.request.urlopen(rq, timeout=timeout)


def local():
    out = []
    for n in os.listdir(DATA):
        if NAME_RX.match(n):
            st = os.stat(os.path.join(DATA, n)); out.append({"name": n, "size": st.st_size, "ts": int(st.st_mtime)})
    return sorted(out, key=lambda f: -f["ts"])


def cleanup():
    fs = local()
    if not fs: return
    newest = fs[0]["name"]; now = time.time()
    for f in fs[1:]:
        if now - f["ts"] > KEEP_DAYS * 86400: os.remove(os.path.join(DATA, f["name"])); log("удалена по сроку", f["name"])
    fs = local(); total = sum(f["size"] for f in fs)
    for f in reversed(fs):
        if total <= MAX_MB * 1048576 or f["name"] == newest: break
        os.remove(os.path.join(DATA, f["name"])); total -= f["size"]; log("удалена по размеру", f["name"])


def fetch(f):
    part = os.path.join(DATA, ".part-" + f["name"]); h = hashlib.sha256(); n = 0
    try:
        with call("/bnode/api/file/" + f["name"], timeout=600) as r, open(part, "wb") as o:
            while True:
                b = r.read(1 << 20)
                if not b: break
                o.write(b); h.update(b); n += len(b)
        if n != f["size"] or h.hexdigest() != f["sha256"]: raise IOError(f"{f['name']}: не сошлись размер или SHA-256")
        os.utime(part, (f["ts"], f["ts"])); os.replace(part, os.path.join(DATA, f["name"]))
        log("получена", f["name"], n, "байт")
    finally:
        if os.path.exists(part): os.remove(part)


def once():
    err = ""; got = 0
    try:
        remote = json.load(call("/bnode/api/list"))["files"]
        have = {f["name"] for f in local()}
        for f in sorted(remote, key=lambda x: x["ts"]):
            if NAME_RX.match(f["name"]) and f["name"] not in have: fetch(f); got += 1
        if not remote: err = "на панели нет зашифрованных копий (создайте ключ шифрования)"
    except urllib.error.HTTPError as e:
        err = {401: "панель не приняла токен", 403: "токен отозван или неверный"}.get(e.code, f"панель ответила HTTP {e.code}")
    except Exception as e:
        err = f"нет связи с панелью: {e}"[:300]
    try: cleanup()
    except OSError as e: err = err or f"чистка: {e}"
    fs = local(); du = shutil.disk_usage(DATA)
    st = {"ok": not err, "error": err, "count": len(fs), "total": sum(f["size"] for f in fs), "free": du.free,
          "newest": fs[0]["name"] if fs else "", "newest_ts": fs[0]["ts"] if fs else 0, "got": got, "version": VERSION}
    if err: log("ОШИБКА", err)
    try: call("/bnode/api/status", st, timeout=30).read()
    except Exception as e:
        if not err: log("отчёт панели не ушёл:", e)


def main():
    os.makedirs(DATA, exist_ok=True)
    log(f"rds-backup-node {VERSION}: панель {re.sub(r'^(https?://[^/]+).*', r'\1', URL)}, нода {CFG['id']}, каждые {EVERY // 60} мин, хранить {KEEP_DAYS} дн. / {MAX_MB} МБ")
    while True:
        once(); time.sleep(EVERY)


if __name__ == "__main__":
    main()
