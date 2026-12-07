"""RDS-панель: резервные копии, внешние хранилища rds-vault, шифрование копий."""
import base64
import json
import os
import re
from fastapi import HTTPException
from fastapi import Request
from fastapi.responses import PlainTextResponse
from pathlib import Path
from fastapi import APIRouter
from rds.config import ADMIN_HOST, CLIENT_URL, D
from rds.db import db
from rds.util import body_json, clip, now
from rds.security import _ip, admin_log, csrf, session_user, stepup
from rds.settings import setting
from rds.panel_auth import admin_only
from rds.client_page import client_only

router = APIRouter()


BACKUP_DIR = Path("/data/backup")
BACKUP_KEYS = {"backup_every_h": (24, 1, 168, "Как часто — от 1 до 168 часов"),
               "backup_keep_days": (14, 1, 3650, "Хранить — от 1 до 3650 дней"),
               "backup_max_mb": (2048, 50, 1000000, "Предел размера — от 50 МБ")}
BACKUP_DIR_DEF = "/opt/RDS/data/backup"
BACKUP_DIR_RX = re.compile(r"^(/mnt/|/media/|/srv/|/home/|/backup(/|$)|/opt/RDS/data/backup(/|$))[A-Za-z0-9._/-]*$")
def backup_dir_ok(d): return bool(BACKUP_DIR_RX.match(d)) and ".." not in d and "//" not in d and d not in ("/mnt/", "/media/", "/srv/", "/home/")
def backup_cfg():
    out = {"backup_dir": setting("backup_dir", "") or BACKUP_DIR_DEF}
    for k, (d, lo, hi, _) in BACKUP_KEYS.items():
        try: out[k] = max(lo, min(hi, int(setting(k, str(d)))))
        except ValueError: out[k] = d
    return out

# Как ноды Remnawave: панель — CA; хранилищу выпускается сертификат (VAULT_SECRET), серверу RDS — клиентский.
# Копии шифрует служба на хосте открытым ключом age (закрытый ключ отдаётся администратору один раз, на сервере не хранится).
VAULT_CA_DIR = D / "vault-ca"; VAULT_HOST_DIR = BACKUP_DIR / ".vault"
VAULT_CA_DIR = D / "vault-ca"; VAULT_HOST_DIR = BACKUP_DIR / ".vault"
with db() as c:
    c.execute("create table if not exists vaults(id bigserial primary key, name text, host text, port int, created_at bigint)")

def _bech32(hrp, data8):
    CH = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
    acc = bits = 0; d5 = []
    for b in data8:
        acc = (acc << 8) | b; bits += 8
        while bits >= 5: bits -= 5; d5.append((acc >> bits) & 31)
    if bits: d5.append((acc << (5 - bits)) & 31)
    def polymod(v):
        g = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3]; chk = 1
        for x in v:
            t = chk >> 25; chk = (chk & 0x1ffffff) << 5 ^ x
            for i in range(5): chk ^= g[i] if (t >> i) & 1 else 0
        return chk
    hx = [ord(x) >> 5 for x in hrp] + [0] + [ord(x) & 31 for x in hrp]
    pm = polymod(hx + d5 + [0] * 6) ^ 1
    return hrp + "1" + "".join(CH[x] for x in d5 + [(pm >> 5 * (5 - i)) & 31 for i in range(6)])

def age_keypair():
    from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
    from cryptography.hazmat.primitives import serialization as S
    k = X25519PrivateKey.generate()
    sk = k.private_bytes(S.Encoding.Raw, S.PrivateFormat.Raw, S.NoEncryption()); pk = k.public_key().public_bytes(S.Encoding.Raw, S.PublicFormat.Raw)
    return _bech32("age-secret-key-", sk).upper(), _bech32("age", pk)

def _vault_ca():
    """CA панели для хранилищ (создаётся при первом обращении) → (ключ, сертификат)."""
    from cryptography import x509
    from cryptography.x509.oid import NameOID
    from cryptography.hazmat.primitives import hashes, serialization as S
    from cryptography.hazmat.primitives.asymmetric import ec
    import datetime as dt
    VAULT_CA_DIR.mkdir(parents=True, exist_ok=True); os.chmod(VAULT_CA_DIR, 0o700)
    kf, cf = VAULT_CA_DIR / "ca.key", VAULT_CA_DIR / "ca.crt"
    if kf.exists() and cf.exists():
        return S.load_pem_private_key(kf.read_bytes(), None), x509.load_pem_x509_certificate(cf.read_bytes())
    key = ec.generate_private_key(ec.SECP256R1()); nm = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, f"RDS vault CA ({ADMIN_HOST})")])
    t = dt.datetime.now(dt.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(nm).issuer_name(nm).public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(t - dt.timedelta(days=1)).not_valid_after(t + dt.timedelta(days=3650))
            .add_extension(x509.BasicConstraints(ca=True, path_length=0), True)
            .add_extension(x509.KeyUsage(digital_signature=False, content_commitment=False, key_encipherment=False, data_encipherment=False, key_agreement=False,
                                         key_cert_sign=True, crl_sign=True, encipher_only=False, decipher_only=False), True)
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), False).sign(key, hashes.SHA256()))
    kf.write_bytes(key.private_bytes(S.Encoding.PEM, S.PrivateFormat.PKCS8, S.NoEncryption())); os.chmod(kf, 0o600)
    cf.write_bytes(cert.public_bytes(S.Encoding.PEM))
    return key, cert

def _vault_cert(cn, san=None, client=False):
    from cryptography import x509
    from cryptography.x509.oid import NameOID, ExtendedKeyUsageOID
    from cryptography.hazmat.primitives import hashes, serialization as S
    from cryptography.hazmat.primitives.asymmetric import ec
    import datetime as dt, ipaddress
    cak, cac = _vault_ca(); key = ec.generate_private_key(ec.SECP256R1()); t = dt.datetime.now(dt.timezone.utc)
    b = (x509.CertificateBuilder().subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])).issuer_name(cac.subject)
         .public_key(key.public_key()).serial_number(x509.random_serial_number()).not_valid_before(t - dt.timedelta(days=1)).not_valid_after(t + dt.timedelta(days=3650))
         .add_extension(x509.BasicConstraints(ca=False, path_length=None), True)
         .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH if client else ExtendedKeyUsageOID.SERVER_AUTH]), False)
         .add_extension(x509.KeyUsage(digital_signature=True, content_commitment=False, key_encipherment=False, data_encipherment=False, key_agreement=True,
                                      key_cert_sign=False, crl_sign=False, encipher_only=False, decipher_only=False), True)
         .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), False)
         .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(cak.public_key()), False))
    if san:
        try: b = b.add_extension(x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address(san))]), False)
        except ValueError: b = b.add_extension(x509.SubjectAlternativeName([x509.DNSName(san)]), False)
    cert = b.sign(cak, hashes.SHA256())
    return (cert.public_bytes(S.Encoding.PEM).decode(), key.private_bytes(S.Encoding.PEM, S.PrivateFormat.PKCS8, S.NoEncryption()).decode(),
            cac.public_bytes(S.Encoding.PEM).decode())

def _vault_host_sync():
    """Конфиг для службы на хосте: список хранилищ + клиентский сертификат сервера RDS."""
    VAULT_HOST_DIR.mkdir(parents=True, exist_ok=True); os.chmod(VAULT_HOST_DIR, 0o700)
    if not (VAULT_HOST_DIR / "client.crt").exists():
        crt, key, ca = _vault_cert(f"rds-uploader ({ADMIN_HOST})", client=True)
        (VAULT_HOST_DIR / "client.key").write_text(key); os.chmod(VAULT_HOST_DIR / "client.key", 0o600)
        (VAULT_HOST_DIR / "client.crt").write_text(crt); (VAULT_HOST_DIR / "ca.crt").write_text(ca)
    with db() as c: vs = [{"id": r["id"], "name": r["name"], "url": f"https://{r['host']}:{r['port']}"} for r in c.execute("select * from vaults order by id")]
    tmp = VAULT_HOST_DIR / ".vaults.tmp"; tmp.write_text(json.dumps(vs, ensure_ascii=False)); os.replace(tmp, VAULT_HOST_DIR / "vaults.json")

VHOST_RX = re.compile(r"^[A-Za-z0-9.-]{1,253}$")
@router.get("/admin/api/vaults")
def admin_vaults(req: Request):
    admin_only(req)
    try: st = json.loads((VAULT_HOST_DIR / "status.json").read_text())
    except (OSError, ValueError): st = {}
    with db() as c: vs = [{**dict(r), "status": st.get(str(r["id"]))} for r in c.execute("select * from vaults order by id")]
    rec = setting("backup_age_recipient", "")
    return {"vaults": vs, "age_recipient": rec, "encrypted": bool(rec)}

@router.post("/admin/api/vaults")
async def admin_vault_add(req: Request):
    """Добавить хранилище {name, host, port, dir?}: выпустить ему сертификат, вернуть команду установки (VAULT_SECRET показывается один раз)."""
    admin_only(req); csrf(req); stepup(req, "хранилище копий: добавление"); j = await body_json(req)
    name = clip(j.get("name"), 60).strip() or "хранилище"; host = str(j.get("host") or "").strip()
    try: port = int(j.get("port") or 8743)
    except ValueError: raise HTTPException(400, "Порт — число")
    if not VHOST_RX.match(host) or not 1 <= port <= 65535: raise HTTPException(400, "Адрес — IP или имя, порт 1–65535")
    vdir = str(j.get("dir") or "/opt/rds-vault/data").strip()
    if not re.match(r"^/[A-Za-z0-9._/-]+$", vdir) or ".." in vdir: raise HTTPException(400, "Каталог — абсолютный путь без пробелов")
    crt, key, ca = _vault_cert(f"rds-vault {name}", san=host)
    sec = base64.b64encode(json.dumps({"vaultCertPem": crt, "vaultKeyPem": key, "caCertPem": ca}).encode()).decode()
    with db() as c: c.execute("insert into vaults(name, host, port, created_at) values(?,?,?,?)", (name, host, port, now()))
    _vault_host_sync()
    cmd = f"curl -fsSL {CLIENT_URL}/vault/install.sh | sudo VAULT_SECRET='{sec}' VAULT_PORT={port} VAULT_DIR={vdir} sh"
    return {"ok": True, "install": cmd, "note": "Выполните команду на машине хранилища. VAULT_SECRET содержит закрытый ключ хранилища и больше не показывается."}

@router.delete("/admin/api/vaults/{vid}")
def admin_vault_delete(vid: int, req: Request):
    """Убрать хранилище из рассылки (копии в нём остаются, его сертификат больше не нужен)."""
    admin_only(req); csrf(req); stepup(req, "хранилище копий: удаление")
    with db() as c:
        if not c.execute("delete from vaults where id=?", (vid,)).rowcount: raise HTTPException(404)
    _vault_host_sync(); return {"ok": True}

@router.post("/admin/api/backup-key")
def admin_backup_key(req: Request):
    """Новый ключ шифрования копий: открытый — на сервер (им шифрует служба), закрытый — администратору, ОДИН раз."""
    admin_only(req); csrf(req); stepup(req, "ключ шифрования копий")
    sk, pk = age_keypair()
    with db() as c: c.execute("insert into settings(k, v) values('backup_age_recipient', ?) on conflict(k) do update set v=excluded.v", (pk,))
    BACKUP_DIR.mkdir(parents=True, exist_ok=True); tmp = BACKUP_DIR / ".age-recipient.tmp"; tmp.write_text(pk + "\n"); os.replace(tmp, BACKUP_DIR / ".age-recipient")
    return {"ok": True, "recipient": pk, "secret": sk}

VAULT_SRC = Path(__file__).resolve().parent.parent / "vault"
@router.get("/vault/{name}")
def vault_files(name: str, req: Request):
    """Установщик и код хранилища (без секретов) — для команды из панели."""
    client_only(req)
    if name not in ("install.sh", "vault.py"): raise HTTPException(404)
    t = (VAULT_SRC / name).read_text(encoding="utf-8").replace("__BASE__", CLIENT_URL)
    return PlainTextResponse(t, headers={"Cache-Control": "no-store"})

@router.get("/admin/api/backups")
def admin_backups(req: Request):
    admin_only(req)
    try: idx = json.loads((BACKUP_DIR / ".index.json").read_text())   # список пишет служба на хосте (каталог может быть вне контейнера)
    except (OSError, ValueError): idx = {"files": [{"name": f.name, "size": f.stat().st_size, "ts": int(f.stat().st_mtime)} for f in BACKUP_DIR.glob("rds-*.sql.gz")]}
    files = sorted(idx.get("files") or [], key=lambda x: -int(x.get("ts") or 0))
    try: st = json.loads((BACKUP_DIR / ".status").read_text())
    except (OSError, ValueError): st = None
    return {"files": files[:50], "count": len(files), "total": sum(int(f.get("size") or 0) for f in files), "status": st,
            "real_dir": idx.get("dir") or "", "warn": idx.get("warn") or "", "free": idx.get("free"),
            "pending": (BACKUP_DIR / ".request").exists(), **backup_cfg()}

@router.post("/admin/api/backups/now")
def admin_backup_now(req: Request):
    """Копия вне расписания: служба на хосте проверяет запрос каждые 15 минут."""
    admin_only(req); csrf(req)
    BACKUP_DIR.mkdir(parents=True, exist_ok=True); (BACKUP_DIR / ".request").write_text(str(now()))
    admin_log(session_user(req)["username"], _ip(req), "резервная копия: запрос вне расписания")
    return {"ok": True}

