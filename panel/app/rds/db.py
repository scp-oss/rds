"""RDS-панель: PostgreSQL: пул соединений, схема, миграции."""
import functools
import re
from psycopg_pool import ConnectionPool
from rds.config import E


# PostgreSQL (PG_DSN) — единственная база панели (с 2026-11-17; SQLite убран). Своя SQLite у hbbs (HBBS_DB) — только чтение.
# Запросы в коде написаны в диалекте SQLite («?», «insert or ignore»); для PostgreSQL их переводит _pg().
PG_DSN = E("PG_DSN", "")

class Row(tuple):
    """Строка результата: r[0] и r["колонка"], dict(r) — как sqlite3.Row."""
    def __new__(cls, values, idx):
        r = tuple.__new__(cls, values); r._i = idx; return r
    def __getitem__(self, k): return tuple.__getitem__(self, self._i[k] if isinstance(k, str) else k)
    def keys(self): return list(self._i)

if not PG_DSN: raise SystemExit("PG_DSN не задан: панели нужна база PostgreSQL (см. docker-compose.yml, rds-postgres)")

def _row_factory(cur):
    idx = {d.name: n for n, d in enumerate(cur.description or [])}
    return lambda values: Row(values, idx)

POOL = ConnectionPool(PG_DSN, min_size=1, max_size=12, timeout=20, kwargs={"row_factory": _row_factory}, open=True)
_INS_IGNORE = re.compile(r"\binsert\s+or\s+ignore\s+into\b", re.I)

@functools.lru_cache(maxsize=1024)
def _pg(q):
    ign = bool(_INS_IGNORE.search(q)); q = _INS_IGNORE.sub("insert into", q)
    q = q.replace("%", "%%").replace("?", "%s")
    return q + (" on conflict do nothing" if ign else "")

class _PgConn:
    """with db() as c: c.execute(...) — одна транзакция, commit при выходе, rollback при ошибке."""
    def __init__(self): self._cm = POOL.connection()
    def __enter__(self): self.c = self._cm.__enter__(); return self
    def __exit__(self, *a): return self._cm.__exit__(*a)
    def execute(self, q, p=()): return self.c.execute(_pg(q), tuple(p))

def db(): return _PgConn()

# 1.0.33: схему создаёт/обновляет только основная панель; агентский шлюз (RDS_ROLE=agent, несколько процессов)
# стартует после неё и DDL не выполняет — параллельные create/alter в нескольких процессах конфликтуют.
def _migrate():
    with db() as c:
        c.execute("""create table if not exists devices(
            id text primary key, uuid text, hostname text, username text, os text, version text,
            cpu text, memory text, master int, password text, note text default '',
            installed_at bigint, sysinfo_at bigint, last_seen bigint, last_ip text, source text,
            group_name text default '', owner text default '', local_ip text default '', ext_ip text default '', mac text default '', want_master int)""")
        c.execute("alter table devices add column if not exists want_master int")
        for col in ("disk", "nic", "hw_at", "hw_cpu", "hw_ram", "gpu", "printers", "pc_users", "logged_user", "scanners", "activation", "office", "office_detail", "board", "gpu_mem", "cpu_cores", "cpu_threads", "ram_type", "ram_mods", "ram_slots", "ram_used", "bt", "antivirus", "software", "sw_at", "cmd", "cmd_at", "cmd_result", "agent_at", "keys"): c.execute(f"alter table devices add column if not exists {col} text default ''")
        c.execute("create table if not exists hw_history(id text, ts bigint, field text, old text, new text)")
        c.execute("create index if not exists hw_history_id on hw_history(id, ts)")
        # 1.0.33: число программ хранится отдельно — список устройств не читает software (~40 КБ JSON на ПК)
        c.execute("alter table devices add column if not exists sw_count int")
        c.execute("update devices set sw_count=json_array_length(software::json) where sw_count is null and software like '[%'")
        # 1.0.33: поиск ПК по ключу агента (rebind_by_key) — на каждом опросе; без индекса — полный проход по devices
        c.execute("create index if not exists devices_akey on devices(agent_key_sha) where coalesce(agent_key_sha,'')<>''")
        c.execute("""create table if not exists users(
            username text primary key, display_name text default '', pw_hash text, is_admin int default 0,
            group_name text default '', note text default '', created_at bigint, last_login bigint, source text default 'local')""")
        # второй фактор (TOTP) и версия сессий: смена версии мгновенно завершает все сессии пользователя
        c.execute("alter table users add column if not exists totp_secret text default ''")
        c.execute("alter table users add column if not exists totp_on int default 0")
        for col, t in (("avatar", "text default ''"), ("avatar_type", "text default ''"), ("avatar_src", "text default ''"), ("avatar_at", "bigint default 0")):
            c.execute(f"alter table users add column if not exists {col} {t}")   # 1.0.17: аватарка (base64), own|ad
        # вход через домен (Kerberos/SPNEGO) + ПИН: ПИН — хеш scrypt; браузер запоминается токеном (в базе только sha256)
        c.execute("alter table users add column if not exists pin_hash text default ''")
        c.execute("alter table users add column if not exists pin_fails int default 0")
        c.execute("alter table users add column if not exists pin_set_at bigint default 0")
        c.execute("create table if not exists pin_devices(token_sha text primary key, username text, created_at bigint, last_used bigint, ip text default '', ua text default '')")
        c.execute("alter table users add column if not exists totp_last bigint default 0")
        c.execute("alter table users add column if not exists sess_ver int default 0")
        c.execute("alter table users add column if not exists elev_until bigint default 0")
        c.execute("alter table users add column if not exists totp_drift int default 0")
        # шаблоны прав (роли): пользователю, группе панели и группе AD; права = объединение всех его ролей
        c.execute("create table if not exists roles(name text primary key, title text, perms text default '[]', builtin int default 0, created_at bigint)")
        c.execute("alter table users add column if not exists role text default ''")
        c.execute("alter table users add column if not exists ad_roles text default '[]'")       # роли из сопоставления групп AD (пересчёт при входе)
        c.execute("alter table users add column if not exists ad_manual int default 0")          # доменный пользователь, одобренный вручную
        c.execute("update users set note='' where source='ad' and note in ('из Active Directory', 'из Active Directory (одобрен)')")   # 1.0.5: вместо заметки — значок AD
        c.execute("alter table users add column if not exists manual_groups text default '[]'")  # его группы, заданные администратором
        c.execute("create table if not exists ad_maps(id bigserial primary key, ad_group text, panel_groups text default '[]', role text default '', created_at bigint)")
        c.execute("create table if not exists ad_pending(username text primary key, display_name text, ad_groups text default '[]', ip text, ts bigint, attempts int default 1)")       # смещение часов телефона, шагов по 30 с
        c.execute("alter table users add column if not exists totp_resync text default ''")    # «смещение:шаг» первого кода пары при большом расхождении
        c.execute("create table if not exists admin_log(id bigserial primary key, ts bigint, username text, ip text, action text, target text, ok int default 1)")
        c.execute("create table if not exists tokens(token_sha text primary key, username text, created_at bigint, last_used bigint, client_id text, client_uuid text)")
        # API-токены панели (☰ → API-токены): в базе только sha256, токен показывается один раз
        c.execute("""create table if not exists api_tokens(id bigserial primary key, token_sha text unique, prefix text, note text default '',
            username text, scope text default 'read', created_at bigint, expires_at bigint default 0, last_used bigint default 0,
            last_ip text default '', created_by text default '')""")
        c.execute("alter table api_tokens add column if not exists no2fa int default 0")   # 1.0.34.2: работа с ПК по токену без кода 2FA
        c.execute("create table if not exists ab(username text primary key, data text, updated_at bigint, auto text default '[]')")
        c.execute("create table if not exists favs(username text, id text, primary key(username, id))")
        c.execute("create table if not exists groups(name text primary key, note text default '', created_at bigint)")
        c.execute("alter table groups add column if not exists role text default ''")
        c.execute("alter table groups add column if not exists invite text default ''")   # код приглашения (вводят на rd01)
        c.execute("update groups set invite='' where coalesce(invite,'')<>'' and invite !~ '^[0-9]+$'")   # были буквенные — теперь только цифры
        c.execute("create table if not exists user_groups(username text, group_name text, primary key(username, group_name))")
        c.execute("create table if not exists audit(ts bigint, kind text, id text, peer_id text, peer_name text, ip text, action text, raw text)")
        c.execute("create table if not exists settings(k text primary key, v text)")
        c.execute("create table if not exists sso_handoff(sha text primary key, username text, exp bigint, ip text)")   # 1.0.17: вход со страницы клиентов
        # права обычных пользователей панели (админу всё разрешено); правило можно дать пользователю или группе
        for t in ("users", "groups"):
            for col in ("can_connect", "can_password"): c.execute(f"alter table {t} add column if not exists {col} int default 0")
        c.execute("alter table devices add column if not exists inst_user text default ''")   # кто запустил установщик RustDesk
        # ключ агента (2026-11-24): у каждого ПК свой; в базе только sha256, общий REG_TOKEN — лишь до привязки
        for col in ("agent_key_sha", "agent_key_at", "agent_bind_until"): c.execute(f"alter table devices add column if not exists {col} text default ''")
        # компьютер может быть в нескольких группах; devices.group_name остаётся «первой группой» (для RustDesk API)
        c.execute("create table if not exists device_groups(id text, group_name text, primary key(id, group_name))")
        # установка по ссылке rd01/#группа: кто и в какую группу скачивал установщик (для .deb/.pkg, куда группу не вписать)
        c.execute("create table if not exists dl_groups(ip text primary key, group_name text, ts bigint)")
        c.execute("insert into device_groups(id, group_name) select id, group_name from devices where coalesce(group_name,'')<>'' on conflict do nothing")
        # имя и фамилия пользователя ПК: person — вписано вручную (ПК не в домене), person_ad — displayName из AD/FreeIPA
        for col in ("person", "person_ad"): c.execute(f"alter table devices add column if not exists {col} text default ''")
        # 1.0.7: локация и телефон ПК — значение из справочника (dicts) или новое (сразу попадает в справочник)
        for col in ("location", "phone"): c.execute(f"alter table devices add column if not exists {col} text default ''")
        c.execute("create table if not exists dicts(kind text, value text, primary key(kind, value))")
        # когда запись ПК появилась в панели: свежую (ещё не привязанную) запись установщик может зарегистрировать и в строгом режиме
        c.execute("alter table devices add column if not exists first_seen bigint")
        # каталог программ и задания установки/удаления (агент забирает раз в минуту через /api/rds/poll)
        c.execute("""create table if not exists sw_packages(id bigserial primary key, name text, platform text, kind text,
            source text default '', file text default '', file_name text default '', file_size bigint default 0, sha256 text default '',
            install_args text default '', uninstall_kind text default '', uninstall_args text default '', detect_name text default '',
            config text default '', note text default '', created_at bigint, updated_at bigint)""")
        c.execute("""create table if not exists sw_jobs(id bigserial primary key, device_id text, package_id bigint, pkg_name text,
            action text, status text, msg text default '', secret text, spec text, created_by text,
            created_at bigint, started_at bigint, finished_at bigint)""")
        c.execute("create index if not exists sw_jobs_dev on sw_jobs(device_id, status)")
        c.execute("alter table sw_jobs add column if not exists tmo int")
        c.execute("alter table sw_jobs add column if not exists sw_before text")
        c.execute("alter table sw_jobs add column if not exists log text")      # вывод задания с ПК (хранится недолго, см. JOB_LOG_DAYS)
        c.execute("alter table sw_jobs add column if not exists log_at bigint")
        c.execute("alter table sw_jobs add column if not exists progress text")   # этап|процент|осталось с|начало этапа|текст — от агента во время выполнения
        c.execute("alter table sw_jobs add column if not exists progress_at bigint")   # список ПО до установки — чтобы узнать имя программы
        c.execute("alter table sw_packages add column if not exists post_script text default ''")
        c.execute("create index if not exists audit_ts on audit(ts)")
        c.execute("create index if not exists tokens_user on tokens(username)")
        # 1.0.13: личные права пользователя (в дополнение к шаблонам)
        c.execute("alter table users add column if not exists perms text default '[]'")
        # 1.0.13: личные коды приглашений — у каждого пользователя свой код на каждую группу; по нему видно, кто пригласил ПК
        c.execute("create table if not exists invites(code text primary key, group_name text, username text, created_at bigint)")
        c.execute("create index if not exists invites_gu on invites(group_name, username)")
        # 1.0.17: одноразовые приглашения. Прежние личные коды остаются многоразовыми (multi=1), новые — одноразовые по умолчанию
        c.execute("alter table invites add column if not exists multi int default 1")
        c.execute("alter table invites alter column multi set default 0")
        for col in ("note", "used_by"): c.execute(f"alter table invites add column if not exists {col} text default ''")
        for col in ("used_at", "uses", "revoked"): c.execute(f"alter table invites add column if not exists {col} bigint default 0")
        for col in ("invited_by", "invited_via"): c.execute(f"alter table devices add column if not exists {col} text default ''")
        c.execute("alter table devices add column if not exists invited_at bigint default 0")
        c.execute("alter table devices add column if not exists removed_at bigint default 0")
        c.execute("alter table devices add column if not exists pending int default 0")       # 1.0.18: карантин — новый ПК ждёт принятия администратором
        c.execute("alter table devices add column if not exists pending_at bigint default 0")
        c.execute("alter table invites add column if not exists exp bigint default 0")         # 1.0.18: срок действия расшаренного приглашения (0 — бессрочно)
        c.execute("alter table invites add column if not exists max_uses int default 0")      # … и лимит установок (0 — без лимита)
        c.execute("alter table devices add column if not exists rd_host text default ''")      # 1.0.17: на какой адрес (с портом) ходит клиент RustDesk
        c.execute("alter table devices add column if not exists agent_host text default ''")   # … и агент — видно, кто ещё на старом адресе   # 1.0.17: клиент удалён с ПК командой из панели
        # 1.0.13: «Отозвать привязку» — агент ПК отклоняется (и своим старым ключом, и общим токеном), пока администратор не разрешит привязку
        c.execute("alter table devices add column if not exists agent_revoked int default 0")
        # 1.0.32: отчёт о железе «как с другого ПК» (сменились плата и процессор/MAC) ждёт решения администратора
        c.execute("alter table devices add column if not exists hw_pending text default ''")
        c.execute("alter table devices add column if not exists hw_pending_at bigint default 0")
        c.execute("alter table devices add column if not exists hw_pending_why text default ''")   # почему отложено/отклонено; rejected:… — отклонено само
        c.execute("alter table devices add column if not exists board_serial text default ''")    # серийный номер материнской платы
        c.execute("alter table devices add column if not exists os_id text default ''")           # ID установки ОС: MachineGuid / machine-id / IOPlatformUUID
        # 1.0.13: админы групп и права внутри группы (действуют только на ПК этой группы); отдельные таблицы —
        # правка состава группы (delete+insert в user_groups) их не стирает, действуют, пока пользователь в группе
        c.execute("create table if not exists group_admins(username text, group_name text, primary key(username, group_name))")
        c.execute("create table if not exists group_perms(username text, group_name text, perms text default '[]', primary key(username, group_name))")
        c.execute("alter table group_perms add column if not exists role text default ''")        # шаблон в группе (выдаёт админ группы)
        c.execute("alter table group_perms add column if not exists until bigint default 0")      # срок: 0 — бессрочно
        c.execute("alter table users add column if not exists perms_until bigint default 0")      # срок личных прав

if E("RDS_ROLE", "") != "agent": _migrate()

