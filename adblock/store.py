import csv
import json
import os
import queue
import sqlite3
import threading
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

import sys
ROOT = Path(__file__).resolve().parent.parent
# No .exe (PyInstaller) os dados ficam ao lado do executável, não na pasta
# temporária de extração (que é apagada ao fechar).
_FROZEN_HOME = Path(sys.executable).resolve().parent if getattr(sys, "frozen", False) else ROOT
_HOME = Path(os.environ.get("VIGIADNS_HOME") or _FROZEN_HOME)
DATA_DIR = _HOME / "data"
LOG_DIR = _HOME / "logs"
EXPORT_DIR = _HOME / "exports"
for folder in (DATA_DIR, LOG_DIR, EXPORT_DIR):
    folder.mkdir(parents=True, exist_ok=True)

DB_PATH = DATA_DIR / "adblock.db"
JSONL_PATH = LOG_DIR / "events.jsonl"
_LOCK = threading.RLock()

DEFAULT_BLOCK = [
    "doubleclick.net",
    "googlesyndication.com",
    "googleadservices.com",
    "adservice.google.com",
    "adnxs.com",
]
DEFAULT_ALLOW = []

# Contadores de versão: a política mantém cópias em memória e recarrega
# somente quando a versão correspondente muda.
_VERSIONS = {"rules": 0, "remote": 0}
_FILTER_ACTIVE = False
EVENT_RETENTION_DAYS = 7
EVENT_MAX_ROWS = 50_000
JSONL_MAX_BYTES = 2 * 1024 * 1024
# O JSONL duplicava cada evento já gravado no SQLite (disco + CPU à toa).
# Desligado por padrão; ligue com VIGIADNS_JSONL=1 se precisar do arquivo.
JSONL_ENABLED = os.environ.get("VIGIADNS_JSONL") == "1"


def version(kind):
    return _VERSIONS[kind]


def bump(kind):
    _VERSIONS[kind] += 1


def set_filter_active(value):
    """Informa à captura passiva que o filtro DNS já registra as consultas."""
    global _FILTER_ACTIVE
    _FILTER_ACTIVE = bool(value)


def filter_active():
    return _FILTER_ACTIVE


def connect():
    con = sqlite3.connect(DB_PATH, timeout=15)
    con.row_factory = sqlite3.Row
    return con

def init_db():
    with _LOCK, connect() as con:
        try:
            con.execute("PRAGMA journal_mode=WAL")
            con.execute("PRAGMA synchronous=NORMAL")
        except sqlite3.DatabaseError:
            pass
        con.execute("""CREATE TABLE IF NOT EXISTS events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT NOT NULL,
            domain TEXT NOT NULL,
            qtype TEXT NOT NULL,
            action TEXT NOT NULL,
            detail TEXT,
            latency_ms REAL
        )""")
        if "process" not in [r[1] for r in con.execute("PRAGMA table_info(events)")]:
            con.execute("ALTER TABLE events ADD COLUMN process TEXT")
        con.execute("CREATE INDEX IF NOT EXISTS idx_events_time ON events(timestamp)")
        con.execute("CREATE INDEX IF NOT EXISTS idx_events_domain ON events(domain)")
        con.execute("""CREATE TABLE IF NOT EXISTS discovered_domains (
            domain TEXT PRIMARY KEY,
            first_seen TEXT NOT NULL,
            last_seen TEXT NOT NULL,
            query_count INTEGER NOT NULL DEFAULT 0,
            blocked_count INTEGER NOT NULL DEFAULT 0,
            allowed_count INTEGER NOT NULL DEFAULT 0,
            error_count INTEGER NOT NULL DEFAULT 0,
            last_action TEXT NOT NULL
        )""")
        con.execute("CREATE TABLE IF NOT EXISTS blocklist (domain TEXT PRIMARY KEY)")
        con.execute("CREATE TABLE IF NOT EXISTS allowlist (domain TEXT PRIMARY KEY)")
        con.execute("""CREATE TABLE IF NOT EXISTS remote_blocklist (
            profile TEXT NOT NULL, domain TEXT NOT NULL, PRIMARY KEY(profile, domain)
        )""")
        con.execute("""CREATE TABLE IF NOT EXISTS remote_list_meta (
            profile TEXT PRIMARY KEY, source_url TEXT NOT NULL, updated_at TEXT NOT NULL,
            updated_epoch REAL NOT NULL, entry_count INTEGER NOT NULL
        )""")
        con.execute("""CREATE TABLE IF NOT EXISTS network_flows (
            remote_ip TEXT NOT NULL,
            remote_port INTEGER NOT NULL,
            protocol TEXT NOT NULL,
            direction TEXT NOT NULL,
            process_name TEXT NOT NULL DEFAULT '',
            pid INTEGER NOT NULL DEFAULT 0,
            domain TEXT NOT NULL DEFAULT '',
            first_seen TEXT NOT NULL,
            last_seen TEXT NOT NULL,
            packets INTEGER NOT NULL DEFAULT 0,
            bytes INTEGER NOT NULL DEFAULT 0,
            PRIMARY KEY(remote_ip, remote_port, protocol, direction, process_name, pid, domain)
        )""")
        con.execute("CREATE INDEX IF NOT EXISTS idx_network_last_seen ON network_flows(last_seen)")
        con.execute("""CREATE TABLE IF NOT EXISTS domain_ip_map (
            ip TEXT NOT NULL,
            domain TEXT NOT NULL,
            expires_at REAL NOT NULL,
            last_seen TEXT NOT NULL,
            PRIMARY KEY(ip, domain)
        )""")
        if con.execute("SELECT COUNT(*) FROM blocklist").fetchone()[0] == 0:
            con.executemany("INSERT OR IGNORE INTO blocklist(domain) VALUES (?)",
                            [(d,) for d in DEFAULT_BLOCK])
        for domain in DEFAULT_ALLOW:
            con.execute("INSERT OR IGNORE INTO allowlist(domain) VALUES (?)", (domain,))

def normalize_domain(value):
    value = value.strip().lower().rstrip(".")
    if not value or len(value) > 253 or any(not p or len(p) > 63 for p in value.split(".")):
        raise ValueError("Domínio inválido.")
    if any(not (c.isalnum() or c == "-") for c in value.replace(".", "")):
        raise ValueError("Use somente letras, números, hífen e pontos.")
    return value

def domain_matches(domain, rule):
    return domain == rule or domain.endswith("." + rule)

def classify(domain):
    domain = domain.lower().rstrip(".")
    try:
        from .policy import classify_domain
        blocked, reason = classify_domain(domain)
        return ("blocked", reason) if blocked else ("allowed", reason)
    except Exception as exc:
        # Fail-open: uma falha na política nunca deve derrubar a navegação.
        return "allowed", f"Política indisponível; liberado por segurança ({type(exc).__name__})"

_EVENTS = queue.Queue(maxsize=50_000)
_writer_started = False


def _enqueue(item):
    try:
        _EVENTS.put_nowait(item)
    except queue.Full:
        pass  # descarta o log, nunca trava a resposta DNS


def start_event_writer():
    global _writer_started
    with _LOCK:
        if _writer_started:
            return
        _writer_started = True
    threading.Thread(target=_writer_loop, name="VigiaDNS-EventWriter", daemon=True).start()


def flush_events(timeout=5.0):
    """Espera a fila de eventos ser gravada (usado no encerramento e nos testes)."""
    deadline = time.monotonic() + timeout
    while _EVENTS.unfinished_tasks and time.monotonic() < deadline:
        time.sleep(0.02)


def _writer_loop():
    last_prune = 0.0
    while True:
        batch = []
        try:
            batch.append(_EVENTS.get(timeout=5.0))
            # Junta um lote maior antes de gravar: menos transações no SQLite.
            deadline = time.monotonic() + 0.5
            while len(batch) < 2000:
                wait = deadline - time.monotonic()
                if wait <= 0:
                    break
                try:
                    batch.append(_EVENTS.get(timeout=wait))
                except queue.Empty:
                    break
        except queue.Empty:
            pass
        if batch:
            try:
                _write_batch(batch)
            except Exception:
                pass
            finally:
                for _ in batch:
                    _EVENTS.task_done()
        if time.time() - last_prune > 6 * 3600:
            last_prune = time.time()
            try:
                prune_old_data()
            except Exception:
                pass


_PROCESS_RESOLVER = None


def set_process_resolver(fn):
    """fn(lista de (indice, dominio, cliente)) -> {indice: nome_do_processo}. Roda na thread de gravação."""
    global _PROCESS_RESOLVER
    _PROCESS_RESOLVER = fn


def _write_batch(batch):
    procs = {}
    if _PROCESS_RESOLVER:
        wanted = [(i, item[1], item[6]) for i, item in enumerate(batch) if item[3] == "blocked" and item[6]]
        if wanted:
            try:
                procs = _PROCESS_RESOLVER(wanted) or {}
            except Exception:
                procs = {}
    batch = [item[:6] + (procs.get(i, ""),) for i, item in enumerate(batch)]
    agg = {}
    for ts, domain, qtype, action, detail, latency, _proc in batch:
        row = agg.setdefault(domain, {"first": ts, "last": ts, "n": 0, "b": 0, "a": 0, "e": 0, "act": action})
        row["last"] = ts
        row["n"] += 1
        row["b"] += action == "blocked"
        row["a"] += action == "allowed"
        row["e"] += action == "error"
        if action != "observed" or row["act"] == "observed":
            row["act"] = action
    with _LOCK, connect() as con:
        con.executemany("INSERT INTO events(timestamp,domain,qtype,action,detail,latency_ms,process) VALUES(?,?,?,?,?,?,?)", batch)
        con.executemany("""
            INSERT INTO discovered_domains
                (domain, first_seen, last_seen, query_count, blocked_count, allowed_count, error_count, last_action)
            VALUES (?,?,?,?,?,?,?,?)
            ON CONFLICT(domain) DO UPDATE SET
                last_seen=excluded.last_seen,
                query_count=discovered_domains.query_count+excluded.query_count,
                blocked_count=discovered_domains.blocked_count+excluded.blocked_count,
                allowed_count=discovered_domains.allowed_count+excluded.allowed_count,
                error_count=discovered_domains.error_count+excluded.error_count,
                last_action=CASE
                    WHEN excluded.last_action='observed'
                         AND discovered_domains.last_action IN ('blocked','allowed','error')
                    THEN discovered_domains.last_action ELSE excluded.last_action END
        """, [(d, r["first"], r["last"], r["n"], r["b"], r["a"], r["e"], r["act"]) for d, r in agg.items()])
    if JSONL_ENABLED:
        _append_jsonl(batch)


def _append_jsonl(batch):
    try:
        if JSONL_PATH.exists() and JSONL_PATH.stat().st_size > JSONL_MAX_BYTES:
            os.replace(JSONL_PATH, JSONL_PATH.with_suffix(".jsonl.1"))
        with JSONL_PATH.open("a", encoding="utf-8") as f:
            for ts, domain, qtype, action, detail, latency, proc in batch:
                f.write(json.dumps({"timestamp": ts, "domain": domain, "qtype": qtype, "action": action,
                                    "detail": detail, "latency_ms": latency, "process": proc}, ensure_ascii=False) + "\n")
    except OSError:
        pass


def prune_old_data():
    """Limita o crescimento do banco: eventos antigos, mapa IP→domínio expirado e fluxos velhos."""
    cutoff = (datetime.now(timezone.utc) - timedelta(days=EVENT_RETENTION_DAYS)).isoformat(timespec="milliseconds")
    flow_cutoff = (datetime.now(timezone.utc) - timedelta(days=30)).isoformat(timespec="milliseconds")
    with _LOCK, connect() as con:
        con.execute("DELETE FROM events WHERE timestamp < ?", (cutoff,))
        con.execute("DELETE FROM events WHERE id <= (SELECT COALESCE(MAX(id),0) - ? FROM events)", (EVENT_MAX_ROWS,))
        con.execute("DELETE FROM domain_ip_map WHERE expires_at < ?", (time.time(),))
        con.execute("DELETE FROM network_flows WHERE last_seen < ?", (flow_cutoff,))


_RECENT = {}


def last_action(domain, within=15.0):
    """Última ação do filtro ('blocked'/'allowed'/'error') para este nome, se vista há poucos segundos."""
    item = _RECENT.get(str(domain).lower())
    if item and time.monotonic() - item[0] <= within:
        return item[1]
    return None


def seen_recently(domain, within=15.0):
    return last_action(domain, within) is not None


def record_event(domain, qtype, action, detail="", latency_ms=None, client=None):
    start_event_writer()
    if len(_RECENT) > 5000:
        _RECENT.clear()
    _RECENT[str(domain).lower()] = (time.monotonic(), action)
    timestamp = datetime.now(timezone.utc).isoformat(timespec="milliseconds")
    _enqueue((timestamp, domain, qtype, action, detail, latency_ms, client))

def get_stats():
    with _LOCK, connect() as con:
        rows = con.execute("SELECT action, COUNT(*) n FROM events GROUP BY action").fetchall()
        result = {r["action"]: r["n"] for r in rows}
        total = con.execute("SELECT COUNT(*) FROM events").fetchone()[0]
        unique = con.execute("SELECT COUNT(*) FROM discovered_domains").fetchone()[0]
    return {
        "blocked": result.get("blocked", 0),
        "allowed": result.get("allowed", 0),
        "errors": result.get("error", 0),
        "total": total,
        "unique": unique,
    }

def recent_events(limit=100):
    with _LOCK, connect() as con:
        return con.execute(
            "SELECT timestamp,domain,qtype,action,detail,latency_ms,process FROM events ORDER BY id DESC LIMIT ?",
            (limit,)
        ).fetchall()

def discovered_domains(limit=500):
    with _LOCK, connect() as con:
        return con.execute("""
            SELECT domain, first_seen, last_seen, query_count, blocked_count,
                   allowed_count, error_count, last_action
            FROM discovered_domains
            ORDER BY query_count DESC, last_seen DESC LIMIT ?
        """, (limit,)).fetchall()

def list_domains(table):
    if table not in ("blocklist", "allowlist"):
        raise ValueError("Tabela inválida")
    with _LOCK, connect() as con:
        return [r[0] for r in con.execute(f"SELECT domain FROM {table} ORDER BY domain")]

def add_domain(table, domain):
    if table not in ("blocklist", "allowlist"):
        raise ValueError("Tabela inválida")
    domain = normalize_domain(domain)
    with _LOCK, connect() as con:
        con.execute(f"INSERT OR IGNORE INTO {table}(domain) VALUES (?)", (domain,))
    bump("rules")
    return domain

def remove_domain(table, domain):
    if table not in ("blocklist", "allowlist"):
        raise ValueError("Tabela inválida")
    domain = domain.strip().lower().rstrip(".")
    with _LOCK, connect() as con:
        con.execute(f"DELETE FROM {table} WHERE domain=?", (domain,))
    bump("rules")

def record_observed_domain(domain, source, detail=""):
    """Registra um nome visto no tráfego, sem afirmar que seja anúncio ou bloqueá-lo."""
    try:
        domain = normalize_domain(domain)
    except ValueError:
        return
    if source == "DNS" and _FILTER_ACTIVE:
        return  # o filtro DNS já registra esta consulta; evita contagem em dobro
    start_event_writer()
    timestamp = datetime.now(timezone.utc).isoformat(timespec="milliseconds")
    _enqueue((timestamp, domain, source, "observed", detail, None, None))

_IP_CACHE = {}
_IP_CACHE_LOCK = threading.Lock()


def remember_domain_ip(domain, ip, ttl=3600):
    try:
        domain = normalize_domain(domain)
        import ipaddress
        ip = str(ipaddress.ip_address(ip))
    except Exception:
        return
    now = datetime.now(timezone.utc)
    with _IP_CACHE_LOCK:
        cached = _IP_CACHE.get(ip)
        if cached and cached[0] == domain and cached[1] > now.timestamp() + 300:
            return  # já conhecido e válido: evita uma escrita no banco por pacote
        if len(_IP_CACHE) > 10000:
            _IP_CACHE.clear()
        _IP_CACHE[ip] = (domain, now.timestamp() + max(60, int(ttl)))
    with _LOCK, connect() as con:
        con.execute("""INSERT INTO domain_ip_map(ip,domain,expires_at,last_seen)
            VALUES(?,?,?,?) ON CONFLICT(ip,domain) DO UPDATE SET
            expires_at=excluded.expires_at,last_seen=excluded.last_seen""",
            (ip, domain, now.timestamp()+max(60, int(ttl)), now.isoformat(timespec="milliseconds")))

def domain_for_ip(ip):
    import ipaddress
    try:
        ip = str(ipaddress.ip_address(ip))
    except Exception:
        return ""
    with _IP_CACHE_LOCK:
        cached = _IP_CACHE.get(ip)
        if cached and cached[1] > time.time():
            return cached[0]
    with _LOCK, connect() as con:
        row = con.execute("SELECT domain FROM domain_ip_map WHERE ip=? AND expires_at>? ORDER BY last_seen DESC LIMIT 1",
                          (ip, datetime.now(timezone.utc).timestamp())).fetchone()
    return row[0] if row else ""

def record_network_batch(items):
    if not items:
        return
    with _LOCK, connect() as con:
        con.executemany("""INSERT INTO network_flows
            (remote_ip,remote_port,protocol,direction,process_name,pid,domain,first_seen,last_seen,packets,bytes)
            VALUES(?,?,?,?,?,?,?,?,?,?,?)
            ON CONFLICT(remote_ip,remote_port,protocol,direction,process_name,pid,domain)
            DO UPDATE SET last_seen=excluded.last_seen,
                packets=packets+excluded.packets, bytes=bytes+excluded.bytes""", items)

def network_flows(limit=300):
    with _LOCK, connect() as con:
        return con.execute("""SELECT remote_ip,remote_port,protocol,direction,process_name,pid,domain,
            first_seen,last_seen,packets,bytes FROM network_flows
            ORDER BY last_seen DESC LIMIT ?""", (limit,)).fetchall()

def network_stats():
    with _LOCK, connect() as con:
        row = con.execute("SELECT COALESCE(SUM(packets),0), COUNT(*), COUNT(DISTINCT remote_ip) FROM network_flows").fetchone()
    return {"packets": int(row[0]), "flows": int(row[1]), "ips": int(row[2])}

def export_network_csv():
    path = EXPORT_DIR / ("network_" + datetime.now().strftime("%Y%m%d_%H%M%S") + ".csv")
    with _LOCK, connect() as con, path.open("w", newline="", encoding="utf-8-sig") as f:
        writer = csv.writer(f)
        writer.writerow(["remote_ip", "remote_port", "protocol", "direction", "process", "pid",
                         "domain", "first_seen_utc", "last_seen_utc", "packets", "bytes"])
        writer.writerows(con.execute("""SELECT remote_ip,remote_port,protocol,direction,process_name,pid,
            domain,first_seen,last_seen,packets,bytes FROM network_flows ORDER BY last_seen DESC"""))
    return path

def export_csv():
    path = EXPORT_DIR / ("events_" + datetime.now().strftime("%Y%m%d_%H%M%S") + ".csv")
    with _LOCK, connect() as con, path.open("w", newline="", encoding="utf-8-sig") as f:
        writer = csv.writer(f)
        writer.writerow(["timestamp_utc", "domain", "qtype", "action", "detail", "latency_ms"])
        writer.writerows(con.execute(
            "SELECT timestamp,domain,qtype,action,detail,latency_ms FROM events ORDER BY id"
        ))
    return path

def export_discovery_csv():
    path = EXPORT_DIR / ("discovery_" + datetime.now().strftime("%Y%m%d_%H%M%S") + ".csv")
    with _LOCK, connect() as con, path.open("w", newline="", encoding="utf-8-sig") as f:
        writer = csv.writer(f)
        writer.writerow(["domain", "first_seen_utc", "last_seen_utc", "queries",
                         "blocked", "allowed", "errors", "last_action"])
        writer.writerows(con.execute("""
            SELECT domain, first_seen, last_seen, query_count, blocked_count,
                   allowed_count, error_count, last_action
            FROM discovered_domains ORDER BY query_count DESC
        """))
    return path


def replace_remote_domains(profile, domains, source_url):
    """Troca a lista do perfil em transação; a cópia anterior sobrevive a falhas."""
    import time
    timestamp = datetime.now(timezone.utc).isoformat(timespec="seconds")
    with _LOCK, connect() as con:
        con.execute("DELETE FROM remote_blocklist WHERE profile=?", (profile,))
        con.executemany("INSERT INTO remote_blocklist(profile,domain) VALUES(?,?)",
                        ((profile, d) for d in domains))
        con.execute("""INSERT INTO remote_list_meta(profile,source_url,updated_at,updated_epoch,entry_count)
            VALUES(?,?,?,?,?) ON CONFLICT(profile) DO UPDATE SET source_url=excluded.source_url,
            updated_at=excluded.updated_at, updated_epoch=excluded.updated_epoch,
            entry_count=excluded.entry_count""",
            (profile, source_url, timestamp, time.time(), len(domains)))
    bump("remote")


def remote_domain_blocked(domain, profile):
    """Consulta domínio e seus pais na lista indexada, sem varrer centenas de milhares de itens."""
    labels = domain.split('.')
    candidates = ['.'.join(labels[i:]) for i in range(max(0, len(labels)-1))]
    if not candidates:
        return False
    placeholders = ','.join('?' for _ in candidates)
    with _LOCK, connect() as con:
        row = con.execute(f"SELECT 1 FROM remote_blocklist WHERE profile=? AND domain IN ({placeholders}) LIMIT 1",
                          (profile, *candidates)).fetchone()
    return row is not None


def remote_list_stats(profile):
    with _LOCK, connect() as con:
        row = con.execute("SELECT updated_at,updated_epoch,entry_count,source_url FROM remote_list_meta WHERE profile=?",
                          (profile,)).fetchone()
    if not row:
        return {'count': 0, 'updated_at': None, 'updated_epoch': None, 'source_url': None}
    return {'updated_at': row['updated_at'], 'updated_epoch': row['updated_epoch'],
            'count': row['entry_count'], 'source_url': row['source_url']}


def is_allowlisted(domain):
    labels = domain.split('.')
    candidates = ['.'.join(labels[i:]) for i in range(max(0, len(labels)-1))]
    if not candidates:
        return False
    placeholders = ','.join('?' for _ in candidates)
    with _LOCK, connect() as con:
        return con.execute(f"SELECT 1 FROM allowlist WHERE domain IN ({placeholders}) LIMIT 1", candidates).fetchone() is not None


def remote_domains(profile):
    """Conjunto completo do perfil (para consulta em memória, O(1) por rótulo)."""
    with _LOCK, connect() as con:
        return frozenset(r[0] for r in con.execute("SELECT domain FROM remote_blocklist WHERE profile=?", (profile,)))


def blocked_events(limit=200):
    """Um registro por domínio bloqueado, do mais recente para o mais antigo (com contagem e app)."""
    with _LOCK, connect() as con:
        return con.execute(
            "SELECT domain, MAX(id) AS id, timestamp, detail, process, COUNT(*) AS n "
            "FROM events WHERE action='blocked' GROUP BY domain ORDER BY id DESC LIMIT ?", (limit,)
        ).fetchall()
