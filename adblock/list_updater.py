"""Atualiza a lista pública HaGeZi sem apagar a última cópia válida."""
from __future__ import annotations
import threading
import time
from urllib.request import Request, urlopen
from .store import DATA_DIR, replace_remote_domains, remote_list_stats
from .policy import get_settings

BASES = (
    'https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/wildcard/',
    'https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/',
)
# Cada perfil combina a lista principal HaGeZi com listas complementares:
# Fake (golpes/sites falsos), TIF (malware/phishing) e PopUp Ads (pop-ups).
PROFILE_FILES = {
    'leve': ('light-onlydomains.txt', 'fake-onlydomains.txt', 'tif.mini-onlydomains.txt'),
    'medio': ('multi-onlydomains.txt', 'fake-onlydomains.txt', 'tif.medium-onlydomains.txt'),
    'alto': ('pro-onlydomains.txt', 'fake-onlydomains.txt', 'tif.medium-onlydomains.txt',
             'popupads-onlydomains.txt'),
    'maximo': ('pro.plus-onlydomains.txt', 'fake-onlydomains.txt', 'tif-onlydomains.txt',
               'popupads-onlydomains.txt'),  # HaGeZi Pro++ (agressivo) + complementos
}
UPDATE_INTERVAL = 24 * 60 * 60
MAX_BYTES = 30 * 1024 * 1024
MIN_ENTRIES = {'leve': 10000, 'medio': 30000, 'alto': 50000, 'maximo': 50000}
MIN_EXTRA_ENTRIES = 100  # piso das listas complementares (menores que a principal)
_lock = threading.RLock()
_status = {'state': 'Aguardando', 'profile': None, 'count': 0, 'updated_at': None, 'error': None}


def _parse_domains(raw: bytes, profile: str, minimum: int | None = None) -> set[str]:
    if len(raw) > MAX_BYTES:
        raise ValueError('A lista recebida excede o limite de segurança.')
    text = raw.decode('utf-8-sig', errors='strict')
    domains: set[str] = set()
    for line in text.splitlines():
        value = line.strip().lower().rstrip('.')
        if not value or value.startswith(('#', '!', '//', ';')):
            continue
        # Os arquivos *-onlydomains.txt são listas de domínios simples.
        # Recusa sintaxe hosts, wildcard, URL ou qualquer entrada inesperada.
        if value.startswith('||') or '/' in value or ':' in value or '*' in value or ' ' in value:
            continue
        try:
            from .store import normalize_domain
            domains.add(normalize_domain(value))
        except ValueError:
            continue
    if len(domains) < (MIN_ENTRIES[profile] if minimum is None else minimum):
        raise ValueError(f'Lista incompleta ou formato inesperado: {len(domains)} domínios válidos.')
    return domains


def update_now(profile: str | None = None) -> dict:
    profile = profile or get_settings()['profile']
    if profile not in PROFILE_FILES:
        raise ValueError('Perfil inválido para atualização.')
    with _lock:
        _status.update(state='Baixando lista', profile=profile, error=None)
    try:
        domains, url = set(), None
        for index, filename in enumerate(PROFILE_FILES[profile]):
            part, last_error = None, None
            for base in BASES:  # se a CDN falhar, tenta o espelho do GitHub
                url = base + filename
                try:
                    request = Request(url, headers={'User-Agent': 'VigiaDNS/0.5 (Windows DNS filtering)'})
                    with urlopen(request, timeout=35) as response:
                        if response.status != 200:
                            raise RuntimeError(f'Servidor de listas respondeu HTTP {response.status}.')
                        raw = response.read(MAX_BYTES + 1)
                    part = _parse_domains(raw, profile,
                                          minimum=None if index == 0 else MIN_EXTRA_ENTRIES)
                    break
                except Exception as exc:
                    last_error = exc
            if part is None:
                raise last_error
            domains |= part
        replace_remote_domains(profile, domains, url)
        stats = remote_list_stats(profile)
        with _lock:
            _status.update(state='Atualizada', profile=profile, count=stats['count'],
                           updated_at=stats['updated_at'], error=None)
        return dict(_status)
    except Exception as exc:
        with _lock:
            _status.update(state='Falha na atualização', profile=profile,
                           count=remote_list_stats(profile)['count'], error=str(exc))
        raise


def status() -> dict:
    profile = get_settings()['profile']
    saved = remote_list_stats(profile)
    with _lock:
        result = dict(_status)
    if saved['count']:
        result.update(profile=profile, count=saved['count'], updated_at=saved['updated_at'])
        if result['state'] == 'Aguardando':
            result['state'] = 'Lista local disponível'
    return result


def background_refresh():
    """Atualiza no início e depois a cada 24h; erros preservam a lista anterior."""
    def worker():
        while True:
            profile = get_settings()['profile']
            saved = remote_list_stats(profile)
            stale = not saved['count'] or not saved['updated_epoch'] or (time.time() - saved['updated_epoch'] > UPDATE_INTERVAL)
            if stale:
                try:
                    update_now(profile)
                except Exception:
                    pass
            time.sleep(15 * 60)
    thread = threading.Thread(target=worker, name='VigiaDNS-ListUpdater', daemon=True)
    thread.start()
    return thread
