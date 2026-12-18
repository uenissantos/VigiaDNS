"""Perfis e precedência de regras do VigiaDNS.

Ordem de decisão: lista de permissões > bloqueio personalizado > lista remota
(HaGeZi) do perfil > regras locais do perfil > bloqueio de DoH (opcional).

Todas as listas ficam em memória; o banco só é lido quando a lista muda.
Isso mantém a resposta DNS em microssegundos, em vez de abrir o SQLite várias
vezes por consulta.
"""
import json
import threading

from . import store
from .store import DATA_DIR, list_domains, remote_domains

CONFIG = DATA_DIR / 'settings.json'

_BASE = ['doubleclick.net', 'googlesyndication.com', 'googleadservices.com', 'adservice.google.com',
         'adnxs.com', 'ads.vivofree.com.br', 'srtb.msn.com']
_MEDIUM = _BASE + ['scorecardresearch.com', 'outbrain.com', 'taboola.com', 'quantserve.com', 'hotjar.com',
                   'clarity.ms', 'browser.events.data.msn.com', 'v10.events.data.microsoft.com',
                   'functional.events.data.microsoft.com', 'settings-win.data.microsoft.com',
                   'aefd.nelreports.net', 'vortex.data.microsoft.com', 'watson.telemetry.microsoft.com',
                   'telemetry.microsoft.com', 'oca.telemetry.microsoft.com']
_HIGH = _MEDIUM + ['ads.yahoo.com', 'advertising.com', 'adform.net', 'criteo.com', 'pubmatic.com',
                   'rubiconproject.com', 'openx.net', 'casalemedia.com', 'smartadserver.com', 'lijit.com',
                   'notify.bugsnag.com']

PROFILES = {
    'leve': {'label': 'Leve', 'description': 'Publicidade, rastreamento e telemetria de alta confiança; baixa chance de quebra.',
             'rules': _BASE},
    'medio': {'label': 'Médio', 'description': 'Anúncios + rastreadores e telemetria conhecidos.',
              'rules': _MEDIUM},
    'alto': {'label': 'Alto', 'description': 'Listas ampliadas; maior chance de quebrar funções de sites e aplicativos.',
             'rules': _HIGH},
    'maximo': {'label': 'Máximo', 'description': 'HaGeZi Pro++ (agressivo): bloqueia mais rastreadores e telemetria; pode quebrar sites e apps, '
               'então use a lista "Liberados" quando algo parar de funcionar.',
               'rules': _HIGH},
}
_LOCAL_RULES = {key: frozenset(value['rules']) for key, value in PROFILES.items()}

# Provedores de DNS criptografado. Navegadores com "DNS seguro" configurado
# manualmente falam direto com eles e ignoram o filtro; bloquear o nome do
# provedor faz o navegador voltar ao DNS do sistema. Opcional (pode quebrar
# quem usa DoH de propósito).
DOH_PROVIDERS = frozenset([
    'dns.google', 'dns64.dns.google', 'cloudflare-dns.com', 'mozilla.cloudflare-dns.com',
    'chrome.cloudflare-dns.com', 'one.one.one.one', 'dns.quad9.net', 'dns9.quad9.net', 'doh.opendns.com',
    'dns.nextdns.io', 'dns.adguard-dns.com', 'doh.cleanbrowsing.org', 'doh.mullvad.net', 'dns.mullvad.net',
    'dns.sb', 'doh.dns.sb', 'doh.libredns.gr', 'dns.switch.ch',
])

_DEFAULT_SETTINGS = {'profile': 'medio', 'blocking_enabled': False, 'intercept_extra': True, 'block_doh': True}

_lock = threading.RLock()
_settings_cache = {'mtime': None, 'data': dict(_DEFAULT_SETTINGS), 'checked': 0.0}
_rules = {'rules_ver': -1, 'remote_ver': -1, 'allow': frozenset(), 'block': frozenset(), 'remote': {}}


def get_settings():
    # classify_domain chama isto a cada consulta DNS: conferir o arquivo
    # no máximo 1x por segundo evita um stat() por consulta.
    import time as _time
    with _lock:
        if _settings_cache['mtime'] is not None and _time.monotonic() - _settings_cache['checked'] < 1.0:
            return dict(_settings_cache['data'])
        _settings_cache['checked'] = _time.monotonic()
    try:
        mtime = CONFIG.stat().st_mtime_ns
    except OSError:
        mtime = None
    with _lock:
        if mtime is not None and _settings_cache['mtime'] == mtime:
            return dict(_settings_cache['data'])
        try:
            raw = json.loads(CONFIG.read_text(encoding='utf-8'))
        except Exception:
            raw = {}
        data = dict(_DEFAULT_SETTINGS)
        profile = raw.get('profile', 'medio')
        data['profile'] = profile if profile in PROFILES else 'medio'
        for key in ('blocking_enabled', 'intercept_extra', 'block_doh'):
            if key in raw:
                data[key] = bool(raw[key])
        _settings_cache.update(mtime=mtime, data=data)
        return dict(data)


def save_settings(**changes):
    data = get_settings()
    data.update(changes)
    CONFIG.parent.mkdir(parents=True, exist_ok=True)
    tmp = CONFIG.with_suffix('.tmp')
    tmp.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding='utf-8')
    tmp.replace(CONFIG)
    with _lock:
        _settings_cache['mtime'] = None
        _settings_cache['checked'] = 0.0
    return get_settings()


def _hit(domain, rules):
    """True se o domínio ou algum domínio-pai estiver no conjunto."""
    labels = domain.split('.')
    for i in range(len(labels)):
        if '.'.join(labels[i:]) in rules:
            return True
    return False


def _sync(profile):
    with _lock:
        if _rules['rules_ver'] != store.version('rules'):
            ver = store.version('rules')
            _rules['allow'] = frozenset(list_domains('allowlist'))
            _rules['block'] = frozenset(list_domains('blocklist'))
            _rules['rules_ver'] = ver
        if _rules['remote_ver'] != store.version('remote'):
            _rules['remote'] = {}
            _rules['remote_ver'] = store.version('remote')
        if profile not in _rules['remote']:
            _rules['remote'][profile] = remote_domains(profile)
        return _rules['allow'], _rules['block'], _rules['remote'][profile]


def allowlist_snapshot():
    _sync(get_settings()['profile'])
    return _rules['allow']


def classify_domain(domain):
    domain = str(domain).strip().lower().rstrip('.')
    if not domain:
        return False, 'Consulta sem nome'
    cfg = get_settings()
    profile = PROFILES[cfg['profile']]
    allow, block, remote = _sync(cfg['profile'])
    if _hit(domain, allow):
        return False, 'Liberado manualmente'
    if _hit(domain, block):
        return True, 'Regra personalizada'
    if _hit(domain, remote):
        return True, f"Lista automática HaGeZi · Perfil {profile['label']}"
    if _hit(domain, _LOCAL_RULES[cfg['profile']]):
        return True, f"Regra local · Perfil {profile['label']}"
    if cfg['block_doh'] and _hit(domain, DOH_PROVIDERS):
        return True, 'Provedor de DNS criptografado (DoH) bloqueado'
    return False, 'Não corresponde às regras ativas'
