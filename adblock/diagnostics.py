"""Diagnóstico do bloqueio global: descobre POR QUE o Windows recebe uma resposta externa.

Cada verificação usa um nome único (cache e parceiros não interferem) e os
dados do Windows são injetados por funções, para que a análise seja testável.
"""
import socket
import threading
import uuid
from concurrent.futures import ThreadPoolExecutor

from dnslib import DNSRecord

PROBE_ZONE = 'doubleclick.net'
REAL_NAMES = ('googleads.g.doubleclick.net', 'ad.doubleclick.net', 'pagead2.googlesyndication.com')
BLOCKED_ANSWERS = {'0.0.0.0', '::'}
PASS, WARN, FAIL, INFO = 'PASS', 'WARN', 'FAIL', 'INFO'


def probe_name():
    return f'vigiadns-probe-{uuid.uuid4().hex[:10]}.{PROBE_ZONE}'


def system_lookup(name, family=socket.AF_INET, timeout=5.0):
    """Resolve como um aplicativo qualquer (getaddrinfo → cliente DNS do Windows).

    Retorna lista de IPs; lista vazia = falha/NXDOMAIN.
    """
    box = []

    def work():
        try:
            box.extend(sorted({r[4][0] for r in socket.getaddrinfo(name, None, family, socket.SOCK_STREAM)}))
        except OSError:
            pass

    t = threading.Thread(target=work, daemon=True)
    t.start()
    t.join(timeout)
    return list(box)


def direct_lookup(address, name, qtype='A', timeout=2.0, port=53):
    """Consulta direta ao filtro local (ignora o Windows). Retorna lista de IPs ou None se sem resposta."""
    family = socket.AF_INET6 if ':' in address else socket.AF_INET
    try:
        wire = DNSRecord.question(name, qtype).pack()
        with socket.socket(family, socket.SOCK_DGRAM) as sock:
            sock.settimeout(timeout)
            sock.sendto(wire, (address, port))
            data, _ = sock.recvfrom(65535)
        return [str(rr.rdata) for rr in DNSRecord.parse(data).rr if rr.rtype in (1, 28)]
    except Exception:
        return None


def _is_blocked(ips):
    return bool(ips) and all(ip in BLOCKED_ANSWERS for ip in ips)


def _check(cid, name, status, detail):
    return {'id': cid, 'name': name, 'status': status, 'detail': detail}


def run_diagnostic(ctx, env):
    """ctx: mode ('loopback'|'interface'|'interceptor'), addresses, ipv6_loopback, interceptor (bool).
    env: funções injetadas — adapters(), extra(), lookup_system(name, family), lookup_direct(addr, name, qtype),
    seen(name), flush(). Retorna {'ok', 'checks', 'causes', 'repairs'}."""
    checks, causes, repairs = [], [], set()
    mode, covered = ctx['mode'], bool(ctx.get('interceptor'))
    expected = '127.0.0.1' if mode == 'loopback' else None

    env['flush']()  # cache antigo não pode mascarar nem forjar o resultado

    # 1-2. o filtro local responde?
    if mode == 'interceptor':
        checks.append(_check('local_server', 'Servidor DNS local', INFO,
                             'Modo interceptação: não há servidor local; o Windows não foi alterado.'))
    else:
        ips = env['lookup_direct']('127.0.0.1', f'vigiadns-direct-{uuid.uuid4().hex[:6]}.{PROBE_ZONE}', 'A')
        ok = _is_blocked(ips or [])
        checks.append(_check('local_server', 'Servidor DNS local (127.0.0.1:53)', PASS if ok else FAIL,
                             'doubleclick.net responde 0.0.0.0 consultado diretamente.' if ok
                             else f'Resposta inesperada do filtro: {ips}'))
        if not ok:
            causes.append('O filtro local não está respondendo/bloqueando; reinicie a proteção.')
        if ctx.get('ipv6_loopback'):
            ips6 = env['lookup_direct']('::1', f'vigiadns-direct6-{uuid.uuid4().hex[:6]}.{PROBE_ZONE}', 'A')
            checks.append(_check('local_server_v6', 'Servidor DNS local IPv6 ([::1]:53)',
                                 PASS if _is_blocked(ips6 or []) else WARN,
                                 'Responde em ::1.' if _is_blocked(ips6 or []) else 'Não respondeu em ::1.'))

    # 3-4. todas as interfaces usam o DNS local? (IPv4 e IPv6)
    adapters = env['adapters']()
    if mode != 'interceptor':
        wrong4 = [a['Alias'] for a in adapters
                  if (expected and a['Servers'] != [expected])
                  or (not expected and a['Servers'] != [a.get('IPv4')])]
        checks.append(_check('adapters_v4', 'Interfaces com DNS IPv4 local',
                             PASS if not wrong4 else FAIL,
                             f'{len(adapters)} interface(s) ativa(s) usando o filtro.' if not wrong4
                             else 'Fora do filtro: ' + ', '.join(wrong4)))
        if wrong4:
            causes.append('Interfaces (VPN, virtual ou nova) ainda usam outro DNS IPv4 e a consulta sai por elas.')
            repairs.add('reapply_dns')
    leak6 = []
    for a in adapters:
        real = [s.split('%')[0] for s in a['Servers6'] if s.split('%')[0] not in
                ('fec0:0:0:ffff::1', 'fec0:0:0:ffff::2', 'fec0:0:0:ffff::3')]
        if real and not (ctx.get('ipv6_loopback') and real == ['::1']):
            leak6.append(f"{a['Alias']} ({', '.join(real)})")
    if leak6 and not covered:
        checks.append(_check('adapters_v6', 'DNS IPv6', WARN,
                             'Servidores IPv6 que contornam o filtro: ' + '; '.join(leak6)))
        causes.append('O Windows consulta servidores DNS IPv6 (RA/DHCPv6) em paralelo e usa a resposta mais rápida.')
        repairs.update({'reapply_dns', 'enable_interceptor'})
    elif leak6:
        checks.append(_check('adapters_v6', 'DNS IPv6', PASS,
                             'Servidores IPv6 presentes, mas as consultas deles são interceptadas: ' + '; '.join(leak6)))
    else:
        checks.append(_check('adapters_v6', 'DNS IPv6', PASS, 'Nenhum servidor DNS IPv6 externo configurado.'))

    # 5. consulta "como aplicativo". O Windows costuma NÃO entregar 0.0.0.0 ao aplicativo (devolve falha de
    # nome); isso também é bloqueio. Vazamento = IP real recebido, ou nenhuma passagem pelo nosso filtro.
    name = probe_name()
    v4 = env['lookup_system'](name, socket.AF_INET)
    v6 = env['lookup_system'](name, socket.AF_INET6)
    action = env['seen'](name)
    real = [ip for ip in v4 + v6 if ip not in BLOCKED_ANSWERS]
    by_filter = action in ('blocked', True)
    if not real and by_filter:
        how = 'respondeu 0.0.0.0' if v4 else 'o filtro bloqueou e o Windows devolveu "nome não resolvido" (efeito idêntico)'
        checks.append(_check('windows_probe', 'Consulta padrão do Windows', PASS,
                             f'Nome único passou pelo filtro e foi bloqueado: {how}.'))
    else:
        if real:
            route = ('o filtro recebeu a consulta, mas o Windows aceitou outra resposta (consulta paralela)'
                     if action else 'o filtro NÃO recebeu a consulta: ela saiu por outro DNS/interface')
            detail = f'IP real recebido {real}; {route}.'
        elif action:
            route = f'o filtro respondeu "{action}" (nome liberado por regra ou lista?)'
            detail = f'Sem IP bloqueado; {route}.'
        else:
            route = 'o filtro NÃO recebeu a consulta: ela saiu por outro DNS/interface'
            detail = f'Sem resposta do filtro; {route}.'
        checks.append(_check('windows_probe', 'Consulta padrão do Windows', FAIL, detail))
        causes.append('Consulta padrão contornou o filtro: ' + route + '.')
        repairs.update({'reapply_dns', 'enable_interceptor'} | ({'disable_parallel'} if (real and action) else set()))

    # 6. nomes reais de anúncio: só IP real conta como vazamento (cache já foi limpo)
    leaked = []
    for real_name in REAL_NAMES:
        ips = env['lookup_system'](real_name, socket.AF_INET)
        bad_ips = [ip for ip in ips if ip not in BLOCKED_ANSWERS]
        if bad_ips:
            leaked.append(f'{real_name} → {bad_ips[0]}')
    if leaked:
        checks.append(_check('windows_real', 'Anúncios reais após limpar cache', FAIL, '; '.join(leaked)))
        causes.append('Domínios de anúncio ainda resolvem para IP real mesmo com cache limpo.')
        repairs.update({'enable_interceptor', 'disable_parallel', 'reapply_dns'})
    else:
        checks.append(_check('windows_real', 'Anúncios reais após limpar cache', PASS,
                             'doubleclick.net e similares não resolvem para IP real.'))

    # 7. consultas paralelas
    names = [probe_name() for _ in range(8)]
    with ThreadPoolExecutor(max_workers=8) as pool:
        results = list(pool.map(lambda n: env['lookup_system'](n, socket.AF_INET), names))
    bad = 0
    for n, r in zip(names, results):
        if any(ip not in BLOCKED_ANSWERS for ip in r) or (not r and env['seen'](n) not in ('blocked', True)):
            bad += 1
    checks.append(_check('parallel', 'Consultas simultâneas (8 em paralelo)', PASS if not bad else FAIL,
                         'Todas bloqueadas pelo filtro.' if not bad else f'{bad} de 8 escaparam do filtro.'))
    if bad:
        causes.append('Vazamento intermitente: o Windows envia a consulta a vários servidores ao mesmo tempo.')
        repairs.update({'enable_interceptor', 'disable_parallel'})

    # 8-10. política, DoH/NRPT, cache
    try:
        extra = env['extra']()
    except Exception as exc:
        extra = {}
        checks.append(_check('system_state', 'Estado do cliente DNS', WARN, f'Não foi possível ler: {exc}'))
    if extra:
        smart_off = extra.get('Smart') == 1
        checks.append(_check('policy', 'Resolução inteligente multi-homed', PASS if smart_off or covered else WARN,
                             'Desativada.' if smart_off else (
                                 'Ativa, mas as consultas externas são interceptadas.' if covered else
                                 'Ativa: o Windows pergunta a todas as interfaces em paralelo.')))
        if not smart_off and not covered:
            repairs.add('disable_parallel')
        if extra.get('Doh'):
            checks.append(_check('doh', 'DNS sobre HTTPS do Windows', WARN,
                                 'Configurado para: ' + ', '.join(map(str, extra['Doh'])) +
                                 '. Consultas a esses servidores são criptografadas e não podem ser filtradas.'))
        if extra.get('Nrpt'):
            rules = '; '.join(f"{r.get('Namespace')}→{r.get('Servers')}" for r in extra['Nrpt'])
            checks.append(_check('nrpt', 'Regras NRPT (DNS por domínio)', WARN,
                                 'Estas regras mandam nomes específicos a outros servidores (VPN/corporativo): ' + rules))
        stale = [f"{c.get('Name')} → {c.get('Data')}" for c in extra.get('Cache', [])
                 if str(c.get('Data')) not in BLOCKED_ANSWERS]
        if stale:
            checks.append(_check('cache', 'Cache DNS do Windows', WARN, 'Entradas reais antigas: ' + '; '.join(stale)))
            repairs.add('flush')

    core = {c['id']: c['status'] for c in checks}
    ok = all(core.get(k) == PASS for k in ('windows_probe', 'windows_real', 'parallel')) and \
        core.get('local_server') != FAIL and core.get('adapters_v4') != FAIL
    return {'ok': ok, 'checks': checks, 'causes': list(dict.fromkeys(causes)), 'repairs': sorted(repairs)}
