"""Configuração reversível do DNS do Windows (IPv4 e IPv6, todas as interfaces).

Estratégia:
* IPv4: cada adaptador ativo aponta para 127.0.0.1 (ou para o próprio IPv4 do
  adaptador quando só esse endereço está livre na porta 53).
* IPv6: em vez de desativar o IPv6, os adaptadores passam a usar ::1 (o filtro
  também escuta em [::1]:53). Assim servidores DNS IPv6 vindos do roteador
  (RA/DHCPv6) deixam de contornar o filtro.
* O backup guarda, por adaptador, os servidores originais e se eram estáticos
  ou automáticos (DHCP), para restaurar exatamente como estava.
* A política "resolução inteligente multi-homed" do Windows envia a mesma
  consulta a TODAS as interfaces em paralelo e usa a primeira resposta; ela é
  desligada enquanto a proteção está ativa e restaurada depois.
O Windows não aceita porta personalizada nas propriedades do adaptador; por
isso 5353 nunca é configurado aqui (o modo alternativo é o interceptor).
"""
import ipaddress
import json
import subprocess
import sys

from .store import DATA_DIR

BACKUP = DATA_DIR / 'dns_backup.json'
LOOPBACKS = {'127.0.0.1', '::1'}
# Endereços "site-local" que o Windows mostra quando não há DNS IPv6 real.
PLACEHOLDER_V6 = {'fec0:0:0:ffff::1', 'fec0:0:0:ffff::2', 'fec0:0:0:ffff::3'}
POLICY_KEY = r'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient'
POLICY_VALUES = ('DisableSmartNameResolution', 'DisableSmartProtocolReordering')


def _ps(script, timeout=30):
    p = subprocess.run(
        ['powershell.exe', '-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-Command', script],
        capture_output=True, text=True, timeout=timeout
    )
    if p.returncode:
        raise RuntimeError((p.stderr or p.stdout or 'PowerShell falhou').strip())
    return p.stdout.strip()


def _need_windows():
    if sys.platform != 'win32':
        raise RuntimeError('Disponível somente no Windows.')


def _valid_ip(value):
    return str(ipaddress.ip_address(str(value).split('%')[0]))


def clean_servers(servers, own_ips=()):
    """Remove escopo (%n), placeholders do Windows e endereços que apontam para nós mesmos."""
    result = []
    for item in servers or []:
        try:
            ip = _valid_ip(item)
        except ValueError:
            continue
        if ip in LOOPBACKS or ip in PLACEHOLDER_V6 or ip in own_ips:
            continue
        result.append(ip)
    return result


COLLECT_ADAPTERS = r"""
$ErrorActionPreference = 'SilentlyContinue'
$rows = @(
  Get-NetAdapter | Where-Object { $_.Status -eq 'Up' } | ForEach-Object {
    $a = $_
    $ip = Get-NetIPAddress -InterfaceIndex $a.ifIndex -AddressFamily IPv4 |
      Where-Object { $_.IPAddress -ne '127.0.0.1' -and $_.IPAddress -notlike '169.254.*' -and $_.AddressState -eq 'Preferred' } |
      Select-Object -First 1 -ExpandProperty IPAddress
    $d4 = Get-DnsClientServerAddress -InterfaceIndex $a.ifIndex -AddressFamily IPv4
    $d6 = Get-DnsClientServerAddress -InterfaceIndex $a.ifIndex -AddressFamily IPv6
    $g = $a.InterfaceGuid
    $n4 = (Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces\$g").NameServer
    $n6 = (Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip6\Parameters\Interfaces\$g").NameServer
    [pscustomobject]@{Index=$a.ifIndex; Alias=$a.Name; Guid="$g"; IPv4=$ip; Servers=@($d4.ServerAddresses);
      Servers6=@($d6.ServerAddresses); Static4=[bool]$n4; Static6=[bool]$n6}
  }
)
ConvertTo-Json -InputObject $rows -Depth 5 -Compress
"""


def active_adapters():
    """TODAS as interfaces ativas (inclusive VPN/virtuais e as sem IPv4), não só a principal."""
    _need_windows()
    raw = _ps(COLLECT_ADAPTERS)
    if not raw:
        return []
    data = json.loads(raw)
    if isinstance(data, dict):
        data = [data]
    for a in data:
        a['Servers'] = list(a.get('Servers') or [])
        a['Servers6'] = list(a.get('Servers6') or [])
        a['IPv4'] = a.get('IPv4') or ''
    return data


def choose_dns_targets(adapters):
    """Estratégia principal: loopback atende todos os adaptadores."""
    if not adapters:
        raise RuntimeError('Nenhum adaptador ativo foi encontrado.')
    return {'mode': 'loopback', 'targets': [_target(a, '127.0.0.1') for a in adapters]}


def interface_targets(adapters):
    """Plano alternativo quando 127.0.0.1:53 já está ocupado: cada adaptador usa o próprio IPv4."""
    usable = [a for a in adapters if a.get('IPv4')]
    if not usable:
        raise RuntimeError('Nenhum adaptador ativo com IPv4 utilizável foi encontrado.')
    return {'mode': 'interface', 'targets': [_target(a, a['IPv4']) for a in usable]}


def _target(adapter, address):
    return {'Index': int(adapter['Index']), 'Alias': adapter.get('Alias', ''), 'Guid': adapter.get('Guid', ''),
            'IPv4': address, 'Servers': adapter.get('Servers') or [], 'Servers6': adapter.get('Servers6') or [],
            'Static4': bool(adapter.get('Static4')), 'Static6': bool(adapter.get('Static6')),
            'OwnIPv4': adapter.get('IPv4', '')}


# ---------------------------------------------------------------- backup
def _load_backup():
    if not BACKUP.exists():
        return {'adapters': [], 'policy': None}
    data = json.loads(BACKUP.read_text(encoding='utf-8'))
    if isinstance(data, dict) and 'adapters' in data:
        data.setdefault('policy', None)
        return data
    if isinstance(data, dict):  # formato muito antigo (um adaptador)
        data = [data]
    return {'adapters': data, 'policy': None}


def _save_backup(data):
    BACKUP.parent.mkdir(parents=True, exist_ok=True)
    tmp = BACKUP.with_suffix('.tmp')
    tmp.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding='utf-8')
    tmp.replace(BACKUP)


def _backup_entry(target):
    own = {target.get('OwnIPv4', ''), target.get('IPv4', '')}
    v4 = clean_servers(target.get('Servers'), own)
    v6 = clean_servers(target.get('Servers6'), own)
    # Se só havia endereços nossos (sobra de uma sessão anterior), o original era automático.
    return {'Index': int(target['Index']), 'Alias': target.get('Alias', ''), 'Guid': target.get('Guid', ''),
            'Servers': v4, 'Servers6': v6,
            'Static4': bool(target.get('Static4')) and bool(v4),
            'Static6': bool(target.get('Static6')) and bool(v6)}


def has_backup():
    return BACKUP.exists()


def original_servers():
    """DNS originais (de antes da proteção): usados para nomes locais (router.lan, intranet...)."""
    try:
        data = _load_backup()
    except Exception:
        return []
    seen = []
    for item in data['adapters']:
        for ip in list(item.get('Servers') or []) + list(item.get('Servers6') or []):
            if ip not in seen:
                seen.append(ip)
    return seen


def _set_servers(idx, servers):
    arr = ','.join("'" + _valid_ip(x) + "'" for x in servers)
    _ps(f"Set-DnsClientServerAddress -InterfaceIndex {int(idx)} -ServerAddresses @({arr})")


def flush_dns_cache():
    """Limpa o cache do cliente DNS do Windows (respostas reais antigas ficam lá por horas)."""
    if sys.platform != 'win32':
        return False
    try:
        _ps('Clear-DnsClientCache')
        return True
    except Exception:
        try:
            _ps('ipconfig /flushdns | Out-Null')
            return True
        except Exception:
            return False


# ---------------------------------------------------- política multi-homed
def set_parallel_resolution_policy(disable=True):
    """Desliga a resolução inteligente multi-homed (consultas paralelas a todas as interfaces)."""
    _need_windows()
    data = _load_backup()
    if data['policy'] is None:
        reads = ';'.join(f"$r['{n}'] = (Get-ItemProperty -Path '{POLICY_KEY}' -Name '{n}' -ErrorAction SilentlyContinue).'{n}'"
                         for n in POLICY_VALUES)
        raw = _ps(f"$r=@{{}}; {reads}; ConvertTo-Json -InputObject $r -Compress")
        previous = json.loads(raw) if raw else {}
        data['policy'] = {n: previous.get(n) for n in POLICY_VALUES}
        _save_backup(data)
    if disable:
        sets = ';'.join(f"Set-ItemProperty -Path '{POLICY_KEY}' -Name '{n}' -Value 1 -Type DWord" for n in POLICY_VALUES)
        _ps(f"if(-not (Test-Path '{POLICY_KEY}')){{New-Item -Path '{POLICY_KEY}' -Force | Out-Null}}; {sets}")
    return True


def _restore_policy(policy):
    if not policy:
        return
    for name, old in policy.items():
        if old is None:
            _ps(f"Remove-ItemProperty -Path '{POLICY_KEY}' -Name '{name}' -ErrorAction SilentlyContinue")
        else:
            _ps(f"Set-ItemProperty -Path '{POLICY_KEY}' -Name '{name}' -Value {int(old)} -Type DWord")


# ------------------------------------------------------ aplicar / restaurar
def _apply_target(target, ipv6_loopback):
    _set_servers(target['Index'], [target['IPv4']])
    if ipv6_loopback:
        try:
            _set_servers(target['Index'], ['::1'])
        except Exception:
            pass  # adaptador sem IPv6 habilitado: nada a proteger nele


def enable_local_dns(targets, ipv6_loopback=False):
    _need_windows()
    if not targets:
        raise RuntimeError('Nenhum destino DNS foi selecionado.')
    data = _load_backup()
    known = {int(x['Index']) for x in data['adapters']}
    for target in targets:
        if int(target['Index']) not in known:  # nunca sobrescreve o original já salvo
            data['adapters'].append(_backup_entry(target))
    _save_backup(data)
    try:
        for target in targets:
            _apply_target(target, ipv6_loopback)
        flush_dns_cache()
    except Exception:
        try:
            restore_dns()
        finally:
            raise
    return len(targets)


def reconcile(mode, addresses, ipv6_loopback):
    """Reaplica o DNS local em adaptadores que mudaram ou apareceram depois (VPN, Wi-Fi novo...).

    Retorna a lista de adaptadores corrigidos.
    """
    _need_windows()
    fixed = []
    data = _load_backup()
    known = {int(x['Index']) for x in data['adapters']}
    dirty = False
    for a in active_adapters():
        desired = '127.0.0.1' if mode == 'loopback' else a.get('IPv4')
        if not desired or (mode != 'loopback' and desired not in addresses):
            continue
        need4 = a['Servers'] != [desired]
        v6 = [s.split('%')[0] for s in a['Servers6'] if s.split('%')[0] not in PLACEHOLDER_V6]
        need6 = ipv6_loopback and v6 != ['::1']
        if not (need4 or need6):
            continue
        target = _target(a, desired)
        if int(target['Index']) not in known:
            data['adapters'].append(_backup_entry(target))
            known.add(int(target['Index']))
            dirty = True
        if dirty:
            _save_backup(data)
            dirty = False
        if need4:
            _set_servers(target['Index'], [desired])
        if need6:
            try:
                _set_servers(target['Index'], ['::1'])
            except Exception:
                pass
        fixed.append(a.get('Alias') or str(a['Index']))
    if fixed:
        flush_dns_cache()
    return fixed


def restore_dns():
    if sys.platform != 'win32' or not BACKUP.exists():
        return False
    data = _load_backup()
    errors = []
    for item in data['adapters']:
        idx = int(item['Index'])
        v4, v6 = item.get('Servers') or [], item.get('Servers6') or []
        static4 = item.get('Static4', bool(v4))  # backups antigos: servidores listados = estático
        static6 = item.get('Static6', False)
        try:
            _ps(f'Set-DnsClientServerAddress -InterfaceIndex {idx} -ResetServerAddresses')  # volta ao automático (DHCP)
            if static4 and v4:
                _set_servers(idx, v4)
            if static6 and v6:
                _set_servers(idx, v6)
        except Exception as exc:
            errors.append(f"{item.get('Alias', idx)}: {exc}")
    try:
        _restore_policy(data.get('policy'))
    except Exception as exc:
        errors.append(f'política DNS: {exc}')
    flush_dns_cache()
    if errors:
        raise RuntimeError('Não foi possível restaurar tudo: ' + '; '.join(errors))
    BACKUP.unlink(missing_ok=True)
    return True


# ------------------------------------------------------------ diagnóstico
COLLECT_EXTRA = r"""
$ErrorActionPreference = 'SilentlyContinue'
$k = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient'
$p = Get-ItemProperty -Path $k
$doh = @(Get-DnsClientDohServerAddress | ForEach-Object { $_.ServerAddress })
$nrpt = @(Get-DnsClientNrptRule | ForEach-Object { [pscustomobject]@{Namespace=($_.Namespace -join ','); Servers=($_.NameServers -join ',')} })
$cache = @(Get-DnsClientCache -Entry '*doubleclick.net' | Select-Object -First 5 | ForEach-Object { [pscustomobject]@{Name=$_.Entry; Data=$_.Data} })
[pscustomobject]@{Smart=$p.DisableSmartNameResolution; Reorder=$p.DisableSmartProtocolReordering; Doh=$doh; Nrpt=$nrpt; Cache=$cache} |
  ConvertTo-Json -Depth 5 -Compress
"""


def collect_extra():
    _need_windows()
    raw = _ps(COLLECT_EXTRA)
    data = json.loads(raw) if raw else {}
    for key in ('Doh', 'Nrpt', 'Cache'):
        value = data.get(key)
        data[key] = [] if value is None else (value if isinstance(value, list) else [value])
    return data
