"""Descobre qual app/navegador fez cada consulta bloqueada (melhor esforço, sem travar o DNS).

Dois caminhos, nesta ordem:
1. Porta de origem da consulta -> processo dono do socket (psutil). Funciona para quem consulta o filtro
   direto (ex.: Chrome/Edge com resolvedor próprio).
2. A maioria dos apps pergunta ao serviço "Cliente DNS" do Windows (svchost.exe), que consulta por eles.
   Nesse caso lemos o log "Microsoft-Windows-DNS-Client/Operational" (evento 3006), onde o Windows registra
   o PID de quem chamou o DNS. O log é ligado enquanto a proteção está ativa.
Se nada identificar, a coluna fica como "Windows (serviço DNS)" ou vazia: a informação não existe.
Roda na thread de gravação de eventos, nunca no caminho da resposta DNS.
"""
import json
import os
import subprocess
import sys
import time

LOG_NAME = 'Microsoft-Windows-DNS-Client/Operational'
GENERIC = {'svchost.exe', 'svchost'}
GENERIC_LABEL = 'Windows (serviço DNS)'


def _ps(script, timeout=15):
    p = subprocess.run(['powershell.exe', '-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass',
                        '-Command', script], capture_output=True, text=True, timeout=timeout)
    return p.stdout.strip()


# ------------------------------------------------------------- log do Windows
def log_is_enabled():
    if sys.platform != 'win32':
        return False
    out = subprocess.run(['wevtutil', 'gl', LOG_NAME], capture_output=True, text=True).stdout
    return any(line.strip().lower().startswith('enabled:') and 'true' in line.lower() for line in out.splitlines())


def set_log_enabled(enabled):
    if sys.platform != 'win32':
        return False
    return subprocess.run(['wevtutil', 'sl', LOG_NAME, f'/e:{"true" if enabled else "false"}'],
                          capture_output=True, text=True).returncode == 0


def etw_recent(seconds=20):
    """{dominio_minusculo: pid} das consultas mais recentes registradas pelo Cliente DNS."""
    if sys.platform != 'win32':
        return {}
    script = (f"$s=(Get-Date).AddSeconds(-{int(seconds)}); "
              f"$r=@(Get-WinEvent -FilterHashtable @{{LogName='{LOG_NAME}';Id=3006;StartTime=$s}} -ErrorAction SilentlyContinue | "
              "ForEach-Object { [pscustomobject]@{N=[string]$_.Properties[0].Value; P=[int]$_.ProcessId; T=$_.TimeCreated.Ticks} }); "
              "ConvertTo-Json -InputObject $r -Compress")
    try:
        data = json.loads(_ps(script) or '[]')
    except Exception:
        return {}
    if isinstance(data, dict):
        data = [data]
    result = {}
    for item in sorted(data, key=lambda x: x.get('T', 0)):  # o mais recente vence
        result[str(item.get('N', '')).lower().rstrip('.')] = int(item.get('P', 0))
    return result


# ------------------------------------------------------------ socket -> processo
def pid_for_client(ip, port):
    try:
        import psutil
    except Exception:
        return None
    try:
        conns = psutil.net_connections(kind='inet')  # uma varredura só (antes: udp + tcp)
    except Exception:
        return None
    for c in conns:
        if c.pid and c.laddr and c.laddr.port == port:
            return c.pid
    return None


def name_of(pid):
    try:
        import psutil
        return psutil.Process(pid).name()
    except Exception:
        return ''


class Attributor:
    def __init__(self, pid_lookup=pid_for_client, name_lookup=name_of, etw=etw_recent, own_pid=None):
        self.pid_lookup, self.name_lookup, self.etw = pid_lookup, name_lookup, etw
        self.own_pid = own_pid or os.getpid()
        self._etw_cache = ({}, 0.0)

    def _etw(self):
        data, at = self._etw_cache
        if time.monotonic() - at > 5.0:  # PowerShell é pesado: no máximo uma chamada a cada 5 s
            data = self.etw()
            self._etw_cache = (data, time.monotonic())
        return data

    def __call__(self, items):
        """items: [(indice, dominio, (ip, porta))] -> {indice: nome}."""
        direct, result, need_log = {}, {}, []
        for idx, domain, client in items:
            key = tuple(client)
            if key not in direct:
                pid = self.pid_lookup(key[0], key[1]) if len(key) == 2 else None
                direct[key] = pid if pid != self.own_pid else None
            pid = direct[key]
            name = self.name_lookup(pid) if pid else ''
            if name and name.lower() not in GENERIC:
                result[idx] = name
            else:
                need_log.append((idx, domain, name))
        if need_log:
            recent = self._etw()
            for idx, domain, name in need_log:
                pid = recent.get(str(domain).lower().rstrip('.'))
                found = self.name_lookup(pid) if pid and pid != self.own_pid else ''
                if found and found.lower() not in GENERIC:
                    result[idx] = found
                elif name:
                    result[idx] = GENERIC_LABEL
        return result
