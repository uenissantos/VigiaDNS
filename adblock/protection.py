"""Orquestra a proteção: servidor DNS local, interceptor WinDivert, DNS do Windows e verificação.

Ordem de decisão ao ativar (e o que nunca acontece):
1. 127.0.0.1:53 livre            -> servidor local + DNS do Windows aponta para ele (IPv4 e ::1).
2. só o IPv4 dos adaptadores livre -> servidor nesses endereços.
3. porta 53 ocupada em tudo       -> modo interceptação (WinDivert); o DNS do Windows NÃO é alterado.
4. nada disso funciona            -> erro com o motivo (e o processo dono da porta); nada é alterado.
Depois de ativar, o diagnóstico roda sozinho, repara e repete até confirmar o bloqueio global.
"""
import socket
import threading
import time

from . import attribution, store
from .diagnostics import direct_lookup, run_diagnostic, system_lookup
from .dns_server import DnsFilterService
from .interceptor import DnsInterceptor
from .policy import get_settings
from .system_dns import (active_adapters, choose_dns_targets, collect_extra, enable_local_dns, flush_dns_cache,
                         interface_targets, original_servers, reconcile, restore_dns,
                         set_parallel_resolution_policy)


def port_owner(port=53):
    """Quem está usando a porta (para explicar o conflito ao usuário)."""
    try:
        import psutil
        owners = set()
        for c in psutil.net_connections(kind='inet'):
            if c.laddr and c.laddr.port == port and (c.status in ('LISTEN', 'NONE') or c.type == socket.SOCK_DGRAM):
                name = ''
                try:
                    name = psutil.Process(c.pid).name() if c.pid else ''
                except Exception:
                    pass
                owners.add(f'{name or "processo desconhecido"} (PID {c.pid or "?"}) em {c.laddr.ip}:{port}')
        return sorted(owners)
    except Exception:
        return []


class Protection:
    def __init__(self):
        self.lock = threading.RLock()
        self.dns = DnsFilterService()
        self.interceptor = DnsInterceptor()
        self.active = False
        self.mode = ''
        self.ipv6 = False
        self.notes = []
        self.port_owners = []
        self.last_error = ''
        self.last_message = ''
        self.busy = ''
        self._busy_lock = threading.Lock()
        self._cancel_verify = False
        self.diag = {'state': 'idle', 'round': 0, 'rounds': 0, 'result': None, 'log': []}
        self._orig = []
        self._log_was_enabled = None
        self._stop = threading.Event()
        self._verify_lock = threading.Lock()

    # ------------------------------------------------- operações assíncronas
    def _step(self, text):
        if self.busy:
            self.busy = text

    def _run_async(self, label, fn, on_done=None):
        """Roda ativar/desativar em segundo plano para o painel responder na hora ao clique."""
        with self._busy_lock:
            if self.busy:
                raise RuntimeError(f'Operação em andamento: {self.busy}')
            self.busy = label
        self.last_error = ''
        self.last_message = ''

        def work():
            ok = False
            try:
                self.last_message = str(fn() or '')
                ok = True
            except Exception as exc:
                self.last_error = str(exc)
            finally:
                self.busy = ''
                if on_done:
                    try:
                        on_done(ok)
                    except Exception:
                        pass

        threading.Thread(target=work, name='VigiaDNS-Operation', daemon=True).start()

    def start_enable(self, on_done=None):
        self._run_async('Ativando a proteção…', self.enable, on_done)

    def start_disable(self, on_done=None):
        self._run_async('Restaurando o DNS…', self.disable, on_done)

    # ------------------------------------------------------------ ativar
    def enable(self):
        with self.lock:
            if self.active:
                return 'A proteção já está ativa.'
            self.notes, self.last_error = [], ''
            self._cancel_verify = False
            self._step('Lendo adaptadores de rede…')
            adapters = active_adapters()
            if not adapters:
                raise RuntimeError('Nenhum adaptador de rede ativo foi encontrado. Nada foi alterado.')
            self._step('Verificando a porta 53…')
            self.port_owners = port_owner(53)
            selected, reasons = None, []
            self._step('Iniciando o servidor DNS local…')
            try:
                self.dns.start(addresses=['127.0.0.1'], port=53, mode='loopback',
                               local_upstreams=lambda: self._orig, optional=('::1',))
                selected = choose_dns_targets(adapters)
            except Exception as exc:
                reasons.append(f'127.0.0.1:53 — {exc}')
            if selected is None:
                try:
                    plan = interface_targets(adapters)
                    ips = list(dict.fromkeys(t['IPv4'] for t in plan['targets']))
                    self.dns.start(addresses=ips, port=53, mode='interface', local_upstreams=lambda: self._orig)
                    selected = plan
                except Exception as exc:
                    reasons.append(f'IPv4 dos adaptadores — {exc}')
            if selected is not None:
                self._enable_with_local_server(selected)
            else:
                self._enable_interceptor_only(reasons)
            self._step('Finalizando…')
            self._start_attribution()
            store.set_filter_active(True)
            self.active = True
            self._stop.clear()
            threading.Thread(target=self._watchdog, name='VigiaDNS-Watchdog', daemon=True).start()
            threading.Thread(target=self._first_verify, name='VigiaDNS-Verify', daemon=True).start()
            return self.describe()

    def _start_attribution(self):
        """Liga o log do Cliente DNS (para saber qual app consultou) e o resolvedor de processo."""
        try:
            self._log_was_enabled = attribution.log_is_enabled()
            if not self._log_was_enabled and not attribution.set_log_enabled(True):
                self.notes.append('Não foi possível ligar o log do Cliente DNS: o app de origem pode aparecer como '
                                  '"Windows (serviço DNS)".')
        except Exception as exc:
            self.notes.append(f'Identificação do app indisponível: {exc}')
        store.set_process_resolver(attribution.Attributor())

    def _stop_attribution(self):
        store.set_process_resolver(None)
        try:
            if self._log_was_enabled is False:
                attribution.set_log_enabled(False)
        except Exception:
            pass
        self._log_was_enabled = None

    def _enable_with_local_server(self, selected):
        self._step('Aplicando o DNS nas interfaces…')
        self.ipv6 = '::1' in self.dns.listen_addresses
        try:
            count = enable_local_dns(selected['targets'], ipv6_loopback=self.ipv6)
        except Exception:
            self.dns.stop()
            raise
        self.mode = selected['mode']
        self._orig = original_servers()
        if self.dns.skipped:
            self.notes.append('IPv6 ([::1]:53) indisponível: ' + '; '.join(self.dns.skipped) +
                              '. As consultas IPv6 externas serão tratadas pela interceptação.')
        self._step('Ajustando a resolução paralela do Windows…')
        try:
            set_parallel_resolution_policy(True)
        except Exception as exc:
            self.notes.append(f'Não foi possível desativar a resolução paralela do Windows: {exc}')
        if get_settings()['intercept_extra']:
            self._step('Ligando a interceptação…')
            try:
                self.interceptor.start()
            except Exception as exc:
                self.notes.append(f'Interceptação complementar indisponível (apps com DNS fixo podem escapar): {exc}')
        self.notes.append(f'DNS local aplicado em {count} interface(s).')

    def _enable_interceptor_only(self, reasons):
        owners = ('Porta 53 ocupada por: ' + '; '.join(self.port_owners) + '. ') if self.port_owners else ''
        try:
            self.interceptor.start()
        except Exception as exc:
            raise RuntimeError(f'{owners}Não foi possível assumir o DNS com segurança. '
                               f'Tentativas: {" | ".join(reasons)}. Interceptação: {exc}. '
                               'O DNS do Windows NÃO foi alterado.')
        self.mode = 'interceptor'
        self.notes.append(owners + 'Modo interceptação ativo: o DNS do Windows não foi alterado e nenhum '
                          'servidor extra precisou de porta.')

    # ---------------------------------------------------------- desativar
    def disable(self):
        self._cancel_verify = True
        with self.lock:
            self._stop.set()
            self._step('Restaurando o DNS original…')
            try:
                restore_dns()  # se falhar, o servidor local continua rodando (senão a internet cai)
            except Exception as exc:
                self._stop.clear()
                raise RuntimeError(f'{exc}. O filtro local foi mantido ativo para não derrubar sua conexão; '
                                   'execute RESTAURAR_DNS.bat como administrador.')
            self.dns.stop()
            self.interceptor.stop()
            self._stop_attribution()
            store.set_filter_active(False)
            self.active, self.mode, self.ipv6 = False, '', False
            self.diag = {'state': 'idle', 'round': 0, 'rounds': 0, 'result': None, 'log': []}
            return 'DNS original restaurado e interceptação encerrada.'

    def _failsafe(self, reason):
        """Servidor local morreu: devolve o DNS ao normal para não deixar o PC sem internet."""
        try:
            restore_dns()
        except Exception as exc:
            reason += f' (falha ao restaurar: {exc}; use RESTAURAR_DNS.bat)'
        self.dns.stop()
        self.interceptor.stop()
        self._stop_attribution()
        store.set_filter_active(False)
        self.active, self.mode, self.ipv6 = False, '', False
        self.last_error = reason
        self._stop.set()

    # ---------------------------------------------------------- vigilância
    def _watchdog(self):
        tick = 0
        while not self._stop.wait(30):
            tick += 1
            try:
                # nunca disputa o lock com ativar/desativar: se estiverem rodando, pula este ciclo
                if self.lock.acquire(blocking=False):
                    try:
                        if not self.active:
                            return
                        if self.mode in ('loopback', 'interface'):
                            if not self.dns.alive():
                                self._failsafe('O servidor DNS local parou; o DNS do Windows foi restaurado.')
                                return
                            fixed = reconcile(self.mode, self.dns.listen_addresses, self.ipv6)
                            if fixed:
                                self.notes.append('DNS local reaplicado em: ' + ', '.join(fixed))
                        elif not self.interceptor.alive():
                            self._failsafe('A interceptação parou; o Windows continua com o DNS original.')
                            return
                    finally:
                        self.lock.release()
                # Diagnóstico completo a cada ~15 min (antes 1 min: limpava o cache DNS
                # do Windows toda hora e forçava re-resolver tudo, deixando a navegação lenta).
                if tick % 30 == 0 and not self.busy:
                    self.verify_and_repair(max_rounds=2, delay=2.0)
            except Exception as exc:
                self.notes.append(f'Vigilância: {exc}')

    def _first_verify(self):
        time.sleep(1.5)
        try:
            self.verify_and_repair()
        except Exception as exc:
            self.diag = {**self.diag, 'state': 'error', 'log': self.diag['log'] + [f'Erro no diagnóstico: {exc}']}

    # ------------------------------------------------- diagnóstico + reparo
    def _env(self):
        return {'flush': flush_dns_cache, 'adapters': active_adapters, 'extra': collect_extra,
                'lookup_system': system_lookup, 'lookup_direct': direct_lookup, 'seen': store.last_action}

    def _ctx(self):
        return {'mode': self.mode, 'addresses': list(self.dns.listen_addresses), 'ipv6_loopback': self.ipv6,
                'interceptor': self.interceptor.running}

    def _repair(self, repairs):
        done = []
        if 'reapply_dns' in repairs and self.mode in ('loopback', 'interface'):
            fixed = reconcile(self.mode, self.dns.listen_addresses, self.ipv6)
            done.append('DNS local reaplicado em: ' + (', '.join(fixed) if fixed else 'nenhuma interface precisou'))
        if 'disable_parallel' in repairs and self.mode in ('loopback', 'interface'):
            try:
                set_parallel_resolution_policy(True)
                done.append('Resolução paralela multi-homed desativada (pode exigir reinício do Windows)')
            except Exception as exc:
                done.append(f'Não foi possível desativar a resolução paralela: {exc}')
        if 'enable_interceptor' in repairs and not self.interceptor.running:
            try:
                self.interceptor.start()
                done.append('Interceptação WinDivert ligada para cobrir DNS externo/IPv6')
            except Exception as exc:
                done.append(f'Interceptação indisponível: {exc}')
        if flush_dns_cache():
            done.append('Cache DNS do Windows limpo')
        return done

    def verify_and_repair(self, max_rounds=6, delay=3.0):
        if not self._verify_lock.acquire(blocking=False):
            return self.diag
        try:
            log = []
            previous = self.diag.get('result')  # mantém o último resultado visível enquanto roda de novo
            self.diag = {'state': 'running', 'round': 0, 'rounds': max_rounds, 'result': previous, 'log': log}
            for i in range(1, max_rounds + 1):
                if self._cancel_verify:
                    self.diag['state'] = 'idle'
                    return self.diag
                self.diag['round'] = i
                result = run_diagnostic(self._ctx(), self._env())
                self.diag['result'] = result
                if result['ok']:
                    log.append(f'Rodada {i}: bloqueio global confirmado.')
                    self.diag['state'] = 'ok'
                    return self.diag
                log.append(f"Rodada {i}: falhou — {'; '.join(result['causes']) or 'causa não identificada'}")
                if i == max_rounds or self._cancel_verify:
                    break
                if self.lock.acquire(blocking=False):
                    try:
                        log.extend(f'  ↳ {line}' for line in self._repair(result['repairs']))
                    finally:
                        self.lock.release()
                else:
                    log.append('  ↳ Reparo adiado: ativação/desativação em andamento.')
                time.sleep(delay)
            self.diag['state'] = 'failed'
            log.append('Bloqueio global NÃO confirmado. Veja as causas acima (VPN, DoH do Windows/navegador, '
                       'regras NRPT ou reinício pendente).')
            return self.diag
        finally:
            self._verify_lock.release()

    # ------------------------------------------------------------- estado
    def describe(self):
        labels = {'loopback': 'loopback (127.0.0.1)', 'interface': 'endereço de cada adaptador',
                  'interceptor': 'interceptação WinDivert (DNS do Windows intacto)'}
        return f'Proteção ativada — modo: {labels.get(self.mode, self.mode)}.'

    def status(self):
        return {'active': self.active, 'mode': self.mode, 'addresses': list(self.dns.listen_addresses),
                'ipv6': self.ipv6, 'notes': self.notes[-8:], 'port_owners': self.port_owners,
                'busy': self.busy, 'message': self.last_message, 'last_error': self.last_error, 'diagnostic': self.diag,
                'interceptor': {'running': self.interceptor.running, 'error': self.interceptor.error,
                                'stats': dict(self.interceptor.stats)}}

    def shutdown(self):
        """Chamado ao fechar o programa (inclusive pelo fechamento do console)."""
        if self.active:
            try:
                self._stop.set()
                restore_dns()
            finally:
                self.dns.stop()
                self.interceptor.stop()
                self.active = False
