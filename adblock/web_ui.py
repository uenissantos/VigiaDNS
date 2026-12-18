"""Painel web local do VigiaDNS; escuta somente em loopback e exige cabeçalho próprio nas ações.

Proteções: Host fixo (contra DNS rebinding), cabeçalho X-VigiaDNS (um site qualquer
aberto no navegador não consegue enviar POST cross-origin sem preflight) e Origin
conferido. Sem isso, qualquer página poderia desativar o bloqueio ou liberar domínios.
"""
import ctypes
import json
import sys
import threading
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from .capture import WindowsCaptureService
from .list_updater import background_refresh, status as list_status, update_now
from .policy import PROFILES, allowlist_snapshot, get_settings, save_settings
from .protection import Protection
from .store import (add_domain, blocked_events, discovered_domains, flush_events, get_stats, init_db, list_domains, network_flows,
                    network_stats, recent_events, remove_domain)
from .system_dns import BACKUP, flush_dns_cache, restore_dns

ROOT = Path(__file__).resolve().parent.parent
# No .exe o HTML vai embutido (sys._MEIPASS); fora dele, fica em web/.
HTML = Path(getattr(sys, '_MEIPASS', ROOT)) / 'web' / 'index.html'
PORT = 8765
ALLOWED_HOSTS = {f'127.0.0.1:{PORT}', f'localhost:{PORT}'}
ALLOWED_ORIGINS = {f'http://127.0.0.1:{PORT}', f'http://localhost:{PORT}'}


class State:
    def __init__(self):
        self.lock = threading.RLock()
        self.capture = WindowsCaptureService()
        self.protection = Protection()


state = State()


def _flag_allowed(rows, allowed):
    out = []
    for row in rows:
        item = dict(row)
        labels = item['domain'].split('.')
        item['manually_allowed'] = any('.'.join(labels[i:]) in allowed for i in range(len(labels)))
        out.append(item)
    return out


def snapshot(tab='blocked'):
    """Só calcula a lista da aba aberta: menos consultas ao banco e resposta bem menor a cada atualização."""
    allowed = allowlist_snapshot()
    settings = get_settings()
    prot = state.protection.status()
    return {'capture': state.capture.running, 'capture_error': state.capture.error,
            'blocking': prot['active'], 'protection': prot,
            'profile': settings['profile'], 'profile_info': PROFILES[settings['profile']]['description'],
            'settings': {'intercept_extra': settings['intercept_extra'], 'block_doh': settings['block_doh']},
            'lists': list_status(), 'network': network_stats(), 'domains_stats': get_stats(),
            'tab': tab,
            'blocked': _flag_allowed(blocked_events(100), allowed) if tab == 'blocked' else [],
            'domains': _flag_allowed(discovered_domains(300), allowed) if tab == 'domains' else [],
            'flows': [dict(x) for x in network_flows(100)] if tab == 'connections' else [],
            'events': [dict(x) for x in recent_events(50)] if tab == 'events' else [],
            'allowlist': list_domains('allowlist'), 'blocklist': list_domains('blocklist')}


def _flush_later():
    threading.Thread(target=flush_dns_cache, daemon=True).start()


def handle_action(path, data):
    prot = state.protection
    if path == '/api/capture/start':
        state.capture.start()
        return 'Captura iniciada.'
    if path == '/api/capture/stop':
        threading.Thread(target=state.capture.stop, daemon=True).start()  # o stop espera a thread terminar
        return 'Parando a captura…'
    if path == '/api/profile':
        profile = data.get('profile')
        if profile not in PROFILES:
            raise ValueError('Perfil inválido.')
        save_settings(profile=profile)
        threading.Thread(target=lambda: update_now(profile), daemon=True).start()
        _flush_later()
        return 'Perfil atualizado. A lista correspondente será atualizada automaticamente.'
    if path == '/api/settings':
        changes = {k: bool(data[k]) for k in ('intercept_extra', 'block_doh') if k in data}
        save_settings(**changes)
        _flush_later()
        return 'Configuração salva.'
    if path == '/api/lists/update':
        profile = get_settings()['profile']
        threading.Thread(target=lambda: update_now(profile), daemon=True).start()
        return 'Atualização da lista iniciada em segundo plano.'
    if path == '/api/blocking/enable':
        prot.start_enable(on_done=lambda ok: save_settings(blocking_enabled=True) if ok else None)
        return 'Ativando a proteção…'
    if path == '/api/blocking/disable':
        prot.start_disable(on_done=lambda ok: save_settings(blocking_enabled=False) if ok else None)
        return 'Restaurando o DNS original…'
    if path == '/api/diagnostic/run':
        if not prot.active:
            raise RuntimeError('Ative a proteção antes de diagnosticar.')
        threading.Thread(target=prot.verify_and_repair, daemon=True).start()
        return 'Diagnóstico iniciado; repete e repara automaticamente até confirmar.'
    if path in ('/api/domain/allow', '/api/domain/reblock', '/api/domain/block', '/api/domain/unblock'):
        domain = str(data.get('domain', '')).strip()
        if path == '/api/domain/allow':
            add_domain('allowlist', domain)
            result = f'{domain} liberado manualmente.'
        elif path == '/api/domain/reblock':
            remove_domain('allowlist', domain)
            result = f'Exceção removida; {domain} voltou a seguir o perfil.'
        elif path == '/api/domain/block':
            add_domain('blocklist', domain)
            result = f'Regra personalizada salva para {domain}.'
        else:
            remove_domain('blocklist', domain)
            result = f'Regra personalizada removida de {domain}.'
        _flush_later()  # sem isso o Windows continua com a resposta antiga em cache
        return result
    raise LookupError(path)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _headers(self, status, ctype, size):
        self.send_response(status)
        self.send_header('Content-Type', ctype)
        self.send_header('Content-Length', str(size))
        self.send_header('Cache-Control', 'no-store')
        self.send_header('X-Content-Type-Options', 'nosniff')
        self.send_header('Content-Security-Policy',
                         "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'")
        self.end_headers()

    def send_json(self, data, status=200):
        raw = json.dumps(data, ensure_ascii=False, default=str).encode()
        self._headers(status, 'application/json; charset=utf-8', len(raw))
        self.wfile.write(raw)

    def _trusted(self, post):
        if self.headers.get('Host', '') not in ALLOWED_HOSTS:
            return False
        if post:
            if self.headers.get('X-VigiaDNS') != '1':
                return False
            origin = self.headers.get('Origin')
            if origin and origin not in ALLOWED_ORIGINS:
                return False
        return True

    def do_GET(self):
        if not self._trusted(False):
            self.send_error(403)
            return
        route, _, query = self.path.partition('?')
        if route == '/api/state':
            tab = 'blocked'
            for part in query.split('&'):
                if part.startswith('tab=') and part[4:] in ('blocked', 'domains', 'connections', 'events'):
                    tab = part[4:]
            self.send_json(snapshot(tab))
        elif self.path in ('/', '/index.html'):
            raw = HTML.read_bytes()
            self._headers(200, 'text/html; charset=utf-8', len(raw))
            self.wfile.write(raw)
        else:
            self.send_error(404)

    def do_POST(self):
        if not self._trusted(True):
            self.send_json({'ok': False, 'error': 'Requisição não autorizada.'}, 403)
            return
        try:
            size = min(int(self.headers.get('Content-Length', '0')), 65536)
            data = json.loads(self.rfile.read(size) or b'{}')
            with state.lock:
                message = handle_action(self.path, data)
            self.send_json({'ok': True, 'message': message})
        except LookupError:
            self.send_error(404)
        except Exception as exc:
            self.send_json({'ok': False, 'error': str(exc)}, 400)


def _shutdown_everything():
    try:
        state.capture.stop()
    except Exception:
        pass
    try:
        state.protection.shutdown()
    except Exception as exc:
        print('ATENÇÃO: restauração DNS falhou:', exc)
    try:
        flush_events(3)
    except Exception:
        pass


def _install_console_handler():
    """Fechar a janela do console (X) não dispara finally/KeyboardInterrupt: restaura o DNS aqui."""
    if sys.platform != 'win32':
        return
    handler_type = ctypes.WINFUNCTYPE(ctypes.c_int, ctypes.c_uint)

    def on_event(event):
        if event in (0, 1, 2, 5, 6):  # CTRL_C, CTRL_BREAK, CLOSE, LOGOFF, SHUTDOWN
            _shutdown_everything()
        return 0

    state._console_cb = handler_type(on_event)  # mantém referência viva
    ctypes.windll.kernel32.SetConsoleCtrlHandler(state._console_cb, True)


def _start_tray(url, server):
    """Ícone na bandeja: abrir painel, status, pausar/retomar e sair."""
    try:
        from .tray import start_tray
        prot = state.protection

        def toggle_pause():
            try:
                if prot.active:
                    prot.start_disable(on_done=lambda ok: save_settings(blocking_enabled=False) if ok else None)
                else:
                    prot.start_enable(on_done=lambda ok: save_settings(blocking_enabled=True) if ok else None)
            except Exception as exc:
                print('Bandeja: pausar/retomar falhou:', exc)

        def on_exit():
            threading.Thread(target=_exit_from_tray, args=(server,), daemon=True).start()

        start_tray(
            open_panel=lambda: webbrowser.open(url),
            status_text=lambda: 'proteção ligada' if prot.active else 'proteção desligada',
            is_active=lambda: prot.active,
            toggle_pause=toggle_pause,
            on_exit=on_exit,
        )
    except Exception as exc:
        print('Bandeja indisponível:', exc)


def _exit_from_tray(server):
    _shutdown_everything()
    server.shutdown()


def run_app():
    init_db()
    background_refresh()
    # Recupera DNS pendente após queda de energia/encerramento forçado.
    if BACKUP.exists():
        try:
            restore_dns()
            print('Backup DNS pendente restaurado antes de iniciar.')
        except Exception as exc:
            print('ATENÇÃO: não foi possível restaurar o DNS anterior:', exc)
    url = f'http://127.0.0.1:{PORT}'
    try:
        server = ThreadingHTTPServer(('127.0.0.1', PORT), Handler)
    except OSError:
        print(f'O painel já parece estar aberto em {url} (porta {PORT} ocupada).')
        webbrowser.open(url)
        return
    server.daemon_threads = True
    _install_console_handler()
    print('VigiaDNS aberto em', url)
    webbrowser.open(url)
    _start_tray(url, server)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        _shutdown_everything()
        server.server_close()
