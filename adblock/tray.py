"""Ícone na bandeja do Windows (perto do relógio).

Sem terminal e com o painel no navegador, é o sinal de que o VigiaDNS está
ligado. Clique no ícone abre o painel; menu com status, pausar/retomar a
proteção e sair. Leve: pystray + ícone desenhado em memória (sem arquivo).
Se pystray/Pillow não estiverem disponíveis, o programa segue sem bandeja.
"""
import threading


def _make_icon_image(active=True):
    from PIL import Image, ImageDraw
    img = Image.new("RGBA", (64, 64), (0, 0, 0, 0))
    d = ImageDraw.Draw(img)
    color = (25, 135, 84, 255) if active else (120, 120, 120, 255)  # verde / cinza
    d.rounded_rectangle([4, 4, 60, 60], radius=14, fill=color)
    d.polygon([(18, 16), (32, 50), (46, 16), (38, 16), (32, 36), (26, 16)], fill=(255, 255, 255, 255))
    return img


def start_tray(open_panel, status_text, is_active, toggle_pause, on_exit):
    """Sobe a bandeja numa thread. Retorna o ícone ou None se indisponível."""
    try:
        import pystray
    except Exception as exc:
        print("Bandeja indisponível (pystray):", exc)
        return None

    def refresh(icon):
        try:
            icon.icon = _make_icon_image(is_active())
            icon.title = "VigiaDNS — " + status_text()
            icon.update_menu()
        except Exception:
            pass

    def on_open(icon, item):
        open_panel()

    def on_toggle(icon, item):
        toggle_pause()
        refresh(icon)

    def on_quit(icon, item):
        icon.stop()
        on_exit()

    menu = pystray.Menu(
        pystray.MenuItem(lambda item: "Status: " + status_text(), None, enabled=False),
        pystray.MenuItem("Abrir painel", on_open, default=True),
        pystray.MenuItem(lambda item: "Pausar proteção" if is_active() else "Retomar proteção", on_toggle),
        pystray.Menu.SEPARATOR,
        pystray.MenuItem("Sair", on_quit),
    )
    icon = pystray.Icon("VigiaDNS", _make_icon_image(is_active()),
                        "VigiaDNS — " + status_text(), menu)

    def watchdog():
        # Atualiza cor/status a cada 10 s (barato; só redesenha se mudou).
        last = None
        while True:
            threading.Event().wait(10)
            cur = is_active()
            if cur != last:
                last = cur
                refresh(icon)

    threading.Thread(target=icon.run, name="VigiaDNS-Tray", daemon=True).start()
    threading.Thread(target=watchdog, name="VigiaDNS-TrayStatus", daemon=True).start()
    return icon
