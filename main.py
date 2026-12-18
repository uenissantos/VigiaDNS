"""Entrada do VigiaDNS.

Sem terminal: o .exe é gerado com --noconsole (ver VigiaDNS.spec), então
nenhuma janela preta aparece. Sem console, sys.stdout/stderr são None no
Windows; aqui eles são redirecionados para logs/vigiadns.log (com rotação),
para nada quebrar e os erros ficarem registrados.

Debug: rode com --console (python main.py --console) para ver as mensagens
no terminal como antes.
"""
import os
import sys
from pathlib import Path


def _home() -> Path:
    if os.environ.get("VIGIADNS_HOME"):
        return Path(os.environ["VIGIADNS_HOME"])
    if getattr(sys, "frozen", False):
        return Path(sys.executable).resolve().parent
    return Path(__file__).resolve().parent


def _redirect_output_to_log() -> None:
    log_dir = _home() / "logs"
    try:
        log_dir.mkdir(parents=True, exist_ok=True)
        log_path = log_dir / "vigiadns.log"
        if log_path.exists() and log_path.stat().st_size > 1024 * 1024:
            os.replace(log_path, log_dir / "vigiadns.log.1")
        stream = open(log_path, "a", encoding="utf-8", buffering=1)
    except OSError:
        stream = open(os.devnull, "w", encoding="utf-8")
    sys.stdout = stream
    sys.stderr = stream


def main() -> None:
    if "--console" not in sys.argv[1:]:
        _redirect_output_to_log()
    from adblock.web_ui import run_app

    run_app()


if __name__ == "__main__":
    main()
