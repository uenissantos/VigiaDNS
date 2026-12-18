"""Lista o que PASSOU pelo filtro (liberado) nos últimos minutos, para decidir o que bloquear.

Uso (com o VigiaDNS aberto ou fechado):
  python tools/relatorio_liberados.py --minutos 10
  python tools/relatorio_liberados.py --bloquear dominio1.com dominio2.net
Gera exports/liberados_AAAAMMDD_HHMMSS.txt. Os "suspeitos" são só uma heurística pelo nome:
revise antes de bloquear.
"""
import argparse
import re
import sqlite3
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
SUSPECT = re.compile(r'(^|[.-])(ads?|adserv\w*|adtech|analytics?|metrics?|track\w*|telemetry|beacon|pixel|'
                     r'stats?|tag(s|manager)?|tm|log(ger|s)?|events?|collect\w*|sdk|rum|insight\w*|banner|'
                     r'doubleclick|syndicat\w*|affiliate|promo)([.-]|\d|$)', re.I)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--minutos', type=int, default=10)
    ap.add_argument('--bloquear', nargs='*')
    args = ap.parse_args()
    from adblock import store
    store.init_db()
    if args.bloquear:
        for d in args.bloquear:
            print('bloqueado:', store.add_domain('blocklist', d))
        print('Pronto. Com o VigiaDNS aberto, a regra vale em segundos.')
        return
    since = (datetime.now(timezone.utc) - timedelta(minutes=args.minutos)).isoformat(timespec='milliseconds')
    con = sqlite3.connect(store.DB_PATH)
    rows = con.execute("SELECT domain, COUNT(*) c FROM events WHERE action='allowed' AND timestamp>=? "
                       "GROUP BY domain ORDER BY c DESC", (since,)).fetchall()
    suspects = [(d, c) for d, c in rows if SUSPECT.search(d)]
    others = [(d, c) for d, c in rows if not SUSPECT.search(d)]
    out = [f'Liberados nos últimos {args.minutos} min: {len(rows)} domínios', '', '== SUSPEITOS (nome sugere anúncio/rastreio) ==']
    out += [f'{c:5d}  {d}' for d, c in suspects]
    out += ['', '== DEMAIS ==']
    out += [f'{c:5d}  {d}' for d, c in others]
    out += ['', 'Para bloquear: python tools/relatorio_liberados.py --bloquear <dominio> [<dominio> ...]']
    store.EXPORT_DIR.mkdir(parents=True, exist_ok=True)
    path = store.EXPORT_DIR / f"liberados_{datetime.now():%Y%m%d_%H%M%S}.txt"
    path.write_text('\n'.join(out), encoding='utf-8')
    print('\n'.join(out[:60]))
    print(f'\nRelatório completo: {path}')


if __name__ == '__main__':
    main()
