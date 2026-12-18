"""Lógica DNS pura (sem rede): resposta de bloqueio e detecção de CNAME disfarçado.

Usada pelo servidor DNS local e pelo interceptor WinDivert, para que os dois
modos bloqueiem exatamente da mesma forma.
"""
from dnslib import DNSRecord, DNSHeader, RR, QTYPE, RCODE, A, AAAA

# Firefox consulta este nome antes de ativar DoH automático; NXDOMAIN = "não ative".
DOH_CANARY = 'use-application-dns.net'
BLOCK_TTL = 30


def qname_of(record):
    return str(record.q.qname).rstrip('.').lower()


def build_block_reply(msg, canary=False):
    """Resposta de bloqueio para uma consulta (ou para uma resposta a ser substituída).

    A -> 0.0.0.0, AAAA -> ::, demais tipos (HTTPS/SVCB, TXT...) -> NOERROR vazio,
    o que faz o navegador cair direto para A/AAAA já bloqueados.
    """
    header = DNSHeader(id=msg.header.id, qr=1, rd=msg.header.rd, ra=1)
    reply = DNSRecord(header, q=msg.q)
    if canary:
        reply.header.rcode = RCODE.NXDOMAIN
        return reply
    if msg.q.qtype == QTYPE.A:
        reply.add_answer(RR(msg.q.qname, QTYPE.A, rdata=A('0.0.0.0'), ttl=BLOCK_TTL))
    elif msg.q.qtype == QTYPE.AAAA:
        reply.add_answer(RR(msg.q.qname, QTYPE.AAAA, rdata=AAAA('::'), ttl=BLOCK_TTL))
    return reply


def cname_targets(msg):
    return [str(rr.rdata.label).rstrip('.').lower() for rr in msg.rr if rr.rtype == QTYPE.CNAME]


def find_cloaked(msg, classify):
    """Procura rastreador escondido atrás de CNAME (ex.: metrics.site.com -> x.tracker.net).

    Retorna (alvo, motivo) do primeiro alvo bloqueado, ou None.
    """
    for target in cname_targets(msg):
        action, reason = classify(target)
        if action == 'blocked':
            return target, reason
    return None


def inspect_query(payload, classify):
    """Decide o que fazer com uma consulta DNS crua.

    Retorna None (não é uma consulta DNS válida: deixar passar) ou
    (acao, qname, qtype, motivo, resposta_forjada_ou_None).
    """
    try:
        msg = DNSRecord.parse(payload)
    except Exception:
        return None
    if msg.header.qr or msg.header.opcode != 0 or not msg.questions:
        return None
    qname = qname_of(msg)
    qtype = QTYPE.get(msg.q.qtype, str(msg.q.qtype))
    if qname == DOH_CANARY:
        return 'blocked', qname, qtype, 'Canário DoH (Firefox): DNS criptografado automático desativado', \
            build_block_reply(msg, canary=True).pack()
    action, reason = classify(qname)
    if action == 'blocked':
        return 'blocked', qname, qtype, reason, build_block_reply(msg).pack()
    return 'allowed', qname, qtype, reason, None


def inspect_response(payload, classify):
    """Se a resposta contém CNAME para domínio bloqueado, devolve (qname, qtype, alvo, motivo, resposta_forjada)."""
    try:
        msg = DNSRecord.parse(payload)
    except Exception:
        return None
    if not msg.header.qr or msg.header.tc or not msg.rr or not msg.questions:
        return None
    found = find_cloaked(msg, classify)
    if not found:
        return None
    target, reason = found
    qtype = QTYPE.get(msg.q.qtype, str(msg.q.qtype))
    return qname_of(msg), qtype, target, reason, build_block_reply(msg).pack()
