# VigiaDNS Independente v0.5.4

Bloqueia anúncios, rastreadores e telemetria no computador inteiro (qualquer app ou navegador) pelo DNS.
Execute `INICIAR_VIGIADNS.bat` (pede administrador). Painel: http://127.0.0.1:8765

## Como a proteção é ativada (nesta ordem)
1. **Porta 53 livre em 127.0.0.1** → servidor DNS local; todas as interfaces ativas (inclusive VPN/virtuais) passam a usar `127.0.0.1` e, para IPv6, `::1` (sem desativar o IPv6).
2. **Só os IPs dos adaptadores estão livres** → o servidor escuta neles.
3. **Porta 53 ocupada** → **modo interceptação (WinDivert)**: consultas DNS que saem do PC são analisadas; as bloqueadas recebem resposta `0.0.0.0`/`::`, as demais seguem intactas. Nenhum servidor extra, nenhuma porta alternativa e **o DNS do Windows não é alterado** (fail‑open: se o programa fechar, o DNS volta a fluir normalmente).
4. **Nada disso é possível** → o painel mostra o motivo (inclusive o processo que usa a porta 53) e nada é alterado.

Por que não "DNS em 5353 + redirecionamento": o Windows não aceita porta customizada no adaptador, e redirecionar pacotes exige tradução nos dois sentidos e evitar laço com o próprio encaminhamento. A interceptação resolve o mesmo problema com menos risco.

## Diagnóstico automático do bloqueio global
Após ativar (e a cada ~1 min), o VigiaDNS testa como o **Windows** resolve nomes — com nomes únicos (sem cache), 8 consultas em paralelo e nomes reais de anúncios — e identifica a causa quando uma resposta externa escapa:
interface fora do filtro · servidor DNS IPv6 do roteador · resolução paralela multi‑homed do Windows · cache antigo · DoH do Windows · regras NRPT.
Em seguida **repara e repete (até 6 rodadas)** até confirmar: limpa o cache, reaplica o DNS em todas as interfaces, desliga a resolução paralela, liga a interceptação. Botão "Diagnosticar e reparar agora" no painel.

## Melhorias de bloqueio
* Resposta de bloqueio completa: A→`0.0.0.0`, AAAA→`::`, HTTPS/SVCB→vazio (o navegador cai nos bloqueados); canário do Firefox (`use-application-dns.net`) para impedir DoH automático.
* **CNAME disfarçado** (`metrics.site.com → x.tracker.net`) é detectado na resposta e bloqueado.
* Opção "Bloquear provedores DoH" para navegadores com DNS seguro manual.
* Nomes locais (`router.lan`, nomes simples, `*.local`, DNS reverso privado) usam o DNS original da rede, não o público.
* Falha do upstream: tenta 1.1.1.1 → 8.8.8.8 → 9.9.9.9; resposta cortada (TC) é refeita por TCP.
* Liberar/bloquear um domínio limpa o cache DNS do Windows na hora.

## Correções desta versão
Cache de regras em memória (antes: vários acessos ao SQLite por consulta) · gravação de eventos em lote com retenção (14 dias/200 mil) · porta 53 era retida após Desativar (o religar falhava) · restaurar DNS tornava o DNS automático em **estático** · backup perdia interfaces que surgiam depois · painel sem proteção contra CSRF/DNS rebinding e com XSS por nome de domínio · status "observed" sobrescrevia "blocked" e contagem em dobro · fechar a janela do console deixava o DNS em 127.0.0.1 sem servidor · spam de log no console · nomes com `_` falhavam na classificação · lista remota com espelho (jsDelivr → GitHub).

## Ver o que passou e bloquear
Aba **Domínios** → filtro "Liberados": cada linha tem o botão **Bloquear**. `RELATORIO_LIBERADOS.bat` gera uma lista do que passou nos últimos 10 min, com suspeitos por nome. Perfil **Máximo** = HaGeZi Pro++.

## Aba "Bloqueados" (v0.5.3)
Só o que foi bloqueado, um registro por domínio, do mais recente para o mais antigo, com hora, **App/navegador**, nº de vezes, motivo e botão **Liberar**. "Começar teste" limpa a lista na tela: abra o site/app, veja o que apareceu e libere um por vez.
O app é descoberto em duas etapas: pela porta de origem da consulta e, quando quem consulta é o serviço DNS do Windows (svchost), pelo log "Microsoft-Windows-DNS-Client/Operational", ligado só enquanto a proteção está ativa e desligado ao desativar (se já estava ligado, é mantido). Quando o Windows não informa, aparece "Windows (serviço DNS)". O **site** de origem não existe no DNS.

## Painel responsivo (v0.5.4)
Ativar/Desativar rodam em segundo plano: o botão reage na hora, mostra o passo atual ("Aplicando o DNS nas interfaces…") e avisa ao terminar. O painel só consulta a aba aberta e a vigilância automática nunca disputa o lock com os botões.

## Limites honestos
DNS sobre TCP e DoH/DoT não são inspecionados (use a opção de bloquear DoH); VPNs que forçam o próprio DNS; anúncios servidos do mesmo domínio do conteúdo (YouTube) não são bloqueáveis por DNS; a política de resolução paralela pode exigir reinício do Windows.

## Restaurar manualmente
`RESTAURAR_DNS.bat` (como administrador). Testes: `python -m unittest discover -s tests -t .`

## Gerar o executável (.exe) — sem terminal
Dê dois cliques em `build_exe.bat`: ele cria o ambiente, instala as dependências e gera
`dist\VigiaDNS\VigiaDNS.exe` (pasta `dist\VigiaDNS` inteira é o programa; os dados ficam ao lado do .exe).
O .exe roda **sem janela de terminal**, pede administrador sozinho e fica na **bandeja do Windows**
(ícone "V" verde = ligado, cinza = desligado): clique abre o painel, e o menu tem
Pausar/Retomar proteção e **Sair** (restaura o DNS e encerra). Fechar o navegador não desliga a proteção.
Detalhes em `LEIA-ME-LEVE-E-EXE.txt`.

## Perfis de bloqueio
Leve / Médio / Alto / Máximo combinam as listas HaGeZi com listas anti-golpe, anti-malware e anti-popup.
Instalação nova começa em **Médio** com "Bloquear provedores DoH" ligado; **Alto** é o equilíbrio recomendado.
