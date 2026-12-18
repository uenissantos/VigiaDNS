# Validação da captura automática

## Teste de funcionamento
1. Inicie o programa elevado pelo BAT.
2. Clique em Iniciar captura automática.
3. Abra um navegador e acesse páginas diferentes.
4. Abra um aplicativo que use internet.
5. Aguarde a atualização da tabela.
6. Verifique se o contador de pacotes, IPs e fluxos aumenta.
7. Confirme que nomes aparecem quando o tráfego usa DNS convencional ou SNI TLS visível.

## Interpretação
- Pacotes/IPs/fluxos aumentam, mas domínios não: a captura funciona; os nomes estão ocultos, já em cache, ou o app usa DoH/QUIC/VPN/IP direto.
- Nada aumenta: driver não iniciou, falta elevação, o antivírus bloqueou o driver ou não há tráfego de rede durante o teste.
- Domínio aparece sem processo: a captura está funcionando; a associação ao socket/PID não estava disponível na consulta.
- Não use o número de IPs como número de anúncios. CDN e IPs compartilhados atendem vários serviços.
