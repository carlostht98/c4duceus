# Roadmap

## Community (este repositório, GPL-3.0)

- [x] Pipeline modular com perfis quick/normal/full
- [x] Escopo em YAML com confirmação de autorização
- [x] Recon passivo (WHOIS/RDAP, DNS, crt.sh, subfinder, amass)
- [x] Descoberta de hosts e varredura de portas (nmap, masscan, fallback em Python)
- [x] Enumeração por serviço e web
- [x] Fingerprinting e correlação com NVD + CISA KEV
- [x] Relatórios JSON/Markdown/HTML, hooks e plugins
- [ ] Varredura UDP (top 20) e SNMP
- [ ] Screenshots de serviços web (gowitness)
- [ ] Integração com nuclei restrita a templates informativos/de exposição
- [ ] Retomada de scans interrompidos a partir do `state.json`
- [ ] Execução paralela de hosts

## Pro (ideias reservadas para uma edição comercial)

- Interface web multiusuário com histórico de engajamentos
- Varreduras agendadas e diff entre execuções (monitoramento de superfície de ataque)
- Notificações (Slack, Teams, e-mail) para novos hosts, portas e achados
- Relatório executivo em PDF com a marca do cliente
- Integração com Jira/DefectDojo
- Coleta autenticada (credenciais fornecidas pelo cliente) para auditoria de configuração

Como o autor detém os direitos do código, ele pode licenciar a edição Pro separadamente
(modelo open core), mesmo com a edição Community em GPL.
