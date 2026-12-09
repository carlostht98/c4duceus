# Hooks

Coloque aqui executáveis (bash, python, qualquer coisa) que devem rodar ao final de um scan
com `--run-hooks`. Cada hook recebe o caminho do `state.json` como primeiro argumento.

É o ponto de integração para as ferramentas do **seu** engajamento: enviar achados para um
tracker, abrir tickets, disparar um scanner de vulnerabilidades que sua equipe já usa, etc.
O C4duceus não inclui módulos de exploração.

Exemplo: `example_summary.py` imprime um resumo das portas abertas.
Arquivos começando com `_` ou `.` são ignorados.
