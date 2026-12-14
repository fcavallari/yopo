# Argumentos dinâmicos e explicação da análise

## Intenção

O Yopo já reconstrói literais e alguns fragmentos, mas um `do shell script target` totalmente desconhecido termina como análise completa. A página mostra apenas “Análise parcial” quando existe um diagnóstico e não explica o motivo ou a origem dos alertas. Para a demo, o analista precisa ver o que foi provado e o que continua desconhecido.

## Abordagem

Manter a avaliação estática e conservadora. Em comandos de shell, propagar somente variáveis já resolvidas por atribuições simples no caminho linear atual; substituir cada referência comprovada, preservando os operandos desconhecidos. Marcar o argumento como não resolvido quando ele ainda depender de valor dinâmico, mesmo sem ofuscação detectada. Respeitar strings, comentários, modificadores do comando, limites de tamanho e profundidade. Não atribuir valor a handlers, consultas ao host ou fluxo condicional.

Na interface web, mostrar os diagnósticos com código, mensagem e linha. Identificar cada ponto de atenção e indicador como vindo do texto original ou do reconstruído, com a linha correspondente. Usar `textContent` para qualquer trecho da amostra. O relatório Markdown do CLI também deve mostrar os diagnósticos e o status de análise parcial.

## Abordagens consideradas

- Regex sobre a linha inteira: simples, mas confunde texto citado, comentários e modificadores com o argumento.
- Parser completo de AppleScript: daria semântica mais ampla, mas ampliaria muito o escopo antes da demo.
- Reusar o scanner e o avaliador estrito existentes, com propagação pontual e diagnóstico explícito: escolha desta fase.

## Limites e aceite

- Nunca executar AppleScript, shell ou amostras; consultar somente texto.
- `set prefix to "curl "` seguido de `do shell script prefix & target` mostra `"curl " & target` e diagnóstico de argumento dinâmico.
- `do shell script target` gera diagnóstico e `partial: true`; um comando literal comprovado não gera falso aviso.
- Reatribuição desconhecida invalida o valor anterior; nomes em strings ou comentários não são propagados.
- A página mostra diagnóstico e proveniência com linha, e continua tratando evidência como texto inerte.
- Amostras reais ficam fora do repositório; testes versionados usam apenas trechos sintéticos.
