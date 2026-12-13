# Yopo — design inicial

## Intenção

Yopo é uma ferramenta defensiva de análise local para AppleScript/`osascript`
ofuscado. Ela deve revelar camadas de texto, produzir uma representação legível
e apontar comportamentos de risco, sem executar o script analisado, subcomandos,
rede ou automações macOS.

O nome Yopo evoca a imagem de atravessar a cortina da ofuscação para tornar
visível o que o script esconde, sem operacionalizar o conteúdo analisado.

## Público e resultado esperado

Analistas de malware e times de resposta a incidentes precisam receber uma
amostra `.applescript`, `.scpt` textual ou texto colado e obter:

1. fonte normalizada e desofuscada quando a transformação puder ser provada;
2. achados com severidade, evidência, localização e explicação;
3. IOCs extraídos (URLs, domínios, caminhos, comandos e blobs codificados);
4. um artefato de resultado reprodutível em JSON e um relatório Markdown.

## Metas da primeira entrega

- Um motor TypeScript puro, determinístico e testável.
- CLI `yopo analyze <arquivo>` que lê uma amostra local sem executá-la.
- Detecção e avaliação estática para concatenação de literais, `character id`,
  `ASCII character`, `string id`, `quoted form of`, aritmética literal simples,
  hexadecimal e Base64.
- Propagação de valores comprovados entre `set <nome> to <expressão>` e usos
  posteriores do nome, com limite de três camadas de transformação recursiva.
- Renderização legível que preserva o texto original e anota cada transformação
  com origem (intervalo de caracteres/linhas).
- Regras iniciais de comportamento: uso de `do shell script`, coleta de
  identidade do host, diálogos com campo oculto/senha, persistência, coleta de
  dados de navegador/carteira, escrita de arquivos, execução de binários e
  rede/possível exfiltração.
- Saídas `json` e `markdown`, com códigos de saída apropriados para automação.
- Conjunto de testes com trechos sintéticos e as amostras autorizadas fornecidas
  pelo usuário, mantidas fora de qualquer execução.

## Não metas da primeira entrega

- Executar AppleScript, simular `osascript`, abrir apps, chamar shell ou rede.
- Desofuscar código compilado `.scpt`/`.scptd`; ele será identificado e marcado
  como não suportado nesta fase.
- Garantir equivalência semântica de AppleScript geral ou avaliar valores que
  dependam de estado do host.
- Fazer atribuição de ameaça ou bloquear/remediar malware.
- Interface web na primeira entrega.

## Limites de segurança

O motor aceita texto e usa apenas parser/evaluador próprios para um subconjunto
de expressões. Não invoca `osascript`, `sh`, `bash`, `eval`, `Function`,
subprocessos, APIs de rede, bindings macOS ou interprete de terceiros. Valores
que não puderem ser provados estaticamente permanecem como expressão original e
geram um achado de análise incompleta quando relevante.

Relatórios tratam todo conteúdo decodificado como não confiável: URLs e comandos
são exibidos como texto e nunca como links executáveis ou ações clicáveis.

## Abordagens consideradas

1. **Aplicação web primeiro, CLI adaptado depois.** Dá uma demonstração visual
   rápida, mas acopla UI, persistência de browser e análise antes de o motor
   estar estabilizado.
2. **CLI e web com lógicas próprias.** Parece simples por interface, mas cria
   resultados divergentes e duplica regras de segurança.
3. **Motor compartilhado, CLI primeiro, web local depois.** Escolhida. O motor
   não conhece terminal, browser ou filesystem; as interfaces são adaptadores
   finos que recebem seu resultado estruturado. Isso permite a web futura sem
   mudar a interpretação de uma amostra.

## Arquitetura proposta

```text
packages/
  engine/     tokenizer, parser limitado, avaliador estático, normalizador,
              extrator de IOCs, regras, proveniência e tipos de resultado
  cli/        leitura segura, argumentos, formatação e códigos de saída
  web/        futuro: UI local usando o mesmo pacote engine
rules/        regras declarativas e seus testes
fixtures/     amostras sintéticas e metadados; sem execução
```

### Pipeline do motor

```text
entrada textual
  -> classificação do formato
  -> tokenização / análise do subconjunto AppleScript
  -> avaliação estática de expressões seguras
  -> reescrita com mapa de proveniência
  -> análise de comportamento e IOCs sobre original + texto revelado
  -> resultado estruturado
```

O resultado contém a fonte original, uma ou mais transformações, diagnósticos,
achados e IOCs. Cada transformação informa o tipo da técnica e a origem, para o
analista conferir o que foi modificado. Regras não inferem intenção como fato:
descrevem o comportamento observado e a evidência associada.

O avaliador só segue atribuições literais comprovadas no mesmo escopo textual;
uma reatribuição desconhecida, chamada de handler ou expressão dinâmica invalida
o valor e preserva a fonte. O limite de três camadas é aplicado por valor, com
um diagnóstico explícito quando é atingido. Hexadecimal e Base64 são decodificados
somente de literais bem-formados; bytes inválidos, texto não UTF-8 ou resultados
ambíguos continuam visíveis sem substituição.

### CLI

Comandos da primeira versão:

```text
yopo analyze <arquivo> --format json|markdown --output <caminho>
yopo analyze --stdin --format json|markdown
```

Sem `--output`, o relatório vai a `stdout`; diagnósticos operacionais vão a
`stderr`. A CLI falha de forma explícita para binários compilados e arquivos
ilegíveis, sem tentar convertê-los ou executá-los.

## Decisões do implementador

- TypeScript com runtime Node LTS: compatível com a origem do OPAL e adequado
  para motor compartilhado/browser no futuro.
- Parser pequeno e estrito, em vez de executar um runtime AppleScript: mantém a
  promessa de análise estática e reduz a superfície de risco.
- Monorepo npm com workspaces: permite que a CLI dependa do engine diretamente.
- Severidades `info`, `low`, `medium`, `high`, `critical`, sempre acompanhadas
  de evidência; a pontuação agregada é apenas auxílio de priorização.
- A amostra real não entra no repositório: fixtures públicos serão sintéticos,
  reproduzindo somente técnicas de ofuscação e comportamentos genéricos.
- O contrato v1 usa `AnalysisResult` JSON com `schemaVersion: "1.0"`; a CLI
  retorna `0` para análise concluída sem achados high/critical, `10` quando há
  high/critical, `20` para entrada suportada mas análise parcial e `2` para
  erro operacional ou formato não suportado.

## O que fica para fases posteriores

- UI web local com visualização de camadas e diff de proveniência.
- Mais construções AppleScript e decodificadores (hex, base64 e substituições
  quando tenham semântica demonstrável).
- Integração de regras externas, Sigma/YARA-like e exportação STIX.
- Suporte a `.scpt` após uma estratégia de extração que preserve a regra de não
  execução.

## Critérios de aceite da primeira entrega

1. A CLI transforma as construções estáticas presentes na amostra textual de
   referência sem iniciar processos ou rede.
2. O resultado identifica `do shell script`, prompts de senha, coleta de dados
   sensíveis e indicadores de rede quando aparecem na fonte ou no texto
   reconstruído.
3. Cada trecho reescrito pode ser relacionado à posição original.
4. Testes cobrem transformações válidas, expressões não resolvidas e a garantia
   de que nenhum executor é chamado.
5. O mesmo `AnalysisResult` poderá ser consumido por uma interface web futura.
