# Lista de comandos shell (shell sinks)

Data: 2026-12-14 · Status: aprovado (opção A)

## Por quê

Numa amostra real (stealer com C2 via contrato Polygon), o Yopo reconstruiu
todas as strings, mas o relatório ficou difícil de ler. O comando que cada
`do shell script` executa fica escondido em 200 linhas de código, abaixo de 32
achados iguais. O Opal mostra uma linha por sink, o que é mais legível. Mas
ele substitui variáveis pela última atribuição e erra: os quatro ramos de
tarefa viram `&shell | sh`. O objetivo é ter a mesma legibilidade sem afirmar
nada que o Yopo não consiga provar.

## Objetivos

- Relatório com uma entrada por `do shell script`, em ordem de origem, com
  linha, span do argumento e comando renderizado em uma linha.
- Partes não provadas aparecem como `⟨expressão⟩`.
- Valores **parcialmente** dinâmicos propagam dentro do mesmo trecho reto de
  código. Hoje só valores 100% estáticos propagam.
- Uma `property` com valor literal que nunca é reatribuída no arquivo vira
  constante, inclusive dentro de handlers.
- Disponível em JSON, Markdown e na interface web.

## Fora do escopo

- Opção B: valores possíveis vindos de outros handlers (por exemplo,
  `__CeFUmBbcX9f ∈ {"", "https://⟨…⟩/"}`). Fica para depois.
- Novas regras de comportamento, deduplicação de achados, candidatos de loop
  em concatenações. São as outras lacunas do relatório de comparação.
- Mudar o código reconstruído ou as transformações existentes.

## Anti-objetivos

- Mostrar como valor algo que é só possível. A lista sempre traz
  `execution: "unknown"`.
- Quebrar ou poluir o relatório para scripts sem `do shell script`.

## Abordagens consideradas

- **A (escolhida):** propagação simbólica em trecho reto, mais properties
  constantes. Cada linha é comprovável.
- **B:** A mais o conjunto de valores possíveis vindos de outros handlers.
  Fica mais perto do Opal, mas exige rastrear o arquivo todo. Adiada.
- **Última atribuição vence (Opal):** descartada, porque gera comandos errados.

## Desenho

- Novo módulo `packages/engine/src/shell-sinks.ts`, um passe separado como
  `target-manifests.ts`. Ele reaproveita `concatParts`/`unwrap` e os helpers
  de shell do `transform.ts` (passam a ser exportados).
- Avaliação simbólica de uma expressão:
  - concatenação `&` no nível de topo;
  - parênteses;
  - literal estático (via `evaluateExpression`);
  - constantes `space`, `tab`, `return`, `linefeed`, `quote`;
  - variável local conhecida, ou property constante;
  - `quoted form of X`. Se X for estático, o resultado é a citação shell
    exata. Se for simbólico, aparece entre `'…'` sem reescapar (forma de
    exibição);
  - qualquer outra coisa vira parte dinâmica.
- Ambiente local: mesmas regras conservadoras do `transform.ts`. O ambiente é
  zerado em linhas `if/else/repeat/try/tell/on/end` e em `set`/`copy` que não
  consegue analisar. `set x to do shell script …` deixa `x` desconhecido. Um
  valor só é guardado se tiver ao menos um trecho de texto provado.
- Atribuição única: se `set x to …` é a **única** atribuição de `x` no handler
  (ou no código de nível superior), e está fora de qualquer bloco, o valor vale
  para todas as linhas seguintes do mesmo handler, mesmo depois de
  `repeat`/`try`/`if`. Foi acrescentado durante a implementação, depois de
  ver que o corpo JSON-RPC da amostra só aparecia como `⟨_GaGYmP8⟩`. Continua
  dentro da opção A, porque é uma prova. Mantida com aprovação do usuário.
  Se o Yopo não consegue seguir a estrutura de blocos de uma região (um
  fechamento sem abertura reconhecida), a regra e as properties constantes
  ficam desligadas nessa região.
- Uma property só é constante se:
  - é declarada uma vez com valor estático;
  - não aparece como alvo de `set`/`copy` no arquivo;
  - não é parâmetro, `local` ou `global` do handler corrente.
- Tipo novo no JSON (`schemaVersion` passa a `"1.3"`):
  ```ts
  type ShellSinkPart = { kind: "text"; value: string } | { kind: "dynamic"; expression: string };
  interface ShellSink { span: SourceSpan; status: "proven" | "symbolic" | "unknown";
    execution: "unknown"; command: string; parts: ShellSinkPart[]; truncated: boolean; }
  ```
  `command` é a junção das partes com `⟨…⟩`. `parts` desambigua para quem
  consome o JSON. A expressão dinâmica tem os espaços compactados e é cortada
  em 120 caracteres.
- Limites: 512 sinks, 8.000 caracteres por comando ou valor (`truncated`),
  256 partes e profundidade 32.
- Markdown: seção `## Shell commands` logo após o status, antes do código
  reconstruído, com linha, status e bloco cercado.
- Web: seção "Comandos shell" / "Shell commands". Depois do merge com o
  redesign, ela fica abaixo de pontos de atenção e indicadores, antes de
  "Comandos possíveis".
  Cada item tem botão de linha que seleciona o argumento na origem, selo de
  status e as partes dinâmicas destacadas. O texto é sempre inerte (DOM).

## Decisões minhas (podem ser revistas)

- Usar `⟨…⟩` em vez de `<…>`. A amostra tem `< /dev/null`, e `<` ficaria
  ambíguo.
- Forma de exibição de `quoted form of` simbólico, sem reescapar aspas.
- O trabalho fica numa branch e worktree próprias (`codex/yopo-shell-sinks`),
  a partir de 8deecfa, sem tocar nas mudanças não commitadas de
  `codex/web-english`.
- Teste pré-existente que já falha em 8deecfa:
  `format.test.ts › fences hostile manifest fields…`. Não foi corrigido aqui.
