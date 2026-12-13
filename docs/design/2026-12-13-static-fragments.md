# Reconstrução de fragmentos AppleScript

## Intenção

Ampliar a leitura estática de AppleScript ofuscado. As amostras autorizadas `malware.txt` e `module.script`, mantidas fora do repositório, usam milhares de grupos como `((character id 99) & (ASCII character 97))` dentro de listas, atribuições e argumentos de `do shell script`. O motor atual resolve alguns `set` completos, mas deixa esses grupos intactos e não aponta que a análise foi parcial.

## Abordagem

O avaliador aceitará parênteses balanceados ao redor de átomos literais e concatenações com `&`, respeitando strings e limites de profundidade/tamanho. A reconstrução percorrerá grupos entre parênteses fora de comentários e strings, escolherá o maior grupo estático não sobreposto e substituirá somente esse trecho por um literal. Trechos dinâmicos, como `quoted form of target`, continuarão na fonte. Cada substituição terá técnica, span original e valor decodificado; argumentos de `do shell script` que ainda misturam partes dinâmicas terão diagnóstico e `partial: true`.

## Limites

- Nenhuma execução de AppleScript, shell, handlers, rede ou amostras.
- Não inferir valor de variável dinâmica ou de expressão dependente do host.
- Aplicar os limites atuais de tamanho e profundidade antes de construir resultados grandes.
- Ignorar comentários `--` e `(* ... *)` e strings ao localizar grupos.
- Usar apenas trechos sintéticos nos testes e commits; as amostras autorizadas servem para medir cobertura local.

## Alternativas

- Substituição por regex: curta, mas erra parênteses aninhados e comentários.
- Parser AppleScript completo: cobertura maior, custo desproporcional nesta fase.
- Scanner balanceado com avaliador estrito: cobre a técnica observada sem atribuir semântica a código dinâmico. Escolha desta fase.

## Aceite

Um grupo literal aninhado é reconstruído; um argumento misto de `do shell script` mostra a parte literal e preserva a dinâmica, com `partial: true`; comentários e strings não mudam. Uma comparação local das duas amostras deve mostrar ganho de reconstrução sem copiá-las para o repositório.
