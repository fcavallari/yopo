# Regras que faltavam

Data: 2026-12-14 · Status: aprovado

## Por quê

Na amostra com C2 via contrato Polygon, as regras do Yopo só apontavam
`shell-execution`, `host-profiling` e uma `network-exfiltration`. O prompt de
senha falso não era detectado. Os comportamentos centrais da amostra também
não: validar a senha, resetar o TCC, baixar e executar código, rodar em
segundo plano e consultar um contrato.

## O que muda

- `credential-prompt`: a janela entre `display dialog` e `with hidden answer`
  passa de 200 para até 2.000 caracteres, sem atravessar outro
  `display dialog`.
- Regras novas:

  | id | severidade | o que detecta |
  |---|---|---|
  | `password-validation` | alta | `dscl . authonly` / `dscl . -authonly` |
  | `tcc-tampering` | alta | `tccutil reset`, `TCC.db` |
  | `remote-code-execution` | crítica | `curl`/`wget … \| sh`, `bash`, `zsh`, `osascript` (com `sudo` opcional) |
  | `detached-execution` | média | `nohup … &` no fim do comando |
  | `blockchain-lookup` | alta | `eth_call` |

- `host-profiling` inclui `ioreg` e `IOPlatformUUID`/`IOPlatformSerialNumber`.
- Indicador `crypto-address`: `0x` seguido de exatamente 40 dígitos hex.
- Títulos em pt/en na interface web. O schema continua `1.3`, que ainda não
  saiu da branch.
- Os padrões que varrem a linha são limitados a 2.000 caracteres por trecho.
  Há um teste de desempenho para linhas longas cheias de palavras-chave.

## Fora do escopo

- Detectar a senha gravada em arquivo (`echo <senha> > ~/.passphrase`).
  Isso exige seguir o valor da variável.
- Deduplicar achados entre o código original e o reconstruído.

## Regras sobre os comandos shell

As regras rodam sobre o texto original e o reconstruído. Quando a
reconstrução deixa literais simples separados, como `(" |" & " sh")`, a regra
lexical não vê o pipe. Na amostra, isso deixava o ramo `replacer` de fora.

Por isso, as regras também rodam sobre cada comando de `shellSinks`
renderizado, com `⟨…⟩` no lugar das partes não provadas. Esses achados têm
`sourceKind: "shell-sink"`. O `span` deles é o do argumento do
`do shell script`, e a evidência é o trecho do comando que bateu.
`shell-execution` é pulada, porque repetiria cada comando. Nessa variante, os
indicadores continuam só no original e no reconstruído. Na amostra, os
quatro ramos agora saem como `remote-code-execution`.

Os achados repetidos entre as três origens ficam para a deduplicação.
