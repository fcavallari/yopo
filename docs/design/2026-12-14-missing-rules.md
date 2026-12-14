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

## Limite conhecido

As regras rodam sobre o texto original e o reconstruído. Quando a
reconstrução deixa literais simples separados, como `(" |" & " sh")`, uma
regra lexical não vê o pipe. Na amostra, o ramo `replacer` fica de fora de
`remote-code-execution` por esse motivo, mas aparece correto em
`shellSinks`.
