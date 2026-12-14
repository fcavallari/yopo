# Yopo

Yopo é um analisador defensivo e local para AppleScript/`osascript` ofuscado.
A análise não executa amostras, subprocessos ou automações macOS. O analisador de AppleScript funciona offline. A inspeção opcional de instaladores
e as consultas ao MalwareBazaar podem acessar a rede.

O nome evoca a ideia de enxergar através da cortina da ofuscação.

## Uso

```sh
npm install
npm run build
npm exec --workspace @yopo/cli -- yopo analyze fixtures/obfuscated-shell.applescript --format json
```

Use `--format markdown` para um relatório legível e `--output report.json`
para salvar a saída. Conteúdo decodificado continua não confiável.

Scripts compilados `.scpt` e `.scptd` não são suportados nesta versão.
O motor reconstrói expressões literais e grupos entre parênteses com
`character id`, `ASCII character`, `string id` e concatenação. Em comandos
mistos, ele mostra os trechos estáticos e preserva as partes dinâmicas;
um diagnóstico indica quando o argumento de `do shell script` segue
parcialmente desconhecido. Quando o argumento inteiro é literal, ele é
reconstruído como um comando contínuo para a detecção de comportamento.
Os spans das transformações apontam para o texto original.

## Interface web local

```sh
npm exec --workspace @yopo/cli -- yopo web
```

Abra o endereço mostrado pelo comando (por padrão, `http://127.0.0.1:8787`).
Use `--port 9000` para outra porta. Cole um script ou abra um arquivo de texto
AppleScript. A página usa o mesmo motor de análise do CLI, escuta apenas em
`127.0.0.1` e não executa o código enviado.

## Inspecionar um instalador

Execute `npm run build` e `npm exec --workspace @yopo/cli -- yopo web`. Abra
**Inspecionar instalador** na página inicial. Cole uma linha simples como
`curl -fsSL https://exemplo.invalid/install.sh | sh` para ver sua explicação. O formato
`/bin/bash -c "$(curl -fsSL https://raw.githubusercontent.com/Homebrew/install/HEAD/install.sh)"`
também é reconhecido. A inspeção lê o conteúdo sem invocar o Bash.
O domínio de exemplo serve apenas para demonstrar a leitura local. Para
inspecionar conteúdo, use a URL pública do projeto desejado.

1. Clique em **Inspecionar script** para baixar uma cópia. Confira os efeitos
   e as linhas de origem. O suporte cobre um subconjunto de shell e sinaliza
   trechos indeterminados.
2. Quando houver opções, selecione a plataforma de destino. Confira a URL
   antes de clicar em **Inspecionar este arquivo também**. Quando necessário,
   consulte a versão textual primeiro.
3. Para ELF e Mach-O, confira arquitetura, SHA-256, referência de integridade
   disponível e contexto de execução. Abra o trecho do instalador para
   conferir os privilégios. **Salvar cópia inspecionada** entrega os mesmos
   bytes que produziram o hash.
4. A consulta opcional ao MalwareBazaar usa a chave do servidor. Sem chave,
   copie o hash para a busca manual. O VirusTotal pode ser consultado pelo
   navegador. O envio de uma amostra é manual e pode compartilhá-la com
   terceiros. Um hash desconhecido deixa a reputação em aberto.

Os downloads se limitam a HTTP(S) público, até 32 MiB por arquivo. A leitura
de scripts e manifestos cobre até 256 KiB de texto UTF-8. As cópias ficam em
memória por até 15 minutos ou até o encerramento do servidor. O Yopo faz
análise estática. A presença de uma assinatura, por si só, mantém a autoria
sem confirmação.

O campo também reconhece pipes de curl para bash. Um comando escrito como
argumento literal de echo aparece como texto. Quando Base64 literal alimenta
um shell, a página exibe a decodificação para revisão local.

Para PowerShell (inclusive pwsh), cmd.exe e mshta.exe, a inspeção identifica
o programa inicial e preserva os argumentos visíveis. A interface indica o
modo reconhecido ou marca os argumentos como indeterminados. Essa leitura
parcial funciona offline.

Para o instalador do rustup, selecione **macOS · Apple Silicon**. O relatório
mostra o download previsto em ambiente padrão e as linhas que contribuíram
para a URL. O motor interpreta funções e variáveis sem chamar o shell.
Funções auxiliares do rustup que dependem do sistema têm comportamento
modelado para o conjunto de definições revisado. Uma mudança nessas funções
pode deixar o destino indeterminado até nova revisão.

## MalwareBazaar

Configure a variável de ambiente `MALWAREBAZAAR_API_KEY` com sua chave de API.
Depois consulte um hash SHA-256:

```sh
npm exec --workspace @yopo/cli -- yopo bazaar info <sha256>
```

Para baixar o ZIP protegido por senha, escolha explicitamente um diretório de
quarentena já existente, fora do repositório:

```sh
mkdir -m 700 /tmp/yopo-quarantine
npm exec --workspace @yopo/cli -- yopo bazaar fetch <sha256> --dir /tmp/yopo-quarantine
```

O Yopo valida a estrutura do ZIP e seus indicadores de criptografia AES-128,
depois salva `<sha256>.zip` com permissão `0600`, sem extrair nem sobrescrever
arquivos. Ele não verifica o conteúdo criptografado. A resposta informa também
o SHA-256 do **arquivo ZIP**; ele é diferente
do hash da amostra contida nele. Downloads podem conter malware real: mantenha
os arquivos em ambiente controlado. A API do MalwareBazaar exige `Auth-Key` e
aplica limites de uso e download.
