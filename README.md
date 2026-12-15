# Yopo · Codecatcher

O Yopo é um app para macOS e uma CLI em Rust para revisar comandos de shell e AppleScript antes de executá-los. A análise inicial é local e não executa o código recebido. A inspeção HTTPS de um script exige App Sandbox e confirmação explícita do destino.

**[Baixar o Yopo 0.3.0 para Apple Silicon](https://github.com/fcavallari/yopo/releases/download/v0.3.0/Yopo-0.3.0-macos-arm64.zip)** · [Notas da versão e SHA-256](https://github.com/fcavallari/yopo/releases/tag/v0.3.0)

Extraia o ZIP e mova `Yopo.app` para Aplicativos. O app tem assinatura local e ainda não passou pela notarização da Apple. O macOS pode bloquear a abertura.

## Conferir um comando

Escolha **Shell command** ou **AppleScript**, cole o texto e revise o resultado antes de usá-lo. A versão 0.3.0 oferece leitura do clipboard sob demanda. A CLI também aceita `--clipboard` para uma única leitura.

No app 0.4.0 compilado a partir do código, o [Clipboard Monitor](rust/yopo/README.md#clipboard-monitor) é opcional e começa desligado. No macOS 15.4 ou posterior, use **Yopo → Clipboard Monitor → Start monitoring…** para iniciar uma sessão. Fechar a janela mantém a sessão na barra de menus. Para encerrá-la, escolha **Stop monitoring** ou **Quit Yopo**. O monitor não bloqueia colagens. Ele pode ler texto sensível e o aviso pode chegar depois da colagem.

## Compilar no macOS

Com Rust estável e Xcode Command Line Tools instalados, execute a partir da raiz do repositório.

```sh
cd rust/yopo
sh build-local.sh
open target/release/Yopo.app
```

Consulte o [guia do app e da CLI](rust/yopo/README.md) para instruções de uso, testes e distribuição. A interface e os relatórios estão em inglês.

A versão web está pausada. A [página do projeto](https://fcavallari.github.io/yopo/) oferece o download do app e é publicada pela [branch gh-pages](https://github.com/fcavallari/yopo/tree/gh-pages).

## Por que Yopo?

Yopo é o nome de um preparado feito com sementes da árvore *Anadenanthera peregrina*. Alguns povos indígenas da bacia do Orinoco o utilizam em [rituais ligados a experiências visionárias](https://pubmed.ncbi.nlm.nih.gov/17610173/). A ideia de enxergar além da primeira impressão inspirou o nome do projeto, que também forma o acrônimo *You Outfox Pesky Obfuscators*.

O ícone do app para macOS veio de outra inspiração, o filtro dos sonhos. No nosso desenho, fios se cruzam e viram trilhas de circuito. Foi daí que surgiu **Codecatcher**. Antes de colar um comando no Terminal, você pode colocá-lo nessa trama e ver o que ele esconde. Letras soltas e números, por exemplo, podem formar uma instrução para baixar um arquivo.

*See through the illusion. Catch the code.*
