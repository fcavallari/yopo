# Yopo

Yopo é um analisador defensivo e local para AppleScript/`osascript` ofuscado.
Ele não executa amostras, subprocessos, rede ou automações macOS.

O nome evoca a ideia de enxergar através da cortina da ofuscação.

## Uso

```sh
npm install
npm run build
npm exec -- yopo analyze fixtures/obfuscated-shell.applescript --format json
```

Use `--format markdown` para um relatório legível e `--output report.json`
para salvar a saída. Conteúdo decodificado continua não confiável.

Scripts compilados `.scpt` e `.scptd` não são suportados nesta versão.
