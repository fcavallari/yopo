# Yopo · Codecatcher

Yopo is a native macOS app and command-line tool built in Rust. It helps you review shell commands and deobfuscate AppleScript before you run them. The initial analysis works offline and never executes the code you provide.

**[Download Yopo 0.3.0 for Apple Silicon](https://github.com/fcavallari/yopo/releases/download/v0.3.0/Yopo-0.3.0-macos-arm64.zip)** · [Release notes and SHA-256 checksum](https://github.com/fcavallari/yopo/releases/tag/v0.3.0)

Extract the ZIP and move `Yopo.app` to Applications. The app has an ad hoc signature and has not been notarized by Apple. macOS may block it from opening.

## Check a command before you paste it into Terminal

Choose **Shell command** or **AppleScript**, paste the text into Yopo, and review the findings. If you choose to inspect a remote script over HTTPS, Yopo requires App Sandbox and asks you to confirm the destination before downloading it.

In **0.3.0**, Yopo reads the clipboard only on request. The CLI accepts `--clipboard` for a single read.

### Optional Clipboard Monitor in 0.4.0

[Build from source](#build-on-macos) to try the [Clipboard Monitor](rust/yopo/README.md#clipboard-monitor) on macOS 15.4 or later. Monitoring starts off every time you launch Yopo.

Choose **Yopo → Clipboard Monitor → Start monitoring…** to begin a session. Closing the window keeps the monitor active in the menu bar. Choose **Stop monitoring** or **Quit Yopo** to end the session.

The monitor can read sensitive text. It cannot block a paste, and a warning may arrive after you paste.

## Build on macOS

Install stable Rust and the Xcode Command Line Tools, then run these commands from the repository root.

```sh
cd rust/yopo
sh build-local.sh
open target/release/Yopo.app
```

See the [app and CLI guide](rust/yopo/README.md) for usage, testing, and distribution instructions. The interface and reports are in English.

The web analyzer is paused. The [project website](https://fcavallari.github.io/yopo/) hosts the app download page and is published from the [gh-pages branch](https://github.com/fcavallari/yopo/tree/gh-pages).

## Why Yopo?

Yopo takes its name from a preparation made from the seeds of *Anadenanthera peregrina*. Some Indigenous communities in the Orinoco basin use it in [visionary rituals](https://pubmed.ncbi.nlm.nih.gov/17610173/). The idea of seeing beyond a first impression inspired the name. It also spells out *You Outfox Pesky Obfuscators*.

The app icon draws on a separate image, a dreamcatcher woven from circuit traces. That gave us **Codecatcher**. A line of AppleScript might look like a handful of letters and numbers until you see the command they spell out.

*See through the illusion. Catch the code.*
