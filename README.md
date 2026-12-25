# Yopo · Codecatcher

[![License: Apache 2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)

Yopo is an open-source macOS app and command-line tool built in Rust. It helps you review shell commands and deobfuscate AppleScript before you run them. The initial analysis works offline and never executes the code you provide.

**[Download Yopo 0.6.0 for Apple Silicon](https://github.com/fcavallari/yopo/releases/download/v0.6.0/Yopo-0.6.0-macos-arm64.zip)** · [Release notes and SHA-256 checksum](https://github.com/fcavallari/yopo/releases/tag/v0.6.0)

Extract the ZIP and move `Yopo.app` to Applications. The app has an ad hoc signature and has not been notarized by Apple. macOS may block it from opening.

## Check an installer before you run it

Drag a direct HTTPS installer link from your browser into the empty **URL or command** editor, or paste just the URL. Choose **Analyze** for an offline check. To review the script, choose **Inspect source…**, verify the address, then choose **Confirm download**. Yopo requires App Sandbox and never runs the script.

A URL alone leaves out any shell commands and download options around it. To review those too, paste the full command into Yopo. For AppleScript, switch to **AppleScript**.

Open [Steps after inspection](rust/yopo/README.md#preview-an-installer) to review likely installer actions and risks. Yopo compares Homebrew HEAD, rustup and nvm v0.42.0 with bundled snapshots. It flags changed bytes and keeps matches unverified while human approval is pending.

To find commands on a website, analyze its URL and choose [Discover commands…](rust/yopo/README.md#discover-install-commands). This experimental feature can misread instructions. Treat every suggested command as untrusted.

To check highlighted text, enable [Select to Check](rust/yopo/README.md#select-to-check) in the Yopo menu. In a compatible app, select text and press **⌥⌘Y** (Option–Command–Y). No copy or background selection monitoring is required.

By default, Yopo reads the clipboard only on request. The CLI accepts `--clipboard` for a single read, or `--stdin` to read standard input instead.

Yopo parses untrusted text in a separate helper process that has no network access. [SECURITY.md](SECURITY.md) explains what that protects and where it stops.

### Optional Clipboard Monitor

The [Clipboard Monitor](rust/yopo/README.md#clipboard-monitor) is included in Yopo.app and requires macOS 15.4 or later. Monitoring starts off every time you launch Yopo.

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

## License

Yopo is licensed under the [Apache License, Version 2.0](LICENSE). See [NOTICE](NOTICE) for attribution and [THIRD_PARTY_NOTICES](THIRD_PARTY_NOTICES) for dependency licenses. Section 6 of the license covers the use of the Yopo and Codecatcher names and marks.
