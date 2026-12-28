# Yopo for macOS in Rust

**Codecatcher** is Yopo’s workspace for reviewing installer links, commands and AppleScript before you run them. Under **Input type**, select **URL or command** (⌘1) for HTTPS links or Terminal commands or **AppleScript** (⌘2) for script source. Switching modes keeps the text and clears the previous report.

Yopo checks shell commands and reconstructs AppleScript without running either. This standalone experimental binary uses Rust and the Tree-sitter Bash grammar for analysis, with an Objective-C bridge to AppKit for the window and clipboard. It uses system libraries at runtime and has been tested on Apple Silicon. The app and command-line interface use English only.

## Observe a benign example with Ficus

The Ficus observation panel is only in builds made with `YOPO_FICUS_OBSERVATION=1`, for example `YOPO_FICUS_OBSERVATION=1 sh build-local.sh`. Other builds have no panel and no menu item.

In a local development setup with the Ficus lab, start its session helper and open **Yopo → Ficus Observation…**. Select the local descriptor printed by the helper. Once collection is active, **Run Benign Example** runs the lab fixture in the isolated VM. The panel shows the attributed alert and offers **Pause VM**. The capture stays with the local Ficus helper. Editor contents stay in the analyzer.

## Why Yopo?

Yopo takes its name from a preparation made from the seeds of *Anadenanthera peregrina*. Some Indigenous communities in the Orinoco basin use it in [visionary rituals](https://pubmed.ncbi.nlm.nih.gov/17610173/). The idea of seeing beyond a first impression inspired the name. It also spells out *You Outfox Pesky Obfuscators*.

The icon draws on a separate image, a dreamcatcher woven from circuit traces. That gave us **Codecatcher**. A line of AppleScript might look like a handful of numbers until you see the command those numbers spell out.

*See through the illusion. Catch the code.*

Click **About Yopo** in the header or choose **Yopo → About Yopo** to see the story and the app version.

## Download for Apple Silicon

[Download Yopo 0.6.0 for macOS (ZIP)](https://github.com/fcavallari/yopo/releases/download/v0.6.0/Yopo-0.6.0-macos-arm64.zip) or [view the release notes and SHA-256 checksum](https://github.com/fcavallari/yopo/releases/tag/v0.6.0). Extract the ZIP and move **Yopo.app** to Applications.

This experimental build has an ad hoc signature and has not been notarized by Apple. macOS may block it. See [Apple’s guidance on opening apps safely](https://support.apple.com/en-us/102445) or build from source below.

## Build and run

From `rust/yopo`, use a recent stable Rust toolchain and Xcode Command Line Tools. The first build may download dependencies.

~~~sh
sh build-local.sh
open target/release/Yopo.app
~~~

You can also double-click `target/release/Yopo.app` in Finder to launch Yopo with its own Dock icon, without opening Terminal. The CLI is the same binary inside the app, at `target/release/Yopo.app/Contents/MacOS/yopo-rs`. It needs the app around it: the bare `target/release/yopo-rs` is not sandboxed and has no parser helper, so it refuses to analyze anything.

### Prepare the 0.6.0 distribution ZIP

This build uses a local ad hoc signature and needs no paid Apple Developer account. Use Python 3 and install `cargo-audit` and `cargo-deny`, then package the app.

~~~sh
cargo install cargo-audit --locked
cargo install cargo-deny --locked
sh build-release.sh
~~~

The script checks formatting, Clippy, tests, RustSec advisories and version consistency. It builds and signs the Apple Silicon app, verifies that App Sandbox is active at startup and prints the SHA-256 of `target/release/Yopo-0.6.0-macos-arm64.zip`. Publish the checksum with the ZIP so people can verify the file they downloaded.

To sign with a Developer ID and notarize, set two variables before running the script. `YOPO_SIGN_IDENTITY` is a "Developer ID Application" identity in your keychain. `YOPO_NOTARY_PROFILE` is a keychain profile created with `xcrun notarytool store-credentials`. With both set, the script submits the ZIP to Apple, staples the ticket and rebuilds the ZIP. This path has not been exercised: no Developer ID was available when it was written.

~~~sh
YOPO_SIGN_IDENTITY="Developer ID Application: Example (TEAMID)" YOPO_NOTARY_PROFILE=yopo sh build-release.sh
~~~

Without them the ZIP is **not notarized**. macOS may block its first launch because it cannot verify the developer. After checking the published checksum and source, users who choose to run it can use **System Settings → Privacy & Security → Open Anyway** for this app, as described in [Apple's guidance](https://support.apple.com/en-us/102445). Do not disable Gatekeeper globally or remove quarantine attributes to open it.

### Analyze a sample

Paste text below the input selector or click **Load example**. Click **Analyze** or press **⌘ Enter**. Enter alone inserts a newline. Never paste the sample into a Terminal prompt.

### AppleScript mode

Select **AppleScript**, paste plain source text or choose **Load example**, then press **⌘ Enter**. Open **Decoded** to compare the reconstruction with the original. The preview omits comments and may contain secrets. **Layers** shows fully resolved shell arguments. The app never runs the script or offers downloads from embedded commands.

The static evaluator supports simple assignments, parentheses, concatenation, character IDs, ASCII characters, string ID lists, literal Base64 and hex text, shell quoting and positive or negative item indices in single-line lists. It flags masked prompts and some browser profile paths. It keeps unsupported statements visible and marks coverage partial. Loops, dynamic expressions and compiled scripts (.scpt or .scptd) are outside its scope. Reconstructed text stays out of JSON, Markdown and Slack reports.

### Reviewing results

**Result** shows the verdict, recommendation and findings by line. The sample stays visible next to the report. Editing it hides the previous result and disables the previous inspection. Click **Clear** to remove it from the window. With monitoring off, closing the window returns the last analysis code, or 130 if you never ran a check.

To check the current clipboard once, type the command below. Copying it would replace the text you want to check.

~~~sh
./target/release/Yopo.app/Contents/MacOS/yopo-rs --clipboard
~~~

`--stdin` reads the sample from standard input and takes the same options, for scripts and checks that must not touch the clipboard.

Clipboard contents can include personal information. macOS may ask for permission. If access fails, use the window instead. The CLI never starts monitoring, modifies the general clipboard, keeps a history or echoes the sample in the default report. The initial check runs offline. Clipboard mode writes to stderr. Neither mode accepts a sample as a command-line argument.

| Exit code | Meaning |
| --- | --- |
| 0 | No warning signs found, or help |
| 10 | Suspicious or inconclusive |
| 11 | High risk |
| 2 | Invalid usage or input not analyzed |
| 130 | Window closed before analysis |

## Clipboard Monitor

The 0.6.0 download includes the Clipboard Monitor in **Yopo.app** on macOS 15.4 or later. The menu bar controls are available only in the app. Every launch starts with monitoring off, even if macOS remembers a permission.

1. Click **Clipboard Monitor · Off** or choose **Yopo → Clipboard Monitor → Start monitoring…**. Read the privacy notice. Cancel leaves monitoring off.
2. If you see **Access needed**, check the clipboard permission for Yopo in System Settings. Continuous checks require **Always Allow**. If Yopo is missing, choose **Test access** and copy a harmless phrase within 30 seconds. This requests access for one new copy and discards the text. Use **Retry** after changing the setting. You can keep automatic access disabled and paste manually.
3. The green dreamcatcher in the menu bar indicates activity. **Pause monitoring** suspends reads. **Resume monitoring** skips the current copy. Sleep and switching away from the user session pause monitoring. Closing the window keeps the session in the menu bar. **Open Yopo** returns to the editor. **Stop monitoring** removes the indicator. **Quit Yopo** ends the process.
4. **Suspicious** and **High risk** trigger a ten-second warning popup by default. It shows a fixed explanation without copied text and leaves keyboard focus in your current app. **Dismiss** hides the popup. You can still review the alert from the menu bar. For this session you can switch from **Warning popups** to **macOS notifications (high risk only)…** or **Menu bar alerts only**. System notifications require permission and are limited to one every ten seconds.
5. **Review in Yopo** shows the risk without reading the clipboard again. **Load current copy** explicitly rereads the same copy into the editor. Confirm before replacing an existing draft. You can then analyze it manually. A new copy, pause, stop or 60-second timeout invalidates the alert.

### Privacy and timing

The monitor checks for changes roughly twice a second. It skips the initial clipboard, multiple items, recognized file and image types, and common concealed, transient or autogenerated markers. Those markers are optional. **Other apps can copy passwords or private messages as ordinary text.** Yopo may read these before deciding whether they look like code. The analyzer accepts plain UTF-8 text up to 256 KiB. A provider can supply more data before that limit is checked.

The automatic path has no clipboard history, sample logging, uploads, Slack reports, URL requests or command execution. Only the current alert category and short-lived identifiers remain for review. A system notification may remain after a crash until the next launch. Manually loading a sample makes it visible in the editor. Remote inspection and reporting still require separate confirmation.

Fast copies may be skipped. An alert may arrive after you paste. Inconclusive results and unrecognized syntax are silent. Yopo cannot prevent a paste or certify that a command is safe.

## Understand the findings

Yopo joins literal fragments of command names. It flags a disguised download feeding a shell as **High risk**. The same applies when curl disables TLS certificate verification in that chain. Masked URLs stay masked.

Interpreters (`python`, `perl`, `ruby`, `node`, `php`, `osascript`), `eval`, `source` and process substitution count as places where code runs. A download or decoded text is flagged as it is for a shell when it is piped into one as its program, passed to one as its first code argument, or run through process substitution. A process substitution that a redirect sets as standard input of a shell with no code and no script of its own (`bash < <(…)`) counts as a pipe, and so does `xargs` in front of a code option that takes what it reads (`xargs sh -c`). A redirect of standard error before the pipe does not hide this link. For an interpreter, Yopo makes this link only when it recognizes every option written before the code or, for a pipe, every option the interpreter is given. When static code is passed to an interpreter as a code argument (such as `-c` or `-e`), or piped to it from `echo` or `printf` with a single argument, Yopo checks it against a fixed list of names for Python, Perl, Ruby, PHP and JavaScript (`node` or `osascript -l JavaScript`). Code with both a name that fetches and a name that executes is **Suspicious**. A decoder inside an executing call is **High risk** and a decoder beside one is **Suspicious**. Yopo does not parse these languages. A plain string that such code hands to a shell is analyzed as shell text, in a derived layer named **Shell text in inline code**.

Some commands raise a finding on their own. A password check with `dscl . -authonly` is **High risk** (**Password check**). A redirect to or from `/dev/tcp` or `/dev/udp`, or `nc -e`, is **High risk** (**Remote access**). A bare port check, such as `echo > /dev/tcp/localhost/5432`, is **Suspicious**. A `curl` or `wget` upload of a credential, browser or wallet store is **High risk** and any other upload is **Suspicious** (**Upload**). These are also **Suspicious**: a credential or key file named as an argument of some commands that read or copy files, such as `cat` or `cp` (**Sensitive data**), a reset of privacy permissions with `tccutil` (**System protection**), and a `crontab` install or a write into LaunchAgents or LaunchDaemons (**Persistence**).

The **Result** panel has four views.

- **Overview** shows risk and coverage separately. Limited coverage means that remote content is unknown or that the command sends data to a remote destination. Partial coverage means there are unsupported expressions or evidence limits. Complete coverage only applies to the supported syntax and is never a guarantee of safety.
- **Steps** lists static findings in analysis order. Select a finding to highlight its command, or the source line if a precise range is unavailable. This is not an execution trace.
- **Layers** lets you navigate derived previews. Layer 0 is the original input. Each derived layer shows its parent and line. Inline AppleScript supports a bounded subset of literal `osascript -e` statements, simple assignments, concatenation, character IDs and literal shell arguments. Dynamic values, loops and unsupported constructs can leave coverage partial.
- **Indicators** shows defanged hosts, masked URLs, possible SHA-256 values and selected paths. These are lexical observations. A match does not establish malicious intent. Downloaded evidence is labeled separately and never highlights an unrelated line in the original command.

Previews and paths may reveal secrets. The CLI option `--clipboard --details` prints previews to terminal scrollback. Control and non-ASCII characters appear as escape sequences. Each local preview is limited to roughly 4 KiB, with up to 32 derived layers and 64 indicator entries per input. The CLI limits the combined preview to roughly 4 KiB. Do not run the displayed text.

## Export a report

Choose **Export…** and select JSON or Markdown. The app requests access to the location you select in the macOS save dialog. Clipboard mode can also write a redacted report to stdout.

~~~sh
./target/release/Yopo.app/Contents/MacOS/yopo-rs --clipboard --json > report.json
./target/release/Yopo.app/Contents/MacOS/yopo-rs --clipboard --markdown > report.md
~~~

Each invocation reads the clipboard once and returns the analysis exit code. JSON schema version 1 records risk, coverage, findings, layer ancestry and indicator counts. Exports omit raw commands, previews, paths, URLs and extracted indicator values. If you inspected a download, the app includes its analysis and computed SHA-256. The JSON inspection object describes the download separately and `combinedRisk` records the overall rating.

## Discover install commands

Drop or paste a website URL under **URL or command**. Try [Homebrew](https://brew.sh/), [rustup](https://rustup.rs/) or the [nvm repository](https://github.com/nvm-sh/nvm). Click **Analyze**, then **Discover commands…** and confirm the page address. Select a candidate to see the full extracted text, offline assessment and eligible installer destination. Use **Back to URL** to leave the picker or **Check command** to replace the address and analyze locally. **Inspect source…** requires separate confirmation.

**Experimental · Treat every suggestion as untrusted.** A compromised site may recommend a harmful command. Extraction may miss, misread or include hidden instructions. Yopo checks static HTML only. It never runs page JavaScript, loads subresources or automatically downloads an installer. It uses the same HTTPS and address restrictions as script inspection with a separate 2 MiB page limit. A page request discloses your IP and requested path to its server.

Yopo looks for curl and wget examples in preformatted or code blocks and shows up to 12 distinct single-line ASCII snippets of up to 4 KiB. It removes an initial shell prompt and surrounding whitespace. Dynamic sites and complex markup may produce no results. Candidate text stays in the local picker. Page discovery has no Slack or export action.

For offline replay of captured pages, place the HTML files in `target/discovery` as `brew.html`, `rust.html` and `nvm.html`. Run `cargo test --locked --offline --bin yopo-rs discovery:: -- --include-ignored`. Regular tests use small embedded fixtures.

## Select to Check

In the built Yopo.app, choose **Yopo → Enable Select to Check**. Select text in an app that supports macOS Services and press **⌥⌘Y** (Option–Command–Y). Yopo opens with the analysis. Use the same Yopo menu item to disable checking.

The shortcut uses **Services → Check Selection with Yopo**. Yopo installs no global keyboard listener. An app’s own shortcuts can take precedence. If the shortcut is missing or already in use, try the Services menu and check **System Settings → Keyboard → Keyboard Shortcuts → Services** for a custom assignment. Install the built app in Applications and reopen the source app if it still has an older menu.

This preference starts off and persists across launches. Yopo analyzes one explicitly selected plain-text item up to 256 KiB. If only a URL representation is available, Yopo accepts an HTTPS link up to 512 characters. **Selection checked · offline** confirms a fresh handoff. If Yopo receives empty or unsupported input with a blank editor, it displays **Selection not checked** with retry instructions. If the editor opens with neither message, reselect the text in the original app and try **Services → Check Selection with Yopo** to check whether the app handles the shortcut itself. Yopo uses the service’s selection pasteboard without reading or changing the general clipboard. It asks before replacing a different draft. It recognizes common AppleScript openings and otherwise uses URL or command mode. Check the selected mode. Arbitrary prose can be accepted but Yopo only evaluates supported code patterns. No inspection or discovery request starts automatically.

## Inspect a source

Drag an installer link from your browser into the empty **URL or command** editor, or paste a direct address such as `https://sh.rustup.rs`. Choose **Analyze**. The offline check covers the address and known version warnings only. For a website, use **Discover commands…** first. To check surrounding shell commands and flags, analyze the full command separately.

The CLI accepts the same plain URL via `--clipboard`. An unchecked URL is inconclusive (exit 10). A known vulnerable version is high risk (exit 11). A completed inspection replaces the pending result and preserves any version warning.

For eligible URLs, click **Inspect source…** or use `./target/release/Yopo.app/Contents/MacOS/yopo-rs --clipboard --inspect`. Each CLI invocation reads the clipboard again. Check the full URL in the dialog. Only **Confirm download** authorizes DNS resolution and the request. The server can log your IP and identify you through the URL path. Cancel if it contains a sensitive identifier.

The build script signs the app locally with App Sandbox, the hardened runtime and the network client entitlement. Check `--help` for availability. Shell text and fetched pages are parsed in a separate helper process inside the app that has App Sandbox as its only entitlement: it cannot open a network connection. A release build that finds itself outside the sandbox, or cannot reach its helper, reports "Not analyzed" and exits with code 2. Yopo never executes the sample. [SECURITY.md](../../SECURITY.md) describes the boundaries and their limits.

The download names the tool your command names (`curl/<version>` or `Wget/<version>`) so the server has no trivial way to answer Yopo differently. A server can still vary its answer by address, time or request count.

- Inspection accepts a single literal HTTPS URL of up to 512 bytes on its own or in a supported curl or wget command. It requires a lowercase ASCII hostname and simple path. It rejects credentials, queries, fragments, explicit ports and masked addresses.
- Yopo validates resolved addresses, pins a public IPv4 address and verifies the original host certificate. It does not forward command options, cookies or authentication, use a proxy or follow redirects.
- Yopo accepts only an HTTP 200 response of up to 256 KiB. It requires UTF-8 text without null bytes, computes SHA-256 and analyzes the response in memory. The second check never triggers another download. The exit code preserves the higher risk rating. The findings apply only to the response received.

### Known vulnerable installer versions

Before any network request, Yopo flags direct links and literal curl and wget downloads of nvm install.sh from raw.githubusercontent.com/nvm-sh/nvm at tags v0.2.0 through v0.41.0, including v0.40.3. [GHSA-m832-vhw2-3vrr](https://github.com/nvm-sh/nvm/security/advisories/GHSA-m832-vhw2-3vrr) affects fresh Git installations from untrusted directories. Use the v0.42.0 installer or later. The warning stays high risk (exit 11) even if a reviewed digest matches. It identifies an affected version without claiming the script was modified.

The rule ships with Yopo and covers this advisory only. An unknown version, a different distribution URL or a dynamically constructed target may produce no advisory. Continue to review other findings and unchecked downloads.

### Preview an installer

Open **Steps → Installer preview** after inspection. Use the picker to see possible downloads, saves, archive extraction, shell execution, elevated permissions, startup file edits and sensitive data access. A listed source still gets a preview. Branches may be conditional and dynamic targets may be unknown. The preview is limited to 64 actions. Additional findings can still raise risk. The local preview can reveal private information and is excluded from Slack and exported reports.

For Homebrew HEAD, rustup and versioned nvm targets, Yopo compares the received bytes with the [bundled catalog](references/README.md). This build includes pending snapshots for Homebrew HEAD, both rustup root URLs and nvm v0.42.0. Yopo flags changed bytes and labels identical bytes **Unverified** until human approval. The vulnerable nvm v0.40.3 is excluded. A missing or expired reference and a digest change each require review (exit 10 unless risk is higher). Only an approved reference can produce **Matches reviewed copy**. A high-risk finding still takes precedence (exit 11). Later downloads and future responses remain unchecked.

## Report to #secops

Slack reporting is optional and available in the signed macOS app. The CLI never posts reports. No webhook is bundled with the app.

1. Create a [Slack incoming webhook](https://docs.slack.dev/messaging/sending-messages-using-incoming-webhooks/) for **#secops** in your workspace. Verify the destination in Slack. The webhook determines the channel and Yopo cannot verify or override it.
2. Open **Yopo → Slack Settings…** (⌘,) and paste the URL into the secure field. Choose **Save**. The same setup appears the first time you click **Report to #secops…**. Saving makes no network request.
3. For a suspicious, inconclusive or high-risk result, click **Report to #secops…**. Review the exact text and choose **Send report** or **Cancel**. The report includes the verdict, coverage, layer and indicator counts, recommendation, line findings and any inspection summary including SHA-256 when available. It excludes the command, URLs and decoded preview. This does not anonymize your connection to Slack.
4. If delivery is uncertain, check the destination before trying again. Yopo does not retry automatically.

The webhook is a secret. Keep it out of the repository, shell history, screenshots and chat. Yopo stores it in the local macOS Keychain under service `local.yopo.rust.slack` and account `secops`. Replace or remove it in **Slack Settings…**. Removing the local copy does not revoke the webhook in Slack. Revoke it in Slack if exposed.

## Limits

The analyzer covers a subset of commands, pipelines, literal shell invocations, downloads and decoding steps. It retains distinct command locations within the evidence limits and groups repeated coverage warnings. A known source is a local text match. Remote contents remain unknown without inspection. Yopo cannot determine local state, aliases or actual executable resolution. Dynamic text, AppleScript and zsh-specific syntax may lead to incomplete results or missed findings. False positives and negatives are possible. Never use the verdict to authorize automatic execution.

The checks for commands, inline code, process substitution and uploads have these limits:

- After a redirect that closes a descriptor, such as `2>&-`, the grammar reads one word. Later arguments of the command may not be read.
- A backslash before a Windows line ending (carriage return, line feed) is read both ways. The line after it is read as more words of the command before it, which is how pasted text can run. It is also read as a command of its own, which is how a shell reads it from a file. That second reading runs to the end of the statement that begins on the line, so it goes on through a quoted string, a trailing `|` or a substitution that spans lines, and stops at the next such backslash outside quotes. The second reading is reported only when it has a finding of its own: a line that alone reads only as unclear, such as a line of options, adds nothing. A second reading that Yopo could not make, because a limit refused it or its text did not parse, leaves coverage partial. The second reading is made where the break stands between the words of a command, a declaration, a redirect, a here-string or a test in brackets. Inside `[[ … ]]` a shell does not end the command at the break, and Yopo reads the line after it all the same. In the list of a `for` loop or of an array, where a shell runs nothing from the next line, it is not made. A carriage return with no line feed after it is read as a space.
- A command behind `noglob`, `nocorrect` or `builtin` is read as it reads without that word. A command behind `timeout`, `time`, `nice`, `caffeinate`, `arch`, `xargs`, `stdbuf`, `setsid` or `script` is read, and its coverage stays partial. The word after the options of `script` is the file it records to, and the command comes after that. Behind `sudo`, `doas`, `env`, `command`, `exec` or `nohup`, a shell's name anywhere among the words counts as the command, because an option of the wrapper may take a value. A pipe into `sudo grep bash` is therefore linked as a pipe into `bash` is, and so is one into `noglob sudo grep bash` or `timeout 5 sudo grep bash`. A redirect reads stricter than a pipe. Where a substitution is set as standard input, the command is the one that Yopo finds by reading the wrappers word by word, so `sudo grep bash < <(…)` and `sudo stdbuf -o0 grep bash < <(…)` are not linked, and `sudo stdbuf -o0 bash < <(…)` is. A shell behind a launcher that Yopo does not know, as in `sudo ionice -c3 bash < <(…)`, is then not linked, though the same words behind a pipe are. The looser reading is used for a redirect only where the word-by-word one finds no command, as after an option of a wrapper that Yopo does not know. An option or an assignment of a wrapper keeps its meaning in quotes or behind a backslash, for these links and for the rules that read a command's own words: `sudo '-E' bash` is linked as `sudo -E bash` is, and `sudo '-E' security dump-keychain` is reported as a Keychain command. An assignment in quotes that holds a run-time value, as in `env "X=$y" security dump-keychain`, is not read through, and the command keeps partial coverage. `doas` is reported as a request for elevated privileges, as `sudo` is. `command -v` and `command -V` say what a name stands for and run nothing, so a shell named after them is not linked, behind a pipe or a redirect, and neither is `xargs command -v`. No rule reads the words after them as a command either: `command -v curl` is not reported as a download, nor `command -v security dump-keychain` as a Keychain command, and both keep partial coverage. A substitution among those words still runs and is read. `xargs` hands what it reads to that command as arguments, so a shell or an interpreter behind `xargs` is not linked to the stage before it. The exception is when what it reads becomes the code: a code option written last, as in `xargs sh -c` or `xargs python3 -c`, or code that holds the placeholder of `-I`, as in `xargs -I{} sh -c '{}'`, or is the placeholder of `-J`. A download or a decoding step is then linked, and the output of any other command is reported as shell input, as it is behind a pipe. A download or a decoding step is linked as well when `xargs` runs what it reads as a command: the words behind it end at a wrapper, as in `xargs sudo` or `xargs env`, or the placeholder stands where the command's name does, as in `xargs -I{} {}`. Other output that `xargs` runs as a command is not reported. A download or a decoding step is linked, too, when code written for a shell in single quotes runs a positional parameter that `xargs` fills, a word it appends after the code or one where the placeholder stands: the parameter is where a command's name is, behind a wrapper such as `exec`, a word of `eval`, or the code of a shell or an interpreter, as in `xargs sh -c '"$@"' _` or `xargs -0 sh -c 'eval "$0"'`. Code that prints the parameter, or hands it to a command as an argument, is not linked. Neither is code in double quotes, or code that runs the parameter another way: copied into a variable first, printed into a pipe, or inside a substitution. Static text that reaches the code as a parameter is not read. Static text that an `echo` of one word hands to `xargs sh -c` this way is read as the code: all of it with `-0`, each of its lines in turn for the placeholder of `-I`, which runs the code once for a line, and otherwise its first word, because `xargs` splits what it reads. A harmless first line therefore does not hide the lines after it, as in an `echo` of `true` and, on a second line, a Keychain command, piped to `xargs -I{} sh -c '{}'`. `printf` is not read this way. Text with quotes or backslashes, which `xargs` reads in its own way, is not read. Static text handed to an interpreter behind `xargs` is not read.
- The name check reads tokens, not syntax. A name inside a string or a comment can count, and a name that the code splits or builds is not caught.
- The name check, like the link, runs only when Yopo recognizes every option written before the code or, for a pipe, every option the interpreter is given. An option written after a redirect, as in `node 2>/dev/null --no-warnings`, is left out of that when Yopo does not recognize it: the words before the redirect then decide. So they do when a word after the redirect exists only at run time, as in `python3 2>/dev/null "$x"`. A script name written there, as in `python3 2>/dev/null tool.py`, is read as the program.
- The list holds some names with their module, such as `subprocess.run`. Such a name is not matched when the code imports it on its own and calls it without the module.
- Only static code is read. For `python`, `perl`, `ruby`, `node` and `php`, only the first code argument is read. A download placed in code attached to its option without a space is not linked to the interpreter. A download in a later code argument is not linked to the interpreter either. For `osascript`, code attached to `-e` is not read. `-l` names the language of the texts. AppleScript is the language that `osascript` reads without it, so `-l AppleScript` and `-lAppleScript` change nothing, in any letter case, and a language that exists only at run time is read as AppleScript too, with partial coverage. With any other language alone the texts are not read as an AppleScript, wherever the option stands. JavaScript is read as inline JavaScript, with its name apart (`-l JavaScript`) or attached (`-lJavaScript`). The manual of `osascript` does not say which `-l` it honours when several are given. Where one of them names AppleScript and another names a different language, the texts are read as an AppleScript too, with partial coverage. A value attached to `-l` or to `-s` names no program, as one written apart names none: a download piped into `osascript -lJavaScript` is linked to it, and a program printed into it is read as JavaScript. An AppleScript that is not written after `-e` (one that is piped in, or typed after `osascript -l AppleScript` alone) is not read, and coverage stays partial. Each static text after an `-e` is read as a line of the AppleScript, also when another word is an option, a line that exists only at run time, or any other run-time word; the words that are not read keep coverage partial, and a line that is missing can change what the others mean. Texts written after a script's file, an argument or `--` are handed to the script and are not read.
- A shell that is started with no command is read as a shell that is named with no script: `sudo -s` and `sudo -i`, alone or in a cluster such as `-Es`, with their long forms, `doas -s`, `script` with at most the file it records to, and `su` with its own options and at most a login. A download or a decoding step that is piped to it, or set as its standard input, is linked, also where it stands inside a group or in code that is written out for a shell. A here-string, a here-document or an `echo` of one static word is read as shell text, and any other output is reported as shell input. Which shell starts, and what it reads first, is not known, so coverage stays partial. With a command after it, as in `sudo -s wc -l` or `script -q /dev/null wc -l`, that command is read and the input is its data. `sudo -l`, `-v` and `-k` start no shell, and neither does `script -p` or `-T`, which plays a session back. An option that Yopo does not know leaves the line unlinked, as does one written after a redirect, as in `sudo -s 2>/dev/null --zz`. The words after the login of `su` go to its shell, as a script or as code after `-c`. Yopo does not read them, so `su root -c '…'` and `su -c '…'` keep the reading they had, and a pipe or a redirect into them is not linked. One quoted word after `sudo -s`, as in `sudo -s 'security dump-keychain'`, is run by the shell as code and is not read either.
- `env -S` splits its string into words and reads them as its own, so Yopo reads them as the words behind `env`: `env -S 'bash -c "…"'` reads as `env bash -c "…"` does, and a download that is piped to `env -S 'bash -s'` is linked. The option may stand last in a cluster of `i`, `0` and `v`, with the string attached or as the next word, and GNU's `--split-string` is read too. Coverage stays partial. The string is followed only where it is plain or in one pair of quotes and holds no backslash, `$`, backquote, `#` or line break, because `env` gives those a meaning of its own; any other string is not read. A `~` or a `*` in the string is read as the shell would read it, although `env` hands it on as it stands. `env -S` behind `xargs`, and a program file that is given as a process substitution after the string, are not linked.
- `csh`, `tcsh` and `fish` are read as shells: a download or a decoding step that reaches one is linked, and the code after `-c`, a here-string, a here-document or an `echo` of one static word is read as shell text. Their grammar is not the one Yopo reads, so a line that names one keeps partial coverage, also where the code is harmless, as in `tcsh -c 'echo hi'`, and a word that means something else to them is read as `bash` would read it. The code after `--command` of `fish` is not read, nor the code after its `-C`. Other shells that Yopo does not name, such as `pwsh`, `rbash` or `busybox sh`, are not linked.
- Code that is written out for a shell is read after `-c` alone, after a cluster of options that holds it, as in `bash -ec '…'` or `zsh -lc '…'`, and after options that follow it, as in `sh -c -e '…'` or `bash -c -- '…'`. Any option but a lone `-c` right before the code changes how the code runs, so coverage then stays partial. A pipe into a shell whose `-c` stands in a cluster is still reported as shell input, and an `echo` of one static word before it is still read as shell text, as they were before that code was read. With `-c` alone they are not. Where the first word that is not an option names a script, a `-c` after it is an argument of the script, and Yopo still reads the word after it as code, as in `bash -x tool.sh -c '…'`.
- A here-document or a here-string that sets the standard input of a shell is read as shell text when the shell reads its program there, as in `bash <<< '…'` and `bash <<EOF`: the same shells that are linked for `bash < <(…)`, so `bash tool.sh <<EOF` and `bash -c 'wc -l' <<< '…'` read the text as data, and `bash "$x" <<< '…'` and `bash -c 'bash' <<< '…'` read it as code. The text of a here-string is read when it is written out. The body of a here-document is read when its delimiter is quoted, or when the body holds no `$` and no backtick; under a delimiter that is not quoted, a backslash at the end of a line joins it to the next, as the shell does. A body or a here-string that is expanded first is not read and keeps coverage partial, as in `bash <<EOF` with `$tool dump-keychain` as its body and `bash <<< $'…'`. Findings in the text are reported on the line of the shell. Not read: a here-document or a here-string set on another descriptor (`3<<EOF`); one given to a group, an `if` or a loop (`{ bash; } <<EOF`); one that another command prints into a pipe (`cat <<EOF | bash`); one given to `xargs`, `source` or `eval`; and one given to an interpreter, where a download inside it is not linked to the interpreter either. The grammar does not parse a here-string that is written after another redirect (`bash 2>/dev/null <<< '…'`) or a here-document that is written before the command's name, so those are not read. Where another redirect also sets the standard input (`bash <<< '…' < /dev/null`), the text is still read.
- Shell text in inline code is read only from plain text: one quoted string as the call's first argument, or what backticks delimit in Perl, Ruby and PHP, `qx(…)` or `qx{…}` in Perl, or `%x(…)` in Ruby. Concatenation, interpolation or a backslash escape leaves it unread. A list in brackets is not read. Of several arguments in parentheses, only the first is read. In a Perl or Ruby call without parentheses that passes a comma list, none is read.
- Backticks inside Perl, Ruby or PHP code are read as a command even in prose, such as a comment. An unpaired backtick can hide a later command.
- In Perl and Ruby, a call without parentheses counts a decoder as inside only when the decoder's name starts the argument. Otherwise the decoder counts as beside it.
- Code in a `$'…'` string is not read.
- A process substitution that a redirect sets as standard input, as in `bash < <(…)`, is linked when the command reads its program there: a shell that is given no code and no script, or an interpreter that reads its program from standard input. `/dev/stdin` and `/dev/fd/0` both name standard input, also with a doubled slash or a `/./` in the path, so a shell, an interpreter or `source` that is given one of them as its script reads its program there too. A descriptor that is copied from standard input names it as well: with `3<&0` on the command, or `exec 3<&0` in the same group or code, `bash /dev/fd/3` and `bash <&3` read that input. The order in which the copies are made is not read, and a descriptor that a process substitution is opened on (`bash /dev/fd/3 3< <(…)`) is not followed. A shell that is given a script that is written out, as in `bash tool.sh < <(…)`, reads that input as data and is not linked. A process substitution is not such a script: it exists only at run time, so `bash <(cat) < <(…)` and `source <(cat) < <(…)` are linked. A word that is not written out exists only at run time, and where an option or the script stands it may be `-s` or name standard input: with `s` set to `-s`, `bash $s x` reads its program on standard input. Yopo cannot tell, so the shell is linked, as in `bash "$tool" < <(…)`, `bash $x tool.sh < <(…)`, `bash $dir/tool.sh < <(…)` and `bash "x$@" < <(…)`. That holds for a word with an expansion or a substitution in it, for ANSI-C quotes (`$'…'`), and for a pattern or braces, which Yopo does not expand (`/dev/stdi?` names standard input, and `{-s,x}` is `-s x`). Such a word changes nothing as the value of an option (`bash -o "$opt" tool.sh`) or after a script that is written out (`bash tool.sh "$x"`). A word that a shell may expand to nothing is also read as absent, so `bash -o $x tool.sh < <(…)` is linked: an expansion or a substitution alone outside quotes, `"$@"`, or all the elements of an array. The words are read both with such a word and without it, and the shell is linked when either reading may leave its program on standard input. `source` and an interpreter are not read this way: `source "$x" < <(…)` and `python3 "$x" < <(…)` are not linked. One that is given code written out, as in `bash -c '…' < <(…)`, hands the input to the commands of that code, and is linked when one of them reads its program there, as in `bash -c 'bash' < <(…)`. A shell that is given code is not linked only when Yopo has read that code and its words show that the input is data, as in `bash -c 'wc -l' < <(…)`. Where Yopo cannot tell, the link stays. That is so when the code is not one text that is written out (`bash -c "$run"`, `bash -c $'bash'`, `bash -c 'ba''sh'`), does not parse, or is nested more than three deep. It is so, too, when a command of the code runs something that exists only at run time: its name or the command behind its wrappers (`bash -c '$0' bash`, `bash -c 'exec "$@"'`), a word of `eval`, the file of `source`, or the code of a shell or an interpreter. It is so for an interpreter that is given an option Yopo does not know. And it is so when the command calls a function that the code defines, whatever the function's body holds, or when a later stage of a pipeline runs what the stages before it may hand on, as in `bash -c 'cat | bash'`: any stage may hand its input on but `echo`, `printf`, `:`, `true`, `false`, `ls`, `pwd`, `date`, `whoami`, `id` and `uname`. An `echo` or a `printf` whose words hold an expansion or a substitution may hand it on too, as in `bash -c 'x=$(cat); echo "$x" | bash'`. Code can take the input in and run it in other ways, and the link stays for these. A shell of the code whose own input is made at run time is asked all the same: a here-string or a here-document that is expanded, or a `< <(…)` whose commands may print what they read, as in `bash -c 'read -r x; bash <<< "$x"'`. Code that saves the input to a file and then hands that file to a shell, an interpreter or `source`, or runs it by its path, is linked, as in `bash -c 'cat > /tmp/x; bash /tmp/x'`. The file is matched by its name, and only where a command of the code that reads the input writes it: by a redirect, `tee`, `sponge`, `dd of=`, or a copy of standard input. So `bash -c 'wc -l; bash tool.sh'` is not linked. The action of a `trap`, the command that `find` runs after `-exec`, `-execdir`, `-ok` or `-okdir`, and the commands inside a `>(…)` that a command of the code writes into are asked as commands of the code are. Inline code of an interpreter counts as code that may start a shell when Yopo cannot read it or when it names a call that runs a command or code, as in `bash -c 'perl -e "exec q(bash)"'`. A shell that the code starts behind a launcher that Yopo does not know, as in `bash -c 'ionice -c3 bash'`, or on another host, as in `bash -c 'ssh host'`, is not linked. The words of an `eval` that are written out are read as code, so `bash -c 'eval bash'` is linked and `bash -c 'eval echo hi'` is not. Behind a pipe any shell is linked whatever its words, so `… | bash tool.sh` reads louder than `bash tool.sh < <(…)`. The input can also be set for other commands. A group in braces or in parentheses hands it to the commands inside, whether a redirect sets it or a pipe does, as in `{ bash; } < <(…)` and `… | { bash; }`. So do an `if`, a `while`, `until`, `for` or `select` loop and a `case`, for the commands of their conditions, branches and bodies, as in `… | if true; then bash; fi` and `while read -r l; do bash; done < <(…)`. `exec` with no command, alone or behind `builtin`, `command`, `noglob` or `nocorrect`, sets it for the statements that follow it in the same list, up to the next `exec` that sets it again, as in `exec < <(…)` with `bash` on a later line. In both cases a command counts as it does for a redirect, and it counts where it reads that input: not behind a redirect of its own, not as a later stage of a pipeline, and not in a function's body. A redirect written after a list belongs to the last command of the list, as a shell reads it: `true && bash < <(…)` is linked, and `bash && true < <(…)` is not. A command inside a substitution among the words of a command (`$(…)`, backticks or `<(…)`) reads the input of that command, so `… | { x=$(bash); }`, `… | echo $(bash)` and `bash -c 'cat <(bash)' < <(…)` are linked. A substitution that holds no shell and no interpreter, as in `x=$(cat)` or `echo $(wc -l)`, is not. Which command of a group takes the input first is not followed, so `… | { cat > /tmp/x; echo "$(bash)"; }` is linked. A shell expands the words of a command before it applies the command's redirect, so `echo $(bash) < <(…)` is not linked. Shells differ on whether that holds for an assignment alone, so `x=$(bash) < <(…)` is linked. A redirect that only copies standard input is not one of its own: `<&0`, `< /dev/stdin` and `< /dev/fd/0` hand on the input that is set, so `… | { bash <&0; }` is linked, and `… | { bash < /dev/null; }` is not. In a group, and after `exec`, a command counts only where Yopo sees that it runs the input. So `… | { cat | bash; }`, `… | { eval bash; }`, `… | { $run; }` and a call of a function there are not linked, though the same words are linked as the code of a shell. A loop that runs each line it reads is not linked either, as in `… | while read -r l; do eval "$l"; done`, unless the line is handed to a shell as its code, as in `sh -c "$l"`. Text that reaches a shell through a group or `exec` is not read, and output of a command other than a download or a decoding step is not reported there. What a linked shell reads there is treated as the stage before a pipe is: an `echo` of one static word is read as shell text, and the output of another command is reported as shell input. That holds for a shell that is given code, too, where a shell that the code starts reads the input: `bash -c 'bash' < <(echo '…')` is read as `bash < <(echo '…')` is, and `bash -c 'bash' < <(cat notes.txt)` is reported as shell input. Behind a pipe the text is not read through code that is written with a `-c` of its own (`echo '…' | bash -c 'bash'`). A substitution that holds several statements is reported and not read. Static text in a substitution that feeds an interpreter is not read. A download that is written into a process substitution reaches the commands inside it as it reaches the next stage of a pipe: where standard output is redirected into one (`curl … > >(bash)`), where one is the file that the download is saved to (`curl -o >(sh) …`), and where the next stage is given one and may hand its input on (`… | tee >(bash)`). Only the commands that read first inside it are asked, so `… | tee >(cat | sh)` is not linked. Fed through any other redirect, such as `3< <(…)` or `2> >(…)`, a process substitution is not treated as code that runs.
- AppleScript whose `dscl . -authonly` command takes a part known only at run time does not reach the **Password check** finding.
- Only `curl` and `wget` uploads are reported. One is a **High risk** upload of a store only when the command names a credential, browser or wallet store as its data, or when a command such as `cat` that reads one, or `security` reading the Keychain, feeds it directly: piped into it, printing inside a process substitution that a redirect sets as its standard input (`curl -d @- … < <(cat …)`), or behind `xargs` where the placeholder stands in the value of an upload option or such an option is written last (`… | xargs -I{} curl -d {} …`). Inside the process substitution, the statements of a list, a group, a branch and a loop are asked too, and of a pipeline its last stage, so `< <(true && cat ~/.ssh/id_rsa)` and `< <({ cat ~/.ssh/id_rsa; })` feed the upload. The body of a function and a substitution inside are not read, and a group that is piped into the upload, as in `{ cat ~/.ssh/id_rsa; } | curl -d @- …`, is not either. Behind `xargs`, what the stage before prints can also be the name of the file to send: where the placeholder, or the word that `xargs` appends, stands for the file that an upload option names (`-T {}`, `-F f=@{}`, `-d @{}`, or `-T` written last), the upload is one of a store when a word of the stage before names a credential, browser or wallet file or a folder that holds credentials or wallets (`~/.ssh`, `~/.aws`, `~/.gnupg`, `~/.kube`, `~/.config/gcloud`, a `Keychains` folder, the wallet folders of Electrum and Exodus), as in `find ~/.ssh -type f | xargs -I{} curl -T {} …`. Which files such a command selects is not asked, so a `find` in `~/.ssh` that selects only public keys reads **High risk** too. A file that is found by its name alone, as in `find ~ -name id_rsa`, is not recognized. Where the name stands as the data itself, in a header or in the address, the upload is an ordinary one. Through an encoder or any other redirect it is reported as an ordinary upload.
- Text nested beyond the limits below, or beyond the 32 derived layers, is not read, and coverage is then **Partial**.

The engine accepts up to 256 KiB of UTF-8 text after macOS supplies the input, three nested levels and 256 KiB of cumulative expansion. The Rust version coexists with the TypeScript CLI. To remove the local build, run `cargo clean` in this directory.

## Verification

~~~sh
cargo fmt --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked
cargo audit --file Cargo.lock
~~~

The following optional tests require a graphical session. The first uses a private pasteboard with synthetic data. The second opens test windows and inserts text directly into the editor.

~~~sh
cargo test --locked private_pasteboard -- --ignored
sh tests/build-window.sh
YOPO_TEST_SERVICE_LAUNCH=1 ./target/window-test
./target/window-test
~~~

The launch test sends a private selection during AppKit startup. The window test checks unsupported input, URL-only selections and draft protection, and uses a simulated Slack transport. To also test Keychain access, run `YOPO_TEST_KEYCHAIN=1 ./target/window-test`. It creates and deletes a synthetic entry under a random account without reading the configured webhook.

### Clipboard Monitor tests

Run these checks in a graphical macOS session. They use a uniquely named pasteboard, a simulated notification sink and a temporary real status item. The benchmark measures 100 synthetic 4 KiB copies through the Rust classifier to the menu update. The idle test runs the poller for ten minutes.

~~~sh
sh tests/build-monitor.sh
target/monitor-test
target/monitor-test --benchmark
target/monitor-idle
~~~

To test ⌥⌘Y, launch the new build in /Applications, enable Select to Check and clear the editor. Run `sh tests/test-selection-shortcut.sh` in a logged-in session with a US keyboard layout. Two native test apps post a keyboard event to their own queues without opening Services. Each checks that only the selected URL was sent, its document stayed intact and the installed Yopo became active. Verify Yopo displays **High risk** for nvm v0.40.3. The test leaves the sample in the editor.

For a physical shortcut test, use the nvm v0.40.3 URL as plain text in TextEdit and in a local Chrome text field. Quit Yopo before the first test and clear its editor before the second. Select the URL and press **⌥⌘Y** once in each app. Check for the exact URL, **Selection checked · offline**, **High risk** and `GHSA-m832-vhw2-3vrr`. No download is needed.

Before release, use an isolated macOS test account with synthetic clipboard data. Check the packaged app with Ask, Always Allow, denial and revocation. Exercise notification delivery and denial, a stale notification after relaunch, user switching, sleep, a crowded menu bar, light and dark appearance, and VoiceOver. Confirm that Stop remains available during manual inspection. Check idle CPU and memory growth across repeated bursts. The target is below 1% of one core at idle and below 1.5 seconds at p95 for the menu update.

## License and distribution

Yopo is licensed under the [Apache License, Version 2.0](../../LICENSE). Builds from this source include [LICENSE](../../LICENSE), [NOTICE](../../NOTICE), and [THIRD_PARTY_NOTICES](../../THIRD_PARTY_NOTICES) in `Yopo.app/Contents/Resources/`. Include these documents when distributing the standalone CLI.

After changing dependencies, review upstream license and attribution files, including notices for bundled code. From `rust/yopo`, regenerate the notices and review the diff before committing.

~~~sh
python3 generate-notices.py > target-notices.txt && mv target-notices.txt ../../THIRD_PARTY_NOTICES
git diff -- ../../THIRD_PARTY_NOTICES
~~~

The generator selects MIT where available and groups identical texts. The Tree-sitter crate omits its repository's MIT license. When upgrading it, verify the upstream license at the revision recorded in the crate's `.cargo_vcs_info.json` and update the versioned file under `licenses/`. The release script checks the generated notices and verifies all three documents inside the signed app in the ZIP.
