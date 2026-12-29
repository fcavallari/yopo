# Security

Yopo reads text that may have been written to deceive or attack whoever reads it. This document says what Yopo's macOS app does to stay safe while doing that, and where those measures stop.

To report a vulnerability, use GitHub's private vulnerability reporting on this repository if it is enabled. Otherwise open an issue that asks for a private channel, without the details.

## What Yopo will not do

- **Run the sample.** No process is started, no script is evaluated, no link is opened. `rust/yopo/tests/hygiene.rs` fails the tests if one of the calls it lists for doing these appears in the app's source. The list covers the usual ways and cannot be complete.
- **Download without asking.** The first check is offline. A download happens only after you confirm the exact address in a dialog.
- **Share your text.** Exports and Slack reports contain the verdict, fixed finding text, counts and a hash. They never contain the sample, previews, paths or addresses.

A verdict is lexical evidence about text. It is not proof of what a command will do, and "No warning signs found" is not a guarantee of safety.

## Two processes

Yopo parses shell text with tree-sitter and fetched pages with libxml2. Both are C libraries reading hostile input, so they run in a separate helper process.

| | The app (`yopo-rs`) | The parser helper (`parser`) |
| --- | --- | --- |
| Entitlements | App Sandbox, outbound network, files you explicitly choose | App Sandbox only |
| Network | Confirmed downloads, Slack and, in builds with the Ficus panel, explicit Ficus sessions | No sockets |
| Keychain | The Slack webhook address | Not established either way; see below |
| Parses untrusted text | No (release builds) | Yes |
| Libraries | AppKit, libcurl, Security | libSystem and libxml2 only |

The helper lives inside `Yopo.app` as an XPC service and stays up while the app runs. It exits if one request takes more than 4 seconds or if it grows past 256 MiB.

The app treats the helper as if an attacker controlled it. It rebuilds each report from the helper's reply and keeps only what it can check:

- Finding text must match a fixed table compiled into the app.
- Positions must fall inside the text you gave Yopo.
- The address offered for inspection must appear in your own text and pass Yopo's narrow URL rules.
- The address offered for inspection must be a whole word of your text, not part of a longer address.
- A command found on a page is dropped unless every word of it, and every address in full, appears on the page the app itself downloaded. Only HTTPS addresses are accepted.

If the helper is missing, slow, or sends anything else, the result is "Not analyzed" (exit code 2), and the clipboard monitor shows a distinct "Not analyzed" alert for recognized commands. Yopo does not fall back to parsing in the app.

A release build that is not running inside an enforced sandbox refuses to analyze. The check asks the kernel; it does not trust the entitlement alone.

## Ficus observation

This section applies only to builds made with `YOPO_FICUS_OBSERVATION=1`. Other builds do not contain the panel or its loopback client.

The optional panel reads a session descriptor you choose in an open dialog. It holds the credential in memory and uses it only for authenticated requests to `127.0.0.1` on the port in that descriptor. The client disables proxies and redirects. The Ficus helper starts separately from Terminal and manages the isolated lab through Tart. The panel can authorize the fixed benign fixture and request a pause of that session. Clipboard and editor text, the parser connection, and Slack share data stay outside this protocol.

## Limits

These are the things the design does not protect against.

- **AppleScript reconstruction is untrusted.** A compromised helper can invent preview text; formatting controls are escaped, but the app does not verify its semantic correspondence to the input.
- **A compromised helper can change a verdict.** It cannot inject text into what you share or pick where the app connects, but it can report fewer findings than it should. The helper is not restarted between checks, so once one input has compromised it, it can under-report every later check, and every page it reads, until you quit Yopo.
- **The helper can ask macOS to open a link.** App Sandbox lets any sandboxed process ask LaunchServices to open a URL in your browser, and no entitlement removes that. A compromised helper has no sockets, but it could try this. Whether the request succeeds from the signed helper has not been tested.
- **The helper may be able to read the clipboard.** App Sandbox does not block pasteboard reads. Yopo makes no claim of clipboard isolation.
- **Whether the helper can reach the Slack webhook in the Keychain has not been established.** With ad hoc signing the two processes have different identities, which should keep the item apart; this was not verified.
- **libcurl still handles server responses in the app.** That process needs the network, so its HTTP and TLS code cannot be moved out. Isolation covers tree-sitter and libxml2.
- **A server can still answer Yopo differently.** The download names the same tool your command names, but a server can vary its answer by address, time or request count. Findings apply only to the response Yopo received.
- **After the helper is stopped for exceeding a limit, macOS may wait up to about ten seconds before starting it again.** Checks in that window return "Not analyzed".
- **The window waits for the helper.** If the helper hangs, the window is unresponsive for up to five seconds before it reports "Not analyzed".
- **A debug build parses in the app.** `cargo build` and `cargo test` do not use the helper. Use `build-local.sh` for anything you run on real samples.
- **The published checksum shows a download is intact, not who built it.** Ad hoc signed releases carry no developer identity. Developer ID signing and notarization are supported by the build script but have not been exercised.

## Clipboard rules

These hold for the one-time clipboard read, the Services shortcut and the Clipboard Monitor.

- Clipboard text is never written to disk, preferences, the Keychain, a log or a notification. AppKit materializes pasteboard data before its size can be checked; Yopo bounds additional copies and refuses data over 256 KiB.
- The Clipboard Monitor is off at every launch and starts only after you confirm. Its menu bar item is always visible while it runs; hiding the item stops monitoring. Pause and Stop are in that menu.
- The monitor keeps no history. It hands a copy to the helper, keeps only a risk category, and shows fixed alert text.
- Clipboard text enters the window only after you choose "Load current copy", and only if the clipboard has not changed since the alert.
- Items marked concealed or transient, password-manager types, files and images are skipped.
- Yopo never writes to the general clipboard.

The only thing Yopo stores between launches is one on/off preference for the Services shortcut, plus the Slack webhook address if you add one.

## Supply chain

`Cargo.lock` is committed and every build uses `--locked`. CI runs `cargo audit` and `cargo deny` (advisories, licenses, sources and duplicate versions), the test suite, short fuzzing runs of the parsers and of the helper's reply format, and builds and checks the signed app. Each release publishes a SHA-256 checksum next to the ZIP.

tree-sitter is built from a copy in `rust/yopo/vendor` with one change, described in [its README](rust/yopo/vendor/README.md). `cargo audit` and `cargo deny` match advisories only to crates from a registry, so they do not report advisories for that copy.
