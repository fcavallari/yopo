---
title: "Yopo installer preview and supply-chain checks - Plan"
type: feat
date: 2026-12-16
topic: installer-supply-chain
artifact_contract: ce-unified-plan/v1
artifact_readiness: implementation-ready
deepened: 2026-12-16
product_contract_source: ce-brainstorm
execution: code
---

# Yopo installer preview and supply-chain checks - Plan

## Goal Capsule

- **Objective.** Before running a familiar installer, a macOS user can see what it could download or change and decide whether evidence of compromise warrants stopping.
- **Product authority.** The Product Contract below defines the first release and its acceptance examples.
- **Means.** Extend the existing static inspector with release-bundled references and a local action preview (KTD1–KTD4).
- **Authority.** R1–R12 govern behavior. The planning decisions below govern implementation within those limits.
- **Execution profile.** Test first on macOS with synthetic inputs and injected transport. No live installer requests.
- **Stop conditions.** Stop release if testing shows pre-consent traffic, sample execution, false reference matches or disclosure of preview data.
- **Tail ownership.** The implementer owns verification and cleanup. Release maintainers own reference review, expiry and revocation.

---

## Product Contract

### Summary

Show the expected actions of Homebrew, rustup and nvm installers even when the command is recognized and the script matches a reviewed copy. Explain suspicious changes and show where inspection ends.

### Problem Frame

A familiar command can retrieve different bytes tomorrow. An unchanged script can also point to a replaced downstream file. Users need to know exactly which evidence Yopo checked.

### Key Decisions

- Focus on the decision before installation (session-settled: user-directed — chosen over retrospective investigation: the user needs a warning before running the command).
- Combine reviewed references with behavior analysis (session-settled: user-approved — chosen over hash-only alerts: legitimate releases also change bytes).
- Start with the Rust macOS app and identify downstream downloads without retrieving them (session-settled: user-approved — chosen over full chain verification: make the limits of first-stage inspection visible immediately).

### Key Flows

- F1. **Trigger.** A user pastes a recognized command.
  - **Steps.** Review the initial destination offline. Confirm inspection of the displayed URL. Open the preview and compare expected actions with changes highlighted by Yopo.
  - **Outcome.** The user can identify the strongest reason to stop or review and see which files remain unchecked.

### Requirements

- R1. Show source recognition and the command's intended use of the first download offline, marking remote content unchecked until inspection succeeds.
- R2. Preserve explicit consent for each initial request under the existing macOS inspection restrictions. Never execute samples or automatically contact subsequent destinations.
- R3. Compare the inspected bytes against independently reviewed SHA-256 references scoped to the exact installer source and applicable version. Show the reference identity and review date when available.
- R4. Treat missing, stale or inapplicable references as unverified. A new response must never become trusted automatically.
- R5. Offer an action preview for every successfully inspected supported installer, including exact matches with no warnings.
- R6. For each inferred download, show the file or package, masked destination, platform or branch condition, and intended use where recoverable. Distinguish saving, unpacking and running a file.
- R7. Explain consequential effects in plain language with source evidence, including elevated privileges, persistent shell changes and potential access to sensitive data. Explain the practical risk even for expected behavior.
- R8. Distinguish observed script bytes from inferred actions and unchecked downstream content. Mark unresolved targets and unsupported logic as partial coverage without guessing.
- R9. Highlight changes in destinations, execution and privileges relative to reviewed behavior when comparison is possible. Otherwise label the behavior comparison unavailable.
- R10. Report a digest change alone as “Review changes.” A matching digest or recognized URL must never suppress independent risk findings.
- R11. Show “High risk — do not run” for strong evidence such as unexpected credential collection followed by transmission to an unrelated destination. Explain the evidence without claiming a confirmed incident.
- R12. Restrict every conclusion to the inspected response. Warn that running the original command may fetch different bytes.

### Illustrative preview

> **Recognized source · Reviewed script matches · One file unchecked**
>
> On Apple Silicon, this script would download an archive from packages[.]example and unpack it into your home directory. It would add a directory to your shell search path. This can change which program runs when you type a command.
>
> **Evidence** — script lines 8–15. Yopo inspected the script only. The archive contents remain unknown.

### Acceptance Examples

Use inert local responses with the same command and URL across each comparison. The preview above is fictional.

- AE1. **Given** a reviewed matching installer, **then** the preview still explains expected downloads and shell changes, with no compromise alert from those facts alone. Covers R5–R7.
- AE2. **Given** only a comment change, **then** show a digest difference and no detected action changes. Covers R3, R9–R10.
- AE3. **Given** a new destination for an executable download, **then** identify the changed host and the execution step without declaring compromise from the host change alone. Covers R6, R9–R10.
- AE4. **Given** simulated evidence of credential collection and unrelated transmission, **then** the high-risk warning persists even with a matching reference. Covers R10–R11.
- AE5. **Given** an unchanged script pointing to a mutable archive, **then** a matching result applies only to the script and the archive remains unchecked. Covers R8, R12.
- AE6. **Given** platform branches and a dynamically constructed target, **then** show known alternatives as conditional and the unresolved target as unknown. Covers R6, R8.
- AE7. **Given** a missing, expired or wrong-version reference, **then** repeated inspection remains unverified and still shows available actions. Covers R4–R5.
- AE8. **Given** cancellation, a rejected redirect or a failed request, **then** show why the content remains unchecked and never reuse an earlier match. Cancellation before consent produces no network activity. Covers R1–R2.

### Success Criteria

The offline suite exercises all three installer families with both matching and changed responses. It verifies the displayed evidence, risk and coverage independently, with zero live requests and zero sample execution.

### Scope Boundaries

- Defer downstream retrieval, signature and provenance verification, and third-party reputation checks. Future verification should distinguish an invalid signature from missing verification evidence.
- Exclude background monitoring, automatic installation and retrospective incident investigation.

### Sources

- `rust/yopo/src/lib.rs` defines recognized source patterns. `rust/yopo/README.md` describes inspection limits and the separation of risk from coverage.
- `rust/yopo/src/inspection.rs` and `rust/yopo/src/macos.m` cover the existing response and consent flow.
- `packages/cli/src/installer-service.ts` provides a reference for separate downstream inspection in TypeScript.

---

## Planning Contract

### Key Technical Decisions

- KTD1. Ship a read-only reference catalog inside each app build (session-settled: user-directed — chosen over a separate signed update channel: preserve offline operation and mark expired records unverified). The installed build and local clock are trust assumptions. A compromised build or manipulated clock is outside this check.
- KTD2. Compare raw response bytes before display transformations. Key records by the validated URL verbatim, including version paths and trailing slashes. Homebrew HEAD and rustup are moving sources. Their reference revision identifies the reviewed snapshot only. A match establishes byte equality, with no publisher authentication claim. See [SLSA artifact verification](https://slsa.dev/spec/v1.2/verifying-artifacts).
- KTD3. Collect potential actions during the existing Tree-sitter Bash walk. Retain evidence even when coverage is partial. Avoid an additional interpreter or a second fetch. Keep source recognition independent of transport eligibility.
- KTD4. Put the action list in the existing Steps view under a distinct installer heading. Overview must direct users there even on a match. This preserves existing tab positions and keeps untrusted strings out of the summary that Slack shares.
- KTD5. Keep integrity, coverage and behavior separate. Use the same combined assessment for the window, CLI inspection and redacted reports. No change to ordinary offline command exit codes.

### Reference lifecycle

A maintainer identifies an immutable upstream revision independently of the live install endpoint. Record its source link, reviewed revision, exact target, SHA-256, review and expiry times in UTC, reviewer and versioned expected actions. A second reviewer checks the content against the independent source and approves the action inventory. Never derive trust from an inspection result. Use separate synthetic records in tests.

Use one inspection start time, with review time inclusive and expiry exclusive, following the [TUF freshness model](https://theupdateframework.github.io/specification/latest/). Default to a maximum 30-day review window for this first release. Invalidate duplicate active keys, invalid dates, malformed digests, revoked entries and unavailable time. Revocation of a digest takes precedence over matching records. Publish corrections and revocations with updated builds. Existing installations retain their bundled knowledge until update or expiry. Document the installed catalog date and this limitation.

### Assessment rules

Apply the strongest applicable behavior finding first. Present integrity and coverage underneath it, including on high risk. Only use the comparison rows for recognized supported sources.

| Evidence | Primary advice if no stronger finding | Exit |
|---|---|---|
| High-risk finding in either report | Do not run | 11 |
| Suspicious behavior | Review flagged behavior | 10 |
| Valid reference, changed digest | Review changes | 10 |
| Missing usable reference, failed retrieval or partial analysis | Inconclusive, explain the gap | 10 |
| Reviewed match with complete supported analysis | Matches reviewed copy, list unchecked files | 0 |
| Explicit CLI inspection unavailable | Unchecked, preserve invalid input code 2 or highest risk | 2, 10 or 11 |
| Canceled or offline window without inspection | Retain original verdict, mark content unchecked | Original |

When multiple rows apply, keep every relevant qualification visible. Limited coverage from unchecked downloads alone permits exit 0 on a match. Partial syntax or truncated evidence requires review. Treat an invalid remote analysis as inconclusive. Use explicit states because numeric severity alone cannot distinguish these cases. Map integrity-only review to Inconclusive in existing risk fields. Keep the detailed status local and use fixed, redacted reasons in shareable summaries. No new export schema or Slack automation.

### Implementation boundaries

The Rust library owns typed observations and comparison logic. The binary owns consent, time, network, digest and composition. AppKit presents the result without recomputing trust. Keep TypeScript, AppleScript and the clipboard monitor outside this change. Retain the existing single literal URL, sandbox, public address, TLS, no-redirect and 256 KiB checks. A rejected request may have only a generic transport failure reason.

---

## Implementation Units

### U1. Establish offline controls

- **Goal.** Pin current eligibility, risk and privacy behavior before extending the inspector.
- **Requirements.** R1–R2, R10–R12, F1, AE8.
- **Dependencies.** None.
- **Files.** `rust/yopo/src/inspection.rs`, `rust/yopo/src/main.rs`, `rust/yopo/tests/corpus.rs`, new `rust/yopo/tests/fixtures/installers/`.
- **Approach.** Pair each family’s unchanged input with inert response variants. Extend the injected confirmation and fetch harness with counters. Use synthetic data in memory and examples under reserved domains.
- **Test scenarios.** Cover Homebrew substitution, rustup pipe and versioned nvm. Check multiple URLs, masked text, untrusted flags, cancellation and sandbox denial. Preserve independent warnings even beside a listed source.
- **Verification.** Record the exact eligible target for each supported form. Rejected or canceled cases make zero fetch calls. A recognized benign command with explicit CLI inspection and no sandbox returns 10. No test invokes a sample.

### U2. Bind independently reviewed references

- **Goal.** Return a reproducible integrity result for the confirmed target.
- **Requirements.** R3–R4, R10, AE1–AE2, AE7.
- **Dependencies.** U1.
- **Files.** New `rust/yopo/src/reference.rs`, `rust/yopo/references/installers.json` and `rust/yopo/references/README.md`. Register the module in `rust/yopo/src/lib.rs`.
- **Approach.** Embed the catalog at compile time. Use typed records with duplicate-field rejection before conversion to serde_json values. Declare serde directly in `rust/yopo/Cargo.toml` and update `rust/yopo/Cargo.lock` if deriving deserialization. Reject a malformed revocation list for the whole catalog. Accept injected catalog, start time and computed digest. Return a typed match, change or unverified reason and eligible reference metadata per KTD1–KTD2. Keep revocations separate from active records. Surface a known revocation as an explicit stop recommendation with unverified integrity and at least exit 10. Do not claim confirmed compromise.
- **Test scenarios.** Exercise both time boundaries, clock before review, duplicate records and JSON fields, malformed revocations, revoked digests, a one-byte change, wrong path or version and malformed catalog. Repeat an unknown inspection without changing the catalog.
- **Verification.** A matching digest at another URL never establishes a match. Invalid inputs preserve generic inspection. Production data contains no test fallback.

### U3. Extract explainable actions

- **Goal.** Explain likely effects and their limits even on a reviewed match.
- **Requirements.** R1, R5–R8, R11, AE1, AE4–AE6.
- **Dependencies.** U1.
- **Files.** `rust/yopo/src/lib.rs`, `rust/yopo/src/explain.rs`, `rust/yopo/src/report.rs`, new `rust/yopo/src/actions.rs` and `rust/yopo/tests/actions.rs`.
- **Approach.** Collect observations before unsupported argument handling drops evidence. Preserve source line, layer, guard, operation, artifact, destination and privilege context. Start with literal curl/wget, pipes to shells, file outputs, extraction, execution, sudo, shell startup writes and existing sensitive access findings. Associate files only through unambiguous literal paths in the same straight-line scope. Invalidate links on reassignment or branch joins. Label unresolved expressions explicitly.
- **Test scenarios.** Check saved versus piped content, guarded architecture alternatives, an indirect URL, unrelated adjacent operations, quoted examples and malformed syntax. Use disconnected synthetic observations for a sensitive read and unrelated transfer control. For a directly linked sensitive transfer retain high risk and both evidence locations.
- **Verification.** Preserve existing parser deadlines, depth and byte limits. Cap preview at 64 actions with bounded escaped fields. Truncation yields partial coverage. Continue the independent risk scan and test a high-risk finding after the 64th action. Nothing is labeled executed.

### U4. Compare behavior and compose the assessment

- **Goal.** Explain the difference between a changed file and concerning behavior.
- **Requirements.** R3–R4, R8–R12, AE2–AE8.
- **Dependencies.** U2, U3.
- **Files.** `rust/yopo/src/actions.rs`, `rust/yopo/src/reference.rs`, `rust/yopo/src/inspection.rs`, `rust/yopo/src/main.rs`, `rust/yopo/tests/report.rs`.
- **Approach.** Pass the confirmed target and captured time through inspect_with to review. Use the existing SHA-256 of the original buffer. Compare version-compatible inventories using ordered operation, destination, artifact, guard and privilege values before masking, excluding line numbers and comments. Preserve duplicates. Mark comparison unavailable on ambiguity, incompatible inventories or partial extraction. Show any individually supported new findings without asserting a complete diff.
- **Test scenarios.** Compare comment-only changes, a different host, reordered actions, privilege escalation, unchanged scripts with mutable dependencies, and missing references. Check a matching digest paired with high-risk evidence. Include equal-code ties and transport failure.
- **Verification.** Replace severity selection from serialized JSON in workspace_payload with the assessment rules. Check original and remote risk independently, combinedRisk, Markdown, CLI and window status against the table.

### U5. Present local evidence and clear stale state

- **Goal.** Make the trusted-source preview discoverable without disclosing sensitive details.
- **Requirements.** R1–R2, R5–R12, F1, AE1, AE5–AE8.
- **Dependencies.** U4.
- **Files.** `rust/yopo/src/inspection.rs`, `rust/yopo/src/main.rs`, `rust/yopo/src/workspace.h`, `rust/yopo/tests/window.m`.
- **Approach.** Distinguish cancellation from failed retrieval and success. Use attempt status in main.rs to re-enable Inspect after failure or cancellation. Require fresh consent for retries. Send preview rows only through local_view. On first opening Steps after success, preselect the installer summary and label the action picker. Pair each effect with its consequence and remote line reference. Defang hosts, omit credentials, queries and fragments, mask path tokens and escape controls. Show only safe literal filenames and normalized branch descriptions. Build Slack text from a separate redacted summary, independent of Overview. Use a separate empty or unresolved message when no actions can be recovered. Never highlight remote evidence in the input editor.
- **Test scenarios.** Verify the installer summary opens first even with original findings on a match, inspect an unknown branch, cancel and retry, edit, clear and replace input. Test long strings and hidden control characters. Use canary secrets in URL fragments, path tokens, filenames, conditions and source fields. Exercise Slack sharing after an integrity-only exit 10.
- **Verification.** AppKit shows neither stale data nor a reassuring verdict above a stronger warning. JSON, Markdown, default CLI text and simulated Slack payload contain no canary. Existing Decoded and Layers views remain usable.

### U6. Qualify the three installer families

- **Goal.** Demonstrate usable coverage and establish release maintenance.
- **Requirements.** R1–R12, F1, AE1–AE8.
- **Dependencies.** U5.
- **Files.** `rust/yopo/references/installers.json`, `rust/yopo/references/README.md`, `rust/yopo/tests/fixtures/installers/`, `rust/yopo/README.md`, `README.md`.
- **Approach.** Run the matrix below using local responses. Document how to review, replace and revoke records, plus guidance for interpreting a match. For each family obtain independently reviewed metadata through the release process. Record gaps as unverified and withhold matching claims for uncovered versions.
- **Test scenarios.** Exercise each family against a reviewed control, harmless drift and strong synthetic evidence. Check stale and missing records across builds.
- **Verification.** Record evidence for each family separately. Never count a synthetic reference as production coverage.

---

## Verification Contract

Run from `rust/yopo` on macOS. Keep test transport injected and Slack simulated. The dependency advisory check is separate from the offline fixture suite.

| Gate | Required proof |
|---|---|
| Formatting and lint | `cargo fmt --check` and `cargo clippy --locked --all-targets -- -D warnings` pass |
| Offline regression | `cargo test --locked` passes existing tests and AE1–AE8, including U1 request counters |
| Native presentation | In a graphical session run `sh tests/build-window.sh` then `./target/window-test` with synthetic results |
| Release readiness | `cargo audit --file Cargo.lock` and a maintainer review of catalog provenance, timestamps and supported keys |
| Privacy and containment | Verify zero pre-consent requests, at most one permitted download, zero downstream fetches and no preview data in shared surfaces |

For each family, keep the install command identical across fixture variants. Record expected and actual integrity, risk, coverage, advice and action list. Test the failure path with a rejected response and a second input after success. Graphical tests require macOS and must be recorded as pending if unavailable.

---

## Definition of Done

- Each unit meets its verification line and the full matrix has recorded outcomes.
- Each advertised family has at least one independently reviewed current production reference before release. Missing approvals block that coverage claim.
- The release notes identify the supported targets, uninspected downstream content and update limitations. Roll back a bad catalog with a corrected release and explicit revocations.
- Remove abandoned experiments, diagnostic logging and temporary samples. Preserve unrelated working-tree changes.
