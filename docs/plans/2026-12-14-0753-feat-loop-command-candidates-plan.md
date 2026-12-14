---
date: 2026-12-14
topic: loop-command-candidates
artifact_contract: ce-unified-plan/v1
artifact_readiness: implementation-ready
product_contract_source: ce-plan-bootstrap
execution: code
---

# Loop command candidates in Yopo

## Goal Capsule

- **Objective:** An analyst can see the finite commands a static AppleScript list may supply to a shell call inside a loop, with links to the original list items and a clear statement that execution is unknown.
- **Means:** Recognize a deliberately narrow, side-effect-free list → `repeat with` → shell-sink corridor and report candidates separately from proven transformations (KTD1–KTD3).
- **Authority:** The user's request for continued defensive deobfuscation; the ranked candidate-ledger idea in `docs/ideation/2026-12-13-applescript-deobfuscation-ideation.md`; the existing engine's conservative proof boundaries.
- **Stop:** No candidate is reported unless every list member and the loop-to-sink binding are proven within the accepted syntax.
- **Execution profile:** Implement and verify locally, review, then open a draft PR. No sample execution.

## Product Contract

### Problem Frame

The engine decodes complete scalar lists and constant indices but clears list proof on `repeat`. A local read-only sample places a deterministic encoded command list immediately before `repeat with x in list`, then passes `x` to `do shell script` inside `try`. The existing report leaves that shell argument unresolved and hides the finite alternatives. The analysis must expose possible values without implying that every command ran or that any branch succeeded.

### Requirements

- R1. For a proven, bounded list of **text values** assigned on the physical line immediately before an accepted `repeat with item in list` corridor, report each item as a possible shell command when the first executable body statement after optional `try` is `do shell script item`, `do shell script contents of item`, or either form assigned to a result variable. Publish candidates only after the complete loop body and its closing `end repeat` pass the safety check in KTD2.
- R2. Each candidate has the decoded value, its list-item definition span, the loop header span, and the **exact** shell argument span, excluding comments and modifiers. Preserve order and duplicate values at distinct definitions.
- R3. Candidate status is explicitly **possible, not executed** in human reports and machine-readable JSON (`status: "possible"`, `execution: "unknown"` per entry). It is separate from transformations, findings and indicators. The shell argument remains unresolved in reconstructed source and keeps the existing partial diagnostic.
- R4. Fail closed on non-list or dynamic sources, nested/multiline lists, non-scalar elements, an intervening line between assignment and loop, an unknown statement or write anywhere in the loop body, a different shell argument, aliasing, nested loops, a missing closing `end repeat`, comments or strings posing as statements, and size or count limit breaches.
- R5. Expose candidates in JSON, Markdown, and the local web report with inert rendering and exact source line **and column** for each list item, since several items can share one physical line. Markdown also includes a bounded original-member excerpt. In the web report, each candidate has a keyboard-usable control that selects its exact definition in the source textarea. Hide the candidate section when no candidate was proven; keep existing partial diagnostics visible rather than implying no command is possible. The additive report field increments the JSON schema version to `1.1`.
- R6. Use synthetic fixtures for regression tests. Analyze the external malware samples only as read-only text; never execute or copy them into the repository.

### Acceptance Examples

- AE1. `set cmds to {"id", "whoami"}` followed by `repeat with c in cmds`, `try`, `set result to do shell script c`, and closing blocks yields two possible candidates in order, each with its own list-item span and the shared shell-argument span. The shell text remains `c`, and the result is partial.
- AE2. An encoded member such as `(character id 105) & "d"` yields candidate `id` and points to the encoded member, not only the whole list or the later use.
- AE3. If the loop body writes `c` or `cmds`, calls an unknown handler, or contains an unrecognized executable statement before **or after** the sink, candidates are empty. In particular, `set item 2 of cmds to "evil"` after the sink must reject the entire candidate set because a later iteration can see the new value. The same holds when the list is nested, too large, or the shell argument combines `c` with an unknown operand.
- AE4. A loop-looking string/comment yields no candidate. A repeated command in two list elements on the same line yields two candidates with different definition spans and columns in every report. A shell argument followed by a comment has a span that slices only the argument token from the original source.

### Scope Boundaries

This increment handles one narrow loop corridor and one directly bound shell argument. It does not interpret branches, infer successful execution, unroll loops into reconstructed source, evaluate handler calls, or extract findings/IOCs from candidates. More general reference-aware loop interpretation, nested target tables, and delimiter state remain separate ideas in the ideation document.

## Planning Contract

### Key Technical Decisions

- KTD1. **Separate candidate evidence:** Add a dedicated `commandCandidates` result array with literal `status: "possible"` and `execution: "unknown"` on every entry, rather than presenting possible values as scalar transformations or decoded findings. This preserves the current meaning of `reconstructedSource` and `partial`.
- KTD2. **Bounded corridor:** Re-evaluate the static list assignment on the physical line immediately before `repeat`; this avoids trusting the existing statement pass's list map across a skipped block-comment closing line that could hide a write. Hold candidates pending until a complete matching `end repeat`. Before the sink, allow only blank lines and a plain `try`. After the sink, allow only plain structural endings, simple checks of the shell result (`if length of result is integer then`, `if result contains a scalar literal then`), and `return result` inside a recognized `if`; reject every other executable line, including an unconditional return, write, or call through any variable, even after the sink. Cap the body at 100 lines. This deliberately accepts the observed read-only sample shape without treating an unchecked later mutation as harmless. Do not build a general control-flow interpreter in this PR.
- KTD3. **Element provenance:** Extend the static-list parser's returned metadata with relative element ranges. The assignment stores the absolute list-expression start so result spans identify each member precisely.
- KTD4. **Resource ceiling:** At most 32 candidates and 100,000 decoded candidate characters per loop, plus 256 candidates across one analysis. An over-limit corridor produces no candidate and retains the unresolved-shell diagnostic; no partial candidate set is emitted.
- KTD5. **Report version:** Emit schema `1.1` for the new required field. Update CLI/web fixtures and tests together; render untrusted candidate strings with existing fenced-code or text-node helpers.

### Assumptions

The user authorized LFG continuation after PR#5 merged. The first implementation selects the highest-ranked opportunity and the conservative corridor described above. The scope of future loop semantics remains open for later work; no product blocker prevents this bounded increment.

## Implementation Units

### U1. Capture exact list-element origins

- **Goal:** Preserve each scalar list item's relative source range without changing its value or rejection rules.
- **Requirements:** R2, R4.
- **Files:** `packages/engine/src/expressions.ts`, `packages/engine/test/expressions.test.ts`.
- **Approach:** Record trimmed element boundaries during the existing single-pass list split; retain the source and values API while adding immutable range metadata.
- **Test scenarios:** Mixed quoted/decoder commas, leading whitespace, duplicate values, malformed and over-limit lists.
- **Verification:** Targeted engine expression tests, then build/typecheck.

### U2. Report bounded loop candidates

- **Goal:** Recognize the accepted corridor and surface possible commands without claiming execution.
- **Requirements:** R1–R4, R6.
- **Files:** `packages/engine/src/transform.ts`, `packages/engine/src/types.ts`, `packages/engine/src/analyze.ts`, `packages/engine/test/transform.test.ts`, `packages/engine/test/analyze.test.ts`.
- **Approach:** Analyze the adjacent assignment and loop header from original source with the static-list evaluator; this keeps candidate proof independent of the statement pass's conservative reset and any stale map entry. Carry a pending state through the complete body, accepting a single bare loop variable or `contents of` that variable as the shell argument and only KTD2's recognized side-effect-free tail. Discard the whole set on any unsupported line, malformed closure, or limit breach; emit records only after `end repeat`. Leave shell reconstruction and diagnostic unchanged.
- **Test scenarios:** AE1–AE4; CRLF offsets, case-insensitive names, no stale proof across writes, nested/unknown flow, parser ceilings, and `maxDepth` behavior.
- **Verification:** Targeted transform/analyze tests, full engine suite.

### U3. Present candidates consistently

- **Goal:** Make the new evidence readable and explicitly uncertain in CLI and web reports.
- **Requirements:** R3, R5.
- **Files:** `packages/cli/src/format.ts`, `packages/cli/src/web-page.ts`, `packages/cli/test/format.test.ts`, `packages/cli/test/web-page.test.ts`, `packages/cli/test/main.test.ts`, `README.md`.
- **Approach:** Add a separate candidates section with source line and column, a bounded original-member excerpt in Markdown, and possible-only wording. In web, a candidate's source control focuses the input and selects its definition span; hide the section when candidates are empty. Use inert rendering; update schema fixtures and CLI examples.
- **Test scenarios:** JSON schema shape, Markdown with hostile content, web rendering and keyboard-triggered source selection with a real engine result; no-candidate section hidden while a partial diagnostic remains visible.
- **Verification:** Full CLI/web suite and local browser smoke on a synthetic fixture.

## Verification Contract

| Gate | Command or check | Evidence |
|---|---|---|
| Build | `npm run build` | TypeScript output succeeds. |
| Types | `npm run typecheck` | Public result and fixtures agree. |
| Regression | `npm test` | Engine, CLI and web suites pass. |
| Repository | `git diff --check` | No whitespace errors. |
| Browser | Local synthetic list-loop-sink flow | Possible label, values, spans and partial status appear without execution claim. |
| Sample | Read-only `module.script` analysis | Candidate presence or explained limit, with no sample execution or repository copy. |

## Definition of Done

- AE1–AE4 and R1–R6 are covered by meaningful synthetic tests and local verification.
- Candidate values are clearly possible-only in every report surface, with accurate definition and sink spans.
- Full test suite, build, typecheck and browser smoke pass; no unrelated or experimental code remains.
- Review findings are resolved or recorded transparently before the draft PR is opened.
