---
title: Typed Target Manifest - Plan
type: feat
date: 2026-12-14
artifact_contract: ce-unified-plan/v1
artifact_readiness: implementation-ready
product_contract_source: ce-plan-bootstrap
execution: code
---

# Typed Target Manifest - Plan

## Goal Capsule

- **Objective:** An analyst can inspect the ordered target rows hidden in repeated AppleScript list appends, with each label and path expression independently marked as proven or unresolved.
- **Means:** Recognize a bounded `set list to {}` followed by `set list to list & {{label, path}}` corridor, decode safe text fields, and present source-linked observed rows separately from runtime claims.
- **Authority:** Continued Yopo development after PR #7; the ranked typed-target-manifest idea in `docs/ideation/2026-12-13-applescript-deobfuscation-ideation.md`; current static analysis and provenance contracts.
- **Stop:** An ambiguous append or flow barrier ends the corridor. No later row is attributed to that initializer without a new proven empty-list assignment.
- **Execution profile:** Implement and verify with synthetic fixtures. Inspect the local malware sample only as read-only text; never execute or copy it into this repository.

---

## Product Contract

### Problem Frame

Yopo decodes bounded scalar lists and constant indices but rejects nested lists. A read-only local sample builds target tables through repeated nested-pair appends. Its labels are often statically encoded while paths combine a dynamic base with an encoded suffix. The current report shows many isolated fragment transformations but no ordered view of these target rows. Analysts need the labels and path recipes together without a fabricated complete path or a claim that the table was reached at runtime.

### Summary

Show each accepted source-order append as an observed row. A row retains useful proven text even when its neighboring field stays symbolic or unknown. The report identifies the initializer and both original fields, marks runtime execution unknown, and never treats an unresolved path recipe as a complete path indicator.

### Requirements

**Recognition and evidence**

- R1. Recognize only a single-line empty-list initializer and subsequent single-line self-appends whose right operand is exactly a one-item outer list containing a two-field inner list, `{{label, path}}`. Match the accumulator case-insensitively and preserve source order and duplicate rows.
- R2. Treat each accepted append as observed source evidence, not proof of the final runtime list or execution. Carry the initializer, append, label, and path spans as exact, end-exclusive positions in the original decoded source string, using the existing UTF-16 offset convention for textarea selection.
- R3. Decode the label and path independently. A field is proven text only when every operand has proven AppleScript text semantics; an unknown operand, including the left operand of `&`, prevents a proven complete path. Every field exposes its unchanged original expression and source span. A symbolic field additionally exposes separately proven text fragments with their own spans; an unknown field has no proven value or fragments. Neither supplies a synthesized expression or concatenated path.

**Conservative boundaries**

- R4. EOF or a fresh accepted initializer naturally closes the preceding source corridor without marking it interrupted. An unknown executable statement, flow boundary, alias, mutation, malformed pair, ambiguous comment/string context, or resource limit interrupts an accepted prefix; previously accepted rows remain visible only with `interrupted: true` and a diagnostic. A zero-row initializer followed by unrelated code closes silently, while a directly attempted malformed or over-limit self-append emits a diagnostic. Later appends cannot resume that corridor without a fresh accepted initializer. An unaccepted append yields no invented row.
- R5. Bound parser input, nesting, row count, and decoded output. If a limit interrupts a corridor, retain only accepted prefix rows, mark them `interrupted: true`, set the report's `partial` flag, and emit a diagnostic at the stopping source span. A zero-row corridor is omitted from the manifest array; a directly attempted over-limit self-append can still set `partial` and emit a diagnostic.

**Reports and safety**

- R6. Add a separate `targetManifests` field to JSON with schema version `1.2`. Each manifest records observed-only status, execution unknown, and `interrupted`; each field records `proven`, `symbolic`, or `unknown` status, its original span, and its raw expression. Symbolic fields additionally carry an ordered array of proven text fragments with spans; unknown fields carry neither a proven value nor proven fragments. The manifest pass does not promote its values into transformations, findings, or indicators, and does not rewrite dynamic path expressions into proved paths; preexisting lexical extraction keeps its current behavior.
- R7. Show ordered rows and field status in Markdown and the local web report. Render untrusted values inertly, expose line and column for both fields, and let a keyboard user select either exact field in the source textarea. Hide the web section when no rows were accepted; keep analysis-limit diagnostics visible.
- R8. Verify behavior with synthetic scripts in engine, CLI, and web tests. The external sample is a read-only check and is never executed, committed, or used as a test fixture.

### Acceptance Examples

- AE1. Two appends after `set targets to {}` produce two rows in order, including duplicate labels if present. A static text label and static text path are independently proven, with distinct label/path spans.
- AE2. For a decoded text label and `root & ((character id 47) & "Library")`, the label is proven. The path is symbolic: its raw expression is unchanged and a separate fragment records `/Library` with the fragment's source span. No combined path, rewritten AppleScript expression, or path indicator is created from the row.
- AE3. An unknown label expression beside a complete literal path keeps the row with an unknown label and proven path. A numeric-left concatenation such as `1 & "x"` is not mislabeled as proven text merely because the scalar evaluator can stringify it.
- AE4. A write to the accumulator, an alias, a handler call, control flow, malformed braces, quoted/commented pseudo-append, or an extra field interrupts or rejects the corridor with a diagnostic. A later self-append is not resumed; a new `set targets to {}` starts a distinct, naturally closed predecessor. EOF also closes naturally.
- AE5. Exceeding the selected row, nesting, line, or decoded-character cap yields an incomplete accepted prefix and a diagnostic rather than silent omission or unbounded work. Web and Markdown display hostile field text as inert content.

### Scope Boundaries

This increment inventories a narrow source pattern. It does not infer whether any row executed, resolve host-dependent base paths, prove a final target list, follow tuple reads into later behavior, or generalize AppleScript list algebra. Existing lexical indicators retain their current meaning; the new manifest does not promote partial recipes into them.

### Assumptions

- The next increment is the ranked target-manifest opportunity from the existing ideation document. This scope choice follows the user's instruction to continue autonomously after the merge.
- Source-order rows are useful even when the script later takes an unknown branch; the report must label them as observed syntax and identify an interrupted prefix.
- A separate report field is preferable to extending the existing scalar `StaticListValue`, whose complete-value contract rejects nested and dynamic lists.

---

## Planning Contract

### Key Technical Decisions

- KTD1. **Separate evidence contract (governs R2, R6):** Add target manifests beside command candidates, transformations, findings, and indicators. Use discriminated field status and the interruption flag from R4. An interrupted accepted prefix or directly attempted invalid self-append sets the existing report-wide `partial` flag; an empty initializer followed by unrelated code does not. Keep the reconstructed source and existing indicator extraction semantics intact.
- KTD2. **Narrow structural parser (governs R1, R4, R5):** Scan original physical lines with a bounded balanced-delimiter tokenizer that knows quotes, escapes, braces, and parentheses. Require exactly one outer list item and two inner fields. Do not make the scalar-list evaluator accept nested values; its complete scalar contract remains unchanged.
- KTD3. **Text proof and symbolic fragments (governs R3):** Reuse the existing scalar decoders only after proving the relevant expression is text-typed. A numeric-left `&` or unknown left type cannot become a proved text value under Apple's type-sensitive concatenation rule. Preserve every field's raw expression as an exact substring of the decoded source string; expose independently decoded text fragments only for symbolic fields, as data with original spans, and do not generate substitute AppleScript syntax.
- KTD4. **Corridor state (governs R4):** A fresh initializer starts a chain. Blank lines, whole-line comments, and a line consisting solely of a self-contained block comment may separate accepted appends. A multiline block comment or a line containing a block-comment closer plus code is an uncertain barrier, not a skipped blank line. EOF and a fresh initializer close naturally; other executable or uncertain lines interrupt an accepted prefix. An empty initializer followed by unrelated code closes without manifest or diagnostic. Do not resume a closed chain through a later append.
- KTD5. **Resource ceilings (governs R5):** Cap each candidate initializer or append line at 16,384 source characters and delimiter nesting at 32; cap manifests at 16 per analysis, rows at 64 per manifest and 256 total, proven fragments at 128 per field and 4,096 per analysis, each decoded field at 4,096 characters, and combined emitted field text at 100,000 characters. Crossing a cap interrupts the corridor with a diagnostic and `partial`; it never emits a partially proved field.
- KTD6. **Presentation (governs R6, R7):** Bump schema `1.1` to `1.2` for the required array. Markdown uses existing adaptive code fences; web uses text nodes and source-selection buttons. Neither surface calls a symbolic expression a full path.

### High-Level Technical Design

```mermaid
flowchart TB
  S[Original source lines] --> G{Fresh empty list initializer?}
  G -->|yes| A[Active observed chain]
  A --> P{Exact nested pair append?}
  P -->|yes| F[Independent field text proof]
  F --> M[Observed manifest row with source spans]
  M --> A
  P -->|no or barrier| C[Close prefix; mark incomplete if uncertain]
  C --> G
  M --> J[JSON 1.2]
  M --> H[Markdown and local web]
```

The diagram describes source evidence, not runtime execution. A symbolic field retains original AppleScript text and separately decoded fragments; no executable replacement expression is assembled.

### Existing Patterns and Sources

- `packages/engine/src/expressions.ts` owns bounded scalar decoding and source-relative list-element ranges; its nested-list rejection should remain intact.
- `packages/engine/src/transform.ts` owns original-source scanning, comment/string exclusion, source spans, diagnostics, and conservative invalidation. Its loop candidate evidence is the closest separate-result pattern.
- `packages/cli/src/format.ts` and `packages/cli/src/web-page.ts` render untrusted report values with adaptive fences and DOM text nodes, respectively.
- Apple's [concatenation reference](https://developer.apple.com/library/archive/documentation/AppleScript/Conceptual/AppleScriptLangGuide/reference/ASLR_operators.html) documents type-sensitive `&` and shows that `{{a,b}} & {{c,d}}` preserves nested pair rows. This determines KTD2–KTD3.
- `docs/ideation/2026-12-13-applescript-deobfuscation-ideation.md` ranks the typed target manifest and describes the read-only sample shape.

### Deferred to Follow-Up Work

- Resolve uses of indexed nested rows at later sinks, including field-specific proof outside the append corridor.
- Interpret ambient text item delimiters, list-to-text coercion, and broader reference-aware loop binding.
- Generalize typed AppleScript expressions beyond the text-only proof needed here.

---

## Implementation Units

### U1. Parse bounded nested-pair append fields

- **Goal:** Identify exact label/path source ranges for an accepted one-pair append without evaluating the collection as a complete scalar list.
- **Requirements:** R1, R2, R4, R5; AE1, AE4, AE5.
- **Dependencies:** None.
- **Files:** `packages/engine/src/target-manifest.ts`, `packages/engine/test/target-manifest.test.ts`.
- **Approach:** Follow KTD2–KTD5. Return structure and ranges only after full-line shape validation; keep values independent. Reuse source-span conventions and explicit size ceilings.
- **Execution note:** Begin with a failing synthetic parser test before adding the structural recognition.
- **Test scenarios:**
  - Accept `{{"A", "/tmp/A"}}` as exactly two field ranges with original end-exclusive offsets, including CRLF line context at the caller.
  - Preserve a comma inside a quoted field and inside `string id {65, 66}` without splitting either field.
  - Reject an extra outer row, extra inner field, unmatched delimiter, nested shape mismatch, multiline expression, and pseudo-append inside a string or comment.
  - Reject a 33rd nested level and a candidate initializer or append line over 16,384 characters without scanning unboundedly.
- **Verification:** Exact original-field slices and malformed-shape rejection are demonstrated by the focused test file.

### U2. Extract source-observed target manifests

- **Goal:** Build ordered manifests with independently evaluated fields and conservative chain state.
- **Requirements:** R1–R6, R8; AE1–AE5.
- **Dependencies:** U1.
- **Files:** `packages/engine/src/transform.ts`, `packages/engine/src/types.ts`, `packages/engine/src/analyze.ts`, `packages/engine/test/transform.test.ts`, `packages/engine/test/analyze.test.ts`.
- **Approach:** Follow KTD1–KTD5. Keep a separate original-source pass for manifests so scalar substitution cannot make dynamic paths look proven. Reuse proven text decoders and provenance helpers; carry symbolic raw expressions with fragment records. A naturally closed chain has `interrupted: false`; an interrupted accepted prefix remains visible with a diagnostic, while a zero-row chain yields no manifest.
- **Execution note:** Test field independence, type-sensitive `&`, and invalidation before integration with the public report.
- **Test scenarios:**
  - Covers AE1 and AE2. Preserve two ordered rows and their exact spans; decode a static label plus static path, then a static label beside a symbolic base-plus-decoded-suffix expression.
  - Covers AE3. Retain an unknown label's unchanged raw expression and span beside a proven path, without inventing a value or fragments; reject `1 & "x"` as proven text.
  - Covers AE4. Stop at direct and indexed writes, aliasing, unknown handler calls, control-flow lines, malformed append, and a block-comment closing line that hides a write; never resume until a fresh initializer. Assert EOF and fresh reinitialization close naturally, while barriers set `interrupted: true` and a diagnostic.
  - Covers AE5. Assert the 64/65 per-manifest and 256/257 total row boundaries, the 128/129 per-field and 4,096/4,097 per-analysis fragment boundaries, plus decoded output and line-length ceilings, produce explicit incomplete status, report-wide `partial`, and diagnostics when an append was directly attempted, including before a first row. Ordinary code after an empty initializer stays silent. No threshold publishes a partially proved field.
  - Do not introduce transformations, findings, or indicators solely from manifest rows; preserve preexisting lexical extraction and keep dynamic path source unresolved in `reconstructedSource`.
- **Verification:** Engine tests show no invented complete path, stale row, or false runtime claim, and schema `1.2` retains the existing candidate array.

### U3. Present manifest evidence across reports

- **Goal:** Make ordered rows and proof status inspectable in JSON, Markdown, and web without rendering untrusted text as markup.
- **Requirements:** R2, R6–R8; AE1–AE5.
- **Dependencies:** U2.
- **Files:** `packages/cli/src/format.ts`, `packages/cli/src/web-page.ts`, `packages/cli/test/format.test.ts`, `packages/cli/test/main.test.ts`, `packages/cli/test/web-page.test.ts`, `packages/cli/test/web.test.ts`, `README.md`.
- **Approach:** Follow KTD1 and KTD6. Show field status, source line/column, incomplete-prefix status, and exact source-selection controls; retain current candidate and partial-diagnostic sections. Explain the observed-only meaning in the README.
- **Test scenarios:**
  - JSON and CLI expose schema `1.2`, field statuses, exact spans, and the existing command-candidate contract.
  - Markdown fences hostile labels and symbolic expressions, and states that dynamic paths are unresolved rather than complete IOCs.
  - Web displays ordered rows, selects each exact original field by keyboard-usable button, hides the section when empty, and clears stale output when the source changes.
  - The HTTP endpoint returns manifest data from the shared engine and keeps oversized/malformed request rejection unchanged.
- **Verification:** CLI and web tests cover the same synthetic rows; local browser inspection confirms a symbolic path is visibly uncertain and source navigation lands on the correct field.

---

## Verification Contract

| Gate | Check | Evidence |
|---|---|---|
| Build and types | `npm run build` and `npm run typecheck` | The public schema and both packages compile. |
| Regression | `npm test` | Engine, CLI, HTTP, and web tests pass, including AE1–AE5. |
| Repository | `git diff --check` | No whitespace errors; no sample bytes or secret material committed. |
| Browser | Analyze a synthetic target chain in the local web view | Proven and symbolic fields are distinct; both source-selection controls target exact fields. |
| Sample | Read-only analysis of the existing local `module.script` | Report count and boundaries of observed rows or an explained limit; never run or copy the sample. |

---

## Definition of Done

- R1–R8 and AE1–AE5 are covered by synthetic tests and the public reports agree on status and source positions.
- A dynamic base never becomes a proven full path or a manifest-derived IOC; malformed or interrupted chains do not resume stale evidence.
- Build, types, tests, diff check, local browser inspection, and read-only sample analysis pass or have a concrete recorded limitation.
- Review findings are resolved or recorded before opening a draft PR.
