---
title: Static AppleScript List Index Decoding - Plan
type: feat
date: 2026-12-13
deepened: 2026-12-13
artifact_contract: ce-unified-plan/v1
artifact_readiness: implementation-ready
product_contract_source: ce-plan-bootstrap
execution: code
---

# Static AppleScript List Index Decoding - Plan

## Goal Capsule

- **Objective:** Analysts using Yopo can read a command selected from a deterministic AppleScript list and identify the indexed expression that was reconstructed.
- **Means:** Evaluate complete literal lists and constant `item N of` references inside the existing static transformation pipeline (KTD1, KTD2).
- **Authority:** User request for stronger deobfuscation; this Product Contract; then the Planning Contract. Existing safety limits still apply.
- **Stop conditions:** Do not execute AppleScript or malware. Do not claim an item value when the list, index, or flow is uncertain.
- **Execution profile:** Local code change, regression tests, read-only sample checks, review, and an open draft PR stacked on the current dynamic-shell PR.

---

## Product Contract

### Summary

Yopo already decodes literal strings inside AppleScript list elements, but an indexed reference to such a list stays opaque. This increment reconstructs values selected by a constant list index, including when the selected value becomes a shell command.

### Problem Frame

The local `module.script` sample contains 19 lines with `item N of` and the engine currently tracks only scalar assignments. Analysts must manually connect a static list element to its later use, while an unsafe guess could misstate what a script executes.

### Requirements

**Static list values**

- R1. Recognize a complete single-line AppleScript list whose elements are all deterministic scalar expressions supported by the current evaluator; preserve the original source and reject malformed, nested, or partly unknown lists as a whole.
- R2. Resolve `item N of` a known list or a direct complete literal list for positive one-based indices and negative indices counted from the end. Index zero, out-of-range, noninteger, and dynamic indices remain unresolved.

**Safe reconstruction**

- R3. Propagate a proven selected scalar into simple assignments and `do shell script` arguments, including a known prefix in a mixed command, without replacing unknown operands.
- R4. Invalidate known list values on assignments, mutations, copies, aliases, unsupported writes, and existing control-flow barriers when their value can no longer be proved. An unresolved shell argument keeps the existing partial-analysis diagnostic.
- R5. Expose reconstructed source and the original indexed-reference span through the existing analysis result used by CLI and web, without a breaking JSON schema change. Findings and indicators from reconstructed text remain lexical evidence, never a claim that a partial shell command will execute as shown.
- R6. Bound list count, element size, parsing depth, and total expansion under the engine's existing limits. Analysis never executes sample code or host APIs.

### Acceptance Examples

- AE1. `set cmds to {"echo", "curl"}` followed by `do shell script item 2 of cmds` reconstructs the shell argument as `"curl"` and is complete if no other uncertainty exists. Covers R1–R3.
- AE2. `item -1 of {"echo", "curl"}` resolves to `"curl"`; `item 0`, `item 3`, and `item -3` do not resolve. Covers R2.
- AE3. `do shell script (item 1 of cmds) & target` shows the proven item, preserves `target`, and reports partial analysis. Covers R3, R5.
- AE4. After `set item 1 of cmds to "other"`, `copy "other" to end of cmds`, or an alias assignment followed by a write through the alias, Yopo does not reuse a previous list value. Covers R4.

### Scope Boundaries

This PR handles complete, single-line scalar lists and constant item indices. It does not infer values through `repeat`, handler calls, aliases, host-dependent expressions, list mutation, or multiline list literals. Those remain unchanged and uncertain where they reach a shell sink.

#### Deferred to Follow-Up Work

- Multiline list literals and `text item delimiters` transformations.
- Bounded loop candidate reporting for a static list traversed by `repeat`.
- Cross-reference from an indexed use to the source span of its list element definition.
- JXA decoder coverage, which OPAL approaches through a sandbox; Yopo's current target is static AppleScript.

### Assumptions

The user asked for autonomous LFG development and more deobfuscation opportunities. This plan selects indexed static lists as the first bounded increment because local samples show that syntax; further techniques are deferred rather than combined into one PR.

---

## Planning Contract

### Key Technical Decisions

- KTD1. **Internal list value:** Keep a bounded, typed list representation inside the engine and return a scalar only after a valid index lookup. The public analysis schema continues to expose decoded text, not internal list structures. Governs R1, R2, R5, R6.
- KTD2. **Static proof before replacement:** Reserve an indexed reference as one syntax unit before ordinary scalar substitution, then use the existing transformation, source-span, and overlap machinery. Do not treat `item N of list` as a variable name or replace the entire list with stringified text. The transformation span points to the use site; list-definition lineage is deferred. Governs R2, R3, R5.
- KTD3. **Conservative invalidation:** Treat aliases, unsupported writes, and flow barriers as loss of proof for affected list values. Avoid alias propagation until mutations can be tracked soundly. Governs R4.

### High-Level Technical Design

```mermaid
flowchart TB
  A[Source list literal] --> B{Every element static and bounded?}
  B -->|yes| C[Known internal list]
  B -->|no| U[Unknown value]
  C --> D{Constant item index in range?}
  D -->|yes| E[Selected scalar]
  D -->|no| U
  E --> F[Existing reconstruction and provenance]
  U --> G[Preserve source; partial diagnostic at shell sink]
```

### Sources

- Existing scalar evaluation: `packages/engine/src/expressions.ts`; assignment and shell propagation: `packages/engine/src/transform.ts`; fragment overlap handling: `packages/engine/src/fragments.ts`.
- [AppleScript list literal syntax](https://developer.apple.com/library/archive/documentation/AppleScript/Conceptual/AppleScriptLangGuide/conceptual/ASLR_lexical_conventions.html) and [relative item indices](https://developer.apple.com/library/archive/documentation/AppleScript/Conceptual/AppleScriptLangGuide/reference/ASLR_reference_forms.html).
- OPAL's [README](https://github.com/open-orchard/opal/blob/main/README.md) describes JXA support and its AppleScript limitation, which helps keep this increment focused.

---

## Implementation Units

### U1. Evaluate bounded static lists and indices

- **Goal:** Produce a proven scalar from a complete list and valid constant item reference.
- **Requirements:** R1, R2, R6; AE1, AE2.
- **Dependencies:** None.
- **Files:** `packages/engine/src/expressions.ts`, `packages/engine/test/expressions.test.ts`.
- **Approach:** Parse top-level list commas outside quotes and nested decoder braces, reuse the scalar evaluator for elements, and reject any incomplete or oversized list. Keep list values internal per KTD1.
- **Patterns to follow:** The evaluator's closed grammar, depth caps, and unresolved result in `packages/engine/src/expressions.ts`.
- **Test scenarios:**
  - A list with two strings and a decoder expression resolves first, second, and last items with one-based and negative indexing.
  - A comma inside a quoted string or `string id {…}` remains within its element.
  - Empty, nested, malformed, dynamic, oversized, zero-index, fractional-index, and out-of-range cases return unresolved without throwing.
- **Verification:** The new evaluator cases pass while existing scalar behavior remains unchanged.

### U2. Propagate indexed values without losing proof

- **Goal:** Reconstruct selected list values in assignments and shell arguments without false certainty.
- **Requirements:** R3, R4, R5; AE1, AE3, AE4.
- **Dependencies:** U1.
- **Files:** `packages/engine/src/transform.ts`, `packages/engine/test/transform.test.ts`, `packages/engine/test/analyze.test.ts`.
- **Approach:** Track lists alongside scalar known values, resolve indexed references before scalar substitution, and invalidate on aliases, writes, or flow barriers per KTD2–KTD3. Use original offsets for replacements; leave unresolved pieces intact. Treat command indicators in a partial reconstruction as lexical evidence, not proven execution.
- **Execution note:** Start with failing regression cases for source-span integrity, stale-value invalidation, and mixed shell arguments.
- **Patterns to follow:** Existing `set` and shell proof tracking, `UNRESOLVED_DYNAMIC_SHELL_ARGUMENT`, and overlap protection in `packages/engine/src/transform.ts`.
- **Test scenarios:**
  - A selected list item becomes a complete shell command and appears in reconstructed findings and indicators.
  - A known selected prefix plus an unknown target keeps only the prefix and produces one partial diagnostic.
  - Reassignment, `set item`, `copy` to list/end, an alias write-through, and a conditional or loop barrier prevent reuse of an old item.
  - A scalar variable named `item` does not rewrite the `item N of` syntax.
  - Comments, strings, CRLF, and AppleScript continuations never create false item replacements or incorrect source spans.
- **Verification:** Analysis output preserves evidence provenance and only emits transformations for proven original spans.

### U3. Document and verify the analyst-facing behavior

- **Goal:** Make the new technique discoverable and check output parity through the shared engine.
- **Requirements:** R5, R6.
- **Dependencies:** U1, U2.
- **Files:** `README.md`, `packages/cli/test/main.test.ts`, `packages/cli/test/web-page.test.ts`.
- **Approach:** Document supported list syntax and uncertainty limits. Add a CLI/web smoke case only where existing tests do not already exercise the shared result.
- **Test scenarios:**
  - CLI JSON and the local web report display the same reconstructed command and partial status for a static-list fixture.
  - A dynamic index remains visible as source and does not acquire a fabricated selected value.
  - A partially resolved shell command is labeled partial in both surfaces; decoded indicators are described as lexical evidence.
- **Verification:** Existing CLI and web entry points consume the result without new flags or schema fields.

---

## Verification Contract

- `npm run build` and `npm run typecheck` pass.
- `npm test` passes, including the new engine and CLI regression cases.
- `git diff --check` is clean.
- Read-only analysis of the authorized local AppleScript samples completes without executing them or copying them into the repository; existing decoded fragments and diagnostics remain available.
- Review checks value provenance, invalidation, source offsets, size caps, and the unchanged JSON contract before shipping.

---

## Definition of Done

- U1–U3 satisfy their cited requirements and tests.
- No unknown list or item index is presented as a proved command.
- The branch contains no abandoned experimental parser or overlapping replacements.
- A reviewed draft PR contains the plan, implementation, verification evidence, and any residual findings.
