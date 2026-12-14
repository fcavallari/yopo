---
date: 2026-12-13
topic: applescript-deobfuscation
focus: Further static deobfuscation of AppleScript malware in Yopo
mode: repo-grounded
---

# Ideation: Further AppleScript deobfuscation in Yopo

## Grounding Context

Yopo decodes deterministic scalar expressions and now handles bounded, single-line scalar lists with constant `item N of` selections. Its evaluator rejects nested lists, and its statement pass drops proven values on `repeat` and other control-flow boundaries (`packages/engine/src/expressions.ts:10-19,147-195`; `packages/engine/src/transform.ts:419`). Those boundaries prevent false certainty but leave several common structures opaque.

The read-only local sample `module.script` contains a literal command list traversed by `repeat` into `do shell script` (lines 266–276), 35 self-append list assignments that build nested target pairs (lines 305–343), and delimiter-controlled text splitting and joining (lines 208–217 and 345–352). These are lexical observations, not evidence of runtime reachability. The sample remains outside this repository and was never executed. The existing [list decoding plan](../plans/2026-12-13-2209-feat-static-list-index-decoding-plan.md) explicitly defers these cases.

[Apple's operator reference](https://developer.apple.com/library/archive/documentation/AppleScript/Conceptual/AppleScriptLangGuide/reference/ASLR_operators.html) makes list concatenation type sensitive. [Apple's loop reference](https://developer.apple.com/library/archive/documentation/AppleScript/Conceptual/AppleScriptLangGuide/reference/ASLR_control_statements.html) describes loop items as references. [Apple's delimiter documentation](https://developer.apple.com/library/archive/documentation/AppleScript/Conceptual/AppleScriptLangGuide/conceptual/ASLR_fundamentals.html) describes stateful splitting and joining. These semantics bound what a static decoder can claim. [OPAL](https://github.com/open-orchard/opal) provides adjacent JXA decoding; its published v1 does not decode pure AppleScript.

## Topic Axes

1. Bounded loop command candidates.
2. Structured list construction and nested tuples.
3. Text delimiter state, split/join and coercion.

## Ranked Ideas

1. [Candidate command ledger](#1-candidate-command-ledger)
2. [Typed target manifest](#2-typed-target-manifest)
3. [Scoped delimiter recipe](#3-scoped-delimiter-recipe)
4. [Field-specific proof](#4-field-specific-proof)
5. [Reference-aware loop binding](#5-reference-aware-loop-binding)
6. [Typed coercion](#6-typed-coercion)
7. [Lexical loop spotlight](#7-lexical-loop-spotlight)

### 1. Candidate command ledger

**Description:** When a bounded, proven list feeds a `repeat` loop and a shell sink, show each statically possible command with its list-element origin and sink span. Label every value as a *candidate*, retain guards and early exits, and leave actual execution unknown. A short evidence path lets an analyst verify each candidate from definition to use.

**Axis:** Bounded loop command candidates.

**Basis:** direct: local sample `module.script:266-276` connects a list, loop, shell sink, result checks and early return; `packages/engine/src/transform.ts:419,543-547` currently loses list proof at the loop and reports unresolved shell input. The existing plan defers bounded loop candidate reporting.

**Rationale:** This exposes the hidden command set in the sample while keeping the report honest about branch outcomes and runtime execution.

**Downsides:** Requires a separate result type from a proven scalar, bounded candidate count, and careful handling of mutation, aliases and loop item references.

**Confidence:** 90%. **Complexity:** High.

```mermaid
flowchart TB
  A[Encoded list definition] --> B[Bounded loop]
  B --> C[Shell sink]
  B --> D[Guards and early exit]
  C --> E[Possible commands with source links]
  D --> E
  E --> F[Execution remains unknown]
```

### 2. Typed target manifest

**Description:** Present repeated `list & {{label, path}}` construction as ordered rows. Each field retains its own proof status and source span, so decoded labels can appear next to symbolic path expressions. Preserve list nesting and append order; stop the table at uncertain writes or flow boundaries.

**Axis:** Structured list construction and nested tuples.

**Basis:** direct: local sample `module.script:305-343` repeatedly appends nested pairs; `packages/engine/src/expressions.ts:10-12,147-195` stores only scalar elements. external: [Apple's operator reference](https://developer.apple.com/library/archive/documentation/AppleScript/Conceptual/AppleScriptLangGuide/reference/ASLR_operators.html) defines typed `&` behavior.

**Rationale:** A target inventory is easier to inspect as rows than as dozens of long encoded assignments, and field status prevents dynamic paths from becoming invented IOCs.

**Downsides:** Typed nested values and per-field provenance expand the engine's data model; large tables need strict limits and truncation reporting.

**Confidence:** 88%. **Complexity:** High.

```mermaid
flowchart TB
  A[Repeated nested pair appends] --> B[Ordered target rows]
  B --> C[Proven label]
  B --> D[Symbolic or unknown path]
  C --> E[Source span per field]
  D --> E
```

### 3. Scoped delimiter recipe

**Description:** Track an explicit `text item delimiters` assignment through a provable straight-line window and show the split, slice and join it governs. When input text depends on the host, render the operation as a symbolic recipe such as `join(dropLast(split(input, "/")), "/")`, without producing a concrete path. Mark state unknown after an unsupported write or control-flow merge.

**Axis:** Text delimiter state, split/join and coercion.

**Basis:** direct: local sample `module.script:208-217` sets `/`, splits, takes all but the last item, rejoins and resets the delimiter; `packages/engine/src/transform.ts:419` already recognizes a flow boundary. external: [Apple's delimiter documentation](https://developer.apple.com/library/archive/documentation/AppleScript/Conceptual/AppleScriptLangGuide/conceptual/ASLR_fundamentals.html) describes stateful delimiter semantics.

**Rationale:** The behavior of an obfuscated path helper becomes legible even when a host-dependent argument prevents concrete evaluation.

**Downsides:** Ambient script state, multiple delimiter strings, case behavior and handler boundaries require conservative semantics; a symbolic recipe must never be displayed as a proved value.

**Confidence:** 85%. **Complexity:** High.

### 4. Field-specific proof

**Description:** Decode only the independently provable field requested by an indexed use of a nested row, leaving neighboring fields and the enclosing collection unresolved. This could expose a label in a large mixed row even when its path is dynamic or the complete list exceeds a parser budget.

**Axis:** Structured list construction and nested tuples.

**Basis:** direct: `packages/engine/src/expressions.ts:183-195` currently rejects the whole list if any element is unresolved; local sample `module.script:75-76,153-156` reads tuple positions from rows containing mixed static and dynamic data.

**Rationale:** Narrow proof retains useful decoded data without weakening the rule that complete list values require complete evidence.

**Downsides:** Demand-driven parsing complicates source-span accounting and may duplicate work unless its cache is bounded; malformed structure must fail closed.

**Confidence:** 81%. **Complexity:** Medium.

### 5. Reference-aware loop binding

**Description:** Give a bounded `repeat with x in knownList` item a finite set of possible values rather than clearing all knowledge immediately. Model `contents of x` and safe dereference explicitly, then invalidate the set on writes, aliases or unsupported calls. This is a reusable semantic foundation for the command ledger, not a claim that all listed values execute.

**Axis:** Bounded loop command candidates.

**Basis:** direct: `packages/engine/src/transform.ts:419` clears tracked lists at `repeat`; local sample `module.script:266-269` passes a loop item to a shell sink. external: [Apple's loop reference](https://developer.apple.com/library/archive/documentation/AppleScript/Conceptual/AppleScriptLangGuide/reference/ASLR_control_statements.html) describes loop variables as item references.

**Rationale:** Correct loop binding can support future bounded analysis beyond this one shell pattern and makes candidate semantics explicit.

**Downsides:** Reference and mutation semantics are broader than current scalar propagation; incorrect alias handling could produce false confidence.

**Confidence:** 78%. **Complexity:** High.

### 6. Typed coercion

**Description:** Treat list `as string` as an operation over a typed list and known delimiter state. Resolve text only when both operands and the relevant delimiter are proven; otherwise show a symbolic join or leave it unresolved.

**Axis:** Text delimiter state, split/join and coercion.

**Basis:** direct: local sample `module.script:213-216,259-262` joins lists under a delimiter; `packages/engine/src/expressions.ts:104-116` evaluates scalar expressions and concatenation, not list-to-text coercion. external: [Apple's delimiter documentation](https://developer.apple.com/library/archive/documentation/AppleScript/Conceptual/AppleScriptLangGuide/conceptual/ASLR_fundamentals.html) distinguishes split and join behavior.

**Rationale:** Explicit coercion semantics prevent a plausible but wrong string from being reported as decoded output.

**Downsides:** Depends on typed collection values and delimiter state; coercion of non-text elements needs additional language checks.

**Confidence:** 76%. **Complexity:** Medium.

### 7. Lexical loop spotlight

**Description:** When a list is too large or too complex to decode, still flag the source corridor from list assignment through `repeat` to a shell sink as an attention point. Show locations and uncertainty only, with no command candidates. This keeps large samples navigable under the engine's existing limits.

**Axis:** Bounded loop command candidates.

**Basis:** direct: local sample `module.script:266-269` contains the list-loop-sink shape; `packages/engine/src/expressions.ts:15-19` imposes size and element limits, and `packages/engine/src/transform.ts:543-547` already emits an unresolved shell diagnostic.

**Rationale:** Analysts can find the relevant construction even when the decoder cannot safely materialize the values.

**Downsides:** Lexical proximity is not proof of data flow; wording must clearly say this is a navigation cue, not a reconstructed command.

**Confidence:** 74%. **Complexity:** Low.

## Rejection Summary

Forty-eight candidates and combinations were considered. The seven ranked ideas above cover all three axes. The remaining proposals were cut or incorporated as follows.

| # | Idea | Reason rejected or incorporated |
|---|---|---|
| 1 | Finite command set | Incorporated into 1 with provenance and uncertainty. |
| 2 | Candidates and branch conditions | Incorporated into 1. |
| 3 | Specific loop uncertainty | Useful detail of 1, not a separate direction. |
| 4 | Nested-pair target table | Incorporated into 2. |
| 5 | Self-append collection view | Incorporated into 2. |
| 6 | Tuple-position roles | Incorporated into 2 and 4. |
| 7 | Readable path surgery | Incorporated into 3. |
| 8 | Delimiter state annotation | Incorporated into 3. |
| 9 | Sink-first ledger | Duplicate of 1. |
| 10 | Per-item shell template | Cited sample has complete list items at the sink; the fixed-template premise is unsupported. |
| 11 | Loop result gate | Incorporated into 1. |
| 12 | Nested-pair accumulator | Incorporated into 2. |
| 13 | Tuple projection | Duplicate of 6. |
| 14 | Proven islands | Incorporated into 4. |
| 15 | Delimiter timeline | Incorporated into 3. |
| 16 | Split–slice–join capsule | Incorporated into 3. |
| 18 | Command ledger | Duplicate of 1. |
| 19 | Loop shape inventory | One sample and repeat counts do not establish useful corpus coverage. |
| 20 | Typed list algebra | Necessary substrate for 2, broader than the observed need as an independent idea. |
| 21 | Append-chain reconstruction | Duplicate of 5. |
| 22 | List field lineage | Incorporated into 2. |
| 23 | Delimiter ledger | Incorporated into 3. |
| 24 | Symbolic text transcript | Duplicate of 16. |
| 25 | Finite-set sink values | The analyst outcome is covered by 1; semantic foundation is 5. |
| 26 | Candidate evidence path | Incorporated into 1. |
| 27 | Product types | Incorporated into 2 and 4. |
| 28 | Materialized target view | Duplicate of 5. |
| 29 | Bidirectional source maps | Origin spans are warranted; bidirectional UI mapping lacks evidence. |
| 30 | Delimiter typestate | Incorporated into 3. |
| 31 | General string transducers | A broader framework exceeds the demonstrated split/join need. |
| 32 | Set-valued shell evidence | Incorporated into 1. |
| 33 | Loop references | Duplicate of 5. |
| 34 | Target manifest | Incorporated into 2. |
| 36 | Typed `&` | Needed for 2; no separate analyst outcome. |
| 37 | Handler summaries | The sample does not establish repeated cross-handler use of this helper. |
| 40 | Tenfold path exploration | No evidence supports its analysis cost or need. |
| 41 | Streaming structure outline | A large declaration exists, but no actual parsing failure was shown. |
| 42 | Shared decoder graph | Decoder frequency does not prove identical repeated work or cache benefit. |
| 43 | Known append prefix | Sound only under proven append-only semantics; subsumed by 2's bounded view. |
| 44 | Local delimiter windows | Incorporated into 3. |
| 45 | Branch delimiter alternatives | Plausible, but the cited sample has no branching delimiter values. |
