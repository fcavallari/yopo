# Dynamic Shell Reporting Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Expose proven values and unresolved operands in shell commands, and explain partial results in the web report.

**Architecture:** Extend the existing line-oriented transform with a bounded token scanner for known shell variables and a diagnostic for unresolved shell arguments. Render diagnostics and provenance from the shared `AnalysisResult` in the local page.

**Tech Stack:** TypeScript, Node test runner, shared `@yopo/engine`, local web page.

**Spec:** `docs/design/2026-12-13-dynamic-shell-report.md`

## Global Constraints

- No execution of submitted AppleScript, shell, handlers or samples.
- Replace only values proven by simple assignments; preserve dynamic operands.
- Keep original source spans and current expansion limits.
- Keep sample text out of tests and commits; render untrusted content with `textContent`.

## Review Focus

- `do shell script unknown` must be partial without a preceding static fragment.
- A known variable followed by an unknown variable must reveal only the known value.
- A reassignment to an unknown value must not reuse the old value.
- Strings, comments and decoder syntax must not be rewritten as variables.
- Web alerts must distinguish original and reconstructed evidence with line numbers.

---

### Task 1: Shell uncertainty and proven values

**Files:** `packages/engine/src/transform.ts`, `packages/engine/test/transform.test.ts`, `packages/engine/test/analyze.test.ts`.

**Interfaces:** Keep `transformSource(source, maxDepth)` and `AnalysisResult` unchanged; use diagnostic code `UNRESOLVED_DYNAMIC_SHELL_ARGUMENT`.

- [ ] Add failing tests for unknown shell arguments, known prefixes with dynamic suffixes, invalidated assignments, quoted/comment text and full literal commands.
- [ ] Confirm failures come from missing diagnostics or missing proven substitutions.
- [ ] Extend the bounded shell pass, preserving source spans and non-overlapping replacements.
- [ ] Run engine tests and compare authorized samples locally without copying them.

### Task 2: Explain results in the web report

**Files:** `packages/cli/src/web-page.ts`, `packages/cli/test/web-page.test.ts`, `packages/cli/src/format.ts`, `packages/cli/test/format.test.ts`, `README.md`.

**Interfaces:** Consume existing `diagnostics`, `sourceKind` and `span` fields in `AnalysisResult`.

- [ ] Add failing page tests for diagnostic code/message/line and finding/indicator provenance.
- [ ] Render a diagnostics section and label original versus reconstructed evidence with line numbers.
- [ ] Include partial-analysis diagnostics in CLI Markdown output.
- [ ] Verify hostile evidence remains text, then run web and full workspace tests.

### Task 3: Review and PR

- [ ] Review the diff and resolve material findings.
- [ ] Run build, typecheck, all tests and `git diff --check`.
- [ ] Publish a draft PR against merged `main`.
