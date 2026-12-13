# Static Fragment Reconstruction Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Reconstruct provable parenthesized AppleScript fragments within otherwise dynamic expressions.

**Architecture:** Extend the literal evaluator to parse balanced parentheses and top-level `&`. Add a source scanner that finds safe groups outside strings/comments and folds non-overlapping groups after existing whole-assignment transformations.

**Tech Stack:** TypeScript, Node built-in tests, shared `@yopo/engine`.

**Spec:** `docs/design/2026-12-13-static-fragments.md`

## Global Constraints

- Never execute AppleScript, shell, handlers, or any submitted code.
- Keep dynamic expressions verbatim and mark analysis partial when obfuscation remains.
- Preserve original source spans; respect existing expansion limits.
- Commit synthetic fixtures only.

## Review Focus

- `&` inside a string must not split the expression.
- Nested groups must not produce overlapping replacements.
- `--` and `(* ... *)` comments must remain unchanged.
- A dynamic group must not be represented as fully resolved.
- Deeply nested or oversized groups must fail safely.

---

### Task 1: Parenthesized literal evaluator

**Files:** Modify `packages/engine/src/expressions.ts`; extend `packages/engine/test/expressions.test.ts`.

**Interfaces:** `evaluateExpression(source, span)` resolves nested literal groups and top-level concat without changing its result type.

- [ ] Add tests for nested `character id`, `ASCII character`, `string id`, quoted ampersands, dynamic operands and depth bounds.
- [ ] Confirm the new tests fail against current code.
- [ ] Implement balanced parentheses and concat splitting outside strings and groups.
- [ ] Run focused and full engine tests.

### Task 2: Source fragment reconstruction

**Files:** Modify `packages/engine/src/transform.ts`; extend `packages/engine/test/transform.test.ts` and `packages/engine/test/analyze.test.ts`.

**Interfaces:** `transformSource` returns reconstructed text, provenance and diagnostics for static groups inside dynamic lines.

- [ ] Add tests for mixed shell arguments, lists, comments, strings, overlap and partial status.
- [ ] Confirm tests fail against current code.
- [ ] Scan balanced groups, select maximal provable non-overlapping spans and apply bounded replacements.
- [ ] Run focused and full suites; compare local sample coverage without adding samples to Git.

### Task 3: Review and delivery

- [ ] Update README to describe partial reconstruction and limits.
- [ ] Review the diff, fix material findings and run build/typecheck/full suite.
- [ ] Publish a separate draft PR against merged `main`.
