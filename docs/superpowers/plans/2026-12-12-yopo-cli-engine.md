# Yopo CLI Engine Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Build a safe local CLI that statically deobfuscates the supported AppleScript subset and emits evidence-based analysis reports.

**Architecture:** An npm-workspaces monorepo contains a DOM-free engine and a thin Node CLI. The engine tokenizes only the supported expression subset, evaluates proven literals with bounded variable propagation, then analyzes original and reconstructed text through rules and IOC extractors. The CLI performs safe file/stdin handling and formats the engine's `AnalysisResult`.

**Tech Stack:** Node LTS, TypeScript, npm workspaces, Node built-in test runner, `tsx` for development execution.

**Spec:** `docs/superpowers/specs/2026-12-12-yopo-design.md`

## Global Constraints

- Never execute AppleScript, shell commands, network requests, subprocesses, `eval`, or macOS bindings.
- Support only statically proven values; preserve unknown/dynamic code and report the limit/uncertainty.
- Limit per-value recursive transformation to three layers.
- Decode only well-formed literal `character id`, `ASCII character`, `string id`, hex and Base64 values.
- Keep real malware samples out of the repository; use synthetic fixtures only.
- Emit `AnalysisResult` with `schemaVersion: "1.0"`.
- Exit codes: 0 clean/completed, 10 high or critical findings, 20 completed with partial analysis, 2 operational/unsupported input.

## Review Focus

- Binary/compiled `.scpt` input must fail as unsupported without reading it as source (Task 5).
- Dynamic expression or unknown re-assignment must remain verbatim rather than receive a guessed value (Task 3).
- A chain deeper than three transformations must stop with an explicit diagnostic (Task 3).
- Malformed Base64/hex must be retained and never throw (Task 2).
- URLs and shell-looking text in Markdown must be rendered as code, never clickable actions (Task 4).

---

## File Structure

```text
package.json                         workspace and root scripts
tsconfig.json                        strict TypeScript project references
packages/engine/package.json         pure analysis package metadata
packages/engine/src/types.ts         public result, finding, IOC and provenance types
packages/engine/src/expressions.ts   constrained tokenizer/parser/evaluator
packages/engine/src/transform.ts     assignment propagation and recursive rewrite orchestration
packages/engine/src/indicators.ts    IOC extraction
packages/engine/src/rules.ts         evidence-backed behavioral rules
packages/engine/src/analyze.ts       engine public `analyzeSource` entry point
packages/engine/test/*.test.ts       isolated engine behavior tests
packages/cli/package.json            executable metadata
packages/cli/src/main.ts             argument parsing and exit-code orchestration
packages/cli/src/format.ts           JSON and Markdown renderers
packages/cli/test/*.test.ts          process-free CLI unit tests
fixtures/*.applescript               synthetic safe fixtures
README.md                            installation, safety model and examples
```

### Task 1: Bootstrap the workspace and public analysis contract

**Files:**
- Create: `package.json`, `tsconfig.json`, `packages/engine/package.json`, `packages/engine/tsconfig.json`, `packages/engine/src/types.ts`, `packages/engine/src/analyze.ts`, `packages/engine/test/analyze.test.ts`

**Interfaces:**
- Produces: `analyzeSource(source: string, options?: AnalyzeOptions): AnalysisResult`
- Produces: `AnalysisResult`, `Diagnostic`, `Finding`, `Indicator`, `Transformation`, `SourceSpan` from `@yopo/engine`

- [ ] **Step 1: Write a failing engine contract test**

```ts
assert.deepEqual(analyzeSource("set x to \"ok\""), {
  schemaVersion: "1.0",
  source: "set x to \"ok\"",
  transformations: [],
  diagnostics: [],
  findings: [],
  indicators: [],
  partial: false,
});
```

- [ ] **Step 2: Run the engine contract test and confirm it fails**

Run: `npm test --workspace @yopo/engine -- analyze.test.ts`

Expected: FAIL because the workspace/package and export do not exist.

- [ ] **Step 3: Create strict npm workspaces and define the immutable v1 result types**

Use Node's built-in test runner and TypeScript compiler. Define `SourceSpan` as zero-based offsets plus one-based line/column endpoints; every diagnostic/finding/transformation carries evidence or a span.

- [ ] **Step 4: Implement the minimal `analyzeSource` result shell**

Return the exact empty v1 contract for valid textual input; do not perform filesystem or process operations.

- [ ] **Step 5: Run workspace typecheck and engine tests**

Run: `npm run typecheck && npm test --workspace @yopo/engine`

Expected: PASS.

### Task 2: Add safe literal expression decoding

**Files:**
- Create: `packages/engine/src/expressions.ts`, `packages/engine/test/expressions.test.ts`
- Modify: `packages/engine/src/analyze.ts`

**Interfaces:**
- Produces: `evaluateExpression(source: string, span: SourceSpan): EvaluationResult`
- Consumes: `Diagnostic`, `SourceSpan` from `types.ts`

- [ ] **Step 1: Write failing decoder tests**

Cover `"cu" & "rl"`, `character id 99`, `ASCII character 108`, `string id {99, 117, 114, 108}`, `"41" as hex`, well-formed Base64, literal arithmetic, and malformed Base64/hex retained as unresolved.

- [ ] **Step 2: Run decoder tests and confirm they fail**

Run: `npm test --workspace @yopo/engine -- expressions.test.ts`

Expected: FAIL because `evaluateExpression` does not exist.

- [ ] **Step 3: Implement a strict parser and literal-only evaluator**

Accept only the listed constructs and `&` concatenation; reject handlers, application references, property access and unknown identifiers. Use explicit UTF-8 validation and never call a JavaScript evaluator.

- [ ] **Step 4: Run decoder tests and typecheck**

Run: `npm run typecheck && npm test --workspace @yopo/engine -- expressions.test.ts`

Expected: PASS.

### Task 3: Implement transformation provenance and bounded variable propagation

**Files:**
- Create: `packages/engine/src/transform.ts`, `packages/engine/test/transform.test.ts`
- Modify: `packages/engine/src/analyze.ts`

**Interfaces:**
- Produces: `transformSource(source: string, maxDepth?: number): TransformResult`
- Consumes: `evaluateExpression`, result types
- Produces: transformations with `original`, `decoded`, `technique`, `sourceSpan`, `depth`

- [ ] **Step 1: Write failing transformation tests**

Cover a resolved assignment used in `do shell script x`, a reassigned variable left unresolved, nested literal reconstruction, a third-layer resolution, and a fourth layer producing a `MAX_TRANSFORM_DEPTH` diagnostic.

- [ ] **Step 2: Run transformation tests and confirm they fail**

Run: `npm test --workspace @yopo/engine -- transform.test.ts`

Expected: FAIL because `transformSource` does not exist.

- [ ] **Step 3: Implement same-scope assignment tracking and non-overlapping rewrites**

Track only `set identifier to expression` assignments with an evaluator result. Invalidate values on unknown reassignment; build transformed text from immutable spans in source order and keep each replacement's exact original text/offset.

- [ ] **Step 4: Integrate transformations into `analyzeSource`**

Set `partial` whenever a safety/depth diagnostic prevents complete reconstruction.

- [ ] **Step 5: Run engine test suite and typecheck**

Run: `npm run typecheck && npm test --workspace @yopo/engine`

Expected: PASS.

### Task 4: Extract indicators and behavior findings

**Files:**
- Create: `packages/engine/src/indicators.ts`, `packages/engine/src/rules.ts`, `packages/engine/test/indicators.test.ts`, `packages/engine/test/rules.test.ts`, `fixtures/obfuscated-shell.applescript`, `fixtures/password-prompt.applescript`, `fixtures/browser-collection.applescript`
- Modify: `packages/engine/src/analyze.ts`

**Interfaces:**
- Produces: `extractIndicators(text: string, sourceKind: "original" | "decoded"): Indicator[]`
- Produces: `detectFindings(text: string, sourceKind: "original" | "decoded"): Finding[]`
- Consumes: `AnalysisResult` types and transformed text

- [ ] **Step 1: Write failing IOC and rule tests using synthetic fixtures**

Assert URL/domain/path/command/encoded-blob indicators and findings for `do shell script`, hidden-answer dialog, host identity commands, persistence paths, browser/wallet paths, executable download/launch patterns and network/exfiltration patterns. Assert every result includes a source span and evidence text.

- [ ] **Step 2: Run rule tests and confirm they fail**

Run: `npm test --workspace @yopo/engine -- indicators.test.ts rules.test.ts`

Expected: FAIL because extraction and detection exports do not exist.

- [ ] **Step 3: Implement conservative regex/token rules over original and reconstructed text**

Deduplicate exact findings/IOCs while retaining source kind and all evidence spans. Assign `high` to credential capture, browser/wallet collection and likely exfiltration; `medium` to shell execution/network/persistence; `low` to host profiling; `info` to opaque blobs.

- [ ] **Step 4: Add findings and indicators to `analyzeSource`**

Analyze both forms so that obfuscated evidence and decoded content remain traceable.

- [ ] **Step 5: Run all engine checks**

Run: `npm run typecheck && npm test --workspace @yopo/engine`

Expected: PASS.

### Task 5: Deliver the CLI and safe report formats

**Files:**
- Create: `packages/cli/package.json`, `packages/cli/tsconfig.json`, `packages/cli/src/main.ts`, `packages/cli/src/format.ts`, `packages/cli/test/format.test.ts`, `packages/cli/test/main.test.ts`, `README.md`
- Modify: `package.json`

**Interfaces:**
- Consumes: `analyzeSource` and `AnalysisResult` from `@yopo/engine`
- Produces: `renderJson(result: AnalysisResult): string`, `renderMarkdown(result: AnalysisResult): string`, `run(argv: string[], io: CliIo): Promise<number>`

- [ ] **Step 1: Write failing format and command tests**

Assert JSON is parseable/versioned; Markdown encloses adversary-controlled URLs and commands in code blocks; file input and `--stdin` work; `--output` writes a report; compiled/binary input returns 2 without calling the engine; high findings return 10; partial returns 20.

- [ ] **Step 2: Run CLI tests and confirm they fail**

Run: `npm test --workspace @yopo/cli`

Expected: FAIL because the CLI package and exports do not exist.

- [ ] **Step 3: Implement argument parsing, input classification and renderers**

Accept only `analyze <file>` or `analyze --stdin`, `--format json|markdown`, and optional `--output`. Detect likely compiled/binary files from bytes before decoding. Keep all analysis in-process by calling the engine only.

- [ ] **Step 4: Document installation, threat model and examples**

State that Yopo is analysis-only, does not execute samples, does not support compiled scripts in v1 and treats output as untrusted. Use synthetic examples only.

- [ ] **Step 5: Run full verification**

Run: `npm run typecheck && npm test && npm run build && node packages/cli/dist/main.js analyze fixtures/obfuscated-shell.applescript --format json`

Expected: PASS; output is valid JSON with transformations and findings; no external process/network activity is part of the CLI.

## Self-Review

- Spec coverage: Tasks 1–5 cover the shared engine, static constructs, variable propagation/depth, provenance, IOCs/rules, JSON/Markdown CLI, exit contract, fixtures and safety documentation. The web remains explicitly out of scope.
- Step scan: Each task introduces one public boundary with failing tests before implementation and a concrete verification command.
- Type consistency: `AnalysisResult` is created in Task 1 and consumed by transformer/rules/CLI; `analyzeSource` remains the only engine entry point.
- Review focus: Each listed failure mode is assigned to the stated task and test suite.
- Proportion: The plan specifies interfaces, exact supported behavior and tests without prescribing implementation bodies.
