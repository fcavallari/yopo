import assert from "node:assert/strict";
import test from "node:test";
import { renderJson, renderMarkdown } from "../src/format.js";

const result = { schemaVersion: "1.0" as const, source: "curl https://evil.example", reconstructedSource: "curl https://evil.example", transformations: [], diagnostics: [], partial: false, indicators: [{ type: "url" as const, value: "https://evil.example", evidence: "https://evil.example", span: { start: { offset: 0, line: 1, column: 1 }, end: { offset: 20, line: 1, column: 21 } }, sourceKind: "decoded" as const }], findings: [] };

test("renders versioned JSON and inert Markdown", () => {
  assert.equal(JSON.parse(renderJson(result)).schemaVersion, "1.0");
  assert.match(renderMarkdown(result), /^# Yopo analysis report/);
  assert.match(renderMarkdown(result), /````\nhttps:\/\/evil\.example\n````/);
});

test("contains hostile Markdown evidence inside a fenced code block", () => {
  const hostile = { ...result, indicators: [{ ...result.indicators[0], value: "`\n[click](https://bad.example)" }] };
  const report = renderMarkdown(hostile);
  assert.match(report, /````\n`\n\[click\]\(https:\/\/bad\.example\)\n````/);
});

test("chooses a fence longer than attacker-controlled backtick runs", () => {
  const hostile = { ...result, reconstructedSource: 'safe\n````\n[click](https://bad.example)' };
  assert.match(renderMarkdown(hostile), /`````\nsafe\n````\n\[click\]\(https:\/\/bad\.example\)\n`````/);
});

test("handles many separate backtick runs without exhausting the call stack", () => {
  const large = { ...result, reconstructedSource: "` ".repeat(200000) };
  assert.match(renderMarkdown(large), /## Findings/);
});

test("includes partial-analysis diagnostics in the Markdown report", () => {
  const partial = {
    ...result,
    partial: true,
    diagnostics: [{ code: "UNRESOLVED_DYNAMIC_SHELL_ARGUMENT", message: "Shell command includes an unresolved dynamic expression", span: { start: { offset: 20, line: 2, column: 1 }, end: { offset: 26, line: 2, column: 7 } } }],
  };
  const report = renderMarkdown(partial);
  assert.match(report, /## Analysis limits/);
  assert.match(report, /UNRESOLVED_DYNAMIC_SHELL_ARGUMENT/);
  assert.match(report, /line 2/);
});
