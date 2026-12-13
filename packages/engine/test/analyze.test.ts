import assert from "node:assert/strict";
import test from "node:test";

import { analyzeSource } from "../src/analyze.js";

test("returns the stable empty v1 contract for an otherwise inert script", () => {
  assert.deepEqual(analyzeSource("return"), {
    schemaVersion: "1.0",
    source: "return",
    reconstructedSource: "return",
    transformations: [],
    diagnostics: [],
    findings: [],
    indicators: [],
    partial: false,
  });
});

test("exposes readable source and retains original and decoded evidence locations", () => {
  const result = analyzeSource('set x to "cu" & "rl https://example.invalid"\ndo shell script x');
  assert.match(result.reconstructedSource, /do shell script "curl https:\/\/example\.invalid"/);
  assert.deepEqual(result.findings.filter(item => item.id === "shell-execution").map(item => item.sourceKind), ["original", "decoded"]);
});

test("retains repeated indicators at different source locations", () => {
  const result = analyzeSource('set a to "https://example.invalid/a"\nset b to "https://example.invalid/a"');
  assert.deepEqual(result.indicators.filter(item => item.type === "url").map(item => item.span.start.line), [1, 2]);
});
