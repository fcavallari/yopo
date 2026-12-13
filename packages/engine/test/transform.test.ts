import assert from "node:assert/strict";
import test from "node:test";

import { transformSource } from "../src/transform.js";

test("propagates a proven assignment into a shell-sink reference", () => {
  const result = transformSource('set x to "cu" & "rl"\ndo shell script x');
  assert.match(result.text, /do shell script "curl"/);
  assert.equal(result.transformations.length, 2);
});

test("does not propagate a variable after an unresolved reassignment", () => {
  const result = transformSource('set x to "curl"\nset x to unknown\ndo shell script x');
  assert.match(result.text, /do shell script x/);
});

test("bounds recursively reconstructed values at three layers", () => {
  const result = transformSource('set a to base64 "VjFST1YyVlhTa0pRVkRBOQ=="\nset b to base64 a\nset c to base64 b\nset d to base64 c');
  assert.ok(result.diagnostics.some(item => item.code === "MAX_TRANSFORM_DEPTH"));
  assert.equal(result.partial, true);
});

test("does not substitute identifiers inside literals or decoder keywords", () => {
  const result = transformSource('set x to "curl"\nset y to "x"\nset base64 to "oops"\nset z to base64 "Y3VybA=="');
  assert.match(result.text, /set y to "x"/);
  assert.match(result.text, /set z to "curl"/);
  assert.equal(result.transformations.find(item => item.original === '"x"')?.decoded, "x");
});

test("allows a variable whose name is also a decoder keyword", () => {
  const result = transformSource('set hex to "curl"\nset cmd to hex\ndo shell script cmd');
  assert.match(result.text, /do shell script "curl"/);
});

test("uses a base64-named variable in a concatenation", () => {
  const result = transformSource('set base64 to "curl"\nset cmd to base64 & " https://x.test"\ndo shell script cmd');
  assert.match(result.text, /do shell script "curl https:\/\/x\.test"/);
});

test("stops variable expansion before reconstructed text becomes huge", () => {
  const source = `set a to "${"x".repeat(10_000)}"\nset b to ${Array(120).fill("a").join(" & ")}`;
  const result = transformSource(source);
  assert.equal(result.partial, true);
  assert.ok(result.diagnostics.some(item => item.code === "MAX_TRANSFORM_SIZE"));
  assert.ok(result.text.length < 100_000);
});
