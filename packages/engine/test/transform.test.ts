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

test("reveals a static shell fragment while preserving a dynamic operand", () => {
  const source = 'do shell script ((character id 99) & (ASCII character 97) & "t ") & quoted form of target';
  const result = transformSource(source);
  assert.match(result.text, /do shell script "cat " & quoted form of target/);
  assert.equal(result.transformations.filter(item => item.technique === "static-fragment").length, 1);
  assert.equal(result.partial, true);
  assert.ok(result.diagnostics.some(item => item.code === "UNRESOLVED_DYNAMIC_SHELL_ARGUMENT"));
});

test("reveals non-overlapping literal groups inside a list", () => {
  const source = 'set commands to {((character id 99) & "url"), ((character id 105) & "d")}';
  const result = transformSource(source);
  assert.match(result.text, /\{"curl", "id"\}/);
  assert.deepEqual(result.transformations.map(item => item.decoded), ["curl", "id"]);
});

test("does not decode groups inside comments or strings", () => {
  const source = '-- (character id 99)\nset x to "(character id 98)"\n(* (character id 97) *)\ndo shell script (character id 100)';
  const result = transformSource(source);
  assert.match(result.text, /^-- \(character id 99\)/);
  assert.match(result.text, /\(\* \(character id 97\) \*\)/);
  assert.match(result.text, /set x to "\(character id 98\)"/);
  assert.match(result.text, /do shell script "d"/);
});

test("does not duplicate a whole assignment transformation with its inner group", () => {
  const result = transformSource('set x to ((character id 99) & "at")');
  assert.equal(result.text, 'set x to "cat"');
  assert.equal(result.transformations.length, 1);
});

test("decodes a grouped base64 literal inside a dynamic shell argument", () => {
  const result = transformSource('do shell script (base64 "Y3VybA==") & suffix');
  assert.match(result.text, /do shell script "curl" & suffix/);
  assert.equal(result.partial, true);
});

test("bounds scanning of deeply nested groups", () => {
  const source = `${"(".repeat(20_000)}character id 99${")".repeat(20_000)}`;
  const started = performance.now();
  const result = transformSource(source);
  assert.ok(performance.now() - started < 2_500, "deep nesting should not trigger quadratic evaluation");
  assert.ok(result.transformations.length <= 1);
  assert.ok(result.text.length < source.length);
});

test("does not treat decoder words inside a grouped string as code", () => {
  const source = 'do shell script ("character id 99") & suffix';
  const result = transformSource(source);
  assert.equal(result.text, source);
  assert.equal(result.transformations.length, 0);
  assert.equal(result.partial, false);
});

test("marks a multiline dynamic shell argument as partial", () => {
  const source = 'do shell script ((character id 99) &\n "at ") & target';
  const result = transformSource(source);
  assert.match(result.text, /do shell script "cat " & target/);
  assert.equal(result.partial, true);
  assert.ok(result.diagnostics.some(item => item.code === "UNRESOLVED_DYNAMIC_SHELL_ARGUMENT"));
});

test("does not mark a static shell argument partial because of a trailing comment", () => {
  const result = transformSource('do shell script ((character id 99) & "at") -- note');
  assert.equal(result.partial, false);
  assert.match(result.text, /do shell script "cat" -- note/);
});

test("does not mark a static shell argument partial because of a block comment", () => {
  const result = transformSource('do shell script ((character id 99) & "at") (* note (* nested *) *)');
  assert.equal(result.partial, false);
  assert.match(result.text, /do shell script "cat" \(\* note/);
});

test("finds a dynamic shell argument after an AppleScript continuation", () => {
  const result = transformSource('do shell script ¬\n ((character id 99) & "at") & target');
  assert.equal(result.partial, true);
  assert.ok(result.diagnostics.some(item => item.code === "UNRESOLVED_DYNAMIC_SHELL_ARGUMENT"));
});

test("honors maxDepth for isolated static fragments", () => {
  const source = 'do shell script (character id 99) & target';
  const result = transformSource(source, 0);
  assert.equal(result.text, source);
  assert.equal(result.transformations.length, 0);
  assert.ok(result.diagnostics.some(item => item.code === "MAX_TRANSFORM_DEPTH"));
});

test("does not mistake shell text inside a string for a shell statement", () => {
  const result = transformSource('set note to "do shell script " & (character id 99) & target');
  assert.equal(result.partial, false);
  assert.match(result.text, /set note to "do shell script " & "c" & target/);
});

test("does not treat administrator privileges as part of a static shell command", () => {
  const result = transformSource('do shell script ((character id 99) & "at") with administrator privileges');
  assert.equal(result.partial, false);
  assert.match(result.text, /do shell script "c" & "at"|do shell script "cat" with administrator privileges/);
});

test("preserves call parentheses around a reconstructed argument", () => {
  const result = transformSource('my decode((character id 99))');
  assert.equal(result.text, 'my decode("c")');
});

test("ignores hash comments and resumes scanning on the next line", () => {
  const result = transformSource('# "\ndo shell script (character id 99) & target');
  assert.match(result.text, /^# "\ndo shell script "c" & target/);
  assert.equal(result.partial, true);
});

test("does not recheck a dense non-shell line for every fragment", () => {
  const source = `return {${Array(20_000).fill("(character id 99)").join(", ")}}`;
  const started = performance.now();
  const result = transformSource(source);
  assert.ok(performance.now() - started < 1_000, "dense non-shell lines should be scanned once");
  assert.equal(result.transformations.length, 20_000);
});
