import assert from "node:assert/strict";
import test from "node:test";

import { evaluateExpression } from "../src/expressions.js";

const span = { start: { offset: 0, line: 1, column: 1 }, end: { offset: 0, line: 1, column: 1 } };

test("decodes supported literal AppleScript expressions", () => {
  assert.equal(evaluateExpression('"cu" & "rl"', span).value, "curl");
  assert.equal(evaluateExpression("character id 99", span).value, "c");
  assert.equal(evaluateExpression("ASCII character 108", span).value, "l");
  assert.equal(evaluateExpression("string id {99, 117, 114, 108}", span).value, "curl");
  assert.equal(evaluateExpression('"41" as hex', span).value, "A");
  assert.equal(evaluateExpression('base64 "Y3VybA=="', span).value, "curl");
  assert.equal(evaluateExpression("(40 + 2) * 2", span).value, 84);
  assert.equal(evaluateExpression('quoted form of "a\'b"', span).value, "'a'\\''b'");
  assert.equal(evaluateExpression('"a&b"', span).value, "a&b");
});

test("retains malformed or dynamic expressions as unresolved", () => {
  assert.equal(evaluateExpression('base64 "%%%"', span).resolved, false);
  assert.equal(evaluateExpression('"zz" as hex', span).resolved, false);
  assert.equal(evaluateExpression("do shell script x", span).resolved, false);
});

test("decodes a long string id without exhausting the call stack", () => {
  const input = `string id {${Array(160_000).fill("65").join(",")}}`;
  const result = evaluateExpression(input, span);
  assert.equal(result.value, "A".repeat(160_000));
});

test("treats deeply nested arithmetic as unresolved without throwing", () => {
  const input = `${"(".repeat(10_000)}1${")".repeat(10_000)}`;
  assert.equal(evaluateExpression(input, span).resolved, false);
});

test("decodes nested parenthesized character concatenations", () => {
  const result = evaluateExpression('((character id 99) & (ASCII character 97) & "t ")', span);
  assert.equal(result.value, "cat ");
  assert.equal(evaluateExpression('(string id {109, 107}) & "dir"', span).value, "mkdir");
});

test("keeps quoted ampersands and rejects dynamic operands", () => {
  assert.equal(evaluateExpression('"a&b" & (character id 99)', span).value, "a&bc");
  assert.equal(evaluateExpression('(character id 99) & target', span).resolved, false);
  assert.equal(evaluateExpression(`${"(".repeat(40)}character id 99${")".repeat(40)}`, span).resolved, false);
});
