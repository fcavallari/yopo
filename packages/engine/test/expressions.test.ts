import assert from "node:assert/strict";
import test from "node:test";

import { evaluateExpression, evaluateStaticList, resolveStaticListItem } from "../src/expressions.js";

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

test("evaluates complete scalar lists without splitting decoder or quoted commas", () => {
  const source = '{"echo, now", string id {99, 117, 114, 108}, "tail" & " end"}';
  const list = evaluateStaticList(source);
  assert.deepEqual(list, {
    source,
    elements: ["echo, now", "curl", "tail end"],
    elementRanges: [{ start: 1, end: 12 }, { start: 14, end: 43 }, { start: 45, end: 60 }],
  });
  assert.deepEqual(resolveStaticListItem(list!, "1", span), { resolved: true, value: "echo, now", technique: "list-index", span });
  assert.equal(resolveStaticListItem(list!, "+2", span).value, "curl");
  assert.equal(resolveStaticListItem(list!, "-1", span).value, "tail end");
  assert.equal(resolveStaticListItem(list!, "-3", span).value, "echo, now");
  assert.deepEqual(evaluateStaticList('{42, "string id {99, }"}')?.elements, [42, "string id {99, }"]);
});

test("records trimmed element ranges relative to the original list source", () => {
  const source = ' \t{  "a" ,\t"a", ( "b" & "c" )  }  ';
  const list = evaluateStaticList(source)!;
  assert.equal(list.source, source);
  assert.deepEqual(list.elements, ["a", "a", "bc"]);
  assert.deepEqual(list.elementRanges, [
    { start: 5, end: 8 },
    { start: 11, end: 14 },
    { start: 16, end: 29 },
  ]);
  assert.deepEqual(list.elementRanges.map(({ start, end }) => source.slice(start, end)), ['"a"', '"a"', '( "b" & "c" )']);
  assert.equal(Object.isFrozen(list.elementRanges), true);
  assert.equal(list.elementRanges.every(Object.isFrozen), true);
});

test("rejects incomplete, nested, dynamic, and multiline lists as a whole", () => {
  for (const source of [
    "{}", '{"a",}', '{, "a"}', '{"a", {"b"}}', '{"a", target}',
    '{"a", "b"', '"a", "b"}', '{"a"} extra', '{"a"\n, "b"}',
    '{string id {99, }}', '{"a", ("b" & target)}',
  ]) {
    assert.equal(evaluateStaticList(source), undefined, source);
  }
});

test("rejects zero, fractional, dynamic, and out-of-range item indices", () => {
  const list = evaluateStaticList('{"echo", "curl"}')!;
  assert.deepEqual(list.elements, ["echo", "curl"]);
  for (const index of ["0", "3", "-3", "1.5", "foo", "1 + 1", "1e0", "--1", "", "9007199254740992"]) {
    assert.deepEqual(resolveStaticListItem(list, index, span), { resolved: false, span }, index);
  }
});

test("bounds list input, element size, count, and expanded content", () => {
  assert.equal(evaluateStaticList(`{"${"x".repeat(100_001)}"}`), undefined);
  assert.equal(evaluateStaticList(`{${Array(257).fill('"x"').join(",")}}`), undefined);
  assert.equal(evaluateStaticList(`{"${"x".repeat(500_001)}"}`), undefined);
  const expandedElement = `quoted form of "${"'".repeat(20_000)}"`;
  assert.equal(evaluateStaticList(`{${Array(7).fill(expandedElement).join(",")}}`), undefined);
  assert.equal(evaluateStaticList(`{quoted form of "${"'".repeat(25_000)}"}`), undefined);
});
