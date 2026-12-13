import assert from "node:assert/strict";
import test from "node:test";
import { createSpanLocator } from "../src/positions.js";

test("locates spans across lines with exact offsets", () => {
  const locate = createSpanLocator("one\ntwo\nthree");
  assert.deepEqual(locate(4, 9), {
    start: { offset: 4, line: 2, column: 1 },
    end: { offset: 9, line: 3, column: 2 },
  });
});
