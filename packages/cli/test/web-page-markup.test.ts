import assert from "node:assert/strict";
import test from "node:test";

import { page, script } from "../src/web-page.js";

test("every element requested by the web script exists in the page", () => {
  const markupIds = [...page.matchAll(/\bid="([^"]+)"/g)].map(match => match[1]);
  const requestedIds = [
    ...[...script.matchAll(/document\.getElementById\("([^"]+)"\)/g)].map(match => match[1]),
    ...[...script.matchAll(/\bshowList\("([^"]+)"/g)].map(match => match[1]),
  ];

  assert.ok(requestedIds.length > 0, "the script should request elements by ID");
  for (const id of requestedIds) {
    assert.equal(markupIds.filter(markupId => markupId === id).length, 1, `expected exactly one #${id} in the page`);
  }
});

test("results prioritize limitations and findings before reconstructed source", () => {
  const report = page.slice(page.indexOf('id="report"'));
  assert.ok(report.indexOf('id="diagnostic-section"') < report.indexOf('id="reconstructed"'));
  assert.ok(report.indexOf('id="findings"') < report.indexOf('id="reconstructed"'));
});
