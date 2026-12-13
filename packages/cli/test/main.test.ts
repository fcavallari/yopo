import assert from "node:assert/strict";
import test from "node:test";
import { run } from "../src/main.js";

test("shows the Yopo command in usage", async () => {
  const errors: string[] = [];
  const code = await run([], { readFile: async () => new Uint8Array(), readStdin: async () => "", writeFile: async () => {}, writeOut: () => {}, writeErr: message => errors.push(message) });
  assert.equal(code, 2);
  assert.match(errors.join(""), /usage: yopo analyze/);
});

test("returns an operational error for unsupported binary input", async () => {
  const messages: string[] = [];
  const code = await run(["analyze", "missing.scpt"], { readFile: async () => new Uint8Array([0, 1, 2]), readStdin: async () => "", writeFile: async () => {}, writeOut: () => {}, writeErr: (s) => messages.push(s) });
  assert.equal(code, 2);
  assert.ok(messages.join("").includes("unsupported"));
});

test("writes a report to the requested output path", async () => {
  const written: Array<[string, string]> = [];
  const code = await run(["analyze", "fixture.applescript", "--format", "json", "--output", "report.json"], {
    readFile: async () => new TextEncoder().encode('do shell script "curl https://example.invalid"'),
    readStdin: async () => "",
    writeFile: async (path, content) => { written.push([path, content]); },
    writeOut: () => {},
    writeErr: () => {},
  });
  assert.equal(code, 0);
  assert.equal(written[0][0], "report.json");
  assert.equal(JSON.parse(written[0][1]).schemaVersion, "1.0");
});
