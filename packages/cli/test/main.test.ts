import assert from "node:assert/strict";
import test from "node:test";
import { run } from "../src/main.js";

test("shows the Yopo command in usage", async () => {
  const errors: string[] = [];
  const code = await run([], { readFile: async () => new Uint8Array(), readStdin: async () => "", writeFile: async () => {}, writeOut: () => {}, writeErr: message => errors.push(message) });
  assert.equal(code, 2);
  assert.match(errors.join(""), /usage: yopo analyze/);
  assert.match(errors.join(""), /yopo web/);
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

test("bazaar info prints selected metadata from a hash query", async () => {
  const output: string[] = [];
  const hash = "b".repeat(64);
  const io = { readFile: async () => new Uint8Array(), readStdin: async () => "", writeFile: async () => {}, writeOut: (s: string) => output.push(s), writeErr: () => {} };
  const code = await run(["bazaar", "info", hash], io, {
    apiKey: "test-key",
    fetcher: async () => Response.json({ query_status: "ok", data: [{ sha256_hash: hash, file_name: "demo.scpt", file_type: "scpt", file_size: 10, signature: null, first_seen: null, tags: [] }] }),
  });
  assert.equal(code, 0);
  assert.equal(JSON.parse(output.join("")).fileName, "demo.scpt");
  assert.doesNotMatch(output.join(""), /test-key/);
});

test("bazaar fetch requires an explicit quarantine directory", async () => {
  const errors: string[] = [];
  const io = { readFile: async () => new Uint8Array(), readStdin: async () => "", writeFile: async () => {}, writeOut: () => {}, writeErr: (s: string) => errors.push(s) };
  const code = await run(["bazaar", "fetch", "b".repeat(64)], io, { apiKey: "test-key", fetcher: async () => { throw new Error("network called"); } });
  assert.equal(code, 2);
  assert.match(errors.join(""), /--dir/);
});

test("web rejects an invalid port before starting a server", async () => {
  const errors: string[] = [];
  const io = { readFile: async () => new Uint8Array(), readStdin: async () => "", writeFile: async () => {}, writeOut: () => {}, writeErr: (s: string) => errors.push(s) };
  const code = await run(["web", "--port", "70000"], io);
  assert.equal(code, 2);
  assert.match(errors.join(""), /port/i);
});
