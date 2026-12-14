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
  assert.equal(JSON.parse(written[0][1]).schemaVersion, "1.3");
  assert.deepEqual(JSON.parse(written[0][1]).commandCandidates, []);
});

test("CLI JSON exposes a selected static-list command and its original use span", async () => {
  const source = 'set cmds to {"echo", "curl --data x https://example.invalid/a"}\ndo shell script item 2 of cmds';
  const output: string[] = [];
  const code = await run(["analyze", "fixture.applescript", "--format", "json"], {
    readFile: async () => new TextEncoder().encode(source),
    readStdin: async () => "", writeFile: async () => {},
    writeOut: text => output.push(text), writeErr: () => {},
  });
  const report = JSON.parse(output.join(""));
  assert.equal(code, 10);
  assert.equal(report.schemaVersion, "1.3");
  assert.equal(report.source, source);
  assert.equal(report.partial, false);
  assert.deepEqual(report.commandCandidates, []);
  assert.match(report.reconstructedSource, /do shell script "curl --data x https:\/\/example\.invalid\/a"$/);
  const selected = report.transformations.find((entry: { technique: string }) => entry.technique === "list-index");
  assert.equal(selected.original, "item 2 of cmds");
  assert.equal(selected.sourceSpan.start.offset, source.indexOf("item 2 of cmds"));
  assert.ok(report.indicators.some((entry: { type: string; value: string; sourceKind: string; span: { start: { line: number } } }) =>
    entry.type === "url" && entry.value === "https://example.invalid/a" && entry.sourceKind === "decoded" && entry.span.start.line === 2));
});

test("CLI JSON preserves a dynamic list index and reports partial analysis", async () => {
  const source = 'set cmds to {"echo", "curl"}\ndo shell script item n of cmds';
  const output: string[] = [];
  const code = await run(["analyze", "fixture.applescript", "--format", "json"], {
    readFile: async () => new TextEncoder().encode(source),
    readStdin: async () => "", writeFile: async () => {},
    writeOut: text => output.push(text), writeErr: () => {},
  });
  const report = JSON.parse(output.join(""));
  assert.equal(code, 20);
  assert.equal(report.reconstructedSource, source);
  assert.equal(report.partial, true);
  assert.ok(report.diagnostics.some((entry: { code: string }) => entry.code === "UNRESOLVED_DYNAMIC_SHELL_ARGUMENT"));
  assert.equal(report.transformations.length, 0);
  assert.deepEqual(report.commandCandidates, []);
  assert.equal(report.indicators.some((entry: { sourceKind: string }) => entry.sourceKind === "decoded"), false);
});

test("CLI JSON reports possible loop commands separately from proven transformations", async () => {
  const source = 'set cmds to {"id", "id"}\nrepeat with c in cmds\n  do shell script c\nend repeat';
  const output: string[] = [];
  const code = await run(["analyze", "fixture.applescript", "--format", "json"], {
    readFile: async () => new TextEncoder().encode(source),
    readStdin: async () => "", writeFile: async () => {},
    writeOut: text => output.push(text), writeErr: () => {},
  });
  const report = JSON.parse(output.join(""));
  assert.equal(code, 20);
  assert.equal(report.schemaVersion, "1.3");
  assert.equal(report.partial, true);
  assert.equal(report.commandCandidates.length, 2);
  assert.deepEqual(report.commandCandidates.map((candidate: { value: string; status: string; execution: string; definitionSpan: { start: { offset: number; column: number } } }) =>
    [candidate.value, candidate.status, candidate.execution, candidate.definitionSpan.start.offset, candidate.definitionSpan.start.column]),
    [["id", "possible", "unknown", 13, 14], ["id", "possible", "unknown", 19, 20]]);
  assert.equal(report.reconstructedSource, source);
  assert.ok(report.diagnostics.some((entry: { code: string }) => entry.code === "UNRESOLVED_DYNAMIC_SHELL_ARGUMENT"));
  assert.equal(report.transformations.some((entry: { decoded: string }) => entry.decoded === "id"), false);
});

test("CLI JSON labels a selected shell prefix as partial lexical evidence", async () => {
  const source = 'set cmds to {"curl ", "echo"}\ndo shell script (item 1 of cmds) & target';
  const output: string[] = [];
  const code = await run(["analyze", "fixture.applescript", "--format", "json"], {
    readFile: async () => new TextEncoder().encode(source),
    readStdin: async () => "", writeFile: async () => {},
    writeOut: text => output.push(text), writeErr: () => {},
  });
  const report = JSON.parse(output.join(""));
  assert.equal(code, 20);
  assert.equal(report.partial, true);
  assert.match(report.reconstructedSource, /do shell script \("curl "\) & target$/);
  assert.ok(report.diagnostics.some((entry: { code: string }) => entry.code === "UNRESOLVED_DYNAMIC_SHELL_ARGUMENT"));
  assert.ok(report.indicators.some((entry: { type: string; value: string; sourceKind: string; span: { start: { line: number } } }) =>
    entry.type === "command" && entry.value === "curl" && entry.sourceKind === "decoded" && entry.span.start.line === 2));
});

test("CLI JSON carries ordered manifest fields and exact original spans", async () => {
  const source = 'set t to {}\nset t to t & {{"A", "/tmp/A"}}\nset t to t & {{"B", root & "Library"}}';
  const output: string[] = [];
  const code = await run(["analyze", "fixture.applescript", "--format", "json"], {
    readFile: async () => new TextEncoder().encode(source), readStdin: async () => "", writeFile: async () => {},
    writeOut: value => output.push(value), writeErr: () => {},
  });
  const report = JSON.parse(output.join(""));
  assert.equal(code, 0);
  assert.equal(report.schemaVersion, "1.3");
  assert.deepEqual(report.commandCandidates, []);
  assert.equal(report.targetManifests[0].execution, "unknown");
  assert.deepEqual(report.targetManifests[0].rows.map((row: { label: { status: string }; path: { status: string } }) => [row.label.status, row.path.status]), [["proven", "proven"], ["proven", "symbolic"]]);
  for (const row of report.targetManifests[0].rows) for (const field of [row.label, row.path]) {
    assert.equal(source.slice(field.span.start.offset, field.span.end.offset), field.expression);
  }
  assert.equal(report.targetManifests[0].rows[1].path.value, undefined);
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
