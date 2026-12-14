import assert from "node:assert/strict";
import { request as httpRequest } from "node:http";
import test from "node:test";
import { startWebServer } from "../src/web.js";

test("serves the analyzer only on loopback", async t => {
  const app = await startWebServer(0);
  t.after(() => app.close());
  assert.match(app.url, /^http:\/\/127\.0\.0\.1:\d+$/);
  assert.equal(app.server.address()?.address, "127.0.0.1");
  const response = await fetch(app.url);
  assert.equal(response.status, 200);
  assert.match(await response.text(), /Yopo/);
  assert.match(response.headers.get("content-security-policy") ?? "", /default-src 'none'/);
});

test("analyzes AppleScript text with the shared engine", async t => {
  const app = await startWebServer(0);
  t.after(() => app.close());
  const source = 'do shell script "echo hi"';
  const response = await fetch(`${app.url}/api/analyze`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ source }) });
  assert.equal(response.status, 200);
  const report = await response.json();
  assert.equal(report.schemaVersion, "1.2");
  assert.deepEqual(report.commandCandidates, []);
  assert.equal(report.source, source);
  assert.ok(report.findings.some((finding: { id: string }) => finding.id.includes("shell")));
});

test("serves possible command candidates from a static loop", async t => {
  const app = await startWebServer(0);
  t.after(() => app.close());
  const source = 'set cmds to {"id", "whoami"}\nrepeat with c in cmds\n  do shell script c\nend repeat';
  const response = await fetch(`${app.url}/api/analyze`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ source }) });
  assert.equal(response.status, 200);
  const report = await response.json();
  assert.equal(report.schemaVersion, "1.2");
  assert.deepEqual(report.commandCandidates.map((item: { value: string }) => item.value), ["id", "whoami"]);
  assert.ok(report.commandCandidates.every((item: { status: string; execution: string }) => item.status === "possible" && item.execution === "unknown"));
});

test("serves source-observed target manifests from the shared engine", async t => {
  const app = await startWebServer(0);
  t.after(() => app.close());
  const source = 'set t to {}\nset t to t & {{"A", "/tmp/A"}}\nset t to t & {{"B", root & "Library"}}';
  const response = await fetch(`${app.url}/api/analyze`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ source }) });
  assert.equal(response.status, 200);
  const report = await response.json();
  assert.equal(report.schemaVersion, "1.2");
  assert.deepEqual(report.commandCandidates, []);
  assert.equal(report.targetManifests.length, 1);
  assert.equal(report.targetManifests[0].execution, "unknown");
  assert.deepEqual(report.targetManifests[0].rows.map((row: { label: { value: string }; path: { status: string } }) => [row.label.value, row.path.status]), [["A", "proven"], ["B", "symbolic"]]);
  assert.equal(source.slice(report.targetManifests[0].rows[1].path.span.start.offset, report.targetManifests[0].rows[1].path.span.end.offset), 'root & "Library"');
});

test("rejects oversized and malformed requests", async t => {
  const app = await startWebServer(0);
  t.after(() => app.close());
  const endpoint = `${app.url}/api/analyze`;
  const oversized = await fetch(endpoint, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ source: "a".repeat(300_000) }) });
  assert.equal(oversized.status, 413);
  const malformed = await fetch(endpoint, { method: "POST", headers: { "Content-Type": "application/json" }, body: "{" });
  assert.equal(malformed.status, 400);
  const invalidUtf8 = await fetch(endpoint, { method: "POST", headers: { "Content-Type": "application/json" }, body: Uint8Array.of(0xff) });
  assert.equal(invalidUtf8.status, 400);
});

test("rejects a chunked body that grows beyond the limit", async t => {
  const app = await startWebServer(0);
  t.after(() => app.close());
  const status = await new Promise<number>((resolve, reject) => {
    const request = httpRequest(`${app.url}/api/analyze`, { method: "POST", headers: { "Content-Type": "application/json" } }, response => {
      response.resume();
      response.on("end", () => resolve(response.statusCode ?? 0));
    });
    request.on("error", reject);
    request.write("a".repeat(150_000));
    request.end("b".repeat(150_000));
  });
  assert.equal(status, 413);
});

test("rejects foreign origins and non-JSON form requests", async t => {
  const app = await startWebServer(0);
  t.after(() => app.close());
  const endpoint = `${app.url}/api/analyze`;
  const foreign = await fetch(endpoint, { method: "POST", headers: { "Content-Type": "application/json", Origin: "https://other.example" }, body: JSON.stringify({ source: "x" }) });
  assert.equal(foreign.status, 403);
  const form = await fetch(endpoint, { method: "POST", headers: { "Content-Type": "text/plain" }, body: "source=x" });
  assert.equal(form.status, 415);
});

test("rejects a forged Host header", async t => {
  const app = await startWebServer(0);
  t.after(() => app.close());
  const status = await new Promise<number>((resolve, reject) => {
    const request = httpRequest(`${app.url}/api/analyze`, { method: "POST", headers: { Host: "attacker.example", "Content-Type": "application/json" } }, response => {
      response.resume(); response.on("end", () => resolve(response.statusCode ?? 0));
    });
    request.on("error", reject);
    request.end(JSON.stringify({ source: "set x to 1" }));
  });
  assert.equal(status, 403);
});
