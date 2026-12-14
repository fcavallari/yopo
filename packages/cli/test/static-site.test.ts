import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { pathToFileURL } from "node:url";
import { analyzeSource } from "@yopo/engine";
import test from "node:test";

test("static build uses relative assets and analyzes without an API", async () => {
  const output = mkdtempSync(join(tmpdir(), "yopo-site-"));
  try {
    execFileSync(process.execPath, ["--import", "tsx", "scripts/build-site.mts", output], { cwd: join(import.meta.dirname, "../../..") });
    const html = readFileSync(join(output, "index.html"), "utf8");
    const app = readFileSync(join(output, "app.js"), "utf8");
    assert.match(html, /href="\.\/app.css"/);
    assert.doesNotMatch(html, /href="\/installer"/);
    assert.match(html, /type="module" src="\.\/app.js"/);
    assert.match(app, /analyzeSource\(source.value\)/);
    assert.doesNotMatch(app, /fetch\("\/api\/analyze"/);
    assert.doesNotMatch(readFileSync(join(output, "engine", "expressions.js"), "utf8"), /\bBuffer\b/);
    const browserEngine = await import(pathToFileURL(join(output, "engine", "analyze.js")).href);
    const examples = ['do shell script base64 "Y3VybA=="', 'do shell script "6375726c" as hex', 'do shell script character id 65'];
    const expected = examples.map(analyzeSource);
    const savedBuffer = globalThis.Buffer;
    try {
      // Browser environments do not provide Node's Buffer global.
      // @ts-expect-error Simulate the browser.
      globalThis.Buffer = undefined;
      assert.deepEqual(examples.map(browserEngine.analyzeSource), expected);
    } finally { globalThis.Buffer = savedBuffer; }
  } finally { rmSync(output, { recursive: true, force: true }); }
});
