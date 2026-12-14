import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import test from "node:test";
import { startWebServer } from "../src/web.js";

test("walks from pasted command to the retained binary and reputation without executing it", async t => {
  const root = "https://project.example/install.sh";
  const child = "https://project.example/tool";
  const script = '#!/bin/sh\ncurl -fsSL ' + child + ' -o ./tool\nsudo ./tool setup';
  const calls: string[] = [];
  const bytes = Buffer.alloc(64);
  bytes.set([127,69,76,70,2,1,1]);
  bytes.writeUInt16LE(2,16);
  bytes.writeUInt16LE(62,18);
  bytes.writeUInt32LE(1,20);
  bytes.writeUInt16LE(64,52);
  const app = await startWebServer(0, { download: async (url: string) => {
    calls.push(url);
    return { finalUrl: url, bytes: Buffer.from(url === root ? script : bytes) };
  }, key: "" });
  t.after(() => app.close());
  const post = async (action: string, input: unknown) => {
    const result = await fetch(app.url + "/api/installer/" + action, {
      method: "POST", headers: { "content-type":"application/json" }, body:JSON.stringify(input)
    });
    assert.equal(result.status,200); return result.json();
  };
  const source = "curl -fsSL " + root + " | sh";
  assert.equal((await post("parse",{source})).url, root);
  assert.deepEqual(calls,[]);
  const parent = await post("root",{source});
  const platform = parent.analysis.platforms[0];
  const effect = platform.effects.find((e: {url?:string}) => e.url === child);
  assert.ok(effect);
  const bin = await post("child",{id:parent.id,platform:platform.id,line:effect.line,url:effect.url});
  assert.equal(bin.binary.format,"ELF");
  assert.equal(bin.sha256,createHash("sha256").update(bytes).digest("hex"));
  assert.equal((await post("reputation",{id:bin.id})).state,"unconfigured");
  const saved = await fetch(app.url + "/api/installer/save/" + bin.id);
  assert.match(saved.headers.get("content-disposition") || "",/attachment/);
  assert.deepEqual(Buffer.from(await saved.arrayBuffer()),bytes);
  assert.deepEqual(calls,[root,child]);
});

test("encoded shell inspection remains offline even when root is requested", async t => {
  let calls = 0;
  const app = await startWebServer(0, {download: async () => {
    calls++;
    throw new Error("Unexpected download");
  }});
  t.after(() => app.close());
  const source = 'echo "ZWNobyBva2F5" | base64 -d | bash';
  const post = (action: string) => fetch(app.url + "/api/installer/" + action, {
    method: "POST", headers: {"content-type":"application/json"}, body: JSON.stringify({source})
  });
  const report = await (await post("parse")).json();
  assert.equal(report.encodedShell.text, "echo okay");
  assert.equal((await post("root")).status, 400);
  assert.equal(calls, 0);
});

test("only direct downloads expose a fetchable installer in the new command forms", async t => {
  const calls: string[] = [];
  const app = await startWebServer(0, {download: async (url: string) => {
    calls.push(url);
    return {finalUrl:url, bytes:Buffer.from("#!/bin/sh\n")};
  }});
  t.after(() => app.close());
  const post = (action: string, source: string) => fetch(app.url + "/api/installer/" + action, {
    method: "POST", headers: {"content-type":"application/json"}, body: JSON.stringify({source})
  });
  const url = "https://example.invalid/sample";
  const direct = "curl " + url + " | bash";
  for (const source of ['echo "' + direct + '"', "powershell -Command Get-Date", "cmd.exe /c echo Yopo", "mshta.exe " + url]) {
    assert.equal((await (await post("parse",source)).json()).supported, true);
    assert.equal((await post("root",source)).status, 400);
  }
  assert.equal((await (await post("parse",direct)).json()).shell, "bash");
  assert.deepEqual(calls, []);
  assert.equal((await post("root",direct)).status, 200);
  assert.deepEqual(calls, [url]);
});
