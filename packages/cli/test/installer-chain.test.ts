import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import test, { type TestContext } from "node:test";
import { InstallerService, type InstallerOptions } from "../src/installer-service.js";

const base = "https://project.example";
const rootUrl = base + "/install.sh";
const command = "curl -fsSL " + rootUrl + " | sh";

function harness(t: TestContext, files: Record<string, string | Buffer>, options: InstallerOptions = {}) {
  const calls: string[] = [];
  const service = new InstallerService({
    key: "",
    download: async url => {
      calls.push(url);
      assert.ok(Object.hasOwn(files, url), "unexpected download " + url);
      return {finalUrl: url, bytes: Buffer.from(files[url])};
    },
    ...options,
  });
  t.after(() => service.store.close());
  return {service, calls};
}

type RunResult = Awaited<ReturnType<InstallerService["run"]>>;
function inspected(result: RunResult) {
  assert.ok("binary" in result);
  return result;
}
function selection(parent: ReturnType<typeof inspected>, url: string, kind = "download") {
  const platform = parent.analysis?.platforms.find(p => p.effects.some(e => e.kind === kind && e.url === url));
  assert.ok(platform);
  const effect = platform.effects.find(e => e.kind === kind && e.url === url)!;
  return { id: parent.id, platform: platform.id, line: effect.line, url };
}

test("a nested script retains the initiating line and rejects an ancestor cycle before download", async t => {
  const childUrl = base + "/next.sh";
  const {service, calls} = harness(t, {
    [rootUrl]: "#!/bin/sh\n# second script\ncurl " + childUrl + " -o ./next",
    [childUrl]: "#!/bin/sh\ncurl " + rootUrl + " -o ./again",
  });
  const root = inspected(await service.run("root", {source:command}));
  const args = selection(root, childUrl);
  assert.equal(args.line, 3);
  await assert.rejects(service.run("child", {...args, line:2}), /seleção|destino/i);
  const child = inspected(await service.run("child", args));
  assert.notEqual(root.id, child.id);
  assert.equal(child.parent?.id, root.id);
  assert.equal(child.parent?.platform, args.platform);
  assert.equal(child.parent?.effect.line, 3);
  assert.ok(child.source?.startsWith("#!/bin/sh"));
  await assert.rejects(service.run("child", selection(child, rootUrl)), /ciclo/i);
  assert.deepEqual(calls, [rootUrl, childUrl]);
});

test("rejects a multiline version and permits a successful retry before the separate file request", async t => {
  const versionUrl = base + "/version";
  const childUrl = base + "/v1.2.3/bin";
  const files = {
    [rootUrl]: 'VER=$(curl -fsSL ' + versionUrl + ')\ncurl "' + base + '/$VER/bin" -o ./bin',
    [versionUrl]: "v1.2.3\nv1.3.0\n",
    [childUrl]: Buffer.from([0,1]),
  };
  const {service, calls} = harness(t, files);
  const root = inspected(await service.run("root", {source:command}));
  const version = selection(root, versionUrl, "version");
  const pending = root.analysis!.platforms[0].effects.find(e => e.kind === "download")!;
  assert.equal(pending.url, undefined);
  const childArgs = {...version, line:pending.line, url:childUrl};
  await assert.rejects(service.run("version", version), /versão/i);
  await assert.rejects(service.run("child", childArgs), /seleção|destino/i);
  files[versionUrl] = "v1.2.3\n";
  const resolved = await service.run("version", version);
  assert.ok("value" in resolved);
  assert.equal(resolved.value, "v1.2.3");
  assert.equal(resolved.analysis.platforms[0].effects.find(e => e.kind === "download")?.url, childUrl);
  assert.deepEqual(calls, [rootUrl, versionUrl, versionUrl]);
  await assert.rejects(service.run("child", childArgs), /seleção|destino/i);
  assert.equal(inspected(await service.run("child", {...childArgs,id:resolved.id})).requestedUrl, childUrl);
  assert.deepEqual(calls, [rootUrl, versionUrl, versionUrl, childUrl]);
});

test("out-of-order platform transfers retain independent bytes, checksums and origins", async t => {
  const linux = base + "/linux";
  const mac = base + "/mac";
  const script = [
    'case "$(uname -s)-$(uname -m)" in',
    "Darwin-arm64)", "curl " + mac + " -o ./tool", ";;",
    "Linux-x86_64)", "curl " + linux + " -o ./tool",
    'echo "' + "f".repeat(64) + '  ./tool" | sha256sum -c -', "sudo ./tool install", ";;", "esac",
  ].join("\n");
  let release!: () => void;
  const gate = new Promise<void>(resolve => { release = resolve; });
  const calls: string[] = [];
  const {service} = harness(t, {}, { download: async url => {
    calls.push(url);
    if (url === mac) await gate;
    const bytes = url === rootUrl ? Buffer.from(script) : Buffer.from(url === mac ? [0,1] : [0,2]);
    return { finalUrl:url, bytes };
  }});
  const root = inspected(await service.run("root", {source:command}));
  const macArgs = selection(root, mac);
  const linuxArgs = selection(root, linux);
  assert.deepEqual(calls, [rootUrl]);
  await assert.rejects(service.run("child", {...macArgs, platform:linuxArgs.platform}), /seleção|destino/i);
  const late = service.run("child", macArgs);
  const linuxCopy = inspected(await service.run("child", linuxArgs));
  release();
  const macCopy = inspected(await late);
  assert.equal(linuxCopy.reference.state, "mismatch");
  assert.equal(macCopy.reference.state, "absent");
  assert.equal(linuxCopy.requestedUrl, linux);
  assert.equal(macCopy.requestedUrl, mac);
  assert.deepEqual(service.store.get(linuxCopy.id).bytes, Buffer.from([0,2]));
  assert.deepEqual(service.store.get(macCopy.id).bytes, Buffer.from([0,1]));
  assert.deepEqual(calls, [rootUrl, mac, linux]);
});

test("unpublished checksums still allow all reputation outcomes using the retained digest", async t => {
  const toolUrl = base + "/tool";
  const bytes = Buffer.from([0,5,9]);
  const digest = createHash("sha256").update(bytes).digest("hex");
  for (const state of ["unconfigured", "found", "unknown", "unavailable"]) {
    let queries = 0;
    const {service, calls} = harness(t, { [rootUrl]:"curl " + toolUrl + " -o ./tool", [toolUrl]:bytes }, {
      key: state === "unconfigured" ? "" : "server-only-key",
      reputationFetch: async (_url, init) => {
        queries++;
        assert.equal(String(init?.body), "query=get_info&hash=" + digest);
        assert.equal(new Headers(init?.headers).get("Auth-Key"), "server-only-key");
        if (state === "found") return Response.json({ query_status:"ok", data:[{sha256_hash:digest}] });
        if (state === "unknown") return Response.json({ query_status:"hash_not_found" });
        return new Response(null, { status:503 });
      },
    });
    const root = inspected(await service.run("root", {source:command}));
    const child = inspected(await service.run("child", selection(root, toolUrl)));
    assert.equal(child.reference.state, "absent");
    const result = await service.run("reputation", { id:child.id, hash:"f".repeat(64) });
    assert.ok("state" in result);
    assert.equal(result.state, state);
    if (result.state === "found") assert.equal(result.url, "https://bazaar.abuse.ch/sample/" + digest + "/");
    assert.doesNotMatch(JSON.stringify(result), /server-only-key/);
    assert.equal(queries, state === "unconfigured" ? 0 : 1);
    assert.deepEqual(calls, [rootUrl, toolUrl]);
  }
});

test("fetches a manifest on demand and compares the installed relative path", async t => {
  const toolUrl = base + "/tool-v2";
  const manifestUrl = base + "/SHA256SUMS";
  const bytes = Buffer.from([0,4,9]);
  const digest = createHash("sha256").update(bytes).digest("hex");
  const {service, calls} = harness(t, {
    [rootUrl]: ["curl " + toolUrl + " -o ./bin/tool", "curl -L " + manifestUrl + " -o ./sums", "sha256sum -c ./sums"].join("\n"),
    [toolUrl]: bytes,
    [manifestUrl]: "f".repeat(64) + "  tool\n" + digest + "  bin/tool\n",
  });
  const root = inspected(await service.run("root", {source:command}));
  const copy = inspected(await service.run("child", selection(root, toolUrl)));
  assert.deepEqual(calls, [rootUrl, toolUrl]);
  const manifest = await service.run("manifest", {id:copy.id,url:manifestUrl});
  assert.ok("origin" in manifest);
  assert.equal(manifest.origin, manifestUrl);
  assert.equal(manifest.reference.state, "match");
  assert.deepEqual(calls, [rootUrl, toolUrl, manifestUrl]);
});

test("root inspection derives the transport options from the pasted rustup command", async () => {
  const requests: unknown[] = [];
  const service = new InstallerService({download: async (...args) => {
    requests.push(args);
    return {finalUrl:args[0], bytes:Buffer.from("#!/bin/sh\n")};
  }});
  try {
    const source = "curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh";
    await service.run("parse", {source});
    assert.deepEqual(requests, []);
    await service.run("root", {source, transport:{}});
    assert.deepEqual(requests, [["https://sh.rustup.rs", false, {httpsOnly:true, minVersion:"TLSv1.2"}]]);
  } finally { service.store.close(); }
});
