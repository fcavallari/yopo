import assert from "node:assert/strict";
import { test } from "node:test";
import { Readable } from "node:stream";
import { ArtifactStore, createInstallerDownloader } from "../src/installer-download.js";

function response(statusCode = 200, headers = {}, body = "copy", complete = true) {
  return Object.assign(Readable.from([Buffer.from(body)]), { statusCode, headers, complete });
}

test("each hop connects to the validated IP while retaining the source hostname", async () => {
  const calls: string[] = [];
  const get = createInstallerDownloader({
    resolve: async () => ["93.184.216.34"],
    open: async options => {
      assert.deepEqual(options.headers, { Host: options.servername, "Accept-Encoding": "identity" });
      assert.equal(options.agent, false);
      calls.push(options.servername + " " + options.hostname);
      return calls.length === 1 ? response(302, {location: "https://cdn.example/path"}) : response();
    },
  });
  const store = new ArtifactStore();
  try {
    const url = "https://example.org/start";
    const artifact = store.put(url, await get(url, true));
    assert.deepEqual(calls, ["example.org 93.184.216.34", "cdn.example 93.184.216.34"]);
    assert.equal(store.get(artifact.id).requestedUrl, url);
    assert.equal(artifact.finalUrl, "https://cdn.example/path");
    assert.equal(artifact.bytes.toString(), "copy");
    assert.equal(artifact.sha256, "6f5a6034e770acbfb3f797e6a7eb7948d470d45f9928f92b7d72dc7c45e6d0cd");
  } finally { store.close(); }
});

test("disabled redirects and private DNS results prevent a second connection", async () => {
  for (const follow of [false, true]) {
    let calls = 0;
    const get = createInstallerDownloader({
      resolve: async host => host === "example.org" ? ["8.8.8.8"] : ["8.8.4.4", "127.0.0.1"],
      open: async () => { calls++; return response(302, {location: "http://other.example/"}); },
    });
    await assert.rejects(get("http://example.org", follow));
    assert.equal(calls, 1);
  }
});

test("timeouts, redirect loops, oversized and partial transfers fail", async () => {
  for (const make of [
    () => response(200, {"content-length": "5"}),
    () => response(200, {}, "large"),
    () => response(200, {}, "x", false),
    () => response(302, {location: "/again"}),
  ]) {
    const get = createInstallerDownloader({open: async () => make(), maxBytes: 4});
    await assert.rejects(get("http://8.8.8.8", true));
  }
  const get = createInstallerDownloader({resolve: () => new Promise(() => {}), timeoutMs: 10, maxActive: 1});
  const pending = get("https://example.org", true);
  await assert.rejects(get("https://example.org", true), /simult/);
  await assert.rejects(pending, /Tempo/);
});

test("session records expire, respect capacity, and are released on close", async () => {
  const store = new ArtifactStore({ ttlMs: 10, maxBytes: 4 });
  const url = "https://example.org/";
  const item = { finalUrl: url, bytes: Buffer.from("copy") };
  const first = store.put(url, item);
  assert.throws(() => store.put(url, item));
  await new Promise(resolve => setTimeout(resolve, 20));
  assert.throws(() => store.get(first.id));
  const second = store.put(url, item);
  store.close();
  assert.throws(() => store.get(second.id));
  assert.throws(() => store.put(url, item));
});

test("literal reserved IPv4 and IPv6 targets are blocked before opening a socket", async () => {
  const get = createInstallerDownloader({open: async () => assert.fail("unexpected request")});
  for (const host of ["127.1", "2130706433", "169.254.169.254", "100.64.1.1", "[::1]", "[fc00::1]", "[::ffff:127.0.0.1]", "[2002:7f00:1::]"]) {
    await assert.rejects(get("http://" + host, false), /público/);
  }
});

test("a deadline aborts an open connection with a stalled body", async () => {
  let aborted = false;
  const get = createInstallerDownloader({timeoutMs: 10, open: async ({ signal }) => {
    assert.ok(signal);
    const body = Object.assign(new Readable({read() {}}), { statusCode: 200, headers: {}, complete: false });
    signal.addEventListener("abort", () => { aborted = true; body.destroy(signal.reason); });
    return body;
  }});
  await assert.rejects(get("https://8.8.8.8/file", false), /Tempo/);
  assert.equal(aborted, true);
});

test("rustup restrictions reach each connection and block HTTP before DNS", async () => {
  const hosts: string[] = [];
  let connections = 0;
  const get = createInstallerDownloader({
    resolve: async host => { hosts.push(host); return ["8.8.8.8"]; },
    open: async options => {
      assert.ok(options.minVersion === "TLSv1.2" || options.minVersion === "TLSv1.3");
      assert.equal(options.maxVersion, undefined);
      const location = ++connections === 1 ? "https://cdn.example/script" : "http://blocked.example/script";
      return response(302, {location});
    }
  });
  const policy = {httpsOnly:true, minVersion:"TLSv1.2"} as const;
  await assert.rejects(get("http://blocked.example", true, policy), /HTTPS/);
  await assert.rejects(get("https://entry.example", true, policy), /HTTPS/);
  assert.deepEqual(hosts, ["entry.example","cdn.example"]);
});
