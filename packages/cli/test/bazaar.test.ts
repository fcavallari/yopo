import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { mkdtemp, readFile, readdir, stat } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { downloadSample, querySample, lookupReputation } from "../src/bazaar.js";

const hash = "a".repeat(64);
const key = "secret-test-key";

function encryptedZip(): Uint8Array {
  const extra = Buffer.from([0x01, 0x99, 0x07, 0, 0x02, 0, 0x41, 0x45, 0x01, 0, 0]);
  const local = Buffer.alloc(30 + 1 + extra.length);
  local.writeUInt32LE(0x04034b50, 0); local.writeUInt16LE(1, 6); local.writeUInt16LE(99, 8);
  local.writeUInt32LE(28, 18); local.writeUInt16LE(1, 26); local.writeUInt16LE(extra.length, 28);
  local.write("x", 30); extra.copy(local, 31);
  const payload = Buffer.alloc(28, 0x5a);
  const central = Buffer.alloc(46 + 1 + extra.length);
  central.writeUInt32LE(0x02014b50, 0); central.writeUInt16LE(1, 8); central.writeUInt16LE(99, 10);
  central.writeUInt32LE(payload.length, 20); central.writeUInt16LE(1, 28); central.writeUInt16LE(extra.length, 30);
  central.write("x", 46); extra.copy(central, 47);
  const end = Buffer.alloc(22);
  end.writeUInt32LE(0x06054b50, 0); end.writeUInt16LE(1, 8); end.writeUInt16LE(1, 10);
  end.writeUInt32LE(central.length, 12); end.writeUInt32LE(local.length + payload.length, 16);
  return Buffer.concat([local, payload, central, end]);
}

test("rejects malformed hash before contacting the API", async () => {
  await assert.rejects(querySample("../../oops", key, async () => { throw new Error("network called"); }), /SHA-256/);
});

test("queries sample metadata using the required form and Auth-Key", async () => {
  const fetcher: typeof fetch = async (url, init) => {
    assert.equal(url, "https://mb-api.abuse.ch/api/v1/");
    assert.equal(init?.method, "POST");
    assert.equal(init?.redirect, "error");
    assert.equal(new Headers(init?.headers).get("Auth-Key"), key);
    assert.equal(String(init?.body), `query=get_info&hash=${hash}`);
    return Response.json({ query_status: "ok", data: [{ sha256_hash: hash, file_name: "sample.scpt", file_type: "scpt", file_size: 123, signature: "Example", first_seen: "2026-01-02 03:04:05", tags: ["macos"] }] });
  };
  const info = await querySample(hash, key, fetcher);
  assert.deepEqual(info, { sha256: hash, fileName: "sample.scpt", fileType: "scpt", fileSize: 123, signature: "Example", firstSeen: "2026-01-02 03:04:05", tags: ["macos"] });
});

test("reports unknown samples without exposing credentials", async () => {
  await assert.rejects(querySample(hash, key, async () => Response.json({ query_status: "hash_not_found" })), error => {
    assert.match(String(error), /not found/);
    assert.doesNotMatch(String(error), /secret-test-key/);
    return true;
  });
});

test("saves only a ZIP to a new private file and refuses overwrite", async () => {
  const directory = await mkdtemp(join(tmpdir(), "yopo-bazaar-"));
  const bytes = encryptedZip();
  const fetcher: typeof fetch = async (_url, init) => {
    assert.equal(String(init?.body), `query=get_file&sha256_hash=${hash}`);
    return new Response(bytes, { headers: { "Content-Type": "application/zip" } });
  };
  const saved = await downloadSample(hash, key, directory, fetcher);
  assert.equal(saved.path, join(directory, `${hash}.zip`));
  assert.equal(saved.archiveSha256, createHash("sha256").update(bytes).digest("hex"));
  assert.deepEqual(await readFile(saved.path), Buffer.from(bytes));
  assert.equal((await stat(saved.path)).mode & 0o777, 0o600);
  await assert.rejects(downloadSample(hash, key, directory, fetcher), /exists/);
  assert.deepEqual(await readdir(directory), [`${hash}.zip`]);
});

test("does not save an API error body as a sample", async () => {
  const directory = await mkdtemp(join(tmpdir(), "yopo-bazaar-"));
  await assert.rejects(downloadSample(hash, key, directory, async () => Response.json({ query_status: "file_not_found" })), /not found/);
  await assert.rejects(stat(join(directory, `${hash}.zip`)), /ENOENT/);
});

test("rejects a truncated or unencrypted ZIP", async () => {
  const directory = await mkdtemp(join(tmpdir(), "yopo-bazaar-"));
  const truncated = encryptedZip().subarray(0, 7);
  await assert.rejects(downloadSample(hash, key, directory, async () => new Response(truncated)), /ZIP/);
  const unencrypted = Buffer.from(encryptedZip());
  unencrypted.writeUInt16LE(0, 6);
  unencrypted.writeUInt16LE(0, 30 + 1 + 11 + 28 + 8);
  await assert.rejects(downloadSample(hash, key, directory, async () => new Response(unencrypted)), /ZIP/);
  assert.deepEqual(await readdir(directory), []);
});

test("bounds metadata returned by the remote API", async () => {
  await assert.rejects(querySample(hash, key, async () => new Response(new Uint8Array(1_000_001))), /size limit/);
});

test("rejects inconsistent ZIP headers and unknown AES versions", async () => {
  const directory = await mkdtemp(join(tmpdir(), "yopo-bazaar-"));
  const invalidVersion = Buffer.from(encryptedZip());
  invalidVersion.writeUInt16LE(3, 31 + 4);
  await assert.rejects(downloadSample(hash, key, directory, async () => new Response(invalidVersion)), /ZIP/);
  const differentName = Buffer.from(encryptedZip());
  differentName.write("y", 30 + 1 + 11 + 28 + 46);
  await assert.rejects(downloadSample(hash, key, directory, async () => new Response(differentName)), /ZIP/);
  assert.deepEqual(await readdir(directory), []);
});

test("queries reputation using only the retained digest and returns public states", async () => {
  let calls = 0;
  const found = async (_url: RequestInfo | URL, init?: RequestInit) => {
    calls++;
    assert.equal(String(init?.body), `query=get_info&hash=${hash}`);
    return Response.json({query_status: "ok", data: [{sha256_hash: hash}]});
  };
  assert.deepEqual(await lookupReputation(hash, "", found), { state: "unconfigured" });
  assert.equal(calls, 0);
  assert.deepEqual(await lookupReputation(hash, key, found), { state: "found", url: `https://bazaar.abuse.ch/sample/${hash}/` });
  assert.equal(calls, 1);
  assert.deepEqual(await lookupReputation(hash, key, async () => Response.json({query_status: "hash_not_found"})), { state: "unknown" });
  assert.deepEqual(await lookupReputation(hash, key, async () => new Response(null, {status: 503})), { state: "unavailable" });
  assert.deepEqual(await lookupReputation(hash, key, async () => Response.json({query_status: "ok", data: []})), { state: "unavailable" });
});
