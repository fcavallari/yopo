import test from "node:test";
import assert from "node:assert/strict";
import { inspectBinary, compareReference } from "../src/installer-binary.js";

test("recognizes ELF headers in both byte orders and checks their length", () => {
  for (const le of [true, false]) {
    const bytes = new Uint8Array(64);
    bytes.set([0x7f, 69, 76, 70, 2, le ? 1 : 2, 1]);
    const view = new DataView(bytes.buffer);
    view.setUint16(18, 62, le);
    view.setUint32(20, 1, le);
    view.setUint16(52, 64, le);
    assert.deepEqual(inspectBinary(bytes), { format: "ELF", architectures: ["x86_64"] });
    assert.equal(inspectBinary(bytes.subarray(0, 63)).format, "unknown");
  }
});

test("checks thin and universal Mach-O headers and the complete slice extents", () => {
  const bytes = Buffer.alloc(112);
  bytes.writeUInt32BE(0xcafebabe, 0);
  bytes.writeUInt32BE(2, 4);
  for (const [entry, offset, cpu] of [[8, 48, 0x1000007], [28, 80, 0x100000c]]) {
    bytes.writeUInt32BE(cpu, entry);
    bytes.writeUInt32BE(offset, entry + 8);
    bytes.writeUInt32BE(32, entry + 12);
    bytes.writeUInt32LE(0xfeedfacf, offset);
    bytes.writeUInt32LE(cpu, offset + 4);
  }
  assert.deepEqual(inspectBinary(bytes), { format: "Mach-O", architectures: ["x86_64", "arm64"] });
  assert.deepEqual(inspectBinary(bytes.subarray(80)), { format: "Mach-O", architectures: ["arm64"] });
  for (const length of [0, 3, 20, 111]) assert.equal(inspectBinary(bytes.subarray(0, length)).format, "unknown");
  assert.equal(inspectBinary(Buffer.from("ordinary text")).format, "unknown");
});

test("identifies only the exact unambiguous manifest entry", () => {
  const actual = "a".repeat(64);
  const other = "b".repeat(64);
  const manifest = (text: string) => compareReference(actual, { kind: "manifest", filename: "tool", text });
  assert.equal(manifest(other + "  elsewhere/tool\n" + actual + " *tool\r\n").state, "match");
  assert.equal(manifest("SHA256 (tool) = " + other).state, "mismatch");
  assert.equal(manifest(actual + "  ./tool\n" + other + "  tool").state, "ambiguous");
  assert.equal(manifest(actual + "  sibling-tool").state, "absent");
  assert.equal(compareReference(actual, { kind: "literal", hash: actual.toUpperCase() }).state, "match");
  assert.equal(compareReference(actual, { kind: "literal", hash: "short" }).state, "invalid");
  assert.equal(compareReference(actual, { kind: "signature" }).state, "signature-unverified");
  assert.equal(compareReference(actual).state, "absent");
});

test("reads little-endian FAT64 offsets and a big-endian 32-bit Mach-O slice", () => {
  const bytes = Buffer.alloc(68);
  bytes.writeUInt32LE(0xcafebabf);
  bytes.writeUInt32LE(1, 4);
  bytes.writeUInt32LE(18, 8);
  bytes.writeBigUInt64LE(40n, 16);
  bytes.writeBigUInt64LE(28n, 24);
  bytes.writeUInt32BE(0xfeedface, 40);
  bytes.writeUInt32BE(18, 44);
  assert.deepEqual(inspectBinary(bytes), { format: "Mach-O", architectures: ["ppc"] });
  bytes.writeBigUInt64LE(1n << 60n, 16);
  assert.equal(inspectBinary(bytes).format, "unknown");
});

test("reads a 32-bit ELF header", () => {
  const bytes = Buffer.alloc(52);
  bytes.set([0x7f, 69, 76, 70, 1, 1, 1]);
  bytes.writeUInt16LE(40, 18);
  bytes.writeUInt32LE(1, 20);
  bytes.writeUInt16LE(52, 40);
  assert.deepEqual(inspectBinary(bytes), { format: "ELF", architectures: ["arm"] });
});
