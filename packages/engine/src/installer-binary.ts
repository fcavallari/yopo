export interface BinaryInfo {
  format: "ELF" | "Mach-O" | "unknown";
  architectures: string[];
}

const unknown = (): BinaryInfo => ({ format: "unknown", architectures: [] });
const elfCpu: Record<number, string> = {
  3: "x86", 8: "mips", 20: "ppc", 21: "ppc64", 40: "arm", 62: "x86_64", 183: "arm64",
};
const machCpu: Record<number, string> = {
  7: "x86", 0x01000007: "x86_64", 12: "arm", 0x0100000c: "arm64", 18: "ppc", 0x01000012: "ppc64",
};

function thinCpu(view: DataView, start: number, size: number): number | undefined {
  if (size < 28) return undefined;
  const magic = view.getUint32(start);
  const little = magic === 0xcefaedfe || magic === 0xcffaedfe;
  if (!little && magic !== 0xfeedface && magic !== 0xfeedfacf) return undefined;
  if ((magic === 0xcffaedfe || magic === 0xfeedfacf) && size < 32) return undefined;
  return view.getUint32(start + 4, little);
}

export function inspectBinary(bytes: Uint8Array): BinaryInfo {
  if (bytes.length < 8) return unknown();
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const magic = view.getUint32(0);
  if (magic === 0x7f454c46) {
    const wide = bytes[4] === 2;
    const little = bytes[5] === 1;
    const size = wide ? 64 : 52;
    if ((!wide && bytes[4] !== 1) || (!little && bytes[5] !== 2) || bytes.length < size ||
        bytes[6] !== 1 || view.getUint32(20, little) !== 1 || view.getUint16(wide ? 52 : 40, little) !== size) return unknown();
    const cpu = view.getUint16(18, little);
    const name = cpu === 243 ? (wide ? "riscv64" : "riscv32") : elfCpu[cpu];
    return { format: "ELF", architectures: [name ?? `ELF machine ${cpu}`] };
  }

  const thin = thinCpu(view, 0, bytes.length);
  if (thin !== undefined) return { format: "Mach-O", architectures: [machCpu[thin] ?? `Mach CPU ${thin}`] };
  const little = magic === 0xbebafeca || magic === 0xbfbafeca;
  const wide = magic === 0xcafebabf || magic === 0xbfbafeca;
  if (!little && !wide && magic !== 0xcafebabe) return unknown();
  const count = view.getUint32(4, little);
  const stride = wide ? 32 : 20;
  const tableEnd = 8 + count * stride;
  if (!count || tableEnd > bytes.length) return unknown();
  const names = new Set<string>();
  for (let at = 8; at < tableEnd; at += stride) {
    const cpu = view.getUint32(at, little);
    const start = wide ? Number(view.getBigUint64(at + 8, little)) : view.getUint32(at + 8, little);
    const size = wide ? Number(view.getBigUint64(at + 16, little)) : view.getUint32(at + 12, little);
    if (start < tableEnd || start + size > bytes.length || thinCpu(view, start, size) !== cpu) return unknown();
    names.add(machCpu[cpu] ?? `Mach CPU ${cpu}`);
  }
  return { format: "Mach-O", architectures: [...names] };
}

export type HashReference =
  | { kind: "literal"; hash: string }
  | { kind: "manifest"; text: string; filename: string }
  | { kind: "signature" };

export type ReferenceResult =
  | { state: "match" | "mismatch"; expected: string }
  | { state: "absent" | "ambiguous" | "invalid" | "signature-unverified" };

export function compareReference(actualHash: string, reference?: HashReference): ReferenceResult {
  if (!reference) return { state: "absent" };
  if (reference.kind === "signature") return { state: "signature-unverified" };
  let expected: string | undefined;
  if (reference.kind === "literal") {
    expected = reference.hash;
  } else {
    for (const line of reference.text.split(/\r?\n/)) {
      const gnu = /^(\S+) [ *](.+)$/.exec(line);
      const bsd = /^SHA256 \((.+)\) = (\S+)$/.exec(line);
      const filename = gnu?.[2] ?? bsd?.[1];
      if (!filename || filename.replace(/^\.\//, "") !== reference.filename) continue;
      if (expected !== undefined) return { state: "ambiguous" };
      expected = gnu?.[1] ?? bsd?.[2];
    }
    if (expected === undefined) return { state: "absent" };
  }
  if (!/^[a-f\d]{64}$/i.test(expected) || !/^[a-f\d]{64}$/i.test(actualHash)) return { state: "invalid" };
  expected = expected.toLowerCase();
  return { state: expected === actualHash.toLowerCase() ? "match" : "mismatch", expected };
}
